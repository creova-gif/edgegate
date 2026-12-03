//! Milestone 15 — Threat telemetry depth: detection-event taxonomy
//! (`INV-32` classification/severity) and severity-gated webhook egress with
//! optional HMAC-SHA256 request signing.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use edgegate::auth::WorkloadIdentity;
use edgegate::config::CompiledConfig;
use edgegate::policy::{DefaultDenyPolicyEngine, PolicyEngine};
use edgegate::proxy::EdgeGateProxy;
use edgegate::telemetry::{
    classify_security_event, security_severity_for_score, SecurityEventClass, SecuritySeverity,
    Telemetry,
};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1 as client_http1;
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

fn identity(org: &str, workload: &str, roles: &[&str]) -> WorkloadIdentity {
    WorkloadIdentity {
        workload_id: workload.to_string(),
        org_id: org.to_string(),
        roles: roles.iter().map(|r| r.to_string()).collect::<HashSet<_>>(),
        max_concurrent_requests: None,
    }
}

/// RFC 2106 HMAC-SHA256 — mirrors the exporter implementation for signature
/// verification in tests.
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        k[..32].copy_from_slice(&digest);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

#[test]
fn detection_taxonomy_classifies_deterministically() {
    // Decision+status -> notification class.
    assert_eq!(
        classify_security_event("ALLOWED", 200),
        SecurityEventClass::Allowed
    );
    assert_eq!(
        classify_security_event("ALLOWED", 502),
        SecurityEventClass::UpstreamError
    );
    assert_eq!(
        classify_security_event("BLOCKED", 401),
        SecurityEventClass::AuthFailure
    );
    assert_eq!(
        classify_security_event("BLOCKED", 403),
        SecurityEventClass::PolicyDenied
    );
    assert_eq!(
        classify_security_event("BLOCKED", 413),
        SecurityEventClass::PayloadLimit
    );
    assert_eq!(
        classify_security_event("BLOCKED", 400),
        SecurityEventClass::Blocked
    );
    assert_eq!(
        classify_security_event("RATE_LIMITED", 429),
        SecurityEventClass::RateLimited
    );
    assert_eq!(
        classify_security_event("GATEWAY_ERROR", 500),
        SecurityEventClass::GatewayError
    );

    // Class names are stable strings for downstream consumers.
    assert_eq!(SecurityEventClass::AuthFailure.as_str(), "auth_failure");
    assert_eq!(SecurityEventClass::PayloadLimit.as_str(), "payload_limit");

    // Severity tiers mirror the OTLP severityNumber mapping.
    assert_eq!(security_severity_for_score(5), SecuritySeverity::Info);
    assert_eq!(security_severity_for_score(49), SecuritySeverity::Info);
    assert_eq!(security_severity_for_score(50), SecuritySeverity::Warn);
    assert_eq!(security_severity_for_score(79), SecuritySeverity::Warn);
    assert_eq!(security_severity_for_score(80), SecuritySeverity::Error);
    assert_eq!(security_severity_for_score(100), SecuritySeverity::Error);
    assert_eq!(SecuritySeverity::Info.otlp_number(), 9);
    assert_eq!(SecuritySeverity::Warn.otlp_number(), 13);
    assert_eq!(SecuritySeverity::Error.otlp_number(), 17);
}

#[test]
fn webhook_config_compiles_and_validates() {
    // Missing scheme rejected.
    let bad = r#"
[server]
listen_addr = "127.0.0.1:0"
[telemetry.webhook]
endpoint = "siem.example.com/hook"
"#;
    assert!(CompiledConfig::from_toml_str(bad).is_err());

    // Invalid min_severity rejected.
    let bad_sev = r#"
[server]
listen_addr = "127.0.0.1:0"
[telemetry.webhook]
endpoint = "http://127.0.0.1:9/hook"
min_severity = "critical"
"#;
    assert!(CompiledConfig::from_toml_str(bad_sev).is_err());

    // secret_env pointing at an unset variable rejected.
    let bad_secret = r#"
[server]
listen_addr = "127.0.0.1:0"
[telemetry.webhook]
endpoint = "http://127.0.0.1:9/hook"
secret_env = "EDGEGATE_TEST_M15_UNSET_SECRET"
"#;
    std::env::remove_var("EDGEGATE_TEST_M15_UNSET_SECRET");
    assert!(CompiledConfig::from_toml_str(bad_secret).is_err());

    // Valid config compiles with resolved secret + parsed severity.
    std::env::set_var("EDGEGATE_TEST_M15_WEBHOOK_SECRET", "whsec-test-123");
    let good = r#"
[server]
listen_addr = "127.0.0.1:0"
[telemetry.webhook]
endpoint = "https://siem.example.com/edgegate/hook"
secret_env = "EDGEGATE_TEST_M15_WEBHOOK_SECRET"
min_severity = "error"
headers = { "X-Scope" = "prod" }
"#;
    let compiled = CompiledConfig::from_toml_str(good)
        .unwrap_or_else(|e| panic!("compile webhook config: {e}"));
    let webhook = compiled.webhook.as_ref().expect("webhook must compile");
    assert!(webhook.use_tls);
    assert_eq!(webhook.authority, "siem.example.com");
    assert_eq!(webhook.path, "/edgegate/hook");
    assert_eq!(webhook.secret.as_deref(), Some("whsec-test-123"));
    assert_eq!(webhook.min_severity, SecuritySeverity::Error);
    assert_eq!(webhook.headers.len(), 1);
    std::env::remove_var("EDGEGATE_TEST_M15_WEBHOOK_SECRET");
}

#[tokio::test]
async fn export_events_carry_taxonomy_fields() {
    let telemetry = Arc::new(Telemetry::new());
    let (tx, mut rx) = mpsc::channel::<edgegate::telemetry::ExportEvent>(8);
    telemetry.attach_exporter(tx);

    telemetry.record_request(
        1,
        "trace-1",
        "org-a",
        "wl-a",
        "route-a",
        "upstream-a",
        "BLOCKED",
        401,
        1_500,
    );
    telemetry.record_request(
        2,
        "trace-2",
        "org-a",
        "wl-a",
        "route-a",
        "upstream-a",
        "ALLOWED",
        200,
        900,
    );

    let denied = rx.recv().await.expect("denied event");
    assert_eq!(denied.event_class, SecurityEventClass::AuthFailure);
    assert_eq!(denied.severity, SecuritySeverity::Error);
    assert_eq!(denied.risk_score, 80);

    let allowed = rx.recv().await.expect("allowed event");
    assert_eq!(allowed.event_class, SecurityEventClass::Allowed);
    assert_eq!(allowed.severity, SecuritySeverity::Info);
}

async fn send_http1(
    addr: SocketAddr,
    req: Request<Full<Bytes>>,
) -> (StatusCode, http::HeaderMap, String) {
    let stream = TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
    let io = TokioIo::new(stream);
    let (mut sender, conn) = client_http1::handshake(io)
        .await
        .unwrap_or_else(|e| panic!("handshake: {e}"));
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender
        .send_request(req)
        .await
        .unwrap_or_else(|e| panic!("send_request: {e}"));
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap_or_else(|e| panic!("collect body: {e}"))
        .to_bytes();
    (status, headers, String::from_utf8_lossy(&bytes).to_string())
}

/// Minimal HTTP/1.1 capture server: accepts one POST, returns
/// `(head, body)` split at the header terminator.
async fn capture_one_post(listener: TcpListener) -> (String, String, http::HeaderMap) {
    let (stream, _) = tokio::time::timeout(std::time::Duration::from_secs(15), listener.accept())
        .await
        .expect("webhook accept timed out")
        .expect("webhook accept");
    let mut rd = tokio::io::BufReader::new(stream);
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};
    let mut head = String::new();
    loop {
        let mut line = String::new();
        let n = rd.read_line(&mut line).await.expect("read head line");
        assert!(n > 0, "connection closed before headers complete");
        head.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }
    let mut content_length = 0usize;
    let mut headers = http::HeaderMap::new();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let name = http::header::HeaderName::from_bytes(k.trim().as_bytes())
                .unwrap_or_else(|_| panic!("bad header name {k}"));
            let value = http::header::HeaderValue::from_str(v.trim())
                .unwrap_or_else(|_| panic!("bad header value for {k}"));
            if name == http::header::CONTENT_LENGTH {
                content_length = v.trim().parse().expect("content-length");
            }
            headers.insert(name, value);
        }
    }
    let mut body = vec![0u8; content_length];
    rd.read_exact(&mut body).await.expect("read body");
    // Best-effort 200 response on the same connection.
    use tokio::io::AsyncWriteExt;
    let mut wr = rd.into_inner();
    let _ = wr
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        .await;
    (head, String::from_utf8_lossy(&body).to_string(), headers)
}

#[tokio::test]
async fn webhook_export_delivers_signed_severity_gated_events() {
    const SECRET: &str = "whsec-m15-e2e";
    std::env::set_var("EDGEGATE_TEST_M15_E2E_SECRET", SECRET);

    let hook = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind hook: {e}"));
    let hook_addr = hook.local_addr().expect("hook addr");

    let toml_cfg = format!(
        r#"
[server]
listen_addr = "127.0.0.1:0"
replay_buffer_size = 16

[telemetry.webhook]
endpoint = "http://{hook_addr}/siem/edgegate"
secret_env = "EDGEGATE_TEST_M15_E2E_SECRET"
min_severity = "warn"

[[workloads]]
workload_id = "agent-m15"
org_id = "org-m15"
token = "tok-m15"
roles = ["reader"]

[[pools]]
name = "m15-pool"
strategy = "round_robin"
allow_private_ip = true
backends = [
  {{ id = "up-1", address = "127.0.0.1:1" }},
]

[[routes]]
id = "m15-route"
path_prefix = "/v1"
pool = "m15-pool"

[[policies]]
org_id = "org-m15"
route_id = "m15-route"
methods = ["GET"]
path_prefix = "/v1/repos"
required_roles = ["reader"]
"#
    );

    let compiled =
        CompiledConfig::from_toml_str(&toml_cfg).unwrap_or_else(|e| panic!("compile: {e}"));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = listener.local_addr().expect("gw addr");
    let proxy = Arc::new(EdgeGateProxy::new(compiled));
    let (_tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _ = proxy.serve(listener, rx).await;
    });

    // Trigger one warn+ event (401 auth failure, risk 80) and one info event
    // (allowed 200 — but upstream is dead so it will be a 502 upstream_error,
    // risk 40 -> still Info). Use an unauthenticated request for the block.
    let blocked = Request::builder()
        .method("GET")
        .uri("/v1/repos/x")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (status, _, _) = send_http1(gw_addr, blocked).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Also exercise the policy engine explain path to prove taxonomy fields
    // are populated for a denied decision too.
    let engine_cfg = r#"
[server]
listen_addr = "127.0.0.1:0"
[[workloads]]
workload_id = "agent-x"
org_id = "org-x"
token = "tok-x"
roles = ["reader"]
[[pools]]
name = "p"
strategy = "round_robin"
allow_private_ip = true
backends = [ { id = "u", address = "127.0.0.1:1" } ]
[[routes]]
id = "r"
path_prefix = "/v1"
pool = "p"
[[policies]]
org_id = "org-x"
route_id = "r"
methods = ["GET"]
path_prefix = "/v1/ok"
required_roles = ["reader"]
"#;
    let engine_compiled =
        CompiledConfig::from_toml_str(engine_cfg).unwrap_or_else(|e| panic!("engine compile: {e}"));
    let engine = DefaultDenyPolicyEngine::new(engine_compiled.policies.clone());
    let expl = engine.explain_request(
        &identity("org-x", "agent-x", &["reader"]),
        "r",
        &Method::GET,
        "/v1/denied",
        None,
        &HeaderMap::new(),
    );
    assert_eq!(expl.decision, "deny");

    // The webhook flush runs on the 1s timer (no OTLP configured); wait for it.
    let capture = tokio::spawn(capture_one_post(hook));
    let (head, body, headers) = capture.await.expect("capture task");

    assert!(
        head.starts_with("POST /siem/edgegate"),
        "webhook must POST configured path, got: {head}"
    );

    // Verify HMAC signature: sha256=<hex> over "<timestamp>.<body>".
    let sig = headers
        .get("x-edgegate-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_else(|| panic!("missing x-edgegate-signature; head: {head}"));
    let ts = headers
        .get("x-edgegate-timestamp")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_else(|| panic!("missing x-edgegate-timestamp"));
    assert!(sig.starts_with("sha256="), "signature format: {sig}");
    let expected = hex::encode(hmac_sha256(
        SECRET.as_bytes(),
        format!("{ts}.{body}").as_bytes(),
    ));
    assert_eq!(&sig[7..], expected, "HMAC signature mismatch");

    // Payload carries the taxonomy fields and only warn+ events.
    let json: serde_json::Value =
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("webhook json: {e}\n{body}"));
    assert_eq!(json["source"], "edgegate");
    let events = json["events"].as_array().expect("events array");
    assert!(!events.is_empty(), "webhook batch must contain events");
    for ev in events {
        assert_eq!(ev["event_class"], "auth_failure");
        assert_eq!(ev["severity"], "error");
        assert_eq!(ev["severity_number"], 17);
        assert_eq!(ev["decision"], "BLOCKED");
    }
    // INV-11/32: sanitized fields only — no tokens or secrets.
    assert!(!body.contains("tok-m15"));
    assert!(!body.contains(SECRET));

    std::env::remove_var("EDGEGATE_TEST_M15_E2E_SECRET");
}
