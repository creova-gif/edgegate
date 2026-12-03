//! Milestone 13 — Security Intelligence: policy explainability (`INV-28`),
//! OTLP security telemetry export (`INV-29`), and deterministic risk scoring
//! (`INV-30`).

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use edgegate::auth::WorkloadIdentity;
use edgegate::config::CompiledConfig;
use edgegate::policy::{DefaultDenyPolicyEngine, PolicyDecision, PolicyEngine};
use edgegate::proxy::EdgeGateProxy;
use edgegate::telemetry::{score_decision_risk, Telemetry};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1 as client_http1;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const ADMIN_TOKEN: &str = "m13-admin-token";

fn identity(org: &str, workload: &str, roles: &[&str]) -> WorkloadIdentity {
    WorkloadIdentity {
        workload_id: workload.to_string(),
        org_id: org.to_string(),
        roles: roles.iter().map(|r| r.to_string()).collect::<HashSet<_>>(),
        max_concurrent_requests: None,
    }
}

#[test]
fn risk_scoring_is_deterministic_and_explainable() {
    // ALLOWED success path is near-zero risk.
    assert_eq!(score_decision_risk("ALLOWED", 200), (5, "allowed"));
    // Allowed request that surfaced an upstream 5xx is elevated but not a block.
    assert_eq!(score_decision_risk("ALLOWED", 502), (40, "upstream_error"));
    // Distinct, explainable reasons per block class.
    assert_eq!(
        score_decision_risk("BLOCKED", 401),
        (80, "authentication_failure")
    );
    assert_eq!(score_decision_risk("BLOCKED", 403), (75, "policy_denied"));
    assert_eq!(score_decision_risk("BLOCKED", 413), (65, "payload_limit"));
    assert_eq!(score_decision_risk("BLOCKED", 400), (70, "blocked"));
    assert_eq!(
        score_decision_risk("RATE_LIMITED", 429),
        (50, "rate_limited")
    );
    assert_eq!(
        score_decision_risk("GATEWAY_ERROR", 500),
        (60, "gateway_error")
    );
}

#[test]
fn policy_explain_traces_predicates_and_never_consumes_rate_limit() {
    let toml_cfg = r#"
[server]
listen_addr = "127.0.0.1:0"

[[workloads]]
workload_id = "agent-m13"
org_id = "org-m13"
token = "tok-m13"
roles = ["reader"]

[[pools]]
name = "m13-pool"
strategy = "round_robin"
allow_private_ip = true
backends = [
  { id = "up-1", address = "127.0.0.1:1" },
]

[[routes]]
id = "m13-route"
path_prefix = "/v1"
pool = "m13-pool"

[[policies]]
org_id = "org-m13"
route_id = "m13-route"
methods = ["GET"]
path_prefix = "/v1/repos"
required_roles = ["reader"]
rate_limit_rps = 1
rate_limit_burst = 1

[[policies]]
org_id = "org-m13"
route_id = "m13-route"
methods = ["POST"]
path_prefix = "/v1/admin"
"#;

    let compiled = CompiledConfig::from_toml_str(toml_cfg)
        .unwrap_or_else(|e| panic!("compile policies-only config: {e}"));
    let engine = DefaultDenyPolicyEngine::new(compiled.policies.clone());
    let id = identity("org-m13", "agent-1", &["reader"]);
    let method = Method::GET;
    let headers = HeaderMap::new();

    // First explain: allow, and the matching rule reports a token available.
    let expl = engine.explain_request(&id, "m13-route", &method, "/v1/repos/x", None, &headers);
    assert_eq!(expl.decision, "allow");
    assert_eq!(expl.rules_evaluated, 2);
    assert_eq!(expl.trace.len(), 2);
    let first = &expl.trace[0];
    assert_eq!(first.rule_index, 0);
    assert!(first.matched.contains(&"org_id"));
    assert!(first.matched.contains(&"path_prefix"));
    assert_eq!(first.first_failure, None);
    assert_eq!(first.rate_limit_available, Some(true));
    // The non-matching POST rule reports its first failing predicate.
    let second = &expl.trace[1];
    assert_eq!(second.first_failure.as_deref(), Some("method"));
    assert_eq!(second.rate_limit_available, None);

    // A second explain must report the same availability — explain never
    // consumes tokens.
    let expl2 = engine.explain_request(&id, "m13-route", &method, "/v1/repos/x", None, &headers);
    assert_eq!(expl2.decision, "allow");
    assert_eq!(
        expl2.trace[0].rate_limit_available,
        Some(true),
        "explain must not drain the token bucket"
    );

    // Real evaluation consumes the single burst token.
    let decision =
        engine.evaluate_request(&id, "m13-route", &method, "/v1/repos/x", None, &headers);
    assert!(matches!(decision, PolicyDecision::Allow { .. }));
    let decision2 =
        engine.evaluate_request(&id, "m13-route", &method, "/v1/repos/x", None, &headers);
    assert!(matches!(decision2, PolicyDecision::RateLimited { .. }));

    // Explain now honestly reports the bucket as empty — still without consuming.
    let expl3 = engine.explain_request(&id, "m13-route", &method, "/v1/repos/x", None, &headers);
    assert_eq!(expl3.decision, "rate_limited");
    assert_eq!(expl3.trace[0].rate_limit_available, Some(false));

    // Default-deny path: no matching rule -> deny with per-rule trace.
    let denied = engine.explain_request(
        &identity("org-other", "agent-1", &["reader"]),
        "m13-route",
        &method,
        "/v1/repos/x",
        None,
        &headers,
    );
    assert_eq!(denied.decision, "deny");
    assert!(denied.reason.contains("default-deny"));
    assert_eq!(denied.trace[0].first_failure.as_deref(), Some("org_id"));
}

#[tokio::test]
async fn telemetry_export_queue_is_bounded_and_counts_drops() {
    let telemetry = Arc::new(Telemetry::new());
    let (tx, mut rx) = mpsc::channel::<edgegate::telemetry::ExportEvent>(1);
    telemetry.attach_exporter(tx);

    telemetry.record_request(
        1,
        "trace-1",
        "org-a",
        "wl-a",
        "route-a",
        "upstream-a",
        "BLOCKED",
        403,
        1_500,
    );
    // Queue capacity is 1 and nothing drains it: second event must be dropped.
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

    let snap = telemetry.snapshot();
    assert_eq!(snap.telemetry_export_dropped_total, 1);

    // The surviving event carries sanitized fields + risk scoring.
    let event = rx.try_recv().expect("one event queued");
    assert_eq!(event.request_id, 1);
    assert_eq!(event.decision, "BLOCKED");
    assert_eq!(event.risk_score, 75);
    assert_eq!(event.risk_reason, "policy_denied");
    assert!(!event.entry_hash.is_empty());
    assert!(rx.try_recv().is_err(), "dropped event must not be queued");

    // Audit ledger entries now carry the same risk fields and still chain-verify.
    let entries = telemetry.audit_entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].risk_score, 75);
    assert_eq!(entries[0].risk_reason, "policy_denied");
    assert_eq!(entries[1].risk_score, 5);
    assert!(telemetry.verify_audit_chain());

    // Export failure counter is separately observable.
    telemetry.record_export_failure();
    assert_eq!(telemetry.snapshot().telemetry_export_failures_total, 1);

    // Queue one more event, then detach: in-flight events still drain, but
    // nothing new may be enqueued afterwards.
    telemetry.record_request(
        3,
        "trace-3",
        "org-a",
        "wl-a",
        "route-a",
        "upstream-a",
        "ALLOWED",
        200,
        100,
    );
    telemetry.detach_exporter();
    telemetry.record_request(
        4,
        "trace-4",
        "org-a",
        "wl-a",
        "route-a",
        "upstream-a",
        "ALLOWED",
        200,
        100,
    );
    assert_eq!(rx.try_recv().expect("pre-detach event").request_id, 3);
    assert!(
        rx.try_recv().is_err(),
        "no events may be enqueued after detach"
    );
    assert_eq!(telemetry.snapshot().telemetry_export_dropped_total, 1);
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

#[tokio::test]
async fn admin_policy_explain_endpoint_returns_trace_and_risk() {
    let collector = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind collector: {e}"));
    let collector_addr = collector.local_addr().expect("collector addr");

    let toml_cfg = format!(
        r#"
[server]
listen_addr = "127.0.0.1:0"
replay_buffer_size = 16
admin_token = "{ADMIN_TOKEN}"

[telemetry.otlp]
endpoint = "http://{collector_addr}"
batch_size = 4
event_queue_capacity = 64
flush_interval_ms = 50

[[workloads]]
workload_id = "agent-m13"
org_id = "org-m13"
token = "tok-m13"
roles = ["reader"]

[[pools]]
name = "m13-pool"
strategy = "round_robin"
allow_private_ip = true
backends = [
  {{ id = "up-1", address = "127.0.0.1:1" }},
]

[[routes]]
id = "m13-route"
path_prefix = "/v1"
pool = "m13-pool"

[[policies]]
org_id = "org-m13"
route_id = "m13-route"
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

    // 1. Explain endpoint requires the admin token.
    let unauth = Request::builder()
        .method("POST")
        .uri("/_edgegate/admin/policy/explain")
        .body(Full::new(Bytes::from_static(
            br#"{"org_id":"org-m13","method":"GET","path":"/v1/repos/x"}"#,
        )))
        .unwrap();
    let (status, _, _) = send_http1(gw_addr, unauth).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 2. Authorized explain returns decision + trace + risk fields.
    let explain_body = serde_json::json!({
        "org_id": "org-m13",
        "workload_id": "agent-m13",
        "roles": ["reader"],
        "method": "GET",
        "path": "/v1/repos/x",
    });
    let auth = Request::builder()
        .method("POST")
        .uri("/_edgegate/admin/policy/explain")
        .header("x-edgegate-admin-token", ADMIN_TOKEN)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(explain_body.to_string())))
        .unwrap();
    let (status, _, body) = send_http1(gw_addr, auth).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let json: serde_json::Value =
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("explain json: {e}\n{body}"));
    assert_eq!(json["decision"], "allow");
    assert_eq!(json["rules_evaluated"], 1);
    assert_eq!(json["risk_score"], 5);
    assert_eq!(json["risk_reason"], "allowed");
    assert!(!json["trace"].as_array().unwrap().is_empty());

    // 3. Deny explanation for an unauthorized org.
    let deny_body = serde_json::json!({
        "org_id": "org-intruder",
        "workload_id": "agent-x",
        "method": "GET",
        "path": "/v1/repos/x",
    });
    let deny_req = Request::builder()
        .method("POST")
        .uri("/_edgegate/admin/policy/explain")
        .header("x-edgegate-admin-token", ADMIN_TOKEN)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(deny_body.to_string())))
        .unwrap();
    let (status, _, body) = send_http1(gw_addr, deny_req).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let json: serde_json::Value = serde_json::from_str(&body).expect("deny json");
    assert_eq!(json["decision"], "deny");
    assert_eq!(json["risk_score"], 75);
    assert_eq!(json["risk_reason"], "policy_denied");

    // 4. Generate security events (blocked request w/o token) and wait for the
    // OTLP collector to receive a batched `/v1/logs` POST.
    let blocked = Request::builder()
        .method("GET")
        .uri("/v1/repos/x")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (status, _, _) = send_http1(gw_addr, blocked).await;
    assert!(status.is_client_error() || status == StatusCode::UNAUTHORIZED);

    let (mut collector_stream, _) =
        tokio::time::timeout(std::time::Duration::from_secs(10), collector.accept())
            .await
            .expect("collector accept timed out")
            .expect("collector accept");

    // Minimal HTTP/1.1 server: read headers, read Content-Length body, reply 200.
    let (mut rd, mut wr) = collector_stream.split();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = vec![0u8; 65536];
    let mut received = Vec::new();
    let mut content_length = 0usize;
    let mut header_end = None;
    loop {
        let n = rd.read(&mut buf).await.expect("collector read");
        assert!(n > 0, "collector connection closed early");
        received.extend_from_slice(&buf[..n]);
        if header_end.is_none() {
            if let Some(pos) = received.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let head = String::from_utf8_lossy(&received[..pos]);
                for line in head.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().expect("content-length");
                        }
                    }
                }
            }
        }
        if let Some(end) = header_end {
            if received.len() >= end + content_length {
                break;
            }
        }
    }
    let raw = String::from_utf8_lossy(&received);
    let head = raw.split("\r\n\r\n").next().unwrap_or("");
    assert!(
        head.starts_with("POST /v1/logs"),
        "OTLP export must POST /v1/logs, got head: {head}"
    );
    let body_start = raw.find("\r\n\r\n").map(|i| i + 4).unwrap_or(0);
    let otlp_body = &raw[body_start..];
    let otlp: serde_json::Value =
        serde_json::from_str(otlp_body).unwrap_or_else(|e| panic!("otlp json: {e}\n{otlp_body}"));
    let logs = otlp
        .pointer("/resourceLogs/0/scopeLogs/0/logRecords")
        .and_then(|v| v.as_array())
        .expect("OTLP logs payload must contain logRecords");
    assert!(!logs.is_empty(), "export batch must contain events");
    let first = &logs[0];
    let attrs = first["attributes"].as_array().expect("log attributes");
    let attr_str = |key: &str| -> Option<&str> {
        attrs.iter().find_map(|a| {
            (a["key"] == key).then(|| {
                a["value"]["stringValue"]
                    .as_str()
                    .or_else(|| a["value"]["intValue"].as_str())
            })?
        })
    };
    assert_eq!(attr_str("edgegate.decision"), Some("BLOCKED"));
    // Unauthenticated request -> 401 -> authentication_failure risk bucket.
    assert_eq!(attr_str("edgegate.risk.score"), Some("80"));
    assert_eq!(
        attr_str("edgegate.risk.reason"),
        Some("authentication_failure")
    );
    // INV-11/29: no request headers, bodies, or secrets may appear in export.
    assert!(!otlp_body.contains(ADMIN_TOKEN));
    assert!(!otlp_body.contains("tok-m13"));

    let _ = wr
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        .await;
}
