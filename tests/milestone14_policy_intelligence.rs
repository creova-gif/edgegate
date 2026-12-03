//! Milestone 14 — Policy intelligence & organizational security history
//! (`INV-31`): canonical policy-rule fingerprints, reload-time policy diffs,
//! bounded policy-change history, and the verifiable
//! `GET /_edgegate/admin/audit/export` security-history bundle.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use edgegate::config::{diff_policy_rules, CompiledConfig};
use edgegate::proxy::EdgeGateProxy;
use edgegate::telemetry::{verify_security_history_json, Telemetry};
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1 as client_http1;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};

const ADMIN_TOKEN: &str = "m14-admin-token";

fn base_config(policies_toml: &str) -> String {
    format!(
        r#"
[server]
listen_addr = "127.0.0.1:0"
admin_token = "{ADMIN_TOKEN}"

[[workloads]]
workload_id = "agent-m14"
org_id = "org-m14"
token = "tok-m14"
roles = ["reader"]

[[pools]]
name = "m14-pool"
strategy = "round_robin"
allow_private_ip = true
backends = [
  {{ id = "up-1", address = "127.0.0.1:1" }},
]

[[routes]]
id = "m14-route"
path_prefix = "/v1"
pool = "m14-pool"
{policies_toml}
"#
    )
}

const POLICY_A: &str = r#"
[[policies]]
org_id = "org-m14"
route_id = "m14-route"
methods = ["GET"]
path_prefix = "/v1/repos"
required_roles = ["reader"]
"#;

const POLICY_B: &str = r#"
[[policies]]
org_id = "org-m14"
route_id = "m14-route"
methods = ["POST"]
path_prefix = "/v1/admin"
"#;

#[test]
fn policy_fingerprint_is_deterministic_and_sensitive() {
    let cfg_a = CompiledConfig::from_toml_str(&base_config(POLICY_A)).expect("compile A");
    let cfg_b = CompiledConfig::from_toml_str(&base_config(POLICY_A)).expect("compile B");
    assert_eq!(
        cfg_a.policies[0].fingerprint(),
        cfg_b.policies[0].fingerprint(),
        "identical rules must fingerprint identically"
    );

    // Field-order insensitivity: same predicates listed in different TOML order
    // produce the same fingerprint.
    let reordered = r#"
[[policies]]
path_prefix = "/v1/repos"
methods = ["GET"]
route_id = "m14-route"
required_roles = ["reader"]
org_id = "org-m14"
"#;
    let cfg_c = CompiledConfig::from_toml_str(&base_config(reordered)).expect("compile C");
    assert_eq!(
        cfg_a.policies[0].fingerprint(),
        cfg_c.policies[0].fingerprint(),
        "field order must not affect the fingerprint"
    );

    // Any predicate change must change the fingerprint.
    let changed = POLICY_A.replace("/v1/repos", "/v1/orgs");
    let cfg_d = CompiledConfig::from_toml_str(&base_config(&changed)).expect("compile D");
    assert_ne!(
        cfg_a.policies[0].fingerprint(),
        cfg_d.policies[0].fingerprint(),
        "a changed predicate must change the fingerprint"
    );
}

#[test]
fn policy_diff_reports_added_removed_and_modified_rules() {
    let cfg_ab = CompiledConfig::from_toml_str(&base_config(&format!("{POLICY_A}{POLICY_B}")))
        .expect("compile AB");
    let cfg_a = CompiledConfig::from_toml_str(&base_config(POLICY_A)).expect("compile A");
    let (added, removed) = diff_policy_rules(&cfg_ab.policies, &cfg_a.policies);
    assert_eq!(removed.len(), 1, "policy B must be reported removed");
    assert!(added.is_empty());
    assert!(removed[0].contains("/v1/admin"));

    // A modified rule = one removal + one addition.
    let modified = POLICY_A.replace("reader", "admin");
    let cfg_mod = CompiledConfig::from_toml_str(&base_config(&modified)).expect("compile mod");
    let (added, removed) = diff_policy_rules(&cfg_a.policies, &cfg_mod.policies);
    assert_eq!(added.len(), 1);
    assert_eq!(removed.len(), 1);

    // Identical sets diff to nothing.
    let (added, removed) = diff_policy_rules(&cfg_a.policies, &cfg_a.policies);
    assert!(added.is_empty() && removed.is_empty());
}

#[test]
fn security_history_bundle_verifies_and_detects_tampering() {
    let telemetry = Telemetry::new();
    telemetry.record_request(
        1, "trace-1", "org-a", "wl-a", "route-a", "up-1", "BLOCKED", 403, 1_500,
    );
    telemetry.record_policy_change(7, 2, 1);

    let bundle = telemetry.security_history_json();
    let (entries, changes) =
        verify_security_history_json(&bundle).expect("fresh bundle must verify");
    assert_eq!(entries, 1);
    assert_eq!(changes, 1);

    // Tampering with an audit field must break the manifest.
    let tampered = bundle.replace("\"decision\":\"BLOCKED\"", "\"decision\":\"ALLOWED\"");
    assert!(
        verify_security_history_json(&tampered).is_err(),
        "tampered bundle must fail verification"
    );

    // Wrong format tag must be rejected.
    let wrong_fmt = bundle.replace("edgegate-security-history/1", "other/9");
    assert!(verify_security_history_json(&wrong_fmt).is_err());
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
async fn reload_records_policy_change_and_export_serves_verifiable_history() {
    let toml_v1 = base_config(POLICY_A);
    let compiled = CompiledConfig::from_toml_str(&toml_v1).expect("compile v1");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let gw_addr = listener.local_addr().expect("gw addr");
    let proxy = Arc::new(EdgeGateProxy::new(compiled));
    let serve_proxy = Arc::clone(&proxy);
    let (_tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _ = serve_proxy.serve(listener, rx).await;
    });

    // Reload adding POLICY_B -> exactly one policy-change record.
    let toml_v2 = base_config(&format!("{POLICY_A}{POLICY_B}"));
    proxy.reload_from_toml_str(&toml_v2).expect("reload v2");
    let history = proxy.telemetry().policy_history();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].added, 1);
    assert_eq!(history[0].removed, 0);
    assert!(history[0].config_generation >= 2);

    // Reload with no policy delta -> no new history record.
    proxy
        .reload_from_toml_str(&toml_v2)
        .expect("reload v2 again");
    assert_eq!(proxy.telemetry().policy_history().len(), 1);

    // Generate one blocked request so the audit ledger is non-empty.
    let blocked = Request::builder()
        .method("GET")
        .uri("/v1/repos/x")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (status, _, _) = send_http1(gw_addr, blocked).await;
    assert!(status.is_client_error());

    // Export requires the admin token.
    let unauth = Request::builder()
        .method("GET")
        .uri("/_edgegate/admin/audit/export")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (status, _, _) = send_http1(gw_addr, unauth).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let auth = Request::builder()
        .method("GET")
        .uri("/_edgegate/admin/audit/export")
        .header("x-edgegate-admin-token", ADMIN_TOKEN)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (status, headers, body) = send_http1(gw_addr, auth).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert!(headers
        .get("content-disposition")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("edgegate-security-history.json"));

    let (entries, changes) =
        verify_security_history_json(&body).expect("exported bundle must verify");
    assert_eq!(entries, 1, "bundle must contain the blocked request");
    assert_eq!(changes, 1, "bundle must contain the policy-change record");

    let bundle: serde_json::Value = serde_json::from_str(&body).expect("bundle json");
    assert_eq!(bundle["format"], "edgegate-security-history/1");
    assert_eq!(bundle["audit"]["valid"], true);
    assert_eq!(bundle["policy_changes"][0]["added"], 1);
}
