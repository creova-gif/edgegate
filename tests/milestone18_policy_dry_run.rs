//! Milestone 18 — Policy dry-run / diff preview (`INV-34`): compile a
//! candidate TOML config via the admin API and inspect the semantic policy
//! diff against the live config — without applying anything.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use edgegate::auth::WorkloadIdentity;
use edgegate::config::CompiledConfig;
use edgegate::policy::{DefaultDenyPolicyEngine, PolicyDecision, PolicyEngine};
use edgegate::proxy::EdgeGateProxy;
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1 as client_http1;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};

const ADMIN_TOKEN: &str = "m18-admin-token";

fn identity(org: &str, workload: &str, roles: &[&str]) -> WorkloadIdentity {
    WorkloadIdentity {
        workload_id: workload.to_string(),
        org_id: org.to_string(),
        roles: roles.iter().map(|r| r.to_string()).collect::<HashSet<_>>(),
        max_concurrent_requests: None,
    }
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

fn dry_run_req(body: serde_json::Value, auth: bool) -> Request<Full<Bytes>> {
    let mut b = Request::builder()
        .method("POST")
        .uri("/_edgegate/admin/policy/dry_run")
        .header("content-type", "application/json");
    if auth {
        b = b.header("x-edgegate-admin-token", ADMIN_TOKEN);
    }
    b.body(Full::new(Bytes::from(body.to_string())))
        .unwrap_or_else(|e| panic!("build request: {e}"))
}

const LIVE_TOML: &str = r#"
[server]
listen_addr = "127.0.0.1:0"
admin_token = "m18-admin-token"

[[workloads]]
workload_id = "agent-m18"
org_id = "org-m18"
token = "tok-m18"
roles = ["reader"]

[[pools]]
name = "m18-pool"
strategy = "round_robin"
allow_private_ip = true
backends = [ { id = "up-1", address = "127.0.0.1:1" } ]

[[routes]]
id = "m18-route"
path_prefix = "/v1"
pool = "m18-pool"

[[policies]]
org_id = "org-m18"
route_id = "m18-route"
methods = ["GET"]
path_prefix = "/v1/repos"
required_roles = ["reader"]
rate_limit_rps = 100
"#;

#[tokio::test]
async fn policy_dry_run_requires_admin_token() {
    let compiled =
        CompiledConfig::from_toml_str(LIVE_TOML).unwrap_or_else(|e| panic!("compile: {e}"));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener.local_addr().expect("addr");
    let proxy = Arc::new(EdgeGateProxy::new(compiled));
    let (_tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _ = proxy.serve(listener, rx).await;
    });

    let body = serde_json::json!({"config": LIVE_TOML});
    let (status, _, _) = send_http1(addr, dry_run_req(body, false)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn policy_dry_run_reports_invalid_and_valid_candidates() {
    let compiled =
        CompiledConfig::from_toml_str(LIVE_TOML).unwrap_or_else(|e| panic!("compile: {e}"));
    let live_rules = compiled.policies.len();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener.local_addr().expect("addr");
    let proxy = Arc::new(EdgeGateProxy::new(compiled));
    let (_tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _ = proxy.serve(listener, rx).await;
    });

    // Malformed JSON envelope -> 400.
    let bad_json = Request::builder()
        .method("POST")
        .uri("/_edgegate/admin/policy/dry_run")
        .header("x-edgegate-admin-token", ADMIN_TOKEN)
        .body(Full::new(Bytes::from_static(b"{not json")))
        .unwrap();
    let (status, _, _) = send_http1(addr, bad_json).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Well-formed request, invalid TOML -> 200 valid:false + error.
    let (status, _, body) = send_http1(
        addr,
        dry_run_req(serde_json::json!({"config": "this is [ not toml"}), true),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let json: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(json["valid"], false);
    assert!(json["error"].as_str().is_some_and(|e| !e.is_empty()));

    // Well-formed but semantically invalid config (policy references unknown
    // route) -> valid:false.
    let bad_cfg2 = LIVE_TOML.replace("route_id = \"m18-route\"", "route_id = \"ghost\"");
    let (status, _, body) = send_http1(
        addr,
        dry_run_req(serde_json::json!({"config": bad_cfg2}), true),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let json: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(json["valid"], false);
    assert!(json["error"]
        .as_str()
        .unwrap_or("")
        .contains("unknown route_id"));

    // Valid candidate with a changed rule -> valid:true + semantic diff.
    // Candidate tightens path_prefix and adds a second rule.
    let candidate = LIVE_TOML.replace("/v1/repos", "/v1/repos/")
        .replace(
            "rate_limit_rps = 100",
            "rate_limit_rps = 50\n\n[[policies]]\norg_id = \"org-m18\"\nroute_id = \"m18-route\"\nmethods = [\"POST\"]\npath_prefix = \"/v1/admin\"\nrequired_roles = [\"admin\"]",
        );
    let (status, _, body) = send_http1(
        addr,
        dry_run_req(serde_json::json!({"config": candidate}), true),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let json: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(json["valid"], true, "body: {body}");
    assert_eq!(json["rules_total"], 2);
    assert_eq!(json["rules_unchanged"], 0);
    // Old rule removed, two new rules added (modified = remove+add).
    assert_eq!(json["removed"].as_array().map(Vec::len), Some(1));
    assert_eq!(json["added"].as_array().map(Vec::len), Some(2));
    assert_eq!(json["diff_truncated"], false);
    let added_text = json["added"]
        .as_array()
        .expect("added array")
        .iter()
        .filter_map(|v| v.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(added_text.contains("rl_rps=Some(50)"), "{added_text}");
    assert!(added_text.contains("rl_burst"), "{added_text}");

    // Identical config -> empty diff.
    let (status, _, body) = send_http1(
        addr,
        dry_run_req(serde_json::json!({"config": LIVE_TOML}), true),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let json: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(json["valid"], true);
    assert_eq!(json["rules_total"], live_rules);
    assert_eq!(json["rules_unchanged"], live_rules);
    assert_eq!(json["added"].as_array().map(Vec::len), Some(0));
    assert_eq!(json["removed"].as_array().map(Vec::len), Some(0));

    // The live config is untouched: the original policy still allows the
    // original path and denies the new admin path.
    let snap_cfg = CompiledConfig::from_toml_str(LIVE_TOML).expect("recompile live");
    let engine = DefaultDenyPolicyEngine::new(snap_cfg.policies.clone());
    let reader = identity("org-m18", "agent-m18", &["reader"]);
    assert!(matches!(
        engine.evaluate_request(
            &reader,
            "m18-route",
            &Method::GET,
            "/v1/repos/x",
            None,
            &HeaderMap::new(),
        ),
        PolicyDecision::Allow { .. }
    ));
    assert!(matches!(
        engine.evaluate_request(
            &reader,
            "m18-route",
            &Method::POST,
            "/v1/admin/x",
            None,
            &HeaderMap::new(),
        ),
        PolicyDecision::Deny { .. }
    ));
}
