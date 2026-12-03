//! Milestone 19 — Expressive policy predicates (`INV-35`): `action = "deny"`
//! rules with deny-precedence (carve-outs) and `forbidden_headers`.

use std::collections::HashSet;
use std::sync::Arc;

use edgegate::auth::WorkloadIdentity;
use edgegate::config::{CompiledConfig, PolicyAction};
use edgegate::policy::{DefaultDenyPolicyEngine, PolicyDecision, PolicyEngine};
use http::{HeaderMap, HeaderName, HeaderValue, Method};

fn identity(org: &str, workload: &str, roles: &[&str]) -> WorkloadIdentity {
    WorkloadIdentity {
        workload_id: workload.to_string(),
        org_id: org.to_string(),
        roles: roles.iter().map(|r| r.to_string()).collect::<HashSet<_>>(),
        max_concurrent_requests: None,
    }
}

const BASE_TOML: &str = r#"
[server]
listen_addr = "127.0.0.1:0"

[[workloads]]
workload_id = "agent-m19"
org_id = "org-m19"
token = "tok-m19"
roles = ["reader"]

[[pools]]
name = "m19-pool"
strategy = "round_robin"
allow_private_ip = true
backends = [ { id = "up-1", address = "127.0.0.1:1" } ]

[[routes]]
id = "m19-route"
path_prefix = "/v1"
pool = "m19-pool"
"#;

fn compile(extra_policies: &str) -> Arc<CompiledConfig> {
    let toml = format!("{BASE_TOML}\n{extra_policies}");
    CompiledConfig::from_toml_str(&toml).unwrap_or_else(|e| panic!("compile: {e}"))
}

#[test]
fn deny_rule_carves_out_of_broad_allow_regardless_of_order() {
    // Allow rule listed FIRST, deny rule SECOND — deny must still win
    // (previously impossible: first-match-wins meant the allow shadowed it).
    let compiled = compile(
        r#"
[[policies]]
org_id = "org-m19"
route_id = "m19-route"
methods = ["GET"]
path_prefix = "/v1"
required_roles = ["reader"]

[[policies]]
org_id = "org-m19"
route_id = "m19-route"
methods = ["GET"]
path_prefix = "/v1/admin"
action = "deny"
"#,
    );
    assert_eq!(compiled.policies[0].action, PolicyAction::Allow);
    assert_eq!(compiled.policies[1].action, PolicyAction::Deny);

    let engine = DefaultDenyPolicyEngine::new(compiled.policies.clone());
    let id = identity("org-m19", "agent-m19", &["reader"]);

    // Broad allow still works outside the carve-out.
    assert!(matches!(
        engine.evaluate(&id, "m19-route", &Method::GET, "/v1/repos"),
        PolicyDecision::Allow { .. }
    ));
    // Carve-out denies even though the broad allow also matches.
    match engine.evaluate(&id, "m19-route", &Method::GET, "/v1/admin/users") {
        PolicyDecision::Deny { reason } => {
            assert!(reason.contains("explicit-deny"), "reason: {reason}");
            assert!(reason.contains("policy rule 1"), "reason: {reason}");
        }
        other => panic!("expected explicit deny, got {other:?}"),
    }
    // Non-matching method on the carve-out path falls through to default-deny
    // (the allow rule only covers GET).
    assert!(matches!(
        engine.evaluate(&id, "m19-route", &Method::POST, "/v1/admin/users"),
        PolicyDecision::Deny { .. }
    ));
}

#[test]
fn forbidden_headers_predicate_blocks_flagged_requests() {
    let compiled = compile(
        r#"
[[policies]]
org_id = "org-m19"
route_id = "m19-route"
methods = ["GET"]
path_prefix = "/v1"
required_roles = ["reader"]
forbidden_headers = ["X-Internal-Debug", "x-trace-token"]
"#,
    );
    let engine = DefaultDenyPolicyEngine::new(compiled.policies.clone());
    let id = identity("org-m19", "agent-m19", &["reader"]);

    // Clean request allowed.
    assert!(matches!(
        engine.evaluate_with_headers(
            &id,
            "m19-route",
            &Method::GET,
            "/v1/repos",
            &HeaderMap::new()
        ),
        PolicyDecision::Allow { .. }
    ));

    // Forbidden header (case-insensitive name) blocks the rule -> default-deny.
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("x-internal-debug"),
        HeaderValue::from_static("1"),
    );
    match engine.evaluate_with_headers(&id, "m19-route", &Method::GET, "/v1/repos", &headers) {
        PolicyDecision::Deny { reason } => assert!(reason.contains("default-deny")),
        other => panic!("expected deny, got {other:?}"),
    }
}

#[test]
fn compile_rejects_invalid_action_and_deny_side_effects() {
    // Invalid action string.
    let bad_action = format!(
        "{BASE_TOML}\n[[policies]]\norg_id = \"org-m19\"\nroute_id = \"m19-route\"\nmethods = [\"GET\"]\npath_prefix = \"/v1\"\naction = \"permit\"\n"
    );
    let err = CompiledConfig::from_toml_str(&bad_action).expect_err("invalid action must fail");
    assert!(err.to_string().contains("invalid action"), "err: {err}");

    // Deny rule with an allow-side-effect field.
    let deny_rl = format!(
        "{BASE_TOML}\n[[policies]]\norg_id = \"org-m19\"\nroute_id = \"m19-route\"\nmethods = [\"GET\"]\npath_prefix = \"/v1\"\naction = \"deny\"\nrate_limit_rps = 10\n"
    );
    let err = CompiledConfig::from_toml_str(&deny_rl).expect_err("deny+rate_limit must fail");
    assert!(err.to_string().contains("deny rule"), "err: {err}");

    // Empty forbidden_headers entry.
    let bad_hdr = format!(
        "{BASE_TOML}\n[[policies]]\norg_id = \"org-m19\"\nroute_id = \"m19-route\"\nmethods = [\"GET\"]\npath_prefix = \"/v1\"\nforbidden_headers = [\"  \"]\n"
    );
    assert!(CompiledConfig::from_toml_str(&bad_hdr).is_err());

    // Invalid header name.
    let bad_hdr2 = format!(
        "{BASE_TOML}\n[[policies]]\norg_id = \"org-m19\"\nroute_id = \"m19-route\"\nmethods = [\"GET\"]\npath_prefix = \"/v1\"\nforbidden_headers = [\"bad header!\"]\n"
    );
    assert!(CompiledConfig::from_toml_str(&bad_hdr2).is_err());
}

#[test]
fn explain_reports_explicit_deny_with_trace() {
    let compiled = compile(
        r#"
[[policies]]
org_id = "org-m19"
route_id = "m19-route"
methods = ["GET"]
path_prefix = "/v1"
required_roles = ["reader"]

[[policies]]
org_id = "org-m19"
route_id = "m19-route"
methods = ["GET"]
path_prefix = "/v1/admin"
action = "deny"
"#,
    );
    let engine = DefaultDenyPolicyEngine::new(compiled.policies.clone());
    let id = identity("org-m19", "agent-m19", &["reader"]);

    let expl = engine.explain_request(
        &id,
        "m19-route",
        &Method::GET,
        "/v1/admin/users",
        None,
        &HeaderMap::new(),
    );
    assert_eq!(expl.decision, "deny");
    assert!(
        expl.reason.contains("explicit-deny"),
        "reason: {}",
        expl.reason
    );
    // Deny rule (index 1) fully matched; allow rules are irrelevant and
    // untraced once a deny matches.
    assert_eq!(expl.trace.len(), 1, "trace: {:?}", expl.trace);
    let deny_trace = expl
        .trace
        .iter()
        .find(|t| t.rule_index == 1)
        .expect("deny rule trace");
    assert!(deny_trace.first_failure.is_none());
    assert!(deny_trace.matched.contains(&"path_prefix"));
    // Explain remains side-effect free: no rate-limit fields on deny traces.
    assert!(deny_trace.rate_limit_available.is_none());
}
