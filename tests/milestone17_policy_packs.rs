//! Milestone 17 — Verified policy packs (`INV-33`): reusable, SHA-256-pinned
//! `[[policies]]` bundles merged at compile time with per-rule provenance.

use std::collections::HashSet;
use std::path::PathBuf;

use edgegate::auth::WorkloadIdentity;
use edgegate::config::CompiledConfig;
use edgegate::policy::{DefaultDenyPolicyEngine, PolicyDecision, PolicyEngine};
use http::{HeaderMap, Method};
use sha2::{Digest, Sha256};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn identity(org: &str, workload: &str, roles: &[&str]) -> WorkloadIdentity {
    WorkloadIdentity {
        workload_id: workload.to_string(),
        org_id: org.to_string(),
        roles: roles.iter().map(|r| r.to_string()).collect::<HashSet<_>>(),
        max_concurrent_requests: None,
    }
}

/// Creates a unique temp dir for pack fixtures.
fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("edgegate-m17-{}-{}", tag, std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

const BASE_TOML: &str = r#"
[server]
listen_addr = "127.0.0.1:0"

[[workloads]]
workload_id = "agent-m17"
org_id = "org-m17"
token = "tok-m17"
roles = ["reader"]

[[pools]]
name = "m17-pool"
strategy = "round_robin"
allow_private_ip = true
backends = [ { id = "up-1", address = "127.0.0.1:1" } ]

[[routes]]
id = "m17-route"
path_prefix = "/v1"
pool = "m17-pool"
"#;

const PACK_TOML: &str = r#"
# Baseline AI-gateway policy pack: deny admin surfaces, rate-limit reads.
[[policies]]
org_id = "org-m17"
route_id = "m17-route"
methods = ["GET"]
path_prefix = "/v1/repos"
required_roles = ["reader"]
rate_limit_rps = 100
rate_limit_burst = 100

[[policies]]
org_id = "org-m17"
route_id = "m17-route"
methods = ["POST"]
path_prefix = "/v1/admin"
required_roles = ["admin"]
"#;

fn config_with_pack(pack_path: &str, sha: &str) -> String {
    format!(
        "{BASE_TOML}\n[[policy_packs]]\nname = \"baseline\"\npath = \"{pack_path}\"\nsha256 = \"{sha}\"\n"
    )
}

#[test]
fn verified_pack_rules_compile_enforce_and_carry_provenance() {
    let dir = temp_dir("ok");
    let pack_path = dir.join("baseline.toml");
    std::fs::write(&pack_path, PACK_TOML).expect("write pack");
    let sha = sha256_hex(PACK_TOML.as_bytes());

    let toml = config_with_pack(pack_path.to_str().expect("utf8 path"), &sha);
    let compiled =
        CompiledConfig::from_toml_str(&toml).unwrap_or_else(|e| panic!("compile with pack: {e}"));

    // Manifest recorded for provenance.
    assert_eq!(compiled.policy_packs.len(), 1);
    assert_eq!(compiled.policy_packs[0].name, "baseline");
    assert_eq!(compiled.policy_packs[0].rule_count, 2);
    assert_eq!(compiled.policy_packs[0].sha256, sha);

    // Both pack rules compiled with source provenance; no inline policies.
    assert_eq!(compiled.policies.len(), 2);
    assert!(compiled
        .policies
        .iter()
        .all(|r| r.source_pack.as_deref() == Some("baseline")));

    // Pack rules actually enforce: reader may GET /v1/repos, may not POST
    // /v1/admin without the admin role.
    let engine = DefaultDenyPolicyEngine::new(compiled.policies.clone());
    let reader = identity("org-m17", "agent-m17", &["reader"]);
    let allow = engine.evaluate_request(
        &reader,
        "m17-route",
        &Method::GET,
        "/v1/repos/x",
        None,
        &HeaderMap::new(),
    );
    assert!(matches!(allow, PolicyDecision::Allow { .. }));

    let deny = engine.evaluate_request(
        &reader,
        "m17-route",
        &Method::POST,
        "/v1/admin/reload",
        None,
        &HeaderMap::new(),
    );
    assert!(matches!(deny, PolicyDecision::Deny { .. }));

    // Explain surfaces pack provenance per rule.
    let expl = engine.explain_request(
        &reader,
        "m17-route",
        &Method::GET,
        "/v1/repos/x",
        None,
        &HeaderMap::new(),
    );
    assert_eq!(expl.decision, "allow");
    assert!(expl
        .trace
        .iter()
        .all(|t| t.source_pack.as_deref() == Some("baseline")));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pack_sha256_mismatch_fails_closed() {
    let dir = temp_dir("badsha");
    let pack_path = dir.join("baseline.toml");
    std::fs::write(&pack_path, PACK_TOML).expect("write pack");

    let toml = config_with_pack(pack_path.to_str().expect("utf8 path"), &"0".repeat(64));
    let err = CompiledConfig::from_toml_str(&toml).expect_err("hash mismatch must fail");
    assert!(err.to_string().contains("sha256 mismatch"), "{err}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pack_missing_file_and_bad_fragment_fail_closed() {
    // Missing file.
    let dir = temp_dir("missing");
    let missing = dir.join("nope.toml");
    let toml = config_with_pack(missing.to_str().expect("utf8 path"), &"0".repeat(64));
    assert!(CompiledConfig::from_toml_str(&toml).is_err());

    // File exists + hash matches, but contains a [server] table — packs may
    // only carry [[policies]].
    let evil = dir.join("evil.toml");
    let evil_toml = "[server]\nlisten_addr = \"127.0.0.1:0\"\n";
    std::fs::write(&evil, evil_toml).expect("write evil pack");
    let sha = sha256_hex(evil_toml.as_bytes());
    let toml = config_with_pack(evil.to_str().expect("utf8 path"), &sha);
    let err = CompiledConfig::from_toml_str(&toml).expect_err("non-policies fragment must fail");
    assert!(err.to_string().contains("policies fragment"), "{err}");

    // Unknown field inside a pack rule is rejected (deny_unknown_fields —
    // a typo'd predicate must never silently weaken a policy).
    let typo = dir.join("typo.toml");
    let typo_toml = r#"
[[policies]]
org_id = "org-m17"
route_id = "m17-route"
methods = ["GET"]
path_prefix = "/v1/repos"
raete_limit_rps = 5
"#;
    std::fs::write(&typo, typo_toml).expect("write typo pack");
    let sha = sha256_hex(typo_toml.as_bytes());
    let toml = config_with_pack(typo.to_str().expect("utf8 path"), &sha);
    assert!(CompiledConfig::from_toml_str(&toml).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pack_names_must_be_unique_and_pack_rules_fully_validated() {
    let dir = temp_dir("names");
    let pack_a = dir.join("a.toml");
    let pack_b = dir.join("b.toml");
    std::fs::write(&pack_a, PACK_TOML).expect("write a");
    std::fs::write(&pack_b, PACK_TOML).expect("write b");
    let sha = sha256_hex(PACK_TOML.as_bytes());

    // Duplicate names rejected.
    let dup = format!(
        "{BASE_TOML}\n[[policy_packs]]\nname = \"same\"\npath = \"{}\"\nsha256 = \"{sha}\"\n[[policy_packs]]\nname = \"same\"\npath = \"{}\"\nsha256 = \"{sha}\"\n",
        pack_a.display(),
        pack_b.display()
    );
    let err = CompiledConfig::from_toml_str(&dup).expect_err("duplicate pack names must fail");
    assert!(err.to_string().contains("duplicate policy_packs"), "{err}");

    // A pack rule referencing an unknown route is rejected by the same
    // validation as inline rules.
    let bad_route = dir.join("badroute.toml");
    let bad_toml = r#"
[[policies]]
org_id = "org-m17"
route_id = "no-such-route"
methods = ["GET"]
path_prefix = "/v1/x"
"#;
    std::fs::write(&bad_route, bad_toml).expect("write bad");
    let sha = sha256_hex(bad_toml.as_bytes());
    let toml = config_with_pack(bad_route.to_str().expect("utf8 path"), &sha);
    let err = CompiledConfig::from_toml_str(&toml).expect_err("unknown route in pack must fail");
    assert!(err.to_string().contains("unknown route_id"), "{err}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inline_and_pack_rules_merge_with_distinct_provenance() {
    let dir = temp_dir("merge");
    let pack_path = dir.join("baseline.toml");
    std::fs::write(&pack_path, PACK_TOML).expect("write pack");
    let sha = sha256_hex(PACK_TOML.as_bytes());

    // One inline rule + two pack rules.
    let inline_rule = r#"
[[policies]]
org_id = "org-m17"
route_id = "m17-route"
methods = ["DELETE"]
path_prefix = "/v1/repos"
required_roles = ["admin"]
"#;
    let toml = format!(
        "{BASE_TOML}{inline_rule}\n[[policy_packs]]\nname = \"baseline\"\npath = \"{}\"\nsha256 = \"{sha}\"\n",
        pack_path.display()
    );
    let compiled =
        CompiledConfig::from_toml_str(&toml).unwrap_or_else(|e| panic!("compile merged: {e}"));
    assert_eq!(compiled.policies.len(), 3);
    assert_eq!(compiled.policies[0].source_pack, None);
    assert!(compiled.policies[1..]
        .iter()
        .all(|r| r.source_pack.as_deref() == Some("baseline")));

    let _ = std::fs::remove_dir_all(&dir);
}
