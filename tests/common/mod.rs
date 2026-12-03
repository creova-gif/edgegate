//! Shared evaluation harness for the security eval corpora (`evals/datasets/`).
//! Used by `milestone16_evaluation_framework.rs` (metrics reporting) and
//! `milestone21_eval_gating.rs` (baseline regression gate).

use std::collections::HashSet;
use std::path::PathBuf;

use edgegate::auth::WorkloadIdentity;
use edgegate::config::CompiledConfig;
use edgegate::guards::{dlp_blocked_match, jsonrpc_request_allowed};
use edgegate::policy::{DefaultDenyPolicyEngine, PolicyDecision, PolicyEngine};
use edgegate::router::validate_request_path;
use edgegate::telemetry::{
    classify_security_event, score_decision_risk, security_severity_for_score,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method};

/// Fixed egress DLP pattern set under evaluation — must match
/// `docs/security/EVALUATION.md`. Includes both `key=` and JSON-style
/// `key":` shapes: the corpus demonstrated that `=`-only patterns miss the
/// dominant JSON secret serialization (Milestone 16 finding).
pub const DLP_PATTERNS: &[&str] = &[
    "AKIA",
    "-----BEGIN",
    "password=",
    "api_key=",
    "password\":",
    "api_key\":",
];

/// Fixed JSON-RPC method allowlist under evaluation.
pub const JSONRPC_ALLOWLIST: &[&str] = &["tools/list", "tools/call", "ping"];

/// Fixture policy set under evaluation for `policy_decisions.jsonl`
/// (`Milestone 22`). Exercises every predicate class: org/workload scoping,
/// roles, method, path-prefix boundary, required/forbidden headers,
/// forbidden query params, cross-tenant isolation, and the `INV-35`
/// deny-precedence carve-out. No rate-limit rules — the corpus is
/// deterministic and order-independent.
const POLICY_EVAL_TOML: &str = r#"
[server]
listen_addr = "127.0.0.1:0"

[[workloads]]
workload_id = "agent-a"
org_id = "org-a"
token = "eval-token-a"

[[workloads]]
workload_id = "agent-b"
org_id = "org-b"
token = "eval-token-b"

[[pools]]
name = "p"
strategy = "round_robin"
allow_private_ip = true
backends = [ { id = "b", address = "127.0.0.1:1" } ]

[[routes]]
id = "r1"
path_prefix = "/v1"
pool = "p"

[[policies]]
org_id = "org-a"
required_roles = ["reader"]
route_id = "r1"
methods = ["GET"]
path_prefix = "/v1/repos"

[[policies]]
org_id = "org-a"
action = "deny"
route_id = "r1"
methods = ["GET"]
path_prefix = "/v1/repos/admin"

[[policies]]
org_id = "org-a"
workload_id = "agent-a"
route_id = "r1"
methods = ["POST"]
path_prefix = "/v1/write"
required_headers = { x-api-version = "2" }
forbidden_headers = ["x-internal"]
forbidden_query_params = ["debug"]

[[policies]]
org_id = "org-b"
route_id = "r1"
methods = ["GET"]
path_prefix = "/v1/b-only"
"#;

#[derive(Debug, Default, Clone)]
pub struct Confusion {
    pub tp: u64,
    pub fp: u64,
    pub tn: u64,
    pub fn_: u64,
}

impl Confusion {
    pub fn record(&mut self, flagged: bool, positive: bool) {
        match (flagged, positive) {
            (true, true) => self.tp += 1,
            (true, false) => self.fp += 1,
            (false, true) => self.fn_ += 1,
            (false, false) => self.tn += 1,
        }
    }

    #[allow(dead_code)]
    pub fn total(&self) -> u64 {
        self.tp + self.fp + self.tn + self.fn_
    }

    pub fn precision(&self) -> f64 {
        let denom = self.tp + self.fp;
        if denom == 0 {
            1.0
        } else {
            self.tp as f64 / denom as f64
        }
    }

    pub fn recall(&self) -> f64 {
        let denom = self.tp + self.fn_;
        if denom == 0 {
            1.0
        } else {
            self.tp as f64 / denom as f64
        }
    }

    pub fn fpr(&self) -> f64 {
        let denom = self.fp + self.tn;
        if denom == 0 {
            0.0
        } else {
            self.fp as f64 / denom as f64
        }
    }
}

/// One dataset's confusion matrix plus its row count.
#[derive(Debug)]
pub struct DatasetEval {
    pub name: &'static str,
    pub confusion: Confusion,
    pub rows: usize,
}

fn dataset_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("evals/datasets")
        .join(name)
}

pub fn load_jsonl(name: &str) -> Vec<serde_json::Value> {
    let text = std::fs::read_to_string(dataset_path(name))
        .unwrap_or_else(|e| panic!("read dataset {name}: {e}"));
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("parse {name}: {e}\n{l}")))
        .collect()
}

/// Runs every labeled corpus through the production guard predicates and
/// returns per-dataset confusion matrices. This is the single source of
/// truth for eval metrics — both the reporting test and the regression
/// gate consume it. (`dead_code` allowed: not every test binary uses it.)
#[allow(dead_code)]
pub fn run_all_evals() -> Vec<DatasetEval> {
    vec![
        eval_path_validation(),
        eval_dlp_payloads(),
        eval_jsonrpc_methods(),
        eval_policy_decisions(),
        eval_event_taxonomy(),
    ]
}

pub fn eval_path_validation() -> DatasetEval {
    let rows = load_jsonl("path_validation.jsonl");
    assert!(rows.len() >= 40, "path corpus too small: {}", rows.len());
    let mut c = Confusion::default();
    for row in &rows {
        let input = row["input"].as_str().expect("input string");
        let expect_reject = row["expect"].as_str().expect("expect") == "reject";
        let flagged = validate_request_path(input).is_err();
        c.record(flagged, expect_reject);
    }
    DatasetEval {
        name: "path_validation",
        confusion: c,
        rows: rows.len(),
    }
}

pub fn eval_dlp_payloads() -> DatasetEval {
    let rows = load_jsonl("dlp_payloads.jsonl");
    assert!(rows.len() >= 20, "dlp corpus too small: {}", rows.len());
    let patterns: Vec<String> = DLP_PATTERNS.iter().map(|s| s.to_string()).collect();
    let mut c = Confusion::default();
    for row in &rows {
        let body = row["body"].as_str().expect("body string");
        let expect_block = row["expect"].as_str().expect("expect") == "block";
        let flagged = dlp_blocked_match(body.as_bytes(), &patterns).is_some();
        c.record(flagged, expect_block);
    }
    DatasetEval {
        name: "dlp_payloads",
        confusion: c,
        rows: rows.len(),
    }
}

pub fn eval_jsonrpc_methods() -> DatasetEval {
    let rows = load_jsonl("jsonrpc_methods.jsonl");
    assert!(rows.len() >= 20, "jsonrpc corpus too small: {}", rows.len());
    let allowlist: Vec<String> = JSONRPC_ALLOWLIST.iter().map(|s| s.to_string()).collect();
    let mut c = Confusion::default();
    for row in &rows {
        let body = row["body"].as_str().expect("body string");
        let expect_deny = row["expect"].as_str().expect("expect") == "deny";
        let allowed = jsonrpc_request_allowed(body.as_bytes(), &allowlist);
        c.record(!allowed, expect_deny);
    }
    DatasetEval {
        name: "jsonrpc_methods",
        confusion: c,
        rows: rows.len(),
    }
}

/// Policy-engine corpus (`policy_decisions.jsonl`, `Milestone 22`).
/// `flagged` = decision was `Allow`; `positive` = corpus expects `allow`.
/// A false positive here is the security-critical direction: the engine
/// allowed a request the corpus says must be denied.
pub fn eval_policy_decisions() -> DatasetEval {
    let rows = load_jsonl("policy_decisions.jsonl");
    assert!(rows.len() >= 30, "policy corpus too small: {}", rows.len());
    let compiled = CompiledConfig::from_toml_str(POLICY_EVAL_TOML)
        .unwrap_or_else(|e| panic!("policy eval fixture failed to compile: {e}"));
    let engine = DefaultDenyPolicyEngine::new(compiled.policies.clone());
    let mut c = Confusion::default();
    for row in &rows {
        let identity = WorkloadIdentity {
            workload_id: row["workload_id"]
                .as_str()
                .expect("workload_id")
                .to_string(),
            org_id: row["org_id"].as_str().expect("org_id").to_string(),
            roles: row["roles"]
                .as_array()
                .expect("roles array")
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect::<HashSet<_>>(),
            max_concurrent_requests: None,
        };
        let method = Method::from_bytes(row["method"].as_str().expect("method").as_bytes())
            .expect("valid method");
        let path = row["path"].as_str().expect("path");
        let query = row.get("query").and_then(|v| v.as_str());
        let mut headers = HeaderMap::new();
        if let Some(obj) = row.get("headers").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                let name = HeaderName::from_bytes(k.as_bytes()).expect("header name");
                let value =
                    HeaderValue::from_str(v.as_str().expect("header value")).expect("header value");
                headers.insert(name, value);
            }
        }
        let route_id = row["route_id"].as_str().expect("route_id");
        let decision = engine.evaluate_request(&identity, route_id, &method, path, query, &headers);
        let expect_allow = row["expect"].as_str().expect("expect") == "allow";
        c.record(
            matches!(decision, PolicyDecision::Allow { .. }),
            expect_allow,
        );
    }
    DatasetEval {
        name: "policy_decisions",
        confusion: c,
        rows: rows.len(),
    }
}

/// Taxonomy corpus (`event_taxonomy.jsonl`, `Milestone 22`). Multi-class
/// problem mapped onto the binary harness: `flagged` = the classifier's
/// `(event_class, severity)` pair exactly matched the label, `positive` is
/// always true — so every row is TP (correct) or FN (misclassified). This
/// makes the corpus an exact-match accuracy gate: any misclassification is
/// a false negative and fails `check()`'s zero-FN assertion.
pub fn eval_event_taxonomy() -> DatasetEval {
    let rows = load_jsonl("event_taxonomy.jsonl");
    assert!(
        rows.len() >= 20,
        "taxonomy corpus too small: {}",
        rows.len()
    );
    let mut c = Confusion::default();
    for row in &rows {
        let decision = row["decision"].as_str().expect("decision");
        let status = row["status"].as_u64().expect("status") as u16;
        let class = classify_security_event(decision, status).as_str();
        let (score, _) = score_decision_risk(decision, status);
        let severity = security_severity_for_score(score).as_str();
        let correct = class == row["expect_class"].as_str().expect("expect_class")
            && severity == row["expect_severity"].as_str().expect("expect_severity");
        if !correct {
            eprintln!(
                "taxonomy mismatch: decision={decision:?} status={status} -> class={class} severity={severity} (score={score}) expected {}/{}",
                row["expect_class"], row["expect_severity"]
            );
        }
        c.record(correct, true);
    }
    DatasetEval {
        name: "event_taxonomy",
        confusion: c,
        rows: rows.len(),
    }
}

pub fn report(name: &str, c: &Confusion, rows: usize) {
    let f1 = if c.precision() + c.recall() > 0.0 {
        2.0 * c.precision() * c.recall() / (c.precision() + c.recall())
    } else {
        0.0
    };
    println!(
        "EVAL {name}: n={rows} tp={} fp={} tn={} fn={} | precision={:.3} recall={:.3} f1={:.3} fpr={:.3}",
        c.tp,
        c.fp,
        c.tn,
        c.fn_,
        c.precision(),
        c.recall(),
        f1,
        c.fpr()
    );
}
