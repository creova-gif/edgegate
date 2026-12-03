//! Milestone 16 — Security evaluation framework v0: labeled corpora +
//! confusion-matrix measurement for the deterministic request guards
//! (`INV-01` path validation, egress DLP, JSON-RPC method allowlist).
//!
//! Labels encode the *desired* security outcome, not the implementation's
//! current behavior — so false positives and false negatives are measured
//! honestly. `fn == 0` is asserted (a missed labeled attack is a release
//! blocker); FP/FNR are reported, not gated, pending published baselines.

use std::path::PathBuf;

use edgegate::guards::{dlp_blocked_match, jsonrpc_request_allowed};
use edgegate::router::validate_request_path;

/// Fixed egress DLP pattern set under evaluation — must match
/// `docs/security/EVALUATION.md`. Includes both `key=` and JSON-style
/// `key":` shapes: the corpus demonstrated that `=`-only patterns miss the
/// dominant JSON secret serialization (Milestone 16 finding).
const DLP_PATTERNS: &[&str] = &[
    "AKIA",
    "-----BEGIN",
    "password=",
    "api_key=",
    "password\":",
    "api_key\":",
];

/// Fixed JSON-RPC method allowlist under evaluation.
const JSONRPC_ALLOWLIST: &[&str] = &["tools/list", "tools/call", "ping"];

#[derive(Debug, Default)]
struct Confusion {
    tp: u64,
    fp: u64,
    tn: u64,
    fn_: u64,
}

impl Confusion {
    fn record(&mut self, flagged: bool, positive: bool) {
        match (flagged, positive) {
            (true, true) => self.tp += 1,
            (true, false) => self.fp += 1,
            (false, true) => self.fn_ += 1,
            (false, false) => self.tn += 1,
        }
    }

    fn total(&self) -> u64 {
        self.tp + self.fp + self.tn + self.fn_
    }

    fn precision(&self) -> f64 {
        let denom = self.tp + self.fp;
        if denom == 0 {
            1.0
        } else {
            self.tp as f64 / denom as f64
        }
    }

    fn recall(&self) -> f64 {
        let denom = self.tp + self.fn_;
        if denom == 0 {
            1.0
        } else {
            self.tp as f64 / denom as f64
        }
    }

    fn fpr(&self) -> f64 {
        let denom = self.fp + self.tn;
        if denom == 0 {
            0.0
        } else {
            self.fp as f64 / denom as f64
        }
    }
}

fn dataset_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("evals/datasets")
        .join(name)
}

fn load_jsonl(name: &str) -> Vec<serde_json::Value> {
    let text = std::fs::read_to_string(dataset_path(name))
        .unwrap_or_else(|e| panic!("read dataset {name}: {e}"));
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("parse {name}: {e}\n{l}")))
        .collect()
}

fn report(name: &str, c: &Confusion) {
    let f1 = if c.precision() + c.recall() > 0.0 {
        2.0 * c.precision() * c.recall() / (c.precision() + c.recall())
    } else {
        0.0
    };
    println!(
        "EVAL {name}: n={} tp={} fp={} tn={} fn={} | precision={:.3} recall={:.3} f1={:.3} fpr={:.3}",
        c.total(),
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

#[test]
fn eval_path_validation_corpus() {
    let rows = load_jsonl("path_validation.jsonl");
    assert!(rows.len() >= 40, "path corpus too small: {}", rows.len());
    let mut c = Confusion::default();
    for row in &rows {
        let input = row["input"].as_str().expect("input string");
        let expect_reject = row["expect"].as_str().expect("expect") == "reject";
        let flagged = validate_request_path(input).is_err();
        c.record(flagged, expect_reject);
    }
    report("path_validation", &c);
    assert_eq!(c.fn_, 0, "path validator missed labeled rejects");
    assert_eq!(c.tn + c.tp, rows.len() as u64);
}

#[test]
fn eval_dlp_payload_corpus() {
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
    report("dlp_payloads", &c);
    assert_eq!(c.fn_, 0, "DLP guard missed labeled sensitive payloads");
}

#[test]
fn eval_jsonrpc_method_corpus() {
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
    report("jsonrpc_methods", &c);
    assert_eq!(c.fn_, 0, "JSON-RPC guard allowed labeled denied methods");
}
