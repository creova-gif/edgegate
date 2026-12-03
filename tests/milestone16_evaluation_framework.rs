//! Milestone 16 — Security evaluation framework v0: labeled corpora +
//! confusion-matrix measurement for the deterministic request guards
//! (`INV-01` path validation, egress DLP, JSON-RPC method allowlist).
//!
//! Labels encode the *desired* security outcome, not the implementation's
//! current behavior — so false positives and false negatives are measured
//! honestly. `fn == 0` is asserted (a missed labeled attack is a release
//! blocker). Metric regression gating lives in `milestone21_eval_gating.rs`;
//! the shared harness is `tests/common/mod.rs`.

mod common;

use common::{eval_dlp_payloads, eval_jsonrpc_methods, eval_path_validation, report, DatasetEval};

fn check(eval: DatasetEval) {
    report(eval.name, &eval.confusion, eval.rows);
    assert_eq!(
        eval.confusion.fn_, 0,
        "{}: missed {} labeled positive(s)",
        eval.name, eval.confusion.fn_
    );
    assert_eq!(
        eval.confusion.total(),
        eval.rows as u64,
        "{}: confusion counts must sum to row count",
        eval.name
    );
}

#[test]
fn eval_path_validation_corpus() {
    check(eval_path_validation());
}

#[test]
fn eval_dlp_payload_corpus() {
    check(eval_dlp_payloads());
}

#[test]
fn eval_jsonrpc_method_corpus() {
    check(eval_jsonrpc_methods());
}
