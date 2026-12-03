//! Milestone 22 — Eval coverage expansion: labeled corpora for the two
//! surfaces the v0 framework left unmeasured — the `[[policies]]` engine
//! (`policy_decisions.jsonl`) and the `INV-32` event taxonomy + risk-score
//! severity mapping (`event_taxonomy.jsonl`).
//!
//! `policy_decisions`: `fn` = a request the corpus says must be *allowed*
//! was denied (availability bug); `fp` = a request that must be *denied*
//! was allowed (the security-critical direction — gated by baseline).
//!
//! `event_taxonomy`: exact-match `(event_class, severity)` classification
//! mapped onto the binary harness — any misclassification is a false
//! negative, so `fn == 0` is asserted.
//!
//! Both are gated by `milestone21_eval_gating.rs` like every other corpus.

mod common;

use common::{eval_event_taxonomy, eval_policy_decisions, eval_rate_limiting, report, DatasetEval};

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
fn eval_policy_decision_corpus() {
    let eval = eval_policy_decisions();
    report(eval.name, &eval.confusion, eval.rows);
    assert_eq!(
        eval.confusion.fn_, 0,
        "policy engine denied {} request(s) the corpus expects to allow",
        eval.confusion.fn_
    );
    assert_eq!(
        eval.confusion.total(),
        eval.rows as u64,
        "confusion counts must sum to row count"
    );
}

#[test]
fn eval_event_taxonomy_corpus() {
    check(eval_event_taxonomy());
}

#[test]
fn eval_rate_limiting_corpus() {
    // `fn` = over-throttling (availability); `fp` = limiter bypass
    // (security-critical — gated by baseline). Sequence rows share one
    // engine under a simulated clock.
    let eval = eval_rate_limiting();
    report(eval.name, &eval.confusion, eval.rows);
    assert_eq!(
        eval.confusion.fn_, 0,
        "rate limiter over-throttled {} labeled allow(s)",
        eval.confusion.fn_
    );
    assert_eq!(
        eval.confusion.total(),
        eval.rows as u64,
        "confusion counts must sum to row count"
    );
}
