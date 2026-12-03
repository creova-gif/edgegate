//! Milestone 21 — Security evaluation gating: the labeled corpora are not
//! just measured, they are *enforced*. Every dataset's confusion matrix must
//! not regress vs. `evals/baseline.json`, corpus rows must match the baseline
//! row count exactly, and every JSONL row must satisfy its schema.
//!
//! Non-regression rule: `fn` and `fp` counts may not increase and `rows` must
//! equal the baseline. Because `tp + fn` (positives) and `tn + fp` (negatives)
//! are fixed by the corpus, non-increasing `fn`/`fp` implies non-decreasing
//! precision, recall, and non-increasing FPR — so the count gate covers all
//! derived metrics.
//!
//! To intentionally change detector behavior or grow a corpus, regenerate the
//! baseline: `EDGEGATE_UPDATE_EVAL_BASELINE=1 cargo test --test milestone21_eval_gating`
//! and review the diff — the baseline bump IS the review artifact.

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;

use common::{load_jsonl, report, run_all_evals, Confusion};

const BASELINE_PATH: &str = "evals/baseline.json";
const UPDATE_ENV: &str = "EDGEGATE_UPDATE_EVAL_BASELINE";

fn baseline_file() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(BASELINE_PATH)
}

#[derive(Debug, serde::Deserialize)]
struct BaselineFile {
    datasets: BTreeMap<String, BaselineRow>,
}

#[derive(Debug, serde::Deserialize)]
struct BaselineRow {
    rows: u64,
    tp: u64,
    fp: u64,
    tn: u64,
    #[serde(rename = "fn")]
    fn_: u64,
}

fn baseline_row(c: &Confusion, rows: usize) -> serde_json::Value {
    serde_json::json!({
        "rows": rows,
        "tp": c.tp,
        "fp": c.fp,
        "tn": c.tn,
        "fn": c.fn_,
    })
}

#[test]
fn eval_metrics_do_not_regress_vs_baseline() {
    let evals = run_all_evals();
    for eval in &evals {
        report(eval.name, &eval.confusion, eval.rows);
    }

    if std::env::var(UPDATE_ENV).is_ok() {
        let mut datasets = serde_json::Map::new();
        for eval in &evals {
            datasets.insert(
                eval.name.to_string(),
                baseline_row(&eval.confusion, eval.rows),
            );
        }
        let updated = serde_json::json!({
            "version": 1,
            "description": "Accepted security-eval baseline. Regenerate with EDGEGATE_UPDATE_EVAL_BASELINE=1 cargo test --test milestone21_eval_gating. Any detector or corpus change requires a reviewed baseline bump — see docs/security/EVALUATION.md.",
            "datasets": datasets,
        });
        let text =
            serde_json::to_string_pretty(&updated).unwrap_or_else(|e| panic!("serialize: {e}"));
        std::fs::write(baseline_file(), format!("{text}\n"))
            .unwrap_or_else(|e| panic!("write baseline: {e}"));
        println!("baseline regenerated at {BASELINE_PATH} — review the diff before committing");
        return;
    }

    let text = std::fs::read_to_string(baseline_file())
        .unwrap_or_else(|e| panic!("read {BASELINE_PATH}: {e}"));
    let baseline: BaselineFile =
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {BASELINE_PATH}: {e}"));

    // Every evaluated dataset must have a baseline row and vice versa —
    // a stale baseline entry means a dataset was renamed or removed without
    // updating the gate.
    let eval_names: std::collections::BTreeSet<&str> = evals.iter().map(|e| e.name).collect();
    let baseline_names: std::collections::BTreeSet<&str> =
        baseline.datasets.keys().map(String::as_str).collect();
    assert_eq!(
        eval_names, baseline_names,
        "dataset set drifted: evals={eval_names:?} baseline={baseline_names:?}"
    );

    for eval in &evals {
        let base = baseline
            .datasets
            .get(eval.name)
            .unwrap_or_else(|| panic!("missing baseline for {}", eval.name));
        let c = &eval.confusion;

        assert_eq!(
            eval.rows as u64, base.rows,
            "{}: corpus row count changed ({} -> {}) — regenerate baseline deliberately",
            eval.name, base.rows, eval.rows
        );
        assert!(
            c.fn_ <= base.fn_,
            "{}: false negatives regressed {} -> {}",
            eval.name,
            base.fn_,
            c.fn_
        );
        assert!(
            c.fp <= base.fp,
            "{}: false positives regressed {} -> {}",
            eval.name,
            base.fp,
            c.fp
        );
        assert!(
            c.fpr() <= baseline_fpr(base) + 1e-9,
            "{}: false-positive rate regressed",
            eval.name
        );
        assert!(
            c.precision() + 1e-9 >= baseline_precision(base),
            "{}: precision regressed",
            eval.name
        );
        assert!(
            c.recall() + 1e-9 >= baseline_recall(base),
            "{}: recall regressed",
            eval.name
        );
    }
}

fn baseline_fpr(b: &BaselineRow) -> f64 {
    let denom = b.fp + b.tn;
    if denom == 0 {
        0.0
    } else {
        b.fp as f64 / denom as f64
    }
}

fn baseline_precision(b: &BaselineRow) -> f64 {
    let denom = b.tp + b.fp;
    if denom == 0 {
        1.0
    } else {
        b.tp as f64 / denom as f64
    }
}

fn baseline_recall(b: &BaselineRow) -> f64 {
    let denom = b.tp + b.fn_;
    if denom == 0 {
        1.0
    } else {
        b.tp as f64 / denom as f64
    }
}

#[test]
fn corpus_rows_satisfy_schema() {
    // Every row must carry the fields its dataset contract requires.
    let cases: &[(&str, &[&str], &[&str])] = &[
        (
            "path_validation.jsonl",
            &["input", "expect"],
            &["reject", "accept"],
        ),
        (
            "dlp_payloads.jsonl",
            &["body", "expect"],
            &["block", "pass"],
        ),
        (
            "jsonrpc_methods.jsonl",
            &["body", "expect"],
            &["deny", "allow"],
        ),
    ];
    for (file, required, allowed_expect) in cases {
        let rows = load_jsonl(file);
        for (i, row) in rows.iter().enumerate() {
            for field in *required {
                // Fields must be present strings; empty values are legitimate
                // edge cases (e.g. `{"input": "", "expect": "reject"}`).
                assert!(
                    row.get(*field).and_then(|v| v.as_str()).is_some(),
                    "{file} row {i}: missing/non-string '{field}'"
                );
            }
            let expect = row["expect"].as_str().unwrap_or_default();
            assert!(
                allowed_expect.contains(&expect),
                "{file} row {i}: unexpected expect '{expect}'"
            );
        }
    }
}
