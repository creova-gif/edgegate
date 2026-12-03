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
    // `str_fields` must be present JSON strings (empty is a legitimate edge
    // case); `any_fields` must be present with any JSON type (`roles` is an
    // array, `status` a number, `headers` an object).
    struct Case {
        file: &'static str,
        str_fields: &'static [&'static str],
        any_fields: &'static [&'static str],
        /// `(field, JSON-type predicate name)` — optional fields: absent is
        /// fine, present must match the type.
        optional_fields: &'static [(&'static str, &'static str)],
        /// `(field, allowed values)` vocab checks, e.g. `expect` or the
        /// taxonomy label fields.
        vocabs: &'static [(&'static str, &'static [&'static str])],
    }
    let cases = &[
        Case {
            file: "path_validation.jsonl",
            str_fields: &["input", "expect"],
            any_fields: &[],
            optional_fields: &[],
            vocabs: &[("expect", &["reject", "accept"])],
        },
        Case {
            file: "dlp_payloads.jsonl",
            str_fields: &["body", "expect"],
            any_fields: &[],
            optional_fields: &[],
            vocabs: &[("expect", &["block", "pass"])],
        },
        Case {
            file: "jsonrpc_methods.jsonl",
            str_fields: &["body", "expect"],
            any_fields: &[],
            optional_fields: &[],
            vocabs: &[("expect", &["deny", "allow"])],
        },
        Case {
            file: "policy_decisions.jsonl",
            str_fields: &[
                "org_id",
                "workload_id",
                "route_id",
                "method",
                "path",
                "expect",
            ],
            any_fields: &["roles"],
            optional_fields: &[("query", "string"), ("headers", "object")],
            vocabs: &[("expect", &["allow", "deny"])],
        },
        Case {
            file: "rate_limiting.jsonl",
            str_fields: &[
                "org_id",
                "workload_id",
                "route_id",
                "method",
                "path",
                "expect",
            ],
            any_fields: &["roles", "advance_ms"],
            optional_fields: &[("query", "string"), ("headers", "object")],
            vocabs: &[("expect", &["allow", "deny", "rate_limited"])],
        },
        Case {
            file: "event_taxonomy.jsonl",
            str_fields: &["decision", "expect_class", "expect_severity"],
            any_fields: &["status"],
            optional_fields: &[],
            vocabs: &[
                (
                    "expect_class",
                    &[
                        "allowed",
                        "auth_failure",
                        "policy_denied",
                        "payload_limit",
                        "rate_limited",
                        "upstream_error",
                        "gateway_error",
                        "blocked",
                    ],
                ),
                ("expect_severity", &["info", "warn", "error"]),
            ],
        },
    ];
    for case in cases {
        let rows = load_jsonl(case.file);
        for (i, row) in rows.iter().enumerate() {
            for field in case.str_fields {
                assert!(
                    row.get(*field).and_then(|v| v.as_str()).is_some(),
                    "{} row {i}: missing/non-string '{field}'",
                    case.file
                );
            }
            for field in case.any_fields {
                let v = row
                    .get(*field)
                    .unwrap_or_else(|| panic!("{} row {i}: missing '{field}'", case.file));
                let ok = match *field {
                    "roles" => v.is_array(),
                    "status" | "advance_ms" => v.is_u64(),
                    _ => true,
                };
                assert!(ok, "{} row {i}: '{field}' has wrong JSON type", case.file);
            }
            for (field, kind) in case.optional_fields {
                if let Some(v) = row.get(*field) {
                    let ok = match *kind {
                        "string" => v.is_string(),
                        "object" => v.is_object(),
                        "array" => v.is_array(),
                        "number" => v.is_u64(),
                        _ => true,
                    };
                    assert!(ok, "{} row {i}: '{field}' has wrong JSON type", case.file);
                }
            }
            for (field, allowed) in case.vocabs {
                let value = row[*field].as_str().unwrap_or_default();
                assert!(
                    allowed.contains(&value),
                    "{} row {i}: unexpected {field} '{value}'",
                    case.file
                );
            }
        }
    }
}
