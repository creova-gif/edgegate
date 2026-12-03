# Security Evaluation Framework — Methodology & Baseline

Milestone 16 (framework) / Milestone 22 (coverage expansion). Measures the
*detection quality* of EdgeGate's deterministic request guards and policy
engine against labeled corpora, so security claims are backed by
reproducible numbers instead of adjectives.

## What is evaluated

| Detector | Control | Corpus | Evaluated configuration |
|---|---|---|---|
| `validate_request_path` | INV-01 path-traversal/malformed-path rejection | `evals/datasets/path_validation.jsonl` (44 cases) | the shipped validator, unmodified |
| `guards::dlp_blocked_match` | Egress DLP payload guard (Milestone 8) | `evals/datasets/dlp_payloads.jsonl` (25 cases) | pattern set below |
| `guards::jsonrpc_request_allowed` | JSON-RPC 2.0 / MCP method allowlist (INV-22) | `evals/datasets/jsonrpc_methods.jsonl` (23 cases) | allowlist below |
| `DefaultDenyPolicyEngine::evaluate_request` | `[[policies]]` authorization incl. `INV-35` deny carve-outs | `evals/datasets/policy_decisions.jsonl` (38 cases) | fixture policy set in `tests/common/mod.rs` |
| `classify_security_event` + `score_decision_risk` + `security_severity_for_score` | `INV-30`/`INV-32` event taxonomy & severity mapping | `evals/datasets/event_taxonomy.jsonl` (25 cases) | the shipped pure functions, unmodified |
| `DefaultDenyPolicyEngine::evaluate_request_at` | Per-rule token-bucket rate limiting (`Milestone 4`) | `evals/datasets/rate_limiting.jsonl` (29 ordered steps) | fixture policy set in `tests/common/mod.rs` + simulated clock |

The guard predicates live in `src/guards.rs` and are the *same functions*
the proxy data path calls — the eval measures production logic, not a copy.

## Evaluated configurations

- **DLP patterns** (case-sensitive byte substrings): `AKIA`, `-----BEGIN`,
  `password=`, `api_key=`, `password":`, `api_key":`
- **JSON-RPC allowlist**: `tools/list`, `tools/call`, `ping`

Pattern/allowlist choice is the operator's detection surface. The corpus
measures *this* configuration; changing it requires re-running the eval and
updating this document.

## Labeling contract

Each JSONL row is `{"input"|"body": ..., "expect": ...}` where `expect`
encodes the **desired security outcome** — not the implementation's current
output. This is deliberate: labels are written from the threat model, so
false positives and false negatives are measured honestly rather than
curve-fit to the code.

- `path_validation`: `accept` / `reject`
- `dlp_payloads`: `pass` / `block`
- `jsonrpc_methods`: `allow` / `deny`
- `policy_decisions`: `allow` / `deny` — `flagged` = engine returned
  `Allow`, so `fp` is the security-critical direction (allowed something
  that must be denied) and `fn` is over-denial (availability)
- `event_taxonomy`: `expect_class` ∈ the 8 `SecurityEventClass` labels,
  `expect_severity` ∈ `info`/`warn`/`error`. The harness maps exact-match
  `(class, severity)` onto the binary confusion matrix — every row is a
  positive, so any misclassification is a false negative.
- `rate_limiting`: `allow` / `deny` / `rate_limited`, plus a required
  `advance_ms` field. Rows are an **ordered sequence** sharing one engine:
  `advance_ms` advances a simulated clock before each evaluation via
  `evaluate_request_at`, making token-bucket refill deterministic. `fp` is
  limiter bypass, `fn` is over-throttling.

## Metrics

Per corpus: confusion matrix → precision, recall, F1, false-positive rate
(FPR). `fn == 0` is asserted in
`tests/milestone16_evaluation_framework.rs` — a missed labeled attack is a
release blocker.

## Regression gate (Milestone 21)

`evals/baseline.json` records the accepted confusion matrix per dataset.
`tests/milestone21_eval_gating.rs` (runs in CI via `cargo test
--all-targets`) fails when:

- `fn` or `fp` counts **increase** vs. baseline (non-increasing `fn`/`fp`
  implies non-decreasing precision/recall and non-increasing FPR, since
  positive/negative totals are fixed by the corpus);
- corpus `rows` differ from baseline — corpus changes require a deliberate
  baseline bump;
- the dataset set drifts (added/renamed/removed JSONL without a baseline
  update);
- any JSONL row violates its schema (`input`/`body`/`expect` contract).

Improvements are allowed without a bump (lower FP/FN pass the gate), but
any intentional detector or corpus change should regenerate the baseline —
the diff is the review artifact:

```sh
EDGEGATE_UPDATE_EVAL_BASELINE=1 cargo test --test milestone21_eval_gating
```

The shared harness lives in `tests/common/mod.rs`; both the reporting and
gating tests consume `run_all_evals()` so metrics cannot diverge.

Run:

```sh
cargo test --test milestone16_evaluation_framework -- --nocapture
cargo test --test milestone21_eval_gating -- --nocapture
```

## Baseline (Apple M-series dev machine, 2026-11)

| Corpus | n | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|---|
| path_validation | 44 | 26 | 0 | 18 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| jsonrpc_methods | 23 | 18 | 0 | 5 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| dlp_payloads | 25 | 10 | 3 | 12 | 0 | 0.769 | 1.000 | 0.870 | 0.200 |
| policy_decisions | 38 | 15 | 0 | 23 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| event_taxonomy | 25 | 25 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| rate_limiting | 29 | 17 | 0 | 12 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |

## Findings recorded by this framework

1. **JSON secret shapes evade `=`-only patterns (fixed in eval config).**
   The initial pattern set (`password=`, `api_key=`) missed
   `{"password":"x"}` / `{"api_key":"x"}` — the dominant JSON
   serialization. `:`-suffixed variants were added to the evaluated set.
   Operators should include both shapes.
2. **Substring DLP has real false-positive cost.** 3/15 benign-labeled
   payloads were blocked (documentation text containing `password=`,
   `api_key=`, `AKIA`). Precision 0.769 / FPR 0.20 on this corpus. This is
   the honest cost of a zero-dependency substring guard — content-aware
   DLP is explicitly out of scope (see `SECURITY_RESPONSIBILITIES.md`).
3. **Case sensitivity is a detection boundary.** `{"Password":"x"}` and
   `API_KEY` do not match lowercase patterns. Corpus rows encode this
   contract; case-insensitive matching is a possible future option, not a
   current claim.
4. **Policy corpus validates `INV-35` semantics end-to-end** (Milestone 22).
   The 38-row corpus exercises org/workload scoping, RBAC roles, method and
   path-prefix boundaries, required/forbidden headers, forbidden query
   params, cross-tenant isolation, and the deny-precedence carve-out — all
   against the real `DefaultDenyPolicyEngine`. Zero FP/FN on first run;
   the corpus's value is regression detection, not a one-time finding.
5. **Taxonomy labels caught a severity-mapping subtlety** (Milestone 22).
   Initial labels assumed all `BLOCKED` outcomes scored `error`; in fact
   only `401` reaches score 80 — `403`/`413`/generic blocked score 65–75 →
   `warn`. The corpus now pins the real mapping, including the
   decision-keyed (not status-keyed) `rate_limited` class.
6. **Rate-limit corpus pins bucket semantics** (Milestone 22). Covers
   burst drain, fractional refill, capacity cap, per-rule bucket
   isolation (an unlimited sibling path is unaffected), per-rule (not
   per-workload) bucket sharing across org-a workloads, workload-scoped
   rules, and deny/default-deny paths that must not consume tokens.
   Required a small production change: `TokenBucket`/`evaluate_request`
   now accept an explicit timestamp (`evaluate_request_at`,
   `#[doc(hidden)]`) so the corpus drives a simulated clock — the hot
   path still passes `Instant::now()`.

## Honest limits

- Corpora are hand-labeled and small (23–44 cases). They measure *these*
  detectors on *these* distributions — they are not a general detection
  accuracy claim.
- The `rate_limiting` corpus evaluates the token bucket in isolation with
  a simulated clock; it does not measure wall-clock behavior under real
  concurrency or the `INV-28` explain path's non-consuming `peek_tokens`.
- The `policy_decisions` corpus evaluates the engine in isolation with a
  fixed fixture policy set; it does not measure config-compile behavior
  (covered by unit tests) or live-proxy integration.
- The gate enforces non-regression vs. `evals/baseline.json` on the current
  corpora; it does not yet gate on absolute thresholds (e.g. "FPR must be
  < 5%") — that requires a reviewed baseline decision, tracked here.
