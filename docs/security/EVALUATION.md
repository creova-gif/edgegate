# Security Evaluation Framework — Methodology & Baseline

Milestone 16. Measures the *detection quality* of EdgeGate's deterministic
request guards against labeled corpora, so security claims are backed by
reproducible numbers instead of adjectives.

## What is evaluated

| Detector | Control | Corpus | Evaluated configuration |
|---|---|---|---|
| `validate_request_path` | INV-01 path-traversal/malformed-path rejection | `evals/datasets/path_validation.jsonl` (44 cases) | the shipped validator, unmodified |
| `guards::dlp_blocked_match` | Egress DLP payload guard (Milestone 8) | `evals/datasets/dlp_payloads.jsonl` (25 cases) | pattern set below |
| `guards::jsonrpc_request_allowed` | JSON-RPC 2.0 / MCP method allowlist (INV-22) | `evals/datasets/jsonrpc_methods.jsonl` (23 cases) | allowlist below |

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

## Metrics

Per corpus: confusion matrix → precision, recall, F1, false-positive rate
(FPR). `fn == 0` is asserted in
`tests/milestone16_evaluation_framework.rs` — a missed labeled attack is a
release blocker. FP/FNR are **reported, not gated** until published
baselines exist.

Run:

```sh
cargo test --test milestone16_evaluation_framework -- --nocapture
```

## Baseline (Apple M-series dev machine, 2026-11)

| Corpus | n | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|---|
| path_validation | 44 | 26 | 0 | 18 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| jsonrpc_methods | 23 | 18 | 0 | 5 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| dlp_payloads | 25 | 10 | 3 | 12 | 0 | 0.769 | 1.000 | 0.870 | 0.200 |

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

## Honest limits

- Corpora are hand-labeled and small (23–44 cases). They measure *these*
  detectors on *these* distributions — they are not a general detection
  accuracy claim.
- No labeled dataset exists yet for policy-rule evaluation, rate limiting,
  or the taxonomy classifier (`INV-32`); those remain unmeasured.
- FP-rate gating is deliberately absent until baselines are reviewed;
  the framework's current guarantee is `FN = 0` on labeled attacks.
