# ADR-012: Milestone 12 — Security Intelligence I: Secret-Free Telemetry Export, Read-Only Policy Explain & Deterministic Risk Scoring
- **Status:** Accepted
- **Date:** 2026-12-02
- **Owner:** Justin Mafie

## Context

The "Security Intelligence and Trust Moat" program requires EdgeGate's security
decisions to be **observable, explainable, and exportable** before any detection
or policy-intelligence claims can be made. Audit
(`docs/security/SECURITY_RESPONSIBILITIES.md`) established that today:

1. **Telemetry is trapped in-process.** The SHA-256 hash-chained audit ledger
   (`INV-16`), sanitized flight recorder (`INV-11`), and Prometheus exposition
   are only reachable via local `/_edgegate/*` endpoints. There is no OTLP,
   syslog, webhook, or SIEM egress, so security teams cannot correlate EdgeGate
   decisions with the rest of their detection stack.

2. **Policy decisions are not explainable.** `DefaultDenyPolicyEngine`
   (`INV-04`) returns `Allow`/`Deny{reason}`/`RateLimited{reason}`, but an
   operator cannot ask "why was this request denied?" or dry-run a policy
   change against a hypothetical workload without sending real traffic. There
   is no per-rule predicate trace.

3. **Decisions carry no risk signal.** The audit ledger records *what* was
   decided but not *how suspicious* it was. A policy deny, an auth failure, a
   DLP block, and a routine allow are indistinguishable without manual log
   analysis — the raw material for risk prioritization does not exist.

4. **Constraints that bound the design:**
   - The hot path must stay wait-free (ADR-011): telemetry export must never
     add synchronous I/O or unbounded memory to request handling.
   - INV-11: no headers, bodies, or secrets may leave the process in telemetry.
   - INV-16: the audit ledger is an in-memory ring buffer; its hash function
     may evolve between versions because no cross-version chain verification
     is promised (entries do not survive restart).
   - Admin endpoints are gated by constant-time `X-EdgeGate-Admin-Token`
     (`verify_admin_token`, fail-closed when unconfigured).

## Decision

### 1. OTLP/HTTP JSON Security Telemetry Export (`INV-29`, `[telemetry.otlp]`)

Add an optional `[telemetry.otlp]` configuration table:

```toml
[telemetry.otlp]
endpoint = "https://otel-collector.internal:4318"   # POST {endpoint}/v1/logs
headers = { "x-tenant" = "acme" }                    # optional literal headers
batch_size = 100          # default 100
event_queue_capacity = 1024 # default 1024
flush_interval_ms = 1000  # default 1000
```

- **Event model:** every hash-chained audit entry (`AuditChainEntry`) is
  mirrored — *after* the ledger append, off the critical section — as an
  `ExportEvent` carrying only the already-sanitized fields: `seq`,
  `request_id`, `trace_id`, `org_id`, `workload_id`, `route`, `decision`,
  `status`, `risk_score`, `risk_reason`, `latency_us` (new), `entry_hash`,
  `config_generation`. No headers, bodies, query strings, or secrets — the
  same contract as `INV-11`.
- **Transport:** OTLP/HTTP JSON (`POST {endpoint}/v1/logs`,
  `application/json`) implemented with the existing `hyper` client and
  `tokio-rustls` (webpki-roots). `http://` and `https://` endpoints supported;
  endpoint URL and headers are operator-supplied config (same trust level as
  `server.admin_token`). No new heavy dependencies (no `opentelemetry` SDK).
- **Non-blocking, bounded, lossy-by-design:** `Telemetry` gains an
  `export_tx: arc_swap::ArcSwapOption<mpsc::Sender<ExportEvent>>`. Producers
  use `try_send`; on a full queue the event is dropped and
  `edgegate_telemetry_export_dropped_total` increments. A single background
  `tokio` task per proxy batches up to `batch_size` events or flushes every
  `flush_interval_ms`, whichever first. Export failures increment
  `edgegate_telemetry_export_failures_total`, log at `warn`, and never retry
  inline — the data plane is never blocked or failed by telemetry egress.
- **Hot-reload aware:** the exporter task reads `config.otlp` from the
  `Arc<ArcSwap<RuntimeSnapshot>>` on each flush, so endpoint/credential changes
  take effect on the next batch without restarting the task. Disabling
  `[telemetry.otlp]` stops export on next flush.
- **Lifecycle:** spawned in `EdgeGateProxy::serve*` alongside the listener;
  aborted on shutdown. In-process `handle_request` callers (tests, library
  use) get export only when a serve loop runs.

### 2. Read-Only Policy Explain / Dry-Run (`INV-28`, `POST /_edgegate/admin/policy/explain`)

Admin-token-gated endpoint accepting a JSON dry-run request:

```json
{
  "org_id": "org-alpha",
  "workload_id": "agent-9",
  "roles": ["repo:read"],
  "route_id": "github",
  "method": "POST",
  "path": "/v1/github/repos/x/issues",
  "query": "debug=true",
  "headers": {"x-mcp-tool": "github.delete_repo"}
}
```

(`route_id` optional — derived via `Router::match_route(path)` when absent;
`workload_id`/`roles` may describe a hypothetical workload not present in
config.)

- `PolicyEngine` gains `explain_request(...) -> PolicyExplanation`. The
  default implementation wraps `evaluate_request` with an empty trace;
  `DefaultDenyPolicyEngine` overrides it to return a **per-rule predicate
  trace**: for each candidate rule, which predicates matched
  (`org_id`, `workload_id`, `required_roles`, `route_id`, `method`,
  `path_prefix`, `required_headers`, `forbidden_query_params`) and the first
  predicate that failed.
- **Side-effect-free by contract:** explain never consumes token-bucket rate
  limit tokens. `TokenBucket` gains a `would_allow()` peek (lock, compute
  tokens, no decrement) so the response can report `rate_limit_available`
  honestly. Explain performs no upstream connection, no secret lookup, no
  body collection, and writes **no** audit-ledger or replay entries — it is a
  simulation, not a gateway decision.
- Response: `{"decision": "allow|deny|rate_limited", "reason": "...",
  "risk_score": N, "risk_reason": "...", "rules_evaluated": N,
  "trace": [{"rule_index": 0, "org_id": "...", "route_id": "...",
             "matched": [...], "first_failure": "method|null"}]}` with the
  trace capped (first 64 rules) to bound response size.

### 3. Deterministic Risk Scoring (`INV-30`)

`record_request*` computes a `risk_score: u8` (0–100) and `risk_reason:
&'static str` from `(decision, status)` — deliberately coarse and fully
deterministic, no ML, no state:

| decision | status | score | reason |
|---|---|---|---|
| `ALLOWED` | < 500 | 5 | `allowed` |
| `ALLOWED` | ≥ 500 | 40 | `upstream_error` |
| `BLOCKED` | 401 | 80 | `authentication_failure` |
| `BLOCKED` | 403 | 75 | `policy_denied` |
| `BLOCKED` | 413 | 65 | `payload_limit` |
| `BLOCKED` | other | 70 | `blocked` |
| `RATE_LIMITED` | any | 50 | `rate_limited` |
| other | any | 60 | `gateway_error` |

- `risk_score`/`risk_reason` become fields on `AuditChainEntry` and are
  **included in the SHA-256 hash payload**, preserving INV-16 tamper-evidence
  over the complete decision record. The ledger is in-memory only, so the hash
  evolution is version-safe.
- Risk score is exported in OTLP events, returned by the explain endpoint, and
  surfaced in `/_edgegate/admin/audit` JSON. This is a *prioritization signal
  for operators*, not a detection claim — scores are rule-derived, documented,
  and reproducible.

## Alternatives Considered

1. **Full OpenTelemetry SDK (`opentelemetry` + `opentelemetry-otlp` crates):**
   Rejected for slice 1 — pulls a large dependency tree (tonic/prost for gRPC,
   or reqwest for HTTP) against the project's minimal-dependency posture.
   OTLP/HTTP JSON achieves collector compatibility with ~150 lines of
   `serde_json` payload construction. Revisit if trace/span export is needed.
2. **Webhook/generic JSON POST instead of OTLP:** Simpler, but forces every
   consumer to write a custom parser; OTLP/HTTP JSON is the vendor-neutral
   standard and is accepted by the OTel Collector, Datadog, Grafana, etc.
3. **CEL/Rego policy language now:** Deferred — the explain/dry-run substrate
   built here is the prerequisite; a new policy language is a separate ADR
   with its own sandboxing analysis.
4. **Blocking export with retry/backoff:** Rejected — violates the wait-free
   hot-path invariant and couples data-plane availability to collector
   availability. Lossy-with-counter is the correct trade for security
   telemetry at this layer.
5. **Risk scoring with per-workload state (e.g., deny streaks):** Deferred —
   requires new state, windows, and eviction policy; the stateless
   decision-derived score ships first and is honest about its limits.

## Consequences & Failure Modes

### Positive Consequences
- EdgeGate decisions become consumable by any OTLP/HTTP JSON-capable collector
  — the prerequisite for SIEM correlation, alerting, and detection engineering.
- Operators can dry-run policies and read per-rule explanations — the
  foundation for policy-as-code UX and future policy bundles.
- Every audit event now carries an explainable risk score, enabling
  prioritization without claiming detection accuracy.
- Zero new heavy dependencies; hot path remains allocation-light (`try_send`
  of a small struct).

### Failure Modes & Mitigations
- **Collector overload / slow egress:** bounded queue + drop counter +
  `warn`-level logging; data plane unaffected by construction.
- **Explain endpoint abuse:** admin-token gated, read-only, rate-limit peek
  does not consume tokens, response trace capped at 64 rules.
- **Risk score misuse:** documented as prioritization signal, not detection;
  scores are deterministic functions of recorded fields (reproducible).
- **Hash-chain format change:** safe because the ledger is in-memory and
  per-process; `verify_audit_json` is updated in lockstep and tested.
- **Exported data leakage:** `ExportEvent` reuses only INV-11-sanitized fields;
  a unit test asserts the serialized payload contains no header/body-shaped
  keys.

## Test Plan

- Unit: risk-score table exhaustive over (decision, status) space; explain
  trace correctness per predicate; `would_allow` non-consumption; OTLP JSON
  payload shape; queue drop counter.
- Integration: `POST /_edgegate/admin/policy/explain` allow/deny/rate-limit
  paths; export task delivers batched events to a local HTTP server; export
  failure increments counter without affecting requests; hot reload picks up
  new endpoint.
- Adversarial: explain cannot leak secrets (synthetic identity has no secret
  refs resolved); export payload contains no `authorization`, `cookie`, or
  body fields.
