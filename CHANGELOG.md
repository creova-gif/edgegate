# Changelog

All notable changes to EdgeGate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added — End-to-End Proxy Benchmark Harness (Milestone 24)
- **`benches/proxy_bench.rs`:** `cargo bench --bench proxy_bench` measures the full data path (TCP accept → auth → policy → upstream forward → response relay → audit append) against a real loopback upstream with configurable connections/requests/warmup (`EDGEGATE_BENCH_*` env knobs). Reports throughput and latency mean/p50/p95/p99/p999; exits nonzero on any transport error or non-200. Loopback-lab baseline recorded in `docs/security/BENCHMARK_METHODOLOGY.md` (~23.9k req/s, p50 ~747 µs, 32 conns, Apple M5).

### Added — Alert Correlation Rules (Milestone 23, INV-37)
- **`[[telemetry.alerts]]` correlation rules:** threshold-over-window alerting over the INV-32 event taxonomy. A rule fires one synthetic `alert`-class `ExportEvent` (severity `error`) per tumbling window when `threshold` matching `event_class` events arrive within `window_secs`, suppressed by `cooldown_secs`. Alerts ride the existing export channel to OTLP and webhook sinks — no new egress surface.
- **Compile-time validation:** max 64 rules, unique names, `threshold`/`window_secs` >= 1, `deny_unknown_fields`, and `event_class = "alert"` rejected (no alert-on-alert recursion). Rules hot-reload with the config snapshot; correlation windows reset on reload and restart (state is in-memory only).
- **Observability:** `edgegate_alerts_fired_total` counter in telemetry JSON and Prometheus output.

### Added — Security Intelligence (Milestone 13, ADR-012)
- **Read-Only Policy Explain / Dry-Run (`INV-28`):**
  - New admin endpoint `POST /_edgegate/admin/policy/explain` (gated by `X-EdgeGate-Admin-Token`) returns the policy decision, rules evaluated, a bounded per-rule predicate trace (`matched`, `first_failure`, non-consuming `rate_limit_available`), and a deterministic risk score.
  - `PolicyEngine::explain_request` performs zero token consumption, zero upstream connections, and zero secret resolution — dry-run is provably side-effect free.
- **OTLP/HTTP JSON Security Telemetry Export (`INV-29`):**
  - Optional `[telemetry.otlp]` config exports sanitized security events to any OTLP logs collector (`{endpoint}/v1/logs`) with configurable `batch_size`, `event_queue_capacity`, `flush_interval_ms`, and literal headers; TLS supported via webpki roots.
  - Data-plane cost is a single non-blocking `try_send` into a bounded channel; export is lossy-by-design and never blocks request handling. Observable via `edgegate_telemetry_export_{dropped,failures}_total`.
- **Deterministic Explainable Risk Scoring (`INV-30`):**
  - Every gateway decision is scored by `score_decision_risk(decision, status)` → `(risk_score 0-100, risk_reason)`; scores are embedded in the hash-chained audit ledger and OTLP export attributes for operator prioritization.
- **Security Microbenchmark Harness (`benches/security_bench.rs`):**
  - Zero-dependency `cargo bench` harness measuring per-call cost of INV-01 path validation, INV-02 token auth, INV-04 policy evaluation, INV-28 explain, INV-16 audit-chain append, and INV-30 risk scoring, with p50/p95/p99/p999 reporting.
  - Methodology and reporting rules in `docs/security/BENCHMARK_METHODOLOGY.md`; baseline recorded on Apple M5 / rustc 1.100.0.
- **Policy-Change Provenance & Org Security History (`INV-31`):**
  - Hot reloads now diff compiled policy rule sets via canonical fingerprints and record bounded `(config_generation, added, removed)` history.
  - New `GET /_edgegate/admin/audit/export` endpoint serves a self-contained, offline-verifiable `edgegate-security-history/1` bundle (audit ledger + policy history + `manifest_sha256`).
- **Detection-Event Taxonomy & Signed Webhook Egress (`INV-32`):**
  - Every exported security event now carries a deterministic `event_class` (`allowed`, `auth_failure`, `policy_denied`, `payload_limit`, `rate_limited`, `upstream_error`, `gateway_error`, `blocked`) and `severity` (`info`/`warn`/`error`) derived from the decision and `INV-30` risk score — a notification-routing taxonomy, not a detection claim.
  - New `[telemetry.webhook]` config POSTs severity-gated (`min_severity`, default `warn`) event batches to an operator URL with optional headers and optional HMAC-SHA256 signing via `secret_env` (`X-EdgeGate-Signature`/`X-EdgeGate-Timestamp`); lossy buffering is observable via `edgegate_telemetry_webhook_{dropped,failures}_total`.
- **Security Evaluation Framework v0 (Milestone 16):**
  - Labeled JSONL corpora under `evals/datasets/` measure false-positive/false-negative rates for the path validator (`INV-01`), egress DLP guard, and JSON-RPC method allowlist (`INV-22`) via shared pure predicates in `src/guards.rs`.
- **Evaluation Regression Gate (Milestone 21):**
  - `evals/baseline.json` records accepted confusion matrices; `tests/milestone21_eval_gating.rs` fails CI on any FN/FP increase, corpus row-count change, dataset drift, or schema violation. Baseline regeneration is explicit (`EDGEGATE_UPDATE_EVAL_BASELINE=1`) so detector/corpus changes require a reviewed diff. Shared harness extracted to `tests/common/mod.rs`.
  - `tests/milestone16_evaluation_framework.rs` computes confusion matrices (precision/recall/F1/FPR), asserts zero false negatives on labeled attacks, and prints metrics; methodology + baseline in `docs/security/EVALUATION.md`. First run caught and fixed a real gap: `=`-only DLP patterns missed JSON-shaped secrets.
- **Verified Policy Packs (`INV-33`):**
  - New `[[policy_packs]]` config merges reusable `[[policies]]` bundles from external TOML files, pinned by mandatory SHA-256 and restricted to a strict policies-only schema; any hash mismatch, missing file, duplicate name, or invalid rule fails the whole config closed.
  - Pack paths resolve relative to the config file's directory; compiled rules carry `source_pack` provenance visible in policy-explain traces, and pack manifests are retained on `CompiledConfig.policy_packs`.
  - `PolicyRuleConfig` now uses `deny_unknown_fields` everywhere — a typo'd predicate (e.g. `raete_limit_rps`) fails compilation instead of silently weakening a policy.
- **Policy Dry-Run & Diff Preview (`INV-34`):**
  - New admin endpoint `POST /_edgegate/admin/policy/dry_run` compiles a candidate TOML config in-memory and returns validity + compile errors, or the semantic policy diff vs. live (`added`/`removed` canonical fingerprints, unchanged count, pack manifests) — read-only, nothing applied, capped at 200 diff entries with a truncation flag.
- **Expressive Policy Predicates — Deny Rules & Forbidden Headers (`INV-35`):**
  - `[[policies]]` gains `action = "deny"` with **deny-precedence**: any fully-matching deny rule denies the request regardless of declaration order, enabling carve-outs (e.g. allow `/v1/*` except `/v1/admin/*`) that were previously impossible under first-match-wins. Deny rules may not set allow-side-effect fields (`rate_limit_*`, `max_body_bytes`, `blocked_body_substrings`, `allowed_jsonrpc_methods`) — compile fails closed.
  - New `forbidden_headers` predicate blocks requests carrying listed header names (case-insensitive), on both allow and deny rules.
  - `action` and `forbidden_headers` are part of `CompiledPolicyRule::fingerprint()`, so dry-run diffs (`INV-34`) and reload history (`INV-31`) reflect them; `explain_request` (`INV-28`) evaluates deny rules first and reports `explicit-deny` decisions with per-rule traces.
- **Workload JWT Bearer Authentication (`INV-36`, ADR-013):**
  - `[[workloads]]` accepts `jwt = { issuer, audience, secret_env }` enabling `Authorization: Bearer <jwt>` auth alongside static tokens (token header wins when both present). HS256-only with strict `iss`/`aud`/`sub`/`exp`/`nbf` validation, 30s clock-skew leeway, and constant-time signature verification; `alg` must be exactly `"HS256"` so alg-confusion is impossible.
  - Secret resolves from `secret_env` at compile into a `Zeroizing` wrapper; JWT-only workloads need no static token; duplicate JWT `workload_id`s and `secondary_token`-without-primary fail compilation. Optional `roles` claim replaces config roles (IdP is source of truth). No JWKS/RS256/SPIFFE/revocation in v0 — documented in ADR-013.
- **Eval Coverage Expansion (Milestone 22):**
  - Two new labeled corpora close the biggest unmeasured surfaces: `policy_decisions.jsonl` (38 cases) exercises the real `DefaultDenyPolicyEngine` against a fixture policy set covering org/workload scoping, RBAC, method/path-prefix boundaries, required/forbidden headers, forbidden query params, cross-tenant isolation, and `INV-35` deny carve-outs; `event_taxonomy.jsonl` (25 cases) pins the `INV-30`/`INV-32` `(event_class, severity)` mapping including boundary statuses.
  - `evals/baseline.json` regenerated with all five datasets; the Milestone 21 gate now enforces non-regression on policy decisions and taxonomy classification too. First taxonomy run caught a real labeling subtlety: only `401` reaches `error` severity — `403`/`413`/generic blocked score 65–75 → `warn`.
- **Rate-Limit Eval Corpus (Milestone 22 cont.):**
  - `rate_limiting.jsonl` (29 ordered steps) is the first time-dependent corpus: rows share one engine and advance a simulated clock (`advance_ms`) via the new `#[doc(hidden)]` `DefaultDenyPolicyEngine::evaluate_request_at`, making token-bucket refill deterministic. Covers burst drain, fractional refill, capacity cap, per-rule bucket isolation, per-rule (not per-workload) bucket sharing, workload-scoped rules, and deny paths that must not consume tokens. `TokenBucket` now takes an explicit timestamp internally; the hot path still uses `Instant::now()`.

---

## [1.1.1] - 2026-11-26

EdgeGate `v1.1.1` delivers enterprise hardening and production reliability updates across release automation, secret rotation parsing, AWS SigV4 cloud signing, connection pool cache invalidation, CORS compliance, and operator CLI administration.

### Added
- **Multi-Architecture Release CI on `macos-latest` (`.github/workflows/release.yml`):**
  - Updated release build matrix to use `macos-latest` for native Apple Silicon (`aarch64-apple-darwin`) compilation, replacing retired `macos-14` runners.
- **Operator CLI `--admin-token` Support (`edgegate status`, `edgegate replay`):**
  - Added `--admin-token` CLI flag support across `edgegate status` and `edgegate replay` subcommands, enabling authenticated inspection against multi-tenant gateways configured with `protect_observability = true`.

### Fixed & Hardened
- **Lossless `serde_json` Secret Rotation Parsing (`POST /_edgegate/admin/secrets/rotate`):**
  - Upgraded secret rotation payload parsing to lossless `serde_json` deserialization, preserving verbatim special characters, quotes (`"`), colons (`:`), and backslashes (`\`) without delimiter corruption.
- **AWS SigV4 Signing Hardening (`INV-25`, `[routes.aws_sigv4]`):**
  - Enforced RFC 3986 URI and query-parameter canonical percent-encoding.
  - Stripped all incoming caller-forged `x-amz-*` headers, `Authorization`, `x-amz-date`, and `x-amz-content-sha256` fail-closed prior to signing.
  - Hardened signing safety across traffic shadowing and idempotent retry dispatches, ensuring unique timestamps and payload hashes per transmission.
- **`allow_private_ip` Warm-Pool Invalidation & Per-Pool DNS TTL Age Checks:**
  - Evicted and invalidated warm connection pool slots when hot reload toggles `allow_private_ip` from `true` to `false`, preventing warm socket reuse to blocked private/loopback IPs.
  - Enforced per-pool `dns_cache_ttl_ms` age checks and bounded cache expiration.
- **CORS Standards Compliance (`INV-27`, `[routes.cors]`):**
  - Enforced `Vary: Origin` response header presence across all CORS evaluations.
  - Attached matching CORS headers to error responses (e.g. `401`, `403`, `404`) for authorized origins.

---

## [1.1.0] - 2026-11-26

EdgeGate `v1.1.0` introduces enterprise scalability, inbound mutual TLS (mTLS), native AWS Signature Version 4 (SigV4) cloud request signing, wait-free hot-path concurrency, warm connection pool reuse across hot reloads, and multi-platform release distribution.

### Added
- **Embedded WCAG 2.1 AA+ Operator Control-Plane Web Console (`INV-26`, `GET /_edgegate/console`, `src/console.rs`):**
  - Serves an embedded, zero-dependency, self-contained operator control-plane console compiled directly into the binary.
  - Adaptive design system supporting `prefers-color-scheme` (dark/light) with >= 7:1 contrast ratios and `prefers-reduced-motion`.
  - Accessible keyboard navigation featuring top skip-links, WAI-ARIA landmark roles (`banner`, `main`, `region`, `status`), and `aria-live="polite"` real-time telemetry announcements.
  - Hardened with strict `Content-Security-Policy` (`default-src 'none'`, `frame-ancestors 'none'`) and ephemeral in-memory admin token handling with zero persistence in `localStorage`, cookies, or browser history.
- **Route-Level CORS Preflight & Browser/MCP Interoperability (`INV-27`, `[routes.cors]`):**
  - Declarative route-level CORS policies (`allow_origins`, `allow_methods`, `allow_headers`, `expose_headers`, `allow_credentials`, `max_age_s`).
  - Strict origin validation forbidding wildcard `*` origins when credentials are enabled.
  - Zero-secret `OPTIONS` preflight short-circuiting returning `204 No Content` with `Vary: Origin` before upstream connection checkout or secret injection.
- **W3C `tracestate` Distributed Tracing Interoperability (`src/router.rs`):**
  - Full W3C Trace Context Level 1 validation ensuring `tracestate` contains only printable ASCII, `<= 512` bytes, and `<= 32` `key=value` list members.
  - Upstream and shadow propagation alongside `traceparent` for OpenTelemetry, Datadog, Jaeger, and AWS X-Ray context tracing.
- **Inbound Mutual TLS (`mTLS`) Client Verification (`INV-24`, `[server.tls]`):**
  - Added `client_ca_cert_pem` and `client_ca_cert_path` to `[server.tls]` configuration.
  - Enforces hardware/sidecar X.509 client certificate validation at the inbound TLS listener via `rustls::server::WebPkiClientVerifier`.
  - Added `--client-cert` and `--client-key` CLI options to `edgegate status`, `edgegate replay`, and `edgegate audit` to authenticate against mTLS-protected gateways.
- **Outbound AWS Signature Version 4 (`SigV4`) Cloud Request Signing (`INV-25`, `[routes.aws_sigv4]`):**
  - Native zero-secret canonical AWS SigV4 request signing (`AWS4-HMAC-SHA256`, `x-amz-date`, `x-amz-content-sha256`) for Amazon S3, Amazon Bedrock, DynamoDB, Cloudflare R2, and MinIO backends.
  - Organization-scoped secret resolution for AWS access keys and secret keys with fail-closed TTL enforcement (`INV-14`).
  - Automatic stripping of caller-forged `Authorization` and `x-amz-*` headers prior to signing.
  - Compile-time validation preventing conflicting `credential`, `request_signing`, and `aws_sigv4` definitions on the same route.
  - Added telemetry counter `aws_sigv4_signed_requests_total` (`edgegate_aws_sigv4_signed_requests_total`).
- **Wait-Free Hot-Path Concurrency & Warm Pool Reuse across Live Hot Reloads:**
  - Migrated `SecretProvider::get_secret` and workload bulkhead lookups to lock-free `ArcSwap` pointers, eliminating `Mutex` lock contention under heavy multi-core load.
  - Added configurable `dns_cache_ttl_ms` on `[server]` for bounded caching of SSRF-validated upstream socket addresses.
  - Enabled warm `UpstreamSlot` connection pool reuse across atomic `ArcSwap` configuration reloads, preserving active HTTP/2 multiplexed connections and idle HTTP/1.1 pools.
- **Optional Observability Endpoint Authentication (`protect_observability`):**
  - Added `protect_observability = true` on `[server]` to restrict `GET /_edgegate/metrics` and `GET /_edgegate/replay` behind constant-time `X-EdgeGate-Admin-Token` authentication in multi-tenant environments.
  - `GET /_edgegate/healthz` remains unauthenticated for orchestrator (Kubernetes, Nomad) liveness/readiness probes.
- **HTTP/2 Response Trailer Credential-Reflection Scanning (`INV-12` Hardening):**
  - Hardened `block_secret_reflection = true` to scan HTTP/2 response trailers (`BufferedBodyWithTrailers`) for reflected credentials, dropping trailers and failing closed with `502 Bad Gateway` if matched.
- **Multi-Platform Release CI & Packaging Matrix:**
  - Upgraded `.github/workflows/release.yml` with a 2-target build matrix (`x86_64-unknown-linux-gnu` on `ubuntu-latest` and `aarch64-apple-darwin` on `macos-14`).
  - Added automated publication of unified `SHA256SUMS` covering Linux and macOS release archives.

### Performance
- **Measured 2.36x Throughput Gain & -50.9% p95 Latency Reduction:**
  - Upstream keep-alive benchmarking via `cargo run --release --example bench` (32 concurrent workers × 500 requests = 16,000 requests on Apple Silicon loopback) demonstrated:
    - Gateway throughput increased from `27,458.3 req/s` (`v1.0.0`) to **`64,854.4 req/s`** (**`2.36x` / `+136.2%` gain**).
    - Gateway `p95` latency dropped from `1,300 µs` to **`692 µs`** (**`-50.9%` reduction**).
    - Added EdgeGate `p95` overhead reduced from `+906 µs` down to **`+445 µs`** (`0.445 ms`).
  - Achieved by resolving `PooledBody` HTTP/1.1 keep-alive EOF return conditions, eliminating hot-path `Mutex` contention via wait-free `ArcSwap` pointers, and deploying SSRF-validated DNS caching.

### Changed
- Standardized minimum supported Rust toolchain prerequisite to Rust 1.85+ across documentation, Dockerfiles, and CI configurations.

---

## [1.0.0] - 2026-11-26

EdgeGate `v1.0.0` marks General Availability (GA) as a production-grade, panic-free Layer 7 zero-secret reverse proxy and AI workload gateway. This release completes the GA hardening milestone with cryptographic outbound request signing, end-to-end stream-lifetime concurrency bulkheads, graceful draining guards, trailer-preserving response caps, and strict JSON-RPC 2.0 conformance.

### Added
- **Outbound Cryptographic Request Signing (`INV-23`, `[routes.request_signing]`):**
  - Pure-Rust RFC 2104 HMAC-SHA256 request signing over incoming request payloads.
  - Automatically generates and attaches `X-EdgeGate-Timestamp: <unix_seconds>` and `X-EdgeGate-Signature-256: sha256=<hex_digest>` computed over `<unix_seconds>.<raw_body>`.
  - Backed by organization-scoped `SecretProvider` with live TTL rotation and expiry validation.
  - Fail-closed stripping of any untrusted or forged caller-supplied `X-EdgeGate-*` timestamp/signature headers prior to signing.
  - Added telemetry counters `signed_requests_total` and Prometheus `edgegate_signed_requests_total`.
- **Stream-Lifetime Workload Bulkhead & Graceful Drain Guards (`INV-20` Hardening):**
  - Atomic CAS per-workload active concurrency counters (`Arc<AtomicUsize>`) preserved across live `ArcSwap` hot reloads.
  - RAII `GuardedResponseBody` holding both `WorkloadBulkheadGuard` and `InFlightGuard` until streaming response EOF or stream drop, guaranteeing Server-Sent Events (SSE), gRPC streams, and chunked HTTP/2 transfers cannot escape concurrency limits or shutdown drain cycles.
- **Strict JSON-RPC 2.0 Envelope & Empty-Allowlist Enforcement (`INV-22` Hardening):**
  - Deep validation verifying `"jsonrpc": "2.0"` envelope compliance.
  - Explicit fail-closed rejection (`403 Forbidden`) when `allowed_jsonrpc_methods` is declared as an empty list (`[]`).
  - RFC 8259-compliant validation across both single object calls and JSON-RPC batch arrays.
- **Circuit-Breaker Isolation for Response Cap Overflow (`INV-21` Hardening):**
  - Immediate upstream connection abort on `max_response_body_bytes` overflow while scrubbing trailing HTTP/2 headers.
  - Upstream backend connection ejection without triggering erroneous circuit breaker failure penalties against healthy upstream endpoints.
- **CLI Cleartext Remote HTTP Admin-Token Protection:**
  - `edgegate audit` proactively rejects transmitting admin tokens over non-loopback cleartext HTTP URLs unless explicit HTTPS or loopback (`127.0.0.1` / `::1`) is targeted.
- **Open-Source Repository Infrastructure & Community Governance:**
  - Added structured GitHub Issue Forms (`bug_report.yml`, `feature_request.yml`, `config.yml`).
  - Added standardized Pull Request template (`PULL_REQUEST_TEMPLATE.md`) enforcing zero `.unwrap()`/`.expect()`, poisoned lock recovery, and ADR compliance.
  - Added visual security verification console asset (`docs/assets/edgegate-console.svg`).

### Changed
- Promoted all remaining experimental API interfaces and configuration schemas to stable `v1.0.0` GA status.
- Standardized error mapping for bulkhead and rate limit rejections with standard `Retry-After: 1` headers.

---

## [0.9.0] - 2026-11-26

### Added
- **Per-Workload Concurrency Quotas & Bulkhead Isolation (`INV-20`, `max_concurrent_requests`):**
  - Concurrency partition semaphores per `(org_id, workload_id)` across TCP workloads and Unix Domain Socket listeners.
  - Immediate `429 Too Many Requests` with `{"error":"workload concurrency limit exceeded"}` and `Retry-After: 1` upon bulkhead exhaustion.
  - Prometheus counter `edgegate_bulkhead_rejected_total`.
- **Per-Route Timeout Overrides & Response Body Size Caps (`INV-21`):**
  - Configurable `timeout_ms` route overrides overriding global `server.response_timeout_ms`.
  - Configurable `max_response_body_bytes` on streaming responses; fails closed with `502 Bad Gateway` (`{"error":"upstream response exceeded maximum allowed body size"}`).
- **JSON-RPC 2.0 / MCP Tool-Call Method Allowlists (`INV-22`, `allowed_jsonrpc_methods`):**
  - Syntactic inspection of Model Context Protocol (MCP) and JSON-RPC 2.0 payloads on single requests and batch arrays before upstream checkout.
  - Enforces `403 Forbidden` (`{"error":"unauthorized JSON-RPC method: <name>"}`) on unapproved methods.
- **Active HTTP/2 mTLS Health Probes:** Proactive multiplexed `h2` ping and GET probes for HTTP/2 backends.
- **HTTP/2 Trailer Scrubbing:** Hardened response pipeline scrubbing forbidden or sensitive header names emitted in HTTP/2 trailing frames.
- **Hardened Operator CLI (`edgegate audit`):** Added verified HTTPS via `--ca-cert` and automated secret injection via `EDGEGATE_ADMIN_TOKEN`.

---

## [0.8.0] - 2026-11-26

### Added
- **Outbound Mutual TLS (`INV-18`, `[upstreams.mtls]`):**
  - Client certificate and private key presentation for zero-trust upstream backends.
  - Configurable CA bundles (`ca_cert_path`) and per-upstream client cert validation.
- **Egress Data Loss Prevention Payload Guard (`INV-19`, `[routes.dlp]`):**
  - Deep inspection of outgoing request bodies against configurable regex patterns (e.g., API keys, credit cards, bearer tokens).
  - Blocked attempts fail closed with `403 Forbidden` (`{"error":"egress DLP violation: payload pattern matched"}`).
- **Programmable Response Header Hardening (`strip_response_headers`, `set_response_headers`):**
  - Strips server fingerprinting headers (`Server`, `X-Powered-By`) and injects defensive headers (`X-Content-Type-Options`, `Content-Security-Policy`).
- **Admin Pool Topology Introspection (`GET /_edgegate/admin/pools`):**
  - Real-time visibility into active connection pools, idle connections, and circuit breaker states.
- **Operator Audit CLI (`edgegate audit`):**
  - Standalone verification command to retrieve and cryptographically validate the SHA-256 audit ledger.

---

## [0.7.0] - 2026-11-26

### Added
- **Authenticated Admin Control Plane API (`/_edgegate/admin/*`):**
  - Bearer token authentication via `X-EdgeGate-Admin-Token` or `Authorization: Bearer <token>`.
  - Dedicated endpoints for configuration state, health inspection, and audit ledger access.
- **Cryptographic SHA-256 Hash-Chained Audit Ledger (`INV-16`):**
  - Tamper-evident ledger linking every gateway decision to previous record's SHA-256 digest (`genesis` -> record N).
  - Telemetry validation endpoint and verification functions.
- **Weighted Canary Load Balancing (`canary_weight`, `canary_upstream`):**
  - Deterministic traffic splitting between baseline and canary upstream instances.
- **Query Parameter & Request Body Guards (`INV-17`):**
  - `forbidden_query_params` policy matching to block illicit query strings.
  - `max_body_bytes` payload enforcement rejecting oversized requests with `413 Payload Too Large`.
- **Prometheus Latency Histograms:** Added high-resolution duration histograms for routing, proxy forwarding, and policy evaluation.

---

## [0.6.0] - 2026-11-25

### Added
- **Scoped Credential Live Rotation & TTL Expiry (`INV-14`):**
  - Background reloading of upstream credentials without process restarts.
  - Automatic expiration and eviction of credentials past their configured TTL.
- **Request-Attribute Policy Rules (`INV-15`, `required_headers`):**
  - Granular policy enforcement matching exact or regex-based HTTP request headers.
- **Dual Workload Token Rollover:**
  - Zero-downtime client credential rotation supporting active and next token pairs.
- **CLI Commands (`edgegate status`, `edgegate replay`):**
  - Interactive status inspection and ring-buffer flight-recorder replay tool.
- **Security Console Verification Demo (`examples/security_console_demo.rs`):**
  - Automated scenario suite demonstrating zero-secret injection, tenant isolation, egress DLP, and reflection defense.

---

## [0.5.0] - 2026-11-25

### Added
- **Inbound TLS 1.2 and 1.3 Termination:**
  - Pure-Rust `rustls` engine terminating TLS connections with modern cipher suites.
  - ALPN negotiation supporting `h2` and `http/1.1`.
- **Credential Reflection Guard (`INV-12`):**
  - Scans upstream response bodies and headers to detect and intercept reflected secrets, returning `502 Bad Gateway`.
- **Controlled Idempotent Failover Retries (`INV-13`):**
  - Safe, bounded retries on idempotent HTTP methods (`GET`, `HEAD`, `OPTIONS`, `PUT`, `DELETE`) across healthy pool members.
- **Graceful Shutdown & Draining:**
  - Signal-aware drain cycles allowing in-flight requests to complete before socket closure.
- **Continuous Integration Workflows:**
  - Comprehensive GitHub Actions CI matrix running formatting, clippy, unit, integration, and adversarial security suites.

---

## [0.4.0] - 2026-11-25

### Added
- **Token-Bucket Rate Limiting:**
  - Per-policy rate limiting with configurable requests-per-second (`rate_limit_rps`) and burst limits (`rate_limit_burst`).
- **W3C Distributed Tracing (`traceparent`):**
  - Seamless propagation and generation of W3C `traceparent` headers across ingress and egress boundaries.
- **Prometheus Metrics Exporter (`/_edgegate/metrics`):**
  - Real-time Prometheus metrics exposition for request counts, error rates, and latency.
- **Dual-Stack IPv4 / IPv6 SSRF Resolution:**
  - Complete DNS resolution scrubbing preventing DNS rebinding and loopback escape across IPv4 and IPv6 networks.

---

## [0.3.0] - 2026-11-24

### Added
- **HTTP/2 Support:** Inbound and outbound HTTP/2 multiplexing with pure-Rust connection management.
- **Three-State Circuit Breakers (`Closed`, `Open`, `Half-Open`):**
  - Consecutive error thresholds and cool-off intervals to isolate unhealthy upstream backends.
- **Advanced Load Balancing Strategies:**
  - `ConsistentHash` routing by tenant, header, or IP.
  - `LatencyAware` exponentially weighted moving average (EWMA) load distribution.
- **Asynchronous Traffic Shadowing:** Non-blocking fire-and-forget request mirroring to candidate backends.
- **Flight-Recorder Replay Ring Buffer:** In-memory circular buffer capturing recent failed and blocked requests for debugging.
- **Boxlet UDS Direct Attachment:** Zero-overhead Unix Domain Socket listener support for container sandboxes.

---

## [0.2.0] - 2026-11-24

### Added
- **Outbound TLS:** Secure HTTPS upstream proxying with SNI verification and custom root CA support.
- **Live Configuration Hot Reload (`ArcSwap`):**
  - Dynamic configuration reloading via SIGHUP and file-watch polling without dropping connections.
- **Static Zero-Token Unix Domain Socket Listeners:**
  - Dedicated UDS endpoints with kernel-level identity verification for local sandbox agents.
- **Role-Based Access Control (RBAC):** Policy rules enforcing specific workload roles (`required_roles`).
- **Active Health Probes:** Periodic background HTTP/1.1 health checking with automatic pool membership management.

---

## [0.1.0] - 2026-11-24

### Added
- **Initial Core L7 Reverse Proxy Architecture:**
  - High-performance asynchronous HTTP/1.1 reverse proxy built on Tokio and Hyper.
- **Cryptographic Workload Authentication:**
  - Constant-time SHA-256 token verification mapping incoming workloads to organization contexts.
- **Default-Deny Multi-Tenant Policy Engine:**
  - Strict default-deny evaluation matching method, path prefix, and tenant boundaries.
- **Zero-Secret Workload Boundary (`ZeroizeOnDrop`):**
  - Secure credential injection storing sensitive secrets in guarded memory zeroized on drop.
- **Persistent HTTP/1.1 Connection Pool:**
  - Bounded connection pooling with idle timeouts and connection limits per backend.
- **IPv4 / IPv6 Anti-SSRF Defense:**
  - Immediate blocking of loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`), private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and multicast address ranges.
