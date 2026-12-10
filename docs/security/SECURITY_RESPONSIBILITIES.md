# EdgeGate Security Responsibilities — Audit (v1.1.1 baseline)

Status: audit of shipped behavior as of `v1.1.1` + brand docs (`ed16943`).
Scope: what EdgeGate **is** responsible for enforcing, what it explicitly is
**not**, and where the "security intelligence / trust moat" program can
legitimately expand without overclaiming.

This document complements `docs/THREAT_MODEL.md` (milestone-scoped threat
analysis) and `SECURITY.md` (INV-01–INV-36 invariant registry). It exists to
pin the trust boundary **before** any new security-intelligence surface is
built, per program directive.

---

## 1. What EdgeGate is

A single-binary, zero-secret Layer 7 reverse proxy and AI-workload gateway
(Rust, `tokio`, `hyper`, `rustls`). Untrusted workloads (AI agents, sandboxes,
Boxlet microVMs) call explicitly authorized HTTP/1.1, HTTP/2, and HTTPS
upstreams **without holding upstream credentials or unrestricted egress**.

## 2. Exact security responsibilities (enforced today)

Organized by boundary. Every item is backed by an INV-* invariant, code, and
tests (`tests/adversarial_security.rs`, `tests/milestone*.rs`).

### 2.1 Inbound request integrity
- **Path validation before policy** (INV-01): rejects dot-segments, encoded
  traversal, backslashes, `%00`, control chars, `//`, non-`/` prefixes → `400`.
- **Workload authentication** (INV-02/03): SHA-256 pre-hashed bearer tokens
  with constant-time compare + dual-token rollover; zero-token transport-bound
  identity on per-sandbox Unix sockets; optional inbound mTLS client-cert
  verification (INV-24).
- **Default-deny authorization** (INV-04/05/15/17/22): `(org_id, workload_id,
  roles, route, method, path_prefix, required_headers, forbidden_query_params,
  allowed_jsonrpc_methods)` matching; segment-boundary-safe prefixes.
- **Payload & concurrency bounds** (INV-10/20): `max_request_body_bytes`,
  `max_response_body_bytes` (trailer-preserving), per-rule token buckets,
  per-workload bulkhead semaphores held for stream lifetime.

### 2.2 Outbound credential & egress control
- **Secret injection at the choke point** (INV-03/05): org-scoped secrets
  injected only after policy allow; `SecretValue` zeroizes on drop; redacted
  `Debug`/`Display`.
- **Header smuggling prevention** (INV-06): strips workload token,
  `Proxy-Authorization`, RFC 9110 hop-by-hop + `Connection`-listed headers,
  caller-forged signature/`x-amz-*`/`Authorization` headers; rewrites `Host`.
- **SSRF / DNS-rebinding defense** (INV-07): resolve-validate-connect with
  private/loopback/link-local/metadata/CGNAT/ULA/IPv4-mapped-IPv6 blocklist;
  `allow_private_ip` escape hatch for fixtures.
- **Redirect & reflection safety** (INV-08/12): never follows `3xx`; optional
  response credential-reflection guard → `502`.
- **Egress DLP** (INV-19): per-rule `blocked_body_substrings` on bounded
  request payloads → `403`.
- **Request integrity signing** (INV-23/25): HMAC-SHA256 request signing and
  AWS SigV4 for S3/Bedrock/DynamoDB/R2/MinIO, backed by TTL-enforced secrets.

### 2.3 Availability & isolation
- **Circuit breakers** (INV-10): 3-state `Closed→Open→HalfOpen`, single probe.
- **Idempotent-only retries** (INV-13): retries safe methods only.
- **Stream isolation** (INV-09): `PooledBody` returns connections to the pool
  only after clean EOF; dirty sockets dropped — no cross-tenant reuse.
- **Outbound mTLS** (INV-18): pool-scoped client certs, key material never
  exposed to workloads.
- **CORS governance** (INV-27): strict origin allowlists, preflight
  short-circuit, no wildcard+credentials.

### 2.4 Auditability & evidence
- **Hash-chained audit ledger** (INV-16): SHA-256 `prev_hash→entry_hash` over
  every gateway decision; `audit_chain_valid` metric; admin-gated verify.
- **Secret-free telemetry** (INV-11): structured JSON logs, Prometheus
  exposition, sanitized `/_edgegate/replay` flight recorder — never headers,
  bodies, or credentials.
- **Admin control plane** (INV-16/26): constant-time admin token (fail-closed
  when unset), hot reload, secret rotation, audit verify, WCAG 2.1 AA console
  with strict CSP.
- **Supply chain (partial)**: `cargo audit` in CI; multi-arch release builds.

## 3. What EdgeGate is explicitly NOT responsible for

- **Kernel/container/VM escape** — runtime/hypervisor boundary.
- **Direct egress bypass** — enforced by network topology (`internal: true`
  nets, UDS mounts), not by EdgeGate itself.
- **Obfuscated credential reflection** — byte-pattern guard cannot catch
  encoded/encrypted echoes (documented residual risk).
- **Upstream API quota consumption** — authorized workloads still consume
  upstream quota within their rate limits.
- **Identity proof beyond configured credentials** — EdgeGate authenticates
  *tokens/certificates it is configured with*; it does not verify workload
  provenance (no SPIFFE, no attestation). JWT bearer auth (`INV-36`) accepts
  IdP-issued tokens but with a symmetric HS256 secret — it proves possession
  of a configured credential, not workload provenance.
- **Content-level threat detection** — DLP is substring matching on bounded
  bodies; there is no malware scanning, no semantic analysis, no threat-intel
  feed correlation.

## 4. Gap analysis vs. the trust-moat program

| Program goal | Current state | Honest gap |
|---|---|---|
| Policy-as-code enforcement | TOML config, hot reload, default-deny, 36 invariants, read-only policy explain/dry-run (`INV-28`), reload-time policy diff + change history (`INV-31`), verified SHA-256-pinned reusable policy packs with provenance (`INV-33`), candidate-config dry-run + semantic diff preview (`INV-34`), deny-precedence carve-out rules + forbidden-header predicates (`INV-35`) | No CEL/Rego-style expressive language (deny rules + header/query predicates only), no cryptographic pack *signing* (hash pinning verifies integrity against a config-supplied digest, not authenticity — no signing key exists), dry-run diffs policies only (workloads/routes/secrets changes are not diffed) |
| Identity-aware access | Static tokens + rollover, UDS binding, inbound mTLS, RBAC roles, HS256 JWT bearer auth with iss/aud/sub/exp/nbf validation and optional IdP `roles` claim (`INV-36`, ADR-013) | No asymmetric JWT (RS256/ES256), no JWKS fetching/OIDC discovery, no SPIFFE/SVID attestation, no token revocation (expiry-only), roles-in-JWT is bearer-trust not proof of provenance |
| Dependency intelligence | `cargo audit` in CI only | Nothing at runtime: no upstream dependency/reputation scoring, no egress destination risk, no response-header version detection, no SBOM/signing story beyond release artifacts |
| Authorized threat telemetry | Hash-chained audit, replay buffer, Prometheus, JSON logs, OTLP/HTTP JSON export (`INV-29`), detection-event taxonomy + severity tiers + signed webhook egress (`INV-32`, `[telemetry.webhook]`), threshold alert correlation rules (`INV-37`, `[[telemetry.alerts]]`) | No syslog/SIEM-native egress beyond OTLP+webhook, correlation is in-memory threshold-only (windows reset on reload/restart, no anomaly detection), audit chain is local-only (export is lossy-by-design) |
| Risk prioritization | Deterministic `(decision, status) → (score, reason)` scoring on every audit event and OTLP attribute (`INV-30`) | No per-workload/route/destination risk aggregation, no behavioral baselines, no ML — scores are triage signals, not detections |
| Secure integration patterns | CLI (`status`/`replay`/`audit`), admin API, console, Docker demo | No plugin/extension model, no published policy schema/OpenAPI, no IaC provider (Terraform), no GA SDK |
| Evidence-backed reporting | Invariant registry, adversarial tests, audit-chain verification, benchmark harness + methodology, verifiable org security-history export (`INV-31`) | No control-mapping (NIST/SOC 2/ISO), no automated evidence collection, no published eval results, no cryptographic signing of exports (manifest hash is integrity, not authenticity) |
| Security evaluation framework | `adversarial_security.rs`, milestone tests, docker-compose demo, deterministic security microbench harness (`benches/security_bench.rs`), labeled-corpus eval for path validation / DLP / JSON-RPC guards / policy decisions / event taxonomy / rate limiting (`evals/datasets/`, `tests/milestone16+21+22`, `docs/security/EVALUATION.md`) with CI regression gate (`evals/baseline.json`), end-to-end loopback throughput/latency harness (`benches/proxy_bench.rs`) | Corpora are small and hand-labeled, e2e harness is loopback-only (no WAN/saturation modeling), gate enforces non-regression not absolute thresholds |
| Verified policy library / plugins / deployment profiles / org history | Hash-pinned policy packs (`INV-33`) + verifiable org security-history export (`INV-31`) | No published/first-party pack catalog, no pack signing keys, no plugin/extension model, no IaC provider, no deployment profiles |
| Benchmarks (FP rate, detection accuracy, enforcement latency, remediation time, overhead) | Latency claims exist in docs; no reproducible harness | Need deterministic bench suite + published methodology before any claim |

## 5. Proposed sequencing principle

The moat is built on **detection quality + trustworthy operations + policy
intelligence + ecosystem adoption** — in that dependency order:

1. **Trustworthy operations first**: telemetry export (OTLP), policy explain/
   dry-run, risk-scored audit events. Everything else depends on being able to
   *see and explain* decisions.
2. **Policy intelligence**: expressive-but-bounded policy language, versioned
   policy bundles, org security history (audit export).
3. **Identity depth**: JWT bearer auth shipped (`INV-36`, HS256-only per
   ADR-013); remaining: asymmetric JWT + JWKS/OIDC discovery, SPIFFE/SVID,
   revocation — each needs its own ADR.
4. **Evaluation framework**: deterministic benchmarks + labeled datasets
   *before* any detection-quality claims.
5. **Ecosystem**: verified policy packs, deployment profiles, integration
   plugins — only after 1–4 prove the core.

Non-negotiables carried forward: no security guarantees or certifications that
have not been independently established; every new enforcement surface gets an
INV-* entry, adversarial tests, and an ADR.
