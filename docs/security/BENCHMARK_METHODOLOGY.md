# Security Benchmark Methodology

EdgeGate's trust-moat claims (enforcement latency, audit overhead, policy-eval
cost) must be backed by reproducible measurements — per `AGENTS.md`, **no
benchmark numbers may be published without running the harness on the target
hardware and recording the environment**.

## Harness

`benches/security_bench.rs` — a zero-dependency `harness = false` bench binary
(no Criterion, no flaky statistical frameworks). It measures per-call
nanoseconds with `std::time::Instant`, fixed iteration counts, a 5% warmup, and
reports `mean / p50 / p95 / p99 / p999 / min / max`.

```bash
# Default: 200,000 iterations per benchmark (~seconds in release)
cargo bench --bench security_bench

# Longer run for stable tails
EDGEGATE_BENCH_ITERS=1000000 cargo bench --bench security_bench
```

## What is measured

| Benchmark | Invariant | What it proves |
|---|---|---|
| `validate_request_path` (clean / adversarial) | INV-01 | Pre-policy path validation cost on the hot path |
| `authenticate` (valid / invalid token) | INV-02 | Constant-time SHA-256 token verification cost |
| `policy evaluate` (allow / deny @ 64 rules) | INV-04 | Default-deny rule-scan cost, incl. full-table deny |
| `policy explain` (dry-run trace) | INV-28 | Admin-only explain cost — must stay off hot path |
| `score_decision_risk` | INV-30 | Risk scoring is effectively free |
| `audit record_request` | INV-16 | Hash-chained ledger append incl. SHA-256 + mutex |
| `to_prometheus` render | — | Metrics endpoint serialization cost |

## Reporting rules

1. **Record the environment** with every published table: `rustc --version`,
   CPU model, OS, `cargo --version`, and the `EDGEGATE_BENCH_ITERS` value.
2. **Prefer p50/p99 over mean** — `Instant::now()` overhead and scheduler
   noise dominate the mean under virtualization; tails matter for SLO claims.
3. **Compare like-for-like**: same iteration count, same machine class,
   release (`--release`) profile only. `cargo bench` already builds release.
4. **Never extrapolate** microbench numbers to end-to-end latency claims —
   these measure isolated control costs, not full request throughput.
5. Re-run after any change touching `src/policy.rs`, `src/auth.rs`,
   `src/router.rs`, or `src/telemetry.rs` hot paths.

## Current baseline (recorded 2026-12-02)

Hardware: Apple M5 (arm64, macOS), `rustc 1.100.0`,
`EDGEGATE_BENCH_ITERS=200000`, release profile.

| Benchmark | p50 | p99 |
|---|---|---|
| validate_request_path (clean) | 125 ns | 166 ns |
| validate_request_path (adversarial) | 84 ns | 167 ns |
| authenticate (valid token) | 292 ns | 583 ns |
| authenticate (invalid token) | 375 ns | 417 ns |
| policy evaluate (allow, first rule) | 42 ns | 84 ns |
| policy evaluate (deny, 64-rule scan) | 208 ns | 334 ns |
| policy explain (dry-run) | 8.7 µs | 210 µs |
| score_decision_risk | 0 ns | 42 ns |
| audit record_request (SHA-256 chain) | 1.1 µs | 2.1 µs |
| to_prometheus render | 416 ns | 791 ns |

Reading: all per-request security controls cost **< 3 µs p99 combined** on the
measured path; the only µs-scale costs are the admin-only explain endpoint
(never on the data plane) and the audit-ledger append (~1–2 µs, mutex +
SHA-256). These are control costs only — full-proxy throughput requires a
separate load test.

## End-to-end proxy harness (`benches/proxy_bench.rs`, Milestone 24)

`cargo bench --bench proxy_bench` runs the *full* data path — TCP accept,
`X-EdgeGate-Token` auth, policy eval, upstream forward, response relay,
audit-ledger append — against a real loopback HTTP/1.1 upstream with
`EDGEGATE_BENCH_CONNECTIONS` concurrent keep-alive clients issuing
`EDGEGATE_BENCH_REQUESTS` GETs (default 20k/32, warmup 500 untimed).
Knobs: `EDGEGATE_BENCH_REQUESTS`, `EDGEGATE_BENCH_CONNECTIONS`,
`EDGEGATE_BENCH_WARMUP`. The run fails nonzero on any transport error or
non-200 response. This is the only harness allowed to support
end-to-end throughput/latency claims; per AGENTS.md, numbers below were
produced by actually running it.

### Recorded baseline (2026-12-10)

Hardware: Apple M5 (arm64, macOS), `rustc 1.100.0`, release (bench) profile,
`EDGEGATE_BENCH_REQUESTS=20000`, `EDGEGATE_BENCH_CONNECTIONS=32`,
`EDGEGATE_BENCH_WARMUP=500`, loopback only.

| Metric | Value |
|---|---|
| Throughput | ~23,900 req/s |
| Latency mean | ~1,300 µs |
| Latency p50 | ~747 µs |
| Latency p95 | ~3,144 µs |
| Latency p99 | ~11,012 µs |
| Errors / non-200 | 0 / 0 |

Reading: full-path loopback latency is dominated by per-request audit
hashing, telemetry enqueue, and two TCP hops (client→proxy, proxy→upstream)
— consistent with the microbench control costs summing to only a few µs.
Loopback numbers say nothing about WAN or saturated-core behavior; treat
as a regression baseline, not a competitive claim.
