//! Deterministic security-path microbenchmark harness (`Milestone 13`).
//!
//! Measures the hot-path cost of EdgeGate's enforced security controls so
//! enforcement-overhead claims are backed by reproducible numbers instead of
//! vibes. Run with:
//!
//! ```bash
//! cargo bench --bench security_bench
//! EDGEGATE_BENCH_ITERS=1000000 cargo bench --bench security_bench  # longer run
//! ```
//!
//! Methodology and reporting rules: `docs/security/BENCHMARK_METHODOLOGY.md`.
//! Per AGENTS.md, benchmark numbers may only be claimed in docs after actually
//! running this harness on the target hardware.

use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use edgegate::auth::{HeaderTokenAuthenticator, WorkloadAuthenticator, WORKLOAD_TOKEN_HEADER};
use edgegate::config::CompiledConfig;
use edgegate::policy::{DefaultDenyPolicyEngine, PolicyEngine};
use edgegate::router::validate_request_path;
use edgegate::telemetry::{score_decision_risk, Telemetry};
use http::{HeaderMap, HeaderValue, Method};

/// Default iteration count per benchmark. Override with `EDGEGATE_BENCH_ITERS`.
const DEFAULT_ITERS: u64 = 200_000;

fn iters() -> u64 {
    std::env::var("EDGEGATE_BENCH_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_ITERS)
}

struct BenchResult {
    name: &'static str,
    ops: u64,
    total_ns: u128,
    samples_ns: Vec<u128>,
}

impl BenchResult {
    fn report(&self) {
        let mut s = self.samples_ns.clone();
        s.sort_unstable();
        let n = s.len() as f64;
        let mean = self.total_ns as f64 / n;
        let pct = |p: f64| -> u128 {
            let idx = ((p / 100.0) * (s.len() - 1) as f64).round() as usize;
            s[idx]
        };
        println!(
            "{:<44} ops={:<9} mean={:>8.1}ns  p50={:>7}ns  p95={:>7}ns  p99={:>7}ns  p999={:>8}ns  min={:>6}ns  max={:>9}ns",
            self.name,
            self.ops,
            mean,
            s[s.len() / 2],
            pct(95.0),
            pct(99.0),
            pct(99.9),
            s[0],
            s[s.len() - 1],
        );
    }
}

/// Times `f` for `iters()` calls, returning per-call nanosecond samples.
fn run(name: &'static str, iters: u64, mut f: impl FnMut()) -> BenchResult {
    // Warmup: 5% of iterations or at least 1_000 calls.
    let warmup = (iters / 20).max(1_000);
    for _ in 0..warmup {
        f();
    }

    let mut samples = Vec::with_capacity(iters as usize);
    let mut total_ns = 0u128;
    for _ in 0..iters {
        let t = Instant::now();
        f();
        let elapsed = t.elapsed().as_nanos();
        samples.push(elapsed);
        total_ns += elapsed;
    }
    BenchResult {
        name,
        ops: iters,
        total_ns,
        samples_ns: samples,
    }
}

/// Representative compiled config: 1 workload, 1 route/pool, N policy rules.
fn bench_config(policy_count: usize) -> Arc<CompiledConfig> {
    let mut toml = String::from(
        r#"
[server]
listen_addr = "127.0.0.1:0"

[[workloads]]
workload_id = "bench-wl"
org_id = "org-bench"
token = "bench-token-0123456789abcdef"
roles = ["reader"]

[[pools]]
name = "bench-pool"
strategy = "round_robin"
allow_private_ip = true
backends = [
  { id = "up-1", address = "127.0.0.1:1" },
]

[[routes]]
id = "bench-route"
path_prefix = "/v1"
pool = "bench-pool"
"#,
    );
    // First rule matches the benchmark request (allow path); remaining rules
    // are non-matching orgs so a deny scan walks the full rule list.
    for i in 0..policy_count {
        let (org, prefix) = if i == 0 {
            ("org-bench", "/v1")
        } else {
            ("org-other", "/v1")
        };
        toml.push_str(&format!(
            r#"
[[policies]]
org_id = "{org}"
route_id = "bench-route"
methods = ["GET"]
path_prefix = "{prefix}"
"#,
        ));
    }
    CompiledConfig::from_toml_str(&toml).expect("bench config must compile")
}

fn main() {
    let n = iters();
    println!("edgegate security microbenchmarks");
    println!("iterations per benchmark: {n} (set EDGEGATE_BENCH_ITERS to override)");
    println!("rustc: {}", rustc_version());
    println!();

    let mut results: Vec<BenchResult> = Vec::new();

    // --- INV-01: pre-policy path validation ---
    results.push(run("INV-01 validate_request_path (clean)", n, || {
        black_box(validate_request_path(black_box("/v1/repos/owner/repo")).is_ok());
    }));
    results.push(run("INV-01 validate_request_path (adversarial)", n, || {
        black_box(validate_request_path(black_box("/v1/%2e%2e/admin%2fsecrets")).is_err());
    }));

    // --- INV-02: constant-time token authentication ---
    let config = bench_config(64);
    let authenticator =
        HeaderTokenAuthenticator::new(config.workloads.clone(), config.jwt_workloads.clone());
    let mut auth_headers = HeaderMap::new();
    auth_headers.insert(
        WORKLOAD_TOKEN_HEADER,
        HeaderValue::from_static("bench-token-0123456789abcdef"),
    );
    let mut bad_headers = HeaderMap::new();
    bad_headers.insert(
        WORKLOAD_TOKEN_HEADER,
        HeaderValue::from_static("bench-token-WRONG-wrong-wrong"),
    );
    results.push(run("INV-02 authenticate (valid token)", n, || {
        black_box(
            authenticator
                .authenticate(black_box(&auth_headers))
                .unwrap(),
        );
    }));
    results.push(run("INV-02 authenticate (invalid token)", n, || {
        let _ = black_box(authenticator.authenticate(black_box(&bad_headers)));
    }));

    // --- INV-04: default-deny policy evaluation ---
    let engine = DefaultDenyPolicyEngine::new(config.policies.clone());
    let identity = edgegate::auth::WorkloadIdentity {
        workload_id: "bench-wl".to_string(),
        org_id: "org-bench".to_string(),
        roles: ["reader".to_string()].into_iter().collect(),
        max_concurrent_requests: None,
    };
    let method = Method::GET;
    let headers = HeaderMap::new();
    results.push(run("INV-04 policy evaluate (allow, first rule)", n, || {
        black_box(engine.evaluate_request(
            black_box(&identity),
            black_box("bench-route"),
            black_box(&method),
            black_box("/v1/repos/x"),
            None,
            black_box(&headers),
        ));
    }));
    results.push(run(
        "INV-04 policy evaluate (deny, full 64-rule scan)",
        n,
        || {
            black_box(engine.evaluate_request(
                black_box(&identity),
                black_box("bench-route"),
                black_box(&method),
                black_box("/other/path"),
                None,
                black_box(&headers),
            ));
        },
    ));
    results.push(run("INV-28 policy explain (dry-run trace)", n, || {
        black_box(engine.explain_request(
            black_box(&identity),
            black_box("bench-route"),
            black_box(&method),
            black_box("/v1/repos/x"),
            None,
            black_box(&headers),
        ));
    }));

    // --- INV-16/30: audit ledger append + risk scoring ---
    let telemetry = Telemetry::new();
    results.push(run("INV-30 score_decision_risk", n, || {
        black_box(score_decision_risk(black_box("BLOCKED"), black_box(403)));
    }));
    let mut req_id = 0u64;
    results.push(run(
        "INV-16 audit record_request (SHA-256 chain)",
        n,
        || {
            req_id += 1;
            telemetry.record_request(
                black_box(req_id),
                "bench-trace",
                "org-bench",
                "bench-wl",
                "bench-route",
                "up-1",
                "BLOCKED",
                403,
                1_500,
            );
        },
    ));
    results.push(run("metrics to_prometheus render", 1_000, || {
        black_box(telemetry.to_prometheus());
    }));

    for r in &results {
        r.report();
    }
    println!();
    println!("NOTE: numbers are hardware-dependent. See docs/security/BENCHMARK_METHODOLOGY.md.");
}

fn rustc_version() -> String {
    std::process::Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}
