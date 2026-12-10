//! End-to-end proxy throughput/latency harness (`Milestone 24`).
//!
//! Measures the full EdgeGate request path — TCP accept, auth, policy eval,
//! upstream forward, response relay — against a real loopback upstream, with
//! `EDGEGATE_BENCH_CONNECTIONS` concurrent keep-alive HTTP/1.1 clients.
//!
//! Run with:
//!
//! ```bash
//! cargo bench --bench proxy_bench
//! EDGEGATE_BENCH_REQUESTS=100000 EDGEGATE_BENCH_CONNECTIONS=64 \
//!   cargo bench --bench proxy_bench   # longer run
//! ```
//!
//! Methodology and reporting rules: `docs/security/BENCHMARK_METHODOLOGY.md`.
//! Numbers are loopback-lab measurements only — never extrapolate to WAN or
//! production claims without a documented environment.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use edgegate::config::CompiledConfig;
use edgegate::proxy::EdgeGateProxy;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1 as client_http1;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const DEFAULT_REQUESTS: u64 = 20_000;
const DEFAULT_CONNECTIONS: u64 = 32;
const DEFAULT_WARMUP: u64 = 500;

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Minimal keep-alive HTTP/1.1 upstream: reads requests until
/// `\r\n\r\n` and replies `200 OK` with a 2-byte body. Loopback-only test
/// fixture — deliberately not a general HTTP server.
async fn serve_upstream(listener: TcpListener) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        tokio::spawn(async move {
            let mut rd = BufReader::new(stream);
            let mut head = String::new();
            loop {
                head.clear();
                // Read header block line-by-line.
                loop {
                    let mut line = String::new();
                    match rd.read_line(&mut line).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {
                            head.push_str(&line);
                            if line == "\r\n" {
                                break;
                            }
                        }
                    }
                }
                // Drain any request body (bench sends GETs; be tolerant).
                let content_length: usize = head
                    .lines()
                    .find_map(|l| {
                        l.split_once(':').and_then(|(k, v)| {
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                    })
                    .unwrap_or(0);
                if content_length > 0 {
                    let mut sink = vec![0u8; content_length.min(1 << 20)];
                    if rd.read_exact(&mut sink).await.is_err() {
                        return;
                    }
                }
                let resp =
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                if rd.get_mut().write_all(resp).await.is_err() {
                    return;
                }
                if rd.get_mut().flush().await.is_err() {
                    return;
                }
            }
        });
    }
}

fn bench_config(upstream_addr: std::net::SocketAddr, proxy_port_hint: u16) -> String {
    format!(
        r#"
[server]
listen_addr = "127.0.0.1:{proxy_port_hint}"
replay_buffer_size = 1024

[[workloads]]
workload_id = "bench-agent"
org_id = "org-bench"
token = "bench-token"
roles = ["reader"]

[[pools]]
name = "bench-pool"
strategy = "round_robin"
allow_private_ip = true
backends = [ {{ id = "up-1", address = "{upstream_addr}" }} ]

[[routes]]
id = "bench-route"
path_prefix = "/v1"
pool = "bench-pool"

[[policies]]
org_id = "org-bench"
route_id = "bench-route"
methods = ["GET"]
path_prefix = "/v1"
required_roles = ["reader"]
"#
    )
}

struct ClientStats {
    latencies_us: Vec<u64>,
    errors: u64,
    non_200: u64,
}

async fn run_client(proxy_addr: std::net::SocketAddr, requests: u64) -> ClientStats {
    let stream = TcpStream::connect(proxy_addr)
        .await
        .unwrap_or_else(|e| panic!("connect {proxy_addr}: {e}"));
    let io = TokioIo::new(stream);
    let (mut sender, conn) = client_http1::handshake(io)
        .await
        .unwrap_or_else(|e| panic!("handshake: {e}"));
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut latencies_us = Vec::with_capacity(requests as usize);
    let mut errors = 0u64;
    let mut non_200 = 0u64;
    for _ in 0..requests {
        let req = Request::builder()
            .method("GET")
            .uri("/v1/bench")
            .header("x-edgegate-token", "bench-token")
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|e| panic!("build request: {e}"));
        let start = Instant::now();
        match sender.send_request(req).await {
            Ok(resp) => {
                let status = resp.status();
                if status != StatusCode::OK {
                    non_200 += 1;
                }
                if resp.into_body().collect().await.is_err() {
                    errors += 1;
                }
                latencies_us.push(start.elapsed().as_micros() as u64);
            }
            Err(_) => {
                errors += 1;
                // Connection is dead; report remaining as errors.
                errors += requests.saturating_sub(latencies_us.len() as u64 + 1);
                break;
            }
        }
    }
    ClientStats {
        latencies_us,
        errors,
        non_200,
    }
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let total_requests = env_u64("EDGEGATE_BENCH_REQUESTS", DEFAULT_REQUESTS);
    let connections = env_u64("EDGEGATE_BENCH_CONNECTIONS", DEFAULT_CONNECTIONS).max(1);
    let warmup = env_u64("EDGEGATE_BENCH_WARMUP", DEFAULT_WARMUP);

    // 1. Loopback upstream.
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream addr");
    tokio::spawn(serve_upstream(upstream_listener));

    // 2. Proxy under test (port 0 -> OS-assigned).
    let cfg = bench_config(upstream_addr, 0);
    let compiled = CompiledConfig::from_toml_str(&cfg).expect("compile bench config");
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let proxy_addr = proxy_listener.local_addr().expect("proxy addr");
    let proxy = Arc::new(EdgeGateProxy::new(compiled));
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let proxy_task = {
        let proxy = Arc::clone(&proxy);
        tokio::spawn(async move { proxy.serve(proxy_listener, shutdown_rx).await })
    };

    // 3. Warmup (untimed).
    let per_conn = total_requests / connections;
    let mut warmup_handles = Vec::new();
    for _ in 0..connections.min(8) {
        warmup_handles.push(tokio::spawn(run_client(proxy_addr, warmup / 8 + 1)));
    }
    for h in warmup_handles {
        let _ = h.await;
    }

    // 4. Timed run.
    let start = Instant::now();
    let mut handles = Vec::with_capacity(connections as usize);
    for _ in 0..connections {
        handles.push(tokio::spawn(run_client(proxy_addr, per_conn)));
    }
    let mut latencies = Vec::with_capacity(total_requests as usize);
    let (mut errors, mut non_200) = (0u64, 0u64);
    for h in handles {
        let stats = h.await.expect("client task");
        latencies.extend(stats.latencies_us);
        errors += stats.errors;
        non_200 += stats.non_200;
    }
    let elapsed = start.elapsed();

    let _ = shutdown_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), proxy_task).await;

    latencies.sort_unstable();
    let completed = latencies.len() as u64;
    let rps = completed as f64 / elapsed.as_secs_f64();
    let mean_us = if completed > 0 {
        latencies.iter().sum::<u64>() as f64 / completed as f64
    } else {
        0.0
    };

    println!("edgegate e2e proxy bench");
    println!(
        "  requests={} connections={} warmup={}",
        total_requests, connections, warmup
    );
    println!(
        "  completed={} errors={} non_200={}",
        completed, errors, non_200
    );
    println!("  elapsed={:.3?} throughput={:.0} req/s", elapsed, rps);
    println!(
        "  latency_us mean={:.0} p50={} p95={} p99={} p999={}",
        mean_us,
        percentile(&latencies, 0.50),
        percentile(&latencies, 0.95),
        percentile(&latencies, 0.99),
        percentile(&latencies, 0.999),
    );
    println!("  (loopback lab measurement — see docs/security/BENCHMARK_METHODOLOGY.md)");

    if errors > 0 || non_200 > 0 {
        eprintln!("bench completed with request failures");
        std::process::exit(1);
    }
}
