//! OTLP/HTTP JSON security telemetry exporter (`INV-29`, `Milestone 12`).
//!
//! Batches sanitized `ExportEvent`s into OTLP `logs` payloads and POSTs them to
//! the operator-configured `[telemetry.otlp]` endpoint. Runs as a single
//! background task per proxy: the data plane only performs a non-blocking
//! `try_send` into a bounded channel, so telemetry egress can never block or
//! fail request handling. Export is lossy-by-design — dropped and failed
//! batches are counted in `edgegate_telemetry_export_{dropped,failures}_total`.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HOST};
use http::{HeaderValue, Method, Request};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};

use crate::config::CompiledOtlpExport;
use crate::proxy::RuntimeSnapshot;
use crate::telemetry::{ExportEvent, Telemetry};

/// How long a single export POST may take before it is abandoned.
const EXPORT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Creates the bounded channel pair used by `EdgeGateProxy::serve*`. The
/// proxy attaches `tx` to telemetry and hands `rx` to [`run_export_loop`].
/// Queue capacity comes from the *initial* config — `mpsc` channels cannot be
/// resized, so `event_queue_capacity` changes apply on process restart.
pub fn export_channel(capacity: usize) -> (mpsc::Sender<ExportEvent>, mpsc::Receiver<ExportEvent>) {
    mpsc::channel(capacity.max(1))
}

/// Returns the OTLP `/v1/logs` path for a compiled endpoint.
fn logs_path(cfg: &CompiledOtlpExport) -> String {
    format!("{}{}", cfg.path_prefix.trim_end_matches('/'), "/v1/logs")
}

/// Splits an endpoint authority into `(host, port)` for DNS/connect/SNI.
fn split_authority(authority: &str, use_tls: bool) -> (String, u16) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = format!("[{}]", &rest[..end]);
            let port = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(if use_tls { 443 } else { 80 });
            return (host, port);
        }
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => {
            let p = port
                .parse::<u16>()
                .unwrap_or(if use_tls { 443 } else { 80 });
            (host.to_string(), p)
        }
        _ => (authority.to_string(), if use_tls { 443 } else { 80 }),
    }
}

/// Host portion suitable for TLS SNI (no port, no brackets).
fn sni_host(authority: &str) -> String {
    let (host, _) = split_authority(authority, true);
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .to_string()
}

pub async fn run_export_loop(
    mut rx: mpsc::Receiver<ExportEvent>,
    runtime: Arc<ArcSwap<RuntimeSnapshot>>,
    telemetry: Arc<Telemetry>,
) {
    let mut pending: Vec<ExportEvent> = Vec::new();
    let mut next_flush = Instant::now();

    loop {
        // Recompute flush deadline from the *current* config each iteration so
        // hot reloads of `flush_interval_ms` take effect without restart.
        let flush_interval = runtime
            .load()
            .config
            .otlp
            .as_ref()
            .map(|c| c.flush_interval)
            .unwrap_or(Duration::from_secs(1));
        if next_flush > Instant::now() + flush_interval {
            next_flush = Instant::now() + flush_interval;
        }

        tokio::select! {
            maybe_event = rx.recv() => {
                match maybe_event {
                    Some(event) => {
                        pending.push(event);
                        let batch_size = runtime
                            .load()
                            .config
                            .otlp
                            .as_ref()
                            .map(|c| c.batch_size)
                            .unwrap_or(usize::MAX);
                        if pending.len() >= batch_size || Instant::now() >= next_flush {
                            flush_batch(&mut pending, &runtime, &telemetry).await;
                            next_flush = Instant::now() + flush_interval;
                        }
                    }
                    None => {
                        // Sender detached (shutdown): flush what remains, then exit.
                        flush_batch(&mut pending, &runtime, &telemetry).await;
                        return;
                    }
                }
            }
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(next_flush)) => {
                flush_batch(&mut pending, &runtime, &telemetry).await;
                next_flush = Instant::now() + flush_interval;
            }
        }
    }
}

async fn flush_batch(
    pending: &mut Vec<ExportEvent>,
    runtime: &Arc<ArcSwap<RuntimeSnapshot>>,
    telemetry: &Arc<Telemetry>,
) {
    if pending.is_empty() {
        return;
    }
    let events = std::mem::take(pending);
    let snap = runtime.load();
    let Some(otlp) = snap.config.otlp.clone() else {
        // Export disabled by config: drop the batch silently.
        return;
    };
    let body = build_otlp_logs_payload(&events);
    drop(snap);

    match post_otlp_batch(&otlp, &body).await {
        Ok(()) => debug!(count = events.len(), "edgegate_otlp_export_ok"),
        Err(err) => {
            telemetry.record_export_failure();
            warn!(error = %err, count = events.len(), "edgegate_otlp_export_failed");
        }
    }
}

/// Builds the OTLP/HTTP JSON `logs` request body for a batch of events.
/// Only sanitized fields are emitted — identical contract to `INV-11`.
fn build_otlp_logs_payload(events: &[ExportEvent]) -> String {
    let records: Vec<serde_json::Value> = events
        .iter()
        .map(|e| {
            let (severity_number, severity_text) = match e.risk_score {
                s if s >= 80 => (17, "ERROR"),
                s if s >= 50 => (13, "WARN"),
                _ => (9, "INFO"),
            };
            serde_json::json!({
                "timeUnixNano": unix_nanos_now(),
                "severityNumber": severity_number,
                "severityText": severity_text,
                "body": { "stringValue": "edgegate_request" },
                "attributes": [
                    { "key": "edgegate.request_id", "value": { "intValue": e.request_id.to_string() } },
                    { "key": "edgegate.audit.seq", "value": { "intValue": e.seq.to_string() } },
                    { "key": "edgegate.trace_id", "value": { "stringValue": e.trace_id } },
                    { "key": "edgegate.org_id", "value": { "stringValue": e.org_id } },
                    { "key": "edgegate.workload_id", "value": { "stringValue": e.workload_id } },
                    { "key": "edgegate.route", "value": { "stringValue": e.route } },
                    { "key": "edgegate.decision", "value": { "stringValue": e.decision } },
                    { "key": "edgegate.status", "value": { "intValue": e.status.to_string() } },
                    { "key": "edgegate.risk.score", "value": { "intValue": e.risk_score.to_string() } },
                    { "key": "edgegate.risk.reason", "value": { "stringValue": e.risk_reason } },
                    { "key": "edgegate.latency_us", "value": { "intValue": e.latency_us.to_string() } },
                    { "key": "edgegate.audit.entry_hash", "value": { "stringValue": e.entry_hash } },
                ],
            })
        })
        .collect();

    let payload = serde_json::json!({
        "resourceLogs": [{
            "resource": {
                "attributes": [
                    { "key": "service.name", "value": { "stringValue": "edgegate" } },
                    { "key": "service.version", "value": { "stringValue": env!("CARGO_PKG_VERSION") } },
                ]
            },
            "scopeLogs": [{
                "scope": { "name": "edgegate", "version": env!("CARGO_PKG_VERSION") },
                "logRecords": records,
            }]
        }]
    });
    payload.to_string()
}

fn unix_nanos_now() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().to_string())
        .unwrap_or_else(|_| "0".to_string())
}

/// POSTs one serialized OTLP logs payload. Fresh connection per batch — export
/// volume is low and collector endpoints are trusted operator infrastructure.
async fn post_otlp_batch(cfg: &CompiledOtlpExport, body: &str) -> Result<(), String> {
    let (host, port) = split_authority(&cfg.authority, cfg.use_tls);
    let dial_addrs = format!("{host}:{port}");
    let mut last_err = String::new();

    // Try each resolved address in order.
    let resolved = match tokio::time::timeout(
        EXPORT_REQUEST_TIMEOUT,
        tokio::net::lookup_host(dial_addrs.as_str()),
    )
    .await
    {
        Ok(Ok(iter)) => iter.collect::<Vec<_>>(),
        Ok(Err(e)) => return Err(format!("otlp endpoint resolve failed: {e}")),
        Err(_) => return Err("otlp endpoint resolve timed out".to_string()),
    };
    if resolved.is_empty() {
        return Err("otlp endpoint resolved to no addresses".to_string());
    }

    for addr in resolved {
        match post_to_addr(cfg, addr, body).await {
            Ok(()) => return Ok(()),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

async fn post_to_addr(
    cfg: &CompiledOtlpExport,
    addr: std::net::SocketAddr,
    body: &str,
) -> Result<(), String> {
    let stream = tokio::time::timeout(EXPORT_REQUEST_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| "otlp TCP connect timeout".to_string())?
        .map_err(|e| format!("otlp TCP connect failed: {e}"))?;
    let _ = stream.set_nodelay(true);

    if cfg.use_tls {
        let connector = tls_connector().ok_or_else(|| {
            "otlp TLS connector unavailable (invalid CA configuration)".to_string()
        })?;
        let server_name = ServerName::try_from(sni_host(&cfg.authority))
            .map_err(|e| format!("otlp invalid TLS server name: {e}"))?;
        let tls_stream = tokio::time::timeout(
            EXPORT_REQUEST_TIMEOUT,
            connector.connect(server_name, stream),
        )
        .await
        .map_err(|_| "otlp TLS handshake timeout".to_string())?
        .map_err(|e| format!("otlp TLS handshake failed: {e}"))?;
        post_over_io(TokioIo::new(tls_stream), cfg, body).await
    } else {
        post_over_io(TokioIo::new(stream), cfg, body).await
    }
}

async fn post_over_io<IO>(io: IO, cfg: &CompiledOtlpExport, body: &str) -> Result<(), String>
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = http1::handshake(io)
        .await
        .map_err(|e| format!("otlp HTTP handshake failed: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let path = logs_path(cfg);
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(path.as_str())
        .body(Full::new(Bytes::from(body.to_string())))
        .map_err(|e| format!("otlp request build failed: {e}"))?;

    let headers = req.headers_mut();
    for (name, value) in &cfg.headers {
        headers.insert(name.clone(), value.clone());
    }
    headers.insert(
        HOST,
        HeaderValue::from_str(&cfg.authority).map_err(|e| e.to_string())?,
    );
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(
        CONTENT_LENGTH,
        HeaderValue::from_str(&body.len().to_string()).map_err(|e| e.to_string())?,
    );

    let resp = tokio::time::timeout(EXPORT_REQUEST_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_| "otlp export request timeout".to_string())?
        .map_err(|e| format!("otlp export request failed: {e}"))?;

    let status = resp.status();
    // Drain a bounded slice of the response body so the connection closes cleanly.
    let _ = tokio::time::timeout(
        EXPORT_REQUEST_TIMEOUT,
        Limited::new(resp.into_body(), 65_536).collect(),
    )
    .await;

    if status.is_success() {
        Ok(())
    } else {
        Err(format!("otlp collector returned HTTP {status}"))
    }
}

fn tls_connector() -> Option<TlsConnector> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Some(TlsConnector::from(Arc::new(config)))
}
