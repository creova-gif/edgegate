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
use http::header::{HeaderName, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use http::{HeaderValue, Method, Request};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};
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

/// Connection target shared by the OTLP and webhook sinks.
struct PostTarget<'a> {
    use_tls: bool,
    authority: &'a str,
    headers: &'a [(HeaderName, HeaderValue)],
}

/// Maximum webhook events buffered between flushes; overflow drops the
/// *newest* arrivals and counts them (webhooks are notifications, not the
/// audit ledger — loss is observable, never silent).
const WEBHOOK_PENDING_CAP: usize = 256;

pub async fn run_export_loop(
    mut rx: mpsc::Receiver<ExportEvent>,
    runtime: Arc<ArcSwap<RuntimeSnapshot>>,
    telemetry: Arc<Telemetry>,
) {
    let mut pending: Vec<ExportEvent> = Vec::new();
    let mut webhook_pending: Vec<ExportEvent> = Vec::new();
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
                        // INV-32: severity-gated webhook buffering. Evaluated
                        // against the *current* config so hot reloads of
                        // `min_severity` take effect on the next event.
                        let webhook_min = runtime
                            .load()
                            .config
                            .webhook
                            .as_ref()
                            .map(|w| w.min_severity);
                        if let Some(min) = webhook_min {
                            if event.severity >= min {
                                if webhook_pending.len() >= WEBHOOK_PENDING_CAP {
                                    telemetry.record_webhook_drop();
                                } else {
                                    webhook_pending.push(event.clone());
                                }
                            }
                        }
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
                            flush_webhook(&mut webhook_pending, &runtime, &telemetry).await;
                            next_flush = Instant::now() + flush_interval;
                        }
                    }
                    None => {
                        // Sender detached (shutdown): flush what remains, then exit.
                        flush_batch(&mut pending, &runtime, &telemetry).await;
                        flush_webhook(&mut webhook_pending, &runtime, &telemetry).await;
                        return;
                    }
                }
            }
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(next_flush)) => {
                flush_batch(&mut pending, &runtime, &telemetry).await;
                flush_webhook(&mut webhook_pending, &runtime, &telemetry).await;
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

    match post_json(
        &PostTarget {
            use_tls: otlp.use_tls,
            authority: &otlp.authority,
            headers: &otlp.headers,
        },
        &logs_path(&otlp),
        &body,
        None,
    )
    .await
    {
        Ok(()) => debug!(count = events.len(), "edgegate_otlp_export_ok"),
        Err(err) => {
            telemetry.record_export_failure();
            warn!(error = %err, count = events.len(), "edgegate_otlp_export_failed");
        }
    }
}

/// Delivers severity-gated security events to `[telemetry.webhook]` (`INV-32`).
/// Events that fail delivery stay pending for the next flush; arrivals beyond
/// `WEBHOOK_PENDING_CAP` are dropped and counted.
async fn flush_webhook(
    pending: &mut Vec<ExportEvent>,
    runtime: &Arc<ArcSwap<RuntimeSnapshot>>,
    telemetry: &Arc<Telemetry>,
) {
    if pending.is_empty() {
        return;
    }
    let snap = runtime.load();
    let Some(webhook) = snap.config.webhook.clone() else {
        // Webhook disabled by config: drop buffered events silently.
        pending.clear();
        return;
    };
    // Re-filter against the live threshold: `min_severity` may have been
    // raised by a hot reload since events were buffered.
    let mut events = Vec::new();
    let mut retained = Vec::with_capacity(pending.len());
    for e in pending.drain(..) {
        if e.severity >= webhook.min_severity {
            events.push(e);
        } else {
            retained.push(e);
        }
    }
    *pending = retained;
    if events.is_empty() {
        return;
    }
    let body = build_webhook_payload(&events);
    let secret = webhook.secret.clone();
    drop(snap);

    match post_json(
        &PostTarget {
            use_tls: webhook.use_tls,
            authority: &webhook.authority,
            headers: &webhook.headers,
        },
        &webhook.path,
        &body,
        secret.as_deref(),
    )
    .await
    {
        Ok(()) => debug!(count = events.len(), "edgegate_webhook_export_ok"),
        Err(err) => {
            telemetry.record_webhook_failure();
            // Re-buffer qualifying events for the next flush attempt
            // (bounded by WEBHOOK_PENDING_CAP on the producer side).
            let mut retry = events;
            retry.append(pending);
            *pending = retry;
            warn!(error = %err, "edgegate_webhook_export_failed");
        }
    }
}

/// Builds the webhook JSON body: a batch array of sanitized security events
/// (`INV-11`/`INV-32` contract — no headers, bodies, or secrets).
fn build_webhook_payload(events: &[ExportEvent]) -> String {
    let records: Vec<serde_json::Value> = events
        .iter()
        .map(|e| {
            serde_json::json!({
                "seq": e.seq,
                "request_id": e.request_id,
                "trace_id": e.trace_id,
                "org_id": e.org_id,
                "workload_id": e.workload_id,
                "route": e.route,
                "decision": e.decision,
                "status": e.status,
                "risk_score": e.risk_score,
                "risk_reason": e.risk_reason,
                "latency_us": e.latency_us,
                "entry_hash": e.entry_hash,
                "config_generation": e.config_generation,
                "event_class": e.event_class.as_str(),
                "severity": e.severity.as_str(),
                "severity_number": e.severity.otlp_number(),
            })
        })
        .collect();
    serde_json::json!({
        "source": "edgegate",
        "version": env!("CARGO_PKG_VERSION"),
        "events": records,
    })
    .to_string()
}

/// RFC 2106 HMAC-SHA256 implemented over the existing `sha2` dependency —
/// used to sign webhook POST bodies when `secret_env` is configured, and to
/// verify HS256 JWT signatures (`INV-36`).
pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        k[..32].copy_from_slice(&digest);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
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

/// POSTs one serialized JSON payload to `path` on `target`. Fresh connection
/// per batch — export volume is low and collector endpoints are trusted
/// operator infrastructure. When `secret` is `Some`, the body is signed with
/// `X-EdgeGate-Signature: sha256=<hmac>` over `"<unix_ts>.<body>"` plus an
/// `X-EdgeGate-Timestamp` header (`INV-32`).
async fn post_json(
    target: &PostTarget<'_>,
    path: &str,
    body: &str,
    secret: Option<&str>,
) -> Result<(), String> {
    let (host, port) = split_authority(target.authority, target.use_tls);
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
        Ok(Err(e)) => return Err(format!("export endpoint resolve failed: {e}")),
        Err(_) => return Err("export endpoint resolve timed out".to_string()),
    };
    if resolved.is_empty() {
        return Err("export endpoint resolved to no addresses".to_string());
    }

    for addr in resolved {
        match post_to_addr(target, addr, path, body, secret).await {
            Ok(()) => return Ok(()),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

async fn post_to_addr(
    target: &PostTarget<'_>,
    addr: std::net::SocketAddr,
    path: &str,
    body: &str,
    secret: Option<&str>,
) -> Result<(), String> {
    let stream = tokio::time::timeout(EXPORT_REQUEST_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| "export TCP connect timeout".to_string())?
        .map_err(|e| format!("export TCP connect failed: {e}"))?;
    let _ = stream.set_nodelay(true);

    if target.use_tls {
        let connector = tls_connector().ok_or_else(|| {
            "export TLS connector unavailable (invalid CA configuration)".to_string()
        })?;
        let server_name = ServerName::try_from(sni_host(target.authority))
            .map_err(|e| format!("export invalid TLS server name: {e}"))?;
        let tls_stream = tokio::time::timeout(
            EXPORT_REQUEST_TIMEOUT,
            connector.connect(server_name, stream),
        )
        .await
        .map_err(|_| "export TLS handshake timeout".to_string())?
        .map_err(|e| format!("export TLS handshake failed: {e}"))?;
        post_over_io(TokioIo::new(tls_stream), target, path, body, secret).await
    } else {
        post_over_io(TokioIo::new(stream), target, path, body, secret).await
    }
}

async fn post_over_io<IO>(
    io: IO,
    target: &PostTarget<'_>,
    path: &str,
    body: &str,
    secret: Option<&str>,
) -> Result<(), String>
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = http1::handshake(io)
        .await
        .map_err(|e| format!("export HTTP handshake failed: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .body(Full::new(Bytes::from(body.to_string())))
        .map_err(|e| format!("export request build failed: {e}"))?;

    let headers = req.headers_mut();
    for (name, value) in target.headers {
        headers.insert(name.clone(), value.clone());
    }
    headers.insert(
        HOST,
        HeaderValue::from_str(target.authority).map_err(|e| e.to_string())?,
    );
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(
        CONTENT_LENGTH,
        HeaderValue::from_str(&body.len().to_string()).map_err(|e| e.to_string())?,
    );
    if let Some(secret) = secret {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let signed = format!("{ts}.{body}");
        let mac = hmac_sha256(secret.as_bytes(), signed.as_bytes());
        if let Ok(sig) = HeaderValue::from_str(&format!("sha256={}", hex::encode(mac))) {
            headers.insert(HeaderName::from_static("x-edgegate-signature"), sig);
        }
        if let Ok(tsv) = HeaderValue::from_str(&ts.to_string()) {
            headers.insert(HeaderName::from_static("x-edgegate-timestamp"), tsv);
        }
    }

    let resp = tokio::time::timeout(EXPORT_REQUEST_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_| "export request timeout".to_string())?
        .map_err(|e| format!("export request failed: {e}"))?;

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
        Err(format!("export endpoint returned HTTP {status}"))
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
