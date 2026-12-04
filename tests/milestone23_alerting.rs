//! Milestone 23 / INV-37: alert correlation rules.
//!
//! `[[telemetry.alerts]]` rules correlate classified security events into
//! tumbling windows and emit synthetic `alert`-class `ExportEvent`s
//! (severity `error`) through the existing OTLP/webhook export channel.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use edgegate::config::{CompiledAlertRule, CompiledConfig};
use edgegate::export::export_channel;
use edgegate::proxy::EdgeGateProxy;
use edgegate::telemetry::{SecurityEventClass, SecuritySeverity, Telemetry};
use http::{Request, StatusCode};
use http_body_util::Full;
use hyper::client::conn::http1 as client_http1;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};

fn valid_alerts_toml() -> String {
    r#"
[server]
listen_addr = "127.0.0.1:0"

[[telemetry.alerts]]
name = "auth-failures"
event_class = "auth_failure"
threshold = 3
window_secs = 60
cooldown_secs = 30

[[telemetry.alerts]]
name = "denials"
event_class = "policy_denied"
threshold = 10
window_secs = 300
"#
    .to_string()
}

fn make_event(class: SecurityEventClass, seq: u64) -> edgegate::telemetry::ExportEvent {
    edgegate::telemetry::ExportEvent {
        seq,
        request_id: seq,
        trace_id: format!("trace-{seq}"),
        org_id: "org-a".to_string(),
        workload_id: "agent-a".to_string(),
        route: "/v1/x".to_string(),
        decision: "BLOCKED".to_string(),
        status: 401,
        risk_score: 80,
        risk_reason: "test".to_string(),
        latency_us: 100,
        entry_hash: "ab".repeat(32),
        config_generation: 1,
        event_class: class,
        severity: SecuritySeverity::Error,
    }
}

#[test]
fn alert_rules_compile_and_validate() {
    let compiled = CompiledConfig::from_toml_str(&valid_alerts_toml())
        .unwrap_or_else(|e| panic!("compile: {e}"));
    assert_eq!(compiled.alerts.len(), 2);
    let first = &compiled.alerts[0];
    assert_eq!(first.name, "auth-failures");
    assert_eq!(first.event_class, SecurityEventClass::AuthFailure);
    assert_eq!(first.threshold, 3);
    assert_eq!(first.window, Duration::from_secs(60));
    assert_eq!(first.cooldown, Duration::from_secs(30));
    let second = &compiled.alerts[1];
    assert_eq!(second.cooldown, Duration::ZERO);

    // Invalid event class.
    let bad = valid_alerts_toml().replace("auth_failure\"", "bogus\"");
    assert!(CompiledConfig::from_toml_str(&bad).is_err());

    // 'alert' class is rejected (no alert-on-alert recursion).
    let bad = valid_alerts_toml().replace("auth_failure\"", "alert\"");
    assert!(CompiledConfig::from_toml_str(&bad).is_err());

    // Zero threshold / window rejected.
    let bad = valid_alerts_toml().replace("threshold = 3", "threshold = 0");
    assert!(CompiledConfig::from_toml_str(&bad).is_err());
    let bad = valid_alerts_toml().replace("window_secs = 60", "window_secs = 0");
    assert!(CompiledConfig::from_toml_str(&bad).is_err());

    // Duplicate rule names rejected.
    let bad = valid_alerts_toml().replace("name = \"denials\"", "name = \"auth-failures\"");
    assert!(CompiledConfig::from_toml_str(&bad).is_err());

    // Unknown fields rejected (deny_unknown_fields).
    let bad = valid_alerts_toml().replace(
        "cooldown_secs = 30",
        "cooldown_secs = 30\nseverity_floor = \"error\"",
    );
    assert!(CompiledConfig::from_toml_str(&bad).is_err());
}

#[test]
fn alert_correlation_windows_and_cooldown() {
    let telemetry = Telemetry::with_replay_capacity(64);
    let (tx, mut rx) = export_channel(256);
    telemetry.attach_exporter(tx);
    telemetry.set_alert_rules(vec![CompiledAlertRule {
        name: "burst".to_string(),
        event_class: SecurityEventClass::AuthFailure,
        threshold: 3,
        window: Duration::from_secs(10),
        cooldown: Duration::from_secs(5),
    }]);

    let t0 = Instant::now();
    let drain = |rx: &mut tokio::sync::mpsc::Receiver<edgegate::telemetry::ExportEvent>| {
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            out.push(ev);
        }
        out
    };

    // Two matching events: below threshold, no alert.
    telemetry.check_alerts_at(&make_event(SecurityEventClass::AuthFailure, 1), t0);
    telemetry.check_alerts_at(&make_event(SecurityEventClass::AuthFailure, 2), t0);
    assert!(drain(&mut rx).is_empty());
    assert_eq!(telemetry.snapshot().alerts_fired_total, 0);

    // Third matching event crosses the threshold: one alert fires.
    telemetry.check_alerts_at(&make_event(SecurityEventClass::AuthFailure, 3), t0);
    let alerts: Vec<_> = drain(&mut rx)
        .into_iter()
        .filter(|e| e.event_class == SecurityEventClass::Alert)
        .collect();
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];
    assert_eq!(alert.decision, "ALERT");
    assert_eq!(alert.severity, SecuritySeverity::Error);
    assert_eq!(alert.risk_score, 100);
    assert!(alert.risk_reason.contains("alert:burst"));
    assert!(alert.risk_reason.contains("count=3"));
    assert_eq!(alert.org_id, "org-a");
    assert_eq!(alert.workload_id, "agent-a");
    assert_eq!(telemetry.snapshot().alerts_fired_total, 1);

    // Fourth event in the same window must NOT re-fire (once per window).
    telemetry.check_alerts_at(&make_event(SecurityEventClass::AuthFailure, 4), t0);
    assert!(drain(&mut rx)
        .iter()
        .all(|e| e.event_class != SecurityEventClass::Alert));

    // Non-matching class does not count toward the rule.
    telemetry.check_alerts_at(&make_event(SecurityEventClass::PolicyDenied, 5), t0);
    assert!(drain(&mut rx).is_empty());

    // After the window elapses the counter resets; two more events stay
    // below threshold even though cooldown has also elapsed.
    let t1 = t0 + Duration::from_secs(11);
    telemetry.check_alerts_at(&make_event(SecurityEventClass::AuthFailure, 6), t1);
    telemetry.check_alerts_at(&make_event(SecurityEventClass::AuthFailure, 7), t1);
    assert!(drain(&mut rx).is_empty());

    // Third event in the new window re-fires (window reset clears `fired`,
    // and 11s > 5s cooldown).
    telemetry.check_alerts_at(&make_event(SecurityEventClass::AuthFailure, 8), t1);
    let alerts: Vec<_> = drain(&mut rx)
        .into_iter()
        .filter(|e| e.event_class == SecurityEventClass::Alert)
        .collect();
    assert_eq!(alerts.len(), 1);
    assert_eq!(telemetry.snapshot().alerts_fired_total, 2);

    // Cooldown is measured from last_fired, not window start: the second
    // window's fire happened at t1; at t1+10s the window has reset AND the
    // 5s cooldown has elapsed, so the next threshold-crossing fires again.
    let t3 = t1 + Duration::from_secs(10);
    telemetry.check_alerts_at(&make_event(SecurityEventClass::AuthFailure, 9), t3);
    telemetry.check_alerts_at(&make_event(SecurityEventClass::AuthFailure, 10), t3);
    telemetry.check_alerts_at(&make_event(SecurityEventClass::AuthFailure, 11), t3);
    // 10s after t1 > 5s cooldown, so this DOES fire — proving cooldown is
    // measured from last_fired, not window start.
    let alerts: Vec<_> = drain(&mut rx)
        .into_iter()
        .filter(|e| e.event_class == SecurityEventClass::Alert)
        .collect();
    assert_eq!(alerts.len(), 1);
    assert_eq!(telemetry.snapshot().alerts_fired_total, 3);
}

#[test]
fn alert_rules_hot_reload_and_clear() {
    let telemetry = Telemetry::with_replay_capacity(64);
    let (tx, mut rx) = export_channel(256);
    telemetry.attach_exporter(tx);

    // No rules: events pass through untouched.
    telemetry.check_alerts_at(
        &make_event(SecurityEventClass::AuthFailure, 1),
        Instant::now(),
    );
    assert!(rx.try_recv().is_err());

    // Install then clear rules (simulates reload removing [telemetry.alerts]).
    telemetry.set_alert_rules(vec![CompiledAlertRule {
        name: "x".to_string(),
        event_class: SecurityEventClass::AuthFailure,
        threshold: 1,
        window: Duration::from_secs(60),
        cooldown: Duration::ZERO,
    }]);
    telemetry.check_alerts_at(
        &make_event(SecurityEventClass::AuthFailure, 2),
        Instant::now(),
    );
    assert_eq!(telemetry.snapshot().alerts_fired_total, 1);

    telemetry.set_alert_rules(Vec::new());
    telemetry.check_alerts_at(
        &make_event(SecurityEventClass::AuthFailure, 3),
        Instant::now(),
    );
    assert_eq!(telemetry.snapshot().alerts_fired_total, 1);
}

async fn send_http1(addr: SocketAddr, req: Request<Full<Bytes>>) -> StatusCode {
    let stream = TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
    let io = TokioIo::new(stream);
    let (mut sender, conn) = client_http1::handshake(io)
        .await
        .unwrap_or_else(|e| panic!("handshake: {e}"));
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender
        .send_request(req)
        .await
        .unwrap_or_else(|e| panic!("send_request: {e}"));
    resp.status()
}

/// Accepts webhook POSTs until `predicate` matches a body or the deadline
/// passes; returns all captured bodies. The export loop may split events
/// across flushes, so callers should search the aggregate.
async fn capture_posts_until(
    listener: TcpListener,
    predicate: impl Fn(&str) -> bool,
    deadline: Duration,
) -> Vec<String> {
    let mut bodies = Vec::new();
    let end = tokio::time::Instant::now() + deadline;
    loop {
        let remaining = end.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let accept = tokio::time::timeout(remaining, listener.accept());
        let Ok(Ok((stream, _))) = accept.await else {
            break;
        };
        let (_head, body) = capture_one_post_stream(stream).await;
        let done = predicate(&body);
        bodies.push(body);
        if done {
            break;
        }
    }
    bodies
}

/// Reads one HTTP/1.1 POST on an accepted stream; returns `(head, body)`.
async fn capture_one_post_stream(stream: TcpStream) -> (String, String) {
    let mut rd = tokio::io::BufReader::new(stream);
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    let mut head = String::new();
    loop {
        let mut line = String::new();
        let n = rd.read_line(&mut line).await.expect("read head line");
        assert!(n > 0, "connection closed before headers complete");
        head.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }
    let mut content_length = 0usize;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().expect("content-length");
            }
        }
    }
    let mut body = vec![0u8; content_length];
    rd.read_exact(&mut body).await.expect("read body");
    let mut wr = rd.into_inner();
    let _ = wr
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        .await;
    (head, String::from_utf8_lossy(&body).to_string())
}

#[tokio::test]
async fn alerts_deliver_through_webhook_e2e() {
    let hook = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind hook: {e}"));
    let hook_addr = hook.local_addr().expect("hook addr");

    let toml_cfg = format!(
        r#"
[server]
listen_addr = "127.0.0.1:0"
replay_buffer_size = 16

[telemetry.webhook]
endpoint = "http://{hook_addr}/siem"
min_severity = "warn"

[[telemetry.alerts]]
name = "auth-burst"
event_class = "auth_failure"
threshold = 2
window_secs = 300

[[workloads]]
workload_id = "agent-m23"
org_id = "org-m23"
token = "tok-m23"
roles = ["reader"]

[[pools]]
name = "m23-pool"
strategy = "round_robin"
allow_private_ip = true
backends = [ {{ id = "up-1", address = "127.0.0.1:1" }} ]

[[routes]]
id = "m23-route"
path_prefix = "/v1"
pool = "m23-pool"

[[policies]]
org_id = "org-m23"
route_id = "m23-route"
methods = ["GET"]
path_prefix = "/v1/repos"
required_roles = ["reader"]
"#
    );

    let compiled =
        CompiledConfig::from_toml_str(&toml_cfg).unwrap_or_else(|e| panic!("compile: {e}"));
    assert_eq!(compiled.alerts.len(), 1);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind gw: {e}"));
    let gw_addr = listener.local_addr().expect("gw addr");
    let proxy = Arc::new(EdgeGateProxy::new(compiled));
    let proxy_srv = Arc::clone(&proxy);
    let (_tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _ = proxy_srv.serve(listener, rx).await;
    });

    // Two unauthenticated requests -> two auth_failure events -> alert fires.
    for _ in 0..2 {
        let req = Request::builder()
            .method("GET")
            .uri("/v1/repos/x")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let status = send_http1(gw_addr, req).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // The webhook flush runs on the 1s timer; the alert event rides the same
    // export stream as the triggering auth_failure events (possibly split
    // across flushes).
    let bodies =
        capture_posts_until(hook, |b| b.contains("\"alert\""), Duration::from_secs(10)).await;
    assert!(!bodies.is_empty(), "no webhook POST received");

    let mut alert = None;
    for body in &bodies {
        let json: serde_json::Value =
            serde_json::from_str(body).unwrap_or_else(|e| panic!("webhook json: {e}\n{body}"));
        if let Some(events) = json["events"].as_array() {
            for e in events {
                if e["event_class"] == "alert" {
                    alert = Some(e.clone());
                }
            }
        }
    }
    let alert =
        alert.unwrap_or_else(|| panic!("no alert-class event in webhook batches: {bodies:?}"));
    assert_eq!(alert["severity"], "error");
    assert!(alert["risk_reason"]
        .as_str()
        .unwrap_or("")
        .contains("alert:auth-burst"));
    assert_eq!(alert["decision"], "ALERT");

    // Counter is observable via the telemetry JSON endpoint path as well.
    assert_eq!(proxy.telemetry().snapshot().alerts_fired_total, 1);
}
