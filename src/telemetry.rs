use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use arc_swap::{ArcSwap, ArcSwapOption};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tracing::info;

const GENESIS_AUDIT_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Sanitized security event mirrored to the OTLP exporter (`INV-29`, `Milestone 12`).
/// Contains only fields already cleared by the `INV-11` sanitization contract —
/// never headers, bodies, query strings, or secret material.
#[derive(Debug, Clone)]
pub struct ExportEvent {
    pub seq: u64,
    pub request_id: u64,
    pub trace_id: String,
    pub org_id: String,
    pub workload_id: String,
    pub route: String,
    pub decision: String,
    pub status: u16,
    pub risk_score: u8,
    pub risk_reason: String,
    pub latency_us: u64,
    pub entry_hash: String,
    pub config_generation: u64,
    /// Notification taxonomy class (`INV-32`).
    pub event_class: SecurityEventClass,
    /// Notification severity tier (`INV-32`).
    pub severity: SecuritySeverity,
}

/// Coarse security-event classification derived deterministically from
/// `(decision, status)` (`INV-32`). This is a notification taxonomy for
/// telemetry/webhook routing — it does NOT identify which control fired;
/// control-specific signals remain in the dedicated `edgegate_*_total`
/// counters. `Allowed` is retained so exporters can filter noise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityEventClass {
    Allowed,
    AuthFailure,
    PolicyDenied,
    PayloadLimit,
    RateLimited,
    UpstreamError,
    GatewayError,
    Blocked,
    /// Synthesized alert event (`INV-37`): emitted by the alerting engine
    /// when a correlation rule fires — never produced by
    /// `classify_security_event`.
    Alert,
}

impl SecurityEventClass {
    /// Parses a config-facing class label (`INV-37` alert rules).
    pub fn from_label(label: &str) -> Option<Self> {
        Some(match label {
            "allowed" => Self::Allowed,
            "auth_failure" => Self::AuthFailure,
            "policy_denied" => Self::PolicyDenied,
            "payload_limit" => Self::PayloadLimit,
            "rate_limited" => Self::RateLimited,
            "upstream_error" => Self::UpstreamError,
            "gateway_error" => Self::GatewayError,
            "blocked" => Self::Blocked,
            "alert" => Self::Alert,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::AuthFailure => "auth_failure",
            Self::PolicyDenied => "policy_denied",
            Self::PayloadLimit => "payload_limit",
            Self::RateLimited => "rate_limited",
            Self::UpstreamError => "upstream_error",
            Self::GatewayError => "gateway_error",
            Self::Blocked => "blocked",
            Self::Alert => "alert",
        }
    }
}

/// Notification severity tier (`INV-32`). Thresholds mirror the OTLP
/// `severityNumber` mapping already used by the exporter (>=80 Error,
/// >=50 Warn, else Info) so both sinks agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecuritySeverity {
    Info,
    Warn,
    Error,
}

impl SecuritySeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }

    /// OTLP-style severity number (9/13/17) for log-style consumers.
    pub fn otlp_number(self) -> u8 {
        match self {
            Self::Info => 9,
            Self::Warn => 13,
            Self::Error => 17,
        }
    }
}

/// Classifies a gateway decision into a notification class (`INV-32`).
pub fn classify_security_event(decision: &str, status: u16) -> SecurityEventClass {
    match decision {
        "ALLOWED" => {
            if status >= 500 {
                SecurityEventClass::UpstreamError
            } else {
                SecurityEventClass::Allowed
            }
        }
        "BLOCKED" => match status {
            401 => SecurityEventClass::AuthFailure,
            403 => SecurityEventClass::PolicyDenied,
            413 => SecurityEventClass::PayloadLimit,
            _ => SecurityEventClass::Blocked,
        },
        "RATE_LIMITED" => SecurityEventClass::RateLimited,
        _ => SecurityEventClass::GatewayError,
    }
}

/// Derives notification severity from the deterministic risk score (`INV-30`/`INV-32`).
pub fn security_severity_for_score(risk_score: u8) -> SecuritySeverity {
    if risk_score >= 80 {
        SecuritySeverity::Error
    } else if risk_score >= 50 {
        SecuritySeverity::Warn
    } else {
        SecuritySeverity::Info
    }
}

/// Deterministic, explainable risk score for a gateway decision (`INV-30`,
/// `Milestone 12`). Derived solely from `(decision, status)` — no ML, no
/// per-workload state. This is an operator prioritization signal, not a
/// detection claim.
pub fn score_decision_risk(decision: &str, status: u16) -> (u8, &'static str) {
    match decision {
        "ALLOWED" => {
            if status >= 500 {
                (40, "upstream_error")
            } else {
                (5, "allowed")
            }
        }
        "BLOCKED" => match status {
            401 => (80, "authentication_failure"),
            403 => (75, "policy_denied"),
            413 => (65, "payload_limit"),
            _ => (70, "blocked"),
        },
        "RATE_LIMITED" => (50, "rate_limited"),
        _ => (60, "gateway_error"),
    }
}

/// Cryptographic SHA-256 hash-chained audit ledger entry (`Milestone 7`).
/// Strictly excludes request/response headers, bodies, and secret material.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuditChainEntry {
    pub seq: u64,
    pub request_id: u64,
    pub trace_id: String,
    pub org_id: String,
    pub workload_id: String,
    pub route: String,
    pub decision: String,
    pub status: u16,
    pub risk_score: u8,
    pub risk_reason: String,
    pub latency_us: u64,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug)]
struct AuditLedgerState {
    seq: u64,
    last_audit_hash: String,
    entries: VecDeque<AuditChainEntry>,
}

/// Sanitized flight-recorder entry for failed (`5xx`/`502`/`503`/`504`), rate-limited (`429`), or shadow-mismatched requests.
/// Strictly excludes request/response headers, bodies, and secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayRecord {
    pub request_id: u64,
    pub trace_id: String,
    pub org_id: String,
    pub workload_id: String,
    pub method: String,
    pub path: String,
    pub route: String,
    pub upstream: String,
    pub status: u16,
    pub shadow_status: Option<u16>,
    pub reason: String,
    pub latency_us: u64,
}

/// Bounded record of a policy-set change observed across a hot reload
/// (`INV-31`, `Milestone 13`). `added`/`removed` are counts of canonical rule
/// fingerprints that entered/left the compiled policy set; a modified rule
/// counts as one removal plus one addition.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PolicyChangeRecord {
    pub config_generation: u64,
    pub added: u64,
    pub removed: u64,
    pub timestamp_epoch_s: u64,
}

/// Maximum retained policy-change records.
pub const POLICY_HISTORY_CAPACITY: usize = 64;

/// Atomic request, decision, rate-limit, shadow, reload, retry, reflection-guard, secret-rotation,
/// latency histogram, flight-recorder, and SHA-256 hash-chained audit ledger telemetry (`Milestone 7`).
#[derive(Debug)]
pub struct Telemetry {
    request_seq: AtomicU64,
    allowed_total: AtomicU64,
    blocked_total: AtomicU64,
    rate_limited_total: AtomicU64,
    upstream_errors_total: AtomicU64,
    reloads_total: AtomicU64,
    reload_failures_total: AtomicU64,
    config_generation: AtomicU64,
    shadow_requests_total: AtomicU64,
    shadow_mismatches_total: AtomicU64,
    secret_reflections_blocked_total: AtomicU64,
    secret_rotations_total: AtomicU64,
    dlp_blocked_total: AtomicU64,
    bulkhead_rejected_total: AtomicU64,
    jsonrpc_blocked_total: AtomicU64,
    retries_total: AtomicU64,
    in_flight_requests: AtomicU64,
    signed_requests_total: AtomicU64,
    telemetry_export_dropped_total: AtomicU64,
    telemetry_export_failures_total: AtomicU64,
    telemetry_webhook_dropped_total: AtomicU64,
    telemetry_webhook_failures_total: AtomicU64,
    alerts_fired_total: AtomicU64,
    alert_seq: AtomicU64,
    alert_rules: ArcSwap<Vec<crate::config::CompiledAlertRule>>,
    alert_state: Mutex<Vec<AlertWindow>>,
    export_tx: ArcSwapOption<mpsc::Sender<ExportEvent>>,
    latency_le_100us: AtomicU64,
    latency_le_500us: AtomicU64,
    latency_le_1000us: AtomicU64,
    latency_le_5000us: AtomicU64,
    latency_le_10000us: AtomicU64,
    latency_le_50000us: AtomicU64,
    latency_sum_us: AtomicU64,
    latency_count: AtomicU64,
    replay_capacity: usize,
    replay_ring: Mutex<VecDeque<ReplayRecord>>,
    audit_ledger: Mutex<AuditLedgerState>,
    policy_history: Mutex<VecDeque<PolicyChangeRecord>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TelemetrySnapshot {
    pub allowed_total: u64,
    pub blocked_total: u64,
    pub rate_limited_total: u64,
    pub upstream_errors_total: u64,
    pub reloads_total: u64,
    pub reload_failures_total: u64,
    pub config_generation: u64,
    pub shadow_requests_total: u64,
    pub shadow_mismatches_total: u64,
    pub secret_reflections_blocked_total: u64,
    pub secret_rotations_total: u64,
    pub dlp_blocked_total: u64,
    pub bulkhead_rejected_total: u64,
    pub jsonrpc_blocked_total: u64,
    pub retries_total: u64,
    pub in_flight_requests: u64,
    pub signed_requests_total: u64,
    pub telemetry_export_dropped_total: u64,
    pub telemetry_export_failures_total: u64,
    pub telemetry_webhook_dropped_total: u64,
    pub telemetry_webhook_failures_total: u64,
    pub alerts_fired_total: u64,
}

/// Per-rule tumbling-window correlation state for `INV-37` alerting.
#[derive(Debug)]
struct AlertWindow {
    window_start: Instant,
    count: u64,
    fired: bool,
    last_fired: Option<Instant>,
}

impl AlertWindow {
    fn new_at(now: Instant) -> Self {
        Self {
            window_start: now,
            count: 0,
            fired: false,
            last_fired: None,
        }
    }
}

impl Default for Telemetry {
    fn default() -> Self {
        Self::with_replay_capacity(64)
    }
}

impl Telemetry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_replay_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            request_seq: AtomicU64::new(0),
            allowed_total: AtomicU64::new(0),
            blocked_total: AtomicU64::new(0),
            rate_limited_total: AtomicU64::new(0),
            upstream_errors_total: AtomicU64::new(0),
            reloads_total: AtomicU64::new(0),
            reload_failures_total: AtomicU64::new(0),
            config_generation: AtomicU64::new(1),
            shadow_requests_total: AtomicU64::new(0),
            shadow_mismatches_total: AtomicU64::new(0),
            secret_reflections_blocked_total: AtomicU64::new(0),
            secret_rotations_total: AtomicU64::new(0),
            dlp_blocked_total: AtomicU64::new(0),
            bulkhead_rejected_total: AtomicU64::new(0),
            jsonrpc_blocked_total: AtomicU64::new(0),
            retries_total: AtomicU64::new(0),
            in_flight_requests: AtomicU64::new(0),
            signed_requests_total: AtomicU64::new(0),
            telemetry_export_dropped_total: AtomicU64::new(0),
            telemetry_export_failures_total: AtomicU64::new(0),
            telemetry_webhook_dropped_total: AtomicU64::new(0),
            telemetry_webhook_failures_total: AtomicU64::new(0),
            alerts_fired_total: AtomicU64::new(0),
            alert_seq: AtomicU64::new(0),
            alert_rules: ArcSwap::new(Arc::new(Vec::new())),
            alert_state: Mutex::new(Vec::new()),
            export_tx: ArcSwapOption::empty(),
            latency_le_100us: AtomicU64::new(0),
            latency_le_500us: AtomicU64::new(0),
            latency_le_1000us: AtomicU64::new(0),
            latency_le_5000us: AtomicU64::new(0),
            latency_le_10000us: AtomicU64::new(0),
            latency_le_50000us: AtomicU64::new(0),
            latency_sum_us: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
            replay_capacity: cap,
            replay_ring: Mutex::new(VecDeque::with_capacity(cap)),
            audit_ledger: Mutex::new(AuditLedgerState {
                seq: 0,
                last_audit_hash: GENESIS_AUDIT_HASH.to_string(),
                entries: VecDeque::with_capacity(cap),
            }),
            policy_history: Mutex::new(VecDeque::with_capacity(POLICY_HISTORY_CAPACITY)),
        }
    }

    pub fn next_request_id(&self) -> u64 {
        self.request_seq.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn inc_in_flight(&self) {
        self.in_flight_requests.fetch_add(1, Ordering::AcqRel);
    }

    pub fn dec_in_flight(&self) {
        self.in_flight_requests.fetch_sub(1, Ordering::AcqRel);
    }

    pub fn in_flight_count(&self) -> u64 {
        self.in_flight_requests.load(Ordering::Acquire)
    }

    pub fn record_retry(&self) {
        self.retries_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_signed_request(&self) {
        self.signed_requests_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_secret_reflection_blocked(&self) {
        self.secret_reflections_blocked_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_secret_rotation(&self) {
        self.secret_rotations_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_dlp_blocked(&self) {
        self.dlp_blocked_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_bulkhead_rejected(&self) {
        self.bulkhead_rejected_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_jsonrpc_blocked(&self) {
        self.jsonrpc_blocked_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Attaches the OTLP export channel (`INV-29`). Called once by the proxy
    /// serve loop; safe to call again to replace the sender.
    pub fn attach_exporter(&self, tx: mpsc::Sender<ExportEvent>) {
        self.export_tx.store(Some(Arc::new(tx)));
    }

    /// Detaches the OTLP export channel on shutdown.
    pub fn detach_exporter(&self) {
        self.export_tx.store(None);
    }

    /// Non-blocking enqueue of a sanitized security event for OTLP export.
    /// Drops (with counter) when the bounded queue is full — the data plane
    /// is never blocked by telemetry egress.
    fn enqueue_export(&self, event: ExportEvent) {
        let Some(tx) = self.export_tx.load_full() else {
            return;
        };
        if tx.try_send(event).is_err() {
            self.telemetry_export_dropped_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Installs compiled alert rules (`INV-37`) and resets correlation
    /// windows. Called on startup and every successful config reload.
    pub fn set_alert_rules(&self, rules: Vec<crate::config::CompiledAlertRule>) {
        self.alert_rules.store(Arc::new(rules));
        if let Ok(mut state) = self.alert_state.lock() {
            state.clear();
        }
    }

    /// Feeds one classified request event into the alert correlation engine
    /// (`INV-37`). Cheap fast-path when no rules are configured. Fired alerts
    /// are synthesized `ExportEvent`s enqueued through the same non-blocking
    /// channel as request events — they reach OTLP and webhook sinks with no
    /// additional egress plumbing.
    fn check_alerts(&self, event: &ExportEvent) {
        self.check_alerts_at(event, Instant::now());
    }

    /// Clock-injectable variant for deterministic tests (`INV-37`).
    #[doc(hidden)]
    pub fn check_alerts_at(&self, event: &ExportEvent, now: Instant) {
        let rules = self.alert_rules.load();
        if rules.is_empty() {
            return;
        }
        let mut fired: Vec<ExportEvent> = Vec::new();
        {
            let mut state = match self.alert_state.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if state.len() != rules.len() {
                state.clear();
                state.resize_with(rules.len(), || AlertWindow::new_at(now));
            }
            for (idx, rule) in rules.iter().enumerate() {
                if rule.event_class != event.event_class {
                    continue;
                }
                let window = &mut state[idx];
                if now.duration_since(window.window_start) >= rule.window {
                    // Tumbling reset: count/fired restart, but last_fired
                    // survives so cooldown spans window boundaries.
                    let last_fired = window.last_fired;
                    *window = AlertWindow::new_at(now);
                    window.last_fired = last_fired;
                }
                window.count = window.count.saturating_add(1);
                let cooldown_elapsed = window
                    .last_fired
                    .map(|t| now.duration_since(t) >= rule.cooldown)
                    .unwrap_or(true);
                if window.count >= rule.threshold && !window.fired && cooldown_elapsed {
                    window.fired = true;
                    window.last_fired = Some(now);
                    self.alerts_fired_total.fetch_add(1, Ordering::Relaxed);
                    let seq = self.alert_seq.fetch_add(1, Ordering::Relaxed) + 1;
                    fired.push(ExportEvent {
                        seq,
                        request_id: event.request_id,
                        trace_id: event.trace_id.clone(),
                        org_id: event.org_id.clone(),
                        workload_id: event.workload_id.clone(),
                        route: event.route.clone(),
                        decision: "ALERT".to_string(),
                        status: event.status,
                        risk_score: 100,
                        risk_reason: format!(
                            "alert:{} class={} count={} threshold={} window_secs={}",
                            rule.name,
                            rule.event_class.as_str(),
                            window.count,
                            rule.threshold,
                            rule.window.as_secs()
                        ),
                        latency_us: 0,
                        entry_hash: String::new(),
                        config_generation: self.config_generation.load(Ordering::Acquire),
                        event_class: SecurityEventClass::Alert,
                        severity: SecuritySeverity::Error,
                    });
                }
            }
        }
        for alert in fired {
            self.enqueue_export(alert);
        }
    }

    /// Called by the exporter task when a batch POST fails.
    pub fn record_export_failure(&self) {
        self.telemetry_export_failures_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Called when a webhook event is dropped because the pending buffer is full (`INV-32`).
    pub fn record_webhook_drop(&self) {
        self.telemetry_webhook_dropped_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Called by the exporter task when a webhook POST fails (`INV-32`).
    pub fn record_webhook_failure(&self) {
        self.telemetry_webhook_failures_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_reload_success(&self) -> u64 {
        self.reloads_total.fetch_add(1, Ordering::Relaxed);
        self.config_generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn record_reload_failure(&self) {
        self.reload_failures_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a policy-set change detected across a hot reload (`INV-31`).
    /// Only called when the compiled rule set actually differs — a no-op
    /// reload leaves no history entry.
    pub fn record_policy_change(&self, config_generation: u64, added: u64, removed: u64) {
        let record = PolicyChangeRecord {
            config_generation,
            added,
            removed,
            timestamp_epoch_s: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        };
        let mut guard = match self.policy_history.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.len() >= POLICY_HISTORY_CAPACITY {
            guard.pop_front();
        }
        guard.push_back(record);
    }

    /// Retained policy-change history, oldest first (`INV-31`).
    pub fn policy_history(&self) -> Vec<PolicyChangeRecord> {
        let guard = match self.policy_history.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.iter().cloned().collect()
    }

    /// Head hash of the audit ledger (`GENESIS` when empty) for export manifests.
    pub fn audit_head_hash(&self) -> String {
        let guard = match self.audit_ledger.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.last_audit_hash.clone()
    }

    /// Current config generation counter.
    pub fn current_config_generation(&self) -> u64 {
        self.config_generation.load(Ordering::Acquire)
    }

    /// Self-contained, verifiable organizational security-history export
    /// (`INV-31`). Bundles the hash-chained audit ledger, policy-change
    /// history, and a `manifest_sha256` over the canonical bundle body so a
    /// recipient can verify integrity offline via
    /// [`verify_security_history_json`].
    pub fn security_history_json(&self) -> String {
        let audit = serde_json::json!({
            "valid": self.verify_audit_chain(),
            "head_hash": self.audit_head_hash(),
            "entries": self.audit_entries(),
        });
        let body = serde_json::json!({
            "format": "edgegate-security-history/1",
            "exported_at_epoch_s": SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            "config_generation": self.current_config_generation(),
            "audit": audit,
            "policy_changes": self.policy_history(),
        });
        let canonical = serde_json::to_string(&body).unwrap_or_default();
        let manifest = hex::encode(sha2::Sha256::digest(canonical.as_bytes()));
        let mut bundle = body;
        bundle
            .as_object_mut()
            .map(|m| m.insert("manifest_sha256".to_string(), serde_json::json!(manifest)));
        serde_json::to_string(&bundle).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn record_shadow_outcome(&self, matched: bool) {
        self.shadow_requests_total.fetch_add(1, Ordering::Relaxed);
        if !matched {
            self.shadow_mismatches_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_replay(&self, entry: ReplayRecord) {
        let mut guard = match self.replay_ring.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.len() >= self.replay_capacity {
            guard.pop_front();
        }
        guard.push_back(entry);
    }

    pub fn replay_records(&self) -> Vec<ReplayRecord> {
        let guard = match self.replay_ring.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.iter().cloned().collect()
    }

    pub fn replay_to_json(&self) -> String {
        let records = self.replay_records();
        let mut items = Vec::with_capacity(records.len());
        for r in records {
            let shadow = match r.shadow_status {
                Some(code) => code.to_string(),
                None => "null".to_string(),
            };
            items.push(format!(
                "{{\"request_id\":{},\"trace_id\":\"{}\",\"org_id\":\"{}\",\"workload_id\":\"{}\",\"method\":\"{}\",\"path\":\"{}\",\"route\":\"{}\",\"upstream\":\"{}\",\"status\":{},\"shadow_status\":{},\"reason\":\"{}\",\"latency_us\":{}}}",
                r.request_id,
                escape_json(&r.trace_id),
                escape_json(&r.org_id),
                escape_json(&r.workload_id),
                escape_json(&r.method),
                escape_json(&r.path),
                escape_json(&r.route),
                escape_json(&r.upstream),
                r.status,
                shadow,
                escape_json(&r.reason),
                r.latency_us
            ));
        }
        format!("{{\"records\":[{}]}}", items.join(","))
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        TelemetrySnapshot {
            allowed_total: self.allowed_total.load(Ordering::Relaxed),
            blocked_total: self.blocked_total.load(Ordering::Relaxed),
            rate_limited_total: self.rate_limited_total.load(Ordering::Relaxed),
            upstream_errors_total: self.upstream_errors_total.load(Ordering::Relaxed),
            reloads_total: self.reloads_total.load(Ordering::Relaxed),
            reload_failures_total: self.reload_failures_total.load(Ordering::Relaxed),
            config_generation: self.config_generation.load(Ordering::Acquire),
            shadow_requests_total: self.shadow_requests_total.load(Ordering::Relaxed),
            shadow_mismatches_total: self.shadow_mismatches_total.load(Ordering::Relaxed),
            secret_reflections_blocked_total: self
                .secret_reflections_blocked_total
                .load(Ordering::Relaxed),
            secret_rotations_total: self.secret_rotations_total.load(Ordering::Relaxed),
            dlp_blocked_total: self.dlp_blocked_total.load(Ordering::Relaxed),
            bulkhead_rejected_total: self.bulkhead_rejected_total.load(Ordering::Relaxed),
            jsonrpc_blocked_total: self.jsonrpc_blocked_total.load(Ordering::Relaxed),
            retries_total: self.retries_total.load(Ordering::Relaxed),
            in_flight_requests: self.in_flight_requests.load(Ordering::Acquire),
            signed_requests_total: self.signed_requests_total.load(Ordering::Relaxed),
            telemetry_export_dropped_total: self
                .telemetry_export_dropped_total
                .load(Ordering::Relaxed),
            telemetry_export_failures_total: self
                .telemetry_export_failures_total
                .load(Ordering::Relaxed),
            telemetry_webhook_dropped_total: self
                .telemetry_webhook_dropped_total
                .load(Ordering::Relaxed),
            telemetry_webhook_failures_total: self
                .telemetry_webhook_failures_total
                .load(Ordering::Relaxed),
            alerts_fired_total: self.alerts_fired_total.load(Ordering::Relaxed),
        }
    }

    pub fn to_json(&self) -> String {
        let s = self.snapshot();
        let audit_valid = self.verify_audit_chain();
        format!(
            "{{\"allowed_total\":{},\"blocked_total\":{},\"rate_limited_total\":{},\"upstream_errors_total\":{},\"reloads_total\":{},\"reload_failures_total\":{},\"config_generation\":{},\"shadow_requests_total\":{},\"shadow_mismatches_total\":{},\"secret_reflections_blocked_total\":{},\"secret_rotations_total\":{},\"dlp_blocked_total\":{},\"bulkhead_rejected_total\":{},\"jsonrpc_blocked_total\":{},\"retries_total\":{},\"in_flight_requests\":{},\"signed_requests_total\":{},\"telemetry_export_dropped_total\":{},\"telemetry_export_failures_total\":{},\"telemetry_webhook_dropped_total\":{},\"telemetry_webhook_failures_total\":{},\"alerts_fired_total\":{},\"audit_chain_valid\":{}}}",
            s.allowed_total,
            s.blocked_total,
            s.rate_limited_total,
            s.upstream_errors_total,
            s.reloads_total,
            s.reload_failures_total,
            s.config_generation,
            s.shadow_requests_total,
            s.shadow_mismatches_total,
            s.secret_reflections_blocked_total,
            s.secret_rotations_total,
            s.dlp_blocked_total,
            s.bulkhead_rejected_total,
            s.jsonrpc_blocked_total,
            s.retries_total,
            s.in_flight_requests,
            s.signed_requests_total,
            s.telemetry_export_dropped_total,
            s.telemetry_export_failures_total,
            s.telemetry_webhook_dropped_total,
            s.telemetry_webhook_failures_total,
            s.alerts_fired_total,
            audit_valid
        )
    }

    /// Renders standard Prometheus text format (`# HELP` / `# TYPE`) for all counters, gauges, and latency histograms (`Milestone 7`).
    pub fn to_prometheus(&self) -> String {
        let s = self.snapshot();
        let b100 = self.latency_le_100us.load(Ordering::Relaxed);
        let b500 = self.latency_le_500us.load(Ordering::Relaxed);
        let b1000 = self.latency_le_1000us.load(Ordering::Relaxed);
        let b5000 = self.latency_le_5000us.load(Ordering::Relaxed);
        let b10000 = self.latency_le_10000us.load(Ordering::Relaxed);
        let b50000 = self.latency_le_50000us.load(Ordering::Relaxed);
        let l_sum = self.latency_sum_us.load(Ordering::Relaxed);
        let l_count = self.latency_count.load(Ordering::Relaxed);
        format!(
            "# HELP edgegate_requests_allowed_total Total requests allowed by EdgeGate policy.\n\
             # TYPE edgegate_requests_allowed_total counter\n\
             edgegate_requests_allowed_total {}\n\
             # HELP edgegate_requests_blocked_total Total requests blocked by EdgeGate authentication or policy.\n\
             # TYPE edgegate_requests_blocked_total counter\n\
             edgegate_requests_blocked_total {}\n\
             # HELP edgegate_requests_rate_limited_total Total requests rejected by EdgeGate token-bucket rate limiter.\n\
             # TYPE edgegate_requests_rate_limited_total counter\n\
             edgegate_requests_rate_limited_total {}\n\
             # HELP edgegate_upstream_errors_total Total upstream 5xx or transport errors.\n\
             # TYPE edgegate_upstream_errors_total counter\n\
             edgegate_upstream_errors_total {}\n\
             # HELP edgegate_reloads_total Total successful atomic configuration reloads.\n\
             # TYPE edgegate_reloads_total counter\n\
             edgegate_reloads_total {}\n\
             # HELP edgegate_reload_failures_total Total rejected configuration reload attempts.\n\
             # TYPE edgegate_reload_failures_total counter\n\
             edgegate_reload_failures_total {}\n\
             # HELP edgegate_config_generation Active atomic configuration generation number.\n\
             # TYPE edgegate_config_generation gauge\n\
             edgegate_config_generation {}\n\
             # HELP edgegate_shadow_requests_total Total asynchronous shadow requests dispatched.\n\
             # TYPE edgegate_shadow_requests_total counter\n\
             edgegate_shadow_requests_total {}\n\
             # HELP edgegate_shadow_mismatches_total Total shadow responses whose status differed from primary.\n\
             # TYPE edgegate_shadow_mismatches_total counter\n\
             edgegate_shadow_mismatches_total {}\n\
             # HELP edgegate_secret_reflections_blocked_total Total upstream responses blocked due to reflected injected secret.\n\
             # TYPE edgegate_secret_reflections_blocked_total counter\n\
             edgegate_secret_reflections_blocked_total {}\n\
             # HELP edgegate_secret_rotations_total Total live in-memory secret rotations.\n\
             # TYPE edgegate_secret_rotations_total counter\n\
             edgegate_secret_rotations_total {}\n\
             # HELP edgegate_dlp_blocked_total Total outbound requests blocked by EdgeGate DLP payload inspection.\n\
             # TYPE edgegate_dlp_blocked_total counter\n\
             edgegate_dlp_blocked_total {}\n\
             # HELP edgegate_bulkhead_rejected_total Total requests rejected by per-workload concurrency bulkhead quotas.\n\
             # TYPE edgegate_bulkhead_rejected_total counter\n\
             edgegate_bulkhead_rejected_total {}\n\
             # HELP edgegate_jsonrpc_blocked_total Total requests blocked by JSON-RPC method allowlist policy.\n\
             # TYPE edgegate_jsonrpc_blocked_total counter\n\
             edgegate_jsonrpc_blocked_total {}\n\
             # HELP edgegate_retries_total Total controlled idempotent upstream failover retries.\n\
             # TYPE edgegate_retries_total counter\n\
             edgegate_retries_total {}\n\
             # HELP edgegate_in_flight_requests Current number of in-flight requests being processed.\n\
             # TYPE edgegate_in_flight_requests gauge\n\
             edgegate_in_flight_requests {}\n\
             # HELP edgegate_signed_requests_total Total outbound requests cryptographically signed with HMAC-SHA256.\n\
             # TYPE edgegate_signed_requests_total counter\n\
             edgegate_signed_requests_total {}\n\
             # HELP edgegate_telemetry_export_dropped_total Total security events dropped because the OTLP export queue was full.\n\
             # TYPE edgegate_telemetry_export_dropped_total counter\n\
             edgegate_telemetry_export_dropped_total {}\n\
             # HELP edgegate_telemetry_export_failures_total Total failed OTLP export batch POSTs.\n\
             # TYPE edgegate_telemetry_export_failures_total counter\n\
             edgegate_telemetry_export_failures_total {}\n\
             # HELP edgegate_telemetry_webhook_dropped_total Total webhook security events dropped because the webhook queue was full.\n\
             # TYPE edgegate_telemetry_webhook_dropped_total counter\n\
             edgegate_telemetry_webhook_dropped_total {}\n\
             # HELP edgegate_telemetry_webhook_failures_total Total failed webhook batch POSTs.\n\
             # TYPE edgegate_telemetry_webhook_failures_total counter\n\
             edgegate_telemetry_webhook_failures_total {}\n\
             # HELP edgegate_alerts_fired_total Total alert correlation rule firings (`INV-37`).\n\
             # TYPE edgegate_alerts_fired_total counter\n\
             edgegate_alerts_fired_total {}\n\
             # HELP edgegate_request_duration_microseconds Request latency histogram in microseconds.\n\
             # TYPE edgegate_request_duration_microseconds histogram\n\
             edgegate_request_duration_microseconds_bucket{{le=\"100\"}} {}\n\
             edgegate_request_duration_microseconds_bucket{{le=\"500\"}} {}\n\
             edgegate_request_duration_microseconds_bucket{{le=\"1000\"}} {}\n\
             edgegate_request_duration_microseconds_bucket{{le=\"5000\"}} {}\n\
             edgegate_request_duration_microseconds_bucket{{le=\"10000\"}} {}\n\
             edgegate_request_duration_microseconds_bucket{{le=\"50000\"}} {}\n\
             edgegate_request_duration_microseconds_bucket{{le=\"+Inf\"}} {}\n\
             edgegate_request_duration_microseconds_sum {}\n\
             edgegate_request_duration_microseconds_count {}\n",
            s.allowed_total,
            s.blocked_total,
            s.rate_limited_total,
            s.upstream_errors_total,
            s.reloads_total,
            s.reload_failures_total,
            s.config_generation,
            s.shadow_requests_total,
            s.shadow_mismatches_total,
            s.secret_reflections_blocked_total,
            s.secret_rotations_total,
            s.dlp_blocked_total,
            s.bulkhead_rejected_total,
            s.jsonrpc_blocked_total,
            s.retries_total,
            s.in_flight_requests,
            s.signed_requests_total,
            s.telemetry_export_dropped_total,
            s.telemetry_export_failures_total,
            s.telemetry_webhook_dropped_total,
            s.telemetry_webhook_failures_total,
            s.alerts_fired_total,
            b100,
            b500,
            b1000,
            b5000,
            b10000,
            b50000,
            l_count,
            l_sum,
            l_count
        )
    }

    pub fn audit_entries(&self) -> Vec<AuditChainEntry> {
        let guard = match self.audit_ledger.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.entries.iter().cloned().collect()
    }

    /// Verifies that every retained entry in the hash-chained audit ledger matches its recomputed
    /// SHA-256 digest AND that each entry's `prev_hash` equals the preceding entry's `entry_hash`.
    pub fn verify_audit_chain(&self) -> bool {
        let guard = match self.audit_ledger.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.entries.is_empty() {
            return guard.last_audit_hash == GENESIS_AUDIT_HASH;
        }
        let mut expected_prev: Option<&str> = None;
        for entry in &guard.entries {
            if entry.seq == 1 && entry.prev_hash != GENESIS_AUDIT_HASH {
                return false;
            }
            if let Some(prev) = expected_prev {
                if entry.prev_hash != prev {
                    return false;
                }
            }
            let recomputed = compute_audit_entry_hash(
                &entry.prev_hash,
                entry.seq,
                entry.request_id,
                &entry.trace_id,
                &entry.org_id,
                &entry.workload_id,
                &entry.route,
                &entry.decision,
                entry.status,
                entry.risk_score,
                &entry.risk_reason,
                entry.latency_us,
            );
            if entry.entry_hash != recomputed {
                return false;
            }
            expected_prev = Some(&entry.entry_hash);
        }
        guard
            .entries
            .back()
            .is_some_and(|last| last.entry_hash == guard.last_audit_hash)
    }

    pub fn audit_to_json(&self) -> String {
        let valid = self.verify_audit_chain();
        let entries = self.audit_entries();
        let mut items = Vec::with_capacity(entries.len());
        for e in entries {
            items.push(format!(
                "{{\"seq\":{},\"request_id\":{},\"trace_id\":\"{}\",\"org_id\":\"{}\",\"workload_id\":\"{}\",\"route\":\"{}\",\"decision\":\"{}\",\"status\":{},\"risk_score\":{},\"risk_reason\":\"{}\",\"latency_us\":{},\"prev_hash\":\"{}\",\"entry_hash\":\"{}\"}}",
                e.seq,
                e.request_id,
                escape_json(&e.trace_id),
                escape_json(&e.org_id),
                escape_json(&e.workload_id),
                escape_json(&e.route),
                escape_json(&e.decision),
                e.status,
                e.risk_score,
                escape_json(&e.risk_reason),
                e.latency_us,
                escape_json(&e.prev_hash),
                escape_json(&e.entry_hash)
            ));
        }
        format!("{{\"valid\":{},\"entries\":[{}]}}", valid, items.join(","))
    }

    /// Emits one structured JSON audit/request log line, updates lock-free latency histograms,
    /// and appends a SHA-256 hash-chained entry to the audit ledger.
    /// Strictly excludes request/response headers, bodies, and secret material.
    #[allow(clippy::too_many_arguments)]
    pub fn record_request(
        &self,
        request_id: u64,
        trace_id: &str,
        org_id: &str,
        workload_id: &str,
        route: &str,
        upstream: &str,
        decision: &str,
        status: u16,
        latency_us: u64,
    ) {
        self.record_request_with_trace(
            request_id,
            trace_id,
            org_id,
            workload_id,
            route,
            upstream,
            decision,
            status,
            latency_us,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_request_with_trace(
        &self,
        request_id: u64,
        trace_id: &str,
        org_id: &str,
        workload_id: &str,
        route: &str,
        upstream: &str,
        decision: &str,
        status: u16,
        latency_us: u64,
    ) {
        match decision {
            "ALLOWED" => {
                self.allowed_total.fetch_add(1, Ordering::Relaxed);
                if status >= 500 {
                    self.upstream_errors_total.fetch_add(1, Ordering::Relaxed);
                }
            }
            "BLOCKED" => {
                self.blocked_total.fetch_add(1, Ordering::Relaxed);
            }
            "RATE_LIMITED" => {
                self.rate_limited_total.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.upstream_errors_total.fetch_add(1, Ordering::Relaxed);
            }
        }

        if latency_us <= 100 {
            self.latency_le_100us.fetch_add(1, Ordering::Relaxed);
        }
        if latency_us <= 500 {
            self.latency_le_500us.fetch_add(1, Ordering::Relaxed);
        }
        if latency_us <= 1_000 {
            self.latency_le_1000us.fetch_add(1, Ordering::Relaxed);
        }
        if latency_us <= 5_000 {
            self.latency_le_5000us.fetch_add(1, Ordering::Relaxed);
        }
        if latency_us <= 10_000 {
            self.latency_le_10000us.fetch_add(1, Ordering::Relaxed);
        }
        if latency_us <= 50_000 {
            self.latency_le_50000us.fetch_add(1, Ordering::Relaxed);
        }
        self.latency_sum_us.fetch_add(latency_us, Ordering::Relaxed);
        self.latency_count.fetch_add(1, Ordering::Relaxed);

        let (risk_score, risk_reason) = score_decision_risk(decision, status);
        let event_class = classify_security_event(decision, status);

        let export_event = {
            let mut guard = match self.audit_ledger.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let seq = guard.seq.saturating_add(1);
            let prev_hash = guard.last_audit_hash.clone();
            let entry_hash = compute_audit_entry_hash(
                &prev_hash,
                seq,
                request_id,
                trace_id,
                org_id,
                workload_id,
                route,
                decision,
                status,
                risk_score,
                risk_reason,
                latency_us,
            );
            guard.seq = seq;
            guard.last_audit_hash = entry_hash.clone();
            if guard.entries.len() >= self.replay_capacity {
                guard.entries.pop_front();
            }
            guard.entries.push_back(AuditChainEntry {
                seq,
                request_id,
                trace_id: trace_id.to_string(),
                org_id: org_id.to_string(),
                workload_id: workload_id.to_string(),
                route: route.to_string(),
                decision: decision.to_string(),
                status,
                risk_score,
                risk_reason: risk_reason.to_string(),
                latency_us,
                prev_hash,
                entry_hash: entry_hash.clone(),
            });
            ExportEvent {
                seq,
                request_id,
                trace_id: trace_id.to_string(),
                org_id: org_id.to_string(),
                workload_id: workload_id.to_string(),
                route: route.to_string(),
                decision: decision.to_string(),
                status,
                risk_score,
                risk_reason: risk_reason.to_string(),
                latency_us,
                entry_hash,
                config_generation: self.config_generation.load(Ordering::Acquire),
                event_class,
                severity: security_severity_for_score(risk_score),
            }
        };
        self.check_alerts(&export_event);
        self.enqueue_export(export_event);

        info!(
            target: "edgegate::audit",
            request_id = request_id,
            trace_id = trace_id,
            org_id = org_id,
            workload_id = workload_id,
            route = route,
            upstream = upstream,
            decision = decision,
            status = status,
            latency_us = latency_us,
            "edgegate_request"
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_audit_entry_hash(
    prev_hash: &str,
    seq: u64,
    request_id: u64,
    trace_id: &str,
    org_id: &str,
    workload_id: &str,
    route: &str,
    decision: &str,
    status: u16,
    risk_score: u8,
    risk_reason: &str,
    latency_us: u64,
) -> String {
    let payload = format!(
        "{prev_hash}|{seq}|{request_id}|{trace_id}|{org_id}|{workload_id}|{route}|{decision}|{status}|{risk_score}|{risk_reason}|{latency_us}"
    );
    let mut hasher = Sha256::new();
    hasher.update(payload.as_bytes());
    hex::encode(hasher.finalize())
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c if c < '\x20' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Verifies a raw JSON audit response string from `/_edgegate/admin/audit` cryptographically.
/// Returns the number of verified entries on success, or an error description.
pub fn verify_audit_json(raw_json: &str) -> Result<usize, String> {
    #[derive(serde::Deserialize)]
    struct AuditResponse {
        valid: bool,
        entries: Vec<AuditChainEntry>,
    }

    let parsed: AuditResponse =
        serde_json::from_str(raw_json).map_err(|e| format!("failed to parse audit JSON: {e}"))?;

    if !parsed.valid {
        return Err("server reported valid=false".to_string());
    }

    let mut prev_entry: Option<&AuditChainEntry> = None;
    for entry in &parsed.entries {
        if entry.seq == 1 && entry.prev_hash != GENESIS_AUDIT_HASH {
            return Err(format!(
                "entry seq 1 has invalid prev_hash '{}' (expected genesis hash)",
                entry.prev_hash
            ));
        }
        if let Some(prev) = prev_entry {
            if entry.prev_hash != prev.entry_hash {
                return Err(format!(
                    "entry seq {} prev_hash '{}' does not match previous entry_hash '{}'",
                    entry.seq, entry.prev_hash, prev.entry_hash
                ));
            }
            if entry.seq != prev.seq + 1 {
                return Err(format!(
                    "entry seq {} is not sequential after previous seq {}",
                    entry.seq, prev.seq
                ));
            }
        }
        let recomputed = compute_audit_entry_hash(
            &entry.prev_hash,
            entry.seq,
            entry.request_id,
            &entry.trace_id,
            &entry.org_id,
            &entry.workload_id,
            &entry.route,
            &entry.decision,
            entry.status,
            entry.risk_score,
            &entry.risk_reason,
            entry.latency_us,
        );
        if entry.entry_hash != recomputed {
            return Err(format!(
                "entry seq {} entry_hash '{}' does not match recomputed hash '{}'",
                entry.seq, entry.entry_hash, recomputed
            ));
        }
        prev_entry = Some(entry);
    }

    Ok(parsed.entries.len())
}

/// Verifies a raw JSON security-history bundle produced by
/// [`Telemetry::security_history_json`] (`INV-31`). Checks the format tag,
/// recomputes `manifest_sha256` over the canonical bundle body, verifies the
/// embedded audit chain via [`verify_audit_json`], and cross-checks the
/// declared `head_hash`. Returns `(audit_entries, policy_changes)` on success.
pub fn verify_security_history_json(raw_json: &str) -> Result<(usize, usize), String> {
    let mut bundle: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("failed to parse security history JSON: {e}"))?;

    if bundle.get("format").and_then(|v| v.as_str()) != Some("edgegate-security-history/1") {
        return Err("unrecognized security history format".to_string());
    }
    let manifest = bundle
        .get("manifest_sha256")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing manifest_sha256".to_string())?
        .to_string();
    if let Some(obj) = bundle.as_object_mut() {
        obj.remove("manifest_sha256");
    }
    let canonical = serde_json::to_string(&bundle)
        .map_err(|e| format!("failed to re-canonicalize bundle: {e}"))?;
    let recomputed = hex::encode(Sha256::digest(canonical.as_bytes()));
    if manifest != recomputed {
        return Err("manifest_sha256 does not match bundle contents".to_string());
    }

    let audit = bundle
        .get("audit")
        .ok_or_else(|| "missing audit section".to_string())?;
    if audit.get("valid").and_then(|v| v.as_bool()) != Some(true) {
        return Err("bundle audit.valid is false".to_string());
    }
    let audit_json = serde_json::to_string(audit)
        .map_err(|e| format!("failed to serialize audit section: {e}"))?;
    let entries = verify_audit_json(&audit_json)?;

    let head_hash = audit
        .get("head_hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing audit.head_hash".to_string())?;
    let last_entry_hash = audit
        .get("entries")
        .and_then(|v| v.as_array())
        .and_then(|a| a.last())
        .and_then(|e| e.get("entry_hash"))
        .and_then(|v| v.as_str());
    let expected_head = last_entry_hash.unwrap_or(GENESIS_AUDIT_HASH);
    if head_hash != expected_head {
        return Err("audit.head_hash does not match ledger tail".to_string());
    }

    let policy_changes = bundle
        .get("policy_changes")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    Ok((entries, policy_changes))
}

pub fn init_json_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_current_span(false)
        .with_span_list(false)
        .try_init();
}
