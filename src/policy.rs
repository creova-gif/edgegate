use std::sync::{Arc, Mutex};
use std::time::Instant;

use http::{HeaderMap, Method};

use crate::auth::WorkloadIdentity;
use crate::config::{CompiledPolicyRule, PolicyAction};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow {
        max_body_bytes: Option<usize>,
        blocked_body_substrings: Vec<String>,
        allowed_jsonrpc_methods: Option<Vec<String>>,
    },
    Deny {
        reason: String,
    },
    RateLimited {
        reason: String,
    },
}

/// Per-rule predicate trace returned by `PolicyEngine::explain_request` (`INV-28`, `Milestone 12`).
/// Read-only: explain never consumes rate-limit tokens or touches upstreams.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RuleTrace {
    pub rule_index: usize,
    pub org_id: String,
    pub workload_id: Option<String>,
    pub route_id: String,
    pub path_prefix: String,
    /// Names of predicates that matched for this rule, in evaluation order.
    pub matched: Vec<&'static str>,
    /// First predicate that failed, or `None` when every predicate matched.
    pub first_failure: Option<String>,
    /// For the first fully-matching rule only: whether the token bucket had a
    /// token available *without consuming it*. `None` for non-matching rules
    /// and rules without a rate limiter.
    pub rate_limit_available: Option<bool>,
    /// Provenance (`INV-33`): pack name when the rule came from a verified
    /// `[[policy_packs]]` bundle, `None` for inline rules.
    pub source_pack: Option<String>,
}

/// Structured result of a policy dry-run (`INV-28`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PolicyExplanation {
    /// `"allow"`, `"deny"`, or `"rate_limited"`.
    pub decision: String,
    pub reason: String,
    pub rules_evaluated: usize,
    pub trace: Vec<RuleTrace>,
}

/// Trait seam for authorization policy evaluation.
pub trait PolicyEngine: Send + Sync {
    fn evaluate(
        &self,
        identity: &WorkloadIdentity,
        route_id: &str,
        method: &Method,
        path: &str,
    ) -> PolicyDecision {
        self.evaluate_request(identity, route_id, method, path, None, &HeaderMap::new())
    }

    fn evaluate_with_headers(
        &self,
        identity: &WorkloadIdentity,
        route_id: &str,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
    ) -> PolicyDecision {
        self.evaluate_request(identity, route_id, method, path, None, headers)
    }

    fn evaluate_request(
        &self,
        identity: &WorkloadIdentity,
        route_id: &str,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
    ) -> PolicyDecision;

    /// Read-only dry-run evaluation (`INV-28`). Implementations MUST NOT consume
    /// rate-limit tokens, open upstream connections, or resolve secrets.
    /// The default implementation performs a plain `evaluate_request` with an
    /// empty trace; `DefaultDenyPolicyEngine` overrides it with a full
    /// per-rule predicate trace.
    fn explain_request(
        &self,
        identity: &WorkloadIdentity,
        route_id: &str,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
    ) -> PolicyExplanation {
        let decision = self.evaluate_request(identity, route_id, method, path, query, headers);
        let (decision_name, reason) = match decision {
            PolicyDecision::Allow { .. } => ("allow".to_string(), String::new()),
            PolicyDecision::Deny { reason } => ("deny".to_string(), reason),
            PolicyDecision::RateLimited { reason } => ("rate_limited".to_string(), reason),
        };
        PolicyExplanation {
            decision: decision_name,
            reason,
            rules_evaluated: 0,
            trace: Vec::new(),
        }
    }
}

/// Token-bucket rate limiter per policy rule (`Milestone 4`).
#[derive(Debug)]
struct TokenBucket {
    rate_per_sec: f64,
    capacity: f64,
    state: Mutex<(f64, Instant)>,
}

impl TokenBucket {
    fn new(rps: u32, burst: u32) -> Self {
        let capacity = f64::from(burst.max(1));
        Self {
            rate_per_sec: f64::from(rps.max(1)),
            capacity,
            state: Mutex::new((capacity, Instant::now())),
        }
    }

    /// Attempts to consume one token at `now`. Production evaluation passes
    /// `Instant::now()`; labeled eval corpora pass a simulated clock
    /// (`Milestone 22`) to drive deterministic refill sequences.
    fn try_acquire_at(&self, now: Instant) -> bool {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let elapsed = now.duration_since(guard.1).as_secs_f64();
        guard.0 = (guard.0 + elapsed * self.rate_per_sec).min(self.capacity);
        guard.1 = now;
        if guard.0 >= 1.0 {
            guard.0 -= 1.0;
            true
        } else {
            false
        }
    }

    /// Computes the current token level without decrementing it (`INV-28`
    /// explain/dry-run must never consume rate-limit budget).
    fn peek_tokens(&self) -> f64 {
        self.peek_tokens_at(Instant::now())
    }

    fn peek_tokens_at(&self, now: Instant) -> f64 {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let elapsed = now.duration_since(guard.1).as_secs_f64();
        let tokens = (guard.0 + elapsed * self.rate_per_sec).min(self.capacity);
        guard.0 = tokens;
        guard.1 = now;
        tokens
    }

    fn would_allow(&self) -> bool {
        self.peek_tokens() >= 1.0
    }
}

#[derive(Debug, Clone)]
struct PolicyRuleEntry {
    rule: CompiledPolicyRule,
    limiter: Option<Arc<TokenBucket>>,
}

/// Default-deny policy engine checking `(org_id, workload_id, required_roles, route_id, method, path_prefix)`
/// and enforcing optional per-rule token-bucket rate limits.
#[derive(Debug, Clone)]
pub struct DefaultDenyPolicyEngine {
    entries: Vec<PolicyRuleEntry>,
}

impl DefaultDenyPolicyEngine {
    pub fn new(rules: Vec<CompiledPolicyRule>) -> Self {
        let entries = rules
            .into_iter()
            .map(|rule| {
                let limiter = match (rule.rate_limit_rps, rule.rate_limit_burst) {
                    (Some(rps), Some(burst)) => Some(Arc::new(TokenBucket::new(rps, burst))),
                    (Some(rps), None) => Some(Arc::new(TokenBucket::new(rps, rps))),
                    (None, Some(burst)) => Some(Arc::new(TokenBucket::new(burst, burst))),
                    (None, None) => None,
                };
                PolicyRuleEntry { rule, limiter }
            })
            .collect();
        Self { entries }
    }

    /// Core policy evaluation against an explicit timestamp. Production
    /// callers go through `PolicyEngine::evaluate_request`, which passes
    /// `Instant::now()`; the timestamp parameter exists so labeled eval
    /// corpora can drive deterministic token-bucket refill sequences
    /// (`Milestone 22`).
    #[allow(clippy::too_many_arguments)]
    fn evaluate_request_inner(
        &self,
        identity: &WorkloadIdentity,
        route_id: &str,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        now: Instant,
    ) -> PolicyDecision {
        // `INV-35` deny-precedence: any fully-matching `action = "deny"` rule
        // denies the request regardless of declaration order, so a broad allow
        // rule cannot shadow a carve-out. Deny rules never consume rate-limit
        // tokens (they carry no limiter by compile-time validation).
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.rule.action != PolicyAction::Deny {
                continue;
            }
            if rule_predicates_match(
                &entry.rule,
                identity,
                route_id,
                method,
                path,
                query,
                headers,
            ) {
                return PolicyDecision::Deny {
                    reason: format!(
                        "explicit-deny: org '{}' workload '{}' denied by policy rule {} for {} {} on route '{}'",
                        identity.org_id, identity.workload_id, idx, method, path, route_id
                    ),
                };
            }
        }

        for entry in &self.entries {
            let rule = &entry.rule;
            if rule.action == PolicyAction::Deny {
                continue;
            }
            if !rule_predicates_match(rule, identity, route_id, method, path, query, headers) {
                continue;
            }
            if let Some(ref bucket) = entry.limiter {
                if !bucket.try_acquire_at(now) {
                    return PolicyDecision::RateLimited {
                        reason: format!(
                            "rate-limited: org '{}' workload '{}' exceeded token bucket on route '{}'",
                            identity.org_id, identity.workload_id, route_id
                        ),
                    };
                }
            }
            return PolicyDecision::Allow {
                max_body_bytes: rule.max_body_bytes,
                blocked_body_substrings: rule.blocked_body_substrings.clone(),
                allowed_jsonrpc_methods: rule.allowed_jsonrpc_methods.clone(),
            };
        }

        PolicyDecision::Deny {
            reason: format!(
                "default-deny: org '{}' workload '{}' not authorized for {} {} on route '{}'",
                identity.org_id, identity.workload_id, method, path, route_id
            ),
        }
    }

    /// Deterministic-time evaluation for labeled eval corpora
    /// (`evals/datasets/rate_limiting.jsonl`). `#[doc(hidden)]` — not part of
    /// the stable API surface; production traffic must use
    /// `PolicyEngine::evaluate_request`.
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn evaluate_request_at(
        &self,
        identity: &WorkloadIdentity,
        route_id: &str,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        now: Instant,
    ) -> PolicyDecision {
        self.evaluate_request_inner(identity, route_id, method, path, query, headers, now)
    }
}

/// Maximum number of per-rule trace entries returned by `explain_request` (`INV-28`).
pub const EXPLAIN_TRACE_LIMIT: usize = 64;

/// Allocation-free predicate check shared by allow and deny rule evaluation
/// (`INV-35`). Returns true when every non-rate-limit predicate matches;
/// rate limiting is handled by the caller per action. Keep in sync with
/// `rule_predicate_trace`, which produces the explain-side detail.
fn rule_predicates_match(
    rule: &CompiledPolicyRule,
    identity: &WorkloadIdentity,
    route_id: &str,
    method: &Method,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
) -> bool {
    if rule.org_id != identity.org_id {
        return false;
    }
    if let Some(ref allowed_workload) = rule.workload_id {
        if allowed_workload != &identity.workload_id {
            return false;
        }
    }
    if !rule
        .required_roles
        .iter()
        .all(|req_role| identity.roles.contains(req_role))
    {
        return false;
    }
    if rule.route_id != route_id {
        return false;
    }
    if !rule.methods.contains(method) {
        return false;
    }
    if !path_matches_prefix(path, &rule.path_prefix) {
        return false;
    }
    if !rule.required_headers.iter().all(|(k, expected_v)| {
        headers.get(k.as_str()).and_then(|v| v.to_str().ok()) == Some(expected_v.as_str())
    }) {
        return false;
    }
    if let Some(q) = query {
        if !rule.forbidden_query_params.is_empty() {
            let has_forbidden = q
                .split('&')
                .filter(|pair| !pair.is_empty())
                .filter_map(|pair| pair.split('=').next())
                .map(|k| k.trim().to_ascii_lowercase())
                .any(|k| rule.forbidden_query_params.contains(&k));
            if has_forbidden {
                return false;
            }
        }
    }
    rule.forbidden_headers.is_empty()
        || !rule
            .forbidden_headers
            .iter()
            .any(|name| headers.contains_key(name.as_str()))
}

/// Explain-side predicate evaluation (`INV-28`/`INV-35`): returns
/// `(matched_predicates, first_failure)` for one rule. Allocates — only used
/// by `explain_request`, never the request hot path. Keep in sync with
/// `rule_predicates_match`.
fn rule_predicate_trace(
    rule: &CompiledPolicyRule,
    identity: &WorkloadIdentity,
    route_id: &str,
    method: &Method,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
) -> (Vec<&'static str>, Option<String>) {
    let mut matched: Vec<&'static str> = Vec::new();
    let mut first_failure: Option<String> = None;

    macro_rules! check {
        ($name:literal, $cond:expr) => {
            if $cond {
                matched.push($name);
            } else if first_failure.is_none() {
                first_failure = Some($name.to_string());
            }
        };
    }

    check!("org_id", rule.org_id == identity.org_id);
    check!(
        "workload_id",
        rule.workload_id
            .as_ref()
            .is_none_or(|w| w == &identity.workload_id)
    );
    check!(
        "required_roles",
        rule.required_roles
            .iter()
            .all(|r| identity.roles.contains(r))
    );
    check!("route_id", rule.route_id == route_id);
    check!("method", rule.methods.contains(method));
    check!("path_prefix", path_matches_prefix(path, &rule.path_prefix));
    check!(
        "required_headers",
        rule.required_headers.iter().all(|(k, expected_v)| {
            headers.get(k.as_str()).and_then(|v| v.to_str().ok()) == Some(expected_v.as_str())
        })
    );
    check!(
        "forbidden_headers",
        rule.forbidden_headers.is_empty()
            || !rule
                .forbidden_headers
                .iter()
                .any(|name| headers.contains_key(name.as_str()))
    );
    if let Some(q) = query {
        if !rule.forbidden_query_params.is_empty() {
            let has_forbidden = q
                .split('&')
                .filter(|pair| !pair.is_empty())
                .filter_map(|pair| pair.split('=').next())
                .map(|k| k.trim().to_ascii_lowercase())
                .any(|k| rule.forbidden_query_params.contains(&k));
            check!("forbidden_query_params", !has_forbidden);
        } else {
            matched.push("forbidden_query_params");
        }
    } else {
        matched.push("forbidden_query_params");
    }

    (matched, first_failure)
}

impl PolicyEngine for DefaultDenyPolicyEngine {
    fn evaluate_request(
        &self,
        identity: &WorkloadIdentity,
        route_id: &str,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
    ) -> PolicyDecision {
        self.evaluate_request_inner(
            identity,
            route_id,
            method,
            path,
            query,
            headers,
            Instant::now(),
        )
    }

    fn explain_request(
        &self,
        identity: &WorkloadIdentity,
        route_id: &str,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
    ) -> PolicyExplanation {
        let mut trace: Vec<RuleTrace> = Vec::new();

        // `INV-35` deny-precedence: deny rules are evaluated first regardless
        // of declaration order. If any deny rule fully matches, the decision
        // is deny and allow rules are irrelevant — they are not traced.
        let mut deny_match: Option<usize> = None;
        for (idx, entry) in self.entries.iter().enumerate() {
            let rule = &entry.rule;
            if rule.action != PolicyAction::Deny {
                continue;
            }
            let (matched, first_failure) =
                rule_predicate_trace(rule, identity, route_id, method, path, query, headers);
            if first_failure.is_none() && deny_match.is_none() {
                deny_match = Some(idx);
            }
            if trace.len() < EXPLAIN_TRACE_LIMIT {
                trace.push(RuleTrace {
                    rule_index: idx,
                    org_id: rule.org_id.clone(),
                    workload_id: rule.workload_id.clone(),
                    route_id: rule.route_id.clone(),
                    path_prefix: rule.path_prefix.clone(),
                    matched,
                    first_failure,
                    rate_limit_available: None,
                    source_pack: rule.source_pack.clone(),
                });
            }
        }
        if let Some(deny_idx) = deny_match {
            return PolicyExplanation {
                decision: "deny".to_string(),
                reason: format!(
                    "explicit-deny: org '{}' workload '{}' denied by policy rule {} for {} {} on route '{}'",
                    identity.org_id, identity.workload_id, deny_idx, method, path, route_id
                ),
                rules_evaluated: self.entries.len(),
                trace,
            };
        }

        // Allow phase: first fully-matching rule wins (`INV-35`).
        // Scanning continues past the trace cap so a match beyond
        // EXPLAIN_TRACE_LIMIT is still found.
        let mut first_match: Option<usize> = None;
        for (idx, entry) in self.entries.iter().enumerate() {
            let rule = &entry.rule;
            if rule.action != PolicyAction::Allow {
                continue;
            }
            let (matched, first_failure) =
                rule_predicate_trace(rule, identity, route_id, method, path, query, headers);
            // Only the first fully-matching rule reports rate-limit state.
            let is_first_match = first_failure.is_none() && first_match.is_none();
            let rate_limit_available = if is_first_match {
                first_match = Some(idx);
                entry.limiter.as_ref().map(|b| b.would_allow())
            } else {
                None
            };

            if trace.len() < EXPLAIN_TRACE_LIMIT {
                trace.push(RuleTrace {
                    rule_index: idx,
                    org_id: rule.org_id.clone(),
                    workload_id: rule.workload_id.clone(),
                    route_id: rule.route_id.clone(),
                    path_prefix: rule.path_prefix.clone(),
                    matched,
                    first_failure,
                    rate_limit_available,
                    source_pack: rule.source_pack.clone(),
                });
            }
        }
        let rules_evaluated = self.entries.len();

        match first_match.and_then(|idx| self.entries.get(idx)) {
            Some(entry) => {
                let limiter_allows = entry.limiter.as_ref().map(|b| b.would_allow());
                if limiter_allows == Some(false) {
                    PolicyExplanation {
                        decision: "rate_limited".to_string(),
                        reason: format!(
                            "rate-limited: org '{}' workload '{}' would exceed token bucket on route '{}'",
                            identity.org_id, identity.workload_id, route_id
                        ),
                        rules_evaluated,
                        trace,
                    }
                } else {
                    PolicyExplanation {
                        decision: "allow".to_string(),
                        reason: String::new(),
                        rules_evaluated,
                        trace,
                    }
                }
            }
            None => PolicyExplanation {
                decision: "deny".to_string(),
                reason: format!(
                    "default-deny: org '{}' workload '{}' not authorized for {} {} on route '{}'",
                    identity.org_id, identity.workload_id, method, path, route_id
                ),
                rules_evaluated,
                trace,
            },
        }
    }
}

/// Segment-boundary-safe prefix check so `/v1/repos` matches `/v1/repos` and `/v1/repos/foo`,
/// but NEVER `/v1/repos-admin`.
pub fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    let trimmed = prefix.trim_end_matches('/');
    if path == trimmed {
        return true;
    }
    path.strip_prefix(trimmed)
        .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};

    use super::*;

    fn sample_engine() -> DefaultDenyPolicyEngine {
        let mut methods = HashSet::new();
        methods.insert(Method::GET);
        DefaultDenyPolicyEngine::new(vec![CompiledPolicyRule {
            org_id: "org-alpha".to_string(),
            workload_id: Some("agent-1".to_string()),
            required_roles: ["repo:read".to_string()].into_iter().collect(),
            route_id: "github".to_string(),
            methods,
            path_prefix: "/v1/github/repos".to_string(),
            required_headers: HashMap::new(),
            forbidden_query_params: Vec::new(),
            blocked_body_substrings: Vec::new(),
            allowed_jsonrpc_methods: None,
            max_body_bytes: None,
            rate_limit_rps: None,
            rate_limit_burst: None,
            action: crate::config::PolicyAction::Allow,
            forbidden_headers: HashSet::new(),
            source_pack: None,
        }])
    }

    #[test]
    fn allows_exact_org_workload_roles_route_method_and_prefix() {
        let engine = sample_engine();
        let id = WorkloadIdentity {
            workload_id: "agent-1".to_string(),
            org_id: "org-alpha".to_string(),
            roles: ["repo:read".to_string()].into_iter().collect(),
            max_concurrent_requests: None,
        };
        assert_eq!(
            engine.evaluate(&id, "github", &Method::GET, "/v1/github/repos/edgegate"),
            PolicyDecision::Allow {
                max_body_bytes: None,
                blocked_body_substrings: Vec::new(),
                allowed_jsonrpc_methods: None,
            }
        );
    }

    #[test]
    fn denies_missing_required_role() {
        let engine = sample_engine();
        let id = WorkloadIdentity {
            workload_id: "agent-1".to_string(),
            org_id: "org-alpha".to_string(),
            roles: HashSet::new(),
            max_concurrent_requests: None,
        };
        assert!(matches!(
            engine.evaluate(&id, "github", &Method::GET, "/v1/github/repos/edgegate"),
            PolicyDecision::Deny { .. }
        ));
    }

    #[test]
    fn denies_cross_tenant_and_prefix_boundary_bypass() {
        let engine = sample_engine();
        let other_org = WorkloadIdentity {
            workload_id: "agent-1".to_string(),
            org_id: "org-beta".to_string(),
            roles: ["repo:read".to_string()].into_iter().collect(),
            max_concurrent_requests: None,
        };
        assert!(matches!(
            engine.evaluate(&other_org, "github", &Method::GET, "/v1/github/repos"),
            PolicyDecision::Deny { .. }
        ));

        let alpha = WorkloadIdentity {
            workload_id: "agent-1".to_string(),
            org_id: "org-alpha".to_string(),
            roles: ["repo:read".to_string()].into_iter().collect(),
            max_concurrent_requests: None,
        };
        assert!(matches!(
            engine.evaluate(&alpha, "github", &Method::GET, "/v1/github/repos-admin"),
            PolicyDecision::Deny { .. }
        ));
        assert!(matches!(
            engine.evaluate(&alpha, "github", &Method::DELETE, "/v1/github/repos"),
            PolicyDecision::Deny { .. }
        ));
    }
}
