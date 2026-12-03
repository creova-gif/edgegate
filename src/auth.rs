use std::collections::{HashMap, HashSet};

use http::HeaderMap;
use subtle::ConstantTimeEq;

use crate::config::{sha256_digest, CompiledJwtWorkload, CompiledWorkload};
use crate::jwt;
use crate::EdgeGateError;

/// Locked workload authentication header (unconditionally stripped before upstream forwarding).
pub const WORKLOAD_TOKEN_HEADER: &str = "x-edgegate-token";

/// Standard bearer-auth header carrying a JWT (`INV-36`, ADR-013).
const AUTHORIZATION_HEADER: &str = "authorization";

/// Verified workload identity with RBAC roles (`Milestone 2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadIdentity {
    pub workload_id: String,
    pub org_id: String,
    pub roles: HashSet<String>,
    pub max_concurrent_requests: Option<usize>,
}

/// Trait seam for workload authentication (header token or transport-bound UDS socket).
pub trait WorkloadAuthenticator: Send + Sync {
    fn authenticate(&self, headers: &HeaderMap) -> Result<WorkloadIdentity, EdgeGateError>;
}

/// Constant-time SHA-256 token authenticator backed by `CompiledConfig.workloads`,
/// with optional JWT bearer authentication (`INV-36`) backed by
/// `CompiledConfig.jwt_workloads`.
#[derive(Debug, Clone)]
pub struct HeaderTokenAuthenticator {
    workloads: HashMap<[u8; 32], CompiledWorkload>,
    jwt_workloads: HashMap<String, CompiledJwtWorkload>,
}

impl HeaderTokenAuthenticator {
    pub fn new(
        workloads: HashMap<[u8; 32], CompiledWorkload>,
        jwt_workloads: HashMap<String, CompiledJwtWorkload>,
    ) -> Self {
        Self {
            workloads,
            jwt_workloads,
        }
    }

    /// Attempts JWT bearer auth (`INV-36`). The `sub` claim selects the
    /// workload; the signature is verified against that workload's secret
    /// before any claim is trusted.
    fn authenticate_jwt(&self, token: &str) -> Result<WorkloadIdentity, EdgeGateError> {
        if self.jwt_workloads.is_empty() {
            return Err(EdgeGateError::Unauthorized(
                "JWT auth not configured".to_string(),
            ));
        }
        let subject = jwt::unverified_subject(token)?;
        let workload = self
            .jwt_workloads
            .get(&subject)
            .ok_or_else(|| EdgeGateError::Unauthorized("unknown JWT subject".to_string()))?;
        let identity = jwt::validate_now(token, workload)?;
        Ok(WorkloadIdentity {
            workload_id: workload.workload.workload_id.clone(),
            org_id: workload.workload.org_id.clone(),
            // `roles` claim replaces config roles when present (ADR-013).
            roles: identity
                .roles
                .map(|r| r.into_iter().collect())
                .unwrap_or_else(|| workload.workload.roles.clone()),
            max_concurrent_requests: workload.workload.max_concurrent_requests,
        })
    }
}

impl WorkloadAuthenticator for HeaderTokenAuthenticator {
    fn authenticate(&self, headers: &HeaderMap) -> Result<WorkloadIdentity, EdgeGateError> {
        // Static token path (`INV-02`) takes precedence when the header is
        // present; otherwise fall through to JWT bearer (`INV-36`).
        if let Some(header_val) = headers.get(WORKLOAD_TOKEN_HEADER) {
            let raw_token = header_val
                .to_str()
                .map_err(|_| EdgeGateError::Unauthorized("non-ASCII X-EdgeGate-Token".to_string()))?
                .trim();

            if raw_token.is_empty() {
                return Err(EdgeGateError::Unauthorized(
                    "empty X-EdgeGate-Token".to_string(),
                ));
            }

            let candidate_digest = sha256_digest(raw_token.as_bytes());
            if let Some((stored_digest, workload)) = self.workloads.get_key_value(&candidate_digest)
            {
                if bool::from(stored_digest.ct_eq(&candidate_digest)) {
                    return Ok(WorkloadIdentity {
                        workload_id: workload.workload_id.clone(),
                        org_id: workload.org_id.clone(),
                        roles: workload.roles.clone(),
                        max_concurrent_requests: workload.max_concurrent_requests,
                    });
                }
            }

            return Err(EdgeGateError::Unauthorized(
                "invalid workload token".to_string(),
            ));
        }

        // JWT bearer path (`INV-36`): `Authorization: Bearer <jwt>`.
        if let Some(auth_val) = headers.get(AUTHORIZATION_HEADER) {
            let auth_str = auth_val.to_str().map_err(|_| {
                EdgeGateError::Unauthorized("non-ASCII Authorization header".to_string())
            })?;
            let token = auth_str
                .strip_prefix("Bearer ")
                .or_else(|| {
                    // RFC 7235 scheme is case-insensitive.
                    auth_str
                        .get(..7)
                        .filter(|s| s.eq_ignore_ascii_case("bearer "))
                        .and_then(|_| auth_str.get(7..))
                })
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .ok_or_else(|| {
                    EdgeGateError::Unauthorized("unsupported Authorization scheme".to_string())
                })?;
            return self.authenticate_jwt(token);
        }

        Err(EdgeGateError::Unauthorized(
            "missing X-EdgeGate-Token".to_string(),
        ))
    }
}

/// Zero-token transport-bound authenticator used by dedicated per-sandbox Unix domain socket listeners.
#[derive(Debug, Clone)]
pub struct TransportBoundAuthenticator {
    identity: WorkloadIdentity,
}

impl TransportBoundAuthenticator {
    pub fn new(workload: CompiledWorkload) -> Self {
        Self {
            identity: WorkloadIdentity {
                workload_id: workload.workload_id,
                org_id: workload.org_id,
                roles: workload.roles,
                max_concurrent_requests: workload.max_concurrent_requests,
            },
        }
    }
}

impl WorkloadAuthenticator for TransportBoundAuthenticator {
    fn authenticate(&self, _headers: &HeaderMap) -> Result<WorkloadIdentity, EdgeGateError> {
        Ok(self.identity.clone())
    }
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue};

    use super::*;

    fn test_auth() -> HeaderTokenAuthenticator {
        let mut map = HashMap::new();
        map.insert(
            sha256_digest(b"secret-workload-token"),
            CompiledWorkload {
                workload_id: "agent-1".to_string(),
                org_id: "org-alpha".to_string(),
                roles: ["repo:read".to_string()].into_iter().collect(),
                max_concurrent_requests: None,
            },
        );
        HeaderTokenAuthenticator::new(map, HashMap::new())
    }

    #[test]
    fn authenticates_valid_token_with_roles() {
        let auth = test_auth();
        let mut headers = HeaderMap::new();
        headers.insert(
            WORKLOAD_TOKEN_HEADER,
            HeaderValue::from_static("secret-workload-token"),
        );

        let id = auth
            .authenticate(&headers)
            .unwrap_or_else(|e| panic!("expected ok: {e}"));
        assert_eq!(id.workload_id, "agent-1");
        assert_eq!(id.org_id, "org-alpha");
        assert!(id.roles.contains("repo:read"));
    }

    #[test]
    fn transport_bound_authenticator_requires_zero_headers() {
        let auth = TransportBoundAuthenticator::new(CompiledWorkload {
            workload_id: "boxlet-sandbox-1".to_string(),
            org_id: "org-alpha".to_string(),
            roles: ["inference:call".to_string()].into_iter().collect(),
            max_concurrent_requests: None,
        });
        let id = auth
            .authenticate(&HeaderMap::new())
            .unwrap_or_else(|e| panic!("expected ok: {e}"));
        assert_eq!(id.workload_id, "boxlet-sandbox-1");
        assert!(id.roles.contains("inference:call"));
    }

    #[test]
    fn rejects_missing_or_invalid_token() {
        let auth = test_auth();
        let empty = HeaderMap::new();
        assert!(matches!(
            auth.authenticate(&empty),
            Err(EdgeGateError::Unauthorized(_))
        ));

        let mut wrong = HeaderMap::new();
        wrong.insert(
            WORKLOAD_TOKEN_HEADER,
            HeaderValue::from_static("wrong-token"),
        );
        assert!(matches!(
            auth.authenticate(&wrong),
            Err(EdgeGateError::Unauthorized(_))
        ));
    }
}
