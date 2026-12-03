//! HS256 JWT bearer-token validation for workload authentication (`INV-36`,
//! ADR-013). Deliberately minimal: compact JWS only, `alg` must be exactly
//! `"HS256"` (no algorithm negotiation, so alg-confusion is impossible),
//! strict `iss`/`aud`/`sub`/`exp`/`nbf` claim validation, constant-time
//! signature comparison.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;
use subtle::ConstantTimeEq;

use crate::config::CompiledJwtWorkload;
use crate::export::hmac_sha256;
use crate::EdgeGateError;

/// Clock-skew leeway applied to `exp`/`nbf` validation (seconds).
const CLOCK_LEEWAY_SECS: i64 = 30;

/// Audiences are `aud: "x"` or `aud: ["x", "y"]` per RFC 7519.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    fn contains(&self, expected: &str) -> bool {
        match self {
            Audience::One(a) => a == expected,
            Audience::Many(list) => list.iter().any(|a| a == expected),
        }
    }
}

#[derive(Debug, Deserialize)]
struct JwtClaimsWire {
    iss: Option<String>,
    sub: Option<String>,
    aud: Option<Audience>,
    exp: Option<i64>,
    nbf: Option<i64>,
    /// Optional IdP-asserted roles; replaces config roles when present.
    roles: Option<Vec<String>>,
}

/// Validated JWT identity extracted from a bearer token.
#[derive(Debug, Clone)]
pub struct JwtIdentity {
    /// `sub` claim — must equal the workload's `workload_id`.
    pub subject: String,
    /// `iss` claim (already verified against the workload's configured issuer).
    pub issuer: String,
    /// `exp` claim (unix seconds).
    pub expires_at: i64,
    /// Optional `roles` claim — replaces config roles when present.
    pub roles: Option<Vec<String>>,
}

fn b64url_decode(segment: &str) -> Result<Vec<u8>, EdgeGateError> {
    // JWT base64url is unpadded; tolerate stray '=' padding by stripping it.
    let trimmed = segment.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|_| EdgeGateError::Unauthorized("malformed JWT encoding".to_string()))
}

fn decode_claims(payload_segment: &str) -> Result<JwtClaimsWire, EdgeGateError> {
    let bytes = b64url_decode(payload_segment)?;
    serde_json::from_slice(&bytes)
        .map_err(|_| EdgeGateError::Unauthorized("malformed JWT claims".to_string()))
}

/// Extracts the `sub` claim WITHOUT signature verification — used only to
/// select which workload's secret to verify against. The returned subject is
/// never trusted until `validate` succeeds.
pub fn unverified_subject(token: &str) -> Result<String, EdgeGateError> {
    let mut parts = token.split('.');
    let (_header, payload, signature) =
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(h), Some(p), Some(s), None)
                if !h.is_empty() && !p.is_empty() && !s.is_empty() =>
            {
                (h, p, s)
            }
            _ => {
                return Err(EdgeGateError::Unauthorized(
                    "malformed JWT structure".to_string(),
                ));
            }
        };
    let _ = signature;
    let claims = decode_claims(payload)?;
    claims
        .sub
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| EdgeGateError::Unauthorized("JWT missing sub claim".to_string()))
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Validates a compact HS256 JWT against a specific workload's configured
/// issuer/audience/secret. Fails closed on every deviation.
pub fn validate(
    token: &str,
    workload: &CompiledJwtWorkload,
    now: i64,
) -> Result<JwtIdentity, EdgeGateError> {
    let mut parts = token.split('.');
    let (header_seg, payload_seg, sig_seg) =
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(h), Some(p), Some(s), None)
                if !h.is_empty() && !p.is_empty() && !s.is_empty() =>
            {
                (h, p, s)
            }
            _ => {
                return Err(EdgeGateError::Unauthorized(
                    "malformed JWT structure".to_string(),
                ));
            }
        };

    // Header: alg must be exactly "HS256" — no negotiation, no confusion.
    let header_bytes = b64url_decode(header_seg)?;
    let header: serde_json::Value = serde_json::from_slice(&header_bytes)
        .map_err(|_| EdgeGateError::Unauthorized("malformed JWT header".to_string()))?;
    if header.get("alg").and_then(|v| v.as_str()) != Some("HS256") {
        return Err(EdgeGateError::Unauthorized(
            "unsupported JWT alg".to_string(),
        ));
    }

    // Signature: HMAC-SHA256 over "<header>.<payload>", constant-time compare.
    let signature = b64url_decode(sig_seg)?;
    let signing_input = format!("{header_seg}.{payload_seg}");
    let expected = hmac_sha256(workload.secret.as_bytes(), signing_input.as_bytes());
    if signature.len() != expected.len()
        || !bool::from(signature.as_slice().ct_eq(expected.as_slice()))
    {
        return Err(EdgeGateError::Unauthorized(
            "invalid JWT signature".to_string(),
        ));
    }

    let claims = decode_claims(payload_seg)?;

    let issuer = claims
        .iss
        .ok_or_else(|| EdgeGateError::Unauthorized("JWT missing iss".to_string()))?;
    if issuer != workload.issuer {
        return Err(EdgeGateError::Unauthorized(
            "JWT issuer mismatch".to_string(),
        ));
    }

    let aud = claims
        .aud
        .ok_or_else(|| EdgeGateError::Unauthorized("JWT missing aud".to_string()))?;
    if !aud.contains(&workload.audience) {
        return Err(EdgeGateError::Unauthorized(
            "JWT audience mismatch".to_string(),
        ));
    }

    let subject = claims
        .sub
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| EdgeGateError::Unauthorized("JWT missing sub".to_string()))?;
    if subject != workload.workload.workload_id {
        return Err(EdgeGateError::Unauthorized(
            "JWT subject mismatch".to_string(),
        ));
    }

    let expires_at = claims
        .exp
        .ok_or_else(|| EdgeGateError::Unauthorized("JWT missing exp".to_string()))?;
    if now > expires_at + CLOCK_LEEWAY_SECS {
        return Err(EdgeGateError::Unauthorized("JWT expired".to_string()));
    }
    if let Some(nbf) = claims.nbf {
        if now + CLOCK_LEEWAY_SECS < nbf {
            return Err(EdgeGateError::Unauthorized("JWT not yet valid".to_string()));
        }
    }

    Ok(JwtIdentity {
        subject,
        issuer,
        expires_at,
        roles: claims.roles,
    })
}

/// Convenience wrapper using wall-clock time.
pub fn validate_now(
    token: &str,
    workload: &CompiledJwtWorkload,
) -> Result<JwtIdentity, EdgeGateError> {
    validate(token, workload, now_unix())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audience_string_and_array_forms() {
        let one: Audience = serde_json::from_str("\"edgegate\"").unwrap_or_else(|e| panic!("{e}"));
        let many: Audience =
            serde_json::from_str("[\"a\", \"edgegate\"]").unwrap_or_else(|e| panic!("{e}"));
        assert!(one.contains("edgegate"));
        assert!(many.contains("edgegate"));
        assert!(!one.contains("other"));
    }
}
