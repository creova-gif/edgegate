//! Milestone 20 — Workload JWT bearer authentication (`INV-36`, ADR-013):
//! HS256-only JWTs with strict iss/aud/sub/exp/nbf validation, env-resolved
//! secrets, and optional `roles` claim override.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use edgegate::auth::{HeaderTokenAuthenticator, WorkloadAuthenticator, WORKLOAD_TOKEN_HEADER};
use edgegate::config::CompiledConfig;
use edgegate::EdgeGateError;
use http::{HeaderMap, HeaderValue};
use sha2::{Digest, Sha256};

const JWT_SECRET: &str = "m20-test-hmac-secret-0123456789";
const JWT_ENV: &str = "EDGEGATE_M20_JWT_SECRET";

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let d = Sha256::digest(key);
        k[..32].copy_from_slice(&d);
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

fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

fn mint_jwt(secret: &str, header_json: &str, claims_json: &str) -> String {
    let signing_input = format!(
        "{}.{}",
        b64url(header_json.as_bytes()),
        b64url(claims_json.as_bytes())
    );
    let sig = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
    format!("{signing_input}.{}", b64url(&sig))
}

fn mint_valid(secret: &str, claims_override: &str) -> String {
    let claims = format!(
        r#"{{"iss":"https://idp.test","aud":"edgegate","sub":"jwt-agent","exp":{},"nbf":{},"iat":{}{}}}"#,
        now() + 3600,
        now() - 60,
        now() - 60,
        claims_override
    );
    mint_jwt(secret, r#"{"alg":"HS256","typ":"JWT"}"#, &claims)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

const BASE_TOML: &str = r#"
[server]
listen_addr = "127.0.0.1:0"

[[workloads]]
workload_id = "jwt-agent"
org_id = "org-jwt"
jwt = { issuer = "https://idp.test", audience = "edgegate", secret_env = "EDGEGATE_M20_JWT_SECRET" }
roles = ["reader"]
"#;

fn compile(toml: &str) -> edgegate::config::CompiledConfig {
    let arc = CompiledConfig::from_toml_str(toml).unwrap_or_else(|e| panic!("compile: {e}"));
    (*arc).clone()
}

fn auth_for(compiled: &edgegate::config::CompiledConfig) -> HeaderTokenAuthenticator {
    HeaderTokenAuthenticator::new(compiled.workloads.clone(), compiled.jwt_workloads.clone())
}

fn bearer_headers(token: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap_or_else(|e| panic!("{e}")),
    );
    h
}

fn setup_env() {
    std::env::set_var(JWT_ENV, JWT_SECRET);
}

#[test]
fn valid_jwt_authenticates_with_config_roles() {
    setup_env();
    let compiled = compile(BASE_TOML);
    assert!(
        compiled.workloads.is_empty(),
        "jwt-only workload has no token digest"
    );
    assert!(compiled.jwt_workloads.contains_key("jwt-agent"));

    let auth = auth_for(&compiled);
    let token = mint_valid(JWT_SECRET, "");
    let id = auth
        .authenticate(&bearer_headers(&token))
        .unwrap_or_else(|e| panic!("expected ok: {e}"));
    assert_eq!(id.workload_id, "jwt-agent");
    assert_eq!(id.org_id, "org-jwt");
    assert!(id.roles.contains("reader"));
}

#[test]
fn roles_claim_replaces_config_roles() {
    setup_env();
    let compiled = compile(BASE_TOML);
    let auth = auth_for(&compiled);
    let token = mint_valid(JWT_SECRET, r#","roles":["admin","reader"]"#);
    let id = auth
        .authenticate(&bearer_headers(&token))
        .unwrap_or_else(|e| panic!("expected ok: {e}"));
    assert!(id.roles.contains("admin"));
    assert!(id.roles.contains("reader"));
    assert_eq!(id.roles.len(), 2);
}

#[test]
fn rejects_bad_tokens() {
    setup_env();
    let compiled = compile(BASE_TOML);
    let auth = auth_for(&compiled);

    let cases: Vec<(&str, String)> = vec![
        ("expired", {
            let claims = format!(
                r#"{{"iss":"https://idp.test","aud":"edgegate","sub":"jwt-agent","exp":{},"iat":{}}}"#,
                now() - 7200,
                now() - 7200
            );
            mint_jwt(JWT_SECRET, r#"{"alg":"HS256","typ":"JWT"}"#, &claims)
        }),
        ("wrong issuer", {
            let claims = format!(
                r#"{{"iss":"https://evil.test","aud":"edgegate","sub":"jwt-agent","exp":{}}}"#,
                now() + 3600
            );
            mint_jwt(JWT_SECRET, r#"{"alg":"HS256","typ":"JWT"}"#, &claims)
        }),
        ("wrong audience", {
            let claims = format!(
                r#"{{"iss":"https://idp.test","aud":"other","sub":"jwt-agent","exp":{}}}"#,
                now() + 3600
            );
            mint_jwt(JWT_SECRET, r#"{"alg":"HS256","typ":"JWT"}"#, &claims)
        }),
        ("wrong subject", {
            let claims = format!(
                r#"{{"iss":"https://idp.test","aud":"edgegate","sub":"other-agent","exp":{}}}"#,
                now() + 3600
            );
            mint_jwt(JWT_SECRET, r#"{"alg":"HS256","typ":"JWT"}"#, &claims)
        }),
        ("bad signature", {
            let token = mint_valid(JWT_SECRET, "");
            let mut parts: Vec<&str> = token.split('.').collect();
            parts[2] = "AAAA";
            parts.join(".")
        }),
        ("alg none", {
            let claims = format!(
                r#"{{"iss":"https://idp.test","aud":"edgegate","sub":"jwt-agent","exp":{}}}"#,
                now() + 3600
            );
            format!(
                "{}.{}.",
                b64url(br#"{"alg":"none","typ":"JWT"}"#),
                b64url(claims.as_bytes())
            )
        }),
        ("alg RS256", {
            let claims = format!(
                r#"{{"iss":"https://idp.test","aud":"edgegate","sub":"jwt-agent","exp":{}}}"#,
                now() + 3600
            );
            mint_jwt(JWT_SECRET, r#"{"alg":"RS256","typ":"JWT"}"#, &claims)
        }),
        ("missing exp", {
            let claims = r#"{"iss":"https://idp.test","aud":"edgegate","sub":"jwt-agent"}"#;
            mint_jwt(JWT_SECRET, r#"{"alg":"HS256","typ":"JWT"}"#, claims)
        }),
        ("future nbf", {
            let claims = format!(
                r#"{{"iss":"https://idp.test","aud":"edgegate","sub":"jwt-agent","exp":{},"nbf":{}}}"#,
                now() + 3600,
                now() + 7200
            );
            mint_jwt(JWT_SECRET, r#"{"alg":"HS256","typ":"JWT"}"#, &claims)
        }),
        ("not a jwt", "just-a-string".to_string()),
    ];

    for (name, token) in cases {
        let result = auth.authenticate(&bearer_headers(&token));
        assert!(
            matches!(result, Err(EdgeGateError::Unauthorized(_))),
            "case '{name}' should be unauthorized, got {result:?}"
        );
    }
}

#[test]
fn static_token_and_jwt_both_work_for_dual_workload() {
    setup_env();
    let toml = format!("{BASE_TOML}token = \"dual-static-token\"\n");
    let compiled = compile(&toml);
    assert_eq!(compiled.workloads.len(), 1);
    assert!(compiled.jwt_workloads.contains_key("jwt-agent"));

    let auth = auth_for(&compiled);

    // Static token path unchanged.
    let mut h = HeaderMap::new();
    h.insert(
        WORKLOAD_TOKEN_HEADER,
        HeaderValue::from_static("dual-static-token"),
    );
    let id = auth
        .authenticate(&h)
        .unwrap_or_else(|e| panic!("static token should work: {e}"));
    assert_eq!(id.workload_id, "jwt-agent");

    // JWT path also works.
    let token = mint_valid(JWT_SECRET, "");
    let id = auth
        .authenticate(&bearer_headers(&token))
        .unwrap_or_else(|e| panic!("jwt should work: {e}"));
    assert_eq!(id.workload_id, "jwt-agent");
}

#[test]
fn compile_validation_for_jwt_workloads() {
    setup_env();

    // JWT-only workload compiles.
    assert!(CompiledConfig::from_toml_str(BASE_TOML).is_ok());

    // Neither token nor jwt -> error.
    let neither = BASE_TOML.replace(
        r#"jwt = { issuer = "https://idp.test", audience = "edgegate", secret_env = "EDGEGATE_M20_JWT_SECRET" }"#,
        "",
    );
    assert!(CompiledConfig::from_toml_str(&neither).is_err());

    // Unset secret_env -> error.
    std::env::remove_var("EDGEGATE_M20_UNSET_SECRET");
    let unset = BASE_TOML.replace(JWT_ENV, "EDGEGATE_M20_UNSET_SECRET");
    assert!(CompiledConfig::from_toml_str(&unset).is_err());

    // Duplicate jwt workload_id across orgs -> error.
    let dup = format!(
        "{BASE_TOML}\n[[workloads]]\nworkload_id = \"jwt-agent\"\norg_id = \"org-other\"\njwt = {{ issuer = \"https://idp.test\", audience = \"edgegate\", secret_env = \"{JWT_ENV}\" }}\n"
    );
    assert!(CompiledConfig::from_toml_str(&dup).is_err());

    // Empty issuer -> error.
    let empty_iss = BASE_TOML.replace("https://idp.test", "  ");
    assert!(CompiledConfig::from_toml_str(&empty_iss).is_err());
}

#[test]
fn token_header_takes_precedence_over_bearer() {
    setup_env();
    // Workload with both static token and jwt.
    let toml = format!("{BASE_TOML}token = \"prec-tok\"\n");
    let compiled = compile(&toml);
    let auth = auth_for(&compiled);

    // Both headers present: static token path wins (documented precedence).
    let mut h = bearer_headers(&mint_valid(JWT_SECRET, ""));
    h.insert(WORKLOAD_TOKEN_HEADER, HeaderValue::from_static("prec-tok"));
    let id = auth
        .authenticate(&h)
        .unwrap_or_else(|e| panic!("expected ok: {e}"));
    assert_eq!(id.workload_id, "jwt-agent");
}
