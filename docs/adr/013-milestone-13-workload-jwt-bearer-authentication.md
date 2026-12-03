# ADR-013: Milestone 13 — Workload JWT Bearer Authentication (HS256, Env-Resolved Secret)

- **Status:** Accepted
- **Date:** 2026-12-09
- **Owner:** Justin Mafie

## Context

The "Security Intelligence and Trust Moat" program requires **identity-aware
access controls**. Today every workload authenticates with a static
`X-EdgeGate-Token` (`INV-02`) — a config-declared shared secret hashed at
compile time. That is appropriate for service-to-service bootstrap but cannot
integrate with an organizational IdP: tokens cannot expire, cannot be
short-lived, cannot carry identity claims, and rotation requires a config
reload. The gap analysis
(`docs/security/SECURITY_RESPONSIBILITIES.md`) lists "no federated identity
(no OIDC/SPIFFE — tokens are config-static)" as a top-tier gap.

This ADR scopes the **first increment**: JWT bearer authentication for
workloads, deliberately bounded.

## Decision

Add optional per-workload JWT authentication alongside (not replacing) static
tokens:

```toml
[[workloads]]
workload_id = "agent-1"
org_id = "org-alpha"
jwt = { issuer = "https://idp.example.com", audience = "edgegate",
        secret_env = "AGENT_1_JWT_SECRET" }
roles = ["repo:read"]
```

1. **HS256 only.** HMAC-SHA256 is the sole accepted `alg`. The header `alg`
   claim must be exactly `"HS256"`; any other value (including `none`, `RS256`,
   `HS384`) is rejected before signature verification. There is no algorithm
   negotiation surface, so alg-confusion attacks are impossible by
   construction.
2. **Zero-secret discipline.** The HMAC key is resolved from `secret_env` at
   config compile time and stored in a `Zeroizing` wrapper. Inline secrets are
   not permitted — consistent with webhook `secret_env` (`INV-32`).
3. **Strict claim validation.** `iss` must equal the configured issuer, `aud`
   must contain the configured audience (string or array form), `exp` is
   required and must be in the future (30s clock-skew leeway), `nbf` is
   honored when present, `sub` is required and is the lookup key. Tokens are
   compact JWS (three dot-separated segments); JWE and detached payloads are
   rejected by the three-segment check.
4. **Identity mapping.** `sub` must equal a configured `workload_id` among
   JWT-enabled workloads; `org_id`, `roles`, and `max_concurrent_requests`
   come from the workload record — authorization (`INV-04`) is unchanged. An
   optional `roles` claim in the JWT **replaces** config roles when present
   (the IdP is the source of truth for role assignment); when absent, config
   roles apply. This is documented, not implicit.
5. **Transport.** `Authorization: Bearer <jwt>` on the data listener. The
   static `X-EdgeGate-Token` path is unchanged; Bearer is attempted when the
   edgegate token header is absent. `Authorization` forwarding behavior to
   upstreams is unchanged (it was already client-controlled).
6. **No JWKS / no RS256 / no OIDC discovery in v0.** This is a deliberate
   scope cut: symmetric-secret JWT validates the *mechanism* (claim
   validation, expiry, identity mapping, audit attribution) without pulling
   in an HTTP-fetching JWKS client, RSA/ECDSA crypto dependencies, or
   issuer-trust plumbing. Those are follow-on milestones requiring their own
   ADRs.

## Alternatives Considered

- **`jsonwebtoken` crate (full OIDC/JWKS):** rejected for v0 — pulls a large
  crypto dependency tree (RSA, ECDSA, Ed25519) into a deliberately minimal
  binary, and JWKS fetching introduces a network dependency on the request
  path's trust bootstrap. Can be revisited when RS256/ES256 is actually
  needed.
- **SPIFFE/SPIRE workload identity:** correct long-term answer for
  zero-trust mesh identity, but requires a SPIRE deployment and X.509-SVID
  plumbing far beyond a proxy milestone. Deferred.
- **Static tokens only (status quo):** cannot express expiry or IdP-issued
  identity; rotation is a reload, not a token refresh.
- **Allowing `alg` from a configured allowlist:** unnecessary surface —
  supporting exactly one algorithm removes a whole bug class.

## Consequences & Failure Modes

- **HS256 is symmetric.** The IdP and EdgeGate share a secret; compromise of
  either side forges tokens. Acceptable for v0 where the "IdP" is a
  controlled token issuer (e.g., a CI pipeline or internal auth service);
  RS256/ES256 via JWKS is the documented upgrade path.
- **No revocation.** JWTs are valid until `exp`; there is no denylist. Short
  `exp` values are the mitigation — documented in `SECURITY.md`.
- **Secret sprawl.** One `secret_env` per workload means N env vars. A
  shared-issuer deployment can reuse one secret across workloads (each
  workload's `jwt` block still pins its own `sub` mapping).
- **Clock dependence.** `exp`/`nbf` validation uses system time; a badly
  skewed host clock causes false rejects (fail-closed) — acceptable.
- **`roles` claim is trusted.** A forged or mis-issued token with a `roles`
  claim grants those roles; this is inherent to bearer tokens and why `exp`
  should be short. Config-roles fallback keeps behavior predictable when the
  claim is absent.
