# EdgeGate Claims Register v1.0

Every public claim maps to verifiable evidence. Statuses: VERIFY (state freely), QUALIFY (state only with its condition), BANNED (never state).

## VERIFY
| Claim | Evidence |
|---|---|
| UDS transport-bound workload identity | `src/auth.rs`; tests/milestone9; INV-03 |
| Constant-time token comparison, dual-token rollover | `src/auth.rs` (`subtle`); INV-04/05 |
| Default-deny RBAC + request-attribute policy | `src/policy.rs`; INV-06/07 |
| MCP/JSON-RPC method allowlisting | `src/dlp.rs` AST stage; INV-10 |
| Scoped upstream credential injection + rotation | `src/secrets.rs`; INV-14/15 |
| Outbound HMAC-SHA256 + AWS SigV4 signing | `src/signing.rs` |
| Inbound/outbound mTLS | `src/tls.rs` |
| SSRF resolve-validate-connect; no redirect following | `src/connect.rs`; INV-18/19 |
| Egress DLP, forbidden params, body limits | `src/dlp.rs`; INV-11 |
| Rate, concurrency, payload limits | `src/bulkhead.rs`; INV-20 |
| 4 LB modes, 3-state circuit breakers, shadow pools | `src/lb.rs`; INV-12/13 |
| Sanitized traffic replay | replay path; credential fields scrubbed |
| SHA-256 hash-chained audit logging | `/_edgegate/admin/audit`; `chain_valid`; INV-16 |

## QUALIFY — state the condition every time
| Claim | Required qualifier |
|---|---|
| "Zero-secret workload" | Only under UDS-mount or `internal:true` network config. Workload holds 0 keys because none are provisioned to it — name the config. |
| "Reflection guard" | Opt-in `block_secret_reflection`; encoded/obfuscated upstream reflection is a disclosed residual risk (threat model §5). |
| "Network isolation" | Application-level egress control only. Host/kernel isolation is outside EdgeGate's process boundary. |
| Performance numbers | Label as fixture/benchmark conditions; never imply production-verified figures without runs. |

## BANNED — never appears in brand copy
- "Stops all exfiltration" / "air-tight" / "military-grade" / "unhackable"
- Any host-level or kernel-level isolation claim
- Comparative superiority claims vs Envoy/Kong/etc. without published benchmarks
- Any statement that a managed/hosted EdgeGate service exists today
