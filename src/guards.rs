//! Pure request-guard predicates shared by the proxy data path and the
//! security evaluation harness (`evals/`, `Milestone 16`). Keeping these as
//! standalone functions lets the labeled-corpus evaluation measure exactly
//! the logic that runs in production — no duplicated semantics.

/// Egress DLP payload guard (`Milestone 8`): returns the first configured
/// forbidden substring found in `body`, or `None`. Byte-substring matching is
/// deliberately simple and predictable — evaluation datasets measure its
/// false-positive behavior honestly rather than pretending to be a content
/// classifier.
pub fn dlp_blocked_match(body: &[u8], patterns: &[String]) -> Option<String> {
    patterns
        .iter()
        .find(|pat| {
            let needle = pat.as_bytes();
            !needle.is_empty() && body.windows(needle.len()).any(|w| w == needle)
        })
        .cloned()
}

/// JSON-RPC 2.0 / MCP tool-call method allowlist guard (`Milestone 9`).
/// Returns `true` only when the body is a single JSON-RPC 2.0 request object
/// or a non-empty batch in which *every* element is a valid JSON-RPC 2.0
/// object whose `method` is a non-empty string present in `allowed_methods`.
/// Invalid JSON, wrong `jsonrpc` version, empty/missing method, and empty
/// batches are all denied (fail-closed).
pub fn jsonrpc_request_allowed(body: &[u8], allowed_methods: &[String]) -> bool {
    fn object_allowed(
        map: &serde_json::Map<String, serde_json::Value>,
        allowed: &[String],
    ) -> bool {
        map.get("jsonrpc").and_then(|v| v.as_str()) == Some("2.0")
            && map
                .get("method")
                .and_then(|v| v.as_str())
                .is_some_and(|m| !m.is_empty() && allowed.iter().any(|am| am == m))
    }

    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(serde_json::Value::Object(map)) => object_allowed(&map, allowed_methods),
        Ok(serde_json::Value::Array(items)) if !items.is_empty() => items.iter().all(|item| {
            if let serde_json::Value::Object(map) = item {
                object_allowed(map, allowed_methods)
            } else {
                false
            }
        }),
        _ => false,
    }
}
