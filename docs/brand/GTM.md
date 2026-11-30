# EdgeGate GTM & Governance Notes v1.0

## Stage
Open-source infrastructure, MIT, v1.1.1. Single repo, Rust 1.85+. No commercial offering exists today.

## Open-source foundation
- MIT-licensed core: gateway, policy engine, audit, CLI. License is locked — do not relicense.
- Community surface: GitHub issues, docs site, ADRs (docs/adr/).

## Monetization hypotheses — ALL FUTURE, none exist today
1. Managed gateway tier (hosted control plane + audit retention).
2. Enterprise security services: policy review, invariant attestation reports.
3. Support contracts / SLA.

Rule: any material mentioning these must say "future" or "hypothetical". Never imply availability.

## IP / trademark
- Code: MIT (unchanged).
- Brand assets (E-Gate mark, wordmark, Signal palette usage): © EdgeGate contributors. Not covered by MIT. Trademark policy to be defined in TRADEMARK.md before any launch.

## Dependencies / risks
- Third-party: tokio, hyper 1, rustls, arc-swap, subtle, zeroize (all permissively licensed).
- Fonts: Space Grotesk, Inter, JetBrains Mono — OFL 1.1, keep notices in /fonts.
- Residual risk disclosed: obfuscated upstream credential reflection (threat model §5) — must remain in security messaging.
