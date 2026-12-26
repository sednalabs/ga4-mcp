# Dependency Governance — ga4-mcp

## Selection principles

- Prefer mature, widely used crates for transport/auth/serialization.
- Reuse `mcp-toolkit-rs` crates where they reduce duplicate logic and improve consistency.
- Keep dependency surface minimal and purpose-specific.

## Chosen crates

- `rmcp`: MCP protocol server runtime and tool macros.
- `tokio`: async runtime for stdio + HTTP operations.
- `reqwest`: HTTP client for Google Analytics REST APIs.
- `google-cloud-auth`: maintained Google ADC token provider and token caching, with explicit configured scopes.
- `mcp-toolkit-scratchpad`: bounded native DuckDB adapter for session-scoped scratchpad workflows; no high-level DuckDB/Arrow dependency in GA4.
- `serde`, `serde_json`, `schemars`: typed argument schemas + JSON contracts.
- `thiserror`, `anyhow`: ergonomic error handling across layers.
- `tracing`, `tracing-subscriber`: structured runtime logs.
- `mcp-toolkit-observability`: consistent safe telemetry emission.
- `mcp-toolkit-policy-core`: shared restricted SQL classifier reused for scratchpad guardrails.
- `mcp-toolkit-testing` (dev): shared test helpers compatibility.

## Current MCP source qualification

The GA4 root workspace explicitly pins RMCP and its macros to the maintained
3.17.0 SDK revision `8e189709e96ebb8ff99b6ae776060aad98166b99`, and all Toolkit
crates to the protected source baseline `c4a33b64372835a28e92f0144141c9cc690a89e1`.
The Toolkit override is root-workspace-local; GA4 retains its own exact SDK
patch. Explicit RMCP features preserve the service/client transport capabilities
without enabling the newly optional Chrono feature. Existing OAuth and Serde
source-custody rules are unchanged. The shared typed telemetry additions do
not configure an exporter or instrumentation in this consumer. Qualify the exact lock without broad
dependency refresh, including the full disposable packaged modern HTTP,
OAuth, TLS and quota fixtures; this is not a production release or a claim
that every optional protocol extension is implemented.

## Not selected (for now)

- Generated Google API Rust clients:
  - Rejected for v1 to keep binary/dependency complexity lower and maintain explicit JSON mapping control.
- SQLite scratchpad engine:
  - Rejected for current roadmap because DuckDB offers stronger analytical query ergonomics for large ad hoc datasets.
- Additional retry middleware crates:
  - Deferred until we observe real retry requirements under load.

## Temporary released-source custody: serde_with 3.25.0

The official release archive SHA-256 is
`56cb1ca7c93ae63d6439b5250f6b6b040f7e121f32e5dd2f5d523dd4149b3204`
(upstream tag commit `d32ab8afca00a5cb56bf522de7340217f8661748`).
The exact immutable [candidate source](https://github.com/sednalabs/ga4-mcp/tree/0f467dccf6568b4913ba6be4f91825313cc62272)
has Git tree `bfc2d3bfd2745a1650da9f165616855151b5e6e5`. All 171 source
blobs are verified; 170 are unchanged, including both MIT and Apache-2.0
licenses. Only the normalized Cargo manifest changes, removing the unused
optional Chrono dependency, feature names and weak feature references.
The removed Chrono features are intentionally unsupported; enabling them fails
resolution. Existing unused source cfg names may produce warnings; none are
suppressed. This is not a replacement for Chrono functionality.

Source change note: the actively maintained registry crate still includes the
optional Chrono lock edge even when not enabled in GA4. A released upstream
Chrono-free dependency graph is preferable; do not vendor a local path or
reintroduce Chrono. The source-only revision is not a registry release and
does not require changes to the upstream repository. No startup improvement
is claimed. The custody preflight constrains the added repository allowlist
entry to this one versioned immutable package and checks expiry.
Owner: Sedna Labs maintainers; tracked in Ops w19594/w21049. Candidate custody
expires 2027-01-09 00:00 UTC, no automatic renewal. Qualification alone is
not approval; record exact source admission before merging. Remove the pin,
record and extra allowlist entry together when a reviewed published upstream
release removes the edge. If qualification fails, keep production capabilities
contained; do not extend or restore the former Chrono advisory exception.
Release tags are refused while this temporary source custody record exists;
offline release artifact qualification continues. No deployment activation.
