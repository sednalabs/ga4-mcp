# ga4-mcp

Rust MCP server for Google Analytics 4 (GA4), built for low-latency agent workflows.

This project provides Google Analytics read/report tooling for agent workflows,
with stricter local contracts, policy gating, and an embedded DuckDB scratchpad
workflow for analysis-heavy use cases.

## Documentation

- [Getting started](docs/GETTING_STARTED.md)
- [Security model](docs/SECURITY_MODEL.md)
- [Tool guide](docs/TOOL_GUIDE.md)
- [Agent skill](skills/ga4-mcp/SKILL.md)
- [Using with Kiro](#using-with-kiro)
- [Auth modes](docs/auth-modes.md)
- [Payload Contract V1](docs/payload-contract-v1.md)

## Where to enforce access

The [stdio entry point](src/main.rs) and [HTTP entry point](src/bin/ga4-mcp-http.rs)
serve different capability profiles. Keep mutations and BigQuery export
queries on the explicitly selected local profiles. In the [HTTP runtime](src/http_runtime.rs),
inbound MCP access and the Google credentials used for reports are distinct.
Follow the [listener configuration](src/http_config.rs) for bind and TLS rules.
A reverse proxy cannot grant access to a Google property.

Check discovery and direct calls with a fixture property. An allowed report
should work, while attempts to invoke local-only tools over HTTP must fail
before contacting Google. If a hosting change widens the inventory, restore
the prior profile and listener configuration together.

## Reference Alignment

Upstream reference: <https://github.com/googleanalytics/google-analytics-mcp>

The upstream repository is useful context when comparing report and tool
coverage, but its inventory may vary by revision and is not a complete contract
for this server. `ga4-mcp` exposes both `run_funnel_report` and
`run_conversions_report` through Google Analytics Data API v1alpha. Contract V1
envelopes, validation, projections, and related response metadata/extensions
described here are local `ga4-mcp` semantics.

The server also includes:

- additional GA Admin/Data API coverage (pivot, batch, access reports, annotations, retention, sharing settings)
- local request preview (`preview_report_request`) and Data API compatibility checks (`check_report_compatibility`)
- Contract V1-only envelopes (`ok/data/meta` and `ok/error/meta`)
- profile-gated DuckDB scratchpad tools (`read_only` vs `scratchpad`)
- streamable HTTP transport with host/IP/TLS guardrails and optional inbound OAuth resource-server mode

## Current Tool Surface

### Auth and setup helpers

- `ga4_get_started`
- `ga4_auth_status`
- `ga4_auth_login_command`

### Core GA read/report tools

- `get_account_summaries`
- `get_account_data_sharing_settings`
- `get_property_details`
- `get_property_data_retention_settings`
- `list_google_ads_links`
- `list_bigquery_links`
- `list_property_annotations`
- `list_key_events`
- `get_custom_dimensions_and_metrics`
- `run_report`
- `run_conversions_report`
- `run_funnel_report`
- `run_realtime_report`
- `run_pivot_report`
- `batch_run_reports`
- `run_property_access_report`
- `run_account_access_report`

`run_conversions_report` and `run_funnel_report` use Google Analytics Data API
v1alpha endpoints. Alpha features can change and conversion reporting may not
be enabled for every property. Both tools remain read-only and use the same
`analytics.readonly` OAuth scope as the other report tools.
`list_key_events` reads configured key-event definitions. Realtime reports
and realtime scratchpad ingest support up to two named minute ranges.

### Request preflight and compatibility tools

- `preview_report_request`
- `check_report_compatibility`

### Additional opt-in tools

- `search_change_history_events` — elevated read-only `audit` profile.
- `query_bigquery_export` — bounded aggregate export reports, local stdio `bigquery` profile; dry-run by default.
- `create_reporting_data_annotation`, `create_custom_dimension`, `create_key_event` — trusted local stdio `mutation` profile only, with per-operation client approval.

The complete developer schema includes these tools; live discovery and dispatch
are filtered by the active profile. See the [tool guide](docs/TOOL_GUIDE.md) for
scope, cost and approval requirements.

### Scratchpad tools (requires `scratchpad` profile)

- `scratchpad_open_session`
- `scratchpad_close_session`
- `scratchpad_list_sessions`
- `scratchpad_get_runtime_limits`
- `scratchpad_set_runtime_limits`
- `scratchpad_list_tables`
- `scratchpad_drop_table`
- `scratchpad_ingest_report`
- `scratchpad_ingest_realtime_report`
- `scratchpad_query`
- `scratchpad_describe_table`
- `scratchpad_summarize_table`
- `scratchpad_release_regression_report`
- `scratchpad_landing_param_shift_report`
- `scratchpad_export_evidence_bundle`

## Quick Start

### 1) Configure Google authentication

Straight answer:

- Local user-level service on your own machine: log in once, write a
  GA4-specific credential file, and set a quota project. This is the benchmark
  happy path.
- Hosted/public/multi-user service: use `request_header`; every client request
  must carry that user's Google bearer token.
- Non-interactive automation: use `config` with ADC, a service account, or an
  explicit refresh-token config.

Default Google scope for ordinary read/report modes (opt-in profiles have separate exact scope requirements below):

- `https://www.googleapis.com/auth/analytics.readonly`

#### Local user setup: login once

Use this for a loopback user service on your own machine.

```bash
ga4-mcp auth login --quota-project YOUR_PROJECT
ga4-mcp auth status --verify-token

export GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_SOURCE=request_header_or_config
export GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_HEADER=authorization
```

By default `ga4-mcp auth login` writes a GA4-specific Application Default
Credentials file at
`<user-config>/ga4-mcp/gcloud/application_default_credentials.json`. Other
Google MCPs keep their own tokens and scopes. Use `--shared-adc` only when you
intentionally want the conventional shared gcloud ADC file.

`YOUR_PROJECT` should be a Google Cloud project with
`analyticsdata.googleapis.com` enabled and where your Google account is allowed
to use the project for quota (`serviceusage.services.use`). The Analytics Admin
API (`analyticsadmin.googleapis.com`) is optional: enable it only for account
and property discovery, configuration metadata, and access reports. See the
[API dependency map](docs/TOOL_GUIDE.md#api-dependency-map).

If Admin is unavailable, obtain the numeric GA4 property ID from the property
selector, your administrator or existing configuration and supply
`properties/<id>` directly. Core reporting, compatibility checks and custom
dimension/metric metadata do not require Admin access. Access reports require
the appropriate Analytics Administrator role; see [Google's access report documentation](https://developers.google.com/analytics/devguides/config/admin/v1/access-api).

`auth status --verify-token`, `auth doctor --verify-token` and verified
`ga4_auth_status` distinguish Data API verification from the optional Admin
probe. A successful universal Data metadata probe verifies API access, not
permission to any particular property. Verify that with a report. Admin-only
failure is a warning and does not prevent successful Data API verification.

Result: if a client sends `Authorization: Bearer <google_access_token>`, the
server uses that token. If the client sends no token, the server uses the local
GA4-specific ADC identity from the one-time login. Conventional shared ADC is
used only when `GOOGLE_ANALYTICS_MCP_SHARED_ADC=true` or the server starts with
`--shared-adc`.

If Google blocks the bundled `gcloud` OAuth client for Analytics scopes, create
a Google OAuth Desktop client, download the JSON locally, and run:

```bash
ga4-mcp auth login --quota-project YOUR_PROJECT --client-id-file /path/to/oauth-client.json
```

With `--client-id-file` and no `--shared-adc`, `ga4-mcp` uses the toolkit
browser OAuth flow directly and stores the result in the GA4-specific credential
file. It does not use gcloud's bundled OAuth app.

Headless or SSH login:

```bash
ga4-mcp auth login --headless --quota-project YOUR_PROJECT --client-id-file /path/to/oauth-client.json
```

The headless direct OAuth flow prints a Google URL and a loopback redirect URI.
Open the URL on a trusted machine. After Google redirects to
`http://127.0.0.1:...`, the browser may show that it cannot connect to the
remote host; copy the full address-bar URL and paste it back into the terminal.
Keep the resulting credential file and OAuth client JSON private.

Useful auth commands:

```bash
ga4-mcp auth command --headless --quota-project YOUR_PROJECT --client-id-file /path/to/oauth-client.json
ga4-mcp auth doctor --verify-token
ga4-mcp auth status --json --verify-token
```

If verification says local ADC needs a quota project, enable the Analytics
Data API on a Google Cloud project, then rerun login with
`--quota-project` or run `ga4-mcp auth command --quota-project YOUR_PROJECT`
and execute the printed quota-project command:

```bash
gcloud services enable analyticsdata.googleapis.com --project YOUR_PROJECT
ga4-mcp auth login --quota-project YOUR_PROJECT
ga4-mcp auth status --verify-token
```

If Google blocks that login, rerun the same command with
`--client-id-file /path/to/oauth-client.json`.

#### Server-side credential mode

```bash
ga4-mcp auth login --quota-project YOUR_PROJECT
ga4-mcp auth status --verify-token
```

Or point directly at a credentials file:

```bash
export GOOGLE_APPLICATION_CREDENTIALS=/path/to/adc-or-service-account.json
```

Optional server-side refresh-token mode:

```bash
export GOOGLE_ANALYTICS_MCP_OAUTH_CLIENT_SECRET_JSON=/path/to/client_secret.json
export GOOGLE_ANALYTICS_MCP_OAUTH_REFRESH_TOKEN=your_refresh_token
```

Set this explicitly when you want to force server-held credentials only:

```bash
export GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_SOURCE=config
```

#### Hosted/public per-user OAuth mode

```bash
export GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_SOURCE=request_header
export GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_HEADER=authorization
```

In this mode, each MCP request must carry a Google access token (usually
`Authorization: Bearer <token>` when inbound MCP auth is disabled), acquired by
the client's interactive OAuth flow. When inbound MCP OAuth is enabled, use a
separate Google token header such as `x-google-access-token`.

#### Hybrid local mode

```bash
export GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_SOURCE=request_header_or_config
export GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_HEADER=authorization
```

Use this for loopback user-level services when you want painless local ADC
fallback without breaking clients that already send per-request Google tokens.
This mode is restricted to loopback HTTP even when inbound MCP auth is enabled.

Google OAuth endpoints for client configuration:

- Authorization URL: `https://accounts.google.com/o/oauth2/v2/auth`
- Token URL: `https://oauth2.googleapis.com/token`
- Scope: `https://www.googleapis.com/auth/analytics.readonly`

Notes:

- Use a pre-registered Google OAuth client (web/desktop as appropriate for the MCP client).
- Google does not expose a general dynamic client registration endpoint for this integration pattern.

### 2) Run stdio MCP server

```bash
cargo run --release --bin ga4-mcp
```

Inside MCP, call `ga4_get_started` first after install. Use
`ga4_auth_status` to inspect credentials, and `ga4_auth_login_command` when an
MCP client needs a copyable `gcloud` command without running the CLI wrapper.
That tool also targets the GA4-specific ADC file by default; pass
`shared_adc=true` only for the conventional shared ADC file. To make the running server use that
shared ADC file, also set `GOOGLE_ANALYTICS_MCP_SHARED_ADC=true` or start the binary with
`--shared-adc`.

### 3) Optional: run streamable HTTP server

Loopback-only (default-safe):

```bash
GA4_MCP_BIND_ADDR=127.0.0.1:9420 \
cargo run --release --bin ga4-mcp-http
```

Non-loopback requires explicit opt-in plus TLS:

```bash
GA4_MCP_BIND_ADDR=0.0.0.0:9420 \
GA4_MCP_ALLOW_NON_LOOPBACK=1 \
GA4_MCP_ALLOWED_CIDRS=192.168.1.0/24,127.0.0.1/32,::1/128 \
GA4_MCP_ALLOWED_HOSTS=ga4-mcp.example.com,localhost,127.0.0.1 \
GA4_MCP_TLS_CERT_PATH=/etc/ga4-mcp/tls/fullchain.pem \
GA4_MCP_TLS_KEY_PATH=/etc/ga4-mcp/tls/privkey.pem \
cargo run --release --bin ga4-mcp-http
```

## Using with Kiro

This repository is a portable [Agent Plugin](https://agent-plugins.org/) and
can be imported as a [Kiro Power](https://kiro.dev/docs/powers/create).
The Power uses local stdio with the read-only capability profile. It neither
installs the executable nor embeds credentials.

1. Install the prebuilt `ga4-mcp` executable (see [installation](#installing-a-prebuilt-binary))
   on the same host that runs Kiro. Confirm that `ga4-mcp --version` works
   from the environment used to launch the IDE.
2. Enable `analyticsdata.googleapis.com` on your quota project. Admin is
   optional. Run `ga4-mcp auth login --quota-project YOUR_PROJECT` once
   and verify with `ga4-mcp auth status --verify-token`. See the
   [authentication instructions](#1-configure-google-authentication) if
   a custom OAuth client is needed.
3. Set `GOOGLE_ANALYTICS_MCP_QUOTA_PROJECT` in Kiro's launch environment.
   In Kiro IDE Settings, search for **Mcp Approved Env Vars** and approve
   that variable for interpolation. Restart the IDE if its environment has
   changed. Never put access tokens, refresh tokens or OAuth client secrets
   into the Power manifests.
4. In **Powers → Add Custom Power**, import the repository URL
   `https://github.com/sednalabs/ga4-mcp`. Kiro manages and namespaces the
   bundled `ga4` server; do not add a duplicate manual server merely
   to activate the Power.
5. Activate the Power, call `ga4_get_started` first, then
   `ga4_auth_status` with verification. Supply your known property ID
   directly to `run_report`. If the Admin API is available, discovery is
   optional; a warning from the Admin probe alone is not a reporting failure.

For a client that supports per-tool approval, the suggested `autoApprove`
allowlist is limited to report and read/preflight tools (use their actual
client-visible names, which may be namespaced):

```json
[
  "ga4_get_started",
  "ga4_auth_status",
  "get_account_summaries",
  "get_property_details",
  "get_custom_dimensions_and_metrics",
  "get_account_data_sharing_settings",
  "get_property_data_retention_settings",
  "list_google_ads_links",
  "list_bigquery_links",
  "list_property_annotations",
  "list_key_events",
  "preview_report_request",
  "check_report_compatibility",
  "run_report",
  "run_pivot_report",
  "batch_run_reports",
  "run_realtime_report",
  "run_funnel_report",
  "run_conversions_report"
]
```

Approve access audit reports individually because of their sensitive data.
Do not auto-approve `scratchpad_*` or authentication commands. The Power
itself does not configure automatic approval; review tool permissions in
the IDE. The server enforces the read-only profile even when a client
offers scratchpad tools in its catalog.

## Installing a prebuilt binary

For a published version, download the matching ZIP and its `.sha256`
checksum from [GitHub Releases](https://github.com/sednalabs/ga4-mcp/releases).
The release workflow is designed to build native archives named
`ga4-mcp-v<VERSION>-<PLATFORM>.zip` for these platforms:

| Platform | Archive suffix |
|---|---|
| Windows x64 | `windows-x86_64` |
| macOS Apple Silicon | `macos-aarch64` |
| macOS Intel | `macos-x86_64` |
| Linux x64 | `linux-x86_64` |

Verify the downloaded archive SHA-256 against the published checksum
(`Get-FileHash -Algorithm SHA256 <archive>` on Windows,
`shasum -a 256 <archive>` on macOS or `sha256sum <archive>` on Linux).
Extract the executable into a directory on PATH, using a user-owned
directory such as `~/.local/bin` on Unix or a directory in your Windows
user PATH. On Unix, run `chmod +x /path/to/ga4-mcp` if needed.
Linux releases target the glibc environment of the Ubuntu build runner;
macOS binaries are not promised to be notarized. Check `ga4-mcp --version`
before configuring a client. If no compatible release has been published,
build from source using Cargo.

## Capability Profiles

Set `GOOGLE_ANALYTICS_MCP_CAPABILITY_PROFILE` (or `--capability-profile`) to control tool authorization:

- `read_only` (default): GA read/report tools only; all `scratchpad_*` tools are blocked.
- `scratchpad`: GA read/report and scratchpad surface.
- `audit`: GA read/report and configuration history (no scratchpad or GA mutations).
  Requires exact `GOOGLE_ANALYTICS_MCP_SCOPE=https://www.googleapis.com/auth/analytics.edit`.
- `bigquery`: trusted local stdio only, configured credentials and the exact scope pair
  `https://www.googleapis.com/auth/analytics.readonly https://www.googleapis.com/auth/bigquery.readonly`.
  Operator-defined linked export project, billing project, location and maximum bytes are required.
  Dry runs are the default; paid execution requires separate operator and caller opt-in.
  The read-only credential cannot remotely cancel a job; the provider timeout is best effort.
- `mutation`: trusted local stdio only, config-only credentials, and per-operation client approval. No HTTP exposure. See the security model.
  Requires exact `GOOGLE_ANALYTICS_MCP_SCOPE=https://www.googleapis.com/auth/analytics.edit`.

Shared HTTP scratchpads remain disabled in release builds. The disposable
hosted candidate has passed offline verified-principal and upstream-identity
isolation, but this does not authorize production activation. Use stdio
for scratchpad workflows, or a dedicated single-user loopback HTTP process with
`GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_SOURCE=config`, inbound auth disabled,
and `GA4_MCP_ALLOW_LOCAL_SINGLE_USER_SCRATCHPAD_HTTP=1`. Never share or proxy
that loopback scratchpad endpoint to other users. Other HTTP scratchpad
configurations fail at startup; the read-only profile is unaffected.

Example enabling scratchpad:

```bash
GOOGLE_ANALYTICS_MCP_CAPABILITY_PROFILE=scratchpad \
cargo run --release --bin ga4-mcp
```

If you enable inbound OAuth (`GA4_MCP_AUTH_ENABLED=1`), auth config is fail-closed:

- `GA4_MCP_AUTH_MODE=jwks` requires `GA4_MCP_AUTH_JWKS_URL`, `GA4_MCP_AUTH_ISSUER`, and `GA4_MCP_AUTH_AUDIENCE`.
- `GA4_MCP_AUTH_MODE=introspection` requires `GA4_MCP_AUTH_INTROSPECTION_URL`, `GA4_MCP_AUTH_INTROSPECTION_CLIENT_ID`, `GA4_MCP_AUTH_INTROSPECTION_CLIENT_SECRET`, `GA4_MCP_AUTH_ISSUER`, and `GA4_MCP_AUTH_AUDIENCE`.
- `GA4_MCP_AUTH_MODE=delegation` requires `GA4_MCP_AUTH_DELEGATION_SECRET`, `GA4_MCP_AUTH_DELEGATION_ISSUER`, and `GA4_MCP_AUTH_DELEGATION_AUDIENCE`.
- `GA4_MCP_AUTH_REQUIRED_SCOPES` must include at least one scope.
- `GA4_MCP_AUTH_ACTOR_CLAIM` must not be empty.
- `GA4_MCP_AUTH_INTROSPECTION_URL` is rejected in `delegation` mode.

## Scratchpad Workflow (Recommended)

1. Open session with `scratchpad_open_session`.
2. Validate payload with `preview_report_request` before pulling data.
3. Optionally preflight metrics/dimensions with `check_report_compatibility`.
4. Ingest rows with `scratchpad_ingest_report` or `scratchpad_ingest_realtime_report`.
5. Analyze with `scratchpad_query`, `scratchpad_describe_table`, `scratchpad_summarize_table`.
6. Clean up slot/quota with `scratchpad_drop_table` or close session.

Notes:

- `scratchpad_ingest_report` auto-pages standard GA report responses.
- `scratchpad_ingest_realtime_report` makes one bounded request because the GA Realtime API does not support offset pagination; its completion metadata identifies a truncated result.
- `max_rows` on ingest controls upstream page size; `limit` caps total ingested rows.
- `append=true` reuses an existing table without consuming another table slot, but schema/type compatibility is enforced.
- `scratchpad_drop_table` reclaims both table slot and row quota immediately.

Detailed runbook: [`docs/scratchpad-operator-guide.md`](docs/scratchpad-operator-guide.md)

## Report Input Semantics

- `date_ranges` must be an array of objects with non-empty `start_date`/`startDate` and `end_date`/`endDate`.
- `dimension_filter` accepts:
  - GA `FilterExpression` objects
  - JSON-object strings
  - shorthand expressions (`field==value`)
- `metric_filter` accepts GA `FilterExpression` objects or JSON-object strings.
- Shorthand values containing spaces must be quoted, for example:
  - `sessionDefaultChannelGroup=="Paid Other"`

Invalid shorthand is rejected before any upstream API call.

## Contract and Response Shape

This server is Contract V1-only:

- success: `ok=true` with `data` + `meta`
- error: `ok=false` with `error` + `meta`
- no legacy/compat envelope mode

Contract docs:

- [`docs/payload-contract-v1.md`](docs/payload-contract-v1.md)
- [`spec/payload_contract_v1.schema.json`](spec/payload_contract_v1.schema.json)

## Configuration Reference

All settings are available as CLI flags and env vars.

### Core GA/runtime

- `--analytics-scope` / `GOOGLE_ANALYTICS_MCP_SCOPE`
- `--admin-base-url` / `GOOGLE_ANALYTICS_MCP_ADMIN_BASE_URL`
- `--data-base-url` / `GOOGLE_ANALYTICS_MCP_DATA_BASE_URL`
- `--http-timeout-ms` / `GOOGLE_ANALYTICS_MCP_HTTP_TIMEOUT_MS`
- `--max-page-size` / `GOOGLE_ANALYTICS_MCP_MAX_PAGE_SIZE`
- `--max-pages` / `GOOGLE_ANALYTICS_MCP_MAX_PAGES`
- `--user-agent` / `GOOGLE_ANALYTICS_MCP_USER_AGENT`
- `--oauth-client-secret-json` / `GOOGLE_ANALYTICS_MCP_OAUTH_CLIENT_SECRET_JSON`
- `--oauth-refresh-token` / `GOOGLE_ANALYTICS_MCP_OAUTH_REFRESH_TOKEN`
- `--upstream-token-source` / `GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_SOURCE`
- `--upstream-token-header` / `GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_HEADER`
- `--quota-project` / `GOOGLE_ANALYTICS_MCP_QUOTA_PROJECT`

### Scratchpad controls

- `--scratchpad-session-ttl-secs` / `GOOGLE_ANALYTICS_MCP_SCRATCHPAD_SESSION_TTL_SECS`
- `--scratchpad-max-sessions` / `GOOGLE_ANALYTICS_MCP_SCRATCHPAD_MAX_SESSIONS`
- `--scratchpad-max-tables-per-session` / `GOOGLE_ANALYTICS_MCP_SCRATCHPAD_MAX_TABLES_PER_SESSION`
- `--scratchpad-max-rows-per-session` / `GOOGLE_ANALYTICS_MCP_SCRATCHPAD_MAX_ROWS_PER_SESSION`
- `--scratchpad-max-memory-mb` / `GOOGLE_ANALYTICS_MCP_SCRATCHPAD_MAX_MEMORY_MB`
- `--scratchpad-query-timeout-ms` / `GOOGLE_ANALYTICS_MCP_SCRATCHPAD_QUERY_TIMEOUT_MS`
- `--scratchpad-max-sql-bytes` / `GOOGLE_ANALYTICS_MCP_SCRATCHPAD_MAX_SQL_BYTES`

### Capability and schema output

- `--capability-profile` / `GOOGLE_ANALYTICS_MCP_CAPABILITY_PROFILE`
- `--print-tools`
- `--print-tool-schema`

### Streamable HTTP and inbound auth mode

- `GA4_MCP_BIND_ADDR`
- `GA4_MCP_ALLOW_NON_LOOPBACK`
- `GA4_MCP_ALLOWED_HOSTS`
- `GA4_MCP_ALLOWED_CIDRS`
- `GA4_MCP_TLS_CERT_PATH`
- `GA4_MCP_TLS_KEY_PATH`
- `GA4_MCP_AUTH_ENABLED`
- `GA4_MCP_AUTH_MODE` (`jwks` | `introspection` | `delegation`)
- `GA4_MCP_AUTH_REALM`
- `GA4_MCP_AUTH_RESOURCE_URL`
- `GA4_MCP_AUTH_ISSUER`
- `GA4_MCP_AUTH_AUDIENCE`
- `GA4_MCP_AUTH_JWKS_URL`
- `GA4_MCP_AUTH_REQUIRED_SCOPES`
- `GA4_MCP_AUTH_SCOPES_SUPPORTED`
- `GA4_MCP_AUTH_ALLOWED_CLIENT_IDS`
- `GA4_MCP_AUTH_ACTOR_CLAIM`
- `GA4_MCP_AUTH_INTROSPECTION_URL`
- `GA4_MCP_AUTH_INTROSPECTION_CLIENT_ID`
- `GA4_MCP_AUTH_INTROSPECTION_CLIENT_SECRET`
- `GA4_MCP_AUTH_INTROSPECTION_AUTH_METHOD`
- `GA4_MCP_AUTH_INTROSPECTION_CACHE_TTL_S`
- `GA4_MCP_AUTH_INTROSPECTION_FORCE`
- `GA4_MCP_AUTH_DELEGATION_SECRET`
- `GA4_MCP_AUTH_DELEGATION_ISSUER`
- `GA4_MCP_AUTH_DELEGATION_AUDIENCE`
- `GA4_MCP_AUTH_JTI_TTL_S`
- `GA4_MCP_AUTH_JTI_CACHE_SIZE`
- `GA4_MCP_AUTH_JTI_ENFORCE_BEARER`
- `GA4_MCP_AUTH_CLOCK_SKEW_S`
- `GA4_MCP_AUTH_STRICT_OAUTH`
- `GA4_MCP_STATELESS_HTTP` (opt-in read-only JSON responses without legacy MCP transport sessions; request-only Google credentials)

## Hosted qualification limits

The ordinary external JWKS, introspection and delegation modes remain supported.
Native browser OAuth with bound Google credentials has passed offline router/SDK
and disposable packaged-candidate fixtures, including PostgreSQL custody,
independent replicas, restart, rotation, revocation and shared admission.
The ordinary release HTTP entrypoint does not mount native OAuth; the release
image also rejects hosted scratchpads. Offline packaged qualification is not
production activation or final security/release acceptance. See the
[security model](docs/SECURITY_MODEL.md) for deployment restrictions.

## Security Posture

- Read-only GA scope by default.
- GA mutation tools are hidden and denied by default; only the explicit local stdio `mutation` profile permits the three guarded creation operations. The `audit` and `bigquery` profiles never authorize GA writes.
- Input validation fails closed on malformed ids/arguments.
- Capability profile gates scratchpad access.
- Non-loopback HTTP requires explicit allow, TLS and `request_header` mode; server-owned Google credentials are local only.
- When `GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_SOURCE=config`, auth headers on `/mcp` are rejected if inbound auth is off.
- When `GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_SOURCE=request_header` (or `request_header_or_config`), request tokens are accepted and used per call.
- A `request_header` runtime does not load server OAuth client files, initialize local ADC providers or acquire configured credentials. Explicit local `auth status` / `auth doctor` diagnostics can still inspect configured credentials; they do not qualify a hosted request token.
- `request_header_or_config` is the local convenience mode: request token first, ADC/OAuth-refresh fallback second.
- `/health` is not auto-whitelisted by the auth surface; when inbound auth is enabled, unauthenticated health checks are denied unless you front the route separately. The opt-in PostgreSQL quota profile exposes only the exact readiness route, still behind host/IP admission, returning minimal status (200 or 503) without authentication; other paths remain subject to the existing auth surface.
- Inbound OAuth verification (when enabled) is for MCP access control. Upstream GA token source is independently controlled by `GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_SOURCE`.
- For non-loopback exposure with auth enabled, strict OAuth parsing is required and configured auth URLs must use `https://`.

## Developer Verification

```bash
cargo fmt --all
cargo check
cargo test
./scripts/sql_policy_toolkit_conformance.sh
cargo run --bin ga4-mcp -- --print-tools
cargo run --bin ga4-mcp -- --print-tool-schema > spec/tool_schema_snapshot.v1.json
```

### Live smoke verification (production-facing)

Live smoke tests are opt-in and validate real network/auth flows.

1. HTTP auth surface smoke (PRM + unauthenticated `/mcp` behavior, plus `/health` behavior based on whether inbound auth is enabled):

```bash
GA4_LIVE_HTTP_SMOKE=1 \
GA4_LIVE_HTTP_BASE_URL=http://127.0.0.1:9420 \
cargo test --test live_http_auth_surface_smoke -- --nocapture
```

2. Google auth + GA API smoke (account/property/report reads):

```bash
GA4_LIVE_SMOKE=1 \
GA4_LIVE_SMOKE_PROPERTY_ID=properties/<YOUR_PROPERTY_ID> \
GOOGLE_ANALYTICS_MCP_QUOTA_PROJECT=<YOUR_GCP_PROJECT_ID> \
cargo test --test live_google_auth_smoke -- --nocapture
```

For a project with only the Data API enabled, also set
`GA4_LIVE_DATA_ONLY=1`. That smoke path requires an explicit property ID and
skips Admin discovery.

Build-helper presets:

- `ga4-mcp.sql-policy-toolkit-conformance`
- `ga4-mcp.build-release-restart-http`
- `ga4-mcp.live-http-auth-smoke`
- `ga4-mcp.live-google-auth-smoke`

## Related Docs

- [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md)
- [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md)
- [`docs/TOOL_GUIDE.md`](docs/TOOL_GUIDE.md)
- [`docs/auth-modes.md`](docs/auth-modes.md)
- [`docs/decision-0001-v1-contract-and-duckdb.md`](docs/decision-0001-v1-contract-and-duckdb.md)
- [`docs/payload-contract-v1.md`](docs/payload-contract-v1.md)
- [`docs/scratchpad-operator-guide.md`](docs/scratchpad-operator-guide.md)
- [`docs/observability-events.md`](docs/observability-events.md)
- [`docs/release-readiness-v1.md`](docs/release-readiness-v1.md)
- [`docs/sql-policy-contract.md`](docs/sql-policy-contract.md)
- [`docs/dependency-governance.md`](docs/dependency-governance.md)
