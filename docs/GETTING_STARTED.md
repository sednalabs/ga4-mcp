# Getting Started

This guide gets `ga4-mcp` running with a least-privilege Google identity and
the default read-only tool profile.

## Prerequisites

- A prebuilt `ga4-mcp` executable on PATH, or a Rust toolchain compatible with
  edition 2024 if building from source.
- Google Cloud SDK (`gcloud`) only when intentionally using the gcloud ADC
  fallback or shared ADC.
- Access to the GA4 account or property you want to inspect.
- Google Analytics Data API (`analyticsdata.googleapis.com`) enabled in the
  Google Cloud project used for quota. Admin API enablement is optional and
  needed only for Admin tools. See the [API map](TOOL_GUIDE.md#api-dependency-map).
- Permission to use the quota project and read the target GA4 property.

## Native Linux artifacts

The `linux-artifact` GitHub Actions workflow runs format, unit and integration
checks, then builds release binaries and checksums on a native GitHub-hosted
Linux runner. Dispatch it with architecture
`x86_64` (the default) or `aarch64` for ARM64. The selected runner must report the
same native architecture before the build proceeds. Download the matching
`ga4-mcp-linux-<architecture>` artifact from that exact successful run and verify
`SHA256SUMS` before installation. Artifact retention remains one day. This does
not supply Google credentials or authorize account access.

## Choose an Auth Mode

All modes require the Google Analytics read-only scope:

```text
https://www.googleapis.com/auth/analytics.readonly
```

Use `request_header` for hosted or multi-user deployments. Each request carries
the Google access token that should be used upstream:

```bash
export GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_SOURCE=request_header
export GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_HEADER=authorization
```

Use `request_header_or_config` for a loopback developer/operator service. A
request token wins when present; otherwise the server falls back to ADC or the
configured refresh-token source:

```bash
ga4-mcp auth login --quota-project YOUR_PROJECT
ga4-mcp auth status --verify-token

export GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_SOURCE=request_header_or_config
export GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_HEADER=authorization
```

The login command writes to a GA4-specific ADC file by default:
`<user-config>/ga4-mcp/gcloud/application_default_credentials.json`. Add
`--shared-adc` only when you intentionally want the conventional shared gcloud
ADC file, and set `GOOGLE_ANALYTICS_MCP_SHARED_ADC=true` or start the server
with `--shared-adc` when the runtime should use that shared file.

On SSH or a headless host, use `ga4-mcp auth login --headless --quota-project
YOUR_PROJECT`. If Google rejects the Analytics scope or blocks the bundled
gcloud OAuth app, create a Desktop OAuth client and rerun with direct browser
OAuth:

```bash
ga4-mcp auth login --headless --quota-project YOUR_PROJECT --client-id-file /path/to/oauth-client.json
```

Open the printed URL on a trusted machine. If the browser ends on
`http://127.0.0.1:...` and cannot connect back to the remote host, copy the
full address-bar URL and paste it into the terminal. With `--client-id-file`
and no `--shared-adc`, `ga4-mcp` stores the result in its own GA4-specific
credential file and does not use gcloud's bundled OAuth app.

If verification says local ADC needs a quota project, run:

```bash
gcloud services enable analyticsdata.googleapis.com --project YOUR_PROJECT
ga4-mcp auth login --quota-project YOUR_PROJECT
ga4-mcp auth status --verify-token
```

Use `config` for deliberate service-owned automation:

```bash
export GOOGLE_APPLICATION_CREDENTIALS=/path/to/adc-or-service-account.json
export GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_SOURCE=config
```

For more detail, see [auth-modes.md](auth-modes.md).

## Run the Stdio Server

```bash
cargo run --release --bin ga4-mcp
```

The default capability profile is `read_only`, which exposes GA read/report
tools and blocks scratchpad tools.

## Run the HTTP Server

Loopback is the default safe shape:

```bash
GA4_MCP_BIND_ADDR=127.0.0.1:9420 \
cargo run --release --bin ga4-mcp-http
```

Non-loopback exposure requires per-request Google credentials, an explicit network allowlist and TLS:

```bash
GA4_MCP_BIND_ADDR=0.0.0.0:9420 \
GA4_MCP_ALLOW_NON_LOOPBACK=1 \
GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_SOURCE=request_header \
GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_HEADER=x-google-access-token \
GA4_MCP_ALLOWED_CIDRS=192.168.1.0/24,127.0.0.1/32,::1/128 \
GA4_MCP_ALLOWED_HOSTS=ga4-mcp.example.com,localhost,127.0.0.1 \
GA4_MCP_TLS_CERT_PATH=/etc/ga4-mcp/tls/fullchain.pem \
GA4_MCP_TLS_KEY_PATH=/etc/ga4-mcp/tls/privkey.pem \
cargo run --release --bin ga4-mcp-http
```

Enable inbound OAuth separately when the HTTP server is reachable outside a
trusted loopback or private boundary. See [SECURITY_MODEL.md](SECURITY_MODEL.md).

## First Calls

Start with low-cost discovery and validation:

1. `ga4_get_started` if the client exposes setup helper tools.
2. `ga4_auth_status` with `verify_token=true` if you need to inspect auth from
   inside MCP.
3. Supply an explicit numeric property ID (`properties/<id>`). If Admin is
   available, optionally use `get_account_summaries` to discover IDs.
4. Optionally call `get_property_details` to check property configuration.
   If Admin is unavailable, skip discovery and use the known property ID.
5. `check_report_compatibility` before running a report with new
   dimension/metric combinations.
6. `preview_report_request` to validate and normalize a report payload without
   calling GA.
7. `run_report` or `run_realtime_report` after the request shape is confirmed.
8. `run_funnel_report` and `run_conversions_report` for v1alpha funnel,
   conversion, ROAS, and attribution reporting.

The funnel and conversion tools use Google Analytics Data API v1alpha, and
`ga4-mcp` exposes both tools as read-only report surfaces. The upstream reference
inventory may vary by revision. Alpha contracts can change, and conversion
reporting may not be enabled for every property. Contract V1 envelopes and
local projections remain `ga4-mcp` semantics.

## Optional Scratchpad Profile

Scratchpad tools are disabled in the default `read_only` profile. Enable them
only when you want local DuckDB-backed analysis:

```bash
GOOGLE_ANALYTICS_MCP_CAPABILITY_PROFILE=scratchpad \
cargo run --release --bin ga4-mcp
```

Scratchpad tools still use GA read APIs upstream. They add local session state
for ingesting, querying, summarizing, and exporting evidence bundles.

## Local Verification

For code changes, the full developer sequence is:

```bash
cargo fmt --all
cargo check
cargo test
./scripts/sql_policy_toolkit_conformance.sh
cargo run --bin ga4-mcp -- --print-tool-schema > spec/tool_schema_snapshot.v1.json
```

Live Google tests are opt-in and require real credentials. Do not run them for
docs-only changes unless you are intentionally validating a live auth surface.
