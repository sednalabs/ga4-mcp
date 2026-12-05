# Security Model

`ga4-mcp` is designed as a read-first Google Analytics MCP server. The
default posture is conservative: read-only Google scopes, fail-closed input
validation, no GA mutation tools in the default profile, and no standard
elicitation requirement for ordinary read-only flows. The explicit local
mutation profile is a separate approval-gated capability.

## Trust Boundaries

There are two separate auth decisions:

- Inbound MCP auth controls who may call the MCP server.
- Upstream Google auth controls which Google identity is used for GA4 API calls.

Keep these decisions separate when deploying. Inbound OAuth does not grant GA4
access by itself, and a valid Google token does not automatically authorize a
client to reach a public MCP endpoint.

## Least-Privilege Google Access

Use the narrow GA4 read scope whenever possible:

```text
https://www.googleapis.com/auth/analytics.readonly
```

The optional `cloud-platform` scope is commonly needed by `gcloud` ADC and
some quota-project flows, but the direct `ga4-mcp auth login --client-id-file
...` browser flow requests only the configured Analytics scope. The MCP tool
surface itself is read/report oriented.

## Upstream Token Sources

- `request_header`: preferred for hosted or public multi-user services. Each
  request supplies the user's Google access token.
- `request_header_or_config`: intended for loopback developer/operator services
  and migrations. Request tokens win; GA4-specific local config is fallback.
- `config`: intended for deliberate service-owned automation using ADC, a
  service account, or configured OAuth refresh-token settings.

Non-loopback HTTP requires `request_header`, even with inbound MCP auth enabled.
Server-held credentials and fallback modes are restricted to local HTTP or stdio.
When inbound MCP OAuth is enabled, the Google token must use a separate header;
`proxy-authorization` is never accepted as the Google token header.
Local browser login stores a GA4-specific authorized-user ADC file under
`<user-config>/ga4-mcp/gcloud` by default. With `--client-id-file` and no
`--shared-adc`, `ga4-mcp` uses its own browser OAuth helper and does not use
gcloud's bundled OAuth app. Use `--shared-adc` and
`GOOGLE_ANALYTICS_MCP_SHARED_ADC=true` only when a deployment intentionally
uses conventional shared gcloud ADC.

## HTTP Exposure

Loopback HTTP is the safe default. Non-loopback binds require explicit opt-in,
allowed hosts, allowed CIDRs, and TLS configuration. When inbound OAuth is
enabled, strict OAuth parsing is required for non-loopback exposure and auth
metadata must use HTTPS issuer/JWKS/introspection URLs.

`/health` is not automatically public. If inbound auth is enabled,
unauthenticated health checks are denied unless a separate proxy or deployment
layer handles them.

## Capability Profiles

- `read_only` is the default and exposes GA read/report tools only.
- `scratchpad` adds local DuckDB scratchpad tools for analysis workflows.
- `audit` adds bounded configuration-history reads with the exact `analytics.edit` scope.
- `bigquery` adds bounded aggregate event-export queries in trusted local stdio with the exact Analytics and BigQuery read-only scopes.
- `mutation` permits only three explicitly approved create operations in trusted local stdio with config-only credentials and the exact `analytics.edit` scope.

Live discovery and dispatch enforce the profile; the full developer catalogue
is not an authorization list.

Scratchpad tools do not add GA write capabilities. They do add local state, so
operators should treat scratchpad session contents and exported evidence bundles
as sensitive analytics data.

Shared HTTP scratchpads remain disabled in release builds. The disposable
hosted candidate has passed offline verified-principal and upstream-identity
isolation, but this does not authorize production activation. Use stdio
for scratchpad workflows, or a dedicated single-user loopback HTTP process with
`GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_SOURCE=config`, inbound auth disabled,
and `GA4_MCP_ALLOW_LOCAL_SINGLE_USER_SCRATCHPAD_HTTP=1`. Never share or proxy
that loopback scratchpad endpoint to other users. Other HTTP scratchpad
configurations fail at startup; the read-only profile is unaffected.

This release restriction remains containment; the isolated candidate tests do
not authorize a shared production deployment.

## Validation and Failure Behavior

- Property and account identifiers are validated before use.
- Malformed report filters and report arguments fail before upstream API calls.
- Scratchpad SQL is restricted by the SQL policy contract.
- Policy denials and validation failures return Contract V1 error envelopes.
- Secrets and bearer tokens must not be logged, committed, or included in issue
  reports.

## Redaction Guidance

Before sharing logs or public issues, redact:

- bearer tokens, refresh tokens, client secrets, private keys, and credential
  file contents;
- local usernames, absolute home paths, hostnames, IP addresses, and deployment
  identifiers;
- GA account/property ids unless they are intentionally part of the report.

Keep OAuth client JSON files and ADC files outside the repository.

## Vulnerability Reports

See [../SECURITY.md](../SECURITY.md) for how to report suspected security
issues.

## Toolkit and MCP transport dependency custody

The runtime migration uses an immutable, previously validated toolkit revision
and the same reviewed RMCP patch as its root workspace. The HTTP service uses
the toolkit's bounded local session runtime, rather than creating an unbounded
raw session manager. Live discovery is capability-profile filtered; the CLI
schema snapshot remains a full developer catalogue. The RMCP response adapter
preserves Contract V1 complete results. The migration must pass fresh lockfile
resolution, dependency governance, legacy/current protocol and container tests
before production use. Scratchpad HTTP containment is unchanged.

## Shared scratchpad substrate

GA4 consumes the toolkit scratchpad substrate through the immutable revision
pinned in the root `Cargo.toml` and `Cargo.lock`. Its shared manager provides private per-generation database storage, quotas and optional
exact identity scopes. GA4 keeps the configured policy-runtime decision as a
second query gate and preserves its Contract V1 error taxonomy and existing
provider-specific column normalization. The old GA4 copy of the lifecycle
manager is removed. HTTP multi-user scratchpads remain disabled in the release build. The hosted
candidate binds a request-bound MCP principal and independently verified Google
account to the scoped manager for every operation. Offline router and packaged
candidate tests exercise this binding; final security and release gates remain.

### Time-bounded dependency maintenance decision

The migration adopts the existing toolkit decision for the identical locked
Chrono 0.4.45 informational unmaintained notice (RUSTSEC-2026-0543), not a
vulnerability waiver. Scope and expiry are enforced with the unchanged toolkit
validator and tests. The exception expires at 2026-12-18 00:00 UTC, with no
extension beyond the existing toolkit decision; package/version changes or
additional ignored advisories fail validation. Removal is tracked in Ops
w19008 and w19594. All vulnerability, license, source and yanked-package checks
remain enabled. No production hosted scratchpad enablement is implied.

## Opt-in stateless read-only HTTP

Set `GA4_MCP_STATELESS_HTTP=1`, capability profile `read_only`, and
`GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_SOURCE=request_header`. The pinned rmcp
3.9.0 server then disables MCP transport sessions and sends JSON responses
for requests. Clients must send their own Google token on every API call.
If inbound MCP OAuth is enabled, use a distinct configured Google-token
header (for example `x-ga4-google-authorization`) rather than forwarding the
MCP bearer token to Google. There is no server credential fallback.

The default remains stateful HTTP. Stateless mode rejects scratchpad and other
non-read-only profiles at startup. It does not share DuckDB state, transport
sessions or OAuth authorisation state between replicas. Continue to enforce
native TLS, allowed hosts/CIDRs and inbound auth for shared deployments;
loopback must not be exposed through an untrusted reverse proxy. Replicas must
use consistent configuration and credential boundaries. Offline independent TLS replica and packaged-container qualification has passed;
it is not evidence of an activated production deployment.

## Native browser OAuth (offline qualification only)

The native authorization-code/PKCE, consent, signed Google OIDC callback and
per-grant provider refresh flow is exercised through a contained read-only
router, including independently authenticated MCP SDK clients. The production
HTTP entrypoint does not invoke that constructor. The contained durable
constructor uses independently verified PostgreSQL connections and separate
encrypted refresh, native authorization and browser custody. The signed
browser fixture exercises a callback on a second router, replacement of the
initiating router after consent, real RMCP client dispatch, and revocation
from another router. This is offline qualification, not production rollout.
No credential fallback or elevated scope is implied. Continue using the
documented external inbound authentication modes with separate Google request
credentials for hosted read-only deployments.

### Contained durable custody provisioning

For an isolated qualification environment only, provision the two SQL files
`deploy/postgres/ga4-native-oauth-custody.sql` and
`deploy/postgres/ga4-native-oauth-browser-custody.sql`, in that order, as the
schema owner. Insert the operator-owned singleton `policy` row with an
explicit bounded `max_grants` (1–4096), and initial singleton `native_state`
and `browser_state` rows. Never reset or recreate populated state to recover
from an outage. Grant the `ga4_mcp_oauth_runtime` NOLOGIN group only to dedicated
non-owner, non-superuser replica login roles; do not grant direct table access.

The contained `build_durable_native_browser_read_only_router` constructor
requires a verified PostgreSQL connection and expected environment, deployment,
database and cluster identity, plus three distinct 32-byte secret keys for
refresh, authorization and browser custody. Provision cryptographically random
keys via the operator's secret manager; use the same respective keys and
identity on all replicas. Never commit, log or pass keys on a command line.
Do not replace keys in place: existing encrypted state would become unreadable.
There is no qualified online key migration or production provisioning path.
Database failure, identity mismatch and invalid custody deny rather than
fall back to process-local grants. The durable constructor also requires the
operator-owned shared PostgreSQL admission policy (`GA4_MCP_QUOTA_DSN`,
`GA4_MCP_QUOTA_CLUSTER_ID`, `GA4_MCP_QUOTA_DATABASE`). The same verified
issuer/subject witness charges one shared principal/global budget before
Google credential exchange; quota failure denies the request. The read-only
scope and separate upstream Google credentials remain mandatory.

Production mounting remains disabled. The non-default
`native-oauth-candidate` Cargo feature is exclusively for disposable
qualification builds. The normal release executable rejects
`GA4_MCP_NATIVE_OAUTH_CANDIDATE_CONFIG` rather than falling back. Candidate
configuration must be `/run/ga4-native-oauth/config.json` on Unix, with
explicit `issuer`, `clients` (each `client_id` and exact `redirect_uris`),
`cluster_id`, `database`, `environment`, and `deployment`. The directory
must not be group/world writable. Its fixed files are `google-client.json`,
`database-dsn`, and raw 32-byte `refresh.key`, `authorization.key`,
`browser.key`. All files must be private regular files (0400 or 0600),
owned by the directory owner and readable by the service user. Mount the
directory read-only; symlinks and arbitrary credential paths are rejected.
A canonical HTTPS issuer has no trailing slash. Candidate builds
require stateless TLS, read-only request-header mode using
`x-ga4-native-google-token`, no external authentication configuration,
no ambient credentials, and the shared quota policy above provisioned in
the same verified PostgreSQL database as OAuth custody. Separate
`GA4_MCP_QUOTA_*` connection settings are rejected in native mode; the
operator's private DSN and exact database identity supply both connections.
The internal
header is injected by verified grant dispatch, not trusted from callers.
The feature is not enabled by the default Docker build or release workflow.
Disposable packaged qualification exercised private key files, distributed
admission, TLS, consent, rotation, revocation, restart and identity isolation.
This is not production provisioning or activation; final security and release
gates still apply.

## Elevated audit profile

The `audit` profile requires an explicit `analytics.edit` scope for the
configuration-history API. It does not authorize GA mutations or scratchpad
operations. Use a separate credential and deployment when practical. Live MCP
tool discovery and dispatch enforce the profile; the developer schema snapshot
remains the full registered catalogue. The audit tool does not return raw
provider snapshots: actor email is opt-in and scalar snapshot fields are
allowlisted. Treat even projected audit data as sensitive.

The audit profile requires the exact single configured edit scope. Google
still validates the effective request credential and account permissions.
Do not widen the deployment's grant to unrelated scopes for convenience.
Provider errors retain status-level diagnostics, not raw response bodies.

## BigQuery event-export boundary

The dedicated `bigquery` capability is currently local stdio only with configured credentials, official API origins, exact read-only scopes, operator-defined export project ID/number, billing project, region and byte limit. Before any dry run or execution, the same token must establish the configured GA property link and matching dataset identity/location. The only query templates are fixed aggregate SELECTs over daily tables; no arbitrary query or raw user identifiers. Provider scalar responses, pages and bytes are bounded. Execution is disabled by default and requires explicit caller opt-in plus operator enablement, a successful dry run and provider-enforced maximum bytes billed. A read-only credential cannot remotely cancel a job; timeout is best effort. Do not use these tools on exports with PII in custom event, medium or item labels. IAM and tenant-scoped credentials remain the operator's responsibility.

## Guarded configuration creations

The optional `mutation` profile permits three create-only operations: reporting
annotations, custom dimensions and key events. The default read-only, audit and
scratchpad profiles cannot discover or dispatch these writes. The mutation profile
requires the exact edit scope, config-only Google credentials, and the official
Google Admin API origin. HTTP startup rejects the profile. Use a dedicated trusted
local stdio client that presents approval requests to its human operator.

The server validates and displays the exact property, operation and provider
payload, then requires an explicit accepted client elicitation. MCP versions
before 2026-07-28 use the existing request/response elicitation mechanism;
newer versions use multi-round-trip requests and the toolkit's scoped, bounded,
120-second, single-use continuation store. Tool arguments cannot approve their
own mutation. Wrong payload, cancellation, replay, unsupported clients and missing
approval fail closed. The local trusted client is responsible for truthful human
approval; a client that fabricates approval cannot be trusted. No raw credential
is included in approval state. The creation client disables retry and redirect,
uses the same token for create and bounded readback, and reports an unconfirmed
readback without retrying creation. Unconfirmed creates return Contract V1 code
`MUTATION_OUTCOME_UNKNOWN` with `retry_safe=false` in error detail and the HTTP
status when available. Do not automatically resubmit; inspect and reconcile the
resource before any separately approved submission.
No deletion, patching, arbitrary Admin API paths or live write tests are provided.

## Hosted scratchpad request isolation (activation blocked)

The default #45 containment remains unchanged. The hosted implementation is
available to offline qualification fixtures only. Setting
`GA4_MCP_ENABLE_HOSTED_SCRATCHPAD=true` fails startup in the ordinary release
build. A disposable build with the activation constant changed for testing
passed native TLS and deployment-isolation fixtures; do not change the release
gate on that basis alone.
The eventual explicitly enabled deployment requires the scratchpad
profile, native TLS, strict JWKS verification with issuer, audience and
required scopes, an HTTPS MCP resource URL, request-only Google tokens in a
separate header, official upstream origins, an explicit operator-configured
`GOOGLE_ANALYTICS_MCP_QUOTA_PROJECT` (or `--quota-project`), and a maximum
900-second idle TTL. Both authority discovery and Analytics API calls use the
same fixed quota project. Request-only mode never derives a project from
local ADC, and caller-provided quota headers are not forwarded. Google UserInfo
does not receive the quota header.
It forces stateless POST routing and disallows legacy MCP session IDs, global
runtime-limit mutation and server credential fallback. The operator controls
`GA4_MCP_HOSTED_MAX_SESSIONS_PER_PRINCIPAL` (default at most four).

Each scratchpad dispatch consumes a one-use request-bound MCP identity witness
and verifies the Google access token using Google's HTTPS OIDC UserInfo and
GA Admin account summaries (requires OpenID/profile and Analytics read access).
The complete bounded property set, verified Google subject and digest of the
current Google credential define a scoped toolkit manager; no raw tokens or
identities are stored in paths or emitted in diagnostics. Ingest is restricted
to a property in that snapshot. Switching Google accounts, rotating tokens or
changing the accessible-property set creates a different namespace; existing
sessions are not silently inherited. Cached results are not proof of live
metric-level permissions: use short TTLs, and do not expose the mode where
stricter per-field revocation is required. The mode will remain opt-in after deployment qualification; it cannot currently be enabled in production.
Scratchpad contents and local session/table limits remain process-local; do not
treat them as shared storage or deployment-wide capacity. Shared PostgreSQL
admission and exclusive shard routing have been exercised in disposable packaged
candidate tests with independent TLS replicas, replacement, expiry and outage
denial. These fixtures do not authorize arbitrary load balancing or production
activation.


## Opt-in shared read-only HTTP admission

The external strict JWKS, stateless, read-only HTTP route can use the same
operator-owned PostgreSQL quota database across replicas. Configure all of
GA4_MCP_QUOTA_DSN, GA4_MCP_QUOTA_CLUSTER_ID and GA4_MCP_QUOTA_DATABASE, or none.
The connection uses the toolkit's strict verified TLS and exact cluster/database
identity check. Do not use an insecure DSN or expose it in diagnostics.

An operator provisions a dedicated database, a non-owner NOLOGIN group named
ga4_mcp_quota_runtime, and replica login roles that inherit only that group's
quota rights. Run deploy/postgres/ga4-read-quota.sql as the quota owner, grant
runtime roles CONNECT and execution of pg_catalog.pg_control_system() for
identity verification, and insert the singleton policy with max_global and
max_per_principal. Runtime roles must not own the database/schema/functions,
inherit the owner, be superusers, or have direct policy/table writes. All
replicas of this quota domain must use the same database and policy. The
operator changes limits through the owner role, not an MCP tool.

Each authenticated POST consumes one fixed 60-second database-clock global
and verified issuer/subject allowance before provider dispatch, even when the
subsequent tool fails. The database sees only a domain-separated digest of
that identity, not raw credentials. One locked policy row serializes global
and principal counters; window rollover deletes old principal counters.
Limits are conservative fixed-window request counts, not Google billing or
rate-limit guarantees. Clock rollback, a missing policy, failed database
query, or connection loss denies requests; /health returns 503 when the
configured policy is unavailable. A failed persistent connection requires
a process restart, which does not reset database counters. No local fallback
is allowed.

This quota mechanism does not distribute scratchpad contents or itself
establish upstream Google account identity. The separate contained native
OAuth constructor provides durable grant custody as described above. Both
existing activation gates remain unchanged. Offline qualification includes isolated PostgreSQL, independent TLS routers,
a fresh connection and a separate test process, as well as packaged read-only,
exclusive-shard scratchpad and native OAuth candidate tests. These fixtures do
not contact Google or activate a production deployment.
