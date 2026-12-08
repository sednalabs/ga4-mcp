# Container build and runtime

This image is the bounded Docker build for Ops `w2089`. It builds the stdio
`ga4-mcp` and optional `ga4-mcp-http` executables in a Rust builder, then
copies only those binaries to a minimal Debian runtime. The runtime uses UID/GID
`10001:10001`, has system CA roots, and contains no toolchain.

```sh
docker build -t ga4-mcp-rs:hardening .
docker run --rm \
  -e GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_SOURCE=request_header \
  ga4-mcp-rs:hardening --print-tools
```

The tool-list smoke does not need Google credentials or make a Google Analytics
API call. To use stdio MCP, keep stdin attached (`docker run --rm -i ...`)
and configure Google authentication according to `docs/auth-modes.md`.
The default capability profile remains `read_only`; scratchpad access must
be explicitly enabled. The HTTP executable is also present at
`/usr/local/bin/ga4-mcp-http`, but exposing it beyond loopback still requires
the repository's explicit host/network, TLS and authentication controls.
This leaf does not provide or change the separate Compose deployment profile
owned by `w2090`.

For a more restrictive local smoke, run with:

```sh
docker run --rm --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --tmpfs /tmp:rw,nosuid,nodev,size=64m \
  -e GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_SOURCE=request_header \
  ga4-mcp-rs:hardening --print-tools
```

**Credentials:** Never put tokens, ADC JSON, refresh tokens or private keys in
the Dockerfile, image build arguments or image layers. The allowlisted
`.dockerignore` admits only the Rust manifests, source, public spec and
licence/readme. For actual authenticated use, provide environment-specific
credentials at *runtime* through a read-only secret mount or appropriately
scoped secret manager. For example, mount a service-account JSON file under
`/run/secrets/google.json` and set `GOOGLE_APPLICATION_CREDENTIALS` to that
path; ensure UID 10001 can read it without making the file world-readable.
Use a writable temporary mount for any DuckDB operations that spill to disk.
Do not bake user-level Google ADC files into a distributable image.

The focused `container-smoke` GitHub workflow checks build, presence of
both binaries, non-root runtime, and unauthenticated tool enumeration on the
exact PR candidate and main push for every image input change, including Rust
source, manifests, and schemas. It also starts two independent network-isolated,
non-root stateless HTTP containers, checks readiness and the credential-free
read-only MCP catalogue, replaces a container and checks the catalogue again,
and confirms explicitly blank quota configuration fails closed at startup.
A separate required fixture starts two release-image replicas on a Docker
internal bridge, a synthetic HTTPS JWKS issuer and an isolated PostgreSQL
cluster. It verifies certificate validation, strict JWT admission, database
identity, shared quota limits, replacement, missing upstream credentials and
outage denial. The fixture never accesses Google. It does not qualify native
OAuth custody or a production deployment. A separate hosted scratchpad candidate
fixture builds an ephemeral image from the checked-out tree with only the
compile-time activation gate changed in a temporary copy. The ordinary release
image must reject hosted activation. The candidate runs on an internal Docker
bridge with synthetic provider HTTPS responses at the fixed Google hostnames
(mapped only inside the fixture containers), a fixture CA and fresh PostgreSQL.
It checks real packaged startup, exclusive shard ownership, stable routing,
cross-tenant data isolation, credential rotation, runtime limit denial,
replacement, idle expiry and database outage. The candidate is never published;
passing this test is evidence for review of the separate activation decision,
not permission to deploy it. Successful CI is required before acceptance; a source review alone is not
evidence that the image actually builds.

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
use consistent configuration and credential boundaries. Two-replica live
qualification is required before claiming production horizontal scaling.


## Native OAuth public endpoint admission (qualification only)

The native candidate remains excluded from ordinary release images. Managed,
operator-preregistered clients are intentional; dynamic client registration
is not provided. Native OAuth endpoints must be reached only through a trusted
TLS edge with bounded anonymous admission before any authorization, callback,
consent, token, revocation or discovery processing. The authenticated MCP
quota is not an anonymous OAuth budget. Do not use caller-supplied forwarded
addresses as rate-limit identities; use the verified transport peer or a
separately authenticated trusted proxy boundary. Suppress credential-bearing
request URLs in edge logs.

The packaged candidate fixture exercises an isolated two-worker Nginx gateway
with a bounded peer zone and a separate shared global zone, verified backend
TLS, two candidate replicas, rejected forwarded-address spoofing, HTTP 429
with Retry-After and proof that rejected requests have no upstream receipt.
The fixture values are deliberately small and are not production settings.
The test requires no live provider. The origin is on an internal bridge with
no published container ports and a gateway-only CIDR. MCP and health remain
separate from the anonymous budget.

This is one gateway trust boundary, not a proof of a distributed rate limit
across independent gateways. A production deployment must enforce equivalent
admission on every ingress path, prevent direct-origin access, size limits for
legitimate clients and establish shared accounting or a justified aggregate
bound if deploying multiple gateways. A fixture pass does not authorize
activation, publishing the test image or deployment.
