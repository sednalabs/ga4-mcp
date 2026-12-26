//! # HTTP Runtime
//!
//! Streamable HTTP transport wiring for GA4 MCP with host/IP guardrails.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Result, anyhow};
use axum::extract::{State, connect_info::ConnectInfo};
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, HOST, PROXY_AUTHORIZATION, USER_AGENT};
use axum::middleware::{self, Next};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use axum_server::tls_rustls::RustlsConfig;
use mcp_toolkit_auth::surface::{AuthSurfaceConfig, AuthSurfaceLayer, IssuerEntry};
use mcp_toolkit_auth::{Authenticator, discover_oidc_metadata};
use mcp_toolkit_http::host::{HostValidationError, parse_host_header, validate_host_header};
use mcp_toolkit_http::streamable::{
    LocalStreamableHttpServiceConfig, build_local_streamable_http_service,
};
use rmcp::transport::streamable_http_server::StreamableHttpServerConfig;
use serde_json::json;

use crate::http_config::HttpSettings;
use crate::server::AnalyticsMcp;

#[derive(Clone)]
struct GuardState {
    settings: HttpSettings,
    allow_mcp_auth_headers: bool,
}

/// Serve the GA4 MCP server on streamable HTTP transport.
///
/// # Errors
/// Returns an error when binding or HTTP serving fails.
pub async fn run_http_server(mut server: AnalyticsMcp, mut settings: HttpSettings) -> Result<()> {
    if server.capability_profile() == crate::config::CapabilityProfile::BigQuery {
        return Err(anyhow!(
            "the BigQuery export profile is currently restricted to trusted local stdio"
        ));
    }
    if server.capability_profile() == crate::config::CapabilityProfile::Mutation {
        return Err(anyhow!(
            "the mutation capability profile is restricted to trusted local stdio"
        ));
    }
    let hosted = crate::hosted_scratchpad::HostedScratchpadVerifier::from_env(&settings, &server)?;
    if hosted.is_none() {
        settings.validate_scratchpad_profile(
            server.capability_profile(),
            server.accepts_upstream_request_tokens(),
        )?;
    }
    if server.upstream_token_source() != server.client.upstream_token_source()
        || server.upstream_token_header() != server.client.upstream_token_header()
    {
        return Err(anyhow!(
            "HTTP request dispatch and Google API client token configuration must agree"
        ));
    }
    if let Some(verifier) = hosted {
        // The scoped mode intentionally excludes legacy transport sessions:
        // an MCP session identifier is not proof of principal ownership.
        settings.stateless_http = true;
        server.hosted_scratchpad = Some(Arc::new(verifier));
    } else {
        settings.validate_stateless_profile(
            server.capability_profile(),
            server.upstream_token_source(),
            server.upstream_token_header(),
        )?;
    }
    settings.validate_upstream_credential_posture(
        server.upstream_token_source(),
        server.upstream_token_header(),
    )?;
    let auth_layer = build_auth_surface_layer(&settings).await?;
    let router = match crate::distributed_quota::PgQuota::from_env().await? {
        Some(quota) => {
            if let Some(verifier) = server.hosted_scratchpad.as_mut() {
                let index = std::env::var("GA4_MCP_SCRATCHPAD_SHARD")
                    .ok()
                    .and_then(|raw| raw.parse::<i32>().ok())
                    .ok_or_else(|| anyhow!("hosted scratchpad requires an operator shard index"))?;
                Arc::get_mut(verifier)
                    .ok_or_else(|| anyhow!("scratchpad verifier already shared"))?
                    .claim_shard(quota.clone(), &server.scratchpad_sessions, index)
                    .await?;
            }
            build_http_router_with_quota(server, &settings, auth_layer, quota)?
        }
        None if server.hosted_scratchpad.is_some() => {
            return Err(anyhow!("hosted scratchpad requires shared quota admission"));
        }
        None => build_http_router(server, &settings, auth_layer)?,
    };

    serve_router(router, settings).await
}

pub(crate) async fn serve_router(router: Router, settings: HttpSettings) -> Result<()> {
    mcp_toolkit_observability::emit_event(
        mcp_toolkit_observability::Level::INFO,
        "ga4_mcp.startup",
        &mcp_toolkit_observability::EventContext::new(),
        &[
            mcp_toolkit_observability::safe_text("transport", "streamable_http"),
            mcp_toolkit_observability::safe_text("bind_addr", &settings.bind_addr.to_string()),
            mcp_toolkit_observability::safe_text(
                "allow_non_loopback",
                if settings.allow_non_loopback {
                    "true"
                } else {
                    "false"
                },
            ),
            mcp_toolkit_observability::safe_text(
                "tls_enabled",
                if settings.tls_files().is_some() {
                    "true"
                } else {
                    "false"
                },
            ),
            mcp_toolkit_observability::safe_text(
                "auth_enabled",
                if settings.auth.enabled {
                    "true"
                } else {
                    "false"
                },
            ),
        ],
    );

    let handle = axum_server::Handle::new();
    let shutdown_handle = handle.clone();
    tokio::spawn(async move {
        tokio::signal::ctrl_c().await.ok();
        shutdown_handle.graceful_shutdown(None);
    });

    let service = router.into_make_service_with_connect_info::<SocketAddr>();
    if let Some((cert_path, key_path)) = settings.tls_files() {
        let tls = RustlsConfig::from_pem_file(cert_path, key_path).await?;
        axum_server::bind_rustls(settings.bind_addr, tls)
            .handle(handle)
            .serve(service)
            .await?;
    } else {
        axum_server::bind(settings.bind_addr)
            .handle(handle)
            .serve(service)
            .await?;
    }
    Ok(())
}

/// Assemble the production middleware and MCP router independently of the listener.
pub(crate) fn build_http_router(
    server: AnalyticsMcp,
    settings: &HttpSettings,
    auth_layer: Option<(AuthSurfaceLayer, Arc<Authenticator>)>,
) -> Result<Router> {
    build_http_router_inner(server, settings, auth_layer, None, None, None)
}

// Shared quota applies to strict externally authenticated read-only and
// contained hosted scratchpad routes. Native OAuth uses its own single-witness
// middleware to share the same atomic database admission.
pub(crate) fn build_http_router_with_quota(
    server: AnalyticsMcp,
    settings: &HttpSettings,
    auth_layer: Option<(AuthSurfaceLayer, Arc<Authenticator>)>,
    quota: Arc<crate::distributed_quota::PgQuota>,
) -> Result<Router> {
    use crate::config::{CapabilityProfile, UpstreamTokenSource};
    let allowed_profile = match server.capability_profile() {
        CapabilityProfile::ReadOnly => server.hosted_scratchpad.is_none(),
        CapabilityProfile::Scratchpad => server
            .hosted_scratchpad
            .as_ref()
            .is_some_and(|v| v.shard.is_some()),
        _ => false,
    };
    if !settings.stateless_http
        || !settings.auth.enabled
        || settings.auth.auth_config.mode != mcp_toolkit_auth::AuthMode::Jwks
        || !settings.auth.auth_config.strict_oauth
        || settings.auth.required_scopes.is_empty()
        || !allowed_profile
        || server.upstream_token_source() != UpstreamTokenSource::RequestHeader
        || server.client.upstream_token_source() != UpstreamTokenSource::RequestHeader
        || server.upstream_token_header() != server.client.upstream_token_header()
        || auth_layer.is_none()
    {
        return Err(anyhow!(
            "distributed quota requires strict authenticated stateless read-only or contained hosted scratchpad HTTP"
        ));
    }
    build_http_router_inner(server, settings, auth_layer, None, None, Some(quota))
}

/// Assemble a contained, native OAuth read-only resource router for offline
/// qualification. Production startup does not invoke this constructor until
/// the complete browser flow, durable state and deployment gates are met.
///
/// # Errors
/// Rejects stateful, elevated, ambient-credential or mismatched token posture.
pub fn build_native_read_only_router(
    server: AnalyticsMcp,
    settings: &HttpSettings,
    auth_layer: (AuthSurfaceLayer, Arc<Authenticator>),
    store: Arc<
        mcp_toolkit_auth::native_oauth::NativeOAuthStore<
            crate::google_native_oauth::GoogleNativeCredentials,
        >,
    >,
) -> Result<Router> {
    build_native_read_only_router_with_routes(server, settings, auth_layer, store, None, None)
}

// Keep native public OAuth routes outside the resource authenticator, but
// inside the same transport admission and audit layers.
pub(crate) fn build_native_read_only_router_with_routes(
    server: AnalyticsMcp,
    settings: &HttpSettings,
    auth_layer: (AuthSurfaceLayer, Arc<Authenticator>),
    store: Arc<
        dyn mcp_toolkit_auth::native_oauth::NativeOAuthBackend<
                crate::google_native_oauth::GoogleNativeCredentials,
            >,
    >,
    native_routes: Option<Router>,
    quota: Option<Arc<crate::distributed_quota::PgQuota>>,
) -> Result<Router> {
    use crate::config::{CapabilityProfile, UpstreamTokenSource};
    use crate::google_native_oauth::{NATIVE_GOOGLE_HEADER, NativeGrantDispatch};

    if !settings.auth.enabled
        || !settings.stateless_http
        || server.capability_profile() != CapabilityProfile::ReadOnly
        || server.hosted_scratchpad.is_some()
        || server.upstream_token_source() != UpstreamTokenSource::RequestHeader
        || server.client.upstream_token_source() != UpstreamTokenSource::RequestHeader
        || server.upstream_token_header() != NATIVE_GOOGLE_HEADER
        || server.client.upstream_token_header() != NATIVE_GOOGLE_HEADER
    {
        return Err(anyhow!(
            "native OAuth requires strict stateless read-only request authority"
        ));
    }
    let dispatch = NativeGrantDispatch {
        authenticator: auth_layer.1.clone(),
        store,
        quota: quota.clone(),
    };
    build_http_router_inner(
        server,
        settings,
        Some(auth_layer),
        Some(dispatch),
        native_routes,
        quota,
    )
}

fn build_http_router_inner(
    server: AnalyticsMcp,
    settings: &HttpSettings,
    auth_layer: Option<(AuthSurfaceLayer, Arc<Authenticator>)>,
    native: Option<crate::google_native_oauth::NativeGrantDispatch>,
    native_routes: Option<Router>,
    quota: Option<Arc<crate::distributed_quota::PgQuota>>,
) -> Result<Router> {
    let server_factory = server.clone();
    let runtime = build_local_streamable_http_service(
        move || Ok(server_factory.clone()),
        LocalStreamableHttpServiceConfig {
            server_config: streamable_http_config(settings),
            ..Default::default()
        },
    );
    let mcp_service = runtime.service;

    let guard_state = GuardState {
        settings: settings.clone(),
        allow_mcp_auth_headers: server.accepts_upstream_request_tokens(),
    };
    let quota_readiness = quota.clone();
    let shard_readiness = server
        .hosted_scratchpad
        .as_ref()
        .and_then(|v| v.shard.clone());
    let router = Router::new().nest_service("/mcp", mcp_service);
    let router = if quota_readiness.is_none() {
        router.route("/health", get(health))
    } else {
        router
    };
    let router = if let Some(dispatch) = native {
        router.layer(middleware::from_fn_with_state(
            dispatch,
            crate::google_native_oauth::dispatch_native_google_grant,
        ))
    } else if server.hosted_scratchpad.is_some() {
        let (_, authenticator) = auth_layer
            .as_ref()
            .ok_or_else(|| anyhow!("hosted scratchpad requires authenticated HTTP"))?;
        router.layer(middleware::from_fn_with_state(
            crate::hosted_scratchpad::HostedAuthGuard::new(
                authenticator.clone(),
                server.upstream_token_header().to_string(),
                quota,
                shard_readiness.clone(),
            ),
            crate::hosted_scratchpad::verify_hosted_mcp_request,
        ))
    } else if let Some(quota) = quota {
        let (_, authenticator) = auth_layer
            .as_ref()
            .ok_or_else(|| anyhow!("distributed quota requires authenticated HTTP"))?;
        router.layer(middleware::from_fn_with_state(
            crate::distributed_quota::QuotaGuard {
                authenticator: authenticator.clone(),
                quota,
            },
            crate::distributed_quota::enforce,
        ))
    } else {
        router
    };
    let mut router = router
        .layer(middleware::from_fn_with_state(
            guard_state.clone(),
            inbound_auth_guard,
        ))
        .with_state(guard_state.clone());
    if let Some((auth_layer, _)) = auth_layer {
        router = router.layer(auth_layer);
    }
    if let Some(routes) = native_routes {
        router = router.merge(routes);
    }
    // Only the opt-in quota profile exposes this exact readiness route.
    // Keep the auth surface's unmatched-route deny policy for everything else.
    // The host and client-IP guards below still cover readiness.
    if let Some(quota) = quota_readiness {
        router = router.merge(Router::new().route(
            "/health",
            get(move || {
                let quota = quota.clone();
                let shard = shard_readiness.clone();
                async move {
                    if quota.ready().await == Some(true)
                        && match &shard {
                            Some(shard) => shard.ready().await,
                            None => true,
                        }
                    {
                        (StatusCode::OK, Json(json!({"status": "ok"})))
                    } else {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"status": "unavailable"})),
                        )
                    }
                }
            }),
        ));
    }
    // Axum executes the last-added layer first. Transport admission must
    // precede auth, including discovery responses handled by AuthSurfaceLayer.
    router = router
        .layer(middleware::from_fn_with_state(
            guard_state.clone(),
            host_guard,
        ))
        .layer(middleware::from_fn_with_state(
            guard_state.clone(),
            client_ip_guard,
        ))
        .layer(middleware::from_fn_with_state(
            guard_state.clone(),
            request_audit,
        ));

    Ok(router)
}

fn streamable_http_config(settings: &HttpSettings) -> StreamableHttpServerConfig {
    StreamableHttpServerConfig::default()
        .with_allowed_hosts(settings.allowed_hosts.iter().cloned())
        .with_legacy_session_mode(!settings.stateless_http)
        .with_json_response(settings.stateless_http)
}

async fn health(State(state): State<GuardState>) -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "transport": "streamable_http",
        "stateless_http": state.settings.stateless_http,
        "bind_addr": state.settings.bind_addr.to_string(),
        "cidr_allowlist_entries": state.settings.allowed_cidrs.len(),
        "host_allowlist_entries": state.settings.allowed_hosts.len(),
        "auth_enabled": state.settings.auth.enabled,
    }))
}

async fn request_audit(
    State(state): State<GuardState>,
    req: axum::extract::Request,
    next: Next,
) -> axum::response::Response {
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let host = request_host_for_log(req.headers(), req.uri());
    let cf_ray = header_text(req.headers(), "cf-ray");
    let cf_connecting_ip = header_text(req.headers(), "cf-connecting-ip");
    let true_client_ip = header_text(req.headers(), "true-client-ip");
    let user_agent = req
        .headers()
        .get(USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let remote_addr = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|connect_info| connect_info.0.to_string());

    let response = next.run(req).await;
    emit_request_audit_event(
        &method,
        &path,
        response.status(),
        state.settings.auth.enabled,
        host.as_deref(),
        cf_ray.as_deref(),
        cf_connecting_ip.as_deref(),
        true_client_ip.as_deref(),
        user_agent.as_deref(),
        remote_addr.as_deref(),
    );
    response
}

async fn inbound_auth_guard(
    State(state): State<GuardState>,
    req: axum::extract::Request,
    next: Next,
) -> axum::response::Response {
    if state.settings.auth.enabled {
        return next.run(req).await;
    }

    if request_targets_mcp(req.uri().path())
        && request_has_inbound_auth(req.headers())
        && !state.allow_mcp_auth_headers
    {
        mcp_toolkit_observability::emit_event(
            mcp_toolkit_observability::Level::WARN,
            "ga4_mcp.inbound_auth_header_rejected",
            &mcp_toolkit_observability::EventContext::new(),
            &[mcp_toolkit_observability::safe_text(
                "path",
                req.uri().path(),
            )],
        );
        return (
            StatusCode::BAD_REQUEST,
            "Authorization headers are not accepted on /mcp unless request-header upstream token mode is enabled",
        )
            .into_response();
    }
    next.run(req).await
}

fn emit_request_audit_event(
    method: &str,
    path: &str,
    status: StatusCode,
    auth_enabled: bool,
    host: Option<&str>,
    cf_ray: Option<&str>,
    cf_connecting_ip: Option<&str>,
    true_client_ip: Option<&str>,
    user_agent: Option<&str>,
    remote_addr: Option<&str>,
) {
    let level = match status.as_u16() {
        500..=599 => mcp_toolkit_observability::Level::ERROR,
        400..=499 => mcp_toolkit_observability::Level::WARN,
        _ => mcp_toolkit_observability::Level::INFO,
    };
    let mut fields = vec![
        mcp_toolkit_observability::safe_text("method", method),
        mcp_toolkit_observability::safe_text("path", path),
        mcp_toolkit_observability::safe_text("status", status.as_u16().to_string()),
        mcp_toolkit_observability::safe_text(
            "auth_enabled",
            if auth_enabled { "true" } else { "false" },
        ),
    ];
    if let Some(value) = host {
        fields.push(mcp_toolkit_observability::safe_text("host", value));
    }
    if let Some(value) = cf_ray {
        fields.push(mcp_toolkit_observability::safe_text("cf_ray", value));
    }
    if let Some(value) = cf_connecting_ip {
        fields.push(mcp_toolkit_observability::safe_text(
            "cf_connecting_ip",
            value,
        ));
    }
    if let Some(value) = true_client_ip {
        fields.push(mcp_toolkit_observability::safe_text(
            "true_client_ip",
            value,
        ));
    }
    if let Some(value) = user_agent {
        fields.push(mcp_toolkit_observability::safe_text("user_agent", value));
    }
    if let Some(value) = remote_addr {
        fields.push(mcp_toolkit_observability::safe_text("remote_addr", value));
    }

    mcp_toolkit_observability::emit_event(
        level,
        "ga4_mcp.http.request",
        &mcp_toolkit_observability::EventContext::new(),
        &fields,
    );
}

fn request_host_for_log(headers: &axum::http::HeaderMap, uri: &axum::http::Uri) -> Option<String> {
    headers
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_host_header)
        .map(|parsed| parsed.host)
        .or_else(|| {
            uri.authority()
                .and_then(|value| parse_host_header(value.as_str()))
                .map(|parsed| parsed.host)
        })
}

fn header_text(headers: &axum::http::HeaderMap, name: &'static str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

async fn host_guard(
    State(state): State<GuardState>,
    req: axum::extract::Request,
    next: Next,
) -> axum::response::Response {
    if let Err(err) = validate_request_host(&req, &state.settings.allowed_hosts) {
        let status = err.status_code();
        let message = err.message();
        return (status, message).into_response();
    }
    next.run(req).await
}

async fn client_ip_guard(
    State(state): State<GuardState>,
    req: axum::extract::Request,
    next: Next,
) -> axum::response::Response {
    let client_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|connect_info| connect_info.0.ip());
    let Some(client_ip) = client_ip else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Missing client address metadata",
        )
            .into_response();
    };

    if !state.settings.client_ip_allowed(client_ip) {
        return (
            StatusCode::FORBIDDEN,
            "Client IP is not in the allowed CIDR set",
        )
            .into_response();
    }

    next.run(req).await
}

fn validate_request_host(
    req: &axum::extract::Request,
    allowed_hosts: &std::collections::HashSet<String>,
) -> Result<(), HostValidationError> {
    match validate_host_header(req.headers(), allowed_hosts) {
        Ok(_) => Ok(()),
        Err(HostValidationError::MissingHost) => {
            let authority = req
                .uri()
                .authority()
                .map(|value| value.as_str())
                .ok_or(HostValidationError::MissingHost)?;
            let parsed = parse_host_header(authority).ok_or(HostValidationError::InvalidHost)?;
            if allowed_hosts.contains(&parsed.host) {
                Ok(())
            } else {
                Err(HostValidationError::NotAllowed)
            }
        }
        Err(err) => Err(err),
    }
}

fn public_base_url(settings: &HttpSettings) -> String {
    let scheme = if settings.tls_files().is_some() {
        "https"
    } else {
        "http"
    };
    format!("{scheme}://{}", settings.bind_addr)
}

fn public_base_url_from_resource_url(resource_url: &str) -> Option<String> {
    let trimmed = resource_url.trim().trim_end_matches('/');
    let base = trimmed.strip_suffix("/mcp")?;
    let base = base.trim_end_matches('/');
    if base.is_empty() {
        None
    } else {
        Some(base.to_string())
    }
}

fn url_uses_insecure_http(value: &str) -> bool {
    value.trim().starts_with("http://")
}

fn auth_surface_allow_insecure_http(config: &AuthSurfaceConfig) -> bool {
    if url_uses_insecure_http(&config.public_base_url) {
        return true;
    }
    config.entries.iter().any(|entry| {
        url_uses_insecure_http(&entry.issuer)
            || url_uses_insecure_http(&entry.authorization_endpoint)
            || url_uses_insecure_http(&entry.token_endpoint)
            || entry
                .jwks_uri
                .as_deref()
                .map(url_uses_insecure_http)
                .unwrap_or(false)
            || entry
                .introspection_endpoint
                .as_deref()
                .map(url_uses_insecure_http)
                .unwrap_or(false)
            || entry
                .resource_url_override
                .as_deref()
                .map(url_uses_insecure_http)
                .unwrap_or(false)
    })
}

async fn build_auth_surface_layer(
    settings: &HttpSettings,
) -> Result<Option<(AuthSurfaceLayer, Arc<Authenticator>)>> {
    if !settings.auth.enabled {
        return Ok(None);
    }

    let auth = Arc::new(
        Authenticator::new(settings.auth.auth_config.clone())
            .map_err(|err| anyhow!("invalid auth config: {err}"))?,
    );

    let mut base_url = public_base_url(settings);
    if let Some(resource_url) = settings.auth.resource_url.as_deref() {
        match public_base_url_from_resource_url(resource_url) {
            Some(derived) => base_url = derived,
            None => tracing::warn!(
                resource_url,
                "GA4_MCP_AUTH_RESOURCE_URL does not end with /mcp; using bind address for auth surface base URL"
            ),
        }
    }

    let issuer = settings
        .auth
        .issuer
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| base_url.clone());
    let (default_authz, default_token) = mcp_toolkit_http::oauth::fallback_oauth_endpoints(&issuer);
    let (
        authorization_endpoint,
        token_endpoint,
        registration_endpoint,
        discovered_jwks_uri,
        discovered_introspection,
        discovered_device_authorization,
        discovered_grant_types,
        discovered_client_id_metadata_document_supported,
        discovered_token_endpoint_auth_methods,
        discovered_code_challenge_methods,
    ) = if settings.auth.issuer.is_some() {
        match discover_oidc_metadata(&issuer, None).await {
            Ok(metadata) => (
                metadata
                    .authorization_endpoint
                    .unwrap_or_else(|| default_authz.clone()),
                metadata
                    .token_endpoint
                    .unwrap_or_else(|| default_token.clone()),
                metadata.registration_endpoint,
                Some(metadata.jwks_uri),
                metadata.introspection_endpoint,
                metadata.device_authorization_endpoint,
                metadata.grant_types_supported,
                metadata.client_id_metadata_document_supported,
                metadata.token_endpoint_auth_methods_supported,
                metadata.code_challenge_methods_supported,
            ),
            Err(err) => {
                tracing::warn!(
                    issuer = %issuer,
                    err = %err,
                    "failed OIDC discovery for auth surface; using fallback OAuth endpoint URLs"
                );
                (
                    default_authz,
                    default_token,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
            }
        }
    } else {
        (
            default_authz,
            default_token,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
    };

    let mcp_entry = IssuerEntry {
        resource_path: "/mcp".to_string(),
        issuer,
        authorization_endpoint,
        token_endpoint,
        registration_endpoint,
        jwks_uri: settings
            .auth
            .auth_config
            .jwks_url
            .clone()
            .or(discovered_jwks_uri),
        introspection_endpoint: settings
            .auth
            .auth_config
            .introspection_url
            .clone()
            .or(discovered_introspection),
        device_authorization_endpoint: discovered_device_authorization,
        grant_types_supported: discovered_grant_types,
        client_id_metadata_document_supported: discovered_client_id_metadata_document_supported,
        token_endpoint_auth_methods_supported: discovered_token_endpoint_auth_methods,
        code_challenge_methods_supported: discovered_code_challenge_methods,
        realm: settings.auth.realm.clone(),
        scopes_supported: settings.auth.scopes_supported.clone(),
        allowed_client_ids: settings.auth.allowed_client_ids.iter().cloned().collect(),
        authenticator: auth.clone(),
        resource_url_override: settings.auth.resource_url.clone(),
    };

    let mut surface = AuthSurfaceConfig::single_issuer(base_url, mcp_entry);
    surface.allow_insecure_http = auth_surface_allow_insecure_http(&surface);
    let layer = AuthSurfaceLayer::from_config(surface)
        .map_err(|err| anyhow!("invalid auth surface config: {err}"))?;
    Ok(Some((layer, auth)))
}

fn request_targets_mcp(path: &str) -> bool {
    path == "/mcp" || path.starts_with("/mcp/")
}

fn request_has_inbound_auth(headers: &axum::http::HeaderMap) -> bool {
    headers.contains_key(AUTHORIZATION) || headers.contains_key(PROXY_AUTHORIZATION)
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderMap;
    use axum::http::Uri;
    use axum::http::header::{AUTHORIZATION, HOST, PROXY_AUTHORIZATION};

    use super::{
        header_text, public_base_url_from_resource_url, request_has_inbound_auth,
        request_host_for_log, request_targets_mcp,
    };

    #[test]
    fn shared_fallback_preserves_generic_and_realm_issuer_paths() {
        let cases = [
            (
                "https://issuer.example.com",
                "https://issuer.example.com/oauth/authorize",
                "https://issuer.example.com/oauth/token",
            ),
            (
                "https://issuer.example.com/",
                "https://issuer.example.com/oauth/authorize",
                "https://issuer.example.com/oauth/token",
            ),
            (
                "https://issuer.example.com/tenant/",
                "https://issuer.example.com/tenant/oauth/authorize",
                "https://issuer.example.com/tenant/oauth/token",
            ),
            (
                "https://issuer.example.com/realms/test",
                "https://issuer.example.com/realms/test/protocol/openid-connect/auth",
                "https://issuer.example.com/realms/test/protocol/openid-connect/token",
            ),
            (
                "https://issuer.example.com/base/realms/test/",
                "https://issuer.example.com/base/realms/test/protocol/openid-connect/auth",
                "https://issuer.example.com/base/realms/test/protocol/openid-connect/token",
            ),
            (
                "http://127.0.0.1:9000/",
                "http://127.0.0.1:9000/oauth/authorize",
                "http://127.0.0.1:9000/oauth/token",
            ),
        ];
        for (issuer, expected_auth, expected_token) in cases {
            let (auth, token) = mcp_toolkit_http::oauth::fallback_oauth_endpoints(issuer);
            assert_eq!(auth, expected_auth, "issuer {issuer}");
            assert_eq!(token, expected_token, "issuer {issuer}");
        }
    }

    #[tokio::test]
    async fn shared_fallback_preserves_configured_auth_surface_and_discovery_metadata() {
        use axum::routing::get;
        use axum::{Json, Router};
        use mcp_toolkit_auth::{AuthConfig, AuthMode};
        use serde_json::json;

        for mismatched_issuer in [false, true] {
            let discovery_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("fixture discovery bind");
            let issuer = format!(
                "http://{}",
                discovery_listener
                    .local_addr()
                    .expect("fixture discovery addr")
            );
            let reported = issuer.clone();
            let discovery = Router::new().route(
                "/.well-known/openid-configuration",
                get(move || {
                    let issuer = reported.clone();
                    async move {
                        Json(json!({
                            "issuer": if mismatched_issuer { format!("{issuer}/other") } else { issuer.clone() },
                            "authorization_endpoint": format!("{issuer}/discovered/authorize"),
                            "token_endpoint": format!("{issuer}/discovered/token"),
                            "jwks_uri": format!("{issuer}/discovered/jwks"),
                            "registration_endpoint": format!("{issuer}/discovered/register"),
                            "device_authorization_endpoint": format!("{issuer}/discovered/device"),
                            "grant_types_supported": ["authorization_code"],
                            "client_id_metadata_document_supported": true,
                            "token_endpoint_auth_methods_supported": ["none"],
                            "code_challenge_methods_supported": ["S256"]
                        }))
                    }
                }),
            );
            let discovery_task = tokio::spawn(async move {
                axum::serve(discovery_listener, discovery)
                    .await
                    .expect("fixture discovery server");
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("fixture surface bind");
            let addr = listener.local_addr().expect("fixture surface addr");
            let mut auth_config = AuthConfig::default();
            auth_config.mode = AuthMode::Jwks;
            auth_config.issuer = Some(issuer.clone());
            auth_config.audience = Some("fixture-audience".to_string());
            auth_config.jwks_url = Some(format!("{issuer}/configured/jwks"));
            let mut settings = crate::http_config::HttpSettings {
                bind_addr: addr,
                allow_non_loopback: false,
                allow_local_single_user_scratchpad_http: false,
                allowed_hosts: ["127.0.0.1".to_string()].into_iter().collect(),
                allowed_cidrs: Vec::new(),
                tls_cert_path: None,
                tls_key_path: None,
                auth: crate::http_config::HttpAuthSettings {
                    enabled: true,
                    realm: "fixture".to_string(),
                    resource_url: Some(format!("http://{addr}/mcp")),
                    issuer: Some(issuer.clone()),
                    required_scopes: vec!["ga4:read".to_string()],
                    scopes_supported: vec!["ga4:read".to_string()],
                    allowed_client_ids: Vec::new(),
                    auth_config,
                },
                stateless_http: false,
            };
            let (layer, _) = super::build_auth_surface_layer(&settings)
                .await
                .expect("fixture auth surface")
                .expect("auth enabled");
            settings.auth.enabled = false;
            assert!(
                super::build_auth_surface_layer(&settings)
                    .await
                    .expect("disabled auth")
                    .is_none()
            );
            let app = Router::new()
                .route("/mcp", get(|| async { axum::http::StatusCode::OK }))
                .layer(layer);
            let task = tokio::spawn(async move {
                axum::serve(listener, app)
                    .await
                    .expect("fixture auth server");
            });
            let metadata: serde_json::Value = reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("fixture client")
                .get(format!(
                    "http://{addr}/.well-known/oauth-authorization-server/mcp"
                ))
                .timeout(std::time::Duration::from_secs(5))
                .send()
                .await
                .expect("fixture metadata response")
                .error_for_status()
                .expect("fixture metadata status")
                .json()
                .await
                .expect("fixture metadata JSON");
            task.abort();
            discovery_task.abort();
            assert_eq!(metadata["issuer"], json!(&issuer));
            assert_eq!(
                metadata["jwks_uri"],
                json!(format!("{issuer}/configured/jwks"))
            );
            if mismatched_issuer {
                assert_eq!(
                    metadata["authorization_endpoint"],
                    json!(format!("{issuer}/oauth/authorize"))
                );
                assert_eq!(
                    metadata["token_endpoint"],
                    json!(format!("{issuer}/oauth/token"))
                );
                assert!(metadata["registration_endpoint"].is_null());
                assert!(metadata["device_authorization_endpoint"].is_null());
                assert!(metadata["client_id_metadata_document_supported"].is_null());
            } else {
                assert_eq!(
                    metadata["authorization_endpoint"],
                    json!(format!("{issuer}/discovered/authorize"))
                );
                assert_eq!(
                    metadata["token_endpoint"],
                    json!(format!("{issuer}/discovered/token"))
                );
                assert_eq!(
                    metadata["registration_endpoint"],
                    json!(format!("{issuer}/discovered/register"))
                );
                assert_eq!(
                    metadata["device_authorization_endpoint"],
                    json!(format!("{issuer}/discovered/device"))
                );
                assert_eq!(
                    metadata["grant_types_supported"],
                    json!(["authorization_code"])
                );
                assert_eq!(
                    metadata["client_id_metadata_document_supported"],
                    json!(true)
                );
                assert_eq!(
                    metadata["token_endpoint_auth_methods_supported"],
                    json!(["none"])
                );
                assert_eq!(
                    metadata["code_challenge_methods_supported"],
                    json!(["S256"])
                );
            }
        }
    }

    #[test]
    fn request_targets_mcp_matches_expected_paths() {
        assert!(request_targets_mcp("/mcp"));
        assert!(request_targets_mcp("/mcp/"));
        assert!(request_targets_mcp("/mcp/messages"));
        assert!(!request_targets_mcp("/"));
        assert!(!request_targets_mcp("/health"));
        assert!(!request_targets_mcp("/api/mcp"));
    }

    #[test]
    fn request_has_inbound_auth_detects_authorization_headers() {
        let mut headers = HeaderMap::new();
        assert!(!request_has_inbound_auth(&headers));

        headers.insert(AUTHORIZATION, "Bearer token".parse().expect("header"));
        assert!(request_has_inbound_auth(&headers));

        headers.remove(AUTHORIZATION);
        headers.insert(
            PROXY_AUTHORIZATION,
            "Basic YWxhZGRpbjpvcGVuc2VzYW1l".parse().expect("header"),
        );
        assert!(request_has_inbound_auth(&headers));
    }

    #[test]
    fn public_base_url_from_resource_url_extracts_expected_prefix() {
        let value = public_base_url_from_resource_url("https://mcp.example.com/mcp")
            .expect("expected base URL");
        assert_eq!(value, "https://mcp.example.com");
    }

    #[test]
    fn public_base_url_from_resource_url_rejects_non_mcp_paths() {
        assert!(public_base_url_from_resource_url("https://mcp.example.com").is_none());
    }

    #[test]
    fn request_host_for_log_prefers_host_header() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, "analytics.example.com".parse().expect("host"));
        let uri: Uri = "https://127.0.0.1:9420/mcp".parse().expect("uri");
        let host = request_host_for_log(&headers, &uri).expect("host");
        assert_eq!(host, "analytics.example.com");
    }

    #[test]
    fn request_host_for_log_falls_back_to_uri_authority() {
        let headers = HeaderMap::new();
        let uri: Uri = "https://api.example.com/mcp".parse().expect("uri");
        let host = request_host_for_log(&headers, &uri).expect("host");
        assert_eq!(host, "api.example.com");
    }

    #[test]
    fn header_text_trims_and_rejects_blank_values() {
        let mut headers = HeaderMap::new();
        headers.insert("cf-ray", "  abc123-MEL  ".parse().expect("header"));
        headers.insert("x-empty", "   ".parse().expect("header"));

        assert_eq!(
            header_text(&headers, "cf-ray").as_deref(),
            Some("abc123-MEL")
        );
        assert!(header_text(&headers, "x-empty").is_none());
        assert!(header_text(&headers, "missing").is_none());
    }
}
