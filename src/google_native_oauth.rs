//! Google-specific authority admission for the toolkit native OIDC browser flow.
//!
//! This adapter is deliberately not mounted by the production HTTP runtime.
//! It admits only GA4 read-only grants. A contained durable constructor uses
//! separate encrypted PostgreSQL snapshots for native grants and browser custody.
//! Production activation and deployment qualification remain separate gates.

use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{Duration, Instant},
};

use mcp_toolkit_auth::VerifiedOidcExchange;
use mcp_toolkit_auth::native_oauth::{
    NativeOAuthBackend, NativeOAuthError,
    durable::NativeStateRepository,
    endpoints::browser::{ApprovedOidcLogin, NativeOidcBrowserLogin},
};
use mcp_toolkit_auth::upstream_oauth::{
    GoogleOAuthClientKind, OAuthAuthorizationOptions, OAuthClientConfig, OAuthRefreshConfig,
    OAuthTokenSet, PendingOAuthAuthorization, RefreshTokenProvider, SecretString,
    google_oauth_client_from_slice, prepare_oidc_authorization,
    validate_strict_access_token_response,
};

mod pg_refresh;

const GOOGLE_ISSUER: &str = "https://accounts.google.com";
const GOOGLE_READ_SCOPE: &str = "https://www.googleapis.com/auth/analytics.readonly";
const MCP_READ_SCOPE: &str = "ga4:read";
const MAX_PROVIDER_ACCESS_TTL: Duration = Duration::from_secs(3600);
// This is a local custody ceiling, not a claim about Google's refresh expiry.
const MAX_LOCAL_GRANT_TTL: Duration = Duration::from_secs(3600);

/// Provider-specific, process-local login adapter. No ADC or shared credential
/// fallback is available through this type.
pub struct GoogleNativeLogin {
    client: OAuthClientConfig,
    callback: String,
    custody: Option<Arc<pg_refresh::PgRefreshStore>>,
}

/// Authority from one verified Google OIDC exchange. Initial access tokens
/// are never reused; consent may occur after the provider exchange.
enum ProviderCustody {
    Local(RefreshTokenProvider),
    Durable(pg_refresh::PgRefreshGrant),
}

/// Provider credentials bound to one verified downstream grant.
pub struct GoogleNativeCredentials {
    subject: String,
    provider: ProviderCustody,
    expires: Instant,
}

impl GoogleNativeCredentials {
    /// Stable Google subject from the verified, pinned issuer.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Obtain provider authority from this grant only.
    ///
    /// # Errors
    /// Expiry or upstream refresh failure denies the request; no fallback.
    pub async fn access_token(&self) -> Result<SecretString, NativeOAuthError> {
        if Instant::now() >= self.expires {
            return Err(NativeOAuthError::InvalidGrant);
        }
        let token = match &self.provider {
            ProviderCustody::Local(provider) => provider
                .access_token()
                .await
                .map_err(|_| NativeOAuthError::InvalidGrant)?,
            ProviderCustody::Durable(grant) => grant.access_token().await?,
        };
        if Instant::now() >= self.expires {
            return Err(NativeOAuthError::InvalidGrant);
        }
        Ok(token)
    }
}

fn provider_scopes() -> Vec<String> {
    vec!["openid".to_owned(), GOOGLE_READ_SCOPE.to_owned()]
}

fn read_only_request(scopes: &BTreeSet<String>) -> bool {
    scopes.len() == 1 && scopes.contains(MCP_READ_SCOPE)
}

impl GoogleNativeLogin {
    /// Parse a Google web client and require an exact registered HTTPS
    /// callback for the toolkit's browser route.
    ///
    /// # Errors
    /// Rejects installed clients, missing client secrets, unregistered
    /// callbacks and unsafe provider configuration.
    pub fn from_client_json(bytes: &[u8], callback: &str) -> Result<Self, NativeOAuthError> {
        let client = google_oauth_client_from_slice(bytes)
            .map_err(|_| NativeOAuthError::InvalidConfiguration)?;
        let url =
            reqwest::Url::parse(callback).map_err(|_| NativeOAuthError::InvalidConfiguration)?;
        if client.kind() != Some(GoogleOAuthClientKind::Web)
            || !client.client_secret_present()
            || !client.redirect_uris().iter().any(|uri| uri == callback)
            || url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/oauth/provider/callback"
            || url.query().is_some()
            || url.fragment().is_some()
            || url.as_str() != callback
        {
            return Err(NativeOAuthError::InvalidConfiguration);
        }
        Ok(Self {
            client,
            callback: callback.to_owned(),
            custody: None,
        })
    }

    /// The pinned Google client ID for toolkit OIDC verification.
    pub fn client_id(&self) -> &str {
        self.client.client_id()
    }

    /// The Google authorization endpoint validated by the toolkit parser.
    pub fn authorization_endpoint(&self) -> &str {
        self.client.authorization_endpoint()
    }
}

fn admit_provider_authority(
    subject: &str,
    tokens: OAuthTokenSet,
    exchange_started_at: Option<Instant>,
) -> Result<(Instant, SecretString), NativeOAuthError> {
    validate_strict_access_token_response(&tokens, &provider_scopes(), MAX_PROVIDER_ACCESS_TTL)
        .map_err(|_| NativeOAuthError::InvalidGrant)?;
    if subject.trim().is_empty() || tokens.refresh_token_expires_in == Some(0) {
        return Err(NativeOAuthError::InvalidGrant);
    }
    let now = Instant::now();
    let started = exchange_started_at
        .filter(|started| *started <= now)
        .ok_or(NativeOAuthError::InvalidGrant)?;
    let custody_ttl = tokens
        .refresh_token_expires_in
        .map_or(MAX_LOCAL_GRANT_TTL, |seconds| {
            MAX_LOCAL_GRANT_TTL.min(Duration::from_secs(seconds))
        });
    let expires = started
        .checked_add(custody_ttl)
        .filter(|deadline| *deadline > now)
        .ok_or(NativeOAuthError::InvalidGrant)?;
    let refresh_token = tokens.refresh_token.ok_or(NativeOAuthError::InvalidGrant)?;
    Ok((expires, refresh_token))
}

fn admit_provider_tokens(
    client: &OAuthClientConfig,
    subject: String,
    tokens: OAuthTokenSet,
    exchange_started_at: Option<Instant>,
) -> Result<GoogleNativeCredentials, NativeOAuthError> {
    let (expires, refresh_token) = admit_provider_authority(&subject, tokens, exchange_started_at)?;
    // Do not seed the cache with the initial access token. Consent may be
    // delayed, and the original exchange bounds this grant's custody.
    // The toolkit serializes refresh/cache/rotation within this one grant.
    let config = OAuthRefreshConfig::new(client.clone(), refresh_token, provider_scopes())
        .map_err(|_| NativeOAuthError::InvalidGrant)?
        .with_strict_access_token_response(MAX_PROVIDER_ACCESS_TTL)
        .with_refresh_authority_deadline(expires);
    let provider =
        RefreshTokenProvider::new(config).map_err(|_| NativeOAuthError::InvalidConfiguration)?;
    if Instant::now() >= expires {
        return Err(NativeOAuthError::InvalidGrant);
    }
    Ok(GoogleNativeCredentials {
        subject,
        provider: ProviderCustody::Local(provider),
        expires,
    })
}

#[async_trait::async_trait]
impl NativeOidcBrowserLogin<GoogleNativeCredentials> for GoogleNativeLogin {
    fn prepare(
        &self,
        _transaction: &SecretString,
        _client_id: &str,
        requested_scopes: &BTreeSet<String>,
    ) -> Result<PendingOAuthAuthorization, NativeOAuthError> {
        if !read_only_request(requested_scopes) {
            return Err(NativeOAuthError::InvalidRequest);
        }
        prepare_oidc_authorization(
            self.client.clone(),
            provider_scopes(),
            OAuthAuthorizationOptions::new(&self.callback)
                .with_timeout(Duration::from_secs(300))
                .with_extra_authorization_param("access_type", "offline")
                .with_extra_authorization_param("prompt", "consent"),
        )
        .map_err(|_| NativeOAuthError::InvalidRequest)
    }

    async fn consent(
        &self,
        _transaction: &SecretString,
        _client_id: &str,
        requested_scopes: &BTreeSet<String>,
        exchange: VerifiedOidcExchange,
    ) -> Result<ApprovedOidcLogin<GoogleNativeCredentials>, NativeOAuthError> {
        let exchange_started_at = exchange.exchange_started_at();
        let (issuer, subject, tokens) = exchange.into_parts();
        if issuer != GOOGLE_ISSUER
            || subject.trim().is_empty()
            || !read_only_request(requested_scopes)
        {
            return Err(NativeOAuthError::InvalidGrant);
        }
        let credentials = if let Some(custody) = &self.custody {
            let (expires, refresh_token) =
                admit_provider_authority(&subject, tokens, exchange_started_at)?;
            let grant = custody
                .admit(&subject, self.client.clone(), refresh_token, expires)
                .await?;
            GoogleNativeCredentials {
                subject,
                provider: ProviderCustody::Durable(grant),
                expires,
            }
        } else {
            admit_provider_tokens(&self.client, subject, tokens, exchange_started_at)?
        };
        Ok(ApprovedOidcLogin {
            approved_scopes: requested_scopes.clone(),
            credentials: Arc::new(credentials),
        })
    }
}

/// Assemble the native browser, token, discovery and read-only MCP routes
/// over a single process-local grant store. This is a contained constructor:
/// production startup must not call it until distributed state, ingress rate
/// limits, client interoperability and deployment are qualified.
///
/// # Errors
/// Rejects mismatched public issuer/resource, non-read-only registrations,
/// unsafe credentials and invalid transport or custody configuration.
pub fn build_native_browser_read_only_router(
    server: crate::server::AnalyticsMcp,
    settings: &crate::http_config::HttpSettings,
    config: mcp_toolkit_auth::native_oauth::NativeOAuthConfig,
    client_json: &[u8],
) -> anyhow::Result<(
    axum::Router,
    Arc<mcp_toolkit_auth::native_oauth::NativeOAuthStore<GoogleNativeCredentials>>,
)> {
    let callback = reqwest::Url::parse(&config.issuer)?.join("/oauth/provider/callback")?;
    let login = GoogleNativeLogin::from_client_json(client_json, callback.as_str())?;
    build_native_browser_read_only_router_with_login(
        server,
        settings,
        config,
        login,
        "https://www.googleapis.com/oauth2/v3/certs",
    )
}

/// Operator-supplied custody keys for the contained native OAuth constructor.
/// Generate independent random keys; never log them. This type deliberately
/// has no Debug or Serialize implementation and no default.
/// The production HTTP startup path does not mount this constructor.
pub struct NativeCustodyKeys<'a> {
    pub refresh: &'a [u8; 32],
    pub authorization: &'a [u8; 32],
    pub browser: &'a [u8; 32],
}

/// Assemble native read-only OAuth with shared encrypted grant and browser
/// custody. Each replica must use the same verified PostgreSQL deployment
/// and operator keys. There is no process-local fallback on failure.
///
/// # Errors
/// Rejects invalid keys, non-verified transport, wrong database identity,
/// non-read-only OAuth configuration, or invalid Google client settings.
pub async fn build_durable_native_browser_read_only_router(
    server: crate::server::AnalyticsMcp,
    settings: &crate::http_config::HttpSettings,
    config: mcp_toolkit_auth::native_oauth::NativeOAuthConfig,
    client_json: &[u8],
    database: &mcp_toolkit_postgres::PgConnectionConfig,
    expected: &mcp_toolkit_postgres::PgIdentityExpectation,
    keys: NativeCustodyKeys<'_>,
) -> anyhow::Result<axum::Router> {
    if *keys.refresh == [0; 32]
        || keys.refresh == keys.authorization
        || keys.refresh == keys.browser
    {
        return Err(NativeOAuthError::InvalidConfiguration.into());
    }
    let callback = reqwest::Url::parse(&config.issuer)?.join("/oauth/provider/callback")?;
    let mut login = GoogleNativeLogin::from_client_json(client_json, callback.as_str())?;
    let custody =
        pg_refresh::PgRefreshStore::connect_verified(database, expected, keys.refresh).await?;
    let namespace = serde_json::to_string(&(
        "ga4/native-oauth",
        expected.environment(),
        expected.deployment(),
        expected.cluster_system_identifier(),
        expected.database(),
    ))?;
    let (backend, browser) = custody.durable_backends(
        config,
        login.client.clone(),
        keys.authorization,
        keys.browser,
        namespace,
    )?;
    login.custody = Some(custody);
    let quota = crate::distributed_quota::PgQuota::from_env()
        .await?
        .ok_or_else(|| anyhow::anyhow!("durable native OAuth requires shared quota admission"))?;
    build_native_browser_read_only_router_with_backend(
        server,
        settings,
        backend,
        login,
        "https://www.googleapis.com/oauth2/v3/certs",
        Some(browser),
        Some(quota),
    )
}

// Private assembly boundary; the offline fixture supplies loopback endpoints.
fn build_native_browser_read_only_router_with_login(
    server: crate::server::AnalyticsMcp,
    settings: &crate::http_config::HttpSettings,
    config: mcp_toolkit_auth::native_oauth::NativeOAuthConfig,
    login: GoogleNativeLogin,
    jwks_uri: &str,
) -> anyhow::Result<(
    axum::Router,
    Arc<mcp_toolkit_auth::native_oauth::NativeOAuthStore<GoogleNativeCredentials>>,
)> {
    let store = Arc::new(mcp_toolkit_auth::native_oauth::NativeOAuthStore::new(
        config,
    )?);
    let router = build_native_browser_read_only_router_with_backend(
        server,
        settings,
        store.clone(),
        login,
        jwks_uri,
        None,
        None,
    )?;
    Ok((router, store))
}

// Contained shared backend assembly. The same authority serves every route;
// production startup remains gated.
fn build_native_browser_read_only_router_with_backend(
    server: crate::server::AnalyticsMcp,
    settings: &crate::http_config::HttpSettings,
    store: Arc<dyn NativeOAuthBackend<GoogleNativeCredentials>>,
    login: GoogleNativeLogin,
    jwks_uri: &str,
    browser_repository: Option<Arc<dyn NativeStateRepository>>,
    quota: Option<Arc<crate::distributed_quota::PgQuota>>,
) -> anyhow::Result<axum::Router> {
    use mcp_toolkit_auth::{
        AuthConfig, AuthMode, Authenticator,
        native_oauth::endpoints::{
            browser::{
                DurableBrowserStorage, oidc_browser_consent_router_with_backend,
                oidc_browser_consent_router_with_durable_storage,
            },
            discovery_router_with_backend, token_router_with_backend,
        },
        surface::{AuthSurfaceConfig, AuthSurfaceLayer, IssuerEntry},
        upstream_oauth::pending_store::{PendingOAuthLimits, PendingOAuthStore},
    };

    let config = store.config();
    let issuer = config.issuer.clone();
    let resource = config.resource.clone();
    let origin = reqwest::Url::parse(&issuer)?;
    if origin.scheme() != "https"
        || origin.path() != "/"
        || origin.query().is_some()
        || origin.fragment().is_some()
        || origin.as_str().trim_end_matches('/') != issuer.trim_end_matches('/')
        || resource != format!("{}/mcp", issuer.trim_end_matches('/'))
        || settings.auth.issuer.as_deref() != Some(issuer.as_str())
        || settings.auth.resource_url.as_deref() != Some(resource.as_str())
        || settings.auth.required_scopes.len() != 1
        || settings.auth.required_scopes[0] != MCP_READ_SCOPE
        || settings.auth.scopes_supported.len() != 1
        || settings.auth.scopes_supported[0] != MCP_READ_SCOPE
        || config
            .clients
            .iter()
            .any(|client| !read_only_request(&client.scopes))
        || config.limits.grant_ttl > MAX_LOCAL_GRANT_TTL
    {
        return Err(anyhow::anyhow!(
            "invalid native read-only OAuth configuration"
        ));
    }
    let client_ids: std::collections::HashSet<_> = config
        .clients
        .iter()
        .map(|client| client.client_id.clone())
        .collect();
    if !settings.auth.allowed_client_ids.is_empty()
        && settings
            .auth
            .allowed_client_ids
            .iter()
            .cloned()
            .collect::<std::collections::HashSet<_>>()
            != client_ids
    {
        return Err(anyhow::anyhow!("native OAuth client allowlist mismatch"));
    }
    let callback = origin.join("/oauth/provider/callback")?;
    if login.callback != callback.as_str() {
        return Err(anyhow::anyhow!("native OAuth callback mismatch"));
    }
    let login = Arc::new(login);
    let browser = if let Some(repository) = browser_repository {
        oidc_browser_consent_router_with_durable_storage(
            store.clone(),
            DurableBrowserStorage {
                repository,
                provider_client: login.client.clone(),
            },
            login.clone(),
            GOOGLE_ISSUER,
            jwks_uri,
        )?
    } else {
        let pending = Arc::new(PendingOAuthStore::new(PendingOAuthLimits {
            max_pending: config.limits.max_pending,
            max_pending_per_principal: 1,
            max_lifetime: config.limits.pending_ttl.min(Duration::from_secs(300)),
            max_authorization_url_bytes: 16_384,
        })?);
        oidc_browser_consent_router_with_backend(
            store.clone(),
            pending,
            login.clone(),
            login.authorization_endpoint(),
            GOOGLE_ISSUER,
            login.client_id(),
            jwks_uri,
        )?
    };
    let routes = browser
        .merge(token_router_with_backend(store.clone()))
        .merge(discovery_router_with_backend(store.as_ref())?);

    // The same store issues and verifies opaque MCP credentials; do not
    // permit external introspection, JWT or ADC fallback in native mode.
    let authenticator = Arc::new(Authenticator::new_with_local_token_verifier(
        AuthConfig {
            mode: AuthMode::Introspection,
            strict_oauth: true,
            issuer: Some(issuer.clone()),
            audience: Some(resource.clone()),
            actor_claim: "sub".to_owned(),
            required_scopes: vec![MCP_READ_SCOPE.to_owned()],
            introspection_cache_ttl_s: 0.0,
            jti_ttl_s: 0.0,
            jti_cache_size: 0,
            ..Default::default()
        },
        store.clone(),
    )?);
    let layer = AuthSurfaceLayer::from_config(AuthSurfaceConfig::single_issuer(
        issuer.clone(),
        IssuerEntry {
            resource_path: "/mcp".to_owned(),
            issuer,
            authorization_endpoint: origin.join("/oauth/authorize")?.to_string(),
            token_endpoint: origin.join("/oauth/token")?.to_string(),
            registration_endpoint: None,
            jwks_uri: None,
            introspection_endpoint: None,
            device_authorization_endpoint: None,
            grant_types_supported: Some(vec![
                "authorization_code".to_owned(),
                "refresh_token".to_owned(),
            ]),
            client_id_metadata_document_supported: None,
            token_endpoint_auth_methods_supported: Some(vec!["none".to_owned()]),
            code_challenge_methods_supported: Some(vec!["S256".to_owned()]),
            realm: settings.auth.realm.clone(),
            scopes_supported: vec![MCP_READ_SCOPE.to_owned()],
            allowed_client_ids: client_ids,
            authenticator: authenticator.clone(),
            resource_url_override: Some(resource),
        },
    ))?;
    let router = crate::http_runtime::build_native_read_only_router_with_routes(
        server,
        settings,
        (layer, authenticator),
        store.clone(),
        Some(routes),
        quota,
    )?;
    Ok(router)
}

pub(crate) const NATIVE_GOOGLE_HEADER: &str = "x-ga4-native-google-token";

/// Resource-server bridge for a contained native OAuth router. The local
/// bearer token is never an upstream credential.
#[derive(Clone)]
pub(crate) struct NativeGrantDispatch {
    pub(crate) authenticator: Arc<mcp_toolkit_auth::Authenticator>,
    pub(crate) store: Arc<dyn NativeOAuthBackend<GoogleNativeCredentials>>,
    pub(crate) quota: Option<Arc<crate::distributed_quota::PgQuota>>,
}

pub(crate) async fn dispatch_native_google_grant(
    axum::extract::State(state): axum::extract::State<NativeGrantDispatch>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::http::{Method, StatusCode, header::AUTHORIZATION};
    use axum::response::IntoResponse;
    use mcp_toolkit_auth::surface::consume_verified_auth_surface_request_from_request;

    let path = request.uri().path();
    if path != "/mcp" && !path.starts_with("/mcp/") {
        return next.run(request).await;
    }
    let deny = || StatusCode::UNAUTHORIZED.into_response();
    if request.method() != Method::POST
        || request.headers().contains_key("mcp-session-id")
        || request.headers().contains_key(NATIVE_GOOGLE_HEADER)
    {
        return deny();
    }
    let Some(verified) =
        consume_verified_auth_surface_request_from_request(&request, &state.authenticator)
    else {
        return deny();
    };
    let (Some(auth), Some(surface)) = (verified.auth(), verified.surface()) else {
        return deny();
    };
    let mut headers = request.headers().get_all(AUTHORIZATION).iter();
    let Some((scheme, token)) = headers
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
    else {
        return deny();
    };
    if headers.next().is_some()
        || !scheme.eq_ignore_ascii_case("Bearer")
        || token.is_empty()
        || token.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return deny();
    }
    let Ok(grant) = state.store.verified_grant(token).await else {
        return deny();
    };
    if auth.subject.as_deref() != Some(grant.subject.as_str())
        || auth.azp.as_deref() != Some(grant.client_id.as_str())
        || grant.resource != surface.resource_url
        || grant.credentials.subject() != grant.subject
        || !read_only_request(&grant.scopes)
    {
        return deny();
    }
    // The request-bound witness has already been consumed above. Charge the
    // verified issuer/subject once, before any upstream credential exchange.
    // A separate quota middleware would try to consume the same witness twice.
    if let Some(quota) = &state.quota
        && let Some(denial) = quota
            .admission_denial(&surface.issuer, &grant.subject)
            .await
    {
        return denial;
    }
    let Ok(upstream) = grant.credentials.access_token().await else {
        return deny();
    };
    // A revocation or local access rotation during the upstream exchange
    // must not leave the captured credential usable for a new dispatch.
    let Ok(current) = state.store.verified_grant(token).await else {
        return deny();
    };
    let same_custody = match (&current.credentials.provider, &grant.credentials.provider) {
        (ProviderCustody::Durable(current), ProviderCustody::Durable(previous)) => {
            current.same_grant(previous)
        }
        (ProviderCustody::Local(_), ProviderCustody::Local(_)) => {
            Arc::ptr_eq(&current.credentials, &grant.credentials)
        }
        _ => false,
    };
    if !same_custody
        || current.subject != grant.subject
        || current.client_id != grant.client_id
        || current.resource != grant.resource
        || current.scopes != grant.scopes
    {
        return deny();
    }
    let Ok(mut header) = axum::http::HeaderValue::from_str(upstream.expose_secret()) else {
        return deny();
    };
    header.set_sensitive(true);
    // A trusted request-only header feeds the existing strict request-token
    // dispatch path. A client-supplied value was rejected above, not replaced.
    request.headers_mut().insert(NATIVE_GOOGLE_HEADER, header);
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALLBACK: &str = "https://mcp.example/oauth/provider/callback";
    const CLIENT: &[u8] = br#"{"web":{"client_id":"fixture.apps.googleusercontent.com",
        "client_secret":"fixture-only","auth_uri":"https://accounts.google.com/o/oauth2/v2/auth",
        "token_uri":"https://oauth2.googleapis.com/token",
        "redirect_uris":["https://mcp.example/oauth/provider/callback"]}}"#;

    fn fixture_tokens() -> OAuthTokenSet {
        OAuthTokenSet {
            access_token: Some(SecretString::new("fixture-provider-token")),
            refresh_token: Some(SecretString::new("fixture-refresh-token")),
            expires_in: Some(300),
            scope: Some(provider_scopes().join(" ")),
            token_type: Some("Bearer".to_owned()),
            refresh_token_expires_in: None,
        }
    }

    fn admit_fixture_tokens(
        client: &OAuthClientConfig,
        subject: String,
        tokens: OAuthTokenSet,
    ) -> Result<GoogleNativeCredentials, NativeOAuthError> {
        admit_provider_tokens(client, subject, tokens, Some(Instant::now()))
    }

    #[test]
    fn provider_custody_is_bounded_from_exchange_not_consent() {
        let login = GoogleNativeLogin::from_client_json(CLIENT, CALLBACK).expect("web fixture");
        let started = Instant::now() - Duration::from_secs(5);
        let admit = |tokens, observation| {
            admit_provider_tokens(
                &login.client,
                "fixture-subject".to_owned(),
                tokens,
                observation,
            )
        };
        let mut tokens = fixture_tokens();
        tokens.refresh_token_expires_in = Some(60);
        let bounded = admit(tokens, Some(started)).expect("bounded custody");
        assert_eq!(bounded.expires, started + Duration::from_secs(60));
        let default = admit(fixture_tokens(), Some(started)).expect("local ceiling");
        assert_eq!(default.expires, started + MAX_LOCAL_GRANT_TTL);
        let mut tokens = fixture_tokens();
        tokens.refresh_token_expires_in = Some(u64::MAX);
        let capped = admit(tokens, Some(started)).expect("capped provider lifetime");
        assert_eq!(capped.expires, started + MAX_LOCAL_GRANT_TTL);
        let mut tokens = fixture_tokens();
        tokens.refresh_token_expires_in = Some(1);
        assert!(admit(tokens, Some(started)).is_err());
        assert!(admit(fixture_tokens(), None).is_err());
        assert!(
            admit(
                fixture_tokens(),
                Some(Instant::now() + Duration::from_secs(60))
            )
            .is_err()
        );
    }

    #[test]
    fn prepares_only_registered_read_only_oidc_transaction() {
        let login = GoogleNativeLogin::from_client_json(CLIENT, CALLBACK).expect("web fixture");
        let transaction = SecretString::new("fixture-local-transaction");
        let scopes = BTreeSet::from([MCP_READ_SCOPE.to_owned()]);
        let pending = login
            .prepare(&transaction, "fixture-client", &scopes)
            .expect("read-only request");
        let url = reqwest::Url::parse(pending.authorization_url()).expect("authorization URL");
        let params: std::collections::BTreeMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(
            params.get("redirect_uri").map(String::as_str),
            Some(CALLBACK)
        );
        assert_eq!(
            params.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        assert!(params.contains_key("nonce"));
        assert_eq!(params["access_type"], "offline");
        assert_eq!(params["prompt"], "consent");
        assert!(params.contains_key("state"));
        assert!(!url.as_str().contains(transaction.expose_secret()));
        assert_eq!(
            params["scope"].split_whitespace().collect::<BTreeSet<_>>(),
            BTreeSet::from(["openid", GOOGLE_READ_SCOPE])
        );
        assert!(
            login
                .prepare(
                    &transaction,
                    "fixture-client",
                    &BTreeSet::from(["ga4:write".to_owned()])
                )
                .is_err()
        );
        assert!(
            GoogleNativeLogin::from_client_json(
                CLIENT,
                "https://other.example/oauth/provider/callback"
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_missing_elevated_or_invalid_provider_authority() {
        let login = GoogleNativeLogin::from_client_json(CLIENT, CALLBACK).expect("web fixture");
        let admit =
            |tokens| admit_fixture_tokens(&login.client, "fixture-subject".to_owned(), tokens);
        let mut tokens = fixture_tokens();
        tokens.scope = None;
        assert!(admit(tokens).is_err());
        let mut tokens = fixture_tokens();
        tokens.scope = Some(format!(
            "openid {GOOGLE_READ_SCOPE} https://www.googleapis.com/auth/analytics.edit"
        ));
        assert!(admit(tokens).is_err());
        let mut tokens = fixture_tokens();
        tokens.scope = Some("openid".to_owned());
        assert!(admit(tokens).is_err());
        let mut tokens = fixture_tokens();
        tokens.token_type = Some("DPoP".to_owned());
        assert!(admit(tokens).is_err());
        let mut tokens = fixture_tokens();
        tokens.expires_in = Some(0);
        assert!(admit(tokens).is_err());
        let mut tokens = fixture_tokens();
        tokens.access_token = Some(SecretString::new("invalid token"));
        assert!(admit(tokens).is_err());
        let mut tokens = fixture_tokens();
        tokens.access_token = Some(SecretString::new("invalid-é"));
        assert!(admit(tokens).is_err());
        let mut tokens = fixture_tokens();
        tokens.refresh_token = Some(SecretString::new("invalid rotation"));
        assert!(admit(tokens).is_err());
        let mut tokens = fixture_tokens();
        tokens.expires_in = Some(3601);
        assert!(admit(tokens).is_err());
        let mut tokens = fixture_tokens();
        tokens.refresh_token = None;
        assert!(admit(tokens).is_err());
        let mut tokens = fixture_tokens();
        tokens.refresh_token_expires_in = Some(0);
        assert!(admit(tokens).is_err());
    }

    #[tokio::test]
    async fn provider_credentials_refresh_and_rotate_independently() {
        use axum::{Form, Json, Router, routing::post};
        use std::collections::HashMap;

        async fn exchange(Form(form): Form<HashMap<String, String>>) -> Json<serde_json::Value> {
            let refresh = form.get("refresh_token").map(String::as_str);
            let (access, rotation, scope) = match refresh {
                Some("fixture-refresh-token") => {
                    ("first-access", "first-rotated", provider_scopes().join(" "))
                }
                Some("first-rotated") => {
                    ("first-next", "first-rotated", provider_scopes().join(" "))
                }
                Some("second-refresh") => (
                    "second-access",
                    "second-rotated",
                    provider_scopes().join(" "),
                ),
                _ => ("denied", "invalid", "ga4:write".to_owned()),
            };
            Json(serde_json::json!({
                "access_token": access,
                "refresh_token": rotation,
                "expires_in": 1,
                "scope": scope,
                "token_type": "Bearer"
            }))
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback bind");
        let address = listener.local_addr().expect("loopback address");
        let server = tokio::spawn(async move {
            axum::serve(listener, Router::new().route("/token", post(exchange)))
                .await
                .expect("fixture server");
        });
        let client = OAuthClientConfig::new_allow_insecure_loopback(
            "fixture-client",
            None,
            format!("http://{address}/auth"),
            format!("http://{address}/token"),
        )
        .expect("loopback client");
        let first = admit_fixture_tokens(&client, "first-subject".to_owned(), fixture_tokens())
            .expect("first grant");
        let mut tokens = fixture_tokens();
        tokens.refresh_token = Some(SecretString::new("second-refresh"));
        let mut second = admit_fixture_tokens(&client, "second-subject".to_owned(), tokens)
            .expect("second grant");
        assert_eq!(first.subject(), "first-subject");
        assert_eq!(second.subject(), "second-subject");
        assert_eq!(
            first
                .access_token()
                .await
                .expect("first token")
                .expose_secret(),
            "first-access"
        );
        assert_eq!(
            second
                .access_token()
                .await
                .expect("second token")
                .expose_secret(),
            "second-access"
        );
        assert_eq!(
            first
                .access_token()
                .await
                .expect("rotated token")
                .expose_secret(),
            "first-next"
        );
        second.expires = Instant::now();
        assert!(second.access_token().await.is_err());
        let mut tokens = fixture_tokens();
        tokens.refresh_token = Some(SecretString::new("unknown-refresh"));
        let denied = admit_fixture_tokens(&client, "denied-subject".to_owned(), tokens)
            .expect("admitted fixture");
        assert!(denied.access_token().await.is_err());
        server.abort();
    }

    // Public synthetic RSA signing key reused from the toolkit OIDC fixture.
    // The loopback certificate is from hosted_scratchpad.rs. No service
    // trusts either fixture outside the isolated test process.
    const SIGNED_FIXTURE_KEY: &str = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDbiyqKSPtK6dgJ\n",
        "vxAgN6j9rdbMvNQHMyldCmBwh0HhLwwrvt19Se9WPKxtunAnv7Wsx/e0BO3c6VSs\n",
        "QquS0/I2lXzO7sakCXZIIsJnxqu5xW3WfMG/vNuW7PbE04I3d+VDJCejRmcuJVgL\n",
        "/I2KoUvva0bRvdorwdiaNg5qTT5S6L93mVFzPLE3zmrPSWmwmyl3DpKK7KZigWfM\n",
        "luDmk4nG/rSghGBqJdfargBJcbcx85345Se8a6bg1Hjk+7NoG1JRSjwovyh7V8If\n",
        "SpO6ZK8UTa0OZErUzUY1BYl9WO+eIzLawA+RdpE3gSJEWk4b8CGI0HmOiEGb3l6W\n",
        "W+WgJRITAgMBAAECggEAIl7nvTg5dfF6kTq4ghVktLkbXfiZXeUxw8SvnikMHyki\n",
        "nSinprPwBI7Bf05HEm9Y4yDNVAF04cx6epuCHp267Qu7O0Rg6eZ8qO90Lb4J6C6+\n",
        "CEHbgrKaUvHB8m+bPSbdSC/SsCUCBf9Hs7IJe3DOzBVTRDFBBO+3WEaVPCmKqSed\n",
        "DWCuhtwSH3KYh/AIEcosd48b6/jdNTUoKyNE7DU6IKEzb9EClkIoXP77u7UZ3v8s\n",
        "o6TxNRd1cJFC3cMqBsJvg6wBecqFPese/RB3kEEZy3b2AScfFEtJUiOMcjjGqHJi\n",
        "0P33sCxNX53ORXiP6VXGsj7/T6ABJDJIQ03pda+p5QKBgQD8eaBuFsyKw4xAOWjn\n",
        "BMfJlbrb6NfCTRsN56T1JZpt1jjhWsMsTJRttTMjcpE53/eF3oanJYVfN0GByDms\n",
        "sDkoUXGzj9bqA2sQNRZsgXE3NRtjHRAkKpeJJHkb6Q2V1QH8ax6nvnISjRgPlSJt\n",
        "wq+C/9SB3PPee/DVOzEkv2Ey1wKBgQDem9a7l7CWFGVdPkGed31FYXbj9FAA3NTN\n",
        "qtLSgy20nC9vvBgDoii8ArCVnuU9n1bv1Sp4kjEwoMDLGTKPVaC+j/2ZO2uq7m6f\n",
        "7/Kbt3f25BJ1637RzQDKOVNfImE6MTthKLzuIIpFlqQGvzMEngZYg5xe/ci/jei1\n",
        "pmoY2i7vJQKBgEFLXz85bDqy6fGuJ0Afz1+F9qZq6GnasRV+g/3WdMLVNS6q33D0\n",
        "eSqKQyh2t7JFBum7LA3MOVrvmmRrGOddR9ryfTpYB9fLfIPbhuoW6+XAOU3/tS31\n",
        "Se1w3lVmh1nplbLnLS1qpmu/y6o0AoxqXiO98AKJ1xQB773lqgb767JPAoGBAKbn\n",
        "LwPtwp9z4WAc2nQm4MzRO6PEPOu4pvEhH/poEi+1XremzlaDEYmNdrpnrTcbrcIa\n",
        "EELgUXNFQ+fDF65yJBhcu2ZVL++z30uZS0xHLfH1pIW3MJm629nDS2grzbwkx4Gc\n",
        "WrMrwKBWRtssJeNTXCynWOm72/ULQCxZ/nhttfzlAoGAN3zRjc1jC5H3C5gsXGi9\n",
        "e9Wh3orN4+b3dIsbntJL8YQ9hXQR2k6JLiAGRCNyEeCDVDGLE/muWDVwjwnPxL3u\n",
        "B9jyeFuxpFTX8U6NS//SeLtXktSzk9R18fAJukTo1mBX5gVovNeuOlulwE12jhfY\n",
        "MlUg5Xo2D+V6xn8F1i/Gu94=\n",
        "-----END PRIVATE KEY-----\n",
    );
    const SIGNED_FIXTURE_N: &str = "24sqikj7SunYCb8QIDeo_a3WzLzUBzMpXQpgcIdB4S8MK77dfUnvVjysbbpwJ7-1rMf3tATt3OlUrEKrktPyNpV8zu7GpAl2SCLCZ8arucVt1nzBv7zbluz2xNOCN3flQyQno0ZnLiVYC_yNiqFL72tG0b3aK8HYmjYOak0-Uui_d5lRczyxN85qz0lpsJspdw6SiuymYoFnzJbg5pOJxv60oIRgaiXX2q4ASXG3MfOd-OUnvGum4NR45PuzaBtSUUo8KL8oe1fCH0qTumSvFE2tDmRK1M1GNQWJfVjvniMy2sAPkXaRN4EiRFpOG_AhiNB5johBm95ellvloCUSEw";
    #[cfg(target_os = "linux")]
    const TLS_CA: &str = concat!(
        "-----BEGIN CERTIFICATE-----\n",
        "MIIBZjCCAQygAwIBAgIUPKVYejvXKMFP/9042Kbf9qsVP9kwCgYIKoZIzj0EAwIw\n",
        "HzEdMBsGA1UEAwwUR0E0IGxvb3BiYWNrIHRlc3QgQ0EwHhcNMjAwMTAxMDAwMDAw\n",
        "WhcNNDAwMTAxMDAwMDAwWjAfMR0wGwYDVQQDDBRHQTQgbG9vcGJhY2sgdGVzdCBD\n",
        "QTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABKeO4qZcqR+XNEeiX3ZGPKxhSecT\n",
        "lU+pAylDtYE9KzN2GTuxiVIEAjC+mNeHDjJozrOmzqlE1up0I7qcwJzdw6KjJjAk\n",
        "MBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMC\n",
        "A0gAMEUCIEanchkk3dvfAxAhaLDNU8xMLVJ0aJNikKePyW6E6yGZAiEAyCsceBDK\n",
        "1cjHpWce4fiEOjrT4+N8CalCph7bKXDrj0U=\n",
        "-----END CERTIFICATE-----\n"
    );
    const TLS_CERT: &str = concat!(
        "-----BEGIN CERTIFICATE-----\n",
        "MIIBiTCCATCgAwIBAgIUSwGLZU+VvPqmlX3D62AciN3So6swCgYIKoZIzj0EAwIw\n",
        "HzEdMBsGA1UEAwwUR0E0IGxvb3BiYWNrIHRlc3QgQ0EwHhcNMjAwMTAxMDAwMDAw\n",
        "WhcNNDAwMTAxMDAwMDAwWjAjMSEwHwYDVQQDDBhHQTQgbG9vcGJhY2sgdGVzdCBz\n",
        "ZXJ2ZXIwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATgLmiQ3zy2OMU5MSXigRr0\n",
        "IAWE2jFlbZCnQIaZMh1kF19rjMrfalvekiiFbq8JtK9muBkf9hoxBj2RuVES+Ccf\n",
        "o0YwRDAMBgNVHRMBAf8EAjAAMA8GA1UdEQQIMAaHBH8AAAEwEwYDVR0lBAwwCgYI\n",
        "KwYBBQUHAwEwDgYDVR0PAQH/BAQDAgeAMAoGCCqGSM49BAMCA0cAMEQCIDw1xBHJ\n",
        "uV/W2YZO1Q9ROwtjx+Fn5R496c3cJAgHkj+fAiARjRVHMl8Bl6HVJFHlYF4/akhz\n",
        "zY9OIH1il35A81pUmg==\n",
        "-----END CERTIFICATE-----\n"
    );
    const TLS_KEY: &str = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgSkPi2C0UUOFGtIJ/\n",
        "qJE0FbzcOrC3zXUceWIKl+O26o2hRANCAATgLmiQ3zy2OMU5MSXigRr0IAWE2jFl\n",
        "bZCnQIaZMh1kF19rjMrfalvekiiFbq8JtK9muBkf9hoxBj2RuVES+Ccf\n",
        "-----END PRIVATE KEY-----\n"
    );

    fn signed_fixture_token(mode: &str, nonce: &str) -> String {
        use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
        use std::time::{SystemTime, UNIX_EPOCH};

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("fixture".to_owned());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let issuer = if mode == "wrong-issuer" {
            "https://wrong.fixture.test"
        } else {
            GOOGLE_ISSUER
        };
        let audience = if mode == "wrong-audience" {
            "wrong-client"
        } else {
            "fixture-provider-client"
        };
        let subject = if mode == "b" { "google-b" } else { "google-a" };
        let nonce = if mode == "wrong-nonce" {
            "wrong-nonce"
        } else {
            nonce
        };
        let mut token = encode(
            &header,
            &serde_json::json!({
                "iss":issuer,"aud":audience,"sub":subject,
                "nonce":nonce,"iat":now,"exp":now+120
            }),
            &EncodingKey::from_rsa_pem(SIGNED_FIXTURE_KEY.as_bytes()).unwrap(),
        )
        .unwrap();
        if mode == "bad-signature" {
            let signature = token.rfind('.').unwrap() + 1;
            let replacement = if token.as_bytes()[signature] == b'A' {
                "B"
            } else {
                "A"
            };
            token.replace_range(signature..signature + 1, replacement);
        }
        token
    }

    async fn signed_fixture_jwks() -> (String, tokio::task::JoinHandle<()>) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = axum_server::tls_rustls::RustlsConfig::from_pem(
            TLS_CERT.as_bytes().to_vec(),
            TLS_KEY.as_bytes().to_vec(),
        )
        .await
        .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("https://{}", listener.local_addr().unwrap());
        let app = axum::Router::new().route(
            "/jwks",
            axum::routing::get(|| async {
                axum::Json(serde_json::json!({
                    "keys":[{"kty":"RSA","kid":"fixture","alg":"RS256",
                             "use":"sig","key_ops":["verify"],"e":"AQAB","n":SIGNED_FIXTURE_N}]
                }))
            }),
        );
        let task = tokio::spawn(async move {
            axum_server::from_tcp_rustls(listener, config)
                .unwrap()
                .serve(app.into_make_service())
                .await
                .unwrap();
        });
        (origin, task)
    }

    // Trust the loopback CA in a separate Linux test process only. Exercise
    // the real HTTPS/JWKS client without any production trust override.
    // No environment mutation in the concurrent test runner.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn signed_google_callback() {
        const CHILD: &str = "GA4_TEST_SIGNED_CALLBACK_CHILD";
        if std::env::var_os(CHILD).is_some() {
            native_grants_dispatch_fixture(true).await;
            return;
        }
        use std::{io::Write, os::unix::fs::OpenOptionsExt};

        // This Linux-only fixture must not let TMPDIR or argv select either
        // the file to overwrite or the executable to run. Create a new,
        // private file atomically and run this same test binary via procfs.
        let path =
            std::path::Path::new("/tmp").join(format!("ga4-oidc-ca-{}.pem", uuid::Uuid::new_v4()));
        let mut ca = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .expect("create isolated fixture CA");
        ca.write_all(TLS_CA.as_bytes()).expect("write fixture CA");
        drop(ca);
        let output = std::process::Command::new("/proc/self/exe")
            .args([
                "--exact",
                "google_native_oauth::tests::signed_google_callback",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("SSL_CERT_FILE", &path)
            .env_remove("SSL_CERT_DIR")
            .env("NO_PROXY", "*")
            .env("no_proxy", "*")
            .env_remove("HTTPS_PROXY")
            .env_remove("https_proxy")
            .env_remove("HTTP_PROXY")
            .env_remove("http_proxy")
            .env_remove("ALL_PROXY")
            .env_remove("all_proxy")
            .output();
        std::fs::remove_file(path).unwrap();
        let output = output.unwrap();
        assert!(
            output.status.success(),
            "signed callback child failed: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    }

    #[tokio::test]
    async fn native_grants_dispatch_distinct_credentials_to_real_mcp_tools() {
        native_grants_dispatch_fixture(false).await;
    }

    async fn native_grants_dispatch_fixture(signed: bool) {
        use axum::{Form, Json, Router, routing::post};
        use mcp_toolkit_auth::{
            AuthConfig, AuthMode,
            native_oauth::{
                NativeAuthorizationRequest, NativeOAuthConfig, NativeOAuthLimits,
                NativePublicClient, NativeTokenResponse,
            },
        };
        use serde_json::{Value, json};
        use std::collections::{HashMap, HashSet};
        use std::net::SocketAddr;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::{
            config::{CapabilityProfile, Settings, UpstreamTokenSource},
            ga_client::AnalyticsApiClient,
            http_config::{HttpAuthSettings, HttpSettings},
            scratchpad::{
                DuckDbEngine, ScratchpadSessionConfig, ScratchpadSessionManager,
                SharedScratchpadEngine,
            },
            server::AnalyticsMcp,
        };

        const ISSUER: &str = "https://native.fixture.test";
        const RESOURCE: &str = "https://native.fixture.test/mcp";
        const REDIRECT: &str = "http://127.0.0.1:5555/callback";
        const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        async fn exchange(Form(form): Form<HashMap<String, String>>) -> Json<Value> {
            if form.get("grant_type").map(String::as_str) == Some("authorization_code") {
                assert_eq!(form["client_id"], "fixture-provider-client");
                assert_eq!(
                    form["redirect_uri"],
                    format!("{ISSUER}/oauth/provider/callback")
                );
                assert!(!form["code_verifier"].is_empty());
                let (mode, nonce) = form["code"].split_once(':').unwrap();
                let refresh = if mode == "b" {
                    "fixture-refresh-b"
                } else {
                    "fixture-refresh-a"
                };
                let scope = if mode == "wrong-scope" {
                    format!(
                        "{} https://www.googleapis.com/auth/analytics.edit",
                        provider_scopes().join(" ")
                    )
                } else {
                    provider_scopes().join(" ")
                };
                return Json(json!({
                    "access_token":"fixture-initial-access","refresh_token":refresh,
                    "expires_in":300,"scope":scope,"token_type":"Bearer",
                    "id_token":signed_fixture_token(mode, nonce)
                }));
            }
            let refresh = form.get("refresh_token").map(String::as_str);
            if refresh == Some("fixture-refresh-expired") {
                return Json(json!({
                    "access_token":"fixture-access-expired","expires_in":300,
                    "refresh_token":"fixture-expired-rotation",
                    "refresh_token_expires_in":0,
                    "scope":provider_scopes().join(" "),"token_type":"Bearer"
                }));
            }
            let access = match refresh {
                Some("fixture-refresh-a") => "fixture-access-a",
                Some("fixture-refresh-b") => "fixture-access-b",
                _ => panic!("unexpected fixture refresh"),
            };
            Json(json!({
                "access_token":access,"expires_in":300,
                "scope":provider_scopes().join(" "),"token_type":"Bearer"
            }))
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let report_calls = calls.clone();
        let provider = Router::new().route("/token", post(exchange)).route(
            "/v1beta/properties/{report}",
            post(
                move |headers: axum::http::HeaderMap, Json(_): Json<Value>| {
                    let report_calls = report_calls.clone();
                    async move {
                        report_calls.fetch_add(1, Ordering::SeqCst);
                        let marker = match headers.get("authorization").unwrap().to_str().unwrap() {
                            "Bearer fixture-access-a" => "only-a",
                            "Bearer fixture-access-b" => "only-b",
                            _ => panic!("unexpected provider credential"),
                        };
                        Json(json!({
                            "dimensionHeaders":[{"name":"country"}],
                            "metricHeaders":[{"name":"activeUsers","type":"TYPE_INTEGER"}],
                            "rows":[{"dimensionValues":[{"value":marker}],
                                     "metricValues":[{"value":"1"}]}],"rowCount":1
                        }))
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let provider_url = format!("http://{}", listener.local_addr().unwrap());
        let provider_task = tokio::spawn(async move {
            axum::serve(listener, provider).await.unwrap();
        });
        let jwks = if signed {
            Some(signed_fixture_jwks().await)
        } else {
            None
        };
        let auth_origin = jwks
            .as_ref()
            .map_or(provider_url.as_str(), |(origin, _)| origin.as_str());
        let provider_client = OAuthClientConfig::new_allow_insecure_loopback(
            "fixture-provider-client",
            None,
            format!("{auth_origin}/auth"),
            format!("{provider_url}/token"),
        )
        .unwrap();
        let scopes = BTreeSet::from([MCP_READ_SCOPE.to_owned()]);
        let native_config = NativeOAuthConfig {
            issuer: ISSUER.to_owned(),
            resource: RESOURCE.to_owned(),
            clients: vec![NativePublicClient {
                client_id: "fixture-client".to_owned(),
                redirect_uris: vec![REDIRECT.to_owned()],
                scopes: scopes.clone(),
            }],
            limits: NativeOAuthLimits {
                max_pending: 8,
                max_grants: 8,
                pending_ttl: Duration::from_secs(60),
                code_ttl: Duration::from_secs(30),
                access_ttl: Duration::from_secs(60),
                grant_ttl: Duration::from_secs(300),
            },
        };
        let auth_config = AuthConfig {
            mode: AuthMode::Introspection,
            strict_oauth: true,
            issuer: Some(ISSUER.to_owned()),
            audience: Some(RESOURCE.to_owned()),
            actor_claim: "sub".to_owned(),
            required_scopes: vec![MCP_READ_SCOPE.to_owned()],
            introspection_cache_ttl_s: 0.0,
            jti_ttl_s: 0.0,
            jti_cache_size: 0,
            ..Default::default()
        };
        let settings = Settings {
            analytics_scope: crate::config::DEFAULT_ANALYTICS_SCOPE.to_owned(),
            admin_base_url: "https://analyticsadmin.googleapis.com".to_owned(),
            data_base_url: "https://analyticsdata.googleapis.com".to_owned(),
            http_timeout: Duration::from_secs(2),
            max_page_size: 100,
            max_pages: 2,
            user_agent: "ga4-native-dispatch-fixture".to_owned(),
            oauth_client_secret_json: None,
            oauth_refresh_token: None,
            upstream_token_source: UpstreamTokenSource::RequestHeader,
            upstream_token_header: NATIVE_GOOGLE_HEADER.to_owned(),
            quota_project: Some("operator-fixture".to_owned()),
            shared_adc: false,
            scratchpad_session_ttl: Duration::from_secs(60),
            scratchpad_max_sessions: 3,
            scratchpad_max_tables_per_session: 4,
            scratchpad_max_rows_per_session: 100,
            scratchpad_max_memory_mb: 128,
            scratchpad_query_timeout: Duration::from_secs(2),
            scratchpad_max_sql_bytes: 4096,
            capability_profile: CapabilityProfile::ReadOnly,
            print_tools: false,
            print_tool_schema: false,
            command: None,
        };
        let make_server = || async {
            let mut client = AnalyticsApiClient::from_settings(&settings).await.unwrap();
            client.install_report_fixture(&provider_url);
            let engine: SharedScratchpadEngine = Arc::new(DuckDbEngine::new().unwrap());
            let root = Arc::new(
                ScratchpadSessionManager::new(
                    engine,
                    ScratchpadSessionConfig::new(Duration::from_secs(60), 3, 4, 100, 128),
                )
                .unwrap(),
            );
            AnalyticsMcp::new(
                Arc::new(client),
                root,
                CapabilityProfile::ReadOnly,
                UpstreamTokenSource::RequestHeader,
                NATIVE_GOOGLE_HEADER.to_owned(),
            )
        };
        let server = make_server().await;
        let http_settings = HttpSettings {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            allow_non_loopback: false,
            allow_local_single_user_scratchpad_http: false,
            allowed_hosts: HashSet::from(["127.0.0.1".to_owned()]),
            allowed_cidrs: vec!["127.0.0.1/32".parse().unwrap()],
            tls_cert_path: None,
            tls_key_path: None,
            auth: HttpAuthSettings {
                enabled: true,
                realm: "fixture".to_owned(),
                resource_url: Some(RESOURCE.to_owned()),
                issuer: Some(ISSUER.to_owned()),
                required_scopes: vec![MCP_READ_SCOPE.to_owned()],
                scopes_supported: vec![MCP_READ_SCOPE.to_owned()],
                allowed_client_ids: Vec::new(),
                auth_config,
            },
            stateless_http: true,
        };
        let client_json = std::str::from_utf8(CLIENT)
            .unwrap()
            .replace(CALLBACK, &format!("{ISSUER}/oauth/provider/callback"));
        #[cfg(target_os = "linux")]
        let custody = if signed && std::env::var("GA4_MCP_OAUTH_PG_FIXTURE").as_deref() == Ok("1") {
            Some(pg_refresh::PgRefreshStore::fixture([7; 32]).await)
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let custody = None;
        async fn native_quota_fixture() -> Option<Arc<crate::distributed_quota::PgQuota>> {
            #[cfg(target_os = "linux")]
            if std::env::var("GA4_MCP_NATIVE_QUOTA_FIXTURE").as_deref() == Ok("1") {
                return Some(crate::distributed_quota::PgQuota::fixture().await);
            }
            None
        }
        let quota_first = native_quota_fixture().await;
        assert!(quota_first.is_none() || custody.is_some());
        let durable_replica =
            |server: AnalyticsMcp,
             pg: Arc<pg_refresh::PgRefreshStore>,
             quota: Option<Arc<crate::distributed_quota::PgQuota>>| {
                let cluster = std::env::var("GA4_MCP_QUOTA_FIXTURE_CLUSTER_ID").unwrap();
                let namespace = format!("ga4/browser-fixture/ga4_quota_fixture/{cluster}");
                let (store, browser) = pg
                    .durable_backends(
                        native_config.clone(),
                        provider_client.clone(),
                        &[8; 32],
                        &[9; 32],
                        namespace,
                    )
                    .unwrap();
                let login = GoogleNativeLogin {
                    client: provider_client.clone(),
                    callback: format!("{ISSUER}/oauth/provider/callback"),
                    custody: Some(pg),
                };
                let origin = &jwks.as_ref().unwrap().0;
                let app = build_native_browser_read_only_router_with_backend(
                    server,
                    &http_settings,
                    store.clone(),
                    login,
                    &format!("{origin}/jwks"),
                    Some(browser),
                    quota,
                )
                .unwrap();
                (app, store)
            };
        let (app, store): (Router, Arc<dyn NativeOAuthBackend<GoogleNativeCredentials>>) =
            if let Some(pg) = &custody {
                durable_replica(server, pg.clone(), quota_first)
            } else if let Some((origin, _)) = &jwks {
                let (app, store) = build_native_browser_read_only_router_with_login(
                    server,
                    &http_settings,
                    native_config.clone(),
                    GoogleNativeLogin {
                        client: provider_client.clone(),
                        callback: format!("{ISSUER}/oauth/provider/callback"),
                        custody: None,
                    },
                    &format!("{origin}/jwks"),
                )
                .unwrap();
                (app, store)
            } else {
                let (app, store) = build_native_browser_read_only_router(
                    server,
                    &http_settings,
                    native_config.clone(),
                    client_json.as_bytes(),
                )
                .unwrap();
                (app, store)
            };
        let issue = |subject: &str, refresh: &str| {
            let subject = subject.to_owned();
            let refresh = refresh.to_owned();
            let store = store.clone();
            let custody = custody.clone();
            let provider_client = provider_client.clone();
            let scopes = scopes.clone();
            async move {
                let credentials = if let Some(pg) = custody {
                    let expires = Instant::now() + Duration::from_secs(300);
                    let grant = pg
                        .admit(
                            &subject,
                            provider_client.clone(),
                            SecretString::new(refresh),
                            expires,
                        )
                        .await
                        .unwrap();
                    GoogleNativeCredentials {
                        subject: subject.clone(),
                        provider: ProviderCustody::Durable(grant),
                        expires,
                    }
                } else {
                    let mut tokens = fixture_tokens();
                    tokens.refresh_token = Some(SecretString::new(refresh));
                    admit_fixture_tokens(&provider_client, subject.clone(), tokens).unwrap()
                };
                let pending = store
                    .begin(NativeAuthorizationRequest {
                        client_id: "fixture-client".to_owned(),
                        redirect_uri: REDIRECT.to_owned(),
                        resource: RESOURCE.to_owned(),
                        state: "fixture-state".to_owned(),
                        scopes: scopes.clone(),
                        s256_challenge: CHALLENGE.to_owned(),
                    })
                    .await
                    .unwrap();
                let redirect = store
                    .complete(
                        pending.expose_secret(),
                        subject,
                        &scopes,
                        Arc::new(credentials),
                    )
                    .await
                    .unwrap();
                reqwest::Url::parse(redirect.expose_secret())
                    .unwrap()
                    .query_pairs()
                    .find(|(key, _)| key == "code")
                    .unwrap()
                    .1
                    .into_owned()
            }
        };
        let mut a_code = if signed {
            None
        } else {
            Some(issue("google-a", "fixture-refresh-a").await)
        };
        let mut b_code = if signed {
            None
        } else {
            Some(issue("google-b", "fixture-refresh-b").await)
        };
        let expired_code = issue("google-expired", "fixture-refresh-expired").await;
        let mismatched_code = {
            let mut tokens = fixture_tokens();
            tokens.refresh_token = Some(SecretString::new("fixture-refresh-a"));
            let credentials =
                admit_fixture_tokens(&provider_client, "google-a".to_owned(), tokens).unwrap();
            let pending = store
                .begin(NativeAuthorizationRequest {
                    client_id: "fixture-client".to_owned(),
                    redirect_uri: REDIRECT.to_owned(),
                    resource: RESOURCE.to_owned(),
                    state: "fixture-mismatch".to_owned(),
                    scopes: scopes.clone(),
                    s256_challenge: CHALLENGE.to_owned(),
                })
                .await
                .unwrap();
            let redirect = store
                .complete(
                    pending.expose_secret(),
                    "google-b".to_owned(),
                    &scopes,
                    Arc::new(credentials),
                )
                .await;
            if custody.is_some() {
                assert!(redirect.is_err());
                None
            } else {
                Some(
                    reqwest::Url::parse(redirect.unwrap().expose_secret())
                        .unwrap()
                        .query_pairs()
                        .find(|(key, _)| key == "code")
                        .unwrap()
                        .1
                        .into_owned(),
                )
            }
        };
        async fn serve_fixture(app: Router) -> (String, tokio::task::JoinHandle<()>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}/mcp", listener.local_addr().unwrap());
            let task = tokio::spawn(async move {
                axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
                .unwrap();
            });
            (endpoint, task)
        }
        let (endpoint, task) = serve_fixture(app).await;
        #[cfg(target_os = "linux")]
        let second = if custody.is_some() {
            let (app, _) = durable_replica(
                make_server().await,
                pg_refresh::PgRefreshStore::fixture([7; 32]).await,
                native_quota_fixture().await,
            );
            Some(serve_fixture(app).await)
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let second: Option<(String, tokio::task::JoinHandle<()>)> = None;
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        // Exercise the real joined public routes without following the
        // Google redirect or sending credentials to an external endpoint.
        let root = endpoint.strip_suffix("/mcp").unwrap();
        let callback_root = second
            .as_ref()
            .map_or(root, |(endpoint, _)| endpoint.strip_suffix("/mcp").unwrap());
        let browser_http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let metadata: Value = browser_http
            .get(format!("{root}/.well-known/oauth-authorization-server"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(metadata["issuer"], ISSUER);
        assert_eq!(
            metadata["authorization_endpoint"],
            format!("{ISSUER}/oauth/authorize")
        );
        assert_eq!(
            metadata["revocation_endpoint"],
            format!("{ISSUER}/oauth/revoke")
        );
        assert_eq!(
            metadata["code_challenge_methods_supported"],
            json!(["S256"])
        );
        let protected: Value = browser_http
            .get(format!("{root}/.well-known/oauth-protected-resource/mcp"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(protected["resource"], RESOURCE);
        assert_eq!(protected["authorization_servers"], json!([ISSUER]));
        let start = browser_http
            .get(format!("{root}/oauth/authorize"))
            .query(&[
                ("response_type", "code"),
                ("client_id", "fixture-client"),
                ("redirect_uri", REDIRECT),
                ("resource", RESOURCE),
                ("state", "browser-fixture"),
                ("scope", MCP_READ_SCOPE),
                ("code_challenge", CHALLENGE),
                ("code_challenge_method", "S256"),
            ])
            .send()
            .await
            .unwrap();
        assert!(start.status().is_redirection());
        let target = reqwest::Url::parse(start.headers()["location"].to_str().unwrap()).unwrap();
        assert_eq!(
            target.host_str(),
            Some(if signed {
                "127.0.0.1"
            } else {
                "accounts.google.com"
            })
        );
        assert!(target.query_pairs().any(|(key, _)| key == "nonce"));
        assert!(start.headers().contains_key("set-cookie"));
        assert!(
            !browser_http
                .get(format!("{root}/oauth/provider/callback"))
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
        let untrusted_host = browser_http
            .get(format!("{root}/.well-known/oauth-authorization-server"))
            .header("host", "untrusted.example")
            .send()
            .await
            .unwrap();
        assert!(!untrusted_host.status().is_success());

        if signed {
            // Actual provider callback, HTTPS JWKS verification and explicit
            // consent. Neither principal is admitted by direct store calls.
            for mode in [
                "wrong-issuer",
                "wrong-audience",
                "wrong-nonce",
                "bad-signature",
                "wrong-scope",
                "a",
                "b",
            ] {
                let response = browser_http
                    .get(format!("{root}/oauth/authorize"))
                    .query(&[
                        ("response_type", "code"),
                        ("client_id", "fixture-client"),
                        ("redirect_uri", REDIRECT),
                        ("resource", RESOURCE),
                        ("state", mode),
                        ("scope", MCP_READ_SCOPE),
                        ("code_challenge", CHALLENGE),
                        ("code_challenge_method", "S256"),
                    ])
                    .send()
                    .await
                    .unwrap();
                assert!(response.status().is_redirection());
                let target =
                    reqwest::Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
                assert_eq!(target.host_str(), Some("127.0.0.1"));
                let params: HashMap<_, _> = target.query_pairs().into_owned().collect();
                let cookie = response.headers()["set-cookie"]
                    .to_str()
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap();
                let code = format!("{mode}:{}", params["nonce"]);
                let callback = browser_http
                    .get(format!("{callback_root}/oauth/provider/callback"))
                    .header("cookie", cookie)
                    .query(&[
                        ("state", params["state"].as_str()),
                        ("code", code.as_str()),
                        ("iss", GOOGLE_ISSUER),
                    ]);
                let page = callback.try_clone().unwrap().send().await.unwrap();
                if !matches!(mode, "a" | "b" | "wrong-scope")
                    || (mode == "wrong-scope" && !page.status().is_success())
                {
                    assert!(!page.status().is_success(), "{mode}");
                    assert!(!page.headers().contains_key("location"));
                    continue;
                }
                assert_eq!(page.status(), axum::http::StatusCode::OK);
                assert!(!page.headers().contains_key("location"));
                let consent_cookie = page
                    .headers()
                    .get_all("set-cookie")
                    .iter()
                    .map(|h| h.to_str().unwrap())
                    .find(|h| h.starts_with("__Host-mcp-consent-"))
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap()
                    .to_owned();
                let html = page.text().await.unwrap();
                assert!(html.contains(if mode == "b" { "google-b" } else { "google-a" }));
                assert!(!html.contains("fixture-initial-access"));
                let handle = html
                    .split("name=\"handle\" value=\"")
                    .nth(1)
                    .unwrap()
                    .split('"')
                    .next()
                    .unwrap();
                let decision = browser_http
                    .post(format!("{root}/oauth/consent"))
                    .header("origin", ISSUER)
                    .header("cookie", &consent_cookie)
                    .form(&[("handle", handle), ("decision", "approve")]);
                let approval = decision.try_clone().unwrap().send().await.unwrap();
                if mode == "wrong-scope" {
                    assert!(!approval.status().is_success());
                    assert!(!approval.headers().contains_key("location"));
                    continue;
                }
                assert!(approval.status().is_redirection());
                let redirect =
                    reqwest::Url::parse(approval.headers()["location"].to_str().unwrap()).unwrap();
                let values: HashMap<_, _> = redirect.query_pairs().into_owned().collect();
                assert_eq!(values["state"], mode);
                if mode == "a" {
                    a_code = Some(values["code"].clone());
                } else {
                    b_code = Some(values["code"].clone());
                }
                assert!(!decision.send().await.unwrap().status().is_success());
                assert!(!callback.send().await.unwrap().status().is_success());
            }
        }

        // Replace the initiating router after consent. The fresh router
        // must recover grants from PostgreSQL, not memory or sticky routing.
        #[cfg(target_os = "linux")]
        let quota_replacement = native_quota_fixture().await;
        #[cfg(target_os = "linux")]
        let replacement = if custody.is_some() {
            task.abort();
            let (app, _) = durable_replica(
                make_server().await,
                pg_refresh::PgRefreshStore::fixture([7; 32]).await,
                quota_replacement.clone(),
            );
            Some(serve_fixture(app).await)
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let replacement: Option<(String, tokio::task::JoinHandle<()>)> = None;
        let endpoint = replacement
            .as_ref()
            .map_or(endpoint.as_str(), |(endpoint, _)| endpoint.as_str());
        let root = endpoint.strip_suffix("/mcp").unwrap();
        let second_endpoint = second
            .as_ref()
            .map_or(endpoint, |(endpoint, _)| endpoint.as_str());

        // Redeem actual local codes over HTTP with PKCE. In signed mode the
        // two principals originated in the signed browser callback above.
        let exchange = |code: &str| {
            browser_http.post(format!("{root}/oauth/token")).form(&[
                ("grant_type", "authorization_code"),
                ("client_id", "fixture-client"),
                ("redirect_uri", REDIRECT),
                ("resource", RESOURCE),
                ("code", code),
                ("code_verifier", VERIFIER),
            ])
        };
        async fn redeem(request: reqwest::RequestBuilder) -> NativeTokenResponse {
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), axum::http::StatusCode::OK);
            assert_eq!(response.headers()["cache-control"], "no-store");
            let tokens: Value = response.json().await.unwrap();
            assert_eq!(tokens["token_type"], "Bearer");
            assert_eq!(tokens["scope"], MCP_READ_SCOPE);
            NativeTokenResponse {
                access_token: SecretString::new(tokens["access_token"].as_str().unwrap()),
                refresh_token: SecretString::new(tokens["refresh_token"].as_str().unwrap()),
                expires_in: tokens["expires_in"].as_u64().unwrap(),
                scope: tokens["scope"].as_str().unwrap().to_owned(),
            }
        }
        let a = redeem(exchange(a_code.as_deref().unwrap())).await;
        let b = redeem(exchange(b_code.as_deref().unwrap())).await;
        let expired = redeem(exchange(&expired_code)).await;
        let mismatched = if let Some(code) = mismatched_code {
            Some(redeem(exchange(&code)).await)
        } else {
            None
        };
        // Replaying a code can revoke its derived grant. Use a separate
        // fixture so the two principals below remain valid.
        let replay_code = issue("google-replay", "fixture-refresh-a").await;
        let _replay_token = redeem(exchange(&replay_code)).await;
        assert!(
            !exchange(&replay_code)
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
        let call_on = |endpoint: &str, token: &str| {
            http.post(endpoint)
                .bearer_auth(token)
                .header("accept", "application/json, text/event-stream")
                .header("mcp-protocol-version", "2026-07-28")
                .header("mcp-method", "tools/call")
                .header("mcp-name", "run_report")
                .json(&json!({
                    "jsonrpc":"2.0","id":1,"method":"tools/call",
                    "params":{"name":"run_report","arguments":{
                        "property_id":"42",
                        "date_ranges":[{"start_date":"2026-01-01","end_date":"2026-01-01"}],
                        "dimensions":["country"],"metrics":["activeUsers"],"limit":1
                    },"_meta":{
                        "io.modelcontextprotocol/protocolVersion":"2026-07-28",
                        "io.modelcontextprotocol/clientInfo":{"name":"fixture","version":"1"},
                        "io.modelcontextprotocol/clientCapabilities":{}
                    }}
                }))
        };
        let call = |token: &str| call_on(endpoint, token);
        async fn report(request: reqwest::RequestBuilder) -> Value {
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), axum::http::StatusCode::OK);
            assert!(!response.headers().contains_key("mcp-session-id"));
            let result: Value = response.json().await.unwrap();
            let payload = &result["result"]["structuredContent"];
            assert_eq!(payload["ok"], true, "{result}");
            payload["data"].clone()
        }
        #[cfg(target_os = "linux")]
        if let Some(quota) = quota_replacement.as_ref() {
            quota.fixture_prepare_window().await;
            assert_eq!(
                http.get(format!("{root}/health"))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                axum::http::StatusCode::OK
            );
            let token_a = a.access_token.expose_secret();
            let token_b = b.access_token.expose_secret();
            assert!(report(call(token_a)).await.to_string().contains("only-a"));
            assert!(
                report(call_on(second_endpoint, token_a))
                    .await
                    .to_string()
                    .contains("only-a")
            );
            assert_eq!(
                call(token_a).send().await.unwrap().status(),
                axum::http::StatusCode::TOO_MANY_REQUESTS
            );
            assert!(report(call(token_b)).await.to_string().contains("only-b"));
            assert_eq!(
                call_on(second_endpoint, token_b)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                axum::http::StatusCode::TOO_MANY_REQUESTS
            );
            assert_eq!(calls.load(Ordering::SeqCst), 3);
            quota.fixture_disconnect().await;
            assert_eq!(
                call(token_b).send().await.unwrap().status(),
                axum::http::StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(
                http.get(format!("{root}/health"))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                axum::http::StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(calls.load(Ordering::SeqCst), 3);
            return;
        }

        let (first, second_report) = tokio::join!(
            report(call(a.access_token.expose_secret())),
            report(call_on(second_endpoint, b.access_token.expose_secret()))
        );
        assert!(first.to_string().contains("only-a"));
        assert!(!first.to_string().contains("only-b"));
        assert!(second_report.to_string().contains("only-b"));
        assert!(!second_report.to_string().contains("only-a"));
        // Use the actual pinned RMCP client, rather than hand-crafted JSON,
        // against the same OAuth-issued credentials and joined HTTP router.
        async fn sdk_report(endpoint: &str, bearer: &str) -> Value {
            use rmcp::{
                ClientLifecycleMode, ClientServiceExt,
                model::{CallToolRequestParams, ClientConfig, ProtocolVersion},
                transport::{
                    StreamableHttpClientTransport,
                    streamable_http_client::StreamableHttpClientTransportConfig,
                },
            };

            let http = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap();
            let transport = StreamableHttpClientTransport::with_client(
                http,
                StreamableHttpClientTransportConfig::with_uri(endpoint.to_owned())
                    .auth_header(bearer),
            );
            let client = ClientConfig::default()
                .serve_with_lifecycle(
                    transport,
                    ClientLifecycleMode::Discover {
                        preferred_versions: vec![ProtocolVersion::V_2026_07_28],
                    },
                )
                .await
                .expect("authenticated SDK discovery");
            let catalogue = client.list_tools(None).await.expect("SDK tools/list");
            assert!(catalogue.tools.iter().any(|tool| tool.name == "run_report"));
            let arguments = json!({
                "property_id":"42",
                "date_ranges":[{"start_date":"2026-01-01","end_date":"2026-01-01"}],
                "dimensions":["country"],"metrics":["activeUsers"],"limit":1
            });
            let result = client
                .call_tool(
                    CallToolRequestParams::new("run_report")
                        .with_arguments(arguments.as_object().unwrap().clone()),
                )
                .await
                .expect("SDK reporting");
            let payload = result.structured_content.expect("structured report");
            assert_eq!(payload["ok"], true);
            client.cancel().await.expect("SDK shutdown");
            payload["data"].clone()
        }

        let (sdk_a, sdk_b) = tokio::join!(
            sdk_report(endpoint, a.access_token.expose_secret()),
            sdk_report(second_endpoint, b.access_token.expose_secret())
        );
        assert!(sdk_a.to_string().contains("only-a"));
        assert!(!sdk_a.to_string().contains("only-b"));
        assert!(sdk_b.to_string().contains("only-b"));
        assert!(!sdk_b.to_string().contains("only-a"));
        for denied in [
            call(a.refresh_token.expose_secret()),
            call("fixture-access-a"),
            call(a.access_token.expose_secret()).header(NATIVE_GOOGLE_HEADER, "fixture-access-b"),
            call(a.access_token.expose_secret()).header("mcp-session-id", "fixture-session"),
        ] {
            assert_eq!(
                denied.send().await.unwrap().status(),
                axum::http::StatusCode::UNAUTHORIZED
            );
        }
        if let Some(mismatched) = mismatched {
            assert_eq!(
                call(mismatched.access_token.expose_secret())
                    .send()
                    .await
                    .unwrap()
                    .status(),
                axum::http::StatusCode::UNAUTHORIZED
            );
        }
        // A provider rotation with zero remaining authority must deny the
        // current and subsequent MCP requests, without touching the Data API.
        for _ in 0..2 {
            assert_eq!(
                call(expired.access_token.expose_secret())
                    .send()
                    .await
                    .unwrap()
                    .status(),
                axum::http::StatusCode::UNAUTHORIZED
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        // Local refresh and revocation use the joined HTTP endpoints, not
        // direct store methods. A revoked token must not reach Google.
        let rotation = browser_http
            .post(format!("{root}/oauth/token"))
            .form(&[
                ("grant_type", "refresh_token"),
                ("client_id", "fixture-client"),
                ("refresh_token", a.refresh_token.expose_secret()),
                ("resource", RESOURCE),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(rotation.status(), axum::http::StatusCode::OK);
        let rotated: Value = rotation.json().await.unwrap();
        let rotated_access = rotated["access_token"].as_str().unwrap();
        assert_ne!(rotated_access, a.access_token.expose_secret());
        let revoked = browser_http
            .post(format!(
                "{}/oauth/revoke",
                second_endpoint.strip_suffix("/mcp").unwrap()
            ))
            .form(&[("client_id", "fixture-client"), ("token", rotated_access)])
            .send()
            .await
            .unwrap();
        assert!(revoked.status().is_success());
        assert_eq!(
            call(rotated_access).send().await.unwrap().status(),
            axum::http::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(a.access_token.expose_secret())
                .send()
                .await
                .unwrap()
                .status(),
            axum::http::StatusCode::UNAUTHORIZED
        );
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        assert!(
            report(call(b.access_token.expose_secret()))
                .await
                .to_string()
                .contains("only-b")
        );
        task.abort();
        if let Some((_, task)) = second {
            task.abort();
        }
        if let Some((_, task)) = replacement {
            task.abort();
        }
        provider_task.abort();
        if let Some((_, task)) = jwks {
            task.abort();
        }
    }
}
