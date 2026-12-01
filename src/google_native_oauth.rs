//! Google-specific authority admission for the toolkit native OIDC browser flow.
//!
//! This adapter is deliberately not mounted by the production HTTP runtime.
//! It admits only GA4 read-only grants and keeps a bounded process-local refresh
//! provider per grant. Request dispatch, durable revocation and deployment
//! qualification must be completed before hosted activation.

use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{Duration, Instant},
};

use mcp_toolkit_auth::VerifiedOidcExchange;
use mcp_toolkit_auth::native_oauth::{
    NativeOAuthError,
    endpoints::browser::{ApprovedOidcLogin, NativeOidcBrowserLogin},
};
use mcp_toolkit_auth::upstream_oauth::{
    GoogleOAuthClientKind, OAuthAuthorizationOptions, OAuthClientConfig, OAuthRefreshConfig,
    OAuthTokenSet, PendingOAuthAuthorization, RefreshTokenProvider, SecretString,
    google_oauth_client_from_slice, prepare_oidc_authorization,
    validate_strict_access_token_response,
};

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
}

/// Process-local authority from one verified Google OIDC exchange.
/// Never serialized or shared across grants. Initial access tokens are not
/// reused: the consent step may occur after the provider exchange.
pub struct GoogleNativeCredentials {
    subject: String,
    provider: RefreshTokenProvider,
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
        let token = self
            .provider
            .access_token()
            .await
            .map_err(|_| NativeOAuthError::InvalidGrant)?;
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

fn admit_provider_tokens(
    client: &OAuthClientConfig,
    subject: String,
    tokens: OAuthTokenSet,
) -> Result<GoogleNativeCredentials, NativeOAuthError> {
    validate_strict_access_token_response(&tokens, &provider_scopes(), MAX_PROVIDER_ACCESS_TTL)
        .map_err(|_| NativeOAuthError::InvalidGrant)?;
    if subject.trim().is_empty() || tokens.refresh_token_expires_in == Some(0) {
        return Err(NativeOAuthError::InvalidGrant);
    }
    let refresh_token = tokens.refresh_token.ok_or(NativeOAuthError::InvalidGrant)?;
    // Do not seed the cache with the initial access token: the verified
    // exchange does not carry a conservative access-token start timestamp.
    // The toolkit measures fresh exchanges from their start and serializes
    // refresh/cache/rotation within this one grant.
    let config = OAuthRefreshConfig::new(client.clone(), refresh_token, provider_scopes())
        .map_err(|_| NativeOAuthError::InvalidGrant)?
        .with_strict_access_token_response(MAX_PROVIDER_ACCESS_TTL);
    let provider =
        RefreshTokenProvider::new(config).map_err(|_| NativeOAuthError::InvalidConfiguration)?;
    let expires = Instant::now()
        .checked_add(MAX_LOCAL_GRANT_TTL)
        .ok_or(NativeOAuthError::InvalidGrant)?;
    Ok(GoogleNativeCredentials {
        subject,
        provider,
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
        let (issuer, subject, tokens) = exchange.into_parts();
        if issuer != GOOGLE_ISSUER
            || subject.trim().is_empty()
            || !read_only_request(requested_scopes)
        {
            return Err(NativeOAuthError::InvalidGrant);
        }
        Ok(ApprovedOidcLogin {
            approved_scopes: requested_scopes.clone(),
            credentials: Arc::new(admit_provider_tokens(&self.client, subject, tokens)?),
        })
    }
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
        let admit = |tokens| {
            admit_provider_tokens(&login.client, "fixture-subject".to_owned(), tokens)
        };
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
                Some("fixture-refresh-token") => (
                    "first-access",
                    "first-rotated",
                    provider_scopes().join(" "),
                ),
                Some("first-rotated") => (
                    "first-next",
                    "first-rotated",
                    provider_scopes().join(" "),
                ),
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
        let first = admit_provider_tokens(&client, "first-subject".to_owned(), fixture_tokens())
            .expect("first grant");
        let mut tokens = fixture_tokens();
        tokens.refresh_token = Some(SecretString::new("second-refresh"));
        let mut second = admit_provider_tokens(&client, "second-subject".to_owned(), tokens)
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
        let denied = admit_provider_tokens(&client, "denied-subject".to_owned(), tokens)
            .expect("admitted fixture");
        assert!(denied.access_token().await.is_err());
        server.abort();
    }
}
