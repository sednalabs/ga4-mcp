//! Google-specific authority admission for the toolkit native OIDC browser flow.
//!
//! This adapter is deliberately not mounted by the production HTTP runtime.
//! It admits only GA4 read-only grants and retains a short-lived provider access
//! token per grant. Refresh, request dispatch and deployment qualification must
//! be completed before hosted activation.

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
    GoogleOAuthClientKind, OAuthAuthorizationOptions, OAuthClientConfig, OAuthTokenSet,
    PendingOAuthAuthorization, SecretString, google_oauth_client_from_slice,
    prepare_oidc_authorization,
};

const GOOGLE_ISSUER: &str = "https://accounts.google.com";
const GOOGLE_READ_SCOPE: &str = "https://www.googleapis.com/auth/analytics.readonly";
const MCP_READ_SCOPE: &str = "ga4:read";
const MAX_PROVIDER_ACCESS_TTL: Duration = Duration::from_secs(3600);

/// Provider-specific, process-local login adapter. No ADC or shared credential
/// fallback is available through this type.
pub struct GoogleNativeLogin {
    client: OAuthClientConfig,
    callback: String,
}

/// Access authority from one verified Google OIDC exchange.
/// Not serializable or printable; expiry never extends locally.
pub struct GoogleNativeCredentials {
    access_token: SecretString,
    expires: Instant,
}

impl GoogleNativeCredentials {
    /// Return the short-lived provider token while it is current.
    ///
    /// # Errors
    /// Expired credentials require reauthorization; there is no fallback.
    pub fn access_token(&self) -> Result<&SecretString, NativeOAuthError> {
        if Instant::now() >= self.expires {
            return Err(NativeOAuthError::InvalidGrant);
        }
        Ok(&self.access_token)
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
    tokens: OAuthTokenSet,
) -> Result<GoogleNativeCredentials, NativeOAuthError> {
    // Require an explicit exact scope response: neither omitted scope nor
    // an unexpectedly elevated grant can authorize this read-only adapter.
    let scope = tokens
        .scope
        .as_deref()
        .ok_or(NativeOAuthError::InvalidGrant)?;
    let granted: BTreeSet<_> = scope.split_whitespace().collect();
    let expected = BTreeSet::from(["openid", GOOGLE_READ_SCOPE]);
    if granted != expected
        || !tokens
            .token_type
            .as_deref()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("Bearer"))
    {
        return Err(NativeOAuthError::InvalidGrant);
    }
    let access_token = tokens
        .access_token
        .filter(|token| {
            !token.is_empty()
                && !token
                    .expose_secret()
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
        })
        .ok_or(NativeOAuthError::InvalidGrant)?;
    let ttl = tokens
        .expires_in
        .map(Duration::from_secs)
        .filter(|ttl| !ttl.is_zero() && *ttl <= MAX_PROVIDER_ACCESS_TTL)
        .ok_or(NativeOAuthError::InvalidGrant)?;
    let expires = Instant::now()
        .checked_add(ttl)
        .ok_or(NativeOAuthError::InvalidGrant)?;
    // No refresh token is retained by this initial adapter; refresh custody
    // requires separate qualification and cannot silently fall back to ADC.
    Ok(GoogleNativeCredentials {
        access_token,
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
            OAuthAuthorizationOptions::new(&self.callback).with_timeout(Duration::from_secs(300)),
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
            credentials: Arc::new(admit_provider_tokens(tokens)?),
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
            refresh_token: None,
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
        let mut tokens = fixture_tokens();
        tokens.scope = None;
        assert!(admit_provider_tokens(tokens).is_err());
        let mut tokens = fixture_tokens();
        tokens.scope = Some(format!(
            "openid {GOOGLE_READ_SCOPE} https://www.googleapis.com/auth/analytics.edit"
        ));
        assert!(admit_provider_tokens(tokens).is_err());
        let mut tokens = fixture_tokens();
        tokens.scope = Some("openid".to_owned());
        assert!(admit_provider_tokens(tokens).is_err());
        let mut tokens = fixture_tokens();
        tokens.token_type = Some("DPoP".to_owned());
        assert!(admit_provider_tokens(tokens).is_err());
        let mut tokens = fixture_tokens();
        tokens.expires_in = Some(0);
        assert!(admit_provider_tokens(tokens).is_err());
        let mut tokens = fixture_tokens();
        tokens.access_token = Some(SecretString::new("invalid token"));
        assert!(admit_provider_tokens(tokens).is_err());
    }

    #[test]
    fn provider_credentials_are_independent_and_expiry_fails_closed() {
        let first = admit_provider_tokens(fixture_tokens()).expect("first grant");
        let mut tokens = fixture_tokens();
        tokens.access_token = Some(SecretString::new("second-fixture-token"));
        let mut second = admit_provider_tokens(tokens).expect("second grant");
        assert_eq!(
            first.access_token().expect("first token").expose_secret(),
            "fixture-provider-token"
        );
        assert_eq!(
            second.access_token().expect("second token").expose_secret(),
            "second-fixture-token"
        );
        second.expires = Instant::now();
        assert!(second.access_token().is_err());
        assert!(first.access_token().is_ok());
    }
}
