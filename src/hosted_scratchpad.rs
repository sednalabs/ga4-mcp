//! Request-bound hosted scratchpad isolation using the shared toolkit manager.
//! Hosted activation remains blocked pending deployment qualification.
//! No ambient credential or legacy MCP-session authority.
use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use axum::{
    extract::{Request, State},
    http::{Method, StatusCode, request::Parts},
    middleware::Next,
    response::{IntoResponse, Response},
};
use mcp_toolkit_auth::{
    AuthMode, Authenticator, surface::consume_verified_auth_surface_request_from_request,
};
use reqwest::{Client, RequestBuilder};
use rmcp::{RoleServer, model::CallToolRequestParams, service::RequestContext};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    config::{CapabilityProfile, UpstreamTokenSource},
    error::AnalyticsError,
    ga_client::{PropertyId, parse_request_token_header_value},
    http_config::HttpSettings,
    scratchpad::{ScratchpadScope, ScratchpadSessionManager},
    server::AnalyticsMcp,
};

const USERINFO: &str = "https://openidconnect.googleapis.com/v1/userinfo";
const ACCOUNT_SUMMARIES: &str = "https://analyticsadmin.googleapis.com/v1beta/accountSummaries";
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_PROPERTIES: usize = 4096;
const MAX_PAGES: usize = 10;
const REQUEST_WITNESS_TTL: Duration = Duration::from_secs(30);

// Do not enable production hosting based solely on offline router fixtures.
// Remove this gate only after native TLS and deployment isolation qualification.
const HOSTED_DEPLOYMENT_QUALIFIED: bool = false;

fn hosted_deployment_gate(enabled: bool) -> Result<bool> {
    if enabled && !HOSTED_DEPLOYMENT_QUALIFIED {
        return Err(anyhow!(
            "hosted scratchpad activation is blocked pending deployment qualification"
        ));
    }
    Ok(enabled)
}

fn denied() -> AnalyticsError {
    AnalyticsError::policy_denied("hosted_scratchpad_identity_unverified", "scratchpad")
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            write!(&mut out, "{byte:02x}").expect("writing to String cannot fail");
            out
        })
}

fn canonical_token(raw: Option<&str>, header: &str) -> Result<String, AnalyticsError> {
    let token = parse_request_token_header_value(raw, header)?.ok_or_else(denied)?;
    if token.len() > 8192
        || token.is_empty()
        || token
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(denied());
    }
    Ok(token)
}

/// Internal one-use witness created only after consuming the auth surface proof.
/// No raw token is stored here, and this type has no Debug or Serialize impl.
#[derive(Clone)]
struct HostedPrincipal {
    principal: Arc<str>,
    upstream_digest: Arc<str>,
    issued: Instant,
    used: Arc<AtomicBool>,
}

impl HostedPrincipal {
    fn claim(&self, token: &str) -> Result<&str, AnalyticsError> {
        if self.issued.elapsed() >= REQUEST_WITNESS_TTL
            || self.upstream_digest.as_ref() != digest(token.as_bytes())
            || self.used.swap(true, Ordering::AcqRel)
        {
            return Err(denied());
        }
        Ok(&self.principal)
    }
}

#[derive(Clone)]
pub(crate) struct HostedAuthGuard {
    authenticator: Arc<Authenticator>,
    google_header: String,
    quota: Option<Arc<crate::distributed_quota::PgQuota>>,
    shard: Option<Arc<crate::distributed_quota::ScratchpadShard>>,
}

impl HostedAuthGuard {
    pub(crate) fn new(
        authenticator: Arc<Authenticator>,
        google_header: String,
        quota: Option<Arc<crate::distributed_quota::PgQuota>>,
        shard: Option<Arc<crate::distributed_quota::ScratchpadShard>>,
    ) -> Self {
        Self {
            authenticator,
            google_header,
            quota,
            shard,
        }
    }
}

pub(crate) async fn verify_hosted_mcp_request(
    State(state): State<HostedAuthGuard>,
    mut request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    if path != "/mcp" && !path.starts_with("/mcp/") {
        return next.run(request).await;
    }
    if request.method() != Method::POST || request.headers().contains_key("mcp-session-id") {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            "hosted scratchpad requires headerless stateless POST",
        )
            .into_response();
    }
    // Consume the current method/URI/header-bound witness before rmcp routing.
    let Some(verified) =
        consume_verified_auth_surface_request_from_request(&request, &state.authenticator)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let (Some(auth), Some(surface)) = (verified.auth(), verified.surface()) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(subject) = auth.subject.as_deref().filter(|sub| {
        !sub.trim().is_empty() && sub.len() <= 512 && !sub.chars().any(char::is_control)
    }) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if auth.claims.get("iss").and_then(Value::as_str) != Some(surface.issuer.as_str())
        || auth.claims.get("sub").and_then(Value::as_str) != Some(subject)
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut values = request
        .headers()
        .get_all(state.google_header.as_str())
        .iter();
    let raw = values.next().and_then(|header| header.to_str().ok());
    if values.next().is_some() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(token) = canonical_token(raw, &state.google_header) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(principal) = serde_json::to_string(&(surface.issuer.as_str(), subject)) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    // Resolve routing before spending the shared request allowance.
    if let Some(shard) = &state.shard
        && let Some(denial) = shard.routing_denial(&surface.issuer, subject).await
    {
        return denial;
    }
    // Consume the single-use authentication witness only once. Both quota
    // admission and session identity derive from that same verified principal.
    if let Some(quota) = &state.quota
        && let Some(denial) = quota.admission_denial(&surface.issuer, subject).await
    {
        return denial;
    }
    request.extensions_mut().insert(HostedPrincipal {
        principal: principal.into(),
        upstream_digest: digest(token.as_bytes()).into(),
        issued: Instant::now(),
        used: Arc::new(AtomicBool::new(false)),
    });
    next.run(request).await
}

pub(crate) struct HostedScratchpadVerifier {
    client: Client,
    quota_project: reqwest::header::HeaderValue,
    max_sessions_per_principal: usize,
    pub(crate) shard: Option<Arc<crate::distributed_quota::ScratchpadShard>>,
    #[cfg(test)]
    dispatch_fixture: bool,
}

impl HostedScratchpadVerifier {
    pub(crate) fn from_env(settings: &HttpSettings, server: &AnalyticsMcp) -> Result<Option<Self>> {
        let enabled = match std::env::var("GA4_MCP_ENABLE_HOSTED_SCRATCHPAD").as_deref() {
            Ok("1" | "true") => true,
            Ok("0" | "false") | Err(std::env::VarError::NotPresent) => false,
            _ => {
                return Err(anyhow!(
                    "GA4_MCP_ENABLE_HOSTED_SCRATCHPAD must be true or false"
                ));
            }
        };
        if !hosted_deployment_gate(enabled)? {
            return Ok(None);
        }
        let auth = &settings.auth.auth_config;
        let root = server.scratchpad_sessions.config();
        if server.capability_profile() != CapabilityProfile::Scratchpad
            || server.upstream_token_source() != UpstreamTokenSource::RequestHeader
            || server
                .upstream_token_header()
                .eq_ignore_ascii_case("authorization")
            || server
                .upstream_token_header()
                .eq_ignore_ascii_case("proxy-authorization")
            || server
                .upstream_token_header()
                .eq_ignore_ascii_case("x-goog-user-project")
            || !server.client.uses_official_google_origins()
            || settings.allow_local_single_user_scratchpad_http
            || settings.tls_files().is_none()
            || !settings.auth.enabled
            || auth.mode != AuthMode::Jwks
            || !auth.strict_oauth
            || auth
                .issuer
                .as_deref()
                .is_none_or(|s| !s.starts_with("https://"))
            || auth.audience.as_deref().is_none_or(|s| s.trim().is_empty())
            || auth.required_scopes.is_empty()
            || settings
                .auth
                .resource_url
                .as_deref()
                .is_none_or(|s| !s.starts_with("https://") || !s.ends_with("/mcp"))
            || root.session_ttl > Duration::from_secs(900)
        {
            return Err(anyhow!(
                "hosted scratchpad requires strict authenticated JWKS with issuer, audience and scopes, native TLS, HTTPS MCP resource, separate request-only Google credentials, official Google origins, no local-single-user opt-in and a session TTL at most 900 seconds"
            ));
        }
        let quota_project = server
            .client
            .quota_project()
            .filter(|project| !project.trim().is_empty())
            .ok_or_else(|| {
                anyhow!("hosted scratchpad requires an operator-configured quota project")
            })?;
        let quota_project = reqwest::header::HeaderValue::from_str(quota_project)
            .map_err(|_| anyhow!("invalid hosted scratchpad quota project"))?;
        let limit = match std::env::var("GA4_MCP_HOSTED_MAX_SESSIONS_PER_PRINCIPAL") {
            Ok(s) => s
                .parse::<usize>()
                .map_err(|_| anyhow!("invalid hosted principal session cap"))?,
            Err(std::env::VarError::NotPresent) => root.max_sessions.min(4),
            Err(_) => return Err(anyhow!("invalid hosted principal session cap")),
        };
        if limit == 0 || limit > root.max_sessions {
            return Err(anyhow!(
                "hosted principal session cap must be positive and at most global capacity"
            ));
        }
        let client = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(5))
            .build()?;
        Ok(Some(Self {
            client,
            quota_project,
            max_sessions_per_principal: limit,
            shard: None,
            #[cfg(test)]
            dispatch_fixture: false,
        }))
    }

    pub(crate) async fn claim_shard(
        &mut self,
        quota: Arc<crate::distributed_quota::PgQuota>,
        root: &Arc<ScratchpadSessionManager>,
        index: i32,
    ) -> Result<()> {
        if self.shard.is_some() {
            return Err(anyhow!("scratchpad shard is already configured"));
        }
        let shard = crate::distributed_quota::ScratchpadShard::claim(
            quota,
            index,
            root.config().max_sessions,
            self.max_sessions_per_principal,
            root.config().session_ttl,
        )
        .await?;
        start_idle_cleanup(root, &shard.activity);
        self.shard = Some(shard);
        Ok(())
    }

    pub(crate) async fn shard_ready(&self) -> bool {
        match &self.shard {
            Some(shard) => shard.ready().await,
            // The non-Postgres router is an offline test seam only.
            None => cfg!(test),
        }
    }

    pub(crate) async fn manager_for_request(
        &self,
        root: &ScratchpadSessionManager,
        context: &RequestContext<RoleServer>,
        request: &CallToolRequestParams,
        raw_token: Option<&str>,
        token_header: &str,
    ) -> Result<ScratchpadSessionManager, AnalyticsError> {
        let token = canonical_token(raw_token, token_header)?;
        let witness = context
            .extensions
            .get::<Parts>()
            .and_then(|parts| parts.extensions.get::<HostedPrincipal>())
            .ok_or_else(denied)?;
        let principal = witness.claim(&token)?;
        if context.ct.is_cancelled() {
            return Err(denied());
        }
        let (subject, properties) =
            tokio::time::timeout(Duration::from_secs(20), self.verify_google(&token))
                .await
                .map_err(|_| denied())??;
        if context.ct.is_cancelled() {
            return Err(denied());
        }
        // New ingest tools must explicitly participate in the same property check.
        if request.name.starts_with("scratchpad_ingest_") {
            let property: PropertyId = serde_json::from_value(
                request
                    .arguments
                    .as_ref()
                    .and_then(|args| args.get("property_id"))
                    .cloned()
                    .ok_or_else(denied)?,
            )
            .map_err(|_| denied())?;
            if !properties.contains(&property.to_resource_name()?) {
                return Err(denied());
            }
        }
        if !self.shard_ready().await {
            return Err(denied());
        }
        let scope = bound_scope(principal, &subject, &token, &properties)?;
        root.for_scope(scope, self.max_sessions_per_principal)
            .map_err(AnalyticsError::from)
    }

    async fn verify_google(
        &self,
        token: &str,
    ) -> Result<(String, BTreeSet<String>), AnalyticsError> {
        #[cfg(test)]
        if self.dispatch_fixture {
            return self
                .verify_google_with(token, tests::dispatch_provider_fixture)
                .await;
        }
        self.verify_google_with(token, bounded_json).await
    }

    async fn verify_google_with<F, Fut>(
        &self,
        token: &str,
        mut send: F,
    ) -> Result<(String, BTreeSet<String>), AnalyticsError>
    where
        F: FnMut(RequestBuilder) -> Fut,
        Fut: std::future::Future<Output = Result<Value, AnalyticsError>>,
    {
        // Provider destinations are fixed HTTPS origins even in fixture tests.
        // Only the response transport is replaceable, never the credential target.
        let info = send(self.client.get(USERINFO).bearer_auth(token)).await?;
        let subject = info
            .get("sub")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty() && s.len() <= 255 && !s.chars().any(char::is_control))
            .ok_or_else(denied)?
            .to_string();
        let mut properties = BTreeSet::new();
        let mut seen = HashSet::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut req = self
                .client
                .get(ACCOUNT_SUMMARIES)
                .bearer_auth(token)
                .header("x-goog-user-project", self.quota_project.clone())
                .query(&[
                    ("pageSize", "100"),
                    (
                        "fields",
                        "accountSummaries(propertySummaries(property)),nextPageToken",
                    ),
                ]);
            if let Some(page) = &cursor {
                req = req.query(&[("pageToken", page)]);
            }
            let page = send(req).await?;
            collect_properties(&page, &mut properties)?;
            cursor = match page.get("nextPageToken") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if s.is_empty() => None,
                Some(Value::String(s)) if s.len() <= 4096 && seen.insert(s.clone()) => {
                    Some(s.clone())
                }
                _ => return Err(denied()),
            };
            if cursor.is_none() {
                return Ok((subject, properties));
            }
        }
        // Partial authority inventories must never select a persisted namespace.
        Err(denied())
    }
}

fn bound_scope(
    principal: &str,
    subject: &str,
    token: &str,
    properties: &BTreeSet<String>,
) -> Result<ScratchpadScope, AnalyticsError> {
    let serialized = serde_json::to_vec(properties).map_err(|_| denied())?;
    // Include the verified Google account and credential epoch plus current
    // accessible-property snapshot. Rotation or permission changes invalidate
    // existing namespaces rather than silently inheriting old cached data.
    let upstream = serde_json::to_string(&(subject, digest(token.as_bytes()), digest(&serialized)))
        .map_err(|_| denied())?;
    ScratchpadScope::new(principal, upstream).map_err(AnalyticsError::from)
}

fn collect_properties(
    page: &Value,
    properties: &mut BTreeSet<String>,
) -> Result<(), AnalyticsError> {
    if !page.is_object() {
        return Err(denied());
    }
    let Some(accounts) = page.get("accountSummaries") else {
        return Ok(());
    };
    for account in accounts.as_array().ok_or_else(denied)? {
        if !account.is_object() {
            return Err(denied());
        }
        let Some(summaries) = account.get("propertySummaries") else {
            continue;
        };
        for summary in summaries.as_array().ok_or_else(denied)? {
            let name = summary
                .get("property")
                .and_then(Value::as_str)
                .ok_or_else(denied)?;
            let canonical = PropertyId::Text(name.to_string()).to_resource_name()?;
            if canonical != name || name == "properties/0" {
                return Err(denied());
            }
            properties.insert(canonical);
            if properties.len() > MAX_PROPERTIES {
                return Err(denied());
            }
        }
    }
    Ok(())
}

async fn bounded_json(request: RequestBuilder) -> Result<Value, AnalyticsError> {
    let mut response = request.send().await.map_err(|_| denied())?;
    if !response.status().is_success() {
        return Err(denied());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| denied())? {
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(denied());
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| denied())
}

// Reuse the toolkit's root-only expiry operation even when no requests arrive.
// Never wait for or interrupt an active hosted tool. Hold the exclusive guard
// in the blocking worker itself, so task cancellation cannot race deletion.
// Weak references avoid retaining the private root or shard after shutdown.
fn start_idle_cleanup(
    root: &Arc<ScratchpadSessionManager>,
    activity: &Arc<tokio::sync::RwLock<()>>,
) {
    let period =
        (root.config().session_ttl / 2).clamp(Duration::from_millis(50), Duration::from_secs(30));
    let root = Arc::downgrade(root);
    let activity = Arc::downgrade(activity);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(period).await;
            let (Some(root), Some(activity)) = (root.upgrade(), activity.upgrade()) else {
                break;
            };
            let Ok(guard) = activity.try_write_owned() else {
                continue;
            };
            let result = tokio::task::spawn_blocking(move || {
                let _guard = guard;
                root.cleanup_expired()
            })
            .await;
            if !matches!(result, Ok(Ok(_))) {
                mcp_toolkit_observability::emit_event(
                    mcp_toolkit_observability::Level::WARN,
                    "ga4_mcp.scratchpad.idle_cleanup_failed",
                    &mcp_toolkit_observability::EventContext::new(),
                    &[],
                );
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosted_deployment_gate_preserves_containment() {
        assert!(!hosted_deployment_gate(false).unwrap());
        assert!(hosted_deployment_gate(true).is_err());
    }
    use crate::scratchpad::{DuckDbEngine, ScratchpadSessionConfig, SharedScratchpadEngine};
    use serde_json::json;

    #[tokio::test]
    async fn idle_cleanup_waits_for_active_tool_then_removes_expired_storage() {
        let engine: SharedScratchpadEngine = Arc::new(DuckDbEngine::new().unwrap());
        let root = Arc::new(
            ScratchpadSessionManager::new(
                engine,
                ScratchpadSessionConfig::new(Duration::from_millis(100), 3, 4, 100, 128),
            )
            .unwrap(),
        );
        let activity = Arc::new(tokio::sync::RwLock::new(()));
        let guard = activity.clone().read_owned().await;
        let scope = root
            .for_scope(
                bound_scope("issuer/idle", "google-idle", "token-idle", &BTreeSet::new()).unwrap(),
                1,
            )
            .unwrap();
        drop(scope.open_connection("idle").unwrap());
        // The fixture owns an isolated root. Inspect its directory inventory
        // rather than following an entry-derived path.
        let storage_entries = || {
            std::fs::read_dir(&root.config().root_dir)
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
                .len()
        };
        let initial_entries = storage_entries();
        assert!(initial_entries > 0, "fixture must create physical storage");
        start_idle_cleanup(&root, &activity);
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(
            storage_entries(),
            initial_entries,
            "active tool storage must not be swept"
        );
        drop(guard);
        tokio::time::timeout(Duration::from_secs(5), async {
            while storage_entries() != 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("idle expired storage was not removed");
        assert!(scope.session_info("idle").is_err());
    }

    #[test]
    fn witness_is_single_use_exact_and_expires() {
        let token = "fixture-google-token";
        let witness = HostedPrincipal {
            principal: "verified-principal".into(),
            upstream_digest: digest(token.as_bytes()).into(),
            issued: Instant::now(),
            used: Arc::new(AtomicBool::new(false)),
        };
        assert!(witness.claim("different").is_err());
        assert!(witness.claim(token).is_ok());
        assert!(witness.clone().claim(token).is_err());
        let expired = HostedPrincipal {
            issued: Instant::now() - REQUEST_WITNESS_TTL,
            used: Arc::new(AtomicBool::new(false)),
            ..witness
        };
        assert!(expired.claim(token).is_err());
        assert!(canonical_token(Some("not valid token"), "x-google-token").is_err());
    }

    #[test]
    fn malformed_authority_inventory_is_never_treated_as_empty() {
        for page in [
            json!({"accountSummaries": null}),
            json!({"accountSummaries": {}}),
            json!({"accountSummaries": [{"propertySummaries": null}]}),
            json!({"accountSummaries": [{"propertySummaries": {}}]}),
            json!({"accountSummaries": [{"propertySummaries": [{}]}]}),
        ] {
            assert!(collect_properties(&page, &mut BTreeSet::new()).is_err());
        }
        assert!(collect_properties(&json!({}), &mut BTreeSet::new()).is_ok());
    }

    #[tokio::test]
    async fn provider_identity_requires_complete_valid_bounded_authority() {
        use std::collections::HashMap;

        async fn fixture(request: RequestBuilder) -> Result<Value, AnalyticsError> {
            let request = request.build().map_err(|_| denied())?;
            assert_eq!(request.method(), reqwest::Method::GET);
            assert_eq!(request.url().scheme(), "https");
            let authorization = request
                .headers()
                .get("authorization")
                .and_then(|h| h.to_str().ok())
                .ok_or_else(denied)?;
            match request.url().host_str() {
                Some("openidconnect.googleapis.com") => {
                    assert_eq!(request.url().path(), "/v1/userinfo");
                    assert!(request.url().query().is_none());
                    assert!(!request.headers().contains_key("x-goog-user-project"));
                    let subject = match authorization {
                        "Bearer fixture-a" => "google-a",
                        "Bearer fixture-b" => "google-b",
                        "Bearer fixture-repeat" => "google-repeat",
                        "Bearer fixture-malformed" => "google-malformed",
                        _ => return Err(denied()),
                    };
                    Ok(json!({"sub": subject}))
                }
                Some("analyticsadmin.googleapis.com") => {
                    assert_eq!(request.url().path(), "/v1beta/accountSummaries");
                    assert_eq!(
                        request.headers().get("x-goog-user-project").unwrap(),
                        "operator-fixture"
                    );
                    let query: HashMap<_, _> = request.url().query_pairs().collect();
                    assert_eq!(query.get("pageSize").map(|s| s.as_ref()), Some("100"));
                    assert_eq!(
                        query.get("fields").map(|s| s.as_ref()),
                        Some("accountSummaries(propertySummaries(property)),nextPageToken")
                    );
                    let page = match authorization {
                        "Bearer fixture-a" if !query.contains_key("pageToken") => {
                            json!({"accountSummaries":[{"propertySummaries":[{"property":"properties/42"}]}],"nextPageToken":"next"})
                        }
                        "Bearer fixture-a"
                            if query.get("pageToken").map(|s| s.as_ref()) == Some("next") =>
                        {
                            json!({"accountSummaries":[{"propertySummaries":[{"property":"properties/43"}]}]})
                        }
                        "Bearer fixture-b" => {
                            json!({"accountSummaries":[{"propertySummaries":[{"property":"properties/99"}]}]})
                        }
                        "Bearer fixture-repeat" => json!({"nextPageToken":"same"}),
                        "Bearer fixture-malformed" => json!({"accountSummaries": null}),
                        _ => return Err(denied()),
                    };
                    Ok(page)
                }
                _ => panic!("unexpected fixture origin"),
            }
        }

        let verifier = HostedScratchpadVerifier {
            client: Client::builder()
                .https_only(true)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(2))
                .build()
                .unwrap(),
            quota_project: reqwest::header::HeaderValue::from_static("operator-fixture"),
            max_sessions_per_principal: 4,
            shard: None,
            dispatch_fixture: false,
        };
        let (subject, props) = verifier
            .verify_google_with("fixture-a", fixture)
            .await
            .unwrap();
        assert_eq!(subject, "google-a");
        assert_eq!(
            props,
            BTreeSet::from(["properties/42".to_owned(), "properties/43".to_owned()])
        );
        let (subject, props) = verifier
            .verify_google_with("fixture-b", fixture)
            .await
            .unwrap();
        assert_eq!(subject, "google-b");
        assert_eq!(props, BTreeSet::from(["properties/99".to_owned()]));
        for token in ["fixture-invalid", "fixture-repeat", "fixture-malformed"] {
            assert!(verifier.verify_google_with(token, fixture).await.is_err());
        }
    }

    #[test]
    fn account_rotation_permission_changes_and_other_principals_never_share_data() {
        let mut props = BTreeSet::new();
        collect_properties(
            &json!({"accountSummaries":[{"propertySummaries":[{"property":"properties/42"}]}]}),
            &mut props,
        )
        .unwrap();
        assert!(collect_properties(&json!({"accountSummaries":[{"propertySummaries":[{"property":"properties/../../"}]}]}), &mut BTreeSet::new()).is_err());
        let engine: SharedScratchpadEngine = Arc::new(DuckDbEngine::new().unwrap());
        let root = ScratchpadSessionManager::new(
            engine,
            ScratchpadSessionConfig::new(Duration::from_secs(60), 8, 4, 100, 128),
        )
        .unwrap();
        let a = root
            .for_scope(
                bound_scope("issuer/a", "google-a", "token-a", &props).unwrap(),
                4,
            )
            .unwrap();
        a.open_connection("same")
            .unwrap()
            .execute_batch("CREATE TABLE private_data AS SELECT 11 AS value")
            .unwrap();
        for scope in [
            bound_scope("issuer/b", "google-a", "token-a", &props).unwrap(),
            bound_scope("issuer/a", "google-b", "token-a", &props).unwrap(),
            bound_scope("issuer/a", "google-a", "token-rotated", &props).unwrap(),
            bound_scope("issuer/a", "google-a", "token-a", &BTreeSet::new()).unwrap(),
        ] {
            let b = root.for_scope(scope, 4).unwrap();
            assert!(b.session_info("same").is_err());
            assert!(b.list_sessions(10).unwrap().is_empty());
            assert!(b.set_max_sessions_limit(99).is_err());
        }
        let same = root
            .for_scope(
                bound_scope("issuer/a", "google-a", "token-a", &props).unwrap(),
                4,
            )
            .unwrap();
        assert_eq!(same.list_tables("same", 10).unwrap().len(), 1);
    }

    // Only compiled in the test binary. The normal provider adapter has no
    // injectable destination or transport; the fixture inspects the real HTTPS
    // request without ever sending it.
    pub(super) async fn dispatch_provider_fixture(
        request: RequestBuilder,
    ) -> Result<Value, AnalyticsError> {
        let request = request.build().map_err(|_| denied())?;
        assert_eq!(request.url().scheme(), "https");
        let subject = match request
            .headers()
            .get("authorization")
            .and_then(|value| value.to_str().ok())
        {
            Some("Bearer fixture-google-a" | "Bearer fixture-google-a-rotated") => "google-a",
            Some("Bearer fixture-google-b") => "google-b",
            _ => return Err(denied()),
        };
        match request.url().host_str() {
            Some("openidconnect.googleapis.com") => {
                assert_eq!(request.url().path(), "/v1/userinfo");
                assert!(!request.headers().contains_key("x-goog-user-project"));
                Ok(json!({"sub": subject}))
            }
            Some("analyticsadmin.googleapis.com") => {
                assert_eq!(request.url().path(), "/v1beta/accountSummaries");
                assert_eq!(
                    request.headers().get("x-goog-user-project").unwrap(),
                    "operator-fixture"
                );
                Ok(
                    json!({"accountSummaries":[{"propertySummaries":[{"property":"properties/42"}]}]}),
                )
            }
            _ => panic!("unexpected fixture origin"),
        }
    }

    #[tokio::test]
    async fn actual_tls_dispatch_isolates_verified_principals_and_rejects_limit_changes() {
        use axum::{Json, Router, routing::get, routing::post};
        use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
        use mcp_toolkit_auth::{
            AuthConfig,
            surface::{AuthSurfaceConfig, AuthSurfaceLayer, IssuerEntry},
        };
        use std::net::SocketAddr;
        use std::sync::atomic::AtomicUsize;
        use std::time::{SystemTime, UNIX_EPOCH};

        // Synthetic loopback-only TLS identity; the CA private key was discarded.
        // These public test credentials are never accepted by production trust.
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
        async fn serve_tls(app: Router) -> (String, tokio::task::JoinHandle<()>) {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let config = axum_server::tls_rustls::RustlsConfig::from_pem(
                TLS_CERT.as_bytes().to_vec(),
                TLS_KEY.as_bytes().to_vec(),
            )
            .await
            .unwrap();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let endpoint = format!("https://{}/mcp", listener.local_addr().unwrap());
            let task = tokio::spawn(async move {
                axum_server::from_tcp_rustls(listener, config)
                    .unwrap()
                    .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                    .await
                    .unwrap();
            });
            (endpoint, task)
        }

        const ISSUER: &str = "https://issuer.fixture.test";
        const RESOURCE: &str = "https://resource.fixture.test/mcp";
        // Public, non-production ES256 test fixture from toolkit internal_tests.rs.
        // It is unrelated to any real service or credential.
        const FIXTURE_KEY: &str = concat!(
            "-----BEGIN PRIVATE KEY-----\n",
            "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgWTFfCGljY6aw3Hrt\n",
            "kHmPRiazukxPLb6ilpRAewjW8nihRANCAATDskChT+Altkm9X7MI69T3IUmrQU0L\n",
            "950IxEzvw/x5BMEINRMrXLBJhqzO9Bm+d6JbqA21YQmd1Kt4RzLJR1W+\n",
            "-----END PRIVATE KEY-----\n"
        );
        fn signed_token(subject: &str, scopes: &str) -> String {
            let exp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 300;
            let mut header = Header::new(Algorithm::ES256);
            header.kid = Some("fixture-ec-key".to_owned());
            encode(
                &header,
                &json!({"exp":exp,"iss":ISSUER,"aud":RESOURCE,"sub":subject,"scope":scopes}),
                &EncodingKey::from_ec_pem(FIXTURE_KEY.as_bytes()).unwrap(),
            )
            .unwrap()
        }

        let jwks = Router::new().route(
            "/jwks",
            get(|| async {
                Json(json!({"keys":[{
                    "kty":"EC","crv":"P-256",
                    "x":"w7JAoU_gJbZJvV-zCOvU9yFJq0FNC_edCMRM78P8eQQ",
                    "y":"wQg1EytcsEmGrM70Gb53oluoDbVhCZ3Uq3hHMslHVb4",
                    "kid":"fixture-ec-key","alg":"ES256","use":"sig"
                }]}))
            }),
        );
        let jwks_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let jwks_url = format!("http://{}/jwks", jwks_listener.local_addr().unwrap());
        let jwks_task =
            tokio::spawn(async move { axum::serve(jwks_listener, jwks).await.unwrap() });
        let build_auth = || {
            let auth_config = AuthConfig {
                mode: AuthMode::Jwks,
                strict_oauth: true,
                issuer: Some(ISSUER.to_owned()),
                audience: Some(RESOURCE.to_owned()),
                jwks_url: Some(jwks_url.clone()),
                required_scopes: vec!["analytics:read".to_owned()],
                jti_ttl_s: 0.0,
                jti_cache_size: 0,
                ..Default::default()
            };
            let authenticator = Arc::new(Authenticator::new(auth_config.clone()).unwrap());
            let mut surface = AuthSurfaceConfig::single_issuer(
                "https://resource.fixture.test".to_owned(),
                IssuerEntry {
                    resource_path: "/mcp".to_owned(),
                    issuer: ISSUER.to_owned(),
                    authorization_endpoint: format!("{ISSUER}/authorize"),
                    token_endpoint: format!("{ISSUER}/token"),
                    registration_endpoint: None,
                    jwks_uri: Some(jwks_url.clone()),
                    introspection_endpoint: None,
                    device_authorization_endpoint: None,
                    grant_types_supported: None,
                    client_id_metadata_document_supported: None,
                    token_endpoint_auth_methods_supported: None,
                    code_challenge_methods_supported: None,
                    realm: "fixture".to_owned(),
                    scopes_supported: vec!["analytics:read".to_owned()],
                    allowed_client_ids: HashSet::new(),
                    authenticator: authenticator.clone(),
                    resource_url_override: Some(RESOURCE.to_owned()),
                },
            );
            // Loopback JWKS fixture only. Production startup still requires TLS.
            surface.allow_insecure_http = true;
            let auth_layer = AuthSurfaceLayer::from_config(surface).unwrap();
            (authenticator, auth_layer, auth_config)
        };

        // Report ingestion uses the real HTTPS request builder, with a test-only
        // transport remap to this loopback provider. No Google traffic is sent.
        let report_calls = Arc::new(AtomicUsize::new(0));
        let fixture_calls = report_calls.clone();
        let provider = Router::new().route(
            "/v1beta/properties/{report}",
            post(
                move |headers: axum::http::HeaderMap,
                      axum::extract::Path(report): axum::extract::Path<String>,
                      Json(body): Json<Value>| {
                    let calls = fixture_calls.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(report, "42:runReport");
                        assert_eq!(
                            headers.get("x-goog-user-project").unwrap(),
                            "operator-fixture"
                        );
                        let marker = match headers.get("authorization").unwrap().to_str().unwrap() {
                            "Bearer fixture-google-a" => "only-a",
                            "Bearer fixture-google-b" => "only-b",
                            _ => panic!("unexpected report credential"),
                        };
                        assert_eq!(body["dimensions"], json!([{"name":"country"}]));
                        assert_eq!(body["metrics"], json!([{"name":"activeUsers"}]));
                        Json(json!({
                            "dimensionHeaders":[{"name":"country"}],
                            "metricHeaders":[{"name":"activeUsers","type":"TYPE_INTEGER"}],
                            "rows":[{"dimensionValues":[{"value":marker}],
                                     "metricValues":[{"value":"1"}]}],
                            "rowCount":1
                        }))
                    }
                },
            ),
        );
        let provider_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let provider_url = format!("http://{}", provider_listener.local_addr().unwrap());
        let provider_task =
            tokio::spawn(async move { axum::serve(provider_listener, provider).await.unwrap() });

        let settings = crate::config::Settings {
            analytics_scope: crate::config::DEFAULT_ANALYTICS_SCOPE.to_owned(),
            admin_base_url: "https://analyticsadmin.googleapis.com".to_owned(),
            data_base_url: "https://analyticsdata.googleapis.com".to_owned(),
            http_timeout: Duration::from_secs(2),
            max_page_size: 100,
            max_pages: 2,
            user_agent: "ga4-hosted-dispatch-fixture".to_owned(),
            oauth_client_secret_json: None,
            oauth_refresh_token: None,
            upstream_token_source: UpstreamTokenSource::RequestHeader,
            upstream_token_header: "x-google-token".to_owned(),
            quota_project: Some("operator-fixture".to_owned()),
            shared_adc: true,
            scratchpad_session_ttl: Duration::from_secs(60),
            scratchpad_max_sessions: 3,
            scratchpad_max_tables_per_session: 4,
            scratchpad_max_rows_per_session: 100,
            scratchpad_max_memory_mb: 128,
            scratchpad_query_timeout: Duration::from_secs(2),
            scratchpad_max_sql_bytes: 4096,
            capability_profile: CapabilityProfile::Scratchpad,
            print_tools: false,
            print_tool_schema: false,
            command: None,
        };
        let mut client = crate::ga_client::AnalyticsApiClient::from_settings(&settings)
            .await
            .unwrap();
        client.install_report_fixture(&provider_url);
        let client = Arc::new(client);
        let engine: SharedScratchpadEngine = Arc::new(DuckDbEngine::new().unwrap());
        let root = Arc::new(
            ScratchpadSessionManager::new(
                engine,
                ScratchpadSessionConfig::new(Duration::from_secs(60), 3, 4, 100, 128),
            )
            .unwrap(),
        );
        let mut server = AnalyticsMcp::new(
            client,
            root.clone(),
            CapabilityProfile::Scratchpad,
            UpstreamTokenSource::RequestHeader,
            "x-google-token".to_owned(),
        );
        server.hosted_scratchpad = Some(Arc::new(HostedScratchpadVerifier {
            client: Client::builder()
                .https_only(true)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            quota_project: reqwest::header::HeaderValue::from_static("operator-fixture"),
            max_sessions_per_principal: 1,
            shard: None,
            dispatch_fixture: true,
        }));
        let build_app_with_quota =
            |server: AnalyticsMcp, quota: Option<Arc<crate::distributed_quota::PgQuota>>| {
                let (authenticator, auth_layer, auth_config) = build_auth();
                let http_settings = HttpSettings {
                    bind_addr: "127.0.0.1:0".parse().unwrap(),
                    allow_non_loopback: false,
                    allow_local_single_user_scratchpad_http: false,
                    allowed_hosts: HashSet::from(["127.0.0.1".to_owned()]),
                    allowed_cidrs: vec!["127.0.0.1/32".parse().unwrap()],
                    tls_cert_path: None,
                    tls_key_path: None,
                    auth: crate::http_config::HttpAuthSettings {
                        enabled: true,
                        realm: "fixture".to_owned(),
                        resource_url: Some(RESOURCE.to_owned()),
                        issuer: Some(ISSUER.to_owned()),
                        required_scopes: vec!["analytics:read".to_owned()],
                        scopes_supported: vec!["analytics:read".to_owned()],
                        allowed_client_ids: Vec::new(),
                        auth_config,
                    },
                    stateless_http: true,
                };
                match quota {
                    Some(quota) => crate::http_runtime::build_http_router_with_quota(
                        server,
                        &http_settings,
                        Some((auth_layer, authenticator)),
                        quota,
                    ),
                    None => crate::http_runtime::build_http_router(
                        server,
                        &http_settings,
                        Some((auth_layer, authenticator)),
                    ),
                }
                .unwrap()
            };
        let build_app = |server| build_app_with_quota(server, None);
        let (endpoint, task) = serve_tls(build_app(server.clone())).await;
        let http = Client::builder()
            .no_proxy()
            .https_only(true)
            .http1_only()
            .tls_certs_only([reqwest::Certificate::from_pem(TLS_CA.as_bytes()).unwrap()])
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();

        // A normal client must reject the fixture CA. No disabling certificate
        // or hostname verification, and no plaintext retry.
        let untrusted = Client::builder()
            .no_proxy()
            .https_only(true)
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        assert!(untrusted.get(&endpoint).send().await.is_err());
        let address: SocketAddr = endpoint
            .strip_prefix("https://")
            .unwrap()
            .strip_suffix("/mcp")
            .unwrap()
            .parse()
            .unwrap();
        let wrong_name = Client::builder()
            .no_proxy()
            .https_only(true)
            .tls_certs_only([reqwest::Certificate::from_pem(TLS_CA.as_bytes()).unwrap()])
            .resolve("wrong.fixture.test", address)
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        assert!(
            wrong_name
                .get(format!("https://wrong.fixture.test:{}/mcp", address.port()))
                .send()
                .await
                .is_err()
        );

        let call_at =
            |url: &str, token: String, google: &'static str, tool: &'static str, args: Value| {
                http.post(url)
                    .bearer_auth(token)
                    .header("x-google-token", google)
                    .header("accept", "application/json, text/event-stream")
                    .header("mcp-protocol-version", "2026-07-28")
                    .header("mcp-method", "tools/call")
                    .header("mcp-name", tool)
                    .json(&json!({
                        "jsonrpc":"2.0","id":1,"method":"tools/call",
                        "params":{"name":tool,"arguments":args,"_meta":{
                            "io.modelcontextprotocol/protocolVersion":"2026-07-28",
                            "io.modelcontextprotocol/clientInfo":{"name":"fixture","version":"1"},
                            "io.modelcontextprotocol/clientCapabilities":{}
                        }}
                    }))
            };
        let call = |token, google, tool, args| call_at(&endpoint, token, google, tool, args);
        async fn payload(request: RequestBuilder) -> Value {
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert!(!response.headers().contains_key("mcp-session-id"));
            let envelope: Value = response.json().await.unwrap();
            assert!(envelope.get("error").is_none(), "{envelope}");
            let payload = &envelope["result"]["structuredContent"];
            assert!(payload["ok"].is_boolean(), "{envelope}");
            payload.clone()
        }

        // The auth layer can return metadata and challenges without calling
        // the inner service. A disallowed Host must still be rejected first.
        for path in ["/mcp", "/.well-known/oauth-protected-resource/mcp"] {
            let url = format!("{}{}", endpoint.strip_suffix("/mcp").unwrap(), path);
            let denied = http
                .get(url)
                .header("host", "untrusted.fixture.test")
                .send()
                .await
                .unwrap();
            assert_eq!(
                denied.status(),
                mcp_toolkit_http::host::HostValidationError::NotAllowed.status_code()
            );
        }

        let a = signed_token("mcp-a", "analytics:read");
        let b = signed_token("mcp-b", "analytics:read");
        let session = json!({"session_id":"same"});
        let (a_open, b_open) = tokio::join!(
            payload(call(
                a.clone(),
                "fixture-google-a",
                "scratchpad_open_session",
                session.clone()
            )),
            payload(call(
                b.clone(),
                "fixture-google-b",
                "scratchpad_open_session",
                session.clone()
            ))
        );
        assert_eq!(a_open["ok"], true);
        assert_eq!(b_open["ok"], true);

        let report = json!({
            "session_id":"same","table_name":"private_data","property_id":"42",
            "date_ranges":[{"start_date":"2026-01-01","end_date":"2026-01-01"}],
            "dimensions":["country"],"metrics":["activeUsers"],"limit":1
        });
        let mut forbidden_report = report.clone();
        forbidden_report["property_id"] = json!("99");
        let denied_ingest = payload(call(
            a.clone(),
            "fixture-google-a",
            "scratchpad_ingest_report",
            forbidden_report,
        ))
        .await;
        assert_eq!(denied_ingest["ok"], false);
        assert_eq!(report_calls.load(Ordering::SeqCst), 0);
        let (a_ingest, b_ingest) = tokio::join!(
            payload(
                call(
                    a.clone(),
                    "fixture-google-a",
                    "scratchpad_ingest_report",
                    report.clone()
                )
                .header("x-goog-user-project", "untrusted-caller-project")
            ),
            payload(
                call(
                    b.clone(),
                    "fixture-google-b",
                    "scratchpad_ingest_report",
                    report.clone()
                )
                .header("x-goog-user-project", "another-caller-project")
            )
        );
        assert_eq!(a_ingest["ok"], true, "{a_ingest}");
        assert_eq!(b_ingest["ok"], true, "{b_ingest}");
        assert_eq!(report_calls.load(Ordering::SeqCst), 2);
        let query = json!({"session_id":"same","sql":"SELECT country FROM private_data"});
        let (a_query, b_query) = tokio::join!(
            payload(call(
                a.clone(),
                "fixture-google-a",
                "scratchpad_query",
                query.clone()
            )),
            payload(call(
                b.clone(),
                "fixture-google-b",
                "scratchpad_query",
                query.clone()
            ))
        );
        assert_eq!(a_query["ok"], true);
        assert_eq!(b_query["ok"], true);
        assert!(a_query["data"].to_string().contains("only-a"));
        assert!(!a_query["data"].to_string().contains("only-b"));
        assert!(b_query["data"].to_string().contains("only-b"));
        assert!(!b_query["data"].to_string().contains("only-a"));

        for (token, google) in [
            (a.clone(), "fixture-google-a-rotated"),
            (a.clone(), "fixture-google-b"),
            (b.clone(), "fixture-google-a"),
        ] {
            let listing = payload(call(token, google, "scratchpad_list_sessions", json!({}))).await;
            assert_eq!(listing["ok"], true);
            assert_eq!(listing["data"]["returned"], 0);
        }

        let exported = payload(call(
            b.clone(),
            "fixture-google-b",
            "scratchpad_export_evidence_bundle",
            json!({"session_id":"same","table_names":["private_data"],"sample_rows_per_table":1}),
        ))
        .await;
        assert_eq!(exported["ok"], true, "{exported}");
        assert!(exported["data"].to_string().contains("only-b"));
        assert!(!exported["data"].to_string().contains("only-a"));

        let limit = payload(call(
            a.clone(),
            "fixture-google-a",
            "scratchpad_set_runtime_limits",
            json!({"max_sessions":99}),
        ))
        .await;
        assert_eq!(limit["ok"], false);
        assert_eq!(root.max_sessions_limit(), 3);
        let extra = payload(call(
            a.clone(),
            "fixture-google-a",
            "scratchpad_open_session",
            json!({"session_id":"extra"}),
        ))
        .await;
        assert_eq!(extra["ok"], false);
        // Global capacity is not full. Changing upstream account or token
        // must not reset the verified MCP principal's session budget.
        for google in ["fixture-google-a-rotated", "fixture-google-b"] {
            let extra = payload(call(
                a.clone(),
                google,
                "scratchpad_open_session",
                json!({"session_id":"extra"}),
            ))
            .await;
            assert_eq!(extra["ok"], false);
        }
        let third = payload(call(
            signed_token("mcp-c", "analytics:read"),
            "fixture-google-a",
            "scratchpad_open_session",
            session.clone(),
        ))
        .await;
        assert_eq!(third["ok"], true);
        let fourth = payload(call(
            signed_token("mcp-d", "analytics:read"),
            "fixture-google-a",
            "scratchpad_open_session",
            session.clone(),
        ))
        .await;
        assert_eq!(fourth["ok"], false);

        let dropped = payload(call(
            a.clone(),
            "fixture-google-a",
            "scratchpad_drop_table",
            json!({"session_id":"same","table_name":"private_data"}),
        ))
        .await;
        assert_eq!(dropped["ok"], true);
        let still_b = payload(call(
            b.clone(),
            "fixture-google-b",
            "scratchpad_query",
            query,
        ))
        .await;
        assert_eq!(still_b["ok"], true);
        assert!(still_b["data"].to_string().contains("only-b"));

        let invalid = call(
            signed_token("mcp-a", "wrong:scope"),
            "fixture-google-a",
            "scratchpad_list_sessions",
            json!({}),
        )
        .send()
        .await
        .unwrap();
        assert!(matches!(
            invalid.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ));
        for missing_header in ["authorization", "x-google-token"] {
            let mut request = call(
                a.clone(),
                "fixture-google-a",
                "scratchpad_list_sessions",
                json!({}),
            )
            .build()
            .unwrap();
            request.headers_mut().remove(missing_header);
            let missing = http.execute(request).await.unwrap();
            assert!(matches!(
                missing.status(),
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ));
        }
        let duplicate = call(
            a.clone(),
            "fixture-google-a",
            "scratchpad_list_sessions",
            json!({}),
        )
        .header("x-google-token", "fixture-google-b")
        .send()
        .await
        .unwrap();
        assert_eq!(duplicate.status(), StatusCode::UNAUTHORIZED);
        let invalid_google = payload(call(
            a.clone(),
            "fixture-google-invalid",
            "scratchpad_list_sessions",
            json!({}),
        ))
        .await;
        assert_eq!(invalid_google["ok"], false);
        let legacy = call(
            a.clone(),
            "fixture-google-a",
            "scratchpad_list_sessions",
            json!({}),
        )
        .header("mcp-session-id", "not-authority")
        .send()
        .await
        .unwrap();
        assert_eq!(legacy.status(), StatusCode::METHOD_NOT_ALLOWED);

        // An independent runtime and fresh manager must not expose the
        // process-local state of the first runtime, even while both are alive.
        let fresh_engine: SharedScratchpadEngine = Arc::new(DuckDbEngine::new().unwrap());
        let fresh_root = Arc::new(
            ScratchpadSessionManager::new(
                fresh_engine,
                ScratchpadSessionConfig::new(Duration::from_secs(60), 3, 4, 100, 128),
            )
            .unwrap(),
        );
        server.scratchpad_sessions = fresh_root;
        let mut fresh_client = crate::ga_client::AnalyticsApiClient::from_settings(&settings)
            .await
            .unwrap();
        fresh_client.install_report_fixture(&provider_url);
        server.client = Arc::new(fresh_client);
        #[cfg(target_os = "linux")]
        let hosted_template = server.clone();
        let (fresh_endpoint, fresh_task) = serve_tls(build_app(server)).await;
        for (token, google) in [
            (a.clone(), "fixture-google-a"),
            (b.clone(), "fixture-google-b"),
        ] {
            let listing = payload(call_at(
                &fresh_endpoint,
                token,
                google,
                "scratchpad_list_sessions",
                json!({}),
            ))
            .await;
            assert_eq!(listing["ok"], true);
            assert_eq!(listing["data"]["returned"], 0);
        }
        let original = payload(call(
            b.clone(),
            "fixture-google-b",
            "scratchpad_list_sessions",
            json!({}),
        ))
        .await;
        assert_eq!(original["ok"], true);
        assert_eq!(original["data"]["returned"], 1);
        task.abort();
        let _ = task.await;
        let after_shutdown = payload(call_at(
            &fresh_endpoint,
            b,
            "fixture-google-b",
            "scratchpad_list_sessions",
            json!({}),
        ))
        .await;
        assert_eq!(after_shutdown["ok"], true);
        assert_eq!(after_shutdown["data"]["returned"], 0);
        assert_eq!(report_calls.load(Ordering::SeqCst), 2);
        fresh_task.abort();

        // Qualify the separate production read-only profile, which has no
        // hosted scratchpad witness or process-local session authority.
        let mut read_settings = settings.clone();
        read_settings.capability_profile = CapabilityProfile::ReadOnly;
        let mut read_replicas = Vec::new();
        for _ in 0..2 {
            let mut read_client =
                crate::ga_client::AnalyticsApiClient::from_settings(&read_settings)
                    .await
                    .unwrap();
            read_client.install_report_fixture(&provider_url);
            let engine: SharedScratchpadEngine = Arc::new(DuckDbEngine::new().unwrap());
            let manager = Arc::new(
                ScratchpadSessionManager::new(
                    engine,
                    ScratchpadSessionConfig::new(Duration::from_secs(60), 3, 4, 100, 128),
                )
                .unwrap(),
            );
            let read_server = AnalyticsMcp::new(
                Arc::new(read_client),
                manager,
                CapabilityProfile::ReadOnly,
                UpstreamTokenSource::RequestHeader,
                "x-google-token".to_owned(),
            );
            assert!(read_server.hosted_scratchpad.is_none());
            let (url, task) = serve_tls(build_app(read_server)).await;
            read_replicas.push((url, task));
        }
        let report_args = json!({
            "property_id":"42",
            "date_ranges":[{"start_date":"2026-01-01","end_date":"2026-01-01"}],
            "dimensions":["country"],"metrics":["activeUsers"],"limit":1
        });
        let read_b = signed_token("mcp-b", "analytics:read");
        for (first, second) in [(0, 1), (1, 0)] {
            let (read_a_result, read_b_result) = tokio::join!(
                payload(call_at(
                    &read_replicas[first].0,
                    a.clone(),
                    "fixture-google-a",
                    "run_report",
                    report_args.clone(),
                )),
                payload(call_at(
                    &read_replicas[second].0,
                    read_b.clone(),
                    "fixture-google-b",
                    "run_report",
                    report_args.clone(),
                ))
            );
            assert_eq!(read_a_result["ok"], true, "{read_a_result}");
            assert_eq!(read_b_result["ok"], true, "{read_b_result}");
            assert!(read_a_result["data"].to_string().contains("only-a"));
            assert!(!read_a_result["data"].to_string().contains("only-b"));
            assert!(read_b_result["data"].to_string().contains("only-b"));
            assert!(!read_b_result["data"].to_string().contains("only-a"));
        }
        assert_eq!(report_calls.load(Ordering::SeqCst), 6);
        let read_endpoint = &read_replicas[1].0;
        let denied = call_at(
            read_endpoint,
            signed_token("mcp-a", "wrong:scope"),
            "fixture-google-a",
            "run_report",
            report_args.clone(),
        )
        .send()
        .await
        .unwrap();
        assert!(matches!(
            denied.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ));
        let mut missing = call_at(
            read_endpoint,
            a.clone(),
            "fixture-google-a",
            "run_report",
            report_args.clone(),
        )
        .build()
        .unwrap();
        missing.headers_mut().remove("x-google-token");
        let missing_response = http.execute(missing).await.unwrap();
        assert_eq!(missing_response.status(), StatusCode::OK);
        let envelope: Value = missing_response.json().await.unwrap();
        assert_eq!(envelope["result"]["structuredContent"]["ok"], false);
        let duplicate = payload(
            call_at(
                read_endpoint,
                a.clone(),
                "fixture-google-a",
                "run_report",
                report_args.clone(),
            )
            .header("x-google-token", "fixture-google-b"),
        )
        .await;
        assert_eq!(duplicate["ok"], false);
        let forbidden = payload(call_at(
            read_endpoint,
            a.clone(),
            "fixture-google-a",
            "scratchpad_list_sessions",
            json!({}),
        ))
        .await;
        assert_eq!(forbidden["ok"], false);
        assert_eq!(report_calls.load(Ordering::SeqCst), 6);

        // A separate HTTPS reverse proxy re-encrypts each request to one of
        // the two real listeners. This is a bounded test fixture, not a
        // production proxy implementation or shared-state deployment.
        let proxy_client = Client::builder()
            .no_proxy()
            .https_only(true)
            .http1_only()
            .tls_certs_only([reqwest::Certificate::from_pem(TLS_CA.as_bytes()).unwrap()])
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let upstreams = [read_replicas[0].0.clone(), read_replicas[1].0.clone()];
        let proxy_calls = Arc::new(AtomicUsize::new(0));
        let proxy_counter = proxy_calls.clone();
        let proxy = Router::new().route(
            "/mcp",
            post(move |request: axum::extract::Request| {
                let client = proxy_client.clone();
                let upstream = upstreams[proxy_counter.fetch_add(1, Ordering::SeqCst) % 2].clone();
                async move {
                    let (parts, body) = request.into_parts();
                    let Ok(body) = axum::body::to_bytes(body, 64 * 1024).await else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    let mut forwarded = client.post(upstream).body(body);
                    // Preserve duplicate security headers instead of silently
                    // collapsing them into a single credential at the proxy.
                    for name in [
                        "host",
                        "authorization",
                        "x-google-token",
                        "accept",
                        "content-type",
                        "mcp-protocol-version",
                        "mcp-method",
                        "mcp-name",
                        "mcp-session-id",
                        "x-forwarded-host",
                        "x-forwarded-for",
                    ] {
                        for value in parts.headers.get_all(name).iter() {
                            forwarded = forwarded.header(name, value.clone());
                        }
                    }
                    let Ok(upstream) = forwarded.send().await else {
                        return StatusCode::BAD_GATEWAY.into_response();
                    };
                    let mut response =
                        axum::response::Response::builder().status(upstream.status());
                    for name in ["content-type", "www-authenticate", "mcp-session-id"] {
                        for value in upstream.headers().get_all(name).iter() {
                            response = response.header(name, value.clone());
                        }
                    }
                    let Ok(bytes) = upstream.bytes().await else {
                        return StatusCode::BAD_GATEWAY.into_response();
                    };
                    response.body(axum::body::Body::from(bytes)).unwrap()
                }
            }),
        );
        let (proxy_endpoint, proxy_task) = serve_tls(proxy).await;
        for (token, google, expected, forbidden) in [
            (a.clone(), "fixture-google-a", "only-a", "only-b"),
            (read_b.clone(), "fixture-google-b", "only-b", "only-a"),
        ] {
            let result = payload(
                call_at(
                    &proxy_endpoint,
                    token,
                    google,
                    "run_report",
                    report_args.clone(),
                )
                .header("x-forwarded-for", "203.0.113.7"),
            )
            .await;
            assert_eq!(result["ok"], true, "{result}");
            assert!(result["data"].to_string().contains(expected));
            assert!(!result["data"].to_string().contains(forbidden));
        }
        assert_eq!(report_calls.load(Ordering::SeqCst), 8);

        let denied_host = call_at(
            &proxy_endpoint,
            a.clone(),
            "fixture-google-a",
            "run_report",
            report_args.clone(),
        )
        .header("host", "untrusted.fixture.test")
        .header("x-forwarded-host", "127.0.0.1")
        .send()
        .await
        .unwrap();
        assert_eq!(
            denied_host.status(),
            mcp_toolkit_http::host::HostValidationError::NotAllowed.status_code()
        );

        let mut missing = call_at(
            &proxy_endpoint,
            a.clone(),
            "fixture-google-a",
            "run_report",
            report_args.clone(),
        )
        .build()
        .unwrap();
        missing.headers_mut().remove("x-google-token");
        let response = http.execute(missing).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let envelope: Value = response.json().await.unwrap();
        assert_eq!(envelope["result"]["structuredContent"]["ok"], false);
        let duplicate = payload(
            call_at(
                &proxy_endpoint,
                a.clone(),
                "fixture-google-a",
                "run_report",
                report_args.clone(),
            )
            .header("x-google-token", "fixture-google-b"),
        )
        .await;
        assert_eq!(duplicate["ok"], false);
        let denied = call_at(
            &proxy_endpoint,
            signed_token("mcp-a", "wrong:scope"),
            "fixture-google-a",
            "run_report",
            report_args.clone(),
        )
        .send()
        .await
        .unwrap();
        assert!(matches!(
            denied.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ));
        let oversized = http
            .post(&proxy_endpoint)
            .body(vec![b'x'; 64 * 1024 + 1])
            .send()
            .await
            .unwrap();
        assert_eq!(oversized.status(), StatusCode::BAD_REQUEST);
        assert_eq!(proxy_calls.load(Ordering::SeqCst), 7);
        assert_eq!(report_calls.load(Ordering::SeqCst), 8);
        proxy_task.abort();

        read_replicas[0].1.abort();
        let after_replica_shutdown = payload(call_at(
            read_endpoint,
            read_b,
            "fixture-google-b",
            "run_report",
            report_args.clone(),
        ))
        .await;
        assert_eq!(after_replica_shutdown["ok"], true);
        assert!(
            after_replica_shutdown["data"]
                .to_string()
                .contains("only-b")
        );
        assert_eq!(report_calls.load(Ordering::SeqCst), 9);
        read_replicas[1].1.abort();

        // The required hosted fixture provisions a real, isolated PostgreSQL
        // database with a non-owner runtime role and global=3/principal=2.
        // Ordinary developer tests do not connect to an external database.
        #[cfg(target_os = "linux")]
        if std::env::var("GA4_MCP_QUOTA_PG_FIXTURE").as_deref() == Ok("1") {
            use crate::distributed_quota::PgQuota;
            let quota_a = PgQuota::fixture().await;
            let quota_b = PgQuota::fixture().await;
            let mut quota_replicas = Vec::new();
            let make_replica = |quota: Arc<PgQuota>| {
                let read_settings = &read_settings;
                let provider_url = &provider_url;
                let build_app_with_quota = &build_app_with_quota;
                async move {
                    let mut client =
                        crate::ga_client::AnalyticsApiClient::from_settings(read_settings)
                            .await
                            .unwrap();
                    client.install_report_fixture(provider_url);
                    let engine: SharedScratchpadEngine = Arc::new(DuckDbEngine::new().unwrap());
                    let manager = Arc::new(
                        ScratchpadSessionManager::new(
                            engine,
                            ScratchpadSessionConfig::new(Duration::from_secs(60), 3, 4, 100, 128),
                        )
                        .unwrap(),
                    );
                    let server = AnalyticsMcp::new(
                        Arc::new(client),
                        manager,
                        CapabilityProfile::ReadOnly,
                        UpstreamTokenSource::RequestHeader,
                        "x-google-token".to_owned(),
                    );
                    serve_tls(build_app_with_quota(server, Some(quota))).await
                }
            };
            quota_replicas.push(make_replica(quota_a.clone()).await);
            quota_replicas.push(make_replica(quota_b.clone()).await);
            let health = quota_replicas[1].0.replace("/mcp", "/health");
            let ready = http.get(&health).send().await.unwrap();
            assert_eq!(ready.status(), StatusCode::OK);
            assert_eq!(
                ready.json::<serde_json::Value>().await.unwrap(),
                json!({"status": "ok"})
            );
            let unknown = quota_replicas[1].0.replace("/mcp", "/health/unknown");
            assert_eq!(
                http.get(unknown).send().await.unwrap().status(),
                StatusCode::NOT_FOUND
            );
            quota_a.fixture_prepare_window().await;
            let quota_call = |index: usize, subject: &str, google: &'static str| {
                call_at(
                    &quota_replicas[index].0,
                    signed_token(subject, "analytics:read"),
                    google,
                    "run_report",
                    report_args.clone(),
                )
            };

            let (first, second, third) = tokio::join!(
                quota_call(0, "quota-a", "fixture-google-a").send(),
                quota_call(1, "quota-a", "fixture-google-a").send(),
                quota_call(0, "quota-a", "fixture-google-a").send(),
            );
            let mut admitted = 0;
            for result in [first, second, third] {
                let response = result.unwrap();
                match response.status() {
                    StatusCode::OK => {
                        admitted += 1;
                        let body: serde_json::Value = response.json().await.unwrap();
                        assert!(body.to_string().contains("only-a"));
                    }
                    StatusCode::TOO_MANY_REQUESTS => {}
                    status => panic!("unexpected quota status: {status}"),
                }
            }
            assert_eq!(admitted, 2);
            let (first, second) = tokio::join!(
                quota_call(0, "quota-b", "fixture-google-b").send(),
                quota_call(1, "quota-b", "fixture-google-b").send(),
            );
            let mut admitted = 0;
            for result in [first, second] {
                let response = result.unwrap();
                match response.status() {
                    StatusCode::OK => {
                        admitted += 1;
                        let body: serde_json::Value = response.json().await.unwrap();
                        assert!(body.to_string().contains("only-b"));
                    }
                    StatusCode::TOO_MANY_REQUESTS => {}
                    status => panic!("unexpected quota status: {status}"),
                }
            }
            assert_eq!(admitted, 1);
            assert_eq!(report_calls.load(Ordering::SeqCst), 12);

            // A separate test process and fresh connection cannot reset the
            // budget. The executable and filter are fixed, not request inputs.
            let child = std::process::Command::new("/proc/self/exe")
                .args([
                    "--exact",
                    "distributed_quota::tests::child_observes_exhausted_budget",
                    "--ignored",
                ])
                .output()
                .unwrap();
            assert!(child.status.success());
            assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));

            quota_replicas[0].1.abort();
            let (restarted, restarted_task) = make_replica(PgQuota::fixture().await).await;
            let denied = call_at(
                &restarted,
                signed_token("quota-a", "analytics:read"),
                "fixture-google-a",
                "run_report",
                report_args.clone(),
            )
            .send()
            .await
            .unwrap();
            assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);

            // Scratchpad admission must share the same budget as reporting;
            // the independent roots must not expose another replica's state.
            let make_hosted_replica = |quota: Arc<PgQuota>, index: i32| {
                let mut server = hosted_template.clone();
                let build_app_with_quota = &build_app_with_quota;
                async move {
                    let engine: SharedScratchpadEngine = Arc::new(DuckDbEngine::new().unwrap());
                    server.scratchpad_sessions = Arc::new(
                        ScratchpadSessionManager::new(
                            engine,
                            ScratchpadSessionConfig::new(Duration::from_secs(60), 3, 4, 100, 128),
                        )
                        .unwrap(),
                    );
                    let template = server.hosted_scratchpad.as_ref().unwrap();
                    let mut verifier = HostedScratchpadVerifier {
                        client: template.client.clone(),
                        quota_project: template.quota_project.clone(),
                        max_sessions_per_principal: template.max_sessions_per_principal,
                        shard: None,
                        dispatch_fixture: true,
                    };
                    verifier
                        .claim_shard(quota.clone(), &server.scratchpad_sessions, index)
                        .await
                        .unwrap();
                    server.hosted_scratchpad = Some(Arc::new(verifier));
                    serve_tls(build_app_with_quota(server, Some(quota))).await
                }
            };
            // quota-a hashes to shard 1 and quota-b to shard 0.
            let (hosted_a, hosted_a_task) = make_hosted_replica(quota_a.clone(), 1).await;
            let (hosted_b, hosted_b_task) = make_hosted_replica(quota_b.clone(), 0).await;
            let invalid_policy = PgQuota::fixture().await;
            assert!(
                crate::distributed_quota::ScratchpadShard::claim(
                    invalid_policy,
                    1,
                    4,
                    1,
                    Duration::from_secs(60)
                )
                .await
                .is_err()
            );
            let duplicate = PgQuota::fixture().await;
            assert!(
                crate::distributed_quota::ScratchpadShard::claim(
                    duplicate,
                    1,
                    3,
                    1,
                    Duration::from_secs(60)
                )
                .await
                .is_err()
            );
            let hosted_token = signed_token("quota-a", "analytics:read");
            quota_a.fixture_start_new_window().await;
            let denied = call_at(
                &hosted_a,
                hosted_token.clone(),
                "fixture-google-a",
                "scratchpad_open_session",
                session.clone(),
            )
            .header("x-google-token", "fixture-google-b")
            .send()
            .await
            .unwrap();
            assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
            let opened = payload(call_at(
                &hosted_a,
                hosted_token.clone(),
                "fixture-google-a",
                "scratchpad_open_session",
                session.clone(),
            ))
            .await;
            assert_eq!(opened["ok"], true, "{opened}");
            let wrong_replica = call_at(
                &hosted_b,
                hosted_token.clone(),
                "fixture-google-a",
                "scratchpad_list_sessions",
                json!({}),
            )
            .send()
            .await
            .unwrap();
            assert_eq!(wrong_replica.status(), StatusCode::CONFLICT);
            assert_eq!(wrong_replica.headers()["x-ga4-scratchpad-shard"], "1");
            // A rotated credential cannot obtain a second session against
            // the same stable principal's local allocation.
            let rotated = payload(call_at(
                &hosted_a,
                hosted_token,
                "fixture-google-a-rotated",
                "scratchpad_open_session",
                session.clone(),
            ))
            .await;
            assert_eq!(rotated["ok"], false, "{rotated}");
            let other_principal = payload(call_at(
                &hosted_b,
                signed_token("quota-b", "analytics:read"),
                "fixture-google-b",
                "scratchpad_open_session",
                session.clone(),
            ))
            .await;
            assert_eq!(other_principal["ok"], true, "{other_principal}");
            assert_eq!(
                quota_call(1, "quota-c", "fixture-google-a")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::TOO_MANY_REQUESTS
            );

            quota_b.fixture_disconnect().await;
            let unavailable = call_at(
                &hosted_b,
                signed_token("quota-b", "analytics:read"),
                "fixture-google-b",
                "scratchpad_list_sessions",
                json!({}),
            )
            .send()
            .await
            .unwrap();
            assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
            // Replacement owns the same shard only after its old backend
            // loses the lock. A fresh private root cannot inherit old sessions.
            let replacement_quota = PgQuota::fixture().await;
            replacement_quota.fixture_start_new_window().await;
            let (replacement, replacement_task) = make_hosted_replica(replacement_quota, 0).await;
            let inventory = payload(call_at(
                &replacement,
                signed_token("quota-b", "analytics:read"),
                "fixture-google-b",
                "scratchpad_list_sessions",
                json!({}),
            ))
            .await;
            assert_eq!(inventory["ok"], true, "{inventory}");
            assert_eq!(inventory["data"]["returned"], 0);
            let old = call_at(
                &hosted_b,
                signed_token("quota-b", "analytics:read"),
                "fixture-google-b",
                "scratchpad_list_sessions",
                json!({}),
            )
            .send()
            .await
            .unwrap();
            assert_eq!(old.status(), StatusCode::SERVICE_UNAVAILABLE);
            replacement_task.abort();
            hosted_a_task.abort();
            hosted_b_task.abort();
            assert_eq!(
                http.get(health).send().await.unwrap().status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(
                quota_call(1, "quota-c", "fixture-google-a")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(report_calls.load(Ordering::SeqCst), 12);
            quota_replicas[1].1.abort();
            restarted_task.abort();
        }
        provider_task.abort();
        jwks_task.abort();
    }
}
