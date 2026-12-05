//! # Google Analytics API Client
//!
//! Thin adapter around Google Analytics Admin/Data REST endpoints.

use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::future::Future;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use google_cloud_auth::credentials::{AccessTokenCredentials, Builder};
use mcp_toolkit_auth::upstream_oauth::{
    RefreshTokenProvider, UpstreamOAuthError, google_authorized_user_adc_from_file,
};
use reqwest::header::{HeaderMap, HeaderValue, USER_AGENT};
use reqwest::{Client, Method, RequestBuilder, Url};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::{OnceCell, RwLock};

use crate::change_history::{ChangeHistoryArgs, project_event};
use crate::config::{
    Settings, UpstreamTokenSource, conventional_adc_credentials_path,
    conventional_cloudsdk_config_dir, server_adc_credentials_path, server_cloudsdk_config_dir,
};
use crate::error::AnalyticsError;
use mcp_toolkit_auth::provider_auth::{
    GoogleProviderAuthConfig, GoogleProviderAuthFailureKind, classify_google_provider_auth_error,
};

pub(crate) const ADMIN_API: &str = "analyticsadmin.googleapis.com";
pub(crate) const DATA_API: &str = "analyticsdata.googleapis.com";

/// A probe verifies an endpoint, not authorization for a specific property.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ApiProbeStatus {
    pub(crate) status: &'static str,
    pub(crate) optional: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) severity: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) code: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) hint: Option<&'static str>,
}

pub(crate) fn api_probe_status(
    result: Option<&Result<(), AnalyticsError>>,
    optional: bool,
) -> ApiProbeStatus {
    let mut probe = ApiProbeStatus {
        status: "not_checked",
        optional,
        severity: None,
        code: None,
        status_code: None,
        hint: None,
    };
    match result {
        None => {}
        Some(Ok(())) => probe.status = "verified",
        Some(Err(err)) => {
            probe.status = err.reason();
            probe.severity = Some(if optional { "warning" } else { "error" });
            probe.code = Some(err.code());
            probe.status_code = err.status_code();
            probe.hint = err.hint();
        }
    }
    probe
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum PropertyId {
    Number(u64),
    Text(String),
}

impl PropertyId {
    pub fn to_resource_name(&self) -> Result<String, AnalyticsError> {
        parse_resource_name(
            self,
            "property_id",
            "properties",
            "expected a number or 'properties/<number>'",
        )
    }
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum AccountId {
    Number(u64),
    Text(String),
}

impl AccountId {
    pub fn to_resource_name(&self) -> Result<String, AnalyticsError> {
        parse_resource_name(
            self,
            "account_id",
            "accounts",
            "expected a number or 'accounts/<number>'",
        )
    }
}

#[derive(Debug, Clone, Deserialize)]
struct OAuthClientSecretFile {
    #[serde(default)]
    installed: Option<OAuthClientConfig>,
    #[serde(default)]
    web: Option<OAuthClientConfig>,
}

#[derive(Debug, Clone, Deserialize)]
struct OAuthClientConfig {
    client_id: String,
    client_secret: String,
    #[serde(default)]
    token_uri: Option<String>,
}

#[derive(Debug, Clone)]
struct OAuthRefreshConfig {
    token_uri: String,
    client_id: String,
    client_secret: String,
    refresh_token: String,
}

#[derive(Debug, Deserialize)]
struct OAuthRefreshResponse {
    access_token: Option<String>,
    expires_in: Option<u64>,
    error: Option<String>,
    error_description: Option<String>,
}

#[derive(Debug, Clone)]
struct CachedAccessToken {
    value: String,
    refresh_after: Instant,
}

#[derive(Debug, Clone)]
enum UpstreamAuthMode {
    RequestHeaderOnly,
    Adc,
    AuthorizedUserAdcFile(PathBuf),
    OAuthRefresh(Arc<OAuthRefreshConfig>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthSource {
    RequestHeaderOnly,
    GoogleDefaultProviderChain,
    GoogleAuthorizedUserAdcFile,
    OAuthRefreshToken,
}

impl AuthSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RequestHeaderOnly => "request_header_only",
            Self::GoogleDefaultProviderChain => "google_default_provider_chain",
            Self::GoogleAuthorizedUserAdcFile => "google_authorized_user_adc_file",
            Self::OAuthRefreshToken => "oauth_refresh_token",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct PaginationOptions {
    pub page_size: Option<u32>,
    pub max_pages: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct RunReportRequest {
    pub property_id: PropertyId,
    pub date_ranges: Vec<Value>,
    pub dimensions: Vec<String>,
    pub metrics: Vec<String>,
    pub dimension_filter: Option<Value>,
    pub metric_filter: Option<Value>,
    pub order_bys: Option<Vec<Value>>,
    pub limit: Option<u64>,
    pub offset: Option<u64>,
    pub currency_code: Option<String>,
    pub return_property_quota: bool,
}

#[derive(Debug, Clone)]
pub struct RunConversionsReportRequest {
    pub property_id: PropertyId,
    pub date_ranges: Vec<Value>,
    pub dimensions: Vec<String>,
    pub metrics: Vec<String>,
    pub conversion_spec: Value,
    pub dimension_filter: Option<Value>,
    pub metric_filter: Option<Value>,
    pub order_bys: Option<Vec<Value>>,
    pub limit: Option<u64>,
    pub offset: Option<u64>,
    pub currency_code: Option<String>,
    pub return_property_quota: bool,
}

#[derive(Debug, Clone)]
pub struct RunFunnelReportRequest {
    pub property_id: PropertyId,
    pub funnel_steps: Vec<Value>,
    pub is_open_funnel: bool,
    pub date_ranges: Vec<Value>,
    pub funnel_breakdown: Option<Value>,
    pub funnel_next_action: Option<Value>,
    pub funnel_visualization_type: Option<String>,
    pub segments: Option<Vec<Value>>,
    pub dimension_filter: Option<Value>,
    pub limit: Option<u64>,
    pub return_property_quota: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RealtimeMinuteRange {
    /// Optional range name; must not use a reserved prefix.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Inclusive starting minute, 0–59; defaults to 29 when omitted.
    #[serde(alias = "startMinutesAgo", skip_serializing_if = "Option::is_none")]
    pub start_minutes_ago: Option<u64>,
    /// Inclusive ending minute, 0–59; defaults to 0 when omitted.
    #[serde(alias = "endMinutesAgo", skip_serializing_if = "Option::is_none")]
    pub end_minutes_ago: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct RunRealtimeReportRequest {
    pub property_id: PropertyId,
    pub dimensions: Vec<String>,
    pub metrics: Vec<String>,
    pub dimension_filter: Option<Value>,
    pub metric_filter: Option<Value>,
    pub order_bys: Option<Vec<Value>>,
    pub limit: Option<u64>,
    pub minute_ranges: Option<Vec<RealtimeMinuteRange>>,
    pub return_property_quota: bool,
}

#[derive(Debug, Clone)]
pub struct RunPivotReportRequest {
    pub property_id: PropertyId,
    pub date_ranges: Vec<Value>,
    pub dimensions: Vec<String>,
    pub metrics: Vec<String>,
    pub pivots: Vec<Value>,
    pub dimension_filter: Option<Value>,
    pub metric_filter: Option<Value>,
    pub order_bys: Option<Vec<Value>>,
    pub currency_code: Option<String>,
    pub keep_empty_rows: bool,
    pub return_property_quota: bool,
}

#[derive(Debug, Clone)]
pub struct BatchRunReportItemRequest {
    pub date_ranges: Vec<Value>,
    pub dimensions: Vec<String>,
    pub metrics: Vec<String>,
    pub dimension_filter: Option<Value>,
    pub metric_filter: Option<Value>,
    pub order_bys: Option<Vec<Value>>,
    pub limit: Option<u64>,
    pub offset: Option<u64>,
    pub currency_code: Option<String>,
    pub return_property_quota: bool,
}

#[derive(Debug, Clone)]
pub struct BatchRunReportsRequest {
    pub property_id: PropertyId,
    pub requests: Vec<BatchRunReportItemRequest>,
}

#[derive(Debug, Clone)]
pub struct RunAccessReportRequest {
    pub date_ranges: Vec<Value>,
    pub dimensions: Vec<String>,
    pub metrics: Vec<String>,
    pub dimension_filter: Option<Value>,
    pub metric_filter: Option<Value>,
    pub order_bys: Option<Vec<Value>>,
    pub offset: Option<u64>,
    pub limit: Option<u64>,
    pub time_zone: Option<String>,
}

#[cfg(test)]
pub(crate) type MutationFixtureRequests = Arc<std::sync::Mutex<Vec<reqwest::Request>>>;

#[derive(Clone)]
pub struct AnalyticsApiClient {
    http: Client,
    bigquery: Option<crate::bigquery::BigQueryExportClient>,
    mutation_http: Option<Client>,
    #[cfg(test)]
    mutation_fixture_requests: Option<MutationFixtureRequests>,
    #[cfg(test)]
    report_fixture_origin: Option<Url>,
    auth_mode: UpstreamAuthMode,
    token_source: UpstreamTokenSource,
    token_header: Arc<str>,
    token_provider: Arc<OnceCell<Arc<AccessTokenCredentials>>>,
    oauth_token_provider: Arc<OnceCell<Arc<RefreshTokenProvider>>>,
    cached_oauth_token: Arc<RwLock<Option<CachedAccessToken>>>,
    analytics_scope: Arc<str>,
    admin_base_url: Arc<str>,
    data_base_url: Arc<str>,
    quota_project: Option<Arc<str>>,
    max_page_size: u32,
    default_max_pages: u32,
}

tokio::task_local! {
    static REQUEST_ACCESS_TOKEN_OVERRIDE: Option<String>;
}

pub async fn with_request_access_token_override<F, T>(token: Option<String>, future: F) -> T
where
    F: Future<Output = T>,
{
    REQUEST_ACCESS_TOKEN_OVERRIDE.scope(token, future).await
}

impl AnalyticsApiClient {
    pub async fn from_settings(settings: &Settings) -> Result<Self, AnalyticsError> {
        Self::build(settings, false)
    }

    // Explicit local auth CLI diagnostics, never the MCP runtime.
    pub(crate) async fn from_settings_for_config_probe(
        settings: &Settings,
    ) -> Result<Self, AnalyticsError> {
        Self::build(settings, true)
    }

    fn build(settings: &Settings, allow_config_probe: bool) -> Result<Self, AnalyticsError> {
        let mut headers = HeaderMap::new();
        let user_agent = HeaderValue::from_str(&settings.user_agent).map_err(|err| {
            AnalyticsError::AuthBootstrap(format!("invalid user-agent value: {err}"))
        })?;
        headers.insert(USER_AGENT, user_agent);

        let http = Client::builder()
            .timeout(settings.http_timeout)
            .default_headers(headers)
            .build()
            .map_err(AnalyticsError::Transport)?;

        let bigquery = if settings.capability_profile == crate::config::CapabilityProfile::BigQuery
        {
            Some(crate::bigquery::BigQueryExportClient::from_env(
                settings.http_timeout,
            )?)
        } else {
            None
        };

        let mutation_http =
            if settings.capability_profile == crate::config::CapabilityProfile::Mutation {
                Some(
                    Client::builder()
                        .timeout(settings.http_timeout)
                        .https_only(true)
                        .redirect(reqwest::redirect::Policy::none())
                        .retry(reqwest::retry::never())
                        .build()
                        .map_err(AnalyticsError::Transport)?,
                )
            } else {
                None
            };

        let auth_mode = if settings.upstream_token_source == UpstreamTokenSource::RequestHeader
            && !allow_config_probe
        {
            UpstreamAuthMode::RequestHeaderOnly
        } else {
            select_auth_mode(settings)?
        };

        let quota_project = select_quota_project(
            settings.upstream_token_source,
            settings.quota_project.clone(),
            || adc_quota_project_id_for_auth_mode(&auth_mode, settings.shared_adc),
        );

        Ok(Self {
            http,
            bigquery,
            mutation_http,
            #[cfg(test)]
            mutation_fixture_requests: None,
            #[cfg(test)]
            report_fixture_origin: None,
            auth_mode,
            token_source: settings.upstream_token_source,
            token_header: settings.upstream_token_header.clone().into(),
            token_provider: Arc::new(OnceCell::new()),
            oauth_token_provider: Arc::new(OnceCell::new()),
            cached_oauth_token: Arc::new(RwLock::new(None)),
            analytics_scope: settings.analytics_scope.clone().into(),
            admin_base_url: settings.admin_base_url.trim_end_matches('/').into(),
            data_base_url: settings.data_base_url.clone().into(),
            quota_project: quota_project.as_deref().map(Arc::<str>::from),
            max_page_size: settings.max_page_size,
            default_max_pages: settings.max_pages,
        })
    }

    pub fn auth_source(&self) -> AuthSource {
        match &self.auth_mode {
            UpstreamAuthMode::RequestHeaderOnly => AuthSource::RequestHeaderOnly,
            UpstreamAuthMode::Adc => AuthSource::GoogleDefaultProviderChain,
            UpstreamAuthMode::AuthorizedUserAdcFile(_) => AuthSource::GoogleAuthorizedUserAdcFile,
            UpstreamAuthMode::OAuthRefresh(_) => AuthSource::OAuthRefreshToken,
        }
    }

    pub fn analytics_scope(&self) -> &str {
        self.analytics_scope.as_ref()
    }

    pub fn upstream_token_source(&self) -> UpstreamTokenSource {
        self.token_source
    }

    pub fn upstream_token_header(&self) -> &str {
        self.token_header.as_ref()
    }

    pub(crate) fn uses_official_google_origins(&self) -> bool {
        self.admin_base_url.as_ref() == "https://analyticsadmin.googleapis.com"
            && self.data_base_url.as_ref() == "https://analyticsdata.googleapis.com"
    }

    pub fn quota_project_configured(&self) -> bool {
        self.quota_project.is_some()
    }

    pub fn quota_project(&self) -> Option<&str> {
        self.quota_project.as_deref()
    }

    /// Verify the Data API without property discovery or Admin access.
    pub async fn verify_token(&self) -> Result<(), AnalyticsError> {
        self.probe_api(DATA_API, false).await
    }

    /// Verify configured credentials for CLI diagnostics in request-header mode.
    pub async fn verify_config_token(&self) -> Result<(), AnalyticsError> {
        self.probe_api(DATA_API, true).await
    }

    pub(crate) async fn probe_admin_api(
        &self,
        configured_only: bool,
    ) -> Result<(), AnalyticsError> {
        self.probe_api(ADMIN_API, configured_only).await
    }

    async fn probe_api(
        &self,
        api: &'static str,
        configured_only: bool,
    ) -> Result<(), AnalyticsError> {
        let token = if configured_only {
            self.configured_access_token().await?
        } else {
            self.access_token().await?
        };
        // Property 0 is Google's universal reporting metadata endpoint.
        // It needs no property-specific permission or Admin lookup.
        let url = if api == ADMIN_API {
            format!("{}/v1beta/accountSummaries?pageSize=1", self.admin_base_url)
        } else {
            format!("{}/v1beta/properties/0/metadata", self.data_base_url)
        };
        let mut request = self
            .http
            .request(Method::GET, parse_https_upstream_url(&url)?)
            .bearer_auth(token);
        if let Some(quota_project) = &self.quota_project {
            request = request.header("x-goog-user-project", quota_project.as_ref());
        }
        let response = self.send_json(api, request).await?;
        if !response.is_object() {
            return Err(AnalyticsError::Internal(format!(
                "Google API {api} probe returned no JSON object"
            )));
        }
        Ok(())
    }

    pub async fn get_account_summaries(
        &self,
        pagination: PaginationOptions,
    ) -> Result<Value, AnalyticsError> {
        self.collect_paginated(
            &format!("{}/v1beta/accountSummaries", self.admin_base_url),
            "accountSummaries",
            pagination,
        )
        .await
        .map(|(items, meta)| {
            json!({
                "account_summaries": items,
                "meta": meta,
            })
        })
    }

    pub async fn get_property_details(
        &self,
        property_id: &PropertyId,
    ) -> Result<Value, AnalyticsError> {
        let property = property_id.to_resource_name()?;
        self.get_json(
            ADMIN_API,
            &format!("{}/v1beta/{property}", self.admin_base_url),
            &[],
        )
        .await
    }

    pub(crate) async fn search_change_history_events(
        &self,
        args: &ChangeHistoryArgs,
    ) -> Result<Value, AnalyticsError> {
        if self.analytics_scope() != crate::config::ANALYTICS_EDIT_SCOPE {
            return Err(AnalyticsError::policy_denied(
                "read_only",
                "search_change_history_events",
            ));
        }
        let (account, mut body) = args.validated_request()?;
        let page_size = self.normalized_page_size(Some(args.page_size.unwrap_or(50)));
        let max_pages = self.normalized_max_pages(Some(args.max_pages.unwrap_or(1)));
        body.insert("pageSize".to_string(), json!(page_size));
        let url = format!(
            "{}/v1beta/{account}:searchChangeHistoryEvents",
            self.admin_base_url
        );
        let mut next = args.page_token.clone();
        let mut seen = HashSet::new();
        let mut events = Vec::new();
        let mut pages = 0;
        while pages < max_pages {
            if let Some(token) = &next {
                if !seen.insert(token.clone()) {
                    return Err(AnalyticsError::Internal(
                        "upstream repeated a change-history pagination token".to_string(),
                    ));
                }
                body.insert("pageToken".to_string(), json!(token));
            } else {
                body.remove("pageToken");
            }
            let response = self
                .post_json(ADMIN_API, &url, Value::Object(body.clone()))
                .await
                .map_err(|err| match err {
                    AnalyticsError::UpstreamApi { status, .. }
                    | AnalyticsError::GoogleApiFailure { status, .. } => {
                        AnalyticsError::UpstreamApi {
                            status,
                            message: change_history_rejection_message(status).to_string(),
                        }
                    }
                    other => other,
                })?;
            if !response.is_object() {
                return Err(AnalyticsError::Internal(
                    "invalid upstream change-history response".to_string(),
                ));
            }
            if let Some(rows) = response.get("changeHistoryEvents") {
                let rows = rows.as_array().ok_or_else(|| {
                    AnalyticsError::Internal("invalid upstream change-history rows".to_string())
                })?;
                if rows.len() > page_size as usize {
                    return Err(AnalyticsError::Internal(
                        "upstream change-history page exceeded requested size".to_string(),
                    ));
                }
                events.extend(rows.iter().map(|event| project_event(event, args)));
            }
            pages += 1;
            next = response
                .get("nextPageToken")
                .and_then(Value::as_str)
                .filter(|token| !token.trim().is_empty())
                .map(str::to_string);
            if next.is_none() {
                break;
            }
        }
        Ok(json!({
            "change_history_events": events,
            "meta": {
                "pages_fetched": pages,
                "page_size": page_size,
                "truncated": next.is_some(),
                "next_page_token": next,
                "actor_emails_included": args.include_actor_email,
                "resource_snapshots_included": args.include_resource_snapshots
            }
        }))
    }

    pub async fn get_account_data_sharing_settings(
        &self,
        account_id: &AccountId,
    ) -> Result<Value, AnalyticsError> {
        let account = account_id.to_resource_name()?;
        self.get_json(
            ADMIN_API,
            &format!(
                "{}/v1beta/{account}/dataSharingSettings",
                self.admin_base_url
            ),
            &[],
        )
        .await
    }

    pub async fn get_property_data_retention_settings(
        &self,
        property_id: &PropertyId,
    ) -> Result<Value, AnalyticsError> {
        let property = property_id.to_resource_name()?;
        self.get_json(
            ADMIN_API,
            &format!(
                "{}/v1beta/{property}/dataRetentionSettings",
                self.admin_base_url
            ),
            &[],
        )
        .await
    }

    pub async fn list_google_ads_links(
        &self,
        property_id: &PropertyId,
        pagination: PaginationOptions,
    ) -> Result<Value, AnalyticsError> {
        let property = property_id.to_resource_name()?;
        self.collect_paginated(
            &format!("{}/v1beta/{property}/googleAdsLinks", self.admin_base_url),
            "googleAdsLinks",
            pagination,
        )
        .await
        .map(|(items, meta)| {
            json!({
                "google_ads_links": items,
                "meta": meta,
            })
        })
    }

    pub async fn list_key_events(
        &self,
        property_id: &PropertyId,
        pagination: PaginationOptions,
    ) -> Result<Value, AnalyticsError> {
        let property = property_id.to_resource_name()?;
        self.collect_paginated(
            &format!("{}/v1beta/{property}/keyEvents", self.admin_base_url),
            "keyEvents",
            pagination,
        )
        .await
        .map(|(items, meta)| {
            json!({
                "key_events": items,
                "meta": meta,
            })
        })
    }

    pub(crate) async fn query_bigquery_export(
        &self,
        args: crate::bigquery::ExportQueryArgs,
    ) -> Result<Value, AnalyticsError> {
        let client = self
            .bigquery
            .as_ref()
            .filter(|_| {
                self.analytics_scope() == crate::config::BIGQUERY_EXPORT_SCOPE
                    && self.token_source == UpstreamTokenSource::Config
                    && self.admin_base_url.as_ref() == "https://analyticsadmin.googleapis.com"
            })
            .ok_or_else(|| {
                AnalyticsError::policy_denied("bigquery_disabled", "query_bigquery_export")
            })?;
        let plan = client.plan(args)?;
        let token = self.access_token().await?;
        client.query(plan, &token).await
    }

    pub async fn list_bigquery_links(
        &self,
        property_id: &PropertyId,
        pagination: PaginationOptions,
    ) -> Result<Value, AnalyticsError> {
        let property = property_id.to_resource_name()?;
        self.collect_paginated(
            &format!("{}/v1alpha/{property}/bigQueryLinks", self.admin_base_url),
            "bigqueryLinks",
            pagination,
        )
        .await
        .map(|(items, meta)| {
            json!({
                "bigquery_links": items,
                "meta": meta,
            })
        })
    }

    pub async fn list_property_annotations(
        &self,
        property_id: &PropertyId,
        pagination: PaginationOptions,
    ) -> Result<Value, AnalyticsError> {
        let property = property_id.to_resource_name()?;
        self.collect_paginated(
            &format!(
                "{}/v1alpha/{property}/reportingDataAnnotations",
                self.admin_base_url
            ),
            "reportingDataAnnotations",
            pagination,
        )
        .await
        .map(|(items, meta)| {
            json!({
                "reporting_data_annotations": items,
                "meta": meta,
            })
        })
    }

    pub async fn run_report(&self, request: RunReportRequest) -> Result<Value, AnalyticsError> {
        let property = request.property_id.to_resource_name()?;
        let payload = build_run_report_payload(
            request.date_ranges,
            request.dimensions,
            request.metrics,
            request.dimension_filter,
            request.metric_filter,
            request.order_bys,
            request.limit,
            request.offset,
            request.currency_code,
            request.return_property_quota,
        );

        self.post_json(
            DATA_API,
            &format!("{}/v1beta/{property}:runReport", self.data_base_url),
            Value::Object(payload),
        )
        .await
    }

    pub async fn run_conversions_report(
        &self,
        request: RunConversionsReportRequest,
    ) -> Result<Value, AnalyticsError> {
        let property = request.property_id.to_resource_name()?;
        let payload = build_run_conversions_report_payload(request);

        self.post_json(
            DATA_API,
            &format!("{}/v1alpha/{property}:runReport", self.data_base_url),
            Value::Object(payload),
        )
        .await
    }

    pub async fn run_funnel_report(
        &self,
        request: RunFunnelReportRequest,
    ) -> Result<Value, AnalyticsError> {
        let property = request.property_id.to_resource_name()?;
        let payload = build_run_funnel_report_payload(request);

        self.post_json(
            DATA_API,
            &format!("{}/v1alpha/{property}:runFunnelReport", self.data_base_url),
            Value::Object(payload),
        )
        .await
    }

    pub async fn check_report_compatibility(
        &self,
        property_id: &PropertyId,
        dimensions: &[String],
        metrics: &[String],
    ) -> Result<Value, AnalyticsError> {
        let property = property_id.to_resource_name()?;
        let payload = json!({
            "dimensions": dimensions
                .iter()
                .map(|name| json!({"name": name}))
                .collect::<Vec<_>>(),
            "metrics": metrics
                .iter()
                .map(|name| json!({"name": name}))
                .collect::<Vec<_>>(),
        });

        self.post_json(
            DATA_API,
            &format!(
                "{}/v1beta/{property}:checkCompatibility",
                self.data_base_url
            ),
            payload,
        )
        .await
    }

    pub async fn run_realtime_report(
        &self,
        request: RunRealtimeReportRequest,
    ) -> Result<Value, AnalyticsError> {
        let (url, payload) = build_run_realtime_report_request(&self.data_base_url, request)?;
        self.post_json(DATA_API, &url, payload).await
    }

    pub async fn run_pivot_report(
        &self,
        request: RunPivotReportRequest,
    ) -> Result<Value, AnalyticsError> {
        let property = request.property_id.to_resource_name()?;
        let mut payload = Map::new();
        payload.insert(
            "dimensions".to_string(),
            Value::Array(as_named_entries(&request.dimensions)),
        );
        payload.insert(
            "metrics".to_string(),
            Value::Array(as_named_entries(&request.metrics)),
        );
        payload.insert(
            "dateRanges".to_string(),
            Value::Array(
                request
                    .date_ranges
                    .into_iter()
                    .map(snake_to_camel_json)
                    .collect(),
            ),
        );
        payload.insert(
            "pivots".to_string(),
            Value::Array(
                request
                    .pivots
                    .into_iter()
                    .map(snake_to_camel_json)
                    .collect(),
            ),
        );
        payload.insert(
            "keepEmptyRows".to_string(),
            Value::Bool(request.keep_empty_rows),
        );
        payload.insert(
            "returnPropertyQuota".to_string(),
            Value::Bool(request.return_property_quota),
        );
        if let Some(filter) = request.dimension_filter {
            payload.insert("dimensionFilter".to_string(), snake_to_camel_json(filter));
        }
        if let Some(filter) = request.metric_filter {
            payload.insert("metricFilter".to_string(), snake_to_camel_json(filter));
        }
        if let Some(order_bys) = request.order_bys {
            payload.insert(
                "orderBys".to_string(),
                Value::Array(order_bys.into_iter().map(snake_to_camel_json).collect()),
            );
        }
        if let Some(currency_code) = request.currency_code {
            payload.insert(
                "currencyCode".to_string(),
                Value::String(currency_code.trim().to_string()),
            );
        }

        self.post_json(
            DATA_API,
            &format!("{}/v1beta/{property}:runPivotReport", self.data_base_url),
            Value::Object(payload),
        )
        .await
    }

    pub async fn batch_run_reports(
        &self,
        request: BatchRunReportsRequest,
    ) -> Result<Value, AnalyticsError> {
        let property = request.property_id.to_resource_name()?;
        let requests = request
            .requests
            .into_iter()
            .map(|item| {
                Value::Object(build_run_report_payload(
                    item.date_ranges,
                    item.dimensions,
                    item.metrics,
                    item.dimension_filter,
                    item.metric_filter,
                    item.order_bys,
                    item.limit,
                    item.offset,
                    item.currency_code,
                    item.return_property_quota,
                ))
            })
            .collect::<Vec<_>>();

        self.post_json(
            DATA_API,
            &format!("{}/v1beta/{property}:batchRunReports", self.data_base_url),
            json!({ "requests": requests }),
        )
        .await
    }

    pub async fn run_property_access_report(
        &self,
        property_id: &PropertyId,
        request: RunAccessReportRequest,
    ) -> Result<Value, AnalyticsError> {
        let property = property_id.to_resource_name()?;
        let payload = build_access_report_payload(request);
        self.post_json(
            ADMIN_API,
            &format!("{}/v1beta/{property}:runAccessReport", self.admin_base_url),
            Value::Object(payload),
        )
        .await
    }

    pub async fn run_account_access_report(
        &self,
        account_id: &AccountId,
        request: RunAccessReportRequest,
    ) -> Result<Value, AnalyticsError> {
        let account = account_id.to_resource_name()?;
        let payload = build_access_report_payload(request);
        self.post_json(
            ADMIN_API,
            &format!("{}/v1beta/{account}:runAccessReport", self.admin_base_url),
            Value::Object(payload),
        )
        .await
    }

    pub async fn get_custom_dimensions_and_metrics(
        &self,
        property_id: &PropertyId,
    ) -> Result<Value, AnalyticsError> {
        let property = property_id.to_resource_name()?;
        let metadata = self
            .get_json(
                DATA_API,
                &format!("{}/v1beta/{property}/metadata", self.data_base_url),
                &[],
            )
            .await?;

        let custom_dimensions = metadata
            .get("dimensions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|dimension| {
                dimension
                    .get("customDefinition")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            })
            .collect::<Vec<_>>();

        let custom_metrics = metadata
            .get("metrics")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|metric| {
                metric
                    .get("customDefinition")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            })
            .collect::<Vec<_>>();

        Ok(json!({
            "custom_dimensions": custom_dimensions,
            "custom_metrics": custom_metrics,
        }))
    }

    async fn collect_paginated(
        &self,
        url: &str,
        array_key: &str,
        pagination: PaginationOptions,
    ) -> Result<(Vec<Value>, Value), AnalyticsError> {
        let page_size = self.normalized_page_size(pagination.page_size);
        let max_pages = self.normalized_max_pages(pagination.max_pages);

        let mut pages_fetched = 0_u32;
        let mut next_page_token: Option<String> = None;
        let mut items: Vec<Value> = Vec::new();

        loop {
            let mut query = vec![("pageSize", page_size.to_string())];
            if let Some(token) = &next_page_token {
                query.push(("pageToken", token.clone()));
            }
            let payload = self.get_json(ADMIN_API, url, &query).await?;
            if let Some(rows) = payload.get(array_key).and_then(Value::as_array) {
                items.extend(rows.iter().cloned());
            }

            pages_fetched += 1;
            next_page_token = payload
                .get("nextPageToken")
                .and_then(Value::as_str)
                .map(str::to_string)
                .filter(|token| !token.trim().is_empty());

            if next_page_token.is_none() || pages_fetched >= max_pages {
                break;
            }
        }

        Ok((
            items,
            json!({
                "page_size": page_size,
                "pages_fetched": pages_fetched,
                "max_pages": max_pages,
                "next_page_token": next_page_token,
            }),
        ))
    }

    async fn get_json(
        &self,
        api: &'static str,
        url: &str,
        query: &[(&str, String)],
    ) -> Result<Value, AnalyticsError> {
        let token = self.access_token().await?;

        let url = parse_https_upstream_url(url)?;
        let mut request = self.http.request(Method::GET, url).bearer_auth(token);
        if let Some(quota_project) = &self.quota_project {
            request = request.header("x-goog-user-project", quota_project.as_ref());
        }
        if !query.is_empty() {
            request = request.query(query);
        }

        self.send_json(api, request).await
    }

    #[cfg(test)]
    pub(crate) fn install_mutation_fixture(&mut self, requests: MutationFixtureRequests) {
        assert!(self.mutation_http.is_some());
        self.mutation_fixture_requests = Some(requests);
    }

    pub(crate) async fn apply_approved_mutation(
        &self,
        approved: crate::mutations::ApprovedMutation,
    ) -> Result<Value, AnalyticsError> {
        let plan = approved.into_plan();
        let client = self
            .mutation_http
            .as_ref()
            .filter(|_| {
                self.analytics_scope() == crate::config::ANALYTICS_EDIT_SCOPE
                    && self.token_source == UpstreamTokenSource::Config
                    && self.admin_base_url.as_ref() == "https://analyticsadmin.googleapis.com"
            })
            .ok_or_else(|| AnalyticsError::policy_denied("mutation_disabled", &plan.tool))?;
        // Unit-test-only dispatch replaces credential resolution and network I/O,
        // after the same capability, scope and fixed-origin checks as production.
        #[cfg(test)]
        if let Some(requests) = &self.mutation_fixture_requests {
            return dispatch_mutation(
                client,
                &plan,
                "fixture-only",
                self.quota_project.as_deref(),
                |builder| {
                    requests.lock().unwrap().push(builder.build().unwrap());
                    let name = format!("{}/{}/456", plan.parent, plan.collection);
                    std::future::ready(Ok(json!({"name":name})))
                },
            )
            .await;
        }
        let token = self.access_token().await?;
        dispatch_mutation(
            client,
            &plan,
            &token,
            self.quota_project.as_deref(),
            mutation_response,
        )
        .await
    }

    async fn post_json(
        &self,
        api: &'static str,
        url: &str,
        body: Value,
    ) -> Result<Value, AnalyticsError> {
        let token = self.access_token().await?;

        let url = parse_https_upstream_url(url)?;
        let mut request = self
            .http
            .request(Method::POST, url)
            .bearer_auth(token)
            .json(&body);
        if let Some(quota_project) = &self.quota_project {
            request = request.header("x-goog-user-project", quota_project.as_ref());
        }

        self.send_json(api, request).await
    }

    #[cfg(test)]
    pub(crate) fn install_report_fixture(&mut self, origin: &str) {
        let origin = Url::parse(origin).unwrap();
        assert_eq!(origin.scheme(), "http");
        assert_eq!(origin.host_str(), Some("127.0.0.1"));
        assert!(origin.port().is_some());
        self.report_fixture_origin = Some(origin);
        self.http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
    }

    async fn send_json(
        &self,
        api: &'static str,
        request: RequestBuilder,
    ) -> Result<Value, AnalyticsError> {
        #[cfg(test)]
        let response = if let Some(origin) = &self.report_fixture_origin {
            let mut request = request.build().map_err(AnalyticsError::Transport)?;
            let url = request.url();
            assert_eq!(url.scheme(), "https");
            assert_eq!(url.host_str(), Some("analyticsdata.googleapis.com"));
            assert_eq!(request.method(), Method::POST);
            assert_eq!(url.path(), "/v1beta/properties/42:runReport");
            let mut destination = origin.clone();
            destination.set_path(url.path());
            destination.set_query(url.query());
            *request.url_mut() = destination;
            // Execute only the explicitly installed loopback fixture.
            self.http.execute(request).await
        } else {
            request.send().await
        }
        .map_err(AnalyticsError::Transport)?;
        #[cfg(not(test))]
        let response = request.send().await.map_err(AnalyticsError::Transport)?;
        let status = response.status();
        let bytes = response.bytes().await.map_err(AnalyticsError::Transport)?;

        if !status.is_success() {
            let message = String::from_utf8_lossy(&bytes).trim().to_string();
            if let Some(error) = classify_api_failure(api, status.as_u16(), &message) {
                return Err(error);
            }
            return Err(AnalyticsError::UpstreamApi {
                status: status.as_u16(),
                message: if message.is_empty() {
                    "no upstream response body".to_string()
                } else {
                    clip_message(message)
                },
            });
        }

        if bytes.is_empty() {
            return Ok(Value::Null);
        }

        serde_json::from_slice(&bytes).map_err(AnalyticsError::UpstreamJson)
    }

    fn normalized_page_size(&self, requested: Option<u32>) -> u32 {
        requested
            .unwrap_or(self.max_page_size)
            .clamp(1, self.max_page_size.max(1))
    }

    fn normalized_max_pages(&self, requested: Option<u32>) -> u32 {
        requested
            .unwrap_or(self.default_max_pages)
            .clamp(1, self.default_max_pages.max(1))
    }

    async fn token_provider(&self) -> Result<Arc<AccessTokenCredentials>, AnalyticsError> {
        let provider = self
            .token_provider
            .get_or_try_init(|| async {
                match &self.auth_mode {
                    UpstreamAuthMode::RequestHeaderOnly => Err(
                        AnalyticsError::missing_request_access_token(self.token_header.to_string()),
                    ),
                    UpstreamAuthMode::Adc => Builder::default()
                        .with_scopes(self.analytics_scope.split_whitespace())
                        .build_access_token_credentials()
                        .map(Arc::new)
                        .map_err(|_| {
                            AnalyticsError::AuthBootstrap(
                                "Google application default credentials initialization failed"
                                    .to_string(),
                            )
                        }),
                    UpstreamAuthMode::AuthorizedUserAdcFile(_) => Err(
                        AnalyticsError::AuthBootstrap(
                            "server-specific authorized-user ADC is handled by the toolkit refresh-token provider".to_string(),
                        ),
                    ),
                    UpstreamAuthMode::OAuthRefresh(_) => Err(AnalyticsError::AuthBootstrap(
                        "OAuth refresh-token auth is handled by the refresh-token path".to_string(),
                    )),
                }
            })
            .await?;
        Ok(provider.clone())
    }

    async fn authorized_user_adc_provider(
        &self,
    ) -> Result<Option<Arc<RefreshTokenProvider>>, AnalyticsError> {
        if let Some(provider) = self.oauth_token_provider.get() {
            return Ok(Some(provider.clone()));
        }

        let UpstreamAuthMode::AuthorizedUserAdcFile(path) = &self.auth_mode else {
            return Err(AnalyticsError::AuthBootstrap(
                "authorized-user ADC provider requested for a non-ADC auth mode".to_string(),
            ));
        };

        let scopes = self
            .analytics_scope
            .split_whitespace()
            .map(str::to_string)
            .collect();
        let adc = match google_authorized_user_adc_from_file(path, scopes) {
            Ok(adc) => adc,
            Err(err) if google_adc_file_missing(&err) => return Ok(None),
            Err(err) => {
                return Err(AnalyticsError::AuthBootstrap(format!(
                    "failed to load authorized-user ADC at '{}': {err}",
                    path.display()
                )));
            }
        };
        let provider = Arc::new(
            RefreshTokenProvider::new(adc.into_refresh_config()).map_err(|err| {
                AnalyticsError::AuthBootstrap(format!("invalid authorized-user ADC: {err}"))
            })?,
        );
        let provider = self
            .oauth_token_provider
            .get_or_init(|| async { provider })
            .await;
        Ok(Some(provider.clone()))
    }

    async fn access_token(&self) -> Result<String, AnalyticsError> {
        let request_token_raw = REQUEST_ACCESS_TOKEN_OVERRIDE
            .try_with(Clone::clone)
            .ok()
            .flatten();
        let request_token = parse_request_token_header_value(
            request_token_raw.as_deref(),
            self.token_header.as_ref(),
        )?;

        match self.token_source {
            UpstreamTokenSource::Config => self.configured_access_token().await,
            UpstreamTokenSource::RequestHeader => request_token.ok_or_else(|| {
                AnalyticsError::missing_request_access_token(self.token_header.to_string())
            }),
            UpstreamTokenSource::RequestHeaderOrConfig => {
                if let Some(token) = request_token {
                    Ok(token)
                } else {
                    self.configured_access_token().await
                }
            }
        }
    }

    async fn configured_access_token(&self) -> Result<String, AnalyticsError> {
        match &self.auth_mode {
            UpstreamAuthMode::RequestHeaderOnly => Err(
                AnalyticsError::missing_request_access_token(self.token_header.to_string()),
            ),
            UpstreamAuthMode::Adc => {
                let provider = self.token_provider().await?;
                let token = provider.access_token().await.map_err(|_| {
                    AnalyticsError::TokenProvider("Google ADC token acquisition failed".to_string())
                })?;
                validate_adc_access_token(token.token)
            }
            UpstreamAuthMode::AuthorizedUserAdcFile(path) => {
                let provider = self.authorized_user_adc_provider().await?.ok_or_else(|| {
                    AnalyticsError::AuthBootstrap(format!(
                        "server-specific GA4 ADC file was not found at '{}'; run `ga4-mcp auth login` or set GOOGLE_ANALYTICS_MCP_SHARED_ADC=true to intentionally use conventional shared ADC",
                        path.display()
                    ))
                })?;
                let token = provider
                    .access_token()
                    .await
                    .map_err(|err| AnalyticsError::AuthBootstrap(err.to_string()))?;
                Ok(token.expose_secret().to_string())
            }
            UpstreamAuthMode::OAuthRefresh(config) => {
                if let Some(cached) = self.cached_oauth_token.read().await.as_ref() {
                    if Instant::now() < cached.refresh_after {
                        return Ok(cached.value.clone());
                    }
                }

                let mut writer = self.cached_oauth_token.write().await;
                if let Some(cached) = writer.as_ref() {
                    if Instant::now() < cached.refresh_after {
                        return Ok(cached.value.clone());
                    }
                }

                let token = self.refresh_oauth_access_token(config.as_ref()).await?;
                *writer = Some(token.clone());
                Ok(token.value)
            }
        }
    }

    async fn refresh_oauth_access_token(
        &self,
        config: &OAuthRefreshConfig,
    ) -> Result<CachedAccessToken, AnalyticsError> {
        let response = self
            .http
            .request(Method::POST, &config.token_uri)
            .form(&[
                ("client_id", config.client_id.as_str()),
                ("client_secret", config.client_secret.as_str()),
                ("refresh_token", config.refresh_token.as_str()),
                ("grant_type", "refresh_token"),
            ])
            .send()
            .await
            .map_err(AnalyticsError::Transport)?;

        let status = response.status();
        let bytes = response.bytes().await.map_err(AnalyticsError::Transport)?;
        let parsed: OAuthRefreshResponse = serde_json::from_slice(&bytes).map_err(|err| {
            AnalyticsError::AuthBootstrap(format!("failed to parse OAuth token response: {err}"))
        })?;

        if !status.is_success() {
            let error = parsed
                .error
                .as_deref()
                .unwrap_or("unknown_error")
                .to_string();
            let detail = parsed
                .error_description
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    clip_message(String::from_utf8_lossy(&bytes).trim().to_string())
                });
            return Err(AnalyticsError::AuthBootstrap(format!(
                "oauth refresh exchange failed with status {} ({error}): {detail}",
                status.as_u16()
            )));
        }

        let Some(access_token) = parsed.access_token else {
            return Err(AnalyticsError::AuthBootstrap(
                "oauth refresh exchange succeeded without access_token".to_string(),
            ));
        };
        let expires_in = parsed.expires_in.unwrap_or(3600);
        let refresh_in = expires_in.saturating_sub(60).max(1);
        Ok(CachedAccessToken {
            value: access_token,
            refresh_after: Instant::now() + Duration::from_secs(refresh_in),
        })
    }
}

// Do not echo provider messages: change-history errors can include actor email
// filters or sensitive configuration data. Retain useful status-level guidance.
async fn dispatch_mutation<F, Fut>(
    client: &Client,
    plan: &crate::mutations::MutationPlan,
    token: &str,
    quota_project: Option<&str>,
    mut dispatch: F,
) -> Result<Value, AnalyticsError>
where
    F: FnMut(RequestBuilder) -> Fut,
    Fut: Future<Output = Result<Value, AnalyticsError>>,
{
    let url = format!(
        "https://analyticsadmin.googleapis.com/{}/{}/{}",
        plan.version, plan.parent, plan.collection
    );
    let mut request = client.post(&url).bearer_auth(token).json(&plan.body);
    if let Some(project) = quota_project {
        request = request.header("x-goog-user-project", project);
    }
    // No retry or redirect: a transport failure after submission is ambiguous.
    let created =
        dispatch(request)
            .await
            .map_err(|err| AnalyticsError::MutationOutcomeUnknown {
                status: err.status_code(),
            })?;
    let prefix = format!("{}/{}/", plan.parent, plan.collection);
    let name = created
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| {
            name.strip_prefix(&prefix).is_some_and(|id| {
                !id.is_empty()
                    && id.len() <= 128
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            })
        })
        .ok_or(AnalyticsError::MutationOutcomeUnknown { status: None })?;
    let mut readback = client
        .get(format!(
            "https://analyticsadmin.googleapis.com/{}/{}",
            plan.version, name
        ))
        .bearer_auth(token);
    if let Some(project) = quota_project {
        readback = readback.header("x-goog-user-project", project);
    }
    let verified = match dispatch(readback).await {
        Ok(value) if value.get("name").and_then(Value::as_str) == Some(name) => Some(value),
        _ => None,
    };
    // Never convert a successful POST into a retryable create error merely
    // because the readback failed. Return the exact created resource.
    Ok(json!({
        "resource_name": name,
        "created": created,
        "readback_verified": verified.is_some(),
        "readback": verified,
        "retry_safe": false
    }))
}

async fn mutation_response(request: RequestBuilder) -> Result<Value, AnalyticsError> {
    const MAX_RESPONSE_BYTES: usize = 256 * 1024;
    let mut response = request.send().await.map_err(|_| {
        AnalyticsError::Internal(
            "GA4 mutation outcome may be uncertain; inspect the resource before retrying"
                .to_string(),
        )
    })?;
    let status = response.status();
    if !status.is_success() {
        return Err(AnalyticsError::UpstreamApi {
            status: status.as_u16(),
            message: "Google rejected or did not confirm the operation; inspect before retrying"
                .to_string(),
        });
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| {
        AnalyticsError::Internal(
            "GA4 response interrupted; inspect the resource before retrying".to_string(),
        )
    })? {
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(AnalyticsError::Internal(
                "GA4 response exceeded the mutation response bound; inspect before retrying"
                    .to_string(),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| {
        AnalyticsError::Internal(
            "GA4 returned an invalid response; inspect the resource before retrying".to_string(),
        )
    })
}

fn change_history_rejection_message(status: u16) -> &'static str {
    match status {
        400 => "Google rejected the change-history filters or page token",
        401 => "Google rejected the access token; authenticate again",
        403 => "Google denied account access or the analytics.edit scope",
        404 => "Google could not find the requested account or property",
        429 => "Google change-history quota exhausted; retry with backoff",
        500..=599 => "Google change-history service unavailable; retry with backoff",
        _ => "change-history request rejected by Google",
    }
}

/// Reuse the toolkit's Google auth classifier; retain provider-specific
/// remediation here without exposing arbitrary upstream authorization bodies.
fn classify_api_failure(api: &'static str, status: u16, body: &str) -> Option<AnalyticsError> {
    if status != 401 && status != 403 && status != 429 && status < 500 {
        return None;
    }
    let config =
        GoogleProviderAuthConfig::new("Google Analytics API", vec![]).with_api_service_name(api);
    let diagnostic = classify_google_provider_auth_error(status, body, &config);
    let quota_denied = serde_json::from_str::<Value>(body).ok().is_some_and(|v| {
        v.pointer("/error/details")
            .and_then(Value::as_array)
            .is_some_and(|details| {
                details.iter().any(|detail| {
                    detail.get("domain").and_then(Value::as_str) == Some("googleapis.com")
                        && detail.get("reason").and_then(Value::as_str)
                            == Some("USER_PROJECT_DENIED")
                })
            })
    });
    let (reason, message, hint) = if status == 429 {
        (
            "rate_limited",
            "rate limit exceeded",
            "Retry with bounded exponential backoff.",
        )
    } else if status >= 500 {
        (
            "upstream_unavailable",
            "upstream unavailable",
            "Retry with bounded exponential backoff.",
        )
    } else if quota_denied {
        (
            "quota_project_denied",
            "quota project permission denied",
            "Check serviceusage.services.use on the quota project and use the correct Google identity.",
        )
    } else {
        match diagnostic.kind {
            GoogleProviderAuthFailureKind::ApiDisabled => (
                "api_disabled",
                "API disabled (SERVICE_DISABLED)",
                if api == ADMIN_API {
                    "Enable analyticsadmin.googleapis.com only for administrative reads. For reporting, use run_report with an explicit property ID or get_custom_dimensions_and_metrics. Admin settings and access reports have no Data API equivalent."
                } else {
                    "Enable analyticsdata.googleapis.com on the quota project."
                },
            ),
            GoogleProviderAuthFailureKind::MissingScope => (
                "missing_scope",
                "insufficient authentication scopes",
                "Reauthorize the existing analytics.readonly scope; do not add broader scopes.",
            ),
            GoogleProviderAuthFailureKind::MissingQuotaProject => (
                "missing_quota_project",
                "local ADC requires a quota project",
                "Configure the quota project and serviceusage.services.use permission.",
            ),
            GoogleProviderAuthFailureKind::PermissionDenied => (
                "permission_denied",
                "permission denied",
                if api == ADMIN_API {
                    "Check account/property permissions and quota project IAM. Access reports require the Administrator role. For reporting, try run_report with an explicit property ID or get_custom_dimensions_and_metrics; these do not require Admin API access."
                } else {
                    "Check GA4 property permissions, quota project IAM and OAuth scope."
                },
            ),
            _ => (
                "authentication_failed",
                "authentication or authorization failed",
                "Check the configured Google identity and read-only OAuth credentials.",
            ),
        }
    };
    Some(AnalyticsError::GoogleApiFailure {
        api,
        status,
        reason,
        message,
        hint,
    })
}

fn parse_https_upstream_url(raw: &str) -> Result<Url, AnalyticsError> {
    let url = Url::parse(raw).map_err(|err| AnalyticsError::InvalidArgument {
        field: "upstream_url",
        message: format!("invalid upstream URL: {err}"),
    })?;
    // Actual HTTP fixtures are restricted to loopback in test builds.
    // Production retains the unconditional HTTPS requirement.
    #[cfg(test)]
    if url.scheme() == "http" && url.host_str() == Some("127.0.0.1") {
        return Ok(url);
    }
    if url.scheme() != "https" {
        return Err(AnalyticsError::InvalidArgument {
            field: "upstream_url",
            message: "upstream Google API URL must use https".to_string(),
        });
    }
    Ok(url)
}

fn select_auth_mode(settings: &Settings) -> Result<UpstreamAuthMode, AnalyticsError> {
    match (
        settings.oauth_client_secret_json.as_deref(),
        settings.oauth_refresh_token.as_deref(),
    ) {
        (Some(client_secret_path), Some(refresh_token)) => {
            return Ok(UpstreamAuthMode::OAuthRefresh(Arc::new(
                parse_oauth_refresh_config(client_secret_path, refresh_token)?,
            )));
        }
        (None, None) => {}
        _ => {
            return Err(AnalyticsError::AuthBootstrap(
                "GOOGLE_ANALYTICS_MCP_OAUTH_CLIENT_SECRET_JSON and GOOGLE_ANALYTICS_MCP_OAUTH_REFRESH_TOKEN must both be set or both be unset; refusing to fall back to ADC with partial OAuth configuration".to_string(),
            ));
        }
    }

    if env::var_os("GOOGLE_APPLICATION_CREDENTIALS").is_some() || settings.shared_adc {
        return Ok(UpstreamAuthMode::Adc);
    }

    if let Some(path) = server_adc_credentials_path() {
        return Ok(UpstreamAuthMode::AuthorizedUserAdcFile(path));
    }

    Err(AnalyticsError::AuthBootstrap(
        "failed to determine the GA4-specific ADC path; set HOME/XDG_CONFIG_HOME on Unix or APPDATA on Windows, or set GOOGLE_ANALYTICS_MCP_SHARED_ADC=true to intentionally use conventional shared ADC".to_string(),
    ))
}

fn google_adc_file_missing(err: &UpstreamOAuthError) -> bool {
    matches!(
        err,
        UpstreamOAuthError::Io { source, .. } if source.kind() == ErrorKind::NotFound
    )
}

fn parse_oauth_refresh_config(
    client_secret_json_path: &str,
    refresh_token: &str,
) -> Result<OAuthRefreshConfig, AnalyticsError> {
    let raw = fs::read_to_string(client_secret_json_path).map_err(|err| {
        AnalyticsError::AuthBootstrap(format!(
            "failed to read OAuth client secret JSON at '{client_secret_json_path}': {err}"
        ))
    })?;
    let parsed: OAuthClientSecretFile = serde_json::from_str(&raw).map_err(|err| {
        AnalyticsError::AuthBootstrap(format!(
            "invalid OAuth client secret JSON at '{client_secret_json_path}': {err}"
        ))
    })?;
    let client = parsed.installed.or(parsed.web).ok_or_else(|| {
        AnalyticsError::AuthBootstrap(
            "OAuth client secret JSON must contain either 'installed' or 'web' object".to_string(),
        )
    })?;

    let client_id = client.client_id.trim();
    if client_id.is_empty() {
        return Err(AnalyticsError::AuthBootstrap(
            "OAuth client secret JSON is missing client_id".to_string(),
        ));
    }
    let client_secret = client.client_secret.trim();
    if client_secret.is_empty() {
        return Err(AnalyticsError::AuthBootstrap(
            "OAuth client secret JSON is missing client_secret".to_string(),
        ));
    }
    let token_uri = client
        .token_uri
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("https://oauth2.googleapis.com/token");
    validate_oauth_token_uri(token_uri)?;

    Ok(OAuthRefreshConfig {
        token_uri: token_uri.to_string(),
        client_id: client_id.to_string(),
        client_secret: client_secret.to_string(),
        refresh_token: refresh_token.to_string(),
    })
}

fn clip_message(message: String) -> String {
    const MAX_LEN: usize = 1_024;
    if message.len() <= MAX_LEN {
        return message;
    }
    let mut end = MAX_LEN;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &message[..end])
}

fn validate_oauth_token_uri(token_uri: &str) -> Result<(), AnalyticsError> {
    let parsed = Url::parse(token_uri).map_err(|err| {
        AnalyticsError::AuthBootstrap(format!(
            "invalid OAuth token_uri '{token_uri}' in GOOGLE_ANALYTICS_MCP_OAUTH_CLIENT_SECRET_JSON: {err}"
        ))
    })?;
    if parsed.scheme() != "https" {
        return Err(AnalyticsError::AuthBootstrap(format!(
            "OAuth token_uri '{token_uri}' must use https"
        )));
    }

    let host = parsed.host_str().unwrap_or("");
    let path = parsed.path().trim_end_matches('/');
    let allowed = (host == "oauth2.googleapis.com" && path == "/token")
        || (host == "accounts.google.com" && path == "/o/oauth2/token");
    if !allowed {
        return Err(AnalyticsError::AuthBootstrap(format!(
            "OAuth token_uri '{token_uri}' must be one of https://oauth2.googleapis.com/token or https://accounts.google.com/o/oauth2/token"
        )));
    }
    Ok(())
}

pub(crate) fn parse_request_token_header_value(
    raw_value: Option<&str>,
    header_name: &str,
) -> Result<Option<String>, AnalyticsError> {
    let Some(value) = raw_value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    normalize_request_token_value(value, header_name)
        .map(Some)
        .map_err(|message| AnalyticsError::malformed_request_access_token(header_name, message))
}

fn validate_adc_access_token(token: String) -> Result<String, AnalyticsError> {
    if token.is_empty() || !token.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
        return Err(AnalyticsError::TokenProvider(
            "Google ADC returned an invalid access token".to_string(),
        ));
    }
    Ok(token)
}

fn normalize_request_token_value(raw_value: &str, header_name: &str) -> Result<String, String> {
    if let Some(stripped) = strip_bearer_scheme(raw_value) {
        let token = stripped.trim();
        if token.is_empty() {
            return Err("Bearer token is empty".to_string());
        }
        return Ok(token.to_string());
    }

    if raw_value.chars().any(char::is_whitespace) {
        if header_name.eq_ignore_ascii_case("authorization") {
            return Err(
                "authorization header must use 'Bearer <token>' or a compact token value"
                    .to_string(),
            );
        }
        return Err("token header must be a compact token or use Bearer scheme".to_string());
    }

    Ok(raw_value.to_string())
}

fn strip_bearer_scheme(value: &str) -> Option<&str> {
    let (scheme, rest) = value.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        Some(rest)
    } else {
        None
    }
}

fn as_named_entries(values: &[String]) -> Vec<Value> {
    values
        .iter()
        .map(|name| json!({"name": name.trim()}))
        .collect()
}

fn as_access_named_entries(values: &[String], field_name: &'static str) -> Vec<Value> {
    values
        .iter()
        .map(|name| {
            let mut entry = Map::new();
            entry.insert(
                field_name.to_string(),
                Value::String(name.trim().to_string()),
            );
            Value::Object(entry)
        })
        .collect()
}

fn build_run_report_payload(
    date_ranges: Vec<Value>,
    dimensions: Vec<String>,
    metrics: Vec<String>,
    dimension_filter: Option<Value>,
    metric_filter: Option<Value>,
    order_bys: Option<Vec<Value>>,
    limit: Option<u64>,
    offset: Option<u64>,
    currency_code: Option<String>,
    return_property_quota: bool,
) -> Map<String, Value> {
    let mut payload = Map::new();
    payload.insert(
        "dimensions".to_string(),
        Value::Array(as_named_entries(&dimensions)),
    );
    payload.insert(
        "metrics".to_string(),
        Value::Array(as_named_entries(&metrics)),
    );
    payload.insert(
        "dateRanges".to_string(),
        Value::Array(
            date_ranges
                .into_iter()
                .map(snake_to_camel_json)
                .collect::<Vec<_>>(),
        ),
    );
    payload.insert(
        "returnPropertyQuota".to_string(),
        Value::Bool(return_property_quota),
    );
    if let Some(filter) = dimension_filter {
        payload.insert("dimensionFilter".to_string(), snake_to_camel_json(filter));
    }
    if let Some(filter) = metric_filter {
        payload.insert("metricFilter".to_string(), snake_to_camel_json(filter));
    }
    if let Some(order_bys) = order_bys {
        payload.insert(
            "orderBys".to_string(),
            Value::Array(order_bys.into_iter().map(snake_to_camel_json).collect()),
        );
    }
    if let Some(limit) = limit {
        payload.insert("limit".to_string(), Value::String(limit.to_string()));
    }
    if let Some(offset) = offset {
        payload.insert("offset".to_string(), Value::String(offset.to_string()));
    }
    if let Some(currency_code) = currency_code {
        payload.insert(
            "currencyCode".to_string(),
            Value::String(currency_code.trim().to_string()),
        );
    }
    payload
}

pub(crate) fn build_run_conversions_report_payload(
    request: RunConversionsReportRequest,
) -> Map<String, Value> {
    let mut payload = build_run_report_payload(
        request.date_ranges,
        request.dimensions,
        request.metrics,
        request.dimension_filter,
        request.metric_filter,
        request.order_bys,
        request.limit,
        request.offset,
        request.currency_code,
        request.return_property_quota,
    );
    payload.insert(
        "conversionSpec".to_string(),
        snake_to_camel_json(request.conversion_spec),
    );
    payload
}

pub(crate) fn build_run_funnel_report_payload(
    request: RunFunnelReportRequest,
) -> Map<String, Value> {
    let mut payload = Map::new();
    payload.insert(
        "funnel".to_string(),
        json!({
            "isOpenFunnel": request.is_open_funnel,
            "steps": request
                .funnel_steps
                .into_iter()
                .enumerate()
                .map(|(index, step)| normalize_funnel_step(step, index))
                .collect::<Vec<_>>(),
        }),
    );
    payload.insert(
        "returnPropertyQuota".to_string(),
        Value::Bool(request.return_property_quota),
    );
    if !request.date_ranges.is_empty() {
        payload.insert(
            "dateRanges".to_string(),
            Value::Array(
                request
                    .date_ranges
                    .into_iter()
                    .map(snake_to_camel_json)
                    .collect(),
            ),
        );
    }
    if let Some(funnel_breakdown) = request.funnel_breakdown {
        payload.insert(
            "funnelBreakdown".to_string(),
            snake_to_camel_json(funnel_breakdown),
        );
    }
    if let Some(funnel_next_action) = request.funnel_next_action {
        payload.insert(
            "funnelNextAction".to_string(),
            snake_to_camel_json(funnel_next_action),
        );
    }
    if let Some(funnel_visualization_type) = request.funnel_visualization_type {
        payload.insert(
            "funnelVisualizationType".to_string(),
            Value::String(funnel_visualization_type),
        );
    }
    if let Some(segments) = request.segments {
        payload.insert(
            "segments".to_string(),
            Value::Array(segments.into_iter().map(snake_to_camel_json).collect()),
        );
    }
    if let Some(dimension_filter) = request.dimension_filter {
        payload.insert(
            "dimensionFilter".to_string(),
            snake_to_camel_json(dimension_filter),
        );
    }
    if let Some(limit) = request.limit {
        payload.insert("limit".to_string(), Value::String(limit.to_string()));
    }
    payload
}

pub(crate) fn normalize_funnel_step(step: Value, index: usize) -> Value {
    let Value::Object(mut step) = step else {
        return snake_to_camel_json(step);
    };
    step.entry("name".to_string())
        .or_insert_with(|| Value::String(format!("Step {}", index + 1)));
    if let Some(event) = step.remove("event") {
        step.insert(
            "filter_expression".to_string(),
            json!({
                "funnel_event_filter": {
                    "event_name": event,
                }
            }),
        );
    }
    snake_to_camel_json(Value::Object(step))
}

fn build_access_report_payload(request: RunAccessReportRequest) -> Map<String, Value> {
    let mut payload = Map::new();
    payload.insert(
        "dateRanges".to_string(),
        Value::Array(
            request
                .date_ranges
                .into_iter()
                .map(snake_to_camel_json)
                .collect::<Vec<_>>(),
        ),
    );
    payload.insert(
        "dimensions".to_string(),
        Value::Array(as_access_named_entries(
            &request.dimensions,
            "dimensionName",
        )),
    );
    payload.insert(
        "metrics".to_string(),
        Value::Array(as_access_named_entries(&request.metrics, "metricName")),
    );
    if let Some(filter) = request.dimension_filter {
        payload.insert("dimensionFilter".to_string(), snake_to_camel_json(filter));
    }
    if let Some(filter) = request.metric_filter {
        payload.insert("metricFilter".to_string(), snake_to_camel_json(filter));
    }
    if let Some(order_bys) = request.order_bys {
        payload.insert(
            "orderBys".to_string(),
            Value::Array(order_bys.into_iter().map(snake_to_camel_json).collect()),
        );
    }
    if let Some(offset) = request.offset {
        payload.insert("offset".to_string(), Value::String(offset.to_string()));
    }
    if let Some(limit) = request.limit {
        payload.insert("limit".to_string(), Value::String(limit.to_string()));
    }
    if let Some(time_zone) = request.time_zone {
        payload.insert(
            "timeZone".to_string(),
            Value::String(time_zone.trim().to_string()),
        );
    }
    payload
}

trait NumericResourceId {
    fn numeric_value(&self) -> Option<u64>;
    fn text_value(&self) -> Option<&str>;
}

impl NumericResourceId for PropertyId {
    fn numeric_value(&self) -> Option<u64> {
        match self {
            Self::Number(value) => Some(*value),
            Self::Text(_) => None,
        }
    }

    fn text_value(&self) -> Option<&str> {
        match self {
            Self::Number(_) => None,
            Self::Text(value) => Some(value),
        }
    }
}

impl NumericResourceId for AccountId {
    fn numeric_value(&self) -> Option<u64> {
        match self {
            Self::Number(value) => Some(*value),
            Self::Text(_) => None,
        }
    }

    fn text_value(&self) -> Option<&str> {
        match self {
            Self::Number(_) => None,
            Self::Text(value) => Some(value),
        }
    }
}

fn parse_resource_name<T: NumericResourceId>(
    value: &T,
    field_name: &'static str,
    resource_prefix: &'static str,
    expected_message: &'static str,
) -> Result<String, AnalyticsError> {
    if let Some(number) = value.numeric_value() {
        return Ok(format!("{resource_prefix}/{number}"));
    }
    let Some(raw) = value.text_value() else {
        return Err(AnalyticsError::invalid(field_name, expected_message));
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AnalyticsError::invalid(field_name, "must not be empty"));
    }
    if let Ok(number) = trimmed.parse::<u64>() {
        return Ok(format!("{resource_prefix}/{number}"));
    }
    if let Some(rest) = trimmed.strip_prefix(&format!("{resource_prefix}/")) {
        if let Ok(number) = rest.parse::<u64>() {
            return Ok(format!("{resource_prefix}/{number}"));
        }
    }
    Err(AnalyticsError::invalid(field_name, expected_message))
}

pub(crate) fn snake_to_camel_json(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let converted = map
                .into_iter()
                .map(|(key, value)| (snake_key_to_camel(&key), snake_to_camel_json(value)))
                .collect::<Map<String, Value>>();
            Value::Object(converted)
        }
        Value::Array(values) => Value::Array(values.into_iter().map(snake_to_camel_json).collect()),
        other => other,
    }
}

// Normalize the provider's optional ranges before constructing any HTTP request.
// Property-specific eligibility for minutes 30–59 is left to Google.
fn normalize_realtime_minute_ranges(
    ranges: Vec<RealtimeMinuteRange>,
) -> Result<Vec<Value>, AnalyticsError> {
    if ranges.len() > 2 {
        return Err(AnalyticsError::invalid(
            "minute_ranges",
            "at most two minute ranges are allowed",
        ));
    }
    ranges
        .into_iter()
        .map(|range| {
            let start = range.start_minutes_ago.unwrap_or(29);
            let end = range.end_minutes_ago.unwrap_or(0);
            if start > 59 || end > 59 {
                return Err(AnalyticsError::invalid(
                    "minute_ranges",
                    "minute offsets must be integers between 0 and 59",
                ));
            }
            if start < end {
                return Err(AnalyticsError::invalid(
                    "minute_ranges",
                    "start_minutes_ago must be greater than or equal to end_minutes_ago",
                ));
            }
            if let Some(name) = &range.name {
                if name.trim().is_empty()
                    || name.len() > 256
                    || name.starts_with("date_range_")
                    || name.starts_with("RESERVED_")
                {
                    return Err(AnalyticsError::invalid(
                        "minute_ranges",
                        "range name must be nonblank, at most 256 bytes and not reserved",
                    ));
                }
            }

            serde_json::to_value(range)
                .map(snake_to_camel_json)
                .map_err(|_| AnalyticsError::invalid("minute_ranges", "invalid range"))
        })
        .collect()
}

fn build_run_realtime_report_request(
    data_base_url: &str,
    request: RunRealtimeReportRequest,
) -> Result<(String, Value), AnalyticsError> {
    let property = request.property_id.to_resource_name()?;
    let mut payload = Map::new();
    payload.insert(
        "dimensions".to_string(),
        Value::Array(as_named_entries(&request.dimensions)),
    );
    payload.insert(
        "metrics".to_string(),
        Value::Array(as_named_entries(&request.metrics)),
    );
    payload.insert(
        "returnPropertyQuota".to_string(),
        Value::Bool(request.return_property_quota),
    );
    if let Some(filter) = request.dimension_filter {
        payload.insert("dimensionFilter".to_string(), snake_to_camel_json(filter));
    }
    if let Some(filter) = request.metric_filter {
        payload.insert("metricFilter".to_string(), snake_to_camel_json(filter));
    }
    if let Some(order_bys) = request.order_bys {
        payload.insert(
            "orderBys".to_string(),
            Value::Array(order_bys.into_iter().map(snake_to_camel_json).collect()),
        );
    }
    if let Some(ranges) = request.minute_ranges {
        let ranges = normalize_realtime_minute_ranges(ranges)?;
        if !ranges.is_empty() {
            payload.insert("minuteRanges".to_string(), Value::Array(ranges));
        }
    }
    if let Some(limit) = request.limit {
        payload.insert("limit".to_string(), Value::String(limit.to_string()));
    }

    Ok((
        format!("{data_base_url}/v1beta/{property}:runRealtimeReport"),
        Value::Object(payload),
    ))
}

fn snake_key_to_camel(key: &str) -> String {
    if !key.contains('_') {
        return key.to_string();
    }
    let mut out = String::with_capacity(key.len());
    let mut uppercase_next = false;
    for ch in key.chars() {
        if ch == '_' {
            uppercase_next = true;
            continue;
        }
        if uppercase_next {
            out.push(ch.to_ascii_uppercase());
            uppercase_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

pub(crate) fn sort_object(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut ordered = BTreeMap::new();
            for (key, value) in map {
                ordered.insert(key, sort_object(value));
            }
            Value::Object(ordered.into_iter().collect())
        }
        Value::Array(values) => Value::Array(values.into_iter().map(sort_object).collect()),
        other => other,
    }
}

// Request-only credentials must never inherit an unrelated local ADC quota project.
fn select_quota_project(
    token_source: UpstreamTokenSource,
    configured: Option<String>,
    adc: impl FnOnce() -> Option<String>,
) -> Option<String> {
    configured.or_else(|| {
        if token_source == UpstreamTokenSource::RequestHeader {
            None
        } else {
            adc()
        }
    })
}

fn adc_quota_project_id_for_auth_mode(
    auth_mode: &UpstreamAuthMode,
    shared_adc: bool,
) -> Option<String> {
    let path = match auth_mode {
        UpstreamAuthMode::AuthorizedUserAdcFile(path) => Some(path.clone()),
        UpstreamAuthMode::Adc if shared_adc => conventional_adc_credentials_path(),
        UpstreamAuthMode::Adc
        | UpstreamAuthMode::RequestHeaderOnly
        | UpstreamAuthMode::OAuthRefresh(_) => None,
    }?;
    let raw = read_adc_file(&path)?;
    parse_adc_quota_project_id(&raw)
}

fn parse_adc_quota_project_id(raw: &str) -> Option<String> {
    serde_json::from_str::<Value>(raw)
        .ok()?
        .get("quota_project_id")?
        .as_str()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn read_adc_file(path: &std::path::Path) -> Option<String> {
    let root = server_adc_credentials_path()
        .filter(|candidate| candidate == path)
        .and_then(|_| server_cloudsdk_config_dir())
        .or_else(|| {
            conventional_adc_credentials_path()
                .filter(|candidate| candidate == path)
                .and_then(|_| conventional_cloudsdk_config_dir())
        })?;
    let root = root.canonicalize().ok()?;
    let path = path.canonicalize().ok()?;
    if !path.starts_with(root) || !path.is_file() {
        return None;
    }
    fs::read_to_string(path).ok()
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    #[tokio::test]
    async fn mutation_dispatch_fixture_checks_exact_google_requests() {
        use crate::mutations::{AnnotationArgs, CustomDimensionArgs, KeyEventArgs};

        let annotation: AnnotationArgs = serde_json::from_value(json!({
            "property_id": 123, "title": "Release", "color": "BLUE",
            "start_date": "2026-11-27"
        }))
        .unwrap();
        let dimension: CustomDimensionArgs = serde_json::from_value(json!({
            "property_id": 123, "parameter_name": "campaign_code",
            "display_name": "Campaign code", "scope": "EVENT"
        }))
        .unwrap();
        let event: KeyEventArgs = serde_json::from_value(json!({
            "property_id": 123, "event_name": "purchase",
            "counting_method": "ONCE_PER_EVENT"
        }))
        .unwrap();
        let cases = [
            (
                annotation.plan().unwrap(),
                "v1alpha/reportingDataAnnotations",
                json!({"title":"Release","color":"BLUE","annotationDate":{"year":2026,"month":11,"day":27}}),
            ),
            (
                dimension.plan().unwrap(),
                "v1beta/customDimensions",
                json!({"parameterName":"campaign_code","displayName":"Campaign code","scope":"EVENT"}),
            ),
            (
                event.plan().unwrap(),
                "v1beta/keyEvents",
                json!({"eventName":"purchase","countingMethod":"ONCE_PER_EVENT"}),
            ),
        ];
        let client = Client::new();
        for (plan, endpoint, expected_body) in cases {
            let (version, collection) = endpoint.split_once('/').unwrap();
            let name = format!("properties/123/{collection}/456");
            let mut calls = 0;
            let result = dispatch_mutation(
                &client,
                &plan,
                "fixture-only",
                Some("fixture-project"),
                |builder| {
                    let request = builder.build().unwrap();
                    calls += 1;
                    assert_eq!(request.url().scheme(), "https");
                    assert_eq!(
                        request.url().host_str(),
                        Some("analyticsadmin.googleapis.com")
                    );
                    assert_eq!(request.headers()["authorization"], "Bearer fixture-only");
                    assert_eq!(request.headers()["x-goog-user-project"], "fixture-project");
                    if calls == 1 {
                        assert_eq!(request.method(), Method::POST);
                        assert_eq!(
                            request.url().path(),
                            format!("/{version}/properties/123/{collection}")
                        );
                        let body = request.body().unwrap().as_bytes().unwrap();
                        assert_eq!(
                            serde_json::from_slice::<Value>(body).unwrap(),
                            expected_body
                        );
                    } else {
                        assert_eq!(calls, 2);
                        assert_eq!(request.method(), Method::GET);
                        assert_eq!(request.url().path(), format!("/{version}/{name}"));
                        assert!(request.body().is_none());
                    }
                    std::future::ready(Ok(json!({"name":name})))
                },
            )
            .await
            .unwrap();
            assert_eq!(calls, 2);
            assert_eq!(result["resource_name"], name);
            assert_eq!(result["readback_verified"], true);
            assert_eq!(result["retry_safe"], false);
        }
    }

    #[tokio::test]
    async fn mutation_dispatch_fixture_never_retries_or_reads_untrusted_names() {
        let args: crate::mutations::KeyEventArgs = serde_json::from_value(json!({
            "property_id": 123, "event_name": "purchase",
            "counting_method": "ONCE_PER_EVENT"
        }))
        .unwrap();
        let plan = args.plan().unwrap();
        let client = Client::new();
        for name in [
            None,
            Some("properties/999/keyEvents/456"),
            Some("properties/123/keyEvents/../456"),
            Some("properties/123/keyEvents/456?x=y"),
        ] {
            let mut calls = 0;
            let result = dispatch_mutation(&client, &plan, "fixture-only", None, |builder| {
                calls += 1;
                assert_eq!(builder.build().unwrap().method(), Method::POST);
                std::future::ready(match name {
                    Some(name) => Ok(json!({"name":name})),
                    None => Err(AnalyticsError::Internal("fixture interruption".into())),
                })
            })
            .await;
            let error = result.unwrap_err();
            assert_eq!(error.code(), "MUTATION_OUTCOME_UNKNOWN");
            assert_eq!(calls, 1);
        }
        for status in [429, 500, 503] {
            let mut calls = 0;
            let error = dispatch_mutation(&client, &plan, "fixture-only", None, |builder| {
                calls += 1;
                assert_eq!(builder.build().unwrap().method(), Method::POST);
                std::future::ready(Err(AnalyticsError::UpstreamApi {
                    status,
                    message: "fixture provider rejection".into(),
                }))
            })
            .await
            .unwrap_err();
            assert_eq!(calls, 1);
            let payload = crate::contract::error(error, 0).structured_content.unwrap();
            assert_eq!(payload["ok"], false);
            assert_eq!(payload["error"]["code"], "MUTATION_OUTCOME_UNKNOWN");
            assert_eq!(payload["error"]["reason"], "mutation_outcome_unknown");
            assert_eq!(payload["error"]["status_code"], status);
            assert_eq!(payload["error"]["detail"], "retry_safe=false");
            assert!(
                payload["error"]["hint"]
                    .as_str()
                    .unwrap()
                    .starts_with("Do not automatically resubmit.")
            );
        }
        let mut calls = 0;
        let result = dispatch_mutation(&client, &plan, "fixture-only", None, |builder| {
            calls += 1;
            let request = builder.build().unwrap();
            std::future::ready(if request.method() == Method::POST {
                Ok(json!({"name":"properties/123/keyEvents/456"}))
            } else {
                Err(AnalyticsError::Internal("fixture readback failure".into()))
            })
        })
        .await
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(result["readback_verified"], false);
        assert_eq!(result["retry_safe"], false);
        assert_eq!(result["resource_name"], "properties/123/keyEvents/456");
    }

    #[test]
    fn google_api_failure_classifies_structured_permissions_and_quota() {
        for (status, reason, expected) in [
            (403, "SERVICE_DISABLED", "api_disabled"),
            (403, "ACCESS_TOKEN_SCOPE_INSUFFICIENT", "missing_scope"),
            (403, "USER_PROJECT_DENIED", "quota_project_denied"),
            (403, "OTHER", "permission_denied"),
            (429, "OTHER", "rate_limited"),
            (503, "OTHER", "upstream_unavailable"),
        ] {
            let body = json!({
                "error": {
                    "details": [{"domain": "googleapis.com", "reason": reason}],
                    "message": "private upstream details"
                }
            })
            .to_string();
            let err = classify_api_failure(ADMIN_API, status, &body).unwrap();
            assert_eq!(err.reason(), expected);
            assert!(!err.to_string().contains("private upstream details"));
            assert_eq!(err.status_code(), Some(status));
        }
    }

    #[test]
    fn property_id_accepts_numeric_and_prefixed_values() {
        let plain = PropertyId::Text("1234".to_string())
            .to_resource_name()
            .expect("plain digits should parse");
        assert_eq!(plain, "properties/1234");

        let prefixed = PropertyId::Text("properties/5678".to_string())
            .to_resource_name()
            .expect("prefixed value should parse");
        assert_eq!(prefixed, "properties/5678");

        let numeric = PropertyId::Number(9012)
            .to_resource_name()
            .expect("numeric value should parse");
        assert_eq!(numeric, "properties/9012");
    }

    #[test]
    fn property_id_rejects_invalid_values() {
        let err = PropertyId::Text("props/1".to_string())
            .to_resource_name()
            .expect_err("invalid prefix should fail");
        assert_eq!(err.code(), "INVALID_PARAMS");
    }

    #[test]
    fn account_id_accepts_numeric_and_prefixed_values() {
        let plain = AccountId::Text("1234".to_string())
            .to_resource_name()
            .expect("plain digits should parse");
        assert_eq!(plain, "accounts/1234");

        let prefixed = AccountId::Text("accounts/5678".to_string())
            .to_resource_name()
            .expect("prefixed value should parse");
        assert_eq!(prefixed, "accounts/5678");

        let numeric = AccountId::Number(9012)
            .to_resource_name()
            .expect("numeric value should parse");
        assert_eq!(numeric, "accounts/9012");
    }

    #[test]
    fn snake_to_camel_json_converts_nested_keys() {
        let raw = json!({
            "date_ranges": [
                { "start_date": "2025-01-01", "end_date": "2025-01-31" }
            ],
            "dimension_filter": {
                "and_group": {
                    "expressions": [
                        { "field_name": "eventName" }
                    ]
                }
            }
        });

        let converted = snake_to_camel_json(raw);
        assert!(converted.get("dateRanges").is_some());
        assert!(
            converted
                .get("dimensionFilter")
                .and_then(|v| v.get("andGroup"))
                .is_some()
        );
    }

    #[test]
    fn realtime_minute_ranges_normalize_and_reject_invalid_values() {
        let normalize = |input: Vec<Value>| -> Result<Vec<Value>, AnalyticsError> {
            let ranges = serde_json::from_value(Value::Array(input))
                .map_err(|_| AnalyticsError::invalid("minute_ranges", "invalid range shape"))?;
            normalize_realtime_minute_ranges(ranges)
        };
        let ranges = normalize(vec![
            json!({"name": "recent", "start_minutes_ago": 9, "end_minutes_ago": 0}),
            json!({"startMinutesAgo": 59, "endMinutesAgo": 30}),
        ])
        .expect("valid ranges");
        assert_eq!(
            ranges,
            vec![
                json!({"name": "recent", "startMinutesAgo": 9, "endMinutesAgo": 0}),
                json!({"startMinutesAgo": 59, "endMinutesAgo": 30}),
            ]
        );
        for invalid in [
            vec![json!({}), json!({}), json!({})],
            vec![json!(null)],
            vec![json!({"start_minutes_ago": -1})],
            vec![json!({"start_minutes_ago": 60})],
            vec![json!({"start_minutes_ago": 0, "end_minutes_ago": 1})],
            vec![json!({"start_minutes_ago": 10, "startMinutesAgo": 10})],
            vec![json!({"name": "date_range_0"})],
            vec![json!({"unknown": true})],
            vec![json!({"start_minutes_ago": "5"})],
            vec![json!({"endMinutesAgo": 1.5})],
            vec![json!({"name": 123})],
        ] {
            assert!(normalize(invalid).is_err());
        }
    }

    #[test]
    fn realtime_minute_ranges_are_sent_to_provider() {
        let (_, payload) = build_run_realtime_report_request(
            "https://analyticsdata.googleapis.com",
            RunRealtimeReportRequest {
                property_id: PropertyId::Number(1234),
                dimensions: vec!["country".to_string()],
                metrics: vec!["activeUsers".to_string()],
                dimension_filter: None,
                metric_filter: None,
                order_bys: None,
                limit: Some(10),
                minute_ranges: Some(vec![RealtimeMinuteRange {
                    name: None,
                    start_minutes_ago: Some(4),
                    end_minutes_ago: Some(0),
                }]),
                return_property_quota: true,
            },
        )
        .expect("valid request");
        assert_eq!(
            payload["minuteRanges"],
            json!([{"startMinutesAgo": 4, "endMinutesAgo": 0}])
        );
        assert!(payload.get("offset").is_none());
    }

    #[test]
    fn realtime_request_matches_google_schema_without_offset() {
        let (url, payload) = build_run_realtime_report_request(
            "https://analyticsdata.googleapis.com",
            RunRealtimeReportRequest {
                property_id: PropertyId::Number(1234),
                dimensions: vec!["eventName".to_string()],
                metrics: vec!["eventCount".to_string()],
                dimension_filter: Some(json!({
                    "filter": {
                        "field_name": "eventName",
                        "string_filter": { "match_type": "EXACT", "value": "page_view" }
                    }
                })),
                metric_filter: None,
                order_bys: None,
                limit: Some(25),
                minute_ranges: None,
                return_property_quota: true,
            },
        )
        .expect("provider request should build");

        assert_eq!(
            url,
            "https://analyticsdata.googleapis.com/v1beta/properties/1234:runRealtimeReport"
        );
        assert_eq!(
            payload,
            json!({
                "dimensions": [{ "name": "eventName" }],
                "metrics": [{ "name": "eventCount" }],
                "dimensionFilter": {
                    "filter": {
                        "fieldName": "eventName",
                        "stringFilter": { "matchType": "EXACT", "value": "page_view" }
                    }
                },
                "limit": "25",
                "returnPropertyQuota": true
            })
        );
        assert!(payload.get("offset").is_none());
    }

    #[test]
    fn build_run_funnel_report_payload_normalizes_simple_event_steps() {
        let payload = build_run_funnel_report_payload(RunFunnelReportRequest {
            property_id: PropertyId::Number(1234),
            funnel_steps: vec![json!({
                "event": "page_view",
                "is_directly_followed_by": false,
            })],
            is_open_funnel: true,
            date_ranges: vec![json!({
                "start_date": "7daysAgo",
                "end_date": "yesterday",
            })],
            funnel_breakdown: Some(json!({
                "breakdown_dimension": { "name": "deviceCategory" },
                "limit": "10",
            })),
            funnel_next_action: Some(json!({
                "next_action_dimension": { "name": "eventName" },
                "limit": "5",
            })),
            funnel_visualization_type: Some("TRENDED_FUNNEL".to_string()),
            segments: Some(vec![json!({
                "name": "Readers",
                "session_segment": {},
            })]),
            dimension_filter: Some(json!({
                "filter": {
                    "field_name": "country",
                    "string_filter": { "value": "Australia" },
                }
            })),
            limit: Some(200),
            return_property_quota: true,
        });

        assert_eq!(payload["funnel"]["isOpenFunnel"], json!(true));
        assert_eq!(payload["funnel"]["steps"][0]["name"], json!("Step 1"));
        assert_eq!(
            payload["funnel"]["steps"][0]["filterExpression"]["funnelEventFilter"]["eventName"],
            json!("page_view")
        );
        assert_eq!(
            payload["funnel"]["steps"][0]["isDirectlyFollowedBy"],
            json!(false)
        );
        assert!(payload["funnel"]["steps"][0].get("event").is_none());
        assert_eq!(payload["dateRanges"][0]["startDate"], json!("7daysAgo"));
        assert_eq!(
            payload["funnelBreakdown"]["breakdownDimension"]["name"],
            json!("deviceCategory")
        );
        assert_eq!(
            payload["funnelNextAction"]["nextActionDimension"]["name"],
            json!("eventName")
        );
        assert_eq!(payload["funnelVisualizationType"], json!("TRENDED_FUNNEL"));
        assert_eq!(payload["segments"][0]["sessionSegment"], json!({}));
        assert_eq!(payload["limit"], json!("200"));
    }

    #[test]
    fn build_run_funnel_report_payload_preserves_full_filter_expression() {
        let payload = build_run_funnel_report_payload(RunFunnelReportRequest {
            property_id: PropertyId::Number(1234),
            funnel_steps: vec![json!({
                "name": "Organic visitor",
                "filter_expression": {
                    "funnel_field_filter": {
                        "field_name": "firstUserMedium",
                        "string_filter": {
                            "match_type": "CONTAINS",
                            "value": "organic",
                        }
                    }
                }
            })],
            is_open_funnel: false,
            date_ranges: Vec::new(),
            funnel_breakdown: None,
            funnel_next_action: None,
            funnel_visualization_type: None,
            segments: None,
            dimension_filter: None,
            limit: None,
            return_property_quota: false,
        });

        assert_eq!(
            payload["funnel"]["steps"][0]["filterExpression"]["funnelFieldFilter"]["fieldName"],
            json!("firstUserMedium")
        );
        assert!(payload.get("dateRanges").is_none());
    }

    #[test]
    fn build_conversion_report_payload_uses_v1alpha_conversion_spec_shape() {
        let payload = build_run_conversions_report_payload(RunConversionsReportRequest {
            property_id: PropertyId::Number(1234),
            date_ranges: vec![json!({
                "start_date": "2026-04-01",
                "end_date": "2026-04-30",
            })],
            dimensions: vec!["campaignName".to_string()],
            metrics: vec!["allConversionsByConversionDate".to_string()],
            conversion_spec: json!({
                "conversion_actions": ["conversionActions/1234"],
                "attribution_model": "DATA_DRIVEN",
            }),
            dimension_filter: None,
            metric_filter: None,
            order_bys: None,
            limit: Some(100),
            offset: Some(0),
            currency_code: None,
            return_property_quota: false,
        });

        assert_eq!(
            payload["conversionSpec"]["conversionActions"][0],
            json!("conversionActions/1234")
        );
        assert_eq!(
            payload["conversionSpec"]["attributionModel"],
            json!("DATA_DRIVEN")
        );
        assert_eq!(payload["dateRanges"][0]["startDate"], json!("2026-04-01"));
    }

    #[test]
    fn parse_oauth_refresh_config_accepts_installed_client_secret_json() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after unix epoch")
            .as_nanos();
        let path = test_fixture_path(&format!("ga4-oauth-client-{nonce}.json"));
        let json = r#"{
            "installed": {
                "client_id": "client-id.apps.googleusercontent.com",
                "client_secret": "super-secret",
                "token_uri": "https://oauth2.googleapis.com/token"
            }
        }"#;
        std::fs::write(&path, json).expect("fixture should write");
        let config = parse_oauth_refresh_config(
            path.to_str().expect("temp path should be utf8"),
            "refresh-token-value",
        )
        .expect("config should parse");
        assert_eq!(config.client_id, "client-id.apps.googleusercontent.com");
        assert_eq!(config.client_secret, "super-secret");
        assert_eq!(config.refresh_token, "refresh-token-value");
        assert_eq!(config.token_uri, "https://oauth2.googleapis.com/token");
    }

    #[test]
    fn parse_oauth_refresh_config_rejects_missing_installed_or_web_object() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after unix epoch")
            .as_nanos();
        let path = test_fixture_path(&format!("ga4-oauth-client-invalid-{nonce}.json"));
        std::fs::write(&path, r#"{"client_id":"abc"}"#).expect("fixture should write");
        let err = parse_oauth_refresh_config(
            path.to_str().expect("temp path should be utf8"),
            "refresh-token-value",
        )
        .expect_err("missing installed/web should fail");
        assert!(err.to_string().contains("installed"));
    }

    #[test]
    fn parse_oauth_refresh_config_rejects_non_google_token_uri() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after unix epoch")
            .as_nanos();
        let path = test_fixture_path(&format!("ga4-oauth-client-bad-uri-{nonce}.json"));
        std::fs::write(
            &path,
            r#"{"installed":{"client_id":"client","client_secret":"secret","token_uri":"https://evil.test/token"}}"#,
        )
        .expect("fixture should write");
        let err = parse_oauth_refresh_config(
            path.to_str().expect("temp path should be utf8"),
            "refresh-token-value",
        )
        .expect_err("non-google token uri should fail");
        assert!(err.to_string().contains("must be one of"));
    }

    fn test_fixture_path(name: &str) -> PathBuf {
        let root = PathBuf::from("target").join("ga4-mcp-test-fixtures");
        std::fs::create_dir_all(&root).expect("fixture root should be writable");
        root.join(name)
    }

    #[tokio::test]
    async fn request_only_runtime_never_loads_or_probes_configured_credentials() {
        let absent = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let settings = Settings {
            analytics_scope: crate::config::DEFAULT_ANALYTICS_SCOPE.to_owned(),
            admin_base_url: "https://analyticsadmin.googleapis.com".to_owned(),
            data_base_url: "https://analyticsdata.googleapis.com".to_owned(),
            http_timeout: Duration::from_secs(1),
            max_page_size: 10,
            max_pages: 1,
            user_agent: "ga4-request-only-fixture".to_owned(),
            oauth_client_secret_json: Some(absent.to_string_lossy().into_owned()),
            oauth_refresh_token: Some("offline-fixture-only".to_owned()),
            upstream_token_source: UpstreamTokenSource::RequestHeader,
            upstream_token_header: "x-google-token".to_owned(),
            quota_project: None,
            shared_adc: true,
            scratchpad_session_ttl: Duration::from_secs(60),
            scratchpad_max_sessions: 1,
            scratchpad_max_tables_per_session: 1,
            scratchpad_max_rows_per_session: 10,
            scratchpad_max_memory_mb: 128,
            scratchpad_query_timeout: Duration::from_secs(1),
            scratchpad_max_sql_bytes: 4096,
            capability_profile: crate::config::CapabilityProfile::ReadOnly,
            print_tools: false,
            print_tool_schema: false,
            command: None,
        };

        let client = AnalyticsApiClient::from_settings(&settings).await.unwrap();
        assert_eq!(client.auth_source(), AuthSource::RequestHeaderOnly);
        assert_eq!(client.quota_project(), None);
        assert!(client.verify_config_token().await.is_err());
        assert!(client.access_token().await.is_err());
        assert!(client.token_provider.get().is_none());
        assert!(client.oauth_token_provider.get().is_none());
        assert!(client.cached_oauth_token.read().await.is_none());

        // Explicit local diagnostics still detect broken configured OAuth.
        assert!(
            AnalyticsApiClient::from_settings_for_config_probe(&settings)
                .await
                .is_err()
        );
        let mut fallback = settings;
        fallback.upstream_token_source = UpstreamTokenSource::RequestHeaderOrConfig;
        assert!(AnalyticsApiClient::from_settings(&fallback).await.is_err());
    }

    #[test]
    fn request_only_quota_never_uses_ambient_adc() {
        assert_eq!(
            select_quota_project(UpstreamTokenSource::RequestHeader, None, || {
                panic!("request-only mode must not consult ADC")
            }),
            None
        );
        assert_eq!(
            select_quota_project(
                UpstreamTokenSource::RequestHeader,
                Some("operator-project".to_owned()),
                || panic!("explicit project must not consult ADC"),
            ),
            Some("operator-project".to_owned())
        );
        assert_eq!(
            select_quota_project(UpstreamTokenSource::Config, None, || {
                Some("local-adc-project".to_owned())
            }),
            Some("local-adc-project".to_owned())
        );
    }

    #[test]
    fn parses_adc_quota_project_id_without_exposing_credentials() {
        assert_eq!(
            parse_adc_quota_project_id(
                r#"{"client_id":"client","client_secret":"secret","refresh_token":"refresh","quota_project_id":" ga4-quota "}"#
            )
            .as_deref(),
            Some("ga4-quota")
        );
        assert_eq!(
            parse_adc_quota_project_id(r#"{"quota_project_id":"   "}"#),
            None
        );
        assert_eq!(parse_adc_quota_project_id("not-json"), None);
    }

    #[test]
    fn change_history_rejections_preserve_status_guidance_without_raw_provider_data() {
        assert!(change_history_rejection_message(403).contains("analytics.edit"));
        assert!(change_history_rejection_message(400).contains("filters or page token"));
        assert!(change_history_rejection_message(429).contains("backoff"));
        assert!(change_history_rejection_message(503).contains("unavailable"));
    }

    #[test]
    fn parse_https_upstream_url_rejects_cleartext_http() {
        let err = parse_https_upstream_url("http://analyticsdata.googleapis.com/v1beta")
            .expect_err("cleartext upstream request URL should fail");
        assert_eq!(err.code(), "INVALID_PARAMS");
        assert!(err.to_string().contains("https"));
    }

    #[test]
    fn adc_token_validation_rejects_malformed_credentials_without_disclosing_them() {
        let valid = "ya29.synthetic-token";
        assert_eq!(validate_adc_access_token(valid.to_string()).unwrap(), valid);
        for invalid in [
            "",
            "secret with spaces",
            "secret\nvalue",
            "secret\rvalue",
            "é",
        ] {
            let error = validate_adc_access_token(invalid.to_string()).unwrap_err();
            assert_eq!(
                error.to_string(),
                "token provider error: Google ADC returned an invalid access token"
            );
        }
    }

    #[test]
    fn normalize_request_token_value_accepts_bearer_scheme() {
        let token = normalize_request_token_value("Bearer ya29.a0AfH6SMBEXAMPLE", "authorization")
            .expect("bearer token should parse");
        assert_eq!(token, "ya29.a0AfH6SMBEXAMPLE");
    }

    #[test]
    fn normalize_request_token_value_rejects_non_bearer_authorization_scheme() {
        let err = normalize_request_token_value("Basic Zm9vOmJhcg==", "authorization")
            .expect_err("non-bearer authorization should fail");
        assert!(err.contains("authorization header must use"));
    }

    #[test]
    fn normalize_request_token_value_accepts_compact_custom_header_value() {
        let token = normalize_request_token_value("ya29.compact.token", "x-google-access-token")
            .expect("compact token should parse");
        assert_eq!(token, "ya29.compact.token");
    }

    #[test]
    fn clips_multibyte_messages_without_panicking() {
        let message = format!("{}a", "é".repeat(512));
        let clipped = clip_message(message);
        assert!(clipped.ends_with("..."));
        assert!(clipped.len() <= 1_027);
        assert!(clipped.chars().all(|ch| ch == 'é' || ch == '.'));
    }
}
