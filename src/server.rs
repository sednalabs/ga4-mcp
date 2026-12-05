//! # MCP Server Handler
//!
//! MCP protocol handler that exposes Google Analytics read/report tools.

use std::future::Future;
use std::sync::Arc;

use axum::http::request::Parts;
use mcp_toolkit_core::rmcp_models;
use mcp_toolkit_core::tool_schema::tool_schema_snapshot_value;
use mcp_toolkit_observability::{
    EventContext, Level, SafeField, emit_event, safe_error, safe_text,
};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::ToolCallContext;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, Implementation, ListToolsResult,
    PaginatedRequestParams, ProtocolVersion, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::RequestContext;
use rmcp::{RoleServer, ServerHandler};
use serde_json::{Map, Value};

use crate::config::{CapabilityProfile, UpstreamTokenSource};
use crate::contract;
use crate::error::AnalyticsError;
use crate::ga_client::{AnalyticsApiClient, with_request_access_token_override};
use crate::scratchpad::SharedScratchpadSessionManager;

#[derive(Clone)]
pub struct AnalyticsMcp {
    pub client: Arc<AnalyticsApiClient>,
    pub scratchpad_sessions: SharedScratchpadSessionManager,
    pub(crate) mutation_approvals: Arc<mcp_toolkit_core::scoped_cursor::ScopedCursorStore>,
    pub(crate) hosted_scratchpad: Option<Arc<crate::hosted_scratchpad::HostedScratchpadVerifier>>,
    capability_profile: CapabilityProfile,
    upstream_token_source: UpstreamTokenSource,
    upstream_token_header: String,
    tool_router: ToolRouter<AnalyticsMcp>,
}

impl AnalyticsMcp {
    pub fn new(
        client: Arc<AnalyticsApiClient>,
        scratchpad_sessions: SharedScratchpadSessionManager,
        capability_profile: CapabilityProfile,
        upstream_token_source: UpstreamTokenSource,
        upstream_token_header: String,
    ) -> Self {
        Self {
            client,
            scratchpad_sessions,
            mutation_approvals: Arc::new(crate::mutations::approval_store()),
            hosted_scratchpad: None,
            capability_profile,
            upstream_token_source,
            upstream_token_header,
            tool_router: Self::tool_router_analytics(),
        }
    }

    pub fn tool_names(&self) -> Vec<String> {
        self.tool_router
            .list_all()
            .into_iter()
            .map(|tool| tool.name.to_string())
            .collect()
    }

    pub fn tool_schema_snapshot(&self) -> Value {
        tool_schema_snapshot_value(&self.tool_router.list_all())
            .expect("registered tool definitions should serialize")
    }

    fn is_tool_allowed(&self, tool_name: &str) -> bool {
        tool_allowed_for_profile(self.capability_profile, tool_name)
            && !(self.hosted_scratchpad.is_some() && tool_name == "scratchpad_set_runtime_limits")
    }

    /// Return the upstream token source used by request dispatch.
    pub fn upstream_token_source(&self) -> UpstreamTokenSource {
        self.upstream_token_source
    }

    /// Return the upstream token header used by request dispatch.
    pub fn upstream_token_header(&self) -> &str {
        &self.upstream_token_header
    }

    pub fn accepts_upstream_request_tokens(&self) -> bool {
        self.upstream_token_source.uses_request_header()
    }

    pub fn capability_profile(&self) -> CapabilityProfile {
        self.capability_profile
    }
}

impl ServerHandler for AnalyticsMcp {
    fn get_info(&self) -> ServerConfig {
        rmcp_models::server_info(
            ProtocolVersion::V_2024_11_05,
            ServerCapabilities::builder().enable_tools().build(),
            Implementation::from_build_env(),
            Some(
                "Google Analytics MCP Rust server. Use read/report tools against GA4 properties."
                    .to_string(),
            ),
        )
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListToolsResult, rmcp::ErrorData>> + Send + '_ {
        let tools = self
            .tool_router
            .list_all()
            .into_iter()
            .filter(|tool| self.is_tool_allowed(tool.name.as_ref()))
            .collect();
        std::future::ready(Ok(ListToolsResult::with_all_items(tools)))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        if !self.is_tool_allowed(name) {
            return None;
        }
        self.tool_router.get(name).cloned()
    }

    fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<CallToolResponse, rmcp::ErrorData>> + Send + '_ {
        let tool_name = request.name.to_string();
        let token_source = self.upstream_token_source;
        let token_header = self.upstream_token_header.clone();
        let request_token = upstream_token_override_from_context(
            &context,
            self.upstream_token_source,
            &self.upstream_token_header,
        );
        async move {
            if !self.is_tool_allowed(&tool_name) {
                emit_event(
                    Level::WARN,
                    "ga4_mcp.tool.blocked",
                    &EventContext::new().with_tool_name(&tool_name),
                    &[
                        safe_text("tool", &tool_name),
                        safe_text("capability_profile", self.capability_profile.as_str()),
                    ],
                );
                let err =
                    AnalyticsError::policy_denied(self.capability_profile.as_str(), tool_name);
                let result = contract::error(err, 0);
                return Ok(result.into());
            }

            let request_token = match request_token {
                Ok(token) => token,
                Err(error) => return Ok(contract::error(error, 0).into()),
            };

            emit_event(
                Level::INFO,
                "ga4_mcp.tool.start",
                &EventContext::new().with_tool_name(&tool_name),
                &[safe_text("tool", &tool_name)],
            );
            emit_event(
                Level::INFO,
                "ga4_mcp.upstream_auth.context",
                &EventContext::new().with_tool_name(&tool_name),
                &[
                    safe_text("tool", &tool_name),
                    safe_text("token_source", token_source.as_str()),
                    safe_text("token_header", &token_header),
                    safe_text(
                        "request_token_present",
                        if request_token.is_some() {
                            "true"
                        } else {
                            "false"
                        },
                    ),
                ],
            );

            // Hold an activity guard across the complete hosted tool future.
            // Idle expiry may run only between such calls, never during one.
            let _scratchpad_activity = if tool_name.starts_with("scratchpad_") {
                if let Some(shard) = self
                    .hosted_scratchpad
                    .as_ref()
                    .and_then(|verifier| verifier.shard.as_ref())
                {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        shard.activity.clone().read_owned(),
                    )
                    .await
                    {
                        Ok(guard) => Some(guard),
                        Err(_) => {
                            return Ok(contract::error(
                                AnalyticsError::policy_denied("scratchpad_cleanup_busy", tool_name),
                                0,
                            )
                            .into());
                        }
                    }
                } else {
                    None
                }
            } else {
                None
            };

            // A hosted scratchpad tool never receives the root manager. Resolve
            // both verified identities and the current provider authority before
            // constructing the request-specific handler.
            let mut scoped = self.clone();
            if let Some(verifier) = &self.hosted_scratchpad
                && tool_name.starts_with("scratchpad_")
            {
                match verifier
                    .manager_for_request(
                        self.scratchpad_sessions.as_ref(),
                        &context,
                        &request,
                        request_token.as_deref(),
                        &token_header,
                    )
                    .await
                {
                    Ok(manager) => scoped.scratchpad_sessions = Arc::new(manager),
                    Err(error) => return Ok(contract::error(error, 0).into()),
                }
            }
            let tool_context = ToolCallContext::new(&scoped, request, context);
            let result = with_request_access_token_override(
                request_token,
                scoped.tool_router.call(tool_context),
            )
            .await;

            // Recheck connection-bound ownership after the tool executes.
            // A disconnected old replica must not return a scratchpad result.
            if let Some(verifier) = &self.hosted_scratchpad
                && tool_name.starts_with("scratchpad_")
                && !verifier.shard_ready().await
            {
                return Ok(contract::error(
                    AnalyticsError::policy_denied("scratchpad_shard_unavailable", tool_name),
                    0,
                )
                .into());
            }

            match &result {
                Ok(response) => {
                    emit_event(
                        Level::INFO,
                        "ga4_mcp.tool.finish",
                        &EventContext::new().with_tool_name(&tool_name),
                        &[safe_text("tool", &tool_name)],
                    );
                    if let CallToolResponse::Complete(tool_result) = response {
                        emit_contract_observability(&tool_name, tool_result);
                    }
                }
                Err(err) => emit_event(
                    Level::WARN,
                    "ga4_mcp.tool.error",
                    &EventContext::new().with_tool_name(&tool_name),
                    &[safe_error("error", err), safe_text("tool", &tool_name)],
                ),
            }

            result
        }
    }
}

fn upstream_token_override_from_context(
    context: &RequestContext<RoleServer>,
    source: UpstreamTokenSource,
    header_name: &str,
) -> Result<Option<String>, AnalyticsError> {
    if !source.uses_request_header() {
        return Ok(None);
    }
    match context.extensions.get::<Parts>() {
        Some(parts) => upstream_token_override_from_parts(parts, header_name),
        None => Ok(None),
    }
}

fn upstream_token_override_from_parts(
    parts: &Parts,
    header_name: &str,
) -> Result<Option<String>, AnalyticsError> {
    let mut values = parts.headers.get_all(header_name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let malformed = || {
        AnalyticsError::malformed_request_access_token(
            header_name,
            "expected exactly one nonempty token header",
        )
    };
    if values.next().is_some() {
        return Err(malformed());
    }
    let raw = value.to_str().map_err(|_| malformed())?.trim();
    if raw.is_empty() || raw.contains(',') {
        return Err(malformed());
    }
    Ok(Some(raw.to_owned()))
}

fn tool_allowed_for_profile(profile: CapabilityProfile, tool_name: &str) -> bool {
    profile.allows_tool(tool_name)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ContractSummary {
    ok: Option<bool>,
    has_data: bool,
    has_meta: bool,
    has_error: bool,
    error_code: Option<String>,
    error_reason: Option<String>,
    output_mode: Option<String>,
    row_count_total: Option<u64>,
    row_count_returned: Option<u64>,
    truncated: Option<bool>,
    next_cursor_present: Option<bool>,
    query_hash: Option<String>,
    requested_limit: Option<u64>,
    effective_limit: Option<u64>,
    row_count_total_known: Option<bool>,
    truncation_basis: Option<String>,
    subreports: Vec<ContractSubreportSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ContractSubreportSummary {
    subreport: String,
    output_mode: Option<String>,
    row_count_total: Option<u64>,
    row_count_returned: Option<u64>,
    truncated: Option<bool>,
    next_cursor_present: Option<bool>,
    query_hash: Option<String>,
    requested_limit: Option<u64>,
    effective_limit: Option<u64>,
    row_count_total_known: Option<bool>,
    truncation_basis: Option<String>,
}

fn emit_contract_observability(tool_name: &str, result: &CallToolResult) {
    let context = EventContext::new().with_tool_name(tool_name);
    let Some(summary) = summarize_contract_payload(result) else {
        emit_event(
            Level::WARN,
            "ga4_mcp.contract.missing_payload",
            &context,
            &[safe_text("tool", tool_name)],
        );
        return;
    };

    emit_event(
        if summary.ok == Some(false) {
            Level::WARN
        } else {
            Level::INFO
        },
        "ga4_mcp.contract.response",
        &context,
        &[
            safe_text("tool", tool_name),
            safe_text("ok", bool_label(summary.ok)),
            safe_text("has_data", bool_label(Some(summary.has_data))),
            safe_text("has_meta", bool_label(Some(summary.has_meta))),
            safe_text("has_error", bool_label(Some(summary.has_error))),
            safe_text(
                "error_code",
                summary.error_code.as_deref().unwrap_or("none"),
            ),
            safe_text(
                "error_reason",
                summary.error_reason.as_deref().unwrap_or("none"),
            ),
        ],
    );

    if summary.row_count_total.is_some()
        || summary.row_count_returned.is_some()
        || summary.query_hash.is_some()
        || summary.requested_limit.is_some()
        || summary.effective_limit.is_some()
        || summary.row_count_total_known.is_some()
        || summary.truncation_basis.is_some()
    {
        let mut fields = vec![
            safe_text("tool", tool_name),
            safe_text(
                "output_mode",
                summary.output_mode.as_deref().unwrap_or("unknown"),
            ),
            safe_text(
                "row_count_total",
                summary
                    .row_count_total
                    .map(|value| value.to_string())
                    .as_deref()
                    .unwrap_or("unknown"),
            ),
            safe_text(
                "row_count_returned",
                summary
                    .row_count_returned
                    .map(|value| value.to_string())
                    .as_deref()
                    .unwrap_or("unknown"),
            ),
            safe_text("truncated", bool_label(summary.truncated)),
            safe_text(
                "next_cursor_present",
                bool_label(summary.next_cursor_present),
            ),
        ];
        add_optional_pagination_fields(
            &mut fields,
            summary.query_hash.as_deref(),
            summary.requested_limit,
            summary.effective_limit,
            summary.row_count_total_known,
            summary.truncation_basis.as_deref(),
        );
        emit_event(Level::INFO, "ga4_mcp.pagination.meta", &context, &fields);
    }

    for subreport in &summary.subreports {
        let mut fields = vec![
            safe_text("tool", tool_name),
            safe_text("subreport", &subreport.subreport),
            safe_text(
                "output_mode",
                subreport.output_mode.as_deref().unwrap_or("unknown"),
            ),
            safe_text(
                "row_count_total",
                subreport
                    .row_count_total
                    .map(|value| value.to_string())
                    .as_deref()
                    .unwrap_or("unknown"),
            ),
            safe_text(
                "row_count_returned",
                subreport
                    .row_count_returned
                    .map(|value| value.to_string())
                    .as_deref()
                    .unwrap_or("unknown"),
            ),
            safe_text("truncated", bool_label(subreport.truncated)),
            safe_text(
                "next_cursor_present",
                bool_label(subreport.next_cursor_present),
            ),
        ];
        add_optional_pagination_fields(
            &mut fields,
            subreport.query_hash.as_deref(),
            subreport.requested_limit,
            subreport.effective_limit,
            subreport.row_count_total_known,
            subreport.truncation_basis.as_deref(),
        );
        emit_event(Level::INFO, "ga4_mcp.pagination.meta", &context, &fields);
    }

    if summary.error_reason.as_deref() == Some("invalid_cursor") {
        emit_event(
            Level::WARN,
            "ga4_mcp.pagination.cursor_error",
            &context,
            &[
                safe_text("tool", tool_name),
                safe_text(
                    "error_code",
                    summary.error_code.as_deref().unwrap_or("unknown"),
                ),
                safe_text(
                    "error_reason",
                    summary.error_reason.as_deref().unwrap_or("invalid_cursor"),
                ),
            ],
        );
    }
}

fn add_optional_pagination_fields(
    fields: &mut Vec<SafeField>,
    query_hash: Option<&str>,
    requested_limit: Option<u64>,
    effective_limit: Option<u64>,
    row_count_total_known: Option<bool>,
    truncation_basis: Option<&str>,
) {
    if let Some(query_hash) = query_hash {
        fields.push(safe_text("query_hash", summarize_query_hash(query_hash)));
    }
    if let Some(requested_limit) = requested_limit {
        fields.push(safe_text("requested_limit", requested_limit.to_string()));
    }
    if let Some(effective_limit) = effective_limit {
        fields.push(safe_text("effective_limit", effective_limit.to_string()));
    }
    if let Some(row_count_total_known) = row_count_total_known {
        fields.push(safe_text(
            "row_count_total_known",
            bool_label(Some(row_count_total_known)),
        ));
    }
    if let Some(truncation_basis) = truncation_basis {
        fields.push(safe_text("truncation_basis", truncation_basis));
    }
}

fn summarize_contract_payload(result: &CallToolResult) -> Option<ContractSummary> {
    let payload = result.structured_content.as_ref()?;
    let object = payload.as_object()?;
    let error_object = object.get("error").and_then(Value::as_object);
    let meta = object.get("meta").and_then(Value::as_object);

    Some(ContractSummary {
        ok: object.get("ok").and_then(Value::as_bool),
        has_data: object.contains_key("data"),
        has_meta: object.contains_key("meta"),
        has_error: object.contains_key("error"),
        error_code: error_object
            .and_then(|error| error.get("code"))
            .and_then(Value::as_str)
            .map(str::to_string),
        error_reason: error_object
            .and_then(|error| error.get("reason"))
            .and_then(Value::as_str)
            .map(str::to_string),
        output_mode: meta
            .and_then(|value| value.get("output_mode"))
            .and_then(Value::as_str)
            .map(str::to_string),
        row_count_total: meta
            .and_then(|value| value.get("row_count_total"))
            .and_then(Value::as_u64),
        row_count_returned: meta
            .and_then(|value| value.get("row_count_returned"))
            .and_then(Value::as_u64),
        truncated: meta
            .and_then(|value| value.get("truncated"))
            .and_then(Value::as_bool),
        next_cursor_present: meta
            .and_then(|value| value.get("next_cursor"))
            .map(|value| !value.is_null())
            .or_else(|| {
                meta.and_then(|value| value.get("subreports"))
                    .and_then(Value::as_object)
                    .map(|_| false)
            }),
        query_hash: meta
            .and_then(|value| value.get("query_hash"))
            .and_then(Value::as_str)
            .map(str::to_string),
        requested_limit: meta
            .and_then(|value| value.get("requested_limit"))
            .and_then(Value::as_u64),
        effective_limit: meta
            .and_then(|value| value.get("effective_limit"))
            .and_then(Value::as_u64),
        row_count_total_known: meta
            .and_then(|value| value.get("row_count_total_known"))
            .and_then(Value::as_bool),
        truncation_basis: meta
            .and_then(|value| value.get("truncation_basis"))
            .and_then(Value::as_str)
            .map(str::to_string),
        subreports: summarize_subreport_pagination(meta),
    })
}

fn summarize_subreport_pagination(
    meta: Option<&Map<String, Value>>,
) -> Vec<ContractSubreportSummary> {
    let Some(subreports) = meta
        .and_then(|value| value.get("subreports"))
        .and_then(Value::as_object)
    else {
        return Vec::new();
    };
    let query_hash = meta
        .and_then(|value| value.get("query_hash"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let requested_limit = meta
        .and_then(|value| value.get("requested_limit"))
        .and_then(Value::as_u64);
    let effective_limit = meta
        .and_then(|value| value.get("effective_limit"))
        .and_then(Value::as_u64);

    let mut summaries = subreports
        .iter()
        .filter_map(|(label, value)| {
            let object = value.as_object()?;
            Some(ContractSubreportSummary {
                subreport: safe_subreport_label(label),
                output_mode: object
                    .get("output_mode")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                row_count_total: object.get("row_count_total").and_then(Value::as_u64),
                row_count_returned: object.get("row_count_returned").and_then(Value::as_u64),
                truncated: object.get("truncated").and_then(Value::as_bool),
                // Funnel subreports do not support cursors. Emit an explicit
                // false when the field is absent so operators can distinguish
                // that contract from an unavailable/unknown value.
                next_cursor_present: Some(
                    object
                        .get("next_cursor")
                        .map(|value| !value.is_null())
                        .unwrap_or(false),
                ),
                query_hash: query_hash.clone(),
                requested_limit,
                effective_limit,
                row_count_total_known: object.get("row_count_total_known").and_then(Value::as_bool),
                truncation_basis: object
                    .get("truncation_basis")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            })
        })
        .collect::<Vec<_>>();
    summaries.sort_by(|left, right| left.subreport.cmp(&right.subreport));
    summaries
}

fn safe_subreport_label(label: &str) -> String {
    let mut safe = String::with_capacity(label.len().min(64));
    for character in label.chars().take(64) {
        if character.is_ascii_alphanumeric() || matches!(character, '_' | '-') {
            safe.push(character);
        } else {
            safe.push('_');
        }
    }
    if safe.is_empty() {
        "unknown".to_string()
    } else {
        safe
    }
}

fn bool_label(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "true",
        Some(false) => "false",
        None => "unknown",
    }
}

fn summarize_query_hash(query_hash: &str) -> String {
    let hash = query_hash.trim();
    if hash.len() <= 12 {
        hash.to_string()
    } else {
        format!("{}..", &hash[..12])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use serde_json::json;

    fn request_parts_with_headers(headers: &[(&str, &str)]) -> Parts {
        let mut request = Request::builder().uri("http://127.0.0.1:9420/mcp");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(()).expect("request should build");
        let (parts, _) = request.into_parts();
        parts
    }

    #[test]
    fn tool_allowed_for_profile_blocks_scratchpad_when_read_only() {
        assert!(tool_allowed_for_profile(
            CapabilityProfile::ReadOnly,
            "run_report"
        ));
        assert!(tool_allowed_for_profile(
            CapabilityProfile::ReadOnly,
            "run_funnel_report"
        ));
        assert!(tool_allowed_for_profile(
            CapabilityProfile::ReadOnly,
            "run_conversions_report"
        ));
        assert!(!tool_allowed_for_profile(
            CapabilityProfile::ReadOnly,
            "scratchpad_query"
        ));
        assert!(tool_allowed_for_profile(
            CapabilityProfile::Scratchpad,
            "scratchpad_query"
        ));
    }

    #[test]
    fn summarize_contract_payload_extracts_tabular_metadata() {
        let result = CallToolResult::structured(json!({
            "ok": true,
            "data": [{"country": "US"}],
            "meta": {
                "elapsed_ms": 12,
                "output_mode": "rows",
                "row_count_total": 20,
                "row_count_returned": 5,
                "truncated": true,
                "next_cursor": "v1:hash:5"
            }
        }));

        let summary = summarize_contract_payload(&result).expect("summary should parse");
        assert_eq!(summary.ok, Some(true));
        assert!(summary.has_data);
        assert!(summary.has_meta);
        assert_eq!(summary.output_mode.as_deref(), Some("rows"));
        assert_eq!(summary.row_count_total, Some(20));
        assert_eq!(summary.row_count_returned, Some(5));
        assert_eq!(summary.truncated, Some(true));
        assert_eq!(summary.next_cursor_present, Some(true));
        assert!(summary.subreports.is_empty());
    }

    #[test]
    fn summarize_contract_payload_extracts_nested_subreport_metadata() {
        let result = CallToolResult::structured(json!({
            "ok": true,
            "data": {
                "funnel_table": [],
                "funnel_visualization": []
            },
            "meta": {
                "output_mode": "rows",
                "query_hash": "abcdef1234567890",
                "requested_limit": 10,
                "effective_limit": 8,
                "row_count_total_known": false,
                "truncation_basis": "response_filled_effective_limit",
                "subreports": {
                    "funnel_visualization": {
                        "output_mode": "summary",
                        "row_count_returned": 3,
                        "truncated": false,
                        "row_count_total_known": false,
                        "truncation_basis": "response_below_effective_limit"
                    },
                    "funnel_table": {
                        "output_mode": "rows",
                        "row_count_returned": 5,
                        "truncated": true,
                        "row_count_total_known": false,
                        "truncation_basis": "local_response_cap"
                    }
                }
            }
        }));

        let summary = summarize_contract_payload(&result).expect("summary should parse");
        assert_eq!(summary.query_hash.as_deref(), Some("abcdef1234567890"));
        assert_eq!(summary.next_cursor_present, Some(false));
        assert_eq!(summary.requested_limit, Some(10));
        assert_eq!(summary.effective_limit, Some(8));
        assert_eq!(summary.row_count_total_known, Some(false));
        assert_eq!(
            summary.truncation_basis.as_deref(),
            Some("response_filled_effective_limit")
        );
        assert_eq!(
            summary.subreports,
            vec![
                ContractSubreportSummary {
                    subreport: "funnel_table".to_string(),
                    output_mode: Some("rows".to_string()),
                    row_count_total: None,
                    row_count_returned: Some(5),
                    truncated: Some(true),
                    next_cursor_present: Some(false),
                    query_hash: Some("abcdef1234567890".to_string()),
                    requested_limit: Some(10),
                    effective_limit: Some(8),
                    row_count_total_known: Some(false),
                    truncation_basis: Some("local_response_cap".to_string()),
                },
                ContractSubreportSummary {
                    subreport: "funnel_visualization".to_string(),
                    output_mode: Some("summary".to_string()),
                    row_count_total: None,
                    row_count_returned: Some(3),
                    truncated: Some(false),
                    next_cursor_present: Some(false),
                    query_hash: Some("abcdef1234567890".to_string()),
                    requested_limit: Some(10),
                    effective_limit: Some(8),
                    row_count_total_known: Some(false),
                    truncation_basis: Some("response_below_effective_limit".to_string()),
                },
            ]
        );
    }

    #[test]
    fn safe_subreport_label_bounds_and_sanitizes_keys() {
        assert_eq!(safe_subreport_label("funnel/table\n"), "funnel_table_");
        assert_eq!(safe_subreport_label(""), "unknown");
        assert_eq!(safe_subreport_label(&"x".repeat(80)).len(), 64);
    }

    #[test]
    fn summarize_contract_payload_extracts_error_taxonomy() {
        let result = CallToolResult::structured(json!({
            "ok": false,
            "error": {
                "code": "INVALID_CURSOR",
                "reason": "invalid_cursor",
                "message": "cursor mismatch",
                "category": "cursor"
            },
            "meta": {
                "elapsed_ms": 1
            }
        }));

        let summary = summarize_contract_payload(&result).expect("summary should parse");
        assert_eq!(summary.ok, Some(false));
        assert_eq!(summary.error_code.as_deref(), Some("INVALID_CURSOR"));
        assert_eq!(summary.error_reason.as_deref(), Some("invalid_cursor"));
        assert!(summary.has_error);
    }

    #[test]
    fn summarize_contract_payload_returns_none_for_non_structured_results() {
        let result = CallToolResult::success(Vec::new());
        assert!(summarize_contract_payload(&result).is_none());
    }

    #[test]
    fn upstream_token_override_reads_authorization_header() {
        let parts = request_parts_with_headers(&[("authorization", "Bearer token-123")]);
        let token = upstream_token_override_from_parts(&parts, "authorization").unwrap();
        assert_eq!(token.as_deref(), Some("Bearer token-123"));
    }

    #[test]
    fn upstream_token_override_rejects_ambiguous_or_empty_headers() {
        for headers in [
            vec![("x-google-token", "a"), ("x-google-token", "b")],
            vec![("x-google-token", "a,b")],
            vec![("x-google-token", "")],
        ] {
            let parts = request_parts_with_headers(&headers);
            assert!(upstream_token_override_from_parts(&parts, "x-google-token").is_err());
        }
    }

    #[test]
    fn upstream_token_override_ignores_headers_in_config_mode() {
        let parts = request_parts_with_headers(&[("authorization", "Bearer token-123")]);
        let token = upstream_token_override_from_parts(&parts, "x-google-access-token").unwrap();
        assert!(token.is_none(), "wrong header should not produce token");

        assert!(matches!(UpstreamTokenSource::Config, source if !source.uses_request_header()));
    }
}
