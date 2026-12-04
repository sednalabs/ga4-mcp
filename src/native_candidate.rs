//! Candidate-only native OAuth runtime. Default release builds exclude it.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use mcp_toolkit_auth::{
    AuthConfig, AuthMode,
    native_oauth::{NativeOAuthConfig, NativeOAuthLimits, NativePublicClient},
};
use mcp_toolkit_postgres::{PgConnectionConfig, PgIdentityExpectation};
use serde::Deserialize;

use crate::config::{CapabilityProfile, DEFAULT_ANALYTICS_SCOPE, Settings, UpstreamTokenSource};
use crate::google_native_oauth::{NATIVE_GOOGLE_HEADER, NativeCustodyKeys};
use crate::http_config::{HttpAuthSettings, HttpSettings};
use crate::server::AnalyticsMcp;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    client_id: String,
    redirect_uris: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    issuer: String,
    clients: Vec<Registration>,
    google_client_file: PathBuf,
    database_dsn_file: PathBuf,
    cluster_id: String,
    database: String,
    environment: String,
    deployment: String,
    refresh_key_file: PathBuf,
    authorization_key_file: PathBuf,
    browser_key_file: PathBuf,
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    if !path.is_absolute() {
        bail!("native candidate requires absolute configuration paths");
    }
    // Reject nonregular files before opening, then recheck the open handle.
    if !std::fs::metadata(path)
        .map_err(|_| anyhow!("native candidate file unavailable"))?
        .is_file()
    {
        bail!("native candidate requires regular files");
    }
    let file = std::fs::File::open(path)
        .map_err(|_| anyhow!("native candidate file unavailable"))?;
    if !file
        .metadata()
        .map_err(|_| anyhow!("native candidate metadata unavailable"))?
        .is_file()
    {
        bail!("native candidate requires regular files");
    }
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow!("native candidate read failed"))?;
    if bytes.is_empty() || bytes.len() > limit {
        bail!("native candidate file size invalid");
    }
    Ok(bytes)
}

fn read_key(path: &Path) -> Result<[u8; 32]> {
    read_bounded(path, 32)?
        .try_into()
        .map_err(|_| anyhow!("native candidate requires raw 32-byte keys"))
}

impl Candidate {
    pub fn load(path: OsString) -> Result<Self> {
        let bytes = read_bounded(Path::new(&path), 65_536)?;
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("invalid native candidate configuration"))
    }

    fn config(&self) -> Result<NativeOAuthConfig> {
        let origin = reqwest::Url::parse(&self.issuer)
            .map_err(|_| anyhow!("invalid native candidate issuer"))?;
        if origin.scheme() != "https"
            || origin.host_str().is_none()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.as_str().trim_end_matches('/') != self.issuer
            || self.clients.is_empty()
            || self.clients.len() > 32
        {
            bail!("invalid native candidate issuer or registration");
        }
        Ok(NativeOAuthConfig {
            issuer: self.issuer.clone(),
            resource: format!("{}/mcp", self.issuer),
            clients: self
                .clients
                .iter()
                .map(|client| NativePublicClient {
                    client_id: client.client_id.clone(),
                    redirect_uris: client.redirect_uris.clone(),
                    scopes: BTreeSet::from(["ga4:read".to_owned()]),
                })
                .collect(),
            limits: NativeOAuthLimits {
                max_pending: 64,
                max_grants: 128,
                pending_ttl: Duration::from_secs(300),
                code_ttl: Duration::from_secs(60),
                access_ttl: Duration::from_secs(300),
                grant_ttl: Duration::from_secs(3600),
            },
        })
    }

    pub fn http_settings(&self, settings: &Settings) -> Result<HttpSettings> {
        if settings.capability_profile != CapabilityProfile::ReadOnly
            || settings.upstream_token_source != UpstreamTokenSource::RequestHeader
            || settings.upstream_token_header != NATIVE_GOOGLE_HEADER
            || settings.analytics_scope != DEFAULT_ANALYTICS_SCOPE
            || settings.admin_base_url != "https://analyticsadmin.googleapis.com"
            || settings.data_base_url != "https://analyticsdata.googleapis.com"
            || settings.oauth_client_secret_json.is_some()
            || settings.oauth_refresh_token.is_some()
            || settings.shared_adc
            || std::env::vars_os().any(|(name, _)| {
                name.to_string_lossy().starts_with("GA4_MCP_AUTH_")
            })
        {
            bail!("native candidate requires exclusive read-only grant authority");
        }
        let config = self.config()?;
        let scopes = vec!["ga4:read".to_owned()];
        let auth = HttpAuthSettings {
            enabled: true,
            realm: "ga4-mcp".to_owned(),
            resource_url: Some(config.resource.clone()),
            issuer: Some(config.issuer.clone()),
            required_scopes: scopes.clone(),
            scopes_supported: scopes.clone(),
            allowed_client_ids: config.clients.iter().map(|c| c.client_id.clone()).collect(),
            auth_config: AuthConfig {
                mode: AuthMode::Introspection,
                strict_oauth: true,
                issuer: Some(config.issuer),
                audience: Some(config.resource),
                required_scopes: scopes,
                ..Default::default()
            },
        };
        let http = HttpSettings::from_env_with_auth(auth)?;
        if !http.stateless_http
            || http.tls_files().is_none()
            || http.allow_local_single_user_scratchpad_http
        {
            bail!("native candidate requires stateless TLS without scratchpads");
        }
        Ok(http)
    }

    pub async fn serve(self, server: AnalyticsMcp, settings: HttpSettings) -> Result<()> {
        let config = self.config()?;
        let google_client = read_bounded(&self.google_client_file, 65_536)?;
        let dsn_bytes = read_bounded(&self.database_dsn_file, 8192)?;
        let dsn = std::str::from_utf8(&dsn_bytes)
            .map_err(|_| anyhow!("invalid native candidate database configuration"))?;
        let database = PgConnectionConfig::from_dsn(dsn.trim())
            .map_err(|_| anyhow!("invalid native candidate database configuration"))?;
        let expected = PgIdentityExpectation::new(
            self.environment,
            self.deployment,
            self.cluster_id,
            self.database,
        )
        .map_err(|_| anyhow!("invalid native candidate database identity"))?;
        let refresh = read_key(&self.refresh_key_file)?;
        let authorization = read_key(&self.authorization_key_file)?;
        let browser = read_key(&self.browser_key_file)?;
        let router = crate::google_native_oauth::build_durable_native_browser_read_only_router(
            server,
            &settings,
            config,
            &google_client,
            &database,
            &expected,
            NativeCustodyKeys {
                refresh: &refresh,
                authorization: &authorization,
                browser: &browser,
            },
        )
        .await
        .map_err(|_| anyhow!("native candidate durable startup denied"))?;
        crate::http_runtime::serve_router(router, settings).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Candidate {
        serde_json::from_value(serde_json::json!({
            "issuer": "https://native.example",
            "clients": [{"client_id": "fixture", "redirect_uris": ["http://127.0.0.1:5555/callback"]}],
            "google_client_file": "/unused/client",
            "database_dsn_file": "/unused/dsn",
            "cluster_id": "123456",
            "database": "fixture",
            "environment": "fixture",
            "deployment": "fixture",
            "refresh_key_file": "/unused/refresh",
            "authorization_key_file": "/unused/authorization",
            "browser_key_file": "/unused/browser"
        }))
        .unwrap()
    }

    #[test]
    fn registration_is_read_only_and_exact_origin() {
        let mut candidate = sample();
        let config = candidate.config().unwrap();
        assert_eq!(config.resource, "https://native.example/mcp");
        assert_eq!(config.clients[0].scopes, BTreeSet::from(["ga4:read".to_owned()]));
        for invalid in [
            "http://native.example",
            "https://user@native.example",
            "https://native.example/path",
            "https://native.example?query",
            "https://native.example/",
        ] {
            candidate.issuer = invalid.to_owned();
            assert!(candidate.config().is_err());
        }
        candidate.issuer = "https://native.example".to_owned();
        candidate.clients.clear();
        assert!(candidate.config().is_err());
    }

    #[test]
    fn custody_file_bounds_are_exact() {
        let path = std::env::temp_dir().join(format!("ga4-candidate-{}", uuid::Uuid::new_v4()));
        std::fs::write(&path, [7_u8; 32]).unwrap();
        assert_eq!(read_key(&path).unwrap(), [7_u8; 32]);
        std::fs::write(&path, [7_u8; 33]).unwrap();
        assert!(read_key(&path).is_err());
        std::fs::write(&path, [7_u8; 31]).unwrap();
        assert!(read_key(&path).is_err());
        std::fs::remove_file(&path).unwrap();
        assert!(read_key(&path).is_err());
        assert!(read_key(Path::new("relative")).is_err());
    }
}
