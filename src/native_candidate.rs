//! Candidate-only native OAuth runtime. Default release builds exclude it.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::File;
use std::io::Read;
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
    cluster_id: String,
    database: String,
    environment: String,
    deployment: String,
    #[serde(skip)]
    custody: Option<File>,
}

// The candidate is deliberately restricted to a single operator-controlled
// directory. No path in the JSON or environment can select a different file.
const CONFIG_PATH: &str = "/run/ga4-native-oauth/config.json";

#[derive(Clone, Copy)]
enum CustodyFile {
    Configuration,
    GoogleClient,
    DatabaseDsn,
    RefreshKey,
    AuthorizationKey,
    BrowserKey,
}

impl CustodyFile {
    #[cfg(unix)]
    fn name(self) -> &'static str {
        match self {
            Self::Configuration => "config.json",
            Self::GoogleClient => "google-client.json",
            Self::DatabaseDsn => "database-dsn",
            Self::RefreshKey => "refresh.key",
            Self::AuthorizationKey => "authorization.key",
            Self::BrowserKey => "browser.key",
        }
    }
}

#[cfg(unix)]
fn open_custody_directory() -> Result<File> {
    use rustix::fs::{Mode, OFlags, open};
    let directory = open(
        "/run/ga4-native-oauth",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| anyhow!("native candidate custody directory unavailable"))?;
    let directory = File::from(directory);
    validate_directory(&directory)?;
    Ok(directory)
}

#[cfg(unix)]
fn validate_directory(directory: &File) -> Result<u32> {
    use std::os::unix::fs::MetadataExt;
    let metadata = directory
        .metadata()
        .map_err(|_| anyhow!("native candidate custody metadata unavailable"))?;
    if !metadata.is_dir() || metadata.mode() & 0o022 != 0 {
        bail!("native candidate requires a protected custody directory");
    }
    Ok(metadata.uid())
}

#[cfg(not(unix))]
fn open_custody_directory() -> Result<File> {
    bail!("native candidate custody requires Unix")
}

#[cfg(unix)]
fn read_bounded(directory: &File, name: CustodyFile, limit: usize) -> Result<Vec<u8>> {
    use rustix::fs::{Mode, OFlags, openat};
    use std::os::unix::fs::MetadataExt;

    let owner = validate_directory(directory)?;
    // Open relative to the pinned directory descriptor. NOFOLLOW rejects
    // symlinks; NONBLOCK prevents a substituted FIFO from blocking startup.
    let fd = openat(
        directory,
        name.name(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| anyhow!("native candidate file unavailable"))?;
    let file = File::from(fd);
    let metadata = file
        .metadata()
        .map_err(|_| anyhow!("native candidate metadata unavailable"))?;
    if !metadata.is_file() || metadata.uid() != owner || metadata.mode() & 0o077 != 0 {
        bail!("native candidate requires private regular files owned by the custody owner");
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

#[cfg(not(unix))]
fn read_bounded(_directory: &File, _name: CustodyFile, _limit: usize) -> Result<Vec<u8>> {
    bail!("native candidate custody requires Unix")
}

fn read_key(directory: &File, name: CustodyFile) -> Result<[u8; 32]> {
    read_bounded(directory, name, 32)?
        .try_into()
        .map_err(|_| anyhow!("native candidate requires raw 32-byte keys"))
}

impl Candidate {
    pub fn load(path: OsString) -> Result<Self> {
        if path.as_os_str() != std::ffi::OsStr::new(CONFIG_PATH) {
            bail!("native candidate requires the fixed custody configuration path");
        }
        let directory = open_custody_directory()?;
        let bytes = read_bounded(&directory, CustodyFile::Configuration, 65_536)?;
        let mut candidate: Self = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow!("invalid native candidate configuration"))?;
        candidate.custody = Some(directory);
        Ok(candidate)
    }

    fn config(&self) -> Result<NativeOAuthConfig> {
        // Issuer equality is security-sensitive: reject a noncanonical issuer
        // instead of silently changing the identity registered with clients.
        if self.issuer.ends_with('/') {
            bail!("native candidate issuer must omit the trailing slash");
        }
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
        if settings.capability_profile != CapabilityProfile::ReadOnly {
            bail!("native candidate requires the read-only capability profile");
        }
        if settings.upstream_token_source != UpstreamTokenSource::RequestHeader
            || settings.upstream_token_header != NATIVE_GOOGLE_HEADER
        {
            bail!("native candidate requires the dedicated grant credential header");
        }
        if settings.analytics_scope != DEFAULT_ANALYTICS_SCOPE {
            bail!("native candidate requires the default read-only Google scope");
        }
        if settings.admin_base_url != "https://analyticsadmin.googleapis.com"
            || settings.data_base_url != "https://analyticsdata.googleapis.com"
        {
            bail!("native candidate requires the official Google API origins");
        }
        if settings.oauth_client_secret_json.is_some()
            || settings.oauth_refresh_token.is_some()
            || settings.shared_adc
        {
            bail!("native candidate forbids ambient and shared Google credentials");
        }
        if std::env::vars_os().any(|(name, _)| name.to_string_lossy().starts_with("GA4_MCP_AUTH_"))
        {
            bail!("native candidate conflicts with external authentication configuration");
        }
        if [
            "GA4_MCP_QUOTA_DSN",
            "GA4_MCP_QUOTA_CLUSTER_ID",
            "GA4_MCP_QUOTA_DATABASE",
        ]
        .iter()
        .any(|name| std::env::var_os(name).is_some())
        {
            bail!("native candidate quota uses the verified custody database only");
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
        let custody = self
            .custody
            .as_ref()
            .ok_or_else(|| anyhow!("native candidate custody is not open"))?;
        let google_client = read_bounded(custody, CustodyFile::GoogleClient, 65_536)?;
        let dsn_bytes = read_bounded(custody, CustodyFile::DatabaseDsn, 8192)?;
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
        let refresh = read_key(custody, CustodyFile::RefreshKey)?;
        let authorization = read_key(custody, CustodyFile::AuthorizationKey)?;
        let browser = read_key(custody, CustodyFile::BrowserKey)?;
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
            "cluster_id": "123456",
            "database": "fixture",
            "environment": "fixture",
            "deployment": "fixture"
        }))
        .unwrap()
    }

    #[test]
    fn registration_is_read_only_and_exact_origin() {
        let mut candidate = sample();
        let config = candidate.config().unwrap();
        assert_eq!(config.resource, "https://native.example/mcp");
        assert_eq!(
            config.clients[0].scopes,
            BTreeSet::from(["ga4:read".to_owned()])
        );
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
    fn arbitrary_configuration_paths_are_denied() {
        assert!(Candidate::load(OsString::from("/tmp/config.json")).is_err());
        assert!(Candidate::load(OsString::from("config.json")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn custody_file_bounds_and_types_are_exact() {
        use rustix::fs::{
            AtFlags, Mode, OFlags, fchmod, mkdirat, open, openat, symlinkat, unlinkat,
        };
        use std::io::Write;

        // Use a fixed parent and an exclusive, private child. All fixture
        // mutations are descriptor-relative, never derived from TMPDIR.
        let parent = open(
            "/tmp",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let name = format!("ga4-candidate-{}", uuid::Uuid::new_v4());
        mkdirat(&parent, name.as_str(), Mode::from_bits_truncate(0o700)).unwrap();
        let directory = File::from(
            openat(
                &parent,
                name.as_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap(),
        );
        let key = CustodyFile::RefreshKey.name();
        let mut file = File::from(
            openat(
                &directory,
                key,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
                Mode::from_bits_truncate(0o600),
            )
            .unwrap(),
        );
        file.write_all(&[7_u8; 32]).unwrap();
        let read = || read_key(&directory, CustodyFile::RefreshKey);
        assert_eq!(read().unwrap(), [7_u8; 32]);
        file.set_len(33).unwrap();
        assert!(read().is_err());
        file.set_len(31).unwrap();
        assert!(read().is_err());
        file.set_len(32).unwrap();
        fchmod(&file, Mode::from_bits_truncate(0o644)).unwrap();
        assert!(read().is_err());
        drop(file);
        unlinkat(&directory, key, AtFlags::empty()).unwrap();
        assert!(read().is_err());
        symlinkat("/dev/null", &directory, key).unwrap();
        assert!(read().is_err());
        unlinkat(&directory, key, AtFlags::empty()).unwrap();
        mkdirat(&directory, key, Mode::from_bits_truncate(0o700)).unwrap();
        assert!(read().is_err());
        unlinkat(&directory, key, AtFlags::REMOVEDIR).unwrap();
        drop(directory);
        unlinkat(&parent, name.as_str(), AtFlags::REMOVEDIR).unwrap();
    }
}
