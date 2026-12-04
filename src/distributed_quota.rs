//! Shared read-only HTTP admission, backed by operator-owned PostgreSQL policy.
//!
//! Every admitted request consumes a global and verified-principal allowance
//! in the same database statement. No local counter or credential fallback.
//! PostgreSQL sees a domain-separated identity digest, never Google/MCP tokens.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode, header::RETRY_AFTER};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use mcp_toolkit_auth::{
    Authenticator, surface::consume_verified_auth_surface_request_from_request,
};
use mcp_toolkit_postgres::{
    PgConnectionConfig, PgIdentityExpectation, PgInsecureTlsPolicy, verify_postgres_identity,
};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tokio_postgres::Client;

const QUERY_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) struct PgQuota {
    client: Client,
    inflight: Semaphore,
}

fn optional_env(name: &'static str) -> Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) if !value.trim().is_empty() => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        _ => Err(anyhow!("invalid distributed quota configuration: {name}")),
    }
}

impl PgQuota {
    // All settings must be supplied by the operator, or none. Never include
    // the DSN, query error details, or supplied identity in diagnostics.
    pub(crate) async fn from_env() -> Result<Option<Arc<Self>>> {
        let dsn = optional_env("GA4_MCP_QUOTA_DSN")?;
        let cluster = optional_env("GA4_MCP_QUOTA_CLUSTER_ID")?;
        let database = optional_env("GA4_MCP_QUOTA_DATABASE")?;
        match (dsn, cluster, database) {
            (None, None, None) => Ok(None),
            (Some(dsn), Some(cluster), Some(database)) => Ok(Some(
                Self::connect(&dsn, cluster, database, PgInsecureTlsPolicy::DisallowAll).await?,
            )),
            _ => Err(anyhow!(
                "distributed quota requires DSN, cluster ID and database"
            )),
        }
    }

    async fn connect(
        dsn: &str,
        cluster: String,
        database: String,
        policy: PgInsecureTlsPolicy,
    ) -> Result<Arc<Self>> {
        let config = PgConnectionConfig::from_dsn(dsn)
            .map_err(|_| anyhow!("invalid distributed quota connection configuration"))?;
        let expected = PgIdentityExpectation::new("ga4", "read-only-quota", cluster, database)
            .map_err(|_| anyhow!("invalid distributed quota target identity"))?;
        Self::connect_config(&config, &expected, policy).await
    }

    // Native OAuth admission uses the same verified database identity and
    // strict connection policy as grant and browser custody.
    pub(crate) async fn connect_verified(
        config: &PgConnectionConfig,
        expected: &PgIdentityExpectation,
    ) -> Result<Arc<Self>> {
        Self::connect_config(config, expected, PgInsecureTlsPolicy::DisallowAll).await
    }

    async fn connect_config(
        config: &PgConnectionConfig,
        expected: &PgIdentityExpectation,
        policy: PgInsecureTlsPolicy,
    ) -> Result<Arc<Self>> {
        let client = tokio::time::timeout(Duration::from_secs(8), async {
            // The toolkit already spawns the I/O driver; dropping its join
            // handle detaches it. Client errors and timeouts fail closed.
            let (client, _driver) = config
                .connect_with_policy(policy)
                .await
                .map_err(|_| anyhow!("distributed quota database unavailable"))?;
            client
                .batch_execute("SET statement_timeout = '2500ms'; SET lock_timeout = '2000ms'")
                .await
                .map_err(|_| anyhow!("distributed quota session configuration failed"))?;
            verify_postgres_identity(&client, expected)
                .await
                .map_err(|_| anyhow!("distributed quota target identity verification failed"))?;
            Ok::<_, anyhow::Error>(client)
        })
        .await
        .map_err(|_| anyhow!("distributed quota connection timed out"))??;
        let quota = Arc::new(Self {
            client,
            inflight: Semaphore::new(64),
        });
        if quota.ready().await != Some(true) {
            return Err(anyhow!("distributed quota policy unavailable"));
        }
        Ok(quota)
    }

    async fn admit(&self, principal: &[u8; 32]) -> Option<bool> {
        let _permit = self.inflight.try_acquire().ok()?;
        let bytes: &[u8] = principal;
        tokio::time::timeout(
            QUERY_TIMEOUT,
            self.client
                .query_one("SELECT ga4_mcp_quota.admit($1::bytea)", &[&bytes]),
        )
        .await
        .ok()?
        .ok()?
        .try_get(0)
        .ok()
    }

    // The caller must have consumed the current request-bound auth witness.
    pub(crate) async fn admission_denial(&self, issuer: &str, subject: &str) -> Option<Response> {
        let Some(key) = principal_key(issuer, subject) else {
            return Some(StatusCode::UNAUTHORIZED.into_response());
        };
        match self.admit(&key).await {
            Some(true) => None,
            Some(false) => {
                Some((StatusCode::TOO_MANY_REQUESTS, [(RETRY_AFTER, "60")]).into_response())
            }
            None => Some(StatusCode::SERVICE_UNAVAILABLE.into_response()),
        }
    }

    pub(crate) async fn ready(&self) -> Option<bool> {
        let _permit = self.inflight.try_acquire().ok()?;
        tokio::time::timeout(
            QUERY_TIMEOUT,
            self.client.query_one("SELECT ga4_mcp_quota.ready()", &[]),
        )
        .await
        .ok()?
        .ok()?
        .try_get(0)
        .ok()
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) async fn fixture() -> Arc<Self> {
        assert_eq!(
            std::env::var("GA4_MCP_QUOTA_PG_FIXTURE").as_deref(),
            Ok("1")
        );
        // Fixed Unix socket and fixture database. No production DSN is accepted.
        let cluster = std::env::var("GA4_MCP_QUOTA_FIXTURE_CLUSTER_ID").unwrap();
        Self::connect(
            "host=/var/run/postgresql dbname=ga4_quota_fixture user=runner sslmode=disable",
            cluster,
            "ga4_quota_fixture".to_owned(),
            PgInsecureTlsPolicy::AllowRequireAndPrefer,
        )
        .await
        .unwrap()
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) async fn fixture_prepare_window(&self) {
        // Stay well inside the real database-clock window; no injectable
        // production clock or bypass of the database admission function.
        let elapsed: i64 = self
            .client
            .query_one(
                "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint % 60",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        if elapsed > 35 {
            tokio::time::sleep(Duration::from_secs((61 - elapsed) as u64)).await;
        }
        for query in [
            "SELECT * FROM ga4_mcp_quota.policy",
            "UPDATE ga4_mcp_quota.policy SET max_global = 100000",
            "DELETE FROM ga4_mcp_quota.principal_usage",
        ] {
            let err = self.client.simple_query(query).await.unwrap_err();
            assert_eq!(
                err.code(),
                Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
            );
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) async fn fixture_start_new_window(&self) {
        let elapsed: i64 = self
            .client
            .query_one(
                "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint % 60",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        tokio::time::sleep(Duration::from_secs((61 - elapsed) as u64)).await;
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) async fn fixture_disconnect(&self) {
        let _ = self
            .client
            .query_one(
                "SELECT pg_catalog.pg_terminate_backend(pg_backend_pid())",
                &[],
            )
            .await;
    }
}

/// Exclusive connection-bound ownership of one fixed scratchpad partition.
pub(crate) struct ScratchpadShard {
    quota: Arc<PgQuota>,
    index: i32,
    count: i32,
    local: i32,
    principal: i32,
    ttl: i32,
    pub(crate) activity: Arc<tokio::sync::RwLock<()>>,
}

impl ScratchpadShard {
    pub(crate) async fn claim(
        quota: Arc<PgQuota>,
        index: i32,
        local: usize,
        principal: usize,
        ttl: Duration,
    ) -> Result<Arc<Self>> {
        let local = i32::try_from(local)?;
        let principal = i32::try_from(principal)?;
        let seconds = i32::try_from(ttl.as_secs())?;
        if ttl != Duration::from_secs(seconds as u64) {
            return Err(anyhow!("scratchpad shard requires a whole-second TTL"));
        }
        let count: i32 = tokio::time::timeout(
            QUERY_TIMEOUT,
            quota.client.query_one(
                "SELECT ga4_mcp_quota.claim_scratchpad_shard($1, $2, $3, $4)",
                &[&index, &local, &principal, &seconds],
            ),
        )
        .await
        .map_err(|_| anyhow!("scratchpad shard admission timed out"))?
        .map_err(|_| anyhow!("scratchpad shard policy unavailable"))?
        .try_get(0)
        .map_err(|_| anyhow!("invalid scratchpad shard response"))?;
        if !(1..=64).contains(&count) || !(0..count).contains(&index) {
            return Err(anyhow!(
                "scratchpad shard policy or exclusive ownership denied"
            ));
        }
        Ok(Arc::new(Self {
            quota,
            index,
            count,
            local,
            principal,
            ttl: seconds,
            activity: Arc::new(tokio::sync::RwLock::new(())),
        }))
    }

    pub(crate) async fn ready(&self) -> bool {
        let Ok(_permit) = self.quota.inflight.try_acquire() else {
            return false;
        };
        tokio::time::timeout(
            QUERY_TIMEOUT,
            self.quota.client.query_one(
                "SELECT ga4_mcp_quota.scratchpad_shard_ready($1, $2, $3, $4, $5)",
                &[
                    &self.index,
                    &self.count,
                    &self.local,
                    &self.principal,
                    &self.ttl,
                ],
            ),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .and_then(|row| row.try_get::<_, bool>(0).ok())
            == Some(true)
    }

    // Stable verified principal, not a session ID or Google credential epoch.
    // No redirect or credential forwarding; the operator owns the route map.
    pub(crate) async fn routing_denial(&self, issuer: &str, subject: &str) -> Option<Response> {
        if !self.ready().await {
            return Some(StatusCode::SERVICE_UNAVAILABLE.into_response());
        }
        let Some(key) = principal_key(issuer, subject) else {
            return Some(StatusCode::UNAUTHORIZED.into_response());
        };
        let target = (u32::from_be_bytes(key[..4].try_into().expect("four bytes"))
            % self.count as u32) as i32;
        if target != self.index {
            return Some(
                (
                    StatusCode::CONFLICT,
                    [("x-ga4-scratchpad-shard", target.to_string())],
                )
                    .into_response(),
            );
        }
        None
    }
}

fn principal_key(issuer: &str, subject: &str) -> Option<[u8; 32]> {
    if issuer.is_empty()
        || issuer.len() > 2048
        || issuer.chars().any(char::is_control)
        || subject.trim().is_empty()
        || subject.len() > 512
        || subject.chars().any(char::is_control)
    {
        return None;
    }
    let bytes = serde_json::to_vec(&("ga4-read-quota-v1", issuer, subject)).ok()?;
    Some(Sha256::digest(bytes).into())
}

#[derive(Clone)]
pub(crate) struct QuotaGuard {
    pub(crate) authenticator: Arc<Authenticator>,
    pub(crate) quota: Arc<PgQuota>,
}

pub(crate) async fn enforce(State(state): State<QuotaGuard>, req: Request, next: Next) -> Response {
    let path = req.uri().path();
    if path != "/mcp" && !path.starts_with("/mcp/") {
        return next.run(req).await;
    }
    if req.method() != Method::POST || req.headers().contains_key("mcp-session-id") {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some(witness) =
        consume_verified_auth_surface_request_from_request(&req, &state.authenticator)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let (Some(auth), Some(surface)) = (witness.auth(), witness.surface()) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(subject) = auth.subject.as_deref() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if auth.claims.get("iss").and_then(serde_json::Value::as_str) != Some(surface.issuer.as_str())
        || auth.claims.get("sub").and_then(serde_json::Value::as_str) != Some(subject)
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if let Some(denial) = state.quota.admission_denial(&surface.issuer, subject).await {
        return denial;
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principal_budget_is_stable_and_domain_separated() {
        let a = principal_key("https://issuer.example", "a").unwrap();
        assert_eq!(a, principal_key("https://issuer.example", "a").unwrap());
        assert_ne!(a, principal_key("https://issuer.example", "b").unwrap());
        assert_ne!(a, principal_key("https://other.example", "a").unwrap());
        assert_ne!(principal_key("ab", "c"), principal_key("a", "bc"));
        assert!(principal_key("issuer", "").is_none());
        assert!(principal_key("issuer", "invalid\nsubject").is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "invoked by the isolated PostgreSQL router fixture"]
    async fn child_observes_exhausted_budget() {
        let quota = PgQuota::fixture().await;
        let key = principal_key("https://issuer.fixture.test", "quota-a").unwrap();
        assert_eq!(quota.admit(&key).await, Some(false));
    }
}
