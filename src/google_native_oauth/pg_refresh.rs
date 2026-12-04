//! Contained PostgreSQL-backed Google refresh custody.
//!
//! The database sees encrypted tokens and domain-separated identity digests.
//! A lease consumes the old token before network I/O. Uncertain exchange,
//! cancellation, wrong encryption key and database loss deny rather than retry.
//! Separate encrypted snapshots persist native grants and browser custody.

use super::{GOOGLE_ISSUER, MAX_PROVIDER_ACCESS_TTL, provider_scopes};
use mcp_toolkit_auth::{
    native_oauth::NativeOAuthError,
    upstream_oauth::{
        OAuthClientConfig, OAuthRefreshConfig, SecretString, refresh_access_token_with_timeout,
        validate_strict_access_token_response,
    },
};
use ring::{
    aead::{Aad, LessSafeKey, NONCE_LEN, Nonce},
    rand::{SecureRandom, SystemRandom},
};
use sha2::{Digest, Sha256};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;
use tokio_postgres::Client;

mod state;

const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_SECRET_BYTES: usize = 16_384;

pub(super) struct PgRefreshStore {
    client: Client,
    key: LessSafeKey,
    inflight: Semaphore,
}

#[derive(Clone)]
pub(super) struct PgRefreshGrant {
    store: Arc<PgRefreshStore>,
    id: String,
    binding: [u8; 32],
    client: OAuthClientConfig,
}

struct Lease {
    generation: i64,
    sealed: Vec<u8>,
    remaining: Duration,
}

fn unavailable<T>(_: T) -> NativeOAuthError {
    NativeOAuthError::Unavailable
}

fn aad(id: &str, binding: &[u8; 32], generation: i64) -> Vec<u8> {
    let mut data = b"ga4-google-refresh-v1\0".to_vec();
    data.extend_from_slice(id.as_bytes());
    data.extend_from_slice(binding);
    data.extend_from_slice(&generation.to_be_bytes());
    data
}

fn valid_secret(secret: &str) -> bool {
    !secret.is_empty()
        && secret.len() <= MAX_SECRET_BYTES
        && secret.bytes().all(|byte| byte.is_ascii_graphic())
}

fn seal(
    key: &LessSafeKey,
    id: &str,
    binding: &[u8; 32],
    generation: i64,
    secret: &SecretString,
) -> Result<Vec<u8>, NativeOAuthError> {
    if !valid_secret(secret.expose_secret()) {
        return Err(NativeOAuthError::InvalidGrant);
    }
    let mut nonce = [0_u8; NONCE_LEN];
    SystemRandom::new().fill(&mut nonce).map_err(unavailable)?;
    let mut payload = secret.expose_secret().as_bytes().to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad(id, binding, generation)),
        &mut payload,
    )
    .map_err(unavailable)?;
    let mut sealed = nonce.to_vec();
    sealed.append(&mut payload);
    Ok(sealed)
}

fn unseal(
    key: &LessSafeKey,
    id: &str,
    binding: &[u8; 32],
    generation: i64,
    mut sealed: Vec<u8>,
) -> Result<SecretString, NativeOAuthError> {
    if !(NONCE_LEN + 17..=MAX_SECRET_BYTES + NONCE_LEN + 16).contains(&sealed.len()) {
        return Err(NativeOAuthError::InvalidGrant);
    }
    let nonce = Nonce::try_assume_unique_for_key(&sealed[..NONCE_LEN]).map_err(unavailable)?;
    let plaintext = key
        .open_in_place(
            nonce,
            Aad::from(aad(id, binding, generation)),
            &mut sealed[NONCE_LEN..],
        )
        .map_err(unavailable)?;
    let value = std::str::from_utf8(plaintext).map_err(unavailable)?;
    if !valid_secret(value) {
        return Err(NativeOAuthError::InvalidGrant);
    }
    Ok(SecretString::new(value))
}

impl PgRefreshStore {
    pub(super) async fn connect_verified(
        config: &mcp_toolkit_postgres::PgConnectionConfig,
        expected: &mcp_toolkit_postgres::PgIdentityExpectation,
        key: &[u8; 32],
    ) -> Result<Arc<Self>, NativeOAuthError> {
        let (client, _driver) = tokio::time::timeout(QUERY_TIMEOUT, config.connect())
            .await
            .map_err(unavailable)?
            .map_err(unavailable)?;
        tokio::time::timeout(
            QUERY_TIMEOUT,
            client.batch_execute("SET statement_timeout = '2500ms'; SET lock_timeout = '2000ms'"),
        )
        .await
        .map_err(unavailable)?
        .map_err(unavailable)?;
        tokio::time::timeout(
            QUERY_TIMEOUT,
            mcp_toolkit_postgres::verify_postgres_identity(&client, expected),
        )
        .await
        .map_err(unavailable)?
        .map_err(unavailable)?;
        Ok(Arc::new(Self {
            client,
            key: LessSafeKey::new(
                ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, key).map_err(unavailable)?,
            ),
            inflight: Semaphore::new(64),
        }))
    }

    pub(super) fn durable_backends(
        self: &Arc<Self>,
        config: mcp_toolkit_auth::native_oauth::NativeOAuthConfig,
        client: OAuthClientConfig,
        state_key: &[u8; 32],
        browser_key: &[u8; 32],
        namespace: String,
    ) -> Result<
        (
            Arc<
                dyn mcp_toolkit_auth::native_oauth::NativeOAuthBackend<
                        super::GoogleNativeCredentials,
                    >,
            >,
            Arc<dyn mcp_toolkit_auth::native_oauth::durable::NativeStateRepository>,
        ),
        NativeOAuthError,
    > {
        use mcp_toolkit_auth::native_oauth::durable::DurableNativeOAuthBackend;

        if state_key == browser_key || *state_key == [0; 32] || *browser_key == [0; 32] {
            return Err(NativeOAuthError::InvalidConfiguration);
        }
        let native = Arc::new(state::PgNativeStateRepository::new(
            self.clone(),
            state_key,
            namespace.clone(),
        )?);
        let browser = Arc::new(state::PgNativeStateRepository::new_browser(
            self.clone(),
            browser_key,
            namespace,
        )?);
        let backend = DurableNativeOAuthBackend::new(
            config,
            native,
            Arc::new(state::PgNativeCredentialCodec::new(self.clone(), client)),
        )?;
        Ok((Arc::new(backend), browser))
    }

    // Deliberately no production configuration or activation. The same
    // toolkit TLS/identity boundary as quota is used by the isolated fixture.
    #[cfg(all(test, target_os = "linux"))]
    pub(super) async fn fixture(key: [u8; 32]) -> Arc<Self> {
        use mcp_toolkit_postgres::{
            PgConnectionConfig, PgIdentityExpectation, PgInsecureTlsPolicy,
            verify_postgres_identity,
        };
        use ring::aead::{AES_256_GCM, UnboundKey};

        assert_eq!(
            std::env::var("GA4_MCP_OAUTH_PG_FIXTURE").as_deref(),
            Ok("1")
        );
        let cluster = std::env::var("GA4_MCP_QUOTA_FIXTURE_CLUSTER_ID").unwrap();
        let config = PgConnectionConfig::from_dsn(
            "host=/var/run/postgresql dbname=ga4_quota_fixture user=runner sslmode=disable",
        )
        .unwrap();
        let expected = PgIdentityExpectation::new(
            "ga4",
            "native-oauth-custody",
            cluster,
            "ga4_quota_fixture".to_owned(),
        )
        .unwrap();
        let (client, _driver) = config
            .connect_with_policy(PgInsecureTlsPolicy::AllowRequireAndPrefer)
            .await
            .unwrap();
        client
            .batch_execute("SET statement_timeout = '2500ms'; SET lock_timeout = '2000ms'")
            .await
            .unwrap();
        verify_postgres_identity(&client, &expected).await.unwrap();
        Arc::new(Self {
            client,
            key: LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).unwrap()),
            inflight: Semaphore::new(64),
        })
    }

    pub(super) async fn admit(
        self: &Arc<Self>,
        subject: &str,
        client: OAuthClientConfig,
        secret: SecretString,
        deadline: Instant,
    ) -> Result<PgRefreshGrant, NativeOAuthError> {
        let _permit = self.inflight.try_acquire().map_err(unavailable)?;
        let id = uuid::Uuid::new_v4().to_string();
        let binding = grant_binding(subject, &client)?;
        let sealed = seal(&self.key, &id, &binding, 0, &secret)?;
        let sample: i64 = tokio::time::timeout(
            QUERY_TIMEOUT,
            self.client
                .query_one("SELECT ga4_mcp_oauth.sample_clock()", &[]),
        )
        .await
        .map_err(unavailable)?
        .map_err(unavailable)?
        .try_get(0)
        .map_err(unavailable)?;
        let ttl = deadline
            .saturating_duration_since(Instant::now())
            .as_secs()
            .min(3600) as i64;
        if ttl == 0 {
            return Err(NativeOAuthError::InvalidGrant);
        }
        let admitted: bool = tokio::time::timeout(
            QUERY_TIMEOUT,
            self.client.query_one(
                "SELECT ga4_mcp_oauth.create_grant($1, $2, $3, $4, $5)",
                &[&id, &binding.as_slice(), &sealed.as_slice(), &sample, &ttl],
            ),
        )
        .await
        .map_err(unavailable)?
        .map_err(unavailable)?
        .try_get(0)
        .map_err(unavailable)?;
        if !admitted || Instant::now() >= deadline {
            return Err(NativeOAuthError::InvalidGrant);
        }
        Ok(PgRefreshGrant {
            store: self.clone(),
            id,
            binding,
            client,
        })
    }
}

fn grant_binding(subject: &str, client: &OAuthClientConfig) -> Result<[u8; 32], NativeOAuthError> {
    let identity = serde_json::to_vec(&(
        "ga4-google-refresh-v1",
        GOOGLE_ISSUER,
        client.client_id(),
        subject,
        provider_scopes(),
    ))
    .map_err(unavailable)?;
    Ok(Sha256::digest(identity).into())
}

impl PgRefreshGrant {
    // Stable immutable handle identity, not process-local Arc identity.
    pub(super) fn same_grant(&self, other: &Self) -> bool {
        self.id == other.id && self.binding == other.binding
    }

    async fn claim(&self) -> Result<Lease, NativeOAuthError> {
        let row = tokio::time::timeout(
            QUERY_TIMEOUT,
            self.store.client.query_opt(
                "SELECT * FROM ga4_mcp_oauth.claim_refresh($1, $2)",
                &[&self.id, &self.binding.as_slice()],
            ),
        )
        .await
        .map_err(unavailable)?
        .map_err(unavailable)?
        .ok_or(NativeOAuthError::InvalidGrant)?;
        let generation: i64 = row.try_get(0).map_err(unavailable)?;
        let remaining: i64 = row.try_get(2).map_err(unavailable)?;
        if generation <= 0 || !(1..=3600).contains(&remaining) {
            return Err(NativeOAuthError::InvalidGrant);
        }
        Ok(Lease {
            generation,
            sealed: row.try_get(1).map_err(unavailable)?,
            remaining: Duration::from_secs(remaining as u64),
        })
    }

    async fn finish(
        &self,
        generation: i64,
        replacement: &SecretString,
        rotation_ttl: Option<i64>,
    ) -> Result<Duration, NativeOAuthError> {
        let sealed = seal(
            &self.store.key,
            &self.id,
            &self.binding,
            generation,
            replacement,
        )?;
        let remaining: i64 = tokio::time::timeout(
            QUERY_TIMEOUT,
            self.store.client.query_one(
                "SELECT ga4_mcp_oauth.finish_refresh($1, $2, $3, $4, $5)",
                &[
                    &self.id,
                    &self.binding.as_slice(),
                    &generation,
                    &sealed.as_slice(),
                    &rotation_ttl,
                ],
            ),
        )
        .await
        .map_err(unavailable)?
        .map_err(unavailable)?
        .try_get(0)
        .map_err(unavailable)?;
        if !(1..=3600).contains(&remaining) {
            return Err(NativeOAuthError::InvalidGrant);
        }
        Ok(Duration::from_secs(remaining as u64))
    }

    // No process-local access cache: this contained path must prove rotation
    // fencing before adding a bounded shared access cache. A rejected claim
    // or ambiguous provider result never falls back to a previous token.
    pub(super) async fn access_token(&self) -> Result<SecretString, NativeOAuthError> {
        let _permit = self.store.inflight.try_acquire().map_err(unavailable)?;
        let started = Instant::now();
        let lease = self.claim().await?;
        let previous = unseal(
            &self.store.key,
            &self.id,
            &self.binding,
            lease.generation - 1,
            lease.sealed,
        )?;
        let authority_deadline = started + lease.remaining;
        if Instant::now() >= authority_deadline {
            return Err(NativeOAuthError::InvalidGrant);
        }
        let config =
            OAuthRefreshConfig::new(self.client.clone(), previous.clone(), provider_scopes())
                .map_err(unavailable)?;
        let tokens = refresh_access_token_with_timeout(&config, EXCHANGE_TIMEOUT)
            .await
            .map_err(unavailable)?;
        let access_ttl = validate_strict_access_token_response(
            &tokens,
            &provider_scopes(),
            MAX_PROVIDER_ACCESS_TTL,
        )
        .map_err(|_| NativeOAuthError::InvalidGrant)?;
        let rotation_ttl = tokens
            .refresh_token_expires_in
            .map(|seconds| seconds.min(3600) as i64);
        if rotation_ttl == Some(0) || Instant::now() >= authority_deadline.min(started + access_ttl)
        {
            return Err(NativeOAuthError::InvalidGrant);
        }
        let replacement = tokens.refresh_token.as_ref().unwrap_or(&previous);
        let remaining = self
            .finish(lease.generation, replacement, rotation_ttl)
            .await?;
        if Instant::now() >= (started + remaining).min(started + access_ttl) {
            return Err(NativeOAuthError::InvalidGrant);
        }
        tokens.access_token.ok_or(NativeOAuthError::InvalidGrant)
    }

    #[cfg(all(test, target_os = "linux"))]
    async fn revoke(&self) -> bool {
        self.store
            .client
            .query_one(
                "SELECT ga4_mcp_oauth.revoke_grant($1, $2)",
                &[&self.id, &self.binding.as_slice()],
            )
            .await
            .unwrap()
            .get(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::aead::{AES_256_GCM, UnboundKey};

    #[test]
    fn encrypted_custody_binds_grant_subject_and_generation() {
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[7; 32]).unwrap());
        let secret = SecretString::new("synthetic-refresh");
        let id = uuid::Uuid::new_v4().to_string();
        let sealed = seal(&key, &id, &[1; 32], 0, &secret).unwrap();
        assert_ne!(sealed, seal(&key, &id, &[1; 32], 0, &secret).unwrap());
        assert_eq!(
            unseal(&key, &id, &[1; 32], 0, sealed.clone()).unwrap(),
            secret
        );
        assert!(unseal(&key, &id, &[2; 32], 0, sealed.clone()).is_err());
        assert!(unseal(&key, &id, &[1; 32], 1, sealed.clone()).is_err());
        assert!(unseal(&key, "different-id", &[1; 32], 0, sealed.clone()).is_err());
        let wrong = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[8; 32]).unwrap());
        assert!(unseal(&wrong, &id, &[1; 32], 0, sealed.clone()).is_err());
        let mut corrupt = sealed;
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(unseal(&key, &id, &[1; 32], 0, corrupt).is_err());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires the isolated PostgreSQL OAuth fixture"]
    async fn independent_custody_connections_fence_rotation_crash_and_revocation() {
        use axum::{Form, Json, Router, routing::post};
        use serde_json::json;
        use std::{
            collections::HashMap,
            sync::atomic::{AtomicUsize, Ordering},
        };

        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let app = Router::new().route(
            "/token",
            post(move |Form(form): Form<HashMap<String, String>>| {
                let observed = observed.clone();
                async move {
                    let n = observed.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(
                        form["refresh_token"],
                        if n == 0 { "fixture-old" } else { "fixture-new" }
                    );
                    Json(json!({
                        "access_token": "fixture-access", "refresh_token": "fixture-new",
                        "scope": provider_scopes().join(" "), "token_type": "Bearer",
                        "expires_in": 60, "refresh_token_expires_in": 90
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = OAuthClientConfig::new_allow_insecure_loopback(
            "fixture-provider",
            None,
            format!("{origin}/auth"),
            format!("{origin}/token"),
        )
        .unwrap();
        let first = PgRefreshStore::fixture([7; 32]).await;
        let second = PgRefreshStore::fixture([7; 32]).await;
        let grant = first
            .admit(
                "fixture-subject",
                client,
                SecretString::new("fixture-old"),
                Instant::now() + Duration::from_secs(120),
            )
            .await
            .unwrap();
        assert_eq!(
            grant.access_token().await.unwrap().expose_secret(),
            "fixture-access"
        );
        let mut replacement = grant.clone();
        replacement.store = second;
        // Drop the original connection before exercising the persisted rotation.
        drop(grant);
        drop(first);
        assert_eq!(
            replacement.access_token().await.unwrap().expose_secret(),
            "fixture-access"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let lease = replacement.claim().await.unwrap();
        let mut grant = replacement.clone();
        grant.store = PgRefreshStore::fixture([7; 32]).await;
        assert!(grant.claim().await.is_err());
        // Replace that connection too, without reviving an abandoned lease.
        grant.store = PgRefreshStore::fixture([7; 32]).await;
        // An abandoned lease remains spent across replacement connections.
        assert!(grant.access_token().await.is_err());
        assert!(grant.revoke().await);
        assert!(
            replacement
                .finish(
                    lease.generation,
                    &SecretString::new("fixture-new"),
                    Some(90)
                )
                .await
                .is_err()
        );
        assert!(replacement.access_token().await.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(
            grant
                .store
                .client
                .simple_query("SELECT * FROM ga4_mcp_oauth.refresh_grant")
                .await
                .unwrap_err()
                .code()
                == Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
        );
        task.abort();
    }
}
