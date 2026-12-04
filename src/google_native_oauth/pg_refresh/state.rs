//! Contained encrypted PostgreSQL repository for the toolkit native backend.
//!
//! A separate application-encryption key and a verified database namespace
//! bind each snapshot to its exact committed revision. The database updates
//! the snapshot and retires provider custody rows atomically. No production
//! startup/key provisioning is introduced by this module.

use super::*;
use crate::google_native_oauth::{GoogleNativeCredentials, MAX_LOCAL_GRANT_TTL, ProviderCustody};
use mcp_toolkit_auth::native_oauth::durable::{
    NativeCredentialCodec, NativeStateRepository, NativeStateRevision,
};
use ring::aead::{AES_256_GCM, UnboundKey};

const MAX_STATE_BYTES: usize = 64 * 1024 * 1024;
const MAX_RETIRED: usize = 8192;

pub(super) struct PgNativeStateRepository {
    refresh: Arc<PgRefreshStore>,
    key: LessSafeKey,
    namespace: String,
    browser: bool,
}

pub(super) struct PgNativeCredentialCodec {
    refresh: Arc<PgRefreshStore>,
    client: OAuthClientConfig,
}

impl PgNativeStateRepository {
    // The caller must provide an operator-provisioned key distinct from the
    // refresh encryption key, and the verified cluster/deployment namespace.
    pub(super) fn new(
        refresh: Arc<PgRefreshStore>,
        key: &[u8; 32],
        namespace: String,
    ) -> Result<Self, NativeOAuthError> {
        if namespace.is_empty() || namespace.len() > 512 {
            return Err(NativeOAuthError::InvalidConfiguration);
        }
        Ok(Self {
            refresh,
            key: LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).map_err(unavailable)?),
            namespace,
            browser: false,
        })
    }

    pub(super) fn new_browser(
        refresh: Arc<PgRefreshStore>,
        key: &[u8; 32],
        namespace: String,
    ) -> Result<Self, NativeOAuthError> {
        let mut repository = Self::new(refresh, key, namespace)?;
        repository.browser = true;
        Ok(repository)
    }

    fn associated_data(&self, revision: u64) -> Vec<u8> {
        let mut data = if self.browser {
            b"ga4-native-oauth-browser-v1\0".to_vec()
        } else {
            b"ga4-native-oauth-state-v1\0".to_vec()
        };
        data.extend_from_slice(&(self.namespace.len() as u64).to_be_bytes());
        data.extend_from_slice(self.namespace.as_bytes());
        data.extend_from_slice(&revision.to_be_bytes());
        data
    }

    fn seal(&self, revision: u64, mut payload: Vec<u8>) -> Result<Vec<u8>, NativeOAuthError> {
        if payload.is_empty() || payload.len() > MAX_STATE_BYTES {
            return Err(NativeOAuthError::Capacity);
        }
        let mut nonce = [0_u8; NONCE_LEN];
        SystemRandom::new().fill(&mut nonce).map_err(unavailable)?;
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(self.associated_data(revision)),
                &mut payload,
            )
            .map_err(unavailable)?;
        let mut sealed = nonce.to_vec();
        sealed.append(&mut payload);
        Ok(sealed)
    }

    fn unseal(&self, revision: u64, mut sealed: Vec<u8>) -> Result<Vec<u8>, NativeOAuthError> {
        if !(NONCE_LEN + 17..=MAX_STATE_BYTES + NONCE_LEN + 16).contains(&sealed.len()) {
            return Err(NativeOAuthError::Unavailable);
        }
        let nonce = Nonce::try_assume_unique_for_key(&sealed[..NONCE_LEN]).map_err(unavailable)?;
        let plaintext = self
            .key
            .open_in_place(
                nonce,
                Aad::from(self.associated_data(revision)),
                &mut sealed[NONCE_LEN..],
            )
            .map_err(unavailable)?;
        Ok(plaintext.to_vec())
    }
}

fn parse_reference(reference: &[u8]) -> Result<(String, [u8; 32]), NativeOAuthError> {
    if reference.len() != 68 {
        return Err(NativeOAuthError::InvalidGrant);
    }
    let id = std::str::from_utf8(&reference[..36]).map_err(unavailable)?;
    let parsed = uuid::Uuid::parse_str(id).map_err(unavailable)?;
    if parsed.to_string() != id {
        return Err(NativeOAuthError::InvalidGrant);
    }
    let binding = reference[36..].try_into().map_err(unavailable)?;
    Ok((id.to_owned(), binding))
}

#[async_trait::async_trait]
impl NativeStateRepository for PgNativeStateRepository {
    async fn load(&self) -> Result<NativeStateRevision, NativeOAuthError> {
        let _permit = self.refresh.inflight.try_acquire().map_err(unavailable)?;
        let query = if self.browser {
            "SELECT * FROM ga4_mcp_oauth.load_browser_state()"
        } else {
            "SELECT * FROM ga4_mcp_oauth.load_native_state()"
        };
        let row = tokio::time::timeout(
            QUERY_TIMEOUT,
            self.refresh.client.query_one(query, &[]),
        )
        .await
        .map_err(unavailable)?
        .map_err(unavailable)?;
        let revision: i64 = row.try_get(0).map_err(unavailable)?;
        let clock: i64 = row.try_get(1).map_err(unavailable)?;
        let sealed: Option<Vec<u8>> = row.try_get(2).map_err(unavailable)?;
        let revision = u64::try_from(revision).map_err(unavailable)?;
        let database_unix_ms = u64::try_from(clock).map_err(unavailable)?;
        let payload = sealed
            .map(|value| self.unseal(revision, value))
            .transpose()?;
        Ok(NativeStateRevision {
            revision,
            database_unix_ms,
            payload,
        })
    }

    async fn commit(
        &self,
        revision: u64,
        payload: Vec<u8>,
        retired: Vec<Vec<u8>>,
    ) -> Result<bool, NativeOAuthError> {
        let _permit = self.refresh.inflight.try_acquire().map_err(unavailable)?;
        if retired.len() > MAX_RETIRED {
            return Err(NativeOAuthError::Capacity);
        }
        let expected = i64::try_from(revision).map_err(unavailable)?;
        let next = revision
            .checked_add(1)
            .ok_or(NativeOAuthError::Unavailable)?;
        let sealed = self.seal(next, payload)?;
        if self.browser {
            if !retired.is_empty() {
                return Err(NativeOAuthError::InvalidConfiguration);
            }
            return tokio::time::timeout(
                QUERY_TIMEOUT,
                self.refresh.client.query_one(
                    "SELECT ga4_mcp_oauth.commit_browser_state($1, $2)",
                    &[&expected, &sealed],
                ),
            )
            .await
            .map_err(unavailable)?
            .map_err(unavailable)?
            .try_get(0)
            .map_err(unavailable);
        }
        let mut ids = Vec::with_capacity(retired.len());
        let mut bindings = Vec::with_capacity(retired.len());
        for reference in retired {
            let (id, binding) = parse_reference(&reference)?;
            ids.push(id);
            bindings.push(binding.to_vec());
        }
        // A timeout is an unknown commit outcome, not a CAS conflict.
        tokio::time::timeout(
            QUERY_TIMEOUT,
            self.refresh.client.query_one(
                "SELECT ga4_mcp_oauth.commit_native_state($1, $2, $3, $4)",
                &[&expected, &sealed, &ids, &bindings],
            ),
        )
        .await
        .map_err(unavailable)?
        .map_err(unavailable)?
        .try_get(0)
        .map_err(unavailable)
    }
}

impl PgNativeCredentialCodec {
    pub(super) fn new(refresh: Arc<PgRefreshStore>, client: OAuthClientConfig) -> Self {
        Self { refresh, client }
    }
}

impl NativeCredentialCodec<GoogleNativeCredentials> for PgNativeCredentialCodec {
    fn encode(
        &self,
        subject: &str,
        credential: &GoogleNativeCredentials,
    ) -> Result<Vec<u8>, NativeOAuthError> {
        let ProviderCustody::Durable(grant) = &credential.provider else {
            return Err(NativeOAuthError::InvalidGrant);
        };
        if subject != credential.subject || grant.binding != grant_binding(subject, &self.client)? {
            return Err(NativeOAuthError::InvalidGrant);
        }
        let mut reference = grant.id.as_bytes().to_vec();
        reference.extend_from_slice(&grant.binding);
        parse_reference(&reference)?;
        Ok(reference)
    }

    fn decode(
        &self,
        subject: &str,
        reference: &[u8],
    ) -> Result<Arc<GoogleNativeCredentials>, NativeOAuthError> {
        let (id, binding) = parse_reference(reference)?;
        if binding != grant_binding(subject, &self.client)? {
            return Err(NativeOAuthError::InvalidGrant);
        }
        Ok(Arc::new(GoogleNativeCredentials {
            subject: subject.to_owned(),
            provider: ProviderCustody::Durable(PgRefreshGrant {
                store: self.refresh.clone(),
                id,
                binding,
                client: self.client.clone(),
            }),
            // This is only a local ceiling. Every provider exchange must
            // claim the original unextended database lifetime.
            expires: Instant::now() + MAX_LOCAL_GRANT_TTL,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcp_toolkit_auth::native_oauth::{
        LocalTokenVerifier, NativeAuthorizationRequest, NativeOAuthBackend, NativeOAuthConfig,
        NativeOAuthLimits, NativePublicClient, durable::DurableNativeOAuthBackend,
    };
    use std::collections::BTreeSet;

    const RESOURCE: &str = "https://mcp.example/mcp";
    const REDIRECT: &str = "http://127.0.0.1:5555/callback";
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn scopes() -> BTreeSet<String> {
        BTreeSet::from(["ga4:read".to_owned()])
    }

    fn config() -> NativeOAuthConfig {
        NativeOAuthConfig {
            issuer: "https://mcp.example".into(),
            resource: RESOURCE.into(),
            clients: vec![NativePublicClient {
                client_id: "fixture".into(),
                redirect_uris: vec![REDIRECT.into()],
                scopes: scopes(),
            }],
            limits: NativeOAuthLimits {
                max_pending: 8,
                max_grants: 8,
                pending_ttl: Duration::from_secs(60),
                code_ttl: Duration::from_secs(30),
                access_ttl: Duration::from_secs(60),
                grant_ttl: Duration::from_secs(120),
            },
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires isolated PostgreSQL native OAuth fixture"]
    async fn independent_native_state_connections_and_atomic_retirement() {
        let cluster = std::env::var("GA4_MCP_QUOTA_FIXTURE_CLUSTER_ID").unwrap();
        let namespace = format!("ga4/native-oauth/ga4_quota_fixture/{cluster}");
        let client = OAuthClientConfig::new_allow_insecure_loopback(
            "synthetic-provider",
            None,
            "http://127.0.0.1:1/auth",
            "http://127.0.0.1:1/token",
        )
        .unwrap();
        let first_db = PgRefreshStore::fixture([7; 32]).await;
        let second_db = PgRefreshStore::fixture([7; 32]).await;
        let first_repo = Arc::new(
            PgNativeStateRepository::new(first_db.clone(), &[8; 32], namespace.clone()).unwrap(),
        );
        let second_repo = Arc::new(
            PgNativeStateRepository::new(second_db.clone(), &[8; 32], namespace.clone()).unwrap(),
        );
        let first = DurableNativeOAuthBackend::new(
            config(),
            first_repo.clone(),
            Arc::new(PgNativeCredentialCodec::new(
                first_db.clone(),
                client.clone(),
            )),
        )
        .unwrap();
        let second = DurableNativeOAuthBackend::new(
            config(),
            second_repo.clone(),
            Arc::new(PgNativeCredentialCodec::new(
                second_db.clone(),
                client.clone(),
            )),
        )
        .unwrap();

        let transaction = first
            .begin(NativeAuthorizationRequest {
                client_id: "fixture".into(),
                redirect_uri: REDIRECT.into(),
                resource: RESOURCE.into(),
                state: "fixture-state".into(),
                scopes: scopes(),
                s256_challenge: CHALLENGE.into(),
            })
            .await
            .unwrap();
        let provider_grant = second_db
            .admit(
                "subject",
                client.clone(),
                SecretString::new("synthetic-refresh"),
                Instant::now() + Duration::from_secs(120),
            )
            .await
            .unwrap();
        let credentials = Arc::new(GoogleNativeCredentials {
            subject: "subject".into(),
            provider: ProviderCustody::Durable(provider_grant.clone()),
            expires: Instant::now() + Duration::from_secs(120),
        });
        let redirect = second
            .complete(
                transaction.expose_secret(),
                "subject".into(),
                &scopes(),
                credentials,
            )
            .await
            .unwrap();
        let url = reqwest::Url::parse(redirect.expose_secret()).unwrap();
        let code = url
            .query_pairs()
            .find(|(key, _)| key == "code")
            .unwrap()
            .1
            .into_owned();
        let tokens = first
            .exchange_code("fixture", REDIRECT, RESOURCE, &code, VERIFIER)
            .await
            .unwrap();
        assert!(
            second
                .claims_for_access_token_async(tokens.access_token.expose_secret())
                .await
                .is_ok()
        );

        // Different encryption key cannot recover any authority.
        let wrong = Arc::new(
            PgNativeStateRepository::new(second_db.clone(), &[9; 32], namespace.clone()).unwrap(),
        );
        let wrong_backend = DurableNativeOAuthBackend::new(
            config(),
            wrong,
            Arc::new(PgNativeCredentialCodec::new(
                second_db.clone(),
                client.clone(),
            )),
        )
        .unwrap();
        assert!(
            wrong_backend
                .verified_grant(tokens.access_token.expose_secret())
                .await
                .is_err()
        );
        // Independent connection after process-equivalent replacement.
        drop(first);
        drop(first_repo);
        drop(first_db);
        let replacement_db = PgRefreshStore::fixture([7; 32]).await;
        let replacement = DurableNativeOAuthBackend::new(
            config(),
            Arc::new(
                PgNativeStateRepository::new(replacement_db.clone(), &[8; 32], namespace).unwrap(),
            ),
            Arc::new(PgNativeCredentialCodec::new(replacement_db.clone(), client)),
        )
        .unwrap();
        let recovered = replacement
            .verified_grant(tokens.access_token.expose_secret())
            .await
            .unwrap();
        let ProviderCustody::Durable(recovered_grant) = &recovered.credentials.provider else {
            panic!("local fallback")
        };
        assert!(recovered_grant.same_grant(&provider_grant));
        let lease = recovered_grant.claim().await.unwrap();
        let rotated = replacement
            .refresh(
                "fixture",
                RESOURCE,
                tokens.refresh_token.expose_secret(),
                None,
            )
            .await
            .unwrap();
        assert!(
            second
                .verified_grant(tokens.access_token.expose_secret())
                .await
                .is_err()
        );
        // Replay must revoke the successor and delete the provider row in
        // the same commit, fencing a refresh already in flight.
        assert!(
            second
                .refresh(
                    "fixture",
                    RESOURCE,
                    tokens.refresh_token.expose_secret(),
                    None
                )
                .await
                .is_err()
        );
        assert!(
            replacement
                .verified_grant(rotated.access_token.expose_secret())
                .await
                .is_err()
        );
        assert!(
            recovered_grant
                .finish(
                    lease.generation,
                    &SecretString::new("synthetic-successor"),
                    None
                )
                .await
                .is_err()
        );
        assert!(provider_grant.claim().await.is_err());
        assert!(
            replacement_db
                .client
                .simple_query("SELECT * FROM ga4_mcp_oauth.native_state")
                .await
                .is_err()
        );
    }
}
