use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use fw_schema::{PrincipalId, PrincipalInfo, TenantId};
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use crate::PgPool;
use crate::Result;

pub const KEY_PREFIX: &str = "fwk_";

/// A freshly generated API key. The secret is shown once and never stored.
pub struct ApiKey {
    pub secret: String,
    pub prefix: String,
    pub hash: [u8; 32],
}

impl ApiKey {
    /// 256 bits of OS randomness, so plain SHA-256 is enough for storage.
    pub fn generate() -> Result<Self> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|e| crate::StoreError::Other(e.to_string()))?;
        let secret = format!("{KEY_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw));
        Ok(Self {
            prefix: secret[..8].to_string(),
            hash: hash_key(&secret),
            secret,
        })
    }
}

pub fn hash_key(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthInfo {
    pub key_id: Uuid,
    pub tenant: TenantId,
    pub principal: PrincipalId,
    /// Identity and team memberships, as policy sees the caller.
    pub info: PrincipalInfo,
    /// Tags an administrator set on the key (M16), for usage attribution.
    pub key_tags: std::collections::BTreeMap<String, String>,
    /// The client address of the request being authenticated (M16), resolved
    /// by the client middleware under the tenant's `ip_mode`. Decision records
    /// carry it as well as usage rows.
    pub client: Option<std::net::IpAddr>,
}

tokio::task_local! {
    static CLIENT: Option<std::net::IpAddr>;
}

/// Run `f` knowing which address the request it serves came from.
pub async fn with_client<F: std::future::Future>(
    from: Option<std::net::IpAddr>,
    f: F,
) -> F::Output {
    CLIENT.scope(from, f).await
}

/// The address the request being served came from, inside [`with_client`].
pub fn client() -> Option<std::net::IpAddr> {
    CLIENT.try_with(|c| *c).ok().flatten()
}

/// Look up a presented bearer secret. Returns `None` for unknown or revoked
/// keys. Goes through the `fw_authenticate` function so the application role
/// never needs a blanket row-level-security bypass.
pub async fn authenticate(pool: &PgPool, secret: &str) -> Result<Option<AuthInfo>> {
    if !secret.starts_with(KEY_PREFIX) {
        return Ok(None);
    }
    let hash = hash_key(secret);
    let row = sqlx::query(
        "SELECT key_id, tenant_id, principal_id, kind, display_name, teams, key_tags
           FROM fw_authenticate($1)",
    )
    .bind(hash.as_slice())
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|r| {
        let principal = PrincipalId(r.get("principal_id"));
        AuthInfo {
            key_id: r.get("key_id"),
            tenant: TenantId(r.get("tenant_id")),
            client: None,
            principal,
            info: PrincipalInfo {
                id: principal,
                kind: r.get("kind"),
                name: r.get("display_name"),
                teams: r.get("teams"),
            },
            key_tags: crate::usage::tags_of(&r.get::<serde_json::Value, _>("key_tags")),
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_keys_are_unique_and_hash_matches() {
        let a = ApiKey::generate().unwrap();
        let b = ApiKey::generate().unwrap();
        assert_ne!(a.secret, b.secret);
        assert!(a.secret.starts_with("fwk_"));
        assert_eq!(a.prefix.len(), 8);
        assert_eq!(hash_key(&a.secret), a.hash);
        assert_ne!(a.hash, b.hash);
    }
}
