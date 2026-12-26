//! Fingerprints of registered documents (M11). The plaintext is never stored:
//! the tenant has an HMAC key sealed under the master key, and a registered
//! set stores keyed hashes of overlapping normalized word shingles. A request
//! matches a set when it contains at least `match_window` consecutive shingles
//! the set has (plan §M11). Normalizing is deliberately small — case and
//! whitespace folding, nothing else — so a retyped copy matches while a
//! paraphrase does not.

use std::collections::BTreeSet;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use fw_schema::TenantId;

use crate::secrets::MasterKey;
use crate::{tenant_tx, Result};

pub const DEFAULT_WINDOW: usize = 40;

/// The stored form: lowercased, whitespace folded to single spaces.
pub fn normalize(text: &str) -> String {
    text.to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// What the tenant's HMAC key is bound to.
pub fn fingerprint_key_aad(tenant: Uuid) -> Vec<u8> {
    let mut aad = b"fw-fingerprint-key\0".to_vec();
    aad.extend_from_slice(tenant.as_bytes());
    aad
}

pub async fn ensure_key(pool: &PgPool, tenant: TenantId, master: &MasterKey) -> Result<Vec<u8>> {
    let mut tx = tenant_tx(pool, tenant.0).await?;
    let row =
        sqlx::query("SELECT sealed, nonce, key_id FROM fingerprint_keys WHERE tenant_id = $1")
            .bind(tenant.0)
            .fetch_optional(&mut *tx)
            .await?;
    if let Some(r) = row {
        return master
            .open(
                &fingerprint_key_aad(tenant.0),
                &crate::secrets::Sealed {
                    ciphertext: r.get("sealed"),
                    nonce: r.get("nonce"),
                    key_id: r.get("key_id"),
                },
            )
            .map_err(|e| crate::StoreError::Other(e.to_string()));
    }
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| crate::StoreError::Other(e.to_string()))?;
    let sealed = master
        .seal(&fingerprint_key_aad(tenant.0), &raw)
        .map_err(|e| crate::StoreError::Other(e.to_string()))?;
    sqlx::query(
        "INSERT INTO fingerprint_keys (tenant_id, sealed, nonce, key_id) VALUES ($1, $2, $3, $4)",
    )
    .bind(tenant.0)
    .bind(&sealed.ciphertext)
    .bind(&sealed.nonce)
    .bind(&sealed.key_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(raw.to_vec())
}

/// Keyed hashes of every `window`-word shingle in the normalized text.
pub fn shingle_hashes(key: &[u8], normalized: &str, window: usize) -> Vec<Vec<u8>> {
    let words: Vec<&str> = normalized.split(' ').collect();
    if words.len() < window {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(words.len() - window + 1);
    for i in 0..=words.len() - window {
        // The key is always 32 bytes from `ensure_key`; an empty key cannot hash.
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key) else {
            continue;
        };
        mac.update(words[i..i + window].join(" ").as_bytes());
        out.push(mac.finalize().into_bytes().to_vec());
    }
    out
}

pub async fn register(
    pool: &PgPool,
    tenant: TenantId,
    master: &MasterKey,
    name: &str,
    window: usize,
    text: &str,
) -> Result<Uuid> {
    let key = ensure_key(pool, tenant, master).await?;
    let hashes = shingle_hashes(&key, &normalize(text), window);
    let mut tx = tenant_tx(pool, tenant.0).await?;
    let row = sqlx::query(
        "INSERT INTO fingerprint_sets (tenant_id, name, match_window) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(tenant.0)
    .bind(name)
    .bind(window as i32)
    .fetch_one(&mut *tx)
    .await?;
    let set_id: Uuid = row.get("id");
    for h in &hashes {
        sqlx::query("INSERT INTO fingerprints (tenant_id, set_id, hash) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
            .bind(tenant.0)
            .bind(set_id)
            .bind(h)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(set_id)
}

pub async fn list(pool: &PgPool, tenant: TenantId) -> Result<Vec<(String, usize)>> {
    let mut tx = tenant_tx(pool, tenant.0).await?;
    let rows = sqlx::query(
        "SELECT name, match_window FROM fingerprint_sets WHERE tenant_id = $1 ORDER BY name",
    )
    .bind(tenant.0)
    .fetch_all(&mut *tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| (r.get("name"), r.get::<i32, _>("match_window") as usize))
        .collect())
}

pub async fn remove(pool: &PgPool, tenant: TenantId, name: &str) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant.0).await?;
    let n = sqlx::query("DELETE FROM fingerprint_sets WHERE tenant_id = $1 AND name = $2")
        .bind(tenant.0)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(n.rows_affected() > 0)
}

/// Registered sets this text matches: at least `match_window` consecutive
/// shingle hits. `text` is raw request text; it is normalized here.
pub async fn match_text(
    pool: &PgPool,
    tenant: TenantId,
    master: &MasterKey,
    text: &str,
) -> Result<BTreeSet<String>> {
    let mut tx = tenant_tx(pool, tenant.0).await?;
    let sets =
        sqlx::query("SELECT id, name, match_window FROM fingerprint_sets WHERE tenant_id = $1")
            .bind(tenant.0)
            .fetch_all(&mut *tx)
            .await?;
    if sets.is_empty() {
        return Ok(BTreeSet::new());
    }
    let key = ensure_key(pool, tenant, master).await?;
    let normalized = normalize(text);
    let mut found = BTreeSet::new();
    for s in &sets {
        let window = s.get::<i32, _>("match_window") as usize;
        let hashes = shingle_hashes(&key, &normalized, window);
        if hashes.is_empty() {
            continue;
        }
        let hits = sqlx::query(
            "SELECT hash FROM fingerprints WHERE tenant_id = $1 AND set_id = $2 AND hash = ANY($3)",
        )
        .bind(tenant.0)
        .bind(s.get::<Uuid, _>("id"))
        .bind(&hashes)
        .fetch_all(&mut *tx)
        .await?;
        if hits.is_empty() {
            continue;
        }
        let hit: std::collections::HashSet<Vec<u8>> = hits.iter().map(|r| r.get("hash")).collect();
        // Longest run of consecutive shingles that are all in the set.
        let mut run = 0usize;
        for h in &hashes {
            run = if hit.contains(h) { run + 1 } else { 0 };
            if run >= window {
                found.insert(s.get::<String, _>("name"));
                break;
            }
        }
    }
    Ok(found)
}
