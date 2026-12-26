//! Signed checkpoints.
//!
//! Every interval, for each chain with new records, the node signs
//! `(tenant, node, seq, head hash, time)` with its Ed25519 key and stores the
//! signature in `checkpoints` next to the public key. A checkpoint pins the
//! chain: `fw audit verify` recomputes the hash at that sequence number and
//! compares, and a checkpoint beyond the last record means the tail was cut.
//!
//! The private key lives only in the gateway's environment (`FW_AUDIT_SIGNING_KEY`,
//! a 32-byte seed in hex, made by `fw audit keygen`). Checkpoints live in the
//! same database as the records, so someone who can rewrite the table *and*
//! holds the key (or is not checked against a pinned public key) can rewrite
//! history; see the README for what that does and does not protect against.

use std::time::Duration;

use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use fw_store::{tenant_tx, PgPool};
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use crate::record::now_micros;

const DOMAIN: &[u8] = b"fw-audit-checkpoint-v1\0";

/// The node's checkpoint signing key.
pub struct Signer {
    key: SigningKey,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Signer({})", self.key_id())
    }
}

impl Signer {
    /// A fresh random key: `(seed in hex, signer)`.
    pub fn generate() -> Result<(String, Self), String> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| format!("no randomness available: {e}"))?;
        Ok((hex::encode(seed), Self::from_seed(seed)))
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(&seed),
        }
    }

    pub fn from_hex(seed: &str) -> Result<Self, String> {
        let b = hex::decode(seed.trim()).map_err(|_| "expected 64 hex characters".to_string())?;
        let seed: [u8; 32] = b
            .try_into()
            .map_err(|_| "expected 64 hex characters (a 32-byte seed)".to_string())?;
        Ok(Self::from_seed(seed))
    }

    /// `FW_AUDIT_SIGNING_KEY`, if set.
    pub fn from_env() -> Result<Option<Self>, String> {
        match std::env::var("FW_AUDIT_SIGNING_KEY") {
            Ok(v) if !v.trim().is_empty() => Self::from_hex(&v).map(Some),
            _ => Ok(None),
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    pub fn key_id(&self) -> String {
        key_id(&self.public_key())
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.key.sign(message).to_bytes().to_vec()
    }
}

/// A short stable name for a public key.
pub fn key_id(public_key: &[u8]) -> String {
    hex::encode(&Sha256::digest(public_key)[..8])
}

/// What a checkpoint signature covers.
pub fn message(tenant: Uuid, node: &str, seq: i64, head: &[u8], created_us: i64) -> Vec<u8> {
    let mut m = Vec::with_capacity(96 + node.len());
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(tenant.as_bytes());
    m.extend_from_slice(&(node.len() as u32).to_be_bytes());
    m.extend_from_slice(node.as_bytes());
    m.extend_from_slice(&(seq as u64).to_be_bytes());
    m.extend_from_slice(&(head.len() as u32).to_be_bytes());
    m.extend_from_slice(head);
    m.extend_from_slice(&created_us.to_be_bytes());
    m
}

/// Check a signature against a public key.
pub fn verify_signature(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(pk) = <[u8; 32]>::try_from(public_key) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(signature) else {
        return false;
    };
    VerifyingKey::from_bytes(&pk)
        .map(|vk| vk.verify(message, &sig).is_ok())
        .unwrap_or(false)
}

/// Sign the current head of every chain this node has written to, where a
/// chain has grown since its last checkpoint. Returns how many were written.
pub async fn write_checkpoints(
    pool: &PgPool,
    node: &str,
    signer: &Signer,
) -> Result<usize, String> {
    let e = |e: sqlx::Error| e.to_string();
    let tenants: Vec<Uuid> = sqlx::query_scalar("SELECT fw_audit_tenants($1)")
        .bind(node)
        .fetch_all(pool)
        .await
        .map_err(e)?;
    let mut written = 0;
    for tenant in tenants {
        let mut tx = tenant_tx(pool, tenant).await.map_err(|e| e.to_string())?;
        let head = sqlx::query(
            "SELECT seq, head_hash FROM audit_heads WHERE tenant_id = $1 AND node_id = $2",
        )
        .bind(tenant)
        .bind(node)
        .fetch_optional(&mut *tx)
        .await
        .map_err(e)?;
        let Some(head) = head else { continue };
        let seq: i64 = head.get("seq");
        let hash: Vec<u8> = head.get("head_hash");
        let last: Option<i64> = sqlx::query_scalar(
            "SELECT max(seq) FROM checkpoints WHERE tenant_id = $1 AND node_id = $2",
        )
        .bind(tenant)
        .bind(node)
        .fetch_one(&mut *tx)
        .await
        .map_err(e)?;
        if seq == 0 || last.is_some_and(|l| l >= seq) {
            continue;
        }
        let created_us = now_micros();
        let sig = signer.sign(&message(tenant, node, seq, &hash, created_us));
        sqlx::query(
            "INSERT INTO checkpoints (tenant_id, node_id, seq, head_hash, signature, key_id, public_key, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, fw_from_micros($8))
             ON CONFLICT DO NOTHING",
        )
        .bind(tenant)
        .bind(node)
        .bind(seq)
        .bind(&hash)
        .bind(&sig)
        .bind(signer.key_id())
        .bind(signer.public_key().to_vec())
        .bind(created_us)
        .execute(&mut *tx)
        .await
        .map_err(e)?;
        tx.commit().await.map_err(e)?;
        written += 1;
    }
    Ok(written)
}

/// Checkpoint on a timer until the task is dropped.
pub fn spawn_checkpointer(
    pool: PgPool,
    node: String,
    signer: std::sync::Arc<Signer>,
    every: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(every).await;
            match write_checkpoints(&pool, &node, &signer).await {
                Ok(n) if n > 0 => tracing::debug!(checkpoints = n, "audit checkpoint written"),
                Ok(_) => {}
                Err(e) => tracing::error!(error = %e, "audit checkpoint failed"),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let (seed, s) = Signer::generate().unwrap();
        assert_eq!(seed.len(), 64);
        let again = Signer::from_hex(&seed).unwrap();
        assert_eq!(s.public_key(), again.public_key());
        let m = message(Uuid::nil(), "n", 5, &[1; 32], 99);
        let sig = s.sign(&m);
        assert!(verify_signature(&s.public_key(), &m, &sig));
        // Every field is covered.
        for other in [
            message(Uuid::from_u128(1), "n", 5, &[1; 32], 99),
            message(Uuid::nil(), "m", 5, &[1; 32], 99),
            message(Uuid::nil(), "n", 6, &[1; 32], 99),
            message(Uuid::nil(), "n", 5, &[2; 32], 99),
            message(Uuid::nil(), "n", 5, &[1; 32], 100),
        ] {
            assert!(!verify_signature(&s.public_key(), &other, &sig));
        }
        let (_, s2) = Signer::generate().unwrap();
        assert!(!verify_signature(&s2.public_key(), &m, &sig));
        assert!(!verify_signature(&s.public_key(), &m, &sig[..10]));
    }

    #[test]
    fn bad_seeds_are_rejected() {
        assert!(Signer::from_hex("abc").is_err());
        assert!(Signer::from_hex(&"zz".repeat(32)).is_err());
        assert!(Signer::from_hex(&"ab".repeat(31)).is_err());
        assert!(format!("{:?}", Signer::from_hex(&"ab".repeat(32)).unwrap()).starts_with("Signer("));
    }
}
