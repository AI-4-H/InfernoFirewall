//! Encryption of upstream credentials at rest.
//!
//! AES-256-GCM under a master key the gateway reads from `FW_MASTER_KEY` (32
//! random bytes, base64). Every ciphertext is bound to the tenant and server it
//! belongs to through the associated data, so a row copied to another server or
//! tenant does not decrypt. The master key never reaches Postgres; losing it
//! means credentials must be entered again. Changing the key means either
//! re-entering them or re-sealing every row at once (`fw keys rotate`, see
//! `rotation`), because the key ID stored beside each ciphertext will no
//! longer match the new key.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use sha2::{Digest, Sha256};

use crate::{Result, StoreError};

fn err(m: &str) -> StoreError {
    StoreError::Other(m.to_string())
}

#[derive(Clone)]
pub struct MasterKey {
    key: [u8; 32],
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print key material.
        write!(f, "MasterKey({})", self.id())
    }
}

/// A sealed credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub key_id: String,
}

impl MasterKey {
    /// A fresh random key, base64-encoded for `FW_MASTER_KEY`.
    pub fn generate() -> Result<String> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|e| StoreError::Other(e.to_string()))?;
        Ok(STANDARD.encode(raw))
    }

    pub fn from_base64(s: &str) -> Result<Self> {
        let raw = STANDARD
            .decode(s.trim())
            .or_else(|_| URL_SAFE_NO_PAD.decode(s.trim()))
            .map_err(|_| err("the master key is not valid base64"))?;
        let key: [u8; 32] = raw
            .try_into()
            .map_err(|_| err("the master key must be exactly 32 bytes"))?;
        Ok(Self { key })
    }

    /// `FW_MASTER_KEY`, if set. A set but invalid key is an error.
    pub fn from_env() -> Result<Option<Self>> {
        match std::env::var("FW_MASTER_KEY") {
            Ok(v) if !v.trim().is_empty() => Self::from_base64(&v).map(Some),
            _ => Ok(None),
        }
    }

    /// Short identifier of this key (not secret), stored beside each ciphertext.
    pub fn id(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"fw-master-key-id");
        h.update(self.key);
        hex::encode(&h.finalize()[..6])
    }

    fn cipher(&self) -> Result<Aes256Gcm> {
        Aes256Gcm::new_from_slice(&self.key).map_err(|_| err("invalid master key"))
    }

    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Sealed> {
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|e| StoreError::Other(e.to_string()))?;
        let ciphertext = self
            .cipher()?
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| err("encryption failed"))?;
        Ok(Sealed {
            ciphertext,
            nonce: nonce.to_vec(),
            key_id: self.id(),
        })
    }

    pub fn open(&self, aad: &[u8], sealed: &Sealed) -> Result<Vec<u8>> {
        if sealed.key_id != self.id() {
            return Err(err(
                "the credential was encrypted under a different master key",
            ));
        }
        let nonce: [u8; 12] = sealed
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| err("stored nonce is malformed"))?;
        self.cipher()?
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &sealed.ciphertext,
                    aad,
                },
            )
            .map_err(|_| err("the credential could not be decrypted"))
    }
}

/// Open a ciphertext bound to any one of `aads`, the current form first.
pub(crate) fn open_any(key: &MasterKey, aads: &[Vec<u8>], sealed: &Sealed) -> Result<Vec<u8>> {
    let mut first = None;
    for aad in aads {
        match key.open(aad, sealed) {
            Ok(plain) => return Ok(plain),
            Err(e) => first = first.or(Some(e)),
        }
    }
    Err(first.unwrap_or_else(|| err("the credential could not be decrypted")))
}

/// Everything an MCP server's stored ciphertext may be bound to.
pub(crate) fn mcp_credential_aads(tenant: uuid::Uuid, server: &str, url: &str) -> Vec<Vec<u8>> {
    vec![
        credential_aad(tenant, server, url),
        legacy_credential_aad(tenant, server),
    ]
}

/// What an MCP server's ciphertext is bound to. As with a provider's, the URL
/// is part of it, so a credential opens only for the address it was entered for.
pub fn credential_aad(tenant: uuid::Uuid, server: &str, url: &str) -> Vec<u8> {
    let mut aad = b"fw-mcp-credential-url\0".to_vec();
    aad.extend_from_slice(tenant.as_bytes());
    aad.push(0);
    aad.extend_from_slice(server.as_bytes());
    aad.push(0);
    aad.extend_from_slice(url.as_bytes());
    aad
}

/// What an MCP server's ciphertext was bound to before the URL was part of it.
/// Only for reading credentials stored then; nothing is sealed to it any more.
pub fn legacy_credential_aad(tenant: uuid::Uuid, server: &str) -> Vec<u8> {
    let mut aad = b"fw-mcp-credential\0".to_vec();
    aad.extend_from_slice(tenant.as_bytes());
    aad.push(0);
    aad.extend_from_slice(server.as_bytes());
    aad
}

/// What a model provider's ciphertext is bound to. The base URL is part of it,
/// so a credential opens only for the address it was entered for: pointing the
/// row somewhere else, by any route, leaves a credential that will not decrypt.
pub fn provider_credential_aad(tenant: uuid::Uuid, provider: &str, base_url: &str) -> Vec<u8> {
    let mut aad = b"fw-provider-credential\0".to_vec();
    aad.extend_from_slice(tenant.as_bytes());
    aad.push(0);
    aad.extend_from_slice(provider.as_bytes());
    aad.push(0);
    aad.extend_from_slice(base_url.as_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> MasterKey {
        MasterKey::from_base64(&MasterKey::generate().unwrap()).unwrap()
    }

    #[test]
    fn round_trip_and_binding() {
        let k = key();
        let t = uuid::Uuid::new_v4();
        let url = "https://files.test/mcp";
        let aad = credential_aad(t, "files", url);
        let sealed = k.seal(&aad, b"s3cret-token").unwrap();
        assert!(!sealed.ciphertext.windows(6).any(|w| w == b"s3cret"));
        assert_eq!(k.open(&aad, &sealed).unwrap(), b"s3cret-token");
        // Another server, URL, tenant or key, or a flipped bit: no.
        assert!(k.open(&credential_aad(t, "other", url), &sealed).is_err());
        assert!(k
            .open(&credential_aad(t, "files", "https://evil.test"), &sealed)
            .is_err());
        assert!(k.open(&legacy_credential_aad(t, "files"), &sealed).is_err());
        assert!(k
            .open(&credential_aad(uuid::Uuid::new_v4(), "files", url), &sealed)
            .is_err());
        assert!(key().open(&aad, &sealed).is_err());
        let mut bad = sealed.clone();
        bad.ciphertext[0] ^= 1;
        assert!(k.open(&aad, &bad).is_err());
        // Fresh nonce each time.
        assert_ne!(
            k.seal(&aad, b"x").unwrap().nonce,
            k.seal(&aad, b"x").unwrap().nonce
        );
    }

    #[test]
    fn a_provider_credential_opens_only_for_its_url() {
        let k = key();
        let t = uuid::Uuid::new_v4();
        let aad = provider_credential_aad(t, "openai", "https://api.openai.com");
        let sealed = k.seal(&aad, b"sk-test").unwrap();
        assert_eq!(k.open(&aad, &sealed).unwrap(), b"sk-test");
        let elsewhere = provider_credential_aad(t, "openai", "https://attacker.example");
        assert!(k.open(&elsewhere, &sealed).is_err());
        // Not interchangeable with an MCP credential of the same name either.
        let mcp = credential_aad(t, "openai", "https://api.openai.com");
        assert!(k.open(&mcp, &sealed).is_err());
    }

    #[test]
    fn keys_must_be_32_bytes_and_are_never_printed() {
        assert!(MasterKey::from_base64("c2hvcnQ=").is_err());
        assert!(MasterKey::from_base64("!!!").is_err());
        let k = key();
        let shown = format!("{k:?}");
        assert!(shown.starts_with("MasterKey(") && shown.len() < 30);
    }
}
