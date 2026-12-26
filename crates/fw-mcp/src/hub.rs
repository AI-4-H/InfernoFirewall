//! Clients and tool listings for many servers, shared across requests.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::client::{CallResult, Client, McpError, ServerSpec};

#[derive(Debug, Clone)]
pub struct HubConfig {
    /// For each request to a server.
    pub timeout: Duration,
    /// How long a server's tool list is reused. This bounds how quickly the
    /// gateway notices an upstream change.
    pub list_ttl: Duration,
    pub max_response_bytes: usize,
    /// Refuse loopback and private addresses too (see [`Client::new`]).
    pub deny_private: bool,
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            list_ttl: Duration::from_secs(30),
            max_response_bytes: 4 * 1024 * 1024,
            deny_private: false,
        }
    }
}

/// A client is reused while nothing about the server changes; rotating the
/// credential or moving the URL builds a new one.
#[derive(Clone, PartialEq, Eq, Hash)]
struct ClientKey {
    tenant: Uuid,
    name: String,
    fingerprint: [u8; 32],
}

fn fingerprint(spec: &ServerSpec) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in [
        spec.url.as_str(),
        spec.header.as_str(),
        spec.secret.as_deref().unwrap_or(""),
    ] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    h.finalize().into()
}

struct Listing {
    fetched: Instant,
    tools: Arc<Vec<Value>>,
}

pub struct Hub {
    cfg: HubConfig,
    clients: Mutex<HashMap<ClientKey, Arc<Client>>>,
    listings: Mutex<HashMap<ClientKey, Listing>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Hub {
    pub fn new(cfg: HubConfig) -> Self {
        Self {
            cfg,
            clients: Mutex::new(HashMap::new()),
            listings: Mutex::new(HashMap::new()),
        }
    }

    fn client(
        &self,
        tenant: Uuid,
        spec: &ServerSpec,
    ) -> Result<(ClientKey, Arc<Client>), McpError> {
        let key = ClientKey {
            tenant,
            name: spec.name.clone(),
            fingerprint: fingerprint(spec),
        };
        let mut clients = lock(&self.clients);
        if let Some(c) = clients.get(&key) {
            return Ok((key, c.clone()));
        }
        // Drop clients of this server built for an older URL or credential.
        clients.retain(|k, _| !(k.tenant == tenant && k.name == spec.name));
        let c = Arc::new(Client::new(
            spec.clone(),
            self.cfg.timeout,
            self.cfg.max_response_bytes,
            self.cfg.deny_private,
        )?);
        clients.insert(key.clone(), c.clone());
        Ok((key, c))
    }

    /// The server's tools, from the cache while it is fresh. A failed fetch is
    /// not cached and no stale copy is served: a server that cannot be asked
    /// right now offers nothing.
    pub async fn list_tools(
        &self,
        tenant: Uuid,
        spec: &ServerSpec,
    ) -> Result<Arc<Vec<Value>>, McpError> {
        let (key, client) = self.client(tenant, spec)?;
        if let Some(l) = lock(&self.listings).get(&key) {
            if l.fetched.elapsed() < self.cfg.list_ttl {
                return Ok(l.tools.clone());
            }
        }
        let tools = Arc::new(client.list_tools().await?);
        lock(&self.listings).insert(
            key,
            Listing {
                fetched: Instant::now(),
                tools: tools.clone(),
            },
        );
        Ok(tools)
    }

    pub async fn call_tool(
        &self,
        tenant: Uuid,
        spec: &ServerSpec,
        tool: &str,
        arguments: Value,
    ) -> Result<CallResult, McpError> {
        let (_, client) = self.client(tenant, spec)?;
        client.call_tool(tool, arguments).await
    }

    /// Forget a server's cached listing (after `fw mcp sync`, or on a hint).
    pub fn invalidate(&self, tenant: Uuid, server: &str) {
        lock(&self.listings).retain(|k, _| !(k.tenant == tenant && k.name == server));
    }
}
