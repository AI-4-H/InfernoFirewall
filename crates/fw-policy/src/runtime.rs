//! Per-tenant engines with hot reload.
//!
//! `fw-policy` has no database dependency: something implementing
//! [`BundleLoader`] (Postgres in the gateway) supplies the active bundle. The
//! registry compiles it, and swaps it in atomically so a decision in flight
//! keeps the engine it started with.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use fw_schema::TenantId;

use crate::bundle::BundleSource;
use crate::engine::Engine;

/// A bundle as stored: its content hash (its identity) and the source.
#[derive(Debug, Clone)]
pub struct StoredBundle {
    pub hash: String,
    pub source: BundleSource,
}

#[async_trait]
pub trait BundleLoader: Send + Sync {
    /// The tenant's active bundle, if any.
    async fn load_active(&self, tenant: TenantId) -> Result<Option<StoredBundle>, String>;
}

struct Slot {
    hash: String,
    engine: Arc<Engine>,
}

pub struct PolicyRegistry {
    loader: Arc<dyn BundleLoader>,
    slots: RwLock<HashMap<TenantId, Slot>>,
}

impl PolicyRegistry {
    pub fn new(loader: Arc<dyn BundleLoader>) -> Arc<Self> {
        Arc::new(Self {
            loader,
            slots: RwLock::new(HashMap::new()),
        })
    }

    /// Registry with fixed engines and no database (tests and tools).
    pub fn fixed(engines: impl IntoIterator<Item = (TenantId, Engine)>) -> Arc<Self> {
        struct Never;
        #[async_trait]
        impl BundleLoader for Never {
            async fn load_active(&self, _: TenantId) -> Result<Option<StoredBundle>, String> {
                Err("fixed registry has no loader".into())
            }
        }
        let slots = engines
            .into_iter()
            .map(|(t, e)| {
                (
                    t,
                    Slot {
                        hash: e.bundle_hash().to_string(),
                        engine: Arc::new(e),
                    },
                )
            })
            .collect();
        Arc::new(Self {
            loader: Arc::new(Never),
            slots: RwLock::new(slots),
        })
    }

    /// The tenant's current engine, loading it on first use. `None` means no
    /// active bundle: callers deny everything (deny by default).
    pub async fn engine(&self, tenant: TenantId) -> Option<Arc<Engine>> {
        self.engine_or_error(tenant).await.unwrap_or(None)
    }

    /// The same, for callers that say whether trying again can help: an error
    /// means that nobody could look whether there is a bundle.
    pub async fn engine_or_error(&self, tenant: TenantId) -> Result<Option<Arc<Engine>>, String> {
        if let Some(e) = self.cached(tenant) {
            return Ok(Some(e));
        }
        self.try_reload(tenant).await?;
        Ok(self.cached(tenant))
    }

    fn cached(&self, tenant: TenantId) -> Option<Arc<Engine>> {
        let slots = self.slots.read().unwrap_or_else(|p| p.into_inner());
        slots.get(&tenant).map(|s| s.engine.clone())
    }

    /// Fetch the active bundle and swap it in if it changed. A bundle that
    /// fails to compile, or a load error, leaves the previous engine serving.
    pub async fn reload(&self, tenant: TenantId) {
        let _ = self.try_reload(tenant).await;
    }

    async fn try_reload(&self, tenant: TenantId) -> Result<(), String> {
        let stored = self.loader.load_active(tenant).await.inspect_err(|e| {
            tracing::error!(tenant = %tenant.0, error = %e, "policy load failed; keeping previous bundle");
        })?;
        let Some(stored) = stored else {
            // Deactivated: drop the engine so everything is denied.
            let mut slots = self.slots.write().unwrap_or_else(|p| p.into_inner());
            if slots.remove(&tenant).is_some() {
                tracing::warn!(tenant = %tenant.0, "policy deactivated; denying all");
            }
            return Ok(());
        };
        {
            let slots = self.slots.read().unwrap_or_else(|p| p.into_inner());
            if slots.get(&tenant).is_some_and(|s| s.hash == stored.hash) {
                return Ok(());
            }
        }
        match Engine::from_source(&stored.source) {
            Ok(engine) => {
                tracing::info!(tenant = %tenant.0, hash = %stored.hash, "policy bundle activated");
                let mut slots = self.slots.write().unwrap_or_else(|p| p.into_inner());
                slots.insert(
                    tenant,
                    Slot {
                        hash: stored.hash.clone(),
                        engine: Arc::new(engine),
                    },
                );
            }
            Err(e) => {
                tracing::error!(tenant = %tenant.0, hash = %stored.hash, error = %e, "active bundle does not compile; keeping previous bundle");
            }
        }
        Ok(())
    }

    /// Reload every tenant seen so far (the polling safety net behind NOTIFY).
    pub async fn reload_all(&self) {
        let tenants: Vec<TenantId> = {
            let slots = self.slots.read().unwrap_or_else(|p| p.into_inner());
            slots.keys().copied().collect()
        };
        for t in tenants {
            self.reload(t).await;
        }
    }

    /// Poll forever. NOTIFY callers also call [`PolicyRegistry::reload`] for
    /// a faster swap; polling guarantees convergence if a notification is lost.
    pub fn spawn_poller(self: &Arc<Self>, every: Duration) -> tokio::task::JoinHandle<()> {
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            loop {
                tick.tick().await;
                me.reload_all().await;
            }
        })
    }
}
