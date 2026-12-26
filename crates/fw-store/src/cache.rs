use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Tiny TTL cache for hot lookups (API keys, model routes) so the request path
/// does not touch Postgres on every call. Entries expire after `ttl`, which
/// bounds how long a revoked key or changed route can linger.
pub struct TtlCache<K, V> {
    ttl: Duration,
    max: usize,
    inner: Mutex<HashMap<K, (Instant, V)>>,
}

impl<K: Eq + Hash + Clone, V: Clone> TtlCache<K, V> {
    pub fn new(ttl: Duration, max: usize) -> Self {
        Self {
            ttl,
            max,
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn get(&self, k: &K) -> Option<V> {
        let mut m = self.inner.lock().ok()?;
        match m.get(k) {
            Some((at, v)) if at.elapsed() < self.ttl => Some(v.clone()),
            Some(_) => {
                m.remove(k);
                None
            }
            None => None,
        }
    }

    pub fn remove(&self, k: &K) {
        if let Ok(mut m) = self.inner.lock() {
            m.remove(k);
        }
    }

    pub fn put(&self, k: K, v: V) {
        if let Ok(mut m) = self.inner.lock() {
            if m.len() >= self.max {
                let ttl = self.ttl;
                m.retain(|_, (at, _)| at.elapsed() < ttl);
                if m.len() >= self.max {
                    m.clear();
                }
            }
            m.insert(k, (Instant::now(), v));
        }
    }

    pub fn clear(&self) {
        if let Ok(mut m) = self.inner.lock() {
            m.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_expire() {
        let c = TtlCache::new(Duration::from_millis(30), 10);
        c.put("a", 1);
        assert_eq!(c.get(&"a"), Some(1));
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(c.get(&"a"), None);
    }

    #[test]
    fn capacity_is_bounded() {
        let c = TtlCache::new(Duration::from_secs(60), 2);
        c.put(1, 1);
        c.put(2, 2);
        c.put(3, 3);
        assert_eq!(c.get(&3), Some(3));
        assert!(c.get(&1).is_none());
    }
}
