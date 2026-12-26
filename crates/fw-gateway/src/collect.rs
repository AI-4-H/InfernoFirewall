//! Keeping text to train a detection model on, for tenants that turned it on.
//!
//! Nothing here can hold up or fail a request: samples go through a bounded
//! queue, and what does not fit is dropped. Before a text is stored, every
//! secret and every piece of personal data the detector finds in it is
//! replaced; a text that cannot be cleaned that way (a secret inside base64,
//! say) is not kept. The detector finds patterns, so names and addresses in
//! free text stay: that is for the tenant to weigh before turning this on.

use std::sync::Arc;
use std::time::Duration;

use fw_core::Decision;
use fw_detect::detector::{Detection, Detector};
use fw_schema::{Event, Source, TenantId};
use fw_store::secrets::MasterKey;
use fw_store::training::{self, NewSample, Settings};
use fw_store::{AuthInfo, PgPool};
use serde_json::{json, Value};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::{dlp, AppState};

const QUEUE: usize = 256;

/// Longer texts are not kept.
const MAX_BYTES: usize = 64 * 1024;

const PRUNE_EVERY: Duration = Duration::from_secs(3600);

pub(crate) type Collector = mpsc::Sender<(Uuid, NewSample)>;

/// Start the writer. It stops when the gateway's state is dropped.
pub(crate) fn spawn(pool: PgPool, detector: Arc<Detector>, key: MasterKey) -> Collector {
    let (tx, mut rx) = mpsc::channel::<(Uuid, NewSample)>(QUEUE);
    tokio::spawn(async move {
        while let Some((tenant, mut s)) = rx.recv().await {
            let Some(clean) = mask(&detector, TenantId(tenant), &s.text).await else {
                continue;
            };
            s.text = clean;
            if let Err(e) = training::add(&pool, tenant, &key, &s).await {
                tracing::warn!(error = %e, "a training sample could not be stored");
            }
        }
    });
    tx
}

/// Apply every tenant's retention, for samples and for the session log, hourly.
pub(crate) async fn prune_forever(pool: PgPool) {
    let mut tick = tokio::time::interval(PRUNE_EVERY);
    loop {
        tick.tick().await;
        match fw_store::session_log::prune(&pool).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(entries = n, "session log entries past retention deleted"),
            Err(e) => tracing::warn!(error = %e, "old session log entries could not be deleted"),
        }
        if let Err(e) = training::prune(&pool).await {
            tracing::warn!(error = %e, "old training samples could not be deleted");
        }
    }
}

/// The text without what the detector recognises as secret or personal, or
/// `None` when some of that would stay.
async fn mask(detector: &Detector, tenant: TenantId, text: &str) -> Option<String> {
    let raw = json!({"messages": [{"content": text}]});
    let scan = dlp::scan(detector, tenant, &raw, None, None).await;
    let (clean, gone, _) = dlp::redact(&raw, &scan, &scan.classes);
    if scan.unscanned || gone != scan.classes {
        return None;
    }
    clean
        .pointer("/messages/0/content")
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// True for `percent` of calls, at random.
fn picked(percent: f64) -> bool {
    // The top 48 bits of a version 4 UUID are random.
    let roll = (Uuid::new_v4().as_u128() >> 80) as f64 / (1u64 << 48) as f64;
    roll * 100.0 < percent
}

/// Why this text would be kept, if it would.
fn reason(s: &Settings, d: &Detection, roll: impl FnOnce(f64) -> bool) -> Option<&'static str> {
    if !s.enabled || d.unscored.is_some() {
        None
    } else if d.flags.contains("injection") {
        Some("flagged")
    } else {
        roll(s.sample_percent).then_some("sample")
    }
}

impl AppState {
    async fn collection(&self, tenant: Uuid) -> Settings {
        if let Some(s) = self.collection_settings.get(&tenant) {
            return s;
        }
        // Not knowing means not collecting.
        let s = training::settings(&self.pool, tenant)
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(error = %e, "collection settings unavailable; not collecting");
                Settings::default()
            });
        if s.enabled && self.collector.is_none() {
            tracing::warn!(%tenant, "collection is on, but without FW_MASTER_KEY nothing is kept");
        }
        self.collection_settings.put(tenant, s.clone());
        s
    }

    /// Offer an inbound event's text for collection.
    pub(crate) async fn collect(&self, who: &AuthInfo, event: &Event, decision: &Decision) {
        let settings = self.collection(who.tenant.0).await;
        let (true, Some(queue)) = (settings.enabled, &self.collector) else {
            return;
        };
        let Some(d) = decision
            .facts
            .get("detection")
            .and_then(|v| serde_json::from_value::<Detection>(v.clone()).ok())
        else {
            return;
        };
        let Some(reason) = reason(&settings, &d, picked) else {
            return;
        };
        let Some((source, text)) = Detector::inbound_text(event) else {
            return;
        };
        if text.trim().is_empty() || text.len() > MAX_BYTES {
            return;
        }
        let sample = NewSample {
            source: if source == Source::ToolOutput {
                "tool"
            } else {
                "user"
            },
            reason,
            text,
            scores: json!(d.scores),
            scored_by: format!(
                "{}/{}",
                d.classifier.map_or("patterns".into(), |c| c.name),
                d.preprocessing
            ),
        };
        if queue.try_send((who.tenant.0, sample)).is_err() {
            tracing::debug!("the collection queue is full; a sample was dropped");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fw_detect::detector::{DetectorConfig, StaticSettings, TenantSettings};

    fn detector() -> Detector {
        Detector::new(
            DetectorConfig::default(),
            None,
            Arc::new(StaticSettings(TenantSettings::default())),
        )
    }

    #[tokio::test]
    async fn secrets_and_personal_data_are_masked_or_the_text_is_not_kept() {
        let d = detector();
        let t = TenantId(Uuid::nil());
        let clean = mask(
            &d,
            t,
            "key AKIAJ5XQ7QWERTY12345 for jane@example.com, thanks",
        )
        .await
        .unwrap();
        assert!(!clean.contains("AKIAJ5XQ7QWERTY12345"), "{clean}");
        assert!(!clean.contains("jane@example.com"), "{clean}");
        assert!(clean.contains("[REDACTED:secret]") && clean.ends_with("thanks"));

        // Found only inside an encoding: it cannot be cut out, so nothing is kept.
        let hidden = "a2V5PUFLSUFKNVhRN1FXRVJUWTEyMzQ1IGtleQ=="; // key=AKIA... key
        assert!(mask(&d, t, hidden).await.is_none());

        assert_eq!(
            mask(&d, t, "nothing to hide").await.unwrap(),
            "nothing to hide"
        );
    }

    #[test]
    fn flagged_text_is_always_offered_and_the_rest_by_share() {
        let mut d: Detection = serde_json::from_value(json!({
            "findings": [], "data_classes": [], "flags": [], "classifier": null,
            "scores": {"injection": 0.0, "exfiltration": 0.0, "toxicity": 0.0, "pii": 0.0},
            "truncated": false, "tier0_micros": 0, "tier1_micros": 0}))
        .unwrap();
        let off = Settings::default();
        let on = Settings {
            enabled: true,
            ..off.clone()
        };
        assert_eq!(reason(&off, &d, |_| true), None);
        assert_eq!(reason(&on, &d, |_| false), None);
        assert_eq!(reason(&on, &d, |p| p == 1.0), Some("sample"));
        d.flags.insert("injection".into());
        assert_eq!(reason(&off, &d, |_| true), None);
        assert_eq!(reason(&on, &d, |_| false), Some("flagged"));
        // Nobody scored it, so there is nothing to learn from its scores.
        d.unscored = Some(d.scores);
        assert_eq!(reason(&on, &d, |_| true), None);
    }

    #[test]
    fn the_share_is_a_share() {
        assert!((0..1000).all(|_| picked(100.0)));
        assert!((0..1000).all(|_| !picked(0.0)));
        let n = (0..20_000).filter(|_| picked(25.0)).count();
        assert!((4_400..5_600).contains(&n), "{n}");
    }
}
