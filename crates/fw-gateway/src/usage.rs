//! Usage rows for the requests this gateway carries (M16).
//!
//! A [`Meter`] owns one row while its request is served and writes it when
//! dropped, so a stream the client walks away from is still counted (as
//! `cut`, with an estimate of what was relayed). Rows go to the usage writer's
//! queue and never hold up a request.

use std::sync::Arc;
use std::time::Instant;

use axum::http::HeaderMap;
use fw_store::usage::{self, Prices, Settings, Tokens, UsageRow};
use fw_store::AuthInfo;
use serde_json::Value;

use crate::AppState;

/// Who and where a request came from, as every row of it carries.
pub(crate) struct Origin {
    pub row: UsageRow,
    /// Client tags that were dropped, for `x-fw-tags-dropped`.
    pub dropped: Vec<String>,
}

impl AppState {
    /// The tenant's usage settings, briefly cached; defaults if unreadable.
    pub(crate) async fn usage_settings(&self, tenant: uuid::Uuid) -> Arc<Settings> {
        if let Some(s) = self.usage_settings.get(&tenant) {
            return s;
        }
        let s = match usage::settings(&self.pool, tenant).await {
            Ok(s) => Arc::new(s),
            Err(e) => {
                tracing::warn!(error = %e, "usage settings unavailable; using defaults");
                return Arc::new(Settings::default());
            }
        };
        self.usage_settings.put(tenant, s.clone());
        s
    }

    pub(crate) async fn usage_origin(
        &self,
        who: &AuthInfo,
        session: &str,
        headers: &HeaderMap,
        client: Option<std::net::IpAddr>,
        path: &'static str,
    ) -> Origin {
        let settings = self.usage_settings(who.tenant.0).await;
        let (client_tags, dropped) = match headers.get("x-fw-tags").and_then(|v| v.to_str().ok()) {
            Some(h) => usage::client_tags(h, &settings.tag_policy, &who.key_tags),
            None => Default::default(),
        };
        let row = UsageRow {
            tenant: who.tenant.0,
            node: self.config.node_id.clone(),
            path,
            principal: who.principal.0,
            principal_kind: who.info.kind.clone(),
            api_key: Some(who.key_id),
            teams: who.info.teams.clone(),
            session: session.to_string(),
            client_ip: settings.address(client),
            user_agent: headers
                .get(axum::http::header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.chars().take(200).collect()),
            outcome: "error".into(),
            usage_source: "none",
            key_tags: who.key_tags.clone(),
            client_tags,
            tags_dropped: i32::try_from(dropped.len()).unwrap_or(i32::MAX),
            ..UsageRow::default()
        };
        Origin { row, dropped }
    }
}

/// A row for one chat attempt that did not answer.
pub(crate) fn attempt_row(base: &UsageRow, model: &str, a: &crate::router::Attempt) -> UsageRow {
    UsageRow {
        model: Some(model.to_string()),
        provider: Some(a.provider.clone()),
        upstream: Some(a.upstream.clone()),
        trust: Some(a.trust.clone()),
        outcome: a.outcome.clone(),
        ttfb_ms: i32::try_from(a.millis).ok(),
        ..base.clone()
    }
}

/// Characters of text a provider reads in a chat request, for estimates.
pub(crate) fn request_chars(raw: &Value) -> usize {
    fn walk(v: &Value) -> usize {
        match v {
            Value::String(s) => s.chars().count(),
            Value::Array(a) => a.iter().map(walk).sum(),
            Value::Object(o) => o.values().map(walk).sum(),
            _ => 0,
        }
    }
    raw.get("messages").map_or(0, walk) + raw.get("tools").map_or(0, walk)
}

/// One usage row being filled in; written when dropped.
pub(crate) struct Meter {
    st: AppState,
    started: Instant,
    pub row: UsageRow,
    /// Provider kind, for the bounded `/metrics` labels.
    pub kind: String,
    pub prices: Option<Prices>,
    /// Usage the provider reported.
    pub reported: Option<Tokens>,
    /// Estimate when nothing is reported (only for answers that carried text).
    pub estimate: bool,
    pub in_chars: usize,
    pub out_chars: usize,
    /// Characters of tool-call arguments relayed in a stream.
    pub tool_chars: usize,
}

impl Meter {
    pub fn new(st: &AppState, row: UsageRow) -> Self {
        Self {
            st: st.clone(),
            started: Instant::now(),
            row,
            kind: String::new(),
            prices: None,
            reported: None,
            estimate: false,
            in_chars: 0,
            out_chars: 0,
            tool_chars: 0,
        }
    }

    /// A meter for the backend that answered a chat request.
    pub fn answered(
        st: &AppState,
        base: &UsageRow,
        route: &fw_store::Route,
        attempt: Option<&crate::router::Attempt>,
        in_chars: usize,
    ) -> Self {
        let mut m = Self::new(
            st,
            UsageRow {
                model: Some(route.public_name.clone()),
                provider: Some(route.provider.clone()),
                upstream: Some(route.upstream_name.clone()),
                trust: Some(route.trust.clone()),
                answered: true,
                outcome: attempt.map_or_else(|| "ok".into(), |a| a.outcome.clone()),
                ttfb_ms: attempt.and_then(|a| i32::try_from(a.millis).ok()),
                ..base.clone()
            },
        );
        m.kind = route.provider_kind.clone();
        m.prices = Some(Prices::of(route));
        m.in_chars = in_chars;
        m
    }
}

impl Meter {
    /// How the request ended (written when the meter is dropped).
    pub fn set_outcome(&mut self, outcome: &str) {
        outcome.clone_into(&mut self.row.outcome);
    }
}

impl Drop for Meter {
    fn drop(&mut self) {
        let mut row = std::mem::take(&mut self.row);
        row.duration_ms = i32::try_from(self.started.elapsed().as_millis()).ok();
        let tokens = match self.reported {
            Some(t) => {
                row.usage_source = "reported";
                Some(t)
            }
            None if self.estimate => {
                row.usage_source = "estimated";
                Some(Tokens {
                    input: usage::estimate_tokens(self.in_chars),
                    output: usage::estimate_tokens(self.out_chars + self.tool_chars),
                    ..Tokens::default()
                })
            }
            None => None,
        };
        if let Some(t) = tokens {
            row.tokens = t;
            if let Some(p) = &self.prices {
                row.cost = p.cost(&t);
                row.price = Some(p.to_json());
            }
            let trust = row.trust.as_deref().unwrap_or("unknown");
            let kind = if self.kind.is_empty() {
                "unknown"
            } else {
                &self.kind
            };
            let m = &self.st.metrics.tokens;
            m.add(&[kind, trust, "in"], u64::try_from(t.input).unwrap_or(0));
            m.add(&[kind, trust, "out"], u64::try_from(t.output).unwrap_or(0));
            self.st.rollups.usage(
                row.tenant,
                kind,
                trust,
                row.model.as_deref().unwrap_or(""),
                u64::try_from(t.input).unwrap_or(0),
                u64::try_from(t.output).unwrap_or(0),
                row.cost.unwrap_or(0.0),
            );
        }
        if let Some(ms) = row.ttfb_ms {
            if !self.kind.is_empty() {
                self.st
                    .metrics
                    .upstream_seconds
                    .observe(&[&self.kind], f64::from(ms) / 1000.0);
            }
        }
        self.st.usage.record(row);
    }
}
