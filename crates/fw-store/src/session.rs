//! Session state that lives longer than a request, and the budgets that guard it.
//!
//! * `open` creates the session row if needed and loads the *effective* facts:
//!   the session's own plus those of its ancestors (a child agent session
//!   inherits its parent's taint, data classes and scores, up to eight levels).
//! * `merge` folds new facts in. Every fact only ever grows (sets union,
//!   scores take the maximum), so concurrent writers cannot lose each other's
//!   taint and no ordering is needed.
//! * `reserve` / `release` charge and refund budgets in one transaction with a
//!   conditional update, so N concurrent calls against a budget of M succeed
//!   exactly M times, and a retry of the same call is charged once.
//! * `declassify` is the only way taint goes away, and it leaves a record.
//!   A caller cannot shed taint by naming a new session: the session ID is the
//!   caller's to choose, so a new session starts with what the same principal's
//!   other recent sessions learned (`Limits::carry_secs`). Scores are a model's
//!   opinion and can be wrong, so what one session scored makes the next ones
//!   need approval (`CARRIED_MAX`), it does not block them.
//! * `save_envelope` keeps every version of what a session was told it may do.
//! * Quarantine (no tool use) is set with the facts by `merge` and ends only
//!   with `release_quarantine`, which leaves a record.

use std::collections::BTreeSet;

use fw_schema::{Budgets, Scores, SessionFacts};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{tenant_tx, Result, StoreError};

/// What link stripping removes from model output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LinkMode {
    /// Every URL to a host not on the allow-list: links and images.
    #[default]
    All,
    /// Only what a client fetches by itself (images, anything inside an HTML
    /// tag, reference definitions, encoded URLs). A link the reader has to
    /// click stays, whatever its host.
    Images,
    /// Nothing is removed.
    Off,
}

impl LinkMode {
    pub const NAMES: [&'static str; 3] = ["all", "images", "off"];

    pub fn as_str(self) -> &'static str {
        match self {
            LinkMode::All => "all",
            LinkMode::Images => "images",
            LinkMode::Off => "off",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "all" => Some(LinkMode::All),
            "images" => Some(LinkMode::Images),
            "off" => Some(LinkMode::Off),
            _ => None,
        }
    }
}

/// An allow-list entry is a bare host, `*.host` or `*`.
pub fn valid_link_entry(entry: &str) -> bool {
    let e = entry.trim().to_ascii_lowercase();
    if e == "*" {
        return true;
    }
    let body = e.strip_prefix("*.").unwrap_or(&e);
    !body.is_empty()
        && body.len() <= 253
        && body.contains('.')
        && !body.starts_with('.')
        && !body.contains("..")
        && body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
}

/// How many levels of parent sessions are followed.
pub const MAX_DEPTH: i32 = 8;
/// How many recent events the sequence rules can see, see [`trim_recent`].
pub const RECENT_WINDOW: i64 = 20;
/// The most refused calls quarantine can wait for: they must fit in the window
/// next to the session's other events.
pub const MAX_QUARANTINE_AFTER: i32 = 10;
/// How many versions of its envelope one session keeps.
const MAX_ENVELOPES: i32 = 1000;
const MAX_KNOWN_TARGETS: i64 = 1024;

fn other<E: std::fmt::Display>(e: E) -> StoreError {
    StoreError::Other(e.to_string())
}

/// Limits for a tenant. The defaults are effectively unlimited, so a tenant
/// that configures nothing sees no budget effects.
#[derive(Debug, Clone, PartialEq)]
pub struct Limits {
    /// Tool calls per session.
    pub session_calls: i64,
    /// Money per session, in the unit of the tools' `amount` facet.
    pub session_spend: f64,
    /// Tool calls per principal per window.
    pub principal_calls: i64,
    pub principal_window_secs: i32,
    /// Hosts whose links and images may appear in model output
    /// (`docs.example.com`, `*.example.com`, or `*` for everything). Empty
    /// means none: every URL is removed.
    pub link_allowlist: Vec<String>,
    /// What link stripping removes from model output.
    pub link_mode: LinkMode,
    /// How long a held call waits for a human, in seconds.
    pub approval_ttl_secs: i32,
    /// After how many refused calls against its instructions (in the window of
    /// recent events) a session may no longer use tools; 0 means never.
    pub quarantine_after: i32,
    /// A new session starts with the taint and data classes of the same
    /// principal's sessions that changed within this many seconds, and with
    /// their scores up to [`CARRIED_MAX`]; 0 starts it clean. Not stored per
    /// tenant: the gateway sets it (`FW_SESSION_CARRY_SECS`).
    pub carry_secs: i64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            session_calls: 1_000_000,
            session_spend: 1_000_000_000.0,
            principal_calls: 1_000_000,
            principal_window_secs: 60,
            link_allowlist: Vec::new(),
            link_mode: LinkMode::All,
            approval_ttl_secs: 3600,
            quarantine_after: 3,
            carry_secs: 0,
        }
    }
}

pub async fn load_limits(pool: &PgPool, tenant: Uuid) -> Result<Limits> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let row = sqlx::query(
        "SELECT session_calls, session_spend, principal_calls, principal_window_secs, link_allowlist,
                link_mode, approval_ttl_secs, quarantine_after
           FROM session_config WHERE tenant_id = $1",
    )
    .bind(tenant)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(match row {
        Some(r) => Limits {
            session_calls: r.get("session_calls"),
            session_spend: r.get("session_spend"),
            principal_calls: r.get("principal_calls"),
            principal_window_secs: r.get("principal_window_secs"),
            link_allowlist: r.get("link_allowlist"),
            // The column only holds known names; anything else strips all.
            link_mode: LinkMode::parse(r.get("link_mode")).unwrap_or_default(),
            approval_ttl_secs: r.get("approval_ttl_secs"),
            quarantine_after: r.get("quarantine_after"),
            carry_secs: 0,
        },
        None => Limits::default(),
    })
}

pub async fn save_limits(pool: &PgPool, tenant: Uuid, l: &Limits, by: &str) -> Result<()> {
    if l.session_calls < 0 || l.principal_calls < 0 || l.session_spend < 0.0 {
        return Err(other("limits cannot be negative"));
    }
    if l.principal_window_secs <= 0 {
        return Err(other("the rate window must be positive"));
    }
    if !(30..=2_592_000).contains(&l.approval_ttl_secs) {
        return Err(other("the approval lifetime must be 30 seconds to 30 days"));
    }
    if !(0..=MAX_QUARANTINE_AFTER).contains(&l.quarantine_after) {
        return Err(other(format!(
            "quarantine needs 1 to {MAX_QUARANTINE_AFTER} refused calls, or 0 for never"
        )));
    }
    if let Some(bad) = l.link_allowlist.iter().find(|e| !valid_link_entry(e)) {
        return Err(other(format!(
            "link allow-list entry {bad:?} must be a host such as docs.example.com, *.example.com, or *"
        )));
    }
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query(
        "INSERT INTO session_config (tenant_id, session_calls, session_spend, principal_calls,
                                     principal_window_secs, link_allowlist, approval_ttl_secs, updated_by,
                                     link_mode, quarantine_after)
              VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT (tenant_id) DO UPDATE
            SET session_calls = EXCLUDED.session_calls, session_spend = EXCLUDED.session_spend,
                principal_calls = EXCLUDED.principal_calls,
                principal_window_secs = EXCLUDED.principal_window_secs,
                link_allowlist = EXCLUDED.link_allowlist, link_mode = EXCLUDED.link_mode,
                approval_ttl_secs = EXCLUDED.approval_ttl_secs,
                quarantine_after = EXCLUDED.quarantine_after,
                updated_by = EXCLUDED.updated_by, updated_at = now()",
    )
    .bind(tenant)
    .bind(l.session_calls)
    .bind(l.session_spend)
    .bind(l.principal_calls)
    .bind(l.principal_window_secs)
    .bind(&l.link_allowlist)
    .bind(l.approval_ttl_secs)
    .bind(by)
    .bind(l.link_mode.as_str())
    .bind(l.quarantine_after)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Set only a tenant's link stripping (allow-list and mode), leaving its
/// budgets as they are. Entries are checked as [`save_limits`] checks them.
pub async fn save_link_settings(
    pool: &PgPool,
    tenant: Uuid,
    allow: &[String],
    mode: LinkMode,
    by: &str,
) -> Result<()> {
    if let Some(bad) = allow.iter().find(|e| !valid_link_entry(e)) {
        return Err(other(format!(
            "link allow-list entry {bad:?} must be a host such as docs.example.com, *.example.com, or *"
        )));
    }
    let allow: Vec<String> = allow
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query(
        "INSERT INTO session_config (tenant_id, link_allowlist, link_mode, updated_by)
              VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id) DO UPDATE
            SET link_allowlist = EXCLUDED.link_allowlist, link_mode = EXCLUDED.link_mode,
                updated_by = EXCLUDED.updated_by, updated_at = now()",
    )
    .bind(tenant)
    .bind(&allow)
    .bind(mode.as_str())
    .bind(by)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// One entry in the window of recent events the sequence rules read.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Recent {
    /// `call` (a proposed tool call) or `content` (text that entered the context).
    pub kind: String,
    #[serde(default)]
    pub call_id: Option<String>,
    #[serde(default)]
    pub tool: Option<String>,
    /// For calls: whether the pipeline let it through.
    #[serde(default)]
    pub allowed: Option<bool>,
    #[serde(default)]
    pub effects: Vec<String>,
    #[serde(default)]
    pub classes: Vec<String>,
    #[serde(default)]
    pub untrusted: bool,
    /// The message this call was in was refused for going against an
    /// instruction: which one. On one call per message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defied: Option<String>,
    /// Another call of a message that was refused while going against an
    /// instruction. It pushes nothing else out of the window: otherwise a
    /// message with enough calls would wipe the count of refused ones.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub extra: bool,
}

/// Keep the newest [`RECENT_WINDOW`] events, not counting `extra` ones, and of
/// those the ones that are among the newest of all. `merge` does the same to
/// what is stored.
pub fn trim_recent(recent: &mut Vec<Recent>) {
    let (mut all, mut counted) = (0, 0);
    let mut kept: Vec<Recent> = Vec::new();
    for r in std::mem::take(recent).into_iter().rev() {
        all += 1;
        counted += i64::from(!r.extra);
        if (if r.extra { all } else { counted }) <= RECENT_WINDOW {
            kept.push(r);
        }
    }
    kept.reverse();
    *recent = kept;
}

/// What a session further up was told.
#[derive(Debug, Clone, PartialEq)]
pub struct Ancestor {
    pub envelope: serde_json::Value,
    /// It belongs to the same principal. Anyone in the tenant can name a
    /// session as the parent: they are bound by it, but may not read it.
    pub own: bool,
}

/// What `open` returns.
#[derive(Debug, Clone)]
pub struct Loaded {
    /// Effective facts: own plus ancestors', with this session's own budgets.
    pub facts: SessionFacts,
    pub known_targets: BTreeSet<String>,
    pub recent: Vec<Recent>,
    pub parent: Option<String>,
    /// The envelope in force, as `save_envelope` stored it, and those of the
    /// ancestors, nearest first. `null` or `{}` when there is none.
    pub envelope: serde_json::Value,
    pub ancestor_envelopes: Vec<Ancestor>,
    /// Why this session, or one it descends from, may not use tools.
    pub quarantined: Option<String>,
    /// See [`Delta::conversation`]; also when an ancestor's was read.
    pub conversation: bool,
    /// See [`offers_tools`]; this session's own requests.
    pub offered_tools: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// The session ID belongs to a different caller.
    #[error("the session belongs to another caller")]
    Foreign,
    #[error("{0}")]
    Store(#[from] StoreError),
}

impl From<sqlx::Error> for OpenError {
    fn from(e: sqlx::Error) -> Self {
        OpenError::Store(e.into())
    }
}

struct Row_ {
    told: Ancestor,
    quarantine: Option<String>,
    conversation: bool,
    offered_tools: bool,
    taint: Vec<String>,
    data_classes: Vec<String>,
    scores: Scores,
    carried: Scores,
    known_targets: Vec<String>,
}

/// The most a score from an earlier session counts for in a new one: just under
/// the 0.9 at which the baseline policy blocks tool use. A session that starts
/// with this much injection suspicion also starts `untrusted`, so the baseline
/// holds its writes, and anything that sends data somewhere new, for a person.
pub const CARRIED_MAX: f64 = 0.89;

fn carried(r: &sqlx::postgres::PgRow) -> Scores {
    Scores {
        injection: r.get("carried_injection"),
        exfiltration: r.get("carried_exfiltration"),
        toxicity: r.get("carried_toxicity"),
        pii: 0.0,
    }
}

pub async fn open(
    pool: &PgPool,
    tenant: Uuid,
    session: &str,
    principal: Uuid,
    parent: Option<&str>,
    limits: &Limits,
) -> std::result::Result<Loaded, OpenError> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let me = sqlx::query(
        "INSERT INTO sessions (tenant_id, id, principal_id, parent_id, calls_remaining, spend_remaining)
              VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (tenant_id, id) DO UPDATE
            SET parent_id = COALESCE(sessions.parent_id, EXCLUDED.parent_id),
                principal_id = COALESCE(sessions.principal_id, EXCLUDED.principal_id)
         RETURNING principal_id, parent_id, recent, calls_remaining, spend_remaining,
                   (xmax = 0) AS created",
    )
    .bind(tenant)
    .bind(session)
    .bind(principal)
    .bind(parent.filter(|p| *p != session))
    .bind(limits.session_calls)
    .bind(limits.session_spend)
    .fetch_one(&mut *tx)
    .await?;
    let owner: Option<Uuid> = me.get("principal_id");
    if owner.is_some_and(|o| o != principal) {
        // Dropping the transaction rolls back the upsert.
        return Err(OpenError::Foreign);
    }
    // The caller names the session, so a new name must not be a way to shed
    // what the firewall has learned about this caller: a session that did not
    // exist until now starts with the facts of the principal's other recent
    // sessions. Known targets are not carried; they only ever permit more.
    // Scores go to their own columns, capped, and only a session's own scores
    // are read here: suspicion does not travel on from a session that merely
    // inherited it, so it ends with the window.
    if me.get::<bool, _>("created") && limits.carry_secs > 0 {
        sqlx::query(
            "WITH prior AS (
                 SELECT taint, data_classes, score_injection, score_exfiltration,
                        score_toxicity, score_pii
                   FROM sessions
                  WHERE tenant_id = $1 AND principal_id = $3 AND id <> $2
                    AND updated_at > now() - make_interval(secs => $4)
             )
             UPDATE sessions n SET
                 taint = ARRAY(SELECT DISTINCT x FROM prior p, unnest(p.taint) AS x ORDER BY x),
                 data_classes = ARRAY(SELECT DISTINCT x FROM prior p, unnest(p.data_classes) AS x ORDER BY x),
                 carried_injection = LEAST(COALESCE((SELECT max(score_injection) FROM prior), 0), $5),
                 carried_exfiltration = LEAST(COALESCE((SELECT max(score_exfiltration) FROM prior), 0), $5),
                 carried_toxicity = LEAST(COALESCE((SELECT max(score_toxicity) FROM prior), 0), $5),
                 score_pii = COALESCE((SELECT max(score_pii) FROM prior), 0)
               WHERE n.tenant_id = $1 AND n.id = $2",
        )
        .bind(tenant)
        .bind(session)
        .bind(principal)
        .bind(limits.carry_secs as f64)
        .bind(CARRIED_MAX)
        .execute(&mut *tx)
        .await?;
    }
    let parent_id: Option<String> = me.get("parent_id");
    let recent: Vec<Recent> =
        serde_json::from_value(me.get::<serde_json::Value, _>("recent")).map_err(other)?;
    let calls_remaining: i64 = me.get("calls_remaining");
    let spend_remaining: f64 = me.get("spend_remaining");

    let chain = sqlx::query(
        "WITH RECURSIVE chain AS (
             SELECT id, parent_id, principal_id, 1 AS depth, taint, data_classes, known_targets,
                    score_injection, score_exfiltration, score_toxicity, score_pii,
                    carried_injection, carried_exfiltration, carried_toxicity, task_envelope, conversation, offered_tools,
                    CASE WHEN quarantined_at IS NOT NULL THEN COALESCE(quarantine_reason, '') END AS quarantine
               FROM sessions WHERE tenant_id = $1 AND id = $2
             UNION ALL
             SELECT s.id, s.parent_id, s.principal_id, c.depth + 1, s.taint, s.data_classes, s.known_targets,
                    s.score_injection, s.score_exfiltration, s.score_toxicity, s.score_pii,
                    s.carried_injection, s.carried_exfiltration, s.carried_toxicity, s.task_envelope, s.conversation, s.offered_tools,
                    CASE WHEN s.quarantined_at IS NOT NULL THEN COALESCE(s.quarantine_reason, '') END
               FROM sessions s JOIN chain c ON s.tenant_id = $1 AND s.id = c.parent_id
              WHERE c.depth < $3
         )
         SELECT * FROM chain ORDER BY depth",
    )
    .bind(tenant)
    .bind(session)
    .bind(MAX_DEPTH)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let rows: Vec<Row_> = chain
        .iter()
        .map(|r| Row_ {
            told: Ancestor {
                envelope: r.get("task_envelope"),
                own: r.get::<Option<Uuid>, _>("principal_id") == Some(principal),
            },
            quarantine: r.get("quarantine"),
            conversation: r.get("conversation"),
            offered_tools: r.get("offered_tools"),
            taint: r.get("taint"),
            data_classes: r.get("data_classes"),
            scores: Scores {
                injection: r.get("score_injection"),
                exfiltration: r.get("score_exfiltration"),
                toxicity: r.get("score_toxicity"),
                pii: r.get("score_pii"),
            },
            carried: carried(r),
            known_targets: r.get("known_targets"),
        })
        .collect();
    let mut facts = SessionFacts {
        budgets: Budgets {
            calls_remaining,
            spend_remaining,
            rate_remaining: limits.principal_calls,
        },
        ..SessionFacts::default()
    };
    let mut known = BTreeSet::new();
    for r in &rows {
        facts.taint.extend(r.taint.iter().cloned());
        facts.data_classes.extend(r.data_classes.iter().cloned());
        facts.scores.raise(&r.scores);
        facts.scores.raise(&r.carried);
        // Not stored as taint: taint is carried on, and this must end.
        if r.carried.injection >= CARRIED_MAX {
            facts.taint.insert("untrusted".to_string());
        }
        // The one fact here that permits more: only from the caller's own
        // sessions, as anyone can name someone else's as the parent.
        if r.told.own {
            known.extend(r.known_targets.iter().cloned());
        }
    }
    let quarantined = rows.iter().find_map(|r| r.quarantine.clone());
    let conversation = rows.iter().any(|r| r.conversation);
    let offered_tools = rows.first().is_some_and(|r| r.offered_tools);
    let mut told = rows.into_iter().map(|r| r.told);
    Ok(Loaded {
        facts,
        known_targets: known,
        recent,
        parent: parent_id,
        envelope: told.next().map(|t| t.envelope).unwrap_or_default(),
        ancestor_envelopes: told.collect(),
        quarantined,
        conversation,
        offered_tools,
    })
}

/// New facts to fold into the session. Everything here only grows.
#[derive(Debug, Clone, Default)]
pub struct Delta {
    pub taint: BTreeSet<String>,
    pub data_classes: BTreeSet<String>,
    pub scores: Option<Scores>,
    pub known_targets: BTreeSet<String>,
    pub recent: Vec<Recent>,
    /// Marks of messages whose facts are in this delta (or were nothing new).
    /// They are saved with it or not at all: a message counts as checked only
    /// if what it showed is on record.
    pub checked: Vec<[u8; 16]>,
    /// Stop the session from using tools, for this reason. The first reason stays.
    pub quarantine: Option<String>,
    /// The firewall read what a person or the system prompt said.
    pub conversation: bool,
}

impl Delta {
    pub fn is_empty(&self) -> bool {
        self.checked.is_empty() && self.no_facts()
    }

    fn no_facts(&self) -> bool {
        self.taint.is_empty()
            && self.data_classes.is_empty()
            && self.scores.is_none()
            && self.known_targets.is_empty()
            && self.recent.is_empty()
            && self.quarantine.is_none()
            && !self.conversation
    }
}

/// What the session has on record about messages it checked before.
#[derive(Debug, Clone, Default)]
pub struct Seen {
    pub marks: BTreeSet<[u8; 16]>,
    /// The session's own facts, read after the marks. A mark is saved together
    /// with what its message showed, so everything the marks stand for is in
    /// here, also what another request saved since this one opened the session.
    /// Empty when no mark was found.
    pub facts: Delta,
}

/// Of these message marks, the ones the session has already checked, with the
/// facts that go with them.
pub async fn checked(
    pool: &PgPool,
    tenant: Uuid,
    session: &str,
    marks: &[[u8; 16]],
) -> Result<Seen> {
    let marks: Vec<&[u8]> = marks.iter().map(<[u8; 16]>::as_slice).collect();
    let mut tx = tenant_tx(pool, tenant).await?;
    let found: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT mark FROM session_checked
          WHERE tenant_id = $1 AND session_id = $2 AND mark = ANY($3)",
    )
    .bind(tenant)
    .bind(session)
    .bind(&marks)
    .fetch_all(&mut *tx)
    .await?;
    let mut seen = Seen {
        marks: found
            .into_iter()
            .filter_map(|m| m.try_into().ok())
            .collect(),
        ..Seen::default()
    };
    // After the marks, never before: facts read first could miss what a mark
    // committed in between stands for.
    if !seen.marks.is_empty() {
        let r = sqlx::query(
            "SELECT taint, data_classes, known_targets, recent,
                    score_injection, score_exfiltration, score_toxicity, score_pii
               FROM sessions WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant)
        .bind(session)
        .fetch_one(&mut *tx)
        .await?;
        let set = |c: &str| r.get::<Vec<String>, _>(c).into_iter().collect();
        seen.facts = Delta {
            taint: set("taint"),
            data_classes: set("data_classes"),
            scores: Some(Scores {
                injection: r.get("score_injection"),
                exfiltration: r.get("score_exfiltration"),
                toxicity: r.get("score_toxicity"),
                pii: r.get("score_pii"),
            }),
            known_targets: set("known_targets"),
            recent: serde_json::from_value(r.get("recent")).map_err(other)?,
            checked: Vec::new(),
            quarantine: None,
            conversation: false,
        };
    }
    tx.commit().await?;
    Ok(seen)
}

/// Fold `d` into the session row. Errors when the row is missing, so a caller
/// that cannot persist state knows it.
pub async fn merge(pool: &PgPool, tenant: Uuid, session: &str, d: &Delta) -> Result<()> {
    if d.is_empty() {
        return Ok(());
    }
    let mut tx = tenant_tx(pool, tenant).await?;
    if !d.no_facts() {
        merge_facts(&mut tx, tenant, session, d).await?;
    }
    if !d.checked.is_empty() {
        let marks: Vec<&[u8]> = d.checked.iter().map(<[u8; 16]>::as_slice).collect();
        sqlx::query(
            "INSERT INTO session_checked (tenant_id, session_id, mark)
             SELECT $1, $2, m FROM unnest($3::bytea[]) AS m
             ON CONFLICT DO NOTHING",
        )
        .bind(tenant)
        .bind(session)
        .bind(&marks)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn merge_facts(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    tenant: Uuid,
    session: &str,
    d: &Delta,
) -> Result<()> {
    let s = d.scores.unwrap_or(Scores {
        injection: 0.0,
        exfiltration: 0.0,
        toxicity: 0.0,
        pii: 0.0,
    });
    let taint: Vec<&str> = d.taint.iter().map(String::as_str).collect();
    let classes: Vec<&str> = d.data_classes.iter().map(String::as_str).collect();
    let targets: Vec<&str> = d.known_targets.iter().map(String::as_str).collect();
    let recent = serde_json::to_value(&d.recent).map_err(other)?;
    let n = sqlx::query(
        "UPDATE sessions SET
             taint = ARRAY(SELECT DISTINCT x FROM unnest(taint || $3::text[]) AS x ORDER BY x),
             data_classes = ARRAY(SELECT DISTINCT x FROM unnest(data_classes || $4::text[]) AS x ORDER BY x),
             known_targets = ARRAY(SELECT x FROM (SELECT DISTINCT x FROM unnest(known_targets || $5::text[]) AS x) d
                                    ORDER BY x LIMIT $6),
             score_injection = GREATEST(score_injection, $7),
             score_exfiltration = GREATEST(score_exfiltration, $8),
             score_toxicity = GREATEST(score_toxicity, $9),
             score_pii = GREATEST(score_pii, $10),
             recent = (SELECT COALESCE(jsonb_agg(e ORDER BY i), '[]'::jsonb)
                         FROM (SELECT e, i, count(*) OVER w AS n,
                                      count(*) FILTER (WHERE NOT e ? 'extra') OVER w AS counted
                                 FROM jsonb_array_elements(recent || $11::jsonb) WITH ORDINALITY AS t(e, i)
                               WINDOW w AS (ORDER BY i DESC)) x
                        WHERE CASE WHEN e ? 'extra' THEN n ELSE counted END <= $12),
             quarantine_reason = CASE WHEN quarantined_at IS NULL THEN $13 ELSE quarantine_reason END,
             quarantined_at = CASE WHEN $13 IS NULL THEN quarantined_at ELSE COALESCE(quarantined_at, now()) END,
             conversation = conversation OR $14,
             version = version + 1, updated_at = now()
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant)
    .bind(session)
    .bind(&taint)
    .bind(&classes)
    .bind(&targets)
    .bind(MAX_KNOWN_TARGETS)
    .bind(s.injection)
    .bind(s.exfiltration)
    .bind(s.toxicity)
    .bind(s.pii)
    .bind(&recent)
    .bind(RECENT_WINDOW)
    .bind(&d.quarantine)
    .bind(d.conversation)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if n != 1 {
        return Err(other("session row missing"));
    }
    Ok(())
}

/// What a tool call costs.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Cost {
    pub calls: i64,
    pub spend: f64,
}

/// Budget left **before** the call being decided: what must still be positive
/// for the call to proceed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Remaining {
    pub calls: i64,
    pub spend: f64,
    pub rate: i64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Reserved {
    Granted(Remaining),
    /// Nothing was charged. The remaining values show zero in the dimension that ran out.
    Exhausted(Remaining, &'static str),
}

/// Charge `cost` for the call identified by `key` (call ID plus arguments hash).
///
/// One transaction: the ledger row, the session's conditional decrement and the
/// principal's windowed counter either all happen or none do. The conditional
/// `UPDATE ... WHERE remaining >= cost` takes a row lock, so concurrent callers
/// queue and each sees the budget the previous one left. A second reservation
/// with the same key (a retry) is not charged again.
pub async fn reserve(
    pool: &PgPool,
    tenant: Uuid,
    session: &str,
    principal: Uuid,
    key: &str,
    cost: Cost,
    limits: &Limits,
) -> Result<Reserved> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let window: chrono_free::Ts = sqlx::query_scalar(
        "SELECT date_bin(make_interval(secs => $1), now(), TIMESTAMPTZ '2000-01-01')",
    )
    .bind(f64::from(limits.principal_window_secs))
    .fetch_one(&mut *tx)
    .await?;

    let fresh = sqlx::query(
        "INSERT INTO budget_ledger (tenant_id, session_id, key, principal_id, state, calls, spend, rate_window)
              VALUES ($1, $2, $3, $4, 'reserved', $5, $6, $7)
         ON CONFLICT (tenant_id, session_id, key) DO UPDATE
            SET state = 'reserved', calls = EXCLUDED.calls, spend = EXCLUDED.spend,
                rate_window = EXCLUDED.rate_window
          WHERE budget_ledger.state = 'released'
         RETURNING key",
    )
    .bind(tenant)
    .bind(session)
    .bind(key)
    .bind(principal)
    .bind(cost.calls)
    .bind(cost.spend)
    .bind(window)
    .fetch_optional(&mut *tx)
    .await?
    .is_some();

    if !fresh {
        // A retry of a call that is already charged: report, do not charge.
        let r = sqlx::query(
            "SELECT s.calls_remaining, s.spend_remaining,
                    COALESCE((SELECT used FROM principal_rate
                               WHERE tenant_id = $1 AND principal_id = $3 AND window_start = l.rate_window), 0) AS used
               FROM sessions s JOIN budget_ledger l ON l.tenant_id = s.tenant_id AND l.session_id = s.id
              WHERE s.tenant_id = $1 AND s.id = $2 AND l.key = $4",
        )
        .bind(tenant)
        .bind(session)
        .bind(principal)
        .bind(key)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(Reserved::Granted(Remaining {
            calls: r.get::<i64, _>("calls_remaining") + cost.calls,
            spend: r.get::<f64, _>("spend_remaining") + cost.spend,
            rate: limits.principal_calls - (r.get::<i64, _>("used") - cost.calls),
        }));
    }

    let left = sqlx::query(
        "UPDATE sessions
            SET calls_remaining = calls_remaining - $3, spend_remaining = spend_remaining - $4
          WHERE tenant_id = $1 AND id = $2 AND calls_remaining >= $3 AND spend_remaining >= $4
         RETURNING calls_remaining, spend_remaining",
    )
    .bind(tenant)
    .bind(session)
    .bind(cost.calls)
    .bind(cost.spend)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(left) = left else {
        let r = sqlx::query("SELECT calls_remaining, spend_remaining FROM sessions WHERE tenant_id = $1 AND id = $2")
            .bind(tenant)
            .bind(session)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| other("session row missing"))?;
        let (calls, spend): (i64, f64) = (r.get("calls_remaining"), r.get("spend_remaining"));
        tx.rollback().await?;
        let (kind, calls, spend) = if calls < cost.calls {
            ("calls", 0, spend)
        } else {
            ("spend", calls, 0.0)
        };
        return Ok(Reserved::Exhausted(
            Remaining {
                calls,
                spend,
                rate: limits.principal_calls,
            },
            kind,
        ));
    };
    let (calls_after, spend_after): (i64, f64) =
        (left.get("calls_remaining"), left.get("spend_remaining"));

    let used = sqlx::query_scalar::<_, i64>(
        "INSERT INTO principal_rate (tenant_id, principal_id, window_start, used)
              VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id, principal_id, window_start) DO UPDATE
            SET used = principal_rate.used + EXCLUDED.used
          WHERE principal_rate.used + EXCLUDED.used <= $5
         RETURNING used",
    )
    .bind(tenant)
    .bind(principal)
    .bind(window)
    .bind(cost.calls)
    .bind(limits.principal_calls)
    .fetch_optional(&mut *tx)
    .await;
    // A first call in a window whose cost alone exceeds the limit violates the
    // insert's implicit bound; treat that as exhausted, too.
    let used = match used {
        Ok(Some(u)) if u <= limits.principal_calls => Some(u),
        Ok(_) => None,
        Err(e) => return Err(e.into()),
    };
    let Some(used) = used else {
        tx.rollback().await?;
        return Ok(Reserved::Exhausted(
            Remaining {
                calls: calls_after + cost.calls,
                spend: spend_after + cost.spend,
                rate: 0,
            },
            "rate",
        ));
    };
    tx.commit().await?;
    Ok(Reserved::Granted(Remaining {
        calls: calls_after + cost.calls,
        spend: spend_after + cost.spend,
        rate: limits.principal_calls - (used - cost.calls),
    }))
}

/// Refund a reservation (the call was not allowed after all). Safe to repeat:
/// only a `reserved` ledger row is refunded, once.
pub async fn release(pool: &PgPool, tenant: Uuid, session: &str, key: &str) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let row = sqlx::query(
        "UPDATE budget_ledger SET state = 'released'
          WHERE tenant_id = $1 AND session_id = $2 AND key = $3 AND state = 'reserved'
         RETURNING principal_id, calls, spend, rate_window",
    )
    .bind(tenant)
    .bind(session)
    .bind(key)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        tx.commit().await?;
        return Ok(false);
    };
    let calls: i64 = row.get("calls");
    let spend: f64 = row.get("spend");
    sqlx::query(
        "UPDATE sessions SET calls_remaining = calls_remaining + $3, spend_remaining = spend_remaining + $4
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant)
    .bind(session)
    .bind(calls)
    .bind(spend)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE principal_rate SET used = GREATEST(used - $4, 0)
          WHERE tenant_id = $1 AND principal_id = $2 AND window_start = $3",
    )
    .bind(tenant)
    .bind(row.get::<Uuid, _>("principal_id"))
    .bind(row.get::<chrono_free::Ts, _>("rate_window"))
    .bind(calls)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// What a declassification removed.
#[derive(Debug, Clone, PartialEq)]
pub struct Cleared {
    pub taint: Vec<String>,
    pub injection: f64,
    pub exfiltration: f64,
}

/// Clear a session's own taint and its injection and exfiltration scores, and
/// record who did it and why. Data classes and the other scores stay: a
/// confirmed plan does not make a secret stop being a secret. Ancestors are not
/// touched (declassify the parent to clear what children inherit from it).
pub async fn declassify(
    pool: &PgPool,
    tenant: Uuid,
    session: &str,
    by: &str,
    reason: &str,
) -> Result<Cleared> {
    if by.trim().is_empty() || reason.trim().is_empty() {
        return Err(other("declassification needs a person and a reason"));
    }
    let mut tx = tenant_tx(pool, tenant).await?;
    let row = sqlx::query(
        "SELECT taint, GREATEST(score_injection, carried_injection) AS score_injection,
                GREATEST(score_exfiltration, carried_exfiltration) AS score_exfiltration
           FROM sessions WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(session)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| other("no such session"))?;
    let cleared = Cleared {
        taint: row.get("taint"),
        injection: row.get("score_injection"),
        exfiltration: row.get("score_exfiltration"),
    };
    sqlx::query(
        "INSERT INTO session_declassifications (tenant_id, session_id, declassified_by, reason, cleared_taint, cleared_scores)
              VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(tenant)
    .bind(session)
    .bind(by)
    .bind(reason)
    .bind(&cleared.taint)
    .bind(serde_json::json!({"injection": cleared.injection, "exfiltration": cleared.exfiltration}))
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE sessions SET taint = '{}', score_injection = 0, score_exfiltration = 0,
                             carried_injection = 0, carried_exfiltration = 0,
                             version = version + 1, updated_at = now()
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant)
    .bind(session)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(cleared)
}

/// The envelope in force from now on: its version, and whether this session had
/// it before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SavedEnvelope {
    pub version: i32,
    pub new: bool,
}

/// Note that a request of the session offers tools: from now on, what one that
/// offers none was told does not become the envelope in force.
pub async fn offers_tools(pool: &PgPool, tenant: Uuid, session: &str) -> Result<()> {
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query("UPDATE sessions SET offered_tools = true WHERE tenant_id = $1 AND id = $2")
        .bind(tenant)
        .bind(session)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Make `envelope` the one in force. `hash` names it: an envelope the session
/// already had keeps its version. The version is put in as `version`.
///
/// `tools`: the request it comes from offers tools. One that does not changes
/// nothing (`None`) in a session where one did.
pub async fn save_envelope(
    pool: &PgPool,
    tenant: Uuid,
    session: &str,
    hash: &str,
    envelope: &serde_json::Value,
    tools: bool,
) -> Result<Option<SavedEnvelope>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    // Concurrent requests of one session queue here.
    let offered: bool = sqlx::query_scalar(
        "SELECT offered_tools FROM sessions WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(session)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| other("session row missing"))?;
    if offered && !tools {
        return Ok(None);
    }
    let row = sqlx::query(
        "SELECT max(version) FILTER (WHERE hash = $3) AS had, COALESCE(max(version), 0) AS last
           FROM session_envelopes WHERE tenant_id = $1 AND session_id = $2",
    )
    .bind(tenant)
    .bind(session)
    .bind(hash)
    .fetch_one(&mut *tx)
    .await?;
    let last: i32 = row.get("last");
    let saved = match row.get::<Option<i32>, _>("had") {
        Some(version) => SavedEnvelope {
            version,
            new: false,
        },
        None if last >= MAX_ENVELOPES => SavedEnvelope {
            version: last,
            new: false,
        },
        None => SavedEnvelope {
            version: last + 1,
            new: true,
        },
    };
    if saved.new {
        sqlx::query(
            "INSERT INTO session_envelopes (tenant_id, session_id, version, hash, envelope)
                  VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(tenant)
        .bind(session)
        .bind(saved.version)
        .bind(hash)
        .bind(envelope)
        .execute(&mut *tx)
        .await?;
    }
    // The words of the envelope in force go when those of its version do. One
    // that has no version of its own keeps none.
    sqlx::query(
        "UPDATE sessions SET task_envelope = COALESCE(
                    (SELECT envelope FROM session_envelopes
                      WHERE tenant_id = $1 AND session_id = $2 AND hash = $5),
                    fw_envelope_rules($3)
                ) || jsonb_build_object('version', $4::integer, 'hash', $5::text),
                             offered_tools = offered_tools OR $6, updated_at = now()
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant)
    .bind(session)
    .bind(envelope)
    .bind(saved.version)
    .bind(hash)
    .bind(tools)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(saved))
}

/// One version of a session's envelope.
#[derive(Debug, Clone, PartialEq)]
pub struct EnvelopeVersion {
    pub version: i32,
    pub created_at: String,
    pub envelope: serde_json::Value,
}

/// The last `limit` versions of a session's envelope, newest first.
pub async fn envelopes(
    pool: &PgPool,
    tenant: Uuid,
    session: &str,
    limit: i64,
) -> Result<Vec<EnvelopeVersion>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT version, envelope,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at
           FROM session_envelopes WHERE tenant_id = $1 AND session_id = $2
          ORDER BY version DESC LIMIT $3",
    )
    .bind(tenant)
    .bind(session)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .iter()
        .map(|r| EnvelopeVersion {
            version: r.get("version"),
            created_at: r.get("created_at"),
            envelope: r.get("envelope"),
        })
        .collect())
}

/// Let a quarantined session use tools again, and record who did it and why.
/// Its count of refused calls starts over. Returns why it was quarantined.
pub async fn release_quarantine(
    pool: &PgPool,
    tenant: Uuid,
    session: &str,
    by: &str,
    reason: &str,
) -> Result<String> {
    if by.trim().is_empty() || reason.trim().is_empty() {
        return Err(other("a release needs a person and a reason"));
    }
    let mut tx = tenant_tx(pool, tenant).await?;
    let was: Option<String> = sqlx::query_scalar(
        "SELECT CASE WHEN quarantined_at IS NOT NULL THEN COALESCE(quarantine_reason, '') END
           FROM sessions WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(session)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| other("no such session"))?;
    let was = was.ok_or_else(|| other("the session is not quarantined"))?;
    sqlx::query(
        "INSERT INTO session_releases (tenant_id, session_id, released_by, reason, quarantined_at, quarantine_reason)
         SELECT tenant_id, id, $3, $4, quarantined_at, COALESCE(quarantine_reason, '')
           FROM sessions WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant)
    .bind(session)
    .bind(by)
    .bind(reason)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE sessions SET quarantined_at = NULL, quarantine_reason = NULL,
                recent = (SELECT COALESCE(jsonb_agg(e - 'defied' ORDER BY i), '[]'::jsonb)
                            FROM jsonb_array_elements(recent) WITH ORDINALITY AS t(e, i)),
                version = version + 1, updated_at = now()
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant)
    .bind(session)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(was)
}

/// A session that may not use tools.
#[derive(Debug, Clone, PartialEq)]
pub struct Quarantined {
    pub session: String,
    pub since: String,
    pub reason: String,
}

/// The tenant's quarantined sessions, the latest first.
pub async fn quarantined(pool: &PgPool, tenant: Uuid, limit: i64) -> Result<Vec<Quarantined>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT id, COALESCE(quarantine_reason, '') AS reason,
                to_char(quarantined_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS since
           FROM sessions WHERE tenant_id = $1 AND quarantined_at IS NOT NULL
          ORDER BY quarantined_at DESC LIMIT $2",
    )
    .bind(tenant)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .iter()
        .map(|r| Quarantined {
            session: r.get("id"),
            since: r.get("since"),
            reason: r.get("reason"),
        })
        .collect())
}

/// The timestamp type, without pulling in a date library: sqlx can move a
/// `timestamptz` through this wrapper as raw microseconds-since-2000.
mod chrono_free {
    use sqlx::postgres::{PgArgumentBuffer, PgTypeInfo, PgValueRef};
    use sqlx::{Decode, Encode, Postgres, Type};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Ts(pub i64);

    impl Type<Postgres> for Ts {
        fn type_info() -> PgTypeInfo {
            PgTypeInfo::with_name("timestamptz")
        }
    }
    impl Encode<'_, Postgres> for Ts {
        fn encode_by_ref(
            &self,
            buf: &mut PgArgumentBuffer,
        ) -> std::result::Result<sqlx::encode::IsNull, Box<dyn std::error::Error + Send + Sync>>
        {
            Encode::<Postgres>::encode_by_ref(&self.0, buf)
        }
    }
    impl Decode<'_, Postgres> for Ts {
        fn decode(
            v: PgValueRef<'_>,
        ) -> std::result::Result<Self, Box<dyn std::error::Error + Send + Sync>> {
            Ok(Ts(<i64 as Decode<Postgres>>::decode(v)?))
        }
    }
}

/// What an operator sees about a session.
#[derive(Debug, Clone, PartialEq)]
pub struct Summary {
    pub principal: Option<Uuid>,
    pub parent: Option<String>,
    pub taint: Vec<String>,
    pub data_classes: Vec<String>,
    /// What decisions in this session see: the higher of its own and `carried`.
    pub scores: Scores,
    /// What it started with from the principal's earlier sessions.
    pub carried: Scores,
    pub calls_remaining: i64,
    pub spend_remaining: f64,
    pub known_targets: usize,
    pub declassifications: i64,
    /// The envelope in force, as stored (`{}` when there is none).
    pub envelope: serde_json::Value,
    pub quarantined: Option<Quarantined>,
    pub releases: i64,
}

pub async fn describe(pool: &PgPool, tenant: Uuid, session: &str) -> Result<Option<Summary>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let row = sqlx::query(
        "SELECT principal_id, parent_id, taint, data_classes, score_injection, score_exfiltration,
                score_toxicity, score_pii, carried_injection, carried_exfiltration, carried_toxicity,
                calls_remaining, spend_remaining,
                COALESCE(cardinality(known_targets), 0) AS targets,
                (SELECT count(*) FROM session_declassifications d
                  WHERE d.tenant_id = s.tenant_id AND d.session_id = s.id) AS declass,
                (SELECT count(*) FROM session_releases r
                  WHERE r.tenant_id = s.tenant_id AND r.session_id = s.id) AS releases,
                task_envelope, COALESCE(quarantine_reason, '') AS quarantine_reason,
                to_char(quarantined_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS quarantined_at
           FROM sessions s WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant)
    .bind(session)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row.map(|r| {
        let carried = carried(&r);
        let mut scores = Scores {
            injection: r.get("score_injection"),
            exfiltration: r.get("score_exfiltration"),
            toxicity: r.get("score_toxicity"),
            pii: r.get("score_pii"),
        };
        scores.raise(&carried);
        Summary {
            principal: r.get("principal_id"),
            parent: r.get("parent_id"),
            taint: r.get("taint"),
            data_classes: r.get("data_classes"),
            scores,
            carried,
            calls_remaining: r.get("calls_remaining"),
            spend_remaining: r.get("spend_remaining"),
            known_targets: usize::try_from(r.get::<i32, _>("targets")).unwrap_or(0),
            declassifications: r.get("declass"),
            envelope: r.get("task_envelope"),
            quarantined: r
                .get::<Option<String>, _>("quarantined_at")
                .map(|since| Quarantined {
                    session: session.to_string(),
                    since,
                    reason: r.get("quarantine_reason"),
                }),
            releases: r.get("releases"),
        }
    }))
}
