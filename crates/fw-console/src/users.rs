//! Identity and API key administration uses the same policy and audit boundary
//! as other console changes. Key secrets never enter audit facts.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use fw_policy::engine::ConsoleRole;
use fw_schema::{PrincipalId, PrincipalInfo};
use fw_store::{users, ApiKey};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::{err, ok, record, require, roles, unavailable, ApiResult, ConsoleState};

fn not_found() -> fw_control::ControlError {
    err(StatusCode::NOT_FOUND, "not_found", "no such user or key")
}

fn name(value: &str) -> Result<String, fw_control::ControlError> {
    let value = value.trim();
    if value.is_empty() || value.len() > 200 || value.chars().any(char::is_control) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "bad_name",
            "names must contain 1–200 bytes and no control characters",
        ));
    }
    Ok(value.to_owned())
}

#[derive(Deserialize)]
pub(crate) struct UserBody {
    name: String,
    #[serde(default = "user_kind")]
    kind: String,
    #[serde(default)]
    teams: Vec<String>,
}

fn user_kind() -> String {
    "user".into()
}

impl UserBody {
    fn check(&mut self) -> Result<(), fw_control::ControlError> {
        self.name = name(&self.name)?;
        if !["user", "service"].contains(&self.kind.as_str()) {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "bad_kind",
                "kind must be user or service",
            ));
        }
        if self.teams.len() > 50 {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "bad_teams",
                "at most 50 teams are allowed",
            ));
        }
        self.teams = self
            .teams
            .iter()
            .map(|t| name(t))
            .collect::<Result<_, _>>()?;
        self.teams.sort();
        self.teams.dedup();
        Ok(())
    }
}

pub(crate) async fn list(State(st): State<ConsoleState>, headers: HeaderMap) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let (users, keys) = users::list(&st.pool, who.tenant.0)
        .await
        .map_err(unavailable)?;
    let engine = st.policy.engine(who.tenant).await;
    let users: Vec<_> = users.into_iter().map(|u| {
        let info = PrincipalInfo {
            id: PrincipalId(u.id), kind: u.kind.clone(), name: u.name.clone(), teams: u.teams.clone(),
        };
        let allowed = |role| engine.as_ref().is_some_and(|e| {
            e.decide_console(&info, role).verdict == fw_core::Verdict::Allow
        });
        let manage = allowed(ConsoleRole::Manage);
        json!({
            "id": u.id, "name": u.name, "kind": u.kind, "teams": u.teams,
            "created_at": u.created_at,
            "roles": {"view": manage || allowed(ConsoleRole::View), "manage": manage, "payload": allowed(ConsoleRole::Payload)},
            "keys": keys.iter().filter(|k| k.principal_id == u.id).map(|k| {
                let mut v = json!(k);
                v["current"] = json!(k.id == who.key_id);
                v
            }).collect::<Vec<_>>(),
        })
    }).collect();
    ok(json!({"users": users}))
}

pub(crate) async fn create(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(mut b): Json<UserBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    b.check()?;
    let id = Uuid::new_v4();
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({
            "action": "user.create", "user": id, "name": b.name, "kind": b.kind, "teams": b.teams,
        }),
    )
    .await?;
    users::create(&st.pool, who.tenant.0, id, &b.name, &b.kind, &b.teams)
        .await
        .map_err(unavailable)?;
    ok(json!({"id": id}))
}

pub(crate) async fn update(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(mut b): Json<UserBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    b.check()?;
    let (users, _) = users::list(&st.pool, who.tenant.0)
        .await
        .map_err(unavailable)?;
    let before = users
        .into_iter()
        .find(|u| u.id == id)
        .ok_or_else(not_found)?;
    if id == who.principal.0 {
        let mut after = who.clone();
        after.info.name = b.name.clone();
        after.info.teams = b.teams.clone();
        if !roles(&st, &after).await.1 {
            return Err(err(StatusCode::CONFLICT, "self_lockout", "keep your own console management permission; ask another admin to change your access"));
        }
    }
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({
            "action": "user.update", "user": id, "before": before,
            "after": {"name": b.name, "teams": b.teams},
        }),
    )
    .await?;
    if !users::update(&st.pool, who.tenant.0, id, &b.name, &b.teams)
        .await
        .map_err(unavailable)?
    {
        return Err(not_found());
    }
    ok(json!({"id": id}))
}

#[derive(Deserialize)]
pub(crate) struct KeyBody {
    name: String,
    /// The key stops working after this many days; without it, never.
    expires_days: Option<i32>,
}

pub(crate) async fn issue_key(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(b): Json<KeyBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let name = name(&b.name)?;
    if b.expires_days.is_some_and(|d| !(1..=3650).contains(&d)) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "bad_expiry",
            "a key can last from 1 to 3650 days",
        ));
    }
    let (users, _) = users::list(&st.pool, who.tenant.0)
        .await
        .map_err(unavailable)?;
    if !users.iter().any(|u| u.id == id) {
        return Err(not_found());
    }
    let key = ApiKey::generate().map_err(unavailable)?;
    let key_id = Uuid::new_v4();
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({
            "action": "key.create", "user": id, "key": key_id, "name": name, "prefix": key.prefix,
            "expires_days": b.expires_days,
        }),
    )
    .await?;
    let days = b.expires_days;
    if !users::issue_key(&st.pool, who.tenant.0, id, key_id, &name, &key, days)
        .await
        .map_err(unavailable)?
    {
        return Err(not_found());
    }
    ok(json!({"id": key_id, "secret": key.secret}))
}

pub(crate) async fn revoke_key(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path((id, key)): Path<(Uuid, Uuid)>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    if key == who.key_id {
        return Err(err(
            StatusCode::CONFLICT,
            "current_key",
            "sign in with a different key before revoking the key used for this session",
        ));
    }
    let (_, keys) = users::list(&st.pool, who.tenant.0)
        .await
        .map_err(unavailable)?;
    let before = keys
        .iter()
        .find(|k| k.id == key && k.principal_id == id)
        .ok_or_else(not_found)?;
    if before.revoked_at.is_some() {
        return ok(json!({"id": key}));
    }
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({
            "action": "key.revoke", "user": id, "key": key, "name": before.name,
        }),
    )
    .await?;
    if !users::revoke_key(&st.pool, who.tenant.0, id, key)
        .await
        .map_err(unavailable)?
    {
        return Err(not_found());
    }
    ok(json!({"id": key}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_input_is_bounded_and_normalized() {
        let mut b = UserBody {
            name: " Alice ".into(),
            kind: user_kind(),
            teams: vec![" ops ".into(), "ops".into()],
        };
        b.check().unwrap();
        assert_eq!(b.name, "Alice");
        assert_eq!(b.teams, vec!["ops"]);
        b.kind = "admin".into();
        assert!(b.check().is_err());
        assert!(name(" \n ").is_err());
        assert!(name("Alice\nAdmin").is_err());
        assert!(name(&"x".repeat(201)).is_err());
        b.kind = user_kind();
        b.teams = vec!["ops".into(); 51];
        assert!(b.check().is_err());
    }
}
