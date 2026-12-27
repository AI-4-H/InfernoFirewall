//! OIDC sign-in for the console (plan §M8): a verified identity token maps a
//! subject to a principal, and the login issues that principal a gateway API
//! key. The sign-in is recorded in the audit log before the key exists, like
//! everything else the console does. Nothing is auto-provisioned: a subject
//! the tenant does not know gets 403, and a login grants access to nothing by
//! itself — roles still come from the tenant's Cedar bundle.
//!
//! Configuration is three environment variables: `FW_OIDC_ISSUER`,
//! `FW_OIDC_CLIENT_ID`, `FW_OIDC_JWKS_URL`. Without them the endpoint says
//! OIDC is not configured. The accepted algorithm is pinned to RS256; an
//! HS256 token is refused even if a verifier would otherwise accept it,
//! because that is the algorithm-confusion attack on public-key JWKS.

use std::time::Duration;

use axum::extract::{Json, State};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::{err, ok, unavailable, ApiResult, ConsoleState};

/// How long the key of a sign-in works. The next sign-in issues another.
const OIDC_KEY_DAYS: i32 = 30;

pub struct Config {
    pub issuer: String,
    pub client_id: String,
    pub jwks_url: String,
}

pub fn config_from_env() -> Option<Config> {
    let var = |n: &str| std::env::var(n).ok().filter(|v| !v.trim().is_empty());
    let issuer = var("FW_OIDC_ISSUER")?;
    let client_id = var("FW_OIDC_CLIENT_ID")?;
    let jwks_url = var("FW_OIDC_JWKS_URL")?;
    Some(Config {
        issuer,
        client_id,
        jwks_url,
    })
}

#[derive(Debug, Deserialize)]
struct Claims {
    sub: String,
}

/// Check a token against the issuer's key set. Issuer, audience, expiry and
/// not-before are all enforced; the algorithm must be RS256, which is what a
/// JWKS RSA key can actually verify. Returns the subject.
/// The header is parsed by hand: `kid` must be known before the key set is
/// consulted, so the verifier cannot rely on the token's own claim about
/// which algorithm to use.
pub fn verify(cfg: &Config, jwks: &Value, token: &str) -> Result<String, String> {
    let part = token.split('.').next().ok_or("token has no header")?;
    let header: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(part)
            .map_err(|e| format!("header is not base64url: {e}"))?,
    )
    .map_err(|e| format!("header is not json: {e}"))?;
    let alg = header
        .get("alg")
        .and_then(|v| v.as_str())
        .ok_or("header has no alg")?;
    if alg != "RS256" {
        return Err(format!("token uses {alg}, only RS256 is accepted"));
    }
    let kid = header
        .get("kid")
        .and_then(|v| v.as_str())
        .ok_or("token has no kid")?;
    let keys = jwks
        .get("keys")
        .and_then(|k| k.as_array())
        .ok_or("jwks has no keys array")?;
    let key = keys
        .iter()
        .find(|k| k.get("kid").and_then(|v| v.as_str()) == Some(kid))
        .ok_or(format!("jwks has no key with kid {kid}"))?;
    if key.get("kty").and_then(|v| v.as_str()) != Some("RSA") {
        return Err("jwks key is not RSA".into());
    }
    let get = |field: &str| -> Result<&str, String> {
        key.get(field)
            .and_then(|v| v.as_str())
            .ok_or(format!("jwks key has no {field}"))
    };
    let dk = DecodingKey::from_rsa_raw_components(
        &URL_SAFE_NO_PAD
            .decode(get("n")?)
            .map_err(|e| format!("jwks n is not base64url: {e}"))?,
        &URL_SAFE_NO_PAD
            .decode(get("e")?)
            .map_err(|e| format!("jwks e is not base64url: {e}"))?,
    );

    let mut validation = Validation::new(Algorithm::RS256);
    validation.leeway = 0; // the default 60-second grace is not ours to give
    validation.iss = Some([cfg.issuer.clone()].into());
    validation.aud = Some([cfg.client_id.clone()].into());
    validation.required_spec_claims.insert("sub".to_string());
    let data = decode::<Claims>(token, &dk, &validation).map_err(|e| e.to_string())?;
    Ok(data.claims.sub)
}

async fn fetch_jwks(cfg: &Config) -> Result<Value, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;
    let res = client
        .get(&cfg.jwks_url)
        .send()
        .await
        .map_err(|e| format!("jwks fetch failed: {e}"))?;
    if !res.status().is_success() {
        return Err(format!("jwks returned {}", res.status()));
    }
    res.json()
        .await
        .map_err(|e| format!("jwks is not json: {e}"))
}

/// The tenant lookup goes through `fw_oidc_principal`: the login runs before
/// any tenant is set, so RLS is satisfied by the function, not by the query.
async fn principal_for(
    cfg: &ConsoleState,
    tenant_name: &str,
    sub: &str,
) -> Option<(Uuid, Uuid, String)> {
    let row =
        sqlx::query("SELECT tenant_id, principal_id, display_name FROM fw_oidc_principal($1, $2)")
            .bind(tenant_name)
            .bind(sub)
            .fetch_optional(&cfg.pool)
            .await
            .ok()?
            .map(|r| {
                (
                    r.get("tenant_id"),
                    r.get("principal_id"),
                    r.get("display_name"),
                )
            });
    row
}

pub async fn login(State(st): State<ConsoleState>, Json(body): Json<Value>) -> ApiResult {
    let Some(cfg) = config_from_env() else {
        return Err(err(
            axum::http::StatusCode::BAD_REQUEST,
            "oidc_not_configured",
            "set FW_OIDC_ISSUER, FW_OIDC_CLIENT_ID and FW_OIDC_JWKS_URL to enable OIDC sign-in",
        ));
    };
    let tenant_name = body.get("tenant").and_then(|v| v.as_str()).unwrap_or("");
    let token = body.get("id_token").and_then(|v| v.as_str()).unwrap_or("");
    if tenant_name.is_empty() || token.is_empty() {
        return Err(err(
            axum::http::StatusCode::BAD_REQUEST,
            "oidc_bad_request",
            "the body needs tenant and id_token",
        ));
    }

    let jwks = fetch_jwks(&cfg).await.map_err(|e| {
        tracing::error!(error = %e, "oidc jwks fetch failed");
        err(
            axum::http::StatusCode::BAD_GATEWAY,
            "oidc_jwks_unreachable",
            "could not read the issuer's key set",
        )
    })?;
    let sub = verify(&cfg, &jwks, token).map_err(|e| {
        tracing::warn!(error = %e, "oidc token rejected");
        err(
            axum::http::StatusCode::UNAUTHORIZED,
            "oidc_token_invalid",
            "the token did not verify against this issuer",
        )
    })?;

    let Some((tenant, principal, name)) = principal_for(&st, tenant_name, &sub).await else {
        return Err(err(
            axum::http::StatusCode::FORBIDDEN,
            "oidc_unknown_subject",
            "no principal in that tenant matches this subject; nothing was issued",
        ));
    };

    // Recorded before the key exists: the audit log holds the sign-in even
    // when issuing fails afterwards, so a login can never be unrecorded.
    let mut r = fw_audit::Record::new(tenant, "oidc-login", "oidc_login", "allow");
    r.principal = Some(principal);
    r.facts = json!({ "subject": sub, "principal_id": principal });
    st.audit.append_sync(vec![r]).await.map_err(|e| {
        tracing::error!(error = %e, "oidc login audit record failed");
        err(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "audit_unavailable",
            "the audit log cannot be written right now, so nothing was issued",
        )
    })?;

    let key = fw_store::auth::ApiKey::generate().map_err(unavailable)?;
    let issued = fw_store::users::issue_key(
        &st.pool,
        tenant,
        principal,
        Uuid::new_v4(),
        "oidc login",
        &key,
        Some(OIDC_KEY_DAYS),
    )
    .await
    .map_err(unavailable)?;
    if !issued {
        return Err(err(
            axum::http::StatusCode::FORBIDDEN,
            "oidc_unknown_subject",
            "no principal in that tenant matches this subject; nothing was issued",
        ));
    }

    ok(json!({
        "principal": { "id": principal, "name": name },
        "key": key.secret,
        "expires_days": OIDC_KEY_DAYS,
        "note": "the key is stored as a hash and shown only here",
    }))
}
