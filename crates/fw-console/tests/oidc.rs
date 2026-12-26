//! OIDC sign-in checks (M8). The fixture key under `tests/fixtures/` is a
//! throwaway test key, not a secret — it only ever signs stand-in tokens for
//! these tests. Database checks are skipped unless `FW_TEST_DATABASE_URL` is
//! set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use fw_store::testing::TestDb;

macro_rules! db {
    () => {
        match TestDb::try_new().await {
            Some(db) => db,
            None => {
                eprintln!("skipping: FW_TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

const ISSUER: &str = "https://idp.test";
const CLIENT: &str = "aifirewall-console";
const KID: &str = "test-key";

#[derive(Serialize, Deserialize)]
struct Token {
    sub: String,
    iss: String,
    aud: String,
    exp: u64,
    nbf: u64,
}

fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path).unwrap()
}

fn jwks() -> serde_json::Value {
    json!({ "keys": [{ "kid": KID, "kty": "RSA", "n": fixture("oidc_test_key_n.txt").trim(), "e": "AQAB" }] })
}

fn sign(token: Token) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(KID.to_string());
    let key = EncodingKey::from_rsa_pem(fixture("oidc_test_key.pem").as_bytes()).unwrap();
    jsonwebtoken::encode(&header, &token, &key).unwrap()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn good_token() -> Token {
    Token {
        sub: "user-42".into(),
        iss: ISSUER.into(),
        aud: CLIENT.into(),
        exp: now() + 3600,
        nbf: now() - 5,
    }
}

fn cfg() -> fw_console::oidc::Config {
    fw_console::oidc::Config {
        issuer: ISSUER.into(),
        client_id: CLIENT.into(),
        jwks_url: "http://127.0.0.1/jwks.json".into(),
    }
}

#[test]
fn a_verified_token_yields_its_subject() {
    let sub = fw_console::oidc::verify(&cfg(), &jwks(), &sign(good_token())).unwrap();
    assert_eq!(sub, "user-42");
}

#[test]
fn a_token_for_another_client_is_refused() {
    let mut t = good_token();
    t.aud = "some-other-app".into();
    assert!(fw_console::oidc::verify(&cfg(), &jwks(), &sign(t)).is_err());
}

#[test]
fn an_expired_token_is_refused() {
    let mut t = good_token();
    t.exp = now() - 60;
    assert!(fw_console::oidc::verify(&cfg(), &jwks(), &sign(t)).is_err());
}

#[test]
fn algorithm_confusion_is_refused() {
    // A token that claims HS256 and points at the same kid: a verifier that
    // trusts the header's algorithm would take the secret as the key.
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some(KID.to_string());
    let token = jsonwebtoken::encode(
        &header,
        &good_token(),
        &EncodingKey::from_secret(b"not-a-key"),
    )
    .unwrap();
    let err = fw_console::oidc::verify(&cfg(), &jwks(), &token).unwrap_err();
    assert!(err.contains("RS256"), "{err}");
}

#[tokio::test]
async fn a_login_finds_the_principal_by_subject_and_not_other_tenants() {
    let db = db!();
    let tenant = fw_store::admin::create_tenant(&db.owner, "acme")
        .await
        .unwrap();
    let pid = Uuid::new_v4();
    let mut tx = fw_store::tenant_tx(&db.app, tenant).await.unwrap();
    sqlx::query("INSERT INTO principals (tenant_id, id, kind, display_name, oidc_subject) VALUES ($1, $2, 'user', 'Ada', $3)")
        .bind(tenant).bind(pid).bind("user-42")
        .execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();

    let row =
        sqlx::query("SELECT tenant_id, principal_id, display_name FROM fw_oidc_principal($1, $2)")
            .bind("acme")
            .bind("user-42")
            .fetch_optional(&db.app)
            .await
            .unwrap();
    assert_eq!(row.unwrap().get::<Uuid, _>("principal_id"), pid);

    // Another tenant's name answers the same as an unknown subject: nothing
    // distinguishes them, so a login cannot probe which tenants exist.
    let other = fw_store::admin::create_tenant(&db.owner, "globex")
        .await
        .unwrap();
    let mut tx = fw_store::tenant_tx(&db.app, other).await.unwrap();
    sqlx::query("INSERT INTO principals (tenant_id, id, kind, display_name, oidc_subject) VALUES ($1, $2, 'user', 'Bob', 'user-42')")
        .bind(other).bind(Uuid::new_v4())
        .execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let probe = sqlx::query("SELECT tenant_id FROM fw_oidc_principal($1, $2)")
        .bind("acme")
        .bind("no-such-subject")
        .fetch_optional(&db.app)
        .await
        .unwrap();
    assert!(probe.is_none());

    db.cleanup().await;
}
