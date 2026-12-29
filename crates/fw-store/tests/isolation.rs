//! Catalog-level checks of the isolation guarantees (M9 threat-model review).
//! They read Postgres's own catalogs, so a table or function added by a later
//! migration is checked without anyone remembering to add a test for it.
//! Skipped unless `FW_TEST_DATABASE_URL` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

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

/// Tables with no `tenant_id` column on purpose, and why.
const GLOBAL_TABLES: &[(&str, &str)] = &[
    ("_sqlx_migrations", "migration bookkeeping, owner only"),
    ("tenants", "isolated by its own policy on `id`"),
    (
        "gateway_nodes",
        "names of running processes, no tenant's data",
    ),
];

#[tokio::test]
async fn every_table_that_holds_tenant_data_enforces_row_level_security() {
    let db = db!();
    let rows: Vec<(String, bool, bool, bool)> = sqlx::query_as(
        "SELECT c.relname,
                EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid
                        AND a.attname = 'tenant_id' AND NOT a.attisdropped),
                c.relrowsecurity,
                EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid)
           FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
            AND NOT c.relispartition
          ORDER BY 1",
    )
    .fetch_all(&db.owner)
    .await
    .unwrap();
    assert!(rows.len() > 20, "found only {} tables", rows.len());
    let mut bad = Vec::new();
    for (table, has_tenant, rls, has_policy) in &rows {
        let global = GLOBAL_TABLES.iter().any(|(t, _)| t == table);
        if *has_tenant && !(*rls && *has_policy) {
            bad.push(format!(
                "{table}: has tenant_id but RLS={rls} policy={has_policy}"
            ));
        }
        if !*has_tenant && !global {
            bad.push(format!(
                "{table}: no tenant_id and not on the documented global list"
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
    // Partitions inherit the parent's policy only for queries through the parent;
    // the application role must not be able to reach them directly.
    let direct: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE n.nspname = 'public' AND c.relispartition
            AND (has_table_privilege('fw_app', c.oid, 'SELECT')
              OR has_table_privilege('fw_app', c.oid, 'INSERT'))",
    )
    .fetch_all(&db.owner)
    .await
    .unwrap();
    assert!(
        direct.is_empty(),
        "fw_app can reach partitions directly: {direct:?}"
    );
    db.cleanup().await;
}

#[tokio::test]
async fn the_application_role_cannot_bypass_or_own_anything() {
    let db = db!();
    let (bypass, superuser): (bool, bool) =
        sqlx::query_as("SELECT rolbypassrls, rolsuper FROM pg_roles WHERE rolname = 'fw_app'")
            .fetch_one(&db.owner)
            .await
            .unwrap();
    assert!(!bypass && !superuser);
    // The login role the gateway uses is a member of fw_app and nothing more.
    let who: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&db.app)
        .await
        .unwrap();
    let (login_bypass, login_super, login_createrole): (bool, bool, bool) = sqlx::query_as(
        "SELECT rolbypassrls, rolsuper, rolcreaterole FROM pg_roles WHERE rolname = $1",
    )
    .bind(&who)
    .fetch_one(&db.owner)
    .await
    .unwrap();
    assert!(!login_bypass && !login_super && !login_createrole, "{who}");
    let owned: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
           JOIN pg_roles r ON r.oid = c.relowner
          WHERE n.nspname = 'public' AND r.rolname IN ('fw_app', $1)",
    )
    .bind(&who)
    .fetch_all(&db.owner)
    .await
    .unwrap();
    assert!(
        owned.is_empty(),
        "the application role owns {owned:?}, so RLS would not bind it"
    );
    db.cleanup().await;
}

#[tokio::test]
async fn definer_functions_pin_their_search_path_and_are_not_public() {
    let db = db!();
    let fns: Vec<(String, Option<Vec<String>>, bool)> = sqlx::query_as(
        "SELECT p.proname, p.proconfig,
                has_function_privilege('public', p.oid, 'EXECUTE')
           FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
          WHERE n.nspname = 'public' AND p.prosecdef
          ORDER BY 1",
    )
    .fetch_all(&db.owner)
    .await
    .unwrap();
    assert!(!fns.is_empty());
    let mut bad = Vec::new();
    for (name, cfg, public) in &fns {
        let pinned = cfg
            .as_ref()
            .is_some_and(|c| c.iter().any(|s| s.starts_with("search_path=")));
        if !pinned {
            bad.push(format!(
                "{name}: SECURITY DEFINER without a pinned search_path"
            ));
        }
        if *public {
            bad.push(format!("{name}: executable by PUBLIC"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
    db.cleanup().await;
}

#[tokio::test]
async fn the_evidence_tables_are_append_only_for_the_application_role() {
    let db = db!();
    for table in [
        "decisions",
        "policy_bundles",
        "checkpoints",
        "session_declassifications",
    ] {
        for op in ["UPDATE", "DELETE", "TRUNCATE"] {
            let can: bool = sqlx::query_scalar(&format!(
                "SELECT has_table_privilege('fw_app', '{table}', '{op}')"
            ))
            .fetch_one(&db.owner)
            .await
            .unwrap();
            assert!(!can, "fw_app can {op} {table}");
        }
    }
    db.cleanup().await;
}
