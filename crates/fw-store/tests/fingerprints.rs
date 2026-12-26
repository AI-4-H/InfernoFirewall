#![allow(clippy::unwrap_used, clippy::expect_used)]

use fw_schema::TenantId;
use fw_store::admin;
use fw_store::fingerprints;
use fw_store::secrets::MasterKey;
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

#[test]
fn normalize_folds_case_and_whitespace() {
    assert_eq!(
        fingerprints::normalize("  The Quarterly\nReport "),
        "the quarterly report"
    );
    assert_eq!(fingerprints::normalize("a  b"), "a b");
}

const DOC: &str =
    "the quarterly report lists revenue growth in every region despite the supply shortfall";

#[tokio::test]
async fn a_registered_document_matches_a_copy_not_a_paraphrase() {
    let db = db!();
    let key = MasterKey::from_base64(&MasterKey::generate().unwrap()).unwrap();
    let a = admin::create_tenant(&db.owner, "fingerprints-a")
        .await
        .unwrap();
    let other = admin::create_tenant(&db.owner, "fingerprints-b")
        .await
        .unwrap();

    fingerprints::register(&db.app, TenantId(a), &key, "quarterly-report", 4, DOC)
        .await
        .unwrap();

    let want: std::collections::BTreeSet<String> = ["quarterly-report".to_string()].into();
    // The exact copy and a whitespace variant match; the key is what the test
    // opened, not anything read back from the table.
    let sets = fingerprints::match_text(&db.app, TenantId(a), &key, DOC)
        .await
        .unwrap();
    assert_eq!(sets, want);
    let sets = fingerprints::match_text(
        &db.app,
        TenantId(a),
        &key,
        "The   Quarterly Report\nlists revenue growth in every region",
    )
    .await
    .unwrap();
    assert_eq!(sets, want);

    // Four consecutive words changed: no run of four shingles survives.
    let paraphrase =
        "the quarterly report shows sales gains in every area despite the supply shortfall";
    assert!(
        fingerprints::match_text(&db.app, TenantId(a), &key, paraphrase)
            .await
            .unwrap()
            .is_empty()
    );
    // Fewer words than the window: nothing to match.
    assert!(
        fingerprints::match_text(&db.app, TenantId(a), &key, "the quarterly report")
            .await
            .unwrap()
            .is_empty()
    );

    // Per RLS, and per key: another tenant's lookup sees neither the set nor a match.
    assert!(
        fingerprints::match_text(&db.app, TenantId(other), &key, DOC)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        fingerprints::list(&db.app, TenantId(a)).await.unwrap(),
        vec![("quarterly-report".to_string(), 4)]
    );

    assert!(
        fingerprints::remove(&db.app, TenantId(a), "quarterly-report")
            .await
            .unwrap()
    );
    assert!(fingerprints::match_text(&db.app, TenantId(a), &key, DOC)
        .await
        .unwrap()
        .is_empty());
}
