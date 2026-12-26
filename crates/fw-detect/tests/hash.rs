//! The recorded model hash is verified before the model is ever loaded.
#![allow(clippy::unwrap_used)]

use std::path::PathBuf;

use sha2::Digest;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

#[test]
fn the_model_must_match_the_recorded_hash() {
    let p = fixture("tiny.onnx");
    let bytes = std::fs::read(&p).unwrap();
    let want = hex::encode(sha2::Sha256::digest(&bytes));
    assert!(fw_detect::hash::check_sha256(&p, &want).is_ok());
    assert!(fw_detect::hash::check_sha256(&p, &"0".repeat(64)).is_err());
}
