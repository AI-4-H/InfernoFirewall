//! The model file must match the hash recorded when it was approved: a file
//! swapped on disk changes what text scores and nothing downstream would know.

use std::path::Path;

use sha2::{Digest, Sha256};

use crate::classifier::ClassifierError;

pub fn check_sha256(path: &Path, expected: &str) -> Result<(), ClassifierError> {
    let bytes =
        std::fs::read(path).map_err(|e| ClassifierError::Unavailable(format!("model: {e}")))?;
    let got = hex::encode(Sha256::digest(&bytes));
    if got == expected.trim().to_ascii_lowercase() {
        Ok(())
    } else {
        Err(ClassifierError::Unavailable(format!(
            "model hash mismatch: {path:?} is {got}, expected {expected}"
        )))
    }
}
