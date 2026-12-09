//! The embedded endpoint entry: a /38 endpoint's identity is the node's own
//! typed ML-DSA-44 key, loaded from its key file. An untyped legacy Ed25519
//! file and a typed Ed25519 file are refused with a diagnostic that names the
//! supported key and explicit migration. Nothing is derived, replaced or
//! created, and the file is left exactly as it was.
use std::path::{Path, PathBuf};

use triblespace_core::signing::{SCHEME_ED25519, SCHEME_ML_DSA_44};
use triblespace_core::signing_key_file;
use triblespace_net::identity::{TYPED_KEY_INIT, load_endpoint_identity};

fn listing(dir: &Path) -> Vec<PathBuf> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    names.sort();
    names
}

fn refused(dir: &Path, key: &Path) -> String {
    let before = std::fs::read(key).unwrap();
    let files = listing(dir);
    let error = match load_endpoint_identity(key) {
        Ok(identity) => panic!("refused, not {}", identity.endpoint_id()),
        Err(error) => format!("{error:#}"),
    };
    assert_eq!(std::fs::read(key).unwrap(), before, "the key is unchanged");
    assert_eq!(listing(dir), files, "nothing is created or renamed");
    assert!(
        error.contains(TYPED_KEY_INIT),
        "names the supported key: {error}"
    );
    assert!(
        error.contains("migrat"),
        "points at explicit migration: {error}"
    );
    error
}

#[test]
fn an_untyped_legacy_key_is_no_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("self.key");
    signing_key_file::init(&key).unwrap();
    let error = refused(dir.path(), &key);
    assert!(error.contains("untyped legacy Ed25519"), "{error}");
}

#[test]
fn a_typed_ed25519_key_is_no_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("self.key");
    signing_key_file::init_typed(&key, SCHEME_ED25519).unwrap();
    let error = refused(dir.path(), &key);
    assert!(error.contains("Ed25519"), "{error}");
}

#[test]
fn a_missing_key_is_not_generated() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("self.key");
    let error = format!("{:#}", load_endpoint_identity(&key).unwrap_err());
    assert!(!key.exists(), "no key is created");
    assert!(listing(dir.path()).is_empty());
    assert!(error.contains("nothing was created"), "{error}");
    // A new key would be another identity, not the missing one.
    assert!(!error.contains("init"), "no generation advice: {error}");
}

#[test]
fn a_typed_ml_dsa_44_key_is_its_own_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("self.key");
    let signer = signing_key_file::init_typed(&key, SCHEME_ML_DSA_44).unwrap();
    let before = std::fs::read(&key).unwrap();
    let identity = load_endpoint_identity(&key).unwrap();
    assert_eq!(
        *identity.endpoint_id().as_bytes(),
        signing_key_file::signer_handle(&signer),
        "the endpoint id is the key's own handle"
    );
    assert_eq!(std::fs::read(&key).unwrap(), before);
}
