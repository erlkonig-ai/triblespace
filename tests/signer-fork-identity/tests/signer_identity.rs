//! One ML-DSA-44 key file names one signer here and one endpoint in the iroh fork.
//!
//! The key file is read only by triblespace-core's validated loader. The fork
//! receives the loaded key pair itself: no seed or PKCS#8 bytes are exported
//! or parsed on either side.

use std::path::Path;

use iroh_base::{Identity, MlDsa44SecretKey};
use triblespace_core::blob::TryFromBlob;
use triblespace_core::signing::{self, PublicKey, SCHEME_ML_DSA_44, Signer};
use triblespace_core::signing_key_file::{self, LoadedKey};

/// One independent `load_any` of the key file.
fn load(path: &Path) -> Signer {
    match signing_key_file::load_any(path).expect("load the key file") {
        LoadedKey::Typed(signer) => signer,
        LoadedKey::Legacy(_) => panic!("the key file is legacy Ed25519"),
    }
}

#[test]
fn a_key_file_loaded_by_core_and_by_the_fork_names_one_endpoint() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("self.key");
    let created = signing_key_file::init_typed(&path, SCHEME_ML_DSA_44).unwrap();

    // Core: its own load of the file, and the handle it names the signer by.
    let core = load(&path);
    let core_handle = signing_key_file::signer_handle(&core);
    assert_eq!(core_handle, signing_key_file::signer_handle(&created));

    // The fork: a second, independent load, its key pair handed over whole.
    let Signer::MlDsa44(pair) = load(&path) else {
        panic!("the key file is typed, but not ML-DSA-44");
    };
    let key = MlDsa44SecretKey::from_key_pair(pair).expect("an ML-DSA-44 pair");
    let identity = Identity::from(key);
    assert_eq!(identity.endpoint_id().as_bytes(), &core_handle);

    // The same key, not only the same public bytes: core verifies what the
    // fork signs.
    let public = PublicKey::try_from_blob(core.public_key()).unwrap();
    let message = b"one key file, one endpoint";
    let signature = identity.sign(message).unwrap();
    signing::verify(&public, message, &signature).expect("core verifies the fork's signature");
}
