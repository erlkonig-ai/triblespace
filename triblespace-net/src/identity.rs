//! Node identity management.
//!
//! Generation 39 uses the node’s provisioned identity for both supported
//! schemes. Use `sync_identity_of_loaded` for dual-scheme sync. The ML-only
//! loaders below remain strict for callers requiring a switched key layout.

use anyhow::{Result, anyhow};
#[cfg(any(test, feature = "sim"))]
use ed25519_dalek::SigningKey;
use std::path::Path;

/// Use the same credential for sync as for the local record writer.
/// Both file encodings of Ed25519 yield the same typed endpoint handle.
/// This never provisions or converts a key. Callers must first settle the
/// node's key layout, including any interrupted rotation.
pub fn sync_identity_of_loaded(
    path: &Path,
    key: triblespace_core::signing_key_file::LoadedKey,
) -> Result<iroh::Identity> {
    use triblespace_core::{signing::Signer, signing_key_file::LoadedKey};
    match key {
        LoadedKey::Legacy(key) | LoadedKey::Typed(Signer::Ed25519(key)) => {
            Ok(iroh::SecretKey::from_bytes(&key.to_bytes()).into())
        }
        LoadedKey::Typed(signer) => endpoint_identity_of(signer)
            .map(Into::into)
            .map_err(|error| anyhow!("signing-key file {}: {error}", path.display())),
    }
}

/// The ML-DSA-44 endpoint identity of the node whose typed key file holds
/// `signer`, as triblespace-core loaded it (`signing_key_file::load_any` or
/// `load_typed`). The endpoint authenticates with that very key pair, so its
/// endpoint id is the key's handle and the node is, on the network, the
/// author its keyed records are signed by. A key of any other scheme is
/// refused.
pub fn endpoint_identity_of(
    signer: triblespace_core::signing::Signer,
) -> Result<iroh::MlDsa44SecretKey> {
    match signer {
        triblespace_core::signing::Signer::MlDsa44(pair) => {
            iroh::MlDsa44SecretKey::from_key_pair(pair)
                .map_err(|e| anyhow!("the endpoint refuses the key pair: {e}"))
        }
        other => Err(anyhow!(
            "an endpoint identity needs an ML-DSA-44 key, not scheme {:?}",
            other.scheme()
        )),
    }
}

/// The command that provisions the key a /38 endpoint runs as.
pub const TYPED_KEY_INIT: &str = "trible pile signing-key init --scheme ml-dsa-44";

/// Why the key core loaded from `path` is no /38 endpoint identity, or `Ok`
/// when it is one: a typed ML-DSA-44 key. The error names the command that
/// provisions the supported key and the explicit migration to it; nothing is
/// derived from the refused key, and nothing is written.
pub fn refuse_non_endpoint_key(
    path: &Path,
    key: &triblespace_core::signing_key_file::LoadedKey,
) -> Result<()> {
    use triblespace_core::signing::{SCHEME_ED25519, SCHEME_ML_DSA_44};
    use triblespace_core::signing_key_file::LoadedKey;
    let what = match key {
        LoadedKey::Typed(signer) if signer.scheme() == SCHEME_ML_DSA_44 => return Ok(()),
        LoadedKey::Typed(signer) if signer.scheme() == SCHEME_ED25519 => {
            "a typed Ed25519 key".to_string()
        }
        LoadedKey::Typed(signer) => {
            format!(
                "a typed key of scheme {}",
                hex::encode_upper(signer.scheme().raw())
            )
        }
        LoadedKey::Legacy(_) => "an untyped legacy Ed25519 key".to_string(),
    };
    Err(anyhow!(
        "signing-key file {} is {what}, and a /38 endpoint runs only as the node's own typed \
         ML-DSA-44 key: nothing was bound, derived, replaced or created. Provision that key \
         with `{TYPED_KEY_INIT} --key <NEW KEY PATH> <PILE>` and migrate the node to it \
         explicitly (`trible pile signing-key switch`, then `trible pile collection adopt` \
         for its collections)",
        path.display()
    ))
}

/// The endpoint identity of the node key file at `path`, as core loaded it:
/// the typed ML-DSA-44 key pair itself, or the refusal of
/// [`refuse_non_endpoint_key`].
pub fn endpoint_identity_of_loaded(
    path: &Path,
    key: triblespace_core::signing_key_file::LoadedKey,
) -> Result<iroh::MlDsa44SecretKey> {
    use triblespace_core::signing_key_file::LoadedKey;
    refuse_non_endpoint_key(path, &key)?;
    match key {
        LoadedKey::Typed(signer) => endpoint_identity_of(signer)
            .map_err(|error| anyhow!("signing-key file {}: {error}", path.display())),
        LoadedKey::Legacy(_) => unreachable!("refused above"),
    }
}

/// The endpoint identity an embedded /38 listener or dialer binds with
/// ([`crate::transport::iroh::bind`]): the node's typed ML-DSA-44 key, read
/// from its existing key file through core's validated loader. A missing file
/// is reported and never answered with a new key, which would be another
/// identity; any other key is refused by
/// [`refuse_non_endpoint_key`]. The file is only read.
pub fn load_endpoint_identity(path: &Path) -> Result<iroh::MlDsa44SecretKey> {
    use triblespace_core::signing_key_file::Error;
    let key = triblespace_core::signing_key_file::load_any(path).map_err(|error| match error {
        Error::Io { ref source, .. } if source.kind() == std::io::ErrorKind::NotFound => anyhow!(
            "{error}; nothing was created. A /38 endpoint runs as an existing node key and \
             does not replace a missing one"
        ),
        error => error.into(),
    })?;
    endpoint_identity_of_loaded(path, key)
}

/// The ML-DSA-44 endpoint identity tests and the simulator give the node
/// whose Ed25519 pile key is `key`: derived from the same 32 seed bytes, as
/// [`crate::transport::sim::peer_key`] derives it through triblespace-core.
/// Test-only: one seed must not serve two schemes for a real node.
#[cfg(any(test, feature = "sim"))]
pub fn seeded_identity(key: &SigningKey) -> iroh::MlDsa44SecretKey {
    iroh::MlDsa44SecretKey::from_seed(&key.to_bytes())
        .expect("an ML-DSA-44 key derives from any 32-byte seed")
}

/// The peer id of [`seeded_identity`]: the handle of its key. Test-only.
#[cfg(any(test, feature = "sim"))]
pub fn seeded_id(key: &SigningKey) -> [u8; 32] {
    *seeded_identity(key).endpoint_id().as_bytes()
}

/// Note the key of [`seeded_identity`] as a transport's authentication of
/// it would ([`crate::peer_keys`]), for a fixture whose peers meet over no
/// transport, and answer its peer id. Test-only: in the simulator and on
/// iroh, registering an authenticated connection does this.
///
/// Unreachable in a production build: it exists only under `cfg(test)` or
/// the test-only `sim` feature, which no production crate enables. Noting a
/// key is what lets admission read it, so outside a fixture only a
/// transport's authentication of the connection may do it.
#[cfg(any(test, feature = "sim"))]
pub fn authenticate_seeded(key: &SigningKey) -> [u8; 32] {
    let blob = triblespace_core::signing::Signer::ml_dsa_44_from_seed(&key.to_bytes())
        .expect("an ML-DSA-44 key derives from any 32-byte seed")
        .public_key();
    let id = blob.get_handle().raw;
    // Pinned for the life of the process, as a connection lasting the whole
    // fixture would pin it: no other test filling the cache drops it.
    std::mem::forget(crate::peer_keys::pin(id, &blob.bytes).expect("a key is its own handle's"));
    debug_assert_eq!(id, seeded_id(key));
    id
}
