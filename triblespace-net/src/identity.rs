//! Node identity management.
//!
//! Each node gets a persistent ed25519 key. It signs the node's commits and
//! its pile configuration. On the network the node authenticates with an
//! ML-DSA-44 key and is named by that key's handle ([`endpoint_identity`]);
//! the Ed25519 key is never its network id. It is NOT tied to any specific
//! pile or storage backend.
//!
//! Default location: `$TRIBLESPACE_KEY` env, or `./self.key` in the
//! current directory, or an explicit path.

use anyhow::{Result, anyhow};
use ed25519_dalek::SigningKey;
use std::fs;
use std::path::Path;
use tracing::info;

/// Load or create a persistent node identity.
///
/// Resolution order:
/// 1. Explicit path (if provided) — auto-created if missing
/// 2. `TRIBLESPACE_KEY` environment variable — auto-created if missing
/// 3. `<default_dir>/self.key` — auto-created if missing
pub fn load_or_create_key(
    explicit_path: &Option<std::path::PathBuf>,
    default_dir: &Path,
) -> Result<SigningKey> {
    let key_path = match explicit_path {
        Some(p) => p.clone(),
        None => match std::env::var("TRIBLESPACE_KEY") {
            Ok(s) => std::path::PathBuf::from(s),
            Err(_) => default_dir.join("self.key"),
        },
    };
    if key_path.exists() {
        return load_key_from_file(&key_path);
    }
    let key = generate_key()?;
    let hex_str = hex::encode(key.to_bytes());
    fs::write(&key_path, &hex_str)
        .map_err(|e| anyhow!("write key to {}: {e}", key_path.display()))?;
    info!(path = %key_path.display(), "generated new node key");
    Ok(key)
}

/// LANE PLACEHOLDER (goal a5fcb3bb, slice 3), not a decided design: the
/// ML-DSA-44 endpoint identity of the node whose pile key is `key`, derived
/// from the key's secret with a domain-separated BLAKE3 key derivation, so
/// one key file keeps working. Whether a node's endpoint identity is derived
/// from its pile key or held independently is an open key-management
/// decision; nothing here has been used with a real key.
pub fn endpoint_identity(key: &SigningKey) -> iroh::MlDsa44SecretKey {
    let seed = blake3::derive_key(
        "triblespace-net 2026-12-04 endpoint ML-DSA-44 seed from pile key (lane placeholder)",
        &key.to_bytes(),
    );
    iroh::MlDsa44SecretKey::from_seed(&seed)
        .expect("an ML-DSA-44 key derives from any 32-byte seed")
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

/// The endpoint identity of the node key file at `path`, as core loaded it.
pub fn endpoint_identity_of_loaded(
    path: &Path,
    key: triblespace_core::signing_key_file::LoadedKey,
) -> Result<iroh::MlDsa44SecretKey> {
    use triblespace_core::signing_key_file::LoadedKey;
    match key {
        LoadedKey::Typed(signer) => endpoint_identity_of(signer)
            .map_err(|error| anyhow!("signing-key file {}: {error}", path.display())),
        LoadedKey::Legacy(key) => Ok(endpoint_identity(&key)),
    }
}

/// The endpoint identity of the node key file at `path`.
pub fn load_endpoint_identity(path: &Path) -> Result<iroh::MlDsa44SecretKey> {
    let key = triblespace_core::signing_key_file::load_any(path)?;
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

fn load_key_from_file(p: &Path) -> Result<SigningKey> {
    let content = fs::read_to_string(p).map_err(|e| anyhow!("read key {}: {e}", p.display()))?;
    let hexstr = content.trim();
    if hexstr.len() != 64 || !hexstr.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!("key file {} is not valid 64-char hex", p.display());
    }
    let bytes = hex::decode(hexstr)?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&arr))
}

fn generate_key() -> Result<SigningKey> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| anyhow!("generate key: {e}"))?;
    Ok(SigningKey::from_bytes(&seed))
}
