//! Collections whose descriptors name seeded simulated nodes as ML-DSA-44
//! quorum roots, shared by the integration tests.
//!
//! A simulated node joining as an Ed25519 `SigningKey` presents the ML-DSA-44
//! key derived from the same seed ([`peer_key`]), and its `/38` id is that
//! key's handle; the real-iroh tests derive their nodes' endpoint identities
//! from the seed the same way. A v5 Ed25519 policy, grant or commit author
//! names no such handle, so it neither makes a node a candidate nor admits
//! it. A one-share
//! READ (or WRITE) binding rooted at a node's key does both: the descriptor's
//! roots are its candidates, and that root alone meets the quorum.
//!
//! The v5 `CollectionPolicy` stays beside the bindings: it is what admits v5
//! records, signed by the nodes' Ed25519 keys, into the collection.
#![allow(dead_code)]

use ed25519_dalek::SigningKey;
use triblespace_core::blob::Blob;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::capability::capability_action;
use triblespace_core::collection::descriptor::named_with_policies;
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::{
    ACTION_READ, ACTION_WRITE, CollectionHandle, CollectionPolicy, CollectionStoreExt,
};
use triblespace_core::prelude::entity;
use triblespace_core::repo::memoryrepo::MemoryRepo;
use triblespace_core::signing::{Signer, SigningPublicKey};
use triblespace_core::trible::Fragment;

/// The ML-DSA-44 key the node of `key` presents: derived from the same 32
/// seed bytes (`transport::sim::peer_key` in the simulated transport).
pub fn peer_key(key: &SigningKey) -> Blob<SigningPublicKey> {
    Signer::ml_dsa_44_from_seed(&key.to_bytes())
        .expect("an ML-DSA-44 key derives from any 32-byte seed")
        .public_key()
}

/// One-share READ and WRITE quorum bindings rooted at the seeded nodes'
/// ML-DSA-44 keys; an empty side has no binding.
pub fn bindings(readers: &[&SigningKey], writers: &[&SigningKey]) -> Fragment {
    let mut bindings = Fragment::default();
    // The capability definitions core's READ and WRITE policies bind.
    let read = entity! { capability_action: ACTION_READ };
    let write = entity! { capability_action: ACTION_WRITE };
    for (keys, definition) in [(readers, read), (writers, write)] {
        if !keys.is_empty() {
            bindings += quorum_binding(definition, keys.iter().map(|key| peer_key(key)), 1)
                .expect("seeded ML-DSA-44 roots bind");
        }
    }
    bindings
}

/// Hold the collection `name` names under the v5 `policy`, with `readers`
/// and `writers` as its ML-DSA-44 READ and WRITE roots. Every pile that holds
/// it with the same arguments holds the same collection.
pub fn hold(
    store: &mut MemoryRepo,
    name: &str,
    policy: CollectionPolicy,
    readers: &[&SigningKey],
    writers: &[&SigningKey],
) -> CollectionHandle {
    let descriptor =
        named_with_policies::<SimpleArchive>(name, policy.fragment() + bindings(readers, writers));
    store
        .register_collection::<SimpleArchive>(descriptor)
        .unwrap()
        .handle()
}
