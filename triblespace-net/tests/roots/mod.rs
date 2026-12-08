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
//!
//! Keyed (v6) grants ([`grant`], [`Share`]) go from one node's ML-DSA-44 key
//! to another's, so they name nodes; [`admits`] is the decision a /38 host
//! makes for a peer from the keyed grants it holds.
#![allow(dead_code)]

use ed25519_dalek::SigningKey;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::{Blob, IntoBlob};
use triblespace_core::capability::keyed::KeyedCapabilityProof;
use triblespace_core::capability::{CapabilityResource, QuorumOutcome, capability_action};
use triblespace_core::collection::descriptor::named_with_policies;
use triblespace_core::collection::successor::{decide_authenticated_peer, quorum_binding};
use triblespace_core::collection::{
    ACTION_READ, ACTION_WRITE, Collection, CollectionHandle, CollectionPolicy, CollectionStoreExt,
    read_capability, write_capability,
};
use triblespace_core::id::Id;
use triblespace_core::prelude::entity;
use triblespace_core::repo::memoryrepo::MemoryRepo;
use triblespace_core::repo::{
    BlobStoreGet, BlobStorePut, KeyedProofRead, KeyedProofStore, SnapshotSource,
};
use triblespace_core::signing::{Signer, SigningPublicKey, SigningSignature};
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
    collection(store, name, policy, readers, writers).handle()
}

/// [`hold`], typed.
pub fn collection(
    store: &mut MemoryRepo,
    name: &str,
    policy: CollectionPolicy,
    readers: &[&SigningKey],
    writers: &[&SigningKey],
) -> Collection<SimpleArchive> {
    let descriptor =
        named_with_policies::<SimpleArchive>(name, policy.fragment() + bindings(readers, writers));
    store
        .register_collection::<SimpleArchive>(descriptor)
        .unwrap()
}

/// The ML-DSA-44 signer the node of `key` is: its handle is the node's `/38`
/// id, so a keyed grant to it names the node.
pub fn pq(key: &SigningKey) -> Signer {
    Signer::ml_dsa_44_from_seed(&key.to_bytes())
        .expect("an ML-DSA-44 key derives from any 32-byte seed")
}

/// Core's READ definition: its handle is `read_capability()`.
pub fn read_def() -> Blob<SimpleArchive> {
    let blob: Blob<SimpleArchive> = entity! { capability_action: ACTION_READ }
        .facts()
        .clone()
        .to_blob();
    assert_eq!(blob.get_handle(), read_capability());
    blob
}

/// Core's WRITE definition: its handle is `write_capability()`.
pub fn write_def() -> Blob<SimpleArchive> {
    let blob: Blob<SimpleArchive> = entity! { capability_action: ACTION_WRITE }
        .facts()
        .clone()
        .to_blob();
    assert_eq!(blob.get_handle(), write_capability());
    blob
}

/// One keyed (v6) grant and every blob it references, as its issuer keeps
/// them.
#[derive(Clone)]
pub struct Share {
    pub proof: KeyedCapabilityProof,
    pub keys: Vec<Blob<SigningPublicKey>>,
    pub signatures: Vec<Blob<SigningSignature>>,
    pub definitions: Vec<Blob<SimpleArchive>>,
}

impl Share {
    /// The chain's subject, `signer`, extends it with `definition` to
    /// `delegate`. Core signs any extension; whether it is usable is the
    /// grant index's and admission's question.
    pub fn then(
        &self,
        signer: &SigningKey,
        definition: Blob<SimpleArchive>,
        delegate: &SigningKey,
    ) -> Self {
        let mut scratch = MemoryRepo::default();
        self.put_into(&mut scratch);
        let delegate = pq(delegate);
        let (proof, signature) = self
            .proof
            .delegate(
                &scratch.snapshot().unwrap(),
                &pq(signer),
                definition.get_handle(),
                delegate.public_key().get_handle(),
            )
            .unwrap();
        let mut next = self.clone();
        next.proof = proof;
        next.keys.push(delegate.public_key());
        next.signatures.push(signature);
        next.definitions.push(definition);
        next
    }

    pub fn resource(&self) -> CollectionHandle {
        CollectionHandle::new(self.proof.resource().into_bytes())
    }

    pub fn put_into<S: BlobStorePut>(&self, store: &mut S) {
        for key in &self.keys {
            store.put::<SigningPublicKey, _>(key.clone()).unwrap();
        }
        for signature in &self.signatures {
            store.put::<SigningSignature, _>(signature.clone()).unwrap();
        }
        for definition in &self.definitions {
            store.put::<SimpleArchive, _>(definition.clone()).unwrap();
        }
    }

    /// Load the grant into `store` locally: its blobs, then the proof.
    pub fn load<S: BlobStorePut + KeyedProofStore>(&self, store: &mut S) {
        self.put_into(store);
        store.insert_keyed_proof(&self.proof).unwrap();
    }
}

/// `root` grants `subject` the capability `definition` over `resource`: a
/// keyed grant from `root`'s node key to `subject`'s.
pub fn grant(
    root: &SigningKey,
    definition: Blob<SimpleArchive>,
    subject: &SigningKey,
    resource: CollectionHandle,
) -> Share {
    let (root, subject) = (pq(root), pq(subject));
    let (proof, signature) = KeyedCapabilityProof::new(
        CapabilityResource::from(resource),
        &root,
        definition.get_handle(),
        subject.public_key().get_handle(),
    )
    .unwrap();
    Share {
        proof,
        keys: vec![root.public_key(), subject.public_key()],
        signatures: vec![signature],
        definitions: vec![definition],
    }
}

/// The keyed grants an observation holds over `resource`.
pub fn keyed<R: KeyedProofRead>(
    snapshot: &R,
    resource: CollectionHandle,
) -> Vec<KeyedCapabilityProof> {
    snapshot
        .keyed_proofs(CapabilityResource::from(resource))
        .unwrap_or_else(|_| panic!("keyed proofs readable"))
}

/// Whether an observation admits the node of `key` to `action` (READ or
/// WRITE) on `collection` as an authenticated peer, on the keyed grants it
/// holds over it: what a /38 host decides for a peer.
pub fn admits<R: BlobStoreGet + KeyedProofRead>(
    snapshot: &R,
    collection: CollectionHandle,
    key: &SigningKey,
    action: Id,
) -> bool {
    matches!(
        decide_authenticated_peer(
            snapshot,
            collection,
            peer_key(key).get_handle(),
            action,
            &keyed(snapshot, collection),
        ),
        QuorumOutcome::Met
    )
}
