//! Keyed (v6) grants in the grant exchange: grammar dispatch, the walk's
//! gate, the index, and the evidence admission reads. Every refusal has a
//! positive control in the same test.

use ed25519_dalek::SigningKey;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::{Blob, IntoBlob};
use triblespace_core::capability::keyed::KeyedCapabilityProof;
use triblespace_core::capability::{
    CapabilityProof, CapabilityResource, QuorumOutcome, capability_action,
    capability_delegate_action,
};
use triblespace_core::collection::descriptor::named_with_policies;
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::{
    ACTION_READ, CollectionHandle, CollectionStoreExt, read_capability,
};
use triblespace_core::patch::Entry;
use triblespace_core::prelude::entity;
use triblespace_core::repo::memoryrepo::{MemoryRepo, MemoryRepoSnapshot};
use triblespace_core::repo::{BlobStorePut, KeyedProofStore, SnapshotSource, StoreChanges};
use triblespace_core::signing::{Signer, SigningPublicKey, SigningSignature};
use triblespace_core::trible::Fragment;

use super::*;
use crate::host::ActiveCollections;

fn pq(seed: u8) -> Signer {
    Signer::ml_dsa_44_from_seed(&[seed; 32]).unwrap()
}

fn read_definition() -> Fragment {
    entity! { capability_action: ACTION_READ }
}

fn read_def() -> Blob<SimpleArchive> {
    let blob: Blob<SimpleArchive> = read_definition().facts().clone().to_blob();
    assert_eq!(blob.get_handle(), read_capability());
    blob
}

fn delegates_read() -> Blob<SimpleArchive> {
    entity! { capability_delegate_action: ACTION_READ }
        .facts()
        .clone()
        .to_blob()
}

/// A share and every blob it references.
struct Share {
    proof: KeyedCapabilityProof,
    keys: Vec<Blob<SigningPublicKey>>,
    signatures: Vec<Blob<SigningSignature>>,
    definitions: Vec<Blob<SimpleArchive>>,
}

impl Share {
    fn root(c: CollectionHandle, root: &Signer, def: Blob<SimpleArchive>, to: &Signer) -> Self {
        let (proof, signature) = KeyedCapabilityProof::new(
            CapabilityResource::from(c),
            root,
            def.get_handle(),
            to.public_key().get_handle(),
        )
        .unwrap();
        Self {
            proof,
            keys: vec![root.public_key(), to.public_key()],
            signatures: vec![signature],
            definitions: vec![def],
        }
    }

    fn then(&self, signer: &Signer, def: Blob<SimpleArchive>, to: &Signer) -> Self {
        let mut scratch = MemoryRepo::default();
        self.put(&mut scratch, true);
        let (proof, signature) = self
            .proof
            .delegate(
                &scratch.snapshot().unwrap(),
                signer,
                def.get_handle(),
                to.public_key().get_handle(),
            )
            .unwrap();
        let mut keys = self.keys.clone();
        keys.push(to.public_key());
        let mut signatures = self.signatures.clone();
        signatures.push(signature);
        let mut definitions = self.definitions.clone();
        definitions.push(def);
        Self {
            proof,
            keys,
            signatures,
            definitions,
        }
    }

    /// Put the share's blobs, the signatures only `with_signatures`.
    fn put(&self, store: &mut MemoryRepo, with_signatures: bool) {
        for key in &self.keys {
            store.put::<SigningPublicKey, _>(key.clone()).unwrap();
        }
        if with_signatures {
            for signature in &self.signatures {
                store.put::<SigningSignature, _>(signature.clone()).unwrap();
            }
        }
        for definition in &self.definitions {
            store.put::<SimpleArchive, _>(definition.clone()).unwrap();
        }
    }
}

/// C: READ by a 2-of-3 quorum of X1, X2, X3; D: the same roots, another
/// name. The node holds both descriptors and takes part in C.
struct Fixture {
    node: SigningKey,
    store: MemoryRepo,
    active: ActiveCollections,
    c: CollectionHandle,
    d: CollectionHandle,
    roots: [Signer; 3],
}

impl Fixture {
    fn new() -> Self {
        let roots = [pq(0x61), pq(0x62), pq(0x63)];
        let binding = || {
            quorum_binding(read_definition(), roots.iter().map(Signer::public_key), 2).unwrap()
        };
        let mut store = MemoryRepo::default();
        let c = store
            .register_collection::<SimpleArchive>(named_with_policies::<SimpleArchive>("c", binding()))
            .unwrap()
            .handle();
        let d = store
            .register_collection::<SimpleArchive>(named_with_policies::<SimpleArchive>("d", binding()))
            .unwrap()
            .handle();
        let mut active = ActiveCollections::new();
        active.insert(&Entry::new(&c.raw));
        Self {
            node: SigningKey::from_bytes(&[0x70; 32]),
            store,
            active,
            c,
            d,
            roots,
        }
    }

    fn snapshot(&mut self) -> StoreSnapshot<MemoryRepoSnapshot> {
        StoreSnapshot::from_store_changes(
            self.store.snapshot().unwrap(),
            &self.active,
            &self.active,
            crate::identity::seeded_id(&self.node),
            self.node.verifying_key(),
            None,
            None,
            StoreChanges::ALL,
        )
        .unwrap()
    }
}

#[test]
fn grants_decode_by_magic_and_name_keyed_participants_by_handle() {
    let (root, leaf) = (pq(1), pq(2));
    let c = CollectionHandle::new([7; 32]);
    let keyed = Share::root(c, &root, read_def(), &leaf).proof;
    let grant = Grant::decode(keyed.as_bytes()).unwrap();
    assert_eq!(grant, Grant::Keyed(keyed.clone()));
    assert_eq!(grant.id(), keyed.id());
    assert_eq!(grant.resource(), c);
    // Participants are the handles the proof carries, never re-derived as
    // if they were Ed25519 keys.
    assert_eq!(
        grant.participants(),
        vec![root.public_key().get_handle().raw, leaf.public_key().get_handle().raw]
    );
    assert!(grant.names(leaf.public_key().get_handle().raw));
    assert!(!grant.names(root.public_key().get_handle().raw), "a root is not delegated to");
    assert_eq!(grant.definitions(), vec![read_capability().raw]);

    // Positive control: a v5 proof still decodes in its own grammar.
    let v5 = CapabilityProof::new(
        CapabilityResource::from(c),
        &SigningKey::from_bytes(&[3; 32]),
        read_capability(),
        SigningKey::from_bytes(&[4; 32]).verifying_key(),
    );
    assert_eq!(Grant::decode(v5.as_bytes()).unwrap(), Grant::V5(v5));
    assert!(Grant::decode(&keyed.as_bytes()[..keyed.as_bytes().len() - 1]).is_err());
}

#[test]
fn the_gate_refuses_a_keyed_proof_for_another_resource_or_with_a_bad_signature() {
    let mut f = Fixture::new();
    let (m1, s) = (pq(0x64), pq(0x65));
    let share = Share::root(f.c, &f.roots[0], delegates_read(), &m1).then(&m1, read_def(), &s);
    let elsewhere = Share::root(f.d, &f.roots[0], delegates_read(), &m1).then(&m1, read_def(), &s);
    let stranger = pq(0x66);
    let foreign_root = Share::root(f.c, &stranger, read_def(), &s);
    for each in [&share, &elsewhere, &foreign_root] {
        each.put(&mut f.store, true);
    }
    // A chain whose second signature handle names the first step's
    // signature: resident, but not over these bytes.
    let mut forged = share.proof.as_bytes().to_vec();
    let first = share.signatures[0].get_handle().raw;
    let len = forged.len();
    forged[len - 32..].copy_from_slice(&first);
    let forged = KeyedCapabilityProof::from_bytes(&forged).unwrap();
    let snapshot = f.snapshot();

    // Peered, so keeping never depends on participation.
    let mut gate = Gate::new(f.c, true);
    assert!(
        matches!(gate.admit(&snapshot, share.proof.clone()), Gated::Land(Grant::Keyed(_))),
        "positive control: S's share over C lands"
    );
    assert!(matches!(gate.admit(&snapshot, elsewhere.proof.clone()), Gated::Skip), "a proof over D");
    assert!(matches!(gate.admit(&snapshot, foreign_root.proof.clone()), Gated::Skip), "no root of C");
    assert!(matches!(gate.admit(&snapshot, forged), Gated::Skip), "a bad signature");
    // Not peered and not named: the node takes no part, so nothing is kept.
    assert!(matches!(
        Gate::new(f.c, false).admit(&snapshot, share.proof.clone()),
        Gated::Skip
    ));
}

#[test]
fn a_keyed_proof_waits_for_its_signatures_then_settles() {
    let mut f = Fixture::new();
    let s = pq(0x65);
    let share = Share::root(f.c, &f.roots[0], read_def(), &s);
    share.put(&mut f.store, false);
    let snapshot = f.snapshot();
    let Gated::Pending(waiting) = Gate::new(f.c, true).admit(&snapshot, share.proof.clone()) else {
        panic!("its signature is not resident: it waits");
    };
    assert!(pending_needs(&waiting).contains(&share.signatures[0].get_handle().raw));
    assert_eq!(settles(&snapshot, &mut HashMap::new(), &waiting), None);
    share.put(&mut f.store, true);
    let snapshot = f.snapshot();
    assert_eq!(settles(&snapshot, &mut HashMap::new(), &waiting), Some(true));
}

/// A keyed grant waits for its descriptor, keys and signatures, as a v5 one
/// waits for its descriptor, and not for its definitions: those are the
/// index's to fetch from whoever lists R, and one this node never fetches
/// (larger than policy metadata) must not keep a grant naming it from
/// landing. Positive control: it does wait for a missing signature.
#[test]
fn a_keyed_proof_lands_without_its_definitions() {
    let mut f = Fixture::new();
    let s = pq(0x65);
    let custom: Blob<SimpleArchive> =
        entity! { capability_action: ACTION_READ, capability_delegate_action: ACTION_READ }
            .facts()
            .clone()
            .to_blob();
    let custom_handle = custom.get_handle().raw;
    let share = Share::root(f.c, &f.roots[0], custom, &s);
    for key in &share.keys {
        f.store.put::<SigningPublicKey, _>(key.clone()).unwrap();
    }
    let snapshot = f.snapshot();
    let Gated::Pending(waiting) = Gate::new(f.c, true).admit(&snapshot, share.proof.clone()) else {
        panic!("control: its signature is not resident: it waits");
    };
    let needs = pending_needs(&waiting);
    assert!(
        needs.contains(&share.signatures[0].get_handle().raw),
        "control"
    );
    assert!(
        !needs.contains(&custom_handle),
        "a keyed grant waits for its definition"
    );
    for signature in &share.signatures {
        f.store
            .put::<SigningSignature, _>(signature.clone())
            .unwrap();
    }
    let snapshot = f.snapshot();
    assert_eq!(
        settles(&snapshot, &mut HashMap::new(), &waiting),
        Some(true),
        "its keys and signatures are resident, its definition is not"
    );
}

/// Admission reads exactly what the observation indexed and pinned for C:
/// two delegated shares from distinct roots of the 2-of-3 binding are
/// `Met`; one share, or a share over another collection, is `Unmet`.
#[test]
fn admission_reads_the_pinned_keyed_evidence_of_exactly_this_collection() {
    let mut f = Fixture::new();
    let (m1, m2) = (pq(0x64), pq(0x67));
    let subject = SigningKey::from_bytes(&[0x71; 32]);
    let lone = SigningKey::from_bytes(&[0x72; 32]);
    let s_id = crate::identity::authenticate_seeded(&subject);
    let t_id = crate::identity::authenticate_seeded(&lone);
    let s = Signer::ml_dsa_44_from_seed(&subject.to_bytes()).unwrap();
    let t = Signer::ml_dsa_44_from_seed(&lone.to_bytes()).unwrap();
    let via_m1 = Share::root(f.c, &f.roots[0], delegates_read(), &m1);
    let via_m2 = Share::root(f.c, &f.roots[1], delegates_read(), &m2);
    let first = via_m1.then(&m1, read_def(), &s);
    let second = via_m2.then(&m2, read_def(), &s);
    let t_only = via_m1.then(&m1, read_def(), &t);
    let elsewhere = Share::root(f.d, &f.roots[1], delegates_read(), &m2).then(&m2, read_def(), &s);

    let admits = |f: &mut Fixture, peer: PeerId| {
        let snapshot = f.snapshot();
        let collection = snapshot.collection(f.c).expect("C is active");
        crate::peering::admits(&collection, snapshot.store(), peer, false, &[])
    };
    // Cold: no evidence.
    assert_eq!(admits(&mut f, s_id), QuorumOutcome::Unmet);
    for share in [&first, &elsewhere, &t_only] {
        share.put(&mut f.store, true);
        f.store.insert_keyed_proof(&share.proof).unwrap();
    }
    assert_eq!(admits(&mut f, s_id), QuorumOutcome::Unmet, "one share over C, one over D");
    assert_eq!(admits(&mut f, t_id), QuorumOutcome::Unmet, "one share");
    let snapshot = f.snapshot();
    assert_eq!(snapshot.collection(f.c).unwrap().keyed_proofs().len(), 2);
    assert!(
        !snapshot.collection(f.c).unwrap().keyed_proofs().contains(&elsewhere.proof),
        "D's share is not C's evidence"
    );

    second.put(&mut f.store, true);
    f.store.insert_keyed_proof(&second.proof).unwrap();
    assert_eq!(admits(&mut f, s_id), QuorumOutcome::Met, "positive control: two shares");
    assert_eq!(admits(&mut f, t_id), QuorumOutcome::Unmet);
    // READ shares never stand in for WRITE.
    let snapshot = f.snapshot();
    let collection = snapshot.collection(f.c).unwrap();
    assert_ne!(
        crate::peering::admits(&collection, snapshot.store(), s_id, true, &[]),
        QuorumOutcome::Met
    );
}
