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
use triblespace_core::repo::{
    BlobStorePut, KeyedProofStore, SnapshotSource, StoreChanges, StoreSnapshot as _,
};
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

/// A resource tag core does not know, as Secrets' `KIND_SECRET_RESOURCE` is
/// a Faculties tag. Minted with `trible genid` on 2026-12-08 for this test.
const KIND_TEST_RESOURCE: triblespace_core::id::Id =
    triblespace_core::id::id_hex!("60D4DD749BE074A09ABA1D4186C24A8B");

/// R: a Secrets-shaped resource whose one policy-carrying entity binds READ
/// to a 1-of-1 quorum of `root`. `sibling` adds an unrelated entity with its
/// own binding to `sibling`'s key in the same descriptor.
fn secret_shaped(
    store: &mut MemoryRepo,
    root: &Signer,
    sibling: Option<&Signer>,
) -> CollectionHandle {
    use triblespace_core::capability::policy::resource_policy;
    use triblespace_core::metadata;
    let own = quorum_binding(read_definition(), [root.public_key()], 1).unwrap();
    let mut facts = entity! {
        metadata::tag: KIND_TEST_RESOURCE,
        resource_policy*: own,
    }
    .facts()
    .clone();
    if let Some(sibling) = sibling {
        let other = quorum_binding(read_definition(), [sibling.public_key()], 1).unwrap();
        facts += entity! { resource_policy*: other }.facts().clone();
    }
    store.put::<SigningPublicKey, _>(root.public_key()).unwrap();
    CollectionHandle::new(store.put::<SimpleArchive, _>(facts).unwrap().raw)
}

/// Discovery: a resource that only keyed grants mention, and that the node
/// does not hold, is still found and indexed. D is a collection the node
/// does not take part in; R is Secrets-shaped. Neither has a v5 proof.
#[test]
fn a_resource_only_keyed_grants_name_is_found_and_indexed() {
    let mut f = Fixture::new();
    let s = pq(0x65);
    let over_d = Share::root(f.d, &f.roots[0], read_def(), &s);
    let r_root = pq(0x68);
    let r = secret_shaped(&mut f.store, &r_root, None);
    let over_r = Share::root(r, &r_root, read_def(), &s);
    for share in [&over_d, &over_r] {
        share.put(&mut f.store, true);
        f.store.insert_keyed_proof(&share.proof).unwrap();
    }
    let snapshot = f.store.snapshot().unwrap();
    let index = GrantIndex::observe(&snapshot, &f.active, None, StoreChanges::ALL).unwrap();
    for (resource, share) in [(f.d, &over_d), (r, &over_r)] {
        assert_eq!(
            index.verdict(share.proof.id()),
            Some(&Verdict::Indexed(resource)),
            "a keyed grant over a resource with no other grant is read and judged"
        );
        assert!(index.participates(resource, s.public_key().get_handle().raw));
    }
    // Incremental: a keyed grant over a new resource arriving later is
    // found from the previous index too.
    let later = Share::root(r, &r_root, read_def(), &pq(0x69));
    later.put(&mut f.store, true);
    f.store.insert_keyed_proof(&later.proof).unwrap();
    let next = f.store.snapshot().unwrap();
    let changes = next.changes_since(&snapshot);
    let index = GrantIndex::observe(&next, &f.active, Some(&index), changes).unwrap();
    assert_eq!(index.verdict(later.proof.id()), Some(&Verdict::Indexed(r)));
}

/// Judging: a keyed grant over a known Secrets-shaped resource is judged by
/// that resource's own ML-DSA-44 binding, in the index and at the walk's
/// gate, without any collection descriptor.
#[test]
fn a_keyed_grant_over_a_secret_shaped_resource_is_judged_by_its_own_binding() {
    let mut f = Fixture::new();
    let (r_root, s) = (pq(0x68), pq(0x65));
    let r = secret_shaped(&mut f.store, &r_root, None);
    let share = Share::root(r, &r_root, read_def(), &s);
    share.put(&mut f.store, true);
    let snapshot = f.snapshot();

    let mut index = GrantIndex::default();
    index.evaluate(snapshot.store(), Grant::Keyed(share.proof.clone()));
    assert_eq!(index.verdict(share.proof.id()), Some(&Verdict::Indexed(r)));
    assert!(matches!(
        Gate::new(r, true).admit(&snapshot, share.proof.clone()),
        Gated::Land(Grant::Keyed(_))
    ));
    assert_eq!(
        keyed_lands(&snapshot, &Grant::Keyed(share.proof.clone())),
        Some(true)
    );
}

/// No unrelated grant is admitted: a root outside R's own binding, a root
/// that only an unrelated sibling entity of R's descriptor binds, any root of
/// a non-collection descriptor with two policy carriers (no entity is its
/// own), and a sibling's root on a collection descriptor are all refused, in the index
/// and at the gate. Each refusal has its positive control beside it.
#[test]
fn no_unrelated_root_authorises_a_resource() {
    use triblespace_core::capability::policy::resource_policy;
    let mut f = Fixture::new();
    let (r_root, sibling, stranger, s) = (pq(0x68), pq(0x6A), pq(0x6B), pq(0x65));
    let r = secret_shaped(&mut f.store, &r_root, None);
    // R2: R's shape plus an unrelated sibling entity binding `sibling`.
    let r2 = secret_shaped(&mut f.store, &r_root, Some(&sibling));
    // R3: two entities carrying the identical policy value. Still two
    // carriers, so no entity is R3's own.
    let r3 = secret_shaped(&mut f.store, &r_root, Some(&r_root));
    // C2: a collection descriptor plus an unrelated sibling entity.
    let c_binding =
        quorum_binding(read_definition(), f.roots.iter().map(Signer::public_key), 1).unwrap();
    let mut c2_facts = named_with_policies::<SimpleArchive>("c2", c_binding).facts().clone();
    let other = quorum_binding(read_definition(), [sibling.public_key()], 1).unwrap();
    c2_facts += entity! { resource_policy*: other }.facts().clone();
    let c2 = CollectionHandle::new(f.store.put::<SimpleArchive, _>(c2_facts).unwrap().raw);

    let own = Share::root(r, &r_root, read_def(), &s);
    let foreign = Share::root(r, &stranger, read_def(), &s);
    let by_sibling = Share::root(r2, &sibling, read_def(), &s);
    let ambiguous_own = Share::root(r3, &r_root, read_def(), &s);
    let collection_own = Share::root(c2, &f.roots[0], read_def(), &s);
    let collection_sibling = Share::root(c2, &sibling, read_def(), &s);
    let all = [&own, &foreign, &by_sibling, &ambiguous_own, &collection_own, &collection_sibling];
    for share in all {
        share.put(&mut f.store, true);
    }
    let snapshot = f.snapshot();
    let judged = |share: &Share| {
        let mut index = GrantIndex::default();
        index.evaluate(snapshot.store(), Grant::Keyed(share.proof.clone()));
        let gated = Gate::new(CollectionHandle::new(share.proof.resource().into_bytes()), true)
            .admit(&snapshot, share.proof.clone());
        (index.verdict(share.proof.id()).cloned(), matches!(gated, Gated::Land(_)))
    };
    assert_eq!(judged(&own), (Some(Verdict::Indexed(r)), true), "positive control");
    assert_eq!(judged(&collection_own), (Some(Verdict::Indexed(c2)), true), "positive control");
    for (share, why) in [
        (&foreign, "a root outside R's binding"),
        (&by_sibling, "a root only an unrelated sibling entity binds"),
        (&ambiguous_own, "two carriers of one identical policy: no entity is R3's own"),
        (&collection_sibling, "a sibling root on a collection descriptor"),
    ] {
        assert_eq!(judged(share), (Some(Verdict::Junk(Junk::Root)), false), "{why}");
    }
}

/// An index entry knows whether R's descriptor describes a collection,
/// decided once, when the entry is made, under the bound every reader of
/// resident descriptor metadata decodes under: a collection descriptor
/// larger than `METADATA_BLOB_BYTES` is not decoded, so it names no root and
/// a keyed grant over it is junk, as the gate refuses it. Controls: the same
/// descriptor within the bound is a collection; a Secrets-shaped resource is
/// not.
#[test]
fn an_oversized_descriptor_describes_no_collection_here() {
    use triblespace_core::id::Id;
    use triblespace_core::metadata;
    use triblespace_core::prelude::rngid;
    let mut f = Fixture::new();
    let s = pq(0x65);
    let binding =
        || quorum_binding(read_definition(), f.roots.iter().map(Signer::public_key), 1).unwrap();
    let small_facts = named_with_policies::<SimpleArchive>("small", binding())
        .facts()
        .clone();
    let pad = rngid();
    let tags = (1_u32..=17_000).map(|ordinal| {
        let mut raw = [0; 16];
        raw[..4].copy_from_slice(&ordinal.to_be_bytes());
        Id::new(raw).unwrap()
    });
    let mut big_facts = named_with_policies::<SimpleArchive>("big", binding())
        .facts()
        .clone();
    big_facts += entity! { &pad @ metadata::tag*: tags }.facts().clone();
    let big_blob: Blob<SimpleArchive> = big_facts.clone().to_blob();
    assert!(
        big_blob.bytes.len() as u64 > crate::host::METADATA_BLOB_BYTES,
        "control: the descriptor is oversized"
    );
    let small = CollectionHandle::new(f.store.put::<SimpleArchive, _>(small_facts).unwrap().raw);
    let big = CollectionHandle::new(f.store.put::<SimpleArchive, _>(big_facts).unwrap().raw);
    let r_root = pq(0x68);
    let r = secret_shaped(&mut f.store, &r_root, None);
    let shares = [
        (small, Share::root(small, &f.roots[0], read_def(), &s)),
        (big, Share::root(big, &f.roots[0], read_def(), &s)),
        (r, Share::root(r, &r_root, read_def(), &s)),
    ];
    for (_, share) in &shares {
        share.put(&mut f.store, true);
        f.store.insert_keyed_proof(&share.proof).unwrap();
    }
    let snapshot = f.store.snapshot().unwrap();
    let index = GrantIndex::observe(&snapshot, &f.active, None, StoreChanges::ALL).unwrap();
    for (resource, share) in &shares {
        let expected = if *resource == big {
            Verdict::Junk(Junk::Root)
        } else {
            Verdict::Indexed(*resource)
        };
        assert_eq!(
            index.verdict(share.proof.id()),
            Some(&expected),
            "judged by the binding of a descriptor within the bound"
        );
    }
    let collection = |resource| index.grants(resource).unwrap().collection;
    assert!(
        collection(small),
        "control: a collection descriptor within the bound"
    );
    assert!(!collection(r), "control: a Secrets-shaped resource");
    assert!(
        index.grants(big).is_none(),
        "an oversized descriptor is not decoded: no root, no entry"
    );
}

/// A store snapshot whose index holds some blobs that it cannot read:
/// `contains_blob` answers from the index while `get` fails, as a pile does
/// for an indexed copy whose bytes do not validate. Every other read is the
/// inner snapshot's.
struct Unreadable<'a, R> {
    inner: &'a R,
    unreadable: Vec<RawHash>,
}

impl<R: BlobStoreList> BlobStoreList for Unreadable<'_, R> {
    type Iter<'b>
        = R::Iter<'b>
    where
        Self: 'b;
    type Err = R::Err;

    fn blobs<'b>(&'b self) -> Self::Iter<'b> {
        self.inner.blobs()
    }

    fn contains_blob<S>(&self, handle: Inline<Handle<S>>) -> Result<bool, Self::Err>
    where
        S: triblespace_core::blob::BlobEncoding + 'static,
        Handle<S>: triblespace_core::inline::InlineEncoding,
    {
        self.inner.contains_blob(handle)
    }
}

impl<R: BlobStoreGet> BlobStoreGet for Unreadable<'_, R> {
    type GetError<E: std::error::Error + Send + Sync + 'static> = R::GetError<E>;

    fn get<T, S>(
        &self,
        handle: Inline<Handle<S>>,
    ) -> Result<T, Self::GetError<<T as triblespace_core::blob::TryFromBlob<S>>::Error>>
    where
        S: triblespace_core::blob::BlobEncoding + 'static,
        T: triblespace_core::blob::TryFromBlob<S>,
        Handle<S>: triblespace_core::inline::InlineEncoding,
    {
        if self.unreadable.contains(&handle.raw) {
            // The inner store's own error for a read that fails: a handle it
            // does not hold.
            return self.inner.get(Inline::<Handle<S>>::new([0xEE; 32]));
        }
        self.inner.get(handle)
    }
}

impl<R: CapabilityProofRead> CapabilityProofRead for Unreadable<'_, R> {
    type ProofsError = R::ProofsError;
    type ProofIter<'b>
        = R::ProofIter<'b>
    where
        Self: 'b;

    fn proofs<'b>(&'b self) -> Result<Self::ProofIter<'b>, Self::ProofsError> {
        self.inner.proofs()
    }
}

impl<R: KeyedProofRead> KeyedProofRead for Unreadable<'_, R> {
    type KeyedProofsError = R::KeyedProofsError;

    fn keyed_proofs(
        &self,
        resource: CapabilityResource,
    ) -> Result<Vec<KeyedCapabilityProof>, Self::KeyedProofsError> {
        self.inner.keyed_proofs(resource)
    }

    fn keyed_proof_resources(&self) -> Result<Vec<CapabilityResource>, Self::KeyedProofsError> {
        self.inner.keyed_proof_resources()
    }
}

/// A descriptor the store indexes but cannot read decides nothing about R:
/// neither whether R is a collection, nor its roots, nor a grant over it.
/// Once a readable copy arrives, R's entry and its grants are what they are
/// on a store that read it from the start. Two ways in: C is active, so its
/// entry is made from the descriptor with no grant; a grant over D arrives
/// while D's descriptor is unreadable. Control: the same history on a store
/// that always reads both.
#[test]
fn an_unreadable_descriptor_is_read_again_when_a_readable_copy_arrives() {
    let mut f = Fixture::new();
    let s = pq(0x66);
    let over_d = Share::root(f.d, &f.roots[0], read_def(), &s);
    over_d.put(&mut f.store, true);
    f.store.insert_keyed_proof(&over_d.proof).unwrap();
    let before = f.store.snapshot().unwrap();
    let unreadable = Unreadable {
        inner: &before,
        unreadable: vec![f.c.raw, f.d.raw],
    };
    let first = GrantIndex::observe(&unreadable, &f.active, None, StoreChanges::ALL).unwrap();
    assert!(
        matches!(
            first.verdict(over_d.proof.id()),
            Some(Verdict::Waiting(_)) | None
        ),
        "a grant over an unreadable descriptor is not judged: {:?}",
        first.verdict(over_d.proof.id())
    );

    // The readable copies arrive, and with them a grant over C.
    let over_c = Share::root(f.c, &f.roots[0], read_def(), &s);
    over_c.put(&mut f.store, true);
    f.store.insert_keyed_proof(&over_c.proof).unwrap();
    let after = f.store.snapshot().unwrap();
    let changes = StoreChanges::BLOBS.union(StoreChanges::CAPABILITY_PROOFS);
    let second = GrantIndex::observe(&after, &f.active, Some(&first), changes).unwrap();
    let control = GrantIndex::observe(&after, &f.active, None, StoreChanges::ALL).unwrap();

    for (resource, share) in [(f.c, &over_c), (f.d, &over_d)] {
        assert_eq!(
            control.verdict(share.proof.id()),
            Some(&Verdict::Indexed(resource)),
            "control: the grant is indexed when the descriptor always read"
        );
        assert_eq!(
            second.verdict(share.proof.id()),
            Some(&Verdict::Indexed(resource)),
            "the grant is found once a readable copy arrived"
        );
        let entry = |index: &GrantIndex| {
            let grants = index.grants(resource).expect("an entry for R");
            let participants: Vec<[u8; 32]> = grants.participants.iter_ordered().copied().collect();
            (grants.collection, participants)
        };
        assert!(
            entry(&control).0,
            "control: R's descriptor is a collection's"
        );
        assert_eq!(
            entry(&second),
            entry(&control),
            "R's entry is the one a store that always read it makes"
        );
    }
}

/// A definition, key or signature the store indexes but cannot read decides
/// nothing about a grant: the grant waits, and once a readable copy arrives
/// it is what it is on a store that read it from the start. A blob that
/// reads but does not decode is a different case: a definition that is no
/// archive judges at once, finally, as one with no facts.
#[test]
fn an_unreadable_definition_key_or_signature_is_read_again_when_a_readable_copy_arrives() {
    for which in ["definition", "key", "signature"] {
        let mut f = Fixture::new();
        let s = pq(0x67);
        let share = Share::root(f.c, &f.roots[0], read_def(), &s);
        share.put(&mut f.store, true);
        f.store.insert_keyed_proof(&share.proof).unwrap();
        let handle = match which {
            "definition" => read_capability().raw,
            "key" => s.public_key().get_handle().raw,
            _ => share.signatures[0].get_handle().raw,
        };
        let before = f.store.snapshot().unwrap();
        let unreadable = Unreadable {
            inner: &before,
            unreadable: vec![handle],
        };
        let first = GrantIndex::observe(&unreadable, &f.active, None, StoreChanges::ALL).unwrap();
        assert!(
            matches!(first.verdict(share.proof.id()), Some(Verdict::Waiting(_))),
            "{which}: a grant whose {which} does not read waits: {:?}",
            first.verdict(share.proof.id())
        );
        let after = f.store.snapshot().unwrap();
        let second =
            GrantIndex::observe(&after, &f.active, Some(&first), StoreChanges::BLOBS).unwrap();
        assert_eq!(
            second.verdict(share.proof.id()),
            Some(&Verdict::Indexed(f.c)),
            "{which}: the grant is indexed once a readable copy arrived"
        );
    }

    // Control: a definition that reads but is no archive is final at once.
    let mut f = Fixture::new();
    let s = pq(0x68);
    let garbled: Blob<SimpleArchive> =
        Blob::new(anybytes::Bytes::from_source(b"no archive".to_vec()));
    let share = Share::root(f.c, &f.roots[0], garbled, &s);
    share.put(&mut f.store, true);
    f.store.insert_keyed_proof(&share.proof).unwrap();
    let index = GrantIndex::observe(
        &f.store.snapshot().unwrap(),
        &f.active,
        None,
        StoreChanges::ALL,
    )
    .unwrap();
    assert_eq!(
        index.verdict(share.proof.id()),
        Some(&Verdict::Junk(Junk::NoActionStep)),
        "control: a definition that reads but does not decode is final"
    );
}

/// A stored keyed grant to this node that waits for its definition is
/// fetched at the first observation, from whoever is connected then: here
/// nobody. When
/// the grant's root connects later, no listing need name R for the root to
/// be asked: opening the connection fetches what the grant still needs,
/// asking the root first. Control: a connection to a peer the grant does
/// not name asks for nothing.
#[test]
fn a_waiting_grant_asks_its_root_when_the_root_connects_later() {
    let mut f = Fixture::new();
    // A definition this node does not hold.
    let custom: Blob<SimpleArchive> =
        entity! { capability_action: ACTION_READ, capability_delegate_action: ACTION_READ }
            .facts()
            .clone()
            .to_blob();
    let needed = custom.get_handle().raw;
    let node = Signer::ml_dsa_44_from_seed(&f.node.to_bytes()).unwrap();
    let share = Share::root(f.c, &f.roots[0], custom, &node);
    for key in &share.keys {
        f.store.put::<SigningPublicKey, _>(key.clone()).unwrap();
    }
    for signature in &share.signatures {
        f.store
            .put::<SigningSignature, _>(signature.clone())
            .unwrap();
    }
    f.store.insert_keyed_proof(&share.proof).unwrap();
    let root = Grant::Keyed(share.proof.clone()).participants()[0];
    let mut grants: Grants<MemoryRepoSnapshot> = Grants::new(crate::identity::seeded_id(&f.node));
    let snapshot = f.snapshot();
    assert!(
        snapshot
            .grants()
            .waiting_grants()
            .any(|(_, missing)| missing.contains(&needed)),
        "the grant waits for its definition"
    );
    grants.observe(snapshot);

    let asks = |effects: &Effects| {
        effects
            .fetch
            .iter()
            .any(|fetch| fetch.blobs.contains(&needed) && fetch.sources.first() == Some(&root))
    };
    let stranger = crate::identity::seeded_id(&SigningKey::from_bytes(&[0x7E; 32]));
    let (link, _frames) = Link::detached(1, stranger);
    let effects = grants.event(&ReconEvent::Opened(link));
    assert!(
        !effects
            .fetch
            .iter()
            .any(|fetch| fetch.blobs.contains(&needed)),
        "control: a peer the grant does not name is not asked: {:?}",
        effects.fetch
    );
    let (link, _frames) = Link::detached(2, root);
    let effects = grants.event(&ReconEvent::Opened(link));
    assert!(
        asks(&effects),
        "the root, connected only now, is asked for the definition: {:?}",
        effects.fetch
    );
}
