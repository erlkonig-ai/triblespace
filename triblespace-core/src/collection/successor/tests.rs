use super::*;
use crate::capability::capability_delegate_action;
use crate::collection::CollectionStoreExt;
use crate::collection::{
    empty_metadata_handle,
    policy::{read_definition, write_definition},
    ACTION_READ,
};
use crate::repo::memoryrepo::MemoryRepo;
use crate::repo::{BlobStorePut, SnapshotSource};
use crate::signing::Signer;

fn pq(seed: u8) -> Signer {
    Signer::ml_dsa_44_from_seed(&[seed; 32]).unwrap()
}
fn ed(seed: u8) -> Signer {
    Signer::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
}

fn register(store: &mut MemoryRepo, name: &str, bindings: Fragment) -> CollectionHandle {
    let descriptor = descriptor::named_with_policies::<SimpleArchive>(name, bindings);
    store
        .register_collection::<SimpleArchive>(descriptor)
        .unwrap()
        .handle()
}
fn commit(store: &mut MemoryRepo, author: &Signer, c: CollectionHandle) -> KeyedCommit {
    let (record, key, sig) =
        KeyedCommit::sign(author, c, Inline::new([42; 32]), empty_metadata_handle()).unwrap();
    store.put::<SigningPublicKey, _>(key).unwrap();
    store.put::<SigningSignature, _>(sig).unwrap();
    record
}
fn proof(
    store: &mut MemoryRepo,
    c: CollectionHandle,
    root: &Signer,
    leaf: &Signer,
    def: CapabilityHandle,
) -> KeyedCapabilityProof {
    let (p, s) =
        KeyedCapabilityProof::new(c.into(), root, def, leaf.public_key().get_handle()).unwrap();
    store.put::<SigningPublicKey, _>(root.public_key()).unwrap();
    store.put::<SigningPublicKey, _>(leaf.public_key()).unwrap();
    store.put::<SigningSignature, _>(s).unwrap();
    p
}
fn decide(
    store: &mut MemoryRepo,
    c: CollectionHandle,
    record: &KeyedCommit,
    proofs: &[KeyedCapabilityProof],
) -> Decision {
    decide_write(&store.snapshot().unwrap(), c, record, proofs)
}

#[test]
fn independent_roots_count_once_only_on_the_signed_collection_and_action() {
    let (a, b, leaf) = (pq(1), pq(2), pq(3));
    let mut store = MemoryRepo::default();
    let binding = quorum_binding(
        write_definition(),
        [a.public_key(), b.public_key(), a.public_key()],
        2,
    )
    .unwrap();
    let c = register(&mut store, "successor", binding.clone());
    let other = register(&mut store, "other", binding);
    let record = commit(&mut store, &leaf, c);
    let first = proof(&mut store, c, &a, &leaf, super::super::write_capability());
    let second = proof(&mut store, c, &b, &leaf, super::super::write_capability());
    let foreign = proof(
        &mut store,
        other,
        &b,
        &leaf,
        super::super::write_capability(),
    );
    let read = store
        .put::<SimpleArchive, _>(read_definition().facts().clone())
        .unwrap();
    let wrong_action = proof(&mut store, c, &b, &leaf, read);
    assert_eq!(
        decide(
            &mut store,
            c,
            &record,
            &[first.clone(), first.clone(), foreign, wrong_action]
        ),
        Decision::Unmet
    );
    assert_eq!(
        decide(&mut store, other, &record, &[first.clone(), second.clone()]),
        Decision::Unmet
    );
    assert_eq!(
        decide(&mut store, c, &record, &[first, second]),
        Decision::Met
    );
    let as_root = commit(&mut store, &a, c);
    assert_eq!(decide(&mut store, c, &as_root, &[]), Decision::Unmet);
    let support = proof(&mut store, c, &b, &a, super::super::write_capability());
    assert_eq!(decide(&mut store, c, &as_root, &[support]), Decision::Met);
    assert!(quorum_binding(write_definition(), [a.public_key(), a.public_key()], 2).is_err());
}

#[test]
fn alternatives_and_read_only_bindings_cannot_lend_each_other_root_shares() {
    let (a, b, c, d, leaf) = (pq(1), pq(2), pq(3), pq(4), pq(5));
    let mut store = MemoryRepo::default();
    let first = quorum_binding(write_definition(), [a.public_key(), b.public_key()], 2).unwrap();
    let second = quorum_binding(write_definition(), [c.public_key(), d.public_key()], 2).unwrap();
    let read = quorum_binding(read_definition(), [leaf.public_key()], 1).unwrap();
    let collection = register(&mut store, "two alternatives", first + second + read);
    let record = commit(&mut store, &leaf, collection);
    let pa = proof(
        &mut store,
        collection,
        &a,
        &leaf,
        super::super::write_capability(),
    );
    let pc = proof(
        &mut store,
        collection,
        &c,
        &leaf,
        super::super::write_capability(),
    );
    assert_eq!(
        decide(&mut store, collection, &record, &[pa.clone(), pc]),
        Decision::Unmet
    );
    let pb = proof(
        &mut store,
        collection,
        &b,
        &leaf,
        super::super::write_capability(),
    );
    assert_eq!(
        decide(&mut store, collection, &record, &[pa, pb]),
        Decision::Met
    );
}

#[test]
fn every_counted_prefix_and_the_actual_commit_require_ml_dsa_44() {
    let (root, middle, old, leaf) = (pq(1), pq(2), ed(3), pq(4));
    let mut store = MemoryRepo::default();
    let old_key = old.public_key().get_handle();
    assert!(quorum_binding(write_definition(), [old.public_key()], 1).is_err());
    // Transport may supply arbitrary facts, including an Ed root bearing a PQ tag.
    let write = super::super::write_capability();
    let malformed = entity! { capability_handle:write, metadata::tag:KIND_ML_DSA_44_QUORUM,
    admission_key_root:old_key, admission_invoke_threshold:1_u32 };
    let good = quorum_binding(write_definition(), [root.public_key()], 1).unwrap();
    let c = register(&mut store, "only PQ", malformed + good);
    let record = commit(&mut store, &leaf, c);
    let old_root = proof(&mut store, c, &old, &leaf, write);
    old_root
        .verify_commit_write_share(&store.snapshot().unwrap(), old_key, &record)
        .unwrap();
    assert_eq!(
        decide_authenticated_peer(
            &store.snapshot().unwrap(),
            c,
            record.public_key(),
            ACTION_WRITE,
            std::slice::from_ref(&old_root)
        ),
        Decision::Unmet
    );
    assert_eq!(decide(&mut store, c, &record, &[old_root]), Decision::Unmet);
    let onward = store
        .put::<SimpleArchive, _>(
            entity! {capability_delegate_action:ACTION_WRITE}
                .facts()
                .clone(),
        )
        .unwrap();
    for (intermediate, expected) in [(&old, Decision::Unmet), (&middle, Decision::Met)] {
        let parent = proof(&mut store, c, &root, intermediate, onward);
        let (chain, sig) = parent
            .delegate(
                &store.snapshot().unwrap(),
                intermediate,
                write,
                leaf.public_key().get_handle(),
            )
            .unwrap();
        store.put::<SigningSignature, _>(sig).unwrap();
        chain
            .verify_commit_write_share(
                &store.snapshot().unwrap(),
                root.public_key().get_handle(),
                &record,
            )
            .unwrap();
        assert_eq!(
            decide_authenticated_peer(
                &store.snapshot().unwrap(),
                c,
                record.public_key(),
                ACTION_WRITE,
                std::slice::from_ref(&chain)
            ),
            expected
        );
        assert_eq!(decide(&mut store, c, &record, &[chain]), expected);
    }
    let old_author = commit(&mut store, &old, c);
    assert_eq!(decide(&mut store, c, &old_author, &[]), Decision::Unmet);
    assert_eq!(
        decide_authenticated_peer(&store.snapshot().unwrap(), c, old_key, ACTION_WRITE, &[]),
        Decision::Unmet
    );
}

#[test]
fn an_authenticated_peer_needs_its_own_collection_action_and_quorum() {
    let (a, b, writer, peer) = (pq(1), pq(2), pq(3), pq(4));
    let (handle, key) = (peer.public_key().get_handle(), peer.public_key());
    // Establish possession of this key offline. Actual /38 TLS authentication
    // belongs to the transport, which supplies the same handle to this API.
    let transcript = b"scratch application proof of possession";
    let signed = peer.sign(transcript).unwrap();
    crate::signing::verify(
        &PublicKey::try_from_blob(key.clone()).unwrap(),
        transcript,
        &signed.bytes,
    )
    .unwrap();
    let mut store = MemoryRepo::default();
    store.put::<SigningPublicKey, _>(key).unwrap();
    let bindings = quorum_binding(read_definition(), [a.public_key(), b.public_key()], 2).unwrap()
        + quorum_binding(write_definition(), [writer.public_key()], 1).unwrap();
    let c = register(&mut store, "read here", bindings.clone());
    let other = register(&mut store, "not here", bindings);
    let check = |store: &mut MemoryRepo, collection, action, forest: &[KeyedCapabilityProof]| {
        decide_authenticated_peer(
            &store.snapshot().unwrap(),
            collection,
            handle,
            action,
            forest,
        )
    };
    assert_eq!(check(&mut store, c, ACTION_READ, &[]), Decision::Unmet);
    let read = crate::collection::read_capability();
    let pa = proof(&mut store, c, &a, &peer, read);
    let pb = proof(&mut store, c, &b, &peer, read);
    assert_eq!(
        check(&mut store, c, ACTION_READ, std::slice::from_ref(&pa)),
        Decision::Unmet
    );
    let read_forest = [pa, pb];
    assert_eq!(
        check(&mut store, c, ACTION_READ, &read_forest),
        Decision::Met
    );
    assert_eq!(
        check(&mut store, c, ACTION_WRITE, &read_forest),
        Decision::Unmet
    );
    assert_eq!(
        check(&mut store, other, ACTION_READ, &read_forest),
        Decision::Unmet
    );
    let pw = proof(
        &mut store,
        c,
        &writer,
        &peer,
        crate::collection::write_capability(),
    );
    assert_eq!(
        check(&mut store, c, ACTION_READ, std::slice::from_ref(&pw)),
        Decision::Unmet
    );
    assert_eq!(check(&mut store, c, ACTION_WRITE, &[pw]), Decision::Met);
}

#[test]
fn explicit_open_read_and_protected_write_are_independent_peer_alternatives() {
    use crate::capability::policy::AdmissionPolicy;
    use crate::collection::read_capability;
    let (writer, peer, historical) = (pq(1), pq(2), ed(3));
    let mut store = MemoryRepo::default();
    let mut open = AdmissionPolicy::Open.binding(read_capability());
    open.put::<SimpleArchive, _>(read_definition().facts().clone());
    let restricted = quorum_binding(write_definition(), [writer.public_key()], 1).unwrap();
    let also_read = quorum_binding(read_definition(), [writer.public_key()], 1).unwrap();
    let combined = register(
        &mut store,
        "open read, protected write",
        open + restricted.clone() + also_read,
    );
    let other = register(&mut store, "no read policy", restricted);
    let subject = peer.public_key().get_handle();
    assert_eq!(
        decide_authenticated_peer(
            &store.snapshot().unwrap(),
            combined,
            subject,
            ACTION_READ,
            &[]
        ),
        Decision::Undefined(vec![AdmissionDependency::Key(subject)])
    );
    let ungranted = commit(&mut store, &peer, combined);
    assert_eq!(
        decide_authenticated_peer(
            &store.snapshot().unwrap(),
            combined,
            subject,
            ACTION_READ,
            &[]
        ),
        Decision::Met
    );
    assert_eq!(
        decide_authenticated_peer(
            &store.snapshot().unwrap(),
            combined,
            subject,
            ACTION_WRITE,
            &[]
        ),
        Decision::Unmet
    );
    assert_eq!(
        decide_authenticated_peer(&store.snapshot().unwrap(), other, subject, ACTION_READ, &[]),
        Decision::Unmet
    );
    assert_eq!(
        decide(&mut store, combined, &ungranted, &[]),
        Decision::Unmet
    );
    let signed = commit(&mut store, &writer, combined);
    assert_eq!(decide(&mut store, combined, &signed, &[]), Decision::Met);
    let old = store
        .put::<SigningPublicKey, _>(historical.public_key())
        .unwrap();
    assert_eq!(
        decide_authenticated_peer(&store.snapshot().unwrap(), combined, old, ACTION_READ, &[]),
        Decision::Unmet
    );
}

#[test]
fn open_checks_its_own_definition_and_never_licenses_a_keyed_commit() {
    use crate::capability::policy::AdmissionPolicy;
    let peer = pq(6);
    let subject = peer.public_key().get_handle();
    let mut store = MemoryRepo::default();
    let def =
        entity! {capability_action: ACTION_WRITE, metadata::name: "explicit network addition"};
    let handle = IntoBlob::<SimpleArchive>::to_blob(def.facts().clone()).get_handle();
    let open = register(
        &mut store,
        "open binding",
        AdmissionPolicy::Open.binding(handle),
    );
    let unknown = register(
        &mut store,
        "unknown binding",
        entity! {capability_handle:handle, metadata::tag:SCHEME_ML_DSA_44},
    );
    let no_binding = register(&mut store, "no binding", Fragment::empty());
    let record = commit(&mut store, &peer, open);
    let decide_peer = |store: &mut MemoryRepo, collection, action| {
        decide_authenticated_peer(&store.snapshot().unwrap(), collection, subject, action, &[])
    };
    assert_eq!(
        decide_peer(&mut store, open, ACTION_WRITE),
        Decision::Undefined(vec![AdmissionDependency::Definition(handle)])
    );
    assert_eq!(
        decide_peer(&mut store, unknown, ACTION_WRITE),
        Decision::Unmet
    );
    assert_eq!(
        decide_peer(&mut store, no_binding, ACTION_WRITE),
        Decision::Unmet
    );
    store.put::<SimpleArchive, _>(def.facts().clone()).unwrap();
    assert_eq!(decide_peer(&mut store, open, ACTION_WRITE), Decision::Met);
    assert_eq!(decide_peer(&mut store, open, ACTION_READ), Decision::Unmet);
    assert_eq!(
        decide_peer(&mut store, unknown, ACTION_WRITE),
        Decision::Unmet
    );
    assert_eq!(decide(&mut store, open, &record, &[]), Decision::Unmet);
}

#[test]
fn unavailable_evidence_is_identified_and_never_grants_write() {
    let (root, leaf) = (pq(1), pq(2));
    let mut store = MemoryRepo::default();
    let binding = quorum_binding(write_definition(), [root.public_key()], 1).unwrap();
    let collection = register(&mut store, "missing", binding);
    let (record, key, signature) = KeyedCommit::sign(
        &leaf,
        collection,
        Inline::new([9; 32]),
        empty_metadata_handle(),
    )
    .unwrap();
    let leaf_key = key.get_handle();
    assert_eq!(
        decide(&mut store, collection, &record, &[]),
        Decision::Undefined(vec![AdmissionDependency::Key(leaf_key)])
    );
    store.put::<SigningPublicKey, _>(key).unwrap();
    assert_eq!(
        decide(&mut store, collection, &record, &[]),
        Decision::Undefined(vec![AdmissionDependency::Signature(record.signature())])
    );
    store.put::<SigningSignature, _>(signature).unwrap();
    let def = entity! {capability_action*: [ACTION_WRITE, ACTION_READ]};
    let h = IntoBlob::<SimpleArchive>::to_blob(def.facts().clone()).get_handle();
    let (p, s) = KeyedCapabilityProof::new(collection.into(), &root, h, leaf_key).unwrap();
    assert_eq!(
        decide(&mut store, collection, &record, std::slice::from_ref(&p)),
        Decision::Undefined(vec![AdmissionDependency::Signature(s.get_handle())])
    );
    store.put::<SigningSignature, _>(s).unwrap();
    assert_eq!(
        decide(&mut store, collection, &record, std::slice::from_ref(&p)),
        Decision::Undefined(vec![AdmissionDependency::Definition(h)])
    );
    store.put::<SimpleArchive, _>(def.facts().clone()).unwrap();
    assert_eq!(decide(&mut store, collection, &record, &[p]), Decision::Met);
}

#[test]
fn legacy_v5_descriptor_and_proof_still_admit_only_on_the_historical_path() {
    use crate::capability::CapabilityProof;
    use crate::collection::{
        collection_writer_is_admitted_by_policy, private_policy, write_capability,
    };
    use ed25519_dalek::SigningKey;
    let root = SigningKey::from_bytes(&[11; 32]);
    let leaf = SigningKey::from_bytes(&[12; 32]);
    let mut store = MemoryRepo::default();
    let descriptor =
        descriptor::naming::<SimpleArchive>("historical", private_policy(root.verifying_key()));
    let old = store
        .register_collection::<SimpleArchive>(descriptor.clone())
        .unwrap()
        .handle();
    let policy = descriptor::policy(descriptor.facts()).unwrap();
    let wire = CapabilityProof::new(old.into(), &root, write_capability(), leaf.verifying_key());
    let reopened = CapabilityProof::from_bytes(wire.as_bytes()).unwrap();
    assert_eq!(
        collection_writer_is_admitted_by_policy(
            &store.snapshot().unwrap(),
            old,
            policy.write(),
            leaf.verifying_key(),
            &[reopened]
        ),
        QuorumOutcome::Met
    );
    let record = commit(&mut store, &pq(1), old);
    assert_eq!(decide(&mut store, old, &record, &[]), Decision::Unmet);
}

#[test]
fn a_root_self_share_still_requires_the_addressed_descriptor_and_authentic_commit() {
    let root = pq(7);
    let mut store = MemoryRepo::default();
    let binding = quorum_binding(write_definition(), [root.public_key()], 1).unwrap();
    let c = register(&mut store, "direct", binding);
    let record = commit(&mut store, &root, c);
    assert_eq!(decide(&mut store, c, &record, &[]), Decision::Met);
    let mut bytes = record.to_bytes();
    bytes[64] ^= 1; // Change asserted member, retain the original valid signature blob.
    let changed = KeyedCommit::from_bytes_trusted(&bytes).unwrap();
    assert_eq!(decide(&mut store, c, &changed, &[]), Decision::Unmet);
    let mut other = MemoryRepo::default();
    let absent = commit(&mut other, &root, c);
    assert_eq!(
        decide(&mut other, c, &absent, &[]),
        Decision::Undefined(vec![AdmissionDependency::Descriptor(c)])
    );
}

#[test]
fn confirmed_pq_prefix_survives_an_ineligible_suffix_and_a_missing_intermediate_can_arrive() {
    let (root, intermediate, leaf, old) = (pq(1), pq(2), pq(3), ed(4));
    let mut store = MemoryRepo::default();
    let binding = quorum_binding(write_definition(), [root.public_key()], 1).unwrap();
    let c = register(&mut store, "prefix and suffix", binding);
    let record = commit(&mut store, &leaf, c);
    let grant = entity! {capability_action: ACTION_WRITE, capability_delegate_action: ACTION_WRITE};
    let delegable = store
        .put::<SimpleArchive, _>(grant.facts().clone())
        .unwrap();
    let mid = intermediate.public_key().get_handle();
    let (parent, first_sig) = KeyedCapabilityProof::new(c.into(), &root, delegable, mid).unwrap();
    store.put::<SigningSignature, _>(first_sig.clone()).unwrap();
    // The issuer has the middle key; the second reader will first be missing it.
    let mut issuer = MemoryRepo::default();
    issuer
        .put::<SigningPublicKey, _>(root.public_key())
        .unwrap();
    issuer
        .put::<SigningPublicKey, _>(intermediate.public_key())
        .unwrap();
    issuer
        .put::<SigningPublicKey, _>(leaf.public_key())
        .unwrap();
    issuer.put::<SigningSignature, _>(first_sig).unwrap();
    let (to_leaf, sig) = parent
        .delegate(
            &issuer.snapshot().unwrap(),
            &intermediate,
            delegable,
            leaf.public_key().get_handle(),
        )
        .unwrap();
    issuer.put::<SigningSignature, _>(sig.clone()).unwrap();
    store.put::<SigningSignature, _>(sig).unwrap();
    let write = crate::collection::write_capability();
    let (suffix, _not_stored) = to_leaf
        .delegate(
            &issuer.snapshot().unwrap(),
            &leaf,
            write,
            old.public_key().get_handle(),
        )
        .unwrap();
    assert_eq!(
        decide(&mut store, c, &record, std::slice::from_ref(&suffix)),
        Decision::Undefined(vec![AdmissionDependency::Key(mid)])
    );
    store
        .put::<SigningPublicKey, _>(intermediate.public_key())
        .unwrap();
    assert_eq!(decide(&mut store, c, &record, &[suffix]), Decision::Met);
}

#[test]
fn quorum_roots_list_linked_ml_dsa_bindings_only_and_admit_nobody() {
    use crate::capability::policy::AdmissionPolicy;
    use crate::collection::read_capability;
    let (a, b, c, w, stray, loose) = (pq(1), pq(2), pq(3), pq(4), pq(5), pq(6));
    let handle = |s: &Signer| s.public_key().get_handle();
    let linked = quorum_binding(
        read_definition(),
        [a.public_key(), b.public_key(), c.public_key()],
        2,
    )
    .unwrap();
    let writers = quorum_binding(write_definition(), [w.public_key()], 1).unwrap();
    let open = AdmissionPolicy::Open.binding(read_capability());
    // A quorum binding that is written into the descriptor blob but not linked
    // by resource_policy, a root fact on an untagged entity, and a linked
    // binding whose threshold exceeds its roots: none of them is a binding the
    // collection has, so none contributes a candidate.
    let unlinked = quorum_binding(read_definition(), [loose.public_key()], 1).unwrap();
    let untagged = entity! { admission_key_root: handle(&stray) };
    let definition = IntoBlob::<SimpleArchive>::to_blob(read_definition().facts().clone());
    let oversized = entity! {
        capability_handle: definition.get_handle(),
        metadata::tag: KIND_ML_DSA_44_QUORUM,
        admission_key_root: handle(&stray),
        admission_invoke_threshold: 2u32,
    };
    let descriptor = descriptor::named_with_policies::<SimpleArchive>(
        "roots",
        linked.clone() + writers.clone() + open + oversized,
    ) + unlinked
        + untagged;
    let expected: BTreeSet<_> = [&a, &b, &c, &w].into_iter().map(handle).collect();
    assert_eq!(ml_dsa_44_quorum_roots(descriptor.facts()), expected);

    // Not one sole descriptor entity: nothing to read roots from.
    let twice = descriptor::named_with_policies::<SimpleArchive>("one", writers.clone())
        + descriptor::named_with_policies::<SimpleArchive>("two", writers);
    assert!(ml_dsa_44_quorum_roots(twice.facts()).is_empty());
    assert!(ml_dsa_44_quorum_roots(&TribleSet::new()).is_empty());

    // Listed is not admitted: one root of the 2-of-3 READ binding, dialled
    // and authenticated as itself, holds one share and stays unmet until a
    // second root delegates to it.
    let mut store = MemoryRepo::default();
    let collection = register(&mut store, "two of three", linked);
    let facts = store
        .snapshot()
        .unwrap()
        .get::<TribleSet, SimpleArchive>(collection)
        .unwrap();
    let roots = ml_dsa_44_quorum_roots(&facts);
    assert!(roots.contains(&handle(&a)));
    store.put::<SigningPublicKey, _>(a.public_key()).unwrap();
    let read = |store: &mut MemoryRepo, forest: &[KeyedCapabilityProof]| {
        decide_authenticated_peer(
            &store.snapshot().unwrap(),
            collection,
            handle(&a),
            ACTION_READ,
            forest,
        )
    };
    assert_eq!(read(&mut store, &[]), Decision::Unmet);
    let second = proof(&mut store, collection, &b, &a, read_capability());
    assert_eq!(read(&mut store, &[second]), Decision::Met);
}

/// The keyed form of `private_policy` for any role name: READ and WRITE each
/// bound to the node's own key alone at threshold 1, the handle a pure
/// function of the name and the key, and refused for anything but ML-DSA-44.
/// The configuration collection is this descriptor under the name `config`.
#[test]
fn a_keyed_private_descriptor_binds_read_and_write_to_its_own_key_only() {
    let key = pq(1);
    let own: Principal = key.public_key().get_handle();
    let spawn = keyed_private_descriptor("spawn", &key.public_key()).unwrap();
    let facts = spawn.facts().clone();
    assert_eq!(ml_dsa_44_quorum_roots(&facts), BTreeSet::from([own]));
    assert_eq!(
        ml_dsa_44_grant_roots(&facts),
        BTreeSet::from([own]),
        "both actions name only the node's own key"
    );

    let mut store = MemoryRepo::default();
    let registered = store
        .register_collection::<SimpleArchive>(spawn)
        .unwrap()
        .handle();
    assert_eq!(
        registered,
        keyed_private_handle("spawn", &key.public_key()).unwrap()
    );
    assert_ne!(
        registered,
        keyed_private_handle("archive", &key.public_key()).unwrap(),
        "the role name enters the handle"
    );
    assert_ne!(
        registered,
        keyed_private_handle("spawn", &pq(2).public_key()).unwrap(),
        "one node's private collection is not another's"
    );
    assert_eq!(
        keyed_private_handle(
            crate::collection::selection::CONFIG_COLLECTION_NAME,
            &key.public_key()
        )
        .unwrap(),
        crate::collection::selection::keyed_config_handle(&key.public_key()).unwrap(),
        "the keyed configuration is the keyed private descriptor named config"
    );
    assert!(matches!(
        keyed_private_descriptor("spawn", &ed(1).public_key()),
        Err(BindingError::InvalidRoot(_))
    ));

    // Only the node's own key may write; another ML-DSA-44 key gets Unmet.
    let mine = commit(&mut store, &key, registered);
    assert_eq!(
        decide(&mut store, registered, &mine, &[]),
        QuorumOutcome::Met
    );
    let theirs = commit(&mut store, &pq(2), registered);
    assert_eq!(
        decide(&mut store, registered, &theirs, &[]),
        QuorumOutcome::Unmet
    );
}

#[test]
fn resource_limits_follow_the_verified_prefix_and_keep_alternative_paths() {
    let (a, b, subject, middle) = (pq(1), pq(2), pq(3), pq(4));
    let mut store = MemoryRepo::default();
    let policy = write_definition();
    let binding = quorum_binding(policy.clone(), [a.public_key(), b.public_key()], 2).unwrap();
    let descriptor = entity! { resource_policy*: binding };
    let carrier = sole_policy_carrier(descriptor.facts()).unwrap();
    let c = store
        .put::<SimpleArchive, _>(descriptor.facts().clone())
        .unwrap();
    let write = store
        .put::<SimpleArchive, _>(policy.facts().clone())
        .unwrap();
    let forward = entity! {capability_delegate_action: ACTION_WRITE};
    let limited =
        entity! {capability_action: ACTION_WRITE, capability_delegate_action: ACTION_WRITE};
    let pass = store
        .put::<SimpleArchive, _>(forward.facts().clone())
        .unwrap();
    let restricted = store
        .put::<SimpleArchive, _>(limited.facts().clone())
        .unwrap();
    let leaf = entity! {capability_action: ACTION_WRITE, metadata::name: "last"};
    let last = store.put::<SimpleArchive, _>(leaf.facts().clone()).unwrap();
    let s = subject.public_key().get_handle();
    let m = store
        .put::<SigningPublicKey, _>(middle.public_key())
        .unwrap();
    let first = proof(&mut store, c, &a, &subject, pass);
    let (second, sig) = first
        .delegate_checked(
            &store.snapshot().unwrap(),
            &subject,
            restricted,
            m,
            SCHEME_ML_DSA_44,
        )
        .unwrap();
    store.put::<SigningSignature, _>(sig).unwrap();
    let (path, sig) = second
        .delegate_checked(
            &store.snapshot().unwrap(),
            &middle,
            last,
            s,
            SCHEME_ML_DSA_44,
        )
        .unwrap();
    store.put::<SigningSignature, _>(sig).unwrap();
    assert_eq!(path.delegates().collect::<Vec<_>>(), [s, m, s]);
    let other = proof(&mut store, c, &b, &subject, write);
    let direct = proof(&mut store, c, &a, &subject, write);
    let middle_share = proof(&mut store, c, &b, &middle, restricted);
    let reader = store.snapshot().unwrap();
    let decide = |proofs: &[KeyedCapabilityProof], reject: &TribleSet| {
        decide_resource_action_if(&reader, c, carrier, s, ACTION_WRITE, proofs, |facts| {
            facts != reject
        })
    };
    // The middle key can already invoke before the final edge. Ignore that
    // suffix even when it would fail the application restriction.
    assert_eq!(
        decide_resource_action_if(
            &reader,
            c,
            carrier,
            m,
            ACTION_WRITE,
            &[path.clone(), middle_share],
            |facts| facts != leaf.facts()
        ),
        Decision::Met
    );
    let forest = [path.clone(), other.clone()];
    assert_eq!(decide(&forest, &TribleSet::new()), Decision::Met);
    assert_eq!(decide(&forest, forward.facts()), Decision::Unmet);
    assert_eq!(decide(&forest, limited.facts()), Decision::Unmet);
    assert_eq!(decide(&forest, leaf.facts()), Decision::Unmet);
    assert_eq!(
        decide(&[path.clone(), direct.clone()], limited.facts()),
        Decision::Unmet
    );
    assert_eq!(
        decide(&[path, direct, other], limited.facts()),
        Decision::Met
    );
}

#[test]
fn a_resource_self_share_needs_the_right_carrier_definition_and_key() {
    let root = pq(7);
    let subject = root.public_key().get_handle();
    let mut store = MemoryRepo::default();
    let definition = read_definition();
    let binding = quorum_binding(definition.clone(), [root.public_key()], 1).unwrap();
    let first = entity! {resource_policy*: binding.clone()};
    let second = entity! {metadata::name: "other", resource_policy*: binding.clone()};
    let carrier = sole_policy_carrier(first.facts()).unwrap();
    let wrong = sole_policy_carrier(second.facts()).unwrap();
    assert_ne!(carrier, wrong);
    let c = store
        .put::<SimpleArchive, _>(first.facts().clone())
        .unwrap();
    let both = store
        .put::<SimpleArchive, _>((first + second).facts().clone())
        .unwrap();
    let check = |store: &mut MemoryRepo, handle, entity, current: bool| {
        decide_resource_action_if(
            &store.snapshot().unwrap(),
            handle,
            entity,
            subject,
            ACTION_READ,
            &[],
            |_| current,
        )
    };
    assert_eq!(
        check(&mut store, c, carrier, true),
        Decision::Undefined(vec![AdmissionDependency::Key(subject)])
    );
    store.put::<SigningPublicKey, _>(root.public_key()).unwrap();
    assert_eq!(
        check(&mut store, c, carrier, true),
        Decision::Undefined(vec![AdmissionDependency::Definition(
            super::super::read_capability()
        )])
    );
    store
        .put::<SimpleArchive, _>(definition.facts().clone())
        .unwrap();
    assert_eq!(check(&mut store, c, carrier, true), Decision::Met);
    assert_eq!(check(&mut store, c, carrier, false), Decision::Unmet);
    assert_eq!(check(&mut store, c, wrong, true), Decision::Unmet);
    assert_eq!(check(&mut store, both, carrier, true), Decision::Unmet);
    let collection = register(&mut store, "collection", binding);
    let facts = store
        .snapshot()
        .unwrap()
        .get::<TribleSet, SimpleArchive>(collection)
        .unwrap();
    assert_eq!(
        check(
            &mut store,
            collection,
            descriptor::sole_descriptor_entity(&facts).unwrap(),
            true
        ),
        Decision::Unmet
    );
    assert!(ml_dsa_44_resource_bindings(
        &facts,
        descriptor::sole_descriptor_entity(&facts).unwrap()
    )
    .is_empty());
    let first_facts = store
        .snapshot()
        .unwrap()
        .get::<TribleSet, SimpleArchive>(c)
        .unwrap();
    let bindings = ml_dsa_44_resource_bindings(&first_facts, carrier);
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].threshold, 1);
    assert_eq!(bindings[0].roots, Some(BTreeSet::from([subject])));
    assert!(ml_dsa_44_resource_bindings(&first_facts, wrong).is_empty());
}

#[test]
fn keyed_delegation_standing_separates_bindings_invocation_and_undefined() {
    let (r1, r2, r3, r4, r5, r6) = (pq(41), pq(42), pq(43), pq(44), pq(45), pq(46));
    let (mid, leaf, delegate_only, invoke_only) = (pq(47), pq(48), pq(49), pq(50));
    let mut store = MemoryRepo::default();
    for s in [&r1, &r2, &r3, &r4, &r5, &r6, &mid, &leaf, &delegate_only, &invoke_only] {
        store.put::<SigningPublicKey, _>(s.public_key()).unwrap();
    }

    // Two disjoint 2-of-3 READ alternatives plus an OPEN READ alternative.
    let alt_a = quorum_binding(
        read_definition(),
        [r1.public_key(), r2.public_key(), r3.public_key()],
        2,
    )
    .unwrap();
    let alt_b = quorum_binding(
        read_definition(),
        [r4.public_key(), r5.public_key(), r6.public_key()],
        2,
    )
    .unwrap();
    let open_read = entity! {
        capability_handle: super::super::read_capability(),
        metadata::tag: KIND_ADMISSION_POLICY_OPEN,
    };
    let c = register(&mut store, "delegation-control", alt_a + alt_b + open_read);

    // Definitions: delegate-only READ, invoke+delegate READ, invoke-only READ.
    let del_only_def = store
        .put::<SimpleArchive, _>(entity! { capability_delegate_action: ACTION_READ }.facts().clone())
        .unwrap();
    let inv_del_def = store
        .put::<SimpleArchive, _>(
            entity! {
                capability_action: ACTION_READ,
                capability_delegate_action: ACTION_READ,
            }
            .facts()
            .clone(),
        )
        .unwrap();
    let inv_only_def = super::super::read_capability();

    // 1. Disjoint 2-of-3 control: `delegate_only` gets 1 share from alt_a (r1)
    // and 1 share from alt_b (r4). Both contributions are visible per binding,
    // neither quorum is met, and aggregate outcome is Unmet (OPEN does not count).
    let p_r1_del = proof(&mut store, c, &r1, &delegate_only, del_only_def);
    let p_r4_del = proof(&mut store, c, &r4, &delegate_only, del_only_def);
    let standing = keyed_delegation_standing(
        &store.snapshot().unwrap(),
        c,
        delegate_only.public_key().get_handle(),
        ACTION_READ,
        &[p_r1_del.clone(), p_r4_del.clone()],
    );
    assert_eq!(standing.outcome, Decision::Unmet);
    assert_eq!(standing.alternatives.len(), 2);
    for alt in &standing.alternatives {
        assert_eq!(alt.threshold, 2);
        assert_eq!(alt.outcome, Decision::Unmet);
        assert_eq!(alt.contributing_roots.len(), 1);
    }
    let all_contribs: BTreeSet<_> = standing
        .alternatives
        .iter()
        .flat_map(|a| a.contributing_roots.iter().copied())
        .collect();
    assert_eq!(
        all_contribs,
        BTreeSet::from([
            r1.public_key().get_handle(),
            r4.public_key().get_handle(),
        ])
    );

    // 2. Second share in alt_a (r2 -> delegate_only) satisfies alt_a's 2-of-3
    // quorum while alt_b remains at 1-of-2; aggregate outcome becomes Met.
    let p_r2_del = proof(&mut store, c, &r2, &delegate_only, del_only_def);
    let met = keyed_delegation_standing(
        &store.snapshot().unwrap(),
        c,
        delegate_only.public_key().get_handle(),
        ACTION_READ,
        &[p_r1_del, p_r4_del, p_r2_del],
    );
    assert_eq!(met.outcome, Decision::Met);
    assert!(met.alternatives.iter().any(|a| {
        a.outcome == Decision::Met
            && a.contributing_roots
                == BTreeSet::from([r1.public_key().get_handle(), r2.public_key().get_handle()])
    }));

    // 3. Invoke-only grants from r1 and r2 do NOT confer delegation.
    let p_r1_inv = proof(&mut store, c, &r1, &invoke_only, inv_only_def);
    let p_r2_inv = proof(&mut store, c, &r2, &invoke_only, inv_only_def);
    let inv_standing = keyed_delegation_standing(
        &store.snapshot().unwrap(),
        c,
        invoke_only.public_key().get_handle(),
        ACTION_READ,
        &[p_r1_inv, p_r2_inv],
    );
    assert_eq!(inv_standing.outcome, Decision::Unmet);
    assert!(inv_standing
        .alternatives
        .iter()
        .all(|a| a.contributing_roots.is_empty()));

    // 4. Intermediate delegate with a missing-signature second hop still gets
    // its verified share at the prefix (r1 -> mid -> leaf), while missing
    // signature on a second root's proof yields Undefined rather than Unmet.
    let p_r1_mid = proof(&mut store, c, &r1, &mid, inv_del_def);
    let (p_r1_mid_leaf, _withheld_leaf_sig) = p_r1_mid
        .delegate(
            &store.snapshot().unwrap(),
            &mid,
            inv_only_def,
            leaf.public_key().get_handle(),
        )
        .unwrap();
    let (p_r2_mid_missing_sig, withheld_sig) = KeyedCapabilityProof::new(
        c.into(),
        &r2,
        inv_del_def,
        mid.public_key().get_handle(),
    )
    .unwrap();
    let undef = keyed_delegation_standing(
        &store.snapshot().unwrap(),
        c,
        mid.public_key().get_handle(),
        ACTION_READ,
        &[p_r1_mid_leaf, p_r2_mid_missing_sig],
    );
    assert_eq!(
        undef.outcome,
        Decision::Undefined(vec![AdmissionDependency::Signature(
            withheld_sig.get_handle()
        )])
    );
    assert!(undef.alternatives.iter().any(|a| {
        a.contributing_roots == BTreeSet::from([r1.public_key().get_handle()])
            && matches!(a.outcome, Decision::Undefined(_))
    }));
}
