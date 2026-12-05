use super::*;
use crate::blob::{Blob, IntoBlob};
use crate::capability::{capability_action, QuorumOutcome};
use crate::collection::held::{HeldRead, HeldStore};
use crate::collection::successor::{decide_write, quorum_binding};
use crate::collection::{
    descriptor, private_policy, write_capability, CollectionRecordSelector, CollectionSnapshotExt,
    CollectionStoreExt, ACTION_WRITE,
};
use crate::inline::encodings::hash::Handle;
use crate::metadata;
use crate::prelude::{entity, TribleSet};
use crate::repo::pile::{PileRecordContent, WantRewritePolicy};
use crate::repo::{BlobStoreGet, RetentionRoots, StoreChanges, StoreDependencies, StoreSnapshot};
use ed25519_dalek::SigningKey;

#[test]
fn keyed_publication_recovers_commit_and_exact_write_proofs_after_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keyed-writer.pile");
    std::fs::File::create(&path).unwrap();
    let first_root = Signer::ml_dsa_44_from_seed(&[1; 32]).unwrap();
    let second_root = Signer::ml_dsa_44_from_seed(&[2; 32]).unwrap();
    let author = Signer::ml_dsa_44_from_seed(&[3; 32]).unwrap();
    let author_key = author.public_key().get_handle();
    let legacy_key = SigningKey::from_bytes(&[4; 32]);
    let mut pile = super::super::Pile::open_as(&path, legacy_key.verifying_key()).unwrap();
    let binding = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [first_root.public_key(), second_root.public_key()],
        2,
    )
    .unwrap();
    let successor =
        pile.register_collection::<SimpleArchive>(
            descriptor::named_with_policies::<SimpleArchive>("successor", binding.clone()),
        )
        .unwrap();
    let other = pile
        .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
            "other", binding,
        ))
        .unwrap();
    let legacy = pile
        .collection("legacy", private_policy(legacy_key.verifying_key()))
        .unwrap();
    let fragment = entity! {
        metadata::name: "authored fact",
    };
    let expected = fragment.facts().clone();
    let data: Blob<SimpleArchive> = expected.clone().to_blob();
    pile.commit(legacy, &legacy_key, fragment.clone()).unwrap();

    let before = pile.snapshot().unwrap();
    assert!(before.keyed_commit_collections().is_empty());
    let fingerprint = pile
        .commit_keyed(successor, &author, fragment.clone())
        .unwrap()
        .fingerprint();
    let foreign_commit = pile.commit_keyed(other, &author, fragment).unwrap();
    let (first, signature) = KeyedCapabilityProof::new(
        successor.handle().into(),
        &first_root,
        write_capability(),
        author_key,
    )
    .unwrap();
    let first_id = first.id();
    pile.put::<SigningSignature, _>(signature).unwrap();
    pile.insert_keyed_proof(&first).unwrap();
    pile.insert_keyed_proof(&first).unwrap();
    let (foreign, signature) = KeyedCapabilityProof::new(
        other.handle().into(),
        &second_root,
        write_capability(),
        author_key,
    )
    .unwrap();
    pile.put::<SigningSignature, _>(signature).unwrap();
    pile.insert_keyed_proof(&foreign).unwrap();
    let (second, signature) = KeyedCapabilityProof::new(
        successor.handle().into(),
        &second_root,
        write_capability(),
        author_key,
    )
    .unwrap();
    pile.put::<SigningSignature, _>(signature).unwrap();
    drop((first, foreign));
    pile.close().unwrap();

    let mut pile = super::super::Pile::open_as(&path, legacy_key.verifying_key()).unwrap();
    pile.track_held([successor.handle(), other.handle(), legacy.handle()]);
    let mut work = pile.drive_held().unwrap();
    pile.snapshot().unwrap();
    assert!(work.run_until_idle());
    let reopened = pile.snapshot().unwrap();
    let commits = reopened.keyed_commits(successor.handle()).unwrap();
    let [commit] = commits.as_slice() else {
        panic!("one reopened successor claim expected");
    };
    assert_eq!(commit.fingerprint(), fingerprint);
    assert_eq!(commit.public_key(), author_key);
    // The indexed keyed seam discovers both raw claims without broadening
    // legacy CollectionRead's grammar. Older snapshots keep their own index.
    let mut keyed_collections = vec![successor.handle(), other.handle()];
    keyed_collections.sort();
    let mut found = reopened.keyed_commit_collections();
    found.sort();
    assert_eq!(found, keyed_collections);
    assert!(before.keyed_commit_collections().is_empty());
    let enumerated = crate::collection::CollectionRead::collections(&reopened).unwrap();
    assert!(enumerated.contains(&legacy.handle()));
    assert!(!enumerated.contains(&successor.handle()));
    assert!(!enumerated.contains(&other.handle()));
    assert!(crate::collection::CollectionRead::select_records(
        &reopened,
        &std::collections::BTreeSet::from([CollectionRecordSelector::Foundations(
            successor.handle()
        )]),
    )
    .unwrap()
    .is_empty());
    let facts: TribleSet = reopened
        .get(Handle::<SimpleArchive>::from_hash(commit.data()))
        .unwrap();
    assert_eq!(
        IntoBlob::<SimpleArchive>::to_blob(facts).get_handle(),
        data.get_handle()
    );
    assert_eq!(
        reopened.keyed_commits(other.handle()).unwrap(),
        [foreign_commit]
    );
    let held = reopened
        .held(successor.handle())
        .expect("whole keyed closure");
    for dependency in commit.blob_references() {
        assert!(
            held.has_prefix(&dependency.raw),
            "keyed COMMIT dependency {dependency:?}"
        );
    }
    let proofs = reopened.keyed_proofs(successor.handle().into()).unwrap();
    for proof in &proofs {
        for dependency in proof.blob_references() {
            assert!(
                held.has_prefix(&dependency.raw),
                "keyed AUTH dependency {dependency:?}"
            );
        }
    }
    assert_eq!(
        proofs
            .iter()
            .map(KeyedCapabilityProof::id)
            .collect::<Vec<_>>(),
        [first_id]
    );
    let foreign = reopened.keyed_proofs(other.handle().into()).unwrap();
    assert_eq!(foreign.len(), 1);
    assert_eq!(
        decide_write(&reopened, successor.handle(), commit, &proofs),
        QuorumOutcome::Unmet
    );
    assert_eq!(
        decide_write(&reopened, other.handle(), commit, &proofs),
        QuorumOutcome::Unmet
    );
    let mut with_foreign = proofs.clone();
    with_foreign.extend(foreign);
    assert_eq!(
        decide_write(&reopened, successor.handle(), commit, &with_foreign),
        QuorumOutcome::Unmet
    );
    assert_eq!(legacy.admitted(&reopened).unwrap().len(), 1);
    let legacy_view: TribleSet = reopened.collection(legacy).unwrap().view().unwrap();
    assert_eq!(legacy_view, expected);
    let denied = reopened.collection(successor).unwrap();
    assert!(denied.view::<TribleSet>().unwrap().is_empty());
    // The second root's foreign-resource proof cannot complete the first
    // collection's quorum. The foreign collection has one share of its own.
    assert!(reopened
        .collection(other)
        .unwrap()
        .view::<TribleSet>()
        .unwrap()
        .is_empty());
    assert!(before.keyed_commits(successor.handle()).unwrap().is_empty());
    assert!(before
        .keyed_proofs(successor.handle().into())
        .unwrap()
        .is_empty());

    pile.insert_keyed_proof(&second).unwrap();
    pile.snapshot().unwrap();
    assert!(work.run_until_idle());
    let after_proof = pile.snapshot().unwrap();
    assert_eq!(
        after_proof.changes_since(&reopened),
        StoreChanges::CAPABILITY_PROOFS
    );
    let mut scoped = StoreDependencies::default();
    scoped
        .records
        .insert(CollectionRecordSelector::Collection(successor.handle()));
    assert_eq!(
        after_proof.changes_for(&reopened, &scoped),
        StoreChanges::CAPABILITY_PROOFS
    );
    assert!(!denied.is_current(&after_proof));
    for dependency in second.blob_references() {
        assert!(after_proof
            .held(successor.handle())
            .unwrap()
            .has_prefix(&dependency.raw));
    }
    let activated: TribleSet = after_proof.collection(successor).unwrap().view().unwrap();
    assert_eq!(activated, expected);
    assert!(denied.view::<TribleSet>().unwrap().is_empty());
    assert!(reopened
        .collection(successor)
        .unwrap()
        .view::<TribleSet>()
        .unwrap()
        .is_empty());
    // Fill one carry group after the first held closure has settled. This
    // exercises new keyed arrivals as well as an actual ordinary MERGE.
    let mut maintained_expected = expected.clone();
    for i in 1..crate::collection::MERGE_FAN_IN {
        let fragment = entity! { metadata::name: format!("carry member {i}") };
        maintained_expected += fragment.facts().clone();
        pile.commit_keyed(successor, &author, fragment).unwrap();
    }
    pile.snapshot().unwrap();
    assert!(work.run_until_idle());
    let before_maintenance = pile.snapshot().unwrap();
    for claim in before_maintenance
        .keyed_commits(successor.handle())
        .unwrap()
    {
        for dependency in claim.blob_references() {
            assert!(before_maintenance
                .held(successor.handle())
                .unwrap()
                .has_prefix(&dependency.raw));
        }
    }
    // Exercise the ordinary maintenance caller, not only direct view replay.
    let maintained = futures::executor::block_on(pile.maintain(successor, &legacy_key)).unwrap();
    assert_eq!(
        maintained
            .collection(successor)
            .unwrap()
            .view::<TribleSet>()
            .unwrap(),
        maintained_expected
    );
    let merges: Vec<_> = crate::collection::CollectionRead::records(&maintained)
        .unwrap()
        .map(Result::unwrap)
        .filter(|record| matches!(record, crate::collection::CollectionRecord::Merge(_)))
        .collect();
    assert_eq!(merges.len(), 1, "maintenance must publish an actual carry");
    let copy_path = dir.path().join("retained.pile");
    std::fs::File::create(&copy_path).unwrap();
    let mut copy = super::super::Pile::open(&copy_path).unwrap();
    let frames = |snapshot: &super::super::PileFileSnapshot| {
        let mut records = snapshot.raw_records();
        let spans: Vec<_> = records
            .by_ref()
            .map(Result::unwrap)
            .filter(|r| matches!(r.content, PileRecordContent::Opaque { .. }))
            .map(|r| (r.offset, r.len))
            .collect();
        let mut bytes: Vec<_> = spans
            .into_iter()
            .map(|(offset, len)| records.bytes()[offset..offset + len].to_vec())
            .collect();
        bytes.sort();
        bytes.dedup();
        bytes
    };
    let original_frames = frames(maintained.inner());
    assert_eq!(
        original_frames.len(),
        12,
        "nine claims and three exact proofs"
    );
    let stats = pile
        .rewrite_retained_into(
            &mut copy,
            &RetentionRoots::new(),
            WantRewritePolicy::Preserve,
        )
        .unwrap();
    assert_eq!(stats.opaque_frames, 12);
    let copied = copy.snapshot().unwrap();
    assert_eq!(frames(copied.inner()), original_frames);
    for collection in [successor.handle(), other.handle()] {
        let mut dependencies = Vec::new();
        for claim in maintained.keyed_commits(collection).unwrap() {
            dependencies.extend(claim.blob_references());
        }
        for proof in maintained.keyed_proofs(collection.into()).unwrap() {
            dependencies.extend(proof.blob_references());
        }
        for dependency in dependencies {
            let before: Blob<crate::blob::encodings::UnknownBlob> =
                maintained.get(dependency).unwrap();
            let after: Blob<crate::blob::encodings::UnknownBlob> = copied.get(dependency).unwrap();
            assert_eq!(before.bytes.as_ref(), after.bytes.as_ref());
        }
    }
    drop(copied);
    copy.close().unwrap();
    drop(work);
    drop((
        commits,
        proofs,
        with_foreign,
        after_proof,
        maintained,
        before_maintenance,
        denied,
        reopened,
        before,
    ));
    pile.close().unwrap();

    let mut pile = super::super::Pile::open_as(&copy_path, legacy_key.verifying_key()).unwrap();
    let reopened = pile.snapshot().unwrap();
    let reopened_merges: Vec<_> = crate::collection::CollectionRead::records(&reopened)
        .unwrap()
        .map(Result::unwrap)
        .filter(|record| matches!(record, crate::collection::CollectionRecord::Merge(_)))
        .collect();
    assert_eq!(reopened_merges, merges, "the host's exact carry survives");
    let commits = reopened.keyed_commits(successor.handle()).unwrap();
    assert_eq!(commits.len(), crate::collection::MERGE_FAN_IN);
    let commit = &commits[0];
    let proofs = reopened.keyed_proofs(successor.handle().into()).unwrap();
    assert_eq!(proofs.len(), 2);
    assert_eq!(
        decide_write(&reopened, successor.handle(), commit, &proofs),
        QuorumOutcome::Met
    );
    assert_eq!(
        decide_write(&reopened, other.handle(), commit, &proofs),
        QuorumOutcome::Unmet
    );
    let recovered: TribleSet = reopened.collection(successor).unwrap().view().unwrap();
    assert_eq!(recovered, maintained_expected);
    assert_eq!(
        reopened
            .collection(legacy)
            .unwrap()
            .view::<TribleSet>()
            .unwrap(),
        expected
    );
    assert!(reopened
        .collection(other)
        .unwrap()
        .view::<TribleSet>()
        .unwrap()
        .is_empty());
    drop(reopened);
    pile.close().unwrap();
}

#[test]
fn hybrid_held_and_admission_follow_proof_only_and_detached_blob_arrivals() {
    use crate::blob::encodings::UnknownBlob;
    use crate::collection::covered::{Covered, RecordDelta};
    use crate::repo::hybridstore::HybridStore;
    use crate::repo::memoryrepo::MemoryRepo;
    use crate::repo::BlobStoreList;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("record-side.pile");
    std::fs::File::create(&path).unwrap();
    let root = Signer::ml_dsa_44_from_seed(&[21; 32]).unwrap();
    let author = Signer::ml_dsa_44_from_seed(&[22; 32]).unwrap();
    let outsider = Signer::ml_dsa_44_from_seed(&[23; 32]).unwrap();
    let mut records = super::super::Pile::open(&path).unwrap();
    let binding = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [root.public_key()],
        1,
    )
    .unwrap();
    let collection = records
        .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
            "hybrid successor",
            binding,
        ))
        .unwrap();
    records
        .put::<SigningPublicKey, _>(author.public_key())
        .unwrap();
    records
        .put::<SigningPublicKey, _>(outsider.public_key())
        .unwrap();
    let (proof, signature) = KeyedCapabilityProof::new(
        collection.handle().into(),
        &root,
        write_capability(),
        author.public_key().get_handle(),
    )
    .unwrap();
    let withheld = signature.get_handle();
    records
        .put::<SigningSignature, _>(signature.clone())
        .unwrap();
    records.insert_keyed_proof(&proof).unwrap();
    let (unrooted, unrooted_signature) = KeyedCapabilityProof::new(
        collection.handle().into(),
        &outsider,
        write_capability(),
        author.public_key().get_handle(),
    )
    .unwrap();
    let unrooted_handle = unrooted_signature.get_handle();
    records
        .put::<SigningSignature, _>(unrooted_signature)
        .unwrap();
    records.insert_keyed_proof(&unrooted).unwrap();
    let source = records.snapshot().unwrap();
    assert!(source
        .keyed_commits(collection.handle())
        .unwrap()
        .is_empty());

    // The memory backend has no keyed COMMIT writer, but its proof-only
    // inventory and keep operation must still retain each proof's operands.
    {
        use crate::repo::{BlobStoreKeep, CapabilityProofStore};
        let mut memory = MemoryRepo::default();
        for blob in source.blobs() {
            let bytes: Blob<UnknownBlob> = source.get(blob.unwrap().handle).unwrap();
            memory.put::<UnknownBlob, _>(bytes).unwrap();
        }
        memory.track_held([collection.handle()]);
        let mut memory_work = memory.drive_held().unwrap();
        memory.snapshot().unwrap();
        assert!(memory_work.run_until_idle());
        // Insert into a previously built, empty proof inventory.
        memory.insert_keyed_proof(&proof).unwrap();
        memory.insert_keyed_proof(&unrooted).unwrap();
        memory.snapshot().unwrap();
        assert!(memory_work.run_until_idle());
        let held = memory.snapshot().unwrap();
        for dependency in proof.blob_references() {
            assert!(held
                .held(collection.handle())
                .unwrap()
                .has_prefix(&dependency.raw));
        }
        assert!(!held
            .held(collection.handle())
            .unwrap()
            .has_prefix(&unrooted_handle.raw));
        drop(memory_work);
        let legacy_key = SigningKey::from_bytes(&[24; 32]);
        let legacy_definition = memory
            .put::<SimpleArchive, _>(
                entity! { metadata::name: "legacy retained operand" }.into_facts(),
            )
            .unwrap();
        let legacy = crate::capability::CapabilityProof::new(
            collection.handle().into(),
            &legacy_key,
            legacy_definition,
            legacy_key.verifying_key(),
        );
        memory.insert_proof(legacy.clone()).unwrap();
        let before_keep = memory.snapshot().unwrap();
        memory.keep(std::iter::empty::<Inline<Handle<UnknownBlob>>>());
        let kept = memory.snapshot().unwrap();
        for dependency in proof
            .blob_references()
            .chain(unrooted.blob_references())
            .chain(legacy.blob_references())
        {
            assert!(
                kept.contains_blob(dependency).unwrap(),
                "retained proof operand {dependency:?}"
            );
        }
        assert_eq!(
            kept.keyed_proofs(collection.handle().into()).unwrap().len(),
            2
        );
        assert_eq!(
            crate::repo::CapabilityProofRead::proof(&kept, legacy.id()).unwrap(),
            Some(legacy.clone())
        );
        legacy.verify_signatures().unwrap();
        proof.verify_signatures(&kept).unwrap();
        unrooted.verify_signatures(&kept).unwrap();
        assert!(before_keep.contains_blob(collection.handle()).unwrap());
        proof.verify_signatures(&before_keep).unwrap();
        assert!(
            !kept.contains_blob(collection.handle()).unwrap(),
            "a proof's resource is not a retention edge"
        );
    }

    let mut hybrid = Covered::new(HybridStore::new(MemoryRepo::default(), records));
    hybrid.track_held([collection.handle()]);
    let mut work = hybrid.drive_held().unwrap();
    let empty = hybrid.snapshot().unwrap();
    assert!(work.run_until_idle());
    // The blob half alone supplies dependencies. Resident copies on the
    // record half must not accidentally authorize or seed this reader.
    for blob in source.blobs() {
        let blob = blob.unwrap();
        if blob.handle.raw != withheld.raw {
            let bytes: Blob<UnknownBlob> = source.get(blob.handle).unwrap();
            hybrid.put::<UnknownBlob, _>(bytes).unwrap();
        }
    }
    let missing_signature = hybrid.snapshot().unwrap();
    assert_eq!(missing_signature.changes_since(&empty), StoreChanges::BLOBS);
    assert!(work.run_until_idle());
    let missing_signature = hybrid.snapshot().unwrap();
    assert!(!missing_signature
        .held(collection.handle())
        .unwrap()
        .has_prefix(&withheld.raw));
    assert_eq!(
        missing_signature.keyed_replay_collections(None),
        [collection.handle()]
    );

    hybrid.put::<SigningSignature, _>(signature).unwrap();
    let present = hybrid.snapshot().unwrap();
    assert_eq!(
        present.changes_since(&missing_signature),
        StoreChanges::BLOBS
    );
    assert_eq!(
        present.keyed_replay_collections(Some(&missing_signature)),
        [collection.handle()]
    );
    assert!(work.run_until_idle());
    let present = hybrid.snapshot().unwrap();
    assert_eq!(
        present.keyed_replay_evidence(collection.handle()).unwrap(),
        source.keyed_replay_evidence(collection.handle()).unwrap()
    );
    assert!(present
        .keyed_replay_evidence(Inline::new(author.public_key().get_handle().raw))
        .unwrap()
        .1
        .is_empty());
    assert!(!missing_signature
        .held(collection.handle())
        .unwrap()
        .has_prefix(&withheld.raw));
    let held = present.held(collection.handle()).unwrap();
    for dependency in proof.blob_references() {
        assert!(
            held.has_prefix(&dependency.raw),
            "proof-only dependency {dependency:?}"
        );
    }
    assert!(
        !held.has_prefix(&unrooted_handle.raw),
        "a foreign root is not collection evidence"
    );
    assert!(present
        .collection(collection)
        .unwrap()
        .view::<TribleSet>()
        .unwrap()
        .is_empty());

    let fragment = entity! { metadata::name: "late hybrid claim" };
    let expected = fragment.facts().clone();
    let claim = hybrid
        .records
        .commit_keyed(collection, &author, fragment)
        .unwrap();
    let source = hybrid.records.snapshot().unwrap();
    for dependency in claim.blob_references() {
        if dependency.raw != claim.signature().raw {
            let bytes: Blob<UnknownBlob> = source.get(dependency).unwrap();
            hybrid.put::<UnknownBlob, _>(bytes).unwrap();
        }
    }
    let pending = hybrid.snapshot().unwrap();
    assert!(work.run_until_idle());
    assert!(pending
        .collection(collection)
        .unwrap()
        .view::<TribleSet>()
        .unwrap()
        .is_empty());
    let signature: Blob<SigningSignature> = source.get(claim.signature()).unwrap();
    hybrid.put::<SigningSignature, _>(signature).unwrap();
    hybrid.snapshot().unwrap();
    assert!(work.run_until_idle());
    let admitted = hybrid.snapshot().unwrap();
    assert_eq!(admitted.changes_since(&pending), StoreChanges::BLOBS);
    assert_eq!(
        admitted
            .collection(collection)
            .unwrap()
            .view::<TribleSet>()
            .unwrap(),
        expected
    );
    for dependency in claim.blob_references() {
        assert!(admitted
            .held(collection.handle())
            .unwrap()
            .has_prefix(&dependency.raw));
    }
    assert!(pending
        .collection(collection)
        .unwrap()
        .view::<TribleSet>()
        .unwrap()
        .is_empty());
    drop(work);
    hybrid.into_inner().records.close().unwrap();
}
