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
    // Every resource a stored proof names is listed, each once.
    let sorted = |mut resources: Vec<CapabilityResource>| {
        resources.sort();
        resources
    };
    let proof_resources = sorted(vec![successor.handle().into(), other.handle().into()]);
    assert_eq!(
        sorted(reopened.keyed_proof_resources().unwrap()),
        proof_resources
    );
    assert!(before.keyed_proof_resources().unwrap().is_empty());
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
    // A second proof over the same resource does not list it twice.
    assert_eq!(
        sorted(after_proof.keyed_proof_resources().unwrap()),
        proof_resources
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
    use anybytes::Bytes;
    use crate::blob::encodings::UnknownBlob;
    use crate::collection::covered::{Covered, RecordDelta};
    use crate::collection::CoverageRead;
    use crate::repo::hybridstore::HybridStore;
    use crate::repo::memoryrepo::MemoryRepo;
    use crate::repo::{BlobStoreKeep, BlobStoreList};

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
    let scope = BTreeSet::from([collection.handle()]);
    let pending_index = pending.index(&scope).unwrap();
    assert_eq!(pending_index.unadmitted_keyed_in(collection.handle()), 1);
    assert_eq!(
        pending_index.awaited_keyed_blobs_in(collection.handle()),
        BTreeSet::from([Inline::<Handle<UnknownBlob>>::new(claim.signature().raw)])
    );
    assert_eq!(
        pending_index
            .accepted_keyed_commits_in(collection.handle())
            .count(),
        0
    );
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
    let admitted_index = admitted.index(&scope).unwrap();
    assert_eq!(
        admitted_index
            .accepted_keyed_commits_in(collection.handle())
            .copied()
            .collect::<Vec<_>>(),
        vec![claim]
    );
    assert_eq!(admitted_index.unadmitted_keyed_in(collection.handle()), 0);
    assert!(admitted_index
        .awaited_keyed_blobs_in(collection.handle())
        .is_empty());

    // No blob-side records pin these operands. The record half stays identical.
    hybrid
        .blobs
        .keep(std::iter::empty::<Inline<Handle<UnknownBlob>>>());
    let lost = hybrid.snapshot().unwrap();
    assert_eq!(lost.changes_since(&admitted), StoreChanges::BLOBS);
    let lost_index = lost.index(&scope).unwrap();
    assert_eq!(
        lost_index
            .accepted_keyed_commits_in(collection.handle())
            .count(),
        0
    );
    assert_eq!(lost_index.unadmitted_keyed_in(collection.handle()), 1);
    assert_eq!(
        lost_index.awaited_keyed_blobs_in(collection.handle()),
        BTreeSet::from([Inline::<Handle<UnknownBlob>>::new(collection.handle().raw)])
    );
    assert_eq!(admitted.index(&scope).unwrap(), admitted_index);
    assert_eq!(pending.index(&scope).unwrap(), pending_index);
    drop(work);
    hybrid.into_inner().records.close().unwrap();
}

#[test]
fn keyed_admission_inventory_tracks_exact_cold_operands_and_claims() {
    use anybytes::Bytes;
    use crate::blob::encodings::UnknownBlob;
    use crate::collection::{coverage::CoverageIndex, CoverageRead};
    use crate::repo::BlobStoreList;

    fn observe(pile: &mut super::super::Pile, c: CollectionHandle) -> CoverageIndex {
        pile.snapshot()
            .unwrap()
            .index(&BTreeSet::from([c]))
            .unwrap()
    }
    fn copy_blob(pile: &mut super::super::Pile, source: &impl BlobStoreGet, raw: [u8; 32]) {
        let blob: Blob<UnknownBlob> = source.get(Inline::new(raw)).ok().unwrap();
        pile.put::<UnknownBlob, _>(blob).unwrap();
    }
    fn pending(index: &CoverageIndex, c: CollectionHandle) -> BTreeSet<[u8; 32]> {
        index
            .awaited_keyed_blobs_in(c)
            .into_iter()
            .map(|h| h.raw)
            .collect()
    }

    let dir = tempfile::tempdir().unwrap();
    let source_path = dir.path().join("source.pile");
    let sink_path = dir.path().join("sink.pile");
    std::fs::File::create(&source_path).unwrap();
    std::fs::File::create(&sink_path).unwrap();
    let host = SigningKey::from_bytes(&[71; 32]);
    let mut source = super::super::Pile::open_as(&source_path, host.verifying_key()).unwrap();
    let mut sink = super::super::Pile::open_as(&sink_path, host.verifying_key()).unwrap();
    let roots = [
        Signer::ml_dsa_44_from_seed(&[72; 32]).unwrap(),
        Signer::ml_dsa_44_from_seed(&[73; 32]).unwrap(),
    ];
    let author = Signer::ml_dsa_44_from_seed(&[74; 32]).unwrap();
    let outsider = Signer::ml_dsa_44_from_seed(&[75; 32]).unwrap();
    let collection = source
        .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
            "cold keyed inventory",
            quorum_binding(
                entity! { capability_action: ACTION_WRITE },
                roots.iter().map(Signer::public_key),
                2,
            )
            .unwrap(),
        ))
        .unwrap();
    let other = source
        .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
            "foreign keyed inventory",
            quorum_binding(
                entity! { capability_action: ACTION_WRITE },
                roots.iter().map(Signer::public_key),
                2,
            )
            .unwrap(),
        ))
        .unwrap();
    let claim = source
        .commit_keyed(
            collection,
            &author,
            entity! { metadata::name: "accepted payload" },
        )
        .unwrap();
    let foreign = source
        .commit_keyed(
            other,
            &author,
            entity! { metadata::name: "foreign payload" },
        )
        .unwrap();
    let definition = write_capability();
    let proofs: Vec<_> = roots
        .iter()
        .map(|root| {
            KeyedCapabilityProof::new(
                collection.handle().into(),
                root,
                write_capability(),
                author.public_key().get_handle(),
            )
            .unwrap()
        })
        .collect();
    for (proof, signature) in &proofs {
        source
            .put::<SigningSignature, _>(signature.clone())
            .unwrap();
        source.insert_keyed_proof(proof).unwrap();
    }
    let foreign_proof = KeyedCapabilityProof::new(
        other.handle().into(),
        &roots[0],
        write_capability(),
        author.public_key().get_handle(),
    )
    .unwrap();
    source
        .put::<SigningSignature, _>(foreign_proof.1.clone())
        .unwrap();
    let source_view = source.snapshot().unwrap();
    sink.append_successor_body(&claim.to_bytes()).unwrap();
    sink.append_successor_body(&foreign.to_bytes()).unwrap();
    let old_snapshot = sink.snapshot().unwrap();
    let c = collection.handle();
    let cold = old_snapshot.index(&BTreeSet::from([c])).unwrap();
    assert_eq!(cold.unadmitted_keyed_in(c), 1);
    assert_eq!(pending(&cold, c), BTreeSet::from([c.raw]));
    assert_eq!(cold.accepted_keyed_commits_in(c).count(), 0);
    assert!(!cold
        .published()
        .owned_by_key(c, claim.data(), claim.public_key()));

    copy_blob(&mut sink, &source_view, c.raw);
    assert_eq!(
        pending(&observe(&mut sink, c), c),
        BTreeSet::from([claim.public_key().raw])
    );
    copy_blob(&mut sink, &source_view, claim.public_key().raw);
    assert_eq!(
        pending(&observe(&mut sink, c), c),
        BTreeSet::from([claim.signature().raw])
    );
    copy_blob(&mut sink, &source_view, claim.signature().raw);

    let missing_definition = observe(&mut sink, c);
    assert_eq!(
        pending(&missing_definition, c),
        BTreeSet::from([definition.raw])
    );
    copy_blob(&mut sink, &source_view, definition.raw);
    let no_proof = observe(&mut sink, c);
    assert_eq!(no_proof.unadmitted_keyed_in(c), 1);
    assert!(pending(&no_proof, c).is_empty());

    // Evidence from another resource neither admits nor asks for its operands.
    sink.append_successor_body(foreign_proof.0.as_bytes())
        .unwrap();
    let wrong = observe(&mut sink, c);
    assert!(pending(&wrong, c).is_empty());
    assert_eq!(wrong.accepted_keyed_commits_in(c).count(), 0);

    for (i, (proof, _)) in proofs.iter().enumerate() {
        sink.append_successor_body(proof.as_bytes()).unwrap();
        let allowed: BTreeSet<_> = proof.blob_references().map(|h| h.raw).collect();
        let mut rounds = 0;
        loop {
            let index = observe(&mut sink, c);
            let waiting = pending(&index, c);
            if waiting.is_empty() {
                break;
            }
            assert!(waiting.is_subset(&allowed));
            assert!(!waiting.contains(&claim.data().raw));
            assert!(!waiting.contains(&claim.metadata().raw));
            for h in waiting {
                copy_blob(&mut sink, &source_view, h);
            }
            rounds += 1;
            assert!(rounds <= 8, "the finite proof operand chain must drain");
        }
        assert!(rounds > 0, "proof operands really arrived detached");
        let index = observe(&mut sink, c);
        assert_eq!(
            index.accepted_keyed_commits_in(c).count(),
            usize::from(i == 1)
        );
        assert_eq!(index.unadmitted_keyed_in(c), usize::from(i == 0));
    }
    let accepted = observe(&mut sink, c);
    assert_eq!(
        accepted
            .accepted_keyed_commits_in(c)
            .copied()
            .collect::<Vec<_>>(),
        vec![claim]
    );
    assert!(
        !sink
            .snapshot()
            .unwrap()
            .contains_blob(Inline::<Handle<UnknownBlob>>::new(claim.data().raw))
            .unwrap(),
        "admission did not fetch payload"
    );

    // A second claim for that exact node is not admitted by node membership.
    let metadata = source
        .put::<SimpleArchive, _>(
            entity! { metadata::name: "outsider metadata" }
                .facts()
                .clone(),
        )
        .unwrap();
    // Two authorized claims can share a data node while naming different
    // metadata. Preserve both, and deduplicate only exact repeated claims.
    let (alternate, _, signature) = KeyedCommit::sign(&author, c, claim.data(), metadata).unwrap();
    sink.put::<SigningSignature, _>(signature).unwrap();
    sink.append_successor_body(&alternate.to_bytes()).unwrap();
    sink.append_successor_body(&alternate.to_bytes()).unwrap();
    let mut admitted_claims = vec![claim, alternate];
    admitted_claims.sort_by_key(|claim| claim.fingerprint().raw());
    let (inert, key, signature) = KeyedCommit::sign(&outsider, c, claim.data(), metadata).unwrap();
    sink.put::<SigningPublicKey, _>(key).unwrap();
    sink.put::<SigningSignature, _>(signature).unwrap();
    sink.append_successor_body(&inert.to_bytes()).unwrap();
    let mixed = observe(&mut sink, c);
    assert_eq!(mixed.unadmitted_keyed_in(c), 1);
    assert!(pending(&mixed, c).is_empty());
    assert_eq!(
        mixed
            .accepted_keyed_commits_in(c)
            .copied()
            .collect::<Vec<_>>(),
        admitted_claims
    );
    assert!(mixed.published().of(c, claim.data()).is_some());
    assert_eq!(
        old_snapshot.index(&BTreeSet::from([c])).unwrap(),
        cold,
        "later evidence never changes an older view"
    );
    assert_eq!(accepted.unadmitted_keyed_in(c), 0);
    sink.close().unwrap();
    let mut reopened = super::super::Pile::open_as(&sink_path, host.verifying_key()).unwrap();
    let replayed = observe(&mut reopened, c);
    assert_eq!(
        replayed
            .accepted_keyed_commits_in(c)
            .copied()
            .collect::<Vec<_>>(),
        admitted_claims
    );
    assert_eq!(replayed.unadmitted_keyed_in(c), 1);
    assert!(pending(&replayed, c).is_empty());
    for view in [&mixed, &replayed] {
        let coverage = view.published();
        assert!(coverage.owned_by_key(c, claim.data(), claim.public_key()));
        assert!(!coverage.owned_by_key(c, claim.data(), inert.public_key()));
        assert!(!coverage.owned_by_key(c, foreign.data(), claim.public_key()));
        assert!(!coverage.owned_by_key(other.handle(), claim.data(), claim.public_key()));
        assert!(coverage.owners(c, claim.data()).is_empty());
    }
    reopened.close().unwrap();
    source.close().unwrap();
}

/// Partial loss of one claim's admission support in a carried Covered view:
/// the claim's payload and the collection's descriptor stay resident, only
/// the signature of the proof that admitted its author goes. The Covered
/// view must equal a fresh view over the same store, an independently
/// admitted claim over the same data keeps that data visible, and an older
/// frozen snapshot keeps its own answer.
fn selective_admission_loss(independent: bool) {
    use anybytes::Bytes;
    use crate::blob::encodings::UnknownBlob;
    use crate::collection::covered::Covered;
    use crate::collection::CoverageRead;
    use crate::repo::hybridstore::HybridStore;
    use crate::repo::memoryrepo::MemoryRepo;
    use crate::repo::{BlobStoreKeep, BlobStoreList};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("selective-loss.pile");
    std::fs::File::create(&path).unwrap();
    let root = Signer::ml_dsa_44_from_seed(&[31; 32]).unwrap();
    let lost_author = Signer::ml_dsa_44_from_seed(&[32; 32]).unwrap();
    let kept_author = Signer::ml_dsa_44_from_seed(&[33; 32]).unwrap();
    let mut records = super::super::Pile::open(&path).unwrap();
    let collection = records
        .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
            "selective loss",
            quorum_binding(
                entity! { capability_action: ACTION_WRITE },
                [root.public_key()],
                1,
            )
            .unwrap(),
        ))
        .unwrap();
    let mut proof_signatures = Vec::new();
    for author in [&lost_author, &kept_author] {
        records
            .put::<SigningPublicKey, _>(author.public_key())
            .unwrap();
        let (proof, signature) = KeyedCapabilityProof::new(
            collection.handle().into(),
            &root,
            write_capability(),
            author.public_key().get_handle(),
        )
        .unwrap();
        proof_signatures.push(signature.get_handle());
        records
            .put::<SigningSignature, _>(signature)
            .unwrap();
        records.insert_keyed_proof(&proof).unwrap();
    }
    let lost_support = proof_signatures[0];
    let fragment = entity! { metadata::name: "selectively supported payload" };
    let expected = fragment.facts().clone();
    let lost_claim = records
        .commit_keyed(collection, &lost_author, fragment.clone())
        .unwrap();
    let kept_claim = independent.then(|| {
        records
            .commit_keyed(collection, &kept_author, fragment.clone())
            .unwrap()
    });
    if let Some(kept_claim) = kept_claim {
        assert_eq!(kept_claim.data(), lost_claim.data(), "one payload, two claims");
    }

    let mut hybrid = Covered::new(HybridStore::new(MemoryRepo::default(), records));
    let source = hybrid.records.snapshot().unwrap();
    for blob in source.blobs() {
        let blob = blob.unwrap();
        let bytes: Blob<UnknownBlob> = source.get(blob.handle).unwrap();
        hybrid.put::<UnknownBlob, _>(bytes).unwrap();
    }
    let scope = BTreeSet::from([collection.handle()]);
    let admitted = hybrid.snapshot().unwrap();
    let admitted_view = admitted
        .collection(collection)
        .unwrap()
        .view::<TribleSet>()
        .unwrap();
    assert_eq!(admitted_view, expected, "both claims admitted before the loss");
    let admitted_claims = admitted
        .index(&scope)
        .unwrap()
        .accepted_keyed_commits_in(collection.handle())
        .count();
    assert_eq!(admitted_claims, 1 + usize::from(independent));

    let c = collection.handle();
    let data = lost_claim.data();
    let first = lost_claim.public_key();
    let second = kept_author.public_key().get_handle();
    let before = admitted.index(&scope).unwrap();
    assert!(before.published().owned_by_key(c, data, first));
    assert_eq!(
        before.published().owned_by_key(c, data, second),
        independent
    );

    // Lose exactly the signature of the proof admitting `lost_author`.
    let resident: Vec<Inline<Handle<UnknownBlob>>> = hybrid
        .blobs
        .snapshot()
        .unwrap()
        .blobs()
        .map(|blob| blob.unwrap().handle)
        .filter(|handle| handle.raw != lost_support.raw)
        .collect();
    hybrid.blobs.keep(resident);
    let lost = hybrid.snapshot().unwrap();
    assert_eq!(lost.changes_since(&admitted), StoreChanges::BLOBS);
    assert!(!lost.contains_blob(Inline::<Handle<UnknownBlob>>::new(lost_support.raw)).unwrap());
    assert!(lost.contains_blob(Inline::<Handle<UnknownBlob>>::new(lost_claim.data().raw)).unwrap(), "payload stays");
    assert!(lost.contains_blob(Inline::<Handle<UnknownBlob>>::new(collection.handle().raw)).unwrap(), "descriptor stays");
    let lost_index = lost.index(&scope).unwrap();
    assert!(!lost_index.published().owned_by_key(c, data, first));
    assert_eq!(
        lost_index.published().owned_by_key(c, data, second),
        independent
    );
    assert!(before.published().owned_by_key(c, data, first));
    assert_eq!(
        lost_index
            .accepted_keyed_commits_in(collection.handle())
            .copied()
            .collect::<Vec<_>>(),
        kept_claim.into_iter().collect::<Vec<_>>(),
        "only the claim whose support stays resident is accepted"
    );
    let lost_view = lost
        .collection(collection)
        .unwrap()
        .view::<TribleSet>()
        .unwrap();

    // A fresh Covered over the very same store contents.
    let mut fresh = Covered::new(hybrid.into_inner());
    let fresh_snapshot = fresh.snapshot().unwrap();
    let fresh_view = fresh_snapshot
        .collection(collection)
        .unwrap()
        .view::<TribleSet>()
        .unwrap();
    assert_eq!(
        fresh_view,
        if independent { expected.clone() } else { TribleSet::new() },
        "fresh control"
    );
    assert_eq!(lost_view, fresh_view, "carried view equals a fresh view");
    assert_eq!(
        lost.index(&scope)
            .unwrap()
            .published()
            .frontier_support(collection.handle())
            .0
            .iter_ordered()
            .copied()
            .collect::<Vec<_>>(),
        fresh_snapshot
            .index(&scope)
            .unwrap()
            .published()
            .frontier_support(collection.handle())
            .0
            .iter_ordered()
            .copied()
            .collect::<Vec<_>>(),
        "carried published coverage equals a fresh one"
    );

    // The older frozen observation keeps its own answer.
    assert_eq!(
        admitted
            .collection(collection)
            .unwrap()
            .view::<TribleSet>()
            .unwrap(),
        expected
    );
    assert_eq!(
        admitted
            .index(&scope)
            .unwrap()
            .accepted_keyed_commits_in(collection.handle())
            .count(),
        admitted_claims
    );
    drop((admitted, lost, fresh_snapshot));
    fresh.into_inner().records.close().unwrap();
}

#[test]
fn a_keyed_claim_losing_its_only_admission_support_leaves_the_carried_view() {
    selective_admission_loss(false);
}

#[test]
fn an_independently_admitted_copy_of_the_same_data_stays_visible_after_partial_loss() {
    selective_admission_loss(true);
}

/// A read error injected into one collection's keyed evidence; every other
/// read passes through unchanged.
#[derive(Debug)]
enum InjectedRead<E> {
    Inner(E),
    Injected,
}

impl<E: std::fmt::Display> std::fmt::Display for InjectedRead<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inner(error) => error.fmt(f),
            Self::Injected => f.write_str("injected keyed evidence read failure"),
        }
    }
}

impl<E: std::error::Error> std::error::Error for InjectedRead<E> {}

/// A snapshot whose keyed evidence read for `fail` returns an error.
struct FailingKeyed<T> {
    inner: T,
    fail: CollectionHandle,
}

impl<T: crate::collection::CollectionRead> crate::collection::CollectionRead for FailingKeyed<T> {
    type RecordsError = InjectedRead<T::RecordsError>;
    type RecordIter<'a>
        = Box<dyn Iterator<Item = Result<crate::collection::CollectionRecord, Self::RecordsError>> + 'a>
    where
        Self: 'a;

    fn records<'a>(&'a self) -> Result<Self::RecordIter<'a>, Self::RecordsError> {
        let records = self.inner.records().map_err(InjectedRead::Inner)?;
        Ok(Box::new(
            records.map(|record| record.map_err(InjectedRead::Inner)),
        ))
    }

    fn collections(&self) -> Result<Vec<CollectionHandle>, Self::RecordsError> {
        self.inner.collections().map_err(InjectedRead::Inner)
    }

    fn select_records(
        &self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<Vec<crate::collection::CollectionRecord>, Self::RecordsError> {
        self.inner
            .select_records(selectors)
            .map_err(InjectedRead::Inner)
    }
}

impl<T: crate::collection::covered::RecordDelta> crate::collection::covered::RecordDelta
    for FailingKeyed<T>
{
    fn for_each_record_since(
        &self,
        since: Option<&Self>,
        each: &mut dyn FnMut(&crate::collection::CollectionRecord),
    ) {
        self.inner
            .for_each_record_since(since.map(|since| &since.inner), each)
    }

    fn keyed_replay_collections(&self, before: Option<&Self>) -> Vec<CollectionHandle> {
        self.inner
            .keyed_replay_collections(before.map(|before| &before.inner))
    }

    fn keyed_replay_evidence(
        &self,
        collection: CollectionHandle,
    ) -> Result<crate::collection::covered::KeyedReplayEvidence, Self::RecordsError> {
        if collection == self.fail {
            return Err(InjectedRead::Injected);
        }
        self.inner
            .keyed_replay_evidence(collection)
            .map_err(InjectedRead::Inner)
    }
}

impl<T: BlobStoreGet> BlobStoreGet for FailingKeyed<T> {
    type GetError<E: std::error::Error + Send + Sync + 'static> = T::GetError<E>;

    fn get<V, S>(
        &self,
        handle: Inline<Handle<S>>,
    ) -> Result<V, Self::GetError<<V as crate::blob::TryFromBlob<S>>::Error>>
    where
        S: crate::blob::BlobEncoding + 'static,
        V: crate::blob::TryFromBlob<S>,
        Handle<S>: crate::inline::InlineEncoding,
    {
        self.inner.get(handle)
    }
}

impl<T: crate::repo::CapabilityProofRead> crate::repo::CapabilityProofRead for FailingKeyed<T> {
    type ProofsError = T::ProofsError;
    type ProofIter<'a>
        = T::ProofIter<'a>
    where
        Self: 'a;

    fn proofs<'a>(&'a self) -> Result<Self::ProofIter<'a>, Self::ProofsError> {
        self.inner.proofs()
    }
}

/// A re-decision that learns one collection lost a keyed acceptance and then
/// fails to read another collection's keyed evidence must not leave the
/// first marked decided. A later successful read of the same observation
/// must equal a fresh view, not expose the lost claim's foundation.
#[test]
fn a_failed_keyed_read_after_a_lost_acceptance_leaves_no_stale_foundation() {
    use anybytes::Bytes;
    use crate::blob::encodings::UnknownBlob;
    use crate::collection::covered::Covered;
    use crate::collection::CoverageRead;
    use crate::repo::hybridstore::HybridStore;
    use crate::repo::memoryrepo::MemoryRepo;
    use crate::repo::{BlobStoreKeep, BlobStoreList};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("failed-read-after-loss.pile");
    std::fs::File::create(&path).unwrap();
    let root = Signer::ml_dsa_44_from_seed(&[41; 32]).unwrap();
    let author = Signer::ml_dsa_44_from_seed(&[42; 32]).unwrap();
    let mut records = super::super::Pile::open(&path).unwrap();
    let mut registered = Vec::new();
    for name in ["lossy or failing one", "lossy or failing two"] {
        registered.push(
            records
                .register_collection::<SimpleArchive>(
                    descriptor::named_with_policies::<SimpleArchive>(
                        name,
                        quorum_binding(
                            entity! { capability_action: ACTION_WRITE },
                            [root.public_key()],
                            1,
                        )
                        .unwrap(),
                    ),
                )
                .unwrap(),
        );
    }
    // The lineage is read in handle order: the loss must be decided before
    // the failing read.
    registered.sort_by_key(|collection| collection.handle().raw);
    let (lossy, failing) = (registered[0], registered[1]);
    records
        .put::<SigningPublicKey, _>(author.public_key())
        .unwrap();
    let mut lossy_support = None;
    for collection in [lossy, failing] {
        let (proof, signature) = KeyedCapabilityProof::new(
            collection.handle().into(),
            &root,
            write_capability(),
            author.public_key().get_handle(),
        )
        .unwrap();
        if collection.handle() == lossy.handle() {
            lossy_support = Some(signature.get_handle());
        }
        records.put::<SigningSignature, _>(signature).unwrap();
        records.insert_keyed_proof(&proof).unwrap();
    }
    let lossy_support = lossy_support.unwrap();
    let fragment = entity! { metadata::name: "payload whose admission is lost" };
    let expected = fragment.facts().clone();
    records
        .commit_keyed(lossy, &author, fragment)
        .unwrap();
    records
        .commit_keyed(failing, &author, entity! { metadata::name: "unread payload" })
        .unwrap();

    let mut hybrid = Covered::new(HybridStore::new(MemoryRepo::default(), records));
    let source = hybrid.records.snapshot().unwrap();
    for blob in source.blobs() {
        let blob = blob.unwrap();
        let bytes: Blob<UnknownBlob> = source.get(blob.handle).unwrap();
        hybrid.put::<UnknownBlob, _>(bytes).unwrap();
    }
    let lossy_scope = BTreeSet::from([lossy.handle()]);
    let both = BTreeSet::from([lossy.handle(), failing.handle()]);
    let admitted = hybrid.snapshot().unwrap();
    assert_eq!(
        admitted
            .collection(lossy)
            .unwrap()
            .view::<TribleSet>()
            .unwrap(),
        expected,
        "admitted before the loss"
    );
    assert_eq!(
        admitted
            .index(&lossy_scope)
            .unwrap()
            .accepted_keyed_commits_in(lossy.handle())
            .count(),
        1
    );

    // Lose exactly the signature admitting the claim in `lossy`.
    let resident: Vec<Inline<Handle<UnknownBlob>>> = hybrid
        .blobs
        .snapshot()
        .unwrap()
        .blobs()
        .map(|blob| blob.unwrap().handle)
        .filter(|handle| handle.raw != lossy_support.raw)
        .collect();
    hybrid.blobs.keep(resident);
    let lost = hybrid.snapshot().unwrap();

    // One read of this observation fails on `failing`'s keyed evidence.
    let flaky = lost.sharing_memo(FailingKeyed {
        inner: lost.inner().clone(),
        fail: failing.handle(),
    });
    assert!(
        matches!(flaky.index(&both), Err(InjectedRead::Injected)),
        "the injected read failure surfaces"
    );
    drop(flaky);

    // A later read of the same observation succeeds.
    let lost_view = lost
        .collection(lossy)
        .unwrap()
        .view::<TribleSet>()
        .unwrap();
    let lost_support: Vec<_> = lost
        .index(&lossy_scope)
        .unwrap()
        .published()
        .frontier_support(lossy.handle())
        .0
        .iter_ordered()
        .copied()
        .collect();

    let mut fresh = Covered::new(hybrid.into_inner());
    let fresh_snapshot = fresh.snapshot().unwrap();
    let fresh_view = fresh_snapshot
        .collection(lossy)
        .unwrap()
        .view::<TribleSet>()
        .unwrap();
    assert_eq!(fresh_view, TribleSet::new(), "fresh control");
    assert_eq!(lost_view, fresh_view, "the read after the failure equals a fresh view");
    assert_eq!(
        lost_support,
        fresh_snapshot
            .index(&lossy_scope)
            .unwrap()
            .published()
            .frontier_support(lossy.handle())
            .0
            .iter_ordered()
            .copied()
            .collect::<Vec<_>>(),
        "published coverage after the failure equals a fresh one"
    );
    drop((admitted, lost, fresh_snapshot));
    fresh.into_inner().records.close().unwrap();
}

/// The snapshot's named collections include one named only by keyed COMMIT
/// frames and one named only by a keyed ATTACH, before and after reopen,
/// while CollectionRead's legacy set still leaves the keyed-commit one out.
#[test]
fn named_collections_include_keyed_commit_and_keyed_attach_only_collections() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keyed-named.pile");
    std::fs::File::create(&path).unwrap();
    let root = Signer::ml_dsa_44_from_seed(&[61; 32]).unwrap();
    let host = SigningKey::from_bytes(&[62; 32]);
    let mut pile = super::super::Pile::open_as(&path, host.verifying_key()).unwrap();
    let binding = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [root.public_key()],
        1,
    )
    .unwrap();
    let committed =
        pile.register_collection::<SimpleArchive>(
            descriptor::named_with_policies::<SimpleArchive>("keyed-commit-only", binding.clone()),
        )
        .unwrap();
    let attached =
        pile.register_collection::<SimpleArchive>(
            descriptor::named_with_policies::<SimpleArchive>("keyed-attach-only", binding),
        )
        .unwrap();
    pile.commit_keyed(committed, &root, entity! { metadata::name: "only keyed" })
        .unwrap();
    pile.attach_keyed(
        &root,
        attached.handle(),
        Inline::new([0x55; 32]),
        Inline::new([0xAB; 32]),
    )
    .unwrap();
    pile.flush().unwrap();
    pile.close().unwrap();

    let mut reopened = super::super::Pile::open(&path).unwrap();
    let snapshot = reopened.snapshot().unwrap();
    assert!(crate::collection::CollectionRead::records(&snapshot)
        .unwrap()
        .all(|record| {
            let collection = record.unwrap().collection();
            collection != committed.handle() && collection != attached.handle()
        }));
    let named = snapshot.named_collections();
    assert!(named.contains(&committed.handle()), "keyed commit only");
    assert!(named.contains(&attached.handle()), "keyed attach only");
    let legacy = crate::collection::CollectionRead::collections(&snapshot).unwrap();
    assert!(
        !legacy.contains(&committed.handle()),
        "legacy grammar unchanged"
    );
    drop(snapshot);
    reopened.close().unwrap();
}

#[test]
fn keyed_derive_requires_target_write_and_the_matching_descriptor_kind() {
    use crate::collection::{test_support::TestImage, SourceLocator};
    use crate::repo::pile::Pile;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("derived");
    std::fs::File::create(&path).unwrap();
    let mut pile = Pile::open(&path).unwrap();
    let author = Signer::ml_dsa_44_from_seed(&[81; 32]).unwrap();
    let root = Signer::ml_dsa_44_from_seed(&[82; 32]).unwrap();
    let write = |signer: &Signer| {
        quorum_binding(
            entity! { capability_action: ACTION_WRITE },
            [signer.public_key()],
            1,
        )
        .unwrap()
    };
    let source =
        pile.register_collection::<SimpleArchive>(
            descriptor::named_with_policies::<SimpleArchive>("source", write(&author)),
        )
        .unwrap();
    let target = pile
        .derive::<TestImage>(source, (), write(&root))
        .unwrap()
        .handle();
    let locator = SourceLocator::of([19; 32]);
    let output = Inline::new([20; 32]);
    let (claim, key, signature) = KeyedDerive::sign(&author, target, locator, output).unwrap();
    pile.put::<SigningPublicKey, _>(key).unwrap();
    pile.put::<SigningSignature, _>(signature).unwrap();
    let before = pile.snapshot().unwrap();
    pile.insert_keyed_derive(&claim).unwrap();
    let pending = pile.snapshot().unwrap();
    let mut deps = StoreDependencies::default();
    deps.records
        .insert(CollectionRecordSelector::Foundations(target));
    assert_eq!(
        pending.changes_for(&before, &deps),
        StoreChanges::COLLECTION_RECORDS
    );
    assert_eq!(
        pending.changes_since(&before),
        StoreChanges::COLLECTION_RECORDS
    );
    pile.insert_keyed_derive(&claim).unwrap();
    assert_eq!(
        pile.snapshot().unwrap().changes_since(&pending),
        StoreChanges::NONE
    );
    assert_eq!(pending.keyed_derives(target).unwrap(), [claim]);
    assert_eq!(pending.coverage_index().unadmitted_keyed_in(target), 1);
    assert!(!pending
        .coverage_index()
        .published()
        .has_leaf(target, locator));
    // Both authors are legitimate writers here, but the record kinds are reversed.
    let (wrong, _, sig) = KeyedDerive::sign(&author, source.handle(), locator, output).unwrap();
    pile.put::<SigningSignature, _>(sig).unwrap();
    pile.insert_keyed_derive(&wrong).unwrap();
    let (wrong, _, sig) = KeyedCommit::sign(&root, target, output, Inline::new([21; 32])).unwrap();
    pile.put::<SigningSignature, _>(sig).unwrap();
    pile.insert_keyed_commit(&wrong).unwrap();
    let (proof, signature) = KeyedCapabilityProof::new(
        target.into(),
        &root,
        write_capability(),
        author.public_key().get_handle(),
    )
    .unwrap();
    pile.put::<SigningSignature, _>(signature).unwrap();
    pile.insert_keyed_proof(&proof).unwrap();
    let after = pile.snapshot().unwrap();
    let index = after.coverage_index();
    assert!(index.published().has_leaf(target, locator));
    assert!(!index.published().has_leaf(source.handle(), locator));
    assert_eq!(
        index
            .accepted_keyed_foundations_in(target)
            .copied()
            .collect::<Vec<_>>(),
        [KeyedFoundation::Derive(claim)]
    );
    assert_eq!(index.unadmitted_keyed_in(target), 1);
    assert_eq!(index.unadmitted_keyed_in(source.handle()), 1);
    assert!(!index
        .published()
        .owned_by_key(target, output, root.public_key().get_handle()));
    drop((before, pending, after));
    pile.close().unwrap();
}

#[test]
fn keyed_ensure_separates_source_ownership_from_target_write_and_survives_reopen() {
    use crate::collection::{test_support::TestImage, CollectionRealizationError, SourceLocator};
    use crate::repo::pile::Pile;
    use futures::executor::block_on;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keyed-ensure");
    std::fs::File::create(&path).unwrap();
    let mut pile = Pile::open(&path).unwrap();
    let a = Signer::ml_dsa_44_from_seed(&[81; 32]).unwrap();
    let b = Signer::ml_dsa_44_from_seed(&[82; 32]).unwrap();
    let write = |keys: Vec<_>| {
        quorum_binding(entity! { capability_action: ACTION_WRITE }, keys, 1).unwrap()
    };
    let source = pile
        .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
            "source",
            write(vec![a.public_key(), b.public_key()]),
        ))
        .unwrap();
    let target = pile
        .derive::<TestImage>(source, (), write(vec![a.public_key()]))
        .unwrap();
    let first = pile
        .commit_keyed(source, &a, entity! { metadata::name: "first" })
        .unwrap();
    let second = pile
        .commit_keyed(source, &b, entity! { metadata::name: "second" })
        .unwrap();
    assert!(matches!(
        block_on(pile.ensure_derived_keyed(target, &b)),
        Err(CollectionRealizationError::UnauthorizedProducer { collection })
            if collection == target.handle()
    ));
    assert!(pile
        .snapshot()
        .unwrap()
        .keyed_derives(target.handle())
        .unwrap()
        .is_empty());
    let after = block_on(pile.ensure_derived_keyed(target, &a)).unwrap();
    let leaves = after.keyed_derives(target.handle()).unwrap();
    assert_eq!(leaves.len(), 1);
    let leaf = leaves[0];
    assert_eq!(leaf.public_key(), a.public_key().get_handle());
    assert_eq!(leaf.input(), SourceLocator::of(first.data().raw));
    let index = after.coverage_index();
    let coverage = index.published();
    assert!(coverage.owned_by_key(target.handle(), leaf.output(), leaf.public_key()));
    assert!(!coverage.has_leaf(target.handle(), SourceLocator::of(second.data().raw)));
    let input: Blob<SimpleArchive> = after
        .get(Handle::<SimpleArchive>::from_hash(first.data()))
        .unwrap();
    let output: Blob<TestImage> = after
        .get(Handle::<TestImage>::from_hash(leaf.output()))
        .unwrap();
    assert_eq!(output.get_handle(), TestImage::image(&input).get_handle());
    drop(after);
    pile.close().unwrap();
    let mut pile = Pile::open(&path).unwrap();
    let again = block_on(pile.ensure_derived_keyed(target, &a)).unwrap();
    assert_eq!(again.keyed_derives(target.handle()).unwrap(), leaves);
    assert!(again
        .coverage_index()
        .published()
        .has_leaf(target.handle(), leaf.input()));

    // Only the grant on the target changes. Its detached signature must be
    // resident before the producer can use it.
    let (proof, signature) = KeyedCapabilityProof::new(
        target.handle().into(),
        &a,
        write_capability(),
        b.public_key().get_handle(),
    )
    .unwrap();
    // Model a replicated proof arriving before its signature. An ordinary
    // local insert verifies both together and cannot make this observation.
    pile.append_successor_body(proof.as_bytes()).unwrap();
    assert!(matches!(
        block_on(pile.ensure_derived_keyed(target, &b)),
        Err(CollectionRealizationError::MissingDependency { member })
            if member.raw == signature.get_handle().raw
    ));
    assert_eq!(
        pile.snapshot()
            .unwrap()
            .keyed_derives(target.handle())
            .unwrap(),
        leaves
    );
    pile.put::<SigningSignature, _>(signature).unwrap();
    let granted = block_on(pile.ensure_derived_keyed(target, &b)).unwrap();
    let both = granted.keyed_derives(target.handle()).unwrap();
    assert_eq!(both.len(), 2);
    assert!(both.contains(&leaf));
    let locator = SourceLocator::of(second.data().raw);
    assert!(both
        .iter()
        .any(|d| d.input() == locator && d.public_key() == b.public_key().get_handle()));
    assert!(granted
        .coverage_index()
        .published()
        .has_leaf(target.handle(), locator));
    assert!(!again
        .coverage_index()
        .published()
        .has_leaf(target.handle(), locator));
    drop((again, granted));
    pile.close().unwrap();

    let mut pile = Pile::open(&path).unwrap();
    let replayed = block_on(pile.ensure_derived_keyed(target, &b)).unwrap();
    let records = replayed.keyed_derives(target.handle()).unwrap();
    assert_eq!(records.len(), both.len());
    assert!(both.iter().all(|leaf| records.contains(leaf)));
    assert!(replayed
        .coverage_index()
        .published()
        .has_leaf(target.handle(), locator));
    drop(replayed);
    pile.close().unwrap();
}

#[test]
fn keyed_backfill_resumes_across_authors_after_reopen() {
    use crate::budget::{Budget, Progress};
    use crate::collection::{test_support::TestImage, CanonicalDerivation, SourceLocator};
    use crate::repo::pile::Pile;
    use futures::executor::block_on;
    type Mapping = CanonicalDerivation<TestImage>;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keyed-backfill");
    std::fs::File::create(&path).unwrap();
    let mut pile = Pile::open(&path).unwrap();
    let a = Signer::ml_dsa_44_from_seed(&[83; 32]).unwrap();
    let b = Signer::ml_dsa_44_from_seed(&[84; 32]).unwrap();
    let write = |keys: Vec<_>| {
        quorum_binding(entity! { capability_action: ACTION_WRITE }, keys, 1).unwrap()
    };
    let source = pile
        .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
            "source",
            write(vec![a.public_key(), b.public_key()]),
        ))
        .unwrap();
    let target = pile
        .derive::<TestImage>(source, (), write(vec![a.public_key()]))
        .unwrap();
    let foreign = pile
        .commit_keyed(source, &b, entity! { metadata::name: "foreign" })
        .unwrap();
    let own = pile
        .commit_keyed(source, &a, entity! { metadata::name: "own" })
        .unwrap();
    let (denied, progress) =
        block_on(pile.backfill_derived_keyed_with::<Mapping>(target, &b, Budget::Full)).unwrap();
    assert_eq!(progress, Progress::Complete);
    assert!(denied.keyed_derives(target.handle()).unwrap().is_empty());
    drop(denied);

    // Even a zero-byte budget permits one whole leaf, own before foreign.
    let budget = Budget::SourceBytes(0);
    let (first, progress) =
        block_on(pile.backfill_derived_keyed_with::<Mapping>(target, &a, budget)).unwrap();
    assert_eq!(progress, Progress::Partial);
    // A daemon can discover this mapping without exposing the keyed
    // source COMMITs to legacy record consumers.
    let listed = crate::collection::CollectionRead::collections(&first).unwrap();
    assert!(listed.contains(&target.handle()));
    assert!(!listed.contains(&source.handle()));
    let leaves = first.keyed_derives(target.handle()).unwrap();
    assert_eq!(leaves.len(), 1);
    assert_eq!(leaves[0].input(), SourceLocator::of(own.data().raw));
    drop(first);
    pile.close().unwrap();

    let mut pile = Pile::open(&path).unwrap();
    let (second, progress) =
        block_on(pile.backfill_derived_keyed_with::<Mapping>(target, &a, budget)).unwrap();
    assert_eq!(progress, Progress::Complete);
    let both = second.keyed_derives(target.handle()).unwrap();
    assert_eq!(both.len(), 2);
    assert!(both.contains(&leaves[0]));
    let locator = SourceLocator::of(foreign.data().raw);
    let leaf = both.iter().find(|leaf| leaf.input() == locator).unwrap();
    assert_eq!(leaf.public_key(), a.public_key().get_handle());
    assert!(second
        .coverage_index()
        .published()
        .has_leaf(target.handle(), locator));
    let input: Blob<SimpleArchive> = second
        .get(Handle::<SimpleArchive>::from_hash(foreign.data()))
        .unwrap();
    assert_eq!(
        leaf.output(),
        Handle::<TestImage>::to_hash(TestImage::image(&input).get_handle())
    );
    let (again, progress) =
        block_on(pile.backfill_derived_keyed_with::<Mapping>(target, &a, budget)).unwrap();
    assert_eq!(progress, Progress::Complete);
    assert_eq!(again.keyed_derives(target.handle()).unwrap(), both);
    drop((second, again));
    pile.close().unwrap();
}

#[test]
fn covered_changes_for_ignores_unrelated_blobs_on_settled_keyed_collections_and_catches_late_and_repaired_evidence()
{
    use crate::blob::encodings::UnknownBlob;
    use crate::collection::observed_store::ObservedStore;
    use crate::collection::CollectionRecordSelector;
    use crate::repo::{BlobStoreList, Pile, StoreChanges, StoreDependencies, StoreSnapshot};
    use anybytes::Bytes;
    use std::io::{Seek, SeekFrom, Write};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keyed-changes-for.pile");
    std::fs::File::create(&path).unwrap();

    let root = Signer::ml_dsa_44_from_seed(&[61; 32]).unwrap();
    let author = Signer::ml_dsa_44_from_seed(&[62; 32]).unwrap();

    let mut pile = Pile::open(&path).unwrap();
    let collection = pile
        .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
            "keyed-watch",
            quorum_binding(
                entity! { capability_action: ACTION_WRITE },
                [root.public_key()],
                1,
            )
            .unwrap(),
        ))
        .unwrap();
    pile.put::<SigningPublicKey, _>(author.public_key())
        .unwrap();
    let (proof, proof_sig) = KeyedCapabilityProof::new(
        collection.handle().into(),
        &root,
        write_capability(),
        author.public_key().get_handle(),
    )
    .unwrap();
    pile.put::<SigningSignature, _>(proof_sig).unwrap();
    pile.insert_keyed_proof(&proof).unwrap();
    pile.commit_keyed(collection, &author, entity! { metadata::name: "first" })
        .unwrap();
    pile.flush().unwrap();

    // 1. Settled keyed collection via ObservedStore: unrelated blob must NOT invalidate.
    let before = pile.snapshot().unwrap();
    let observed = ObservedStore::new(before.clone());
    let _ = observed
        .collection(collection)
        .unwrap()
        .view::<TribleSet>()
        .unwrap();
    let deps = observed.dependencies();
    assert!(deps
        .records
        .contains(&CollectionRecordSelector::Collection(collection.handle())));

    pile.put::<UnknownBlob, _>(Blob::new(Bytes::from_source(b"unrelated-blob-1".to_vec())))
        .unwrap();
    let after_unrelated = pile.snapshot().unwrap();
    assert_eq!(
        after_unrelated.changes_for(&before, &deps),
        StoreChanges::NONE,
        "unrelated blob must not invalidate a settled keyed collection"
    );

    // 2. Unsettled keyed collection (fresh open where collection was never settled):
    // conservative BLOBS fallback still applies.
    drop((before, after_unrelated));
    pile.flush().unwrap();
    pile.close().unwrap();
    let mut fresh = Pile::open(&path).unwrap();
    let cold_before = fresh.snapshot().unwrap();
    let mut manual_deps = StoreDependencies::default();
    manual_deps
        .records
        .insert(CollectionRecordSelector::Collection(collection.handle()));
    fresh
        .put::<UnknownBlob, _>(Blob::new(Bytes::from_source(b"unrelated-blob-2".to_vec())))
        .unwrap();
    let cold_after = fresh.snapshot().unwrap();
    assert!(
        cold_after
            .changes_for(&cold_before, &manual_deps)
            .contains(StoreChanges::BLOBS),
        "unsettled keyed collection stays conservative on blob arrivals"
    );

    // 3. Late missing signature blob: unrelated blob stays NONE, exact signature arrival reports BLOBS.
    let (late_data, late_meta) = crate::collection::PreparedCollectionCommit::from_fragment(
        entity! { metadata::name: "late-sig" },
    )
    .store_dependencies(&mut fresh)
    .unwrap();
    let (late_commit, _late_key, late_sig) =
        KeyedCommit::sign(&author, collection.handle(), late_data, late_meta).unwrap();
    fresh.insert_keyed_commit(&late_commit).unwrap();
    let awaiting_before = fresh.snapshot().unwrap();
    let observed_await = ObservedStore::new(awaiting_before.clone());
    let _ = observed_await
        .collection(collection)
        .unwrap()
        .view::<TribleSet>()
        .unwrap();
    let await_deps = observed_await.dependencies();

    fresh
        .put::<UnknownBlob, _>(Blob::new(Bytes::from_source(b"unrelated-blob-3".to_vec())))
        .unwrap();
    let after_unrelated_3 = fresh.snapshot().unwrap();
    assert_eq!(
        after_unrelated_3.changes_for(&awaiting_before, &await_deps),
        StoreChanges::NONE,
        "unrelated blob must not wake an unrelated awaited signature"
    );

    fresh.put::<SigningSignature, _>(late_sig).unwrap();
    let after_late_sig = fresh.snapshot().unwrap();
    assert!(
        after_late_sig
            .changes_for(&awaiting_before, &await_deps)
            .contains(StoreChanges::BLOBS),
        "arrival of the awaited keyed signature blob must report BLOBS"
    );
    drop((
        cold_before,
        cold_after,
        awaiting_before,
        after_unrelated_3,
        after_late_sig,
    ));
    fresh.flush().unwrap();
    fresh.close().unwrap();

    // 4. Corrupt signature blob + valid duplicate physical occurrence:
    // unrelated blob stays NONE; appending valid duplicate signature blob reports BLOBS.
    let mut corrupt_pile = Pile::open(&path).unwrap();
    let (dup_data, dup_meta) = crate::collection::PreparedCollectionCommit::from_fragment(
        entity! { metadata::name: "dup-sig" },
    )
    .store_dependencies(&mut corrupt_pile)
    .unwrap();
    let (dup_commit, _dup_key, dup_sig) =
        KeyedCommit::sign(&author, collection.handle(), dup_data, dup_meta).unwrap();
    let sig_len = dup_sig.bytes.len();
    corrupt_pile.flush().unwrap();
    let offset = std::fs::metadata(&path).unwrap().len();
    let sig_handle = corrupt_pile
        .put::<SigningSignature, _>(dup_sig.clone())
        .unwrap();
    assert_eq!(sig_handle, dup_commit.signature());
    corrupt_pile.insert_keyed_commit(&dup_commit).unwrap();
    corrupt_pile.flush().unwrap();
    corrupt_pile.close().unwrap();

    // Flip one byte inside the stored signature payload (after the 64-byte blob header).
    let mut raw = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    raw.seek(SeekFrom::Start(offset + 64 + (sig_len as u64 / 2)))
        .unwrap();
    let mut byte = [0u8; 1];
    std::io::Read::read_exact(&mut raw, &mut byte).unwrap();
    byte[0] ^= 0xff;
    raw.seek(SeekFrom::Start(offset + 64 + (sig_len as u64 / 2)))
        .unwrap();
    raw.write_all(&byte).unwrap();
    raw.sync_all().unwrap();
    drop(raw);

    let mut repair_pile = Pile::open(&path).unwrap();
    let corrupt_before = repair_pile.snapshot().unwrap();
    let observed_corrupt = ObservedStore::new(corrupt_before.clone());
    let _ = observed_corrupt
        .collection(collection)
        .unwrap()
        .view::<TribleSet>()
        .unwrap();
    let corrupt_deps = observed_corrupt.dependencies();

    repair_pile
        .put::<UnknownBlob, _>(Blob::new(Bytes::from_source(b"unrelated-blob-4".to_vec())))
        .unwrap();
    let after_unrelated_4 = repair_pile.snapshot().unwrap();
    assert_eq!(
        after_unrelated_4.changes_for(&corrupt_before, &corrupt_deps),
        StoreChanges::NONE,
        "unrelated blob must not wake a corrupt-signature collection"
    );

    // Append a valid duplicate physical occurrence of the exact same signature blob.
    repair_pile.put::<SigningSignature, _>(dup_sig).unwrap();
    let after_repair = repair_pile.snapshot().unwrap();
    assert!(
        after_repair
            .changes_for(&corrupt_before, &corrupt_deps)
            .contains(StoreChanges::BLOBS),
        "duplicate physical occurrence repairing a corrupt signature blob must report BLOBS"
    );
    drop((corrupt_before, after_unrelated_4, after_repair));
    repair_pile.close().unwrap();
}

#[test]
fn incremental_keyed_settle_matches_fresh_reopen_across_merges_commits_proofs_and_arrivals() {
    use crate::collection::CoverageRead;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("incremental-keyed-settle.pile");
    std::fs::File::create(&path).unwrap();
    let root = Signer::ml_dsa_44_from_seed(&[41; 32]).unwrap();
    let delegate = Signer::ml_dsa_44_from_seed(&[42; 32]).unwrap();
    let root_key = root.public_key().get_handle();
    let delegate_key = delegate.public_key().get_handle();
    let mut pile = super::super::Pile::open_as_keyed(&path, root_key).unwrap();
    let binding = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [root.public_key()],
        1,
    )
    .unwrap();
    let collection = pile
        .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
            "incremental-archive",
            binding,
        ))
        .unwrap();
    let empty_meta = crate::collection::empty_metadata_handle();
    pile.put::<SimpleArchive, _>(TribleSet::new().to_blob())
        .unwrap();

    // 1. Seed initial admitted commits + one awaiting-signature commit.
    let mut data_handles = Vec::new();
    for i in 0..16usize {
        let label = format!("seed-{i}");
        let frag = entity! { metadata::name: label.as_str() };
        let data: Blob<SimpleArchive> = frag.facts().clone().to_blob();
        let data_handle = pile.put::<SimpleArchive, _>(data).unwrap();
        let (commit, pk, sig) = KeyedCommit::sign(
            &root,
            collection.handle(),
            data_handle.into(),
            empty_meta,
        )
        .unwrap();
        if i == 0 {
            pile.put::<SigningPublicKey, _>(pk).unwrap();
        }
        pile.put::<SigningSignature, _>(sig).unwrap();
        pile.insert_keyed_commit(&commit).unwrap();
        data_handles.push(data_handle);
    }
    let awaiting_data = pile
        .put::<SimpleArchive, _>(
            entity! { metadata::name: "awaiting-sig" }
                .facts()
                .clone()
                .to_blob(),
        )
        .unwrap();
    let (awaiting_commit, _pk, awaiting_sig) = KeyedCommit::sign(
        &root,
        collection.handle(),
        awaiting_data.into(),
        empty_meta,
    )
    .unwrap();
    pile.insert_keyed_commit(&awaiting_commit).unwrap();

    let scope = BTreeSet::from([collection.handle()]);
    let idx0 = pile.snapshot().unwrap().index(&scope).unwrap();
    assert_eq!(idx0.accepted_keyed_foundations_in(collection.handle()).count(), 16);
    assert_eq!(idx0.unadmitted_keyed_in(collection.handle()), 1);

    // 2. Append a keyed MERGE on the already-settled collection (parked fast path).
    let inputs: [CollectionData; MERGE_INPUTS] =
        std::array::from_fn(|j| CollectionData::new(data_handles[j].raw));
    let merged_h = pile
        .put::<SimpleArchive, _>(TribleSet::new().to_blob())
        .unwrap();
    pile.merge_keyed(&root, collection.handle(), inputs, CollectionData::new(merged_h.raw))
        .unwrap();
    let idx_merge = pile.snapshot().unwrap().index(&scope).unwrap();
    assert_eq!(
        idx_merge.accepted_keyed_foundations_in(collection.handle()).count(),
        16
    );
    assert_eq!(idx_merge.unadmitted_keyed_in(collection.handle()), 1);

    // 3. Append a new root COMMIT AND an unadmitted delegate COMMIT (parked fast path).
    pile.commit_keyed(collection, &root, entity! { metadata::name: "after-merge" })
        .unwrap();
    pile.commit_keyed(
        collection,
        &delegate,
        entity! { metadata::name: "before-proof" },
    )
    .unwrap();
    let idx_commits = pile.snapshot().unwrap().index(&scope).unwrap();
    assert_eq!(
        idx_commits.accepted_keyed_foundations_in(collection.handle()).count(),
        17
    );
    assert_eq!(idx_commits.unadmitted_keyed_in(collection.handle()), 2);

    // 4. Grant WRITE proof to delegate; must unsettle and admit the waiting delegate commit.
    let (proof, proof_sig) = KeyedCapabilityProof::new(
        collection.handle().into(),
        &root,
        write_capability(),
        delegate_key,
    )
    .unwrap();
    pile.put::<SigningSignature, _>(proof_sig).unwrap();
    pile.insert_keyed_proof(&proof).unwrap();
    let idx_proof = pile.snapshot().unwrap().index(&scope).unwrap();
    assert_eq!(
        idx_proof.accepted_keyed_foundations_in(collection.handle()).count(),
        18
    );
    assert_eq!(idx_proof.unadmitted_keyed_in(collection.handle()), 1);

    // 5. Land the missing signature blob; awaiting_keyed_by_blob must wake and admit it.
    pile.put::<SigningSignature, _>(awaiting_sig).unwrap();
    let idx_final = pile.snapshot().unwrap().index(&scope).unwrap();
    assert_eq!(
        idx_final.accepted_keyed_foundations_in(collection.handle()).count(),
        19
    );
    assert_eq!(idx_final.unadmitted_keyed_in(collection.handle()), 0);

    // 6. Fresh reopen must agree identically with the incrementally settled index.
    let expected_claims: Vec<_> = idx_final
        .accepted_keyed_foundations_in(collection.handle())
        .copied()
        .collect();
    let expected_published = idx_final.published().clone();
    drop((idx0, idx_merge, idx_commits, idx_proof, idx_final));
    pile.flush().unwrap();
    pile.close().unwrap();

    let mut reopened = super::super::Pile::open_as_keyed(&path, root_key).unwrap();
    let idx_reopened = reopened.snapshot().unwrap().index(&scope).unwrap();
    let reopened_claims: Vec<_> = idx_reopened
        .accepted_keyed_foundations_in(collection.handle())
        .copied()
        .collect();
    assert_eq!(reopened_claims, expected_claims);
    assert_eq!(idx_reopened.published(), &expected_published);
    assert_eq!(idx_reopened.unadmitted_keyed_in(collection.handle()), 0);
    drop(idx_reopened);
    reopened.close().unwrap();
}

#[test]
fn held_index_skips_unrelated_blobs_and_local_merges_and_wakes_on_delta_and_awaited_proof_blobs() {
    use crate::blob::encodings::UnknownBlob;
    use crate::blob::{BlobEncoding, TryFromBlob};
    use crate::collection::covered::{KeyedReplayEvidence, KeyedSeedEvidence, RecordDelta};
    use crate::collection::held::HeldIndex;
    use crate::collection::{CollectionRead, CollectionRecord, CollectionRecordSelector};
    use crate::repo::pile::PileFileSnapshot;
    use crate::repo::{
        BlobStoreGet, BlobStoreList, CapabilityProofRead, StoreChanges, StoreDependencies,
        StoreSnapshot,
    };
    use anybytes::Bytes;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[derive(Default)]
    struct Counts {
        full_replay: AtomicUsize,
        full_seed: AtomicUsize,
        delta_seed: AtomicUsize,
        proofs_only: AtomicUsize,
        legacy_proofs: AtomicUsize,
    }

    impl Counts {
        fn reset(&self) {
            self.full_replay.store(0, Ordering::SeqCst);
            self.full_seed.store(0, Ordering::SeqCst);
            self.delta_seed.store(0, Ordering::SeqCst);
            self.proofs_only.store(0, Ordering::SeqCst);
            self.legacy_proofs.store(0, Ordering::SeqCst);
        }
    }

    #[derive(Clone)]
    struct CountingPileSnap {
        inner: PileFileSnapshot,
        counts: Arc<Counts>,
    }

    impl StoreSnapshot for CountingPileSnap {
        fn changes_since(&self, previous: &Self) -> StoreChanges {
            self.inner.changes_since(&previous.inner)
        }

        fn changes_for(&self, previous: &Self, deps: &StoreDependencies) -> StoreChanges {
            self.inner.changes_for(&previous.inner, deps)
        }
    }

    impl BlobStoreGet for CountingPileSnap {
        type GetError<E: std::error::Error + Send + Sync + 'static> =
            <PileFileSnapshot as BlobStoreGet>::GetError<E>;

        fn get<T, S>(
            &self,
            handle: Inline<Handle<S>>,
        ) -> Result<T, Self::GetError<<T as TryFromBlob<S>>::Error>>
        where
            S: BlobEncoding + 'static,
            T: TryFromBlob<S>,
            Handle<S>: crate::inline::InlineEncoding,
        {
            self.inner.get(handle)
        }
    }

    impl BlobStoreList for CountingPileSnap {
        type Iter<'a> = <PileFileSnapshot as BlobStoreList>::Iter<'a>;
        type Err = <PileFileSnapshot as BlobStoreList>::Err;

        fn blobs<'a>(&'a self) -> Self::Iter<'a> {
            self.inner.blobs()
        }

        fn contains_blob<S>(&self, handle: Inline<Handle<S>>) -> Result<bool, Self::Err>
        where
            S: BlobEncoding + 'static,
            Handle<S>: crate::inline::InlineEncoding,
        {
            self.inner.contains_blob(handle)
        }

        fn blobs_diff<'a>(&'a self, old: &Self) -> Self::Iter<'a> {
            self.inner.blobs_diff(&old.inner)
        }
    }

    impl CollectionRead for CountingPileSnap {
        type RecordsError = <PileFileSnapshot as CollectionRead>::RecordsError;
        type RecordIter<'a> = <PileFileSnapshot as CollectionRead>::RecordIter<'a>;

        fn records<'a>(&'a self) -> Result<Self::RecordIter<'a>, Self::RecordsError> {
            self.inner.records()
        }

        fn collections(&self) -> Result<Vec<CollectionHandle>, Self::RecordsError> {
            self.inner.collections()
        }

        fn select_records(
            &self,
            selectors: &BTreeSet<CollectionRecordSelector>,
        ) -> Result<Vec<CollectionRecord>, Self::RecordsError> {
            self.inner.select_records(selectors)
        }
    }

    impl CapabilityProofRead for CountingPileSnap {
        type ProofsError = <PileFileSnapshot as CapabilityProofRead>::ProofsError;
        type ProofIter<'a> = <PileFileSnapshot as CapabilityProofRead>::ProofIter<'a>;

        fn proofs<'a>(&'a self) -> Result<Self::ProofIter<'a>, Self::ProofsError> {
            self.counts.legacy_proofs.fetch_add(1, Ordering::SeqCst);
            self.inner.proofs()
        }
    }

    impl RecordDelta for CountingPileSnap {
        fn for_each_record_since(&self, since: Option<&Self>, each: &mut dyn FnMut(&CollectionRecord)) {
            self.inner
                .for_each_record_since(since.map(|s| &s.inner), each)
        }

        fn keyed_replay_collections(&self, before: Option<&Self>) -> Vec<CollectionHandle> {
            self.inner
                .keyed_replay_collections(before.map(|b| &b.inner))
        }

        fn keyed_record_collections(&self, before: &Self) -> Option<Vec<CollectionHandle>> {
            self.inner.keyed_record_collections(&before.inner)
        }

        fn keyed_seed_record_collections(&self, before: &Self) -> Option<Vec<CollectionHandle>> {
            self.inner.keyed_seed_record_collections(&before.inner)
        }

        fn keyed_replay_evidence(
            &self,
            collection: CollectionHandle,
        ) -> Result<KeyedReplayEvidence, Self::RecordsError> {
            self.counts.full_replay.fetch_add(1, Ordering::SeqCst);
            self.inner.keyed_replay_evidence(collection)
        }

        fn keyed_seed_evidence(
            &self,
            collection: CollectionHandle,
        ) -> Result<KeyedSeedEvidence, Self::RecordsError> {
            self.counts.full_seed.fetch_add(1, Ordering::SeqCst);
            self.inner.keyed_seed_evidence(collection)
        }

        fn keyed_replay_delta(
            &self,
            before: &Self,
            collection: CollectionHandle,
        ) -> Option<Result<KeyedReplayEvidence, Self::RecordsError>> {
            self.inner.keyed_replay_delta(&before.inner, collection)
        }

        fn keyed_seed_delta(
            &self,
            before: &Self,
            collection: CollectionHandle,
        ) -> Option<Result<KeyedSeedEvidence, Self::RecordsError>> {
            self.counts.delta_seed.fetch_add(1, Ordering::SeqCst);
            self.inner.keyed_seed_delta(&before.inner, collection)
        }

        fn keyed_proofs_for(
            &self,
            collection: CollectionHandle,
        ) -> Option<Result<Vec<KeyedCapabilityProof>, Self::RecordsError>> {
            self.counts.proofs_only.fetch_add(1, Ordering::SeqCst);
            self.inner.keyed_proofs_for(collection)
        }

        fn changed_blob_handles(&self, before: &Self) -> Option<Vec<[u8; 32]>> {
            self.inner.changed_blob_handles(&before.inner)
        }

        fn legacy_proofs_changed(&self, before: &Self) -> Option<bool> {
            self.inner.legacy_proofs_changed(&before.inner)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("held-keyed-incremental.pile");
    std::fs::File::create(&path).unwrap();

    let root = Signer::ml_dsa_44_from_seed(&[81; 32]).unwrap();
    let delegate = Signer::ml_dsa_44_from_seed(&[82; 32]).unwrap();
    let root_key = root.public_key().get_handle();

    let mut pile = super::super::Pile::open_as_keyed(&path, root_key).unwrap();
    let col_a = pile
        .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
            "held-keyed-a",
            quorum_binding(
                entity! { capability_action: ACTION_WRITE },
                [root.public_key()],
                1,
            )
            .unwrap(),
        ))
        .unwrap();
    let col_b = pile
        .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
            "held-keyed-b",
            quorum_binding(
                entity! { capability_action: ACTION_WRITE },
                [root.public_key()],
                1,
            )
            .unwrap(),
        ))
        .unwrap();
    let mut data_handles = Vec::new();
    for i in 0..MERGE_INPUTS {
        let c = pile
            .commit_keyed(
                col_a,
                &root,
                entity! { metadata::name: format!("a{i}") },
            )
            .unwrap();
        data_handles.push(c.data());
    }
    pile.commit_keyed(col_b, &root, entity! { metadata::name: "b0" })
        .unwrap();
    pile.flush().unwrap();

    let counts = Arc::new(Counts::default());
    let held: Arc<HeldIndex<CountingPileSnap>> = Arc::new(HeldIndex::default());
    held.track([col_a.handle(), col_b.handle()]);
    assert!(held.drive());
    let mut work = held.work();

    let observe_and_drain = |pile: &mut super::super::Pile,
                             held: &HeldIndex<CountingPileSnap>,
                             work: &mut crate::collection::held::HeldWork,
                             counts: &Arc<Counts>| {
        let snap = CountingPileSnap {
            inner: SnapshotSource::snapshot(&mut **pile).unwrap(),
            counts: counts.clone(),
        };
        let _ = held.observe(&snap, true);
        assert!(work.run_until_idle());
        held.observe(&snap, true)
    };

    // Initial build settles both collections once using seed-only evidence (never full replay).
    let v0 = observe_and_drain(&mut pile, &held, &mut work, &counts);
    assert!(v0.held(col_a.handle()).is_some());
    assert!(v0.held(col_b.handle()).is_some());
    assert_eq!(counts.full_replay.load(Ordering::SeqCst), 0);
    assert_eq!(counts.full_seed.load(Ordering::SeqCst), 2);
    assert_eq!(counts.legacy_proofs.load(Ordering::SeqCst), 1);

    // 1. Unrelated blob write wakes ZERO collections and does ZERO proof/claim work.
    counts.reset();
    pile.put::<UnknownBlob, _>(Blob::new(Bytes::from_source(b"unrelated-held-blob".to_vec())))
        .unwrap();
    let snap = CountingPileSnap {
        inner: SnapshotSource::snapshot(&mut *pile).unwrap(),
        counts: counts.clone(),
    };
    let _ = held.observe(&snap, true);
    assert!(work.run_until_idle());
    assert_eq!(counts.full_seed.load(Ordering::SeqCst), 0);
    assert_eq!(counts.delta_seed.load(Ordering::SeqCst), 0);
    assert_eq!(counts.proofs_only.load(Ordering::SeqCst), 0);
    assert_eq!(counts.legacy_proofs.load(Ordering::SeqCst), 0);

    // 2. Local keyed MERGE on col_a wakes ZERO collections.
    counts.reset();
    let inputs: [CollectionData; MERGE_INPUTS] =
        std::array::from_fn(|j| CollectionData::new(data_handles[j].raw));
    let merged_h = pile
        .put::<SimpleArchive, _>(TribleSet::new().to_blob())
        .unwrap();
    pile.merge_keyed(
        &root,
        col_a.handle(),
        inputs,
        CollectionData::new(merged_h.raw),
    )
    .unwrap();
    let snap_after_merge = CountingPileSnap {
        inner: SnapshotSource::snapshot(&mut *pile).unwrap(),
        counts: counts.clone(),
    };
    let _ = held.observe(&snap_after_merge, true);
    assert!(work.run_until_idle());
    assert_eq!(counts.full_seed.load(Ordering::SeqCst), 0);
    assert_eq!(counts.delta_seed.load(Ordering::SeqCst), 0);
    assert_eq!(counts.proofs_only.load(Ordering::SeqCst), 0);
    assert_eq!(counts.legacy_proofs.load(Ordering::SeqCst), 0);

    // 3. One new keyed COMMIT on col_a runs exactly 1 keyed_seed_delta (0 full_seed, 0 legacy).
    counts.reset();
    let c2 = pile
        .commit_keyed(col_a, &root, entity! { metadata::name: "a2" })
        .unwrap();
    let v2 = observe_and_drain(&mut pile, &held, &mut work, &counts);
    assert_eq!(counts.full_seed.load(Ordering::SeqCst), 0);
    assert_eq!(counts.delta_seed.load(Ordering::SeqCst), 1);
    assert_eq!(counts.proofs_only.load(Ordering::SeqCst), 0);
    assert_eq!(counts.legacy_proofs.load(Ordering::SeqCst), 0);
    assert!(v2.held(col_a.handle()).unwrap().has_prefix(&c2.data().raw));

    // 4. Keyed PROOF on col_b whose detached signature blob has NOT arrived yet:
    //    - initial delta sees proof fail verify_signatures, records awaited sig blob,
    //    - another unrelated blob wakes NOTHING,
    //    - landing the awaited sig blob wakes ONLY col_b via keyed_proofs_for (0 full_seed)
    //      and adds both proof key and sig blobs to held(col_b).
    pile.put::<SigningPublicKey, _>(delegate.public_key())
        .unwrap();
    let (proof_b, proof_b_sig) = KeyedCapabilityProof::new(
        col_b.handle().into(),
        &root,
        write_capability(),
        delegate.public_key().get_handle(),
    )
    .unwrap();
    let sig_raw = proof_b_sig.get_handle().raw;
    let del_key_raw = delegate.public_key().get_handle().raw;
    (*pile).append_successor_body(proof_b.as_bytes()).unwrap();

    counts.reset();
    let v3 = observe_and_drain(&mut pile, &held, &mut work, &counts);
    assert_eq!(counts.full_seed.load(Ordering::SeqCst), 0);
    assert_eq!(counts.delta_seed.load(Ordering::SeqCst), 1);
    assert!(!v3.held(col_b.handle()).unwrap().has_prefix(&sig_raw));

    // Unrelated blob while col_b awaits sig_raw still wakes NOTHING.
    counts.reset();
    pile.put::<UnknownBlob, _>(Blob::new(Bytes::from_source(
        b"unrelated-while-awaiting-proof-blob".to_vec(),
    )))
    .unwrap();
    let snap_unrel = CountingPileSnap {
        inner: SnapshotSource::snapshot(&mut *pile).unwrap(),
        counts: counts.clone(),
    };
    let _ = held.observe(&snap_unrel, true);
    assert!(work.run_until_idle());
    assert_eq!(counts.delta_seed.load(Ordering::SeqCst), 0);
    assert_eq!(counts.proofs_only.load(Ordering::SeqCst), 0);

    // Landing the awaited signature blob wakes col_b and admits its proof seeds.
    counts.reset();
    pile.put::<SigningSignature, _>(proof_b_sig).unwrap();
    let v4 = observe_and_drain(&mut pile, &held, &mut work, &counts);
    assert_eq!(counts.full_seed.load(Ordering::SeqCst), 0);
    assert_eq!(counts.proofs_only.load(Ordering::SeqCst), 1);
    assert_eq!(counts.legacy_proofs.load(Ordering::SeqCst), 0);
    let held_b = v4.held(col_b.handle()).unwrap();
    assert!(held_b.has_prefix(&sig_raw));
    assert!(held_b.has_prefix(&del_key_raw));

    drop((v0, v2, v3, v4, snap, snap_after_merge, snap_unrel, held, work));
    pile.close().unwrap();
}

/// Regression for Pisib's concurrent-arrival review (`8f95e9dd`): if a detached
/// proof signature blob `X` is observed in `S+X` WHILE `proof_seeds` is running
/// unlocked against `S` (before `awaited_proof_blobs` records `X`), `apply_judgement`
/// must detect that `X` changed in `S..fed` and re-queue `col` without needing
/// any further writes.
#[test]
fn held_index_does_not_lose_detached_proof_blob_observed_during_unlocked_judgement() {
    use crate::collection::covered::{KeyedReplayEvidence, KeyedSeedEvidence, RecordDelta};
    use crate::collection::held::HeldIndex;
    use crate::collection::{CollectionRead, CollectionRecord, CollectionRecordSelector};
    use crate::repo::pile::PileFileSnapshot;
    use crate::repo::{
        BlobStoreGet, BlobStoreList, CapabilityProofRead, StoreChanges, StoreDependencies,
        StoreSnapshot,
    };
    use std::sync::{Arc, Condvar, Mutex};

    struct Hook {
        armed: Mutex<bool>,
        entered: Mutex<bool>,
        released: Mutex<bool>,
        cvar: Condvar,
    }

    impl Hook {
        fn new() -> Self {
            Self {
                armed: Mutex::new(false),
                entered: Mutex::new(false),
                released: Mutex::new(false),
                cvar: Condvar::new(),
            }
        }
        fn arm(&self) {
            *self.armed.lock().unwrap() = true;
        }
        fn pause_if_armed(&self) {
            let mut armed = self.armed.lock().unwrap();
            if !*armed {
                return;
            }
            *armed = false;
            drop(armed);
            *self.entered.lock().unwrap() = true;
            self.cvar.notify_all();
            let mut released = self.released.lock().unwrap();
            while !*released {
                released = self.cvar.wait(released).unwrap();
            }
        }
        fn wait_until_entered(&self) {
            let mut entered = self.entered.lock().unwrap();
            while !*entered {
                entered = self.cvar.wait(entered).unwrap();
            }
        }
        fn release(&self) {
            *self.released.lock().unwrap() = true;
            self.cvar.notify_all();
        }
    }

    #[derive(Clone)]
    struct PausingPileSnap {
        inner: PileFileSnapshot,
        hook: Arc<Hook>,
    }

    impl StoreSnapshot for PausingPileSnap {
        fn changes_since(&self, previous: &Self) -> StoreChanges {
            self.inner.changes_since(&previous.inner)
        }
        fn changes_for(&self, previous: &Self, deps: &StoreDependencies) -> StoreChanges {
            self.inner.changes_for(&previous.inner, deps)
        }
    }
    impl BlobStoreGet for PausingPileSnap {
        type GetError<E: std::error::Error + Send + Sync + 'static> =
            <PileFileSnapshot as BlobStoreGet>::GetError<E>;
        fn get<T, S>(
            &self,
            handle: Inline<Handle<S>>,
        ) -> Result<T, Self::GetError<<T as crate::blob::TryFromBlob<S>>::Error>>
        where
            S: crate::blob::BlobEncoding + 'static,
            T: crate::blob::TryFromBlob<S>,
            Handle<S>: crate::inline::InlineEncoding,
        {
            self.inner.get(handle)
        }
    }
    impl BlobStoreList for PausingPileSnap {
        type Iter<'a> = <PileFileSnapshot as BlobStoreList>::Iter<'a>;
        type Err = <PileFileSnapshot as BlobStoreList>::Err;
        fn blobs<'a>(&'a self) -> Self::Iter<'a> {
            self.inner.blobs()
        }
        fn contains_blob<S>(&self, handle: Inline<Handle<S>>) -> Result<bool, Self::Err>
        where
            S: crate::blob::BlobEncoding + 'static,
            Handle<S>: crate::inline::InlineEncoding,
        {
            self.inner.contains_blob(handle)
        }
        fn blobs_diff<'a>(&'a self, old: &Self) -> Self::Iter<'a> {
            self.inner.blobs_diff(&old.inner)
        }
    }
    impl CollectionRead for PausingPileSnap {
        type RecordsError = <PileFileSnapshot as CollectionRead>::RecordsError;
        type RecordIter<'a> = <PileFileSnapshot as CollectionRead>::RecordIter<'a>;
        fn records<'a>(&'a self) -> Result<Self::RecordIter<'a>, Self::RecordsError> {
            self.inner.records()
        }
        fn collections(&self) -> Result<Vec<CollectionHandle>, Self::RecordsError> {
            self.inner.collections()
        }
        fn select_records(
            &self,
            selectors: &BTreeSet<CollectionRecordSelector>,
        ) -> Result<Vec<CollectionRecord>, Self::RecordsError> {
            self.inner.select_records(selectors)
        }
    }
    impl CapabilityProofRead for PausingPileSnap {
        type ProofsError = <PileFileSnapshot as CapabilityProofRead>::ProofsError;
        type ProofIter<'a> = <PileFileSnapshot as CapabilityProofRead>::ProofIter<'a>;
        fn proofs<'a>(&'a self) -> Result<Self::ProofIter<'a>, Self::ProofsError> {
            self.inner.proofs()
        }
    }
    impl RecordDelta for PausingPileSnap {
        fn for_each_record_since(&self, since: Option<&Self>, each: &mut dyn FnMut(&CollectionRecord)) {
            self.inner
                .for_each_record_since(since.map(|s| &s.inner), each)
        }
        fn keyed_replay_collections(&self, before: Option<&Self>) -> Vec<CollectionHandle> {
            self.inner.keyed_replay_collections(before.map(|b| &b.inner))
        }
        fn keyed_record_collections(&self, before: &Self) -> Option<Vec<CollectionHandle>> {
            self.inner.keyed_record_collections(&before.inner)
        }
        fn keyed_seed_record_collections(&self, before: &Self) -> Option<Vec<CollectionHandle>> {
            self.inner.keyed_seed_record_collections(&before.inner)
        }
        fn keyed_replay_evidence(
            &self,
            collection: CollectionHandle,
        ) -> Result<KeyedReplayEvidence, Self::RecordsError> {
            self.inner.keyed_replay_evidence(collection)
        }
        fn keyed_seed_evidence(
            &self,
            collection: CollectionHandle,
        ) -> Result<KeyedSeedEvidence, Self::RecordsError> {
            self.inner.keyed_seed_evidence(collection)
        }
        fn keyed_replay_delta(
            &self,
            before: &Self,
            collection: CollectionHandle,
        ) -> Option<Result<KeyedReplayEvidence, Self::RecordsError>> {
            self.inner.keyed_replay_delta(&before.inner, collection)
        }
        fn keyed_seed_delta(
            &self,
            before: &Self,
            collection: CollectionHandle,
        ) -> Option<Result<KeyedSeedEvidence, Self::RecordsError>> {
            self.hook.pause_if_armed();
            self.inner.keyed_seed_delta(&before.inner, collection)
        }
        fn keyed_proofs_for(
            &self,
            collection: CollectionHandle,
        ) -> Option<Result<Vec<KeyedCapabilityProof>, Self::RecordsError>> {
            self.inner.keyed_proofs_for(collection)
        }
        fn changed_blob_handles(&self, before: &Self) -> Option<Vec<[u8; 32]>> {
            self.inner.changed_blob_handles(&before.inner)
        }
        fn legacy_proofs_changed(&self, before: &Self) -> Option<bool> {
            self.inner.legacy_proofs_changed(&before.inner)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("held-concurrent-proof.pile");
    std::fs::File::create(&path).unwrap();

    let root = Signer::ml_dsa_44_from_seed(&[85; 32]).unwrap();
    let delegate = Signer::ml_dsa_44_from_seed(&[86; 32]).unwrap();
    let root_key = root.public_key().get_handle();

    let mut pile = super::super::Pile::open_as_keyed(&path, root_key).unwrap();
    let col = pile
        .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
            "held-concurrent-proof",
            quorum_binding(
                entity! { capability_action: ACTION_WRITE },
                [root.public_key()],
                1,
            )
            .unwrap(),
        ))
        .unwrap();
    pile.commit_keyed(col, &root, entity! { metadata::name: "init" })
        .unwrap();
    pile.put::<SigningPublicKey, _>(delegate.public_key())
        .unwrap();

    let hook = Arc::new(Hook::new());
    let held: Arc<HeldIndex<PausingPileSnap>> = Arc::new(HeldIndex::default());
    held.track([col.handle()]);
    assert!(held.drive());
    let mut work = held.work();

    let s0 = PausingPileSnap {
        inner: SnapshotSource::snapshot(&mut *pile).unwrap(),
        hook: hook.clone(),
    };
    let _ = held.observe(&s0, true);
    assert!(work.run_until_idle());

    // Append proof P without its detached signature blob X yet.
    let (proof, proof_sig) = KeyedCapabilityProof::new(
        col.handle().into(),
        &root,
        write_capability(),
        delegate.public_key().get_handle(),
    )
    .unwrap();
    let sig_raw = proof_sig.get_handle().raw;
    let del_raw = delegate.public_key().get_handle().raw;
    (*pile).append_successor_body(proof.as_bytes()).unwrap();
    let s_proof = PausingPileSnap {
        inner: SnapshotSource::snapshot(&mut *pile).unwrap(),
        hook: hook.clone(),
    };
    let _ = held.observe(&s_proof, true);

    // Pause the driver inside unlocked `proof_seeds` on `s_proof`.
    hook.arm();
    let driver = std::thread::spawn(move || {
        assert!(work.run_until_idle());
        work
    });
    hook.wait_until_entered();

    // While `proof_seeds(s_proof)` is paused before `apply_judgement`, land X
    // and observe `s_proof + X` (before `awaited_proof_blobs` contains X!).
    pile.put::<SigningSignature, _>(proof_sig).unwrap();
    let s_with_sig = PausingPileSnap {
        inner: SnapshotSource::snapshot(&mut *pile).unwrap(),
        hook: hook.clone(),
    };
    let _ = held.observe(&s_with_sig, true);

    // Resume the driver with ZERO further writes or observes; `apply_judgement`
    // must notice X changed in `s_proof..s_with_sig`, re-queue, and admit P's seeds.
    hook.release();
    let work = driver.join().unwrap();
    let final_view = held.observe(&s_with_sig, true);
    let held_set = final_view.held(col.handle()).expect("collection built");
    assert!(
        held_set.has_prefix(&sig_raw),
        "concurrently observed detached signature blob must not be lost"
    );
    assert!(
        held_set.has_prefix(&del_raw),
        "delegate key blob referenced by P must join held"
    );

    drop((s0, s_proof, s_with_sig, final_view, held, work));
    pile.close().unwrap();
}

#[test]
fn covered_changes_for_is_o1_on_settled_keyed_collection_across_many_unrelated_blobs() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use anybytes::Bytes;
    use crate::blob::encodings::UnknownBlob;
    use crate::blob::Blob;
    use crate::collection::covered::{Covered, RecordDelta};
    use crate::repo::{
        BlobStoreList, CollectionRecordSelector, SnapshotSource, StoreChanges, StoreDependencies,
        StoreSnapshot,
    };

    #[derive(Default)]
    struct Counts {
        blobs_diff: AtomicUsize,
        changed_blob_handles: AtomicUsize,
        keyed_record_collections: AtomicUsize,
        keyed_collection_records_changed: AtomicUsize,
    }

    #[derive(Clone)]
    struct CountingSnap {
        inner: PileFileSnapshot,
        counts: Arc<Counts>,
    }

    impl crate::repo::BlobStoreGet for CountingSnap {
        type GetError<E: std::error::Error + Send + Sync + 'static> =
            <PileFileSnapshot as crate::repo::BlobStoreGet>::GetError<E>;
        fn get<V, S>(
            &self,
            handle: Inline<Handle<S>>,
        ) -> Result<V, Self::GetError<<V as crate::blob::TryFromBlob<S>>::Error>>
        where
            S: crate::blob::BlobEncoding + 'static,
            V: crate::blob::TryFromBlob<S>,
            Handle<S>: crate::inline::InlineEncoding,
        {
            self.inner.get(handle)
        }
    }

    impl crate::repo::BlobStoreMeta for CountingSnap {
        type MetaError = <PileFileSnapshot as crate::repo::BlobStoreMeta>::MetaError;
        fn metadata<S: crate::blob::BlobEncoding + 'static>(
            &self,
            handle: Inline<Handle<S>>,
        ) -> Result<Option<crate::repo::BlobMetadata>, Self::MetaError>
        where
            Handle<S>: crate::inline::InlineEncoding,
        {
            self.inner.metadata(handle)
        }
    }

    impl BlobStoreList for CountingSnap {
        type Iter<'a> = <PileFileSnapshot as BlobStoreList>::Iter<'a>;
        type Err = <PileFileSnapshot as BlobStoreList>::Err;
        fn blobs<'a>(&'a self) -> Self::Iter<'a> {
            self.inner.blobs()
        }
        fn blobs_diff<'a>(&'a self, previous: &Self) -> Self::Iter<'a> {
            self.counts.blobs_diff.fetch_add(1, Ordering::Relaxed);
            self.inner.blobs_diff(&previous.inner)
        }
    }

    impl crate::repo::CollectionRead for CountingSnap {
        type RecordsError = <PileFileSnapshot as crate::repo::CollectionRead>::RecordsError;
        type RecordIter<'a> = <PileFileSnapshot as crate::repo::CollectionRead>::RecordIter<'a>;
        fn records<'a>(&'a self) -> Result<Self::RecordIter<'a>, Self::RecordsError> {
            self.inner.records()
        }
        fn collections(&self) -> Result<Vec<CollectionHandle>, Self::RecordsError> {
            self.inner.collections()
        }
    }

    impl crate::repo::CapabilityProofRead for CountingSnap {
        type ProofsError = <PileFileSnapshot as crate::repo::CapabilityProofRead>::ProofsError;
        type ProofIter<'a> = <PileFileSnapshot as crate::repo::CapabilityProofRead>::ProofIter<'a>;
        fn proofs<'a>(&'a self) -> Result<Self::ProofIter<'a>, Self::ProofsError> {
            self.inner.proofs()
        }
    }

    impl crate::repo::WantRead for CountingSnap {
        type WantsError = <PileFileSnapshot as crate::repo::WantRead>::WantsError;
        type WantIter<'a> = <PileFileSnapshot as crate::repo::WantRead>::WantIter<'a>;
        fn wants<'a>(&'a self) -> Result<Self::WantIter<'a>, Self::WantsError> {
            self.inner.wants()
        }
    }

    impl crate::repo::KeyedCommitRead for CountingSnap {
        type KeyedCommitsError =
            <PileFileSnapshot as crate::repo::KeyedCommitRead>::KeyedCommitsError;
        fn keyed_foundations(
            &self,
            collection: CollectionHandle,
        ) -> Result<Vec<crate::collection::KeyedFoundation>, Self::KeyedCommitsError> {
            self.inner.keyed_foundations(collection)
        }
        fn keyed_foundation_changes(
            &self,
            previous: &Self,
            collection: CollectionHandle,
        ) -> Result<crate::repo::KeyedFoundationChanges, Self::KeyedCommitsError> {
            self.inner
                .keyed_foundation_changes(&previous.inner, collection)
        }
        fn keyed_foundation_collections(
            &self,
        ) -> Result<Vec<CollectionHandle>, Self::KeyedCommitsError> {
            self.inner.keyed_foundation_collections()
        }
    }

    impl crate::repo::KeyedProofRead for CountingSnap {
        type KeyedProofsError = <PileFileSnapshot as crate::repo::KeyedProofRead>::KeyedProofsError;
        fn keyed_proofs(
            &self,
            resource: crate::capability::CapabilityResource,
        ) -> Result<Vec<KeyedCapabilityProof>, Self::KeyedProofsError> {
            self.inner.keyed_proofs(resource)
        }
        fn keyed_proof_resources(
            &self,
        ) -> Result<Vec<crate::capability::CapabilityResource>, Self::KeyedProofsError> {
            self.inner.keyed_proof_resources()
        }
    }

    impl StoreSnapshot for CountingSnap {
        fn changes_since(&self, previous: &Self) -> StoreChanges {
            self.inner.changes_since(&previous.inner)
        }
        fn changes_for(&self, previous: &Self, deps: &StoreDependencies) -> StoreChanges {
            self.inner.changes_for(&previous.inner, deps)
        }
    }

    impl RecordDelta for CountingSnap {
        fn for_each_record_since(
            &self,
            since: Option<&Self>,
            each: &mut dyn FnMut(&crate::collection::CollectionRecord),
        ) {
            self.inner
                .for_each_record_since(since.map(|s| &s.inner), each)
        }
        fn keyed_replay_collections(&self, before: Option<&Self>) -> Vec<CollectionHandle> {
            self.inner
                .keyed_replay_collections(before.map(|b| &b.inner))
        }
        fn keyed_record_collections(&self, before: &Self) -> Option<Vec<CollectionHandle>> {
            self.counts
                .keyed_record_collections
                .fetch_add(1, Ordering::Relaxed);
            self.inner.keyed_record_collections(&before.inner)
        }
        fn keyed_replay_evidence(
            &self,
            collection: CollectionHandle,
        ) -> Result<crate::collection::covered::KeyedReplayEvidence, Self::RecordsError> {
            self.inner.keyed_replay_evidence(collection)
        }
        fn keyed_replay_delta(
            &self,
            before: &Self,
            collection: CollectionHandle,
        ) -> Option<Result<crate::collection::covered::KeyedReplayEvidence, Self::RecordsError>>
        {
            self.inner.keyed_replay_delta(&before.inner, collection)
        }
        fn keyed_proofs_for(
            &self,
            collection: CollectionHandle,
        ) -> Option<Result<Vec<KeyedCapabilityProof>, Self::RecordsError>> {
            self.inner.keyed_proofs_for(collection)
        }
        fn changed_blob_handles(&self, before: &Self) -> Option<Vec<[u8; 32]>> {
            self.counts
                .changed_blob_handles
                .fetch_add(1, Ordering::Relaxed);
            self.inner.changed_blob_handles(&before.inner)
        }
        fn legacy_proofs_changed(&self, before: &Self) -> Option<bool> {
            self.inner.legacy_proofs_changed(&before.inner)
        }
        fn keyed_collection_records_changed(
            &self,
            before: &Self,
            collection: CollectionHandle,
        ) -> Option<bool> {
            self.counts
                .keyed_collection_records_changed
                .fetch_add(1, Ordering::Relaxed);
            self.inner
                .keyed_collection_records_changed(&before.inner, collection)
        }
        fn blobs_monotone_since(&self, before: &Self) -> bool {
            self.inner.blobs_monotone_since(&before.inner)
        }
    }

    struct CountingStore {
        pile: PileFile,
        counts: Arc<Counts>,
    }

    impl SnapshotSource for CountingStore {
        type Snapshot = CountingSnap;
        type SnapshotError = crate::repo::pile::ReadError;
        fn snapshot(&mut self) -> Result<Self::Snapshot, Self::SnapshotError> {
            Ok(CountingSnap {
                inner: self.pile.snapshot()?,
                counts: self.counts.clone(),
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("o1-changes-for.pile");
    std::fs::File::create(&path).unwrap();

    let signer = Signer::ml_dsa_44_from_seed(&[91; 32]).unwrap();
    let key_handle = signer.public_key().get_handle();
    let counts = Arc::new(Counts::default());
    let mut pile_file = PileFile::open(&path).unwrap();
    let col = pile_file
        .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
            "o1-settled",
            quorum_binding(
                entity! { capability_action: ACTION_WRITE },
                [signer.public_key()],
                1,
            )
            .unwrap(),
        ))
        .unwrap();
    pile_file
        .commit_keyed(col, &signer, entity! { metadata::name: "seed" })
        .unwrap();

    let mut covered = Covered::with_keyed_host(
        CountingStore {
            pile: pile_file,
            counts: counts.clone(),
        },
        key_handle,
    );
    let settled_snap = covered.snapshot().unwrap();
    // Settle `col` inside `settled_snap`'s memo.
    assert_eq!(settled_snap.collection(col).unwrap().support().unwrap().len(), 1);

    // Append 500 unrelated blobs to simulate a long quiet window with busy peers.
    for i in 0u32..500 {
        let payload = format!("unrelated-blob-{i:04}").into_bytes();
        covered
            .pile
            .put::<UnknownBlob, _>(Blob::new(Bytes::from_source(payload)))
            .unwrap();
    }
    let later_snap = covered.snapshot().unwrap();
    assert!(later_snap.blobs_monotone_since(&settled_snap));
    assert!(!settled_snap.blobs_monotone_since(&later_snap));

    // Reset counters before the quiet `changes_for` check.
    counts.blobs_diff.store(0, Ordering::Relaxed);
    counts.changed_blob_handles.store(0, Ordering::Relaxed);
    counts.keyed_record_collections.store(0, Ordering::Relaxed);
    counts
        .keyed_collection_records_changed
        .store(0, Ordering::Relaxed);

    let mut deps = StoreDependencies::default();
    deps.records
        .insert(CollectionRecordSelector::Collection(col.handle()));
    assert_eq!(later_snap.changes_for(&settled_snap, &deps), StoreChanges::NONE);
    assert_eq!(
        counts.blobs_diff.load(Ordering::Relaxed),
        0,
        "append-only monotone pile must not run reverse blobs_diff"
    );
    assert_eq!(
        counts.changed_blob_handles.load(Ordering::Relaxed),
        0,
        "quiet changes_for must not allocate or walk all changed_blob_handles"
    );
    assert_eq!(
        counts.keyed_record_collections.load(Ordering::Relaxed),
        0,
        "quiet changes_for must use O(1) keyed_collection_records_changed, not enumerate all collections"
    );
    assert_eq!(
        counts.keyed_collection_records_changed.load(Ordering::Relaxed),
        1
    );

    // Positive control 1: a new keyed commit on `col` wakes COLLECTION_RECORDS.
    covered
        .pile
        .commit_keyed(col, &signer, entity! { metadata::name: "after-quiet" })
        .unwrap();
    let after_commit = covered.snapshot().unwrap();
    assert!(
        after_commit
            .changes_for(&settled_snap, &deps)
            .contains(StoreChanges::COLLECTION_RECORDS)
    );

    // Positive control 2: an awaited missing signature blob arriving later wakes BLOBS.
    let data_h = covered
        .pile
        .put::<SimpleArchive, _>(entity! { metadata::name: "late-sig" }.facts().clone())
        .unwrap();
    let meta_h = covered
        .pile
        .put::<SimpleArchive, _>(TribleSet::new())
        .unwrap();
    let (late_commit, _pk, late_sig) = KeyedCommit::sign(
        &signer,
        col.handle(),
        Handle::<SimpleArchive>::to_hash(data_h),
        meta_h,
    )
    .unwrap();
    covered
        .pile
        .append_successor_body(&late_commit.to_bytes())
        .unwrap();
    let awaiting_snap = covered.snapshot().unwrap();
    let _ = awaiting_snap.collection(col).unwrap();
    covered
        .pile
        .put::<SigningSignature, _>(late_sig)
        .unwrap();
    let repaired_snap = covered.snapshot().unwrap();
    assert!(
        repaired_snap
            .changes_for(&awaiting_snap, &deps)
            .contains(StoreChanges::BLOBS),
        "awaited signature arrival must still wake BLOBS via O(K_awaited) shares_prefix"
    );

    drop((settled_snap, later_snap, after_commit, awaiting_snap, repaired_snap));
    covered.into_inner().pile.close().unwrap();
}

#[test]
fn keyed_foundation_changes_decodes_only_new_frames_and_rebuilds_across_origins() {
    use crate::collection::{
        CollectionRecordSelector, KeyedCommit, KeyedDerive, KeyedFoundation, SourceLocator,
    };
    use crate::repo::{KeyedCommitRead, KeyedFoundationChanges, ObservedStore};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keyed-delta.pile");
    std::fs::File::create(&path).unwrap();
    let signer = Signer::ml_dsa_44_from_seed(&[171; 32]).unwrap();
    let col = CollectionHandle::new([0xA1; 32]);
    let other = CollectionHandle::new([0xB2; 32]);

    let mut pile = PileFile::open(&path).unwrap();
    for i in 0..10u8 {
        let (commit, _, _) = KeyedCommit::sign(
            &signer,
            col,
            Inline::new([i.wrapping_add(1); 32]),
            Inline::new([i.wrapping_add(20); 32]),
        )
        .unwrap();
        pile.append_successor_body(&commit.to_bytes()).unwrap();
    }
    for i in 0..2u8 {
        let (derive, _, _) = KeyedDerive::sign(
            &signer,
            col,
            SourceLocator::from_raw([i.wrapping_add(40); 32]),
            Inline::new([i.wrapping_add(50); 32]),
        )
        .unwrap();
        pile.append_successor_body(&derive.to_bytes()).unwrap();
    }
    let before = pile.snapshot().unwrap();

    // Unrelated collection commit: zero body visits for `col`, and ObservedStore
    // still records Foundations(col) on an empty delta.
    let (other_commit, _, _) = KeyedCommit::sign(
        &signer,
        other,
        Inline::new([0x90; 32]),
        Inline::new([0x91; 32]),
    )
    .unwrap();
    pile.append_successor_body(&other_commit.to_bytes())
        .unwrap();
    let after_other = pile.snapshot().unwrap();

    super::KEYED_BODY_VISITS.with(|c| c.set(0));
    let observed_now = ObservedStore::new(after_other.clone());
    let observed_before = ObservedStore::new(before.clone());
    let unchanged = observed_now
        .keyed_foundation_changes(&observed_before, col)
        .unwrap();
    assert_eq!(unchanged, KeyedFoundationChanges::Append(Vec::new()));
    assert_eq!(
        super::KEYED_BODY_VISITS.with(|c| c.get()),
        0,
        "unrelated collection commit must decode zero keyed frames"
    );
    assert!(
        observed_now
            .dependencies()
            .records
            .contains(&CollectionRecordSelector::Foundations(col)),
        "ObservedStore must record Foundations(col) even on an empty delta"
    );

    // Appending one new keyed commit on `col` decodes ONLY that 1 frame,
    // never any of the 12 earlier frames.
    let (new_commit, _, _) = KeyedCommit::sign(
        &signer,
        col,
        Inline::new([0xF1; 32]),
        Inline::new([0xF2; 32]),
    )
    .unwrap();
    pile.append_successor_body(&new_commit.to_bytes()).unwrap();
    let after_col = pile.snapshot().unwrap();

    super::KEYED_BODY_VISITS.with(|c| c.set(0));
    let appended = after_col
        .keyed_foundation_changes(&after_other, col)
        .unwrap();
    assert_eq!(
        appended,
        KeyedFoundationChanges::Append(vec![KeyedFoundation::Commit(new_commit)])
    );
    assert_eq!(
        super::KEYED_BODY_VISITS.with(|c| c.get()),
        1,
        "single keyed commit append must decode only the 1 new frame, not all 13"
    );

    // Reopened pile has a distinct record_origin and must request Rebuild
    // without touching frame bodies.
    let mut reopened = PileFile::open(&path).unwrap();
    let reopened_snap = reopened.snapshot().unwrap();
    super::KEYED_BODY_VISITS.with(|c| c.set(0));
    let rebuilt = reopened_snap
        .keyed_foundation_changes(&after_col, col)
        .unwrap();
    assert_eq!(rebuilt, KeyedFoundationChanges::Rebuild);
    assert_eq!(super::KEYED_BODY_VISITS.with(|c| c.get()), 0);

    drop((before, after_other, after_col, reopened_snap));
    reopened.close().unwrap();
    pile.close().unwrap();
}

#[derive(Default)]
struct KeyedWakeCounts {
    full_replays: std::sync::Mutex<std::collections::BTreeMap<CollectionHandle, usize>>,
    proofs_for: std::sync::Mutex<std::collections::BTreeMap<CollectionHandle, usize>>,
    blob_gets: std::sync::Mutex<std::collections::BTreeMap<[u8; 32], usize>>,
}

impl KeyedWakeCounts {
    fn reset(&self) {
        self.full_replays.lock().unwrap().clear();
        self.proofs_for.lock().unwrap().clear();
        self.blob_gets.lock().unwrap().clear();
    }
    fn full_replays_of(&self, c: CollectionHandle) -> usize {
        self.full_replays.lock().unwrap().get(&c).copied().unwrap_or(0)
    }
    fn proofs_for_of(&self, c: CollectionHandle) -> usize {
        self.proofs_for.lock().unwrap().get(&c).copied().unwrap_or(0)
    }
    fn blob_gets_of(&self, raw: [u8; 32]) -> usize {
        self.blob_gets.lock().unwrap().get(&raw).copied().unwrap_or(0)
    }
}

#[derive(Clone)]
struct KeyedWakeSnap {
    inner: super::super::PileFileSnapshot,
    counts: std::sync::Arc<KeyedWakeCounts>,
    disable_changed_blobs: bool,
    disable_proofs_for: bool,
}

struct KeyedWakeSource {
    pile: std::sync::Arc<std::sync::Mutex<PileFile>>,
    counts: std::sync::Arc<KeyedWakeCounts>,
    disable_changed_blobs: bool,
    disable_proofs_for: bool,
}

impl crate::repo::SnapshotSource for KeyedWakeSource {
    type Snapshot = KeyedWakeSnap;
    type SnapshotError = <PileFile as crate::repo::SnapshotSource>::SnapshotError;

    fn snapshot(&mut self) -> Result<Self::Snapshot, Self::SnapshotError> {
        let inner = self.pile.lock().unwrap().snapshot()?;
        Ok(KeyedWakeSnap {
            inner,
            counts: std::sync::Arc::clone(&self.counts),
            disable_changed_blobs: self.disable_changed_blobs,
            disable_proofs_for: self.disable_proofs_for,
        })
    }
}

impl crate::repo::StoreSnapshot for KeyedWakeSnap {
    fn changes_since(&self, previous: &Self) -> crate::repo::StoreChanges {
        self.inner.changes_since(&previous.inner)
    }
    fn changes_for(
        &self,
        previous: &Self,
        deps: &crate::repo::StoreDependencies,
    ) -> crate::repo::StoreChanges {
        self.inner.changes_for(&previous.inner, deps)
    }
}

impl crate::repo::BlobStoreGet for KeyedWakeSnap {
    type GetError<E: std::error::Error + Send + Sync + 'static> =
        <super::super::PileFileSnapshot as crate::repo::BlobStoreGet>::GetError<E>;

    fn get<T, S>(
        &self,
        handle: Inline<Handle<S>>,
    ) -> Result<T, Self::GetError<<T as crate::blob::TryFromBlob<S>>::Error>>
    where
        S: crate::blob::BlobEncoding + 'static,
        T: crate::blob::TryFromBlob<S>,
        Handle<S>: crate::inline::InlineEncoding,
    {
        *self
            .counts
            .blob_gets
            .lock()
            .unwrap()
            .entry(handle.raw)
            .or_insert(0) += 1;
        self.inner.get(handle)
    }
}

impl crate::repo::BlobStoreList for KeyedWakeSnap {
    type Err = <super::super::PileFileSnapshot as crate::repo::BlobStoreList>::Err;
    type Iter<'a> = <super::super::PileFileSnapshot as crate::repo::BlobStoreList>::Iter<'a>;

    fn blobs<'a>(&'a self) -> Self::Iter<'a> {
        self.inner.blobs()
    }
    fn contains_blob<S>(&self, handle: Inline<Handle<S>>) -> Result<bool, Self::Err>
    where
        S: crate::blob::BlobEncoding + 'static,
        Handle<S>: crate::inline::InlineEncoding,
    {
        self.inner.contains_blob(handle)
    }
    fn blobs_diff<'a>(&'a self, old: &Self) -> Self::Iter<'a> {
        self.inner.blobs_diff(&old.inner)
    }
}

impl crate::collection::CollectionRead for KeyedWakeSnap {
    type RecordsError =
        <super::super::PileFileSnapshot as crate::collection::CollectionRead>::RecordsError;
    type RecordIter<'a> =
        <super::super::PileFileSnapshot as crate::collection::CollectionRead>::RecordIter<'a>;

    fn records<'a>(&'a self) -> Result<Self::RecordIter<'a>, Self::RecordsError> {
        self.inner.records()
    }
    fn collections(&self) -> Result<Vec<CollectionHandle>, Self::RecordsError> {
        self.inner.collections()
    }
    fn select_records(
        &self,
        selectors: &BTreeSet<crate::collection::CollectionRecordSelector>,
    ) -> Result<Vec<crate::collection::CollectionRecord>, Self::RecordsError> {
        self.inner.select_records(selectors)
    }
}

impl crate::repo::CapabilityProofRead for KeyedWakeSnap {
    type ProofsError =
        <super::super::PileFileSnapshot as crate::repo::CapabilityProofRead>::ProofsError;
    type ProofIter<'a> =
        <super::super::PileFileSnapshot as crate::repo::CapabilityProofRead>::ProofIter<'a>;

    fn proofs<'a>(&'a self) -> Result<Self::ProofIter<'a>, Self::ProofsError> {
        self.inner.proofs()
    }
}

impl crate::collection::covered::RecordDelta for KeyedWakeSnap {
    fn for_each_record_since(
        &self,
        since: Option<&Self>,
        each: &mut dyn FnMut(&crate::collection::CollectionRecord),
    ) {
        self.inner
            .for_each_record_since(since.map(|s| &s.inner), each)
    }
    fn keyed_replay_collections(&self, before: Option<&Self>) -> Vec<CollectionHandle> {
        self.inner
            .keyed_replay_collections(before.map(|b| &b.inner))
    }
    fn keyed_record_collections(&self, before: &Self) -> Option<Vec<CollectionHandle>> {
        self.inner.keyed_record_collections(&before.inner)
    }
    fn keyed_seed_record_collections(&self, before: &Self) -> Option<Vec<CollectionHandle>> {
        self.inner.keyed_seed_record_collections(&before.inner)
    }
    fn keyed_replay_evidence(
        &self,
        collection: CollectionHandle,
    ) -> Result<crate::collection::covered::KeyedReplayEvidence, Self::RecordsError> {
        *self
            .counts
            .full_replays
            .lock()
            .unwrap()
            .entry(collection)
            .or_insert(0) += 1;
        self.inner.keyed_replay_evidence(collection)
    }
    fn keyed_seed_evidence(
        &self,
        collection: CollectionHandle,
    ) -> Result<crate::collection::covered::KeyedSeedEvidence, Self::RecordsError> {
        self.inner.keyed_seed_evidence(collection)
    }
    fn keyed_replay_delta(
        &self,
        before: &Self,
        collection: CollectionHandle,
    ) -> Option<Result<crate::collection::covered::KeyedReplayEvidence, Self::RecordsError>> {
        self.inner.keyed_replay_delta(&before.inner, collection)
    }
    fn keyed_seed_delta(
        &self,
        before: &Self,
        collection: CollectionHandle,
    ) -> Option<Result<crate::collection::covered::KeyedSeedEvidence, Self::RecordsError>> {
        self.inner.keyed_seed_delta(&before.inner, collection)
    }
    fn keyed_proofs_for(
        &self,
        collection: CollectionHandle,
    ) -> Option<Result<Vec<KeyedCapabilityProof>, Self::RecordsError>> {
        if self.disable_proofs_for {
            return None;
        }
        *self
            .counts
            .proofs_for
            .lock()
            .unwrap()
            .entry(collection)
            .or_insert(0) += 1;
        self.inner.keyed_proofs_for(collection)
    }
    fn changed_blob_handles(&self, before: &Self) -> Option<Vec<[u8; 32]>> {
        if self.disable_changed_blobs {
            return None;
        }
        self.inner.changed_blob_handles(&before.inner)
    }
    fn blobs_monotone_since(&self, before: &Self) -> bool {
        self.inner.blobs_monotone_since(&before.inner)
    }
    fn legacy_proofs_changed(&self, before: &Self) -> Option<bool> {
        self.inner.legacy_proofs_changed(&before.inner)
    }
}

/// Store-level verification of targeted keyed blob wake (`c5c77dad` #3):
/// - single-hop awaited commit sig + merge sig wake with 0 `keyed_replay_evidence` calls;
/// - two-hop `KeyUnavailable -> SignatureUnavailable -> verified` on both a commit and a keyed
///   ATTACH (with 0 `keyed_proofs_for` on attach/merge-only wakes);
/// - `InvalidSignature` after key arrival clears awaited edges without re-awaiting;
/// - sibling still-blocked commit remains awaited across other wakes;
/// - both `changed_blob_handles = Some` and `None` (fallback `changes_for`) avoid full replay,
///   while `keyed_proofs_for = None` preserves the existing `Plan::Full` (`no_proofs_for`) path;
/// - final index matches fresh reopen on claims, published coverage, `unadmitted_keyed_in`, and
///   `awaited_keyed_blobs_in`.
#[test]
fn keyed_awaited_blob_wake_avoids_full_replay_across_single_hop_two_hop_invalid_sig_and_fallbacks() {
    use crate::collection::covered::Covered;
    use crate::collection::CoverageRead;
    use crate::repo::SnapshotSource;
    use std::sync::{Arc, Mutex};

    for (disable_changed_blobs, disable_proofs_for) in [
        (false, false),
        (true, false),
        (false, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyed-wake.pile");
        std::fs::File::create(&path).unwrap();

        let root1 = Signer::ml_dsa_44_from_seed(&[101; 32]).unwrap();
        let del2 = Signer::ml_dsa_44_from_seed(&[102; 32]).unwrap();
        let del3 = Signer::ml_dsa_44_from_seed(&[103; 32]).unwrap();
        let host_attach = Signer::ml_dsa_44_from_seed(&[104; 32]).unwrap();
        let host_key = host_attach.public_key().get_handle();
        let del2_key = del2.public_key().get_handle();
        let del3_key = del3.public_key().get_handle();

        let pile = Arc::new(Mutex::new(PileFile::open(&path).unwrap()));
        let counts = Arc::new(KeyedWakeCounts::default());
        let mut covered = Covered::with_keyed_host(
            KeyedWakeSource {
                pile: Arc::clone(&pile),
                counts: Arc::clone(&counts),
                disable_changed_blobs,
                disable_proofs_for,
            },
            host_key,
        );

        let binding = quorum_binding(
            entity! { capability_action: ACTION_WRITE },
            [root1.public_key()],
            1,
        )
        .unwrap();
        let (col_c, col_a, att_node, c_sig1, sig1, c_two, pk2, sig2, c_bad, pk3, c_blk, sig_blk, pk_host, merge_sig, attach_sig) = {
            let mut p = pile.lock().unwrap();
            let col_c = p
                .register_collection::<SimpleArchive>(descriptor::named_with_policies::<
                    SimpleArchive,
                >("wake-col-c", binding))
                .unwrap()
                .handle();
            let col_a = p
                .register_collection::<crate::blob::encodings::succinctarchive::SuccinctArchiveBlob>(
                    descriptor::attaching_with(
                        col_c,
                        &crate::collection::succinctarchive_union::simple_to_succinct(),
                    ),
                )
                .unwrap()
                .handle();
            let empty_meta = crate::collection::empty_metadata_handle();
            p.put::<SimpleArchive, _>(TribleSet::new().to_blob()).unwrap();

            // Grant del2 and del3 WRITE proofs (storing root1's proof signatures,
            // while deliberately NOT storing del2 or del3 public key blobs yet!).
            for del_key in [del2_key, del3_key] {
                let (proof, proof_sig) = KeyedCapabilityProof::new(
                    col_c.into(),
                    &root1,
                    write_capability(),
                    del_key,
                )
                .unwrap();
                p.put::<SigningSignature, _>(proof_sig).unwrap();
                p.append_successor_body(proof.as_bytes()).unwrap();
            }

            let mut data_handles = Vec::new();
            for i in 0..10usize {
                let label = format!("base-{i}");
                let h = p
                    .put::<SimpleArchive, _>(
                        entity! { metadata::name: label.as_str() }
                            .facts()
                            .clone()
                            .to_blob(),
                    )
                    .unwrap();
                let (commit, _, sig) =
                    KeyedCommit::sign(&root1, col_c, h.into(), empty_meta).unwrap();
                p.put::<SigningSignature, _>(sig).unwrap();
                p.append_successor_body(&commit.to_bytes()).unwrap();
                data_handles.push(h);
            }

            let d_sig1 = p
                .put::<SimpleArchive, _>(
                    entity! { metadata::name: "single-hop-sig" }
                        .facts()
                        .clone()
                        .to_blob(),
                )
                .unwrap();
            let (c_sig1, _, sig1) =
                KeyedCommit::sign(&root1, col_c, d_sig1.into(), empty_meta).unwrap();
            p.append_successor_body(&c_sig1.to_bytes()).unwrap();

            let d_two = p
                .put::<SimpleArchive, _>(
                    entity! { metadata::name: "two-hop" }
                        .facts()
                        .clone()
                        .to_blob(),
                )
                .unwrap();
            let (c_two, pk2, sig2) =
                KeyedCommit::sign(&del2, col_c, d_two.into(), empty_meta).unwrap();
            p.append_successor_body(&c_two.to_bytes()).unwrap();

            let d_bad = p
                .put::<SimpleArchive, _>(
                    entity! { metadata::name: "bad-sig" }
                        .facts()
                        .clone()
                        .to_blob(),
                )
                .unwrap();
            let (c_bad_valid, pk3, _valid_sig3) =
                KeyedCommit::sign(&del3, col_c, d_bad.into(), empty_meta).unwrap();
            let bad_sig_blob: Blob<SigningSignature> =
                Blob::new(anybytes::Bytes::from_source(vec![0x5Au8; 64]));
            let bad_sig_handle = p.put::<SigningSignature, _>(bad_sig_blob).unwrap();
            let mut bad_bytes = c_bad_valid.to_bytes();
            bad_bytes[160..192].copy_from_slice(&bad_sig_handle.raw);
            let c_bad = KeyedCommit::from_bytes_trusted(&bad_bytes).unwrap();
            p.append_successor_body(&c_bad.to_bytes()).unwrap();

            let d_blk = p
                .put::<SimpleArchive, _>(
                    entity! { metadata::name: "still-blocked" }
                        .facts()
                        .clone()
                        .to_blob(),
                )
                .unwrap();
            let (c_blk, _, sig_blk) =
                KeyedCommit::sign(&root1, col_c, d_blk.into(), empty_meta).unwrap();
            p.append_successor_body(&c_blk.to_bytes()).unwrap();

            let merge_inputs: [CollectionData; MERGE_INPUTS] =
                std::array::from_fn(|j| CollectionData::new(data_handles[j].raw));
            let merged_h = p.put::<SimpleArchive, _>(TribleSet::new().to_blob()).unwrap();
            let (k_merge, pk_host, merge_sig) = KeyedMerge::sign(
                &host_attach,
                col_c,
                merge_inputs,
                CollectionData::new(merged_h.raw),
            )
            .unwrap();
            p.append_successor_body(&k_merge.to_bytes()).unwrap();

            let att_node = CollectionData::new(data_handles[0].raw);
            let att_blob = p.put::<SimpleArchive, _>(TribleSet::new().to_blob()).unwrap();
            let (k_attach, _, attach_sig) = KeyedAttach::sign(
                &host_attach,
                col_a,
                att_node,
                CollectionData::new(att_blob.raw),
            )
            .unwrap();
            p.append_successor_body(&k_attach.to_bytes()).unwrap();

            (
                col_c, col_a, att_node, c_sig1, sig1, c_two, pk2, sig2, c_bad, pk3, c_blk,
                sig_blk, pk_host, merge_sig, attach_sig,
            )
        };

        let scope_c = BTreeSet::from([col_c]);
        let scope_a = BTreeSet::from([col_a]);

        // Initial settle: 1 full replay each, and positive pre-hop checks that
        // pk2 and pk3 are genuinely awaited (non-vacuous two-hop & bad-sig checks).
        let idx_c0 = covered.snapshot().unwrap().index(&scope_c).unwrap();
        let idx_a0 = covered.snapshot().unwrap().index(&scope_a).unwrap();
        assert_eq!(counts.full_replays_of(col_c), 1);
        assert_eq!(counts.full_replays_of(col_a), 1);
        assert_eq!(idx_c0.accepted_keyed_foundations_in(col_c).count(), 10);
        assert_eq!(idx_c0.unadmitted_keyed_in(col_c), 4);
        assert_eq!(
            idx_c0.awaited_keyed_blobs_in(col_c),
            BTreeSet::from([
                Inline::new(c_sig1.signature().raw),
                Inline::new(c_two.public_key().raw),
                Inline::new(c_bad.public_key().raw),
                Inline::new(c_blk.signature().raw),
            ]),
            "initial awaited set must prove pk2 and pk3 are absent before Step 2 and Step 4"
        );
        assert!(idx_a0.published().attachments(col_a, att_node).is_empty());

        let expected_full_on_claim_wake = usize::from(disable_proofs_for);

        // Step 1: Land sig1 -> single-hop commit wakes.
        counts.reset();
        pile.lock().unwrap().put::<SigningSignature, _>(sig1).unwrap();
        let idx_c1 = covered.snapshot().unwrap().index(&scope_c).unwrap();
        assert_eq!(
            counts.full_replays_of(col_c),
            expected_full_on_claim_wake,
            "sig1 wake (disable_changed_blobs={disable_changed_blobs}, disable_proofs_for={disable_proofs_for})"
        );
        if !disable_proofs_for {
            assert_eq!(counts.proofs_for_of(col_c), 1);
        }
        assert_eq!(idx_c1.accepted_keyed_foundations_in(col_c).count(), 11);
        assert_eq!(idx_c1.unadmitted_keyed_in(col_c), 3);
        assert!(!idx_c1
            .awaited_keyed_blobs_in(col_c)
            .contains(&Inline::new(c_sig1.signature().raw)));
        assert!(idx_c1
            .awaited_keyed_blobs_in(col_c)
            .contains(&Inline::new(c_blk.signature().raw)));

        // Step 2: Land pk2 (first hop of two-hop commit c_two; sig2 still missing).
        counts.reset();
        pile.lock().unwrap().put::<SigningPublicKey, _>(pk2).unwrap();
        let idx_c2 = covered.snapshot().unwrap().index(&scope_c).unwrap();
        assert_eq!(
            counts.full_replays_of(col_c),
            expected_full_on_claim_wake
        );
        assert_eq!(idx_c2.accepted_keyed_foundations_in(col_c).count(), 11);
        assert_eq!(idx_c2.unadmitted_keyed_in(col_c), 3);
        assert!(!idx_c2
            .awaited_keyed_blobs_in(col_c)
            .contains(&Inline::new(c_two.public_key().raw)));
        assert!(idx_c2
            .awaited_keyed_blobs_in(col_c)
            .contains(&Inline::new(c_two.signature().raw)));

        // Step 3: Land sig2 (second hop of two-hop commit c_two).
        counts.reset();
        pile.lock().unwrap().put::<SigningSignature, _>(sig2).unwrap();
        let idx_c3 = covered.snapshot().unwrap().index(&scope_c).unwrap();
        assert_eq!(
            counts.full_replays_of(col_c),
            expected_full_on_claim_wake
        );
        assert_eq!(idx_c3.accepted_keyed_foundations_in(col_c).count(), 12);
        assert_eq!(idx_c3.unadmitted_keyed_in(col_c), 2);
        assert!(!idx_c3
            .awaited_keyed_blobs_in(col_c)
            .contains(&Inline::new(c_two.signature().raw)));

        // Step 4: Land pk3 for c_bad (whose sig blob is already present but corrupt).
        counts.reset();
        pile.lock().unwrap().put::<SigningPublicKey, _>(pk3).unwrap();
        let idx_c4 = covered.snapshot().unwrap().index(&scope_c).unwrap();
        assert_eq!(
            counts.full_replays_of(col_c),
            expected_full_on_claim_wake
        );
        assert_eq!(idx_c4.accepted_keyed_foundations_in(col_c).count(), 12);
        assert_eq!(idx_c4.unadmitted_keyed_in(col_c), 2);
        assert!(!idx_c4
            .awaited_keyed_blobs_in(col_c)
            .contains(&Inline::new(c_bad.public_key().raw)));
        assert!(!idx_c4
            .awaited_keyed_blobs_in(col_c)
            .contains(&Inline::new(c_bad.signature().raw)));
        assert_eq!(
            idx_c4.awaited_keyed_blobs_in(col_c),
            BTreeSet::from([Inline::new(c_blk.signature().raw)])
        );

        // Step 5: Two-hop host_attach key -> merge_sig (on C) and attach_sig (on A).
        // Neither merge-only nor attach-only wakes need `keyed_proofs_for` OR full replay!
        counts.reset();
        pile.lock().unwrap().put::<SigningPublicKey, _>(pk_host).unwrap();
        let idx_a1 = covered.snapshot().unwrap().index(&scope_a).unwrap();
        let idx_c5a = covered.snapshot().unwrap().index(&scope_c).unwrap();
        assert_eq!(counts.full_replays_of(col_a), 0);
        assert_eq!(counts.proofs_for_of(col_a), 0);
        assert_eq!(counts.full_replays_of(col_c), 0);
        assert_eq!(counts.proofs_for_of(col_c), 0);
        assert!(idx_a1.published().attachments(col_a, att_node).is_empty());
        assert_eq!(idx_c5a.published().frontier(col_c).count(), 12);

        counts.reset();
        {
            let mut p = pile.lock().unwrap();
            p.put::<SigningSignature, _>(attach_sig).unwrap();
            p.put::<SigningSignature, _>(merge_sig).unwrap();
        }
        let idx_a2 = covered.snapshot().unwrap().index(&scope_a).unwrap();
        let idx_c5b = covered.snapshot().unwrap().index(&scope_c).unwrap();
        assert_eq!(counts.full_replays_of(col_a), 0);
        assert_eq!(counts.proofs_for_of(col_a), 0);
        assert_eq!(counts.full_replays_of(col_c), 0);
        assert_eq!(counts.proofs_for_of(col_c), 0);
        assert_eq!(idx_a2.published().attachments(col_a, att_node).len(), 1);
        assert_eq!(idx_c5b.published().frontier(col_c).count(), 5);

        // Step 6: Land sig_blk -> final still-blocked sibling admits.
        counts.reset();
        pile.lock().unwrap().put::<SigningSignature, _>(sig_blk).unwrap();
        let idx_c_final = covered.snapshot().unwrap().index(&scope_c).unwrap();
        let idx_a_final = covered.snapshot().unwrap().index(&scope_a).unwrap();
        assert_eq!(
            counts.full_replays_of(col_c),
            expected_full_on_claim_wake
        );
        assert_eq!(idx_c_final.accepted_keyed_foundations_in(col_c).count(), 13);
        assert_eq!(idx_c_final.unadmitted_keyed_in(col_c), 1);
        assert!(idx_c_final.awaited_keyed_blobs_in(col_c).is_empty());

        // Compare against a fresh reopen over the exact same combined scope.
        let scope_all = BTreeSet::from([col_c, col_a]);
        let idx_all = covered.snapshot().unwrap().index(&scope_all).unwrap();
        let expected_claims_c: Vec<_> = idx_all
            .accepted_keyed_foundations_in(col_c)
            .copied()
            .collect();
        let expected_pub = idx_all.published().clone();
        drop((
            idx_c0, idx_a0, idx_c1, idx_c2, idx_c3, idx_c4, idx_a1, idx_c5a, idx_a2, idx_c5b,
            idx_c_final, idx_a_final, idx_all,
        ));
        drop(covered);
        let raw_pile = Arc::try_unwrap(pile).ok().unwrap().into_inner().unwrap();
        raw_pile.close().unwrap();

        let mut reopened = super::super::Pile::open_as_keyed(&path, host_key).unwrap();
        let re_all = reopened.snapshot().unwrap().index(&scope_all).unwrap();
        let re_claims_c: Vec<_> = re_all
            .accepted_keyed_foundations_in(col_c)
            .copied()
            .collect();
        assert_eq!(re_claims_c, expected_claims_c);
        assert_eq!(re_all.published(), &expected_pub);
        assert_eq!(re_all.unadmitted_keyed_in(col_c), 1);
        assert!(re_all.awaited_keyed_blobs_in(col_c).is_empty());
        assert_eq!(re_all.published().attachments(col_a, att_node).len(), 1);
        drop(re_all);
        reopened.close().unwrap();
    }
}

/// Multi-collection, same-delta proof+blob, two simultaneous dependencies of one
/// claim arriving together (both orders) plus a new claim in that batch, and
/// scoped-read-of-D-before-C controls (`b604653b`, `adf28f51`, `0e39f80a`).
#[test]
fn keyed_awaited_blob_wake_handles_same_delta_proof_multi_collection_and_scoped_reads() {
    use crate::collection::covered::Covered;
    use crate::collection::CoverageRead;
    use crate::repo::SnapshotSource;
    use std::sync::{Arc, Mutex};

    for sig_a_first in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyed-wake-multi.pile");
        std::fs::File::create(&path).unwrap();

        let root_a = Signer::ml_dsa_44_from_seed(&[111; 32]).unwrap();
        let root_b = Signer::ml_dsa_44_from_seed(&[114; 32]).unwrap();
        let shared_del = Signer::ml_dsa_44_from_seed(&[112; 32]).unwrap();
        let two_dep_del = Signer::ml_dsa_44_from_seed(&[113; 32]).unwrap();
        let root_a_key = root_a.public_key().get_handle();
        let shared_del_key = shared_del.public_key().get_handle();
        let two_dep_del_key = two_dep_del.public_key().get_handle();

        let pile = Arc::new(Mutex::new(PileFile::open(&path).unwrap()));
        let counts = Arc::new(KeyedWakeCounts::default());
        let mut covered = Covered::with_keyed_host(
            KeyedWakeSource {
                pile: Arc::clone(&pile),
                counts: Arc::clone(&counts),
                disable_changed_blobs: false,
                disable_proofs_for: false,
            },
            root_a_key,
        );

        let binding_1of1 = quorum_binding(
            entity! { capability_action: ACTION_WRITE },
            [root_a.public_key()],
            1,
        )
        .unwrap();
        let binding_2of2 = quorum_binding(
            entity! { capability_action: ACTION_WRITE },
            [root_a.public_key(), root_b.public_key()],
            2,
        )
        .unwrap();
        let empty_meta = crate::collection::empty_metadata_handle();

        let (col_c, col_d, col_q, pk_shared, q_sig_a, q_sig_b, q_sig_a_raw, q_sig_b_raw) = {
            let mut p = pile.lock().unwrap();
            let col_c = p
                .register_collection::<SimpleArchive>(descriptor::named_with_policies::<
                    SimpleArchive,
                >("multi-col-c", binding_1of1.clone()))
                .unwrap()
                .handle();
            let col_d = p
                .register_collection::<SimpleArchive>(descriptor::named_with_policies::<
                    SimpleArchive,
                >("multi-col-d", binding_1of1))
                .unwrap()
                .handle();
            let col_q = p
                .register_collection::<SimpleArchive>(descriptor::named_with_policies::<
                    SimpleArchive,
                >("multi-col-q-2of2", binding_2of2))
                .unwrap()
                .handle();
            p.put::<SimpleArchive, _>(TribleSet::new().to_blob()).unwrap();
            p.put::<SigningPublicKey, _>(root_a.public_key()).unwrap();
            p.put::<SigningPublicKey, _>(root_b.public_key()).unwrap();
            p.put::<SigningPublicKey, _>(two_dep_del.public_key()).unwrap();

            // D already has WRITE proof for shared_del; C does not yet.
            let (proof_d, proof_d_sig) = KeyedCapabilityProof::new(
                col_d.into(),
                &root_a,
                write_capability(),
                shared_del_key,
            )
            .unwrap();
            p.put::<SigningSignature, _>(proof_d_sig).unwrap();
            p.append_successor_body(proof_d.as_bytes()).unwrap();

            // Both C and D have a commit by shared_del awaiting shared_del's public key K.
            let d_c = p
                .put::<SimpleArchive, _>(
                    entity! { metadata::name: "c-shared" }
                        .facts()
                        .clone()
                        .to_blob(),
                )
                .unwrap();
            let (commit_c, pk_shared, sig_c) =
                KeyedCommit::sign(&shared_del, col_c, d_c.into(), empty_meta).unwrap();
            p.put::<SigningSignature, _>(sig_c).unwrap();
            p.append_successor_body(&commit_c.to_bytes()).unwrap();

            let d_d = p
                .put::<SimpleArchive, _>(
                    entity! { metadata::name: "d-shared" }
                        .facts()
                        .clone()
                        .to_blob(),
                )
                .unwrap();
            let (commit_d, _, sig_d) =
                KeyedCommit::sign(&shared_del, col_d, d_d.into(), empty_meta).unwrap();
            p.put::<SigningSignature, _>(sig_d).unwrap();
            p.append_successor_body(&commit_d.to_bytes()).unwrap();

            // On 2-of-2 collection col_q, two_dep_del has proofs from BOTH root_a and root_b,
            // both with missing proof-signature blobs (q_sig_a and q_sig_b). Its commit
            // therefore awaits BOTH q_sig_a AND q_sig_b simultaneously!
            let (q_proof_a, q_sig_a) = KeyedCapabilityProof::new(
                col_q.into(),
                &root_a,
                write_capability(),
                two_dep_del_key,
            )
            .unwrap();
            let (q_proof_b, q_sig_b) = KeyedCapabilityProof::new(
                col_q.into(),
                &root_b,
                write_capability(),
                two_dep_del_key,
            )
            .unwrap();
            let q_sig_a_raw = q_sig_a.get_handle().raw;
            let q_sig_b_raw = q_sig_b.get_handle().raw;
            p.append_successor_body(q_proof_a.as_bytes()).unwrap();
            p.append_successor_body(q_proof_b.as_bytes()).unwrap();

            let d_q = p
                .put::<SimpleArchive, _>(
                    entity! { metadata::name: "q-two-deps" }
                        .facts()
                        .clone()
                        .to_blob(),
                )
                .unwrap();
            let (commit_q, _, sig_q) =
                KeyedCommit::sign(&two_dep_del, col_q, d_q.into(), empty_meta).unwrap();
            p.put::<SigningSignature, _>(sig_q).unwrap();
            p.append_successor_body(&commit_q.to_bytes()).unwrap();

            (col_c, col_d, col_q, pk_shared, q_sig_a, q_sig_b, q_sig_a_raw, q_sig_b_raw)
        };

        let scope_c = BTreeSet::from([col_c]);
        let scope_d = BTreeSet::from([col_d]);
        let scope_q = BTreeSet::from([col_q]);

        // Settle C, D, and Q initially.
        let idx_c0 = covered.snapshot().unwrap().index(&scope_c).unwrap();
        let idx_d0 = covered.snapshot().unwrap().index(&scope_d).unwrap();
        let idx_q0 = covered.snapshot().unwrap().index(&scope_q).unwrap();
        assert_eq!(idx_c0.unadmitted_keyed_in(col_c), 1);
        assert_eq!(idx_d0.unadmitted_keyed_in(col_d), 1);
        assert_eq!(idx_q0.unadmitted_keyed_in(col_q), 1);
        assert_eq!(
            idx_q0.awaited_keyed_blobs_in(col_q),
            BTreeSet::from([Inline::new(q_sig_a_raw), Inline::new(q_sig_b_raw)]),
            "2-of-2 delegated claim must simultaneously await both missing proof signatures"
        );

        // Part 1: In ONE delta, add a new proof to C AND land the shared key blob K
        // awaited by BOTH C and D. Full replay must win for C, while D keeps targeted wake (0 full replays).
        counts.reset();
        {
            let mut p = pile.lock().unwrap();
            let (proof_c, proof_c_sig) = KeyedCapabilityProof::new(
                col_c.into(),
                &root_a,
                write_capability(),
                shared_del_key,
            )
            .unwrap();
            p.put::<SigningSignature, _>(proof_c_sig).unwrap();
            p.append_successor_body(proof_c.as_bytes()).unwrap();
            p.put::<SigningPublicKey, _>(pk_shared).unwrap();
        }

        let idx_d1 = covered.snapshot().unwrap().index(&scope_d).unwrap();
        assert_eq!(
            counts.full_replays_of(col_d),
            0,
            "D must keep targeted wake when C gets a new proof in the same delta"
        );
        assert_eq!(idx_d1.accepted_keyed_foundations_in(col_d).count(), 1);
        assert_eq!(idx_d1.unadmitted_keyed_in(col_d), 0);

        let idx_c1 = covered.snapshot().unwrap().index(&scope_c).unwrap();
        assert_eq!(
            counts.full_replays_of(col_c),
            1,
            "C must run full replay when a new proof and awaited blob arrive in the same delta"
        );
        assert_eq!(idx_c1.accepted_keyed_foundations_in(col_c).count(), 1);
        assert_eq!(idx_c1.unadmitted_keyed_in(col_c), 0);

        // Part 2: In ONE delta, land BOTH simultaneous dependencies (q_sig_a and q_sig_b,
        // in both arrival orders) PLUS a brand-new commit in col_q PLUS a new commit in D,
        // then perform a scoped read of D BEFORE col_q!
        counts.reset();
        {
            let mut p = pile.lock().unwrap();
            if sig_a_first {
                p.put::<SigningSignature, _>(q_sig_a).unwrap();
                p.put::<SigningSignature, _>(q_sig_b).unwrap();
            } else {
                p.put::<SigningSignature, _>(q_sig_b).unwrap();
                p.put::<SigningSignature, _>(q_sig_a).unwrap();
            }

            let d_new_q = p
                .put::<SimpleArchive, _>(
                    entity! { metadata::name: "q-new-in-batch" }
                        .facts()
                        .clone()
                        .to_blob(),
                )
                .unwrap();
            let (commit_new_q, _, sig_new_q) =
                KeyedCommit::sign(&two_dep_del, col_q, d_new_q.into(), empty_meta)
                    .unwrap();
            p.put::<SigningSignature, _>(sig_new_q).unwrap();
            p.append_successor_body(&commit_new_q.to_bytes()).unwrap();

            let d_new_d = p
                .put::<SimpleArchive, _>(
                    entity! { metadata::name: "d-before-q" }
                        .facts()
                        .clone()
                        .to_blob(),
                )
                .unwrap();
            let (commit_new_d, _, sig_new_d) =
                KeyedCommit::sign(&root_a, col_d, d_new_d.into(), empty_meta).unwrap();
            p.put::<SigningSignature, _>(sig_new_d).unwrap();
            p.append_successor_body(&commit_new_d.to_bytes()).unwrap();
        }

        // Scoped read of D BEFORE col_q!
        let idx_d2 = covered.snapshot().unwrap().index(&scope_d).unwrap();
        assert_eq!(counts.full_replays_of(col_d), 0);
        assert_eq!(idx_d2.accepted_keyed_foundations_in(col_d).count(), 2);

        // Now scoped read of col_q: 0 full replays, BOTH previously awaiting claim AND new claim
        // admitted, and each newly arrived proof signature read exactly once!
        let idx_q1 = covered.snapshot().unwrap().index(&scope_q).unwrap();
        assert_eq!(
            counts.full_replays_of(col_q),
            0,
            "col_q must settle both woken claim and new claim with 0 full replays (sig_a_first={sig_a_first})"
        );
        assert_eq!(counts.blob_gets_of(q_sig_a_raw), 1);
        assert_eq!(counts.blob_gets_of(q_sig_b_raw), 1);
        assert_eq!(idx_q1.accepted_keyed_foundations_in(col_q).count(), 2);
        assert_eq!(idx_q1.unadmitted_keyed_in(col_q), 0);
        assert!(idx_q1.awaited_keyed_blobs_in(col_q).is_empty());

        // Compare C, D, and Q against fresh reopen over the exact same combined scope.
        let scope_all = BTreeSet::from([col_c, col_d, col_q]);
        let idx_all = covered.snapshot().unwrap().index(&scope_all).unwrap();
        let exp_c: Vec<_> = idx_all
            .accepted_keyed_foundations_in(col_c)
            .copied()
            .collect();
        let exp_d: Vec<_> = idx_all
            .accepted_keyed_foundations_in(col_d)
            .copied()
            .collect();
        let exp_q: Vec<_> = idx_all
            .accepted_keyed_foundations_in(col_q)
            .copied()
            .collect();
        let exp_pub = idx_all.published().clone();
        drop((idx_c0, idx_d0, idx_q0, idx_d1, idx_c1, idx_d2, idx_q1, idx_all));
        drop(covered);
        let raw_pile = Arc::try_unwrap(pile).ok().unwrap().into_inner().unwrap();
        raw_pile.close().unwrap();

        let mut reopened = super::super::Pile::open_as_keyed(&path, root_a_key).unwrap();
        let re_all = reopened.snapshot().unwrap().index(&scope_all).unwrap();
        assert_eq!(
            re_all
                .accepted_keyed_foundations_in(col_c)
                .copied()
                .collect::<Vec<_>>(),
            exp_c
        );
        assert_eq!(
            re_all
                .accepted_keyed_foundations_in(col_d)
                .copied()
                .collect::<Vec<_>>(),
            exp_d
        );
        assert_eq!(
            re_all
                .accepted_keyed_foundations_in(col_q)
                .copied()
                .collect::<Vec<_>>(),
            exp_q
        );
        assert_eq!(re_all.published(), &exp_pub);
        assert_eq!(re_all.unadmitted_keyed_in(col_c), 0);
        assert_eq!(re_all.unadmitted_keyed_in(col_d), 0);
        assert_eq!(re_all.unadmitted_keyed_in(col_q), 0);
        assert!(re_all.awaited_keyed_blobs_in(col_c).is_empty());
        assert!(re_all.awaited_keyed_blobs_in(col_d).is_empty());
        assert!(re_all.awaited_keyed_blobs_in(col_q).is_empty());
        drop(re_all);
        reopened.close().unwrap();
    }
}
