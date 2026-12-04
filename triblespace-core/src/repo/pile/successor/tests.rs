use super::*;
use crate::blob::{Blob, IntoBlob};
use crate::capability::{capability_action, QuorumOutcome};
use crate::collection::successor::{decide_write, quorum_binding};
use crate::collection::{
    descriptor, private_policy, write_capability, CollectionRecordSelector, CollectionSnapshotExt,
    CollectionStoreExt, ACTION_WRITE,
};
use crate::inline::encodings::hash::Handle;
use crate::metadata;
use crate::prelude::{entity, TribleSet};
use crate::repo::{BlobStoreGet, StoreChanges, StoreDependencies, StoreSnapshot};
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
    let mut pile = super::super::Pile::open(&path).unwrap();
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

    let mut pile = super::super::Pile::open(&path).unwrap();
    let reopened = pile.snapshot().unwrap();
    let commits = reopened.keyed_commits(successor.handle()).unwrap();
    let [commit] = commits.as_slice() else {
        panic!("one reopened successor claim expected");
    };
    assert_eq!(commit.fingerprint(), fingerprint);
    assert_eq!(commit.public_key(), author_key);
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
    let proofs = reopened.keyed_proofs(successor.handle().into()).unwrap();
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
    let activated: TribleSet = after_proof.collection(successor).unwrap().view().unwrap();
    assert_eq!(activated, expected);
    assert!(denied.view::<TribleSet>().unwrap().is_empty());
    assert!(reopened
        .collection(successor)
        .unwrap()
        .view::<TribleSet>()
        .unwrap()
        .is_empty());
    drop((
        commits,
        proofs,
        with_foreign,
        after_proof,
        denied,
        reopened,
        before,
    ));
    pile.close().unwrap();

    let mut pile = super::super::Pile::open(&path).unwrap();
    let reopened = pile.snapshot().unwrap();
    let commits = reopened.keyed_commits(successor.handle()).unwrap();
    let [commit] = commits.as_slice() else {
        panic!("one reopened successor claim expected");
    };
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
    assert_eq!(recovered, expected);
    assert!(reopened
        .collection(other)
        .unwrap()
        .view::<TribleSet>()
        .unwrap()
        .is_empty());
    drop(reopened);
    pile.close().unwrap();
}
