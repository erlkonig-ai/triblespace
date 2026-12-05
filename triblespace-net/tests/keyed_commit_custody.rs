//! Native keyed COMMITs on the store `trible pile net sync` opens, a
//! `Covered<Repairing<PileFile>>`, with no transfer at all: the writer's
//! signed claim, its WRITE proof and every operand are resident in the pile
//! before the custody store opens it. Admission and the payload view must
//! be the same as through a plain `Covered<PileFile>`.

use std::path::Path;

use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::{Blob, IntoBlob};
use triblespace_core::capability::capability_action;
use triblespace_core::capability::keyed::KeyedCapabilityProof;
use triblespace_core::collection::covered::Covered;
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::{
    ACTION_WRITE, Collection, CollectionHandle, CollectionSnapshotExt, CollectionStoreExt,
    CoverageRead, KeyedCommit, descriptor, write_capability,
};
use triblespace_core::metadata;
use triblespace_core::prelude::{TribleSet, entity};
use triblespace_core::repo::pile::PileFile;
use triblespace_core::repo::{BlobStorePut, SnapshotSource, StorageClose};
use triblespace_core::signing::{Signer, SigningSignature};
use triblespace_core::trible::Fragment;
use triblespace_net::peer::Repairing;

/// A payload of more than one fact and more than one block.
fn payload() -> Fragment {
    let mut fragment = entity! { metadata::name: "keyed custody payload" };
    for i in 0..256 {
        fragment += entity! { metadata::name: format!("fact {i:04}") };
    }
    fragment
}

/// Write a pile holding one quorum-of-one collection, a WRITE proof from its
/// root to `author`, and `author`'s keyed COMMIT of [`payload`].
fn write_pile(path: &Path) -> (Collection<SimpleArchive>, KeyedCommit, TribleSet) {
    std::fs::File::create(path).unwrap();
    let root = Signer::ml_dsa_44_from_seed(&[11; 32]).unwrap();
    let author = Signer::ml_dsa_44_from_seed(&[12; 32]).unwrap();
    let mut pile = PileFile::open(path).unwrap();
    let binding = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [root.public_key()],
        1,
    )
    .unwrap();
    let collection =
        pile.register_collection::<SimpleArchive>(
            descriptor::named_with_policies::<SimpleArchive>("keyed custody", binding),
        )
        .unwrap();
    let fragment = payload();
    let expected = fragment.facts().clone();
    let claim = pile.commit_keyed(collection, &author, fragment).unwrap();
    let (proof, signature) = KeyedCapabilityProof::new(
        collection.handle().into(),
        &root,
        write_capability(),
        author.public_key().get_handle(),
    )
    .unwrap();
    pile.put::<SigningSignature, _>(signature).unwrap();
    pile.insert_keyed_proof(&proof).unwrap();
    pile.close().unwrap();
    let data: Blob<SimpleArchive> = expected.clone().to_blob();
    assert_eq!(claim.data().raw, data.get_handle().raw);
    assert!(expected.len() > 256);
    (collection, claim, expected)
}

/// What a snapshot of `store` admits for `collection`: the accepted keyed
/// claims, the unadmitted count, and the collection's fact view.
fn observe<S>(
    mut store: Covered<S>,
    collection: Collection<SimpleArchive>,
) -> (Vec<KeyedCommit>, usize, TribleSet)
where
    S: SnapshotSource,
    Covered<S>: SnapshotSource + StorageClose,
    <Covered<S> as SnapshotSource>::Snapshot: CoverageRead + CollectionSnapshotExt,
{
    let snapshot = store.snapshot().unwrap();
    let handle: CollectionHandle = collection.handle();
    let scope = std::collections::BTreeSet::from([handle]);
    let index = snapshot.index(&scope).unwrap();
    let accepted = index.accepted_keyed_commits_in(handle).copied().collect();
    let unadmitted = index.unadmitted_keyed_in(handle);
    let view = snapshot
        .collection(collection)
        .unwrap()
        .view::<TribleSet>()
        .unwrap();
    drop(index);
    drop(snapshot);
    store.close().unwrap();
    (accepted, unadmitted, view)
}

#[test]
fn resident_keyed_commit_is_admitted_through_the_custody_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keyed-custody.pile");
    let (collection, claim, expected) = write_pile(&path);

    // Control: the plain covered pile admits the claim and shows its facts.
    let plain = observe(Covered::new(PileFile::open(&path).unwrap()), collection);
    assert_eq!(
        plain,
        (vec![claim], 0, expected.clone()),
        "plain Covered<PileFile>"
    );

    // The custody wrapping, opened twice, closed between.
    for open in 0..2 {
        let custody = observe(
            Covered::new(Repairing::new(PileFile::open(&path).unwrap())),
            collection,
        );
        assert_eq!(
            custody,
            (vec![claim], 0, expected.clone()),
            "Covered<Repairing<PileFile>>, open {open}"
        );
    }
}
