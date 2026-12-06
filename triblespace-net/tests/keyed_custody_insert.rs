//! A keyed COMMIT, its WRITE proof and every blob they reference arrive
//! through the custody store `trible pile net sync` opens,
//! `Covered<Repairing<PileFile>>`, into an empty pile, as received records
//! would. The claim must then be admitted and its facts visible through that
//! same store, before and after reopen, and the custody snapshot must read
//! the same claims and proofs as the pile underneath it.
//!
//! The claim is written by a test signer into a separate source pile. No
//! ordinary producer emits keyed records yet; this checks receiving only.

use std::path::Path;

use triblespace_core::blob::encodings::UnknownBlob;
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
use triblespace_core::repo::{
    BlobStoreGet, BlobStoreList, BlobStorePut, KeyedCommitRead, KeyedCommitStore, KeyedProofRead,
    KeyedProofStore, SnapshotSource, StorageClose,
};
use triblespace_core::signing::{Signer, SigningSignature};
use triblespace_core::trible::Fragment;
use triblespace_net::peer::Repairing;

fn payload() -> Fragment {
    let mut fragment = entity! { metadata::name: "keyed insert payload" };
    for i in 0..256 {
        fragment += entity! { metadata::name: format!("inserted fact {i:04}") };
    }
    fragment
}

/// A source pile with one quorum-of-one collection, a WRITE proof from its
/// root to `author`, and `author`'s keyed COMMIT of [`payload`].
fn write_source(
    path: &Path,
) -> (
    Collection<SimpleArchive>,
    KeyedCommit,
    KeyedCapabilityProof,
    TribleSet,
) {
    std::fs::File::create(path).unwrap();
    let root = Signer::ml_dsa_44_from_seed(&[31; 32]).unwrap();
    let author = Signer::ml_dsa_44_from_seed(&[32; 32]).unwrap();
    let mut pile = PileFile::open(path).unwrap();
    let binding = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [root.public_key()],
        1,
    )
    .unwrap();
    let collection =
        pile.register_collection::<SimpleArchive>(
            descriptor::named_with_policies::<SimpleArchive>("keyed insert", binding),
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
    (collection, claim, proof, expected)
}

/// Every blob of the source pile, as bytes.
fn source_blobs(path: &Path) -> Vec<Blob<UnknownBlob>> {
    let mut pile = PileFile::open(path).unwrap();
    let snapshot = pile.snapshot().unwrap();
    let blobs = snapshot
        .blobs()
        .map(|info| {
            snapshot
                .get::<Blob<UnknownBlob>, UnknownBlob>(info.unwrap().handle)
                .unwrap()
        })
        .collect::<Vec<_>>();
    drop(snapshot);
    pile.close().unwrap();
    blobs
}

/// What a snapshot of `store` admits for `collection`: the accepted keyed
/// claims, the unadmitted count, and the collection's fact view.
fn observe<S>(
    store: &mut Covered<S>,
    collection: Collection<SimpleArchive>,
) -> (Vec<KeyedCommit>, usize, TribleSet)
where
    S: SnapshotSource,
    Covered<S>: SnapshotSource,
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
    (accepted, unadmitted, view)
}

#[test]
fn a_keyed_claim_inserted_through_the_custody_store_is_admitted_and_visible() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.pile");
    let target = dir.path().join("target.pile");
    let (collection, claim, proof, expected) = write_source(&source);
    let blobs = source_blobs(&source);
    assert!(blobs.len() > 3, "descriptor, data, keys and signatures");

    std::fs::File::create(&target).unwrap();
    let mut custody = Covered::new(Repairing::new(PileFile::open(&target).unwrap()));
    // Nothing yet.
    assert_eq!(
        observe(&mut custody, collection),
        (vec![], 0, TribleSet::new()),
        "empty target"
    );
    for blob in blobs {
        custody.put::<UnknownBlob, _>(blob).unwrap();
    }
    custody.insert_keyed_proof(&proof).unwrap();
    custody.insert_keyed_commit(&claim).unwrap();
    // Re-inserting is a set no-op.
    custody.insert_keyed_commit(&claim).unwrap();
    custody.insert_keyed_proof(&proof).unwrap();

    assert_eq!(
        observe(&mut custody, collection),
        (vec![claim], 0, expected.clone()),
        "through the store it was inserted into"
    );
    custody.close().unwrap();

    for open in 0..2 {
        let mut custody = Covered::new(Repairing::new(PileFile::open(&target).unwrap()));
        assert_eq!(
            observe(&mut custody, collection),
            (vec![claim], 0, expected.clone()),
            "Covered<Repairing<PileFile>> reopened, open {open}"
        );
        custody.close().unwrap();
    }

    // Control: the plain covered pile sees the same.
    let mut plain = Covered::new(PileFile::open(&target).unwrap());
    assert_eq!(
        observe(&mut plain, collection),
        (vec![claim], 0, expected),
        "plain Covered<PileFile>"
    );
    plain.close().unwrap();
}

#[test]
fn repairing_snapshots_read_the_backing_store_keyed_claims_and_proofs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keyed-read.pile");
    let (collection, claim, proof, _) = write_source(&path);
    let handle: CollectionHandle = collection.handle();

    let mut store = Repairing::new(PileFile::open(&path).unwrap());
    let wrapped = store.snapshot().unwrap();
    let plain = store.snapshot().unwrap().into_inner();
    assert_eq!(plain.keyed_commits(handle).unwrap(), vec![claim]);
    assert_eq!(plain.keyed_proofs(handle.into()).unwrap(), vec![proof]);
    assert_eq!(
        KeyedCommitRead::keyed_commits(&wrapped, handle).unwrap(),
        plain.keyed_commits(handle).unwrap()
    );
    assert_eq!(
        KeyedProofRead::keyed_proofs(&wrapped, handle.into()).unwrap(),
        plain.keyed_proofs(handle.into()).unwrap()
    );
    drop((wrapped, plain));
    store.close().unwrap();
}
