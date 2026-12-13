//! Inert Shallow hydration on the real storage path, a
//! `Covered<Repairing<PileFile>>` as `trible pile net sync` opens one, with
//! the store closed and the pile reopened between steps. The memo keeps the
//! snapshot it answered across each close.
//!
//! - **grow**: a collection that joins the selection over an unchanged pile
//!   asks for what admission waits on for it, as a fresh advance does.
//! - **evidence**: a pile without the descriptor, or without the policy
//!   definition it names, withdraws the payloads a pile with it admitted,
//!   and the advance back to that pile asks again. A pile only grows, so the
//!   evidence leaves by the memo advancing over a second pile without it.

use std::collections::BTreeSet;
use std::path::Path;

use anybytes::Bytes;
use ed25519_dalek::SigningKey;
use triblespace_core::blob::Blob;
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::collection::covered::Covered;
use triblespace_core::collection::{
    AdmissionPolicy, CollectionCommit, CollectionHandle, CollectionPolicy, CollectionRecord,
    CollectionStore, CollectionStoreExt, CoverageRead,
};
use triblespace_core::inline::Inline;
use triblespace_core::patch::{IdentitySchema, PATCH};
use triblespace_core::repo::memoryrepo::MemoryRepo;
use triblespace_core::repo::pile::PileFile;
use triblespace_core::repo::{
    BlobStoreGet, BlobStoreList, BlobStorePut, SnapshotSource, StorageClose,
};
use triblespace_net::peer::Repairing;
use triblespace_net::protocol::RawHash;
use triblespace_net::reconcile::Hydration;

type PileStore = Covered<Repairing<PileFile>>;
type PileSnapshot = <PileStore as SnapshotSource>::Snapshot;

/// A pile at `path` holding `blobs` and `records`, written and closed.
fn write_pile(path: &Path, blobs: &[Bytes], records: &[CollectionRecord]) {
    std::fs::File::create(path).unwrap();
    let mut pile = PileFile::open(path).unwrap();
    for bytes in blobs {
        pile.put::<UnknownBlob, _>(bytes.clone()).unwrap();
    }
    for record in records {
        pile.insert(record.clone()).unwrap();
    }
    pile.close().unwrap();
}

/// Open the pile at `path` as custody does, take a snapshot, and close the
/// store again: the snapshot outlives the store that took it.
fn observe(path: &Path) -> PileSnapshot {
    let mut store: PileStore = Covered::new(Repairing::new(PileFile::open(path).unwrap()));
    let snapshot = store.snapshot().unwrap();
    store.close().unwrap();
    snapshot
}

/// A collection whose READ and WRITE are `root`'s alone, registered in
/// `store`.
fn governed(store: &mut MemoryRepo, name: &str, root: &SigningKey) -> CollectionHandle {
    let direct = AdmissionPolicy::direct(root.verifying_key());
    store
        .collection(name, CollectionPolicy::new(direct.clone(), direct))
        .unwrap()
        .handle()
}

/// A collection anyone may read and write, registered in `store`.
fn open_collection(store: &mut MemoryRepo, name: &str) -> CollectionHandle {
    store
        .collection(
            name,
            CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open),
        )
        .unwrap()
        .handle()
}

fn signed_commit(
    signer: &SigningKey,
    collection: CollectionHandle,
    data: RawHash,
    metadata: RawHash,
) -> CollectionRecord {
    CollectionRecord::Commit(CollectionCommit::sign(
        signer,
        collection,
        Inline::new(data),
        Inline::new(metadata),
    ))
}

fn descriptor_of(origin: &mut MemoryRepo, collection: CollectionHandle) -> Bytes {
    origin
        .snapshot()
        .unwrap()
        .get::<Bytes, UnknownBlob>(collection.transmute())
        .unwrap()
}

/// A hydration set (roots or missing) read back as a set of hashes.
fn hashes(set: &PATCH<32, IdentitySchema>) -> BTreeSet<RawHash> {
    set.iter().copied().collect()
}

fn handle_of(bytes: &Bytes) -> RawHash {
    Blob::<UnknownBlob>::new(bytes.clone()).get_handle().raw
}

/// A fresh advance's missing roots.
async fn fresh_missing(
    snapshot: &PileSnapshot,
    selection: &[CollectionHandle],
) -> BTreeSet<RawHash> {
    hashes(
        Hydration::new()
            .advance(snapshot, selection)
            .await
            .unwrap()
            .missing(),
    )
}

/// A pile holding B's descriptor and a COMMIT of B, and nothing B's
/// admission reads besides; A holds no record. The memo that answered A
/// alone, grown to A and B over the pile reopened, asks for B's policy
/// definition as a fresh advance does, and still after a quiet advance over
/// the pile reopened again. The same steps over one open store take the
/// unchanged-snapshot path the reopen does not.
#[tokio::test]
async fn a_collection_joining_over_a_reopened_pile_names_its_awaited_lineage() {
    let owner = SigningKey::from_bytes(&[37; 32]);
    let mut origin = MemoryRepo::default();
    let b = governed(&mut origin, "joins later", &owner);
    let descriptor = descriptor_of(&mut origin, b);
    let a = open_collection(&mut MemoryRepo::default(), "answered first");

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("grow.pile");
    write_pile(
        &path,
        &[descriptor],
        &[signed_commit(&owner, b, [57; 32], [58; 32])],
    );

    let first = observe(&path);
    let index = first.index(&BTreeSet::from([a, b])).unwrap();
    assert!(
        index.awaited_lineage_in(a).is_empty(),
        "admission waits on nothing for A"
    );
    let awaited: BTreeSet<RawHash> = index
        .awaited_lineage_in(b)
        .into_iter()
        .map(|handle| handle.raw)
        .collect();
    assert!(
        !awaited.is_empty(),
        "admission waits on B's policy definition"
    );
    let answered_a = Hydration::new().advance(&first, &[a]).await.unwrap();
    assert!(answered_a.missing().is_empty(), "A alone asks for nothing");

    // Reopened: the memo's snapshot is from a closed store.
    let second = observe(&path);
    let fresh = fresh_missing(&second, &[a, b]).await;
    assert!(
        awaited.is_subset(&fresh),
        "a fresh advance asks for what admission waits on"
    );
    let grown = answered_a.advance(&second, &[a, b]).await.unwrap();
    assert_eq!(
        hashes(grown.missing()),
        fresh,
        "the grown memo asks for what a fresh advance asks for"
    );
    let third = observe(&path);
    let quiet = grown.advance(&third, &[a, b]).await.unwrap();
    assert_eq!(
        hashes(quiet.missing()),
        fresh_missing(&third, &[a, b]).await,
        "and still after a quiet advance over the pile reopened again"
    );
    eprintln!("grow, reopened: {:?}", quiet.counts());

    // One open store: the second snapshot is the first's, unchanged.
    let mut store: PileStore = Covered::new(Repairing::new(PileFile::open(&path).unwrap()));
    let first = store.snapshot().unwrap();
    let answered_a = Hydration::new().advance(&first, &[a]).await.unwrap();
    let second = store.snapshot().unwrap();
    let grown = answered_a.advance(&second, &[a, b]).await.unwrap();
    assert_eq!(
        hashes(grown.missing()),
        fresh_missing(&second, &[a, b]).await,
        "grown over one open store, as a fresh advance"
    );
    assert!(awaited.is_subset(&hashes(grown.missing())));
    store.close().unwrap();
    eprintln!("grow, one open store: {:?}", grown.counts());
}

/// Admission evidence that leaves the view takes the belief it carried with
/// it, on piles: the held pile has the descriptor and its READ/WRITE policy
/// definition, the lost pile lacks one of them, and both hold the same
/// COMMIT whose metadata landed and whose data never did. The memo advances
/// held, lost, held, each pile reopened for its step; the advance to the
/// lost pile asks for what a fresh advance of it asks for, not the absent
/// data, and the advance back asks for what a fresh advance of the held pile
/// asks for.
#[tokio::test]
async fn admission_evidence_leaving_a_reopened_pile_withdraws_the_payloads_it_admitted() {
    let owner = SigningKey::from_bytes(&[38; 32]);
    let mut origin = MemoryRepo::default();
    let collection = governed(&mut origin, "evidence leaves", &owner);
    let origin_blobs: Vec<Bytes> = {
        let snapshot = origin.snapshot().unwrap();
        snapshot
            .blobs()
            .map(|info| {
                snapshot
                    .get::<Bytes, UnknownBlob>(info.unwrap().handle)
                    .unwrap()
            })
            .collect()
    };
    let definition = {
        let mut only_descriptor = MemoryRepo::default();
        only_descriptor
            .put::<UnknownBlob, _>(descriptor_of(&mut origin, collection))
            .unwrap();
        only_descriptor
            .insert(signed_commit(&owner, collection, [0; 32], [0; 32]))
            .unwrap();
        only_descriptor
            .snapshot()
            .unwrap()
            .index(&BTreeSet::from([collection]))
            .unwrap()
            .awaited_lineage_in(collection)
            .into_iter()
            .next()
            .expect("a definition")
            .raw
    };
    let absent_data = [59; 32];
    let metadata_bytes = Bytes::from_source(b"evidence metadata".to_vec());
    let metadata = handle_of(&metadata_bytes);
    let commit = signed_commit(&owner, collection, absent_data, metadata);
    let selection = [collection];

    for (name, evidence) in [("descriptor", collection.raw), ("definition", definition)] {
        let dir = tempfile::tempdir().unwrap();
        let held_path = dir.path().join("held.pile");
        let lost_path = dir.path().join("lost.pile");
        let mut held_blobs = origin_blobs.clone();
        held_blobs.push(metadata_bytes.clone());
        let lost_blobs: Vec<Bytes> = held_blobs
            .iter()
            .filter(|bytes| handle_of(bytes) != evidence)
            .cloned()
            .collect();
        assert_eq!(
            lost_blobs.len() + 1,
            held_blobs.len(),
            "the {name} is one blob"
        );
        write_pile(&held_path, &held_blobs, std::slice::from_ref(&commit));
        write_pile(&lost_path, &lost_blobs, std::slice::from_ref(&commit));

        let held = observe(&held_path);
        let before = Hydration::new().advance(&held, &selection).await.unwrap();
        assert!(
            hashes(before.missing()).contains(&absent_data),
            "the believed COMMIT's absent data is requested ({name})"
        );
        assert!(
            !hashes(before.missing()).contains(&metadata),
            "its landed metadata is not ({name})"
        );

        let lost = observe(&lost_path);
        let fresh_lost = fresh_missing(&lost, &selection).await;
        assert!(
            !fresh_lost.contains(&absent_data),
            "without the {name} nothing admits the COMMIT"
        );
        let gone = before.advance(&lost, &selection).await.unwrap();
        assert_eq!(
            hashes(gone.missing()),
            fresh_lost,
            "the advance to the pile without the {name} asks for what a fresh one does"
        );

        let held_again = observe(&held_path);
        let back = gone.advance(&held_again, &selection).await.unwrap();
        let fresh_held = fresh_missing(&held_again, &selection).await;
        assert!(fresh_held.contains(&absent_data));
        assert_eq!(
            hashes(back.missing()),
            fresh_held,
            "and back once the {name} returns, the held pile reopened"
        );
        eprintln!("evidence ({name}): {:?}", back.counts());
    }
}
