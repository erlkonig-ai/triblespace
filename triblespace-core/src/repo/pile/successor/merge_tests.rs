//! Local keyed MERGE tests (goal `bbf400b6`):
//! - Host A carries a keyed successor to its 8-way LSM fixed point and attaches
//!   only the resulting merged frontier nodes.
//! - Host isolation (Astra negative control): after host A merges, opening as
//!   valid local host B believes zero of A's merges and verifies zero of A's
//!   merge signatures while still reading every foundation; reopening as A
//!   restores the compressed merged cover, with warm memo caching signature
//!   checks to zero on repeated snapshots.
//! - Unusable merges (missing signature blob, missing key blob, tampered
//!   signature, or missing merged result blob) never hide readable members.
//! - Adding one new uncovered commit after merge stays visible alongside the
//!   merged cover and attaches incrementally on the next pass.
//! - Switched store (`open_as_switched`) believes keyed host merges on a keyed
//!   successor and never believes legacy merges from the retained key there.

use std::collections::BTreeSet;
use std::path::PathBuf;

use anybytes::Bytes;
use ed25519_dalek::SigningKey;
use futures::executor::block_on;

use super::*;
use crate::blob::encodings::succinctarchive::{
    OrderedUniverse, Rank9AcceleratedSuccinctArchiveBlob, SuccinctArchiveBlob, UnionArchive,
};
use crate::blob::Blob;
use crate::capability::capability_action;
use crate::collection::records::{KEYED_ATTACH_SIGNATURE_CHECKS, KEYED_MERGE_SIGNATURE_CHECKS};
use crate::collection::successor::quorum_binding;
use crate::collection::succinctarchive_union::{raw_to_rank9, read_attached, simple_to_succinct};
use crate::collection::{
    descriptor, CollectionMerge, CollectionRealizationError, CollectionRecord,
    CollectionSnapshotExt, CollectionStore, CollectionStoreExt, KeyedMerge, ACTION_WRITE,
    KEYED_MERGE_BYTES_LEN, MERGE_INPUTS,
};
use crate::id::Id;
use crate::inline::encodings::hash::Handle;
use crate::metadata;
use crate::prelude::blobencodings::UTF8String;
use crate::prelude::{entity, find, pattern, ufoid, TribleSet};
use crate::repo::pile::Pile;
use crate::repo::{BlobStorePut, StorageFlush};

fn root() -> Signer {
    Signer::ml_dsa_44_from_seed(&[121; 32]).unwrap()
}

fn host_a() -> Signer {
    Signer::ml_dsa_44_from_seed(&[122; 32]).unwrap()
}

fn host_b() -> Signer {
    Signer::ml_dsa_44_from_seed(&[123; 32]).unwrap()
}

fn handle(signer: &Signer) -> Inline<Handle<SigningPublicKey>> {
    signer.public_key().get_handle()
}

type NameFact = (Id, Inline<Handle<UTF8String>>);

fn names_in_set(facts: &TribleSet) -> BTreeSet<NameFact> {
    find!(
        (e: Id, name: Inline<Handle<UTF8String>>),
        pattern!(facts, [{ ?e @ metadata::name: ?name }])
    )
    .collect()
}

fn names_in_union(facts: &UnionArchive<OrderedUniverse>) -> BTreeSet<NameFact> {
    find!(
        (e: Id, name: Inline<Handle<UTF8String>>),
        pattern!(facts, [{ ?e @ metadata::name: ?name }])
    )
    .collect()
}

struct MergeFixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    successor: Collection<SimpleArchive>,
    succinct: Collection<SuccinctArchiveBlob>,
    rank9: Collection<Rank9AcceleratedSuccinctArchiveBlob>,
    commits: Vec<KeyedCommit>,
    expected_facts: BTreeSet<NameFact>,
}

fn fixture(count: usize) -> MergeFixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keyed-merge.pile");
    std::fs::File::create(&path).unwrap();
    let mut pile = Pile::open(&path).unwrap();
    pile.refresh().unwrap();

    let r = root();
    let policy = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [r.public_key()],
        1,
    )
    .unwrap();
    let successor =
        pile.register_collection::<SimpleArchive>(
            descriptor::named_with_policies::<SimpleArchive>("keyed-merge-test", policy),
        )
        .unwrap();
    let succinct = pile.attach(successor, simple_to_succinct()).unwrap();
    let rank9 = pile.attach(successor, raw_to_rank9(succinct)).unwrap();

    let mut commits = Vec::with_capacity(count);
    let mut expected_facts = BTreeSet::new();
    for i in 0..count {
        let e = ufoid();
        let label = format!("doc-{i:03}");
        let mut frag = entity! { &e @ metadata::name: label.as_str() };
        let name_handle: Inline<Handle<UTF8String>> = frag.put(label);
        expected_facts.insert((e.id, name_handle));
        let commit = pile.commit_keyed(successor, &r, frag).unwrap();
        commits.push(commit);
    }
    pile.flush().unwrap();
    pile.close().unwrap();

    MergeFixture {
        _dir: dir,
        path,
        successor,
        succinct,
        rank9,
        commits,
        expected_facts,
    }
}

#[test]
fn keyed_merge_host_isolation_warm_cache_and_incremental_commit() {
    // 20 distinct commits: 20 -> two 8-way merges -> 2 + 4 = 6 frontier nodes.
    let f = fixture(20);
    let a = host_a();
    let b = host_b();

    // Wrong host refuses before writing a single byte.
    let len_before = std::fs::metadata(&f.path).unwrap().len();
    let mut pile_wrong = Pile::open_as_keyed(&f.path, handle(&b)).unwrap();
    pile_wrong.refresh().unwrap();
    let err = block_on(pile_wrong.maintain_keyed(f.successor, &a)).unwrap_err();
    assert!(
        matches!(err, CollectionRealizationError::KeyedHostMismatch { .. }),
        "expected KeyedHostMismatch, got {err:?}"
    );
    pile_wrong.close().unwrap();
    assert_eq!(
        std::fs::metadata(&f.path).unwrap().len(),
        len_before,
        "wrong-host maintain_keyed must write zero bytes"
    );

    // Host A carries + attaches the compressed 6-node frontier.
    let mut pile_a = Pile::open_as_keyed(&f.path, handle(&a)).unwrap();
    pile_a.refresh().unwrap();
    block_on(pile_a.maintain_attached_keyed(f.succinct, &a)).unwrap();
    let snap_a = block_on(pile_a.maintain_attached_keyed(f.rank9, &a)).unwrap();
    assert_eq!(
        snap_a
            .inner()
            .keyed_merges(f.successor.handle())
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        snap_a
            .inner()
            .keyed_attaches(f.rank9.handle())
            .unwrap()
            .len(),
        6
    );
    let att_a = snap_a.attached(f.rank9).unwrap();
    assert_eq!(att_a.cover().members().len(), 6);
    assert_eq!(att_a.support().len(), 20);
    assert_eq!(att_a.residual().len(), 0);
    let view_a = read_attached(&att_a).unwrap().into_value();
    assert_eq!(names_in_union(&view_a), f.expected_facts);
    let root_facts_a: TribleSet = snap_a.collection(f.successor).unwrap().view().unwrap();
    assert_eq!(names_in_set(&root_facts_a), f.expected_facts);
    drop((view_a, att_a, snap_a));
    pile_a.flush().unwrap();
    pile_a.close().unwrap();

    // Negative control: valid local signing host B opens the SAME pile.
    // B must believe ZERO of A's merges and verify ZERO of A's merge signatures,
    // while still reading all 20 foundations cleanly.
    KEYED_MERGE_SIGNATURE_CHECKS.set(0);
    KEYED_ATTACH_SIGNATURE_CHECKS.set(0);
    let mut pile_b = Pile::open_as_keyed(&f.path, handle(&b)).unwrap();
    pile_b.refresh().unwrap();
    let snap_b1 = pile_b.snapshot().unwrap();
    let col_b1 = snap_b1.collection(f.successor).unwrap();
    assert_eq!(
        col_b1.cover().members().len(),
        20,
        "B must not believe A's merges"
    );
    let facts_b1: TribleSet = col_b1.view().unwrap();
    assert_eq!(names_in_set(&facts_b1), f.expected_facts);
    let att_b1 = snap_b1.attached(f.rank9).unwrap();
    assert_eq!(
        att_b1.cover().members().len(),
        0,
        "B must not believe A's attaches"
    );
    assert_eq!(att_b1.residual().len(), 20);
    assert_eq!(
        KEYED_MERGE_SIGNATURE_CHECKS.get(),
        0,
        "B must not spend signature verification on A's merges"
    );
    assert_eq!(
        KEYED_ATTACH_SIGNATURE_CHECKS.get(),
        0,
        "B must not spend signature verification on A's attaches"
    );
    // Warm second snapshot on B stays isolated too.
    let snap_b2 = pile_b.snapshot().unwrap();
    assert_eq!(
        snap_b2
            .collection(f.successor)
            .unwrap()
            .cover()
            .members()
            .len(),
        20
    );
    drop((att_b1, col_b1, snap_b1, snap_b2));
    pile_b.close().unwrap();

    // Cold reopen as host A: verifies A's 2 merges + 6 attaches ONCE, then warm
    // second snapshot verifies ZERO additional signatures.
    KEYED_MERGE_SIGNATURE_CHECKS.set(0);
    KEYED_ATTACH_SIGNATURE_CHECKS.set(0);
    let mut pile_a2 = Pile::open_as_keyed(&f.path, handle(&a)).unwrap();
    pile_a2.refresh().unwrap();
    let snap_1 = pile_a2.snapshot().unwrap();
    let col_1 = snap_1.collection(f.successor).unwrap();
    assert_eq!(col_1.cover().members().len(), 6);
    assert_eq!(
        names_in_set(&col_1.view::<TribleSet>().unwrap()),
        f.expected_facts
    );
    let att_1 = snap_1.attached(f.rank9).unwrap();
    assert_eq!(att_1.cover().members().len(), 6);
    assert_eq!(att_1.residual().len(), 0);
    assert_eq!(
        names_in_union(&read_attached(&att_1).unwrap().into_value()),
        f.expected_facts
    );
    assert_eq!(KEYED_MERGE_SIGNATURE_CHECKS.get(), 2);
    assert_eq!(KEYED_ATTACH_SIGNATURE_CHECKS.get(), 6);

    // Warm snapshot on same open Pile: zero re-verifications.
    KEYED_MERGE_SIGNATURE_CHECKS.set(0);
    KEYED_ATTACH_SIGNATURE_CHECKS.set(0);
    let snap_2 = pile_a2.snapshot().unwrap();
    assert_eq!(
        snap_2
            .collection(f.successor)
            .unwrap()
            .cover()
            .members()
            .len(),
        6
    );
    assert_eq!(snap_2.attached(f.rank9).unwrap().cover().members().len(), 6);
    assert_eq!(KEYED_MERGE_SIGNATURE_CHECKS.get(), 0);
    assert_eq!(KEYED_ATTACH_SIGNATURE_CHECKS.get(), 0);
    drop((att_1, col_1, snap_1, snap_2));

    // Add one new uncovered commit after merge: visible immediately alongside
    // the 6 merged nodes (total 7 cover members), and incremental upkeep adds
    // only 1 new Rank9 attach (0 new merges).
    let r = root();
    let e_new = ufoid();
    let new_label = "doc-post-merge".to_owned();
    let mut new_frag = entity! { &e_new @ metadata::name: new_label.as_str() };
    let new_name: Inline<Handle<UTF8String>> = new_frag.put(new_label);
    let mut expected_21 = f.expected_facts.clone();
    expected_21.insert((e_new.id, new_name));
    pile_a2.commit_keyed(f.successor, &r, new_frag).unwrap();

    let snap_uncovered = pile_a2.snapshot().unwrap();
    assert_eq!(
        snap_uncovered
            .collection(f.successor)
            .unwrap()
            .cover()
            .members()
            .len(),
        7
    );
    assert_eq!(
        names_in_set(
            &snap_uncovered
                .collection(f.successor)
                .unwrap()
                .view::<TribleSet>()
                .unwrap()
        ),
        expected_21
    );
    let att_before = snap_uncovered.attached(f.rank9).unwrap();
    assert_eq!(att_before.cover().members().len(), 6);
    assert_eq!(att_before.residual().len(), 1);
    drop((att_before, snap_uncovered));

    block_on(pile_a2.maintain_attached_keyed(f.succinct, &a)).unwrap();
    let snap_after = block_on(pile_a2.maintain_attached_keyed(f.rank9, &a)).unwrap();
    assert_eq!(
        snap_after
            .inner()
            .keyed_merges(f.successor.handle())
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        snap_after
            .inner()
            .keyed_attaches(f.rank9.handle())
            .unwrap()
            .len(),
        7
    );
    let att_after = snap_after.attached(f.rank9).unwrap();
    assert_eq!(att_after.cover().members().len(), 7);
    assert_eq!(att_after.residual().len(), 0);
    assert_eq!(
        names_in_union(&read_attached(&att_after).unwrap().into_value()),
        expected_21
    );
    drop((att_after, snap_after));
    pile_a2.close().unwrap();
}

#[test]
fn unusable_keyed_merges_never_hide_readable_members() {
    let f = fixture(8);
    let a = host_a();

    let inputs: [CollectionData; MERGE_INPUTS] = f
        .commits
        .iter()
        .map(KeyedCommit::data)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();

    // Case 1: KeyedMerge whose key + signature blobs are never stored (unavailable).
    let phantom_result: CollectionData = Inline::new([0xAA; 32]);
    let (missing_blobs_merge, _key_blob, _sig_blob) =
        KeyedMerge::sign(&a, f.successor.handle(), inputs, phantom_result).unwrap();

    // Case 2: KeyedMerge with a tampered signature blob stored in the pile.
    let bad_result: CollectionData = Inline::new([0xBB; 32]);
    let (mut bad_sig_merge, key_blob, sig_blob) =
        KeyedMerge::sign(&a, f.successor.handle(), inputs, bad_result).unwrap();
    let mut tampered = sig_blob.bytes.as_ref().to_vec();
    tampered[0] ^= 0xFF;
    let tampered_blob = Blob::<SigningSignature>::new(Bytes::from_source(tampered));
    let tampered_handle = tampered_blob.get_handle();
    let mut bad_bytes = bad_sig_merge.to_bytes();
    bad_bytes[KEYED_MERGE_BYTES_LEN - 32..].copy_from_slice(&tampered_handle.raw);
    bad_sig_merge = KeyedMerge::from_bytes_trusted(&bad_bytes).unwrap();

    // Case 3: Validly signed KeyedMerge whose merged result blob is ABSENT.
    let missing_result: CollectionData = Inline::new([0xCC; 32]);
    let (valid_missing_result, key_blob_3, sig_blob_3) =
        KeyedMerge::sign(&a, f.successor.handle(), inputs, missing_result).unwrap();

    // Insert all three unusable merges (without putting missing_result blob).
    let mut pile = Pile::open_as_keyed(&f.path, handle(&a)).unwrap();
    pile.refresh().unwrap();
    pile.insert_keyed_merge(&missing_blobs_merge).unwrap();
    pile.put::<SigningPublicKey, _>(key_blob).unwrap();
    pile.put::<SigningSignature, _>(tampered_blob).unwrap();
    pile.insert_keyed_merge(&bad_sig_merge).unwrap();
    pile.put::<SigningPublicKey, _>(key_blob_3).unwrap();
    pile.put::<SigningSignature, _>(sig_blob_3).unwrap();
    pile.insert_keyed_merge(&valid_missing_result).unwrap();
    pile.flush().unwrap();
    pile.close().unwrap();

    // Cold reopen as A: must descend cleanly to all 8 readable foundations!
    let mut reopened = Pile::open_as_keyed(&f.path, handle(&a)).unwrap();
    reopened.refresh().unwrap();
    let snap = reopened.snapshot().unwrap();
    let col = snap.collection(f.successor).unwrap();
    assert_eq!(
        col.cover().members().len(),
        8,
        "unusable/absent-result merges must descend to the 8 readable foundations"
    );
    let facts: TribleSet = col.view().unwrap();
    assert_eq!(names_in_set(&facts), f.expected_facts);
    drop((col, snap));
    reopened.close().unwrap();
}

#[test]
fn switched_store_believes_keyed_merge_and_rejects_legacy_merge_on_successor() {
    let f = fixture(8);
    let a = host_a();
    let retained = SigningKey::from_bytes(&[77; 32]);
    let inputs: [CollectionData; MERGE_INPUTS] = f
        .commits
        .iter()
        .map(KeyedCommit::data)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();

    // Inject a legacy CollectionMerge signed by the retained Ed25519 key on
    // the keyed successor pointing at a bogus result handle.
    let bogus: CollectionData = Inline::new([0xDD; 32]);
    let legacy_merge =
        CollectionMerge::sign(&retained, f.successor.handle(), inputs, bogus).unwrap();
    let mut pile = Pile::open_as_switched(&f.path, retained.verifying_key(), handle(&a)).unwrap();
    pile.refresh().unwrap();
    pile.insert(CollectionRecord::Merge(legacy_merge)).unwrap();

    let snap_before = pile.snapshot().unwrap();
    assert_eq!(
        snap_before
            .collection(f.successor)
            .unwrap()
            .cover()
            .members()
            .len(),
        8,
        "switched store must never believe retained legacy MERGE on a keyed successor"
    );
    drop(snap_before);

    // Keyed carry with host A compresses 8 -> 1 cleanly on the switched store.
    let snap_after = block_on(pile.maintain_keyed(f.successor, &a)).unwrap();
    assert_eq!(
        snap_after
            .inner()
            .keyed_merges(f.successor.handle())
            .unwrap()
            .len(),
        1
    );
    let col = snap_after.collection(f.successor).unwrap();
    assert_eq!(col.cover().members().len(), 1);
    assert_eq!(
        names_in_set(&col.view::<TribleSet>().unwrap()),
        f.expected_facts
    );
    drop((col, snap_after));
    pile.close().unwrap();
}
