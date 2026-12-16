//! A switched node's store: the typed key H's keyed ATTACHes everywhere, and
//! the retained Ed25519 key P_old's MERGEs and legacy ATTACHes on legacy
//! collections only (DESIGN §4.2, §4.4). Which one a collection is comes from
//! its descriptor. Legacy maintenance with P_old refuses to publish on a
//! keyed successor, also work prepared on another store. Scratch piles and
//! seeded throwaway keys in temporary directories only.

use std::collections::BTreeSet;
use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use futures::executor::block_on;

use crate::blob::encodings::simplearchive::SimpleArchive;
use crate::blob::encodings::succinctarchive::{OrderedUniverse, SuccinctArchiveBlob, UnionArchive};
use crate::blob::encodings::UnknownBlob;
use crate::blob::Blob;
use crate::capability::capability_action;
use crate::collection::successor::quorum_binding;
use crate::collection::succinctarchive_union::simple_to_succinct;
use crate::collection::{
    descriptor, prepare_attached, AdmissionPolicy, Collection, CollectionAttach, CollectionData,
    CollectionHandle, CollectionMerge, CollectionPolicy, CollectionRead,
    CollectionRealizationError, CollectionRecord, CollectionSnapshotExt, CollectionStore,
    CollectionStoreExt, CoverageRead, ACTION_WRITE,
};
use crate::id::Id;
use crate::inline::encodings::hash::Handle;
use crate::inline::Inline;
use crate::metadata;
use crate::prelude::blobencodings::UTF8String;
use crate::prelude::{entity, find, pattern, ufoid, TribleSet};
use crate::repo::memoryrepo::MemoryRepo;
use crate::repo::pile::{Pile, PileSnapshot};
use crate::repo::{BlobStoreGet, BlobStoreList, BlobStorePut, SnapshotSource};
use crate::signing::{Signer, SigningPublicKey};

/// P_old: the node's retained Ed25519 key.
fn retained() -> SigningKey {
    SigningKey::from_bytes(&[111; 32])
}

/// An Ed25519 key that is not this node's.
fn stranger() -> SigningKey {
    SigningKey::from_bytes(&[112; 32])
}

/// The keyed successor's only WRITE root and the author of its documents.
fn root() -> Signer {
    Signer::ml_dsa_44_from_seed(&[121; 32]).unwrap()
}

/// H: the node's typed key.
fn typed() -> Signer {
    Signer::ml_dsa_44_from_seed(&[122; 32]).unwrap()
}

/// A typed key that is not this node's.
fn typed_stranger() -> Signer {
    Signer::ml_dsa_44_from_seed(&[123; 32]).unwrap()
}

fn handle(signer: &Signer) -> Inline<Handle<SigningPublicKey>> {
    signer.public_key().get_handle()
}

fn switched(path: &std::path::Path) -> Pile {
    Pile::open_as_switched(path, retained().verifying_key(), handle(&typed())).unwrap()
}

fn legacy_policy() -> CollectionPolicy {
    CollectionPolicy::new(
        AdmissionPolicy::direct(retained().verifying_key()),
        AdmissionPolicy::direct(retained().verifying_key()),
    )
}

/// The descriptor of a keyed successor whose only WRITE root is [`root`].
fn successor_descriptor(name: &str) -> crate::trible::Fragment {
    let binding = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [root().public_key()],
        1,
    )
    .unwrap();
    descriptor::named_with_policies::<SimpleArchive>(name, binding)
}

/// Bytes nobody reads: what the records below name as attachments and
/// merge results. Belief in a record never reads them.
fn marker(byte: u8) -> CollectionData {
    Inline::new([byte; 32])
}

const RETAINED_ATTACHMENT: u8 = 0xB1;
const TYPED_ATTACHMENT: u8 = 0xB2;
const STRANGER_ATTACHMENT: u8 = 0xB3;
const TYPED_STRANGER_ATTACHMENT: u8 = 0xB4;

/// A scratch pile with one legacy collection whose WRITE root is P_old and
/// one keyed successor whose WRITE root is [`root`], eight foundations
/// each, and a Succinct collection attached to each. The file is closed.
struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    legacy: Collection<SimpleArchive>,
    successor: Collection<SimpleArchive>,
    legacy_attached: Collection<SuccinctArchiveBlob>,
    successor_attached: Collection<SuccinctArchiveBlob>,
    legacy_nodes: Vec<CollectionData>,
    successor_nodes: Vec<CollectionData>,
}

fn document(collection: &str, n: usize) -> crate::trible::Fragment {
    let name = format!("{collection} document {n}");
    entity! { &ufoid() @ metadata::name: name }
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("switched.pile");
    std::fs::File::create(&path).unwrap();
    let mut pile = Pile::open(&path).unwrap();
    let legacy = pile.collection("switched legacy", legacy_policy()).unwrap();
    let successor = pile
        .register_collection::<SimpleArchive>(successor_descriptor("switched successor"))
        .unwrap();
    let legacy_attached = pile.attach(legacy, simple_to_succinct()).unwrap();
    let successor_attached = pile.attach(successor, simple_to_succinct()).unwrap();
    let legacy_nodes = (0..8)
        .map(|n| {
            pile.commit(legacy, &retained(), document("legacy", n))
                .unwrap()
                .data()
        })
        .collect();
    let successor_nodes = (0..8)
        .map(|n| {
            pile.commit_keyed(successor, &root(), document("successor", n))
                .unwrap()
                .data()
        })
        .collect();
    pile.close().unwrap();
    Fixture {
        _dir: dir,
        path,
        legacy,
        successor,
        legacy_attached,
        successor_attached,
        legacy_nodes,
        successor_nodes,
    }
}

impl Fixture {
    /// Append `key`'s MERGE of the collection's eight foundations to
    /// `result`.
    fn merge(&self, key: &SigningKey, collection: Collection<SimpleArchive>, result: u8) {
        let nodes = if collection == self.legacy {
            &self.legacy_nodes
        } else {
            &self.successor_nodes
        };
        let mut pile = Pile::open(&self.path).unwrap();
        let merge = CollectionMerge::sign(
            key,
            collection.handle(),
            nodes.iter().copied(),
            marker(result),
        )
        .unwrap();
        pile.insert(CollectionRecord::Merge(merge)).unwrap();
        pile.close().unwrap();
    }

    /// Append `key`'s legacy ATTACH of the first foundation into `attached`.
    fn attach(&self, key: &SigningKey, attached: Collection<SuccinctArchiveBlob>, attachment: u8) {
        let mut pile = Pile::open(&self.path).unwrap();
        let attach = CollectionAttach::sign(
            key,
            attached.handle(),
            self.first_node(attached),
            marker(attachment),
        );
        pile.insert(CollectionRecord::Attach(attach)).unwrap();
        pile.close().unwrap();
    }

    /// Append `signer`'s keyed ATTACH of the first foundation into
    /// `attached`.
    fn attach_keyed(
        &self,
        signer: &Signer,
        attached: Collection<SuccinctArchiveBlob>,
        attachment: u8,
    ) {
        let mut pile = Pile::open(&self.path).unwrap();
        pile.attach_keyed(
            signer,
            attached.handle(),
            self.first_node(attached),
            marker(attachment),
        )
        .unwrap();
        pile.close().unwrap();
    }

    fn first_node(&self, attached: Collection<SuccinctArchiveBlob>) -> CollectionData {
        if attached == self.legacy_attached {
            self.legacy_nodes[0]
        } else {
            self.successor_nodes[0]
        }
    }

    /// What a store believes of the records above: per collection, its
    /// frontier, and per attached collection, the attachments of the first
    /// foundation.
    fn seen(&self, pile: &mut Pile) -> Seen {
        let snapshot = pile.snapshot().unwrap();
        let frontier = |collection: Collection<SimpleArchive>| -> BTreeSet<CollectionData> {
            let lineage = BTreeSet::from([collection.handle()]);
            snapshot
                .index(&lineage)
                .unwrap()
                .published()
                .frontier(collection.handle())
                .collect()
        };
        let attachments = |attached: Collection<SuccinctArchiveBlob>| -> BTreeSet<CollectionData> {
            let lineage = BTreeSet::from([attached.handle()]);
            snapshot
                .index(&lineage)
                .unwrap()
                .published()
                .attachments(attached.handle(), self.first_node(attached))
                .into_iter()
                .collect()
        };
        Seen {
            legacy: frontier(self.legacy),
            successor: frontier(self.successor),
            legacy_attached: attachments(self.legacy_attached),
            successor_attached: attachments(self.successor_attached),
        }
    }

    fn merged(&self, result: u8) -> BTreeSet<CollectionData> {
        BTreeSet::from([marker(result)])
    }

    fn unmerged(&self, collection: Collection<SimpleArchive>) -> BTreeSet<CollectionData> {
        if collection == self.legacy {
            self.legacy_nodes.iter().copied().collect()
        } else {
            self.successor_nodes.iter().copied().collect()
        }
    }
}

#[derive(Debug)]
struct Seen {
    legacy: BTreeSet<CollectionData>,
    successor: BTreeSet<CollectionData>,
    legacy_attached: BTreeSet<CollectionData>,
    successor_attached: BTreeSet<CollectionData>,
}

fn attachments(bytes: &[u8]) -> BTreeSet<CollectionData> {
    bytes.iter().map(|byte| marker(*byte)).collect()
}

/// Read once in the store that is open, then again after a cold reopen.
fn seen_twice(fixture: &Fixture, open: impl Fn() -> Pile) -> [Seen; 2] {
    let mut pile = open();
    let warm = fixture.seen(&mut pile);
    pile.close().unwrap();
    let mut pile = open();
    let cold = fixture.seen(&mut pile);
    pile.close().unwrap();
    [warm, cold]
}

#[test]
fn a_switched_store_believes_the_retained_keys_merge_and_attach_on_a_legacy_collection() {
    let fixture = fixture();
    fixture.merge(&retained(), fixture.legacy, 0xA1);
    fixture.attach(&retained(), fixture.legacy_attached, RETAINED_ATTACHMENT);
    for seen in seen_twice(&fixture, || switched(&fixture.path)) {
        assert_eq!(seen.legacy, fixture.merged(0xA1), "{seen:?}");
        assert_eq!(
            seen.legacy_attached,
            attachments(&[RETAINED_ATTACHMENT]),
            "{seen:?}"
        );
    }
}

#[test]
fn a_switched_store_believes_no_retained_merge_or_attach_on_a_keyed_successor() {
    let fixture = fixture();
    fixture.merge(&retained(), fixture.successor, 0xA2);
    fixture.attach(&retained(), fixture.successor_attached, RETAINED_ATTACHMENT);
    for seen in seen_twice(&fixture, || switched(&fixture.path)) {
        assert_eq!(
            seen.successor,
            fixture.unmerged(fixture.successor),
            "a retained MERGE on a keyed successor was believed: {seen:?}"
        );
        assert!(
            seen.successor_attached.is_empty(),
            "a retained ATTACH into a successor's attached collection was believed: {seen:?}"
        );
    }
    // Nothing of it stays parked: the descriptors are resident, so the
    // decision is final, and a refused join keeps no inputs.
    let mut pile = switched(&fixture.path);
    let snapshot = pile.snapshot().unwrap();
    let lineage = BTreeSet::from([
        fixture.successor.handle(),
        fixture.successor_attached.handle(),
    ]);
    let index = snapshot.index(&lineage).unwrap();
    assert_eq!(index.parked(), 0);
    assert_eq!(index.stored_joins(), 0);
    assert!(index
        .published()
        .producers(fixture.successor.handle(), marker(0xA2))
        .is_empty());
    drop(snapshot);
    pile.close().unwrap();
}

#[test]
fn a_switched_store_believes_the_typed_keys_keyed_attach_on_both() {
    let fixture = fixture();
    fixture.attach_keyed(&typed(), fixture.legacy_attached, TYPED_ATTACHMENT);
    fixture.attach_keyed(&typed(), fixture.successor_attached, TYPED_ATTACHMENT);
    for seen in seen_twice(&fixture, || switched(&fixture.path)) {
        assert_eq!(
            seen.legacy_attached,
            attachments(&[TYPED_ATTACHMENT]),
            "{seen:?}"
        );
        assert_eq!(
            seen.successor_attached,
            attachments(&[TYPED_ATTACHMENT]),
            "{seen:?}"
        );
    }
}

#[test]
fn a_switched_store_believes_no_other_keys_records_on_either() {
    let fixture = fixture();
    for collection in [fixture.legacy, fixture.successor] {
        fixture.merge(&stranger(), collection, 0xA3);
    }
    for attached in [fixture.legacy_attached, fixture.successor_attached] {
        fixture.attach(&stranger(), attached, STRANGER_ATTACHMENT);
        fixture.attach_keyed(&typed_stranger(), attached, TYPED_STRANGER_ATTACHMENT);
    }
    for seen in seen_twice(&fixture, || switched(&fixture.path)) {
        assert_eq!(seen.legacy, fixture.unmerged(fixture.legacy), "{seen:?}");
        assert_eq!(
            seen.successor,
            fixture.unmerged(fixture.successor),
            "{seen:?}"
        );
        assert!(seen.legacy_attached.is_empty(), "{seen:?}");
        assert!(seen.successor_attached.is_empty(), "{seen:?}");
    }
}

/// The two single-identity stores over the same records believe exactly
/// what they did before a switched store existed: P_old's MERGEs and
/// ATTACHes everywhere and no keyed ATTACH, or H's keyed ATTACHes
/// everywhere and nothing of P_old's.
#[test]
fn the_retained_key_alone_and_the_typed_key_alone_believe_what_they_did_before() {
    let fixture = fixture();
    fixture.merge(&retained(), fixture.legacy, 0xA1);
    fixture.merge(&retained(), fixture.successor, 0xA2);
    for attached in [fixture.legacy_attached, fixture.successor_attached] {
        fixture.attach(&retained(), attached, RETAINED_ATTACHMENT);
        fixture.attach_keyed(&typed(), attached, TYPED_ATTACHMENT);
    }
    let legacy_host = || Pile::open_as(&fixture.path, retained().verifying_key()).unwrap();
    for seen in seen_twice(&fixture, legacy_host) {
        assert_eq!(seen.legacy, fixture.merged(0xA1), "legacy host: {seen:?}");
        assert_eq!(
            seen.successor,
            fixture.merged(0xA2),
            "legacy host: {seen:?}"
        );
        let retained_only = attachments(&[RETAINED_ATTACHMENT]);
        assert_eq!(seen.legacy_attached, retained_only, "legacy host: {seen:?}");
        assert_eq!(
            seen.successor_attached, retained_only,
            "legacy host: {seen:?}"
        );
    }
    let keyed_host = || Pile::open_as_keyed(&fixture.path, handle(&typed())).unwrap();
    for seen in seen_twice(&fixture, keyed_host) {
        assert_eq!(
            seen.legacy,
            fixture.unmerged(fixture.legacy),
            "keyed host: {seen:?}"
        );
        assert_eq!(
            seen.successor,
            fixture.unmerged(fixture.successor),
            "keyed host: {seen:?}"
        );
        let typed_only = attachments(&[TYPED_ATTACHMENT]);
        assert_eq!(seen.legacy_attached, typed_only, "keyed host: {seen:?}");
        assert_eq!(seen.successor_attached, typed_only, "keyed host: {seen:?}");
    }
    // The switched store over the same records, for contrast.
    for seen in seen_twice(&fixture, || switched(&fixture.path)) {
        assert_eq!(seen.legacy, fixture.merged(0xA1), "switched: {seen:?}");
        assert_eq!(
            seen.successor,
            fixture.unmerged(fixture.successor),
            "switched: {seen:?}"
        );
        assert_eq!(
            seen.legacy_attached,
            attachments(&[RETAINED_ATTACHMENT, TYPED_ATTACHMENT]),
            "switched: {seen:?}"
        );
        assert_eq!(
            seen.successor_attached,
            attachments(&[TYPED_ATTACHMENT]),
            "switched: {seen:?}"
        );
    }
}

/// Every blob of `holder` but `except`, as the pile will hold them.
fn blobs_but(holder: &mut MemoryRepo, except: CollectionHandle) -> Vec<Blob<UnknownBlob>> {
    let snapshot = holder.snapshot().unwrap();
    snapshot
        .blobs()
        .map(|info| info.unwrap().handle)
        .filter(|handle| handle.raw != except.raw)
        .map(|handle| {
            snapshot
                .get::<Blob<UnknownBlob>, UnknownBlob>(handle)
                .unwrap()
        })
        .collect()
}

fn descriptor_blob(holder: &mut MemoryRepo, collection: CollectionHandle) -> Blob<UnknownBlob> {
    holder
        .snapshot()
        .unwrap()
        .get(collection.transmute())
        .unwrap()
}

fn record_count(pile: &mut Pile) -> usize {
    pile.snapshot().unwrap().records().unwrap().count()
}

/// The parent's descriptor lands after the ATTACH, in the same open store:
/// the ATTACH waits on it and is decided when it lands, with no reopen and
/// no record appended again. A legacy parent is then believed; a keyed
/// successor parent is not, and nothing waits any more.
#[test]
fn a_retained_attach_waits_for_its_parents_descriptor_and_is_decided_when_it_lands() {
    for successor_parent in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("late-parent.pile");
        std::fs::File::create(&path).unwrap();
        let mut holder = MemoryRepo::default();
        let parent = if successor_parent {
            holder
                .register_collection::<SimpleArchive>(successor_descriptor("late successor"))
                .unwrap()
        } else {
            holder.collection("late legacy", legacy_policy()).unwrap()
        };
        let attached = holder.attach(parent, simple_to_succinct()).unwrap();
        let node = marker(0xC1);

        let mut pile = switched(&path);
        for blob in blobs_but(&mut holder, parent.handle()) {
            pile.put::<UnknownBlob, _>(blob).unwrap();
        }
        pile.insert(CollectionRecord::Attach(CollectionAttach::sign(
            &retained(),
            attached.handle(),
            node,
            marker(RETAINED_ATTACHMENT),
        )))
        .unwrap();
        let lineage = BTreeSet::from([attached.handle()]);
        let before = pile.snapshot().unwrap().index(&lineage).unwrap();
        assert!(
            before
                .published()
                .attachments(attached.handle(), node)
                .is_empty(),
            "believed before its parent's descriptor landed (successor parent: {successor_parent})"
        );
        assert_eq!(before.awaiting_lineage_in(attached.handle()), 1);
        assert_eq!(
            before.awaited_lineage_in(attached.handle()),
            BTreeSet::from([parent.handle()])
        );
        let records = record_count(&mut pile);

        pile.put::<UnknownBlob, _>(descriptor_blob(&mut holder, parent.handle()))
            .unwrap();
        let after = pile.snapshot().unwrap().index(&lineage).unwrap();
        assert_eq!(
            record_count(&mut pile),
            records,
            "nothing was appended again"
        );
        assert_eq!(after.awaiting_lineage_in(attached.handle()), 0);
        let believed = after.published().attachments(attached.handle(), node);
        if successor_parent {
            assert!(
                believed.is_empty(),
                "believed on a keyed successor: {believed:?}"
            );
        } else {
            assert_eq!(believed, vec![marker(RETAINED_ATTACHMENT)]);
        }
        pile.close().unwrap();
    }
}

/// A retained MERGE into a collection whose own descriptor is not resident
/// waits on that descriptor beside the foundations it joins, and is
/// believed when it lands, in the same open store.
#[test]
fn a_retained_merge_waits_for_its_collections_descriptor_and_is_believed_when_it_lands() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("late-merge.pile");
    std::fs::File::create(&path).unwrap();
    let mut holder = MemoryRepo::default();
    let collection = holder.collection("late merge", legacy_policy()).unwrap();
    let commits: Vec<_> = (0..8)
        .map(|n| {
            holder
                .commit(collection, &retained(), document("late merge", n))
                .unwrap()
        })
        .collect();
    let merge = CollectionMerge::sign(
        &retained(),
        collection.handle(),
        commits.iter().map(|commit| commit.data()),
        marker(0xA4),
    )
    .unwrap();

    let mut pile = switched(&path);
    for blob in blobs_but(&mut holder, collection.handle()) {
        pile.put::<UnknownBlob, _>(blob).unwrap();
    }
    for commit in &commits {
        pile.insert(CollectionRecord::Commit(*commit)).unwrap();
    }
    pile.insert(CollectionRecord::Merge(merge)).unwrap();
    let lineage = BTreeSet::from([collection.handle()]);
    let before = pile.snapshot().unwrap().index(&lineage).unwrap();
    assert_eq!(before.published().frontier(collection.handle()).count(), 0);
    assert_eq!(
        before.awaiting_lineage_in(collection.handle()),
        9,
        "the MERGE waits on the descriptor beside its eight foundations"
    );
    let records = record_count(&mut pile);

    pile.put::<UnknownBlob, _>(descriptor_blob(&mut holder, collection.handle()))
        .unwrap();
    let after = pile.snapshot().unwrap().index(&lineage).unwrap();
    assert_eq!(record_count(&mut pile), records);
    assert_eq!(after.parked(), 0);
    assert_eq!(
        after
            .published()
            .frontier(collection.handle())
            .collect::<Vec<_>>(),
        vec![marker(0xA4)]
    );
    pile.close().unwrap();
}

type NameFact = (Id, Inline<Handle<UTF8String>>);

fn names_through(
    snapshot: &PileSnapshot,
    attached: Collection<SuccinctArchiveBlob>,
) -> BTreeSet<NameFact> {
    let observed = snapshot.attached(attached).unwrap();
    let view: UnionArchive<OrderedUniverse> = observed.view().unwrap();
    find!(
        (e: Id, name: Inline<Handle<UTF8String>>),
        pattern!(&view, [{ ?e @ metadata::name: ?name }])
    )
    .collect()
}

fn names_in(pile: &mut Pile, nodes: &[CollectionData]) -> BTreeSet<NameFact> {
    let snapshot = pile.snapshot().unwrap();
    let mut names = BTreeSet::new();
    for node in nodes {
        let facts: TribleSet = snapshot
            .get::<TribleSet, SimpleArchive>(Handle::<SimpleArchive>::from_hash(*node))
            .unwrap();
        names.extend(find!(
            (e: Id, name: Inline<Handle<UTF8String>>),
            pattern!(&facts, [{ ?e @ metadata::name: ?name }])
        ));
    }
    names
}

/// Legacy maintenance with the retained key on a switched store: it carries
/// and attaches a legacy collection, readable through the attached view,
/// and refuses a keyed successor before it signs or appends anything.
#[test]
fn retained_key_maintenance_on_a_switched_store_refuses_a_keyed_successor() {
    let fixture = fixture();
    let mut pile = switched(&fixture.path);
    let records = record_count(&mut pile);

    assert!(matches!(
        block_on(pile.maintain(fixture.successor, &retained())),
        Err(CollectionRealizationError::HostMismatch { host: None, .. })
    ));
    assert!(matches!(
        block_on(pile.ensure_attached(fixture.successor_attached, &retained())),
        Err(CollectionRealizationError::HostMismatch { host: None, .. })
    ));
    let snapshot = pile.snapshot().unwrap();
    assert!(matches!(
        prepare_attached::<SuccinctArchiveBlob, _>(
            &snapshot,
            fixture.successor_attached,
            &retained(),
            crate::budget::Budget::SourceBytes(u64::MAX),
        ),
        Err(CollectionRealizationError::HostMismatch { host: None, .. })
    ));
    drop(snapshot);
    assert_eq!(record_count(&mut pile), records, "nothing was appended");

    // The legacy collection is maintained as it always was.
    block_on(pile.maintain(fixture.legacy, &retained())).unwrap();
    block_on(pile.ensure_attached(fixture.legacy_attached, &retained())).unwrap();
    let expected = names_in(&mut pile, &fixture.legacy_nodes);
    assert_eq!(expected.len(), 8);
    pile.close().unwrap();
    let mut pile = switched(&fixture.path);
    let seen = fixture.seen(&mut pile);
    assert_eq!(seen.legacy.len(), 1, "the carry was believed: {seen:?}");
    let snapshot = pile.snapshot().unwrap();
    assert_eq!(names_through(&snapshot, fixture.legacy_attached), expected);
    drop(snapshot);
    pile.close().unwrap();
}

#[test]
fn bounded_keyed_attachments_require_the_preparing_host_at_publication() {
    use crate::budget::{Budget, Progress};
    use crate::collection::{prepare_attached_keyed_with, CanonicalAttachment};
    let fixture = fixture();
    let target = fixture.successor_attached;
    let key = typed();
    let other = typed_stranger();
    let mut pile = switched(&fixture.path);
    let expected = names_in(&mut pile, &fixture.successor_nodes);
    let snapshot = pile.snapshot().unwrap();
    let prepare = |signer: &Signer, bytes| {
        prepare_attached_keyed_with::<CanonicalAttachment<SuccinctArchiveBlob>, _>(
            &snapshot,
            target,
            signer,
            Budget::SourceBytes(bytes),
        )
    };
    assert!(matches!(
        prepare(&other, u64::MAX),
        Err(CollectionRealizationError::KeyedHostMismatch { .. })
    ));
    let wrong_host = prepare(&key, u64::MAX).unwrap();
    let wrong_key = prepare(&key, u64::MAX).unwrap();
    // Even a zero byte allowance permits one indivisible first image.
    let first = prepare(&key, 0).unwrap();
    assert_eq!(first.progress(), Progress::Partial);
    drop(snapshot);
    pile.close().unwrap();

    // The destination trusts the other signer. Neither switching signers
    // nor carrying the original signer to that host may publish the images.
    let mut elsewhere = Pile::open_as_keyed(&fixture.path, handle(&other)).unwrap();
    for (work, signer) in [(wrong_host, &key), (wrong_key, &other)] {
        assert!(matches!(
            work.publish_keyed(&mut elsewhere, signer),
            Err(CollectionRealizationError::KeyedHostMismatch { .. })
        ));
    }
    elsewhere.close().unwrap();
    let mut pile = switched(&fixture.path);
    assert!(names_through(&pile.snapshot().unwrap(), target).is_empty());
    assert_eq!(first.publish_keyed(&mut pile, &key).unwrap(), 1);
    let remaining = prepare_attached_keyed_with::<CanonicalAttachment<SuccinctArchiveBlob>, _>(
        &pile.snapshot().unwrap(),
        target,
        &key,
        Budget::Full,
    )
    .unwrap();
    assert_eq!(remaining.progress(), Progress::Complete);
    assert_eq!(remaining.publish_keyed(&mut pile, &key).unwrap(), 7);
    pile.close().unwrap();
    let mut pile = Pile::open_as_keyed(&fixture.path, handle(&key)).unwrap();
    assert_eq!(names_through(&pile.snapshot().unwrap(), target), expected);
    pile.close().unwrap();
}

/// Attachment work prepared on a store that believes P_old everywhere is
/// not published onto a switched store for a successor's attached
/// collection; the same work for a legacy one is.
#[test]
fn work_prepared_elsewhere_is_not_published_onto_a_switched_stores_successor() {
    let fixture = fixture();
    let mut elsewhere = Pile::open_as(&fixture.path, retained().verifying_key()).unwrap();
    let snapshot = elsewhere.snapshot().unwrap();
    let prepare = |attached| {
        prepare_attached::<SuccinctArchiveBlob, _>(
            &snapshot,
            attached,
            &retained(),
            crate::budget::Budget::SourceBytes(u64::MAX),
        )
        .unwrap()
    };
    let for_successor = prepare(fixture.successor_attached);
    let for_legacy = prepare(fixture.legacy_attached);
    drop(snapshot);
    elsewhere.close().unwrap();

    let mut pile = switched(&fixture.path);
    let records = record_count(&mut pile);
    assert!(matches!(
        for_successor.publish(&mut pile, &retained()),
        Err(CollectionRealizationError::HostMismatch { host: None, .. })
    ));
    assert_eq!(record_count(&mut pile), records, "nothing was appended");
    assert_eq!(for_legacy.publish(&mut pile, &retained()).unwrap(), 8);
    let seen = fixture.seen(&mut pile);
    assert_eq!(seen.legacy_attached.len(), 1, "{seen:?}");
    assert!(seen.successor_attached.is_empty(), "{seen:?}");
    pile.close().unwrap();
}

/// A descriptor whose own policy links a binding tagged as an ML-DSA-44
/// quorum is a keyed successor however malformed that binding is (here it
/// has no threshold, definition or root), even beside an otherwise working
/// legacy policy: the retained key's legacy COMMITs are still admitted by
/// that policy, but its MERGE and ATTACH are not believed and maintenance
/// with it is refused. A tagged entity the descriptor does not link counts
/// for nothing: that collection stays legacy.
#[test]
fn a_linked_malformed_quorum_binding_makes_a_successor_and_an_unlinked_tag_does_not() {
    use crate::collection::successor::KIND_ML_DSA_44_QUORUM;
    use crate::collection::successor::{ml_dsa_44_bindings, ml_dsa_44_quorum_roots};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("malformed.pile");
    std::fs::File::create(&path).unwrap();
    let mut pile = Pile::open(&path).unwrap();
    let linked = descriptor::named_with_policies::<SimpleArchive>(
        "malformed linked binding",
        legacy_policy().fragment() + entity! { metadata::tag: KIND_ML_DSA_44_QUORUM },
    );
    let unlinked = descriptor::named_with_policies::<SimpleArchive>(
        "unlinked tag",
        legacy_policy().fragment(),
    ) + entity! { metadata::tag: KIND_ML_DSA_44_QUORUM };
    for facts in [linked.facts(), unlinked.facts()] {
        assert!(ml_dsa_44_quorum_roots(facts).is_empty());
        assert!(ml_dsa_44_bindings(facts).is_empty());
    }
    let malformed = pile.register_collection::<SimpleArchive>(linked).unwrap();
    let control = pile.register_collection::<SimpleArchive>(unlinked).unwrap();
    let mut nodes = Vec::new();
    for (collection, attachment) in [(malformed, 0xD1), (control, 0xD2)] {
        let attached = pile.attach(collection, simple_to_succinct()).unwrap();
        let data: Vec<_> = (0..8)
            .map(|n| {
                pile.commit(collection, &retained(), document("malformed", n))
                    .unwrap()
                    .data()
            })
            .collect();
        let merge = CollectionMerge::sign(
            &retained(),
            collection.handle(),
            data.iter().copied(),
            marker(attachment),
        )
        .unwrap();
        pile.insert(CollectionRecord::Merge(merge)).unwrap();
        pile.insert(CollectionRecord::Attach(CollectionAttach::sign(
            &retained(),
            attached.handle(),
            data[0],
            marker(attachment),
        )))
        .unwrap();
        nodes.push((collection, attached, data));
    }
    pile.close().unwrap();

    let mut pile = switched(&path);
    let snapshot = pile.snapshot().unwrap();
    for (collection, attached, data) in &nodes {
        let is_malformed = *collection == malformed;
        let lineage = BTreeSet::from([collection.handle(), attached.handle()]);
        let index = snapshot.index(&lineage).unwrap();
        let frontier: BTreeSet<_> = index.published().frontier(collection.handle()).collect();
        let attachments = index.published().attachments(attached.handle(), data[0]);
        if is_malformed {
            assert_eq!(
                frontier,
                data.iter().copied().collect(),
                "the legacy COMMITs are admitted and the retained MERGE is not believed"
            );
            assert!(attachments.is_empty(), "{attachments:?}");
        } else {
            assert_eq!(frontier, BTreeSet::from([marker(0xD2)]));
            assert_eq!(attachments, vec![marker(0xD2)]);
        }
    }
    drop(snapshot);
    let records = record_count(&mut pile);
    assert!(matches!(
        block_on(pile.maintain(malformed, &retained())),
        Err(CollectionRealizationError::HostMismatch { host: None, .. })
    ));
    assert_eq!(record_count(&mut pile), records, "nothing was appended");
    pile.close().unwrap();
}
