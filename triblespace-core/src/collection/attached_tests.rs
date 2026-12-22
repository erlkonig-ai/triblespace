//! Attached collections: which attachments a reader uses, maintenance of
//! the parent's frontier, the fold's treatment of ATTACHes, and the
//! cover-query equivalence law for every attachment this crate defines.

use std::collections::BTreeSet;

use ed25519_dalek::SigningKey;
use futures::executor::block_on;

use crate::attribute::Attribute;
use crate::blob::encodings::entity_id_set::{genid_attribute_values, EntityIdSet, EntityIdSetBlob};
use crate::blob::encodings::simplearchive::SimpleArchive;
use crate::blob::encodings::succinctarchive::{
    OrderedUniverse, Rank9AcceleratedSuccinctArchiveBlob, SuccinctArchiveBlob, UnionArchive,
};
use crate::blob::{Blob, IntoBlob};
use crate::collection::latest::{latest_states, LatestBlob, LatestIndex};
use crate::collection::lww_register::{register_coordinates, LwwIndex, LwwRegisterBlob};
use crate::collection::succinctarchive_union::{raw_to_rank9, simple_to_succinct};
use crate::collection::{
    empty_metadata_handle, simplearchive_union, succinctarchive_union, AdmissionPolicy, Collection,
    CollectionAttach, CollectionAttachment, CollectionCommit, CollectionData, CollectionDerive,
    CollectionEncoding, CollectionMerge, CollectionOperationError, CollectionPolicy,
    CollectionRead, CollectionRealizationError, CollectionRecord, CollectionSnapshotExt,
    CollectionStore, CollectionStoreExt, Cover, CoverageRead, SourceLocator, TryFromCover,
};
use crate::id::{ExclusiveId, Id};
use crate::inline::encodings::genid::GenId;
use crate::inline::encodings::hash::Handle;
use crate::inline::encodings::time::{i128_to_ordered_be, NsTAIInterval};
use crate::inline::Inline;
use crate::macros::entity;
use crate::metadata;
use crate::repo::memoryrepo::MemoryRepo;
use crate::repo::{BlobStoreGet, BlobStoreMeta, BlobStorePut, SnapshotSource, StoreRead};
use crate::trible::{Fragment, Trible, TribleSet, TRIBLE_LEN};

fn host() -> SigningKey {
    SigningKey::from_bytes(&[91; 32])
}

fn other() -> SigningKey {
    SigningKey::from_bytes(&[92; 32])
}

/// Count durable ATTACH additions, not a producer's reported work count.
fn upkeep_with<M: super::AttachMapping>(
    store: &mut MemoryRepo,
    target: Collection<M::Target>,
    key: &SigningKey,
    bytes: u64,
) -> Result<usize, CollectionRealizationError> {
    budgeted::<M>(
        store,
        target,
        key,
        crate::budget::Budget::SourceBytes(bytes),
    )
    .map(|(added, _)| added)
}

/// Durable ATTACH additions of one bounded call, and what it says is left.
fn budgeted<M: super::AttachMapping>(
    store: &mut MemoryRepo,
    target: Collection<M::Target>,
    key: &SigningKey,
    budget: crate::budget::Budget,
) -> Result<(usize, crate::budget::Progress), CollectionRealizationError> {
    let maps = |store: &mut MemoryRepo| {
        store
            .snapshot()
            .unwrap()
            .records()
            .unwrap()
            .filter(|record| matches!(record, Ok(CollectionRecord::Attach(_))))
            .count()
    };
    let before = maps(store);
    let (_, progress) = block_on(store.ensure_attached_limited_with::<M>(target, key, budget))?;
    Ok((maps(store) - before, progress))
}

fn upkeep<T: CollectionAttachment>(
    store: &mut MemoryRepo,
    target: Collection<T>,
    key: &SigningKey,
    bytes: u64,
) -> Result<usize, CollectionRealizationError> {
    upkeep_with::<super::CanonicalAttachment<T>>(store, target, key, bytes)
}

fn policy() -> CollectionPolicy {
    CollectionPolicy::new(
        AdmissionPolicy::direct(host().verifying_key()),
        AdmissionPolicy::direct(host().verifying_key()),
    )
}

#[test]
fn named_recipes_preserve_canonical_attachment_descriptor_bytes() {
    fn check<T: CollectionAttachment>(
        store: &mut MemoryRepo,
        parent: Collection<SimpleArchive>,
        argument: T::Argument,
        recipe: impl super::AttachMapping<Target = T>,
    ) -> Collection<T> {
        let old = super::descriptor::attaching_with(
            parent.handle(),
            &super::CanonicalAttachment::<T>::new(argument),
        );
        let old: Blob<SimpleArchive> = old.facts().to_blob();
        let attached = store.attach(parent, recipe).unwrap();
        assert_eq!(attached.handle(), old.get_handle());
        let snapshot = store.snapshot().unwrap();
        let new: Blob<SimpleArchive> = snapshot.get(attached.handle()).unwrap();
        assert_eq!(new.bytes, old.bytes);
        attached
    }

    let mut store = MemoryRepo::default();
    let parent = store
        .collection("attachment recipe identity", policy())
        .unwrap();
    let succinct = check(&mut store, parent, (), simple_to_succinct());
    check(&mut store, parent, succinct, raw_to_rank9(succinct));
    let attribute = metadata::supersedes.id();
    check(
        &mut store,
        parent,
        attribute,
        genid_attribute_values(attribute),
    );
    check(&mut store, parent, attribute, latest_states(attribute));
    let coordinates = (attribute, metadata::tag.id());
    check(
        &mut store,
        parent,
        coordinates,
        register_coordinates(coordinates.0, coordinates.1),
    );
}

fn id(byte: u8) -> Id {
    Id::new([byte; 16]).unwrap()
}

fn row(entity: u8, attribute: u8, value: u8) -> TribleSet {
    let mut data = [value; TRIBLE_LEN];
    data[..16].fill(entity);
    data[16..32].fill(attribute);
    [Trible::force_raw(data).unwrap()].into_iter().collect()
}

fn data<E: crate::blob::BlobEncoding>(blob: &Blob<E>) -> CollectionData {
    Handle::<E>::to_hash(blob.get_handle())
}

/// A store hosted by [`host`] with one root and its Succinct attachment.
fn succinct_root(
    name: &str,
) -> (
    MemoryRepo,
    Collection<SimpleArchive>,
    Collection<SuccinctArchiveBlob>,
) {
    let mut store = MemoryRepo::for_host(host().verifying_key());
    let root = store.collection(name, policy()).unwrap();
    let attached = store.attach(root, simple_to_succinct()).unwrap();
    (store, root, attached)
}

/// Map `node` through Succinct, store the image and publish `key`'s ATTACH.
fn map_succinct(
    store: &mut MemoryRepo,
    attached: Collection<SuccinctArchiveBlob>,
    node: CollectionData,
    key: &SigningKey,
) -> CollectionData {
    let snapshot = store.snapshot().unwrap();
    let bytes: Blob<SimpleArchive> = snapshot
        .get(Handle::<SimpleArchive>::from_hash(node))
        .unwrap();
    drop(snapshot);
    let image = succinctarchive_union::derive_element(&bytes).unwrap();
    let attachment = data(&image);
    store.put::<SuccinctArchiveBlob, _>(image).unwrap();
    store
        .insert(CollectionRecord::Attach(CollectionAttach::sign(
            key,
            attached.handle(),
            node,
            attachment,
        )))
        .unwrap();
    attachment
}

fn commit(
    store: &mut MemoryRepo,
    root: Collection<SimpleArchive>,
    facts: TribleSet,
) -> CollectionData {
    store
        .commit(root, &host(), Fragment::from(facts))
        .unwrap()
        .data()
}

fn members<E: CollectionEncoding>(cover: &Cover<E>) -> BTreeSet<CollectionData> {
    cover
        .members()
        .map(|member| Handle::<E>::to_hash(member))
        .collect()
}

fn residual<R: StoreRead, E: CollectionEncoding>(
    attached: &crate::collection::AttachedSnapshot<R, E>,
) -> BTreeSet<CollectionData> {
    attached.residual().data_members().collect()
}

fn facts_of(snapshot: &impl StoreRead, attached: Collection<SuccinctArchiveBlob>) -> TribleSet {
    snapshot
        .attached(attached)
        .unwrap()
        .view::<UnionArchive<OrderedUniverse>>()
        .unwrap()
        .iter()
        .collect()
}

// ---------------------------------------------------------------------------
// The usable-attachment descent.
// ---------------------------------------------------------------------------

#[test]
fn a_usable_attachment_is_taken() {
    let (mut store, root, attached) = succinct_root("taken");
    let node = commit(&mut store, root, row(1, 2, 3));
    let attachment = map_succinct(&mut store, attached, node, &host());
    let snapshot = store.snapshot().unwrap();
    let read = snapshot.attached(attached).unwrap();
    assert_eq!(members(read.cover()), BTreeSet::from([attachment]));
    assert!(read.residual().is_empty());
    assert_eq!(
        read.support().data_members().collect::<Vec<_>>(),
        vec![node]
    );
    assert_eq!(facts_of(&snapshot, attached), row(1, 2, 3));
}

/// Eight commits carried into one merge, each commit attached, and the
/// merge's attachment given by an ATTACH whose bytes are not here.
#[test]
fn a_believed_map_whose_bytes_are_absent_is_descended() {
    let (mut store, root, attached) = succinct_root("absent-bytes");
    let mut children = BTreeSet::new();
    let mut expected = TribleSet::new();
    for byte in 1..=8u8 {
        expected += row(byte, 2, 3);
        children.insert(commit(&mut store, root, row(byte, 2, 3)));
    }
    block_on(store.maintain(root, &host())).unwrap();
    let snapshot = store.snapshot().unwrap();
    let merged: Vec<_> = CoverageRead::coverage(&snapshot, &BTreeSet::from([root.handle()]))
        .unwrap()
        .frontier(root.handle())
        .collect();
    drop(snapshot);
    assert_eq!(merged.len(), 1);
    let mut attachments = BTreeSet::new();
    for child in &children {
        attachments.insert(map_succinct(&mut store, attached, *child, &host()));
    }
    store
        .insert(CollectionRecord::Attach(CollectionAttach::sign(
            &host(),
            attached.handle(),
            merged[0],
            Inline::new([0xAB; 32]),
        )))
        .unwrap();
    let snapshot = store.snapshot().unwrap();
    let read = snapshot.attached(attached).unwrap();
    assert_eq!(members(read.cover()), attachments);
    assert!(read.residual().is_empty());
    assert_eq!(facts_of(&snapshot, attached), expected);
}

/// A merged node's Rank9 attachment whose Succinct child is not here is not
/// usable; its children's complete Rank9 attachments are.
#[test]
fn a_resident_rank9_whose_succinct_child_is_absent_is_descended() {
    let mut store = MemoryRepo::for_host(host().verifying_key());
    let root = store.collection("rank9-descent", policy()).unwrap();
    let succinct = store.attach(root, simple_to_succinct()).unwrap();
    let rank9 = store.attach(root, raw_to_rank9(succinct)).unwrap();
    let mut children = Vec::new();
    for byte in 1..=8u8 {
        children.push(commit(&mut store, root, row(byte, 4, 5)));
    }
    block_on(store.maintain(root, &host())).unwrap();
    let snapshot = store.snapshot().unwrap();
    let merged = CoverageRead::coverage(&snapshot, &BTreeSet::from([root.handle()]))
        .unwrap()
        .frontier(root.handle())
        .next()
        .unwrap();
    let merged_bytes: Blob<SimpleArchive> = snapshot
        .get(Handle::<SimpleArchive>::from_hash(merged))
        .unwrap();
    drop(snapshot);
    // The merged node's accelerator, with its raw child never stored.
    let raw = succinctarchive_union::derive_element(&merged_bytes).unwrap();
    let accelerated =
        crate::blob::encodings::succinctarchive::SuccinctArchive::<OrderedUniverse>::build_accelerated_root(raw)
            .unwrap();
    let merged_attachment = data(&accelerated);
    store
        .put::<Rank9AcceleratedSuccinctArchiveBlob, _>(accelerated)
        .unwrap();
    store
        .insert(CollectionRecord::Attach(CollectionAttach::sign(
            &host(),
            rank9.handle(),
            merged,
            merged_attachment,
        )))
        .unwrap();
    // Every child complete: its Succinct attachment, then its Rank9 one.
    let mut expected = BTreeSet::new();
    for child in &children {
        let raw = map_succinct(&mut store, succinct, *child, &host());
        let snapshot = store.snapshot().unwrap();
        let node: Blob<SimpleArchive> = snapshot
            .get(Handle::<SimpleArchive>::from_hash(*child))
            .unwrap();
        let image = <Rank9AcceleratedSuccinctArchiveBlob as CollectionAttachment>::map(
            &succinct,
            &node,
            &[raw],
            &snapshot,
        )
        .unwrap();
        drop(snapshot);
        expected.insert(data(&image));
        let attachment = store
            .put::<Rank9AcceleratedSuccinctArchiveBlob, _>(image)
            .unwrap();
        store
            .insert(CollectionRecord::Attach(CollectionAttach::sign(
                &host(),
                rank9.handle(),
                *child,
                Handle::<Rank9AcceleratedSuccinctArchiveBlob>::to_hash(attachment),
            )))
            .unwrap();
    }
    let snapshot = store.snapshot().unwrap();
    let read = snapshot.attached(rank9).unwrap();
    assert!(!members(read.cover()).contains(&merged_attachment));
    assert_eq!(members(read.cover()), expected);
    assert!(read.residual().is_empty());
    let view: UnionArchive<OrderedUniverse> = read.view().unwrap();
    assert_eq!(view.iter().count(), 8);
}

/// Another key's ATTACH, arriving by `cat`, is never used, even with its bytes
/// here: the node stays in the residual.
#[test]
fn a_foreign_map_is_never_used() {
    let (mut store, root, attached) = succinct_root("foreign-map");
    let node = commit(&mut store, root, row(1, 2, 3));
    map_succinct(&mut store, attached, node, &other());
    let snapshot = store.snapshot().unwrap();
    let read = snapshot.attached(attached).unwrap();
    assert!(read.cover().is_empty());
    assert_eq!(residual(&read), BTreeSet::from([node]));
    // The fold never believed it at all.
    let coverage = CoverageRead::coverage(&snapshot, &BTreeSet::from([attached.handle()])).unwrap();
    assert!(coverage.attachments(attached.handle(), node).is_empty());
}

/// An ATTACH for a node the parent's lattice does not reach -- one only another
/// key's merge produced, or no node of the parent at all -- is never used.
#[test]
fn a_map_for_a_node_the_lattice_does_not_reach_is_never_used() {
    let (mut store, root, attached) = succinct_root("unreached");
    let nodes: Vec<_> = (1..=8)
        .map(|n| commit(&mut store, root, row(n, 2, 3)))
        .collect();
    // Another key joins eight actual foundations; this host believes no such node.
    let snapshot = store.snapshot().unwrap();
    let inputs: Vec<Blob<SimpleArchive>> = nodes
        .iter()
        .map(|node| {
            snapshot
                .get(Handle::<SimpleArchive>::from_hash(*node))
                .unwrap()
        })
        .collect();
    let joined = simplearchive_union::join_all(&inputs).unwrap();
    drop(snapshot);
    let foreign = data(&joined);
    store.put::<SimpleArchive, _>(joined).unwrap();
    store
        .insert(CollectionRecord::Merge(
            CollectionMerge::sign(&other(), root.handle(), nodes.iter().copied(), foreign).unwrap(),
        ))
        .unwrap();
    let unreached = map_succinct(&mut store, attached, foreign, &host());
    // An unrelated archive, no node of the parent.
    let stray: Blob<SimpleArchive> = row(9, 9, 9).to_blob();
    let stray_node = data(&stray);
    store.put::<SimpleArchive, _>(stray).unwrap();
    let stray_attachment = map_succinct(&mut store, attached, stray_node, &host());

    let snapshot = store.snapshot().unwrap();
    let read = snapshot.attached(attached).unwrap();
    let taken = members(read.cover());
    assert!(!taken.contains(&unreached));
    assert!(!taken.contains(&stray_attachment));
    assert_eq!(residual(&read), nodes.into_iter().collect::<BTreeSet<_>>());
}

/// A host join still waiting for an input's support is no producer, and it
/// changes nothing a reader sees: the attached read of a store holding it is
/// the read of the same store without it.
///
/// The join claims `z` is seven attached foundations plus `y`, whose bytes
/// exist but which has no support, so it stays blocked and consumes nothing.
/// That is the whole observable contract. Whether a reader would descend a
/// blocked join cannot be seen through the read at all: every node with a
/// row is reachable through driven joins anyway, and a node without one is
/// never taken, so the walk's own filter is pinned by `producers` alone.
#[test]
fn a_blocked_own_join_changes_nothing_a_reader_sees() {
    fn read_with_join(blocked: bool) -> (BTreeSet<CollectionData>, BTreeSet<CollectionData>) {
        let (mut store, root, attached) = succinct_root("blocked");
        let mut facts = TribleSet::new();
        let mut inputs = Vec::new();
        for n in 1..=7 {
            facts += row(n, 2, 3);
            inputs.push(commit(&mut store, root, row(n, 2, 3)));
        }
        let unattested: Blob<SimpleArchive> = row(8, 2, 3).to_blob();
        let y = data(&unattested);
        store.put::<SimpleArchive, _>(unattested).unwrap();
        facts += row(8, 2, 3);
        let z = commit(&mut store, root, facts);
        if blocked {
            let joined = inputs.iter().copied().chain([y]);
            store
                .insert(CollectionRecord::Merge(
                    CollectionMerge::sign(&host(), root.handle(), joined, z).unwrap(),
                ))
                .unwrap();
        }
        for input in inputs {
            map_succinct(&mut store, attached, input, &host());
        }
        let snapshot = store.snapshot().unwrap();
        let coverage = CoverageRead::coverage(&snapshot, &BTreeSet::from([root.handle()])).unwrap();
        assert_eq!(coverage.has_blocked(root.handle()), blocked);
        assert!(
            coverage.producers(root.handle(), z).is_empty(),
            "a blocked join names no producer of its result"
        );
        let read = snapshot.attached(attached).unwrap();
        assert_eq!(residual(&read), BTreeSet::from([z]));
        (members(read.cover()), residual(&read))
    }
    assert_eq!(read_with_join(true), read_with_join(false));
}

/// An absorption `MERGE(c1..c7, m) -> m` names its result among its inputs:
/// descending an unattached `m` skips that self-edge and ends. A cycle of
/// host joins ends too.
#[test]
fn a_self_edge_and_a_cycle_terminate() {
    let (mut store, root, attached) = succinct_root("self-edge");
    let mut children = Vec::new();
    for byte in 1..=8u8 {
        children.push(commit(&mut store, root, row(byte, 2, 3)));
    }
    block_on(store.maintain(root, &host())).unwrap();
    let snapshot = store.snapshot().unwrap();
    let merged = CoverageRead::coverage(&snapshot, &BTreeSet::from([root.handle()]))
        .unwrap()
        .frontier(root.handle())
        .next()
        .unwrap();
    drop(snapshot);
    store
        .insert(CollectionRecord::Merge(
            CollectionMerge::sign(
                &host(),
                root.handle(),
                children[..7].iter().copied().chain([merged]),
                merged,
            )
            .unwrap(),
        ))
        .unwrap();
    let mut attachments = BTreeSet::new();
    for child in &children {
        attachments.insert(map_succinct(&mut store, attached, *child, &host()));
    }
    let snapshot = store.snapshot().unwrap();
    let read = snapshot.attached(attached).unwrap();
    assert_eq!(members(read.cover()), attachments);
    assert!(read.residual().is_empty());
    drop(snapshot);

    // An adversarial cycle of host claims: g joins eight foundations, and
    // the eighth claims to join g and the first seven. The fold must terminate
    // even though the host's second assertion is not a valid payload union.
    let (mut store, root, attached) = succinct_root("cycle");
    let foundations: Vec<_> = (1..=8)
        .map(|n| commit(&mut store, root, row(n, 1, 1)))
        .collect();
    let g: CollectionData = Inline::new([0x77; 32]);
    let back_edge: Vec<_> = foundations[..7].iter().copied().chain([g]).collect();
    for (inputs, result) in [(foundations.clone(), g), (back_edge, foundations[7])] {
        store
            .insert(CollectionRecord::Merge(
                CollectionMerge::sign(&host(), root.handle(), inputs, result).unwrap(),
            ))
            .unwrap();
    }
    let snapshot = store.snapshot().unwrap();
    let read = snapshot.attached(attached).unwrap();
    assert!(read.cover().is_empty());
    // The read terminates. What the parent stands on is the fold's answer:
    // every node of the cycle consumes another, so nothing is left for an
    // attachment to reach or to miss.
    let (believed, _) = CoverageRead::coverage(&snapshot, &BTreeSet::from([root.handle()]))
        .unwrap()
        .frontier_support(root.handle());
    assert_eq!(
        residual(&read),
        believed
            .iter_ordered()
            .map(|raw| Inline::new(*raw))
            .collect::<BTreeSet<CollectionData>>()
    );
    assert!(residual(&read).is_subset(&foundations.into_iter().collect::<BTreeSet<_>>()));
}

/// A foundation without an attachment is the residual, named, whether its
/// bytes are here (read it raw, or build it) or not (a gap).
#[test]
fn a_foundation_without_an_attachment_is_the_residual() {
    let (mut store, root, attached) = succinct_root("residual");
    let here = commit(&mut store, root, row(1, 2, 3));
    // A commit record whose payload never arrived.
    let absent: CollectionData = Inline::new([0x55; 32]);
    store
        .insert(CollectionRecord::Commit(CollectionCommit::sign(
            &host(),
            root.handle(),
            absent,
            empty_metadata_handle(),
        )))
        .unwrap();
    let snapshot = store.snapshot().unwrap();
    let read = snapshot.attached(attached).unwrap();
    assert!(read.cover().is_empty());
    assert_eq!(residual(&read), BTreeSet::from([here, absent]));
    assert!(snapshot
        .metadata(Handle::<SimpleArchive>::from_hash(here))
        .unwrap()
        .is_some());
    assert!(snapshot
        .metadata(Handle::<SimpleArchive>::from_hash(absent))
        .unwrap()
        .is_none());
    // Maintenance attaches what it holds and leaves the gap.
    let after = block_on(store.maintain_attached(attached, &host())).unwrap();
    let read = after.attached(attached).unwrap();
    assert_eq!(read.cover().len(), 1);
    assert_eq!(residual(&read), BTreeSet::from([absent]));
}

/// Supports and usability come from one observation: an ATTACH arriving, or an
/// attachment's bytes arriving, moves an attached read off current.
#[test]
fn a_map_or_attachment_bytes_arriving_moves_the_read_off_current() {
    let (mut store, root, attached) = succinct_root("current");
    let node = commit(&mut store, root, row(1, 2, 3));
    let before = store.snapshot().unwrap();
    let read = before.attached(attached).unwrap();
    assert!(read.is_current(&store.snapshot().unwrap()));

    // The ATTACH first, its bytes not yet here.
    let image = succinctarchive_union::derive_element(
        &before
            .get::<Blob<SimpleArchive>, _>(Handle::<SimpleArchive>::from_hash(node))
            .unwrap(),
    )
    .unwrap();
    store
        .insert(CollectionRecord::Attach(CollectionAttach::sign(
            &host(),
            attached.handle(),
            node,
            data(&image),
        )))
        .unwrap();
    let with_map = store.snapshot().unwrap();
    assert!(!read.is_current(&with_map));
    let read = with_map.attached(attached).unwrap();
    assert!(
        read.cover().is_empty(),
        "the attachment's bytes are not here"
    );
    assert!(read.is_current(&store.snapshot().unwrap()));

    store.put::<SuccinctArchiveBlob, _>(image).unwrap();
    let with_bytes = store.snapshot().unwrap();
    assert!(!read.is_current(&with_bytes));
    let read = with_bytes.attached(attached).unwrap();
    assert_eq!(read.cover().len(), 1);
    assert!(read.residual().is_empty());
}

/// A foundation no attachment reaches is the residual, which a reader may
/// read from its own bytes; those bytes arriving moves the read off current
/// even though no record changed.
#[test]
fn a_residual_foundations_bytes_arriving_moves_the_read_off_current() {
    let (mut store, root, attached) = succinct_root("residual");
    let payload: Blob<SimpleArchive> = row(4, 5, 6).to_blob();
    let node = data(&payload);
    store
        .insert(CollectionRecord::Commit(CollectionCommit::sign(
            &host(),
            root.handle(),
            node,
            empty_metadata_handle(),
        )))
        .unwrap();
    let before = store.snapshot().unwrap();
    let read = before.attached(attached).unwrap();
    assert_eq!(read.residual().len(), 1);
    assert!(read.is_current(&store.snapshot().unwrap()));

    store.put::<SimpleArchive, _>(payload).unwrap();
    assert!(!read.is_current(&store.snapshot().unwrap()));
}

/// Resident, missing and malformed source bodies all remain named residuals;
/// an ordinary read uses only the one stored attachment.
#[test]
fn read_attached_never_builds_resident_or_malformed_residuals() {
    let (mut store, root, attached) = succinct_root("raw");
    let first = commit(&mut store, root, row(1, 2, 3));
    map_succinct(&mut store, attached, first, &host());
    let resident = commit(&mut store, root, row(4, 5, 6));
    let absent: Blob<SimpleArchive> = row(7, 8, 9).to_blob();
    let absent = data(&absent);
    // Bytes that are here but are no archive at all.
    let malformed: CollectionData = Inline::new(
        store
            .put::<crate::blob::encodings::UnknownBlob, _>(crate::blob::Bytes::from_source(
                vec![0xEE; TRIBLE_LEN - 1],
            ))
            .unwrap()
            .raw,
    );
    for node in [absent, malformed] {
        store
            .insert(CollectionRecord::Commit(CollectionCommit::sign(
                &host(),
                root.handle(),
                node,
                empty_metadata_handle(),
            )))
            .unwrap();
    }

    let snapshot = store.snapshot().unwrap();
    let read = snapshot.attached(attached).unwrap();
    assert_eq!(read.cover().len(), 1);
    assert_eq!(read.residual().len(), 3);
    let union = succinctarchive_union::read_attached(&read).unwrap();
    assert_eq!(
        union.value().segment_count(),
        1,
        "only the persisted attachment"
    );
    let expected = row(1, 2, 3);
    assert_eq!(union.value().iter().collect::<TribleSet>(), expected);
    assert_eq!(
        union.unread().data_members().collect::<BTreeSet<_>>(),
        BTreeSet::from([resident, absent, malformed]),
        "what the read leaves out is named, never dropped"
    );
}

/// The stored register stays behind until explicit upkeep. Its frozen read
/// names both resident and absent residuals instead of inventing a winner.
#[test]
fn a_register_read_waits_for_durable_upkeep() {
    let mut store = MemoryRepo::for_host(host().verifying_key());
    let root = store.collection("register-residual", policy()).unwrap();
    let register = store
        .attach(
            root,
            register_coordinates(state_of().id(), written_at().id()),
        )
        .unwrap();
    let (goal, other_goal) = (id(100), id(101));
    let mut first = lww_identity(id(1), goal);
    first += lww_order(id(1), 10);
    commit(&mut store, root, first);
    block_on(store.maintain_attached(register, &host())).unwrap();
    // Written after maintenance: a newer state of `goal`, and a register
    // nothing attached has seen.
    let mut later = lww_identity(id(2), goal);
    later += lww_order(id(2), 20);
    later += lww_identity(id(3), other_goal);
    later += lww_order(id(3), 5);
    commit(&mut store, root, later);
    let absent: CollectionData = Inline::new([0x66; 32]);
    store
        .insert(CollectionRecord::Commit(CollectionCommit::sign(
            &host(),
            root.handle(),
            absent,
            empty_metadata_handle(),
        )))
        .unwrap();

    let snapshot = store.snapshot().unwrap();
    let attached = snapshot.attached(register).unwrap();
    assert_eq!(attached.cover().len(), 1);
    assert_eq!(attached.residual().len(), 2);
    let cover_only = attached.view::<LwwIndex>().unwrap().query().unwrap();
    assert_eq!(cover_only.winner(goal), Some(id(1)));
    assert_eq!(cover_only.winner(other_goal), None);

    // Nothing was stored or published by the read.
    assert_eq!(
        store.snapshot().unwrap().records().unwrap().count(),
        snapshot.records().unwrap().count()
    );
    assert_eq!(upkeep(&mut store, register, &host(), u64::MAX).unwrap(), 1);
    let after = store.snapshot().unwrap();
    let complete = after.attached(register).unwrap();
    assert_eq!(
        complete.residual().data_members().collect::<Vec<_>>(),
        vec![absent]
    );
    let winners = complete.view::<LwwIndex>().unwrap().query().unwrap();
    assert_eq!(winners.winner(goal), Some(id(2)));
    assert_eq!(winners.winner(other_goal), Some(id(3)));
    assert_eq!(
        attached.residual().len(),
        2,
        "the old observation does not change"
    );
}

/// A register no ATTACH has ever reached -- a host where nothing has attached
/// it yet -- reports pending until durable upkeep.
#[test]
fn a_register_nothing_attached_is_pending_until_upkeep() {
    let mut store = MemoryRepo::for_host(host().verifying_key());
    let root = store.collection("register-fresh", policy()).unwrap();
    let register = store
        .attach(
            root,
            register_coordinates(state_of().id(), written_at().id()),
        )
        .unwrap();
    for (state, nanos) in [(1u8, 10i128), (2, 30), (3, 20)] {
        let mut facts = lww_identity(id(state), id(100));
        facts += lww_order(id(state), nanos);
        commit(&mut store, root, facts);
    }
    let snapshot = store.snapshot().unwrap();
    let attached = snapshot.attached(register).unwrap();
    assert!(attached.cover().is_empty());
    assert_eq!(attached.residual().len(), 3);
    let index = attached.view::<LwwIndex>().unwrap();
    assert_eq!(index.query().unwrap().winner(id(100)), None);
    assert_eq!(upkeep(&mut store, register, &host(), u64::MAX).unwrap(), 3);
    let fresh = store.snapshot().unwrap().attached(register).unwrap();
    assert!(fresh.residual().is_empty());
    let index = fresh.view::<LwwIndex>().unwrap();
    assert_eq!(index.query().unwrap().winner(id(100)), Some(id(2)));
}

/// A mapping that reads a sibling's attachment cannot be built here for a
/// residual node, so the generic read names every residual foundation
/// unread; the specialized fact reader follows the same stored-only rule.
#[test]
fn a_read_through_a_mapping_with_siblings_names_its_residual_unread() {
    let mut store = MemoryRepo::for_host(host().verifying_key());
    let root = store.collection("rank9-residual", policy()).unwrap();
    let succinct = store.attach(root, simple_to_succinct()).unwrap();
    let rank9 = store.attach(root, raw_to_rank9(succinct)).unwrap();
    let node = commit(&mut store, root, row(1, 2, 3));
    let snapshot = store.snapshot().unwrap();
    let attached = snapshot.attached(rank9).unwrap();
    let generic = attached.view::<UnionArchive<OrderedUniverse>>().unwrap();
    assert_eq!(
        attached.residual().data_members().collect::<Vec<_>>(),
        vec![node]
    );
    assert_eq!(generic.iter().count(), 0);
    let facts = succinctarchive_union::read_attached(&attached).unwrap();
    assert_eq!(facts.unread().len(), 1);
    assert_eq!(facts.value().iter().count(), 0);
    assert_eq!(upkeep(&mut store, rank9, &host(), u64::MAX).unwrap(), 0);
    assert_eq!(upkeep(&mut store, succinct, &host(), u64::MAX).unwrap(), 1);
    assert_eq!(upkeep(&mut store, rank9, &host(), u64::MAX).unwrap(), 1);
    let after = store.snapshot().unwrap().attached(rank9).unwrap();
    let persisted = succinctarchive_union::read_attached(&after).unwrap();
    assert!(persisted.unread().is_empty());
    assert_eq!(
        persisted.value().iter().collect::<TribleSet>(),
        row(1, 2, 3)
    );
    assert_eq!(facts.unread().len(), 1);
}

/// The carry is a root's: aimed at an attached collection it is refused,
/// and nothing is published.
#[test]
fn the_carry_refuses_an_attached_target() {
    let (mut store, root, attached) = succinct_root("carry-attached");
    for byte in 1..=8u8 {
        commit(&mut store, root, row(byte, 2, 3));
    }
    let before = store.snapshot().unwrap().records().unwrap().count();
    let aimed = Collection::<SimpleArchive>::from_handle(attached.handle());
    let refused = block_on(store.maintain(aimed, &host()));
    assert!(
        matches!(
            refused,
            Err(CollectionRealizationError::InvalidCover(ref reason))
                if reason.contains("attached collection")
        ),
        "{:?}",
        refused.err()
    );
    assert_eq!(store.snapshot().unwrap().records().unwrap().count(), before);
}

/// A COMMIT, DERIVE or MERGE aimed at an attached collection attests
/// nothing: it is dropped, not parked, and makes no row.
#[test]
fn a_commit_derive_or_merge_aimed_at_an_attached_handle_is_not_parked() {
    let (mut store, root, attached) = succinct_root("aimed");
    let payload: Blob<SimpleArchive> = row(1, 2, 3).to_blob();
    let node = data(&payload);
    store.put::<SimpleArchive, _>(payload).unwrap();
    let nodes: Vec<_> = (1..=8)
        .map(|n| commit(&mut store, root, row(n, 2, 3)))
        .collect();
    let other_node = nodes[1];
    for record in [
        CollectionRecord::Commit(CollectionCommit::sign(
            &host(),
            attached.handle(),
            node,
            empty_metadata_handle(),
        )),
        CollectionRecord::Derive(CollectionDerive::sign(
            &host(),
            attached.handle(),
            SourceLocator::of(node.raw),
            other_node,
        )),
        CollectionRecord::Merge(
            CollectionMerge::sign(&host(), attached.handle(), nodes, node).unwrap(),
        ),
    ] {
        store.insert(record).unwrap();
    }
    let snapshot = store.snapshot().unwrap();
    let index = snapshot
        .index(&BTreeSet::from([attached.handle()]))
        .unwrap();
    assert_eq!(index.parked(), 0);
    assert_eq!(index.stored_joins(), 0);
    assert!(index.coverage(attached.handle(), node).is_none());
    assert!(index.coverage(attached.handle(), other_node).is_none());
    assert_eq!(index.published().frontier(attached.handle()).count(), 0);
}

/// Known limit (review finding, 2026-09-28): the fold believes a host
/// MERGE without its collection's descriptor, so one aimed at an attached
/// collection whose descriptor is not here yet is believed, and stays
/// stored and blocked after the descriptor arrives: an attached collection
/// never gives its inputs a support. It is bookkeeping and nothing more. The
/// attached collection gains no row or frontier node from it, nothing
/// reads an attached collection's joins, and the root's own join, decided
/// the same way, is carried as usual.
#[test]
fn a_host_merge_into_an_attached_handle_before_its_descriptor_stays_inert() {
    // The descriptors, and the policy definitions they name, are made
    // elsewhere; this store holds them only later.
    use crate::blob::encodings::UnknownBlob;
    use crate::repo::BlobStoreList;
    let (mut elsewhere, root, attached) = succinct_root("late-descriptor");
    let snapshot = elsewhere.snapshot().unwrap();
    let descriptors: Vec<Blob<UnknownBlob>> = snapshot
        .blobs()
        .map(|info| snapshot.get(info.unwrap().handle).unwrap())
        .collect();
    drop(snapshot);

    let mut store = MemoryRepo::for_host(host().verifying_key());
    let mut nodes = Vec::new();
    for byte in 1..=8u8 {
        let payload: Blob<SimpleArchive> = row(byte, 2, 3).to_blob();
        nodes.push(data(&payload));
        store.put::<SimpleArchive, _>(payload).unwrap();
        store
            .insert(CollectionRecord::Commit(CollectionCommit::sign(
                &host(),
                root.handle(),
                *nodes.last().unwrap(),
                empty_metadata_handle(),
            )))
            .unwrap();
    }
    let result: CollectionData = Inline::new([0x77; 32]);
    store
        .insert(CollectionRecord::Merge(
            CollectionMerge::sign(&host(), root.handle(), nodes.iter().copied(), result).unwrap(),
        ))
        .unwrap();
    store
        .insert(CollectionRecord::Merge(
            CollectionMerge::sign(&host(), attached.handle(), nodes.iter().copied(), nodes[0])
                .unwrap(),
        ))
        .unwrap();
    // Both joins are decided while neither descriptor is here.
    let lineage = BTreeSet::from([root.handle(), attached.handle()]);
    drop(store.snapshot().unwrap().index(&lineage).unwrap());

    for descriptor in descriptors {
        store.put::<UnknownBlob, _>(descriptor).unwrap();
    }
    let snapshot = store.snapshot().unwrap();
    let index = snapshot.index(&lineage).unwrap();
    assert_eq!(index.parked(), 0);
    assert_eq!(
        index
            .published()
            .frontier(root.handle())
            .collect::<Vec<_>>(),
        vec![result]
    );
    // The limit: the attached collection's join is kept and blocked...
    assert_eq!(index.stored_joins(), 2);
    assert!(index.published().has_blocked(attached.handle()));
    // ...and nothing else sees it.
    assert_eq!(index.published().frontier(attached.handle()).count(), 0);
    assert!(index.coverage(attached.handle(), nodes[0]).is_none());
    // An attached read walks the parent's lattice: no attachment yet, so
    // every foundation of the root is residual, as without that join.
    let read = snapshot.attached(attached).unwrap();
    assert!(read.cover().members().next().is_none());
    assert_eq!(
        read.residual().data_members().collect::<BTreeSet<_>>(),
        nodes.iter().copied().collect()
    );
}

/// A descriptor naming two parents is still attached: a COMMIT aimed at it
/// is dropped like one aimed at any attached collection, never parked
/// waiting for a descriptor that is already here. How many parents it names
/// is no question for the fold; a reader that walks one parent's lattice
/// declines to read it.
#[test]
fn a_descriptor_naming_two_parents_is_attached_and_parks_nothing() {
    use crate::collection::records::{
        collection_mapping, collection_parent, collection_representation,
        KIND_COLLECTION_DESCRIPTOR,
    };
    use crate::metadata::MetaDescribe;
    let mut store = MemoryRepo::for_host(host().verifying_key());
    let first = store.collection("first-parent", policy()).unwrap();
    let second = store.collection("second-parent", policy()).unwrap();
    let descriptor = entity! {
        metadata::tag: KIND_COLLECTION_DESCRIPTOR,
        collection_parent*: [first.handle(), second.handle()],
        collection_representation*: <SuccinctArchiveBlob as MetaDescribe>::describe(),
        collection_mapping*: <SuccinctArchiveBlob as CollectionAttachment>::fragment(&()),
    };
    let handle = crate::collection::descriptor::put_closure(&mut store, &descriptor).unwrap();
    assert_eq!(
        crate::collection::descriptor::parents(descriptor.facts())
            .unwrap()
            .len(),
        2
    );
    let payload: Blob<SimpleArchive> = row(1, 2, 3).to_blob();
    let node = data(&payload);
    store.put::<SimpleArchive, _>(payload).unwrap();
    store
        .insert(CollectionRecord::Commit(CollectionCommit::sign(
            &host(),
            handle,
            node,
            empty_metadata_handle(),
        )))
        .unwrap();
    let snapshot = store.snapshot().unwrap();
    let index = snapshot.index(&BTreeSet::from([handle])).unwrap();
    assert_eq!(index.parked(), 0);
    assert!(index.coverage(handle, node).is_none());
    let attached = Collection::<SuccinctArchiveBlob>::from_handle(handle);
    let refused = snapshot.attached(attached);
    assert!(matches!(
        refused,
        Err(CollectionRealizationError::InvalidCover(_))
    ));
}

/// One maintenance pass carries the parent before it attaches: eight
/// commits become one merge, and only that node is mapped.
#[test]
fn maintenance_attaches_the_frontier_the_carry_leaves() {
    let (mut store, root, attached) = succinct_root("post-carry");
    let mut expected = TribleSet::new();
    for byte in 1..=8u8 {
        expected += row(byte, 2, 3);
        commit(&mut store, root, row(byte, 2, 3));
    }
    let snapshot = block_on(store.maintain_attached(attached, &host())).unwrap();
    let maps: Vec<CollectionAttach> = snapshot
        .select_records(&BTreeSet::from([
            crate::collection::CollectionRecordSelector::Collection(attached.handle()),
        ]))
        .unwrap()
        .into_iter()
        .filter_map(|record| match record {
            CollectionRecord::Attach(map) => Some(map),
            _ => None,
        })
        .collect();
    assert_eq!(maps.len(), 1, "one ATTACH, for the merged node only");
    let merged = CoverageRead::coverage(&snapshot, &BTreeSet::from([root.handle()]))
        .unwrap()
        .frontier(root.handle())
        .collect::<Vec<_>>();
    assert_eq!(merged, vec![maps[0].node()]);
    assert_eq!(facts_of(&snapshot, attached), expected);
    // A fixed point: a second pass publishes nothing.
    let again = block_on(store.maintain_attached(attached, &host())).unwrap();
    assert_eq!(
        again.records().unwrap().count(),
        snapshot.records().unwrap().count()
    );
}

/// A key that is not the store's host cannot attach: its ATTACHes would be
/// believed nowhere here.
#[test]
fn attaching_with_a_key_that_is_not_the_host_is_an_error() {
    let (mut store, root, attached) = succinct_root("not-host");
    commit(&mut store, root, row(1, 2, 3));
    assert!(matches!(
        block_on(store.ensure_attached(attached, &other())),
        Err(CollectionRealizationError::HostMismatch { .. })
    ));
}

/// Rank9 reads the Succinct attachment its descriptor names: maintaining the
/// pair in order makes every fact readable through Rank9.
#[test]
fn rank9_is_built_from_the_named_succinct_attachment() {
    let mut store = MemoryRepo::for_host(host().verifying_key());
    let root = store.collection("rank9-pair", policy()).unwrap();
    let succinct = store.attach(root, simple_to_succinct()).unwrap();
    let rank9 = store.attach(root, raw_to_rank9(succinct)).unwrap();
    let mut expected = TribleSet::new();
    for byte in 1..=3u8 {
        expected += row(byte, 6, 7);
        commit(&mut store, root, row(byte, 6, 7));
    }
    // Rank9 alone attaches nothing: the Succinct attachments it reads are
    // not there yet.
    let alone = block_on(store.ensure_attached(rank9, &host())).unwrap();
    assert!(alone.attached(rank9).unwrap().cover().is_empty());
    block_on(store.ensure_attached(succinct, &host())).unwrap();
    let snapshot = block_on(store.ensure_attached(rank9, &host())).unwrap();
    let read = snapshot.attached(rank9).unwrap();
    assert_eq!(read.cover().len(), 3);
    assert!(read.residual().is_empty());
    let view: UnionArchive<OrderedUniverse> = read.view().unwrap();
    assert_eq!(view.iter().collect::<TribleSet>(), expected);
}

/// An attached collection is found from the parent, each after the
/// siblings it reads, and the core realizer maintains the pair.
#[test]
fn attached_collections_are_found_from_their_parent_siblings_first() {
    let mut store = MemoryRepo::for_host(host().verifying_key());
    let root = store.collection("upkeep", policy()).unwrap();
    let succinct = store.attach(root, simple_to_succinct()).unwrap();
    let rank9 = store.attach(root, raw_to_rank9(succinct)).unwrap();
    let node = commit(&mut store, root, row(1, 2, 3));
    // Discovery lists what holds an ATTACH; seed both.
    map_succinct(&mut store, succinct, node, &host());
    block_on(store.ensure_attached(rank9, &host())).unwrap();
    commit(&mut store, root, row(4, 5, 6));
    let snapshot = store.snapshot().unwrap();
    let found = crate::collection::attached_to(&snapshot, root.handle()).unwrap();
    assert_eq!(
        found
            .iter()
            .map(|attached| attached.handle)
            .collect::<Vec<_>>(),
        vec![succinct.handle(), rank9.handle()]
    );
    assert_eq!(found[1].siblings, vec![succinct.handle()]);
    drop(snapshot);
    let report = block_on(crate::collection::ensure_downstream(
        &mut store,
        root.handle(),
        &host(),
        &mut crate::collection::CoreRealizer,
    ))
    .unwrap();
    assert_eq!(report.realized, vec![succinct.handle(), rank9.handle()]);
    let read = store.snapshot().unwrap().attached(rank9).unwrap();
    assert!(read.residual().is_empty());
    assert_eq!(read.cover().len(), 2);
}

/// A descriptor naming the parent beside another parent is one no attached
/// read here serves: a read walks one parent's lattice. Upkeep of either
/// parent passes it by, so its presence changes nothing the parent's own
/// attachments do. Any record naming it, whoever signed it, lists it.
#[test]
fn a_descriptor_naming_two_parents_is_upkept_with_neither() {
    use crate::collection::records::{
        collection_mapping, collection_parent, collection_representation,
        KIND_COLLECTION_DESCRIPTOR,
    };
    use crate::metadata::MetaDescribe;
    let mut store = MemoryRepo::for_host(host().verifying_key());
    let root = store.collection("upkept", policy()).unwrap();
    let second = store.collection("second-parent", policy()).unwrap();
    let succinct = store.attach(root, simple_to_succinct()).unwrap();
    let descriptor = entity! {
        metadata::tag: KIND_COLLECTION_DESCRIPTOR,
        collection_parent*: [root.handle(), second.handle()],
        collection_representation*: <SuccinctArchiveBlob as MetaDescribe>::describe(),
        collection_mapping*: <SuccinctArchiveBlob as CollectionAttachment>::fragment(&()),
    };
    let both = crate::collection::descriptor::put_closure(&mut store, &descriptor).unwrap();
    let payload: Blob<SimpleArchive> = row(7, 8, 9).to_blob();
    let stray = data(&payload);
    store.put::<SimpleArchive, _>(payload).unwrap();
    store
        .insert(CollectionRecord::Commit(CollectionCommit::sign(
            &other(),
            both,
            stray,
            empty_metadata_handle(),
        )))
        .unwrap();
    let node = commit(&mut store, root, row(1, 2, 3));
    map_succinct(&mut store, succinct, node, &host());
    commit(&mut store, root, row(4, 5, 6));
    assert!(store
        .snapshot()
        .unwrap()
        .collections()
        .unwrap()
        .contains(&both));

    for maintain in [false, true] {
        let report = if maintain {
            block_on(crate::collection::maintain_downstream(
                &mut store,
                root.handle(),
                &host(),
                &mut crate::collection::CoreRealizer,
            ))
        } else {
            block_on(crate::collection::ensure_downstream(
                &mut store,
                root.handle(),
                &host(),
                &mut crate::collection::CoreRealizer,
            ))
        }
        .unwrap();
        assert_eq!(report.realized, vec![succinct.handle()]);
        assert!(report.failed_attached.is_empty());
    }
    let snapshot = store.snapshot().unwrap();
    for parent in [root, second] {
        assert!(crate::collection::attached_to(&snapshot, parent.handle())
            .unwrap()
            .iter()
            .all(|attached| attached.handle != both));
    }
    let read = snapshot.attached(succinct).unwrap();
    assert!(read.residual().is_empty());
    assert_eq!(read.support().len(), 2);
}

// ---------------------------------------------------------------------------
// Cover-query equivalence.
// ---------------------------------------------------------------------------

/// splitmix64: a deterministic stream for the property tests.
struct Stream(u64);

impl Stream {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0xA24B_AED4_963E_E407).wrapping_add(11))
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

/// One random lattice of a hosted root: the committed fragments, the
/// host's carry or not, and extra host merges over random, possibly
/// overlapping nodes (an absorption, when one picked node covers another).
struct Lattice {
    store: MemoryRepo,
    root: Collection<SimpleArchive>,
    union: TribleSet,
}

fn lattice(name: &str, fragments: Vec<TribleSet>, random: &mut Stream) -> Lattice {
    let mut store = MemoryRepo::for_host(host().verifying_key());
    let root = store.collection(name, policy()).unwrap();
    let mut union = TribleSet::new();
    for fragment in fragments {
        union += fragment.clone();
        store
            .commit(root, &host(), Fragment::from(fragment))
            .unwrap();
    }
    if random.below(2) == 0 {
        block_on(store.maintain(root, &host())).unwrap();
    }
    for _ in 0..random.below(4) {
        let snapshot = store.snapshot().unwrap();
        let mut nodes = lattice_nodes(&snapshot, root);
        if nodes.len() < 8 {
            break;
        }
        // Eight actual lattice nodes sampled without replacement; overlapping
        // support (including absorptions) remains possible, duplicate handles do not.
        for n in 0..8 {
            let picked = n + random.below((nodes.len() - n) as u64) as usize;
            nodes.swap(n, picked);
        }
        let picked: BTreeSet<_> = nodes[..8].iter().copied().collect();
        let blobs: Vec<Blob<SimpleArchive>> = picked
            .iter()
            .map(|node| {
                snapshot
                    .get(Handle::<SimpleArchive>::from_hash(*node))
                    .unwrap()
            })
            .collect();
        drop(snapshot);
        let joined = blobs.iter().skip(1).fold(blobs[0].clone(), |joined, blob| {
            simplearchive_union::join(&joined, blob).unwrap()
        });
        let result = data(&joined);
        store.put::<SimpleArchive, _>(joined).unwrap();
        store
            .insert(CollectionRecord::Merge(
                CollectionMerge::sign(&host(), root.handle(), picked, result).unwrap(),
            ))
            .unwrap();
    }
    Lattice { store, root, union }
}

/// Every believed node of `root`: the frontier and everything the host's
/// joins name beneath it.
fn lattice_nodes<R: StoreRead>(
    snapshot: &R,
    root: Collection<SimpleArchive>,
) -> Vec<CollectionData> {
    let coverage = CoverageRead::coverage(&snapshot, &BTreeSet::from([root.handle()])).unwrap();
    let mut seen = BTreeSet::new();
    let mut pending: Vec<CollectionData> = coverage.frontier(root.handle()).collect();
    while let Some(node) = pending.pop() {
        if !seen.insert(node) {
            continue;
        }
        for inputs in coverage.producers(root.handle(), node) {
            pending.extend(inputs.iter());
        }
    }
    seen.into_iter().collect()
}

/// Builds the attachment of one node's bytes and stores it, together with
/// anything it needs resident (a Rank9 attachment's raw child).
type Build<T> = fn(&mut MemoryRepo, &Blob<SimpleArchive>) -> Inline<Handle<T>>;

/// Attach `lattice`'s nodes at random, explicitly build remaining images for
/// the cover-equivalence fixture, and return that cover beside the cover of
/// the union's single image, both over `attached`.
fn covers<T>(
    lattice: &mut Lattice,
    attached: Collection<T>,
    build: Build<T>,
    random: &mut Stream,
) -> (Cover<T>, Cover<T>)
where
    T: CollectionEncoding,
{
    let snapshot = lattice.store.snapshot().unwrap();
    let nodes = lattice_nodes(&snapshot, lattice.root);
    drop(snapshot);
    for node in nodes {
        if random.below(3) == 0 {
            continue;
        }
        let snapshot = lattice.store.snapshot().unwrap();
        let bytes: Blob<SimpleArchive> = snapshot
            .get(Handle::<SimpleArchive>::from_hash(node))
            .unwrap();
        drop(snapshot);
        let attachment = build(&mut lattice.store, &bytes);
        lattice
            .store
            .insert(CollectionRecord::Attach(CollectionAttach::sign(
                &host(),
                attached.handle(),
                node,
                Handle::<T>::to_hash(attachment),
            )))
            .unwrap();
    }
    let snapshot = lattice.store.snapshot().unwrap();
    let read = snapshot.attached(attached).unwrap();
    let mut members: Vec<Inline<Handle<T>>> = read.cover().members().collect();
    let residual: Vec<_> = read.residual().members().collect();
    drop(read);
    for foundation in residual {
        let bytes: Blob<SimpleArchive> = snapshot.get(foundation).unwrap();
        members.push(build(&mut lattice.store, &bytes));
    }
    drop(snapshot);
    let union = build(&mut lattice.store, &lattice.union.clone().to_blob());
    (attached.cover(members), attached.cover([union]))
}

fn view<T, V>(store: &mut MemoryRepo, attached: Collection<T>, cover: &Cover<T>) -> V
where
    T: CollectionEncoding,
    V: TryFromCover<T>,
{
    let snapshot = store.snapshot().unwrap();
    let descriptor: TribleSet = snapshot.get(attached.handle()).unwrap();
    V::try_from_cover(cover, &Fragment::from(descriptor), &snapshot).unwrap()
}

/// Explicitly persist missing foundation attachments, then compare the stored
/// read with the independently constructed whole-union image.
fn read_whole<T, V>(store: &mut MemoryRepo, attached: Collection<T>) -> V
where
    T: CollectionAttachment,
    V: TryFromCover<T>,
{
    upkeep(store, attached, &host(), u64::MAX).unwrap();
    let snapshot = store.snapshot().unwrap();
    let selected = snapshot.attached(attached).unwrap();
    assert!(selected.residual().is_empty());
    selected.view().unwrap()
}

fn random_rows(random: &mut Stream, entities: u8) -> Vec<TribleSet> {
    (0..2 + random.below(20))
        .map(|_| {
            let mut facts = TribleSet::new();
            for _ in 0..1 + random.below(4) {
                facts += row(
                    1 + random.below(entities as u64) as u8,
                    1 + random.below(3) as u8,
                    random.below(4) as u8,
                );
            }
            facts
        })
        .collect()
}

#[test]
fn succinct_covers_answer_like_the_union() {
    fn build(
        store: &mut MemoryRepo,
        bytes: &Blob<SimpleArchive>,
    ) -> Inline<Handle<SuccinctArchiveBlob>> {
        let snapshot = store.snapshot().unwrap();
        let image =
            <SuccinctArchiveBlob as CollectionAttachment>::map(&(), bytes, &[], &snapshot).unwrap();
        drop(snapshot);
        store.put::<SuccinctArchiveBlob, _>(image).unwrap()
    }
    for seed in 0..24 {
        let mut random = Stream::new(seed);
        let fragments = random_rows(&mut random, 8);
        let mut lattice = lattice(&format!("succinct-{seed}"), fragments, &mut random);
        let attached = lattice
            .store
            .attach(lattice.root, simple_to_succinct())
            .unwrap();
        let (cover, union) = covers(&mut lattice, attached, build, &mut random);
        let through_cover: UnionArchive<OrderedUniverse> =
            view(&mut lattice.store, attached, &cover);
        let through_union: UnionArchive<OrderedUniverse> =
            view(&mut lattice.store, attached, &union);
        assert_eq!(
            through_cover.iter().collect::<TribleSet>(),
            through_union.iter().collect::<TribleSet>(),
            "seed {seed}"
        );
        let through_read: UnionArchive<OrderedUniverse> = read_whole(&mut lattice.store, attached);
        assert_eq!(
            through_read.iter().collect::<TribleSet>(),
            through_union.iter().collect::<TribleSet>(),
            "seed {seed}, read"
        );
    }
}

#[test]
fn rank9_covers_answer_like_the_union() {
    fn build(
        store: &mut MemoryRepo,
        bytes: &Blob<SimpleArchive>,
    ) -> Inline<Handle<Rank9AcceleratedSuccinctArchiveBlob>> {
        let raw = succinctarchive_union::derive_element(bytes).unwrap();
        let raw = Handle::<SuccinctArchiveBlob>::to_hash(
            store.put::<SuccinctArchiveBlob, _>(raw).unwrap(),
        );
        let snapshot = store.snapshot().unwrap();
        // The sibling handle is only named, never read, by the mapping.
        let sibling = Collection::from_handle(Inline::new([0; 32]));
        let image = <Rank9AcceleratedSuccinctArchiveBlob as CollectionAttachment>::map(
            &sibling,
            bytes,
            &[raw],
            &snapshot,
        )
        .unwrap();
        drop(snapshot);
        store
            .put::<Rank9AcceleratedSuccinctArchiveBlob, _>(image)
            .unwrap()
    }
    for seed in 0..16 {
        let mut random = Stream::new(seed + 100);
        let fragments = random_rows(&mut random, 8);
        let mut lattice = lattice(&format!("rank9-{seed}"), fragments, &mut random);
        let succinct = lattice
            .store
            .attach(lattice.root, simple_to_succinct())
            .unwrap();
        let attached = lattice
            .store
            .attach(lattice.root, raw_to_rank9(succinct))
            .unwrap();
        let (cover, union) = covers(&mut lattice, attached, build, &mut random);
        let through_cover: UnionArchive<OrderedUniverse> =
            view(&mut lattice.store, attached, &cover);
        let through_union: UnionArchive<OrderedUniverse> =
            view(&mut lattice.store, attached, &union);
        assert_eq!(
            through_cover.iter().collect::<TribleSet>(),
            through_union.iter().collect::<TribleSet>(),
            "seed {seed}"
        );
        upkeep(&mut lattice.store, succinct, &host(), u64::MAX).unwrap();
        upkeep(&mut lattice.store, attached, &host(), u64::MAX).unwrap();
        let snapshot = lattice.store.snapshot().unwrap();
        let read =
            succinctarchive_union::read_attached(&snapshot.attached(attached).unwrap()).unwrap();
        assert!(read.unread().is_empty());
        assert_eq!(
            read.value().iter().collect::<TribleSet>(),
            through_union.iter().collect::<TribleSet>(),
            "seed {seed}, read"
        );
    }
}

fn state_of() -> Attribute<GenId> {
    Attribute::named("attached-test-state-of")
}

fn written_at() -> Attribute<NsTAIInterval> {
    Attribute::named("attached-test-written-at")
}

fn at(nanos: i128) -> Inline<NsTAIInterval> {
    let bound = i128_to_ordered_be(nanos);
    let mut raw = [0u8; 32];
    raw[0..16].copy_from_slice(&bound);
    raw[16..32].copy_from_slice(&bound);
    Inline::new(raw)
}

fn lww_identity(state: Id, register: Id) -> TribleSet {
    let register: Inline<GenId> = crate::inline::IntoInline::to_inline(register);
    [Trible::force(&state, &state_of().id(), &register)]
        .into_iter()
        .collect()
}

fn lww_order(state: Id, nanos: i128) -> TribleSet {
    [Trible::force(&state, &written_at().id(), &at(nanos))]
        .into_iter()
        .collect()
}

fn build_lww(
    store: &mut MemoryRepo,
    bytes: &Blob<SimpleArchive>,
) -> Inline<Handle<LwwRegisterBlob>> {
    let snapshot = store.snapshot().unwrap();
    let image = <LwwRegisterBlob as CollectionAttachment>::map(
        &(state_of().id(), written_at().id()),
        bytes,
        &[],
        &snapshot,
    )
    .unwrap();
    drop(snapshot);
    store.put::<LwwRegisterBlob, _>(image).unwrap()
}

#[test]
fn lww_covers_answer_like_the_union() {
    for seed in 0..24 {
        let mut random = Stream::new(seed + 200);
        // Each state's identity and order land in independent commits, so
        // rows split between nodes, some attached and some raw.
        let mut fragments = Vec::new();
        for state in 1..=(2 + random.below(10) as u8) {
            let register = id(100 + random.below(3) as u8);
            let mut identity = lww_identity(id(state), register);
            let mut order = lww_order(id(state), (state as i128) * 10);
            if random.below(2) == 0 {
                identity += order;
                order = TribleSet::new();
            }
            fragments.push(identity);
            if !order.is_empty() {
                fragments.push(order);
            }
        }
        let mut lattice = lattice(&format!("lww-{seed}"), fragments, &mut random);
        let attached = lattice
            .store
            .attach(
                lattice.root,
                register_coordinates(state_of().id(), written_at().id()),
            )
            .unwrap();
        let (cover, union) = covers(&mut lattice, attached, build_lww, &mut random);
        let through_cover: LwwIndex = view(&mut lattice.store, attached, &cover);
        let through_union: LwwIndex = view(&mut lattice.store, attached, &union);
        assert_eq!(
            through_cover.query().unwrap(),
            through_union.query().unwrap(),
            "seed {seed}"
        );
        let through_read: LwwIndex = read_whole(&mut lattice.store, attached);
        assert_eq!(
            through_read.query().unwrap(),
            through_union.query().unwrap(),
            "seed {seed}, read"
        );
    }
}

/// The named case: a register's identity in an attached node, its order in
/// a raw one, paired across the cover.
#[test]
fn lww_rows_split_between_an_attachment_and_a_raw_member_pair_up() {
    let mut store = MemoryRepo::for_host(host().verifying_key());
    let root = store.collection("lww-split", policy()).unwrap();
    let attached = store
        .attach(
            root,
            register_coordinates(state_of().id(), written_at().id()),
        )
        .unwrap();
    let state = id(1);
    let register = id(2);
    let identity = store
        .commit(root, &host(), Fragment::from(lww_identity(state, register)))
        .unwrap()
        .data();
    store
        .commit(root, &host(), Fragment::from(lww_order(state, 42)))
        .unwrap();
    let snapshot = store.snapshot().unwrap();
    let bytes: Blob<SimpleArchive> = snapshot
        .get(Handle::<SimpleArchive>::from_hash(identity))
        .unwrap();
    drop(snapshot);
    let attachment = build_lww(&mut store, &bytes);
    store
        .insert(CollectionRecord::Attach(CollectionAttach::sign(
            &host(),
            attached.handle(),
            identity,
            Handle::<LwwRegisterBlob>::to_hash(attachment),
        )))
        .unwrap();
    let snapshot = store.snapshot().unwrap();
    let read = snapshot.attached(attached).unwrap();
    assert_eq!(read.cover().len(), 1);
    let raw: Vec<_> = read.residual().members().collect();
    assert_eq!(raw.len(), 1);
    let raw_bytes: Blob<SimpleArchive> = snapshot.get(raw[0]).unwrap();
    drop(read);
    drop(snapshot);
    let built = build_lww(&mut store, &raw_bytes);
    let cover = attached.cover([attachment, built]);
    let index: LwwIndex = view(&mut store, attached, &cover);
    let query = index.query().unwrap();
    assert_eq!(query.winner(register), Some(state));
    assert!(query.contains(state));
}

fn build_latest(store: &mut MemoryRepo, bytes: &Blob<SimpleArchive>) -> Inline<Handle<LatestBlob>> {
    let snapshot = store.snapshot().unwrap();
    let image = <LatestBlob as CollectionAttachment>::map(
        &metadata::supersedes.id(),
        bytes,
        &[],
        &snapshot,
    )
    .unwrap();
    drop(snapshot);
    store.put::<LatestBlob, _>(image).unwrap()
}

fn supersedes(newer: u8, older: u8) -> TribleSet {
    let newer = id(newer);
    entity! { ExclusiveId::force_ref(&newer) @ metadata::supersedes: id(older) }.into_facts()
}

fn exists(state: u8) -> TribleSet {
    let state = id(state);
    entity! { ExclusiveId::force_ref(&state) @ metadata::tag: id(200) }.into_facts()
}

#[test]
fn latest_covers_answer_like_the_union() {
    for seed in 0..24 {
        let mut random = Stream::new(seed + 300);
        let fragments: Vec<TribleSet> = (0..2 + random.below(16))
            .map(|_| {
                let a = 1 + random.below(10) as u8;
                if random.below(2) == 0 {
                    exists(a)
                } else {
                    supersedes(a, 1 + random.below(10) as u8)
                }
            })
            .collect();
        let mut lattice = lattice(&format!("latest-{seed}"), fragments, &mut random);
        let attached = lattice
            .store
            .attach(lattice.root, latest_states(metadata::supersedes.id()))
            .unwrap();
        let (cover, union) = covers(&mut lattice, attached, build_latest, &mut random);
        let through_cover: LatestIndex = view(&mut lattice.store, attached, &cover);
        let through_union: LatestIndex = view(&mut lattice.store, attached, &union);
        assert_eq!(
            through_cover.states().collect::<BTreeSet<_>>(),
            through_union.states().collect::<BTreeSet<_>>(),
            "seed {seed}"
        );
        let through_read: LatestIndex = read_whole(&mut lattice.store, attached);
        assert_eq!(
            through_read.states().collect::<BTreeSet<_>>(),
            through_union.states().collect::<BTreeSet<_>>(),
            "seed {seed}, read"
        );
    }
}

/// The named case: a state live in one node and retired in another stays
/// retired across the cover.
#[test]
fn latest_retirement_in_one_node_and_live_state_in_another() {
    let mut store = MemoryRepo::for_host(host().verifying_key());
    let root = store.collection("latest-split", policy()).unwrap();
    let attached = store
        .attach(root, latest_states(metadata::supersedes.id()))
        .unwrap();
    store
        .commit(root, &host(), Fragment::from(exists(1)))
        .unwrap();
    store
        .commit(root, &host(), Fragment::from(supersedes(2, 1)))
        .unwrap();
    let snapshot = block_on(store.ensure_attached(attached, &host())).unwrap();
    let read = snapshot.attached(attached).unwrap();
    assert_eq!(read.cover().len(), 2);
    let index: LatestIndex = read.view().unwrap();
    assert_eq!(
        index.states().collect::<BTreeSet<_>>(),
        BTreeSet::from([id(2)])
    );
}

#[test]
fn entity_id_set_covers_answer_like_the_union() {
    fn build(
        store: &mut MemoryRepo,
        bytes: &Blob<SimpleArchive>,
    ) -> Inline<Handle<EntityIdSetBlob>> {
        let snapshot = store.snapshot().unwrap();
        let image = <EntityIdSetBlob as CollectionAttachment>::map(
            &metadata::supersedes.id(),
            bytes,
            &[],
            &snapshot,
        )
        .unwrap();
        drop(snapshot);
        store.put::<EntityIdSetBlob, _>(image).unwrap()
    }
    for seed in 0..24 {
        let mut random = Stream::new(seed + 400);
        let fragments: Vec<TribleSet> = (0..2 + random.below(16))
            .map(|_| supersedes(1 + random.below(10) as u8, 1 + random.below(10) as u8))
            .collect();
        let mut lattice = lattice(&format!("ids-{seed}"), fragments, &mut random);
        let attached = lattice
            .store
            .attach(
                lattice.root,
                genid_attribute_values(metadata::supersedes.id()),
            )
            .unwrap();
        let (cover, union) = covers(&mut lattice, attached, build, &mut random);
        let through_cover: EntityIdSet = view(&mut lattice.store, attached, &cover);
        let through_union: EntityIdSet = view(&mut lattice.store, attached, &union);
        assert_eq!(
            through_cover.iter().collect::<BTreeSet<_>>(),
            through_union.iter().collect::<BTreeSet<_>>(),
            "seed {seed}"
        );
        let through_read: EntityIdSet = read_whole(&mut lattice.store, attached);
        assert_eq!(
            through_read.iter().collect::<BTreeSet<_>>(),
            through_union.iter().collect::<BTreeSet<_>>(),
            "seed {seed}, read"
        );
    }
}

/// Bounded upkeep persists foundations without mapping a merged frontier.
/// One oversized first input is allowed; the next input must fit.
#[test]
fn bounded_upkeep_is_the_next_reads_cover() {
    let (mut store, root, attached) = succinct_root("bounded-stored");
    for n in 1..=3 {
        let facts = (1..=n).fold(TribleSet::new(), |facts, a| facts + row(n, a, a));
        commit(&mut store, root, facts);
    }
    let before = store.snapshot().unwrap();
    let frozen = before.attached(attached).unwrap();
    let order: Vec<_> = frozen.residual().data_members().collect();
    let lengths: Vec<_> = order
        .iter()
        .map(|node| {
            before
                .metadata(Handle::<SimpleArchive>::from_hash(*node))
                .unwrap()
                .unwrap()
                .length
        })
        .collect();
    assert_eq!(frozen.residual().len(), 3);
    assert_eq!(upkeep(&mut store, attached, &host(), 0).unwrap(), 1);
    let after = store.snapshot().unwrap();
    assert!(after.collections().unwrap().contains(&attached.handle()));
    let first = after.attached(attached).unwrap();
    assert_eq!(first.cover().len(), 1);
    assert_eq!(
        first.residual().data_members().collect::<Vec<_>>(),
        order[1..]
    );
    assert_eq!(
        upkeep(&mut store, attached, &host(), lengths[1]).unwrap(),
        1
    );
    assert_eq!(
        store
            .snapshot()
            .unwrap()
            .attached(attached)
            .unwrap()
            .residual()
            .len(),
        1
    );
    assert_eq!(upkeep(&mut store, attached, &host(), u64::MAX).unwrap(), 1);
    assert_eq!(upkeep(&mut store, attached, &host(), 0).unwrap(), 0);
    let last = store.snapshot().unwrap().attached(attached).unwrap();
    assert!(last.residual().is_empty());
    let expected =
        row(1, 1, 1) + row(2, 1, 1) + row(2, 2, 2) + row(3, 1, 1) + row(3, 2, 2) + row(3, 3, 3);
    let value = last.view::<UnionArchive<OrderedUniverse>>().unwrap();
    assert_eq!(value.iter().collect::<TribleSet>(), expected);
    assert_eq!(
        frozen.residual().len(),
        3,
        "upkeep never replaces an old observation"
    );
}

/// A time budget on attachment upkeep: the first image of a call always
/// runs, a spent budget defers the rest, and the call says so.
#[test]
fn a_time_budget_attaches_one_image_per_call_once_spent() {
    use crate::budget::{Budget, Progress};
    let (mut store, root, attached) = succinct_root("time-bounded");
    for n in 1..=3 {
        commit(&mut store, root, row(n, 1, 1));
    }
    let spent = Budget::Time(std::time::Duration::ZERO);
    for (left, progress) in [
        (2, Progress::Partial),
        (1, Progress::Partial),
        (0, Progress::Complete),
    ] {
        assert_eq!(
            budgeted::<super::CanonicalAttachment<SuccinctArchiveBlob>>(
                &mut store,
                attached,
                &host(),
                spent
            )
            .unwrap(),
            (1, progress)
        );
        let snapshot = store.snapshot().unwrap();
        assert_eq!(snapshot.attached(attached).unwrap().residual().len(), left);
    }

    let (mut store, root, attached) = succinct_root("time-ample");
    for n in 1..=3 {
        commit(&mut store, root, row(n, 1, 1));
    }
    let ample = Budget::Time(std::time::Duration::from_secs(3600));
    assert_eq!(
        budgeted::<super::CanonicalAttachment<SuccinctArchiveBlob>>(
            &mut store,
            attached,
            &host(),
            ample
        )
        .unwrap(),
        (3, Progress::Complete)
    );
}

#[test]
fn bounded_maintenance_descends_an_oversized_merge_and_advances_large_leaves() {
    let (mut store, root, attached) = succinct_root("bounded-frontier");
    let foundations: BTreeSet<_> = (1..=8)
        .map(|n| commit(&mut store, root, row(n, 1, 1)))
        .collect();
    block_on(store.maintain(root, &host())).unwrap();
    let before = store.snapshot().unwrap();
    let coverage = CoverageRead::coverage(&before, &BTreeSet::from([root.handle()])).unwrap();
    let merged: Vec<_> = coverage.frontier(root.handle()).collect();
    assert_eq!(merged.len(), 1);
    assert!(!foundations.contains(&merged[0]));
    let zero = crate::budget::Budget::SourceBytes(0);
    for left in (0..8).rev() {
        // Even at zero bytes, one leaf advances; the oversized merge itself
        // is never built under this policy, including after all leaves exist.
        // Its finer nodes cover it, so it is not reported as work left.
        let (added, progress) = budgeted::<super::CanonicalAttachment<SuccinctArchiveBlob>>(
            &mut store,
            attached,
            &host(),
            zero,
        )
        .unwrap();
        assert_eq!(added, 1);
        let left_over = if left > 0 {
            crate::budget::Progress::Partial
        } else {
            crate::budget::Progress::Complete
        };
        assert_eq!(progress, left_over, "{left} leaves left");
        let snapshot = store.snapshot().unwrap();
        assert_eq!(snapshot.attached(attached).unwrap().residual().len(), left);
        for record in snapshot.records().unwrap() {
            if let CollectionRecord::Attach(map) = record.unwrap() {
                assert!(foundations.contains(&map.node()));
            }
        }
    }
    assert_eq!(
        budgeted::<super::CanonicalAttachment<SuccinctArchiveBlob>>(
            &mut store,
            attached,
            &host(),
            zero
        )
        .unwrap(),
        (0, crate::budget::Progress::Complete)
    );
    assert_eq!(before.attached(attached).unwrap().residual().len(), 8);
    // The unchanged default still maps the frontier when explicitly asked.
    let full = block_on(store.ensure_attached(attached, &host())).unwrap();
    assert_eq!(full.attached(attached).unwrap().cover().len(), 1);
    assert!(full.attached(attached).unwrap().residual().is_empty());
}

/// No query value exists between preparing writer work and publishing it.
/// Concurrent arrivals stay pending; replay is idempotent and the host is
/// checked again at publication, before any bytes or ATTACHes are stored.
/// Two merges on the root's frontier, each over eight foundations whose own
/// Succinct attachments are already there, and neither merge attached. Their
/// lengths come back with them.
fn two_merges_over_attached_leaves(
    name: &str,
) -> (
    MemoryRepo,
    Collection<SuccinctArchiveBlob>,
    Vec<(CollectionData, u64)>,
) {
    let (mut store, root, attached) = succinct_root(name);
    let mut foundations = Vec::new();
    for batch in 0..2u8 {
        for n in 1..=8u8 {
            foundations.push(commit(&mut store, root, row(batch * 8 + n, 1, 1)));
        }
        block_on(store.maintain(root, &host())).unwrap();
    }
    for foundation in foundations {
        map_succinct(&mut store, attached, foundation, &host());
    }
    let snapshot = store.snapshot().unwrap();
    let coverage = CoverageRead::coverage(&snapshot, &BTreeSet::from([root.handle()])).unwrap();
    let merges: Vec<_> = coverage
        .frontier(root.handle())
        .map(|node| {
            let length = snapshot
                .metadata(Handle::<SimpleArchive>::from_hash(node))
                .unwrap()
                .unwrap()
                .length;
            (node, length)
        })
        .collect();
    assert_eq!(merges.len(), 2, "two merges on the frontier");
    assert_eq!(
        snapshot.attached(attached).unwrap().residual().len(),
        0,
        "every foundation is attached"
    );
    drop(snapshot);
    (store, attached, merges)
}

/// A merge the time budget declines is work left even when the finer nodes
/// beneath it are all attached: a fresh call would attach it.
#[test]
fn a_merge_a_spent_time_budget_declines_is_work_left() {
    use crate::budget::{Budget, Progress};
    let (mut store, attached, _) = two_merges_over_attached_leaves("time-declined-merge");
    let spent = Budget::Time(std::time::Duration::ZERO);
    for progress in [Progress::Partial, Progress::Complete] {
        assert_eq!(
            budgeted::<super::CanonicalAttachment<SuccinctArchiveBlob>>(
                &mut store,
                attached,
                &host(),
                spent
            )
            .unwrap(),
            (1, progress)
        );
    }
}

/// A merge that fits the call's byte budget, declined only because an
/// earlier unit spent part of it, is work left: a fresh call would attach it.
/// (A merge larger than the whole budget is not; see
/// `bounded_maintenance_descends_an_oversized_merge_and_advances_large_leaves`.)
#[test]
fn a_fitting_merge_a_partly_spent_byte_budget_declines_is_work_left() {
    use crate::budget::{Budget, Progress};
    let (mut store, attached, merges) = two_merges_over_attached_leaves("bytes-declined-merge");
    let largest = merges.iter().map(|(_, length)| *length).max().unwrap();
    let fits_one = Budget::SourceBytes(largest);
    for progress in [Progress::Partial, Progress::Complete] {
        assert_eq!(
            budgeted::<super::CanonicalAttachment<SuccinctArchiveBlob>>(
                &mut store,
                attached,
                &host(),
                fits_one
            )
            .unwrap(),
            (1, progress)
        );
    }
}

#[test]
fn staged_upkeep_requires_publication_and_preserves_scope() {
    let (mut store, root, attached) = succinct_root("staged-upkeep");
    commit(&mut store, root, row(1, 2, 3));
    let snapshot = store.snapshot().unwrap();
    let prepare = || {
        super::prepare_attached::<SuccinctArchiveBlob, _>(
            &snapshot,
            attached,
            &host(),
            crate::budget::Budget::SourceBytes(0),
        )
        .unwrap()
    };
    assert_eq!(
        store
            .snapshot()
            .unwrap()
            .attached(attached)
            .unwrap()
            .residual()
            .len(),
        1
    );
    assert!(!store
        .snapshot()
        .unwrap()
        .collections()
        .unwrap()
        .contains(&attached.handle()));
    commit(&mut store, root, row(4, 5, 6));
    let count = store.snapshot().unwrap().records().unwrap().count();
    assert!(matches!(
        prepare().publish(&mut store, &other()),
        Err(CollectionRealizationError::HostMismatch { .. })
    ));
    assert_eq!(store.snapshot().unwrap().records().unwrap().count(), count);
    let mut foreign = MemoryRepo::for_host(other().verifying_key());
    assert!(matches!(
        prepare().publish(&mut foreign, &host()),
        Err(CollectionRealizationError::HostMismatch { .. })
    ));
    // Even a signer matching the destination cannot republish work prepared
    // for another host. The diagnostic names the captured host it conflicts
    // with, not a misleading equal host/signer pair.
    assert!(matches!(
        prepare().publish(&mut foreign, &other()),
        Err(CollectionRealizationError::HostMismatch { host: Some(prepared_host), signer })
            if prepared_host == Inline::new(host().verifying_key().to_bytes())
                && signer == Inline::new(other().verifying_key().to_bytes())
    ));
    assert_eq!(foreign.snapshot().unwrap().records().unwrap().count(), 0);
    assert_eq!(prepare().publish(&mut store, &host()).unwrap(), 1);
    let count = store.snapshot().unwrap().records().unwrap().count();
    assert_eq!(prepare().publish(&mut store, &host()).unwrap(), 1);
    assert_eq!(store.snapshot().unwrap().records().unwrap().count(), count);
    let read = store.snapshot().unwrap().attached(attached).unwrap();
    let value = read.view::<UnionArchive<OrderedUniverse>>().unwrap();
    assert_eq!(value.iter().collect::<TribleSet>(), row(1, 2, 3));
    assert_eq!(read.residual().len(), 1);
}

#[test]
fn bounded_upkeep_with_another_host_stores_nothing() {
    let (mut store, root, attached) = succinct_root("bounded-other");
    let node = commit(&mut store, root, row(1, 1, 1));
    let raw = succinctarchive_union::derive_element(&row(1, 1, 1).to_blob()).unwrap();
    let before = store.snapshot().unwrap().records().unwrap().count();
    assert!(matches!(
        upkeep(&mut store, attached, &other(), u64::MAX),
        Err(CollectionRealizationError::HostMismatch { .. })
    ));
    let snapshot = store.snapshot().unwrap();
    assert_eq!(snapshot.records().unwrap().count(), before);
    assert!(snapshot.metadata(raw.get_handle()).unwrap().is_none());
    assert_eq!(
        snapshot
            .attached(attached)
            .unwrap()
            .residual()
            .data_members()
            .collect::<Vec<_>>(),
        vec![node]
    );
}

#[test]
fn stored_reads_do_not_invoke_even_a_resident_residual_mapping() {
    struct NeverMap;
    impl super::AttachMapping for NeverMap {
        type Target = SuccinctArchiveBlob;
        fn fragment(&self) -> Fragment {
            SuccinctArchiveBlob::fragment(&())
        }
        fn bind(parent: &Fragment, attached: &Fragment) -> Result<Self, CollectionOperationError> {
            SuccinctArchiveBlob::bind(parent, attached)?;
            Ok(Self)
        }
        fn map<R: StoreRead>(
            &self,
            _: &Blob<SimpleArchive>,
            _: &[CollectionData],
            _: &R,
        ) -> Result<Blob<SuccinctArchiveBlob>, CollectionOperationError> {
            panic!("ordinary read must not run a mapping")
        }
    }
    let (mut store, root, _) = succinct_root("no-read-mapping");
    let attached = store.attach(root, NeverMap).unwrap();
    commit(&mut store, root, row(1, 2, 3));
    let snapshot = store.snapshot().unwrap();
    for selected in [
        snapshot.attached(attached).unwrap(),
        snapshot.attached_acquiring(attached).unwrap(),
    ] {
        assert_eq!(selected.residual().len(), 1);
        let value = selected.view::<UnionArchive<OrderedUniverse>>().unwrap();
        assert_eq!(value.iter().count(), 0);
    }
    block_on(store.ensure_attached(attached, &host())).unwrap();
    let fresh = store.snapshot().unwrap().attached(attached).unwrap();
    assert!(fresh.residual().is_empty());
    let value = fresh.view::<UnionArchive<OrderedUniverse>>().unwrap();
    assert_eq!(value.iter().collect::<TribleSet>(), row(1, 2, 3));
}

#[test]
fn missing_first_dependency_does_not_starve_bounded_durable_progress() {
    use std::cell::Cell;
    thread_local! { static HOLE: Cell<Option<CollectionData>> = const { Cell::new(None) }; }
    struct Hole;
    impl super::AttachMapping for Hole {
        type Target = SuccinctArchiveBlob;
        fn fragment(&self) -> Fragment {
            SuccinctArchiveBlob::fragment(&())
        }
        fn bind(parent: &Fragment, attached: &Fragment) -> Result<Self, CollectionOperationError> {
            SuccinctArchiveBlob::bind(parent, attached)?;
            Ok(Self)
        }
        fn map<R: StoreRead>(
            &self,
            input: &Blob<SimpleArchive>,
            _: &[CollectionData],
            reader: &R,
        ) -> Result<Blob<SuccinctArchiveBlob>, CollectionOperationError> {
            if HOLE.get() == Some(Handle::<SimpleArchive>::to_hash(input.get_handle())) {
                return Err(CollectionOperationError::MissingDependency(Inline::new(
                    [77; 32],
                )));
            }
            SuccinctArchiveBlob::map(&(), input, &[], reader)
        }
    }
    let (mut store, root, attached) = succinct_root("hole-budget");
    commit(&mut store, root, row(1, 2, 3));
    commit(&mut store, root, row(4, 5, 6));
    let snapshot = store.snapshot().unwrap();
    let order: Vec<_> = snapshot
        .attached(attached)
        .unwrap()
        .residual()
        .data_members()
        .collect();
    HOLE.set(Some(order[0]));
    assert_eq!(
        upkeep_with::<Hole>(&mut store, attached, &host(), 0).unwrap(),
        1
    );
    let fresh = store.snapshot().unwrap().attached(attached).unwrap();
    assert_eq!(
        fresh.residual().data_members().collect::<Vec<_>>(),
        vec![order[0]]
    );
    assert_eq!(fresh.cover().len(), 1);
    assert_eq!(
        upkeep_with::<Hole>(&mut store, attached, &host(), 0).unwrap(),
        0
    );
    HOLE.set(None);
    assert_eq!(
        upkeep_with::<Hole>(&mut store, attached, &host(), 0).unwrap(),
        1
    );
    let done = store.snapshot().unwrap().attached(attached).unwrap();
    assert!(done.residual().is_empty());
    let value = done.view::<UnionArchive<OrderedUniverse>>().unwrap();
    assert_eq!(
        value.iter().collect::<TribleSet>(),
        row(1, 2, 3) + row(4, 5, 6)
    );
}

/// A registration finds the attached collections the records name whose
/// algorithm it runs, says how far each lags, and maintains it; a mapping
/// nothing registered is passed over.
#[test]
fn a_registration_finds_and_maintains_what_the_records_name() {
    use crate::collection::{
        descriptor, registered_targets, AttachedMapping, CanonicalAttachment, Mappings,
    };
    type Read = CanonicalAttachment<SuccinctArchiveBlob>;
    let (mut store, root, attached) = succinct_root("registered");
    for byte in 1..=3 {
        commit(&mut store, root, row(byte, 1, 1));
    }
    let snapshot = store.snapshot().unwrap();
    let facts: TribleSet = snapshot.get(attached.handle()).unwrap();
    let algorithm = descriptor::mapping_algorithm(&facts).unwrap().unwrap();
    let registration = AttachedMapping::<Read>::new(algorithm);
    let elsewhere = AttachedMapping::<Read>::new(id(77));
    // Registered, but no record names it yet.
    assert!(registered_targets(&snapshot, &registration)
        .unwrap()
        .is_empty());

    drop(snapshot);
    assert_eq!(
        upkeep_with::<Read>(&mut store, attached, &host(), 0).unwrap(),
        1
    );

    let snapshot = store.snapshot().unwrap();
    assert_eq!(
        registered_targets(&snapshot, &registration).unwrap(),
        vec![(attached.handle(), algorithm)]
    );
    assert_eq!(
        registered_targets(&snapshot, &((), AttachedMapping::<Read>::new(algorithm))).unwrap(),
        vec![(attached.handle(), algorithm)]
    );
    assert!(registered_targets(&snapshot, &elsewhere)
        .unwrap()
        .is_empty());
    assert_eq!(
        registration
            .pending(&snapshot, attached.handle(), algorithm)
            .unwrap(),
        2
    );
    let after = block_on(registration.maintain(
        &mut store,
        &snapshot,
        attached.handle(),
        algorithm,
        &host(),
    ))
    .unwrap();
    drop(snapshot);
    assert_eq!(
        registration
            .pending(&after, attached.handle(), algorithm)
            .unwrap(),
        0
    );
    assert!(().pending(&after, attached.handle(), algorithm).is_err());
}

/// A derived mapping under its own algorithm id (the copy of each node),
/// minted with `trible genid` on 2026-11-12 for this test:
/// 54C32B1891F78831A726FF0DA037E4D3.
const COPY_ALGORITHM: Id = crate::id::id_hex!("54C32B1891F78831A726FF0DA037E4D3");

struct CopyAlgorithm;

impl crate::metadata::MetaDescribe for CopyAlgorithm {
    fn describe() -> Fragment {
        let id = COPY_ALGORITHM;
        entity! {
            ExclusiveId::force_ref(&id) @
                metadata::name: "test-copy",
                metadata::tag: metadata::KIND_COLLECTION_MAPPING_ALGORITHM,
        }
    }
}

struct CopyNodes;

impl crate::collection::DeriveMapping for CopyNodes {
    type Source = SimpleArchive;
    type Target = SimpleArchive;

    fn fragment(&self) -> Fragment {
        use crate::collection::records::{mapping_algorithm, KIND_COLLECTION_MAPPING};
        entity! { _ @
            metadata::tag: KIND_COLLECTION_MAPPING,
            mapping_algorithm*: <CopyAlgorithm as crate::metadata::MetaDescribe>::describe(),
        }
    }

    fn bind(
        _source: &Fragment,
        target: &Fragment,
    ) -> Result<Self, crate::collection::CollectionOperationError> {
        match crate::collection::descriptor::mapping_algorithm(target.facts()) {
            Ok(Some(algorithm)) if algorithm == COPY_ALGORITHM => Ok(Self),
            other => Err(crate::collection::CollectionOperationError::Fatal(format!(
                "not the copy: {other:?}"
            ))),
        }
    }

    fn map<R: StoreRead>(
        &self,
        source: &Blob<SimpleArchive>,
        _reader: &R,
    ) -> Result<Blob<SimpleArchive>, crate::collection::CollectionOperationError> {
        Ok(source.clone())
    }
}

/// A derived registration finds the derived collections the records name
/// whose algorithm it runs, counts their backlog and maintains them; an
/// attached collection, or another algorithm, is passed over.
#[test]
fn a_derived_registration_finds_and_maintains_what_the_records_name() {
    use crate::collection::{registered_targets, DerivedMapping, Mappings};
    let (mut store, root, attached) = succinct_root("derived");
    for byte in 1..=3 {
        commit(&mut store, root, row(byte, 1, 1));
    }
    let copy = store.derive_with(root, CopyNodes, policy()).unwrap();
    let registration = DerivedMapping::<CopyNodes>::new(COPY_ALGORITHM);
    // Registered, named by no record yet.
    let snapshot = store.snapshot().unwrap();
    assert!(registered_targets(&snapshot, &registration)
        .unwrap()
        .is_empty());
    assert_eq!(
        registration
            .pending(&snapshot, copy.handle(), COPY_ALGORITHM)
            .unwrap(),
        3
    );
    let after = block_on(registration.maintain(
        &mut store,
        &snapshot,
        copy.handle(),
        COPY_ALGORITHM,
        &host(),
    ))
    .unwrap();
    drop(snapshot);
    assert_eq!(
        registration
            .pending(&after, copy.handle(), COPY_ALGORITHM)
            .unwrap(),
        0
    );
    // Its leaves name it now; the attached collection and another
    // algorithm are not targets.
    block_on(store.maintain_attached(attached, &host())).unwrap();
    let snapshot = store.snapshot().unwrap();
    assert_eq!(
        registered_targets(&snapshot, &registration).unwrap(),
        vec![(copy.handle(), COPY_ALGORITHM)]
    );
    assert_eq!(
        registered_targets(
            &snapshot,
            &((), DerivedMapping::<CopyNodes>::new(COPY_ALGORITHM))
        )
        .unwrap(),
        vec![(copy.handle(), COPY_ALGORITHM)]
    );
    assert!(
        registered_targets(&snapshot, &DerivedMapping::<CopyNodes>::new(id(78)))
            .unwrap()
            .is_empty()
    );
    assert!(
        ().pending(&snapshot, copy.handle(), COPY_ALGORITHM)
            .is_err()
    );
}

/// The pure attachment handle is the handle `attach` registers, so a reader
/// can ask about an attachment (for example whether this node maintains it)
/// without writing its descriptor.
#[test]
fn attachment_handle_to_read_is_the_registered_handle() {
    let mut store = MemoryRepo::default();
    let parent = store
        .collection("attachment handle to read", policy())
        .unwrap();
    let predicted =
        super::descriptor::attachment_handle_to_read(parent.handle(), &simple_to_succinct());
    let attached = store.attach(parent, simple_to_succinct()).unwrap();
    assert_eq!(predicted, attached.handle());
}
