//! Maintenance planned from the coverage index.
//!
//! Every collection is a set of foundations, and each host joins what it
//! holds of that set into a lattice of its own: join is associative,
//! commutative and idempotent, so two hosts' different trees over the same
//! foundations stand for the same set. The store's fold believes only the
//! host's own MERGEs, so the carry signs with the host's key and merges
//! every held node, whoever signed the foundations beneath it. A merge needs
//! no WRITE: it adds no foundation. There are two kinds of work, and neither
//! compares supports across collections:
//!
//! - A collection carries every frontier node whose bytes are here: a root
//!   its commits, a derived collection its leaf images, each joined in its
//!   own lattice by its own join -- a root's encoding's, a derived
//!   collection's mapping's ([`DeriveMapping::join_images`]). Whenever one
//!   tier -- `floor(log_8 |support|)` -- holds [`MERGE_FAN_IN`] held nodes,
//!   eight distinct handles in canonical order are joined by one MERGE.
//!   Underfull tiers, including nodes covered by another node, may remain;
//!   no binary absorption is emitted. The union may equal an input. A
//!   frontier node whose bytes are not here is never joined: nothing is
//!   fetched for it, so an absent payload never stalls or restarts the
//!   carry. A derived collection's carry never reads its source: its
//!   merges are its own, not its source's merges one level down.
//! - A derived collection derives leaves, `DERIVE(target, L(F), f(F))`,
//!   empty images included, scheduled by leaf: any admitted leaf suffices. A
//!   source foundation is owed a leaf only when no believed leaf for its
//!   locator has an output that is here or can be fetched, whoever signed
//!   it, and any key the target admits may derive it on a host that can
//!   compute the mapping. The per-write `ensure` derives the key's own
//!   foundations that have no leaf at all; `maintain` derives every
//!   foundation it can -- the key's own, and another owner's whose payload
//!   is already here -- so a reader never waits on an owner who is offline.
//!   What the mapping cannot do with another owner's foundation stays that
//!   owner's lag. Outputs of leaves that are not here are asked for after
//!   the rest of the work, a bounded number per call, and only through a
//!   store that can reach other holders; each key walks the foundations in
//!   an order of its own, and a foundation whose leaf appears while the
//!   pass runs is left to it.
//!
//! A reader descends from a frontier node to the finer nodes beneath it
//! through the host's driven joins, read from the index by the node's own
//! key ([`Coverage::producers`]); no record is selected for it. The only
//! link between a derived collection and its source is the locator each
//! leaf carries.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use ed25519_dalek::SigningKey;

use crate::blob::encodings::simplearchive::SimpleArchive;
use crate::blob::encodings::UnknownBlob;
use crate::blob::{Blob, BlobEncoding};
use crate::budget::{Budget, Meter, Progress};
use crate::capability::keyed::Principal;
use crate::inline::encodings::hash::Handle;
use crate::inline::{Inline, InlineEncoding};
use crate::patch::Entry;
use crate::repo::{BlobStoreGet, BlobStoreMeta, Store, StoreRead};
use crate::signing::Signer;
use crate::trible::Fragment;

use super::coverage::{Coverage, CoverageIndex, CoverageSet, FrontierSet, StoreWriters};
use super::exact_derived::{
    data_identity, load_lineage, producer_is_admitted, CollectionRealizationError, Lineage,
    Unfetched,
};
use super::operation_snapshot::{OperationFrontier, OperationSnapshot};
use super::ownership::Author;
use super::{
    AttachMapping, Collection, CollectionAttach, CollectionData, CollectionDerive,
    CollectionEncoding, CollectionHandle, CollectionMerge, CollectionOperationError,
    CollectionRecord, DeriveMapping, SourceLocator,
};

/// How many held nodes of one tier a root carry joins into one MERGE, and the
/// base of the tier logarithm.
pub const MERGE_FAN_IN: usize = super::records::MERGE_INPUTS;

/// Content-addressed `PATCH` memo of immutable parent nodes whose resident
/// inputs already exceed an attachment mapping's full `Budget::SourceBytes`
/// limit while finer children exist (`never_fits`).
pub(super) type OversizedAttachments =
    std::sync::Mutex<Option<crate::patch::PATCH<32, crate::patch::IdentitySchema, ()>>>;

fn oversized_key(
    attached: CollectionHandle,
    node: CollectionData,
    maximum: u64,
    siblings: &[CollectionData],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&attached.raw);
    hasher.update(&node.raw);
    hasher.update(&maximum.to_le_bytes());
    for sibling in siblings {
        hasher.update(&sibling.raw);
    }
    *hasher.finalize().as_bytes()
}

enum AttachmentStep {
    Deferred,
    NeverFits,
    Completed(u64),
    Rejected(CollectionOperationError),
}

enum AttachmentImage<T: CollectionEncoding> {
    Deferred,
    NeverFits,
    Ready(u64, Blob<T>),
    Rejected(CollectionOperationError),
}

/// The common input-price and mapper boundary. The caller decides whether to
/// publish immediately or retain opaque work until its blocking task joins.
fn attachment_image<R, M>(
    reader: &R,
    mapping: &M,
    node: CollectionData,
    siblings: &[CollectionData],
    has_finer: bool,
    budget: &mut Meter,
) -> Result<AttachmentImage<M::Target>, CollectionRealizationError>
where
    R: StoreRead,
    M: AttachMapping,
{
    let handle = Handle::<SimpleArchive>::from_hash(node);
    let Some(metadata) = reader.metadata(handle).map_err(|error| {
        CollectionRealizationError::storage("inspect a parent node's residency", error)
    })?
    else {
        return Ok(AttachmentImage::Deferred);
    };
    if !budget.permits(metadata.length, has_finer) {
        return Ok(if budget.never_fits(metadata.length, has_finer) {
            AttachmentImage::NeverFits
        } else {
            AttachmentImage::Deferred
        });
    }
    let input: Blob<SimpleArchive> = reader.get(handle).map_err(|error| {
        CollectionRealizationError::storage("load a parent node to attach", error)
    })?;
    let bytes = match budget.input_pricing_cap(has_finer) {
        None => metadata.length,
        Some(cap) => match mapping.input_bytes(&input, siblings, reader, cap) {
            Ok(bytes) => bytes.max(metadata.length),
            Err(error) => return Ok(AttachmentImage::Rejected(error)),
        },
    };
    if !budget.permits(bytes, has_finer) {
        return Ok(if budget.never_fits(bytes, has_finer) {
            AttachmentImage::NeverFits
        } else {
            AttachmentImage::Deferred
        });
    }
    Ok(match mapping.map(&input, siblings, reader) {
        Ok(image) => AttachmentImage::Ready(bytes, image),
        Err(error) => AttachmentImage::Rejected(error),
    })
}

/// Which tier a node carries in: `floor(log_8 |support|)`.
fn tier(support: u64) -> u32 {
    support.max(1).ilog(MERGE_FAN_IN as u64)
}

/// One lattice node and what it stands for.
pub(super) type Node = (CollectionData, CoverageSet);

/// What one collection stands on right now.
pub(super) struct Selection {
    /// Resident, complete nodes, widest first, none inside the union of the
    /// ones before it.
    pub(super) cover: Vec<Node>,
    /// The union of the cover's supports.
    pub(super) covered: CoverageSet,
    /// Nodes met on the way whose bytes are not resident.
    pub(super) absent: Vec<Node>,
    /// Representation dependencies missing beside resident roots.
    pub(super) dependencies: Vec<CollectionData>,
}

impl Selection {
    /// The absent nodes whose support meets what is still needed.
    fn missing(&self, needed: &CoverageSet) -> Vec<CollectionData> {
        self.absent
            .iter()
            .filter(|(_, support)| !support.intersect(needed).is_empty())
            .map(|(node, _)| *node)
            .collect()
    }

    pub(super) fn nodes(&self) -> Vec<CollectionData> {
        self.cover.iter().map(|(node, _)| *node).collect()
    }
}

fn members(set: &CoverageSet) -> Vec<CollectionData> {
    set.iter_ordered().map(|raw| Inline::new(*raw)).collect()
}

/// What [`walk`] does with one node.
enum Step {
    /// Take the node: its support is covered.
    Cover,
    /// Do not take it; go on to the finer nodes beneath it.
    Descend,
    /// End the walk here: nothing more will be taken.
    Stop,
}

/// Walk one collection's lattice from its frontier, widest node first,
/// taking every node `take` covers and descending from every node it
/// descends. A [`Step::Stop`] ends the walk at once.
///
/// A node inside what is already covered adds nothing and is neither taken
/// nor descended. A node `take` refuses is descended: the host's driven
/// joins that produced it name the finer nodes beneath, read from the index
/// by the node's own key ([`Coverage::producers`]). A MERGE another key
/// signed is never folded, so it is never descended; a join's own result
/// among its inputs (an absorption) and a node already met are skipped, so
/// a cycle ends. Returns the union of the supports of the nodes taken.
///
/// This is the one walk every cover is chosen by: a reader's resident cover
/// ([`select`]), an attached collection's cover of usable attachments
/// ([`select_attached`]), and the attachments maintenance builds
/// ([`attach_frontier`]) differ only in what they take.
fn walk<F>(
    coverage: &Coverage,
    collection: CollectionHandle,
    mut take: F,
) -> Result<CoverageSet, CollectionRealizationError>
where
    F: FnMut(CollectionData, &CoverageSet) -> Result<Step, CollectionRealizationError>,
{
    let mut covered = CoverageSet::new();
    let Some(frontier) = coverage.frontier_set(collection) else {
        return Ok(covered);
    };
    let mut pending = BinaryHeap::new();
    let mut visited = BTreeSet::new();
    for raw in frontier.iter_ordered() {
        let node: CollectionData = Inline::new(*raw);
        if let Some(support) = coverage.of(collection, node) {
            visited.insert(node);
            pending.push((support.len(), Reverse(node.raw), node));
        }
    }
    while let Some((_, _, node)) = pending.pop() {
        let support = coverage
            .of(collection, node)
            .expect("a pending node was pushed with its row");
        if support <= &covered {
            continue;
        }
        match take(node, support)? {
            Step::Cover => {
                covered.union(support.clone());
                continue;
            }
            Step::Descend => {}
            Step::Stop => break,
        }
        for inputs in coverage.producers(collection, node) {
            for input in inputs.iter() {
                if input == node || !visited.insert(input) {
                    continue;
                }
                if let Some(support) = coverage.of(collection, input) {
                    pending.push((support.len(), Reverse(input.raw), input));
                }
            }
        }
    }
    Ok(covered)
}

/// What `collection` stands on, from the index: the reader's selection.
///
/// The frontier is the starting point, widest node first. A node inside
/// nothing chosen before it is taken when its bytes are here and complete.
/// Any other node -- absent or incomplete -- is descended ([`walk`]).
pub(super) fn select<R, E>(
    snapshot: &R,
    coverage: &Coverage,
    collection: Collection<E>,
) -> Result<Selection, CollectionRealizationError>
where
    R: StoreRead,
    E: CollectionEncoding,
{
    let handle = collection.handle();
    let mut cover = Vec::new();
    let mut absent = Vec::new();
    let mut dependencies = Vec::new();
    let resident = match coverage.frontier_set(handle) {
        Some(frontier) => snapshot.resident(frontier).map_err(|error| {
            CollectionRealizationError::storage("intersect frontier with residency", error)
        })?,
        None => FrontierSet::new(),
    };
    let frontier = coverage.frontier_set(handle);
    let covered = walk(coverage, handle, |node, support| {
        let is_resident = if frontier.is_some_and(|frontier| frontier.get(&node.raw).is_some()) {
            resident.get(&node.raw).is_some()
        } else {
            snapshot
                .metadata(Handle::<E>::from_hash(node))
                .map_err(|error| {
                    CollectionRealizationError::storage("inspect lattice node residency", error)
                })?
                .is_some()
        };
        if !is_resident {
            absent.push((node, support.clone()));
            return Ok(Step::Descend);
        }
        let missing = E::missing_representation_dependencies(node, snapshot)?;
        if missing.is_empty() {
            cover.push((node, support.clone()));
            return Ok(Step::Cover);
        }
        dependencies.extend(missing);
        Ok(Step::Descend)
    })?;
    Ok(Selection {
        cover,
        covered,
        absent,
        dependencies,
    })
}

/// What an attached collection stands on right now: usable attachments of
/// its parent's nodes, and what they do not reach.
pub(super) struct AttachedSelection {
    /// `(parent node, attachment)` for every attachment taken, widest node
    /// first.
    pub(super) cover: Vec<(CollectionData, CollectionData)>,
    /// The parent foundations the taken attachments stand for.
    pub(super) covered: CoverageSet,
    /// The parent foundations no taken attachment reaches: read the raw
    /// node, build its attachment, or report it as a gap.
    pub(super) residual: CoverageSet,
}

/// An attachment of `node` in `attached` a reader can use: a believed ATTACH
/// whose attachment is resident with every representation dependency it
/// names (a Rank9 attachment's raw Succinct child, say).
fn usable_attachment<R, E>(
    snapshot: &R,
    coverage: &Coverage,
    attached: CollectionHandle,
    node: CollectionData,
) -> Result<Option<CollectionData>, CollectionRealizationError>
where
    R: StoreRead,
    E: CollectionEncoding,
{
    for attachment in coverage.attachments(attached, node) {
        let resident = snapshot
            .metadata(Handle::<E>::from_hash(attachment))
            .map_err(|error| {
                CollectionRealizationError::storage("inspect attachment residency", error)
            })?
            .is_some();
        if !resident {
            continue;
        }
        let missing = E::missing_representation_dependencies(attachment, snapshot)?;
        if missing.is_empty() {
            return Ok(Some(attachment));
        }
    }
    Ok(None)
}

/// An attachment of `node` in a sibling attached collection whose bytes are
/// here. A sibling's own representation dependencies are the sibling's
/// business; a mapping reading it names what else it needs.
fn resident_attachment<R>(
    snapshot: &R,
    coverage: &Coverage,
    attached: CollectionHandle,
    node: CollectionData,
) -> Result<Option<CollectionData>, CollectionRealizationError>
where
    R: StoreRead,
{
    for attachment in coverage.attachments(attached, node) {
        if snapshot
            .metadata(Handle::<UnknownBlob>::from_hash(attachment))
            .map_err(|error| {
                CollectionRealizationError::storage("inspect sibling attachment residency", error)
            })?
            .is_some()
        {
            return Ok(Some(attachment));
        }
    }
    Ok(None)
}

/// The attached cover: for each node of the parent's frontier, widest
/// first, its usable attachment; failing that, the attachments of the
/// highest nodes beneath it that have one ([`walk`]). What no taken
/// attachment reaches is the residual, a set of parent foundations.
///
/// Only attachments of nodes the walk reaches are read, so an ATTACH whose node
/// the parent's lattice does not reach -- a node only a foreign merge
/// produced, or one of a join still blocked -- is never used, and only the
/// host's ATTACHes are believed in the first place.
pub(super) fn select_attached<R, E>(
    snapshot: &R,
    coverage: &Coverage,
    parent: CollectionHandle,
    attached: Collection<E>,
) -> Result<AttachedSelection, CollectionRealizationError>
where
    R: StoreRead,
    E: CollectionEncoding,
{
    let mut cover = Vec::new();
    let mut descended = false;
    let covered = walk(coverage, parent, |node, _| {
        match usable_attachment::<R, E>(snapshot, coverage, attached.handle(), node)? {
            Some(attachment) => {
                cover.push((node, attachment));
                Ok(Step::Cover)
            }
            None => {
                descended = true;
                Ok(Step::Descend)
            }
        }
    })?;
    // When every frontier node covered without descending, `walk` already
    // unioned every frontier node's support into `covered`, so `residual` is
    // empty without re-computing `frontier_support` and `difference`.
    let residual = if !descended {
        CoverageSet::new()
    } else {
        let (believed, _) = coverage.frontier_support(parent);
        believed.difference(&covered)
    };
    Ok(AttachedSelection {
        cover,
        covered,
        residual,
    })
}

fn coverage_of<R>(
    snapshot: &R,
    scope: &BTreeSet<CollectionHandle>,
) -> Result<Coverage, CollectionRealizationError>
where
    R: StoreRead,
{
    snapshot
        .coverage(scope)
        .map_err(|error| CollectionRealizationError::storage("settle coverage", error))
}

fn index_of<R>(
    snapshot: &R,
    scope: &BTreeSet<CollectionHandle>,
) -> Result<CoverageIndex, CollectionRealizationError>
where
    R: StoreRead,
{
    snapshot
        .index(scope)
        .map_err(|error| CollectionRealizationError::storage("settle coverage index", error))
}

fn open<S: Store>(
    store: &mut S,
    frontier: &OperationFrontier<S::Snapshot>,
    operation: &'static str,
) -> Result<OperationSnapshot<S::Snapshot, S::Snapshot>, CollectionRealizationError> {
    Ok(frontier.view(
        store
            .snapshot()
            .map_err(|error| CollectionRealizationError::storage(operation, error))?,
    ))
}

fn publish<S: Store>(
    store: &mut S,
    frontier: &mut OperationFrontier<S::Snapshot>,
    record: CollectionRecord,
    operation: &'static str,
) -> Result<(), CollectionRealizationError> {
    store
        .insert(record)
        .map_err(|error| CollectionRealizationError::storage(operation, error))?;
    frontier.include_record(record);
    Ok(())
}

/// Persist the image before publishing its host-signed ATTACH. Callers that
/// continue planning on an operation frontier include the returned record
/// there; staged upkeep needs only the durable publication.
fn publish_attachment<S, E>(
    store: &mut S,
    signing_key: &SigningKey,
    attached: CollectionHandle,
    node: CollectionData,
    image: Blob<E>,
) -> Result<CollectionRecord, CollectionRealizationError>
where
    S: Store,
    E: BlobEncoding,
    Handle<E>: InlineEncoding,
{
    let attachment = Handle::<E>::to_hash(image.get_handle());
    store
        .put::<E, _>(image)
        .map_err(|error| CollectionRealizationError::storage("store an attachment", error))?;
    let record = CollectionRecord::Attach(CollectionAttach::sign(
        signing_key,
        attached,
        node,
        attachment,
    ));
    store
        .insert(record)
        .map_err(|error| CollectionRealizationError::storage("publish attachment ATTACH", error))?;
    Ok(record)
}

/// Sign exactly eight distinct, canonically ordered nodes. The historical
/// variable-arity codec and signature remain unchanged; this is a producer
/// restriction, not a record-format migration.
fn sign_merge(
    signing_key: &SigningKey,
    collection: CollectionHandle,
    inputs: [CollectionData; MERGE_FAN_IN],
    result: CollectionData,
) -> Result<CollectionMerge, CollectionRealizationError> {
    if !inputs.windows(2).all(|pair| pair[0].raw < pair[1].raw) {
        return Err(CollectionRealizationError::resolution(
            "plan a MERGE without eight distinct canonically ordered inputs",
        ));
    }
    CollectionMerge::sign(signing_key, collection, inputs, result).map_err(|error| {
        CollectionRealizationError::resolution_from("plan an invalid MERGE", error)
    })
}

/// What a root still lacks before it stands on every admitted commit.
struct RootGap {
    needed: CoverageSet,
    selection: Selection,
}

fn root_gap<R>(
    snapshot: &R,
    target: Collection<SimpleArchive>,
) -> Result<RootGap, CollectionRealizationError>
where
    R: StoreRead,
{
    let lineage = load_lineage(snapshot, target)?;
    if lineage.foundation != target {
        return Err(CollectionRealizationError::InvalidCover(
            "a derived SimpleArchive target requires an explicit mapping".into(),
        ));
    }
    let coverage = coverage_of(snapshot, &lineage.handles())?;
    let (admitted, _) = coverage.frontier_support(target.handle());
    let selection = select(snapshot, &coverage, target)?;
    let needed = admitted.difference(&selection.covered);
    Ok(RootGap { needed, selection })
}

/// What a root still has to acquire before a reader stands on every
/// admitted commit, whoever wrote it: `None` when it does.
///
/// The gap is the believed foundations the reader's selection does not
/// reach. Only the host's own merges are folded, so an absent node met on
/// the way down is a foundation or a host merge result whose bytes are
/// gone. A host merge over the needed payloads is asked for first, since
/// one fetch then stands for many; commits whose payloads no host merge
/// covers -- every commit, on a store without a host -- are fetched one by
/// one. Another key's merge is never a shortcut: it is not believed here.
pub(super) fn root_acquisitions<R>(
    snapshot: &R,
    target: Collection<SimpleArchive>,
) -> Result<Option<Vec<CollectionData>>, CollectionRealizationError>
where
    R: StoreRead,
{
    let gap = root_gap(snapshot, target)?;
    if gap.needed.is_empty() {
        return Ok(None);
    }
    // A host merge that stands for a needed payload before the payload
    // itself: one fetch instead of many. Then the payloads.
    let mut acquisitions = gap.selection.missing(&gap.needed);
    acquisitions.extend(gap.selection.dependencies.iter().copied());
    acquisitions.extend(members(&gap.needed));
    Ok(Some(acquisitions))
}

/// The error a root reports when a reader cannot stand on every admitted
/// commit and nothing more can be acquired.
pub(super) fn root_incomplete<R>(
    snapshot: &R,
    target: Collection<SimpleArchive>,
) -> Result<(), CollectionRealizationError>
where
    R: StoreRead,
{
    let gap = root_gap(snapshot, target)?;
    if gap.needed.is_empty() {
        return Ok(());
    }
    Err(CollectionRealizationError::IncompleteCover {
        missing: gap.selection.missing(&gap.needed),
        unsupported_members: members(&gap.needed),
    })
}

impl Lineage {
    pub(super) fn handles(&self) -> BTreeSet<CollectionHandle> {
        self.descriptors.keys().copied().collect()
    }
}

/// Frontier nodes of one collection whose bytes are here and read, widest first.
///
/// The frontier is every believed foundation, whoever signed it, and the
/// host's own merge results. Only a held node is ever joined.
/// A node whose bytes are not here is not asked for, so a host
/// holding another key's commit or leaf records without their payloads
/// neither fetches them nor restarts the carry once per payload. A node
/// rejoins the carry when its bytes arrive. A node whose bytes
/// are here but do not read -- a store's index may say a blob is present
/// without reading it, as a pile's does -- sits out the same way, instead of
/// failing every carry that would join it.
fn held_frontier_nodes<R>(
    snapshot: &R,
    coverage: &Coverage,
    collection: CollectionHandle,
) -> Result<Vec<Node>, CollectionRealizationError>
where
    R: StoreRead,
{
    let Some(frontier) = coverage.frontier_set(collection) else {
        return Ok(Vec::new());
    };
    let resident = snapshot.resident(frontier).map_err(|error| {
        CollectionRealizationError::storage("intersect frontier with residency", error)
    })?;
    let mut held = Vec::new();
    for raw in frontier.iter_ordered() {
        let node: CollectionData = Inline::new(*raw);
        if let Some(support) = coverage.of(collection, node) {
            if resident.get(raw).is_some() && reads(snapshot, node)? {
                held.push((node, support.clone()));
            }
        }
    }
    held.sort_by(|left, right| {
        right
            .1
            .len()
            .cmp(&left.1.len())
            .then_with(|| left.0.raw.cmp(&right.0.raw))
    });
    Ok(held)
}

/// Whether a blob's bytes can be read here, which on a store whose index
/// answers presence without reading (a pile's) is more than being resident.
fn reads<R: StoreRead>(
    snapshot: &R,
    blob: CollectionData,
) -> Result<bool, CollectionRealizationError> {
    Ok(snapshot
        .metadata(Handle::<UnknownBlob>::from_hash(blob))
        .map_err(|error| CollectionRealizationError::storage("read a resident blob", error))?
        .is_some())
}

/// Refuse to publish a MERGE the store would not fold.
///
/// The fold believes only its host's MERGEs. A carry signing with any other
/// key -- or into a store with no host -- would publish merges nothing here
/// believes: the frontier would not move and the carry would report a
/// stall, or publish the same merges again on every pass. So a mismatch is
/// an error that names both keys, raised where a merge is about to be
/// published; a carry with nothing to merge needs no host. A switched
/// store folds its retained key's MERGEs on legacy collections only, so on
/// a keyed successor it names no host here.
fn require_host<R: StoreRead>(
    reader: &R,
    index: &CoverageIndex,
    collection: CollectionHandle,
    signing_key: &SigningKey,
) -> Result<(), CollectionRealizationError> {
    let signer = Inline::new(signing_key.verifying_key().to_bytes());
    let host = index.host_in(collection, &StoreWriters::new(reader));
    if host == Some(signer) {
        Ok(())
    } else {
        Err(CollectionRealizationError::HostMismatch { host, signer })
    }
}

/// A successful publication must become this exact driven witness. Support
/// growth or a different producer for the same output is not evidence of that.
fn require_driven(
    coverage: &Coverage,
    collection: CollectionHandle,
    inputs: &[CollectionData; MERGE_FAN_IN],
    result: CollectionData,
) -> Result<(), CollectionRealizationError> {
    if coverage
        .producers(collection, result)
        .iter()
        .any(|producer| producer.as_slice() == inputs.as_slice())
    {
        Ok(())
    } else {
        Err(CollectionRealizationError::Stalled {
            cover: coverage.frontier(collection).collect(),
        })
    }
}

/// Carry every held node of one root to its LSM fixed point, joined by the
/// root encoding's k-way join ([`carry`]).
///
/// A derived collection carries the same way, through its mapping's join
/// ([`maintain_derived`]). One whose encoding happens to be a root's is
/// refused here, where no mapping is bound, rather than joined by a join
/// its mapping may not name.
pub(super) fn carry_root<S, E>(
    store: &mut S,
    target: Collection<E>,
    signing_key: &SigningKey,
    frontier: &mut OperationFrontier<S::Snapshot>,
) -> Result<(), CollectionRealizationError>
where
    S: Store,
    E: CollectionEncoding,
{
    let lineage = load_lineage(&open(store, frontier, "open root-carry snapshot")?, target)?;
    if lineage.foundation.handle() != target.handle() {
        return Err(CollectionRealizationError::InvalidCover(
            "a derived collection carries through its mapping; maintain it with that mapping"
                .into(),
        ));
    }
    let descriptor = lineage.descriptor(target.handle()).clone();
    carry(store, target, signing_key, frontier, |members, reader| {
        E::join_many(&descriptor, members, reader)
    })
}

/// [`carry_root`] for a store opened as a typed key: signs local [`KeyedMerge`]
/// records with `signer` and overlays them on `frontier` so successive rounds
/// fold to the same 8-way LSM fixed point. Refuses an unbelieved signer before
/// reading or writing anything.
pub(super) fn carry_root_keyed<S, E>(
    store: &mut S,
    target: Collection<E>,
    signer: &Signer,
    frontier: &mut OperationFrontier<S::Snapshot>,
) -> Result<(), CollectionRealizationError>
where
    S: Store + crate::repo::KeyedMergeStore,
    E: CollectionEncoding,
{
    let lineage = load_lineage(&open(store, frontier, "open root-carry snapshot")?, target)?;
    if lineage.foundation.handle() != target.handle() {
        return Err(CollectionRealizationError::InvalidCover(
            "a derived collection carries through its mapping; maintain it with that mapping"
                .into(),
        ));
    }
    let descriptor = lineage.descriptor(target.handle()).clone();
    carry_by(
        store,
        target,
        frontier,
        |snapshot, index, collection| {
            let _ = (snapshot, collection);
            check_keyed_host(signer, index)
        },
        |store, frontier, group, result| {
            let record = store
                .merge_keyed(signer, target.handle(), group, result)
                .map_err(|error| {
                    CollectionRealizationError::storage("publish root carry keyed MERGE", error)
                })?;
            frontier.include_keyed_merge(
                record.collection(),
                record.merge_inputs(),
                record.result(),
            );
            Ok(())
        },
        |members, reader| E::join_many(&descriptor, members, reader),
    )
}

/// Carry every held node of one collection's own lattice to its LSM fixed
/// point, joining with `join`.
///
/// Each round reads the frontier from the index, whoever signed the
/// foundations beneath it. Every tier holding [`MERGE_FAN_IN`] held nodes is
/// carried, the lowest such tier first, eight distinct lowest handles per MERGE,
/// joined by `join`, before the frontier is read again. Each result is
/// stored and published at once, so a later failure keeps the complete
/// successful prefix. A join that answers `Capacity` or `MissingDependency`
/// leaves that group's finer cover standing; `Fatal` fails the carry. A
/// merge needs no WRITE authority, only the store's host key: publishing
/// with any other key is an error
/// ([`CollectionRealizationError::HostMismatch`]). A frontier node whose
/// bytes are not here is never joined and nothing is fetched for it. Underfull
/// tiers and dominated nodes may remain on the frontier; readers still select
/// a sufficient cover or descend to finer inputs. A result may equal an input,
/// and unchanged support is not a failure. Each exact group is attempted at
/// most once per invocation, but a published witness must be driven by the
/// next coverage fold. No eventual consumption of all nodes is promised.
/// Nothing outside the collection's own lattice is read.
fn carry<S, E, J>(
    store: &mut S,
    target: Collection<E>,
    signing_key: &SigningKey,
    frontier: &mut OperationFrontier<S::Snapshot>,
    join: J,
) -> Result<(), CollectionRealizationError>
where
    S: Store,
    E: CollectionEncoding,
    J: FnMut(
        &[Blob<E>],
        &OperationSnapshot<S::Snapshot, S::Snapshot>,
    ) -> Result<Blob<E>, CollectionOperationError>,
{
    carry_by(
        store,
        target,
        frontier,
        |snapshot, index, collection| require_host(snapshot, index, collection, signing_key),
        |store, frontier, group, result| {
            publish(
                store,
                frontier,
                CollectionRecord::Merge(sign_merge(
                    signing_key,
                    target.handle(),
                    group,
                    result,
                )?),
                "publish root carry MERGE",
            )
        },
        join,
    )
}

fn carry_by<S, E, H, P, J>(
    store: &mut S,
    target: Collection<E>,
    frontier: &mut OperationFrontier<S::Snapshot>,
    mut check_host: H,
    mut publish_merge: P,
    mut join: J,
) -> Result<(), CollectionRealizationError>
where
    S: Store,
    E: CollectionEncoding,
    H: FnMut(
        &OperationSnapshot<S::Snapshot, S::Snapshot>,
        &CoverageIndex,
        CollectionHandle,
    ) -> Result<(), CollectionRealizationError>,
    P: FnMut(
        &mut S,
        &mut OperationFrontier<S::Snapshot>,
        [CollectionData; MERGE_FAN_IN],
        CollectionData,
    ) -> Result<(), CollectionRealizationError>,
    J: FnMut(
        &[Blob<E>],
        &OperationSnapshot<S::Snapshot, S::Snapshot>,
    ) -> Result<Blob<E>, CollectionOperationError>,
{
    let scope = BTreeSet::from([target.handle()]);
    // Scratch for this invocation only, never retained across observations.
    let mut attempted = BTreeSet::<[CollectionData; MERGE_FAN_IN]>::new();
    let mut published = Vec::<([CollectionData; MERGE_FAN_IN], CollectionData)>::new();
    loop {
        let snapshot = open(store, frontier, "open root-carry snapshot")?;
        let index = index_of(&snapshot, &scope)?;
        for (inputs, result) in published.drain(..) {
            require_driven(index.published(), target.handle(), &inputs, result)?;
        }
        let nodes = held_frontier_nodes(&snapshot, index.published(), target.handle())?;
        if nodes.len() < MERGE_FAN_IN {
            return Ok(());
        }
        // Per-round scratch: grouping does not become a retained catalogue.
        let mut tiers = BTreeMap::<u32, BTreeSet<CollectionData>>::new();
        for (node, support) in &nodes {
            tiers.entry(tier(support.len())).or_default().insert(*node);
        }
        // The lowest tier with a full group; within it, consecutive groups of
        // the lowest handles, each group pairwise disjoint from the others.
        let round: Vec<[CollectionData; MERGE_FAN_IN]> = tiers
            .into_values()
            .map(|members| {
                let members: Vec<CollectionData> = members.into_iter().collect();
                members
                    .chunks_exact(MERGE_FAN_IN)
                    .map(|group| group.try_into().expect("an exact eight-node chunk"))
                    .filter(|group| !attempted.contains(group))
                    .collect::<Vec<_>>()
            })
            .find(|groups| !groups.is_empty())
            .unwrap_or_default();
        if round.is_empty() {
            return Ok(());
        }
        check_host(&snapshot, &index, target.handle())?;
        drop(snapshot);
        for group in round {
            attempted.insert(group);
            let snapshot = open(store, frontier, "open root-carry join snapshot")?;
            let blobs = group
                .iter()
                .map(|node| snapshot.get::<Blob<E>, E>(Handle::<E>::from_hash(*node)))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| {
                    CollectionRealizationError::storage("load a held node to carry", error)
                })?;
            let joined = join(&blobs, &snapshot);
            drop(snapshot);
            match joined {
                Ok(output) => {
                    let result = data_identity::<E>(&output);
                    store.put::<E, _>(output).map_err(|error| {
                        CollectionRealizationError::storage("store a carried root node", error)
                    })?;
                    publish_merge(store, frontier, group, result)?;
                    published.push((group, result));
                }
                Err(CollectionOperationError::Fatal(reason)) => {
                    return Err(CollectionRealizationError::Merge {
                        inputs: group.to_vec(),
                        reason,
                    });
                }
                Err(CollectionOperationError::Capacity(_))
                | Err(CollectionOperationError::MissingDependency(_)) => {
                    // The finer cover stays the valid result for this group.
                }
            }
        }
    }
}

/// One attached collection's mapping, bound to its descriptor and parent.
pub(super) struct BoundAttachment<M> {
    pub(super) parent: Collection<SimpleArchive>,
    pub(super) mapping: M,
    pub(super) siblings: Vec<CollectionHandle>,
}

/// Read an attached collection's descriptor and its parent's, and bind the
/// mapping the descriptor names.
///
/// The parent must be a root: an attached collection indexes the nodes of a
/// lattice of `SimpleArchive`s. Whether a derived collection may be a parent
/// is left open; one is refused here rather than half served.
pub(super) fn bind_attached<R, M>(
    snapshot: &R,
    attached: Collection<M::Target>,
) -> Result<BoundAttachment<M>, CollectionRealizationError>
where
    R: StoreRead,
    M: AttachMapping,
{
    let (parent, attached_descriptor, parent_descriptor) = attached_lineage(snapshot, attached)?;
    let mapping = M::bind(&parent_descriptor, &attached_descriptor).map_err(|error| {
        CollectionRealizationError::resolution_from(
            "attached descriptor does not bind the requested mapping",
            error,
        )
    })?;
    let siblings = mapping.siblings();
    Ok(BoundAttachment {
        parent,
        mapping,
        siblings,
    })
}

/// An attached collection's parent and both descriptors, or the descriptor
/// that is not resident as a [`CollectionRealizationError::MissingDependency`].
pub(super) fn attached_lineage<R, E>(
    snapshot: &R,
    attached: Collection<E>,
) -> Result<
    (
        Collection<SimpleArchive>,
        crate::trible::Fragment,
        crate::trible::Fragment,
    ),
    CollectionRealizationError,
>
where
    R: StoreRead,
    E: CollectionEncoding,
{
    attached_lineage_mode(snapshot, attached, false)
}

pub(super) fn attached_lineage_acquiring<R, E>(
    snapshot: &R,
    attached: Collection<E>,
) -> Result<
    (
        Collection<SimpleArchive>,
        crate::trible::Fragment,
        crate::trible::Fragment,
    ),
    CollectionRealizationError,
>
where
    R: StoreRead,
    E: CollectionEncoding,
{
    attached_lineage_mode(snapshot, attached, true)
}

fn attached_lineage_mode<R, E>(
    snapshot: &R,
    attached: Collection<E>,
    acquire: bool,
) -> Result<
    (
        Collection<SimpleArchive>,
        crate::trible::Fragment,
        crate::trible::Fragment,
    ),
    CollectionRealizationError,
>
where
    R: StoreRead,
    E: CollectionEncoding,
{
    let load = |collection: CollectionHandle| {
        if !acquire
            && !snapshot.contains_blob(collection).map_err(|error| {
                CollectionRealizationError::storage(
                    "inspect collection descriptor residency",
                    error,
                )
            })?
        {
            return Err(CollectionRealizationError::MissingDependency {
                member: Handle::<SimpleArchive>::to_hash(collection),
            });
        }
        super::api::load_collection_descriptor(snapshot, collection)
            .map(|loaded| loaded.fragment)
            .map_err(|error| {
                if acquire && crate::repo::is_missing_blob(&error) {
                    return CollectionRealizationError::MissingDependency {
                        member: Handle::<SimpleArchive>::to_hash(collection),
                    };
                }
                CollectionRealizationError::resolution_from(
                    format!(
                        "load collection descriptor {}",
                        hex::encode_upper(collection.raw)
                    ),
                    error,
                )
            })
    };
    let attached_descriptor = load(attached.handle())?;
    super::encoding::validate_descriptor_type::<E>(&attached_descriptor).map_err(|error| {
        CollectionRealizationError::resolution_from(
            "attached descriptor has the wrong representation",
            error,
        )
    })?;
    let parents = super::descriptor::parents(attached_descriptor.facts()).map_err(|error| {
        CollectionRealizationError::resolution_from("decode attached parent", error)
    })?;
    // An attached read walks one parent's lattice. A descriptor naming
    // several parents is one this reader does not read; attaching never
    // writes one.
    let parent = match parents.as_slice() {
        [parent] => *parent,
        [] => {
            return Err(CollectionRealizationError::InvalidCover(format!(
                "collection {} is not an attached collection",
                hex::encode_upper(attached.handle().raw),
            )))
        }
        _ => {
            return Err(CollectionRealizationError::InvalidCover(format!(
                "attached collection {} names {} parents; an attached read walks one parent's \
                 lattice",
                hex::encode_upper(attached.handle().raw),
                parents.len(),
            )))
        }
    };
    let parent_descriptor = load(parent)?;
    let parent_is_root = super::descriptor::source(parent_descriptor.facts())
        .map_err(|error| {
            CollectionRealizationError::resolution_from("decode parent source", error)
        })?
        .is_none()
        && super::descriptor::parents(parent_descriptor.facts())
            .map_err(|error| {
                CollectionRealizationError::resolution_from("decode parent kind", error)
            })?
            .is_empty();
    if !parent_is_root {
        return Err(CollectionRealizationError::InvalidCover(
            "an attached collection's parent must be a root collection".to_owned(),
        ));
    }
    super::encoding::validate_descriptor_type::<SimpleArchive>(&parent_descriptor).map_err(
        |error| {
            CollectionRealizationError::resolution_from(
                "attached parent is not a SimpleArchive root",
                error,
            )
        },
    )?;
    Ok((
        Collection::from_handle(parent),
        attached_descriptor,
        parent_descriptor,
    ))
}

/// Give every node of the parent's frontier whose attachment is missing one,
/// signed by the host.
///
/// The same walk a reader makes ([`walk`]), taking a node that already has a
/// usable attachment, and otherwise building one: the node's own bytes, and
/// a usable attachment of the node in each sibling the mapping reads, are
/// mapped, the image stored and `ATTACH(attached; node -> image)` published. A
/// node whose bytes or siblings are not here, or whose attachment the
/// mapping cannot represent (`Capacity`), is descended, so its finer nodes
/// get attachments instead: frontier nodes first, finer ones only where a
/// frontier node cannot have one. Only frontier nodes are maintained: an
/// interior node a merge has consumed needs no attachment, and one an ATTACH
/// gave before its merge stays in the store until a compaction collects it.
///
/// A dependency the mapping names that is not here is wanted, not required:
/// it goes into `wanted` as a group of its own, and the node is descended
/// exactly as one whose bytes are not here, so one pass visits every other
/// node and names every node's absence, instead of ending at the first.
/// The acquiring loop asks for them together once the pass is done, within
/// its budget of failed fetches, and runs the operation again if it asked
/// for any ([`super::exact_derived`]). Nothing is lost by not waiting: an
/// attachment is an index of its node and never the only way to read it --
/// what no taken attachment covers is the reader's named residual -- so an
/// absent dependency costs lag, never a
/// wrong or a falsely complete read. The node itself gets no ATTACH while its
/// dependency is absent, and its finer nodes are mapped in its place where
/// their own dependencies are here; each such attachment is complete for its
/// own node. A foundation whose own mapping still names an absent blob has
/// no attachment and stays residual. Once the bytes arrive, a later pass
/// meets the node again -- it still has no usable attachment -- and maps
/// it; the reader then takes it, widest first, and the finer attachments
/// beneath it are no longer selected, left in the store like any ATTACH a
/// merge supersedes. A blob already asked for and not got in this call
/// ([`Unfetched`]) is not wanted again: the node is descended for the rest
/// of the call, and its foundations stay residual until a later call gets
/// the bytes.
///
/// A mapping names one dependency per node and call of `map`, so one pass
/// names at most one absence per node visited; the walk visits each node
/// once, and each blob is named once per pass, so `wanted` holds at most
/// one group per node of the parent's lattice.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn attach_frontier<S, M>(
    store: &mut S,
    attached: Collection<M::Target>,
    signing_key: &SigningKey,
    unfetched: &Unfetched,
    wanted: &mut Vec<Vec<CollectionData>>,
    frontier: &mut OperationFrontier<S::Snapshot>,
    budget: &mut Meter,
) -> Result<(), CollectionRealizationError>
where
    S: Store,
    M: AttachMapping,
{
    attach_frontier_with_memo::<S, M>(
        store,
        attached,
        signing_key,
        unfetched,
        wanted,
        frontier,
        budget,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn attach_frontier_with_memo<S, M>(
    store: &mut S,
    attached: Collection<M::Target>,
    signing_key: &SigningKey,
    unfetched: &Unfetched,
    wanted: &mut Vec<Vec<CollectionData>>,
    frontier: &mut OperationFrontier<S::Snapshot>,
    budget: &mut Meter,
    oversized: Option<&OversizedAttachments>,
) -> Result<(), CollectionRealizationError>
where
    S: Store,
    M: AttachMapping,
{
    attach_frontier_by::<S, M, _>(
        store,
        attached,
        AttachSigner::Legacy(signing_key),
        unfetched,
        wanted,
        frontier,
        budget,
        oversized,
        |store, frontier, node, output| {
            let record = publish_attachment(store, signing_key, attached.handle(), node, output)?;
            frontier.include_record(record);
            Ok(())
        },
    )
}

/// [`attach_frontier`] for a store that believes `signer`'s keyed ATTACHes:
/// each image is stored, then a keyed ATTACH signed with `signer`, with its
/// key and signature blobs, and the pass's later planning believes it. The
/// host check runs before anything is mapped or written.
pub(super) fn attach_frontier_keyed<S, M>(
    store: &mut S,
    attached: Collection<M::Target>,
    signer: &Signer,
    unfetched: &Unfetched,
    wanted: &mut Vec<Vec<CollectionData>>,
    frontier: &mut OperationFrontier<S::Snapshot>,
    budget: &mut Meter,
    oversized: Option<&OversizedAttachments>,
) -> Result<(), CollectionRealizationError>
where
    S: Store + crate::repo::KeyedAttachStore,
    M: AttachMapping,
{
    attach_frontier_by::<S, M, _>(
        store,
        attached,
        AttachSigner::Keyed(signer),
        unfetched,
        wanted,
        frontier,
        budget,
        oversized,
        |store, frontier, node, output| {
            let record = publish_keyed_attachment(store, signer, attached.handle(), node, output)?;
            frontier.include_keyed_attachment(
                record.attached(),
                record.node(),
                record.attachment(),
            );
            Ok(())
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn attach_frontier_by<S, M, P>(
    store: &mut S,
    attached: Collection<M::Target>,
    signer: AttachSigner<'_>,
    unfetched: &Unfetched,
    wanted: &mut Vec<Vec<CollectionData>>,
    frontier: &mut OperationFrontier<S::Snapshot>,
    budget: &mut Meter,
    oversized: Option<&OversizedAttachments>,
    mut publish: P,
) -> Result<(), CollectionRealizationError>
where
    S: Store,
    M: AttachMapping,
    P: FnMut(
        &mut S,
        &mut OperationFrontier<S::Snapshot>,
        CollectionData,
        Blob<M::Target>,
    ) -> Result<(), CollectionRealizationError>,
{
    let planning = open(store, frontier, "open attachment planning snapshot")?;
    visit_attachments::<_, M, _>(
        &planning,
        attached,
        signer,
        unfetched,
        wanted,
        budget,
        oversized,
        |node, mapping, siblings, has_finer, budget| {
            let image = attachment_image(&planning, mapping, node, siblings, has_finer, budget)?;
            Ok(match image {
                AttachmentImage::Deferred => AttachmentStep::Deferred,
                AttachmentImage::NeverFits => AttachmentStep::NeverFits,
                AttachmentImage::Rejected(error) => AttachmentStep::Rejected(error),
                AttachmentImage::Ready(bytes, output) => {
                    publish(store, frontier, node, output)?;
                    AttachmentStep::Completed(bytes)
                }
            })
        },
    )
}

/// Who signs one attachment pass's ATTACH records.
#[derive(Clone, Copy)]
pub(super) enum AttachSigner<'a> {
    /// A legacy Ed25519 ATTACH, believed by a store opened as this key.
    Legacy(&'a SigningKey),
    /// A keyed ATTACH, believed by a store opened as this typed key handle.
    Keyed(&'a Signer),
}

impl AttachSigner<'_> {
    /// Refuse a pass into `attached` whose records the store would not
    /// believe. A switched store believes its retained key's legacy ATTACH
    /// only into a collection attached to a legacy one, which `reader`'s
    /// descriptors decide; a single-identity store reads nothing here.
    fn check_host<R: StoreRead>(
        &self,
        reader: &R,
        index: &CoverageIndex,
        attached: CollectionHandle,
    ) -> Result<(), CollectionRealizationError> {
        match self {
            Self::Legacy(signing_key) => {
                let signer = Inline::new(signing_key.verifying_key().to_bytes());
                let host = index.host_in(attached, &StoreWriters::new(reader));
                if host != Some(signer) {
                    return Err(CollectionRealizationError::HostMismatch { host, signer });
                }
                Ok(())
            }
            Self::Keyed(keyed) => check_keyed_host(keyed, index),
        }
    }
}

/// Refuse a keyed pass whose records the store would not believe: the
/// typed key must be the store's keyed host. A keyed ATTACH is believed
/// on every collection, legacy or successor.
fn check_keyed_host(
    keyed: &Signer,
    index: &CoverageIndex,
) -> Result<(), CollectionRealizationError> {
    let signer = keyed.public_key().get_handle();
    let host = index.keyed_host();
    if host != Some(signer) {
        return Err(CollectionRealizationError::KeyedHostMismatch { host, signer });
    }
    Ok(())
}

/// Refuse a keyed pass whose records `store` would not believe, before
/// anything is fetched, mapped or written: one snapshot's host, no lineage
/// read. The walk checks again before each publication.
pub(super) fn refuse_unbelieved_keyed_signer<S: Store>(
    store: &mut S,
    signer: &Signer,
) -> Result<(), CollectionRealizationError> {
    let snapshot = store
        .snapshot()
        .map_err(|error| CollectionRealizationError::storage("observe the keyed host", error))?;
    check_keyed_host(signer, &index_of(&snapshot, &BTreeSet::new())?)
}

/// Persist the image, then sign and publish its keyed ATTACH with the key
/// and signature blobs it names.
fn publish_keyed_attachment<S, E>(
    store: &mut S,
    signer: &Signer,
    attached: CollectionHandle,
    node: CollectionData,
    image: Blob<E>,
) -> Result<crate::collection::KeyedAttach, CollectionRealizationError>
where
    S: Store + crate::repo::KeyedAttachStore,
    E: BlobEncoding,
    Handle<E>: InlineEncoding,
{
    let attachment = Handle::<E>::to_hash(image.get_handle());
    store
        .put::<E, _>(image)
        .map_err(|error| CollectionRealizationError::storage("store an attachment", error))?;
    store
        .attach_keyed(signer, attached, node, attachment)
        .map_err(|error| CollectionRealizationError::storage("publish keyed ATTACH", error))
}

/// One frontier walk for immediate and staged maintenance. Only the execution
/// boundary differs; host scope, sibling selection, limits and missing-child
/// handling are shared. No query value is produced by this operation.
#[allow(clippy::too_many_arguments)]
fn visit_attachments<R, M, F>(
    planning: &R,
    attached: Collection<M::Target>,
    signer: AttachSigner<'_>,
    unfetched: &Unfetched,
    wanted: &mut Vec<Vec<CollectionData>>,
    budget: &mut Meter,
    oversized: Option<&OversizedAttachments>,
    mut attempt: F,
) -> Result<(), CollectionRealizationError>
where
    R: StoreRead,
    M: AttachMapping,
    F: FnMut(
        CollectionData,
        &M,
        &[CollectionData],
        bool,
        &mut Meter,
    ) -> Result<AttachmentStep, CollectionRealizationError>,
{
    let bound: BoundAttachment<M> = bind_attached(planning, attached)?;
    let parent = bound.parent.handle();
    let mut scope = BTreeSet::from([parent, attached.handle()]);
    scope.extend(bound.siblings.iter().copied());
    let index = index_of(planning, &scope)?;
    let coverage = index.published().clone();
    // What this pass has named in `wanted`: a parent and a finer node
    // beneath it often need the same blob, and asking for it once is enough.
    let mut named = BTreeSet::new();
    walk(&coverage, parent, |node, _| {
        // Nothing starts once a time budget has stopped the call, so the
        // finer nodes beneath are not worth visiting either.
        if budget.is_stopped() {
            return Ok(Step::Stop);
        }
        if usable_attachment::<_, M::Target>(planning, &coverage, attached.handle(), node)?
            .is_some()
        {
            return Ok(Step::Cover);
        }
        // An ATTACH another key signed is believed nowhere: building one here
        // would be work nothing reads. Refused before anything is mapped or
        // fetched; a pass with nothing to attach needs no host.
        signer.check_host(planning, &index, attached.handle())?;
        let mut siblings = Vec::with_capacity(bound.siblings.len());
        for sibling in &bound.siblings {
            match resident_attachment(planning, &coverage, *sibling, node)? {
                Some(attachment) => siblings.push(attachment),
                None => return Ok(Step::Descend),
            }
        }
        let has_finer = coverage
            .producers(parent, node)
            .into_iter()
            .any(|inputs| inputs.iter().any(|input| input != node));
        let memo_key = match (oversized, has_finer, budget.budget()) {
            (Some(memo), true, Budget::SourceBytes(maximum)) => {
                let key = oversized_key(attached.handle(), node, maximum, &siblings);
                if memo
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .is_some_and(|patch| patch.has_prefix(&key))
                {
                    return Ok(Step::Descend);
                }
                Some((memo, key))
            }
            _ => None,
        };
        match attempt(node, &bound.mapping, &siblings, has_finer, budget)? {
            AttachmentStep::Completed(bytes) => {
                budget.spend(bytes);
                Ok(Step::Cover)
            }
            AttachmentStep::NeverFits => {
                if let Some((memo, key)) = memo_key {
                    let mut guard = memo.lock().unwrap_or_else(|e| e.into_inner());
                    guard
                        .get_or_insert_with(crate::patch::PATCH::new)
                        .insert(&Entry::new(&key));
                }
                Ok(Step::Descend)
            }
            AttachmentStep::Deferred
            | AttachmentStep::Rejected(CollectionOperationError::Capacity(_)) => Ok(Step::Descend),
            // Wanted, and the node descended meanwhile; once asked for and
            // not got, only descended.
            AttachmentStep::Rejected(CollectionOperationError::MissingDependency(member)) => {
                if !unfetched.contains(&member) && named.insert(member) {
                    wanted.push(vec![member]);
                }
                Ok(Step::Descend)
            }
            AttachmentStep::Rejected(CollectionOperationError::Fatal(reason)) => {
                Err(CollectionRealizationError::Derive {
                    input: node,
                    reason,
                })
            }
        }
    })?;
    Ok(())
}

/// Opaque work prepared for durable attachment upkeep, never a query view.
/// Dropping it publishes nothing. Publication checks the destination's host
/// again; completed ATTACHes are idempotent and remain valid across later arrivals.
pub struct PreparedAttachmentUpkeep<H = Inline<crate::inline::encodings::ed25519::ED25519PublicKey>>
{
    attached: CollectionHandle,
    parent: CollectionHandle,
    host: H,
    images: Vec<(CollectionData, Blob<UnknownBlob>)>,
    progress: Progress,
}

impl<H> PreparedAttachmentUpkeep<H> {
    /// Whether the budget left attachments for a later pass.
    pub fn progress(&self) -> Progress {
        self.progress
    }

    fn check_destination<S: Store>(
        &self,
        store: &mut S,
        signer: AttachSigner<'_>,
    ) -> Result<(), CollectionRealizationError> {
        let snapshot = store.snapshot().map_err(|error| {
            CollectionRealizationError::storage("observe attachment publication host", error)
        })?;
        let scope = BTreeSet::from([self.parent, self.attached]);
        // The destination's own view: work prepared on another store is
        // published only where this store would believe it.
        signer.check_host(&snapshot, &index_of(&snapshot, &scope)?, self.attached)
    }
}

impl PreparedAttachmentUpkeep {
    /// Store the prepared images and host-signed ATTACHes. This exposes no logical
    /// value; only a fresh stored observation can show which gaps are closed.
    /// If publication fails, earlier completed ATTACHes remain valid.
    pub fn publish<S: Store>(
        self,
        store: &mut S,
        signing_key: &SigningKey,
    ) -> Result<usize, CollectionRealizationError> {
        let signer = Inline::new(signing_key.verifying_key().to_bytes());
        if signer != self.host {
            return Err(CollectionRealizationError::HostMismatch {
                host: Some(self.host),
                signer,
            });
        }
        self.check_destination(store, AttachSigner::Legacy(signing_key))?;
        let count = self.images.len();
        for (node, image) in self.images {
            publish_attachment(store, signing_key, self.attached, node, image)?;
        }
        Ok(count)
    }
}

impl PreparedAttachmentUpkeep<Principal> {
    /// Publish only as the typed host that prepared this work, on a store
    /// that still believes that host. A refusal stores no images.
    pub fn publish_keyed<S: Store + crate::repo::KeyedAttachStore>(
        self,
        store: &mut S,
        key: &Signer,
    ) -> Result<usize, CollectionRealizationError> {
        let signer = key.public_key().get_handle();
        if signer != self.host {
            return Err(CollectionRealizationError::KeyedHostMismatch {
                host: Some(self.host),
                signer,
            });
        }
        self.check_destination(store, AttachSigner::Keyed(key))?;
        let count = self.images.len();
        for (node, image) in self.images {
            publish_keyed_attachment(store, key, self.attached, node, image)?;
        }
        Ok(count)
    }
}

/// Prepare the attachment maintenance pass on one frozen reader, for publication after
/// an owned blocking task settles. The reader may be an existing acquiring
/// adapter: only the mapping's explicit dependency reads use that facility.
/// This is the same producer used by `ensure_attached_limited_with`, with
/// publication deferred until the caller joins its worker. The budget has the
/// same semantics, and [`PreparedAttachmentUpkeep::progress`] reports what it
/// left; missing work remains pending, with no internal acquisition retry. An
/// acquiring reader can demand the mapping's named dependencies.
///
/// This never publishes or returns a queryable index. Missing input/dependency
/// work remains pending. Call `publish` on the result, then select afresh.
pub fn prepare_attached_with<M, R>(
    reader: &R,
    attached: Collection<M::Target>,
    signing_key: &SigningKey,
    budget: Budget,
) -> Result<PreparedAttachmentUpkeep, CollectionRealizationError>
where
    M: AttachMapping,
    R: StoreRead,
{
    prepare_by::<M, _, _>(
        reader,
        attached,
        AttachSigner::Legacy(signing_key),
        Inline::new(signing_key.verifying_key().to_bytes()),
        budget,
    )
}

/// Typed counterpart of [`prepare_attached_with`]. The result carries the
/// public host handle only. Use [`PreparedAttachmentUpkeep::publish_keyed`]
/// on the writer after joining the worker.
pub fn prepare_attached_keyed_with<M: AttachMapping, R: StoreRead>(
    reader: &R,
    attached: Collection<M::Target>,
    signer: &Signer,
    budget: Budget,
) -> Result<PreparedAttachmentUpkeep<Principal>, CollectionRealizationError> {
    prepare_by::<M, _, _>(
        reader,
        attached,
        AttachSigner::Keyed(signer),
        signer.public_key().get_handle(),
        budget,
    )
}

fn prepare_by<M: AttachMapping, R: StoreRead, H>(
    reader: &R,
    attached: Collection<M::Target>,
    signer: AttachSigner<'_>,
    host: H,
    budget: Budget,
) -> Result<PreparedAttachmentUpkeep<H>, CollectionRealizationError> {
    let bound = bind_attached::<_, M>(reader, attached)?;
    let scope = BTreeSet::from([bound.parent.handle(), attached.handle()]);
    let index = index_of(reader, &scope)?;
    signer.check_host(reader, &index, attached.handle())?;
    let mut prepared = PreparedAttachmentUpkeep {
        attached: attached.handle(),
        parent: bound.parent.handle(),
        host,
        images: Vec::new(),
        progress: Progress::Complete,
    };
    let mut meter = Meter::new(budget);
    visit_attachments::<_, M, _>(
        reader,
        attached,
        signer,
        &Unfetched::default(),
        &mut Vec::new(),
        &mut meter,
        None,
        |node, mapping, siblings, has_finer, budget| {
            Ok(
                match attachment_image(reader, mapping, node, siblings, has_finer, budget)? {
                    AttachmentImage::Deferred => AttachmentStep::Deferred,
                    AttachmentImage::NeverFits => AttachmentStep::NeverFits,
                    AttachmentImage::Rejected(error) => AttachmentStep::Rejected(error),
                    AttachmentImage::Ready(bytes, image) => {
                        prepared.images.push((node, image.transmute()));
                        AttachmentStep::Completed(bytes)
                    }
                },
            )
        },
    )?;
    prepared.progress = meter.progress();
    Ok(prepared)
}

/// The canonical mapping form of [`prepare_attached_with`].
pub fn prepare_attached<T, R>(
    reader: &R,
    attached: Collection<T>,
    signing_key: &SigningKey,
    budget: Budget,
) -> Result<PreparedAttachmentUpkeep, CollectionRealizationError>
where
    T: super::CollectionAttachment,
    R: StoreRead,
{
    prepare_attached_with::<super::CanonicalAttachment<T>, R>(reader, attached, signing_key, budget)
}

/// One mapping bound to its target and its immediate source.
struct Bound<M> {
    source: CollectionHandle,
    /// Whether the source is the root of the lineage, whose foundations are
    /// commits rather than images of something further up.
    source_is_root: bool,
    /// The target's descriptor, which the mapping's join reads.
    target_descriptor: Fragment,
    mapping: M,
}

fn bind<R, M>(
    snapshot: &R,
    target: Collection<M::Target>,
) -> Result<Bound<M>, CollectionRealizationError>
where
    R: StoreRead,
    M: DeriveMapping,
{
    let lineage = load_lineage(snapshot, target)?;
    let source = lineage
        .source_by_target
        .get(&target.handle())
        .copied()
        .ok_or_else(|| {
            CollectionRealizationError::resolution(
                "derived maintenance requires a derived target descriptor",
            )
        })?;
    let source_descriptor = lineage.descriptor(source);
    let target_descriptor = lineage.descriptor(target.handle());
    super::encoding::validate_descriptor_type::<M::Source>(source_descriptor).map_err(|error| {
        CollectionRealizationError::resolution_from(
            "mapping source descriptor has the wrong representation",
            error,
        )
    })?;
    let mapping = M::bind(source_descriptor, target_descriptor).map_err(|error| {
        CollectionRealizationError::resolution_from(
            "target descriptor does not bind the requested mapping",
            error,
        )
    })?;
    Ok(Bound {
        source,
        source_is_root: source == lineage.foundation.handle(),
        target_descriptor: target_descriptor.clone(),
        mapping,
    })
}

/// Derive leaves into one derived collection and, when `carry`, carry its
/// own lattice.
///
/// `ensure` (`carry` false) derives the key's own foundations that have no
/// leaf yet and publishes no merge. `maintain` derives every foundation this
/// host can derive that has no usable leaf ([`derive_leaves`]), then carries
/// the target's own frontier exactly as a root carries its commits, its leaf
/// images joined by [`DeriveMapping::join_images`]. The carry needs no WRITE
/// and never reads the source: a key the target does not admit derives
/// nothing and still carries, and so does a host that cannot compute the
/// mapping. Outputs of believed leaves that are not here go into `wanted`,
/// for the acquiring loop to ask for once this operation is done.
///
/// What deriving left undone holds nothing back: the carry runs first. A
/// storage error ends the operation at once, deriving's before the carry
/// and the carry's own -- a leaf image or MERGE that cannot be stored, a
/// held node that cannot be loaded -- before anything else, and it is the
/// one error the call reports. It is never held behind a request: that
/// would run the operation again, and a retry that went through would lose
/// it. Otherwise a blob an own foundation needs is asked for
/// ([`CollectionRealizationError::MissingDependency`], which the acquiring
/// loop fetches before running everything again); it is a request, not a
/// report, so it comes before anything reported, and a carry that fails the
/// same way on every call -- a join refusing a leaf that reads and does not
/// decode -- hides no payload. What is reported comes in this order: the
/// carry's own failure, then the first own foundation the mapping refused
/// ([`CollectionRealizationError::Derive`]), then, for `ensure` only, a key
/// the target does not admit that owes leaves for foundations of its own
/// ([`CollectionRealizationError::UnauthorizedProducer`]), then own
/// foundations the mapping could not represent
/// ([`CollectionRealizationError::Unmappable`]). The acquiring loop asks for
/// `wanted` before it returns any of these.
#[allow(clippy::too_many_arguments)]
pub(super) fn maintain_derived<S, M>(
    store: &mut S,
    target: Collection<M::Target>,
    signing_key: &SigningKey,
    unfetched: &Unfetched,
    wanted: &mut Vec<Vec<CollectionData>>,
    frontier: &mut OperationFrontier<S::Snapshot>,
    carry_target: bool,
    budget: &mut Meter,
) -> Result<(), CollectionRealizationError>
where
    S: Store,
    M: DeriveMapping,
{
    let bound: Bound<M> = bind(&open(store, frontier, "open mapping snapshot")?, target)?;
    let derived = derive_leaves(
        store,
        target,
        &bound,
        signing_key,
        unfetched,
        wanted,
        frontier,
        carry_target,
        budget,
    )?;
    let carried = if carry_target {
        carry(store, target, signing_key, frontier, |images, reader| {
            bound
                .mapping
                .join_images(&bound.target_descriptor, images, reader)
        })
    } else {
        Ok(())
    };
    finish_derivation(target.handle(), derived, carried)
}

fn finish_derivation(
    collection: CollectionHandle,
    derived: Derivation,
    carried: Result<(), CollectionRealizationError>,
) -> Result<(), CollectionRealizationError> {
    if matches!(carried, Err(CollectionRealizationError::Storage { .. })) {
        return carried;
    }
    if let Some(member) = derived.missing {
        return Err(CollectionRealizationError::MissingDependency { member });
    }
    carried?;
    if let Some(refusal) = derived.refusal {
        return Err(refusal);
    }
    if derived.unauthorized {
        return Err(CollectionRealizationError::UnauthorizedProducer { collection });
    }
    if derived.blocked.is_empty() {
        Ok(())
    } else {
        Err(CollectionRealizationError::Unmappable {
            blocked: derived.blocked,
        })
    }
}

/// What deriving leaves left undone.
#[derive(Default)]
struct Derivation {
    /// The key owes leaves for foundations of its own, and the target does
    /// not admit it to publish them. Only the per-write `ensure` asks.
    unauthorized: bool,
    /// Own foundations the mapping could not represent, and why.
    blocked: Vec<(CollectionData, String)>,
    /// The first blob an own foundation needs that is not here -- its
    /// payload, or a dependency the mapping named -- asked for once
    /// everything else has been derived and carried.
    missing: Option<CollectionData>,
    /// The first own foundation the mapping refused: held until everything
    /// else has been derived and carried, and reported after what the carry
    /// reports.
    refusal: Option<CollectionRealizationError>,
}

/// A leaf producer signs under the same identity used to select its inputs.
/// Only legacy maintenance carries the resulting leaves inside this operation.
trait LeafWriter<S: Store> {
    fn author(&self) -> Author;
    fn admitted<E: CollectionEncoding>(
        &self,
        snapshot: &OperationSnapshot<S::Snapshot, S::Snapshot>,
        target: Collection<E>,
    ) -> Result<bool, CollectionRealizationError>;
    fn publish_leaf(
        &self,
        store: &mut S,
        frontier: &mut OperationFrontier<S::Snapshot>,
        target: CollectionHandle,
        locator: SourceLocator,
        output: CollectionData,
    ) -> Result<(), CollectionRealizationError>;
}

impl<S: Store> LeafWriter<S> for SigningKey {
    fn author(&self) -> Author {
        Author::Legacy(self.verifying_key())
    }

    fn admitted<E: CollectionEncoding>(
        &self,
        snapshot: &OperationSnapshot<S::Snapshot, S::Snapshot>,
        target: Collection<E>,
    ) -> Result<bool, CollectionRealizationError> {
        producer_is_admitted(snapshot, target, self)
    }

    fn publish_leaf(
        &self,
        store: &mut S,
        frontier: &mut OperationFrontier<S::Snapshot>,
        target: CollectionHandle,
        locator: SourceLocator,
        output: CollectionData,
    ) -> Result<(), CollectionRealizationError> {
        publish(
            store,
            frontier,
            CollectionRecord::Derive(CollectionDerive::sign(self, target, locator, output)),
            "publish leaf DERIVE",
        )
    }
}

impl<S> LeafWriter<S> for Signer
where
    S: Store + crate::repo::KeyedCommitStore,
    S::Snapshot: crate::repo::KeyedProofRead,
{
    fn author(&self) -> Author {
        Author::Keyed(self.public_key().get_handle())
    }

    fn admitted<E: CollectionEncoding>(
        &self,
        snapshot: &OperationSnapshot<S::Snapshot, S::Snapshot>,
        target: Collection<E>,
    ) -> Result<bool, CollectionRealizationError> {
        use super::successor::decide_keyed_writer;
        use crate::capability::QuorumOutcome;
        use crate::repo::KeyedProofRead;
        let proofs = snapshot
            .control()
            .keyed_proofs(target.handle().into())
            .map_err(|error| {
                CollectionRealizationError::storage("read keyed producer proofs", error)
            })?;
        match decide_keyed_writer(
            snapshot,
            target.handle(),
            self.public_key().get_handle(),
            &proofs,
        ) {
            QuorumOutcome::Met => Ok(true),
            QuorumOutcome::Unmet => Ok(false),
            QuorumOutcome::Undefined(deps) => match deps.first() {
                Some(dep) => Err(CollectionRealizationError::MissingDependency {
                    member: Inline::new(dep.blob_hash()),
                }),
                None => Ok(false),
            },
        }
    }

    fn publish_leaf(
        &self,
        store: &mut S,
        _frontier: &mut OperationFrontier<S::Snapshot>,
        target: CollectionHandle,
        locator: SourceLocator,
        output: CollectionData,
    ) -> Result<(), CollectionRealizationError> {
        let (claim, _, signature) = super::KeyedDerive::sign(self, target, locator, output)
            .map_err(|error| CollectionRealizationError::storage("sign keyed DERIVE", error))?;
        // Admission already read the public key. Persist the detached signature
        // before making the record visible. Keyed leaf calls never carry, and acquisition
        // starts a fresh operation with a new control snapshot.
        store
            .put::<crate::signing::SigningSignature, _>(signature)
            .map_err(|error| {
                CollectionRealizationError::storage("store DERIVE signature", error)
            })?;
        store
            .insert_keyed_foundation(&super::KeyedFoundation::Derive(claim))
            .map_err(|error| CollectionRealizationError::storage("publish keyed DERIVE", error))
    }
}

pub(super) fn derive_keyed<S, M>(
    store: &mut S,
    target: Collection<M::Target>,
    signer: &Signer,
    unfetched: &Unfetched,
    wanted: &mut Vec<Vec<CollectionData>>,
    frontier: &mut OperationFrontier<S::Snapshot>,
    backfill: Option<&mut Meter>,
) -> Result<(), CollectionRealizationError>
where
    S: Store + crate::repo::KeyedCommitStore,
    S::Snapshot: crate::repo::KeyedProofRead,
    M: DeriveMapping,
{
    let bound: Bound<M> = bind(&open(store, frontier, "open mapping snapshot")?, target)?;
    let derived = derive_leaves(
        store,
        target,
        &bound,
        signer,
        unfetched,
        wanted,
        frontier,
        backfill.is_some(),
        backfill.unwrap_or(&mut Meter::new(Budget::Full)),
    )?;
    finish_derivation(target.handle(), derived, Ok(()))
}

/// The order `key` derives foundations in: a hash of the key and the
/// foundation.
///
/// Two hosts that derive one collection at the same time would otherwise
/// walk it in the same order, in step, and derive every foundation twice
/// before either saw the other's leaf. In orders of their own each mostly
/// meets foundations the other has not reached, and one whose leaf the
/// other published meanwhile is skipped ([`derive_leaf`]). This is local
/// scheduling, not ownership: nothing is looked up by it.
fn derive_order(key: Author, foundation: CollectionData) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(b"triblespace/derive-order");
    match key {
        Author::Legacy(key) => hash.update(key.as_bytes()),
        Author::Keyed(key) => hash.update(&key.raw),
    };
    hash.update(&foundation.raw);
    *hash.finalize().as_bytes()
}

/// Where a foundation of `length` payload bytes comes in a pass: smaller
/// payloads first, by the power of two their length falls under, and in the
/// key's own order ([`derive_order`]) within each such class. A payload that
/// is not here (`None`) comes last.
///
/// One bulk commit can take hours to map, and in a hash order everything
/// after it waits that long. By size, the small foundations a pass owes are
/// done first, and the large ones still come in the key's own order, so two
/// hosts deriving at once still mostly meet different foundations. Only the
/// order changes: each foundation's image is the same whenever it is mapped.
fn schedule(key: Author, foundation: CollectionData, length: Option<u64>) -> (u32, [u8; 32]) {
    let class = length.map_or(u32::MAX, |length| u64::BITS - length.leading_zeros());
    (class, derive_order(key, foundation))
}

/// Publish a leaf, `DERIVE(target, L(F), f(F))` with an empty image
/// included, for every source foundation `F` this pass owes one.
///
/// Scheduling is by leaf, and any admitted leaf suffices: a foundation is
/// owed a leaf only when no believed leaf for its locator has an output
/// that is here or can be fetched, whoever signed that leaf. The per-write
/// `ensure` asks this of the foundations the key owns only, and only whether
/// they have a leaf at all; it fetches nothing but their payloads.
/// `maintain` asks it of every foundation this host can derive: the key's
/// own, and another owner's whose payload is already here -- nothing is
/// fetched for another owner, and a reader of the target never waits on an
/// owner who is offline.
///
/// A leaf counts only when its output reads: an output that is here but
/// does not read -- damaged bytes a pile's index still lists -- is treated
/// exactly as an absent one, and a store that asks other holders fetches
/// good bytes for it. An output a believed leaf names that does not read
/// here is not waited for: the outputs of one foundation's leaves go into
/// `wanted` together, as one group any one of which would do, and the
/// acquiring loop asks for them once the rest of the work -- deriving what
/// needs no fetch, and the carry -- is done ([`super::exact_derived`]).
/// Until then its foundation is left alone. When no holder handed over any
/// of a foundation's leaves' outputs ([`Unfetched::unavailable`]), those
/// leaves do not count and the foundation is mapped again. A fetch that
/// failed outright is no answer about any holder, even when it was made for
/// another foundation that needs the same blob: the foundation waits. A
/// failed fetch is current unavailability, not loss: a result equal to an output a
/// leaf already names restores those bytes and publishes nothing, and a
/// different one is a second leaf beside the first. When the first output
/// arrives later, both are here, both are joined, and nothing further is
/// derived.
///
/// Foundations are derived own first, each group smallest payload first and
/// in the key's own order within a size class ([`schedule`]), and a
/// foundation whose leaf another writer published while the pass ran is
/// skipped ([`derive_leaf`]).
///
/// Nothing is derived on a host that cannot compute the mapping
/// ([`DeriveMapping::computable_here`]): its leaves arrive by replication,
/// and that is no error. A key the target does not admit publishes nothing:
/// under `maintain` it reads nothing of the source either, and under
/// `ensure` it only reports whether it owes leaves for foundations of its
/// own.
///
/// An own source foundation owed a leaf whose bytes are not here is
/// fetched. When nobody can hand them over, a root commit's payload is
/// reported, because nothing upstream can restore it. A derived source's
/// leaf image is that source's own lag instead: maintaining the source maps
/// it again from what the source derives from, and until then this target
/// lags on it too, the same way a reader of the source does. Whatever the
/// mapping cannot do with another owner's foundation -- a refusal, a
/// capacity limit, a dependency not here -- is skipped quietly: it is not
/// this key's failure. What it cannot do with an own foundation is held in
/// the result, and the rest is derived regardless.
#[allow(clippy::too_many_arguments)]
fn derive_leaves<S, M>(
    store: &mut S,
    target: Collection<M::Target>,
    bound: &Bound<M>,
    signing_key: &impl LeafWriter<S>,
    unfetched: &Unfetched,
    wanted: &mut Vec<Vec<CollectionData>>,
    frontier: &mut OperationFrontier<S::Snapshot>,
    maintain: bool,
    budget: &mut Meter,
) -> Result<Derivation, CollectionRealizationError>
where
    S: Store,
    M: DeriveMapping,
{
    if !bound.mapping.computable_here() {
        return Ok(Derivation::default());
    }
    let author = signing_key.author();
    let snapshot = open(store, frontier, "open leaf-derivation snapshot")?;
    // Only a key the target admits publishes a leaf. Maintenance by any
    // other key has nothing to derive and nothing to report: its work is
    // the carry, so the source is not even read.
    if maintain && !signing_key.admitted(&snapshot, target)? {
        return Ok(Derivation::default());
    }
    let scope = BTreeSet::from([bound.source, target.handle()]);
    let coverage = coverage_of(&snapshot, &scope)?;
    let (foundations, _) = coverage.frontier_support(bound.source);
    // Every foundation this pass may derive, with its locator and the
    // outputs its believed leaves name.
    let mut own = Vec::new();
    let mut foreign = Vec::new();

    if maintain {
        for raw in foundations.iter_ordered() {
            let foundation = Inline::new(*raw);
            let locator = SourceLocator::of(*raw);
            let outputs = coverage.leaf_outputs(target.handle(), locator);
            let group = if author.owns(&coverage, bound.source, foundation) {
                &mut own
            } else {
                &mut foreign
            };
            group.push((foundation, locator, outputs));
        }
    } else {
        own.extend(
            author
                .missing_leaves(&coverage, bound.source, target.handle(), &foundations)
                .map(|(foundation, locator)| (foundation, locator, Vec::new())),
        );
    }
    if !maintain && !own.is_empty() && !signing_key.admitted(&snapshot, target)? {
        return Ok(Derivation {
            unauthorized: true,
            ..Derivation::default()
        });
    }
    if !foreign.is_empty() {
        let mut payloads = FrontierSet::new();
        for (foundation, _, _) in &foreign {
            payloads.insert(&Entry::new(&foundation.raw));
        }
        let resident = snapshot.resident(&payloads).map_err(|error| {
            CollectionRealizationError::storage("intersect foreign payloads with residency", error)
        })?;
        foreign.retain(|(foundation, _, _)| resident.get(&foundation.raw).is_some());
    }
    let mut images = FrontierSet::new();
    for (_, _, outputs) in own.iter().chain(&foreign) {
        for output in outputs {
            images.insert(&Entry::new(&output.raw));
        }
    }
    let resident = if images.is_empty() {
        FrontierSet::new()
    } else {
        snapshot.resident(&images).map_err(|error| {
            CollectionRealizationError::storage("intersect leaf outputs with residency", error)
        })?
    };
    let mut readable = FrontierSet::new();
    for raw in resident.iter_ordered() {
        if reads(&snapshot, Inline::new(*raw))? {
            readable.insert(&Entry::new(raw));
        }
    }
    let scheduled = |entries: Vec<(CollectionData, SourceLocator, _)>| {
        let mut keyed = Vec::with_capacity(entries.len());
        for entry in entries {
            let length = snapshot
                .metadata(Handle::<UnknownBlob>::from_hash(entry.0))
                .map_err(|error| {
                    CollectionRealizationError::storage("inspect a source foundation", error)
                })?
                .map(|metadata| metadata.length);
            keyed.push((schedule(author, entry.0, length), (entry, length)));
        }
        keyed.sort_by(|a, b| a.0.cmp(&b.0));
        Ok::<_, CollectionRealizationError>(
            keyed
                .into_iter()
                .map(|(_, entry)| entry)
                .collect::<Vec<_>>(),
        )
    };
    let own = scheduled(own)?;
    let foreign = scheduled(foreign)?;
    drop(snapshot);
    // A foundation with a leaf whose output reads here is done, whoever
    // signed the leaf. One whose leaves' outputs do not read here -- absent,
    // or damaged -- waits for them to be asked for, and is owed a leaf only
    // once no holder handed any of them over.
    let mut owed = Vec::new();
    for (entries, owned) in [(own, true), (foreign, false)] {
        for ((foundation, locator, outputs), length) in entries {
            if outputs
                .iter()
                .any(|output| readable.get(&output.raw).is_some())
            {
                continue;
            }
            let unasked = outputs
                .iter()
                .filter(|output| !unfetched.unavailable.contains(*output))
                .copied()
                .collect::<Vec<_>>();
            if unasked.is_empty() {
                owed.push((foundation, locator, outputs, owned, length));
            } else {
                wanted.push(unasked);
            }
        }
    }

    let mut derivation = Derivation::default();
    for (foundation, locator, existing, own, length) in owed {
        // The payload's bytes, when here, are what the mapping reads; one
        // that is not here costs nothing until it arrives.
        if !budget.permits(length.unwrap_or(0), false) {
            if budget.is_stopped() {
                break;
            }
            continue;
        }
        match derive_leaf(
            store,
            frontier,
            target,
            bound,
            signing_key,
            foundation,
            locator,
            &existing,
            true,
        )? {
            Mapped::Done => budget.spend(length.unwrap_or(0)),
            Mapped::Overtaken => {}
            // Resident when selected; nothing is fetched for another owner,
            // and whatever the mapping cannot do with another owner's
            // foundation is not this key's failure.
            Mapped::Absent | Mapped::Refused(_) if !own => {}
            Mapped::Absent if unfetched.contains(&foundation) => {
                if bound.source_is_root {
                    derivation.blocked.push((
                        foundation,
                        "the source commit's payload cannot be read here or acquired".to_owned(),
                    ));
                }
            }
            Mapped::Absent => {
                derivation.missing.get_or_insert(foundation);
            }
            Mapped::Refused(error) => {
                match refused(foundation, error, unfetched, &mut derivation.blocked) {
                    Ok(()) => {}
                    Err(CollectionRealizationError::MissingDependency { member }) => {
                        derivation.missing.get_or_insert(member);
                    }
                    Err(error) => {
                        derivation.refusal.get_or_insert(error);
                    }
                }
            }
        }
    }
    Ok(derivation)
}

/// What mapping one source foundation came to.
enum Mapped {
    /// Its payload is not here.
    Absent,
    /// Its image is stored, and published as a leaf unless a believed leaf
    /// already names that output.
    Done,
    /// While the operation ran, another writer published a leaf for it, or
    /// the output of one of its leaves arrived: nothing was mapped.
    Overtaken,
    /// The mapping could not map it.
    Refused(CollectionOperationError),
}

/// Whether, since the operation's control snapshot, a leaf for `locator`
/// that `existing` does not name was published -- by another host deriving
/// the same collection, say -- or an output `existing` names arrived.
///
/// Read from `now`, a fresh observation of the store, and used only to skip
/// work: an operation otherwise never sees records that arrived while it
/// ran, so two hosts deriving one collection at once would each map every
/// foundation. Skipping is always sound -- the next pass sees the new leaf
/// from its own control snapshot, and asks for its output or maps again by
/// the ordinary rule -- and nothing read here is published or joined.
fn overtaken<R>(
    now: &R,
    target: CollectionHandle,
    locator: SourceLocator,
    existing: &[CollectionData],
) -> Result<bool, CollectionRealizationError>
where
    R: StoreRead,
{
    let coverage = coverage_of(now, &BTreeSet::from([target]))?;
    for output in coverage.leaf_outputs(target, locator) {
        if !existing.contains(&output) {
            return Ok(true);
        }
        if now
            .metadata(Handle::<UnknownBlob>::from_hash(output))
            .map_err(|error| CollectionRealizationError::storage("inspect a leaf output", error))?
            .is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Map one source foundation from its payload, store the image, and publish
/// it as `DERIVE(target, locator, image)` unless `existing` -- the outputs
/// its believed leaves name -- already holds it: then the bytes of a leaf
/// already believed are restored and nothing is published. With `recheck`,
/// a foundation [`overtaken`] while the operation ran is left alone.
#[allow(clippy::too_many_arguments)]
fn derive_leaf<S, M>(
    store: &mut S,
    frontier: &mut OperationFrontier<S::Snapshot>,
    target: Collection<M::Target>,
    bound: &Bound<M>,
    signing_key: &impl LeafWriter<S>,
    foundation: CollectionData,
    locator: SourceLocator,
    existing: &[CollectionData],
    recheck: bool,
) -> Result<Mapped, CollectionRealizationError>
where
    S: Store,
    M: DeriveMapping,
{
    let now = store.snapshot().map_err(|error| {
        CollectionRealizationError::storage("open leaf mapping snapshot", error)
    })?;
    if recheck && overtaken(&now, target.handle(), locator, existing)? {
        return Ok(Mapped::Overtaken);
    }
    let snapshot = frontier.view(now);
    let handle = Handle::<M::Source>::from_hash(foundation);
    if snapshot
        .metadata(handle)
        .map_err(|error| CollectionRealizationError::storage("inspect a source foundation", error))?
        .is_none()
    {
        return Ok(Mapped::Absent);
    }
    let input: Blob<M::Source> = snapshot
        .get(handle)
        .map_err(|error| CollectionRealizationError::storage("load a source foundation", error))?;
    let output = bound.mapping.map(&input, &snapshot);
    drop(snapshot);
    let output = match output {
        Ok(output) => output,
        Err(error) => return Ok(Mapped::Refused(error)),
    };
    let output_data = data_identity::<M::Target>(&output);
    store
        .put::<M::Target, _>(output)
        .map_err(|error| CollectionRealizationError::storage("store a leaf image", error))?;
    if !existing.contains(&output_data) {
        signing_key.publish_leaf(store, frontier, target.handle(), locator, output_data)?;
    }
    Ok(Mapped::Done)
}

/// Record what the mapping could not do with a foundation this pass was
/// asked to derive: a capacity limit, or a dependency that could not be
/// acquired, is reported with the rest; a dependency not yet asked for is
/// acquired; a refusal fails the pass.
fn refused(
    foundation: CollectionData,
    error: CollectionOperationError,
    unfetched: &Unfetched,
    blocked: &mut Vec<(CollectionData, String)>,
) -> Result<(), CollectionRealizationError> {
    match error {
        CollectionOperationError::Capacity(reason) => blocked.push((foundation, reason)),
        CollectionOperationError::MissingDependency(member) if unfetched.contains(&member) => {
            blocked.push((
                foundation,
                format!(
                    "the mapping requires blob {}, which could not be acquired",
                    hex::encode_upper(member.raw)
                ),
            ))
        }
        CollectionOperationError::MissingDependency(member) => {
            return Err(CollectionRealizationError::MissingDependency { member })
        }
        CollectionOperationError::Fatal(reason) => {
            return Err(CollectionRealizationError::Derive {
                input: foundation,
                reason,
            })
        }
    }
    Ok(())
}

/// Map the named source foundations again and publish each result that is
/// not already a leaf's output as another leaf: the explicit supplement to a
/// leaf known to be bad.
///
/// Scheduling never replaces a leaf, and maintenance never derives a
/// foundation that already has a usable one. So a leaf whose output is
/// wrong -- computed by a broken driver, say -- stays, and is supplemented
/// only here, on request: the new leaf stands beside it and the join holds
/// both. A foundation whose result equals an output a believed leaf
/// already names adds nothing. Each foundation must be a believed
/// foundation of `source`, the target's immediate source; its payload is
/// fetched when it is not here, whoever owns it, because re-deriving is
/// asked for, and every payload is asked for before anything is mapped. It
/// needs a key the target admits and a host that can compute the mapping;
/// anything the mapping cannot do with a foundation is an error, because
/// re-deriving it was the request.
///
/// `done` names the foundations an earlier run of the same request already
/// mapped: the acquiring loop runs this again after every fetch, and a
/// mapping that does not reproduce bit for bit must not add a leaf per run.
#[allow(clippy::too_many_arguments)]
pub(super) fn rederive<S, M>(
    store: &mut S,
    target: Collection<M::Target>,
    source: CollectionHandle,
    foundations: &BTreeSet<CollectionData>,
    done: &mut BTreeSet<CollectionData>,
    signing_key: &SigningKey,
    unfetched: &Unfetched,
    frontier: &mut OperationFrontier<S::Snapshot>,
) -> Result<(), CollectionRealizationError>
where
    S: Store,
    M: DeriveMapping,
{
    let snapshot = open(store, frontier, "open re-derivation snapshot")?;
    let bound: Bound<M> = bind(&snapshot, target)?;
    if !bound.mapping.computable_here() {
        return Err(CollectionRealizationError::resolution(
            "the mapping is pinned to a class of host this one is not; re-derive on a host \
             that can compute it",
        ));
    }
    if source != bound.source {
        return Err(CollectionRealizationError::InvalidCover(format!(
            "the foundations name collection {}, but the target derives from {}",
            hex::encode_upper(source.raw),
            hex::encode_upper(bound.source.raw),
        )));
    }
    let scope = BTreeSet::from([bound.source, target.handle()]);
    let coverage = coverage_of(&snapshot, &scope)?;
    let (believed, _) = coverage.frontier_support(bound.source);
    if let Some(stranger) = foundations
        .iter()
        .find(|foundation| believed.get(&foundation.raw).is_none())
    {
        return Err(CollectionRealizationError::InvalidCover(format!(
            "{} is not a believed foundation of the target's source",
            hex::encode_upper(stranger.raw),
        )));
    }
    if !producer_is_admitted(&snapshot, target, signing_key)? {
        return Err(CollectionRealizationError::UnauthorizedProducer {
            collection: target.handle(),
        });
    }
    let owed: Vec<_> = foundations
        .iter()
        .filter(|foundation| !done.contains(*foundation))
        .map(|foundation| {
            let locator = SourceLocator::of(foundation.raw);
            (
                *foundation,
                locator,
                coverage.leaf_outputs(target.handle(), locator),
            )
        })
        .collect();
    let mut payloads = FrontierSet::new();
    for (foundation, _, _) in &owed {
        payloads.insert(&Entry::new(&foundation.raw));
    }
    let resident = snapshot.resident(&payloads).map_err(|error| {
        CollectionRealizationError::storage("intersect named payloads with residency", error)
    })?;
    if let Some((member, _, _)) = owed.iter().find(|(foundation, _, _)| {
        resident.get(&foundation.raw).is_none() && !unfetched.contains(foundation)
    }) {
        return Err(CollectionRealizationError::MissingDependency { member: *member });
    }
    drop(snapshot);
    let mut blocked = Vec::new();
    for (foundation, locator, existing) in owed {
        match derive_leaf(
            store,
            frontier,
            target,
            &bound,
            signing_key,
            foundation,
            locator,
            &existing,
            false,
        )? {
            Mapped::Done | Mapped::Overtaken => {
                done.insert(foundation);
            }
            Mapped::Absent if unfetched.contains(&foundation) => blocked.push((
                foundation,
                "the source foundation's payload cannot be read here or acquired".to_owned(),
            )),
            Mapped::Absent => {
                return Err(CollectionRealizationError::MissingDependency { member: foundation })
            }
            Mapped::Refused(error) => refused(foundation, error, unfetched, &mut blocked)?,
        }
    }
    if blocked.is_empty() {
        Ok(())
    } else {
        Err(CollectionRealizationError::Unmappable { blocked })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collection::coverage::AdmitEveryRecord;
    use crate::collection::{empty_metadata_handle, CollectionCommit};

    /// Smaller size classes come first and an unknown length last; within
    /// one class the key's own order decides, so two keys still walk a class
    /// in different orders.
    #[test]
    fn schedule_orders_by_size_class_then_by_the_key() {
        let keys = [41u8, 42].map(|k| SigningKey::from_bytes(&[k; 32]).verifying_key());
        let lengths = [Some(64), Some(100), Some(20_797_056), None];
        let foundations: Vec<(CollectionData, Option<u64>)> = (0..64u8)
            .map(|i| (Inline::new([i; 32]), lengths[usize::from(i % 4)]))
            .collect();
        let order = |key: Author| {
            let mut sorted = foundations.clone();
            sorted.sort_by_key(|(foundation, length)| schedule(key, *foundation, *length));
            sorted
        };
        let [left, right] = keys.map(Author::Legacy).map(order);
        let class = |length: Option<u64>| length.map_or(u32::MAX, |l| 64 - l.leading_zeros());
        for sorted in [&left, &right] {
            assert!(sorted.windows(2).all(|w| class(w[0].1) <= class(w[1].1)));
            // 64 and 100 bytes are one class (7 bits): 32 foundations, then
            // the 16 large ones, then the 16 not here.
            assert_eq!(
                sorted[..32]
                    .iter()
                    .filter(|(_, l)| l.is_some_and(|l| l < 128))
                    .count(),
                32
            );
            assert!(sorted[32..48].iter().all(|(_, l)| *l == Some(20_797_056)));
            assert!(sorted[48..].iter().all(|(_, l)| l.is_none()));
        }
        for (key, sorted) in keys.map(Author::Legacy).into_iter().zip([&left, &right]) {
            for group in sorted.chunk_by(|a, b| class(a.1) == class(b.1)) {
                assert!(group
                    .windows(2)
                    .all(|w| derive_order(key, w[0].0) < derive_order(key, w[1].0)));
            }
        }
        assert_ne!(left, right, "two keys walk a class in different orders");
    }

    #[test]
    fn a_published_witness_requires_its_exact_driven_inputs_and_result() {
        let host = SigningKey::from_bytes(&[41; 32]);
        let collection = Inline::new([20; 32]);
        let inputs: [CollectionData; MERGE_FAN_IN] =
            std::array::from_fn(|i| Inline::new([i as u8 + 1; 32]));
        let result = inputs[7];
        let mut index = CoverageIndex::for_host(Inline::new(host.verifying_key().to_bytes()));
        for input in inputs {
            index.apply(
                &CollectionRecord::Commit(CollectionCommit::sign(
                    &host,
                    collection,
                    input,
                    empty_metadata_handle(),
                )),
                &AdmitEveryRecord,
            );
        }
        assert!(matches!(
            require_driven(index.published(), collection, &inputs, result),
            Err(CollectionRealizationError::Stalled { .. })
        ));
        // A different driven producer for this output cannot satisfy the check.
        let other = Inline::new([9; 32]);
        index.apply(
            &CollectionRecord::Commit(CollectionCommit::sign(
                &host,
                collection,
                other,
                empty_metadata_handle(),
            )),
            &AdmitEveryRecord,
        );
        let mut different = inputs;
        different[0] = other;
        index.apply(
            &CollectionRecord::Merge(
                CollectionMerge::sign(&host, collection, different, result).unwrap(),
            ),
            &AdmitEveryRecord,
        );
        assert!(matches!(
            require_driven(index.published(), collection, &inputs, result),
            Err(CollectionRealizationError::Stalled { .. })
        ));
        index.apply(
            &CollectionRecord::Merge(sign_merge(&host, collection, inputs, result).unwrap()),
            &AdmitEveryRecord,
        );
        require_driven(index.published(), collection, &inputs, result).unwrap();
        assert!(matches!(
            require_driven(index.published(), collection, &inputs, inputs[0]),
            Err(CollectionRealizationError::Stalled { .. })
        ));
    }

    #[test]
    fn the_producer_refuses_duplicate_or_noncanonical_inputs() {
        let host = SigningKey::from_bytes(&[41; 32]);
        let collection = Inline::new([20; 32]);
        let mut inputs: [CollectionData; MERGE_FAN_IN] =
            std::array::from_fn(|i| Inline::new([i as u8 + 1; 32]));
        let result = inputs[7];
        sign_merge(&host, collection, inputs, result)
            .unwrap()
            .verify_strict()
            .unwrap();
        inputs.swap(0, 1);
        let structural = sign_merge(&host, collection, inputs, result).unwrap_err();
        assert!(matches!(
            structural,
            CollectionRealizationError::Resolution { source: None, .. }
        ));
        // A structural refusal has no underlying failure to expose.
        assert!(std::error::Error::source(&structural).is_none());
        assert_eq!(
            structural.to_string(),
            "resolve collection: plan a MERGE without eight distinct canonically ordered inputs",
        );
        inputs[0] = inputs[1];
        assert!(matches!(
            sign_merge(&host, collection, inputs, result),
            Err(CollectionRealizationError::Resolution { .. })
        ));
    }

    #[test]
    fn tiers_are_powers_of_the_fan_in() {
        assert_eq!(tier(0), 0);
        assert_eq!(tier(1), 0);
        assert_eq!(tier(7), 0);
        assert_eq!(tier(8), 1);
        assert_eq!(tier(63), 1);
        assert_eq!(tier(64), 2);
        assert_eq!(tier(511), 2);
        assert_eq!(tier(512), 3);
    }

    /// Once a time budget stops a call, the attachment walk stops with it:
    /// it does not go on to offer every finer node beneath the declined
    /// merge, which on a long-lived collection is every historical leaf.
    #[test]
    fn a_stopped_time_budget_ends_the_attachment_walk() {
        use crate::blob::encodings::succinctarchive::SuccinctArchiveBlob;
        use crate::collection::succinctarchive_union::simple_to_succinct;
        use crate::collection::{
            AdmissionPolicy, CanonicalAttachment, CollectionPolicy, CollectionStore,
            CollectionStoreExt,
        };
        use crate::repo::memoryrepo::MemoryRepo;
        use crate::repo::SnapshotSource;
        use crate::trible::{Fragment, Trible, TribleSet, TRIBLE_LEN};
        use futures::executor::block_on;

        let host = SigningKey::from_bytes(&[7; 32]);
        let policy = CollectionPolicy::new(
            AdmissionPolicy::direct(host.verifying_key()),
            AdmissionPolicy::direct(host.verifying_key()),
        );
        let mut store = MemoryRepo::for_host(host.verifying_key());
        let root = store.collection("stopped-walk", policy).unwrap();
        let attached = store.attach(root, simple_to_succinct()).unwrap();
        for batch in 0..2u8 {
            for n in 1..=8u8 {
                let mut data = [1u8; TRIBLE_LEN];
                data[..16].fill(batch * 8 + n);
                data[16..32].fill(1);
                let facts: TribleSet = [Trible::force_raw(data).unwrap()].into_iter().collect();
                store.commit(root, &host, Fragment::from(facts)).unwrap();
            }
            block_on(store.maintain(root, &host)).unwrap();
        }
        let planning = store.snapshot().unwrap();
        // Two merges of eight unattached foundations each: the first merge
        // is the call's first unit; the time budget then stops the call.
        let mut offered = 0;
        let mut meter = Meter::new(Budget::Time(std::time::Duration::ZERO));
        visit_attachments::<_, CanonicalAttachment<SuccinctArchiveBlob>, _>(
            &planning,
            attached,
            AttachSigner::Legacy(&host),
            &Unfetched::default(),
            &mut Vec::new(),
            &mut meter,
            None,
            |_, _, _, has_finer, budget| {
                offered += 1;
                Ok(if budget.permits(1, has_finer) {
                    AttachmentStep::Completed(1)
                } else {
                    AttachmentStep::Deferred
                })
            },
        )
        .unwrap();
        assert_eq!(
            offered, 2,
            "the first merge, then the one the budget declined"
        );
        assert_eq!(meter.progress(), Progress::Partial);
    }

    /// When an earlier unit in the same pass shrinks `remaining` below the
    /// whole `Budget::SourceBytes(maximum)`, a merge node (`has_finer == true`)
    /// whose own SimpleArchive still fits in `remaining` but whose referenced
    /// payloads exceed `maximum` must be priced past `maximum` so `Meter::permits`
    /// recognizes it as `never_fits` (`Progress::Complete`) instead of stopping
    /// inside `(remaining, maximum]` and returning a false `Progress::Partial`.
    /// Conversely, a merge node whose total input sits in `(remaining, maximum]`
    /// still returns `Progress::Partial` and attaches on the next pass.
    #[test]
    fn oversized_merge_does_not_mark_partial_when_earlier_unit_trimmed_remaining() {
        use crate::blob::encodings::succinctarchive::SuccinctArchiveBlob;
        use crate::blob::Blob;
        use crate::collection::{
            AdmissionPolicy, AttachMapping, CollectionAttachment, CollectionOperationError,
            CollectionPolicy, CollectionStore, CollectionStoreExt,
        };
        use crate::repo::memoryrepo::MemoryRepo;
        use crate::repo::StoreRead;
        use crate::trible::{Fragment, Trible, TribleSet, TRIBLE_LEN};
        use futures::executor::block_on;

        struct TaggedPricedSuccinct;
        impl AttachMapping for TaggedPricedSuccinct {
            type Target = SuccinctArchiveBlob;

            fn fragment(&self) -> Fragment {
                SuccinctArchiveBlob::fragment(&())
            }

            fn bind(
                parent: &Fragment,
                attached: &Fragment,
            ) -> Result<Self, CollectionOperationError> {
                SuccinctArchiveBlob::bind(parent, attached)?;
                Ok(Self)
            }

            fn input_bytes<R: StoreRead>(
                &self,
                node: &Blob<SimpleArchive>,
                _siblings: &[CollectionData],
                _reader: &R,
                maximum: u64,
            ) -> Result<u64, CollectionOperationError> {
                let mut bytes = node.bytes.len() as u64;
                for row in node.bytes.as_ref().chunks_exact(TRIBLE_LEN) {
                    if bytes > maximum {
                        break;
                    }
                    let extra = match row[0] {
                        1 => 0u64,
                        2 => 1_000u64,
                        3 => 600u64,
                        _ => 0u64,
                    };
                    bytes = bytes.saturating_add(extra);
                }
                Ok(bytes)
            }

            fn map<R: StoreRead>(
                &self,
                node: &Blob<SimpleArchive>,
                siblings: &[CollectionData],
                reader: &R,
            ) -> Result<Blob<SuccinctArchiveBlob>, CollectionOperationError> {
                SuccinctArchiveBlob::map(&(), node, siblings, reader)
            }
        }

        let commit_group = |store: &mut MemoryRepo,
                            root: Collection<SimpleArchive>,
                            host: &SigningKey,
                            tag: u8,
                            count: u8| {
            for n in 1..=count {
                let mut data = [1u8; TRIBLE_LEN];
                data[0] = tag;
                data[1] = n;
                data[16..32].fill(1);
                let facts: TribleSet = [Trible::force_raw(data).unwrap()].into_iter().collect();
                store.commit(root, host, Fragment::from(facts)).unwrap();
            }
            block_on(store.maintain(root, host)).unwrap();
        };

        let host = SigningKey::from_bytes(&[9; 32]);
        let policy = CollectionPolicy::new(
            AdmissionPolicy::direct(host.verifying_key()),
            AdmissionPolicy::direct(host.verifying_key()),
        );
        let budget = Budget::SourceBytes(8_000);

        // Case 1: oversized merge (tag 2: 512 + 8*1000 = 8512 > 8000, never fits)
        // whose 8 foundations are already attached, visited after a 64-row merge
        // (tag 1: 4096 <= 8000) trims remaining to 3904 >= 512.
        let mut store = MemoryRepo::for_host(host.verifying_key());
        let root = store.collection("oversized-after-trim", policy.clone()).unwrap();
        let attached = store.attach(root, TaggedPricedSuccinct).unwrap();
        commit_group(&mut store, root, &host, 2, 8);
        // Attach the 8 foundations of the oversized merge first.
        while block_on(store.ensure_attached_limited_with::<TaggedPricedSuccinct>(
            attached, &host, budget,
        ))
        .unwrap().1
            == Progress::Partial
        {}
        // Now add a 64-foundation merge (support 64 > 8, visited first, spends 4096).
        commit_group(&mut store, root, &host, 1, 64);
        let (_, progress) = block_on(store.ensure_attached_limited_with::<TaggedPricedSuccinct>(
            attached, &host, budget,
        ))
        .unwrap();
        assert_eq!(
            progress,
            Progress::Complete,
            "an oversized merge node (> budget) whose children are already attached must not report Partial after an earlier unit trimmed remaining"
        );

        // Case 2 (positive control): a merge node (tag 3: 512 + 8*600 = 5312)
        // that exceeds remaining (3904) but fits in a fresh 8000-byte budget
        // must still report Partial and attach on the next pass.
        let mut store = MemoryRepo::for_host(host.verifying_key());
        let root = store.collection("deferrable-after-trim", policy).unwrap();
        let attached = store.attach(root, TaggedPricedSuccinct).unwrap();
        commit_group(&mut store, root, &host, 3, 8);
        // Attach its 8 foundations first so only the merge itself is unattached,
        // wait: attaching tag 3 on its own would attach the merge (5312 <= 8000),
        // so add tag 1 (64 rows, visited first, spends 4096 -> remaining 3904)
        // before running attachment upkeep.
        commit_group(&mut store, root, &host, 1, 64);
        let (_, first) = block_on(store.ensure_attached_limited_with::<TaggedPricedSuccinct>(
            attached, &host, budget,
        ))
        .unwrap();
        assert_eq!(
            first,
            Progress::Partial,
            "a merge node in (remaining, maximum] genuinely fits a fresh pass and must report Partial"
        );
        let (_, second) = block_on(store.ensure_attached_limited_with::<TaggedPricedSuccinct>(
            attached, &host, budget,
        ))
        .unwrap();
        assert_eq!(second, Progress::Complete);
    }
}
