#![allow(clippy::type_complexity)]
//! Content-addressed blob storage, complete capability proofs, collection
//! records, durable wants, and read-only access to legacy named-pin snapshots.
//!
//! Collections are the mutable-history replacement. Legacy pin and commit
//! encodings remain readable so existing piles can be migrated and retained,
//! but this module deliberately exposes no API for mutating named pins.
pub mod async_store;
pub(crate) mod read_attempt;
pub use read_attempt::ReadFailure;

pub mod branch;
/// Commit metadata construction and signature verification.
pub mod commit;
/// Storage adapter that delegates blobs and collection records to separate backends.
pub mod hybridstore;
/// Fully in-memory storage implementation for tests and ephemeral use.
pub mod memoryrepo;
#[cfg(feature = "object-store")]
/// Storage backed by an `object_store`-compatible remote (S3, local FS, etc.).
pub mod objectstore;
/// Local file-based pile storage backend.
pub mod pile;
/// Grow-only native storage for complete capability proofs.
pub mod proof;
pub use crate::collection::observed_store::ObservedStore;
pub use proof::{
    CapabilityProofRead, CapabilityProofStore, KeyedAttachStore, KeyedCommitRead, KeyedCommitStore,
    KeyedFoundationChanges, KeyedMergeStore, KeyedProofRead, KeyedProofStore,
};
/// Generational collection of piles for lazy-retention blob storage.
pub mod yard;

/// Exact content absent from an immutable blob snapshot.
///
/// A live caller may acquire this handle and retry against a later snapshot;
/// the failing snapshot itself never fetches or records demand.
///
/// The handle IS printed, and this was once deliberately mute. JP, 2026-09-21,
/// on why it should not be: a program that already holds the handle in
/// plaintext cannot leak it by printing it, because it is already on that
/// machine. What the capability means is that a handle must not become
/// available in plaintext to someone who does not already have it, either
/// through a record or through a blob that contains it. That is a property of
/// what you TRANSMIT and to whom, not of whether a value is formatted, and
/// the one channel here that carries an error to a party who may hold neither
/// -- a renderer showing a backend failure to a viewer -- is held by a
/// separate finite error type that never receives this material.
///
/// It prints `blake3:<hex>` so the text can be pasted straight into
/// `trible pile blob inspect`; that command answers `BadProtocol` for a bare
/// hex string, which reads exactly like a missing blob and is not one.
#[derive(Clone, Copy)]
pub struct MissingBlob {
    pub handle: Inline<Handle<UnknownBlob>>,
}

impl std::fmt::Display for MissingBlob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "blob blake3:{} is not resident in this snapshot",
            hex::encode(self.handle.raw)
        )
    }
}

impl std::error::Error for MissingBlob {}

/// Whether a backend error's source chain names unavailable exact bytes.
/// Check before a diagnostic boundary converts the error into text.
///
/// The walk is [`recovery_chain`]: a blob missing beneath a
/// [`crate::collection::CollectionRealizationError::Resolution`] is part of
/// that fault's diagnosis, never an absent dependency to fetch.
pub fn is_missing_blob(error: &(dyn std::error::Error + 'static)) -> bool {
    recovery_chain(error).any(|error| error.is::<MissingBlob>())
}

/// `error` and the sources a caller may base recovery on: retrying, waiting
/// for a blob, or reading an interruption.
///
/// The walk includes a
/// [`crate::collection::CollectionRealizationError::Resolution`] and stops
/// beneath it. A Resolution is a fault. Its source is kept so diagnostics
/// can show and inspect it, but that source is diagnostic ancestry, not
/// recovery policy: a descriptor the store reported resident and then could
/// not read stays a fault even when the read failed with [`MissingBlob`].
/// A caller that recognises one exact wrapped cause beneath a Resolution
/// does so by exact downcasts, not with this walk.
pub fn recovery_chain<'a>(
    error: &'a (dyn std::error::Error + 'static),
) -> impl Iterator<Item = &'a (dyn std::error::Error + 'static)> + 'a {
    std::iter::successors(Some(error), |&error| {
        if matches!(
            error.downcast_ref::<crate::collection::CollectionRealizationError>(),
            Some(crate::collection::CollectionRealizationError::Resolution { .. })
        ) {
            None
        } else {
            error.source()
        }
    })
}

impl std::fmt::Debug for MissingBlob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// Trait for storage backends that require explicit close/cleanup.
///
/// Not all storage backends need to implement this; implementations that have
/// nothing to do on close may return Ok(()) or use `Infallible` as the error
/// type.
pub trait StorageClose {
    /// Error type returned by `close`.
    type Error: std::error::Error;

    /// Consume the storage and perform any necessary cleanup.
    fn close(self) -> Result<(), Self::Error>;
}

/// Trait for storage backends that can make pending writes crash-durable.
///
/// Mirrors [`StorageClose`]: backends with buffered/unsynced state
/// ([`pile::Pile`]'s appended records are not durable until
/// [`pile::Pile::flush`]) expose it here so generic code can demand
/// durability at a specific point — most importantly when recording a
/// durable **want** whose writer may exit immediately afterwards (a
/// faculty process recording a demand for a sync daemon to service).
/// Backends with nothing to sync (in-memory stores) return `Ok(())` with
/// `Infallible` as the error type.
pub trait StorageFlush {
    /// Error type returned by `flush`.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Persist all pending writes and markers durably.
    fn flush(&mut self) -> Result<(), Self::Error>;
}

/// Component mask for a changed store snapshot.
///
/// This is deliberately local invalidation evidence, not a portable revision
/// or a promise that a component changed by only one element. It lets a
/// consumer retain already-derived state for components that provably did not
/// change while conservatively rebuilding everything for stores that cannot
/// distinguish them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoreChanges(u8);

impl StoreChanges {
    /// No sync-visible component changed.
    pub const NONE: Self = Self(0);
    /// The observable blob view (membership, metadata, or retrievability) may
    /// have changed.
    pub const BLOBS: Self = Self(1 << 0);
    /// Native collection records may have changed.
    pub const COLLECTION_RECORDS: Self = Self(1 << 1);
    /// Complete capability proofs may have changed.
    pub const CAPABILITY_PROOFS: Self = Self(1 << 2);
    /// Durable WANT requests may have changed.
    pub const WANTS: Self = Self(1 << 3);
    /// Every sync-visible component may have changed.
    pub const ALL: Self = Self(
        Self::BLOBS.0 | Self::COLLECTION_RECORDS.0 | Self::CAPABILITY_PROOFS.0 | Self::WANTS.0,
    );

    /// Whether every bit in `change` is present.
    pub const fn contains(self, change: Self) -> bool {
        self.0 & change.0 == change.0
    }

    /// Whether no sync-visible component changed.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Union two conservative change observations.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Remove the bits of `other` from `self`.
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

/// A value that a [`DependencySet`] holds as fixed-width PATCH key bytes.
///
/// The encoding lives only in memory and is never persisted, so it may change
/// freely. [`from_key`](Self::from_key) must invert [`to_key`](Self::to_key),
/// which makes the encoding injective.
pub trait DependencyKey<const KEY_LEN: usize>: Copy {
    /// The key bytes, ordered like `Self`'s `Ord`.
    fn to_key(&self) -> [u8; KEY_LEN];
    /// Recover the value from bytes produced by [`to_key`](Self::to_key).
    fn from_key(key: &[u8; KEY_LEN]) -> Self;
}

impl DependencyKey<INLINE_LEN> for CollectionData {
    fn to_key(&self) -> [u8; INLINE_LEN] {
        self.raw
    }

    fn from_key(key: &[u8; INLINE_LEN]) -> Self {
        CollectionData::new(*key)
    }
}

impl DependencyKey<INLINE_LEN> for crate::collection::SourceLocator {
    fn to_key(&self) -> [u8; INLINE_LEN] {
        self.raw()
    }

    fn from_key(key: &[u8; INLINE_LEN]) -> Self {
        Self::from_raw(*key)
    }
}

/// One component of a raw read-set, held as PATCH keys.
///
/// A retained observation is cloned whenever it is reused, so a clone shares
/// structure instead of copying every key. Equality compares the key sets, and
/// iteration follows key order, which matches the values' `Ord`.
pub struct DependencySet<const KEY_LEN: usize, T> {
    keys: PATCH<KEY_LEN, IdentitySchema, ()>,
    _value: PhantomData<fn() -> T>,
}

impl<const KEY_LEN: usize, T: DependencyKey<KEY_LEN>> DependencySet<KEY_LEN, T> {
    /// An empty set.
    pub fn new() -> Self {
        Self {
            keys: PATCH::new(),
            _value: PhantomData,
        }
    }

    /// Add `value`, returning whether it was absent. A member already present
    /// costs one lookup and no allocation: trackers re-insert on every read.
    pub fn insert(&mut self, value: T) -> bool {
        let key = value.to_key();
        if self.keys.get(&key).is_some() {
            return false;
        }
        self.keys.insert(&Entry::new(&key));
        true
    }

    /// Whether `value` is a member.
    pub fn contains(&self, value: &T) -> bool {
        self.keys.get(&value.to_key()).is_some()
    }

    /// The number of members.
    pub fn len(&self) -> usize {
        self.keys.len() as usize
    }

    /// Whether the set has no members.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Every member, in order.
    pub fn iter(&self) -> impl Iterator<Item = T> + '_ {
        self.keys.iter_ordered().map(T::from_key)
    }

    /// Add every member of `other`, sharing its structure.
    pub fn union(&mut self, other: Self) {
        self.keys.union(other.keys);
    }

    pub(crate) fn as_patch(&self) -> &PATCH<KEY_LEN, IdentitySchema, ()> {
        &self.keys
    }

    pub(crate) fn union_patch(&mut self, other: PATCH<KEY_LEN, IdentitySchema, ()>) {
        self.keys.union(other);
    }
}

impl<const KEY_LEN: usize, T> Clone for DependencySet<KEY_LEN, T> {
    fn clone(&self) -> Self {
        Self {
            keys: self.keys.clone(),
            _value: PhantomData,
        }
    }
}

impl<const KEY_LEN: usize, T: DependencyKey<KEY_LEN>> Default for DependencySet<KEY_LEN, T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const KEY_LEN: usize, T> PartialEq for DependencySet<KEY_LEN, T> {
    fn eq(&self, other: &Self) -> bool {
        self.keys == other.keys
    }
}

impl<const KEY_LEN: usize, T> Eq for DependencySet<KEY_LEN, T> {}

impl<const KEY_LEN: usize, T: DependencyKey<KEY_LEN> + Debug> Debug for DependencySet<KEY_LEN, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl<const KEY_LEN: usize, T: DependencyKey<KEY_LEN>> Extend<T> for DependencySet<KEY_LEN, T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, values: I) {
        for value in values {
            self.insert(value);
        }
    }
}

impl<const KEY_LEN: usize, T: DependencyKey<KEY_LEN>> FromIterator<T>
    for DependencySet<KEY_LEN, T>
{
    fn from_iter<I: IntoIterator<Item = T>>(values: I) -> Self {
        let mut set = Self::new();
        set.extend(values);
        set
    }
}

impl<const KEY_LEN: usize, const N: usize, T: DependencyKey<KEY_LEN>> From<[T; N]>
    for DependencySet<KEY_LEN, T>
{
    fn from(values: [T; N]) -> Self {
        values.into_iter().collect()
    }
}

/// The raw read-set of one retained immutable-store observation.
///
/// These are lookup interests, including absent records and blobs, rather
/// than copies of their contents or a second catalog. A later matching record
/// or physical blob occurrence can invalidate an earlier miss. Whole-component
/// flags cover readers that enumerate rather than perform exact lookups.
/// Query time and external provider availability are not stored dependencies;
/// callers retain their existing deadline and exact-acquisition behavior.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StoreDependencies {
    /// Raw record selection routes consulted by the observation.
    pub records: DependencySet<SELECTOR_KEY_LEN, CollectionRecordSelector>,
    /// Exact blob hashes consulted, whether resident, missing, or unreadable.
    pub blobs: DependencySet<INLINE_LEN, CollectionData>,
    /// Local locator lookups, including misses. These are not blob handles.
    pub locators: DependencySet<INLINE_LEN, crate::collection::SourceLocator>,
    /// Whether complete capability proof evidence was consulted.
    pub capability_proofs: bool,
    /// Whether an unrestricted record enumeration was consulted.
    pub all_records: bool,
    /// Whether an unrestricted blob enumeration was consulted.
    pub all_blobs: bool,
}

impl StoreDependencies {
    /// Whether no store component was consulted.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
            && self.blobs.is_empty()
            && self.locators.is_empty()
            && !self.capability_proofs
            && !self.all_records
            && !self.all_blobs
    }
}

/// One immutable observation of a storage backend.
///
/// A snapshot is its own local revision token. It owns every read capability
/// needed to interpret the prefix it observed, and compares directly with an
/// earlier snapshot from the same store lineage. Cloning or reading never
/// advances that observation.
/// Record reads and residency observations are frozen and never perform work.
/// A snapshot may additionally carry an asynchronous blob reader which fetches
/// and caches exact immutable content without advancing these observations or
/// recording durable demand. The default change classification is deliberately
/// conservative for backends that cannot classify changes cheaply.
pub trait StoreSnapshot: Clone + Send + Sync + 'static {
    /// Conservatively classify changes since `previous`.
    ///
    /// False positives only repeat derived work. A false negative can strand
    /// derived state, so implementations must report every component which may
    /// have changed. This compares stored content only. Consumers caching
    /// time-sensitive application queries must separately track their own
    /// clocks and boundaries. Snapshots are local observations, not portable
    /// versions.
    fn changes_since(&self, _previous: &Self) -> StoreChanges {
        StoreChanges::ALL
    }

    /// Conservatively classify changes relevant to a retained raw read-set.
    ///
    /// An unchanged result must cover misses as well as successful reads.
    /// Backends may narrow comparison using shared indexes; this default only
    /// masks [`changes_since`](Self::changes_since) by the components that
    /// were consulted, so wrappers without scoped comparison remain safe.
    /// Blob changes include additional physical occurrences of an existing
    /// hash, which may recover a previously unreadable payload. WANT changes
    /// and application clocks are deliberately outside this read-set.
    fn changes_for(&self, previous: &Self, dependencies: &StoreDependencies) -> StoreChanges {
        if dependencies.is_empty() {
            return StoreChanges::NONE;
        }
        let observed = self.changes_since(previous);
        let mut relevant = StoreChanges::NONE;
        if (dependencies.all_records || !dependencies.records.is_empty())
            && observed.contains(StoreChanges::COLLECTION_RECORDS)
        {
            relevant = relevant.union(StoreChanges::COLLECTION_RECORDS);
        }
        if (dependencies.all_blobs
            || !dependencies.blobs.is_empty()
            || !dependencies.locators.is_empty())
            && observed.contains(StoreChanges::BLOBS)
        {
            relevant = relevant.union(StoreChanges::BLOBS);
        }
        if dependencies.capability_proofs && observed.contains(StoreChanges::CAPABILITY_PROOFS) {
            relevant = relevant.union(StoreChanges::CAPABILITY_PROOFS);
        }
        relevant
    }
}

#[cfg(test)]
mod missing_blob_tests {
    use super::*;

    /// The error names the handle it failed on, so a reader can act on it
    /// rather than guess. A process that already holds the handle in plaintext
    /// discloses nothing by printing it; the capability rule is about a handle
    /// reaching someone who holds neither a record nor a blob containing it.
    #[test]
    fn missing_blob_names_the_handle_it_wanted() {
        let raw = [0xABu8; INLINE_LEN];
        let missing = MissingBlob {
            handle: Inline::<Handle<UnknownBlob>>::new(raw),
        };
        let shown = missing.to_string();
        assert!(
            shown.contains(&hex::encode(raw)),
            "the handle must appear in the message, got {shown:?}"
        );
        // Prefixed so the text pastes straight into `trible pile blob inspect`,
        // which answers BadProtocol for a bare hex string.
        assert!(
            shown.contains("blake3:"),
            "the handle must carry its scheme, got {shown:?}"
        );
        // Debug forwards to Display, so neither form is silently mute.
        assert_eq!(format!("{missing:?}"), shown);
    }
}

#[cfg(test)]
mod store_dependency_tests {
    use super::*;
    use crate::collection::CollectionHandle;

    #[derive(Clone)]
    struct UnclassifiedSnapshot;

    impl StoreSnapshot for UnclassifiedSnapshot {}

    #[derive(Clone)]
    struct ClassifiedSnapshot(StoreChanges);

    impl StoreSnapshot for ClassifiedSnapshot {
        fn changes_since(&self, _previous: &Self) -> StoreChanges {
            self.0
        }
    }

    fn every_selector_shape(c: u8, h: u8) -> [CollectionRecordSelector; 6] {
        every_selector_shape_of([c; INLINE_LEN], [h; INLINE_LEN])
    }

    /// A field whose first and last bytes can order in opposite directions,
    /// so an encoding that permuted bytes would change the key order.
    fn edges(first: u8, last: u8) -> [u8; INLINE_LEN] {
        let mut raw = [0x55; INLINE_LEN];
        raw[0] = first;
        raw[INLINE_LEN - 1] = last;
        raw
    }

    fn every_selector_shape_of(
        c: [u8; INLINE_LEN],
        h: [u8; INLINE_LEN],
    ) -> [CollectionRecordSelector; 6] {
        let c = CollectionHandle::new(c);
        let h = CollectionData::new(h);
        [
            CollectionRecordSelector::Collection(c),
            CollectionRecordSelector::CommitMember(c, h),
            CollectionRecordSelector::ProducedMember(c, h),
            CollectionRecordSelector::MergeCollection(c),
            CollectionRecordSelector::DeriveTarget(c),
            CollectionRecordSelector::Foundations(c),
        ]
    }

    #[test]
    fn selector_keys_round_trip_and_never_collide() {
        let mut selectors = BTreeSet::new();
        for (c, h) in [(0, 0), (1, 2), (2, 1), (0xff, 0), (0, 0xff)] {
            selectors.extend(every_selector_shape(c, h));
        }
        for (c, h) in [
            (edges(1, 9), edges(4, 2)),
            (edges(1, 9), edges(5, 1)),
            (edges(2, 3), edges(3, 8)),
        ] {
            selectors.extend(every_selector_shape_of(c, h));
        }
        let mut keys = BTreeSet::new();
        for selector in &selectors {
            let key = selector.to_key();
            assert_eq!(CollectionRecordSelector::from_key(&key), *selector);
            keys.insert(key);
        }
        assert_eq!(keys.len(), selectors.len(), "two selectors shared a key");
        // Key order is selector order, so iteration matches the old BTreeSet.
        let by_key: Vec<_> = keys
            .iter()
            .map(CollectionRecordSelector::from_key)
            .collect();
        assert_eq!(by_key, selectors.iter().copied().collect::<Vec<_>>());
    }

    #[test]
    fn dependency_sets_have_set_semantics() {
        let shapes = every_selector_shape(7, 8);
        let mut forward = DependencySet::new();
        for selector in shapes {
            assert!(forward.insert(selector));
        }
        assert!(!forward.insert(shapes[2]), "a repeated insert adds nothing");
        assert_eq!(forward.len(), shapes.len());
        assert!(shapes.iter().all(|selector| forward.contains(selector)));
        assert!(!forward.contains(&every_selector_shape(8, 7)[0]));

        let backward: DependencySet<SELECTOR_KEY_LEN, _> = shapes.into_iter().rev().collect();
        assert_eq!(forward, backward, "equality ignores insertion order");
        assert_eq!(forward.iter().collect::<Vec<_>>(), shapes.to_vec());

        let mut union = DependencySet::from([shapes[0], shapes[1]]);
        union.union(DependencySet::from([shapes[1], shapes[5]]));
        assert_eq!(
            union,
            DependencySet::from([shapes[0], shapes[1], shapes[5]])
        );

        let mut blobs = DependencySet::from([CollectionData::new([1; INLINE_LEN])]);
        let snapshot = blobs.clone();
        blobs.insert(CollectionData::new([2; INLINE_LEN]));
        assert_eq!(snapshot.len(), 1, "a clone is independent of later inserts");
        assert!(!snapshot.contains(&CollectionData::new([2; INLINE_LEN])));
        assert_ne!(snapshot, blobs);
        assert!(DependencySet::<INLINE_LEN, CollectionData>::new().is_empty());
    }

    #[test]
    fn scoped_default_keeps_unclassified_wrappers_conservative() {
        let snapshot = UnclassifiedSnapshot;
        let mut dependencies = StoreDependencies::default();
        assert!(dependencies.is_empty());
        assert_eq!(
            snapshot.changes_for(&snapshot, &dependencies),
            StoreChanges::NONE
        );

        dependencies
            .records
            .insert(CollectionRecordSelector::Collection(CollectionHandle::new(
                [1; INLINE_LEN],
            )));
        assert!(!dependencies.is_empty());
        assert_eq!(
            snapshot.changes_for(&snapshot, &dependencies),
            StoreChanges::COLLECTION_RECORDS
        );
        dependencies
            .blobs
            .insert(CollectionData::new([2; INLINE_LEN]));
        dependencies.capability_proofs = true;
        let all_reads = StoreChanges::COLLECTION_RECORDS
            .union(StoreChanges::BLOBS)
            .union(StoreChanges::CAPABILITY_PROOFS);
        assert_eq!(snapshot.changes_for(&snapshot, &dependencies), all_reads);
        assert!(!all_reads.contains(StoreChanges::WANTS));

        dependencies.records = DependencySet::new();
        dependencies.blobs = DependencySet::new();
        dependencies.all_records = true;
        dependencies.all_blobs = true;
        assert_eq!(snapshot.changes_for(&snapshot, &dependencies), all_reads);
    }

    #[test]
    fn scoped_default_filters_only_uninterested_components() {
        let before = ClassifiedSnapshot(StoreChanges::NONE);
        let mut dependencies = StoreDependencies {
            all_records: true,
            ..StoreDependencies::default()
        };
        for observed in [StoreChanges::NONE, StoreChanges::BLOBS, StoreChanges::WANTS] {
            assert_eq!(
                ClassifiedSnapshot(observed).changes_for(&before, &dependencies),
                StoreChanges::NONE
            );
        }
        assert_eq!(
            ClassifiedSnapshot(StoreChanges::ALL).changes_for(&before, &dependencies),
            StoreChanges::COLLECTION_RECORDS
        );
        dependencies.capability_proofs = true;
        assert_eq!(
            ClassifiedSnapshot(StoreChanges::CAPABILITY_PROOFS).changes_for(&before, &dependencies),
            StoreChanges::CAPABILITY_PROOFS
        );
        dependencies
            .blobs
            .insert(CollectionData::new([3; INLINE_LEN]));
        assert_eq!(
            ClassifiedSnapshot(StoreChanges::BLOBS).changes_for(&before, &dependencies),
            StoreChanges::BLOBS
        );
    }
}

/// A mutable store which can freeze one immutable read observation.
///
/// Every semantic read capability implemented by a store shares this one
/// associated snapshot. Records and proof evidence are frozen together.
/// An attached asynchronous blob reader may resolve exact
/// immutable handles later; that does not select a newer semantic observation.
pub trait SnapshotSource {
    /// Immutable observation returned by this store.
    type Snapshot: StoreSnapshot;
    /// Failure while refreshing and freezing an observation.
    type SnapshotError: Error + Debug + Send + Sync + 'static;

    /// Reobserve external changes and freeze the resulting known prefix.
    fn snapshot(&mut self) -> Result<Self::Snapshot, Self::SnapshotError>;
}

/// A store that can reobserve a bounded further prefix of itself: one step
/// of a climb.
///
/// Each step hands out an ordinary snapshot, an append to the previous one,
/// so a consumer that advances by snapshot difference reaches the same
/// answer as from one [`SnapshotSource::snapshot`] of the end, without any
/// one step replaying more than its [`Budget`](crate::budget::Budget)
/// allows.
pub trait SnapshotStep: SnapshotSource {
    /// Reobserve more within `budget` and freeze exactly that prefix.
    /// [`Progress::Complete`](crate::budget::Progress::Complete) says this
    /// step reached the end the store observed.
    fn snapshot_step(
        &mut self,
        budget: crate::budget::Budget,
    ) -> Result<(Self::Snapshot, crate::budget::Progress), Self::SnapshotError>;
}

/// Immutable snapshot type produced by `S`.
pub type SnapshotOf<S> = <S as SnapshotSource>::Snapshot;

/// Failure while freezing a snapshot of `S`.
pub type SnapshotErrorOf<S> = <S as SnapshotSource>::SnapshotError;

impl<S> SnapshotSource for &mut S
where
    S: SnapshotSource + ?Sized,
{
    type Snapshot = S::Snapshot;
    type SnapshotError = S::SnapshotError;

    fn snapshot(&mut self) -> Result<Self::Snapshot, Self::SnapshotError> {
        (**self).snapshot()
    }
}

impl<S> StorageFlush for &mut S
where
    S: StorageFlush + ?Sized,
{
    type Error = S::Error;

    fn flush(&mut self) -> Result<(), Self::Error> {
        (**self).flush()
    }
}

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::convert::Infallible;
use std::error::Error;
use std::fmt::Debug;
use std::fmt::{self};
use std::marker::PhantomData;

use crate::blob::encodings::UnknownBlob;
use crate::blob::Blob;
use crate::blob::BlobEncoding;
use crate::blob::IntoBlob;
use crate::collection::store::SELECTOR_KEY_LEN;
use crate::collection::{
    CollectionData, CollectionRead, CollectionRecordSelector, CollectionStore, CoverageRead,
};
use crate::inline::encodings::hash::Handle;
use crate::inline::Inline;
use crate::inline::InlineEncoding;
use crate::inline::INLINE_LEN;
use crate::patch::Entry;
use crate::patch::IdentitySchema;
use crate::patch::PATCH;
use crate::prelude::inlineencodings::GenId;
use crate::trible::{TribleSet, V_END, V_START};

use crate::blob::encodings::simplearchive::SimpleArchive;
use crate::blob::encodings::utf8string::UTF8String;
use crate::prelude::*;

attributes! {
    /// The actual data of the commit.
    "4DD4DDD05CC31734B03ABB4E43188B1F" unsafe as pub content: Handle<SimpleArchive>;
    /// A commit that this commit is based on.
    "317044B612C690000D798CA660ECFD2A" unsafe as pub parent: Handle<SimpleArchive>;
    /// A (potentially long) message describing the commit.
    "B59D147839100B6ED4B165DF76EDF3BB" unsafe as pub message: Handle<UTF8String>;
    /// The hash of the first commit in the commit chain of the branch.
    "272FBC56108F336C4D2E17289468C35F" unsafe as pub head: Handle<SimpleArchive>;
    /// An id used to track the branch.
    "8694CC73AF96A5E1C7635C677D1B928A" unsafe as pub branch: GenId;
}

/// Handle of a legacy signed commit metadata archive.
pub type CommitHandle = Inline<Handle<SimpleArchive>>;

/// Lightweight information returned while enumerating a blob store.
///
/// `length` is storage-observed metadata, not proof that the bytes decode to
/// the encoding named by a subsequently typed handle. Consumers that accept a
/// blob as data must still retrieve and validate it through [`BlobStoreGet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobInfo {
    /// Content-addressed handle recorded by the store.
    pub handle: Inline<Handle<UnknownBlob>>,
    /// Stored payload length in bytes.
    pub length: u64,
}

/// The `ListBlobs` trait is used to list all blobs in a repository.
pub trait BlobStoreList {
    /// Iterator over lightweight blob information in the store.
    type Iter<'a>: Iterator<Item = Result<BlobInfo, Self::Err>>
    where
        Self: 'a;
    /// Error type for listing operations.
    type Err: Error + Debug + Send + Sync + 'static;

    /// Lists all blobs in the repository.
    fn blobs<'a>(&'a self) -> Self::Iter<'a>;

    /// The raw handles of the resident blobs, each once, without their
    /// storage metadata.
    ///
    /// The default projects [`blobs`](Self::blobs). Stores that hold their
    /// resident set as an index override it, so that a consumer which needs
    /// only handles (the locator index) reads no record headers.
    fn blob_handles<'a>(
        &'a self,
    ) -> Box<dyn Iterator<Item = Result<[u8; INLINE_LEN], Self::Err>> + 'a> {
        Box::new(self.blobs().map(|info| info.map(|info| info.handle.raw)))
    }

    /// The raw handles resident in `self` and not in `old`, as
    /// [`blobs_diff`](Self::blobs_diff) lists them, without their metadata.
    /// Like it, a list-only backend may conservatively return every handle.
    fn blob_handles_diff<'a>(
        &'a self,
        old: &Self,
    ) -> Box<dyn Iterator<Item = Result<[u8; INLINE_LEN], Self::Err>> + 'a> {
        Box::new(
            self.blobs_diff(old)
                .map(|info| info.map(|info| info.handle.raw)),
        )
    }

    /// Local association of locators with resident handles in this snapshot.
    /// Native snapshots share a lazy immutable index. The fallback enumerates
    /// resident handles; it never reads payloads, acquires bytes or publishes.
    /// Handles are bearer capabilities: this is not a remote resolver API.
    fn blob_locators(&self) -> Result<crate::blob::locator::BlobLocatorIndex, Self::Err> {
        crate::blob::locator::index(self)
    }

    /// Resolve a locator locally, without turning an unknown handle into demand.
    /// A miss says nothing about collection membership or another holder. A hit
    /// still requires normal payload validation when its bytes are read.
    fn find_blob(&self, locator: [u8; INLINE_LEN]) -> Result<Option<[u8; INLINE_LEN]>, Self::Err> {
        Ok(self.blob_locators()?.get(&locator).copied())
    }

    /// Resolve a batch against one frozen local inventory, preserving order
    /// and misses. The default enumerates metadata at most once, and an empty
    /// batch does no work. Backends specializing `find_blob` must override this
    /// too if their lookup has semantics beyond the resident locator index.
    fn find_blobs(
        &self,
        locators: &[[u8; INLINE_LEN]],
    ) -> Result<Vec<Option<[u8; INLINE_LEN]>>, Self::Err> {
        if locators.is_empty() {
            return Ok(Vec::new());
        }
        let index = self.blob_locators()?;
        Ok(locators
            .iter()
            .map(|locator| index.get(locator).copied())
            .collect())
    }

    /// Test whether one blob is present in this store snapshot without
    /// turning absence into demand.
    ///
    /// The default derives membership from [`blobs`](Self::blobs). Indexed
    /// local readers should override it with their native lookup; wrappers
    /// should delegate to the wrapped snapshot. Unlike [`BlobStoreGet::get`],
    /// this is always an observation and must not record a want or fetch.
    fn contains_blob<S>(&self, handle: Inline<Handle<S>>) -> Result<bool, Self::Err>
    where
        S: BlobEncoding + 'static,
        Handle<S>: InlineEncoding,
    {
        for info in self.blobs() {
            if info?.handle.raw == handle.raw {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Return lightweight, unvalidated storage information for one resident
    /// blob without reading or hashing its payload.
    ///
    /// This is an observation of the store index, just like
    /// [`contains_blob`](Self::contains_blob). Consumers that use the payload
    /// must still call [`BlobStoreGet::get`], which validates the recorded
    /// content address. Indexed stores should override this method with their
    /// native lookup; the default remains correct for list-only backends.
    fn blob_info<S>(&self, handle: Inline<Handle<S>>) -> Result<Option<BlobInfo>, Self::Err>
    where
        S: BlobEncoding + 'static,
        Handle<S>: InlineEncoding,
    {
        for info in self.blobs() {
            let info = info?;
            if info.handle.raw == handle.raw {
                return Ok(Some(info));
            }
        }
        Ok(None)
    }

    /// Lists blobs in `self` that are not in `old`.
    ///
    /// Backends with persistent indexes compute the difference cheaply via
    /// their index's own set-difference operation. Backends without such an
    /// index fall back to the default implementation, which lists all current
    /// blobs — over-eager but always correct.
    ///
    /// Use this for "what blobs are new since I last looked" patterns
    /// (e.g. announcing newly-imported blobs to a DHT) where holding the
    /// previous snapshot as a baseline gives you the delta.
    fn blobs_diff<'a>(&'a self, _old: &Self) -> Self::Iter<'a> {
        self.blobs()
    }
}

/// Metadata about a blob in a repository.
#[derive(Debug, Clone)]
pub struct BlobMetadata {
    /// Timestamp in milliseconds since UNIX epoch when the blob was created/stored.
    pub timestamp: u64,
    /// Length of the blob in bytes.
    pub length: u64,
}

/// Trait exposing metadata lookup for blobs available in a repository reader.
pub trait BlobStoreMeta {
    /// Error type returned by metadata calls.
    type MetaError: std::error::Error + Send + Sync + 'static;

    /// Returns metadata for the blob identified by `handle`, or `None` if
    /// the blob is not present.
    fn metadata<S>(
        &self,
        handle: Inline<Handle<S>>,
    ) -> Result<Option<BlobMetadata>, Self::MetaError>
    where
        S: BlobEncoding + 'static,
        Handle<S>: InlineEncoding;

    /// The members of `handles` that are present in this store, as a set.
    ///
    /// Presence, not validity: a store answers this from its index, and the
    /// bytes are validated where they are read. A store whose index projects
    /// to the resident hashes answers with one intersection; the default
    /// asks per handle.
    fn resident(
        &self,
        handles: &PATCH<32, IdentitySchema, ()>,
    ) -> Result<PATCH<32, IdentitySchema, ()>, Self::MetaError> {
        let mut resident = PATCH::new();
        for key in handles.iter_ordered() {
            if self
                .metadata(Inline::<Handle<UnknownBlob>>::new(*key))?
                .is_some()
            {
                resident.insert(&crate::patch::Entry::new(key));
            }
        }
        Ok(resident)
    }
}

/// Trait exposing a monotonic "forget" operation.
///
/// Forget is idempotent and monotonic: it removes materialization from a
/// particular repository but does not semantically delete derived facts.
pub trait BlobStoreForget {
    /// Error type for forget operations.
    type ForgetError: std::error::Error + Send + Sync + 'static;

    /// Removes the materialized blob identified by `handle` from this store.
    fn forget<S>(&mut self, handle: Inline<Handle<S>>) -> Result<(), Self::ForgetError>
    where
        S: BlobEncoding + 'static,
        Handle<S>: InlineEncoding;
}

/// The `GetBlob` trait is used to retrieve blobs from a repository.
///
/// Implementations are a trust boundary: on success, the returned typed value
/// must carry `handle` as its content identity and its bytes must be the bytes
/// validated for that identity. Callers may trust the cached handle and must
/// not need to hash the same bytes again. Stores ingesting untrusted pile,
/// object-store, or network data therefore perform content-address validation
/// before constructing the returned [`Blob`].
pub trait BlobStoreGet {
    /// Error type for get operations, parameterised by the deserialization error.
    type GetError<E: std::error::Error + Send + Sync + 'static>: Error + Send + Sync + 'static;

    /// Retrieves a blob from the repository by its handle.
    /// The handle is a unique identifier for the blob, and is used to retrieve it from the repository.
    /// The blob is returned as a [`Blob`] object, which contains the raw bytes of the blob,
    /// which can be deserialized via the appropriate schema type, which is specified by the `T` type parameter.
    ///
    /// # Errors
    /// Returns an error if the blob could not be found in the repository.
    /// The error type is specified by the `Err` associated type.
    fn get<T, S>(
        &self,
        handle: Inline<Handle<S>>,
    ) -> Result<T, Self::GetError<<T as TryFromBlob<S>>::Error>>
    where
        S: BlobEncoding + 'static,
        T: TryFromBlob<S>,
        Handle<S>: InlineEncoding;
}

/// The `PutBlob` trait is used to store blobs in a repository.
pub trait BlobStorePut {
    /// Error type for put operations.
    type PutError: Error + Debug + Send + Sync + 'static;

    /// Serialises `item` as a blob, stores it, and returns its handle.
    fn put<S, T>(&mut self, item: T) -> Result<Inline<Handle<S>>, Self::PutError>
    where
        S: BlobEncoding + 'static,
        T: IntoBlob<S>,
        Handle<S>: InlineEncoding;
}

impl<B> BlobStorePut for &mut B
where
    B: BlobStorePut + ?Sized,
{
    type PutError = B::PutError;

    fn put<S, T>(&mut self, item: T) -> Result<Inline<Handle<S>>, Self::PutError>
    where
        S: BlobEncoding + 'static,
        T: IntoBlob<S>,
        Handle<S>: InlineEncoding,
    {
        (**self).put(item)
    }
}

/// Combined blob storage whose reads come from the store's one shared
/// immutable snapshot.
///
/// Blob writes remain a property of the mutable store. Blob reads and listings
/// are properties of [`SnapshotSource::Snapshot`], so collection admission,
/// capability verification, and payload decoding can all observe one prefix.
pub trait BlobStore: BlobStorePut + SnapshotSource<Snapshot: BlobStoreGet + BlobStoreList> {}

impl<B> BlobStore for B
where
    B: BlobStorePut + SnapshotSource + ?Sized,
    B::Snapshot: BlobStoreGet + BlobStoreList,
{
}

/// Immutable read surface of a complete repository snapshot.
pub trait StoreRead:
    StoreSnapshot
    + BlobStoreGet
    + BlobStoreList
    + BlobStoreMeta
    + CollectionRead
    + CoverageRead
    + CapabilityProofRead
    + WantRead
{
}

impl<R> StoreRead for R where
    R: StoreSnapshot
        + BlobStoreGet
        + BlobStoreList
        + BlobStoreMeta
        + CollectionRead
        + CoverageRead
        + CapabilityProofRead
        + WantRead
{
}

/// Mutable repository whose semantic reads all share one snapshot.
pub trait Store:
    BlobStore + CollectionStore + CapabilityProofStore + SnapshotSource<Snapshot: StoreRead>
{
}

impl<S> Store for S
where
    S: BlobStore + CollectionStore + CapabilityProofStore + SnapshotSource,
    S::Snapshot: StoreRead,
{
}

/// Trait for blob stores that can retain a supplied set of handles.
pub trait BlobStoreKeep {
    /// Retain only the blobs identified by `handles`.
    fn keep<I>(&mut self, handles: I)
    where
        I: IntoIterator<Item = Inline<Handle<UnknownBlob>>>;
}

/// Explicit roots for one retention pass.
///
/// Retention has two different edge meanings which must not be conflated:
///
/// - **direct** roots retain exactly the named blob and do not inspect its
///   payload; and
/// - **recursive** roots own their resident descendants, discovered through
///   [`reachable`].
///
/// These caller-selected roots supplement native-record ownership. Every
/// retained collection record and WANT owns its resident direct references
/// recursively; backends discover those edges separately from this explicit
/// policy value and without semantic admission. A capability proof owns its
/// resident capability definitions (not its opaque resource identity), and a
/// retired capability proof, read no further than its structure, owns every
/// resident blob any 32 bytes of it name.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RetentionRoots {
    direct: PATCH<INLINE_LEN, IdentitySchema>,
    recursive: PATCH<INLINE_LEN, IdentitySchema>,
}

impl RetentionRoots {
    /// Construct an empty retention policy result.
    pub fn new() -> Self {
        Self::default()
    }

    /// Retain exactly `handle`, without interpreting its bytes as ownership
    /// edges.
    pub fn retain_direct<S>(&mut self, handle: Inline<Handle<S>>)
    where
        S: BlobEncoding + 'static,
        Handle<S>: InlineEncoding,
    {
        self.direct.insert(&Entry::new(&handle.raw));
    }

    /// Retain `handle` and every resident descendant reached through the
    /// store's conservative child traversal.
    pub fn retain_recursive<S>(&mut self, handle: Inline<Handle<S>>)
    where
        S: BlobEncoding + 'static,
        Handle<S>: InlineEncoding,
    {
        self.recursive.insert(&Entry::new(&handle.raw));
    }

    /// Merge another policy result into this one.
    pub fn union(&mut self, other: Self) {
        self.direct.union(other.direct);
        self.recursive.union(other.recursive);
    }

    /// Direct roots in deterministic handle order.
    pub fn direct(&self) -> impl ExactSizeIterator<Item = Inline<Handle<UnknownBlob>>> + '_ {
        self.direct
            .iter_ordered()
            .copied()
            .map(Inline::<Handle<UnknownBlob>>::new)
    }

    /// Recursive roots in deterministic handle order.
    pub fn recursive(&self) -> impl ExactSizeIterator<Item = Inline<Handle<UnknownBlob>>> + '_ {
        self.recursive
            .iter_ordered()
            .copied()
            .map(Inline::<Handle<UnknownBlob>>::new)
    }

    /// Expand this policy against a reader into the exact resident keep set.
    ///
    /// Direct roots are inserted without calling [`BlobChildren::children`].
    /// Recursive roots use [`reachable`], whose existing missing-child
    /// behavior remains conservative for the blobs that are locally present.
    pub fn expanded<R>(&self, reader: &R) -> BTreeSet<Inline<Handle<UnknownBlob>>>
    where
        R: BlobChildren,
    {
        let mut keep: BTreeSet<_> = self.direct().collect();
        keep.extend(reachable(reader, self.recursive()));
        keep
    }

    /// Whether neither kind of root is present.
    pub fn is_empty(&self) -> bool {
        self.direct.is_empty() && self.recursive.is_empty()
    }
}

/// Trait for stores that can enumerate a blob's child references.
///
/// "Children" are the 32-byte-aligned values in a blob that correspond
/// to existing blobs in the store — the conservative set of references.
///
/// The default implementation scans the blob's bytes and checks each
/// 32-byte chunk with [`BlobStoreGet::get`]. Backends with batch
/// capabilities (e.g. a network store with a SYNC protocol) can
/// override this for efficiency.
pub trait BlobChildren: BlobStoreGet {
    /// Return handles of blobs referenced by `handle` that exist in this store.
    fn children(&self, handle: Inline<Handle<UnknownBlob>>) -> Vec<Inline<Handle<UnknownBlob>>> {
        let Ok(blob) = self.get::<Blob<UnknownBlob>, UnknownBlob>(handle) else {
            return Vec::new();
        };
        let bytes = blob.bytes.as_ref();
        let mut result = Vec::new();
        let mut offset = 0usize;
        while offset + INLINE_LEN <= bytes.len() {
            let mut raw = [0u8; INLINE_LEN];
            raw.copy_from_slice(&bytes[offset..offset + INLINE_LEN]);
            let candidate = Inline::<Handle<UnknownBlob>>::new(raw);
            if self.get::<anybytes::Bytes, UnknownBlob>(candidate).is_ok() {
                result.push(candidate);
            }
            offset += INLINE_LEN;
        }
        result
    }
}

// No blanket impl — types opt in explicitly so they can provide
// optimized implementations (e.g. network stores with batch protocols).
// Use `impl_blob_children_default!` for the scan-and-check fallback.

/// A point-in-time snapshot of (pin id → head) mappings.
///
/// PATCH keyed by 16-byte pin id, valued by the pinned head's handle.
/// This type exists only for explicit legacy pile migration and diagnosis;
/// current serving paths use collection records directly.
///
/// Returned by [`PinSnapshotSource::snapshot_pin_heads`].
pub type PinSnapshot = PATCH<16, IdentitySchema, Inline<Handle<SimpleArchive>>>;

/// Observational access to one point-in-time snapshot of pin heads.
///
/// Explicit migration and diagnosis tools can inspect legacy pile state
/// without regaining piecemeal access or compare-and-swap mutation. The
/// returned snapshot remains fully inspectable. The mutable receiver permits
/// [`crate::repo::pile::Pile`] to refresh externally appended records before
/// producing the snapshot; the capability itself is read-only and is not
/// forwarded by current storage composition wrappers.
///
/// Implementations must return a complete snapshot or an error. Listing or
/// per-head failures must never be hidden by returning a partial view.
pub trait PinSnapshotSource {
    /// Error returned when a stable pin-head snapshot cannot be produced.
    type PinSnapshotError: Error + Debug + Send + Sync + 'static;

    /// Return a point-in-time snapshot of every `(pin id, head)` mapping.
    fn snapshot_pin_heads(&mut self) -> Result<PinSnapshot, Self::PinSnapshotError>;
}

#[cfg(test)]
mod pin_snapshot_source_tests {
    use super::PinSnapshotSource;
    use crate::repo::pile::Pile;

    fn assert_source<T: PinSnapshotSource>() {}

    #[test]
    fn only_pile_exposes_legacy_pin_inspection() {
        assert_source::<Pile>();
    }
}

/// Exact byte length of a canonical [`WantRequest`].
pub const WANT_REQUEST_BYTES_LEN: usize = 1 + 3 * INLINE_LEN;

/// Versioned tag of a blob request in the canonical [`WantRequest`] codec.
pub const WANT_REQUEST_KIND_BLOB_V1: u8 = 1;
/// Retired derive tag, seen only in historical pile WANT logs. It encoded
/// `(source, target, input)`; a later tag 4 dropped the source, and then
/// computation wants were removed altogether. Kept so a decoder can name
/// what it refuses to interpret.
#[cfg(test)]
pub(crate) const WANT_REQUEST_KIND_DERIVE_V1: u8 = 3;

/// A durable request for absent content.
///
/// A request names only what it wants, and a fulfiller satisfies it by
/// fetching the content. Requests for *work* -- "someone compute this merge
/// or derivation" -- were once a second shape here and are gone: a blob want
/// costs the wanter the bytes, so a flood floods itself, while a computation
/// want costs the wanter nothing and asks others to pay; whoever wants a
/// computation runs it.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum WantRequest {
    /// Obtain and retain one content-addressed blob according to local policy.
    Blob {
        /// Type-erased bearer handle used for local lookup or global discovery.
        handle: Inline<Handle<UnknownBlob>>,
    },
}

impl WantRequest {
    /// Construct a blob request from any typed content handle.
    pub fn blob<S>(handle: Inline<Handle<S>>) -> Self
    where
        S: BlobEncoding + 'static,
        Handle<S>: InlineEncoding,
    {
        Self::Blob {
            handle: handle.transmute(),
        }
    }

    /// Return the requested blob handle, if this is an exact-content request.
    pub const fn blob_handle(self) -> Option<Inline<Handle<UnknownBlob>>> {
        match self {
            Self::Blob { handle } => Some(handle),
        }
    }

    /// Blob handles named directly by this durable request.
    ///
    /// WANT is an ordinary structural lifetime record: when retained it owns
    /// whichever of these handles are resident, recursively. The method does
    /// not fetch absent bytes or turn them into subordinate wants.
    pub fn blob_references(self) -> impl ExactSizeIterator<Item = Inline<Handle<UnknownBlob>>> {
        let mut references = arrayvec::ArrayVec::<_, 3>::new();
        match self {
            Self::Blob { handle } => references.push(handle),
        }
        references.into_iter()
    }

    /// Encode this request into its exact tagged 97-byte representation.
    pub fn to_bytes(self) -> [u8; WANT_REQUEST_BYTES_LEN] {
        let mut bytes = [0; WANT_REQUEST_BYTES_LEN];
        match self {
            Self::Blob { handle } => {
                bytes[0] = WANT_REQUEST_KIND_BLOB_V1;
                write_want_field(&mut bytes, 0, handle.raw);
            }
        }
        bytes
    }

    /// Decode one exact canonical 97-byte request.
    pub fn from_bytes(bytes: [u8; WANT_REQUEST_BYTES_LEN]) -> Result<Self, WantRequestDecodeError> {
        match bytes[0] {
            WANT_REQUEST_KIND_BLOB_V1 => {
                if bytes[1 + INLINE_LEN..].iter().any(|byte| *byte != 0) {
                    return Err(WantRequestDecodeError::NonZeroUnusedFields {
                        kind: WANT_REQUEST_KIND_BLOB_V1,
                    });
                }
                Ok(Self::Blob {
                    handle: Inline::new(read_want_field(&bytes, 0)),
                })
            }
            unknown => Err(WantRequestDecodeError::UnknownKind(unknown)),
        }
    }
}

/// Structural failure while decoding a canonical [`WantRequest`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WantRequestDecodeError {
    /// The versioned variant tag is unknown.
    UnknownKind(u8),
    /// A short variant used non-zero bytes in a reserved field.
    NonZeroUnusedFields { kind: u8 },
}

impl fmt::Display for WantRequestDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKind(kind) => {
                write!(formatter, "want request has unknown dense kind {kind}")
            }
            Self::NonZeroUnusedFields { kind } => write!(
                formatter,
                "want request kind {kind} has non-zero unused fields"
            ),
        }
    }
}

impl Error for WantRequestDecodeError {}

fn write_want_field(
    bytes: &mut [u8; WANT_REQUEST_BYTES_LEN],
    index: usize,
    field: [u8; INLINE_LEN],
) {
    let start = 1 + index * INLINE_LEN;
    bytes[start..start + INLINE_LEN].copy_from_slice(&field);
}

fn read_want_field(bytes: &[u8; WANT_REQUEST_BYTES_LEN], index: usize) -> [u8; INLINE_LEN] {
    let start = 1 + index * INLINE_LEN;
    bytes[start..start + INLINE_LEN]
        .try_into()
        .expect("validated fixed-width want request field")
}

/// Immutable enumeration of one frozen durable-WANT observation.
pub trait WantRead {
    /// Error while enumerating the frozen request set.
    type WantsError: Error + Debug + Send + Sync + 'static;

    /// Iterator over the frozen grow-only request set.
    type WantIter<'a>: Iterator<Item = Result<WantRequest, Self::WantsError>>
    where
        Self: 'a;

    /// List the request set captured by this observation.
    fn wants<'a>(&'a self) -> Result<Self::WantIter<'a>, Self::WantsError>;
}

/// Insertion capability for durable blob wants.
///
/// Wants are an idempotent grow-only set, independent of legacy named-pin
/// evidence and native collection records. A backend may support either
/// capability without supporting the other. Repeated [`want`](Self::want)
/// calls for one exact request have no additional effect. Frozen enumeration
/// is exposed separately through [`WantRead`]. Exact-content requests are
/// identified solely by their bearer handle.
///
/// Forgetting is deliberately not a counter-record operation. A physical
/// rewrite may omit a WANT deliberately, but while the record is retained it
/// strongly owns every independently resident direct blob reference. No
/// appended negative fact may retract another replica's demand after pile
/// concatenation.
pub trait WantStore {
    /// Error type for want operations.
    type WantError: Error + Debug + Send + Sync + 'static;

    /// Add durable interest in `request` idempotently.
    fn want(&mut self, request: WantRequest) -> Result<(), Self::WantError>;
}

#[cfg(test)]
mod want_request_tests {
    use super::*;

    #[test]
    fn typed_blob_request_roundtrips_with_zero_unused_fields() {
        let typed = Inline::<Handle<SimpleArchive>>::new([0x41; INLINE_LEN]);
        let request = WantRequest::blob(typed);
        let bytes = request.to_bytes();

        assert_eq!(bytes.len(), WANT_REQUEST_BYTES_LEN);
        assert_eq!(bytes[0], WANT_REQUEST_KIND_BLOB_V1);
        assert!(bytes[1 + INLINE_LEN..].iter().all(|byte| *byte == 0));
        assert_eq!(WantRequest::from_bytes(bytes), Ok(request));
        assert_eq!(
            request,
            WantRequest::Blob {
                handle: typed.transmute()
            }
        );
    }

    #[test]
    fn wants_enumerate_every_direct_blob_reference() {
        let blob = WantRequest::blob(Inline::<Handle<UnknownBlob>>::new([1; INLINE_LEN]));

        assert_eq!(
            blob.blob_references()
                .map(|handle| handle.raw)
                .collect::<Vec<_>>(),
            vec![[1; INLINE_LEN]],
        );
    }

    #[test]
    fn dense_decoder_rejects_noncanonical_shapes() {
        let mut unknown = [0; WANT_REQUEST_BYTES_LEN];
        unknown[0] = 99;
        assert_eq!(
            WantRequest::from_bytes(unknown),
            Err(WantRequestDecodeError::UnknownKind(99))
        );

        let mut padded =
            WantRequest::blob(Inline::<Handle<UnknownBlob>>::new([0x51; INLINE_LEN])).to_bytes();
        padded[1 + INLINE_LEN] = 1;
        assert_eq!(
            WantRequest::from_bytes(padded),
            Err(WantRequestDecodeError::NonZeroUnusedFields {
                kind: WANT_REQUEST_KIND_BLOB_V1,
            })
        );
    }
}

/// Error returned by [`transfer`] when copying blobs between stores.
#[derive(Debug)]
pub enum TransferError<ListErr, LoadErr, StoreErr> {
    /// Failed to list handles from the source.
    List(ListErr),
    /// Failed to load a blob from the source.
    Load(LoadErr),
    /// Failed to store a blob in the target.
    Store(StoreErr),
}

impl<ListErr, LoadErr, StoreErr> fmt::Display for TransferError<ListErr, LoadErr, StoreErr> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "failed to transfer blob")
    }
}

impl<ListErr, LoadErr, StoreErr> Error for TransferError<ListErr, LoadErr, StoreErr>
where
    ListErr: Debug + Error + 'static,
    LoadErr: Debug + Error + 'static,
    StoreErr: Debug + Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::List(e) => Some(e),
            Self::Load(e) => Some(e),
            Self::Store(e) => Some(e),
        }
    }
}

/// Copies the specified blob handles from `source` into `target`.
pub fn transfer<'a, BS, BT, Handles>(
    source: &'a BS,
    target: &'a mut BT,
    handles: Handles,
) -> impl Iterator<
    Item = Result<
        (Inline<Handle<UnknownBlob>>, Inline<Handle<UnknownBlob>>),
        TransferError<
            Infallible,
            <BS as BlobStoreGet>::GetError<Infallible>,
            <BT as BlobStorePut>::PutError,
        >,
    >,
> + 'a
where
    BS: BlobStoreGet + 'a,
    BT: BlobStorePut + 'a,
    Handles: IntoIterator<Item = Inline<Handle<UnknownBlob>>> + 'a,
    Handles::IntoIter: 'a,
{
    handles.into_iter().map(move |source_handle| {
        let blob: Blob<UnknownBlob> = source.get(source_handle).map_err(TransferError::Load)?;

        Ok((
            source_handle,
            (target.put(blob).map_err(TransferError::Store)?),
        ))
    })
}

/// Iterator that visits every blob handle reachable from a set of roots.
///
/// Uses [`BlobChildren`] to enumerate references at each level,
/// so backends with batch capabilities get efficient traversal.
pub struct ReachableHandles<'a, BS>
where
    BS: BlobChildren,
{
    source: &'a BS,
    queue: VecDeque<Inline<Handle<UnknownBlob>>>,
    visited: HashSet<[u8; INLINE_LEN]>,
}

impl<'a, BS> ReachableHandles<'a, BS>
where
    BS: BlobChildren,
{
    fn new(source: &'a BS, roots: impl IntoIterator<Item = Inline<Handle<UnknownBlob>>>) -> Self {
        let mut queue = VecDeque::new();
        for handle in roots {
            queue.push_back(handle);
        }

        Self {
            source,
            queue,
            visited: HashSet::new(),
        }
    }
}

impl<'a, BS> Iterator for ReachableHandles<'a, BS>
where
    BS: BlobChildren,
{
    type Item = Inline<Handle<UnknownBlob>>;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(handle) = self.queue.pop_front() {
            let raw = handle.raw;

            if !self.visited.insert(raw) {
                continue;
            }

            // Use BlobChildren to get references — backends can override
            // with batch-optimized implementations.
            for child in self.source.children(handle) {
                if !self.visited.contains(&child.raw) {
                    self.queue.push_back(child);
                }
            }

            return Some(handle);
        }

        None
    }
}

/// Create a breadth-first iterator over blob handles reachable from `roots`.
///
/// Uses [`BlobChildren`] for reference enumeration, so network-backed
/// stores can provide optimized batch implementations.
pub fn reachable<'a, BS>(
    source: &'a BS,
    roots: impl IntoIterator<Item = Inline<Handle<UnknownBlob>>>,
) -> ReachableHandles<'a, BS>
where
    BS: BlobChildren,
{
    ReachableHandles::new(source, roots)
}

/// Iterate over every 32-byte candidate in the value column of a [`TribleSet`].
///
/// This is a conservative conversion used when scanning metadata for potential
/// blob handles. Each 32-byte chunk is treated as a `Handle<UnknownBlob>`.
/// Callers can feed the resulting iterator into [`BlobStoreKeep::keep`] or other
/// helpers that accept collections of handles.
pub fn potential_handles<'a>(
    set: &'a TribleSet,
) -> impl Iterator<Item = Inline<Handle<UnknownBlob>>> + 'a {
    set.vae().iter().map(|raw| {
        let mut value = [0u8; INLINE_LEN];
        value.copy_from_slice(&raw[V_START..=V_END]);
        Inline::<Handle<UnknownBlob>>::new(value)
    })
}

#[cfg(test)]
mod retention_roots_tests {
    use super::*;

    #[test]
    fn retention_roots_union_and_ordered_iteration_match_lexicographic_order() {
        let h1 = Inline::<Handle<UnknownBlob>>::new([0x01; INLINE_LEN]);
        let h2 = Inline::<Handle<UnknownBlob>>::new([0x02; INLINE_LEN]);
        let h3 = Inline::<Handle<UnknownBlob>>::new([0x03; INLINE_LEN]);
        let h4 = Inline::<Handle<UnknownBlob>>::new([0x04; INLINE_LEN]);

        let mut left = RetentionRoots::new();
        assert!(left.is_empty());
        left.retain_direct(h3);
        left.retain_direct(h1);
        left.retain_recursive(h4);

        let mut right = RetentionRoots::new();
        right.retain_direct(h2);
        right.retain_direct(h1);
        right.retain_recursive(h2);

        left.union(right);
        assert!(!left.is_empty());

        let direct: Vec<_> = left.direct().collect();
        let recursive: Vec<_> = left.recursive().collect();
        assert_eq!(left.direct().len(), 3);
        assert_eq!(direct, vec![h1, h2, h3]);
        assert_eq!(left.recursive().len(), 2);
        assert_eq!(recursive, vec![h2, h4]);

        let mut same = RetentionRoots::new();
        for h in [h2, h3, h1] {
            same.retain_direct(h);
        }
        for h in [h4, h2] {
            same.retain_recursive(h);
        }
        assert_eq!(left, same);
    }
}
