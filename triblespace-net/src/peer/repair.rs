//! A store whose snapshots repair a corrupt copy where the held sets read it.
//!
//! A pile's index answers presence without reading bytes, so a blob can be
//! resident and still fail validation when it is read. [`PeerSnapshot`]'s
//! reader already treats such a copy like an absent one: it fetches the
//! verified bytes and lands them beside it. The held-set scan reads through
//! the store's own snapshots instead, which only validate, so a corrupt blob
//! and everything above it stay out of the held set until the store is
//! reopened. [`Repairing`] gives that read the same rule, without a change to
//! the scan: wrap the store as `Covered<Repairing<S>>` and its snapshots, which
//! the held sets read, repair.
//!
//! The rule, for one read: bytes that fail validation (the blob is resident
//! and its every copy is corrupt) are fetched, verified on the wire against
//! the handle, landed beside the corrupt copy, and read back from the store.
//! A blob that is not resident is never fetched: absence stays absence.
//!
//! Only a peer's held-set thread repairs ([`Peer::set_replication`] installs
//! the repair there), and it is the only thread that reads for the held sets:
//! a store snapshot reads no blob for them, it only queues work for that
//! thread, which judges proofs (reading collection descriptors) and computes
//! closures. Every other thread reads exactly as the inner store does: the
//! serving publication (which a peer's snapshot rebuilds after it releases
//! the store mutex, reading descriptors, configuration and capability
//! definitions) and ordinary readers read through the same snapshot type,
//! some with the store mutex held or inside an async runtime, where landing a
//! repair would take that mutex again or block the runtime on the network.
//! The held-set thread holds neither the store mutex nor the held index while
//! it reads, and nothing waits for it.
//!
//! Each thread tries each handle at most once: a blob no neighbour holds costs
//! one fetch, not one per closure that reaches it.
//!
//! Bounds and lifetimes: the attempt memo records a handle before its fetch,
//! so a failed attempt also counts, once per held-set thread, and a held-index
//! reset does not clear it. The interactive fetch deadline bounds the network
//! wait only, not the store mutex, the put or the read-back. After
//! [`Peer::shutdown_and_join`] the store stays, so a repair already fetched can
//! still land; it is not published to the latest cell, which is closed by then.
//!
//! [`Peer::shutdown_and_join`]: super::Peer::shutdown_and_join
//!
//! [`PeerSnapshot`]: super::PeerSnapshot
//! [`Peer::set_replication`]: super::Peer::set_replication

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::ops::{Deref, DerefMut};

use anybytes::Bytes;
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::blob::{Blob, BlobEncoding, IntoBlob, TryFromBlob};
use triblespace_core::capability::{CapabilityProof, CapabilityProofId};
use triblespace_core::collection::covered::RecordDelta;
use triblespace_core::collection::{
    CollectionHandle, CollectionRead, CollectionRecord, CollectionRecordSelector,
    CollectionRecordView, CollectionStore, RecordViewChanges,
};
use triblespace_core::inline::encodings::hash::Handle;
use triblespace_core::inline::{Inline, InlineEncoding};
use triblespace_core::patch::{Entry, IdentitySchema, PATCH};
use triblespace_core::repo::{
    BlobChildren, BlobInfo, BlobMetadata, BlobStoreGet, BlobStoreKeep, BlobStoreList,
    BlobStoreMeta, BlobStorePut, CapabilityProofRead, CapabilityProofStore, PinSnapshot,
    PinSnapshotSource, SnapshotSource, SnapshotStep, StorageClose, StorageFlush, StoreChanges,
    StoreDependencies, StoreSnapshot, WantRead, WantRequest, WantStore,
};

use crate::protocol::RawHash;

/// Fetch a verified copy of a blob, land it, and return its bytes as the
/// store now holds them; `None` when that did not happen.
type Fetch = Box<dyn FnMut(RawHash) -> Option<Bytes>>;

/// The repair one thread may make, and the handles it has tried.
pub(super) struct Repair {
    fetch: Fetch,
    tried: PATCH<32, IdentitySchema, ()>,
}

thread_local! {
    /// Set only on a peer's held-set thread, for the thread's life. Taken
    /// out while a repair runs, so nothing the repair calls repairs again.
    static REPAIR: RefCell<Option<Repair>> = const { RefCell::new(None) };
}

impl Repair {
    /// Let this thread repair through `fetch` from now on.
    pub(super) fn install(fetch: impl FnMut(RawHash) -> Option<Bytes> + 'static) {
        REPAIR.with(|repair| {
            *repair.borrow_mut() = Some(Repair {
                fetch: Box::new(fetch),
                tried: PATCH::new(),
            })
        });
    }
}

/// Whether this thread may repair a read now.
fn may_repair() -> bool {
    REPAIR.with(|repair| repair.borrow().is_some())
}

/// Repair `handle`, unless this thread may not or already tried it.
fn repair(handle: RawHash) -> Option<Bytes> {
    let mut repair = REPAIR.with(|repair| repair.borrow_mut().take())?;
    let bytes = if repair.tried.get(&handle).is_some() {
        None
    } else {
        repair.tried.insert(&Entry::new(&handle));
        (repair.fetch)(handle)
    };
    REPAIR.with(|slot| *slot.borrow_mut() = Some(repair));
    bytes
}

/// A store whose snapshots repair corrupt blobs on a peer's held-set thread
/// (see the [module documentation](self)). Every store operation is the
/// inner store's; so is every snapshot read but a blob read that fails
/// validation there.
#[derive(Debug, Default)]
pub struct Repairing<S>(S);

impl<S> Repairing<S> {
    pub fn new(inner: S) -> Self {
        Self(inner)
    }

    pub fn into_inner(self) -> S {
        self.0
    }
}

impl<S> Deref for Repairing<S> {
    type Target = S;

    fn deref(&self) -> &S {
        &self.0
    }
}

impl<S> DerefMut for Repairing<S> {
    fn deref_mut(&mut self) -> &mut S {
        &mut self.0
    }
}

/// One observation of a [`Repairing`] store: the inner store's.
#[derive(Clone, Debug)]
pub struct RepairingSnapshot<T>(T);

impl<T> RepairingSnapshot<T> {
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for RepairingSnapshot<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<S: SnapshotSource> SnapshotSource for Repairing<S> {
    type Snapshot = RepairingSnapshot<S::Snapshot>;
    type SnapshotError = S::SnapshotError;

    fn snapshot(&mut self) -> Result<Self::Snapshot, Self::SnapshotError> {
        self.0.snapshot().map(RepairingSnapshot)
    }
}

/// A climb over a repairing store steps the inner store.
impl<S: SnapshotStep> SnapshotStep for Repairing<S> {
    fn snapshot_step(
        &mut self,
        budget: triblespace_core::budget::Budget,
    ) -> Result<(Self::Snapshot, triblespace_core::budget::Progress), Self::SnapshotError> {
        let (snapshot, progress) = self.0.snapshot_step(budget)?;
        Ok((RepairingSnapshot(snapshot), progress))
    }
}

impl<S: BlobStorePut> BlobStorePut for Repairing<S> {
    type PutError = S::PutError;

    fn put<E, T>(&mut self, item: T) -> Result<Inline<Handle<E>>, Self::PutError>
    where
        E: BlobEncoding + 'static,
        T: IntoBlob<E>,
        Handle<E>: InlineEncoding,
    {
        self.0.put(item)
    }
}

impl<S: BlobStoreKeep> BlobStoreKeep for Repairing<S> {
    fn keep<I>(&mut self, handles: I)
    where
        I: IntoIterator<Item = Inline<Handle<UnknownBlob>>>,
    {
        self.0.keep(handles)
    }
}

impl<S: CollectionStore> CollectionStore for Repairing<S> {
    type InsertError = S::InsertError;

    fn insert(&mut self, record: CollectionRecord) -> Result<(), Self::InsertError> {
        self.0.insert(record)
    }
}

impl<S: CapabilityProofStore> CapabilityProofStore for Repairing<S> {
    type InsertError = S::InsertError;

    fn insert_proof(&mut self, proof: CapabilityProof) -> Result<(), Self::InsertError> {
        self.0.insert_proof(proof)
    }
}

impl<S: triblespace_core::repo::KeyedProofStore> triblespace_core::repo::KeyedProofStore
    for Repairing<S>
{
    type KeyedInsertError = S::KeyedInsertError;

    fn insert_keyed_proof(
        &mut self,
        proof: &triblespace_core::capability::keyed::KeyedCapabilityProof,
    ) -> Result<(), Self::KeyedInsertError> {
        self.0.insert_keyed_proof(proof)
    }
}

impl<S: triblespace_core::repo::KeyedCommitStore> triblespace_core::repo::KeyedCommitStore
    for Repairing<S>
{
    type KeyedCommitInsertError = S::KeyedCommitInsertError;

    fn insert_keyed_foundation(
        &mut self,
        claim: &triblespace_core::collection::KeyedFoundation,
    ) -> Result<(), Self::KeyedCommitInsertError> {
        self.0.insert_keyed_foundation(claim)
    }
}

impl<S: WantStore> WantStore for Repairing<S> {
    type WantError = S::WantError;

    fn want(&mut self, request: WantRequest) -> Result<(), Self::WantError> {
        self.0.want(request)
    }
}

impl<S: StorageFlush> StorageFlush for Repairing<S> {
    type Error = S::Error;

    fn flush(&mut self) -> Result<(), Self::Error> {
        self.0.flush()
    }
}

impl<S: StorageClose> StorageClose for Repairing<S> {
    type Error = S::Error;

    fn close(self) -> Result<(), Self::Error> {
        self.0.close()
    }
}

impl<S: PinSnapshotSource> PinSnapshotSource for Repairing<S> {
    type PinSnapshotError = S::PinSnapshotError;

    fn snapshot_pin_heads(&mut self) -> Result<PinSnapshot, Self::PinSnapshotError> {
        self.0.snapshot_pin_heads()
    }
}

impl<T> RepairingSnapshot<T>
where
    T: BlobStoreList + BlobStoreMeta,
{
    /// Resident, and no copy validates: the rule `PeerSnapshot`'s reader
    /// applies. A blob that reads but fails to decode is not corrupt.
    fn corrupt(&self, handle: Inline<Handle<UnknownBlob>>) -> bool {
        self.0.contains_blob(handle).unwrap_or(false) && matches!(self.0.metadata(handle), Ok(None))
    }
}

impl<T> BlobStoreGet for RepairingSnapshot<T>
where
    T: BlobStoreGet + BlobStoreList + BlobStoreMeta,
{
    type GetError<E: std::error::Error + Send + Sync + 'static> = T::GetError<E>;

    /// The inner read. On the held-set thread, a blob whose every copy fails
    /// validation is repaired instead, and the repaired bytes are decoded.
    /// When repair is not possible, or the repaired bytes do not decode, the
    /// inner read's error stands.
    fn get<V, E>(
        &self,
        handle: Inline<Handle<E>>,
    ) -> Result<V, Self::GetError<<V as TryFromBlob<E>>::Error>>
    where
        E: BlobEncoding + 'static,
        V: TryFromBlob<E>,
        Handle<E>: InlineEncoding,
    {
        let error = match self.0.get::<V, E>(handle) {
            Ok(value) => return Ok(value),
            Err(error) => error,
        };
        if !may_repair() || !self.corrupt(Inline::new(handle.raw)) {
            return Err(error);
        }
        let Some(bytes) = repair(handle.raw) else {
            return Err(error);
        };
        // Verified against `handle` on the wire and read back from the store.
        Blob::<E>::with_handle(bytes, handle)
            .try_from_blob()
            .map_err(|_| error)
    }
}

impl<T: StoreSnapshot> StoreSnapshot for RepairingSnapshot<T> {
    fn changes_since(&self, previous: &Self) -> StoreChanges {
        self.0.changes_since(&previous.0)
    }

    fn changes_for(&self, previous: &Self, dependencies: &StoreDependencies) -> StoreChanges {
        self.0.changes_for(&previous.0, dependencies)
    }
}

impl<T: RecordDelta> RecordDelta for RepairingSnapshot<T> {
    fn for_each_record_since(&self, since: Option<&Self>, each: &mut dyn FnMut(&CollectionRecord)) {
        self.0
            .for_each_record_since(since.map(|since| &since.0), each)
    }

    fn keyed_replay_collections(
        &self,
        before: Option<&Self>,
    ) -> Vec<triblespace_core::collection::CollectionHandle> {
        self.0
            .keyed_replay_collections(before.map(|before| &before.0))
    }

    fn keyed_record_collections(
        &self,
        before: &Self,
    ) -> Option<Vec<triblespace_core::collection::CollectionHandle>> {
        self.0.keyed_record_collections(&before.0)
    }

    fn keyed_seed_record_collections(
        &self,
        before: &Self,
    ) -> Option<Vec<triblespace_core::collection::CollectionHandle>> {
        self.0.keyed_seed_record_collections(&before.0)
    }

    fn keyed_replay_evidence(
        &self,
        collection: triblespace_core::collection::CollectionHandle,
    ) -> Result<triblespace_core::collection::covered::KeyedReplayEvidence, Self::RecordsError>
    {
        self.0.keyed_replay_evidence(collection)
    }

    fn keyed_seed_evidence(
        &self,
        collection: triblespace_core::collection::CollectionHandle,
    ) -> Result<triblespace_core::collection::covered::KeyedSeedEvidence, Self::RecordsError> {
        self.0.keyed_seed_evidence(collection)
    }

    fn keyed_replay_delta(
        &self,
        before: &Self,
        collection: triblespace_core::collection::CollectionHandle,
    ) -> Option<
        Result<triblespace_core::collection::covered::KeyedReplayEvidence, Self::RecordsError>,
    > {
        self.0.keyed_replay_delta(&before.0, collection)
    }

    fn keyed_seed_delta(
        &self,
        before: &Self,
        collection: triblespace_core::collection::CollectionHandle,
    ) -> Option<
        Result<triblespace_core::collection::covered::KeyedSeedEvidence, Self::RecordsError>,
    > {
        self.0.keyed_seed_delta(&before.0, collection)
    }

    fn keyed_proofs_for(
        &self,
        collection: triblespace_core::collection::CollectionHandle,
    ) -> Option<
        Result<Vec<triblespace_core::capability::keyed::KeyedCapabilityProof>, Self::RecordsError>,
    > {
        self.0.keyed_proofs_for(collection)
    }

    fn changed_blob_handles(&self, before: &Self) -> Option<Vec<[u8; 32]>> {
        self.0.changed_blob_handles(&before.0)
    }

    fn legacy_proofs_changed(&self, before: &Self) -> Option<bool> {
        self.0.legacy_proofs_changed(&before.0)
    }

    fn keyed_collection_records_changed(
        &self,
        before: &Self,
        collection: triblespace_core::collection::CollectionHandle,
    ) -> Option<bool> {
        self.0
            .keyed_collection_records_changed(&before.0, collection)
    }

    fn blobs_monotone_since(&self, before: &Self) -> bool {
        self.0.blobs_monotone_since(&before.0)
    }
}

impl<T: BlobStoreList> BlobStoreList for RepairingSnapshot<T> {
    type Iter<'a>
        = T::Iter<'a>
    where
        Self: 'a;
    type Err = T::Err;

    fn blob_locators(
        &self,
    ) -> Result<triblespace_core::blob::locator::BlobLocatorIndex, Self::Err> {
        self.0.blob_locators()
    }

    fn find_blob(&self, locator: [u8; 32]) -> Result<Option<[u8; 32]>, Self::Err> {
        self.0.find_blob(locator)
    }

    fn find_blobs(&self, locators: &[[u8; 32]]) -> Result<Vec<Option<[u8; 32]>>, Self::Err> {
        self.0.find_blobs(locators)
    }

    fn blobs<'a>(&'a self) -> Self::Iter<'a> {
        self.0.blobs()
    }

    fn contains_blob<E>(&self, handle: Inline<Handle<E>>) -> Result<bool, Self::Err>
    where
        E: BlobEncoding + 'static,
        Handle<E>: InlineEncoding,
    {
        self.0.contains_blob(handle)
    }

    fn blob_info<E>(&self, handle: Inline<Handle<E>>) -> Result<Option<BlobInfo>, Self::Err>
    where
        E: BlobEncoding + 'static,
        Handle<E>: InlineEncoding,
    {
        self.0.blob_info(handle)
    }

    fn blobs_diff<'a>(&'a self, old: &Self) -> Self::Iter<'a> {
        self.0.blobs_diff(&old.0)
    }
}

impl<T: BlobStoreMeta> BlobStoreMeta for RepairingSnapshot<T> {
    type MetaError = T::MetaError;

    fn metadata<E>(
        &self,
        handle: Inline<Handle<E>>,
    ) -> Result<Option<BlobMetadata>, Self::MetaError>
    where
        E: BlobEncoding + 'static,
        Handle<E>: InlineEncoding,
    {
        self.0.metadata(handle)
    }

    fn resident(
        &self,
        handles: &PATCH<32, IdentitySchema, ()>,
    ) -> Result<PATCH<32, IdentitySchema, ()>, Self::MetaError> {
        self.0.resident(handles)
    }
}

/// The inner store's children: a walk outside the held sets never repairs.
impl<T> BlobChildren for RepairingSnapshot<T>
where
    T: BlobChildren + BlobStoreList + BlobStoreMeta,
{
    fn children(&self, handle: Inline<Handle<UnknownBlob>>) -> Vec<Inline<Handle<UnknownBlob>>> {
        self.0.children(handle)
    }
}

impl<T: CollectionRead> CollectionRead for RepairingSnapshot<T> {
    type RecordsError = T::RecordsError;
    type RecordIter<'a>
        = T::RecordIter<'a>
    where
        Self: 'a;

    fn records<'a>(&'a self) -> Result<Self::RecordIter<'a>, Self::RecordsError> {
        self.0.records()
    }

    fn collections(&self) -> Result<Vec<CollectionHandle>, Self::RecordsError> {
        self.0.collections()
    }

    fn select_records(
        &self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<Vec<CollectionRecord>, Self::RecordsError> {
        self.0.select_records(selectors)
    }

    fn select_record_views(
        &self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<Vec<CollectionRecordView>, Self::RecordsError> {
        self.0.select_record_views(selectors)
    }

    fn select_record_view_changes(
        &self,
        previous: &Self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<RecordViewChanges, Self::RecordsError> {
        self.0.select_record_view_changes(&previous.0, selectors)
    }

    fn select_record_changes(
        &self,
        previous: &Self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<(Vec<CollectionRecord>, Vec<CollectionRecord>), Self::RecordsError> {
        self.0.select_record_changes(&previous.0, selectors)
    }
}

impl<T: CapabilityProofRead> CapabilityProofRead for RepairingSnapshot<T> {
    type ProofsError = T::ProofsError;
    type ProofIter<'a>
        = T::ProofIter<'a>
    where
        Self: 'a;

    fn proofs<'a>(&'a self) -> Result<Self::ProofIter<'a>, Self::ProofsError> {
        self.0.proofs()
    }

    fn proof(&self, id: CapabilityProofId) -> Result<Option<CapabilityProof>, Self::ProofsError> {
        self.0.proof(id)
    }
}

impl<T: triblespace_core::repo::KeyedProofRead> triblespace_core::repo::KeyedProofRead
    for RepairingSnapshot<T>
{
    type KeyedProofsError = T::KeyedProofsError;

    fn keyed_proofs(
        &self,
        resource: triblespace_core::capability::CapabilityResource,
    ) -> Result<
        Vec<triblespace_core::capability::keyed::KeyedCapabilityProof>,
        Self::KeyedProofsError,
    > {
        self.0.keyed_proofs(resource)
    }

    fn keyed_proof_resources(
        &self,
    ) -> Result<Vec<triblespace_core::capability::CapabilityResource>, Self::KeyedProofsError> {
        self.0.keyed_proof_resources()
    }
}

impl<T: triblespace_core::repo::KeyedCommitRead> triblespace_core::repo::KeyedCommitRead
    for RepairingSnapshot<T>
{
    type KeyedCommitsError = T::KeyedCommitsError;

    fn keyed_foundations(
        &self,
        collection: triblespace_core::collection::CollectionHandle,
    ) -> Result<Vec<triblespace_core::collection::KeyedFoundation>, Self::KeyedCommitsError> {
        self.0.keyed_foundations(collection)
    }

    fn keyed_foundation_changes(
        &self,
        previous: &Self,
        collection: triblespace_core::collection::CollectionHandle,
    ) -> Result<triblespace_core::repo::KeyedFoundationChanges, Self::KeyedCommitsError> {
        self.0.keyed_foundation_changes(&previous.0, collection)
    }

    fn keyed_foundation_collections(
        &self,
    ) -> Result<Vec<triblespace_core::collection::CollectionHandle>, Self::KeyedCommitsError> {
        self.0.keyed_foundation_collections()
    }
}

impl<T: WantRead> WantRead for RepairingSnapshot<T> {
    type WantsError = T::WantsError;
    type WantIter<'a>
        = T::WantIter<'a>
    where
        Self: 'a;

    fn wants<'a>(&'a self) -> Result<Self::WantIter<'a>, Self::WantsError> {
        self.0.wants()
    }
}

#[cfg(test)]
mod tests;
