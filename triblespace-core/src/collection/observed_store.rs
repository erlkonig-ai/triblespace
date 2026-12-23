//! A transparent reader or active store which records its raw lookup interests.
//!
//! Misses and errors are dependencies too: a later exact record or physical
//! blob occurrence can change their answers. The tracker retains no payloads,
//! decoded values, or admission results. Clones share it so reads performed
//! while interpreting an already attached view remain part of that observation.
//! Snapshots and acquisitions of an observed active store share the same tracker.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use crate::blob::encodings::UnknownBlob;
use crate::patch::{IdentitySchema, PATCH};
use crate::blob::{BlobEncoding, IntoBlob, TryFromBlob};
use crate::capability::keyed::KeyedCapabilityProof;
use crate::capability::{CapabilityProof, CapabilityProofId, CapabilityResource};
use crate::inline::encodings::hash::Handle;
use crate::inline::{Inline, InlineEncoding};
use crate::repo::async_store::{AsyncBlobStoreAcquire, AsyncBlobStoreGet};
use crate::repo::{
    BlobInfo, BlobMetadata, BlobStoreGet, BlobStoreList, BlobStoreMeta, BlobStorePut,
    CapabilityProofRead, CapabilityProofStore, KeyedProofRead, KeyedProofStore, SnapshotSource,
    StoreChanges, StoreDependencies, StoreSnapshot, WantRead,
};

use super::coverage::CoverageIndex;
use super::{
    CollectionHandle, CollectionRead, CollectionRecord, CollectionRecordSelector, CollectionStore,
    CoverageRead,
};

/// One read-set, shareable between every reader that should charge its
/// consultations to the same observation.
pub type DependencyTracker = Arc<Mutex<StoreDependencies>>;

/// Opt-in raw read-set observation without retaining interpreted results.
///
/// Reads, including misses and errors, accumulate across clones and snapshots.
/// Active writes forward unchanged; acquisitions record their exact handle
/// before forwarding. Drop the observer after an operation to bound this set,
/// and compare later snapshots with [`StoreSnapshot::changes_for`].
///
/// Provider availability and deadlines are not stored dependencies. A network
/// caller still owns its retry policy; this adapter performs no retries or WANT
/// publication of its own.
#[derive(Clone)]
pub struct ObservedStore<R> {
    inner: R,
    tracker: DependencyTracker,
}

impl<R> ObservedStore<R> {
    /// Start a fresh observation around a reader or an active store.
    pub fn new(inner: R) -> Self {
        Self::with_tracker(inner, Arc::new(Mutex::new(StoreDependencies::default())))
    }

    /// Read through `inner`, recording into a read-set another reader may
    /// share -- so that payloads an observation renders from a later snapshot
    /// still count as that observation's dependencies.
    pub fn with_tracker(inner: R, tracker: DependencyTracker) -> Self {
        Self { inner, tracker }
    }

    pub(crate) fn inner(&self) -> &R {
        &self.inner
    }

    /// Copy the raw interests collected so far, including failed lookups.
    pub fn dependencies(&self) -> StoreDependencies {
        self.tracker
            .lock()
            .expect("store dependency tracker is not poisoned")
            .clone()
    }

    /// Recover the wrapped reader or store without changing it.
    pub fn into_inner(self) -> R {
        self.inner
    }

    pub fn tracker(&self) -> DependencyTracker {
        Arc::clone(&self.tracker)
    }

    fn observe_blob<S>(&self, handle: Inline<Handle<S>>)
    where
        S: BlobEncoding,
        Handle<S>: InlineEncoding,
    {
        self.tracker
            .lock()
            .expect("store dependency tracker is not poisoned")
            .blobs
            .insert(Handle::<S>::to_hash(handle));
    }
}

impl<S: SnapshotSource> SnapshotSource for ObservedStore<S> {
    type Snapshot = ObservedStore<S::Snapshot>;
    type SnapshotError = S::SnapshotError;

    fn snapshot(&mut self) -> Result<Self::Snapshot, Self::SnapshotError> {
        let snapshot = self.inner.snapshot()?;
        Ok(Self::Snapshot::with_tracker(snapshot, self.tracker()))
    }
}

impl<S: BlobStorePut> BlobStorePut for ObservedStore<S> {
    type PutError = S::PutError;

    fn put<E, T>(&mut self, item: T) -> Result<Inline<Handle<E>>, Self::PutError>
    where
        E: BlobEncoding + 'static,
        T: IntoBlob<E>,
        Handle<E>: InlineEncoding,
    {
        self.inner.put(item)
    }
}

impl<S: CollectionStore> CollectionStore for ObservedStore<S> {
    type InsertError = S::InsertError;

    fn insert(&mut self, record: CollectionRecord) -> Result<(), Self::InsertError> {
        self.inner.insert(record)
    }
}

impl<S: CapabilityProofStore> CapabilityProofStore for ObservedStore<S> {
    type InsertError = S::InsertError;

    fn insert_proof(&mut self, proof: CapabilityProof) -> Result<(), Self::InsertError> {
        self.inner.insert_proof(proof)
    }
}

impl<S: KeyedProofStore> KeyedProofStore for ObservedStore<S> {
    type KeyedInsertError = S::KeyedInsertError;

    fn insert_keyed_proof(
        &mut self,
        proof: &KeyedCapabilityProof,
    ) -> Result<(), Self::KeyedInsertError> {
        self.inner.insert_keyed_proof(proof)
    }
}

impl<S: crate::repo::KeyedCommitStore> crate::repo::KeyedCommitStore for ObservedStore<S> {
    type KeyedCommitInsertError = S::KeyedCommitInsertError;

    fn insert_keyed_foundation(
        &mut self,
        claim: &super::KeyedFoundation,
    ) -> Result<(), Self::KeyedCommitInsertError> {
        self.inner.insert_keyed_foundation(claim)
    }
}

impl<S: crate::repo::KeyedAttachStore> crate::repo::KeyedAttachStore for ObservedStore<S> {
    type KeyedAttachError = S::KeyedAttachError;

    fn attach_keyed(
        &mut self,
        signer: &crate::signing::Signer,
        attached: super::CollectionHandle,
        node: super::CollectionData,
        attachment: super::CollectionData,
    ) -> Result<super::KeyedAttach, Self::KeyedAttachError> {
        self.inner.attach_keyed(signer, attached, node, attachment)
    }
}

impl<S: crate::repo::KeyedMergeStore> crate::repo::KeyedMergeStore for ObservedStore<S> {
    type KeyedMergeError = S::KeyedMergeError;

    fn merge_keyed(
        &mut self,
        signer: &crate::signing::Signer,
        collection: super::CollectionHandle,
        inputs: [super::CollectionData; super::MERGE_INPUTS],
        result: super::CollectionData,
    ) -> Result<super::KeyedMerge, Self::KeyedMergeError> {
        self.inner.merge_keyed(signer, collection, inputs, result)
    }
}

impl<S: AsyncBlobStoreGet> AsyncBlobStoreGet for ObservedStore<S> {
    type GetError<E: std::error::Error + Send + Sync + 'static> = S::GetError<E>;

    fn get<T, B>(
        &self,
        handle: Inline<Handle<B>>,
    ) -> impl std::future::Future<Output = Result<T, Self::GetError<<T as TryFromBlob<B>>::Error>>> + Send
    where
        B: BlobEncoding + 'static,
        T: TryFromBlob<B>,
        Handle<B>: InlineEncoding,
    {
        self.observe_blob(handle);
        self.inner.get(handle)
    }
}

impl<S: AsyncBlobStoreAcquire> AsyncBlobStoreAcquire for ObservedStore<S> {
    type AcquireError = S::AcquireError;

    fn acquire(
        &mut self,
        handle: Inline<Handle<UnknownBlob>>,
    ) -> impl std::future::Future<Output = Result<Option<anybytes::Bytes>, Self::AcquireError>> + Send
    {
        self.observe_blob(handle);
        self.inner.acquire(handle)
    }

    fn acquires_remotely(&self) -> bool {
        self.inner.acquires_remotely()
    }

    fn explain_miss(
        &self,
        handle: crate::inline::Inline<crate::inline::encodings::hash::Handle<crate::blob::encodings::UnknownBlob>>,
    ) -> Option<String> {
        self.inner.explain_miss(handle)
    }
}

impl<R: StoreSnapshot> StoreSnapshot for ObservedStore<R> {
    fn changes_since(&self, previous: &Self) -> StoreChanges {
        self.inner.changes_since(&previous.inner)
    }

    fn changes_for(&self, previous: &Self, dependencies: &StoreDependencies) -> StoreChanges {
        self.inner.changes_for(&previous.inner, dependencies)
    }
}

impl<R: BlobStoreGet> BlobStoreGet for ObservedStore<R> {
    type GetError<E: std::error::Error + Send + Sync + 'static> = R::GetError<E>;

    fn get<T, S>(
        &self,
        handle: Inline<Handle<S>>,
    ) -> Result<T, Self::GetError<<T as TryFromBlob<S>>::Error>>
    where
        S: BlobEncoding + 'static,
        T: TryFromBlob<S>,
        Handle<S>: InlineEncoding,
    {
        self.observe_blob(handle);
        self.inner.get(handle)
    }
}

impl<R: BlobStoreList> BlobStoreList for ObservedStore<R> {
    type Iter<'a>
        = R::Iter<'a>
    where
        Self: 'a;
    type Err = R::Err;

    fn blob_locators(&self) -> Result<crate::blob::locator::BlobLocatorIndex, Self::Err> {
        self.tracker
            .lock()
            .expect("store dependency tracker is not poisoned")
            .all_blobs = true;
        self.inner.blob_locators()
    }

    fn find_blob(&self, locator: [u8; 32]) -> Result<Option<[u8; 32]>, Self::Err> {
        self.tracker
            .lock()
            .expect("store dependency tracker is not poisoned")
            .locators
            .insert(super::SourceLocator::from_raw(locator));
        self.inner.find_blob(locator)
    }

    fn find_blobs(&self, locators: &[[u8; 32]]) -> Result<Vec<Option<[u8; 32]>>, Self::Err> {
        {
            let mut tracker = self
                .tracker
                .lock()
                .expect("store dependency tracker is not poisoned");
            for locator in locators {
                tracker
                    .locators
                    .insert(super::SourceLocator::from_raw(*locator));
            }
        }
        self.inner.find_blobs(locators)
    }

    fn blobs<'a>(&'a self) -> Self::Iter<'a> {
        self.tracker
            .lock()
            .expect("store dependency tracker is not poisoned")
            .all_blobs = true;
        self.inner.blobs()
    }

    fn contains_blob<S>(&self, handle: Inline<Handle<S>>) -> Result<bool, Self::Err>
    where
        S: BlobEncoding + 'static,
        Handle<S>: InlineEncoding,
    {
        self.observe_blob(handle);
        self.inner.contains_blob(handle)
    }

    fn blob_info<S>(&self, handle: Inline<Handle<S>>) -> Result<Option<BlobInfo>, Self::Err>
    where
        S: BlobEncoding + 'static,
        Handle<S>: InlineEncoding,
    {
        self.observe_blob(handle);
        self.inner.blob_info(handle)
    }

    fn blobs_diff<'a>(&'a self, old: &Self) -> Self::Iter<'a> {
        self.tracker
            .lock()
            .expect("store dependency tracker is not poisoned")
            .all_blobs = true;
        self.inner.blobs_diff(&old.inner)
    }
}

impl<R: BlobStoreMeta> BlobStoreMeta for ObservedStore<R> {
    type MetaError = R::MetaError;

    fn metadata<S>(
        &self,
        handle: Inline<Handle<S>>,
    ) -> Result<Option<BlobMetadata>, Self::MetaError>
    where
        S: BlobEncoding + 'static,
        Handle<S>: InlineEncoding,
    {
        self.observe_blob(handle);
        self.inner.metadata(handle)
    }

    fn resident(
        &self,
        handles: &PATCH<32, IdentitySchema, ()>,
    ) -> Result<PATCH<32, IdentitySchema, ()>, Self::MetaError> {
        // Every handle asked about is a dependency, present or not: the
        // absent ones are what a later arrival changes.
        self.tracker
            .lock()
            .expect("store dependency tracker is not poisoned")
            .blobs
            .union_patch(handles.clone());
        self.inner.resident(handles)
    }
}

impl<R: CoverageRead> CoverageRead for ObservedStore<R> {
    /// Hand out the inner store's coverage and depend on the lineage rather
    /// than on everything.
    ///
    /// The dependency is a handful of `Collection` selectors, not
    /// `all_records`: the fold propagates only along a lineage, so a row the
    /// caller may consult changes only when a record arrives in one of the
    /// collections it named. Dropping the dependency entirely instead makes
    /// an observation miss the arrival that completes its own support,
    /// because a resolution selects its target and source but not the
    /// foundation the completing COMMIT lands in.
    fn index(
        &self,
        lineage: &BTreeSet<CollectionHandle>,
    ) -> Result<CoverageIndex, Self::RecordsError> {
        self.tracker
            .lock()
            .expect("store dependency tracker is not poisoned")
            .records
            .extend(lineage.iter().copied().map(CollectionRecordSelector::Collection));
        self.inner.index(lineage)
    }
}

impl<R: CollectionRead> CollectionRead for ObservedStore<R> {
    type RecordsError = R::RecordsError;
    type RecordIter<'a>
        = R::RecordIter<'a>
    where
        Self: 'a;

    fn records<'a>(&'a self) -> Result<Self::RecordIter<'a>, Self::RecordsError> {
        self.tracker
            .lock()
            .expect("store dependency tracker is not poisoned")
            .all_records = true;
        self.inner.records()
    }

    fn collections(&self) -> Result<Vec<CollectionHandle>, Self::RecordsError> {
        // A record naming a collection nobody had named before changes the
        // answer, so the listing depends on every record.
        self.tracker
            .lock()
            .expect("store dependency tracker is not poisoned")
            .all_records = true;
        self.inner.collections()
    }

    fn select_records(
        &self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<Vec<CollectionRecord>, Self::RecordsError> {
        self.tracker
            .lock()
            .expect("store dependency tracker is not poisoned")
            .records
            .extend(selectors.iter().copied());
        self.inner.select_records(selectors)
    }

    fn select_record_views(
        &self, selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<Vec<crate::collection::CollectionRecordView>, Self::RecordsError> {
        self.tracker.lock().expect("store dependency tracker is not poisoned")
            .records.extend(selectors.iter().copied());
        self.inner.select_record_views(selectors)
    }

    fn select_record_view_changes(
        &self, previous: &Self, selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<crate::collection::RecordViewChanges, Self::RecordsError> {
        for tracker in [&self.tracker, &previous.tracker] {
            tracker.lock().expect("store dependency tracker is not poisoned")
                .records.extend(selectors.iter().copied());
        }
        self.inner.select_record_view_changes(&previous.inner, selectors)
    }

    fn select_record_changes(
        &self,
        previous: &Self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<(Vec<CollectionRecord>, Vec<CollectionRecord>), Self::RecordsError> {
        for tracker in [&self.tracker, &previous.tracker] {
            tracker
                .lock()
                .expect("store dependency tracker is not poisoned")
                .records
                .extend(selectors.iter().copied());
        }
        self.inner.select_record_changes(&previous.inner, selectors)
    }
}

impl<R: CapabilityProofRead> CapabilityProofRead for ObservedStore<R> {
    type ProofsError = R::ProofsError;
    type ProofIter<'a>
        = R::ProofIter<'a>
    where
        Self: 'a;

    fn proofs<'a>(&'a self) -> Result<Self::ProofIter<'a>, Self::ProofsError> {
        self.tracker
            .lock()
            .expect("store dependency tracker is not poisoned")
            .capability_proofs = true;
        self.inner.proofs()
    }

    fn proof(&self, id: CapabilityProofId) -> Result<Option<CapabilityProof>, Self::ProofsError> {
        self.tracker
            .lock()
            .expect("store dependency tracker is not poisoned")
            .capability_proofs = true;
        self.inner.proof(id)
    }
}

impl<R: KeyedProofRead> KeyedProofRead for ObservedStore<R> {
    type KeyedProofsError = R::KeyedProofsError;

    fn keyed_proofs(
        &self,
        resource: CapabilityResource,
    ) -> Result<Vec<KeyedCapabilityProof>, Self::KeyedProofsError> {
        self.tracker
            .lock()
            .expect("store dependency tracker is not poisoned")
            .capability_proofs = true;
        self.inner.keyed_proofs(resource)
    }

    fn keyed_proof_resources(&self) -> Result<Vec<CapabilityResource>, Self::KeyedProofsError> {
        self.tracker
            .lock()
            .expect("store dependency tracker is not poisoned")
            .capability_proofs = true;
        self.inner.keyed_proof_resources()
    }
}

// Keyed claims are foundations of their collection: reading them is an
// interest in that collection's foundations, as a selected record read is.
impl<R: crate::repo::KeyedCommitRead> crate::repo::KeyedCommitRead for ObservedStore<R> {
    type KeyedCommitsError = R::KeyedCommitsError;

    fn keyed_foundations(
        &self,
        collection: super::CollectionHandle,
    ) -> Result<Vec<super::KeyedFoundation>, Self::KeyedCommitsError> {
        self.tracker
            .lock()
            .expect("store dependency tracker is not poisoned")
            .records
            .insert(super::CollectionRecordSelector::Foundations(collection));
        self.inner.keyed_foundations(collection)
    }

    fn keyed_foundation_changes(
        &self,
        previous: &Self,
        collection: super::CollectionHandle,
    ) -> Result<crate::repo::KeyedFoundationChanges, Self::KeyedCommitsError> {
        self.tracker
            .lock()
            .expect("store dependency tracker is not poisoned")
            .records
            .insert(super::CollectionRecordSelector::Foundations(collection));
        self.inner
            .keyed_foundation_changes(&previous.inner, collection)
    }

    fn keyed_foundation_collections(
        &self,
    ) -> Result<Vec<super::CollectionHandle>, Self::KeyedCommitsError> {
        self.tracker
            .lock()
            .expect("store dependency tracker is not poisoned")
            .all_records = true;
        self.inner.keyed_foundation_collections()
    }
}

// WANT is not an input to passive collection interpretation. Forward it
// without expanding the observation's blob, record, or authority interests.
impl<R: WantRead> WantRead for ObservedStore<R> {
    type WantsError = R::WantsError;
    type WantIter<'a>
        = R::WantIter<'a>
    where
        Self: 'a;

    fn wants<'a>(&'a self) -> Result<Self::WantIter<'a>, Self::WantsError> {
        self.inner.wants()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn locator_miss_tracks_only_the_matching_resident_arrival() {
        use crate::blob::locator::blob_locator;
        use crate::repo::pile::Pile;
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut store = Pile::open(file.path()).unwrap();
        let expected = blob("locator wanted");
        let handle = expected.get_handle();
        let before = store.snapshot().unwrap();
        let observed = ObservedStore::new(before.clone());
        assert_eq!(
            observed.find_blobs(&[blob_locator(handle.raw)]).unwrap(),
            vec![None]
        );
        let interests = observed.dependencies();
        assert_eq!(interests.locators.len(), 1);
        assert!(!interests.all_blobs);
        assert!(interests.blobs.is_empty());
        store
            .put::<UnknownBlob, _>(blob("unrelated locator"))
            .unwrap();
        let unrelated = store.snapshot().unwrap();
        assert_eq!(
            unrelated.changes_for(&before, &interests),
            StoreChanges::NONE
        );
        store.put::<UnknownBlob, _>(expected).unwrap();
        let arrived = store.snapshot().unwrap();
        assert_eq!(
            arrived.changes_for(&before, &interests),
            StoreChanges::BLOBS
        );
        assert_eq!(
            arrived.find_blob(blob_locator(handle.raw)).unwrap(),
            Some(handle.raw)
        );
        assert_eq!(before.find_blob(blob_locator(handle.raw)).unwrap(), None);
        assert!(arrived
            .blob_locators()
            .unwrap()
            .shares_root(&arrived.clone().blob_locators().unwrap()));
    }

    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use anybytes::Bytes;
    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::blob::encodings::UnknownBlob;
    use crate::blob::Blob;
    use crate::capability::CapabilityResource;
    use crate::collection::{
        empty_metadata_handle, read_capability, AdmissionPolicy, CollectionCommit,
        CollectionPolicy, CollectionStoreExt,
    };
    use crate::repo::memoryrepo::MemoryRepo;
    use crate::repo::{BlobStorePut, DependencySet, SnapshotSource};

    fn blob(text: &str) -> Blob<UnknownBlob> {
        Blob::new(Bytes::from_source(text.as_bytes().to_vec()))
    }

    #[test]
    fn missing_blob_reads_retain_every_exact_interest() {
        let mut store = MemoryRepo::default();
        let observed = ObservedStore::new(store.snapshot().unwrap());
        let handles = ["get", "contains", "info", "metadata"].map(|text| blob(text).get_handle());

        assert!(observed.get::<Blob<UnknownBlob>, _>(handles[0]).is_err());
        assert!(!observed.contains_blob(handles[1]).unwrap());
        assert!(observed.blob_info(handles[2]).unwrap().is_none());
        assert!(observed.metadata(handles[3]).unwrap().is_none());
        assert_eq!(
            observed.dependencies(),
            StoreDependencies {
                blobs: handles
                    .into_iter()
                    .map(Handle::<UnknownBlob>::to_hash)
                    .collect(),
                ..StoreDependencies::default()
            }
        );
    }

    #[test]
    fn clones_and_rebound_readers_share_interests_not_payloads() {
        let mut store = MemoryRepo::default();
        let resident = store.put(blob("resident")).unwrap();
        let absent = blob("absent").get_handle();
        let observed = ObservedStore::new(store.snapshot().unwrap());
        let cloned = observed.clone();
        let rebound = ObservedStore::with_tracker(observed.inner().clone(), observed.tracker());
        assert!(Arc::ptr_eq(&observed.tracker(), &cloned.tracker()));
        assert!(Arc::ptr_eq(&observed.tracker(), &rebound.tracker()));

        let bytes: Bytes = cloned.get(resident).unwrap();
        assert_eq!(bytes.as_ref(), b"resident");
        assert!(!rebound.contains_blob(absent).unwrap());
        let expected = StoreDependencies {
            blobs: [resident, absent]
                .into_iter()
                .map(Handle::<UnknownBlob>::to_hash)
                .collect(),
            ..StoreDependencies::default()
        };
        assert_eq!(observed.dependencies(), expected);
        assert_eq!(cloned.dependencies(), expected);
        assert_eq!(rebound.dependencies(), expected);
        assert!(ObservedStore::new(observed.inner().clone())
            .dependencies()
            .is_empty());
    }

    #[test]
    fn active_writes_forward_and_fresh_snapshots_share_only_read_interests() {
        let key = SigningKey::from_bytes(&[11; 32]);
        let mut store = MemoryRepo::default();
        let collection = store
            .collection(
                "observed active store",
                CollectionPolicy::new(
                    AdmissionPolicy::direct(key.verifying_key()),
                    AdmissionPolicy::direct(key.verifying_key()),
                ),
            )
            .unwrap();
        let mut observed = ObservedStore::new(&mut store);
        let before = observed.snapshot().unwrap();
        let handle = observed.put(blob("active member")).unwrap();
        let record = CollectionRecord::Commit(CollectionCommit::sign(
            &key,
            collection.handle(),
            Handle::<UnknownBlob>::to_hash(handle),
            empty_metadata_handle(),
        ));
        observed.insert(record).unwrap();
        let proof = CapabilityProof::new(
            CapabilityResource::from(collection.handle()),
            &key,
            read_capability(),
            SigningKey::from_bytes(&[12; 32]).verifying_key(),
        );
        observed.insert_proof(proof.clone()).unwrap();
        let after = observed.snapshot().unwrap();
        assert!(observed.dependencies().is_empty(), "writes are not reads");
        assert!(!before.contains_blob(handle).unwrap());
        assert_eq!(
            after.get::<Bytes, _>(handle).unwrap().as_ref(),
            b"active member"
        );
        let produced = BTreeSet::from([CollectionRecordSelector::ProducedMember(
            collection.handle(),
            Handle::<UnknownBlob>::to_hash(handle),
        )]);
        assert!(before.select_records(&produced).unwrap().is_empty());
        assert_eq!(after.select_records(&produced).unwrap(), vec![record]);
        assert!(before.proof(proof.id()).unwrap().is_none());
        assert_eq!(after.proof(proof.id()).unwrap(), Some(proof));
        let expected = StoreDependencies {
            blobs: DependencySet::from([Handle::<UnknownBlob>::to_hash(handle)]),
            records: produced.iter().copied().collect(),
            capability_proofs: true,
            ..StoreDependencies::default()
        };
        assert_eq!(observed.dependencies(), expected);
        assert_eq!(before.dependencies(), expected);
        assert_eq!(after.dependencies(), expected);
        let native = after.into_inner();
        assert_eq!(native.select_records(&produced).unwrap(), vec![record]);
        assert_eq!(
            observed
                .into_inner()
                .snapshot()
                .unwrap()
                .wants()
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    fn acquisition_misses_errors_and_cancelled_futures_retain_exact_interest() {
        struct Acquirer {
            tracker: DependencyTracker,
            calls: Arc<AtomicUsize>,
            fail: bool,
        }

        impl AsyncBlobStoreAcquire for Acquirer {
            type AcquireError = std::io::Error;

            fn acquire(
                &mut self,
                handle: Inline<Handle<UnknownBlob>>,
            ) -> impl std::future::Future<Output = Result<Option<Bytes>, Self::AcquireError>> + Send
            {
                let interests = self
                    .tracker
                    .try_lock()
                    .expect("forward without holding lock");
                assert!(interests
                    .blobs
                    .contains(&Handle::<UnknownBlob>::to_hash(handle)));
                self.calls.fetch_add(1, Ordering::Relaxed);
                std::future::ready(if self.fail {
                    Err(std::io::Error::other("provider failed"))
                } else {
                    Ok(None)
                })
            }
        }

        for fail in [false, true] {
            let calls = Arc::new(AtomicUsize::new(0));
            let tracker = Arc::new(Mutex::new(StoreDependencies::default()));
            let mut observed = ObservedStore::with_tracker(
                Acquirer {
                    tracker: Arc::clone(&tracker),
                    calls: Arc::clone(&calls),
                    fail,
                },
                tracker,
            );
            let handle = blob("absent acquisition").get_handle();
            let result = futures::executor::block_on(observed.acquire(handle));
            if fail {
                assert_eq!(result.unwrap_err().to_string(), "provider failed");
            } else {
                assert!(result.unwrap().is_none());
            }
            let cancelled_handle = blob("cancelled acquisition").get_handle();
            drop(observed.acquire(cancelled_handle));
            assert_eq!(
                calls.load(Ordering::Relaxed),
                2,
                "one forwarding call per request"
            );
            assert_eq!(
                observed.dependencies(),
                StoreDependencies {
                    blobs: [handle, cancelled_handle]
                        .into_iter()
                        .map(Handle::<UnknownBlob>::to_hash)
                        .collect(),
                    ..StoreDependencies::default()
                }
            );
        }
    }

    #[test]
    fn missing_record_and_selected_routes_do_not_become_whole_record_reads() {
        let mut store = MemoryRepo::default();
        let key = SigningKey::from_bytes(&[7; 32]);
        let policy = CollectionPolicy::new(
            AdmissionPolicy::direct(key.verifying_key()),
            AdmissionPolicy::direct(key.verifying_key()),
        );
        let collection = store.collection("observed missing record", policy).unwrap();
        let unpublished = Handle::<UnknownBlob>::to_hash(blob("unpublished member").get_handle());
        let observed = ObservedStore::new(store.snapshot().unwrap());
        let produced = BTreeSet::from([CollectionRecordSelector::ProducedMember(
            collection.handle(),
            unpublished,
        )]);
        let selectors = BTreeSet::from([CollectionRecordSelector::Collection(collection.handle())]);

        assert!(observed.select_records(&produced).unwrap().is_empty());
        assert!(observed.select_records(&selectors).unwrap().is_empty());
        assert!(observed
            .select_records(&BTreeSet::new())
            .unwrap()
            .is_empty());
        assert_eq!(
            observed.dependencies(),
            StoreDependencies {
                records: DependencySet::from([
                    CollectionRecordSelector::Collection(collection.handle()),
                    CollectionRecordSelector::ProducedMember(collection.handle(), unpublished),
                ]),
                ..StoreDependencies::default()
            }
        );

        let proof = CapabilityProof::new(
            CapabilityResource::from(collection.handle()),
            &key,
            read_capability(),
            SigningKey::from_bytes(&[8; 32]).verifying_key(),
        );
        assert!(observed.proof(proof.id()).unwrap().is_none());
        assert!(observed.dependencies().capability_proofs);
        assert!(!observed.dependencies().all_records);
    }

    #[test]
    fn selected_record_changes_track_both_observations_without_global_reads() {
        use crate::collection::CollectionStore;

        let mut store = MemoryRepo::default();
        let before = ObservedStore::new(store.snapshot().unwrap());
        let collection = crate::collection::CollectionHandle::new([73; 32]);
        let record = CollectionRecord::Commit(CollectionCommit::sign(
            &SigningKey::from_bytes(&[7; 32]),
            collection,
            crate::collection::CollectionData::new([74; 32]),
            empty_metadata_handle(),
        ));
        store.insert(record).unwrap();
        let after = ObservedStore::new(store.snapshot().unwrap());
        let selectors = BTreeSet::from([CollectionRecordSelector::Collection(collection)]);
        assert_eq!(
            after.select_record_changes(&before, &selectors).unwrap(),
            (vec![record], vec![]),
        );
        for observed in [&before, &after] {
            assert_eq!(
                observed.dependencies(),
                StoreDependencies {
                    records: selectors.iter().copied().collect(),
                    ..StoreDependencies::default()
                }
            );
        }
    }

    #[test]
    fn enumerations_mark_whole_components_but_wants_do_not() {
        let mut store = MemoryRepo::default();
        let before = store.snapshot().unwrap();
        let handle = store.put(blob("new member")).unwrap();
        let after = store.snapshot().unwrap();

        let listed = ObservedStore::new(after.clone());
        assert_eq!(listed.blobs().count(), 1);
        assert_eq!(
            listed.dependencies(),
            StoreDependencies {
                all_blobs: true,
                ..StoreDependencies::default()
            }
        );

        let delta = ObservedStore::new(after.clone());
        let old = ObservedStore::new(before);
        let new: Vec<_> = delta.blobs_diff(&old).map(Result::unwrap).collect();
        assert_eq!(new.len(), 1);
        assert_eq!(new[0].handle, handle);
        assert!(delta.dependencies().all_blobs);
        assert!(old.dependencies().is_empty());

        let records = ObservedStore::new(after.clone());
        assert_eq!(records.records().unwrap().count(), 0);
        assert_eq!(
            records.dependencies(),
            StoreDependencies {
                all_records: true,
                ..StoreDependencies::default()
            }
        );

        let proofs = ObservedStore::new(after.clone());
        assert_eq!(proofs.proofs().unwrap().count(), 0);
        assert_eq!(
            proofs.dependencies(),
            StoreDependencies {
                capability_proofs: true,
                ..StoreDependencies::default()
            }
        );

        let wants = ObservedStore::new(after);
        assert_eq!(wants.wants().unwrap().count(), 0);
        assert!(wants.dependencies().is_empty());
    }

    #[test]
    fn dependency_lock_is_released_before_backend_calls() {
        struct InspectLock(DependencyTracker);

        impl BlobStoreMeta for InspectLock {
            type MetaError = Infallible;

            fn metadata<S>(
                &self,
                _handle: Inline<Handle<S>>,
            ) -> Result<Option<BlobMetadata>, Self::MetaError>
            where
                S: BlobEncoding + 'static,
                Handle<S>: InlineEncoding,
            {
                assert!(
                    self.0.try_lock().is_ok(),
                    "read must not retain the tracker lock"
                );
                Ok(None)
            }
        }

        let tracker = Arc::new(Mutex::new(StoreDependencies::default()));
        let observed = ObservedStore::with_tracker(InspectLock(Arc::clone(&tracker)), tracker);
        let handle = blob("missing metadata").get_handle();
        assert!(observed.metadata(handle).unwrap().is_none());
        assert!(observed
            .dependencies()
            .blobs
            .contains(&Handle::<UnknownBlob>::to_hash(handle)));
    }

    #[test]
    fn snapshot_comparisons_delegate_without_recording_reads() {
        #[derive(Clone)]
        struct ScopedSnapshot(Arc<AtomicUsize>);

        impl StoreSnapshot for ScopedSnapshot {
            fn changes_since(&self, _previous: &Self) -> StoreChanges {
                StoreChanges::ALL
            }

            fn changes_for(
                &self,
                _previous: &Self,
                dependencies: &StoreDependencies,
            ) -> StoreChanges {
                assert!(dependencies.all_records);
                self.0.fetch_add(1, Ordering::Relaxed);
                StoreChanges::NONE
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let before = ObservedStore::new(ScopedSnapshot(Arc::clone(&calls)));
        let after = before.clone();
        let dependencies = StoreDependencies {
            all_records: true,
            ..StoreDependencies::default()
        };
        assert_eq!(after.changes_since(&before), StoreChanges::ALL);
        assert_eq!(
            after.changes_for(&before, &dependencies),
            StoreChanges::NONE
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert!(after.dependencies().is_empty());
    }

    #[test]
    fn resident_records_all_requested_handles_before_inner_call_even_on_error() {
        struct FailingMeta;

        impl BlobStoreMeta for FailingMeta {
            type MetaError = std::io::Error;

            fn metadata<S>(
                &self,
                _handle: Inline<Handle<S>>,
            ) -> Result<Option<BlobMetadata>, Self::MetaError>
            where
                S: BlobEncoding + 'static,
                Handle<S>: InlineEncoding,
            {
                Err(std::io::Error::other("metadata failed"))
            }

            fn resident(
                &self,
                _handles: &PATCH<32, IdentitySchema, ()>,
            ) -> Result<PATCH<32, IdentitySchema, ()>, Self::MetaError> {
                Err(std::io::Error::other("resident failed"))
            }
        }

        let observed = ObservedStore::new(FailingMeta);
        let h1 = [1u8; 32];
        let h2 = [2u8; 32];
        let mut query = PATCH::<32, IdentitySchema, ()>::new();
        query.insert(&crate::patch::Entry::new(&h1));
        query.insert(&crate::patch::Entry::new(&h2));

        assert!(observed.resident(&query).is_err());
        let deps = observed.dependencies();
        assert_eq!(deps.blobs.len(), 2);
        assert!(deps.blobs.contains(&crate::collection::CollectionData::new(h1)));
        assert!(deps.blobs.contains(&crate::collection::CollectionData::new(h2)));
    }
}
