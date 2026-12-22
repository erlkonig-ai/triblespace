//! Count resident-handle enumeration, not payload hashes or simulated latency.
//!
//! The adapter delegates the snapshot-owned locator association. Networking
//! must not enumerate another inventory over this boundary. Core cache tests
//! count the cold inventory and subsequent native deltas below the adapter.
//! Fake exact acquisition starts the ordinary lazy Peer boundary without a live
//! endpoint. Publication policy is tested separately by the existing simulated
//! `zero_announcement_budget_still_answers_resident_self_hints` test.
//! H remains a read capability, not a public inventory key: these diagnostics
//! print only counts. The private L-to-H map and provider-first proof ordering
//! are unchanged.
//!
//! Leech controls count enumeration and inspect retained serving/provider state,
//! including after fake host startup. There is no command-processing host loop
//! here, so these are not wire-advertisement or handshake measurements. Close
//! may send an empty provider withdrawal without constructing an inventory.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use triblespace_core::blob::TryFromBlob;
use triblespace_core::capability::{CapabilityProof, CapabilityProofId};
use triblespace_core::collection::{CollectionRead, CollectionRecord, CollectionRecordSelector};
use triblespace_core::repo::memoryrepo::MemoryRepo;
use triblespace_core::repo::pile::Pile;
use triblespace_core::repo::{
    BlobInfo, BlobMetadata, BlobStoreList, BlobStoreMeta, CapabilityProofRead, StoreDependencies,
    WantRead, WantRequest,
};

use super::*;

#[derive(Default)]
struct Counts {
    locator_reads: AtomicUsize,
    full_calls: AtomicUsize,
    full_handles: Arc<AtomicUsize>,
    delta_calls: AtomicUsize,
    delta_handles: Arc<AtomicUsize>,
    get_calls: AtomicUsize,
    host_starts: AtomicUsize,
    requests: AtomicUsize,
    /// Store snapshots taken: each one advances the store's cursors.
    snapshots: AtomicUsize,
}

impl Counts {
    fn inventory(&self) -> [usize; 4] {
        [
            self.full_calls.load(Ordering::Relaxed),
            self.full_handles.load(Ordering::Relaxed),
            self.delta_calls.load(Ordering::Relaxed),
            self.delta_handles.load(Ordering::Relaxed),
        ]
    }

    fn report(&self, case: &str, resident: usize) {
        println!(
            "reader-inventory case={case} initial_resident={resident} full_calls={} full_handles={} delta_calls={} delta_handles={}",
            self.inventory()[0],
            self.inventory()[1],
            self.inventory()[2],
            self.inventory()[3]
        );
    }
}

fn snapshots(counts: &Counts) -> usize {
    counts.snapshots.load(Ordering::Relaxed)
}

#[derive(Clone)]
struct Counted<S> {
    inner: S,
    counts: Arc<Counts>,
}

struct CountedIter<I> {
    inner: I,
    handles: Arc<AtomicUsize>,
}

impl<I, E> Iterator for CountedIter<I>
where
    I: Iterator<Item = Result<BlobInfo, E>>,
{
    type Item = I::Item;

    fn next(&mut self) -> Option<Self::Item> {
        let item = self.inner.next()?;
        if item.is_ok() {
            self.handles.fetch_add(1, Ordering::Relaxed);
        }
        Some(item)
    }
}

impl<S: SnapshotSource> SnapshotSource for Counted<S> {
    type Snapshot = Counted<S::Snapshot>;
    type SnapshotError = S::SnapshotError;

    fn snapshot(&mut self) -> Result<Self::Snapshot, Self::SnapshotError> {
        self.counts.snapshots.fetch_add(1, Ordering::Relaxed);
        Ok(Counted {
            inner: self.inner.snapshot()?,
            counts: self.counts.clone(),
        })
    }
}

impl<R: CoreStoreSnapshot> CoreStoreSnapshot for Counted<R> {
    fn changes_since(&self, previous: &Self) -> StoreChanges {
        self.inner.changes_since(&previous.inner)
    }

    fn changes_for(&self, previous: &Self, dependencies: &StoreDependencies) -> StoreChanges {
        self.inner.changes_for(&previous.inner, dependencies)
    }
}

impl<R: BlobStoreList> BlobStoreList for Counted<R> {
    type Iter<'a>
        = CountedIter<R::Iter<'a>>
    where
        Self: 'a;
    type Err = R::Err;

    fn blob_locators(
        &self,
    ) -> Result<triblespace_core::blob::locator::BlobLocatorIndex, Self::Err> {
        self.counts.locator_reads.fetch_add(1, Ordering::Relaxed);
        self.inner.blob_locators()
    }

    fn blobs<'a>(&'a self) -> Self::Iter<'a> {
        self.counts.full_calls.fetch_add(1, Ordering::Relaxed);
        CountedIter {
            inner: self.inner.blobs(),
            handles: self.counts.full_handles.clone(),
        }
    }

    fn blobs_diff<'a>(&'a self, previous: &Self) -> Self::Iter<'a> {
        self.counts.delta_calls.fetch_add(1, Ordering::Relaxed);
        CountedIter {
            inner: self.inner.blobs_diff(&previous.inner),
            handles: self.counts.delta_handles.clone(),
        }
    }

    fn contains_blob<E>(&self, handle: Inline<Handle<E>>) -> Result<bool, Self::Err>
    where
        E: BlobEncoding + 'static,
        Handle<E>: InlineEncoding,
    {
        self.inner.contains_blob(handle)
    }

    fn blob_info<E>(&self, handle: Inline<Handle<E>>) -> Result<Option<BlobInfo>, Self::Err>
    where
        E: BlobEncoding + 'static,
        Handle<E>: InlineEncoding,
    {
        self.inner.blob_info(handle)
    }
}

impl<R: BlobStoreGet> BlobStoreGet for Counted<R> {
    type GetError<E: Error + Send + Sync + 'static> = R::GetError<E>;

    fn get<T, E>(&self, handle: Inline<Handle<E>>) -> Result<T, Self::GetError<T::Error>>
    where
        E: BlobEncoding + 'static,
        T: TryFromBlob<E>,
        Handle<E>: InlineEncoding,
    {
        self.counts.get_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.get(handle)
    }
}

impl<R: BlobStoreMeta> BlobStoreMeta for Counted<R> {
    type MetaError = R::MetaError;

    fn metadata<E>(
        &self,
        handle: Inline<Handle<E>>,
    ) -> Result<Option<BlobMetadata>, Self::MetaError>
    where
        E: BlobEncoding + 'static,
        Handle<E>: InlineEncoding,
    {
        self.inner.metadata(handle)
    }
}

impl<R: BlobChildren> BlobChildren for Counted<R> {}

impl<R: triblespace_core::collection::HeldRead> triblespace_core::collection::HeldRead
    for Counted<R>
{
    fn held(
        &self,
        collection: triblespace_core::collection::CollectionHandle,
    ) -> Option<triblespace_core::collection::HeldBlobs> {
        self.inner.held(collection)
    }

    fn held_generation(&self) -> u64 {
        self.inner.held_generation()
    }
}

impl<S: HeldStore> HeldStore for Counted<S> {
    fn track_held(
        &mut self,
        collections: impl IntoIterator<Item = triblespace_core::collection::CollectionHandle>,
    ) {
        self.inner.track_held(collections)
    }

    fn note_held(
        &mut self,
        collection: triblespace_core::collection::CollectionHandle,
        handle: Inline<Handle<UnknownBlob>>,
    ) {
        self.inner.note_held(collection, handle)
    }

    fn drive_held(&mut self) -> Option<triblespace_core::collection::HeldWork> {
        self.inner.drive_held()
    }
}

impl<R: triblespace_core::collection::CoverageRead> triblespace_core::collection::CoverageRead
    for Counted<R>
{
    fn index(
        &self,
        lineage: &std::collections::BTreeSet<triblespace_core::collection::CollectionHandle>,
    ) -> Result<triblespace_core::collection::coverage::CoverageIndex, Self::RecordsError> {
        self.inner.index(lineage)
    }
}

impl<R: CollectionRead> CollectionRead for Counted<R> {
    type RecordsError = R::RecordsError;
    type RecordIter<'a>
        = R::RecordIter<'a>
    where
        Self: 'a;

    fn records<'a>(&'a self) -> Result<Self::RecordIter<'a>, Self::RecordsError> {
        self.inner.records()
    }

    fn collections(
        &self,
    ) -> Result<Vec<triblespace_core::collection::CollectionHandle>, Self::RecordsError> {
        self.inner.collections()
    }

    fn select_records(
        &self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<Vec<CollectionRecord>, Self::RecordsError> {
        self.inner.select_records(selectors)
    }
}

impl<R: CapabilityProofRead> CapabilityProofRead for Counted<R> {
    type ProofsError = R::ProofsError;
    type ProofIter<'a>
        = R::ProofIter<'a>
    where
        Self: 'a;

    fn proofs<'a>(&'a self) -> Result<Self::ProofIter<'a>, Self::ProofsError> {
        self.inner.proofs()
    }

    fn proof(&self, id: CapabilityProofId) -> Result<Option<CapabilityProof>, Self::ProofsError> {
        self.inner.proof(id)
    }
}

impl<R: WantRead> WantRead for Counted<R> {
    type WantsError = R::WantsError;
    type WantIter<'a>
        = R::WantIter<'a>
    where
        Self: 'a;

    fn wants<'a>(&'a self) -> Result<Self::WantIter<'a>, Self::WantsError> {
        self.inner.wants()
    }
}

impl<S: BlobStorePut> BlobStorePut for Counted<S> {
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

impl<S: CollectionStore> CollectionStore for Counted<S> {
    type InsertError = S::InsertError;

    fn insert(&mut self, record: CollectionRecord) -> Result<(), Self::InsertError> {
        self.inner.insert(record)
    }
}

impl<S: CapabilityProofStore> CapabilityProofStore for Counted<S> {
    type InsertError = S::InsertError;

    fn insert_proof(&mut self, proof: CapabilityProof) -> Result<(), Self::InsertError> {
        self.inner.insert_proof(proof)
    }
}

impl<S: triblespace_core::repo::KeyedProofStore> triblespace_core::repo::KeyedProofStore for Counted<S> {
    type KeyedInsertError = S::KeyedInsertError;

    fn insert_keyed_proof(&mut self, proof: &triblespace_core::capability::keyed::KeyedCapabilityProof) -> Result<(), Self::KeyedInsertError> {
        self.inner.insert_keyed_proof(proof)
    }
}

impl<S: triblespace_core::repo::KeyedCommitStore> triblespace_core::repo::KeyedCommitStore for Counted<S> {
    type KeyedCommitInsertError = S::KeyedCommitInsertError;

    fn insert_keyed_foundation(
        &mut self,
        claim: &triblespace_core::collection::KeyedFoundation,
    ) -> Result<(), Self::KeyedCommitInsertError> {
        self.inner.insert_keyed_foundation(claim)
    }
}

impl<R: triblespace_core::repo::KeyedProofRead> triblespace_core::repo::KeyedProofRead for Counted<R> {
    type KeyedProofsError = R::KeyedProofsError;

    fn keyed_proofs(
        &self,
        resource: triblespace_core::capability::CapabilityResource,
    ) -> Result<Vec<triblespace_core::capability::keyed::KeyedCapabilityProof>, Self::KeyedProofsError> {
        self.inner.keyed_proofs(resource)
    }

    fn keyed_proof_resources(
        &self,
    ) -> Result<Vec<triblespace_core::capability::CapabilityResource>, Self::KeyedProofsError> {
        self.inner.keyed_proof_resources()
    }
}

impl<R: triblespace_core::repo::KeyedCommitRead> triblespace_core::repo::KeyedCommitRead for Counted<R> {
    type KeyedCommitsError = R::KeyedCommitsError;

    fn keyed_foundations(
        &self,
        collection: triblespace_core::collection::CollectionHandle,
    ) -> Result<Vec<triblespace_core::collection::KeyedFoundation>, Self::KeyedCommitsError> {
        self.inner.keyed_foundations(collection)
    }

    fn keyed_foundation_changes(
        &self,
        previous: &Self,
        collection: triblespace_core::collection::CollectionHandle,
    ) -> Result<triblespace_core::repo::KeyedFoundationChanges, Self::KeyedCommitsError> {
        self.inner.keyed_foundation_changes(&previous.inner, collection)
    }

    fn keyed_foundation_collections(
        &self,
    ) -> Result<Vec<triblespace_core::collection::CollectionHandle>, Self::KeyedCommitsError> {
        self.inner.keyed_foundation_collections()
    }
}

impl<S: WantStore> WantStore for Counted<S> {
    type WantError = S::WantError;

    fn want(&mut self, request: WantRequest) -> Result<(), Self::WantError> {
        self.inner.want(request)
    }
}

impl<S: StorageFlush> StorageFlush for Counted<S> {
    type Error = S::Error;

    fn flush(&mut self) -> Result<(), Self::Error> {
        self.inner.flush()
    }
}

impl<S: StorageClose> StorageClose for Counted<S> {
    type Error = S::Error;

    fn close(self) -> Result<(), Self::Error> {
        self.inner.close()
    }
}

struct ExactBlob {
    blob: Blob<UnknownBlob>,
    counts: Arc<Counts>,
}

impl host::NetCapability for ExactBlob {
    fn fetch_blob(
        &self,
        hash: RawHash,
    ) -> futures::future::BoxFuture<'static, Option<Blob<UnknownBlob>>> {
        self.counts.requests.fetch_add(1, Ordering::Relaxed);
        Box::pin(std::future::ready(
            (self.blob.get_handle().raw == hash).then(|| self.blob.clone()),
        ))
    }
}

struct Fixture {
    peer: Peer<Counted<Pile>>,
    counts: Arc<Counts>,
    remote: Blob<UnknownBlob>,
    _file: tempfile::NamedTempFile,
}

impl Fixture {
    fn new(resident: usize, eager: bool) -> Self {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut inner = Pile::open(file.path()).unwrap();
        for index in 0..resident {
            inner
                .put::<UnknownBlob, _>(Bytes::from_source((index as u64).to_le_bytes().to_vec()))
                .unwrap();
        }
        Self::on(file, inner, eager)
    }

    /// The remote blob's bytes are in the pile, damaged: its index lists
    /// the blob, and its bytes fail validation.
    fn damaged() -> Self {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut inner = Pile::open(file.path()).unwrap();
        inner.put::<UnknownBlob, _>(Self::remote().bytes).unwrap();
        inner.close().unwrap();
        let mut bytes = std::fs::read(file.path()).unwrap();
        let remote = Self::remote();
        let at = bytes
            .windows(remote.bytes.len())
            .rposition(|window| window == remote.bytes.as_ref())
            .unwrap();
        bytes[at + 8] ^= 0x40;
        std::fs::write(file.path(), &bytes).unwrap();
        let inner = Pile::open(file.path()).unwrap();
        Self::on(file, inner, false)
    }

    fn remote() -> Blob<UnknownBlob> {
        Blob::<UnknownBlob>::new(Bytes::from_source(b"exact missing payload".to_vec()))
    }

    fn on(file: tempfile::NamedTempFile, inner: Pile, eager: bool) -> Self {
        let counts = Arc::new(Counts::default());
        let store = Counted {
            inner,
            counts: counts.clone(),
        };
        let remote = Self::remote();
        let key = SigningKey::from_bytes(&[86; 32]);
        let (sender, receiver, wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let capability = Arc::new(ExactBlob {
            blob: remote.clone(),
            counts: counts.clone(),
        });
        let state = if eager {
            wiring.install_test_capability(capability);
            HostState::Running
        } else {
            let starts = counts.clone();
            HostState::Dormant(Box::new(move || {
                starts.host_starts.fetch_add(1, Ordering::Relaxed);
                wiring.install_test_capability(capability);
                Ok(None)
            }))
        };
        let peer = Peer::assemble(store, sender, receiver, None, state);
        Self {
            peer,
            counts,
            remote,
            _file: file,
        }
    }
}

#[tokio::test]
async fn frozen_get_and_bare_reader_refresh_do_not_enumerate_inventory() {
    for resident in [0, 8, 128] {
        let Fixture {
            mut peer,
            counts,
            remote,
            _file,
        } = Fixture::new(resident, false);
        let frozen = peer.snapshot().unwrap();
        let handle = remote.get_handle();
        assert_eq!(
            frozen.get::<Bytes, UnknownBlob>(handle).await.unwrap(),
            remote.bytes
        );
        assert!(!frozen.contains_blob(handle).unwrap());
        // Same resident-reader operation used inside acquire_reader, not a new
        // public API. Do not expose its later control plane as the frozen view.
        let reader = peer.store().snapshot().unwrap();
        assert_eq!(
            BlobStoreGet::get::<Bytes, UnknownBlob>(&reader, handle).unwrap(),
            remote.bytes
        );
        assert_eq!(
            frozen.get::<Bytes, UnknownBlob>(handle).await.unwrap(),
            remote.bytes
        );
        assert_eq!(counts.host_starts.load(Ordering::Relaxed), 1);
        assert_eq!(counts.requests.load(Ordering::Relaxed), 1);
        assert_eq!(counts.inventory(), [0, 0, 0, 0]);
        assert!(peer.sender.current_snapshot().is_none());
        assert_eq!(peer.serving_snapshot_rebuilds(), 0);
        assert_eq!(reader.wants().unwrap().count(), 0);
        peer.close().unwrap();
        assert_eq!(counts.inventory(), [0, 0, 0, 0]);
        counts.report("frozen-get-bare-refresh-close", resident);
    }
}

#[tokio::test]
async fn first_peer_resnapshot_reuses_the_store_locator_index() {
    for resident in [0, 8, 128] {
        let Fixture {
            mut peer,
            counts,
            remote,
            _file,
        } = Fixture::new(resident, false);
        let frozen = peer.snapshot().unwrap();
        let handle = remote.get_handle();
        frozen.get::<Bytes, UnknownBlob>(handle).await.unwrap();
        let reads = counts.get_calls.load(Ordering::Relaxed);
        // An ordinary peer snapshot still refreshes serving after acquisition.
        let refreshed = peer.snapshot().unwrap();
        assert!(refreshed.contains_blob(handle).unwrap());
        assert_eq!(counts.inventory(), [0, 0, 0, 0]);
        assert_eq!(counts.locator_reads.load(Ordering::Relaxed), 1);
        assert_eq!(
            counts.get_calls.load(Ordering::Relaxed),
            reads,
            "inventory construction reads no payloads"
        );
        assert_eq!(peer.serving_snapshot_rebuilds(), 1);
        let serving = peer.sender.current_snapshot().unwrap();
        assert_eq!(serving.bearer_locators().len(), (resident + 1) as u64);
        assert_eq!(
            serving
                .bearer_locators()
                .get(&crate::bearer::blob_locator(handle.raw)),
            Some(&handle.raw)
        );
        for _ in 0..3 {
            peer.snapshot().unwrap();
        }
        assert_eq!(counts.inventory(), [0, 0, 0, 0]);
        assert_eq!(counts.locator_reads.load(Ordering::Relaxed), 1);
        counts.report("first-peer-resnapshot", resident);

        peer.put::<UnknownBlob, _>(Bytes::from_source(b"later local payload".to_vec()))
            .unwrap();
        peer.snapshot().unwrap();
        assert_eq!(counts.inventory(), [0, 0, 0, 0]);
        assert_eq!(counts.locator_reads.load(Ordering::Relaxed), 2);
        assert_eq!(counts.get_calls.load(Ordering::Relaxed), reads);
        assert_eq!(peer.serving_snapshot_rebuilds(), 2);
        // The actual serving table and the caller's frozen local lookup share
        // the same PATCH entries, rather than separately rebuilding equal maps.
        let local_index = refreshed.blob_locators().unwrap();
        let locator = crate::bearer::blob_locator(handle.raw);
        assert!(std::ptr::eq(
            local_index.get(&locator).unwrap(),
            serving.bearer_locators().get(&locator).unwrap(),
        ));
        counts.report("later-delta-refresh", resident);
        peer.close().unwrap();
    }
}

#[tokio::test]
async fn second_peer_acquire_triggers_inventory_even_for_the_same_resident_handle() {
    for resident in [0, 8, 128] {
        let Fixture {
            mut peer,
            counts,
            remote,
            _file,
        } = Fixture::new(resident, false);
        let handle = remote.get_handle();
        assert_eq!(
            peer.acquire(handle).await.unwrap(),
            Some(remote.bytes.clone())
        );
        assert_eq!(counts.inventory(), [0, 0, 0, 0]);
        assert_eq!(peer.acquire(handle).await.unwrap(), Some(remote.bytes));
        assert_eq!(counts.requests.load(Ordering::Relaxed), 1);
        assert_eq!(counts.inventory(), [0, 0, 0, 0]);
        assert_eq!(counts.locator_reads.load(Ordering::Relaxed), 1);
        counts.report("second-peer-acquire", resident);
        peer.close().unwrap();
    }
}

/// A running peer's snapshot advances its store once: the snapshot its
/// refresh publishes is the one returned. A read that fetches a missing blob
/// observes residency once, lands the verified bytes, and takes one more
/// snapshot to read them back from the store: returning the fetched bytes
/// would keep their receive credit (see
/// peer::tests::a_fetched_read_keeps_no_receive_credit). A dormant peer's
/// snapshot only freezes the store.
#[tokio::test]
async fn a_peer_snapshot_and_a_fetched_read_take_one_and_two_store_snapshots() {
    let Fixture {
        mut peer,
        counts,
        remote,
        _file,
    } = Fixture::new(8, true);
    let start = snapshots(&counts);
    let frozen = peer.snapshot().unwrap();
    assert_eq!(snapshots(&counts) - start, 1, "a running peer's snapshot");

    let start = snapshots(&counts);
    let handle = remote.get_handle();
    assert_eq!(
        frozen.get::<Bytes, UnknownBlob>(handle).await.unwrap(),
        remote.bytes
    );
    assert_eq!(counts.requests.load(Ordering::Relaxed), 1);
    assert_eq!(
        snapshots(&counts) - start,
        2,
        "a fetched read: the residency check and the read-back"
    );

    let start = snapshots(&counts);
    let local = peer
        .put::<UnknownBlob, _>(Bytes::from_source(b"acquired locally".to_vec()))
        .unwrap();
    assert!(peer.acquire(local).await.unwrap().is_some());
    assert_eq!(
        snapshots(&counts) - start,
        1,
        "a resident acquire: its snapshot only"
    );
    peer.close().unwrap();

    let Fixture {
        mut peer,
        counts,
        remote,
        _file,
    } = Fixture::new(8, false);
    let start = snapshots(&counts);
    peer.snapshot().unwrap();
    assert_eq!(snapshots(&counts) - start, 1, "a dormant peer's snapshot");
    let start = snapshots(&counts);
    assert_eq!(
        peer.acquire(remote.get_handle()).await.unwrap(),
        Some(remote.bytes)
    );
    assert_eq!(
        snapshots(&counts) - start,
        3,
        "a fetching acquire: its snapshot, the residency check and the read-back"
    );
    peer.close().unwrap();
}

#[test]
fn eager_peer_constructs_a_serving_inventory() {
    for resident in [0, 8, 128] {
        let Fixture {
            peer,
            counts,
            _file,
            ..
        } = Fixture::new(resident, true);
        assert_eq!(counts.inventory(), [0, 0, 0, 0]);
        assert_eq!(counts.locator_reads.load(Ordering::Relaxed), 1);
        assert_eq!(counts.get_calls.load(Ordering::Relaxed), 0);
        assert_eq!(counts.requests.load(Ordering::Relaxed), 0);
        assert!(peer.sender.current_snapshot().is_some());
        assert_eq!(peer.serving_snapshot_rebuilds(), 1);
        counts.report("eager-serving", resident);
        peer.close().unwrap();
    }
}

#[test]
fn memory_repo_locator_association_is_owned_by_the_snapshot() {
    for resident in [0, 8, 128] {
        let counts = Arc::new(Counts::default());
        let mut store = Counted {
            inner: MemoryRepo::default(),
            counts: counts.clone(),
        };
        for index in 0..resident {
            store
                .put::<UnknownBlob, _>(Bytes::from_source((index as u64).to_le_bytes().to_vec()))
                .unwrap();
        }
        let before = store.snapshot().unwrap();
        let index = before.blob_locators().unwrap();
        let handle = store
            .put::<UnknownBlob, _>(Bytes::from_source(b"one later memory blob".to_vec()))
            .unwrap();
        let after = store.snapshot().unwrap();
        let updated = after.blob_locators().unwrap();
        assert!(
            index
                .get(&crate::bearer::blob_locator(handle.raw))
                .is_none()
        );
        assert_eq!(counts.inventory(), [0, 0, 0, 0]);
        assert_eq!(counts.locator_reads.load(Ordering::Relaxed), 2);
        assert_eq!(counts.get_calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            updated.get(&crate::bearer::blob_locator(handle.raw)),
            Some(&handle.raw)
        );
        counts.report("memoryrepo-conservative-diff", resident);
    }
}

fn assert_leech_has_no_serving_inventory(leech: &Leech<Counted<Pile>>, counts: &Counts) {
    assert_eq!(counts.inventory(), [0, 0, 0, 0]);
    assert_eq!(counts.locator_reads.load(Ordering::Relaxed), 0);
    assert!(!leech.peer.observed());
    assert!(leech.peer.sender.current_snapshot().is_none());
    assert_eq!(leech.peer.serving_snapshot_rebuilds(), 0);
    assert_eq!(
        leech.peer.grant_index_evaluations(),
        0,
        "a leech built a grant index"
    );
    let health = leech.health();
    assert!(!health.store.serving_snapshot);
    assert!(health.store.last_snapshot_published_at.is_none());
}

/// Positive control for the leech guard's grant-index assertion: a serving
/// peer's first publication judges its one stored proof (waiting, as its
/// resource descriptor is absent), so the counter the guard reads moves.
#[test]
fn a_serving_snapshot_builds_the_grant_index() {
    use triblespace_core::collection::{AdmissionPolicy, CollectionPolicy, CollectionStoreExt};
    use triblespace_core::repo::CapabilityProofStore;

    let key = SigningKey::from_bytes(&[88; 32]);
    let mut store = MemoryRepo::default();
    let collection = store
        .collection(
            "grant index control",
            CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open),
        )
        .unwrap()
        .handle();
    store
        .insert_proof(CapabilityProof::new(
            triblespace_core::capability::CapabilityResource::new([89; 32]),
            &key,
            triblespace_core::inline::Inline::new([90; 32]),
            SigningKey::from_bytes(&[91; 32]).verifying_key(),
        ))
        .unwrap();
    let (sender, receiver, wiring) =
        host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
    let startup = Box::new(move || {
        let _wiring = wiring;
        Ok(None)
    });
    let mut peer = Peer::assemble(store, sender, receiver, None, HostState::Dormant(startup));
    assert_eq!(peer.grant_index_evaluations(), 0);
    peer.activate_collection(collection);
    assert_eq!(peer.serving_snapshot_rebuilds(), 1);
    assert_eq!(peer.grant_index_evaluations(), 1);
}

#[test]
fn leech_public_lazy_resident_snapshots_and_writes_remain_dormant() {
    for resident in [0, 8, 128] {
        let counts = Arc::new(Counts::default());
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut inner = Pile::open(file.path()).unwrap();
        for index in 0..resident {
            inner
                .put::<UnknownBlob, _>(Bytes::from_source((index as u64).to_le_bytes().to_vec()))
                .unwrap();
        }
        // No zero budget is needed for this boundary.
        let mut leech = Leech::lazy(
            Counted {
                inner,
                counts: counts.clone(),
            },
            crate::identity::seeded_identity(&SigningKey::from_bytes(&[87; 32])),
            SigningKey::from_bytes(&[87; 32]).verifying_key(),
            PeerConfig {
                daemon: None,
                provider_publication_budget: Some(1),
                bind: None,
                relays: Vec::new(),
                mesh: None,
            },
        );
        assert!(matches!(
            leech.peer.host.lock().unwrap().state,
            HostState::Dormant(_)
        ));
        assert_leech_has_no_serving_inventory(&leech, &counts);

        let frozen = leech.snapshot().unwrap();
        for _ in 0..3 {
            leech.snapshot().unwrap();
        }
        assert_eq!(
            triblespace_core::collection::HeldRead::held_generation(&*frozen),
            0,
            "no held set was ever computed"
        );
        let bytes = Bytes::from_source(b"local leech payload".to_vec());
        let handle = leech.put::<UnknownBlob, _>(bytes.clone()).unwrap();
        assert!(!frozen.contains_blob(handle).unwrap());
        assert_eq!(leech.try_local(handle.raw), Some(bytes.clone()));
        let reader = leech.snapshot().unwrap();
        assert!(reader.contains_blob(handle).unwrap());
        assert_eq!(
            BlobStoreGet::get::<Bytes, UnknownBlob>(&reader, handle).unwrap(),
            bytes
        );
        assert_eq!(reader.wants().unwrap().count(), 0);
        assert_leech_has_no_serving_inventory(&leech, &counts);
        assert!(matches!(
            leech.peer.host.lock().unwrap().state,
            HostState::Dormant(_)
        ));

        let sender = leech.peer.sender.clone();
        let host = Arc::downgrade(&leech.peer.host);
        leech.close().unwrap();
        assert!(host.upgrade().is_none());
        assert!(sender.current_snapshot().is_none());
        assert!(sender.health().store.last_snapshot_published_at.is_none());
        assert_eq!(counts.inventory(), [0, 0, 0, 0]);
        counts.report("leech-public-lazy-resident-write-close", resident);
    }
}

#[tokio::test]
async fn leech_first_and_repeated_exact_acquire_never_build_serving_inventory() {
    for resident in [0, 8, 128] {
        let Fixture {
            peer,
            counts,
            remote,
            _file,
        } = Fixture::new(resident, false);
        // Only the dormant fixture is wrapped; no running-Peer conversion is
        // exposed by the production API.
        let mut leech = Leech { peer };
        let frozen = leech.snapshot().unwrap();
        let handle = remote.get_handle();
        assert!(leech.try_local(handle.raw).is_none());
        assert_eq!(counts.host_starts.load(Ordering::Relaxed), 0);
        assert_eq!(counts.requests.load(Ordering::Relaxed), 0);
        assert_leech_has_no_serving_inventory(&leech, &counts);

        assert_eq!(
            leech.acquire(handle).await.unwrap(),
            Some(remote.bytes.clone())
        );
        assert_eq!(counts.host_starts.load(Ordering::Relaxed), 1);
        assert_eq!(counts.requests.load(Ordering::Relaxed), 1);
        assert!(!frozen.contains_blob(handle).unwrap());
        assert_leech_has_no_serving_inventory(&leech, &counts);

        for _ in 0..3 {
            let reader = leech.snapshot().unwrap();
            assert!(reader.contains_blob(handle).unwrap());
            assert_eq!(reader.wants().unwrap().count(), 0);
            assert_eq!(leech.try_local(handle.raw), Some(remote.bytes.clone()));
            assert_eq!(
                AsyncBlobStoreAcquire::acquire(&mut leech, handle)
                    .await
                    .unwrap(),
                Some(remote.bytes.clone())
            );
            assert_leech_has_no_serving_inventory(&leech, &counts);
        }
        assert_eq!(
            frozen.get::<Bytes, UnknownBlob>(handle).await.unwrap(),
            remote.bytes
        );
        assert!(!frozen.contains_blob(handle).unwrap());

        let local_bytes = Bytes::from_source(b"local write after leech startup".to_vec());
        let local = leech.put::<UnknownBlob, _>(local_bytes.clone()).unwrap();
        assert!(!frozen.contains_blob(local).unwrap());
        assert_eq!(leech.acquire(local).await.unwrap(), Some(local_bytes));
        assert!(leech.snapshot().unwrap().contains_blob(local).unwrap());
        assert_leech_has_no_serving_inventory(&leech, &counts);
        assert_eq!(counts.host_starts.load(Ordering::Relaxed), 1);
        assert_eq!(counts.requests.load(Ordering::Relaxed), 1);

        let sender = leech.peer.sender.clone();
        let host = Arc::downgrade(&leech.peer.host);
        leech.close().unwrap();
        assert!(host.upgrade().is_none());
        assert!(sender.current_snapshot().is_none());
        assert!(sender.health().store.last_snapshot_published_at.is_none());
        // This frozen observation never contained the acquired blob. After
        // close it cannot consult the cache or restart the acquisition host.
        assert!(frozen.get::<Bytes, UnknownBlob>(handle).await.is_err());
        assert_eq!(counts.host_starts.load(Ordering::Relaxed), 1);
        assert_eq!(counts.requests.load(Ordering::Relaxed), 1);
        assert_eq!(counts.inventory(), [0, 0, 0, 0]);
        counts.report("leech-exact-acquire-repeat-write-close", resident);
    }
}

/// A copy here whose bytes do not read is not resident: acquisition asks
/// the network for it like an absent blob, and the verified bytes land
/// beside the damaged ones and read from then on.
#[tokio::test]
async fn a_damaged_local_copy_is_fetched_again() {
    let Fixture {
        mut peer,
        counts,
        remote,
        _file,
    } = Fixture::damaged();
    let handle = remote.get_handle();
    let before = peer.store().snapshot().unwrap();
    assert!(before.contains_blob(handle).unwrap(), "listed");
    assert!(before.metadata(handle).unwrap().is_none(), "unreadable");
    drop(before);

    let acquired = peer.acquire(handle).await;
    assert_eq!(acquired.unwrap(), Some(remote.bytes.clone()));
    assert_eq!(counts.requests.load(Ordering::Relaxed), 1);
    let after = peer.store().snapshot().unwrap();
    assert!(after.metadata(handle).unwrap().is_some(), "restored");
    drop(after);
    peer.close().unwrap();
}
