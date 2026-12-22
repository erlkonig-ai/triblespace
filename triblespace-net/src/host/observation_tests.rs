//! Component reuse at the immutable host observation boundary.
//!
//! Counts are per snapshot family, not global instrumentation. Comparing the
//! retained leaf addresses additionally distinguishes reuse from rebuilding an
//! equal record PATCH and merely obtaining the same Merkle summary. The
//! landing task publishes these observations as walks land, and the
//! connection table serves the latest one.

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ed25519_dalek::{SigningKey, VerifyingKey};
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::{Blob, BlobEncoding, IntoBlob, TryFromBlob};
use triblespace_core::capability::policy::resource_policy;
use triblespace_core::capability::{
    CapabilityProof, CapabilityProofId, CapabilityResource, QuorumOutcome, capability_action,
};
use triblespace_core::collection::{
    ACTION_READ, AdmissionPolicy, Collection, CollectionCommit, CollectionHandle, CollectionPolicy,
    CollectionRead, CollectionRecord, CollectionRecordSelector, CollectionStore,
    CollectionStoreExt, HeldStore, KIND_COLLECTION_DESCRIPTOR, read_capability,
};
use triblespace_core::inline::encodings::hash::Handle;
use triblespace_core::inline::{Inline, InlineEncoding};
use triblespace_core::metadata;
use triblespace_core::prelude::entity;
use triblespace_core::repo::memoryrepo::{MemoryRepo, MemoryRepoSnapshot};
use triblespace_core::repo::pile::{Pile, PileSnapshot};
use triblespace_core::repo::{
    BlobInfo, BlobMetadata, BlobStoreGet, BlobStoreList, BlobStoreMeta, BlobStorePut,
    CapabilityProofRead, CapabilityProofStore, SnapshotSource, StoreChanges, StoreDependencies,
    StoreSnapshot as CoreStoreSnapshot, WantRead,
};

use super::{ActiveCollections, CollectionSnapshot, PatchEntry, StoreSnapshot};

#[derive(Clone)]
struct CountedSnapshot<R = MemoryRepoSnapshot> {
    inner: R,
    enumerations: Arc<AtomicUsize>,
    proof_enumerations: Arc<AtomicUsize>,
    blob_reads: Arc<AtomicUsize>,
    fallback_locators: bool,
    locator_enumerations: Arc<AtomicUsize>,
}

impl<R> CountedSnapshot<R> {
    fn new(inner: R, enumerations: &Arc<AtomicUsize>) -> Self {
        Self {
            inner,
            enumerations: enumerations.clone(),
            proof_enumerations: Arc::default(),
            blob_reads: Arc::default(),
            fallback_locators: false,
            locator_enumerations: Arc::default(),
        }
    }
}

impl<R: CoreStoreSnapshot> CoreStoreSnapshot for CountedSnapshot<R> {
    fn changes_since(&self, previous: &Self) -> StoreChanges {
        self.inner.changes_since(&previous.inner)
    }

    fn changes_for(&self, previous: &Self, dependencies: &StoreDependencies) -> StoreChanges {
        self.inner.changes_for(&previous.inner, dependencies)
    }
}

impl<R: BlobStoreGet> BlobStoreGet for CountedSnapshot<R> {
    type GetError<E: Error + Send + Sync + 'static> = R::GetError<E>;

    fn get<T, S>(
        &self,
        handle: Inline<Handle<S>>,
    ) -> Result<T, Self::GetError<<T as TryFromBlob<S>>::Error>>
    where
        S: BlobEncoding + 'static,
        T: TryFromBlob<S>,
        Handle<S>: InlineEncoding,
    {
        self.blob_reads.fetch_add(1, Ordering::Relaxed);
        self.inner.get(handle)
    }
}

impl<R: BlobStoreList> BlobStoreList for CountedSnapshot<R> {
    type Iter<'a>
        = R::Iter<'a>
    where
        Self: 'a;
    type Err = R::Err;

    fn blob_locators(
        &self,
    ) -> Result<triblespace_core::blob::locator::BlobLocatorIndex, Self::Err> {
        if self.fallback_locators {
            ListOnly(self).blob_locators()
        } else {
            self.inner.blob_locators()
        }
    }

    fn blobs<'a>(&'a self) -> Self::Iter<'a> {
        self.inner.blobs()
    }

    fn contains_blob<S>(&self, handle: Inline<Handle<S>>) -> Result<bool, Self::Err>
    where
        S: BlobEncoding + 'static,
        Handle<S>: InlineEncoding,
    {
        self.inner.contains_blob(handle)
    }

    fn blob_info<S>(&self, handle: Inline<Handle<S>>) -> Result<Option<BlobInfo>, Self::Err>
    where
        S: BlobEncoding + 'static,
        Handle<S>: InlineEncoding,
    {
        self.inner.blob_info(handle)
    }

    fn blobs_diff<'a>(&'a self, previous: &Self) -> Self::Iter<'a> {
        self.inner.blobs_diff(&previous.inner)
    }
}

// Exercise the real BlobStoreList default rather than a native cached override.
struct ListOnly<'a, R>(&'a CountedSnapshot<R>);

impl<R: BlobStoreList> BlobStoreList for ListOnly<'_, R> {
    type Err = R::Err;
    type Iter<'a>
        = R::Iter<'a>
    where
        Self: 'a;

    fn blobs(&self) -> Self::Iter<'_> {
        self.0.locator_enumerations.fetch_add(1, Ordering::Relaxed);
        self.0.inner.blobs()
    }
}

impl<R: BlobStoreMeta> BlobStoreMeta for CountedSnapshot<R> {
    type MetaError = R::MetaError;

    fn metadata<S>(
        &self,
        handle: Inline<Handle<S>>,
    ) -> Result<Option<BlobMetadata>, Self::MetaError>
    where
        S: BlobEncoding + 'static,
        Handle<S>: InlineEncoding,
    {
        self.inner.metadata(handle)
    }
}

impl<R: triblespace_core::repo::KeyedProofRead> triblespace_core::repo::KeyedProofRead
    for CountedSnapshot<R>
{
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

impl<R: triblespace_core::repo::KeyedCommitRead> triblespace_core::repo::KeyedCommitRead
    for CountedSnapshot<R>
{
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
        self.inner
            .keyed_foundation_changes(&previous.inner, collection)
    }

    fn keyed_foundation_collections(
        &self,
    ) -> Result<Vec<triblespace_core::collection::CollectionHandle>, Self::KeyedCommitsError> {
        self.inner.keyed_foundation_collections()
    }
}

impl<R: CapabilityProofRead> CapabilityProofRead for CountedSnapshot<R> {
    type ProofsError = R::ProofsError;
    type ProofIter<'a>
        = R::ProofIter<'a>
    where
        Self: 'a;

    fn proofs<'a>(&'a self) -> Result<Self::ProofIter<'a>, Self::ProofsError> {
        // One enumeration per canonical evidence construction. Bootstrap must
        // consume that constructed evidence, not construct a second copy.
        self.proof_enumerations.fetch_add(1, Ordering::Relaxed);
        self.inner.proofs()
    }

    fn proof(&self, id: CapabilityProofId) -> Result<Option<CapabilityProof>, Self::ProofsError> {
        self.inner.proof(id)
    }
}

impl<R: triblespace_core::collection::CoverageRead> triblespace_core::collection::CoverageRead
    for CountedSnapshot<R>
{
    fn index(
        &self,
        lineage: &std::collections::BTreeSet<triblespace_core::collection::CollectionHandle>,
    ) -> Result<triblespace_core::collection::coverage::CoverageIndex, Self::RecordsError> {
        self.inner.index(lineage)
    }
}

impl<R: triblespace_core::collection::HeldRead> triblespace_core::collection::HeldRead
    for CountedSnapshot<R>
{
    fn held(
        &self,
        collection: CollectionHandle,
    ) -> Option<triblespace_core::collection::HeldBlobs> {
        self.inner.held(collection)
    }

    fn held_generation(&self) -> u64 {
        self.inner.held_generation()
    }
}

impl<R: CollectionRead> CollectionRead for CountedSnapshot<R> {
    type RecordsError = R::RecordsError;
    type RecordIter<'a>
        = R::RecordIter<'a>
    where
        Self: 'a;

    fn records<'a>(&'a self) -> Result<Self::RecordIter<'a>, Self::RecordsError> {
        self.enumerations.fetch_add(1, Ordering::Relaxed);
        self.inner.records()
    }

    fn collections(&self) -> Result<Vec<CollectionHandle>, Self::RecordsError> {
        self.inner.collections()
    }

    fn select_records(
        &self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<Vec<CollectionRecord>, Self::RecordsError> {
        self.enumerations.fetch_add(1, Ordering::Relaxed);
        self.inner.select_records(selectors)
    }

    fn select_record_changes(
        &self,
        previous: &Self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<(Vec<CollectionRecord>, Vec<CollectionRecord>), Self::RecordsError> {
        self.inner.select_record_changes(&previous.inner, selectors)
    }

    fn select_record_views(
        &self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<Vec<triblespace_core::collection::CollectionRecordView>, Self::RecordsError> {
        self.enumerations.fetch_add(1, Ordering::Relaxed);
        self.inner.select_record_views(selectors)
    }

    fn select_record_view_changes(
        &self,
        previous: &Self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<triblespace_core::collection::RecordViewChanges, Self::RecordsError> {
        self.inner.select_record_view_changes(&previous.inner, selectors)
    }
}

impl<R: WantRead> WantRead for CountedSnapshot<R> {
    type WantsError = R::WantsError;
    type WantIter<'a>
        = R::WantIter<'a>
    where
        Self: 'a;

    fn wants<'a>(&'a self) -> Result<Self::WantIter<'a>, Self::WantsError> {
        self.inner.wants()
    }
}

struct Fixture {
    store: MemoryRepo,
    root: SigningKey,
    collection: Collection<SimpleArchive>,
    records: [CollectionRecord; 2],
    pending: CollectionRecord,
    enumerations: Arc<AtomicUsize>,
}

impl Fixture {
    fn new() -> Self {
        let root = SigningKey::from_bytes(&[101; 32]);
        let mut store = MemoryRepo::default();
        let collection = store
            .collection(
                "host-observation-component-reuse",
                CollectionPolicy::new(
                    AdmissionPolicy::direct(root.verifying_key()),
                    AdmissionPolicy::direct(root.verifying_key()),
                ),
            )
            .unwrap();
        let first = store
            .commit(collection, &root, entity! { metadata::name: "first" })
            .unwrap();
        let second = store
            .commit(collection, &root, entity! { metadata::name: "second" })
            .unwrap();
        // Stage the next payload before freezing so its later COMMIT alone
        // changes the record component, independently of blob residency.
        let next = store
            .put::<SimpleArchive, _>(entity! { metadata::name: "third" }.facts().clone())
            .unwrap();
        let pending = CollectionRecord::Commit(CollectionCommit::sign(
            &root,
            collection.handle(),
            Handle::<SimpleArchive>::to_hash(next),
            first.metadata(),
        ));
        Self {
            store,
            root,
            collection,
            records: [
                CollectionRecord::Commit(first),
                CollectionRecord::Commit(second),
            ],
            pending,
            enumerations: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn snapshot(&mut self) -> CountedSnapshot {
        CountedSnapshot::new(self.store.snapshot().unwrap(), &self.enumerations)
    }
}

fn active(collection: CollectionHandle) -> ActiveCollections {
    let mut active = ActiveCollections::new();
    active.insert(&PatchEntry::new(&collection.raw));
    active
}

#[test]
fn serving_handoff_keeps_only_the_latest_coherent_observation() {
    let mut fixture = Fixture::new();
    let local = fixture.root.verifying_key();
    let mut selected = active(fixture.collection.handle());
    // Missing descriptors still require a subscription and bootstrap attempt,
    // but must never become serving/provider advertisements.
    let unavailable = CollectionHandle::new([0xFE; 32]);
    selected.insert(&PatchEntry::new(&unavailable.raw));
    let (sender, _evidence, mut wiring) =
        super::wire(
            iroh_base::EndpointId::from_raw(crate::peer_keys::ed25519_handle(&local)),
            local,
        );
    assert!(!wiring.snapshot.has_changed().unwrap());
    let mut retired = Vec::new();
    let mut newest_blob = None;
    for label in ["handoff-one", "handoff-two", "handoff-three"] {
        let record = fixture
            .store
            .commit(
                fixture.collection,
                &fixture.root,
                entity! { metadata::name: label },
            )
            .unwrap();
        newest_blob = Some(record.data().raw);
        let serving = StoreSnapshot::from_store_changes(
            fixture.snapshot(),
            &selected,
            &selected,
            crate::peer_keys::ed25519_handle(&local), local,
            None,
            None,
            StoreChanges::ALL,
        )
        .unwrap();
        sender.update_snapshot(serving, &selected);
        retired.push(sender.current_snapshot().unwrap().observation());
    }
    assert!(retired[0].upgrade().is_none());
    assert!(retired[1].upgrade().is_none());
    assert!(retired[2].upgrade().is_some());
    assert!(wiring.snapshot.has_changed().unwrap());
    let latest = wiring.snapshot.borrow_and_update().clone().unwrap();
    assert!(!wiring.snapshot.has_changed().unwrap());
    assert!(latest.same_observation(&sender.current_snapshot().unwrap()));
    assert!(latest.collections.get(&unavailable.raw).is_some());
    assert!(latest.collection(unavailable).is_none());
    let advertised =
        crate::provider::ProviderObservation::from_locators(latest.bearer_locators()).into_set();
    assert!(advertised.contains(&crate::bearer::blob_locator(
        fixture.collection.handle().raw
    )));
    assert!(!advertised.contains(&crate::bearer::blob_locator(unavailable.raw)));
    let blob = newest_blob.unwrap();
    assert!(advertised.contains(&crate::bearer::blob_locator(blob)));
    assert!(latest.get_blob(&blob).is_some());
}

#[test]
fn serving_handoff_withdrawal_recovery_and_last_owner_drop_are_observable() {
    let mut fixture = Fixture::new();
    let local = fixture.root.verifying_key();
    let collection = fixture.collection.handle();
    let selected = active(collection);
    let (sender, _evidence, mut wiring) =
        super::wire(
            iroh_base::EndpointId::from_raw(crate::peer_keys::ed25519_handle(&local)),
            local,
        );
    let mut install = |selected: &ActiveCollections| {
        let serving = StoreSnapshot::from_store_changes(
            fixture.snapshot(),
            selected,
            selected,
            crate::peer_keys::ed25519_handle(&local), local,
            None,
            None,
            StoreChanges::ALL,
        )
        .unwrap();
        sender.update_snapshot(serving, selected);
    };
    install(&selected);
    assert!(wiring.snapshot.borrow_and_update().is_some());
    sender.clear_snapshot();
    assert!(sender.current_snapshot().is_none());
    assert!(
        wiring.snapshot.borrow().is_none(),
        "serving withdraws immediately"
    );
    assert!(wiring.snapshot.has_changed().unwrap());
    assert!(wiring.snapshot.borrow_and_update().is_none());
    install(&selected);
    assert!(
        wiring
            .snapshot
            .borrow_and_update()
            .as_ref()
            .unwrap()
            .collection(collection)
            .is_some()
    );
    // Deactivation is a newer valid observation; it does not withdraw blobs.
    install(&ActiveCollections::new());
    let deactivated = wiring.snapshot.borrow_and_update().clone().unwrap();
    assert!(deactivated.collections.is_empty());
    assert!(!deactivated.bearer_locators().is_empty());
    let clone = sender.clone();
    drop(sender);
    assert!(!wiring.snapshot.has_changed().unwrap());
    drop(clone);
    assert!(wiring.snapshot.has_changed().is_err());
}

/// Values reach the serving observation through the landing task, and the
/// connection table serves the latest observation only. One walk's landed
/// group publishes one observation, which keeps the record leaves it did not
/// change; nobody retains the observation before it; and a blob that landed
/// is served over `blob/1` at once, without a refresh.
#[cfg(feature = "sim")]
#[tokio::test(start_paused = true)]
async fn landing_publishes_one_observation_that_the_connection_table_serves() {
    use super::SnapshotHandler;
    use crate::channel::NetEvent;
    use crate::connection::ConnectionTable;
    use crate::protocol::op_get_blob;
    use crate::routing::RoutingTable;
    use crate::transport::Transport as _;
    use crate::transport::sim::{SimConfig, SimNet};
    use anybytes::Bytes;
    use triblespace_core::blob::encodings::UnknownBlob;

    let mut fixture = Fixture::new();
    let collection = fixture.collection.handle();
    let local = crate::identity::seeded_id(&fixture.root);
    let (sender, receiver, wiring) = super::wire(
        iroh_base::EndpointId::from_raw(local),
        fixture.root.verifying_key(),
    );
    let store = std::mem::take(&mut fixture.store);
    let mut peer = crate::peer::Peer::with_wiring(store, sender, receiver);
    peer.activate_collection(collection);
    let mut published = wiring.snapshot.clone();
    let before = published.borrow_and_update().clone().unwrap();

    // The table serves what the watch holds.
    let net = SimNet::new(0x0B5E_0001, SimConfig::default());
    let mut harness = net.join(&fixture.root);
    let handler = SnapshotHandler {
        snapshot: wiring.snapshot.clone(),
        ..SnapshotHandler::for_test(local, RoutingTable::new(local))
    };
    let table = ConnectionTable::new(harness.transport.clone(), handler);
    tokio::spawn(async move {
        while let Some(incoming) = harness.incoming.recv().await {
            table.accept(incoming.conn);
        }
    });
    let client = net.join(&SigningKey::from_bytes(&[103; 32])).transport;
    let client_id = client.local_id();
    let routes = RoutingTable::new(client_id);
    let client = ConnectionTable::new(
        client,
        SnapshotHandler::<MemoryRepoSnapshot>::for_test(client_id, routes),
    );
    let connection = client.connect(local).await.unwrap();
    let bytes = Bytes::from_source(b"landed by a walk".to_vec());
    let blob = Blob::<UnknownBlob>::new(bytes.clone());
    let hash = blob.get_handle().raw;
    assert!(
        op_get_blob(&connection, client_id, &hash)
            .await
            .unwrap()
            .is_none()
    );

    let (items, queued) = tokio::sync::mpsc::unbounded_channel();
    let (acks, mut acknowledged) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(crate::landing::run(wiring.lander.clone(), queued, acks));
    let events = vec![
        NetEvent::Blob(blob),
        NetEvent::CollectionRecord(fixture.pending),
    ];
    items.send((1_u8, events)).unwrap();
    let landed = acknowledged.recv().await.unwrap();
    assert_eq!((landed.key, landed.landed, landed.failed), (1, 2, 0));
    let after = published.borrow_and_update().clone().unwrap();
    assert!(
        !published.has_changed().unwrap(),
        "one group, one observation"
    );
    let [old, new] = [&before, &after].map(|snapshot| snapshot.collection(collection).unwrap());
    assert_shared_record_leaves(&old, &new, &fixture.records);
    assert!(
        new.repair
            .records()
            .get(fixture.pending.fingerprint())
            .is_some()
    );
    let retired = before.observation();
    drop((before, old));
    assert!(
        retired.upgrade().is_none(),
        "an older observation is retained"
    );

    let served = op_get_blob(&connection, client_id, &hash).await.unwrap();
    assert_eq!(served.map(|blob| blob.bytes), Some(bytes));
}

fn assert_same_record_leaves(
    before: &CollectionSnapshot,
    after: &CollectionSnapshot,
    records: &[CollectionRecord],
) {
    assert_eq!(
        before.repair.records().summaries(),
        after.repair.records().summaries()
    );
    assert_shared_record_leaves(before, after, records);
}

fn assert_shared_record_leaves(
    before: &CollectionSnapshot,
    after: &CollectionSnapshot,
    records: &[CollectionRecord],
) {
    for record in records {
        let key = record.fingerprint().raw();
        let shared = match record {
            CollectionRecord::Commit(_) => std::ptr::eq(
                before.repair.records().commits().get(&key).unwrap(),
                after.repair.records().commits().get(&key).unwrap()),
            CollectionRecord::Derive(_) => std::ptr::eq(
                before.repair.records().derives().get(&key).unwrap(),
                after.repair.records().derives().get(&key).unwrap()),
            _ => panic!("local-only kind in serving overlay"),
        };
        assert!(shared,
            "unchanged record leaves must be retained, not reconstructed"
        );
    }
}

#[test]
fn record_only_observations_reuse_a_list_only_locator_inventory() {
    let mut fixture = Fixture::new();
    let mut before = fixture.snapshot();
    before.fallback_locators = true;
    let active = ActiveCollections::new();
    let local = fixture.root.verifying_key();
    let first = StoreSnapshot::from_store_changes(
        before.clone(),
        &active,
        &active,
        crate::peer_keys::ed25519_handle(&local), local,
        None,
        None,
        StoreChanges::ALL,
    )
    .unwrap();
    assert_eq!(before.locator_enumerations.load(Ordering::Relaxed), 1);
    // The fixture's pending record references bytes already present: this is
    // an actual record-only change, not a fabricated change mask.
    fixture.store.insert(fixture.pending).unwrap();
    let mut after = fixture.snapshot();
    after.fallback_locators = true;
    after.locator_enumerations = before.locator_enumerations.clone();
    let changes = after.changes_since(&before);
    assert_eq!(changes, StoreChanges::COLLECTION_RECORDS);
    let second = StoreSnapshot::from_store_changes(
        after.clone(),
        &active,
        &active,
        crate::peer_keys::ed25519_handle(&local), local,
        Some(&before),
        Some(&first),
        changes,
    )
    .unwrap();
    assert_eq!(before.locator_enumerations.load(Ordering::Relaxed), 1);
    assert_eq!(second.bearer_locators(), first.bearer_locators());
    // Without a known prior store observation, equality cannot justify reuse.
    StoreSnapshot::from_store_changes(after, &active, &active, crate::peer_keys::ed25519_handle(&local), local, None, Some(&second), changes)
        .unwrap();
    assert_eq!(before.locator_enumerations.load(Ordering::Relaxed), 2);
}

#[test]
fn unrelated_blob_arrivals_reuse_records_without_enumeration() {
    let mut fixture = Fixture::new();
    let active = active(fixture.collection.handle());
    let local = fixture.root.verifying_key();
    let mut before = fixture.snapshot();
    let mut serving_before = StoreSnapshot::from_store_changes(
        before.clone(),
        &active,
        &active,
        crate::peer_keys::ed25519_handle(&local), local,
        None,
        None,
        StoreChanges::ALL,
    )
    .unwrap();
    assert_eq!(fixture.enumerations.swap(0, Ordering::Relaxed), 1);

    for value in ["unrelated-one", "unrelated-two", "unrelated-three"] {
        fixture
            .store
            .put::<SimpleArchive, _>(entity! { metadata::name: value }.facts().clone())
            .unwrap();
        let after = fixture.snapshot();
        let changes = after.changes_since(&before);
        assert_eq!(changes, StoreChanges::BLOBS);
        let serving_after = StoreSnapshot::from_store_changes(
            after.clone(),
            &active,
            &active,
            crate::peer_keys::ed25519_handle(&local), local,
            Some(&before),
            Some(&serving_before),
            changes,
        )
        .unwrap();
        assert_eq!(fixture.enumerations.load(Ordering::Relaxed), 0);
        let old = serving_before
            .collection(fixture.collection.handle())
            .unwrap();
        let new = serving_after
            .collection(fixture.collection.handle())
            .unwrap();
        assert_same_record_leaves(&old, &new, &fixture.records);
        assert_eq!(old.wake_root(), new.wake_root());
        before = after;
        serving_before = serving_after;
    }
}

#[test]
fn proof_arrival_refreshes_authorization_without_record_enumeration() {
    let mut fixture = Fixture::new();
    let reader = SigningKey::from_bytes(&[102; 32]).verifying_key();
    let active = active(fixture.collection.handle());
    let before = fixture.snapshot();
    let serving_before = StoreSnapshot::from_store_changes(
        before.clone(),
        &active,
        &active,
        crate::peer_keys::ed25519_handle(&reader), reader,
        None,
        None,
        StoreChanges::ALL,
    )
    .unwrap();
    let old = serving_before
        .collection(fixture.collection.handle())
        .unwrap();
    assert_eq!(fixture.enumerations.swap(0, Ordering::Relaxed), 1);

    let proof = CapabilityProof::new(
        CapabilityResource::from(fixture.collection.handle()),
        &fixture.root,
        read_capability(),
        reader,
    );
    fixture.store.insert_proof(proof.clone()).unwrap();
    let after = fixture.snapshot();
    let changes = after.changes_since(&before);
    assert_eq!(changes, StoreChanges::CAPABILITY_PROOFS);
    let serving_after = StoreSnapshot::from_store_changes(
        after,
        &active,
        &active,
        crate::peer_keys::ed25519_handle(&reader), reader,
        Some(&before),
        Some(&serving_before),
        changes,
    )
    .unwrap();
    let new = serving_after
        .collection(fixture.collection.handle())
        .unwrap();
    assert_eq!(fixture.enumerations.load(Ordering::Relaxed), 0);
    assert_same_record_leaves(&old, &new, &fixture.records);
    // Grants are no part of the wake root.
    assert_eq!(old.wake_root(), new.wake_root());
    assert_eq!(
        new.repair.authorization_evidence().reader_is_admitted_by(
            serving_after.store(),
            reader,
            &[proof]
        ),
        QuorumOutcome::Met
    );
}

#[test]
fn new_commit_updates_the_record_summary_without_reenumeration() {
    let mut fixture = Fixture::new();
    let active = active(fixture.collection.handle());
    let local = fixture.root.verifying_key();
    let before = fixture.snapshot();
    let serving_before = StoreSnapshot::from_store_changes(
        before.clone(),
        &active,
        &active,
        crate::peer_keys::ed25519_handle(&local), local,
        None,
        None,
        StoreChanges::ALL,
    )
    .unwrap();
    let old = serving_before
        .collection(fixture.collection.handle())
        .unwrap();
    assert_eq!(old.repair.records().len(), 2);
    assert_eq!(fixture.enumerations.swap(0, Ordering::Relaxed), 1);

    fixture.store.insert(fixture.pending).unwrap();
    let after = fixture.snapshot();
    let changes = after.changes_since(&before);
    assert_eq!(changes, StoreChanges::COLLECTION_RECORDS);
    let serving_after = StoreSnapshot::from_store_changes(
        after.clone(),
        &active,
        &active,
        crate::peer_keys::ed25519_handle(&local), local,
        Some(&before),
        Some(&serving_before),
        changes,
    )
    .unwrap();
    let new = serving_after
        .collection(fixture.collection.handle())
        .unwrap();
    assert_eq!(fixture.enumerations.load(Ordering::Relaxed), 0);
    assert_eq!(new.repair.records().len(), 3);
    assert_ne!(
        old.repair.records().summaries(),
        new.repair.records().summaries()
    );
    assert_eq!(
        new.repair.records().get(fixture.pending.fingerprint()),
        Some(fixture.pending)
    );
    assert_ne!(old.wake_root(), new.wake_root());
    assert_shared_record_leaves(&old, &new, &fixture.records);

    // A replacement observation need not grow. Apply its actual reverse
    // difference, rather than retaining an absent record forever.
    let restored = StoreSnapshot::from_store_changes(
        before.clone(),
        &active,
        &active,
        crate::peer_keys::ed25519_handle(&local), local,
        Some(&after),
        Some(&serving_after),
        before.changes_since(&after),
    )
    .unwrap();
    let restored = restored.collection(fixture.collection.handle()).unwrap();
    assert_eq!(fixture.enumerations.load(Ordering::Relaxed), 0);
    assert_eq!(
        restored.repair.records().summaries(),
        old.repair.records().summaries()
    );
    assert!(
        restored
            .repair
            .records()
            .get(fixture.pending.fingerprint())
            .is_none()
    );
}

#[test]
fn cold_collection_activation_enumerates_even_with_a_blob_only_change_mask() {
    let mut fixture = Fixture::new();
    let second = fixture
        .store
        .collection(
            "newly-active-existing-records",
            CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open),
        )
        .unwrap();
    let record = CollectionRecord::Commit(
        fixture
            .store
            .commit(
                second,
                &fixture.root,
                entity! { metadata::name: "cold activation" },
            )
            .unwrap(),
    );
    let mut active = active(fixture.collection.handle());
    let local = fixture.root.verifying_key();
    let before = fixture.snapshot();
    let serving_before = StoreSnapshot::from_store_changes(
        before.clone(),
        &active,
        &active,
        crate::peer_keys::ed25519_handle(&local), local,
        None,
        None,
        StoreChanges::ALL,
    )
    .unwrap();
    assert!(serving_before.collection(second.handle()).is_none());
    assert_eq!(fixture.enumerations.swap(0, Ordering::Relaxed), 1);

    // The new interest has records already in both snapshots. The unrelated
    // blob is the only persistent component change and cannot authorize
    // reusing some other collection's record component for this cold target.
    active.insert(&PatchEntry::new(&second.handle().raw));
    fixture
        .store
        .put::<SimpleArchive, _>(
            entity! { metadata::name: "new unrelated blob" }
                .facts()
                .clone(),
        )
        .unwrap();
    let after = fixture.snapshot();
    let changes = after.changes_since(&before);
    assert_eq!(changes, StoreChanges::BLOBS);
    let serving_after = StoreSnapshot::from_store_changes(
        after,
        &active,
        &active,
        crate::peer_keys::ed25519_handle(&local), local,
        Some(&before),
        Some(&serving_before),
        changes,
    )
    .unwrap();
    assert_eq!(fixture.enumerations.load(Ordering::Relaxed), 1);
    let cold = serving_after.collection(second.handle()).unwrap();
    assert_eq!(cold.repair.records().len(), 1);
    assert_eq!(
        cold.repair.records().get(record.fingerprint()),
        Some(record)
    );
    assert_same_record_leaves(
        &serving_before
            .collection(fixture.collection.handle())
            .unwrap(),
        &serving_after
            .collection(fixture.collection.handle())
            .unwrap(),
        &fixture.records,
    );
}

#[test]
fn arriving_read_definition_refreshes_admission_with_same_wake_root_and_record_leaves() {
    let root = SigningKey::from_bytes(&[103; 32]);
    let reader = SigningKey::from_bytes(&[104; 32]).verifying_key();
    let mut store = MemoryRepo::default();
    // Keep the policy binding and its proof, but not the READ definition blob.
    // Repair retains structurally relevant evidence before that definition.
    let descriptor = entity! {
        metadata::tag: KIND_COLLECTION_DESCRIPTOR,
        resource_policy*: AdmissionPolicy::direct(root.verifying_key()).binding(read_capability()),
    };
    let collection = store
        .put::<SimpleArchive, _>(descriptor.facts().clone())
        .unwrap();
    // The definition the proof names is a seed of the held set.
    store.track_held([collection]);
    let data = store
        .put::<SimpleArchive, _>(
            entity! { metadata::name: "record before definition" }
                .facts()
                .clone(),
        )
        .unwrap();
    let record = CollectionRecord::Commit(CollectionCommit::sign(
        &root,
        collection,
        Handle::<SimpleArchive>::to_hash(data),
        data,
    ));
    store.insert(record).unwrap();
    let proof = CapabilityProof::new(
        CapabilityResource::from(collection),
        &root,
        read_capability(),
        reader,
    );
    store.insert_proof(proof.clone()).unwrap();
    let enumerations = Arc::new(AtomicUsize::new(0));
    let active = active(collection);
    crate::drive_held_to_idle(&mut store);
    let before = CountedSnapshot::new(store.snapshot().unwrap(), &enumerations);
    assert!(!before.contains_blob(read_capability()).unwrap());
    let serving_before = StoreSnapshot::from_store_changes(
        before.clone(),
        &active,
        &active,
        crate::peer_keys::ed25519_handle(&reader), reader,
        None,
        None,
        StoreChanges::ALL,
    )
    .unwrap();
    let old = serving_before.collection(collection).unwrap();
    assert_eq!(
        old.repair.authorization_evidence().reader_is_admitted_by(
            serving_before.store(),
            reader,
            &[proof.clone()]
        ),
        QuorumOutcome::Undefined(vec![read_capability()])
    );
    assert_eq!(enumerations.swap(0, Ordering::Relaxed), 1);

    let definition = store
        .put::<SimpleArchive, _>(entity! { capability_action: ACTION_READ }.facts().clone())
        .unwrap();
    assert_eq!(definition, read_capability());
    crate::drive_held_to_idle(&mut store);
    let after = CountedSnapshot::new(store.snapshot().unwrap(), &enumerations);
    let changes = after.changes_since(&before);
    assert_eq!(changes, StoreChanges::BLOBS);
    let serving_after = StoreSnapshot::from_store_changes(
        after,
        &active,
        &active,
        crate::peer_keys::ed25519_handle(&reader), reader,
        Some(&before),
        Some(&serving_before),
        changes,
    )
    .unwrap();
    let new = serving_after.collection(collection).unwrap();
    assert_eq!(enumerations.load(Ordering::Relaxed), 0);
    assert_same_record_leaves(&old, &new, &[record]);
    assert_eq!(
        old.repair.records().summaries(),
        new.repair.records().summaries()
    );
    assert_eq!(
        old.repair.authorization_evidence().summary(),
        new.repair.authorization_evidence().summary()
    );
    // The proof bytes are unchanged, but its now-resident definition is a
    // newly available blob: it joins the held set, which the root leaves out.
    assert_eq!(old.wake_root(), new.wake_root());
    assert!(new.repair.blob_inventory().get(&definition.raw).is_some());
    assert!(!Arc::ptr_eq(&old.repair, &new.repair));
    assert_eq!(
        new.repair.authorization_evidence().reader_is_admitted_by(
            serving_after.store(),
            reader,
            &[proof.clone()]
        ),
        QuorumOutcome::Met
    );
    assert_eq!(
        old.repair.authorization_evidence().reader_is_admitted_by(
            serving_before.store(),
            reader,
            &[proof]
        ),
        QuorumOutcome::Undefined(vec![read_capability()])
    );
}

// Use the production Pile comparison here. MemoryRepo intentionally has only
// conservative component-level invalidation, so it cannot establish scoped
// no-work assertions for unrelated blob arrivals.
struct ScopedFixture {
    store: Pile,
    root: SigningKey,
    local: VerifyingKey,
    collections: [Collection<SimpleArchive>; 2],
    records: [CollectionRecord; 2],
    proofs: [CapabilityProof; 2],
    enumerations: Arc<AtomicUsize>,
    proof_enumerations: Arc<AtomicUsize>,
    blob_reads: Arc<AtomicUsize>,
    _directory: tempfile::TempDir,
}

impl ScopedFixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("scoped-host-observation.pile");
        std::fs::File::create(&path).unwrap();
        let mut store = Pile::open(&path).unwrap();
        let root = SigningKey::from_bytes(&[111; 32]);
        let local = SigningKey::from_bytes(&[112; 32]).verifying_key();
        let policy = CollectionPolicy::new(
            AdmissionPolicy::direct(root.verifying_key()),
            AdmissionPolicy::direct(root.verifying_key()),
        );
        let collections = [
            store.collection("scoped first", policy.clone()).unwrap(),
            store.collection("scoped second", policy).unwrap(),
        ];
        let records = collections.map(|collection| {
            CollectionRecord::Commit(
                store
                    .commit(collection, &root, entity! { metadata::name: "resident" })
                    .unwrap(),
            )
        });
        let proofs = collections.map(|collection| {
            let proof = CapabilityProof::new(
                CapabilityResource::from(collection.handle()),
                &root,
                read_capability(),
                local,
            );
            store.insert_proof(proof.clone()).unwrap();
            proof
        });
        Self {
            store,
            root,
            local,
            collections,
            records,
            proofs,
            enumerations: Arc::default(),
            proof_enumerations: Arc::default(),
            blob_reads: Arc::default(),
            _directory: directory,
        }
    }

    fn active(&self) -> ActiveCollections {
        let mut selected = active(self.collections[0].handle());
        selected.insert(&PatchEntry::new(&self.collections[1].handle().raw));
        selected
    }

    fn observe(
        &mut self,
        selected: &ActiveCollections,
        previous: Option<&(
            CountedSnapshot<PileSnapshot>,
            StoreSnapshot<CountedSnapshot<PileSnapshot>>,
        )>,
    ) -> (
        CountedSnapshot<PileSnapshot>,
        StoreSnapshot<CountedSnapshot<PileSnapshot>>,
    ) {
        crate::drive_held_to_idle(&mut self.store);
        let snapshot = CountedSnapshot {
            inner: self.store.snapshot().unwrap(),
            enumerations: self.enumerations.clone(),
            proof_enumerations: self.proof_enumerations.clone(),
            blob_reads: self.blob_reads.clone(),
            fallback_locators: false,
            locator_enumerations: Arc::default(),
        };
        let changes = previous.map_or(StoreChanges::ALL, |previous| {
            snapshot.changes_since(&previous.0)
        });
        let serving = StoreSnapshot::from_store_changes(
            snapshot.clone(),
            selected,
            selected,
            crate::peer_keys::ed25519_handle(&self.local), self.local,
            previous.map(|previous| &previous.0),
            previous.map(|previous| &previous.1),
            changes,
        )
        .unwrap();
        (snapshot, serving)
    }

    fn take_counts(&self) -> (usize, usize, usize) {
        (
            self.enumerations.swap(0, Ordering::Relaxed),
            self.proof_enumerations.swap(0, Ordering::Relaxed),
            self.blob_reads.swap(0, Ordering::Relaxed),
        )
    }
}

#[test]
fn occurrence_duplicate_append_and_unchanged_observation_reuse_shared_caches() {
    use std::io::Write;
    use crate::walk::WalkKind;
    let mut fixture = ScopedFixture::new();
    let selected = fixture.active();
    let before = fixture.observe(&selected, None);
    assert_eq!(fixture.take_counts().0, 2, "one initial inventory per collection");
    let path = fixture._directory.path().join("scoped-host-observation.pile");
    let mut raw = before.0.inner.raw_records();
    let occurrence = raw.find(|entry| matches!(entry.as_ref().unwrap().content,
        triblespace_core::repo::pile::PileRecordContent::Collection { record }
            if record == fixture.records[0])).unwrap().unwrap();
    let bytes = std::fs::read(&path).unwrap();
    std::fs::OpenOptions::new().append(true).open(&path).unwrap()
        .write_all(&bytes[occurrence.offset..occurrence.offset + occurrence.len]).unwrap();
    let appended = fixture.observe(&selected, Some(&before));
    assert_eq!(fixture.take_counts().0, 0, "append update does not rebuild an inventory");
    let c = fixture.collections[0].handle();
    let old = before.1.collection(c).unwrap();
    let new = appended.1.collection(c).unwrap();
    assert_eq!(new.repair.records().len(), old.repair.records().len());
    assert_same_record_leaves(&old, &new, &[fixture.records[0]]);
    assert!(Arc::ptr_eq(&old.cache(WalkKind::Commit), &new.cache(WalkKind::Commit)));
    // Multiple consumers pin the same published collection, not per-peer builds.
    assert!(Arc::ptr_eq(&new, &appended.1.collection(c).unwrap()));
    let same = fixture.observe(&selected, Some(&appended));
    assert_eq!(fixture.take_counts(), (0, 0, 0));
    assert!(Arc::ptr_eq(&new.cache(WalkKind::Commit),
        &same.1.collection(c).unwrap().cache(WalkKind::Commit)));
}

#[test]
fn scoped_unrelated_blobs_reuse_proofs_and_records_without_blob_reads() {
    let mut fixture = ScopedFixture::new();
    let selected = fixture.active();
    // Tracked as a serving peer tracks them, so the inventory served is a
    // real held set.
    let handles = fixture.collections.map(|collection| collection.handle());
    fixture.store.track_held(handles);
    let mut before = fixture.observe(&selected, None);
    let (records, proofs, _) = fixture.take_counts();
    // One evidence build per C, plus the host-wide grant index's one.
    assert_eq!(
        (records, proofs),
        (2, 2 + 1),
        "one evidence build per C, not two"
    );
    for name in ["unrelated one", "unrelated two", "unrelated three"] {
        let arrived = fixture
            .store
            .put::<SimpleArchive, _>(entity! { metadata::name: name }.facts().clone())
            .unwrap();
        let after = fixture.observe(&selected, Some(&before));
        assert_eq!(after.0.changes_since(&before.0), StoreChanges::BLOBS);
        let (records, proofs, reads) = fixture.take_counts();
        assert_eq!((records, proofs), (0, 0));
        // An unrelated arrival rebuilds no semantic component, and publication
        // reads no blob body through the snapshot it serves: held sets are
        // the store's own, fixed by its snapshot. The held index's own reads
        // happen inside the pile's snapshot, outside this count; core
        // measures them (held::tests::unrelated_arrivals_read_nothing).
        assert_eq!(reads, 0);
        for index in 0..2 {
            let collection = fixture.collections[index].handle();
            let old = before.1.collection(collection).unwrap();
            let new = after.1.collection(collection).unwrap();
            assert!(new.repair.blob_inventory().get(&arrived.raw).is_none());
            let CollectionRecord::Commit(commit) = fixture.records[index] else {
                unreachable!("the fixture commits");
            };
            assert!(
                new.repair
                    .blob_inventory()
                    .get(&commit.data().raw)
                    .is_some(),
                "the served inventory is the held set"
            );
            assert_same_record_leaves(&old, &new, &[fixture.records[index]]);
            let id = fixture.proofs[index].id();
            assert!(std::ptr::eq(
                old.repair.authorization_evidence().get(id).unwrap(),
                new.repair.authorization_evidence().get(id).unwrap(),
            ));
        }
        assert!(before.1.get_blob(&arrived.raw).is_none());
        assert!(after.1.get_blob(&arrived.raw).is_some());
        fixture.take_counts();
        before = after;
    }
}

#[test]
fn scoped_record_changes_update_only_the_selected_c_and_keep_authorization() {
    let mut fixture = ScopedFixture::new();
    let selected = fixture.active();
    let mut before = fixture.observe(&selected, None);
    fixture.take_counts();
    for name in ["next first-C record", "another first-C record"] {
        let record = fixture
            .store
            .commit(
                fixture.collections[0],
                &fixture.root,
                entity! { metadata::name: name },
            )
            .unwrap();
        let after = fixture.observe(&selected, Some(&before));
        let (records, proofs, reads) = fixture.take_counts();
        assert_eq!((records, proofs), (0, 0));
        assert!(reads <= 2 * (1024 + 64));
        let old = before
            .1
            .collection(fixture.collections[0].handle())
            .unwrap();
        let new = after.1.collection(fixture.collections[0].handle()).unwrap();
        assert_ne!(old.wake_root(), new.wake_root());
        assert!(new.repair.records().get(record.fingerprint()).is_some());
        assert_shared_record_leaves(&old, &new, &[fixture.records[0]]);
        let old_other = before
            .1
            .collection(fixture.collections[1].handle())
            .unwrap();
        let new_other = after.1.collection(fixture.collections[1].handle()).unwrap();
        assert_same_record_leaves(&old_other, &new_other, &[fixture.records[1]]);
        before = after;
    }
}

#[test]
fn scoped_proof_change_refreshes_authorization_without_losing_record_interests() {
    let mut fixture = ScopedFixture::new();
    let selected = fixture.active();
    let before = fixture.observe(&selected, None);
    fixture.take_counts();
    let reader = SigningKey::from_bytes(&[113; 32]).verifying_key();
    let proof = CapabilityProof::new(
        CapabilityResource::from(fixture.collections[0].handle()),
        &fixture.root,
        read_capability(),
        reader,
    );
    fixture.store.insert_proof(proof.clone()).unwrap();
    let after = fixture.observe(&selected, Some(&before));
    let (records, proofs, _) = fixture.take_counts();
    // CapabilityProofRead currently enumerates the whole component. Its raw
    // dependency must remain conservative even for a proof naming just one C.
    // The host-wide grant index enumerates once more, for both.
    assert_eq!((records, proofs), (0, 2 + 1));
    let old = before
        .1
        .collection(fixture.collections[0].handle())
        .unwrap();
    let new = after.1.collection(fixture.collections[0].handle()).unwrap();
    assert_eq!(
        new.repair.authorization_evidence().get(proof.id()),
        Some(&proof)
    );
    assert!(old.repair.authorization_evidence().get(proof.id()).is_none());

    let record = fixture
        .store
        .commit(
            fixture.collections[0],
            &fixture.root,
            entity! { metadata::name: "after proof" },
        )
        .unwrap();
    let final_observation = fixture.observe(&selected, Some(&after));
    let (records, proofs, reads) = fixture.take_counts();
    assert_eq!((records, proofs), (0, 0));
    assert!(reads <= 2 * (1024 + 64));
    let new = final_observation
        .1
        .collection(fixture.collections[0].handle())
        .unwrap();
    assert!(new.repair.records().get(record.fingerprint()).is_some());
}

#[test]
fn scoped_missing_descriptor_stays_pending_until_its_exact_blob_arrives() {
    let mut fixture = ScopedFixture::new();
    let mut descriptor_store = MemoryRepo::default();
    let cold = descriptor_store
        .collection(
            "not yet resident",
            CollectionPolicy::new(
                AdmissionPolicy::direct(fixture.root.verifying_key()),
                AdmissionPolicy::Open,
            ),
        )
        .unwrap();
    let descriptor: Blob<SimpleArchive> = descriptor_store
        .snapshot()
        .unwrap()
        .get(cold.handle())
        .unwrap();
    let selected = active(cold.handle());
    let before = fixture.observe(&selected, None);
    assert!(before.1.collection(cold.handle()).is_none());
    assert_eq!(before.1.collections().count(), 0);
    // The cold descriptor's one read; and the grant index's first build,
    // which enumerates the proofs once and judges the fixture's two, reading
    // each one's resource descriptor and definition, and the definition
    // again in core's delegation check. The absent cold descriptor is
    // checked for residency in the store's index, which reads nothing.
    assert_eq!(fixture.take_counts(), (0, 1, 1 + 2 * 3));

    fixture
        .store
        .put::<SimpleArchive, _>(
            entity! { metadata::name: "not the descriptor" }
                .facts()
                .clone(),
        )
        .unwrap();
    let unrelated = fixture.observe(&selected, Some(&before));
    assert!(unrelated.1.collection(cold.handle()).is_none());
    assert_eq!(unrelated.1.collections().count(), 0);
    assert_eq!(fixture.take_counts(), (0, 0, 0));

    assert_eq!(
        fixture.store.put::<SimpleArchive, _>(descriptor).unwrap(),
        cold.handle()
    );
    let arrived = fixture.observe(&selected, Some(&unrelated));
    assert!(arrived.1.collection(cold.handle()).is_some());
    assert_eq!(arrived.1.collections().count(), 1);
    let (records, proofs, reads) = fixture.take_counts();
    assert_eq!((records, proofs), (1, 1));
    assert!(reads > 0);
}

#[test]
fn scoped_missing_definition_landing_changes_admission_without_rebuilding_records() {
    let mut fixture = ScopedFixture::new();
    let definition: Blob<SimpleArchive> = entity! {
        capability_action: ACTION_READ,
        metadata::name: "delayed READ definition",
    }
    .facts()
    .clone()
    .to_blob();
    let capability = definition.get_handle();
    let collection = fixture.store.put::<SimpleArchive, _>(entity! {
        metadata::tag: KIND_COLLECTION_DESCRIPTOR,
        resource_policy*: AdmissionPolicy::direct(fixture.root.verifying_key()).binding(capability),
    }.facts().clone()).unwrap();
    // The delayed definition the proof names is a seed of the held set.
    fixture.store.track_held([collection]);
    let proof = CapabilityProof::new(
        CapabilityResource::from(collection),
        &fixture.root,
        capability,
        fixture.local,
    );
    fixture.store.insert_proof(proof.clone()).unwrap();
    let selected = active(collection);
    let before = fixture.observe(&selected, None);
    let old = before.1.collection(collection).unwrap();
    assert_eq!(
        old.repair.authorization_evidence().reader_is_admitted_by(
            before.1.store(),
            fixture.local,
            &[proof.clone()]
        ),
        QuorumOutcome::Undefined(vec![capability])
    );
    fixture.take_counts();

    fixture
        .store
        .put::<SimpleArchive, _>(
            entity! { metadata::name: "not the definition" }
                .facts()
                .clone(),
        )
        .unwrap();
    let unrelated = fixture.observe(&selected, Some(&before));
    let (records, proofs, reads) = fixture.take_counts();
    assert_eq!((records, proofs), (0, 0));
    assert!(reads <= 1024 + 64);

    // The definition changes no evidence: admission reads it from the
    // snapshot it is given.
    fixture.store.put::<SimpleArchive, _>(definition).unwrap();
    let arrived = fixture.observe(&selected, Some(&unrelated));
    let (records, proofs, reads) = fixture.take_counts();
    assert_eq!((records, proofs), (0, 0));
    assert!(reads <= 1024 + 64);
    let new = arrived.1.collection(collection).unwrap();
    assert_eq!(
        old.repair.records().summaries(),
        new.repair.records().summaries()
    );
    assert_eq!(
        old.repair.authorization_evidence().summary(),
        new.repair.authorization_evidence().summary()
    );
    assert_eq!(old.wake_root(), new.wake_root());
    assert!(new.repair.blob_inventory().get(&capability.raw).is_some());
    assert_eq!(
        new.repair.authorization_evidence().reader_is_admitted_by(
            arrived.1.store(),
            fixture.local,
            &[proof.clone()]
        ),
        QuorumOutcome::Met
    );
    assert_eq!(
        old.repair.authorization_evidence().reader_is_admitted_by(
            before.1.store(),
            fixture.local,
            &[proof]
        ),
        QuorumOutcome::Undefined(vec![capability])
    );
}

#[test]
fn scoped_reuse_rebinds_novel_request_definition_reads() {
    let mut fixture = ScopedFixture::new();
    let collection = fixture.collections[0].handle();
    let selected = active(collection);
    let recipient = SigningKey::from_bytes(&[115; 32]).verifying_key();
    let definition: Blob<SimpleArchive> = entity! {
        capability_action: ACTION_READ,
        metadata::name: "first referenced by a future request",
    }
    .facts()
    .clone()
    .to_blob();
    let incoming_read = CapabilityProof::new(
        CapabilityResource::from(collection),
        &fixture.root,
        definition.get_handle(),
        recipient,
    );
    let before = fixture.observe(&selected, None);
    fixture.take_counts();
    // The proof is not in the local proof set at construction time, so its
    // definition is not a construction dependency of the fixed result.
    fixture.store.put::<SimpleArchive, _>(definition).unwrap();
    let after = fixture.observe(&selected, Some(&before));
    let (records, proofs, reads) = fixture.take_counts();
    assert_eq!((records, proofs), (0, 0));
    assert!(reads <= 1024 + 64);
    let old = before.1.collection(collection).unwrap();
    let new = after.1.collection(collection).unwrap();
    assert_eq!(old.wake_root(), new.wake_root());
    assert_eq!(
        old.repair.authorization_evidence().reader_is_admitted_by(
            before.1.store(),
            recipient,
            &[incoming_read.clone()]
        ),
        QuorumOutcome::Undefined(incoming_read.capabilities().collect())
    );
    assert_eq!(
        new.repair.authorization_evidence().reader_is_admitted_by(
            after.1.store(),
            recipient,
            &[incoming_read.clone()]
        ),
        QuorumOutcome::Met
    );
    // Reader freshness does not silently publish the newly received proof.
    assert!(
        new.repair
            .authorization_evidence()
            .get(incoming_read.id())
            .is_none()
    );
}
