use super::*;
use ed25519_dalek::SigningKey;
use triblespace_core::blob::encodings::entity_id_set::genid_attribute_values;
use triblespace_core::blob::IntoBlob;
use triblespace_core::collection::succinctarchive_union::{raw_to_rank9, simple_to_succinct};
use triblespace_core::collection::{CollectionPolicy, CollectionStore, CollectionStoreExt};
use triblespace_core::repo::memoryrepo::MemoryRepo;
use triblespace_core::repo::{BlobStoreList, BlobStorePut};

#[test]
fn maintenance_catches_arrivals_during_a_pass_without_self_sustaining_work() {
    let mut store = MemoryRepo::default();
    let before = store.snapshot().unwrap();
    let observed = ObservedStore::new(before.clone());
    let requested: Blob<UTF8String> = "arrived while maintenance ran".to_blob();
    assert!(observed
        .get::<Blob<UTF8String>, _>(requested.get_handle())
        .is_err());
    store.put::<UTF8String, _>(requested).unwrap();
    let interests = observed.dependencies();
    let after = store.snapshot().unwrap();
    let catch_up = maintenance_changed(&before, &after, &interests);
    assert!(
        catch_up,
        "post-work baseline must not swallow an in-flight append"
    );

    // The next poll has the post-work baseline, so only the retained dirty
    // bit requests its bounded catch-up pass. With no further arrivals or
    // writes that pass clears the bit instead of becoming an idle loop.
    let poll = store.snapshot().unwrap();
    assert!(!maintenance_changed(&after, &poll, &interests));
    assert!(catch_up || maintenance_changed(&after, &poll, &interests));
    let after_catch_up = store.snapshot().unwrap();
    assert!(!maintenance_changed(&poll, &after_catch_up, &interests));
}

#[test]
fn maintenance_ignores_repeated_observations_without_content_changes() {
    let mut store = MemoryRepo::default();
    let previous = store.snapshot().unwrap();
    let interests = StoreDependencies {
        all_blobs: true,
        all_records: true,
        capability_proofs: true,
        ..StoreDependencies::default()
    };

    for _ in 0..3 {
        let sampled = store.snapshot().unwrap();
        assert!(!maintenance_changed(&previous, &sampled, &interests));
    }
}

fn observed_maintenance_pass(
    pile: &mut Pile,
    targets: &[CollectionHandle],
    signer: &SigningKey,
    calls: &mut usize,
) -> (usize, StoreDependencies) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let references = targets
        .iter()
        .map(|handle| format!("blake3:{}", handle_hex(*handle)))
        .collect::<Vec<_>>();
    let mut observed = ObservedStore::new(pile);
    *calls += 1;
    let failures = runtime
        .block_on(maintenance_pass(
            &mut observed,
            &references,
            signer,
            true,
            SuccinctBackend::Cpu,
            &mut MaintenanceState::default(),
        ))
        .unwrap();
    (failures, observed.dependencies())
}

#[test]
fn maintenance_read_set_ignores_unrelated_arrivals_but_tracks_source_and_cold_blobs() {
    use triblespace_core::capability::{CapabilityProof, CapabilityResource};
    use triblespace_core::collection::{
        empty_metadata_handle, read_capability, CollectionCommit, CollectionSnapshotExt,
    };
    use triblespace_core::macros::entity;
    use triblespace_core::repo::{CapabilityProofStore, WantRead, WantRequest, WantStore};

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("scoped-maintenance.pile");
    std::fs::File::create(&path).unwrap();
    let signer = SigningKey::from_bytes(&[61; 32]);
    // The maintainer is the pile's host: its ATTACHes are the ones believed.
    let mut pile = Pile::open_as(&path, signer.verifying_key()).unwrap();
    let mut writer = Pile::open(&path).unwrap();
    let policy = direct_policy(signer.verifying_key());
    let source = pile.collection("scoped source", policy.clone()).unwrap();
    let succinct = pile.attach(source, simple_to_succinct()).unwrap();
    let target = pile.attach(source, raw_to_rank9(succinct)).unwrap();
    let other = pile.collection("unrelated source", policy).unwrap();
    for text in ["first scoped member", "second scoped member"] {
        pile.commit(source, &signer, entity! { metadata::description: text })
            .unwrap();
    }
    let selected = [target.handle()];
    let mut calls = 0;
    let before = pile.snapshot().unwrap();
    let (failures, first_interests) =
        observed_maintenance_pass(&mut pile, &selected, &signer, &mut calls);
    assert_eq!(failures, 0);
    let after = pile.snapshot().unwrap();
    assert!(
        maintenance_changed(&before, &after, &first_interests),
        "own publication requests one catch-up"
    );
    let (failures, interests) =
        observed_maintenance_pass(&mut pile, &selected, &signer, &mut calls);
    assert_eq!(failures, 0);
    let settled = pile.snapshot().unwrap();
    assert!(!maintenance_changed(&after, &settled, &interests));
    assert_eq!(calls, 2);
    assert!(
        !interests.all_records && !interests.all_blobs,
        "exact selection and census stay scoped"
    );
    for handle in [source.handle(), succinct.handle(), target.handle()] {
        assert!(interests
            .records
            .contains(&CollectionRecordSelector::Collection(handle)));
        assert!(interests
            .blobs
            .contains(&Handle::<SimpleArchive>::to_hash(handle)));
    }

    writer.put::<UTF8String, _>("unrelated payload").unwrap();
    let requested: Blob<UTF8String> = "unrelated request".to_blob();
    writer
        .want(WantRequest::blob(requested.get_handle()))
        .unwrap();
    writer
        .commit(
            other,
            &signer,
            entity! { metadata::description: "unrelated record" },
        )
        .unwrap();
    let unrelated = pile.snapshot().unwrap();
    assert!(!unrelated.changes_since(&settled).is_empty());
    if maintenance_changed(&settled, &unrelated, &interests) {
        observed_maintenance_pass(&mut pile, &selected, &signer, &mut calls);
    }
    assert_eq!(
        calls, 2,
        "no maintenance call for unrelated blob, WANT or record"
    );

    // Proof lookup is still component-wide, deliberately. A proof-only
    // arrival retries once even when it concerns a different resource.
    assert!(interests.capability_proofs);
    writer
        .insert_proof(CapabilityProof::new(
            CapabilityResource::from(other.handle()),
            &signer,
            read_capability(),
            SigningKey::from_bytes(&[65; 32]).verifying_key(),
        ))
        .unwrap();
    let proof_arrived = pile.snapshot().unwrap();
    assert!(maintenance_changed(&unrelated, &proof_arrived, &interests));
    let (failures, interests) =
        observed_maintenance_pass(&mut pile, &selected, &signer, &mut calls);
    assert_eq!(failures, 0);
    assert_eq!(calls, 3);
    assert!(!maintenance_changed(
        &proof_arrived,
        &pile.snapshot().unwrap(),
        &interests
    ));

    let cold: Blob<SimpleArchive> = entity! { metadata::description: "new cold source member" }
        .facts()
        .clone()
        .to_blob();
    writer
        .insert(CollectionRecord::Commit(CollectionCommit::sign(
            &signer,
            source.handle(),
            Handle::<SimpleArchive>::to_hash(cold.get_handle()),
            empty_metadata_handle(),
        )))
        .unwrap();
    let source_arrived = pile.snapshot().unwrap();
    assert!(maintenance_changed(
        &proof_arrived,
        &source_arrived,
        &interests
    ));
    let (failures, cold_interests) =
        observed_maintenance_pass(&mut pile, &selected, &signer, &mut calls);
    assert_eq!(
        failures, 0,
        "a node whose bytes are not here is left to the residual, not an error"
    );
    assert_eq!(calls, 4);
    assert!(cold_interests
        .blobs
        .contains(&Handle::<SimpleArchive>::to_hash(cold.get_handle())));
    let absent = pile.snapshot().unwrap();
    assert!(!absent.contains_blob(cold.get_handle()).unwrap());
    let read = absent.attached(target).unwrap();
    assert_eq!(read.support().len(), 2);
    assert_eq!(read.residual().len(), 1);
    drop(read);
    let wants_before = absent.wants().unwrap().count();
    assert_eq!(wants_before, 1, "maintenance did not manufacture a WANT");
    assert!(!maintenance_changed(
        &absent,
        &pile.snapshot().unwrap(),
        &cold_interests
    ));

    writer.put::<SimpleArchive, _>(cold).unwrap();
    let resident = pile.snapshot().unwrap();
    assert!(
        maintenance_changed(&absent, &resident, &cold_interests),
        "blob-only arrival retries the failed input"
    );
    let (failures, complete_interests) =
        observed_maintenance_pass(&mut pile, &selected, &signer, &mut calls);
    assert_eq!(failures, 0);
    let complete = pile.snapshot().unwrap();
    assert_eq!(complete.attached(target).unwrap().support().len(), 3);
    assert!(maintenance_changed(
        &resident,
        &complete,
        &complete_interests
    ));
    let (failures, settled_interests) =
        observed_maintenance_pass(&mut pile, &selected, &signer, &mut calls);
    assert_eq!(failures, 0);
    assert!(!maintenance_changed(
        &complete,
        &pile.snapshot().unwrap(),
        &settled_interests
    ));
    assert_eq!(calls, 6, "one retry and one bounded self-write catch-up");
    writer.close().unwrap();
    pile.close().unwrap();
}

#[test]
fn maintenance_errors_keep_missing_descriptors_and_grant_definitions_as_interests() {
    use triblespace_core::capability::{capability_action, CapabilityProof, CapabilityResource};
    use triblespace_core::collection::{CollectionSnapshotExt, ACTION_WRITE};
    use triblespace_core::macros::entity;
    use triblespace_core::repo::CapabilityProofStore;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("scoped-authority.pile");
    std::fs::File::create(&path).unwrap();
    let root = SigningKey::from_bytes(&[62; 32]);
    let signer = SigningKey::from_bytes(&[63; 32]);
    let mut pile = Pile::open_as(&path, signer.verifying_key()).unwrap();
    let policy = direct_policy(root.verifying_key());
    // The signer writes the source through a delegated grant whose
    // definition is not here yet, so its member is not admitted, and the
    // attached target has nothing to attach until the definition arrives.
    let source = pile.collection("delegated source", policy.clone()).unwrap();
    let target = pile.attach(source, simple_to_succinct()).unwrap();
    pile.commit(
        source,
        &signer,
        entity! { metadata::description: "delegated member" },
    )
    .unwrap();
    let definition: Blob<SimpleArchive> = entity! {
        capability_action: ACTION_WRITE,
        metadata::description: "scoped maintenance test grant",
    }
    .facts()
    .clone()
    .to_blob();
    pile.insert_proof(CapabilityProof::new(
        CapabilityResource::from(source.handle()),
        &root,
        definition.get_handle(),
        signer.verifying_key(),
    ))
    .unwrap();

    let mut elsewhere = MemoryRepo::default();
    let late = elsewhere
        .collection("late selected descriptor", policy)
        .unwrap();
    let late_blob: Blob<SimpleArchive> = elsewhere.snapshot().unwrap().get(late.handle()).unwrap();
    let targets = [target.handle(), late.handle()];
    let mut calls = 0;
    let (failures, interests) = observed_maintenance_pass(&mut pile, &targets, &signer, &mut calls);
    assert_eq!(
        failures, 1,
        "the missing descriptor fails; the target has nothing to do"
    );
    assert!(interests.capability_proofs);
    for handle in [late.handle(), definition.get_handle()] {
        assert!(interests
            .blobs
            .contains(&Handle::<SimpleArchive>::to_hash(handle)));
    }
    assert!(!interests.all_records && !interests.all_blobs);
    let failed = pile.snapshot().unwrap();
    assert!(failed.attached(target).unwrap().cover().is_empty());
    pile.put::<UTF8String, _>("unrelated between failures")
        .unwrap();
    let unrelated = pile.snapshot().unwrap();
    assert!(!maintenance_changed(&failed, &unrelated, &interests));
    pile.put::<SimpleArchive, _>(definition).unwrap();
    pile.put::<SimpleArchive, _>(late_blob).unwrap();
    let available = pile.snapshot().unwrap();
    assert!(maintenance_changed(&unrelated, &available, &interests));
    let (failures, settled_interests) =
        observed_maintenance_pass(&mut pile, &targets, &signer, &mut calls);
    assert_eq!(failures, 0);
    let complete = pile.snapshot().unwrap();
    assert_eq!(complete.attached(target).unwrap().support().len(), 1);
    assert_eq!(calls, 2);
    assert!(maintenance_changed(
        &available,
        &complete,
        &settled_interests
    ));
    pile.close().unwrap();
}

#[test]
fn maintenance_name_lookup_remains_a_real_global_record_interest() {
    use triblespace_core::macros::entity;

    let mut pile = MemoryRepo::default();
    let signer = SigningKey::from_bytes(&[64; 32]);
    let source = pile
        .collection(
            "named maintenance target",
            direct_policy(signer.verifying_key()),
        )
        .unwrap();
    pile.commit(
        source,
        &signer,
        entity! { metadata::description: "named member" },
    )
    .unwrap();
    let snapshot = pile.snapshot().unwrap();
    let exact = ObservedStore::new(snapshot.clone());
    assert_eq!(
        resolve_maintenance_target(&exact, &format!("blake3:{}", handle_hex(source.handle())))
            .unwrap(),
        source.handle()
    );
    assert!(
        exact.dependencies().is_empty(),
        "an explicit handle needs no name inventory"
    );
    let named = ObservedStore::new(snapshot);
    assert_eq!(
        resolve_maintenance_target(&named, "name:named maintenance target").unwrap(),
        source.handle()
    );
    assert!(named.dependencies().all_records);
    assert!(!named.dependencies().all_blobs);
}

fn direct_policy(root: ed25519_dalek::VerifyingKey) -> CollectionPolicy {
    CollectionPolicy::new(AdmissionPolicy::direct(root), AdmissionPolicy::direct(root))
}

fn driver_fixture() -> (
    tempfile::TempDir,
    Pile,
    SigningKey,
    Collection<EntityIdSetBlob>,
) {
    use triblespace_core::macros::entity;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("native-maintenance.pile");
    std::fs::File::create(&path).unwrap();
    let signer = SigningKey::from_bytes(&[91; 32]);
    let mut pile = Pile::open_as(&path, signer.verifying_key()).unwrap();
    let source = pile
        .collection("native maintenance", direct_policy(signer.verifying_key()))
        .unwrap();
    let target = pile
        .attach(source, genid_attribute_values(metadata::supersedes.id()))
        .unwrap();
    let value = triblespace_core::id::genid();
    for description in ["first", "second"] {
        pile.commit(
            source,
            &signer,
            entity! { metadata::supersedes: &value, metadata::description: description },
        )
        .unwrap();
    }
    (directory, pile, signer, target)
}

#[tokio::test]
async fn native_driver_reports_real_work_then_becomes_quiet_and_closes() {
    let (directory, mut pile, signer, target) = driver_fixture();
    let mut driver = Driver::new(
        [Target::Handle(target.handle())],
        true,
        SuccinctBackend::Cpu,
    )
    .unwrap();
    let mut events = Vec::new();
    let first = driver
        .tick(&mut pile, &signer, &mut |event| events.push(event))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.failures, 0);
    assert!(first.published > 0);
    let starts = events
        .iter()
        .filter(|event| matches!(event, Event::HopStarted { .. }))
        .count();
    let finishes = events
        .iter()
        .filter(|event| matches!(event, Event::HopFinished { error: None, .. }))
        .count();
    assert_eq!(starts, finishes);
    assert_eq!(finishes, first.maintained);
    assert!(events.iter().any(
        |event| matches!(event, Event::HopFinished { publications, .. } if publications.attaches > 0)
    ));
    for _ in 0..3 {
        driver.tick(&mut pile, &signer, &mut |_| {}).await.unwrap();
    }
    events.clear();
    assert!(driver
        .tick(&mut pile, &signer, &mut |event| events.push(event))
        .await
        .unwrap()
        .is_none());
    assert!(events.is_empty(), "idle polls must not claim activity");
    drop(driver);
    pile.close().unwrap();
    Pile::open_as(
        &directory.path().join("native-maintenance.pile"),
        signer.verifying_key(),
    )
    .unwrap()
    .close()
    .unwrap();
}

#[tokio::test]
async fn cancelling_between_hops_stops_work_and_next_tick_resumes() {
    use std::future::Future;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};
    use triblespace_core::collection::CollectionSnapshotExt;

    let (_directory, mut pile, signer, target) = driver_fixture();
    let mut driver = Driver::new(
        [Target::Handle(target.handle())],
        true,
        SuccinctBackend::Cpu,
    )
    .unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let observed = Arc::clone(&events);
    let mut observer = move |event| observed.lock().unwrap().push(event);
    {
        let mut tick = Box::pin(driver.tick(&mut pile, &signer, &mut observer));
        let mut context = Context::from_waker(Waker::noop());
        assert!(matches!(tick.as_mut().poll(&mut context), Poll::Pending));
        assert!(
            events.lock().unwrap().is_empty(),
            "first boundary precedes any hop"
        );
        drop(tick);
    }
    {
        let mut tick = Box::pin(driver.tick(&mut pile, &signer, &mut observer));
        let mut context = Context::from_waker(Waker::noop());
        for _ in 0..64 {
            assert!(matches!(tick.as_mut().poll(&mut context), Poll::Pending));
            if events
                .lock()
                .unwrap()
                .iter()
                .any(|event| matches!(event, Event::HopFinished { .. }))
            {
                break;
            }
        }
        assert!(events
            .lock()
            .unwrap()
            .iter()
            .any(|event| matches!(event, Event::HopFinished { .. })));
        drop(tick);
    }
    let stopped = events.lock().unwrap().len();
    tokio::task::yield_now().await;
    assert_eq!(
        events.lock().unwrap().len(),
        stopped,
        "no detached maintenance worker"
    );
    let resumed = driver
        .tick(&mut pile, &signer, &mut observer)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resumed.failures, 0);
    assert!(!pile
        .snapshot()
        .unwrap()
        .attached(target)
        .unwrap()
        .support()
        .is_empty());
    drop(driver);
    pile.close().unwrap();
}

#[test]
fn interrupted_hop_observation_is_balanced_without_claiming_completion() {
    let mut events = Vec::new();
    let collection = Inline::new([92; 32]);
    let mut observer = |event| events.push(event);
    drop(HopObservation::start(&mut observer, collection));
    assert!(matches!(
        events.as_slice(),
        [Event::HopStarted { .. }, Event::HopCancelled { .. }]
    ));
}

/// A deterministic transport boundary over a real temporary pile. No sockets,
/// background tasks or timer race are needed to hold one acquisition in flight.
struct SuspendedStore {
    pile: Pile,
    acquiring: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl SnapshotSource for SuspendedStore {
    type Snapshot = <Pile as SnapshotSource>::Snapshot;
    type SnapshotError = <Pile as SnapshotSource>::SnapshotError;
    fn snapshot(&mut self) -> Result<Self::Snapshot, Self::SnapshotError> {
        self.pile.snapshot()
    }
}

impl BlobStorePut for SuspendedStore {
    type PutError = <Pile as BlobStorePut>::PutError;
    fn put<E, T>(&mut self, item: T) -> Result<Inline<Handle<E>>, Self::PutError>
    where
        E: triblespace_core::blob::BlobEncoding + 'static,
        T: IntoBlob<E>,
        Handle<E>: triblespace_core::inline::InlineEncoding,
    {
        self.pile.put(item)
    }
}

impl CollectionStore for SuspendedStore {
    type InsertError = <Pile as CollectionStore>::InsertError;
    fn insert(&mut self, record: CollectionRecord) -> Result<(), Self::InsertError> {
        self.pile.insert(record)
    }
}

impl triblespace_core::repo::CapabilityProofStore for SuspendedStore {
    type InsertError = <Pile as triblespace_core::repo::CapabilityProofStore>::InsertError;
    fn insert_proof(
        &mut self,
        proof: triblespace_core::capability::CapabilityProof,
    ) -> Result<(), Self::InsertError> {
        self.pile.insert_proof(proof)
    }
}

impl AsyncBlobStoreAcquire for SuspendedStore {
    type AcquireError = <Pile as AsyncBlobStoreAcquire>::AcquireError;
    async fn acquire(
        &mut self,
        _handle: Inline<Handle<triblespace_core::blob::encodings::UnknownBlob>>,
    ) -> Result<Option<anybytes::Bytes>, Self::AcquireError> {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct Active<'a>(&'a AtomicBool);
        impl Drop for Active<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        self.acquiring.store(true, Ordering::SeqCst);
        let _active = Active(&self.acquiring);
        std::future::pending().await
    }
    fn acquires_remotely(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn cancelling_an_active_acquisition_drops_it_and_closes_the_pile() {
    use std::future::Future;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };
    use std::task::{Context, Poll, Waker};
    use triblespace_core::macros::entity;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("suspended-acquisition.pile");
    std::fs::File::create(&path).unwrap();
    let signer = SigningKey::from_bytes(&[93; 32]);
    let mut pile = Pile::open_as(&path, signer.verifying_key()).unwrap();
    let mut elsewhere = MemoryRepo::for_host(signer.verifying_key());
    let source = elsewhere
        .collection("cold source", direct_policy(signer.verifying_key()))
        .unwrap();
    let target = elsewhere
        .attach(source, genid_attribute_values(metadata::supersedes.id()))
        .unwrap();
    let snapshot = elsewhere.snapshot().unwrap();
    let target_blob: Blob<SimpleArchive> = snapshot.get(target.handle()).unwrap();
    let parent_blob: Blob<SimpleArchive> = snapshot.get(source.handle()).unwrap();
    pile.put::<SimpleArchive, _>(target_blob).unwrap();
    let acquiring = Arc::new(AtomicBool::new(false));
    let mut store = SuspendedStore {
        pile,
        acquiring: Arc::clone(&acquiring),
    };
    let mut driver = Driver::new(
        [Target::Handle(target.handle())],
        false,
        SuccinctBackend::Cpu,
    )
    .unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let observed = Arc::clone(&events);
    let mut observer = move |event| observed.lock().unwrap().push(event);
    {
        let mut tick = Box::pin(driver.tick(&mut store, &signer, &mut observer));
        let mut context = Context::from_waker(Waker::noop());
        for _ in 0..64 {
            assert!(matches!(tick.as_mut().poll(&mut context), Poll::Pending));
            if acquiring.load(Ordering::SeqCst) {
                break;
            }
        }
        assert!(
            acquiring.load(Ordering::SeqCst),
            "real maintenance reached acquisition"
        );
        drop(tick);
    }
    assert!(
        !acquiring.load(Ordering::SeqCst),
        "dropping the tick dropped the acquisition"
    );
    assert!(events
        .lock()
        .unwrap()
        .iter()
        .any(|event| matches!(event, Event::HopCancelled { .. })));
    let stopped = events.lock().unwrap().len();
    tokio::task::yield_now().await;
    assert_eq!(events.lock().unwrap().len(), stopped);
    // No detached work keeps a mutable borrow: the same native driver/store can
    // resume directly after the formerly absent bytes arrive.
    store.pile.put::<SimpleArchive, _>(parent_blob).unwrap();
    store
        .pile
        .commit(
            source,
            &signer,
            entity! { metadata::description: "available after cancellation" },
        )
        .unwrap();
    let pass = driver
        .tick(&mut store.pile, &signer, &mut observer)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pass.failures, 0);
    drop(driver);
    store.pile.close().unwrap();
    Pile::open_as(&path, signer.verifying_key())
        .unwrap()
        .close()
        .unwrap();
}

#[tokio::test]
async fn native_name_selection_preserves_literal_whitespace() {
    use triblespace_core::macros::entity;
    let signer = SigningKey::from_bytes(&[94; 32]);
    let mut store = MemoryRepo::for_host(signer.verifying_key());
    let source = store
        .collection(
            "name ending in space ",
            direct_policy(signer.verifying_key()),
        )
        .unwrap();
    store
        .commit(
            source,
            &signer,
            entity! { metadata::description: "named member" },
        )
        .unwrap();
    let mut driver = Driver::new(
        [Target::Name("name ending in space ".into())],
        true,
        SuccinctBackend::Cpu,
    )
    .unwrap();
    let pass = driver
        .tick(&mut store, &signer, &mut |_| {})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pass.targets, 1);
    assert_eq!(pass.failures, 0);
}

use triblespace_core::collection::{registered_targets, AttachMapping, AttachedMapping};

/// An attached mapping this crate does not define, onto a representation it
/// knows: the supersedes id set under its own algorithm id. Minted with
/// `trible genid` on 2026-11-12 for this test: 05A39DCCB574AE6BE0AF228D4F515AA8.
const RENAMED_ID_SET: Id = triblespace_core::id::id_hex!("05A39DCCB574AE6BE0AF228D4F515AA8");

struct RenamedIdSetAlgorithm;

impl MetaDescribe for RenamedIdSetAlgorithm {
    fn describe() -> Fragment {
        use triblespace_core::macros::entity;
        let id = RENAMED_ID_SET;
        entity! {
            triblespace_core::id::ExclusiveId::force_ref(&id) @
                metadata::name: "test-renamed-supersedes-id-set",
                metadata::tag: metadata::KIND_COLLECTION_MAPPING_ALGORITHM,
        }
    }
}

struct RenamedIdSet;

impl AttachMapping for RenamedIdSet {
    type Target = EntityIdSetBlob;

    fn fragment(&self) -> Fragment {
        use triblespace_core::collection::records::{mapping_algorithm, KIND_COLLECTION_MAPPING};
        use triblespace_core::macros::entity;
        entity! { _ @
            metadata::tag: KIND_COLLECTION_MAPPING,
            mapping_algorithm*: <RenamedIdSetAlgorithm as MetaDescribe>::describe(),
        }
    }

    fn bind(
        _parent: &Fragment,
        attached: &Fragment,
    ) -> Result<Self, triblespace_core::collection::CollectionOperationError> {
        match descriptor::mapping_algorithm(attached.facts()) {
            Ok(Some(algorithm)) if algorithm == RENAMED_ID_SET => Ok(Self),
            other => Err(
                triblespace_core::collection::CollectionOperationError::Fatal(format!(
                    "not the renamed id set: {other:?}"
                )),
            ),
        }
    }

    fn map<R: StoreRead>(
        &self,
        node: &triblespace_core::blob::Blob<SimpleArchive>,
        siblings: &[triblespace_core::collection::CollectionData],
        reader: &R,
    ) -> Result<
        triblespace_core::blob::Blob<EntityIdSetBlob>,
        triblespace_core::collection::CollectionOperationError,
    > {
        <EntityIdSetBlob as triblespace_core::collection::CollectionAttachment>::map(
            &metadata::supersedes.id(),
            node,
            siblings,
            reader,
        )
    }
}

/// A Driver runs a registered attached mapping by its algorithm, where the
/// representation's canonical mapping refuses it; without the registration
/// the hop fails as before. `registered_targets` finds the index once an ATTACH
/// names it.
#[tokio::test]
async fn a_registered_attached_mapping_runs_by_its_algorithm() {
    use triblespace_core::collection::CollectionSnapshotExt;
    use triblespace_core::macros::entity;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("registered.pile");
    std::fs::File::create(&path).unwrap();
    let signer = SigningKey::from_bytes(&[91; 32]);
    let mut pile = Pile::open_as(&path, signer.verifying_key()).unwrap();
    let source = pile
        .collection("registered", direct_policy(signer.verifying_key()))
        .unwrap();
    let target = pile.attach(source, RenamedIdSet).unwrap();
    let value = triblespace_core::id::genid();
    pile.commit(source, &signer, entity! { metadata::supersedes: &value })
        .unwrap();
    let registration = AttachedMapping::<RenamedIdSet>::new(RENAMED_ID_SET);
    assert!(registered_targets(&pile.snapshot().unwrap(), &registration)
        .unwrap()
        .is_empty());

    let mut plain = Driver::new(
        [Target::Handle(target.handle())],
        false,
        SuccinctBackend::Cpu,
    )
    .unwrap();
    let pass = plain
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .unwrap();
    assert_eq!((pass.maintained, pass.failures), (0, 1));
    drop(plain);

    let mut driver = Driver::new(
        [Target::Handle(target.handle())],
        false,
        SuccinctBackend::Cpu,
    )
    .unwrap()
    .with_registered(registration);
    let mut events = Vec::new();
    let pass = driver
        .tick(&mut pile, &signer, &mut |event| events.push(event))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((pass.maintained, pass.failures), (1, 0));
    assert!(events.iter().any(
        |event| matches!(event, Event::HopFinished { publications, .. } if publications.attaches > 0)
    ));
    let snapshot = pile.snapshot().unwrap();
    assert_eq!(
        registered_targets(&snapshot, driver.registered()).unwrap(),
        vec![(target.handle(), RENAMED_ID_SET)]
    );
    let attached = snapshot.attached(target).unwrap();
    assert!(attached.residual().is_empty());
    drop((attached, snapshot));

    // A new commit: the next tick attaches it.
    pile.commit(
        source,
        &signer,
        entity! { metadata::supersedes: &triblespace_core::id::genid() },
    )
    .unwrap();
    let pass = driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .unwrap();
    assert_eq!((pass.maintained, pass.failures), (1, 0));
    assert!(pile
        .snapshot()
        .unwrap()
        .attached(target)
        .unwrap()
        .residual()
        .is_empty());
    drop(driver);
    pile.close().unwrap();
}

/// A derived mapping this crate does not define: the copy of each node,
/// under its own algorithm id, minted with `trible genid` on 2026-11-12 for
/// this test: 3ACEFFEACFE5C6AB0E24C22530189721.
const COPY_NODES: Id = triblespace_core::id::id_hex!("3ACEFFEACFE5C6AB0E24C22530189721");

struct CopyNodesAlgorithm;

impl MetaDescribe for CopyNodesAlgorithm {
    fn describe() -> Fragment {
        use triblespace_core::macros::entity;
        let id = COPY_NODES;
        entity! {
            triblespace_core::id::ExclusiveId::force_ref(&id) @
                metadata::name: "test-copy-nodes",
                metadata::tag: metadata::KIND_COLLECTION_MAPPING_ALGORITHM,
        }
    }
}

struct CopyNodes;

impl triblespace_core::collection::DeriveMapping for CopyNodes {
    type Source = SimpleArchive;
    type Target = SimpleArchive;

    fn fragment(&self) -> Fragment {
        use triblespace_core::collection::records::{mapping_algorithm, KIND_COLLECTION_MAPPING};
        use triblespace_core::macros::entity;
        entity! { _ @
            metadata::tag: KIND_COLLECTION_MAPPING,
            mapping_algorithm*: <CopyNodesAlgorithm as MetaDescribe>::describe(),
        }
    }

    fn bind(
        _source: &Fragment,
        target: &Fragment,
    ) -> Result<Self, triblespace_core::collection::CollectionOperationError> {
        match descriptor::mapping_algorithm(target.facts()) {
            Ok(Some(algorithm)) if algorithm == COPY_NODES => Ok(Self),
            other => Err(
                triblespace_core::collection::CollectionOperationError::Fatal(format!(
                    "not the copy: {other:?}"
                )),
            ),
        }
    }

    fn map<R: StoreRead>(
        &self,
        source: &triblespace_core::blob::Blob<SimpleArchive>,
        _reader: &R,
    ) -> Result<
        triblespace_core::blob::Blob<SimpleArchive>,
        triblespace_core::collection::CollectionOperationError,
    > {
        Ok(source.clone())
    }
}

/// The copy registration, counting the passes it is told about and saying
/// once that deferred work is due now.
struct Counted {
    inner: triblespace_core::collection::DerivedMapping<CopyNodes>,
    passes: std::sync::atomic::AtomicUsize,
    due: std::sync::Mutex<Option<Instant>>,
}

impl Mappings for Counted {
    fn runs(&self, algorithm: Id) -> bool {
        self.inner.runs(algorithm)
    }

    fn begin_pass<R: StoreRead>(&self, _snapshot: &R) {
        self.passes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *self.due.lock().unwrap() = None;
    }

    fn pending<R: StoreRead>(
        &self,
        snapshot: &R,
        handle: CollectionHandle,
        algorithm: Id,
    ) -> Result<usize, triblespace_core::collection::CollectionRealizationError> {
        self.inner.pending(snapshot, handle, algorithm)
    }

    fn maintain<'a, S>(
        &'a self,
        pile: &'a mut S,
        snapshot: &S::Snapshot,
        handle: CollectionHandle,
        algorithm: Id,
        signer: &'a SigningKey,
    ) -> triblespace_core::collection::Maintenance<'a, S>
    where
        S: Store + AsyncBlobStoreAcquire + Send,
    {
        self.inner
            .maintain(pile, snapshot, handle, algorithm, signer)
    }

    fn due(&self) -> Option<Instant> {
        *self.due.lock().unwrap()
    }
}

/// One Driver maintains an attached and a derived collection, each through
/// its registration; without the derived registration the derived hop fails
/// as before. A registration's due work makes a tick pass with no input
/// changed.
#[tokio::test]
async fn attached_and_derived_registrations_run_in_one_driver() {
    use std::sync::atomic::Ordering;
    use triblespace_core::collection::{CollectionSnapshotExt, DerivedMapping};
    use triblespace_core::macros::entity;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("both.pile");
    std::fs::File::create(&path).unwrap();
    let signer = SigningKey::from_bytes(&[91; 32]);
    let mut pile = Pile::open_as(&path, signer.verifying_key()).unwrap();
    let policy = direct_policy(signer.verifying_key());
    let source = pile.collection("both", policy.clone()).unwrap();
    let attached = pile.attach(source, RenamedIdSet).unwrap();
    let copy = pile.derive_with(source, CopyNodes, policy).unwrap();
    pile.commit(
        source,
        &signer,
        entity! { metadata::supersedes: &triblespace_core::id::genid() },
    )
    .unwrap();
    let targets = || {
        [
            Target::Handle(attached.handle()),
            Target::Handle(copy.handle()),
        ]
    };

    let mut plain = Driver::new(targets(), false, SuccinctBackend::Cpu)
        .unwrap()
        .with_registered(AttachedMapping::<RenamedIdSet>::new(RENAMED_ID_SET));
    let pass = plain
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (pass.maintained, pass.failures),
        (1, 1),
        "the copy is not registered"
    );
    drop(plain);
    // New input for both: a registered hop runs when its registration says
    // it has work, and the plain Driver already attached the first commit.
    pile.commit(
        source,
        &signer,
        entity! { metadata::supersedes: &triblespace_core::id::genid() },
    )
    .unwrap();

    let mut driver = Driver::new(targets(), false, SuccinctBackend::Cpu)
        .unwrap()
        .with_registered(AttachedMapping::<RenamedIdSet>::new(RENAMED_ID_SET))
        .with_registered(Counted {
            inner: DerivedMapping::new(COPY_NODES),
            passes: Default::default(),
            due: Default::default(),
        });
    let pass = driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .unwrap();
    assert_eq!((pass.maintained, pass.failures), (2, 0));
    let snapshot = pile.snapshot().unwrap();
    assert!(snapshot.attached(attached).unwrap().residual().is_empty());
    assert_eq!(
        driver
            .registered()
            .pending(&snapshot, copy.handle(), COPY_NODES)
            .unwrap(),
        0
    );
    assert_eq!(
        registered_targets(&snapshot, &driver.registered().1).unwrap(),
        vec![(copy.handle(), COPY_NODES)]
    );
    drop(snapshot);

    // Quiet: no input changed, nothing due.
    for _ in 0..3 {
        driver.tick(&mut pile, &signer, &mut |_| {}).await.unwrap();
    }
    assert!(driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .is_none());
    let passes = driver.registered().1.passes.load(Ordering::SeqCst);
    // Deferred work due now: the next tick passes although nothing changed.
    *driver.registered().1.due.lock().unwrap() = Some(Instant::now());
    assert!(driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .is_some());
    assert_eq!(
        driver.registered().1.passes.load(Ordering::SeqCst),
        passes + 1
    );
    drop(driver);
    pile.close().unwrap();
}

/// The copy registration whose first maintain defers its work, as a failed
/// bind does: it publishes nothing, says the work is due now, and leaves the
/// store unchanged.
struct Deferring {
    inner: triblespace_core::collection::DerivedMapping<CopyNodes>,
    attempts: std::sync::atomic::AtomicUsize,
    due: std::sync::Mutex<Option<Instant>>,
}

impl Mappings for Deferring {
    fn runs(&self, algorithm: Id) -> bool {
        self.inner.runs(algorithm)
    }

    fn pending<R: StoreRead>(
        &self,
        snapshot: &R,
        handle: CollectionHandle,
        algorithm: Id,
    ) -> Result<usize, triblespace_core::collection::CollectionRealizationError> {
        self.inner.pending(snapshot, handle, algorithm)
    }

    fn maintain<'a, S>(
        &'a self,
        pile: &'a mut S,
        snapshot: &S::Snapshot,
        handle: CollectionHandle,
        algorithm: Id,
        signer: &'a SigningKey,
    ) -> triblespace_core::collection::Maintenance<'a, S>
    where
        S: Store + AsyncBlobStoreAcquire + Send,
    {
        let attempt = self
            .attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if attempt == 0 {
            *self.due.lock().unwrap() = Some(Instant::now());
            return Box::pin(async move {
                pile.snapshot().map_err(|error| {
                    triblespace_core::collection::CollectionRealizationError::resolution(format!(
                        "{error:?}"
                    ))
                })
            });
        }
        *self.due.lock().unwrap() = None;
        self.inner
            .maintain(pile, snapshot, handle, algorithm, signer)
    }

    fn due(&self) -> Option<Instant> {
        *self.due.lock().unwrap()
    }
}

/// Work a registration deferred is done on its due pass although the store
/// has not changed: the Driver asks the registration whether a registered
/// hop has work instead of skipping it as unchanged.
#[tokio::test]
async fn a_due_registration_is_maintained_on_an_unchanged_store() {
    use std::sync::atomic::Ordering;
    use triblespace_core::collection::DerivedMapping;
    use triblespace_core::macros::entity;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("deferred.pile");
    std::fs::File::create(&path).unwrap();
    let signer = SigningKey::from_bytes(&[91; 32]);
    let mut pile = Pile::open_as(&path, signer.verifying_key()).unwrap();
    let policy = direct_policy(signer.verifying_key());
    let source = pile.collection("deferred", policy.clone()).unwrap();
    let copy = pile.derive_with(source, CopyNodes, policy).unwrap();
    pile.commit(
        source,
        &signer,
        entity! { metadata::supersedes: &triblespace_core::id::genid() },
    )
    .unwrap();
    let mut driver = Driver::new([Target::Handle(copy.handle())], false, SuccinctBackend::Cpu)
        .unwrap()
        .with_registered(Deferring {
            inner: DerivedMapping::new(COPY_NODES),
            attempts: Default::default(),
            due: Default::default(),
        });
    let pending = |pile: &mut Pile| {
        DerivedMapping::<CopyNodes>::new(COPY_NODES)
            .pending(&pile.snapshot().unwrap(), copy.handle(), COPY_NODES)
            .unwrap()
    };
    // The first pass defers: nothing derived, the work due now.
    driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(driver.registered().1.attempts.load(Ordering::SeqCst), 1);
    assert_eq!(pending(&mut pile), 1);
    // Nothing has changed in the store; the due pass maintains it anyway.
    let pass = driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(driver.registered().1.attempts.load(Ordering::SeqCst), 2);
    assert_eq!((pass.maintained, pass.failures), (1, 0));
    assert_eq!(pending(&mut pile), 0);
    drop(driver);
    pile.close().unwrap();
}

/// A registration can spend a bounded turn without publishing. Its explicit
/// Partial result, not a store delta or timer, requests the next turn.
#[tokio::test]
async fn registered_partial_without_publication_retries_then_complete_idles() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use triblespace_core::collection::{CollectionRealizationError, DerivedMapping, Maintenance};

    struct BoundedRegistration {
        inner: DerivedMapping<CopyNodes>,
        attempts: AtomicUsize,
    }

    impl Mappings for BoundedRegistration {
        fn runs(&self, algorithm: Id) -> bool {
            self.inner.runs(algorithm)
        }

        fn pending<R: StoreRead>(
            &self,
            _snapshot: &R,
            _handle: CollectionHandle,
            _algorithm: Id,
        ) -> Result<usize, CollectionRealizationError> {
            // After the first attempt only Progress::Partial requests work.
            Ok(usize::from(self.attempts.load(Ordering::SeqCst) == 0))
        }

        fn maintain<'a, S>(
            &'a self,
            _pile: &'a mut S,
            _snapshot: &S::Snapshot,
            _handle: CollectionHandle,
            _algorithm: Id,
            _signer: &'a SigningKey,
        ) -> Maintenance<'a, S>
        where
            S: Store + AsyncBlobStoreAcquire + Send,
        {
            panic!("bounded registration must retain its limited dispatch")
        }

        fn maintain_limited<'a, S>(
            &'a self,
            _pile: &'a mut S,
            snapshot: &S::Snapshot,
            _handle: CollectionHandle,
            _algorithm: Id,
            _signer: &'a SigningKey,
            budget: Budget,
        ) -> impl std::future::Future<
            Output = Result<(S::Snapshot, Progress), CollectionRealizationError>,
        > + Send
               + 'a
        where
            S: Store + AsyncBlobStoreAcquire + Send,
        {
            assert_eq!(budget, Budget::SourceBytes(17));
            let progress = if self.attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                Progress::Partial
            } else {
                Progress::Complete
            };
            let snapshot = snapshot.clone();
            async move { Ok((snapshot, progress)) }
        }
    }

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("partial-without-publication.pile");
    std::fs::File::create(&path).unwrap();
    let signer = SigningKey::from_bytes(&[91; 32]);
    let mut pile = Pile::open_as(&path, signer.verifying_key()).unwrap();
    let policy = direct_policy(signer.verifying_key());
    let source = pile
        .collection("partial without publication", policy.clone())
        .unwrap();
    let copy = pile.derive_with(source, CopyNodes, policy).unwrap();
    let mut driver = Driver::new([Target::Handle(copy.handle())], false, SuccinctBackend::Cpu)
        .unwrap()
        .with_registered(BoundedRegistration {
            inner: DerivedMapping::new(COPY_NODES),
            attempts: AtomicUsize::new(0),
        })
        // Nest the registration on the left of another tuple, exercising
        // forwarding rather than only direct Mappings dispatch.
        .with_registered(())
        .with_attachment_limit(Budget::SourceBytes(17));
    let before = std::fs::read(&path).unwrap();
    for attempts in 1..=2 {
        let pass = driver
            .tick(&mut pile, &signer, &mut |_| {})
            .await
            .unwrap()
            .unwrap();
        assert_eq!((pass.maintained, pass.published, pass.failures), (1, 0, 0));
        assert_eq!(
            driver.registered().0 .1.attempts.load(Ordering::SeqCst),
            attempts
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "a bounded turn published bytes"
        );
    }
    assert!(driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .is_none());
    assert_eq!(driver.registered().0 .1.attempts.load(Ordering::SeqCst), 2);
    drop(driver);
    pile.close().unwrap();
}

/// The source is already one merge, but its tiny rows name much larger texts.
/// Limiting only the SimpleArchive bytes would still build the whole index.
async fn bounded_bm25_backfill<M: Mappings>(
    tokenizer: triblespace_search::text_bm25::Bm25Tokenizer,
    registration: M,
    budget: u64,
) {
    use triblespace_core::collection::{CollectionMerge, CollectionSnapshotExt};
    use triblespace_core::macros::entity;
    use triblespace_search::text_bm25::TextAttributeToBm25;

    const FOUNDATIONS: usize = 8;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("bounded-bm25.pile");
    std::fs::File::create(&path).unwrap();
    let signer = SigningKey::from_bytes(&[92; 32]);
    let mut pile = Pile::open_as(&path, signer.verifying_key()).unwrap();
    let policy = direct_policy(signer.verifying_key());
    let source = pile
        .collection("cold text backlog", policy.clone())
        .unwrap();
    let target = pile
        .attach(
            source,
            TextAttributeToBm25 {
                attribute: metadata::description.id(),
                tokenizer,
            },
        )
        .unwrap();
    let mut nodes = Vec::new();
    let mut union = TribleSet::new();
    let mut text_bytes = 0;
    for index in 0..FOUNDATIONS {
        let text = format!("document{index} {}", "haystack ".repeat(1024));
        text_bytes += text.len() as u64;
        let fragment = entity! { metadata::description: text.as_str() };
        union += fragment.facts().clone();
        nodes.push(pile.commit(source, &signer, fragment).unwrap().data());
    }
    let merged: Blob<SimpleArchive> = union.to_blob();
    if budget > 0 {
        assert!(
            (merged.bytes.len() as u64) < budget,
            "this case must exercise referenced text, not source-row size"
        );
    }
    assert!(text_bytes > budget);
    let top = Handle::<SimpleArchive>::to_hash(pile.put::<SimpleArchive, _>(merged).unwrap());
    pile.insert(CollectionRecord::Merge(
        CollectionMerge::sign(&signer, source.handle(), nodes, top).unwrap(),
    ))
    .unwrap();
    let before = pile.snapshot().unwrap();
    assert_eq!(
        before.attached(target).unwrap().residual().len(),
        FOUNDATIONS
    );
    assert_eq!(cover_census(&before, source.handle()).unwrap().1, 1);
    drop(before);

    // A second target must become readable in the first tick, while the
    // cold text collection still has unfinished attachment work.
    let urgent_source = pile.collection("small urgent source", policy).unwrap();
    let urgent = pile
        .attach(
            urgent_source,
            genid_attribute_values(metadata::supersedes.id()),
        )
        .unwrap();
    pile.commit(
        urgent_source,
        &signer,
        entity! {
            metadata::supersedes: &triblespace_core::id::genid()
        },
    )
    .unwrap();
    let mut driver = Driver::new(
        [
            Target::Handle(target.handle()),
            Target::Handle(urgent.handle()),
        ],
        false,
        SuccinctBackend::Cpu,
    )
    .unwrap()
    .with_registered(registration)
    .with_attachment_limit(Budget::SourceBytes(budget));
    let first = driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.failures, 0);
    let first_snapshot = pile.snapshot().unwrap();
    let remaining = first_snapshot.attached(target).unwrap().residual().len();
    assert!(
        remaining > 0 && remaining < FOUNDATIONS,
        "one bounded tick must publish partial coverage, leaving backlog; remaining={remaining}"
    );
    assert!(
        first_snapshot
            .attached(urgent)
            .unwrap()
            .residual()
            .is_empty(),
        "the second target must not wait for the cold index to finish"
    );
    drop(first_snapshot);

    // No new writes arrive. The driver itself must keep retrying the
    // residual rather than mistaking a frozen source frontier for idle.
    let mut previous = remaining;
    for _ in 0..FOUNDATIONS {
        if previous == 0 {
            break;
        }
        let pass = driver.tick(&mut pile, &signer, &mut |_| {}).await.unwrap();
        assert!(
            pass.is_some(),
            "unfinished attachment work must schedule another tick"
        );
        assert_eq!(pass.unwrap().failures, 0);
        let snapshot = pile.snapshot().unwrap();
        let remaining = snapshot.attached(target).unwrap().residual().len();
        assert!(
            remaining < previous,
            "each bounded tick must make progress: {previous} -> {remaining}"
        );
        previous = remaining;
    }
    assert_eq!(
        previous, 0,
        "all source foundations eventually become readable"
    );
    let snapshot = pile.snapshot().unwrap();
    assert_eq!(
        snapshot.attached(target).unwrap().support().len(),
        FOUNDATIONS
    );
    assert!(!snapshot.records().unwrap().any(|record| matches!(
        record.unwrap(),
        CollectionRecord::Attach(record) if record.attached() == target.handle() && record.node() == top
    )), "the over-budget top merge must never be mapped, even after its children complete");
    drop(snapshot);
    // One post-publication catch-up is allowed; then the unchanged store
    // must stop causing passes.
    driver.tick(&mut pile, &signer, &mut |_| {}).await.unwrap();
    assert!(driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .is_none());
    drop(driver);
    pile.close().unwrap();
}

#[tokio::test]
async fn bounded_word_backfill_descends_referenced_text_and_keeps_other_targets_current() {
    bounded_bm25_backfill(
        triblespace_search::text_bm25::Bm25Tokenizer::Word,
        (),
        16 * 1024,
    )
    .await;
}

#[tokio::test]
async fn bounded_trigram_registration_descends_referenced_text_and_keeps_retrying() {
    use triblespace_search::text_bm25::{
        Bm25Tokenizer, TextAttributeToBm25, TEXT_ATTRIBUTE_TO_BM25,
    };
    bounded_bm25_backfill(
        Bm25Tokenizer::Trigram,
        AttachedMapping::<TextAttributeToBm25>::new(TEXT_ATTRIBUTE_TO_BM25),
        16 * 1024,
    )
    .await;
}

#[tokio::test]
async fn bounded_word_backfill_descends_source_bytes_and_allows_oversized_foundations() {
    // Zero is deliberately below every leaf's source and text size.
    // Only the first indivisible foundation can progress in each tick.
    bounded_bm25_backfill(triblespace_search::text_bm25::Bm25Tokenizer::Word, (), 0).await;
}

#[tokio::test]
async fn skipping_the_census_preserves_publications_and_wakeups() {
    for census in [true, false] {
        let (_directory, mut pile, signer, target) = driver_fixture();
        let mut driver = Driver::new(
            [Target::Handle(target.handle())],
            true,
            SuccinctBackend::Cpu,
        )
        .unwrap();
        if !census {
            driver = driver.without_census();
        }
        let mut attaches = 0;
        let mut reported = 0;
        let first = driver
            .tick(&mut pile, &signer, &mut |event| {
                if let Event::HopFinished {
                    census: counts,
                    publications,
                    error,
                    ..
                } = event
                {
                    assert!(error.is_none());
                    assert_eq!(counts.is_some(), census);
                    attaches += publications.attaches;
                    reported += 1;
                }
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.failures, 0);
        assert_eq!(first.maintained, reported);
        assert!(attaches > 0);
        assert!(driver
            .interests
            .records
            .contains(&CollectionRecordSelector::Collection(target.handle())));
        assert!(driver
            .tick(&mut pile, &signer, &mut |_| {})
            .await
            .unwrap()
            .is_some());
        assert!(driver
            .tick(&mut pile, &signer, &mut |_| {})
            .await
            .unwrap()
            .is_none());
        drop(driver);
        pile.close().unwrap();
    }
}

/// An up-to-date registered attached hop records its read dependencies when
/// `pending()` returns 0, so unrelated collection writes skip calling
/// `pending()` on it again — and a deferring sibling's `due()` wakes only the
/// deferring registration, not unrelated pure attached mappings.
#[tokio::test]
async fn unchanged_registered_hops_skip_pending_on_unrelated_writes_and_sibling_due() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use triblespace_core::collection::{CollectionSnapshotExt, DerivedMapping};
    use triblespace_core::macros::entity;

    struct CountingAttached {
        inner: AttachedMapping<RenamedIdSet>,
        pending_by_target: std::sync::Mutex<BTreeMap<CollectionHandle, usize>>,
        maintain_by_target: std::sync::Mutex<BTreeMap<CollectionHandle, usize>>,
    }

    impl CountingAttached {
        fn pending_calls(&self, handle: CollectionHandle) -> usize {
            *self
                .pending_by_target
                .lock()
                .unwrap()
                .get(&handle)
                .unwrap_or(&0)
        }

        fn maintain_calls(&self, handle: CollectionHandle) -> usize {
            *self
                .maintain_by_target
                .lock()
                .unwrap()
                .get(&handle)
                .unwrap_or(&0)
        }
    }

    impl Mappings for CountingAttached {
        fn runs(&self, algorithm: Id) -> bool {
            self.inner.runs(algorithm)
        }

        fn pending<R: StoreRead>(
            &self,
            snapshot: &R,
            handle: CollectionHandle,
            algorithm: Id,
        ) -> Result<usize, triblespace_core::collection::CollectionRealizationError> {
            *self
                .pending_by_target
                .lock()
                .unwrap()
                .entry(handle)
                .or_insert(0) += 1;
            self.inner.pending(snapshot, handle, algorithm)
        }

        fn maintain<'a, S>(
            &'a self,
            pile: &'a mut S,
            snapshot: &S::Snapshot,
            handle: CollectionHandle,
            algorithm: Id,
            signer: &'a SigningKey,
        ) -> triblespace_core::collection::Maintenance<'a, S>
        where
            S: Store + AsyncBlobStoreAcquire + Send,
        {
            *self
                .maintain_by_target
                .lock()
                .unwrap()
                .entry(handle)
                .or_insert(0) += 1;
            self.inner.maintain(pile, snapshot, handle, algorithm, signer)
        }
    }

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("skip-pending.pile");
    std::fs::File::create(&path).unwrap();
    let signer = SigningKey::from_bytes(&[93; 32]);
    let mut pile = Pile::open_as(&path, signer.verifying_key()).unwrap();
    let policy = direct_policy(signer.verifying_key());

    let source_a = pile.collection("source-a", policy.clone()).unwrap();
    let att_a = pile.attach(source_a, RenamedIdSet).unwrap();
    let source_b = pile.collection("source-b", policy.clone()).unwrap();
    let att_b = pile.attach(source_b, RenamedIdSet).unwrap();
    let source_c = pile.collection("source-c", policy.clone()).unwrap();
    let copy_c = pile.derive_with(source_c, CopyNodes, policy).unwrap();

    // Bring A completely up-to-date BEFORE starting the driver so A hits
    // `pending() == 0` on Pass 1. Give C one commit so Deferring defers it.
    pile.commit(
        source_a,
        &signer,
        entity! { metadata::supersedes: &triblespace_core::id::genid() },
    )
    .unwrap();
    pile.maintain_attached_with::<RenamedIdSet>(att_a, &signer)
        .await
        .unwrap();
    pile.commit(
        source_c,
        &signer,
        entity! { metadata::supersedes: &triblespace_core::id::genid() },
    )
    .unwrap();

    let mut driver = Driver::new(
        [
            Target::Handle(att_a.handle()),
            Target::Handle(att_b.handle()),
            Target::Handle(copy_c.handle()),
        ],
        true,
        SuccinctBackend::Cpu,
    )
    .unwrap()
    .with_registered(CountingAttached {
        inner: AttachedMapping::new(RENAMED_ID_SET),
        pending_by_target: Default::default(),
        maintain_by_target: Default::default(),
    })
    .with_registered(Deferring {
        inner: DerivedMapping::new(COPY_NODES),
        attempts: AtomicUsize::new(0),
        due: Default::default(),
    });

    // Pass 1: changed attached mappings A and B skip redundant pending() and
    // run maintain once (caching MaintenanceHop); C defers with `due = Some(now)`.
    driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(driver.registered().0 .1.pending_calls(att_a.handle()), 0);
    assert_eq!(driver.registered().0 .1.pending_calls(att_b.handle()), 0);
    let a_after_pass1 = driver.registered().0 .1.maintain_calls(att_a.handle());
    let b_after_pass1 = driver.registered().0 .1.maintain_calls(att_b.handle());
    assert_eq!(a_after_pass1, 1);
    assert_eq!(b_after_pass1, 1);
    assert_eq!(driver.registered().1.attempts.load(Ordering::SeqCst), 1);

    // Pass 2: C is due on an unchanged store. C runs and completes, while
    // neither A nor B re-calls `pending()` or `maintain()`.
    driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(driver.registered().1.attempts.load(Ordering::SeqCst), 2);
    assert_eq!(driver.registered().0 .1.pending_calls(att_a.handle()), 0);
    assert_eq!(driver.registered().0 .1.pending_calls(att_b.handle()), 0);
    assert_eq!(
        driver.registered().0 .1.maintain_calls(att_a.handle()),
        a_after_pass1,
        "deferring sibling due must not re-check unrelated attached mapping A"
    );
    assert_eq!(
        driver.registered().0 .1.maintain_calls(att_b.handle()),
        b_after_pass1,
        "deferring sibling due must not re-check unrelated attached mapping B"
    );
    // Settle any catch-up pass from C's publication.
    while driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .is_some()
    {}
    let a_quiet = driver.registered().0 .1.maintain_calls(att_a.handle());
    assert_eq!(a_quiet, a_after_pass1);

    // Commit ONLY to source_b: B attaches it, while A does NOT re-call pending() or maintain().
    pile.commit(
        source_b,
        &signer,
        entity! { metadata::supersedes: &triblespace_core::id::genid() },
    )
    .unwrap();
    let mut b_ticks = 0usize;
    while driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .is_some()
    {
        b_ticks += 1;
        assert!(b_ticks <= 4);
    }
    assert_eq!(driver.registered().0 .1.pending_calls(att_a.handle()), 0);
    assert_eq!(
        driver.registered().0 .1.maintain_calls(att_a.handle()),
        a_quiet,
        "unrelated commit on source_b must not re-check unchanged att_a"
    );
    assert!(
        pile.snapshot()
            .unwrap()
            .attached(att_b)
            .unwrap()
            .residual()
            .is_empty()
    );

    // Now commit to source_a: A wakes up from its cached pending dependencies
    // and attaches the new commit.
    pile.commit(
        source_a,
        &signer,
        entity! { metadata::supersedes: &triblespace_core::id::genid() },
    )
    .unwrap();
    let mut a_ticks = 0usize;
    while driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .is_some()
    {
        a_ticks += 1;
        assert!(a_ticks <= 4);
    }
    assert_eq!(driver.registered().0 .1.pending_calls(att_a.handle()), 0);
    assert!(
        driver.registered().0 .1.maintain_calls(att_a.handle()) > a_quiet,
        "commit on source_a must wake att_a"
    );
    assert!(
        pile.snapshot()
            .unwrap()
            .attached(att_a)
            .unwrap()
            .residual()
            .is_empty()
    );

    drop(driver);
    pile.close().unwrap();
}

/// A registration whose `due()` dynamically returns `Some(Instant::now())`
/// (like WeMM's `waiting`/`stopped` state) and whose `begin_pass` consumes that
/// immediate deadline while leaving a separate future retry deadline set must
/// still wake and maintain on an unchanged store without forcing unrelated
/// attached registrations to re-check `pending()`.
#[tokio::test]
async fn dynamic_due_now_and_consumed_deadline_with_future_retry_still_run() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use triblespace_core::collection::{CollectionSnapshotExt, DerivedMapping};
    use triblespace_core::macros::entity;

    struct CountingAttached {
        inner: AttachedMapping<RenamedIdSet>,
        pending_calls: AtomicUsize,
        maintain_calls: AtomicUsize,
    }

    impl Mappings for CountingAttached {
        fn runs(&self, algorithm: Id) -> bool {
            self.inner.runs(algorithm)
        }

        fn pending<R: StoreRead>(
            &self,
            snapshot: &R,
            handle: CollectionHandle,
            algorithm: Id,
        ) -> Result<usize, triblespace_core::collection::CollectionRealizationError> {
            self.pending_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.pending(snapshot, handle, algorithm)
        }

        fn maintain<'a, S>(
            &'a self,
            pile: &'a mut S,
            snapshot: &S::Snapshot,
            handle: CollectionHandle,
            algorithm: Id,
            signer: &'a SigningKey,
        ) -> triblespace_core::collection::Maintenance<'a, S>
        where
            S: Store + AsyncBlobStoreAcquire + Send,
        {
            self.maintain_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.maintain(pile, snapshot, handle, algorithm, signer)
        }
    }

    struct DynamicDueWithFutureRetry {
        inner: DerivedMapping<CopyNodes>,
        attempts: AtomicUsize,
        waiting: AtomicBool,
        future_retry: std::sync::Mutex<Option<Instant>>,
    }

    impl Mappings for DynamicDueWithFutureRetry {
        fn runs(&self, algorithm: Id) -> bool {
            self.inner.runs(algorithm)
        }

        fn begin_pass<R: StoreRead>(&self, _snapshot: &R) {
            // Consumes the immediate `waiting` deadline while leaving a
            // separate future retry deadline intact.
            self.waiting.store(false, Ordering::SeqCst);
        }

        fn pending<R: StoreRead>(
            &self,
            snapshot: &R,
            handle: CollectionHandle,
            algorithm: Id,
        ) -> Result<usize, triblespace_core::collection::CollectionRealizationError> {
            self.inner.pending(snapshot, handle, algorithm)
        }

        fn maintain<'a, S>(
            &'a self,
            pile: &'a mut S,
            snapshot: &S::Snapshot,
            handle: CollectionHandle,
            algorithm: Id,
            signer: &'a SigningKey,
        ) -> triblespace_core::collection::Maintenance<'a, S>
        where
            S: Store + AsyncBlobStoreAcquire + Send,
        {
            let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
            if attempt == 0 {
                // Defer: mark both an immediate `waiting` pass (returns fresh
                // `Instant::now()` inside `due()`) and an unrelated future
                // retry deadline.
                self.waiting.store(true, Ordering::SeqCst);
                *self.future_retry.lock().unwrap() =
                    Some(Instant::now() + Duration::from_secs(60));
                return Box::pin(async move {
                    pile.snapshot().map_err(|error| {
                        triblespace_core::collection::CollectionRealizationError::resolution(
                            format!("{error:?}"),
                        )
                    })
                });
            }
            *self.future_retry.lock().unwrap() = None;
            self.inner.maintain(pile, snapshot, handle, algorithm, signer)
        }

        fn due(&self) -> Option<Instant> {
            if self.waiting.load(Ordering::SeqCst) {
                // Tiny delay so any `Instant::now()` sampled BEFORE calling
                // `due()` deterministically fails `at <= before`.
                std::thread::sleep(Duration::from_micros(50));
                return Some(Instant::now());
            }
            *self.future_retry.lock().unwrap()
        }
    }

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("dynamic-due.pile");
    std::fs::File::create(&path).unwrap();
    let signer = SigningKey::from_bytes(&[97; 32]);
    let mut pile = Pile::open_as(&path, signer.verifying_key()).unwrap();
    let policy = direct_policy(signer.verifying_key());

    let source_a = pile.collection("source-a", policy.clone()).unwrap();
    let att_a = pile.attach(source_a, RenamedIdSet).unwrap();
    pile.commit(
        source_a,
        &signer,
        entity! { metadata::supersedes: &triblespace_core::id::genid() },
    )
    .unwrap();
    pile.maintain_attached_with::<RenamedIdSet>(att_a, &signer)
        .await
        .unwrap();

    let source_c = pile.collection("source-c", policy.clone()).unwrap();
    let copy_c = pile.derive_with(source_c, CopyNodes, policy).unwrap();
    pile.commit(
        source_c,
        &signer,
        entity! { metadata::supersedes: &triblespace_core::id::genid() },
    )
    .unwrap();

    let mut driver = Driver::new(
        [Target::Handle(att_a.handle()), Target::Handle(copy_c.handle())],
        true,
        SuccinctBackend::Cpu,
    )
    .unwrap()
    .with_registered(CountingAttached {
        inner: AttachedMapping::new(RENAMED_ID_SET),
        pending_calls: AtomicUsize::new(0),
        maintain_calls: AtomicUsize::new(0),
    })
    .with_registered(DynamicDueWithFutureRetry {
        inner: DerivedMapping::new(COPY_NODES),
        attempts: AtomicUsize::new(0),
        waiting: AtomicBool::new(false),
        future_retry: Default::default(),
    });

    // Pass 1: A sees pending=0 and caches; C defers with `waiting=true` and a
    // +60s `future_retry`.
    driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        driver.registered().0 .1.pending_calls.load(Ordering::SeqCst),
        0
    );
    assert_eq!(
        driver.registered().0 .1.maintain_calls.load(Ordering::SeqCst),
        1
    );
    assert_eq!(driver.registered().1.attempts.load(Ordering::SeqCst), 1);

    // Pass 2 on an unchanged store: `due()` returns fresh `Some(Instant::now())`,
    // `begin_pass` clears `waiting` leaving `Some(+60s)`, and C MUST STILL RUN
    // while A does NOT re-call `pending()` or `maintain()`.
    let pass = driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .expect("dynamic Instant::now() due must trigger a pass");
    assert_eq!(pass.failures, 0);
    assert_eq!(driver.registered().1.attempts.load(Ordering::SeqCst), 2);
    assert_eq!(
        driver.registered().0 .1.pending_calls.load(Ordering::SeqCst),
        0,
        "unrelated attached mapping must not re-check pending when sibling due fires"
    );
    assert_eq!(
        driver.registered().0 .1.maintain_calls.load(Ordering::SeqCst),
        1,
        "unrelated attached mapping must not re-maintain when sibling due fires"
    );
    assert_eq!(
        DerivedMapping::<CopyNodes>::new(COPY_NODES)
            .pending(&pile.snapshot().unwrap(), copy_c.handle(), COPY_NODES)
            .unwrap(),
        0
    );
    assert!(pile
        .snapshot()
        .unwrap()
        .attached(att_a)
        .unwrap()
        .residual()
        .is_empty());

    drop(driver);
    pile.close().unwrap();
}

/// Non-partial targets run ahead of already-backlogged (`Progress::Partial`)
/// targets on every subsequent pass regardless of per-author hash order, and
/// fresh commits arriving during one Partial hop are serviced before the next
/// Partial target runs.
#[tokio::test]
async fn non_partial_targets_run_before_partial_backlog_and_between_partial_hops() {
    use std::sync::Mutex;
    use triblespace::macros::entity;
    use triblespace_core::collection::{CollectionRealizationError, DerivedMapping, Maintenance};

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("partial-priority.pile");
    std::fs::File::create(&path).unwrap();
    let signer = SigningKey::from_bytes(&[77; 32]);
    let mut pile = Pile::open_as(&path, signer.verifying_key()).unwrap();
    let policy = direct_policy(signer.verifying_key());

    // Mint enough collections so at least one Partial handle sorts BEFORE the
    // non-partial handle under the per-author hash order, making the tiering
    // check non-vacuous.
    let author = signer.verifying_key().to_bytes();
    let hash_rank = |h: CollectionHandle| {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"trible/maintenance-target-order");
        hasher.update(&author);
        hasher.update(&h.raw);
        (*hasher.finalize().as_bytes(), h.raw)
    };
    let mut candidates = Vec::new();
    for idx in 0..8usize {
        let src = pile
            .collection(&format!("tier-src-{idx}"), policy.clone())
            .unwrap();
        let copy = pile.derive_with(src, CopyNodes, policy.clone()).unwrap();
        candidates.push((src, copy));
    }
    let hot_root = candidates
        .iter()
        .map(|(src, _)| *src)
        .max_by_key(|h| hash_rank(h.handle()))
        .unwrap();
    let mut copies: Vec<_> = candidates
        .iter()
        .map(|(_, copy)| *copy)
        .filter(|c| hash_rank(c.handle()) < hash_rank(hot_root.handle()))
        .collect();
    copies.sort_by_key(|c| hash_rank(c.handle()));
    assert!(
        copies.len() >= 2,
        "need at least two copies sorting ahead of hot_root in per-author hash order"
    );
    let partial_a = copies[0];
    let partial_b = copies[1];
    assert!(hash_rank(partial_a.handle()) < hash_rank(hot_root.handle()));
    assert!(hash_rank(partial_b.handle()) < hash_rank(hot_root.handle()));

    struct MidPassInject {
        inner: DerivedMapping<CopyNodes>,
        partial_handles: BTreeSet<CollectionHandle>,
        remaining_partial: Mutex<BTreeMap<CollectionHandle, usize>>,
        inject_on_handle: CollectionHandle,
        inject_target: Collection<SimpleArchive>,
        inject_done: std::sync::atomic::AtomicBool,
    }

    impl Mappings for MidPassInject {
        fn runs(&self, algorithm: Id) -> bool {
            self.inner.runs(algorithm)
        }

        fn pending<R: StoreRead>(
            &self,
            _snapshot: &R,
            handle: CollectionHandle,
            _algorithm: Id,
        ) -> Result<usize, CollectionRealizationError> {
            Ok(usize::from(
                self.remaining_partial
                    .lock()
                    .unwrap()
                    .get(&handle)
                    .copied()
                    .unwrap_or(0)
                    > 0,
            ))
        }

        fn maintain<'a, S>(
            &'a self,
            _pile: &'a mut S,
            _snapshot: &S::Snapshot,
            _handle: CollectionHandle,
            _algorithm: Id,
            _signer: &'a SigningKey,
        ) -> Maintenance<'a, S>
        where
            S: Store + AsyncBlobStoreAcquire + Send,
        {
            panic!("mid-pass inject registration uses maintain_limited")
        }

        fn maintain_limited<'a, S>(
            &'a self,
            pile: &'a mut S,
            snapshot: &S::Snapshot,
            handle: CollectionHandle,
            _algorithm: Id,
            signer: &'a SigningKey,
            _budget: Budget,
        ) -> impl std::future::Future<
            Output = Result<(S::Snapshot, Progress), CollectionRealizationError>,
        > + Send
               + 'a
        where
            S: Store + AsyncBlobStoreAcquire + Send,
        {
            let progress = if self.partial_handles.contains(&handle) {
                let mut map = self.remaining_partial.lock().unwrap();
                let left = map.entry(handle).or_insert(0);
                if *left > 0 {
                    *left -= 1;
                }
                if *left > 0 {
                    Progress::Partial
                } else {
                    // On the second pass of `partial_a`, write a new commit to
                    // `hot_root` so the driver must service `hot_root` before
                    // starting `partial_b`.
                    if handle == self.inject_on_handle
                        && !self.inject_done.swap(true, std::sync::atomic::Ordering::SeqCst)
                    {
                        pile.commit(
                            self.inject_target,
                            signer,
                            entity! { metadata::supersedes: &triblespace_core::id::genid() },
                        )
                        .unwrap();
                    }
                    Progress::Complete
                }
            } else {
                Progress::Complete
            };
            let snapshot = snapshot.clone();
            async move { Ok((snapshot, progress)) }
        }
    }

    let mut driver = Driver::new(
        [
            Target::Handle(partial_a.handle()),
            Target::Handle(partial_b.handle()),
            Target::Handle(hot_root.handle()),
        ],
        false,
        SuccinctBackend::Cpu,
    )
    .unwrap()
    .with_registered(MidPassInject {
        inner: DerivedMapping::new(COPY_NODES),
        partial_handles: BTreeSet::from([partial_a.handle(), partial_b.handle()]),
        remaining_partial: Mutex::new(BTreeMap::from([
            (partial_a.handle(), 2),
            (partial_b.handle(), 2),
        ])),
        inject_on_handle: partial_a.handle(),
        inject_target: hot_root,
        inject_done: std::sync::atomic::AtomicBool::new(false),
    });

    // Pass 1 marks partial_a and partial_b Partial, hot_root Complete.
    driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .unwrap();

    // Write a new commit to `hot_root`, which has HIGHER hash rank than both
    // Partial backlogs. During Pass 2, `partial_a` also injects another commit
    // into `hot_root` before `partial_b` runs.
    pile.commit(
        hot_root,
        &signer,
        entity! { metadata::supersedes: &triblespace_core::id::genid() },
    )
    .unwrap();
    let mut observed_starts = Vec::new();
    driver
        .tick(&mut pile, &signer, &mut |event| {
            if let Event::HopStarted { collection } = event {
                observed_starts.push(collection);
            }
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        observed_starts,
        vec![
            hot_root.handle(),
            partial_a.handle(),
            hot_root.handle(),
            partial_b.handle(),
        ],
        "non-partial hot_root must run before partial_a and again before partial_b when dirtied mid-pass"
    );

    drop(driver);
    pile.close().unwrap();
}

/// A fresh handle that turns `Partial` during the pass (even when it publishes
/// and dirties its own watched source) or fails (`retry_on_pass`) must NOT be
/// re-run between subsequent `Partial` backlog hops.
#[tokio::test]
async fn mid_pass_recheck_skips_newly_partial_and_failing_fresh_handles() {
    use std::sync::Mutex;
    use triblespace::macros::entity;
    use triblespace_core::collection::{CollectionRealizationError, DerivedMapping, Maintenance};

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("partial-recheck-filter.pile");
    std::fs::File::create(&path).unwrap();
    let signer = SigningKey::from_bytes(&[83; 32]);
    let mut pile = Pile::open_as(&path, signer.verifying_key()).unwrap();
    let policy = direct_policy(signer.verifying_key());

    let src_p1 = pile.collection("filter-p1", policy.clone()).unwrap();
    let p1 = pile.derive_with(src_p1, CopyNodes, policy.clone()).unwrap();
    let src_p2 = pile.collection("filter-p2", policy.clone()).unwrap();
    let p2 = pile.derive_with(src_p2, CopyNodes, policy.clone()).unwrap();
    let src_newly = pile.collection("filter-newly", policy.clone()).unwrap();
    let newly_partial = pile.derive_with(src_newly, CopyNodes, policy.clone()).unwrap();
    let src_fail = pile.collection("filter-fail", policy.clone()).unwrap();
    let failing = pile.derive_with(src_fail, CopyNodes, policy.clone()).unwrap();

    struct FilterRegistration {
        inner: DerivedMapping<CopyNodes>,
        established: BTreeSet<CollectionHandle>,
        newly_partial: CollectionHandle,
        newly_src: Collection<SimpleArchive>,
        failing: CollectionHandle,
        fail_src: Collection<SimpleArchive>,
        pass_two: std::sync::atomic::AtomicBool,
        counts: Mutex<BTreeMap<CollectionHandle, usize>>,
    }

    impl Mappings for FilterRegistration {
        fn runs(&self, algorithm: Id) -> bool {
            self.inner.runs(algorithm)
        }

        fn pending<R: StoreRead>(
            &self,
            _snapshot: &R,
            _handle: CollectionHandle,
            _algorithm: Id,
        ) -> Result<usize, CollectionRealizationError> {
            Ok(1)
        }

        fn maintain<'a, S>(
            &'a self,
            _pile: &'a mut S,
            _snapshot: &S::Snapshot,
            _handle: CollectionHandle,
            _algorithm: Id,
            _signer: &'a SigningKey,
        ) -> Maintenance<'a, S>
        where
            S: Store + AsyncBlobStoreAcquire + Send,
        {
            panic!("filter registration uses maintain_limited")
        }

        fn maintain_limited<'a, S>(
            &'a self,
            pile: &'a mut S,
            snapshot: &S::Snapshot,
            handle: CollectionHandle,
            _algorithm: Id,
            signer: &'a SigningKey,
            _budget: Budget,
        ) -> impl std::future::Future<
            Output = Result<(S::Snapshot, Progress), CollectionRealizationError>,
        > + Send
               + 'a
        where
            S: Store + AsyncBlobStoreAcquire + Send,
        {
            let is_pass_two = self.pass_two.load(std::sync::atomic::Ordering::SeqCst);
            if is_pass_two {
                *self.counts.lock().unwrap().entry(handle).or_insert(0) += 1;
            }
            if handle == self.newly_partial {
                let _ = snapshot.select_records(&BTreeSet::from([
                    CollectionRecordSelector::Collection(self.newly_src.handle()),
                ]));
            } else if handle == self.failing {
                let _ = snapshot.select_records(&BTreeSet::from([
                    CollectionRecordSelector::Collection(self.fail_src.handle()),
                ]));
            }
            let outcome = if self.established.contains(&handle) {
                Ok((snapshot.clone(), Progress::Partial))
            } else if handle == self.newly_partial && is_pass_two {
                // Dirty `newly_src` AND return `Partial`: `needs_work` would
                // return true without the `Complete` filter, so the test fails
                // if the filter is absent.
                pile.commit(
                    self.newly_src,
                    signer,
                    entity! { metadata::supersedes: &triblespace_core::id::genid() },
                )
                .unwrap();
                Ok((snapshot.clone(), Progress::Partial))
            } else if handle == self.failing && is_pass_two {
                Err(CollectionRealizationError::Derive {
                    input: triblespace_core::inline::Inline::new([0u8; 32]),
                    reason: "intentional fresh-handle failure".into(),
                })
            } else {
                Ok((snapshot.clone(), Progress::Complete))
            };
            async move { outcome }
        }
    }

    let mut driver = Driver::new(
        [
            Target::Handle(p1.handle()),
            Target::Handle(p2.handle()),
            Target::Handle(newly_partial.handle()),
            Target::Handle(failing.handle()),
        ],
        false,
        SuccinctBackend::Cpu,
    )
    .unwrap()
    .with_registered(FilterRegistration {
        inner: DerivedMapping::new(COPY_NODES),
        established: BTreeSet::from([p1.handle(), p2.handle()]),
        newly_partial: newly_partial.handle(),
        newly_src: src_newly,
        failing: failing.handle(),
        fail_src: src_fail,
        pass_two: std::sync::atomic::AtomicBool::new(false),
        counts: Mutex::new(BTreeMap::new()),
    });

    // Pass 1: p1 and p2 become established Partial backlogs; newly_partial and
    // failing observe their sources and finish Complete so both start Pass 2
    // in the fresh tier.
    driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .unwrap();

    // Dirty both fresh handles' observed sources so both genuinely run in
    // Pass 2's fresh tier, where newly_partial turns Partial and failing errs.
    pile.commit(
        src_newly,
        &signer,
        entity! { metadata::supersedes: &triblespace_core::id::genid() },
    )
    .unwrap();
    pile.commit(
        src_fail,
        &signer,
        entity! { metadata::supersedes: &triblespace_core::id::genid() },
    )
    .unwrap();
    driver
        .registered()
        .1
        .pass_two
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let pass = driver
        .tick(&mut pile, &signer, &mut |_| {})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pass.failures, 1);
    let counts = driver.registered().1.counts.lock().unwrap().clone();
    assert_eq!(
        counts.get(&newly_partial.handle()).copied(),
        Some(1),
        "newly-Partial writer must run only once, not re-run between p1 and p2"
    );
    assert_eq!(
        counts.get(&failing.handle()).copied(),
        Some(1),
        "failing fresh handle must not retry between p1 and p2"
    );
    assert_eq!(counts.get(&p1.handle()).copied(), Some(1));
    assert_eq!(counts.get(&p2.handle()).copied(), Some(1));

    drop(driver);
    pile.close().unwrap();
}

#[tokio::test]
async fn pending_checked_event_is_emitted_even_when_pending_is_zero() {
    use triblespace_core::collection::{CollectionRealizationError, DerivedMapping, Maintenance};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pending.pile");
    std::fs::File::create(&path).unwrap();
    let signer = SigningKey::from_bytes(&[88; 32]);
    let mut pile = Pile::open_as(&path, signer.verifying_key()).unwrap();
    let policy = direct_policy(signer.verifying_key());
    let src = pile.collection("src-pending", policy.clone()).unwrap();
    let target = pile.derive_with(src, CopyNodes, policy).unwrap();

    struct ZeroPending(DerivedMapping<CopyNodes>);

    impl Mappings for ZeroPending {
        fn runs(&self, algorithm: Id) -> bool {
            self.0.runs(algorithm)
        }

        fn pending<R: StoreRead>(
            &self,
            _snapshot: &R,
            _handle: CollectionHandle,
            _algorithm: Id,
        ) -> Result<usize, CollectionRealizationError> {
            Ok(0)
        }

        fn maintain<'a, S>(
            &'a self,
            _pile: &'a mut S,
            _snapshot: &S::Snapshot,
            _handle: CollectionHandle,
            _algorithm: Id,
            _signer: &'a SigningKey,
        ) -> Maintenance<'a, S>
        where
            S: Store + AsyncBlobStoreAcquire + Send,
        {
            panic!("zero-pending target must not invoke maintain")
        }
    }

    let mut driver = Driver::new([Target::Handle(target.handle())], false, SuccinctBackend::Cpu)
        .unwrap()
        .with_registered(ZeroPending(DerivedMapping::new(COPY_NODES)));

    let mut events = Vec::new();
    driver
        .tick(&mut pile, &signer, &mut |event| events.push(event))
        .await
        .unwrap()
        .unwrap();

    assert!(
        events.iter().any(|event| matches!(
            event,
            Event::PendingChecked {
                collection,
                algorithm,
                pending: Some(0),
                ..
            } if *collection == target.handle() && *algorithm == COPY_NODES
        )),
        "expected PendingChecked(pending=0) even when hop is skipped; got {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::HopStarted { .. })),
        "zero-pending target must skip HopStarted"
    );

    drop(driver);
    pile.close().unwrap();
}


#[tokio::test]
async fn attached_hop_skips_redundant_pending_and_does_not_self_trigger_repeat() {
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use triblespace_core::collection::{CollectionRealizationError, CollectionSnapshotExt};
    use triblespace_core::macros::entity;

    struct CountingAttached {
        inner: AttachedMapping<RenamedIdSet>,
        pending_calls: Arc<AtomicUsize>,
    }

    impl Mappings for CountingAttached {
        fn runs(&self, algorithm: Id) -> bool {
            self.inner.runs(algorithm)
        }

        fn pending<R: StoreRead>(
            &self,
            snapshot: &R,
            handle: CollectionHandle,
            algorithm: Id,
        ) -> Result<usize, CollectionRealizationError> {
            self.pending_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.pending(snapshot, handle, algorithm)
        }

        fn maintain<'a, S>(
            &'a self,
            pile: &'a mut S,
            snapshot: &S::Snapshot,
            handle: CollectionHandle,
            algorithm: Id,
            signer: &'a SigningKey,
        ) -> triblespace_core::collection::Maintenance<'a, S>
        where
            S: Store + AsyncBlobStoreAcquire + Send,
        {
            self.inner.maintain(pile, snapshot, handle, algorithm, signer)
        }

        fn maintain_limited<'a, S>(
            &'a self,
            pile: &'a mut S,
            snapshot: &S::Snapshot,
            handle: CollectionHandle,
            algorithm: Id,
            signer: &'a SigningKey,
            limit: Budget,
        ) -> impl Future<Output = Result<(S::Snapshot, Progress), CollectionRealizationError>>
            + Send
            + 'a
        where
            S: Store + AsyncBlobStoreAcquire + Send,
        {
            self.inner
                .maintain_limited(pile, snapshot, handle, algorithm, signer, limit)
        }
    }

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("no-double-hop.pile");
    std::fs::File::create(&path).unwrap();
    let signer = SigningKey::from_bytes(&[97; 32]);
    let mut pile = Pile::open_as(&path, signer.verifying_key()).unwrap();
    let policy = direct_policy(signer.verifying_key());
    let source = pile.collection("source", policy).unwrap();
    let att = pile.attach(source, RenamedIdSet).unwrap();
    pile.commit(
        source,
        &signer,
        entity! { metadata::supersedes: &triblespace_core::id::genid() },
    )
    .unwrap();

    let pending_calls = Arc::new(AtomicUsize::new(0));
    let mut driver = Driver::new([Target::Handle(att.handle())], true, SuccinctBackend::Cpu)
        .unwrap()
        .without_census()
        .with_registered(CountingAttached {
            inner: AttachedMapping::new(RENAMED_ID_SET),
            pending_calls: Arc::clone(&pending_calls),
        });

    // Tick 1: changed attached target skips redundant pending() and publishes 1 ATTACH.
    let mut tick1_hops = 0usize;
    let mut tick1_attaches = 0u128;
    driver
        .tick(&mut pile, &signer, &mut |ev| {
            if let Event::HopFinished {
                collection,
                publications,
                ..
            } = ev
            {
                if collection == att.handle() {
                    tick1_hops += 1;
                    tick1_attaches += publications.attaches;
                }
            }
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending_calls.load(Ordering::Relaxed), 0);
    assert_eq!(tick1_hops, 1);
    assert!(tick1_attaches >= 1);

    // Tick 2: no external write occurred; our own ATTACH must NOT self-trigger a 0-attach repeat.
    let mut tick2_hops = 0usize;
    let tick2 = driver
        .tick(&mut pile, &signer, &mut |ev| {
            if let Event::HopFinished { collection, .. } = ev {
                if collection == att.handle() {
                    tick2_hops += 1;
                }
            }
        })
        .await
        .unwrap();
    assert_eq!(tick2_hops, 0, "own ATTACH must not trigger a repeat hop");
    assert!(tick2.is_none() || tick2.unwrap().maintained == 0);
    assert_eq!(pending_calls.load(Ordering::Relaxed), 0);

    // Positive control: a new commit on `source` still wakes and attaches on Tick 3.
    pile.commit(
        source,
        &signer,
        entity! { metadata::supersedes: &triblespace_core::id::genid() },
    )
    .unwrap();
    let mut tick3_attaches = 0u128;
    driver
        .tick(&mut pile, &signer, &mut |ev| {
            if let Event::HopFinished {
                collection,
                publications,
                ..
            } = ev
            {
                if collection == att.handle() {
                    tick3_attaches += publications.attaches;
                }
            }
        })
        .await
        .unwrap()
        .unwrap();
    assert!(tick3_attaches >= 1);
    let snap = pile.snapshot().unwrap();
    assert_eq!(snap.attached(att).unwrap().residual().len(), 0);

    drop(driver);
    pile.close().unwrap();
}
