//! End-to-end collection-host cutover coverage over deterministic transport.
#![cfg(feature = "sim")]

mod roots;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, OnceLock};

use anybytes::Bytes;
use ed25519_dalek::SigningKey;
use iroh_base::EndpointId;
use triblespace_core::blob::IntoBlob;
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::capability::{CapabilityHandle, CapabilityProof, CapabilityResource};
use triblespace_core::clock::{self, VirtualClock};
use triblespace_core::collection::selection::{CONFIG_COLLECTION_NAME, write_sync_selection};
use triblespace_core::collection::{
    ACTION_READ, AdmissionPolicy, Collection, CollectionCommit, CollectionHandle, CollectionPolicy,
    CollectionRead, CollectionRecord, CollectionSnapshotExt, CollectionStore, CollectionStoreExt,
    private_policy, read_capability, write_capability,
};
use triblespace_core::inline::Inline;
use triblespace_core::inline::encodings::hash::Handle;
use triblespace_core::macros::entity;
use triblespace_core::repo::memoryrepo::MemoryRepo;
use triblespace_core::repo::{
    BlobStoreGet, BlobStoreList, BlobStorePut, CapabilityProofRead, CapabilityProofStore,
    SnapshotSource, StorageFlush, WantRead, WantRequest, WantStore,
};
use triblespace_core::trible::TribleSet;
use triblespace_net::host::{self, PeerConfig};
use triblespace_net::peer::Peer;
use triblespace_net::reconcile::{ReconcileStats, Reconciler, ReplicationMode};
use triblespace_net::transport::Transport;
use triblespace_net::transport::sim::{SimConfig, SimNet};

fn key(byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[byte; 32])
}

fn virtual_clock() -> Arc<VirtualClock> {
    static CLOCK: OnceLock<Arc<VirtualClock>> = OnceLock::new();
    CLOCK
        .get_or_init(|| {
            let clock =
                VirtualClock::new(hifitime::Epoch::from_gregorian_utc_at_midnight(2026, 1, 1));
            clock::install_virtual(clock.clone()).expect("first virtual-clock install");
            clock
        })
        .clone()
}

fn test_guard() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn proof(
    root: &SigningKey,
    leaf: &SigningKey,
    action: CapabilityHandle,
    collection: CollectionHandle,
) -> CapabilityProof {
    CapabilityProof::new(
        CapabilityResource::from(collection),
        root,
        action,
        leaf.verifying_key(),
    )
}

/// The name every pile here holds its collection under.
const NAME: &str = "collection-host-e2e";

fn register(store: &mut MemoryRepo, policy: CollectionPolicy) -> Collection<SimpleArchive> {
    store.collection(NAME, policy).unwrap()
}

/// The records naming `collection`, leaving out the pile's configuration.
fn records_of(snapshot: &impl CollectionRead, collection: CollectionHandle) -> usize {
    snapshot
        .records()
        .unwrap()
        .filter(|record| record.as_ref().unwrap().collection() == collection)
        .count()
}

/// Select `collection` for sync in the pile `key` configures.
fn select(store: &mut MemoryRepo, key: &SigningKey, collection: CollectionHandle) {
    let config = store
        .collection(CONFIG_COLLECTION_NAME, private_policy(key.verifying_key()))
        .unwrap();
    write_sync_selection(store, config, key, collection, true).unwrap();
}

/// A host whose first contact, when its pile names nobody, is `daemon`.
fn bring_up(
    net: &SimNet,
    endpoint: &SigningKey,
    store: MemoryRepo,
    daemon: Option<[u8; 32]>,
) -> Peer<MemoryRepo> {
    bring_up_with_publication_budget(net, endpoint, store, daemon, None)
}

fn bring_up_with_publication_budget(
    net: &SimNet,
    endpoint: &SigningKey,
    store: MemoryRepo,
    daemon: Option<[u8; 32]>,
    provider_publication_budget: Option<u64>,
) -> Peer<MemoryRepo> {
    let id = triblespace_net::transport::sim::peer_id(endpoint);
    let harness = net.join(endpoint);
    let (sender, receiver, wiring) = host::wire(EndpointId::from_raw(id), endpoint.verifying_key());
    tokio::task::spawn_local(host::run_host(
        harness,
        PeerConfig {
            daemon: daemon.map(|daemon| host::SyncDaemon::endpoint(EndpointId::from_raw(daemon))),
            provider_publication_budget,
            bind: None,
            relays: Vec::new(),
            mesh: None,
        },
        wiring,
    ));
    Peer::with_wiring(store, sender, receiver)
}

async fn advance(clock: &Arc<VirtualClock>, peers: &mut [&mut Peer<MemoryRepo>], seconds: u64) {
    for _ in 0..seconds * 10 {
        SimNet::step(clock, std::time::Duration::from_millis(100)).await;
        for peer in peers.iter_mut() {
            peer.refresh();
        }
    }
}

async fn reconcile_once(
    clock: &Arc<VirtualClock>,
    reconciler: &mut Reconciler,
    peer: &mut Peer<MemoryRepo>,
    others: &mut [&mut Peer<MemoryRepo>],
) -> ReconcileStats {
    let mut tick = Box::pin(reconciler.tick(peer));
    loop {
        tokio::select! {
            stats = &mut tick => break stats,
            () = SimNet::step(clock, std::time::Duration::from_millis(100)) => {
                for other in others.iter_mut() {
                    other.refresh();
                }
            }
        }
    }
}

async fn acquire_once(
    clock: &Arc<VirtualClock>,
    peer: &mut Peer<MemoryRepo>,
    handle: Inline<Handle<UnknownBlob>>,
    others: &mut [&mut Peer<MemoryRepo>],
) -> Option<Bytes> {
    let mut acquire = Box::pin(peer.acquire(handle));
    loop {
        tokio::select! {
            result = &mut acquire => break result.unwrap(),
            () = SimNet::step(clock, std::time::Duration::from_millis(100)) => {
                for other in others.iter_mut() {
                    other.refresh();
                }
            }
        }
    }
}

#[test]
fn demand_pull_selection_warms_an_empty_collection_without_a_want() {
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(tokio::task::LocalSet::new().run_until(async {
        let net = SimNet::new(0xD35C_0105, SimConfig::default());
        let source_key = key(81);
        let receiver_key = key(82);
        let mut source_store = MemoryRepo::default();
        let collection = source_store
            .collection(
                "empty selected metadata",
                CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open),
            )
            .unwrap();
        let unselected = source_store
            .collection(
                "unselected metadata",
                CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open),
            )
            .unwrap();
        let facts: TribleSet = source_store
            .snapshot()
            .unwrap()
            .get(collection.handle())
            .unwrap();
        let name = triblespace_core::collection::descriptor::name(&facts)
            .unwrap()
            .unwrap();
        let source_id = triblespace_net::transport::sim::peer_id(&source_key);
        let mut source = bring_up(&net, &source_key, source_store, None);
        let mut receiver = bring_up(&net, &receiver_key, MemoryRepo::default(), Some(source_id));
        source.activate_collection(collection.handle());
        receiver.activate_collection(collection.handle());
        // Deliberately no Reconciler tick, acquire(), WANT, or COMMIT. Metadata
        // preparation belongs to the host's warmup of its active collections.
        advance(&clock, &mut [&mut source, &mut receiver], 100).await;
        let snapshot = receiver.snapshot().unwrap();
        assert!(BlobStoreGet::get::<TribleSet, _>(&snapshot, collection.handle()).is_ok());
        assert_eq!(
            &*BlobStoreGet::get::<anybytes::View<str>, _>(&snapshot, name).unwrap(),
            "empty selected metadata"
        );
        for handle in [read_capability(), write_capability()] {
            assert!(BlobStoreGet::get::<TribleSet, _>(&snapshot, handle).is_ok());
        }
        assert!(BlobStoreGet::get::<TribleSet, _>(&snapshot, unselected.handle()).is_err());
        assert_eq!(snapshot.wants().unwrap().count(), 0);
        assert_eq!(snapshot.records().unwrap().count(), 0);
    }));
}

#[test]
fn issuer_held_read_proof_reaches_a_handle_only_recipient_by_grant_exchange() {
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    runtime.block_on(local.run_until(async {
        let net = SimNet::new(0xC011_EC70, SimConfig::default());
        let issuer_key = key(71);
        let recipient_key = key(72);
        let policy = CollectionPolicy::new(
            AdmissionPolicy::direct(issuer_key.verifying_key()),
            AdmissionPolicy::direct(issuer_key.verifying_key()),
        );

        // C's ML-DSA-44 READ and WRITE root is the issuer's node, and the
        // grant is keyed: on /38 a v5 grant names no node (78ed5353).
        let mut issuer_store = MemoryRepo::default();
        let collection = roots::collection(
            &mut issuer_store,
            NAME,
            policy,
            &[&issuer_key],
            &[&issuer_key],
        );
        let read_proof = roots::grant(
            &issuer_key,
            roots::read_def(),
            &recipient_key,
            collection.handle(),
        );
        read_proof.load(&mut issuer_store);
        select(&mut issuer_store, &issuer_key, collection.handle());
        let payload_facts = entity! {
            triblespace_core::metadata::tag: triblespace_core::metadata::KIND_MULTI,
        }
        .facts()
        .clone();
        let payload_handle = issuer_store
            .put::<SimpleArchive, _>(payload_facts.clone())
            .unwrap();
        issuer_store
            .insert(CollectionRecord::Commit(CollectionCommit::sign(
                &issuer_key,
                collection.handle(),
                Handle::<SimpleArchive>::to_hash(payload_handle),
                payload_handle,
            )))
            .unwrap();
        let issuer_id = triblespace_net::transport::sim::peer_id(&issuer_key);
        let mut issuer = bring_up(&net, &issuer_key, issuer_store, None);
        let mut recipient = bring_up(&net, &recipient_key, MemoryRepo::default(), Some(issuer_id));
        issuer.activate_collection(collection.handle());

        // The recipient begins with only C and one issuer endpoint. The
        // recipient is a participant of C, named on the issuer's READ grant,
        // so the issuer's discovery dials it like any participant, and the
        // grant exchange lists C on that connection and walks the grant to
        // it; it waits in memory for its descriptor while the completion
        // fetch brings the definition it names. An initial exact-H lookup
        // also gives the issuer's provider leases a reachable DHT replica; a
        // retry then obtains the self-describing C bytes.
        let descriptor = acquire_once(
            &clock,
            &mut recipient,
            Inline::new(collection.handle().raw),
            &mut [&mut issuer],
        )
        .await;
        if descriptor.is_none() {
            advance(&clock, &mut [&mut issuer, &mut recipient], 32).await;
            assert!(
                acquire_once(
                    &clock,
                    &mut recipient,
                    Inline::new(collection.handle().raw),
                    &mut [&mut issuer],
                )
                .await
                .is_some()
            );
        }
        let recipient_collection = {
            let snapshot = recipient.snapshot().unwrap();
            Collection::<SimpleArchive>::open(&snapshot, collection.handle()).unwrap()
        };
        // With C resident, the waiting grant lands. Nothing was selected or
        // repaired: no record arrived, and of the definitions only the one
        // the grant names.
        advance(&clock, &mut [&mut issuer, &mut recipient], 2).await;
        let before_selection = recipient.snapshot().unwrap();
        let recipient_id = triblespace_net::transport::sim::peer_id(&recipient_key);
        // Discovery dials participants, at its own pace: at least once, and
        // the grant converged.
        assert!(net.dial_count(issuer_id, recipient_id) >= 1);
        assert_eq!(
            roots::keyed(&before_selection, collection.handle()),
            [read_proof.proof.clone()]
        );
        assert!(before_selection.contains_blob(read_capability()).unwrap());
        assert!(!before_selection.contains_blob(write_capability()).unwrap());
        assert_eq!(before_selection.records().unwrap().count(), 0);
        assert!(roots::admits(
            &before_selection,
            collection.handle(),
            &recipient_key,
            ACTION_READ
        ));
        // The recipient sees it was granted C, which it does not sync yet.
        assert_eq!(recipient.health().named_unselected, [collection.handle()]);
        // Selecting C makes the recipient ask the issuer, a key of C's grant
        // chain, to peer for it.
        select(&mut recipient.store(), &recipient_key, collection.handle());
        recipient.activate_collection(collection.handle());

        // The issuer authorizes the endpoint using its resident READ
        // definition. Repair sends only proof/collection records; the
        // separate selected metadata owner obtains definitions, not grants or
        // the committed payload.
        advance(&clock, &mut [&mut issuer, &mut recipient], 32).await;
        let dangling = recipient.snapshot().unwrap();
        assert_eq!(records_of(&dangling, collection.handle()), 1);
        assert!(
            recipient.health().named_unselected.is_empty(),
            "selected now"
        );
        assert_eq!(
            roots::keyed(&dangling, collection.handle()),
            [read_proof.proof]
        );
        assert!(dangling.contains_blob(read_capability()).unwrap());
        assert!(dangling.contains_blob(write_capability()).unwrap());
        assert!(!dangling.contains_blob(payload_handle).unwrap());
        assert!(
            roots::admits(&dangling, collection.handle(), &recipient_key, ACTION_READ),
            "selected definitions interpret the already-received valid READ evidence",
        );
        assert_eq!(recipient_collection.admitted(&dangling).unwrap().len(), 1);
        assert!(
            dangling
                .collection(recipient_collection)
                .unwrap()
                .cover()
                .is_empty()
        );
        assert_eq!(dangling.wants().unwrap().count(), 0);

        assert!(
            acquire_once(
                &clock,
                &mut recipient,
                Inline::new(read_capability().raw),
                &mut [&mut issuer],
            )
            .await
            .is_some(),
            "ordinary exact acquisition remains available for the prepared READ definition",
        );
        let read_ready = recipient.snapshot().unwrap();
        assert!(roots::admits(
            &read_ready,
            collection.handle(),
            &recipient_key,
            ACTION_READ
        ));
        assert!(read_ready.contains_blob(write_capability()).unwrap());
        assert_eq!(recipient_collection.admitted(&read_ready).unwrap().len(), 1);
        assert!(!read_ready.contains_blob(payload_handle).unwrap());
        assert_eq!(read_ready.wants().unwrap().count(), 0);

        assert!(
            acquire_once(
                &clock,
                &mut recipient,
                Inline::new(write_capability().raw),
                &mut [&mut issuer],
            )
            .await
            .is_some(),
            "ordinary exact acquisition remains available for the prepared WRITE definition",
        );
        let admitted = recipient.snapshot().unwrap();
        assert_eq!(recipient_collection.admitted(&admitted).unwrap().len(), 1);
        assert!(!admitted.contains_blob(payload_handle).unwrap());
        assert!(
            admitted
                .collection(recipient_collection)
                .unwrap()
                .cover()
                .is_empty()
        );
        assert_eq!(records_of(&admitted, collection.handle()), 1);
        assert_eq!(roots::keyed(&admitted, collection.handle()).len(), 1);
        assert_eq!(admitted.wants().unwrap().count(), 0);

        // The committed payload remains an ordinary exact-H bearer read.
        // Repair manufactures no durable WANT.
        assert!(
            acquire_once(
                &clock,
                &mut recipient,
                Inline::new(payload_handle.raw),
                &mut [&mut issuer],
            )
            .await
            .is_some(),
            "the repaired commit payload follows the ordinary exact-H path",
        );

        let ready = recipient.snapshot().unwrap();
        assert!(roots::admits(
            &ready,
            collection.handle(),
            &recipient_key,
            ACTION_READ
        ));
        assert_eq!(recipient_collection.admitted(&ready).unwrap().len(), 1,);
        assert_eq!(
            ready
                .collection(recipient_collection)
                .unwrap()
                .cover()
                .len(),
            1
        );
        let facts = ready
            .collection(recipient_collection)
            .unwrap()
            .view::<TribleSet>()
            .unwrap();
        assert_eq!(facts, payload_facts);
        assert!(
            admitted
                .collection(recipient_collection)
                .unwrap()
                .cover()
                .is_empty()
        );
        assert_eq!(ready.wants().unwrap().count(), 0);
    }));
}

#[test]
fn write_proof_later_activates_repaired_commit_without_reaching_publisher() {
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    runtime.block_on(local.run_until(async {
        let net = SimNet::new(0xC011_EC71, SimConfig::default());
        let server_key = key(1);
        let reader_key = key(2);
        let read_root = key(3);
        let write_root = key(4);
        let writer = key(5);
        let policy = CollectionPolicy::new(
            AdmissionPolicy::direct(read_root.verifying_key()),
            AdmissionPolicy::direct(write_root.verifying_key()),
        );

        // C's ML-DSA-44 READ and WRITE roots are the roots' nodes, beside the
        // v5 policy that admits the writer's record (78ed5353).
        let mut server_store = MemoryRepo::default();
        let collection = roots::collection(
            &mut server_store,
            NAME,
            policy.clone(),
            &[&read_root],
            &[&write_root],
        );
        let payload = TribleSet::new().to_blob();
        let payload_handle = server_store.put::<SimpleArchive, _>(payload).unwrap();
        server_store
            .insert(CollectionRecord::Commit(CollectionCommit::sign(
                &writer,
                collection.handle(),
                Handle::<SimpleArchive>::to_hash(payload_handle),
                payload_handle,
            )))
            .unwrap();
        let write = proof(
            &write_root,
            &writer,
            write_capability(),
            collection.handle(),
        );

        let mut reader_store = MemoryRepo::default();
        let reader_collection = roots::collection(
            &mut reader_store,
            NAME,
            policy,
            &[&read_root],
            &[&write_root],
        );
        assert_eq!(reader_collection.handle(), collection.handle());
        roots::grant(
            &read_root,
            roots::read_def(),
            &reader_key,
            collection.handle(),
        )
        .load(&mut reader_store);
        // Both select C: the reader's keyed READ grant reaches the server as
        // the credential of its peering request. The WRITE proof stays v5:
        // it admits the writer's Ed25519-signed record.
        select(&mut server_store, &server_key, collection.handle());
        select(&mut reader_store, &reader_key, collection.handle());

        let server_id = triblespace_net::transport::sim::peer_id(&server_key);
        let mut server = bring_up(&net, &server_key, server_store, None);
        let mut reader = bring_up(&net, &reader_key, reader_store, Some(server_id));
        server.activate_collection(collection.handle());
        reader.activate_collection(collection.handle());

        advance(&clock, &mut [&mut server, &mut reader], 3).await;
        let before = reader.snapshot().unwrap();
        // Background collection repair may already have transferred the
        // signed record. Without WRITE evidence it remains semantically inert.
        assert!(reader_collection.admitted(&before).unwrap().is_empty());

        let bootstrap = reconcile_once(
            &clock,
            &mut Reconciler::default(),
            &mut server,
            &mut [&mut reader],
        )
        .await;
        assert_eq!(
            bootstrap.fulfilled, 0,
            "proof receipt must not manufacture a durable blob WANT"
        );
        assert_eq!(server.snapshot().unwrap().wants().unwrap().count(), 0);

        advance(&clock, &mut [&mut server, &mut reader], 32).await;
        let repaired = reader.snapshot().unwrap();
        assert_eq!(records_of(&repaired, collection.handle()), 1);
        assert!(reader_collection.admitted(&repaired).unwrap().is_empty());

        assert!(
            acquire_once(
                &clock,
                &mut reader,
                Inline::new(payload_handle.raw),
                &mut [&mut server],
            )
            .await
            .is_some(),
            "active collection use acquires the exact committed payload",
        );
        assert_eq!(reader.snapshot().unwrap().wants().unwrap().count(), 0);

        // The grant can arrive after the record at the receiver. The
        // publisher, which the reader does not admit to READ C, never
        // receives or presents it.
        reader.store().insert_proof(write).unwrap();
        reader.refresh();
        let after = reader.snapshot().unwrap();
        assert_eq!(records_of(&after, collection.handle()), 1);
        assert_eq!(after.proofs().unwrap().count(), 1, "the v5 WRITE proof");
        assert_eq!(
            roots::keyed(&after, collection.handle()).len(),
            1,
            "the keyed READ grant"
        );
        assert_eq!(reader_collection.admitted(&after).unwrap().len(), 1);
        // Nor any other grant over C: the reader sends C to no key it does
        // not admit to READ C, so it lists the publisher none of C's grants,
        // its own READ grant included, which the publisher checked in memory
        // when the reader presented it.
        let publisher = server.snapshot().unwrap();
        assert_eq!(publisher.proofs().unwrap().count(), 0);
        assert!(roots::keyed(&publisher, collection.handle()).is_empty());
        assert!(collection.admitted(&publisher).unwrap().is_empty());
    }));
}

#[test]
fn native_read_credential_admits_on_retry_and_rejects_writer_only_peer() {
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    runtime.block_on(local.run_until(async {
        let net = SimNet::new(0xC011_EC72, SimConfig::default());
        let server_key = key(11);
        let reader_key = key(12);
        let writer_key = key(13);
        let read_root = key(14);
        let write_root = key(15);
        let policy = CollectionPolicy::new(
            AdmissionPolicy::direct(read_root.verifying_key()),
            AdmissionPolicy::direct(write_root.verifying_key()),
        );

        // C's ML-DSA-44 READ and WRITE roots are the roots' nodes, beside the
        // v5 policy that admits the writer's record (78ed5353).
        let rooted = |store: &mut MemoryRepo| {
            roots::collection(store, NAME, policy.clone(), &[&read_root], &[&write_root])
        };
        let mut server_store = MemoryRepo::default();
        let collection = rooted(&mut server_store);
        let write = proof(
            &write_root,
            &writer_key,
            write_capability(),
            collection.handle(),
        );
        server_store.insert_proof(write.clone()).unwrap();
        let payload_facts = entity! {
            triblespace_core::metadata::tag: triblespace_core::metadata::KIND_MULTI,
        }
        .facts()
        .clone();
        let payload_handle = server_store
            .put::<SimpleArchive, _>(payload_facts.clone())
            .unwrap();
        server_store
            .insert(CollectionRecord::Commit(CollectionCommit::sign(
                &writer_key,
                collection.handle(),
                Handle::<SimpleArchive>::to_hash(payload_handle),
                payload_handle,
            )))
            .unwrap();

        let mut reader_store = MemoryRepo::default();
        let reader_collection = rooted(&mut reader_store);
        let read = roots::grant(&read_root, roots::read_def(), &reader_key, collection.handle());
        read.load(&mut reader_store);
        let mut writer_store = MemoryRepo::default();
        rooted(&mut writer_store);
        writer_store.insert_proof(write.clone()).unwrap();
        // Each selects C. The readers find the server as a DHT provider of C
        // and ask it to peer, presenting their proofs naming themselves: the
        // reader its keyed READ grant, the writer its v5 WRITE proof, which
        // names no node and admits its Ed25519-signed record. The
        // server keeps the reader's valid READ proof, which admits the
        // reader's next repair.
        for (store, key) in [
            (&mut server_store, &server_key),
            (&mut reader_store, &reader_key),
            (&mut writer_store, &writer_key),
        ] {
            select(store, key, collection.handle());
        }

        let server_id = triblespace_net::transport::sim::peer_id(&server_key);
        let mut server = bring_up(
            &net,
            &server_key,
            server_store,
            None,
        );
        let mut reader = bring_up(
            &net,
            &reader_key,
            reader_store,
            Some(server_id),
        );
        let mut writer_only = bring_up(
            &net,
            &writer_key,
            writer_store,
            Some(server_id),
        );
        for peer in [&mut server, &mut reader, &mut writer_only] {
            peer.activate_collection(collection.handle());
        }

        advance(&clock, &mut [&mut server, &mut reader, &mut writer_only], 4).await;
        let stats = reconcile_once(
            &clock,
            &mut Reconciler::default(),
            &mut server,
            &mut [&mut reader, &mut writer_only],
        )
        .await;
        assert_eq!(
            stats.fulfilled, 0,
            "proof receipt must not manufacture a durable blob WANT"
        );
        assert_eq!(server.snapshot().unwrap().wants().unwrap().count(), 0);
        advance(
            &clock,
            &mut [&mut server, &mut reader, &mut writer_only],
            32,
        )
        .await;
        assert_eq!(
            records_of(&reader.snapshot().unwrap(), collection.handle()),
            1
        );
        let stats = reconcile_once(
            &clock,
            &mut Reconciler::default(),
            &mut reader,
            &mut [&mut server, &mut writer_only],
        )
        .await;
        assert_eq!(
            stats.fulfilled, 0,
            "proof repair must not manufacture a durable blob WANT"
        );
        let dangling = reader.snapshot().unwrap();
        assert_eq!(
            dangling.proofs().unwrap().count(),
            1,
            "the signed WRITE proof repairs with the collection records",
        );
        assert_eq!(roots::keyed(&dangling, collection.handle()), [read.proof.clone()]);
        assert!(dangling.contains_blob(write_capability()).unwrap());
        let admitted = reader_collection.admitted(&dangling).unwrap();
        assert_eq!(
            admitted.len(),
            1,
            "resident policy definitions and the repaired proof admit the COMMIT independently of its payload",
        );
        assert!(admitted.contains(payload_handle));
        assert!(!dangling.contains_blob(payload_handle).unwrap());
        let unavailable = dangling.collection(reader_collection).unwrap();
        assert!(unavailable.cover().is_empty());
        assert!(unavailable.support().unwrap().is_empty());
        assert!(unavailable.view::<TribleSet>().unwrap().is_empty());
        assert_eq!(dangling.wants().unwrap().count(), 0);
        assert!(
            acquire_once(
                &clock,
                &mut reader,
                Inline::new(payload_handle.raw),
                &mut [&mut server, &mut writer_only],
            )
            .await
            .is_some(),
            "active collection use acquires the exact committed payload",
        );
        assert_eq!(reader.snapshot().unwrap().wants().unwrap().count(), 0);
        let reader_snapshot = reader.snapshot().unwrap();
        assert_eq!(reader_collection.admitted(&reader_snapshot).unwrap(), admitted);
        let available = reader_snapshot.collection(reader_collection).unwrap();
        assert_eq!(available.cover().len(), 1);
        assert_eq!(available.support().unwrap(), &admitted);
        assert_eq!(available.view::<TribleSet>().unwrap(), payload_facts);
        assert!(!dangling.contains_blob(payload_handle).unwrap());
        assert!(dangling.collection(reader_collection).unwrap().cover().is_empty());
        let writer_snapshot = writer_only.snapshot().unwrap();
        assert_eq!(
            records_of(&writer_snapshot, collection.handle()),
            0,
            "WRITE(C) without READ(C) must not learn even the collection manifest"
        );
        // Besides its own grant it may hold the reader's credential, which
        // the reader presented when it asked the writer to peer.
        let held = writer_snapshot
            .proofs()
            .unwrap()
            .map(Result::unwrap)
            .collect::<Vec<_>>();
        assert_eq!(held, [write]);
        assert!(
            roots::keyed(&writer_snapshot, collection.handle())
                .iter()
                .all(|proof| *proof == read.proof)
        );
        assert!(!roots::admits(&writer_snapshot, collection.handle(), &writer_key, ACTION_READ));
        assert!(!writer_snapshot.contains_blob(payload_handle).unwrap());
        assert_eq!(writer_snapshot.wants().unwrap().count(), 0);
    }));
}

#[test]
fn a_healed_partition_recovers_without_dht_or_restart() {
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    runtime.block_on(local.run_until(async {
        let net = SimNet::new(0xC011_EC75, SimConfig::default());
        let server_key = key(51);
        let reader_key = key(52);
        let policy = CollectionPolicy::new(
            AdmissionPolicy::Open,
            AdmissionPolicy::direct(server_key.verifying_key()),
        );

        let mut first_facts = TribleSet::new();
        let mut first_raw = [1; triblespace_core::trible::TRIBLE_LEN];
        first_raw[16..32].fill(2);
        first_facts.insert(
            &triblespace_core::trible::Trible::force_raw(first_raw)
                .expect("non-nil entity and attribute"),
        );

        let mut server_store = MemoryRepo::default();
        // The server is C's ML-DSA-44 WRITE root beside the v5 policy that
        // admits its records.
        let hold = |store: &mut MemoryRepo| {
            roots::hold(store, "collection-host-e2e", policy.clone(), &[], &[&server_key])
        };
        let collection = hold(&mut server_store);
        let first_payload = server_store
            .put::<SimpleArchive, _>(first_facts.to_blob())
            .unwrap();
        server_store
            .insert(CollectionRecord::Commit(CollectionCommit::sign(
                &server_key,
                collection,
                Handle::<SimpleArchive>::to_hash(first_payload),
                first_payload,
            )))
            .unwrap();

        let mut reader_store = MemoryRepo::default();
        assert_eq!(hold(&mut reader_store), collection);
        select(&mut server_store, &server_key, collection);
        select(&mut reader_store, &reader_key, collection);

        let server_id = triblespace_net::transport::sim::peer_id(&server_key);
        let reader_id = triblespace_net::transport::sim::peer_id(&reader_key);
        // Neither host has a DHT route or publishes a provider record: the
        // reader knows the server only as the root of C's WRITE binding,
        // which makes it the reader's peering candidate.
        let mut server =
            bring_up_with_publication_budget(&net, &server_key, server_store, None, Some(0));
        let mut reader =
            bring_up_with_publication_budget(&net, &reader_key, reader_store, None, Some(0));
        server.activate_collection(collection);
        reader.activate_collection(collection);

        advance(&clock, &mut [&mut server, &mut reader], 5).await;
        assert_eq!(
            records_of(&reader.snapshot().unwrap(), collection),
            1
        );

        net.partition(server_id, reader_id);
        let mut second_facts = TribleSet::new();
        let mut second_raw = [3; triblespace_core::trible::TRIBLE_LEN];
        second_raw[16..32].fill(4);
        second_facts.insert(
            &triblespace_core::trible::Trible::force_raw(second_raw)
                .expect("non-nil entity and attribute"),
        );
        let second_payload = server
            .put::<SimpleArchive, _>(second_facts.to_blob())
            .unwrap();
        server
            .insert(CollectionRecord::Commit(CollectionCommit::sign(
                &server_key,
                collection,
                Handle::<SimpleArchive>::to_hash(second_payload),
                second_payload,
            )))
            .unwrap();
        server.refresh();

        // The partition ends the peering with its connection, and the
        // server's push is lost while it stays closed.
        advance(&clock, &mut [&mut server, &mut reader], 40).await;
        assert_eq!(
            records_of(&reader.snapshot().unwrap(), collection),
            1
        );

        // Healing alone must suffice: there is no DHT, gossip, new write or
        // process restart. The reader asks the server again when its
        // candidate order is drawn again.
        net.heal(server_id, reader_id);
        advance(&clock, &mut [&mut server, &mut reader], 95).await;
        assert_eq!(
            records_of(&reader.snapshot().unwrap(), collection),
            2
        );
    }));
}

#[test]
fn selected_inbound_reconnection_restores_provider_publication() {
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    runtime.block_on(local.run_until(async {
        let net = SimNet::new(0xC011_EC76, SimConfig::default());
        let local_key = key(61);
        let remote_key = key(62);
        let stranger_key = key(63);
        let local_id = triblespace_net::transport::sim::peer_id(&local_key);
        let remote_id = triblespace_net::transport::sim::peer_id(&remote_key);
        let stranger_id = triblespace_net::transport::sim::peer_id(&stranger_key);
        // Both piles independently name the other through the selected
        // collection's policy; the stranger is absent from that evidence.
        let policy = CollectionPolicy::new(
            AdmissionPolicy::direct(remote_key.verifying_key()),
            AdmissionPolicy::direct(local_key.verifying_key()),
        );
        // Their ML-DSA-44 keys are the matching READ and WRITE roots.
        let hold = |store: &mut MemoryRepo| {
            let name = "collection-host-e2e";
            roots::hold(store, name, policy.clone(), &[&remote_key], &[&local_key])
        };
        let mut local_store = MemoryRepo::default();
        let collection = hold(&mut local_store);
        select(&mut local_store, &local_key, collection);
        let mut remote_store = MemoryRepo::default();
        assert_eq!(hold(&mut remote_store), collection);
        select(&mut remote_store, &remote_key, collection);
        let mut publisher = bring_up(&net, &local_key, local_store, None);
        let mut remote = bring_up(&net, &remote_key, remote_store, None);
        publisher.activate_collection(collection);
        remote.activate_collection(collection);
        advance(&clock, &mut [&mut publisher, &mut remote], 15).await;
        let acknowledged = publisher.health().publication.acknowledged;
        assert!(acknowledged > 0, "the initial route must publish remotely");

        // The partition closes the actual connection. New work makes a
        // FIND_VALUE fail while disconnected, removing the former route.
        net.partition(local_id, remote_id);
        publisher
            .put::<UnknownBlob, _>(Bytes::from_source(b"after partition".to_vec()))
            .unwrap();
        publisher.refresh();
        advance(&clock, &mut [&mut publisher, &mut remote], 75).await;
        let stalled = publisher.health().publication.clone();
        assert!(stalled.topology_paused);
        assert!(stalled.unavailable > 0);
        assert_eq!(stalled.acknowledged, acknowledged);

        // This caller reaches the publisher through an ordinary authenticated
        // inbound connection. Its own successful publication proves the
        // connection works, but must not make it a route for the publisher.
        let mut stranger_store = MemoryRepo::default();
        stranger_store
            .put::<UnknownBlob, _>(Bytes::from_source(b"stranger".to_vec()))
            .unwrap();
        let mut stranger = bring_up(&net, &stranger_key, stranger_store, Some(local_id));
        advance(&clock, &mut [&mut publisher, &mut remote, &mut stranger], 75).await;
        assert!(stranger.health().publication.acknowledged > 0);
        assert_eq!(net.dial_count(local_id, stranger_id), 0);
        assert_eq!(publisher.health().publication.acknowledged, acknowledged);
        assert!(publisher.health().publication.topology_paused);

        // Only the remote can establish a replacement connection. The local
        // host must reuse that inbound connection without a restart, new
        // selection, grant, or configured daemon to restore its DHT route.
        net.stall_dials(remote_id);
        net.heal(local_id, remote_id);
        advance(&clock, &mut [&mut publisher, &mut remote, &mut stranger], 150).await;
        assert!(
            publisher.health().peerings.iter().any(|peering| {
                peering.peer == remote_id && peering.collection == collection && peering.peered
            }),
            "the selected peer must reconnect before testing publication"
        );
        let recovered = publisher.health().publication.clone();
        assert!(
            recovered.acknowledged > acknowledged,
            "selected inbound reconnection must restore publication: {recovered:?}"
        );
        assert!(!recovered.topology_paused);
        assert_eq!(net.dial_count(local_id, stranger_id), 0);
    }));
}

#[test]
fn durable_bearer_want_materializes_without_any_collection() {
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    runtime.block_on(local.run_until(async {
        let net = SimNet::new(0xC011_EC74, SimConfig::default());
        let server_key = key(41);
        let reader_key = key(42);
        let mut server_store = MemoryRepo::default();
        let payload = Bytes::from_source(b"durable H-only WANT".to_vec());
        let payload_handle = server_store.put::<UnknownBlob, _>(payload.clone()).unwrap();

        let mut reader_store = MemoryRepo::default();
        let wanted = WantRequest::blob(payload_handle);
        let absent = WantRequest::blob(Inline::<Handle<UnknownBlob>>::new([0xFF; 32]));
        for request in [wanted, absent] {
            reader_store.want(request).unwrap();
        }
        reader_store.flush().unwrap();

        let server_id = triblespace_net::transport::sim::peer_id(&server_key);
        let mut server = bring_up(&net, &server_key, server_store, None);
        let mut reader = bring_up(&net, &reader_key, reader_store, Some(server_id));
        advance(&clock, &mut [&mut server, &mut reader], 4).await;

        let mut reconciler = Reconciler::with_backoff(
            std::time::Duration::from_secs(60),
            std::time::Duration::from_secs(60),
        )
        .with_fetch_budget(std::time::Duration::from_secs(2));
        let mut tick = Box::pin(reconciler.tick(&mut reader));
        let stats = loop {
            tokio::select! {
                stats = &mut tick => break stats,
                () = SimNet::step(&clock, std::time::Duration::from_millis(100)) => {
                    server.refresh();
                }
            }
        };
        drop(tick);
        let served = server.health().blob_serving.clone();
        assert_eq!(served.in_flight, 0);
        assert_eq!(served.completed, 1);
        assert_eq!(served.sent_bytes, payload.len() as u64);
        assert_eq!(served.failed, 0);
        assert_eq!(
            stats,
            ReconcileStats {
                wants: 2,
                missing: 2,
                attempted: 2,
                fulfilled: 1,
                pending: 1,
                replication: Default::default(),
                landed: 1,
                received_bytes: payload.len() as u64,
                pending_blobs: Some(1),
            },
            "the exact resident H resolves globally while a wrong H stays pending"
        );
        assert_eq!(reader.try_local(payload_handle.raw), Some(payload));
        let wants: BTreeSet<_> = {
            let snapshot = reader.snapshot().unwrap();
            snapshot.wants().unwrap().map(Result::unwrap).collect()
        };
        assert_eq!(wants, BTreeSet::from([wanted, absent]));
    }));
}

#[test]
fn demand_shallow_full_preserve_exact_wants_and_only_hydrate_selected_roots_without_read_inventory()
{
    let _guard = test_guard();
    let clock = virtual_clock();
    for mode in [
        ReplicationMode::Demand,
        ReplicationMode::Shallow,
        ReplicationMode::Full,
    ] {
        clock.reset();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        runtime.block_on(local.run_until(async {
            let net = SimNet::new(0xC011_EC80, SimConfig::default());
            let server_key = key(81);
            let reader_key = key(82);
            let policy_key = key(83);
            let inert_writer = key(84);
            let policy = CollectionPolicy::new(
                AdmissionPolicy::direct(policy_key.verifying_key()),
                AdmissionPolicy::direct(policy_key.verifying_key()),
            );
            let mut server_store = MemoryRepo::default();
            let collection = register(&mut server_store, policy.clone());
            let unrelated = server_store.collection("not-selected", policy).unwrap();
            let leaf = server_store
                .put::<UnknownBlob, _>(Bytes::from_source(b"recursive leaf".to_vec()))
                .unwrap();
            let child = server_store
                .put::<UnknownBlob, _>(Bytes::from_source(leaf.raw.to_vec()))
                .unwrap();
            let unaligned = server_store
                .put::<UnknownBlob, _>(Bytes::from_source(b"unaligned only".to_vec()))
                .unwrap();
            // Neither aligned nor unaligned nested words authorize a request
            // without a positive inventory offer from a READ session.
            let mut data_bytes = child.raw.to_vec();
            data_bytes.push(7);
            data_bytes.extend_from_slice(&unaligned.raw);
            let metadata = server_store
                .put::<SimpleArchive, _>(TribleSet::new().to_blob())
                .unwrap();
            let data = server_store
                .put::<UnknownBlob, _>(Bytes::from_source(data_bytes))
                .unwrap();
            let record = CollectionRecord::Commit(CollectionCommit::sign(
                &inert_writer,
                collection.handle(),
                Inline::new(data.raw),
                metadata,
            ));
            server_store.insert(record).unwrap();
            // The same collection's admitted writer: only its record's
            // payload is a Shallow root. The inert writer's record names its
            // descriptor and nothing else.
            let admitted_data = server_store
                .put::<UnknownBlob, _>(Bytes::from_source(b"admitted payload".to_vec()))
                .unwrap();
            let admitted_record = CollectionRecord::Commit(CollectionCommit::sign(
                &policy_key,
                collection.handle(),
                Inline::new(admitted_data.raw),
                metadata,
            ));
            server_store.insert(admitted_record).unwrap();
            let unrelated_data = server_store
                .put::<UnknownBlob, _>(Bytes::from_source(b"unselected payload".to_vec()))
                .unwrap();
            let unrelated_record = CollectionRecord::Commit(CollectionCommit::sign(
                &policy_key,
                unrelated.handle(),
                Inline::new(unrelated_data.raw),
                metadata,
            ));
            server_store.insert(unrelated_record).unwrap();
            let demand_child = server_store
                .put::<UnknownBlob, _>(Bytes::from_source(b"not a recursive WANT".to_vec()))
                .unwrap();
            let demand_blob = server_store
                .put::<UnknownBlob, _>(Bytes::from_source(demand_child.raw.to_vec()))
                .unwrap();
            let demand = WantRequest::blob(demand_blob);
            let mut reader_store = MemoryRepo::default();
            for descriptor in [collection.handle(), unrelated.handle()] {
                let bytes = BlobStoreGet::get::<Bytes, UnknownBlob>(
                    &server_store.snapshot().unwrap(),
                    Inline::new(descriptor.raw),
                )
                .unwrap();
                reader_store.put::<UnknownBlob, _>(bytes).unwrap();
            }
            reader_store.insert(record).unwrap();
            reader_store.insert(admitted_record).unwrap();
            reader_store.insert(unrelated_record).unwrap();
            reader_store
                .insert_proof(proof(
                    &policy_key,
                    &reader_key,
                    read_capability(),
                    unrelated.handle(),
                ))
                .unwrap();
            reader_store.want(demand).unwrap();
            let mut server =
                bring_up_with_publication_budget(&net, &server_key, server_store, None, Some(0));
            let mut reader = bring_up_with_publication_budget(
                &net,
                &reader_key,
                reader_store,
                Some(triblespace_net::transport::sim::peer_id(&server_key)),
                Some(0),
            );
            // Neither endpoint activates C or obtains READ(C). Ordinary H
            // discovery/bearer serving is sufficient for every acquisition.
            advance(&clock, &mut [&mut server, &mut reader], 4).await;
            let mut reconciler = Reconciler::with_backoff(
                std::time::Duration::from_millis(100),
                std::time::Duration::from_secs(1),
            )
            .with_replication(mode, [collection.handle()])
            .with_fetch_budget(std::time::Duration::from_secs(2));
            let mut fulfilled = 0;
            for _ in 0..120 {
                let stats =
                    reconcile_once(&clock, &mut reconciler, &mut reader, &mut [&mut server]).await;
                fulfilled += stats.fulfilled;
                assert_eq!(stats.replication.speculative_attempted, 0);
                assert_eq!(stats.replication.speculative_misses, 0);
                assert_eq!(stats.replication.candidates, 0);
                let complete = match mode {
                    ReplicationMode::Demand => stats.pending == 0,
                    // The reader holds C's descriptor but not the policy
                    // definitions it names: a tick fetches those, and only
                    // the next one, with admission decided, names the
                    // admitted payload. So no pending root is not yet done.
                    ReplicationMode::Shallow | ReplicationMode::Full => {
                        stats.pending == 0
                            && stats.replication.pending == 0
                            && reader.try_local(admitted_data.raw).is_some()
                    }
                };
                if complete {
                    break;
                }
                advance(&clock, &mut [&mut server, &mut reader], 1).await;
            }
            assert_eq!(
                fulfilled, 1,
                "all modes service the same explicit exact WANT"
            );
            assert!(reader.try_local(demand_blob.raw).is_some());
            assert!(
                reader.try_local(demand_child.raw).is_none(),
                "Full does not widen a plain Blob(H) WANT"
            );
            assert_eq!(
                reader.try_local(admitted_data.raw).is_some(),
                mode != ReplicationMode::Demand,
                "Shallow and Full hydrate the admitted record's payload"
            );
            assert_eq!(
                reader.try_local(metadata.raw).is_some(),
                mode != ReplicationMode::Demand
            );
            assert!(
                reader.try_local(data.raw).is_none(),
                "no mode fetches the payload of a record no proof admits"
            );
            assert!(reader.try_local(child.raw).is_none());
            assert!(reader.try_local(leaf.raw).is_none());
            assert!(reader.try_local(unaligned.raw).is_none());
            assert!(
                reader.try_local(unrelated_data.raw).is_none(),
                "a grant and unrelated records do not select their collection"
            );
            let snapshot = reader.snapshot().unwrap();
            assert_eq!(snapshot.records().unwrap().count(), 3);
            assert_eq!(snapshot.proofs().unwrap().count(), 1);
            assert_eq!(
                snapshot
                    .wants()
                    .unwrap()
                    .map(Result::unwrap)
                    .collect::<Vec<_>>(),
                [demand]
            );
            assert!(
                !collection
                    .writer_is_admitted(&snapshot, inert_writer.verifying_key())
                    .unwrap()
            );
        }));
    }
}

/// Transport generation 35 refuses the two-way Prefix walk of data that
/// generation 33 accepted; 34 is a different, rejected profile, and 32 mixes
/// COMMIT and DERIVE. All three are refused at the handshake; the current
/// generation is served.
#[test]
fn a_previous_generation_peer_is_refused() {
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    runtime.block_on(local.run_until(async {
        let net = SimNet::new(0xC011_EC8A, SimConfig::default());
        let server_key = key(95);
        let mut server = bring_up(&net, &server_key, MemoryRepo::default(), None);
        advance(&clock, &mut [&mut server], 1).await;
        let client = net.join(&key(96));
        let server_id = triblespace_net::transport::sim::peer_id(&server_key);
        assert_eq!(
            triblespace_net::protocol::PILE_SYNC_ALPN,
            b"/triblespace/pile-sync/39"
        );
        let current = client
            .transport
            .dial(server_id, triblespace_net::protocol::PILE_SYNC_ALPN)
            .await
            .unwrap();
        let answer = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            triblespace_net::protocol::op_find_value(&current, &[7; 32]),
        )
        .await
        .expect("the current generation answers");
        assert!(answer.is_ok(), "{answer:?}");
        for previous in [
            b"/triblespace/pile-sync/38",
            b"/triblespace/pile-sync/37",
            b"/triblespace/pile-sync/36",
            b"/triblespace/pile-sync/35",
            b"/triblespace/pile-sync/34",
            b"/triblespace/pile-sync/33",
        ] {
            let previous = client.transport.dial(server_id, previous).await.unwrap();
            let refused = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                triblespace_net::protocol::op_find_value(&previous, &[7; 32]),
            )
            .await
            .expect("a refused connection fails promptly");
            assert!(refused.is_err(), "an earlier generation must not be served");
        }
    }));
}

/// Peering both collections need not make both payloads eager. Both peers
/// start with the descriptors, only the server has the two commits.
#[test]
fn full_replication_of_one_active_collection_leaves_the_other_on_demand() {
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(tokio::task::LocalSet::new().run_until(async {
        let net = SimNet::new(0xC011_EC76, SimConfig::default());
        let server_key = key(51);
        let reader_key = key(52);
        let policy = CollectionPolicy::new(
            AdmissionPolicy::Open,
            AdmissionPolicy::direct(server_key.verifying_key()),
        );
        let mut source = MemoryRepo::default();
        let mut destination = MemoryRepo::default();
        let [(eager, first), (lazy, second)] = ["one", "two"].map(|name| {
            let hold = |store: &mut MemoryRepo| {
                roots::hold(store, name, policy.clone(), &[], &[&server_key])
            };
            let root = hold(&mut source);
            assert_eq!(hold(&mut destination), root);
            select(&mut source, &server_key, root);
            select(&mut destination, &reader_key, root);
            let facts = entity! { triblespace_core::metadata::name: name };
            let payload = source
                .put::<SimpleArchive, _>(facts.facts().clone())
                .unwrap();
            source
                .insert(CollectionRecord::Commit(CollectionCommit::sign(
                    &server_key,
                    root,
                    Handle::<SimpleArchive>::to_hash(payload),
                    payload,
                )))
                .unwrap();
            (root, payload)
        });
        assert_ne!(first, second);
        let server_id = triblespace_net::transport::sim::peer_id(&server_key);
        let mut server = bring_up(&net, &server_key, source, None);
        let mut reader = bring_up(&net, &reader_key, destination, Some(server_id));
        server.set_replication(ReplicationMode::Full, [eager, lazy]);
        server.activate_collections([eager, lazy]);
        reader.set_replication(ReplicationMode::Full, [eager]);
        reader.activate_collections([eager, lazy]);
        let mut reconciler = Reconciler::default().with_replication(ReplicationMode::Full, [eager]);
        advance(&clock, &mut [&mut server, &mut reader], 32).await;
        for root in [eager, lazy] {
            assert_eq!(records_of(&reader.snapshot().unwrap(), root), 1);
        }
        for _ in 0..8 {
            reconcile_once(&clock, &mut reconciler, &mut reader, &mut [&mut server]).await;
        }
        assert!(reader.try_local(first.raw).is_some());
        assert!(reader.try_local(second.raw).is_none());
        reader.store().want(WantRequest::blob(second)).unwrap();
        let mut fulfilled = 0;
        for _ in 0..8 {
            let stats =
                reconcile_once(&clock, &mut reconciler, &mut reader, &mut [&mut server]).await;
            fulfilled += stats.fulfilled;
            if fulfilled == 1 {
                break;
            }
        }
        assert_eq!(fulfilled, 1);
        assert!(reader.try_local(second.raw).is_some());
    }));
}
