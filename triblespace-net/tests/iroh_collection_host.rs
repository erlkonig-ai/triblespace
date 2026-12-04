//! Real-Iroh collection peering and repair coverage.

mod roots;

use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

use anybytes::Bytes;
use ed25519_dalek::SigningKey;
use iroh::Endpoint;
use iroh::endpoint::presets;
use iroh::test_utils::test_transport::{TestNetwork, TestTransport};
use iroh::MlDsa44SecretKey;
use iroh_base::EndpointId;
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::collection::selection::{CONFIG_COLLECTION_NAME, write_sync_selection};
use triblespace_core::collection::{
    AdmissionPolicy, CollectionCommit, CollectionData, CollectionHandle, CollectionPolicy,
    CollectionRead, CollectionRecord, CollectionStore, CollectionStoreExt, empty_metadata_handle,
    private_policy,
};
use triblespace_core::repo::memoryrepo::MemoryRepo;
use triblespace_core::repo::{BlobStoreList, BlobStorePut, SnapshotSource, WantRead};
use triblespace_net::host::{self, PeerConfig};
use triblespace_net::peer::Peer;

fn key(byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[byte; 32])
}

/// Select `collection` for sync in the pile `key` configures.
fn select(store: &mut MemoryRepo, key: &SigningKey, collection: CollectionHandle) {
    let config = store
        .collection(CONFIG_COLLECTION_NAME, private_policy(key.verifying_key()))
        .unwrap();
    write_sync_selection(store, config, key, collection, true).unwrap();
}

fn init_tracing() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
            )
            .with_test_writer()
            .try_init();
    });
}

fn restart_health(phase: &str, peers: &[(&str, &Peer<MemoryRepo>)]) {
    for (name, peer) in peers {
        let health = peer.health();
        eprintln!(
            "restart health {phase}: {name} node={} started={:?} observed={:?} serving={} published={:?}",
            health.node,
            health.started_at,
            health.observed_at,
            health.store.serving_snapshot,
            health.store.last_snapshot_published_at,
        );
        for collection in &health.collections {
            eprintln!(
                "  C={} local_root={:?} local_change={:?}",
                hex::encode(collection.collection.raw),
                collection
                    .local_frontier
                    .map(|frontier| hex::encode(frontier.wake_root)),
                collection.last_local_change_at,
            );
            for remote in &collection.peers {
                eprintln!(
                    "    peer={} first={:?} pushes={:?} confirmed={:?} receives={:?} received={:?}",
                    hex::encode(remote.peer),
                    remote.first_at,
                    remote.pushes,
                    remote.confirmed,
                    remote.receives,
                    remote.received,
                );
            }
        }
    }
}

/// The ML-DSA-44 endpoint identity of the node whose pile key is `key`,
/// derived from the same seed bytes (test-only).
fn identity(key: &SigningKey) -> MlDsa44SecretKey {
    MlDsa44SecretKey::from_seed(&key.to_bytes()).unwrap()
}

async fn test_endpoint(network: &TestNetwork, secret: MlDsa44SecretKey) -> Endpoint {
    let transport = network
        .create_transport(secret.endpoint_id())
        .expect("create test transport");
    test_endpoint_on_transport(network, secret, transport).await
}

async fn test_endpoint_on_transport(
    network: &TestNetwork,
    secret: MlDsa44SecretKey,
    transport: Arc<TestTransport>,
) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .crypto_provider(triblespace_net::transport::iroh::transport_crypto_provider())
        .identity(secret)
        .relay_mode(iroh::RelayMode::Disabled)
        .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
        .add_custom_transport(transport)
        .clear_ip_transports()
        .clear_address_lookup()
        .address_lookup(network.address_lookup())
        .bind()
        .await
        .expect("bind test endpoint")
}

/// A host whose first contact, when its pile names nobody, is `daemon`.
/// `authority` is the key the pile's configuration is written under.
async fn bring_up(
    endpoint: Endpoint,
    authority: &SigningKey,
    store: MemoryRepo,
    daemon: Option<EndpointId>,
) -> Peer<MemoryRepo> {
    bring_up_owned(endpoint, authority, store, daemon).await.0
}

async fn bring_up_owned(
    endpoint: Endpoint,
    authority: &SigningKey,
    store: MemoryRepo,
    daemon: Option<EndpointId>,
) -> (Peer<MemoryRepo>, tokio::task::JoinHandle<()>) {
    let id = endpoint.id();
    let config = PeerConfig {
        daemon: daemon.map(host::SyncDaemon::endpoint),
        provider_publication_budget: None,
        bind: None,
        handle_directory: None,
        relays: Vec::new(),
    };
    let harness = triblespace_net::transport::iroh::bind_with_endpoint(endpoint).await;
    let (sender, receiver, wiring) = host::wire(id, authority.verifying_key());
    let owner = tokio::spawn(host::run_host(harness, config, wiring));
    (Peer::with_wiring(store, sender, receiver), owner)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_appended_record_is_pushed_promptly() {
    init_tracing();
    let network = TestNetwork::new();
    let server_key = key(0xA1);
    let reader_key = key(0xB1);
    let server_endpoint = test_endpoint(
        &network,
        identity(&server_key),
    )
    .await;
    let reader_endpoint = test_endpoint(
        &network,
        identity(&reader_key),
    )
    .await;
    let server_id = server_endpoint.id();

    let policy = CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open);
    let mut server_store = MemoryRepo::default();
    let collection = server_store
        .collection("real-iroh-collection-wake", policy.clone())
        .unwrap();
    let mut reader_store = MemoryRepo::default();
    let reader_collection = reader_store
        .collection("real-iroh-collection-wake", policy)
        .unwrap();
    assert_eq!(reader_collection.handle(), collection.handle());
    select(&mut server_store, &server_key, collection.handle());
    select(&mut reader_store, &reader_key, collection.handle());

    let mut server = bring_up(server_endpoint, &server_key, server_store, None).await;
    let mut reader = bring_up(reader_endpoint, &reader_key, reader_store, Some(server_id)).await;
    server.activate_collection(collection.handle());
    reader.activate_collection(collection.handle());

    // Let the reader find the server and peer with it.
    tokio::time::sleep(Duration::from_secs(2)).await;
    server.refresh();
    reader.refresh();

    server
        .store()
        .insert(CollectionRecord::Commit(CollectionCommit::sign(
            &server_key,
            collection.handle(),
            CollectionData::new([0xC7; 32]),
            empty_metadata_handle(),
        )))
        .unwrap();
    server.refresh();

    let repaired = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            reader.refresh();
            if reader
                .snapshot()
                .unwrap()
                .records()
                .unwrap()
                .any(|record| record.unwrap().collection() == collection.handle())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(repaired.is_ok(), "the server's push did not land");

    drop((server.into_store(), reader.into_store()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_root_fresh_records_survive_coalesced_refresh() {
    three_root_current_state_scenario(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_root_fresh_records_survive_same_key_restart() {
    three_root_current_state_scenario(true).await;
}

async fn three_root_current_state_scenario(restart: bool) {
    init_tracing();
    let network = TestNetwork::new();
    let source_key = key(0xA3);
    let reader_key = key(0xB3);
    let other_key = key(0xC3);
    let source_secret = identity(&source_key);
    // Retain the transport because TestNetwork registers an endpoint ID once.
    // A restarted endpoint uses the same address and key, not a fourth root.
    let source_transport = network.create_transport(source_secret.endpoint_id()).unwrap();
    let source_endpoint =
        test_endpoint_on_transport(&network, source_secret.clone(), source_transport.clone()).await;
    let reader_endpoint = test_endpoint(
        &network,
        identity(&reader_key),
    )
    .await;
    let other_endpoint =
        test_endpoint(&network, identity(&other_key)).await;
    let admission = AdmissionPolicy::quorum(
        [
            source_key.verifying_key(),
            reader_key.verifying_key(),
            other_key.verifying_key(),
        ],
        1,
        None,
    )
    .unwrap();
    let policy = CollectionPolicy::new(admission.clone(), admission);
    // The three nodes' ML-DSA-44 endpoint keys are also the descriptor's
    // one-share READ and WRITE roots: that is what makes them candidates of
    // each other, and admits them. The v5 quorum admits their records.
    let three = [&source_key, &reader_key, &other_key];
    let hold = |store: &mut MemoryRepo| {
        let name = "real-iroh-three-root-current-state";
        roots::hold(store, name, policy.clone(), &three, &three)
    };
    let mut source_store = MemoryRepo::default();
    let collection = hold(&mut source_store);
    let mut reader_store = MemoryRepo::default();
    let mut other_store = MemoryRepo::default();
    for store in [&mut reader_store, &mut other_store] {
        assert_eq!(hold(store), collection);
    }
    for (store, key) in [
        (&mut source_store, &source_key),
        (&mut reader_store, &reader_key),
        (&mut other_store, &other_key),
    ] {
        select(store, key, collection);
    }
    let (mut source, source_owner) =
        bring_up_owned(source_endpoint.clone(), &source_key, source_store, None).await;
    let mut reader = bring_up(reader_endpoint, &reader_key, reader_store, None).await;
    let mut other = bring_up(other_endpoint, &other_key, other_store, None).await;
    for peer in [&mut source, &mut reader, &mut other] {
        peer.activate_collection(collection);
    }
    tokio::time::sleep(Duration::from_secs(2)).await;

    // Check both directions, not only that the source can receive. No payload
    // reads or derived-view maintenance can substitute for these exact records.
    let control = CollectionRecord::Commit(CollectionCommit::sign(
        &reader_key,
        collection,
        CollectionData::new(*blake3::hash(b"reader-to-source control").as_bytes()),
        empty_metadata_handle(),
    ));
    reader.store().insert(control).unwrap();
    reader.refresh();
    let mut expected = vec![control];

    for wave in 0..3 {
        for index in 0..16 {
            let payload =
                Bytes::from_source(format!("source wave {wave}, record {index}").into_bytes());
            let data = source.store().put::<UnknownBlob, _>(payload).unwrap();
            let record = CollectionRecord::Commit(CollectionCommit::sign(
                &source_key,
                collection,
                CollectionData::new(data.raw),
                empty_metadata_handle(),
            ));
            source.store().insert(record).unwrap();
            expected.push(record);
            // Publish successive observations without yielding here: only the
            // newest need be processed, but it must contain every prior COMMIT.
            source.refresh();
            source.refresh();
        }
        let repaired = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let mut complete = true;
                for peer in [&mut source, &mut reader, &mut other] {
                    peer.refresh();
                    let snapshot = peer.snapshot().unwrap();
                    let records = snapshot
                        .records()
                        .unwrap()
                        .collect::<Result<Vec<_>, _>>()
                        .unwrap();
                    complete &= expected.iter().all(|record| records.contains(record));
                }
                if complete {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(
            repaired.is_ok(),
            "fresh three-root records did not reach every peer in wave {wave}"
        );
    }

    if !restart {
        drop((source.into_store(), reader.into_store(), other.into_store()));
        tokio::time::timeout(Duration::from_secs(10), source_owner)
            .await
            .expect("source owner did not shut down")
            .expect("source owner panicked");
        return;
    }

    restart_health(
        "before restart",
        &[("source", &source), ("reader", &reader), ("other", &other)],
    );
    let source_store = source.into_store();
    // Await the owner that shuts down the router and endpoint. Calling close
    // ourselves could race its close: Iroh returns early when already closing,
    // before the old custom-transport receiver has necessarily stopped.
    tokio::time::timeout(Duration::from_secs(10), source_owner)
        .await
        .expect("source owner did not shut down before restart")
        .expect("source owner panicked");
    assert!(source_endpoint.is_closed());
    drop(source_endpoint);
    let restarted_endpoint =
        test_endpoint_on_transport(&network, source_secret, source_transport).await;
    let (mut source, restarted_owner) =
        bring_up_owned(restarted_endpoint, &source_key, source_store, None).await;
    source.activate_collection(collection);
    let after_restart = CollectionRecord::Commit(CollectionCommit::sign(
        &source_key,
        collection,
        CollectionData::new(*blake3::hash(b"fresh after same-key source restart").as_bytes()),
        empty_metadata_handle(),
    ));
    source.store().insert(after_restart).unwrap();
    source.refresh();
    source.refresh();
    expected.push(after_restart);
    let restarted_at = Instant::now();
    let mut diagnostic_index = 0;
    let diagnostic_thresholds = [1, 31];
    let repaired = tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            source.refresh();
            let mut complete = true;
            for peer in [&mut reader, &mut other] {
                peer.refresh();
                let snapshot = peer.snapshot().unwrap();
                let records = snapshot
                    .records()
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                complete &= expected.iter().all(|record| records.contains(record));
            }
            if diagnostic_index < diagnostic_thresholds.len()
                && restarted_at.elapsed()
                    >= Duration::from_secs(diagnostic_thresholds[diagnostic_index])
            {
                restart_health(
                    &format!(
                        "after restart +{:.3}s",
                        restarted_at.elapsed().as_secs_f64()
                    ),
                    &[("source", &source), ("reader", &reader), ("other", &other)],
                );
                diagnostic_index += 1;
            }
            if complete {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    if repaired.is_err() {
        restart_health(
            &format!(
                "restart timeout +{:.3}s",
                restarted_at.elapsed().as_secs_f64()
            ),
            &[("source", &source), ("reader", &reader), ("other", &other)],
        );
    }
    assert!(
        repaired.is_ok(),
        "readers did not receive the fresh record after same-key restart"
    );
    drop((source.into_store(), reader.into_store(), other.into_store()));
    tokio::time::timeout(Duration::from_secs(10), restarted_owner)
        .await
        .expect("restarted source owner did not shut down")
        .expect("restarted source owner panicked");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exact_acquisition_finds_a_provider_through_a_directory_without_wants() {
    let network = TestNetwork::new();
    let (directory_key, server_key, reader_key) = (key(0xA2), key(0xB2), key(0xC2));
    let directory_endpoint = test_endpoint(&network, identity(&directory_key)).await;
    let directory_id = directory_endpoint.id();
    let server_endpoint =
        test_endpoint(&network, identity(&server_key)).await;
    let reader_endpoint =
        test_endpoint(&network, identity(&reader_key)).await;

    let mut server_store = MemoryRepo::default();
    let payload = Bytes::from_source(b"selected foreground attachment".to_vec());
    let selected = server_store.put::<UnknownBlob, _>(payload.clone()).unwrap();
    let unrelated = server_store
        .put::<UnknownBlob, _>(Bytes::from_source(b"unselected attachment".to_vec()))
        .unwrap();
    let mut directory = bring_up(directory_endpoint, &directory_key, MemoryRepo::default(), None).await;
    let mut server = bring_up(server_endpoint, &server_key, server_store, Some(directory_id)).await;
    // This process knows only the directory, not the provider. None of these
    // peers activates a collection: H acquisition is independent of repair.
    let mut reader = bring_up(reader_endpoint, &reader_key, MemoryRepo::default(), Some(directory_id)).await;
    let before = reader.snapshot().unwrap();
    directory.refresh();
    server.refresh();
    reader.refresh();
    tokio::time::sleep(Duration::from_secs(2)).await;

    let acquired: Bytes = before.get(selected).await.expect("DHT-located payload");
    assert_eq!(acquired.as_ref(), payload.as_ref());
    let after = reader.snapshot().unwrap();
    assert!(!before.contains_blob(selected).unwrap());
    assert!(after.contains_blob(selected).unwrap());
    assert!(!after.contains_blob(unrelated).unwrap());
    assert!(after.wants().unwrap().next().is_none());
    assert!(after.records().unwrap().next().is_none());
    assert!(
        !directory
            .snapshot()
            .unwrap()
            .contains_blob(selected)
            .unwrap()
    );

    // A subsequent acquisition is local even after the provider is gone.
    drop(server.into_store());
    let cached = reader.acquire(selected).await.unwrap().unwrap();
    assert_eq!(cached.as_ref(), payload.as_ref());
    let bytes: Bytes = after.get(selected).await.unwrap();
    assert_eq!(bytes.as_ref(), payload.as_ref());
    drop((directory.into_store(), reader.into_store()));
}

/// A peer's held-set thread is a plain OS thread with its own runtime, and
/// it repairs through the host's fetch. An exact fetch made there completes
/// over real iroh while the host runs on another runtime.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exact_fetch_completes_on_a_plain_thread_with_its_own_runtime() {
    let network = TestNetwork::new();
    let (directory_key, server_key, reader_key) = (key(0xA3), key(0xB3), key(0xC3));
    let directory_endpoint = test_endpoint(&network, identity(&directory_key)).await;
    let directory_id = directory_endpoint.id();
    let server_endpoint =
        test_endpoint(&network, identity(&server_key)).await;
    let reader_endpoint =
        test_endpoint(&network, identity(&reader_key)).await;

    let mut server_store = MemoryRepo::default();
    let payload = Bytes::from_source(b"a payload fetched off the host runtime".to_vec());
    let handle = server_store.put::<UnknownBlob, _>(payload.clone()).unwrap();
    let mut directory = bring_up(directory_endpoint, &directory_key, MemoryRepo::default(), None).await;
    let mut server = bring_up(server_endpoint, &server_key, server_store, Some(directory_id)).await;
    let mut reader = bring_up(reader_endpoint, &reader_key, MemoryRepo::default(), Some(directory_id)).await;
    directory.refresh();
    server.refresh();
    reader.refresh();
    tokio::time::sleep(Duration::from_secs(2)).await;

    let fetch = reader.fetch_blob(handle.raw);
    let fetched = tokio::task::spawn_blocking(move || {
        std::thread::Builder::new()
            .name("plain".into())
            .spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(fetch)
            })
            .unwrap()
            .join()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(fetched.expect("fetched").as_ref(), payload.as_ref());
    drop((
        directory.into_store(),
        server.into_store(),
        reader.into_store(),
    ));
}
