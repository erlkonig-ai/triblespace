//! Owner-mediated exact acquisition over real iroh endpoints.
//!
//! An owner runs the node's peer on a scratch pile. A second store on the
//! same pile, a delegating [`Leech`] with no identity and no endpoint, asks
//! the owner over its local socket for blobs it does not hold. A directory
//! and a remote provider are the rest of the network; the provider alone
//! holds the payload.

#![cfg(unix)]

use std::path::Path;
use std::sync::Once;
use std::time::Duration;

use anybytes::Bytes;
use ed25519_dalek::SigningKey;
use iroh::endpoint::presets;
use iroh::test_utils::test_transport::TestNetwork;
use iroh::{Endpoint, MlDsa44SecretKey};
use iroh_base::EndpointId;
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::repo::async_store::AsyncBlobStoreAcquire;
use triblespace_core::repo::memoryrepo::MemoryRepo;
use triblespace_core::repo::pile::Pile;
use triblespace_core::repo::{BlobStoreList, BlobStorePut, SnapshotSource};
use triblespace_net::host::{self, PeerConfig};
use triblespace_net::owner::{self, OwnerAcquired, OwnerAcquisition};
use triblespace_net::peer::{Leech, Peer};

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

fn key(byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[byte; 32])
}

fn identity(key: &SigningKey) -> MlDsa44SecretKey {
    MlDsa44SecretKey::from_seed(&key.to_bytes()).unwrap()
}

async fn test_endpoint(network: &TestNetwork, secret: MlDsa44SecretKey) -> Endpoint {
    let transport = network
        .create_transport(secret.endpoint_id())
        .expect("create test transport");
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

async fn bring_up<S>(
    endpoint: Endpoint,
    authority: &SigningKey,
    store: S,
    daemon: Option<EndpointId>,
) -> Peer<S>
where
    Peer<S>: Sized,
    S: triblespace_core::repo::BlobStore
        + triblespace_core::collection::CollectionStore
        + triblespace_core::repo::CapabilityProofStore
        + triblespace_core::repo::KeyedProofStore
        + triblespace_core::repo::KeyedCommitStore
        + triblespace_core::repo::WantStore
        + triblespace_core::repo::StorageFlush
        + triblespace_core::collection::HeldStore
        + Send
        + 'static,
    S::Snapshot: triblespace_core::repo::StoreRead
        + triblespace_core::repo::BlobChildren
        + triblespace_core::collection::HeldRead
        + triblespace_core::repo::KeyedProofRead
        + triblespace_core::repo::KeyedCommitRead,
{
    let id = endpoint.id();
    let config = PeerConfig {
        daemon: daemon.map(host::SyncDaemon::endpoint),
        provider_publication_budget: None,
        bind: None,
        relays: Vec::new(),
        mesh: None,
    };
    let harness = triblespace_net::transport::iroh::bind_with_endpoint(endpoint).await;
    let (sender, receiver, wiring) = host::wire(id, authority.verifying_key());
    tokio::spawn(host::run_host(harness, config, wiring));
    Peer::with_wiring(store, sender, receiver)
}

fn scratch_pile(path: &Path) -> Pile {
    std::fs::File::create(path).unwrap();
    Pile::open(path).unwrap()
}

/// A provider holding `payload`, a directory, and an owner on the pile at
/// `pile` that knows only the directory. Returns the owner and the ids of
/// the directory and the provider.
async fn network_with_provider(
    network: &TestNetwork,
    seed: u8,
    pile: &Path,
    payload: &Bytes,
) -> (Peer<Pile>, Vec<Peer<MemoryRepo>>, [u8; 32], [u8; 32]) {
    let (directory_key, provider_key, owner_key) = (key(seed), key(seed + 1), key(seed + 2));
    let directory_endpoint = test_endpoint(network, identity(&directory_key)).await;
    let directory_id = directory_endpoint.id();
    let provider_endpoint = test_endpoint(network, identity(&provider_key)).await;
    let provider_id = provider_endpoint.id();
    let owner_endpoint = test_endpoint(network, identity(&owner_key)).await;

    let mut provider_store = MemoryRepo::default();
    provider_store
        .put::<UnknownBlob, _>(payload.clone())
        .unwrap();
    let mut directory = bring_up(
        directory_endpoint,
        &directory_key,
        MemoryRepo::default(),
        None,
    )
    .await;
    let mut provider = bring_up(
        provider_endpoint,
        &provider_key,
        provider_store,
        Some(directory_id),
    )
    .await;
    let mut owner = bring_up(
        owner_endpoint,
        &owner_key,
        scratch_pile(pile),
        Some(directory_id),
    )
    .await;
    directory.refresh();
    provider.refresh();
    owner.refresh();
    tokio::time::sleep(Duration::from_secs(2)).await;
    (
        owner,
        vec![directory, provider],
        *directory_id.as_bytes(),
        *provider_id.as_bytes(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delegating_reader_reads_a_remote_blob_through_the_owner_and_keeps_its_snapshot() {
    init_tracing();
    let scratch = tempfile::tempdir().unwrap();
    let pile = scratch.path().join("node.pile");
    let socket = scratch.path().join("run").join("acquire.sock");
    let network = TestNetwork::new();
    let payload = Bytes::from_source(b"held only by the remote provider".to_vec());
    let handle = handle_of(payload.clone());
    let (owner, rest, _, _) = network_with_provider(&network, 0x41, &pile, &payload).await;
    let serving = OwnerAcquisition::serve_at(&pile, &socket, owner.exact_acquirer()).unwrap();

    let mut reader = Leech::delegating_at(Pile::open(&pile).unwrap(), &pile, &socket);
    assert!(reader.acquires_remotely());
    let before = reader.snapshot().unwrap();
    assert!(!before.contains_blob(handle).unwrap());

    let read: Bytes = before
        .get(handle)
        .await
        .expect("acquired through the owner");
    assert_eq!(read.as_ref(), payload.as_ref());
    // The frozen semantic observation did not move; a new one holds the blob.
    assert!(!before.contains_blob(handle).unwrap());
    assert!(reader.snapshot().unwrap().contains_blob(handle).unwrap());
    // The owner landed it in the shared pile, not in the reader's memory.
    assert!(
        Pile::open(&pile)
            .unwrap()
            .snapshot()
            .unwrap()
            .contains_blob(handle)
            .unwrap()
    );
    assert_eq!(reader.explain_miss(handle), None);

    serving.stop_and_join();
    drop(owner.into_store());
    drop(rest);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_completed_lookup_without_a_provider_names_the_peers_it_contacted() {
    init_tracing();
    let scratch = tempfile::tempdir().unwrap();
    let pile = scratch.path().join("node.pile");
    let socket = scratch.path().join("run").join("acquire.sock");
    let network = TestNetwork::new();
    let payload = Bytes::from_source(b"a payload nobody is asked for".to_vec());
    let (owner, rest, directory, provider) =
        network_with_provider(&network, 0x51, &pile, &payload).await;
    let serving = OwnerAcquisition::serve_at(&pile, &socket, owner.exact_acquirer()).unwrap();
    let nobody = handle_of(Bytes::from_source(b"held by nobody".to_vec()));

    let answer = owner::request_at(&pile, &socket, nobody.raw, owner::OWNER_REQUEST_DEADLINE).await;
    let OwnerAcquired::NoProvider { contacted } = answer else {
        panic!("a completed lookup, not {answer:?}");
    };
    assert!(contacted.contains(&directory), "{contacted:?}");
    assert!(
        contacted
            .iter()
            .all(|peer| [directory, provider].contains(peer)),
        "{contacted:?}"
    );

    let mut reader = Leech::delegating_at(Pile::open(&pile).unwrap(), &pile, &socket);
    assert!(reader.acquire(nobody).await.unwrap().is_none());
    let reason = reader.explain_miss(nobody).expect("the reason is kept");
    assert!(reason.starts_with("no provider"), "{reason}");
    assert!(reason.contains(&hex::encode(directory)), "{reason}");
    assert!(
        matches!(
            reader.owner_answer(nobody),
            Some(OwnerAcquired::NoProvider { contacted }) if contacted.contains(&directory)
        ),
        "{:?}",
        reader.owner_answer(nobody)
    );

    serving.stop_and_join();
    drop(owner.into_store());
    drop(rest);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_an_owner_resident_reads_work_and_a_miss_is_owner_unavailable() {
    init_tracing();
    let scratch = tempfile::tempdir().unwrap();
    let pile = scratch.path().join("node.pile");
    let socket = scratch.path().join("run").join("acquire.sock");
    let mut writer = scratch_pile(&pile);
    let resident = writer
        .put::<UnknownBlob, _>(Bytes::from_source(b"already here".to_vec()))
        .unwrap();
    drop(writer);
    let absent = handle_of(Bytes::from_source(b"not here".to_vec()));

    let mut reader = Leech::delegating_at(Pile::open(&pile).unwrap(), &pile, &socket);
    let snapshot = reader.snapshot().unwrap();
    let bytes: Bytes = snapshot
        .get(resident)
        .await
        .expect("a resident hit needs no owner");
    assert_eq!(bytes.as_ref(), b"already here");

    // No owner is a miss like any other -- a reader that tolerates absent
    // blobs keeps working -- and its reason says that nothing was looked up.
    let miss = snapshot.get::<Bytes, UnknownBlob>(absent).await;
    assert!(
        matches!(miss, Err(triblespace_net::peer::PeerGetError::Missing(_))),
        "a miss, not a failure: {:?}",
        miss.err().map(|error| error.to_string())
    );
    assert!(reader.acquire(absent).await.unwrap().is_none());
    assert!(
        matches!(
            reader.owner_answer(absent),
            Some(OwnerAcquired::Unavailable(_))
        ),
        "{:?}",
        reader.owner_answer(absent)
    );
    let reason = reader.explain_miss(absent).expect("the reason is kept");
    assert!(reason.starts_with("owner unavailable"), "{reason}");
    assert!(!reason.contains("no provider"), "{reason}");
}

/// An owner whose lookup reaches no remote has not completed a lookup: it
/// answers failed, never "no provider".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_whose_lookup_reaches_nobody_answers_failed_not_no_provider() {
    init_tracing();
    let scratch = tempfile::tempdir().unwrap();
    let pile = scratch.path().join("node.pile");
    let socket = scratch.path().join("run").join("acquire.sock");
    let network = TestNetwork::new();
    let owner_key = key(0x61);
    let owner_endpoint = test_endpoint(&network, identity(&owner_key)).await;
    // A daemon no endpoint answers for.
    let absent = identity(&key(0x62)).endpoint_id();
    let mut owner = bring_up(
        owner_endpoint,
        &owner_key,
        scratch_pile(&pile),
        Some(absent),
    )
    .await;
    owner.refresh();
    let serving = OwnerAcquisition::serve_at(&pile, &socket, owner.exact_acquirer()).unwrap();
    let nobody = handle_of(Bytes::from_source(b"asked of nobody".to_vec()));

    let answer = owner::request_at(&pile, &socket, nobody.raw, owner::OWNER_REQUEST_DEADLINE).await;
    assert!(matches!(answer, OwnerAcquired::Failed(_)), "{answer:?}");

    let mut reader = Leech::delegating_at(Pile::open(&pile).unwrap(), &pile, &socket);
    assert!(reader.acquire(nobody).await.unwrap().is_none());
    assert!(
        matches!(reader.owner_answer(nobody), Some(OwnerAcquired::Failed(_))),
        "an incomplete lookup is no answer: {:?}",
        reader.owner_answer(nobody)
    );
    let reason = reader.explain_miss(nobody).expect("the reason is kept");
    assert!(reason.starts_with("acquisition failed"), "{reason}");
    assert!(!reason.contains("no provider"), "{reason}");

    serving.stop_and_join();
    drop(owner.into_store());
}

/// The exact handle of `bytes`.
fn handle_of(
    bytes: Bytes,
) -> triblespace_core::inline::Inline<triblespace_core::inline::encodings::hash::Handle<UnknownBlob>>
{
    triblespace_core::blob::Blob::<UnknownBlob>::new(bytes).get_handle()
}
