//! Slice 3 of the endpoint-identity fork: the TribleSpace seam over real
//! forked iroh endpoints, on loopback sockets and a local relay only.
//!
//! Every peer authenticates with ML-DSA-44 and is known by the BLAKE3 handle of
//! its typed public-key blob, the same handle triblespace-core gives that key
//! (`Blob<SigningPublicKey>::get_handle`). The sync protocol speaks
//! `/triblespace/pile-sync/38` only, and admission is core's
//! `decide_authenticated_peer`: authentication alone grants nothing.
//!
//! Nothing here reaches a live endpoint, relay, DNS or pile.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Once;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use iroh::endpoint::{Connection, presets};
use iroh::{Endpoint, Identity, MlDsa44SecretKey, RelayMode};
use iroh_base::{EndpointAddr, EndpointId, IdentityScheme, SecretKey, TransportAddr};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use triblespace_core::blob::Blob;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::capability::capability_action;
use triblespace_core::collection::descriptor::named_with_policies;
use triblespace_core::collection::selection::{CONFIG_COLLECTION_NAME, write_sync_selection};
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::{
    ACTION_READ, AdmissionPolicy, CollectionCommit, CollectionData, CollectionHandle,
    CollectionPolicy, CollectionRead, CollectionRecord, CollectionStore, CollectionStoreExt,
    Collection, KeyedCommit, empty_metadata_handle, private_policy,
};
use triblespace_core::inline::Inline;
use triblespace_core::prelude::entity;
use triblespace_core::repo::SnapshotSource;
use triblespace_core::repo::memoryrepo::MemoryRepo;
use triblespace_core::signing::{Signer, SigningPublicKey};
use triblespace_net::host::{self, PeerConfig};
use triblespace_net::peer::Peer;
use triblespace_net::transport::iroh::{IrohTransport, bind_with_endpoint, transport_crypto_provider};
use triblespace_net::transport::{Conn as _, Harness, Transport as _};

const PILE_SYNC_36: &[u8] = b"/triblespace/pile-sync/36";
const PILE_SYNC_38: &[u8] = b"/triblespace/pile-sync/38";
/// How long a refused handshake or an undelivered connection is waited for.
const QUIET: Duration = Duration::from_secs(3);
const DEADLINE: Duration = Duration::from_secs(20);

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

/// triblespace-core's handle of the ML-DSA-44 key with `seed`: computed by
/// core from core's own key derivation, independently of iroh.
fn core_handle(seed: [u8; 32]) -> [u8; 32] {
    Signer::ml_dsa_44_from_seed(&seed)
        .unwrap()
        .public_key()
        .get_handle()
        .raw
}

/// The first seed from `base` whose handle is (or is not) an Ed25519 point.
/// Both kinds are used on purpose: a handle must never be read as a key, and
/// about half of all handles happen to parse as one.
fn seed(base: u8, point: bool) -> [u8; 32] {
    (0u8..=255)
        .map(|i| {
            let mut s = [base; 32];
            s[0] = i;
            s
        })
        .find(|s| iroh_base::PublicKey::from_bytes(&core_handle(*s)).is_ok() == point)
        .expect("about half of all handles are points")
}

fn ml(seed: [u8; 32]) -> MlDsa44SecretKey {
    MlDsa44SecretKey::from_seed(&seed).unwrap()
}

/// A forked endpoint on one loopback socket with the production crypto
/// provider, no relay and no address lookup.
async fn loopback(identity: impl Into<Identity>) -> Endpoint {
    loopback_alpns(identity, Vec::new()).await
}

async fn loopback_alpns(identity: impl Into<Identity>, alpns: Vec<Vec<u8>>) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .identity(identity)
        .crypto_provider(transport_crypto_provider())
        .relay_mode(RelayMode::Disabled)
        .clear_address_lookup()
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .alpns(alpns)
        .bind()
        .await
        .unwrap()
}

/// A forked endpoint whose only path is the local test relay.
async fn relay_only(identity: impl Into<Identity>, map: iroh::RelayMap) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .identity(identity)
        .crypto_provider(transport_crypto_provider())
        .relay_mode(RelayMode::Custom(map))
        .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
        .clear_address_lookup()
        .clear_ip_transports()
        .bind()
        .await
        .unwrap()
}

/// A forked endpoint on loopback whose only address lookup is mDNS on the
/// loopback interface under `service`.
async fn mdns(identity: impl Into<Identity>, service: &str) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .identity(identity)
        .crypto_provider(transport_crypto_provider())
        .relay_mode(RelayMode::Disabled)
        .clear_address_lookup()
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .address_lookup(
            MdnsAddressLookup::builder()
                .service_name(service)
                .multicast_interfaces_v4(vec![Ipv4Addr::LOCALHOST]),
        )
        .bind()
        .await
        .unwrap()
}

fn ip_addr(ep: &Endpoint) -> EndpointAddr {
    EndpointAddr::from_parts(ep.id(), ep.bound_sockets().into_iter().map(TransportAddr::Ip))
}

fn negotiated_group(conn: &Connection) -> Option<rustls::NamedGroup> {
    conn.handshake_data()
        .expect("an established connection has handshake data")
        .downcast::<noq_proto::crypto::rustls::HandshakeData>()
        .expect("iroh connections use noq's rustls session")
        .negotiated_key_exchange_group
}

/// What one side of an established sync connection authenticated, checked
/// against triblespace-core: the remote's scheme is ML-DSA-44, the hybrid
/// group was negotiated, and the remote id is core's handle of the very key
/// blob the remote proved possession of in TLS, which is also core's handle of
/// the key derived from `remote_seed`.
fn check_side(conn: &Connection, remote_seed: [u8; 32]) {
    assert_eq!(conn.remote_scheme(), IdentityScheme::MlDsa44);
    assert_eq!(
        negotiated_group(conn),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
    let blob = Blob::<SigningPublicKey>::new(anybytes::Bytes::from_source(
        conn.remote_public_key_blob().to_vec(),
    ));
    assert_eq!(blob.get_handle().raw, *conn.remote_id().as_bytes());
    assert_eq!(*conn.remote_id().as_bytes(), core_handle(remote_seed));
}

/// Item 1, loopback: two forked nodes, ML-DSA-44 identities, through the
/// sync transport adapter on `/38`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ml_dsa_nodes_sync_transport_on_loopback() {
    init_tracing();
    for (a, b) in [(seed(0x31, false), seed(0x32, true)), (seed(0x33, true), seed(0x34, false))] {
        let mut listener = bind_with_endpoint(loopback(ml(a)).await).await;
        let dialler = bind_with_endpoint(loopback(ml(b)).await).await;
        assert_eq!(listener.transport.local_id(), core_handle(a));
        dialler.transport.learn(ip_addr(listener.transport.endpoint()));
        let conn = tokio::time::timeout(
            DEADLINE,
            dialler.transport.dial(core_handle(a), PILE_SYNC_38),
        )
        .await
        .expect("dial within the deadline")
        .expect("the /38 adapter accepts an ML-DSA-44 peer");
        check_side(&conn.0, a);
        let accepted = tokio::time::timeout(DEADLINE, listener.incoming.recv())
            .await
            .expect("accepted within the deadline")
            .expect("the listener forwards the connection");
        assert_eq!(accepted.alpn, PILE_SYNC_38);
        check_side(&accepted.conn.0, b);
        assert_eq!(accepted.conn.remote_id(), core_handle(b));
        dialler.transport.shutdown().await;
        listener.transport.shutdown().await;
    }
}

/// Item 1, relay: the same through the local forked relay, with no IP
/// transport on either side, so the only path is the relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ml_dsa_nodes_sync_transport_through_local_relay() {
    init_tracing();
    let (map, url, _relay) = iroh::test_utils::run_relay_server().await.unwrap();
    let (a, b) = (seed(0x41, false), seed(0x42, false));
    let mut listener = bind_with_endpoint(relay_only(ml(a), map.clone()).await).await;
    let dialler = bind_with_endpoint(relay_only(ml(b), map).await).await;
    dialler.transport.learn(
        EndpointAddr::new(EndpointId::from_raw(core_handle(a))).with_relay_url(url.clone()),
    );
    let conn = tokio::time::timeout(
        DEADLINE,
        dialler.transport.dial(core_handle(a), PILE_SYNC_38),
    )
    .await
    .expect("dial within the deadline")
    .expect("the relay carries the /38 handshake");
    check_side(&conn.0, a);
    let paths = conn.0.paths();
    assert!(paths.iter().any(|p| p.is_relay()), "{paths:?}");
    assert!(paths.iter().all(|p| p.is_relay()), "{paths:?}");
    let accepted = tokio::time::timeout(DEADLINE, listener.incoming.recv())
        .await
        .expect("accepted within the deadline")
        .expect("the listener forwards the connection");
    check_side(&accepted.conn.0, b);
    dialler.transport.shutdown().await;
    listener.transport.shutdown().await;
}

/// Accept on a raw forked endpoint and report whether any connection
/// completed within [`QUIET`].
async fn completes_any(ep: &Endpoint) -> bool {
    tokio::time::timeout(QUIET, async {
        loop {
            let Some(incoming) = ep.accept().await else {
                return false;
            };
            if incoming.await.is_ok() {
                return true;
            }
        }
    })
    .await
    .unwrap_or(false)
}

/// Whether the adapter forwards any connection to its host within [`QUIET`].
async fn forwards_any(listener: &mut Harness<IrohTransport>) -> bool {
    tokio::time::timeout(QUIET, listener.incoming.recv())
        .await
        .is_ok_and(|incoming| incoming.is_some())
}

/// Item 2: a `/36` node and a `/38` node refuse each other in both
/// directions. The handshake fails, so no stream opens and no sync byte moves,
/// and the `/38` side's host never sees a connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pile_sync_36_and_38_refuse_each_other_both_ways() {
    init_tracing();
    let (new, old) = (seed(0x51, false), seed(0x52, false));

    // A /36 dialler against the /38 adapter.
    let mut listener = bind_with_endpoint(loopback(ml(new)).await).await;
    let old_dialler = loopback(ml(old)).await;
    let dialled = tokio::time::timeout(
        QUIET,
        old_dialler.connect(ip_addr(listener.transport.endpoint()), PILE_SYNC_36),
    )
    .await;
    assert!(
        !matches!(dialled, Ok(Ok(_))),
        "a /36 dial must not complete against /38"
    );
    assert!(!forwards_any(&mut listener).await, "nothing reaches the /38 host");
    listener.transport.shutdown().await;

    // The /38 adapter against a /36 listener.
    let old_listener = loopback_alpns(ml(old), vec![PILE_SYNC_36.to_vec()]).await;
    let dialler = bind_with_endpoint(loopback(ml(new)).await).await;
    dialler.transport.learn(ip_addr(&old_listener));
    let accepting = old_listener.clone();
    let completed = tokio::spawn(async move { completes_any(&accepting).await });
    let dialled =
        tokio::time::timeout(QUIET, dialler.transport.dial(core_handle(old), PILE_SYNC_38)).await;
    assert!(
        !matches!(dialled, Ok(Ok(_))),
        "a /38 dial must not complete against /36"
    );
    assert!(!completed.await.unwrap(), "the /36 side completes nothing");
    dialler.transport.shutdown().await;
    old_listener.close().await;
}

/// Accept on a raw forked endpoint and keep every completed connection open,
/// so a dialler's handshake is never cut short by a missing acceptor.
fn hold_accepted(ep: &Endpoint) -> tokio::task::JoinHandle<Vec<Connection>> {
    let ep = ep.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        let _ = tokio::time::timeout(QUIET, async {
            while let Some(incoming) = ep.accept().await {
                if let Ok(conn) = incoming.await {
                    held.push(conn);
                }
            }
        })
        .await;
        held
    })
}

/// Item 2, identity: the sync protocol requires a verified ML-DSA-44 key on
/// both sides. An Ed25519 identity speaking this tree's own sync ALPN is
/// refused whether it dials or is dialled, and its connection never reaches
/// the sync host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pile_sync_refuses_an_ed25519_identity_both_ways() {
    init_tracing();
    let alpn = triblespace_net::protocol::PILE_SYNC_ALPN;
    let ed = SecretKey::from_bytes(&[0x61; 32]);
    let pq = seed(0x62, false);

    let mut listener = bind_with_endpoint(loopback(ml(pq)).await).await;
    let ed_dialler = loopback(ed.clone()).await;
    let dialled = tokio::time::timeout(
        QUIET,
        ed_dialler.connect(ip_addr(listener.transport.endpoint()), alpn),
    )
    .await;
    if let Ok(Ok(conn)) = &dialled {
        // The handshake may finish before the adapter refuses; it must then
        // close the connection without forwarding it.
        let closed = tokio::time::timeout(QUIET, conn.closed()).await;
        assert!(closed.is_ok(), "an Ed25519 peer's connection is closed");
    }
    assert!(!forwards_any(&mut listener).await, "nothing reaches the sync host");
    listener.transport.shutdown().await;
    ed_dialler.close().await;

    let ed_listener = loopback_alpns(ed.clone(), vec![alpn.to_vec()]).await;
    let held = hold_accepted(&ed_listener);
    let dialler = bind_with_endpoint(loopback(ml(pq)).await).await;
    dialler.transport.learn(ip_addr(&ed_listener));
    let dialled =
        tokio::time::timeout(QUIET, dialler.transport.dial(*ed.endpoint_id().as_bytes(), alpn))
            .await;
    assert!(
        !matches!(dialled, Ok(Ok(_))),
        "the adapter refuses to sync with an Ed25519 peer"
    );
    drop(held.await);
    dialler.transport.shutdown().await;
    ed_listener.close().await;
}

/// Item 3: a KEYED COMMIT names its author by key handle. That handle, from
/// core's `get_handle` of the author's key blob, is dialled as it is: mDNS on
/// loopback finds the endpoint holding the key, and nothing tells the dialler
/// an address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_keyed_commit_author_is_dialled_by_handle_through_mdns() {
    init_tracing();
    let service = format!("ts-slice3-{}", std::process::id());
    for author in [seed(0x71, false), seed(0x72, true)] {
        let signer = Signer::ml_dsa_44_from_seed(&author).unwrap();
        let (commit, key, _signature) = KeyedCommit::sign(
            &signer,
            CollectionHandle::new([0x73; 32]),
            Inline::new([0x74; 32]),
            empty_metadata_handle(),
        )
        .unwrap();
        assert_eq!(commit.public_key(), key.get_handle());
        let candidate = commit.public_key().raw;

        let mut listener = bind_with_endpoint(mdns(ml(author), &service).await).await;
        let dialler = bind_with_endpoint(mdns(ml(seed(0x75, false)), &service).await).await;
        let conn = tokio::time::timeout(DEADLINE, dialler.transport.dial(candidate, PILE_SYNC_38))
            .await
            .expect("mDNS finds the author within the deadline")
            .expect("the author's endpoint answers its handle");
        check_side(&conn.0, author);
        assert!(conn.0.paths().iter().all(|p| p.is_ip()));
        let accepted = tokio::time::timeout(DEADLINE, listener.incoming.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(accepted.conn.remote_id(), core_handle(seed(0x75, false)));
        dialler.transport.shutdown().await;
        listener.transport.shutdown().await;
    }
}

// Items 4 and 5: whole peers syncing collections over /38.

/// Select `collection` for sync in the pile configured under `config`.
fn select(store: &mut MemoryRepo, config: &SigningKey, collection: CollectionHandle) {
    let handle = store
        .collection(CONFIG_COLLECTION_NAME, private_policy(config.verifying_key()))
        .unwrap();
    write_sync_selection(store, handle, config, collection, true).unwrap();
}

/// How `PeerConfig` names the daemon a host first dials. (The red run named it
/// by parsing the handle as an Ed25519 key, as the code then did.)
fn peer_config(daemon: Option<EndpointId>) -> PeerConfig {
    PeerConfig {
        daemon: daemon.map(host::SyncDaemon::endpoint),
        provider_publication_budget: None,
        bind: None,
        handle_directory: None,
        relays: Vec::new(),
    }
}

/// [`peer_config`] for a peer that publishes no DHT provider records, so no
/// other node's lookup can make it a candidate.
fn unpublished_peer_config(daemon: Option<EndpointId>) -> PeerConfig {
    PeerConfig {
        provider_publication_budget: Some(0),
        ..peer_config(daemon)
    }
}

/// A whole peer on loopback: its host runs over the `/38` adapter, its pile is
/// configured under `config`, and it first dials `daemon`, whose address it
/// is told.
async fn peer(
    identity: [u8; 32],
    config: &SigningKey,
    store: MemoryRepo,
    daemon: Option<&Endpoint>,
) -> (Peer<MemoryRepo>, Endpoint) {
    peer_with(identity, config, store, daemon, peer_config).await
}

/// [`peer`] with its host configured by `host_config`, given the daemon.
async fn peer_with(
    identity: [u8; 32],
    config: &SigningKey,
    store: MemoryRepo,
    daemon: Option<&Endpoint>,
    host_config: fn(Option<EndpointId>) -> PeerConfig,
) -> (Peer<MemoryRepo>, Endpoint) {
    let endpoint = loopback(ml(identity)).await;
    let harness = bind_with_endpoint(endpoint.clone()).await;
    if let Some(daemon) = daemon {
        harness.transport.learn(ip_addr(daemon));
    }
    let (sender, receiver, wiring) = host::wire(endpoint.id(), config.verifying_key());
    tokio::spawn(host::run_host(
        harness,
        host_config(daemon.map(Endpoint::id)),
        wiring,
    ));
    (Peer::with_wiring(store, sender, receiver), endpoint)
}

fn commit(store: &mut MemoryRepo, author: &SigningKey, collection: CollectionHandle, data: u8) {
    store
        .insert(CollectionRecord::Commit(CollectionCommit::sign(
            author,
            collection,
            CollectionData::new([data; 32]),
            empty_metadata_handle(),
        )))
        .unwrap();
}

fn holds(peer: &mut Peer<MemoryRepo>, collection: CollectionHandle) -> bool {
    peer.refresh();
    peer.snapshot()
        .unwrap()
        .records()
        .unwrap()
        .any(|record| record.unwrap().collection() == collection)
}

/// Wait until `peer` holds a record of `collection`, refreshing `others`.
async fn arrives(
    peer: &mut Peer<MemoryRepo>,
    others: &mut [&mut Peer<MemoryRepo>],
    collection: CollectionHandle,
    within: Duration,
) -> bool {
    tokio::time::timeout(within, async {
        loop {
            for other in others.iter_mut() {
                other.refresh();
            }
            if holds(peer, collection) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .is_ok()
}

/// Item 4: fork-to-fork sync of an unprotected collection on `/38`. Its READ
/// policy is explicitly Open and its WRITE policy is restricted. The reader,
/// whom nothing grants, is admitted to READ it by that Open policy alone;
/// a restricted collection with the same server and reader is refused to
/// the same reader.
///
/// The reader publishes no DHT provider records. A provider is a candidate
/// of the server's selector, and a peer the selector chooses is a source it
/// pulls from: had the server found the reader through the DHT and asked it,
/// the reader's COMMIT would land in the server's record bag by that
/// solicited pull, which is allowed, and the count below would no longer
/// test the push. Without publication the server has no way to name the
/// reader; the only peering between them is the reader's own request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_read_collection_syncs_fork_to_fork_and_a_restricted_one_does_not() {
    init_tracing();
    let (server_ed, reader_ed) = (
        SigningKey::from_bytes(&[0x81; 32]),
        SigningKey::from_bytes(&[0x82; 32]),
    );
    let (server_id, reader_id) = (seed(0x83, true), seed(0x84, false));
    let open_read = CollectionPolicy::new(
        AdmissionPolicy::Open,
        AdmissionPolicy::direct(server_ed.verifying_key()),
    );
    let restricted = private_policy(server_ed.verifying_key());

    let mut stores = [MemoryRepo::default(), MemoryRepo::default()];
    let mut handles = Vec::new();
    for (store, config) in stores.iter_mut().zip([&server_ed, &reader_ed]) {
        let open = store.collection("slice3 open read", open_read.clone()).unwrap();
        let closed = store.collection("slice3 restricted", restricted.clone()).unwrap();
        select(store, config, open.handle());
        select(store, config, closed.handle());
        handles.push((open.handle(), closed.handle()));
    }
    assert_eq!(handles[0], handles[1]);
    let (open, closed) = handles[0];
    let [server_store, reader_store] = stores;

    let (mut server, server_ep) = peer(server_id, &server_ed, server_store, None).await;
    let (mut reader, _reader_ep) = peer_with(
        reader_id,
        &reader_ed,
        reader_store,
        Some(&server_ep),
        unpublished_peer_config,
    )
    .await;
    for c in [open, closed] {
        server.activate_collection(c);
        reader.activate_collection(c);
    }
    commit(&mut server.store(), &server_ed, open, 0xA1);
    commit(&mut server.store(), &server_ed, closed, 0xA2);
    commit(&mut reader.store(), &reader_ed, open, 0xA3);
    server.refresh();
    reader.refresh();

    assert!(
        arrives(&mut reader, &mut [&mut server], open, DEADLINE).await,
        "the Open-READ collection reaches the ungranted reader"
    );
    tokio::time::sleep(QUIET).await;
    assert!(
        !holds(&mut reader, closed),
        "the restricted collection is refused to the same reader"
    );
    // The reader asked the server, so the server answers its pull; the
    // reader's push back needs WRITE at the server, which is restricted, so
    // its COMMIT reaches neither the server's record bag nor, a fortiori,
    // its ADMITTED view.
    server.refresh();
    let snapshot = server.snapshot().unwrap();
    let in_bag = snapshot
        .records()
        .unwrap()
        .map(Result::unwrap)
        .filter(|record| record.collection() == open)
        .collect::<Vec<_>>();
    let admitted = Collection::<SimpleArchive>::open(&snapshot, open)
        .unwrap()
        .admitted(&snapshot)
        .unwrap();
    let with_reader = server
        .health()
        .peerings
        .iter()
        .filter(|p| p.collection == open && p.peer == core_handle(reader_id))
        .cloned()
        .collect::<Vec<_>>();
    assert!(
        with_reader
            .iter()
            .all(|peering| !peering.asked && !peering.solicited),
        "the server never chose the reader as a source: {with_reader:#?}"
    );
    assert_eq!(
        in_bag.len(),
        1,
        "the reader's push is declined before storage; the server holds \
         {in_bag:#?}\nand its peerings of the open collection with the reader \
         are {with_reader:#?}"
    );
    assert!(admitted.contains(Inline::new([0xA1; 32])));
    assert!(
        !admitted.contains(Inline::new([0xA3; 32])),
        "the reader's WRITE is not admitted: WRITE is restricted"
    );
    assert_eq!(admitted.len(), 1);
}

/// Item 5: a protected collection. READ is a one-of-two ML-DSA-44 quorum whose
/// roots are the server and the allowed peer; WRITE is the server's. The
/// allowed peer receives it, the denied peer never does, though both are
/// ML-DSA-44 authenticated and both dial the same server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_protected_collection_reaches_the_allowed_peer_and_not_the_denied_one() {
    init_tracing();
    let server_ed = SigningKey::from_bytes(&[0x91; 32]);
    let configs = [
        SigningKey::from_bytes(&[0x92; 32]),
        SigningKey::from_bytes(&[0x93; 32]),
    ];
    let (server_id, allowed_id, denied_id) =
        (seed(0x94, true), seed(0x95, false), seed(0x96, true));
    let key = |seed: [u8; 32]| Signer::ml_dsa_44_from_seed(&seed).unwrap().public_key();
    let read = quorum_binding(
        entity! { capability_action: ACTION_READ },
        [key(server_id), key(allowed_id)],
        1,
    )
    .unwrap();
    let descriptor = named_with_policies::<SimpleArchive>(
        "slice3 protected",
        private_policy(server_ed.verifying_key()).fragment() + read,
    );

    let mut stores = [
        MemoryRepo::default(),
        MemoryRepo::default(),
        MemoryRepo::default(),
    ];
    let mut handles = Vec::new();
    for (store, config) in stores.iter_mut().zip([&server_ed, &configs[0], &configs[1]]) {
        let c = store
            .register_collection::<SimpleArchive>(descriptor.clone())
            .unwrap()
            .handle();
        select(store, config, c);
        handles.push(c);
    }
    assert!(handles.iter().all(|h| *h == handles[0]));
    let protected = handles[0];
    let [server_store, allowed_store, denied_store] = stores;

    let (mut server, server_ep) = peer(server_id, &server_ed, server_store, None).await;
    let (mut allowed, _a) = peer(allowed_id, &configs[0], allowed_store, Some(&server_ep)).await;
    let (mut denied, _d) = peer(denied_id, &configs[1], denied_store, Some(&server_ep)).await;
    for p in [&mut server, &mut allowed, &mut denied] {
        p.activate_collection(protected);
    }
    commit(&mut server.store(), &server_ed, protected, 0xB1);
    server.refresh();

    assert!(
        arrives(&mut allowed, &mut [&mut server, &mut denied], protected, DEADLINE).await,
        "the protected collection reaches the allowed peer"
    );
    tokio::time::sleep(QUIET).await;
    assert!(
        !holds(&mut denied, protected),
        "the protected collection never reaches the denied peer"
    );
}

/// A protected collection whose READ is a 2-of-3 ML-DSA-44 quorum, with a
/// one-share READ alternative for a second peer. One root of the 2-of-3 is
/// a candidate and authenticates over `/38` as itself, and the server holds
/// a peering record for it on an open connection; with no second root's
/// delegation its one share leaves READ unmet, so nothing is sent to it. The
/// one-share peer is Met and receives the collection. Listing a root, and
/// authenticating it, grant nothing; only Met permits sync.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_root_of_two_of_three_connects_and_stays_unmet() {
    init_tracing();
    let server_ed = SigningKey::from_bytes(&[0xA4; 32]);
    let configs = [
        SigningKey::from_bytes(&[0xA5; 32]),
        SigningKey::from_bytes(&[0xA6; 32]),
    ];
    let (server_id, root_id, other_a, other_b, allowed_id) = (
        seed(0xA7, true),
        seed(0xA8, false),
        seed(0xA9, true),
        seed(0xAA, false),
        seed(0xAB, true),
    );
    let key = |seed: [u8; 32]| Signer::ml_dsa_44_from_seed(&seed).unwrap().public_key();
    let two_of_three = quorum_binding(
        entity! { capability_action: ACTION_READ },
        [key(root_id), key(other_a), key(other_b)],
        2,
    )
    .unwrap();
    let one = quorum_binding(
        entity! { capability_action: ACTION_READ },
        [key(allowed_id)],
        1,
    )
    .unwrap();
    let descriptor = named_with_policies::<SimpleArchive>(
        "slice3 two of three",
        private_policy(server_ed.verifying_key()).fragment() + two_of_three + one,
    );
    let roots = triblespace_core::collection::successor::ml_dsa_44_quorum_roots(
        descriptor.facts(),
    );
    assert!(roots.contains(&key(root_id).get_handle()), "the root is listed");

    let mut stores = [MemoryRepo::default(), MemoryRepo::default(), MemoryRepo::default()];
    let mut handles = Vec::new();
    for (store, config) in stores.iter_mut().zip([&server_ed, &configs[0], &configs[1]]) {
        let c = store
            .register_collection::<SimpleArchive>(descriptor.clone())
            .unwrap()
            .handle();
        select(store, config, c);
        handles.push(c);
    }
    assert!(handles.iter().all(|h| *h == handles[0]));
    let protected = handles[0];
    let [server_store, root_store, allowed_store] = stores;

    let (mut server, server_ep) = peer(server_id, &server_ed, server_store, None).await;
    let (mut root, _r) = peer(root_id, &configs[0], root_store, Some(&server_ep)).await;
    let (mut allowed, _a) = peer(allowed_id, &configs[1], allowed_store, Some(&server_ep)).await;
    for p in [&mut server, &mut root, &mut allowed] {
        p.activate_collection(protected);
    }
    commit(&mut server.store(), &server_ed, protected, 0xC1);
    server.refresh();

    assert!(
        arrives(&mut allowed, &mut [&mut server, &mut root], protected, DEADLINE).await,
        "the one-share READ peer receives the collection"
    );
    let root_handle = core_handle(root_id);
    let connected = tokio::time::timeout(DEADLINE, async {
        loop {
            server.refresh();
            root.refresh();
            if server
                .health()
                .peerings
                .iter()
                .any(|p| p.collection == protected && p.peer == root_handle)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .is_ok();
    assert!(connected, "the 2-of-3 root reaches the server over /38 and asks");
    tokio::time::sleep(QUIET).await;
    server.refresh();
    assert!(
        server
            .health()
            .peerings
            .iter()
            .filter(|p| p.collection == protected && p.peer == root_handle)
            .all(|p| !p.sends),
        "one share of two: READ unmet, nothing is sent"
    );
    assert!(
        !holds(&mut root, protected),
        "the single root never receives the collection"
    );
}
