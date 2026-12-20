//! Slice 3 of the endpoint-identity fork: the TribleSpace seam over real
//! forked iroh endpoints, on loopback sockets and a local relay only.
//!
//! A peer authenticates with Ed25519 or ML-DSA-44. Its endpoint id is
//! the handle of its typed public key in triblespace-core. Sync accepts
//! only `/triblespace/pile-sync/39`. The collection separately decides
//! which authenticated principals can read or write.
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
    ACTION_READ, AdmissionPolicy, Collection, CollectionCommit, CollectionData, CollectionHandle,
    CollectionPolicy, CollectionRead, CollectionRecord, CollectionStore, CollectionStoreExt,
    KeyedCommit, empty_metadata_handle, private_policy,
};
use triblespace_core::inline::Inline;
use triblespace_core::prelude::entity;
use triblespace_core::repo::SnapshotSource;
use triblespace_core::repo::memoryrepo::MemoryRepo;
use triblespace_core::signing::{Signer, SigningPublicKey};
use triblespace_net::host::{self, PeerConfig};
use triblespace_net::peer::Peer;
use triblespace_net::transport::iroh::{
    IrohTransport, bind_with_endpoint, transport_crypto_provider,
};
use triblespace_net::transport::{Conn as _, Harness, Transport as _};

const PILE_SYNC_36: &[u8] = b"/triblespace/pile-sync/36";
const PILE_SYNC_39: &[u8] = b"/triblespace/pile-sync/39";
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
    EndpointAddr::from_parts(
        ep.id(),
        ep.bound_sockets().into_iter().map(TransportAddr::Ip),
    )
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
/// sync transport adapter on `/39`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ml_dsa_nodes_sync_transport_on_loopback() {
    init_tracing();
    for (a, b) in [
        (seed(0x31, false), seed(0x32, true)),
        (seed(0x33, true), seed(0x34, false)),
    ] {
        let mut listener = bind_with_endpoint(loopback(ml(a)).await).await;
        let dialler = bind_with_endpoint(loopback(ml(b)).await).await;
        assert_eq!(listener.transport.local_id(), core_handle(a));
        dialler
            .transport
            .learn(ip_addr(listener.transport.endpoint()));
        let conn = tokio::time::timeout(
            DEADLINE,
            dialler.transport.dial(core_handle(a), PILE_SYNC_39),
        )
        .await
        .expect("dial within the deadline")
        .expect("the /39 adapter accepts an ML-DSA-44 peer");
        check_side(&conn.0, a);
        let accepted = tokio::time::timeout(DEADLINE, listener.incoming.recv())
            .await
            .expect("accepted within the deadline")
            .expect("the listener forwards the connection");
        assert_eq!(accepted.alpn, PILE_SYNC_39);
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
    dialler
        .transport
        .learn(EndpointAddr::new(EndpointId::from_raw(core_handle(a))).with_relay_url(url.clone()));
    let conn = tokio::time::timeout(
        DEADLINE,
        dialler.transport.dial(core_handle(a), PILE_SYNC_39),
    )
    .await
    .expect("dial within the deadline")
    .expect("the relay carries the /39 handshake");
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

/// Item 2: a `/36` node and a `/39` node refuse each other in both
/// directions. The handshake fails, so no stream opens and no sync byte moves,
/// and the `/39` side's host never sees a connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pile_sync_36_and_39_refuse_each_other_both_ways() {
    init_tracing();
    let (new, old) = (seed(0x51, false), seed(0x52, false));

    // A /36 dialler against the /39 adapter.
    let mut listener = bind_with_endpoint(loopback(ml(new)).await).await;
    let old_dialler = loopback(ml(old)).await;
    let dialled = tokio::time::timeout(
        QUIET,
        old_dialler.connect(ip_addr(listener.transport.endpoint()), PILE_SYNC_36),
    )
    .await;
    assert!(
        !matches!(dialled, Ok(Ok(_))),
        "a /36 dial must not complete against /39"
    );
    assert!(
        !forwards_any(&mut listener).await,
        "nothing reaches the /39 host"
    );
    listener.transport.shutdown().await;

    // The /39 adapter against a /36 listener.
    let old_listener = loopback_alpns(ml(old), vec![PILE_SYNC_36.to_vec()]).await;
    let dialler = bind_with_endpoint(loopback(ml(new)).await).await;
    dialler.transport.learn(ip_addr(&old_listener));
    let accepting = old_listener.clone();
    let completed = tokio::spawn(async move { completes_any(&accepting).await });
    let dialled = tokio::time::timeout(
        QUIET,
        dialler.transport.dial(core_handle(old), PILE_SYNC_39),
    )
    .await;
    assert!(
        !matches!(dialled, Ok(Ok(_))),
        "a /39 dial must not complete against /36"
    );
    assert!(!completed.await.unwrap(), "the /36 side completes nothing");
    dialler.transport.shutdown().await;
    old_listener.close().await;
}

/// A /39 endpoint never negotiates the ML-only /38 protocol. An old
/// transport must fail before any application stream is forwarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generation_38_is_separate_even_with_a_shared_scheme() {
    let old = b"/triblespace/pile-sync/38";
    let mut listener = bind_with_endpoint(loopback(ml([91; 32])).await).await;
    let dialler = loopback(ml([92; 32])).await;
    let result = tokio::time::timeout(
        QUIET,
        dialler.connect(ip_addr(listener.transport.endpoint()), old),
    )
    .await;
    assert!(!matches!(result, Ok(Ok(_))));
    assert!(!forwards_any(&mut listener).await);
    listener.transport.shutdown().await;
    dialler.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_schemes_authenticate_by_typed_handle() {
    let key = SigningKey::from_bytes(&[0x61; 32]);
    let raw = key.verifying_key().to_bytes();
    let expected = Signer::Ed25519(key.clone()).public_key();
    let pq = [0x62; 32];
    let mut listener = bind_with_endpoint(loopback(ml(pq)).await).await;
    let dialler = bind_with_endpoint(loopback(SecretKey::from_bytes(&key.to_bytes())).await).await;
    dialler
        .transport
        .learn(ip_addr(listener.transport.endpoint()));
    let conn = tokio::time::timeout(
        DEADLINE,
        dialler.transport.dial(core_handle(pq), PILE_SYNC_39),
    )
    .await
    .unwrap()
    .unwrap();
    let accepted = tokio::time::timeout(DEADLINE, listener.incoming.recv())
        .await
        .unwrap()
        .unwrap();
    check_side(&conn.0, pq);
    assert_eq!(accepted.conn.0.remote_scheme(), IdentityScheme::Ed25519);
    assert_eq!(accepted.conn.remote_id(), expected.get_handle().raw);
    assert_ne!(accepted.conn.remote_id(), raw);
    assert_eq!(
        accepted.conn.0.remote_public_key_blob(),
        expected.bytes.as_ref()
    );
    assert_eq!(
        negotiated_group(&accepted.conn.0),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
    dialler.transport.shutdown().await;
    listener.transport.shutdown().await;
}

async fn legacy_peer(
    key: &SigningKey,
    store: MemoryRepo,
    other: Option<&Endpoint>,
) -> (Peer<MemoryRepo>, Endpoint) {
    use triblespace_core::signing_key_file::LoadedKey;
    let identity = triblespace_net::identity::sync_identity_of_loaded(
        std::path::Path::new("fixture"),
        LoadedKey::Legacy(key.clone()),
    )
    .unwrap();
    let endpoint = loopback(identity).await;
    let harness = bind_with_endpoint(endpoint.clone()).await;
    if let Some(other) = other {
        harness.transport.learn(ip_addr(other));
    }
    let (sender, receiver, wiring) = host::wire(endpoint.id(), key.verifying_key());
    tokio::spawn(host::run_host(
        harness,
        unpublished_peer_config(other.map(Endpoint::id)),
        wiring,
    ));
    (Peer::with_wiring(store, sender, receiver), endpoint)
}

/// A holder with the existing grant can admit the reader immediately.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_existing_legacy_grant_still_admits_only_its_reader_and_collection() {
    check_legacy_read(false).await;
}

/// A recipient may be the only one with a copy of the signed grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_read_grant_initially_held_by_the_reader_only() {
    check_legacy_read(true).await;
}

async fn check_legacy_read(reader_only: bool) {
    use triblespace_core::collection::grant_collection_read;
    let owner = SigningKey::from_bytes(&[0x31; 32]);
    let reader = SigningKey::from_bytes(&[0x32; 32]);
    let pq_key = Signer::ml_dsa_44_from_seed(&[0x33; 32]).unwrap();
    let binding = quorum_binding(
        entity! {capability_action: ACTION_READ},
        [pq_key.public_key()],
        1,
    )
    .unwrap();
    let keyed = named_with_policies::<SimpleArchive>(
        "keyed-only",
        private_policy(owner.verifying_key()).fragment() + binding,
    );
    let mut stores = [MemoryRepo::default(), MemoryRepo::default()];
    let mut all = Vec::new();
    for (store, who) in stores.iter_mut().zip([&owner, &reader]) {
        let granted = store
            .collection("private", private_policy(owner.verifying_key()))
            .unwrap();
        let other = store
            .collection("unshared", private_policy(owner.verifying_key()))
            .unwrap();
        let restricted = store
            .register_collection::<SimpleArchive>(keyed.clone())
            .unwrap();
        for c in [granted, other, restricted] {
            select(store, who, c.handle());
        }
        all.push([granted, other, restricted]);
    }
    let [mut left, mut right] = stores;
    let [granted, other, restricted] = all[0];
    let initial = if reader_only { &mut right } else { &mut left };
    grant_collection_read(initial, granted.handle(), &owner, reader.verifying_key()).unwrap();
    assert_eq!(
        granted
            .reader_is_admitted(&left.snapshot().unwrap(), reader.verifying_key())
            .unwrap(),
        !reader_only
    );
    let (mut a, ep) = legacy_peer(&owner, left, None).await;
    let (mut b, _) = legacy_peer(&reader, right, Some(&ep)).await;
    for c in [granted, other, restricted] {
        a.activate_collection(c.handle());
        b.activate_collection(c.handle());
    }
    for (i, c) in [other, restricted, granted].iter().enumerate() {
        commit(&mut a.store(), &owner, c.handle(), i as u8 + 1);
    }
    assert!(arrives(&mut b, &mut [&mut a], granted.handle(), DEADLINE).await);
    tokio::time::sleep(QUIET).await;
    assert!(!holds(&mut b, other.handle()));
    assert!(!holds(&mut b, restricted.handle()));
    let snapshot = if reader_only {
        b.store().snapshot().unwrap()
    } else {
        a.store().snapshot().unwrap()
    };
    assert!(
        granted
            .reader_is_admitted(&snapshot, reader.verifying_key())
            .unwrap()
    );
    assert!(
        !granted
            .writer_is_admitted(&snapshot, reader.verifying_key())
            .unwrap()
    );
    drop((a.into_store(), b.into_store()));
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
        let conn = tokio::time::timeout(DEADLINE, dialler.transport.dial(candidate, PILE_SYNC_39))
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

// Items 4 and 5: whole peers syncing collections over /39.

/// Select `collection` for sync in the pile configured under `config`.
fn select(store: &mut MemoryRepo, config: &SigningKey, collection: CollectionHandle) {
    let handle = store
        .collection(
            CONFIG_COLLECTION_NAME,
            private_policy(config.verifying_key()),
        )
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

/// A whole peer on loopback: its host runs over the `/39` adapter, its pile is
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

/// Item 4: fork-to-fork sync of an unprotected collection on `/39`. Its READ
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
        let open = store
            .collection("slice3 open read", open_read.clone())
            .unwrap();
        let closed = store
            .collection("slice3 restricted", restricted.clone())
            .unwrap();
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

    // The reader already holds its own unadmitted record. Wait for the
    // server's exact admitted data, not for any record on the collection.
    tokio::time::timeout(DEADLINE, async {
        loop {
            server.refresh();
            reader.refresh();
            let received = {
                let snapshot = reader.snapshot().unwrap();
                Collection::<SimpleArchive>::open(&snapshot, open)
                    .unwrap()
                    .admitted(&snapshot)
                    .unwrap()
                    .contains(Inline::new([0xA1; 32]))
            };
            if received {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the reader did not receive the server's signed record");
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
    for (store, config) in stores
        .iter_mut()
        .zip([&server_ed, &configs[0], &configs[1]])
    {
        let c = store
            .register_collection::<SimpleArchive>(descriptor.clone())
            .unwrap()
            .handle();
        select(store, config, c);
        handles.push(c);
    }
    assert!(handles.iter().all(|h| *h == handles[0]));
    let protected = handles[0];
    let [mut server_store, allowed_store, denied_store] = stores;
    // The denied endpoint's configuration key has a real v5 grant. Its
    // ML-DSA-44 transport principal cannot use that separate key's vote.
    triblespace_core::collection::grant_collection_read(
        &mut server_store,
        protected,
        &server_ed,
        configs[1].verifying_key(),
    )
    .unwrap();

    let (mut server, server_ep) = peer(server_id, &server_ed, server_store, None).await;
    let (mut allowed, _a) = peer(allowed_id, &configs[0], allowed_store, Some(&server_ep)).await;
    let (mut denied, _d) = peer(denied_id, &configs[1], denied_store, Some(&server_ep)).await;
    for p in [&mut server, &mut allowed, &mut denied] {
        p.activate_collection(protected);
    }
    commit(&mut server.store(), &server_ed, protected, 0xB1);
    server.refresh();

    assert!(
        arrives(
            &mut allowed,
            &mut [&mut server, &mut denied],
            protected,
            DEADLINE
        )
        .await,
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
/// a candidate and authenticates over `/39` as itself, and the server holds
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
    let roots = triblespace_core::collection::successor::ml_dsa_44_quorum_roots(descriptor.facts());
    assert!(
        roots.contains(&key(root_id).get_handle()),
        "the root is listed"
    );

    let mut stores = [
        MemoryRepo::default(),
        MemoryRepo::default(),
        MemoryRepo::default(),
    ];
    let mut handles = Vec::new();
    for (store, config) in stores
        .iter_mut()
        .zip([&server_ed, &configs[0], &configs[1]])
    {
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
        arrives(
            &mut allowed,
            &mut [&mut server, &mut root],
            protected,
            DEADLINE
        )
        .await,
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
    assert!(
        connected,
        "the 2-of-3 root reaches the server over /39 and asks"
    );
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

/// Both sides write before either endpoint is bound. Checking actual text
/// through the original descriptor requires the signed commit, the archive
/// and its referenced blob to have reached the other store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn old_quorum_text_survives_the_wire_change_both_ways() {
    use triblespace_core::blob::encodings::utf8string::UTF8String;
    use triblespace_core::collection::CollectionSnapshotExt;
    use triblespace_core::inline::encodings::hash::Handle;
    use triblespace_core::macros::{find, pattern};
    use triblespace_core::metadata;
    use triblespace_core::prelude::TribleSet;
    use triblespace_core::repo::BlobStoreGet;
    use triblespace_net::reconcile::ReplicationMode;

    let a = SigningKey::from_bytes(&[0x41; 32]);
    let b = SigningKey::from_bytes(&[0x42; 32]);
    let policy = AdmissionPolicy::quorum([a.verifying_key(), b.verifying_key()], 1, None).unwrap();
    let prepare = |key: &SigningKey, text: &str| {
        let mut store = MemoryRepo::default();
        let c = store
            .collection(
                "shared",
                CollectionPolicy::new(policy.clone(), policy.clone()),
            )
            .unwrap();
        select(&mut store, key, c.handle());
        store
            .commit(c, key, entity! {metadata::name: text.to_owned()})
            .unwrap();
        (store, c)
    };
    let (left, c) = prepare(&a, "left");
    let (right, other) = prepare(&b, "right");
    assert_eq!(c.handle(), other.handle());
    let (mut x, ep) = legacy_peer(&a, left, None).await;
    let (mut y, _) = legacy_peer(&b, right, Some(&ep)).await;
    for peer in [&mut x, &mut y] {
        peer.set_replication(ReplicationMode::Full, [c.handle()]);
        peer.activate_collection(c.handle());
    }
    let names = |peer: &Peer<MemoryRepo>| {
        let snap = peer.store().snapshot().unwrap();
        let observed = snap.collection(c).unwrap();
        let mut out = Vec::new();
        if let Ok(rows) = observed.view::<TribleSet>() {
            for name in find!(name: Inline<Handle<UTF8String>>, pattern!(&rows,[{_?id @ metadata::name:?name}]))
            {
                if let Ok(text) = snap.get::<Blob<UTF8String>, _>(name) {
                    out.push(String::from_utf8(text.bytes.as_ref().to_vec()).unwrap());
                }
            }
        }
        out.sort();
        out
    };
    tokio::time::timeout(DEADLINE, async {
        loop {
            x.try_refresh().unwrap();
            y.try_refresh().unwrap();
            if names(&x) == ["left", "right"] && names(&y) == ["left", "right"] {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    drop((x.into_store(), y.into_store()));
}
