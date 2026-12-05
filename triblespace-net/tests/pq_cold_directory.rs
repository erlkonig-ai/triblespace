//! A cold peer finds a sync peer by key handle alone, through a directory of
//! signed address statements, and syncs with it over `/triblespace/pile-sync/38`,
//! admitted or refused per collection.
//!
//! The milestone combines the TribleSpace seam over the forked endpoints (every
//! peer an ML-DSA-44 identity, known by the handle of its typed key blob) with
//! the fork's handle directory:
//!
//! - the readers' endpoints start with an empty address cache: no learned
//!   address, no mDNS, no connection; their only address lookup is the
//!   directory, attached by the same [`attach_handle_directory`] that
//!   production `bind` calls when a directory is configured;
//! - the handle they dial is read from a KEYED COMMIT signed by the server's
//!   ML-DSA-44 key;
//! - the directory is a real HTTP server in this process (axum over the fork's
//!   `AddressDirectory`), counting the lookups it answers per handle;
//! - which collection reaches whom is checked on each pile's ADMITTED view.
//!
//! Each case runs twice: on loopback sockets with no relay (the direct path),
//! and through a local forked relay with no IP transport on any endpoint (the
//! relay path). Production `bind`'s n0 relay map and system CAs are not used.
//! Nothing here reaches a live endpoint, relay, DNS or pile.
//!
//! Peering direction (whether a reader's push lands in the server's record bag)
//! is decided elsewhere; every check here is on admitted views, so it stays
//! valid whichever way that goes.

use std::collections::HashMap;
use std::future::IntoFuture;
use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::put;
use ed25519_dalek::SigningKey;
use iroh::endpoint::{Connection, presets};
use iroh::{Endpoint, MlDsa44SecretKey, RelayMode};
use iroh_base::{EndpointId, IdentityScheme, TransportAddr};
use iroh_dns::address_statement::{AddressDirectory, AddressStatement, encode_response};
use triblespace_core::blob::Blob;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::capability::capability_action;
use triblespace_core::collection::descriptor::named_with_policies;
use triblespace_core::collection::selection::{CONFIG_COLLECTION_NAME, write_sync_selection};
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::{
    ACTION_READ, AdmissionPolicy, Collection, CollectionCommit, CollectionData, CollectionHandle,
    CollectionPolicy, CollectionRead, CollectionRecord, CollectionStore, CollectionStoreExt,
    KeyedCommit,
    empty_metadata_handle, private_policy,
};
use triblespace_core::inline::Inline;
use triblespace_core::prelude::entity;
use triblespace_core::repo::SnapshotSource;
use triblespace_core::repo::memoryrepo::MemoryRepo;
use triblespace_core::signing::{Signer, SigningPublicKey};
use triblespace_net::host::{self, HandleDirectoryConfig, PeerConfig};
use triblespace_net::peer::Peer;
use triblespace_net::transport::iroh::{
    IrohTransport, attach_handle_directory, bind_with_endpoint, transport_crypto_provider,
};
use triblespace_net::transport::Transport as _;
use url::Url;

const PILE_SYNC_38: &[u8] = b"/triblespace/pile-sync/38";
/// How long a refusal is waited for.
const QUIET: Duration = Duration::from_secs(3);
const DEADLINE: Duration = Duration::from_secs(30);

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

fn now_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64
}

// --- The directory: a store-and-serve HTTP service with no key. ---

#[derive(Default)]
struct Directory {
    store: Mutex<AddressDirectory>,
    /// GET requests answered, per handle asked for.
    gets: Mutex<HashMap<EndpointId, usize>>,
}

impl Directory {
    fn held(&self, id: EndpointId) -> Vec<AddressStatement> {
        self.store.lock().unwrap().get(id, now_micros()).to_vec()
    }

    fn gets(&self, id: EndpointId) -> usize {
        self.gets.lock().unwrap().get(&id).copied().unwrap_or(0)
    }
}

async fn put_statement(
    State(dir): State<Arc<Directory>>,
    Path(id): Path<String>,
    body: Bytes,
) -> (StatusCode, String) {
    let Ok(id) = EndpointId::from_str(&id) else {
        return (StatusCode::BAD_REQUEST, "bad endpoint id".into());
    };
    match dir.store.lock().unwrap().put(id, &body, now_micros()) {
        Ok(_) => (StatusCode::NO_CONTENT, String::new()),
        Err(err) => (StatusCode::BAD_REQUEST, err.to_string()),
    }
}

async fn get_statements(
    State(dir): State<Arc<Directory>>,
    Path(id): Path<String>,
) -> (StatusCode, Vec<u8>) {
    let Ok(id) = EndpointId::from_str(&id) else {
        return (StatusCode::BAD_REQUEST, Vec::new());
    };
    *dir.gets.lock().unwrap().entry(id).or_insert(0) += 1;
    let held = dir.held(id);
    if held.is_empty() {
        return (StatusCode::NOT_FOUND, Vec::new());
    }
    (
        StatusCode::OK,
        encode_response(held.iter().map(AddressStatement::as_bytes)),
    )
}

/// Serves `dir` on a loopback port until the returned guard drops.
async fn run_directory(dir: Arc<Directory>) -> (Url, tokio::sync::oneshot::Sender<()>) {
    let app = Router::new()
        .route("/directory/{id}", put(put_statement).get(get_statements))
        .with_state(dir);
    let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let url: Url = format!("http://{}/directory", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        tokio::select! {
            _ = rx => {}
            _ = axum::serve(listener, app).into_future() => {}
        }
    });
    (url, tx)
}

// --- Endpoints. ---

/// Which path the fixture's endpoints can use.
#[derive(Clone)]
enum Route {
    /// Loopback sockets, relay disabled.
    Direct,
    /// The local forked relay only, no IP transport.
    Relay(iroh::RelayMap),
}

/// A forked endpoint with the production crypto provider and no address
/// lookup, then the directory attached the way production `bind` attaches it.
async fn endpoint(identity: MlDsa44SecretKey, route: &Route, directory: HandleDirectoryConfig) -> Endpoint {
    let builder = Endpoint::builder(presets::Minimal)
        .identity(identity)
        .crypto_provider(transport_crypto_provider())
        .clear_address_lookup()
        .clear_ip_transports();
    let builder = match route {
        Route::Direct => builder
            .relay_mode(RelayMode::Disabled)
            .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .unwrap(),
        Route::Relay(map) => builder
            .relay_mode(RelayMode::Custom(map.clone()))
            .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify()),
    };
    let ep = builder.bind().await.unwrap();
    attach_handle_directory(&ep, &directory).unwrap();
    ep
}

fn publisher(url: &Url) -> HandleDirectoryConfig {
    HandleDirectoryConfig {
        url: url.clone(),
        publish: true,
    }
}

fn reader(url: &Url) -> HandleDirectoryConfig {
    HandleDirectoryConfig {
        url: url.clone(),
        publish: false,
    }
}

/// Waits until the directory holds a statement for `id` that names an address
/// of the kind `route` can use.
async fn published(dir: &Directory, id: EndpointId, route: &Route) -> AddressStatement {
    let prefix = match route {
        Route::Direct => "addr=",
        Route::Relay(_) => "relay=",
    };
    tokio::time::timeout(DEADLINE, async {
        loop {
            if let Some(held) = dir.held(id).into_iter().next() {
                if held.attrs().iter().any(|a| a.starts_with(prefix)) {
                    return held;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the server publishes a usable statement")
}

/// triblespace-core's handle of the ML-DSA-44 key with `seed`.
fn core_handle(seed: [u8; 32]) -> [u8; 32] {
    Signer::ml_dsa_44_from_seed(&seed)
        .unwrap()
        .public_key()
        .get_handle()
        .raw
}

/// The first seed from `base` whose handle is (or is not) an Ed25519 point:
/// a handle is never read as a key, whichever kind it is.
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

fn negotiated_group(conn: &Connection) -> Option<rustls::NamedGroup> {
    conn.handshake_data()
        .expect("an established connection has handshake data")
        .downcast::<noq_proto::crypto::rustls::HandshakeData>()
        .expect("iroh connections use noq's rustls session")
        .negotiated_key_exchange_group
}

// --- Piles and peers. ---

fn select(store: &mut MemoryRepo, config: &SigningKey, collection: CollectionHandle) {
    let handle = store
        .collection(CONFIG_COLLECTION_NAME, private_policy(config.verifying_key()))
        .unwrap();
    write_sync_selection(store, handle, config, collection, true).unwrap();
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

/// A whole peer on `ep`: its host runs over the `/38` adapter and first dials
/// `daemon` by handle. Nothing tells it where `daemon` is. Returns the
/// adapter too, the same one the host dials through.
async fn whole_peer(
    ep: &Endpoint,
    config: &SigningKey,
    store: MemoryRepo,
    daemon: Option<EndpointId>,
) -> (Peer<MemoryRepo>, IrohTransport) {
    let harness = bind_with_endpoint(ep.clone()).await;
    let transport = harness.transport.clone();
    let (sender, receiver, wiring) = host::wire(ep.id(), config.verifying_key());
    tokio::spawn(host::run_host(
        harness,
        PeerConfig {
            daemon: daemon.map(host::SyncDaemon::endpoint),
            provider_publication_budget: None,
            bind: None,
            // Attached on `ep` already, by the same function `bind` uses.
            handle_directory: None,
            relays: Vec::new(),
        },
        wiring,
    ));
    (Peer::with_wiring(store, sender, receiver), transport)
}

fn holds(peer: &mut Peer<MemoryRepo>, collection: CollectionHandle) -> bool {
    peer.refresh();
    peer.snapshot()
        .unwrap()
        .records()
        .unwrap()
        .any(|record| record.unwrap().collection() == collection)
}

/// Wait until `peer`'s admitted view of `collection` holds the commit `data`,
/// refreshing `others`. (A pile's own commits are in its record bag from the
/// start, so arrival is judged by the server's commit, admitted.)
async fn admits(
    peer: &mut Peer<MemoryRepo>,
    others: &mut [&mut Peer<MemoryRepo>],
    collection: CollectionHandle,
    data: u8,
    within: Duration,
) -> bool {
    tokio::time::timeout(within, async {
        loop {
            for other in others.iter_mut() {
                other.refresh();
            }
            if admitted(peer, collection).contains(&data) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .is_ok()
}

/// The COMMIT data values in `peer`'s admitted view of `collection`, sorted;
/// empty when the pile holds nothing of it.
fn admitted(peer: &mut Peer<MemoryRepo>, collection: CollectionHandle) -> Vec<u8> {
    peer.refresh();
    let snapshot = peer.snapshot().unwrap();
    let view = Collection::<SimpleArchive>::open(&snapshot, collection)
        .unwrap()
        .admitted(&snapshot)
        .unwrap();
    let mut seen: Vec<u8> = [0xA1u8, 0xA3, 0xA4, 0xB1, 0xB3]
        .into_iter()
        .filter(|d| view.contains(Inline::new([*d; 32])))
        .collect();
    seen.sort();
    assert_eq!(seen.len(), view.len(), "only the fixture's own commits");
    seen
}

fn route_name(route: &Route) -> &'static str {
    match route {
        Route::Direct => "direct",
        Route::Relay(_) => "relay",
    }
}

/// The milestone, on `route`.
///
/// One server S, two cold readers: A, a root of the protected collection's
/// one-of-two ML-DSA-44 READ quorum with S, and D, in no quorum. Two
/// collections: `open` (READ explicitly Open, WRITE S's) and `protected` (READ
/// the quorum, WRITE S's). S publishes its statement; the readers only look up.
///
/// Expected on the admitted views: A holds S's commits of both; D holds S's
/// commit of `open` and nothing of `protected`; S's own `open` holds only S's
/// commit, never a reader's.
async fn cold_directory_sync(route: Route) {
    init_tracing();
    let name = route_name(&route);
    let dir = Arc::new(Directory::default());
    let (url, _stop) = run_directory(dir.clone()).await;

    let server_ed = SigningKey::from_bytes(&[0xC1; 32]);
    let configs = [SigningKey::from_bytes(&[0xC2; 32]), SigningKey::from_bytes(&[0xC3; 32])];
    let (server_id, allowed_id, denied_id) =
        (seed(0xC4, true), seed(0xC5, false), seed(0xC6, true));

    // The handle, from a record: a KEYED COMMIT signed by the server's key.
    let server_signer = Signer::ml_dsa_44_from_seed(&server_id).unwrap();
    let (record, key_blob, _signature) = KeyedCommit::sign(
        &server_signer,
        CollectionHandle::new([0xC7; 32]),
        Inline::new([0xC8; 32]),
        empty_metadata_handle(),
    )
    .unwrap();
    assert_eq!(record.public_key(), key_blob.get_handle());
    let handle_in = EndpointId::from_raw(record.public_key().raw);
    assert_eq!(*handle_in.as_bytes(), core_handle(server_id));

    let key = |seed: [u8; 32]| Signer::ml_dsa_44_from_seed(&seed).unwrap().public_key();
    let open_policy = CollectionPolicy::new(
        AdmissionPolicy::Open,
        AdmissionPolicy::direct(server_ed.verifying_key()),
    );
    let read = quorum_binding(
        entity! { capability_action: ACTION_READ },
        [key(server_id), key(allowed_id)],
        1,
    )
    .unwrap();
    let protected_descriptor = named_with_policies::<SimpleArchive>(
        "cold directory protected",
        private_policy(server_ed.verifying_key()).fragment() + read,
    );

    let mut stores = [MemoryRepo::default(), MemoryRepo::default(), MemoryRepo::default()];
    let mut handles = Vec::new();
    for (store, config) in stores.iter_mut().zip([&server_ed, &configs[0], &configs[1]]) {
        let open = store
            .collection("cold directory open read", open_policy.clone())
            .unwrap()
            .handle();
        let protected = store
            .register_collection::<SimpleArchive>(protected_descriptor.clone())
            .unwrap()
            .handle();
        select(store, config, open);
        select(store, config, protected);
        handles.push((open, protected));
    }
    assert!(handles.iter().all(|h| *h == handles[0]));
    let (open, protected) = handles[0];
    let [server_store, allowed_store, denied_store] = stores;

    // The server: publishes to the directory, dials nobody first.
    let server_ep = endpoint(ml(server_id), &route, publisher(&url)).await;
    assert_eq!(server_ep.id(), handle_in);
    let (mut server, _server_transport) = whole_peer(&server_ep, &server_ed, server_store, None).await;
    for c in [open, protected] {
        server.activate_collection(c);
    }
    commit(&mut server.store(), &server_ed, open, 0xA1);
    commit(&mut server.store(), &server_ed, protected, 0xB1);
    server.refresh();
    let statement = published(&dir, handle_in, &route).await;
    assert_eq!(statement.endpoint_id(), handle_in);
    assert_eq!(statement.scheme(), IdentityScheme::MlDsa44);
    // What the statement offers is what this route can use, and nothing else.
    match &route {
        Route::Direct => assert!(statement.attrs().iter().all(|a| !a.starts_with("relay="))),
        Route::Relay(_) => assert!(statement.attrs().iter().all(|a| !a.starts_with("addr="))),
    }

    // Control: a cold reader whose directory does not hold the server gets
    // nothing, though it asks.
    let empty = Arc::new(Directory::default());
    let (empty_url, _stop_empty) = run_directory(empty.clone()).await;
    let lost_ep = endpoint(ml(seed(0xC9, false)), &route, reader(&empty_url)).await;
    let mut lost_store = MemoryRepo::default();
    let lost_config = SigningKey::from_bytes(&[0xCA; 32]);
    let lost_open = lost_store
        .collection("cold directory open read", open_policy.clone())
        .unwrap()
        .handle();
    assert_eq!(lost_open, open);
    select(&mut lost_store, &lost_config, open);
    let (mut lost, _lost_transport) =
        whole_peer(&lost_ep, &lost_config, lost_store, Some(handle_in)).await;
    lost.activate_collection(open);
    assert!(
        !admits(&mut lost, &mut [&mut server], open, 0xA1, QUIET).await,
        "no statement, no address: the control reader reaches nobody"
    );
    let control_gets = empty.gets(handle_in);
    assert!(control_gets >= 1, "the control reader asked its directory");
    assert_eq!(admitted(&mut lost, open), Vec::<u8>::new());

    // Reader A, cold.
    let allowed_ep = endpoint(ml(allowed_id), &route, reader(&url)).await;
    assert!(
        allowed_ep.remote_info(handle_in).await.is_none(),
        "A's address cache is empty"
    );
    let gets_before_a = dir.gets(handle_in);
    let (mut allowed, allowed_transport) =
        whole_peer(&allowed_ep, &configs[0], allowed_store, Some(handle_in)).await;
    for c in [open, protected] {
        allowed.activate_collection(c);
    }
    // A pushes its own COMMIT of `open`; WRITE is the server's.
    commit(&mut allowed.store(), &configs[0], open, 0xA3);
    allowed.refresh();
    assert!(
        admits(&mut allowed, &mut [&mut server], protected, 0xB1, DEADLINE).await,
        "the protected collection reaches A"
    );
    assert!(admits(&mut allowed, &mut [&mut server], open, 0xA1, DEADLINE).await);
    let gets_by_a = dir.gets(handle_in) - gets_before_a;
    assert!(gets_by_a >= 1, "A looked the server up in the directory");

    // Reader D, cold.
    let denied_ep = endpoint(ml(denied_id), &route, reader(&url)).await;
    assert!(
        denied_ep.remote_info(handle_in).await.is_none(),
        "D's address cache is empty"
    );
    let gets_before_d = dir.gets(handle_in);
    let (mut denied, denied_transport) =
        whole_peer(&denied_ep, &configs[1], denied_store, Some(handle_in)).await;
    for c in [open, protected] {
        denied.activate_collection(c);
    }
    commit(&mut denied.store(), &configs[1], open, 0xA4);
    denied.refresh();
    assert!(
        admits(&mut denied, &mut [&mut server, &mut allowed], open, 0xA1, DEADLINE).await,
        "the Open-READ collection reaches D"
    );
    let gets_by_d = dir.gets(handle_in) - gets_before_d;
    assert!(gets_by_d >= 1, "D looked the server up in the directory");
    tokio::time::sleep(QUIET).await;
    assert!(
        !holds(&mut denied, protected),
        "the protected collection never reaches D"
    );

    // The admitted views.
    let a_open = admitted(&mut allowed, open);
    let a_protected = admitted(&mut allowed, protected);
    let d_open = admitted(&mut denied, open);
    let d_protected = admitted(&mut denied, protected);
    let s_open = admitted(&mut server, open);
    assert_eq!(a_open, vec![0xA1], "A: the server's commit only (its own is not admitted)");
    assert_eq!(a_protected, vec![0xB1]);
    assert_eq!(d_open, vec![0xA1]);
    assert_eq!(d_protected, Vec::<u8>::new());
    assert_eq!(s_open, vec![0xA1], "the readers' WRITE is never admitted");

    // The connections, through each reader's own adapter (the one its host
    // dials through): who answered, how, and on which path.
    let mut receipts = Vec::new();
    for (reader_name, transport, ep) in [
        ("A", &allowed_transport, &allowed_ep),
        ("D", &denied_transport, &denied_ep),
    ] {
        let conn = tokio::time::timeout(DEADLINE, transport.dial(*handle_in.as_bytes(), PILE_SYNC_38))
            .await
            .expect("dial within the deadline")
            .expect("the handle answers");
        let conn = &conn.0;
        assert_eq!(conn.remote_id(), handle_in);
        assert_eq!(conn.remote_scheme(), IdentityScheme::MlDsa44);
        let blob = Blob::<SigningPublicKey>::new(anybytes::Bytes::from_source(
            conn.remote_public_key_blob().to_vec(),
        ));
        assert_eq!(blob.get_handle().raw, *handle_in.as_bytes());
        let group = negotiated_group(conn);
        assert_eq!(group, Some(rustls::NamedGroup::X25519MLKEM768));
        let paths = conn.paths();
        match &route {
            Route::Direct => assert!(paths.iter().all(|p| p.is_ip()), "{paths:?}"),
            Route::Relay(_) => assert!(paths.iter().all(|p| p.is_relay()), "{paths:?}"),
        }
        let active: Vec<String> = ep
            .remote_info(handle_in)
            .await
            .expect("the reader knows the server now")
            .addrs()
            .filter(|a| matches!(a.usage(), iroh::endpoint::TransportAddrUsage::Active))
            .map(|a| match a.addr() {
                TransportAddr::Ip(addr) => format!("ip:{addr}"),
                TransportAddr::Relay(url) => format!("relay:{url}"),
                other => format!("{other:?}"),
            })
            .collect();
        receipts.push(format!(
            "reader={reader_name} remote_id={} remote_id==handle_in={} scheme={:?} group={group:?} paths={:?} active={active:?}",
            conn.remote_id(),
            conn.remote_id() == handle_in,
            conn.remote_scheme(),
            paths
                .iter()
                .map(|p| if p.is_relay() { "relay" } else if p.is_ip() { "ip" } else { "other" })
                .collect::<Vec<_>>(),
        ));
        conn.close(0u32.into(), b"done");
    }

    println!(
        "COLD_DIRECTORY route={name} handle_in={handle_in} (from KEYED COMMIT public_key) statement_scheme={:?} statement_bytes={} statement_attrs={:?}",
        statement.scheme(),
        statement.as_bytes().len(),
        statement.attrs(),
    );
    println!(
        "COLD_DIRECTORY route={name} directory_gets control_empty={control_gets} by_A={gets_by_a} by_D={gets_by_d} total={}",
        dir.gets(handle_in)
    );
    for r in &receipts {
        println!("COLD_DIRECTORY route={name} {r}");
    }
    println!(
        "COLD_DIRECTORY route={name} admitted open: S={s_open:02X?} A={a_open:02X?} D={d_open:02X?}; protected: A={a_protected:02X?} D={d_protected:02X?}; control reader open={:02X?}",
        admitted(&mut lost, open)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_peer_finds_the_server_by_handle_and_syncs_directly() {
    cold_directory_sync(Route::Direct).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_peer_finds_the_server_by_handle_and_syncs_through_the_relay() {
    let (map, _url, _relay) = iroh::test_utils::run_relay_server().await.unwrap();
    cold_directory_sync(Route::Relay(map)).await;
}
