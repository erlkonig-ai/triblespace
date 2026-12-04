//! Rehearsal against a running relay binary that serves the signed-address
//! directory on its own origin (`<relay>/statements/<handle>`).
//!
//! Not part of the normal suite: it needs a relay process started outside the
//! test, so it is `#[ignore]`d and reads where to find it from the environment:
//!
//! - `PQ_REHEARSAL_RELAY`: the relay URL, e.g. `https://127.0.0.1:4443`;
//! - `PQ_REHEARSAL_CA`: a PEM file with the CA the relay's certificate chains to;
//! - optionally `PQ_REHEARSAL_RELAY_BIN` and `PQ_REHEARSAL_CONFIG`: the relay
//!   binary and its config file, which the test then starts itself (and stops
//!   when it ends) instead of expecting a relay to be running.
//!
//! The relay is expected to run with a `[directory]` section whose `put_burst`
//! is [`PUT_BURST`] and whose refill is long against the test (minutes).
//!
//! Two peers with ML-DSA-44 handles, relay-only (no IP transport, no mDNS, no
//! other address lookup): the server publishes its statement to the relay's
//! directory route; a cold reader dials it by handle alone, finds it there,
//! and syncs an Open-READ collection over `/38` through the relay. Planted
//! breaks, each of which must be refused: a dial to the wrong handle, forged
//! statements (another key's, and a tampered copy of the server's), and a
//! publisher over its rate limit.

use std::str::FromStr;
use std::sync::Once;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use iroh::endpoint::{Connection, presets};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, MlDsa44SecretKey, RelayMode};
use iroh_base::{EndpointId, Identity, IdentityScheme, RelayUrl, TransportAddr};
use iroh_dns::address_statement::{AddressStatement, decode_response};
use iroh_dns::endpoint_info::EndpointData;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::collection::selection::{CONFIG_COLLECTION_NAME, write_sync_selection};
use triblespace_core::collection::{
    AdmissionPolicy, Collection, CollectionCommit, CollectionData, CollectionHandle,
    CollectionPolicy, CollectionRecord, CollectionStore, CollectionStoreExt, empty_metadata_handle,
    private_policy,
};
use triblespace_core::inline::Inline;
use triblespace_core::repo::SnapshotSource;
use triblespace_core::repo::memoryrepo::MemoryRepo;
use triblespace_net::host::{self, HandleDirectoryConfig, PeerConfig};
use triblespace_net::peer::Peer;
use triblespace_net::transport::Transport as _;
use triblespace_net::transport::iroh::{
    IrohTransport, attach_handle_directory, bind_with_endpoint, transport_crypto_provider,
};
use url::Url;

const PILE_SYNC_38: &[u8] = b"/triblespace/pile-sync/38";
const QUIET: Duration = Duration::from_secs(5);
const DEADLINE: Duration = Duration::from_secs(45);
/// The relay's `directory.put_burst` for the rehearsal.
const PUT_BURST: usize = 4;
const MINUTE: u64 = 60 * 1_000_000;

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

fn ml(seed: u8) -> MlDsa44SecretKey {
    MlDsa44SecretKey::from_seed(&[seed; 32]).unwrap()
}

struct Relay {
    url: RelayUrl,
    directory: Url,
    roots: Vec<CertificateDer<'static>>,
    _process: Option<RelayProcess>,
}

/// A relay binary this test started; stopped when dropped.
struct RelayProcess(std::process::Child);

impl Drop for RelayProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl RelayProcess {
    /// Starts `PQ_REHEARSAL_RELAY_BIN --config-path PQ_REHEARSAL_CONFIG`, if both
    /// are set, and waits until `url`'s port accepts connections.
    fn start_if_asked(url: &RelayUrl) -> Option<Self> {
        let bin = std::env::var("PQ_REHEARSAL_RELAY_BIN").ok()?;
        let config = std::env::var("PQ_REHEARSAL_CONFIG")
            .expect("PQ_REHEARSAL_CONFIG goes with PQ_REHEARSAL_RELAY_BIN");
        let child = std::process::Command::new(&bin)
            .arg("--config-path")
            .arg(&config)
            .env("RUST_LOG", "warn,iroh_relay::server::directory=debug")
            .spawn()
            .unwrap_or_else(|e| panic!("start {bin}: {e}"));
        let process = RelayProcess(child);
        let host = url.host_str().expect("relay URL has a host").to_string();
        let port = url.port_or_known_default().expect("relay URL has a port");
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while std::net::TcpStream::connect((host.as_str(), port)).is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "relay never listened on {host}:{port}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        println!("REHEARSAL started relay binary {bin} with {config}");
        Some(process)
    }
}

impl Relay {
    fn from_env() -> Self {
        let url: RelayUrl = std::env::var("PQ_REHEARSAL_RELAY")
            .expect("PQ_REHEARSAL_RELAY names the relay under rehearsal")
            .parse()
            .expect("PQ_REHEARSAL_RELAY is a URL");
        let ca = std::env::var("PQ_REHEARSAL_CA").expect("PQ_REHEARSAL_CA names the CA PEM");
        let roots = CertificateDer::pem_file_iter(&ca)
            .expect("CA PEM readable")
            .collect::<Result<Vec<_>, _>>()
            .expect("CA PEM parses");
        let process = RelayProcess::start_if_asked(&url);
        let mut directory: Url = Url::from_str(url.as_str()).unwrap();
        directory
            .path_segments_mut()
            .unwrap()
            .pop_if_empty()
            .push("statements");
        Self {
            url,
            directory,
            roots,
            _process: process,
        }
    }

    fn ca(&self) -> CaTlsConfig {
        CaTlsConfig::custom_roots(self.roots.clone())
    }

    /// The relay only, no QUIC address discovery (off on this relay), no IP
    /// transport, no address lookup but the relay's directory route.
    async fn endpoint(&self, identity: MlDsa44SecretKey, publish: bool) -> Endpoint {
        let mut relay: iroh::RelayConfig = self.url.clone().into();
        relay.quic = None;
        let map = iroh::RelayMap::from(relay);
        let ep = Endpoint::builder(presets::Minimal)
            .identity(identity)
            .crypto_provider(transport_crypto_provider())
            .clear_address_lookup()
            .clear_ip_transports()
            .relay_mode(RelayMode::Custom(map))
            .ca_tls_config(self.ca())
            .bind()
            .await
            .unwrap();
        attach_handle_directory(
            &ep,
            &HandleDirectoryConfig {
                url: self.directory.clone(),
                publish,
            },
        )
        .unwrap();
        ep
    }

    /// An HTTP client for the directory route with the same roots and the
    /// same hybrid provider as the endpoints.
    fn http(&self) -> reqwest::Client {
        let tls = self
            .ca()
            .client_config(transport_crypto_provider())
            .expect("client TLS config");
        reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .build()
            .unwrap()
    }

    fn statement_url(&self, id: EndpointId) -> Url {
        let mut url = self.directory.clone();
        url.path_segments_mut().unwrap().push(&id.to_string());
        url
    }

    async fn get(&self, http: &reqwest::Client, id: EndpointId) -> (u16, Vec<Vec<u8>>) {
        let res = http.get(self.statement_url(id)).send().await.unwrap();
        let status = res.status().as_u16();
        let body = res.bytes().await.unwrap();
        let held = if status == 200 {
            decode_response(&body)
                .expect("a well-formed response")
                .into_iter()
                .map(<[u8]>::to_vec)
                .collect()
        } else {
            Vec::new()
        };
        (status, held)
    }

    async fn put(&self, http: &reqwest::Client, id: EndpointId, bytes: Vec<u8>) -> (u16, String) {
        let res = http
            .put(self.statement_url(id))
            .body(bytes)
            .send()
            .await
            .unwrap();
        let status = res.status().as_u16();
        (status, res.text().await.unwrap_or_default())
    }
}

fn negotiated_group(conn: &Connection) -> Option<rustls::NamedGroup> {
    conn.handshake_data()
        .expect("an established connection has handshake data")
        .downcast::<noq_proto::crypto::rustls::HandshakeData>()
        .expect("iroh connections use noq's rustls session")
        .negotiated_key_exchange_group
}

fn select(store: &mut MemoryRepo, config: &SigningKey, collection: CollectionHandle) {
    let handle = store
        .collection(
            CONFIG_COLLECTION_NAME,
            private_policy(config.verifying_key()),
        )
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
            handle_directory: None,
            relays: Vec::new(),
        },
        wiring,
    ));
    (Peer::with_wiring(store, sender, receiver), transport)
}

fn admitted(peer: &mut Peer<MemoryRepo>, collection: CollectionHandle) -> Vec<u8> {
    peer.refresh();
    let snapshot = peer.snapshot().unwrap();
    let view = Collection::<SimpleArchive>::open(&snapshot, collection)
        .unwrap()
        .admitted(&snapshot)
        .unwrap();
    [0xA1u8, 0xA3]
        .into_iter()
        .filter(|d| view.contains(Inline::new([*d; 32])))
        .collect()
}

async fn admits(
    peer: &mut Peer<MemoryRepo>,
    server: &mut Peer<MemoryRepo>,
    collection: CollectionHandle,
    data: u8,
    within: Duration,
) -> bool {
    tokio::time::timeout(within, async {
        loop {
            server.refresh();
            if admitted(peer, collection).contains(&data) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .is_ok()
}

fn open_collection(store: &mut MemoryRepo, server: &SigningKey) -> CollectionHandle {
    store
        .collection(
            "relay rehearsal open read",
            CollectionPolicy::new(
                AdmissionPolicy::Open,
                AdmissionPolicy::direct(server.verifying_key()),
            ),
        )
        .unwrap()
        .handle()
}

/// A reader on `ep` that first dials `daemon` and selects the open collection.
async fn reader(
    ep: &Endpoint,
    config: &SigningKey,
    server_ed: &SigningKey,
    daemon: EndpointId,
) -> (Peer<MemoryRepo>, IrohTransport, CollectionHandle) {
    let mut store = MemoryRepo::default();
    let open = open_collection(&mut store, server_ed);
    select(&mut store, config, open);
    let (mut peer, transport) = whole_peer(ep, config, store, Some(daemon)).await;
    peer.activate_collection(open);
    (peer, transport, open)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a running relay: PQ_REHEARSAL_RELAY and PQ_REHEARSAL_CA"]
async fn rehearsal_through_the_relay_binary_and_its_directory_route() {
    init_tracing();
    let relay = Relay::from_env();
    let http = relay.http();

    // Server S: relay-homed, publishes its statement to the relay's directory.
    let server_key = ml(0xD1);
    let server_identity: Identity = server_key.clone().into();
    let server_ed = SigningKey::from_bytes(&[0xD2; 32]);
    let server_ep = relay.endpoint(server_key, true).await;
    let s = server_ep.id();
    assert_eq!(s, server_identity.endpoint_id());
    let mut server_store = MemoryRepo::default();
    let open = open_collection(&mut server_store, &server_ed);
    select(&mut server_store, &server_ed, open);
    let (mut server, _server_transport) =
        whole_peer(&server_ep, &server_ed, server_store, None).await;
    server.activate_collection(open);
    commit(&mut server.store(), &server_ed, open, 0xA1);
    server.refresh();

    // The relay's directory serves S's own statement, naming the relay.
    let relay_attr = format!("relay={}", relay.url);
    let genuine = tokio::time::timeout(DEADLINE, async {
        loop {
            let (status, held) = relay.get(&http, s).await;
            if status == 200 {
                let statement =
                    AddressStatement::verify(&held[0], s, now_micros()).expect("verifies as S's");
                if statement.attrs().iter().any(|a| *a == relay_attr) {
                    return statement;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("S publishes a statement naming the relay");
    assert_eq!(genuine.scheme(), IdentityScheme::MlDsa44);
    println!(
        "REHEARSAL published S={s} bytes={} attrs={:?}",
        genuine.as_bytes().len(),
        genuine.attrs()
    );

    // Break 1, forged: a statement for S signed by another key, and S's own
    // statement with one byte of its addresses changed. Both refused; the
    // directory still serves S's genuine statement only.
    let mallory: Identity = ml(0xD3).into();
    let lure = EndpointData::from_iter([TransportAddr::Ip("192.0.2.66:4433".parse().unwrap())]);
    let t = now_micros();
    let other_key = AddressStatement::sign(&mallory, &lure, t, t + 10 * MINUTE).unwrap();
    let (forged_status, forged_text) = relay.put(&http, s, other_key.as_bytes().to_vec()).await;
    let mut tampered = genuine.as_bytes().to_vec();
    let at = tampered
        .windows(relay_attr.len())
        .position(|w| w == relay_attr.as_bytes())
        .expect("the relay attribute is in the signed bytes");
    tampered[at + relay_attr.len() - 2] ^= 0x01;
    let (tampered_status, tampered_text) = relay.put(&http, s, tampered).await;
    println!(
        "REHEARSAL forged other-key put={forged_status} ({forged_text}); tampered put={tampered_status} ({tampered_text})"
    );
    assert_eq!(
        forged_status, 400,
        "another key's statement for S is refused"
    );
    assert_eq!(tampered_status, 400, "a tampered statement is refused");
    let (status, held) = relay.get(&http, s).await;
    assert_eq!(status, 200);
    for bytes in &held {
        let st = AddressStatement::verify(bytes, s, now_micros()).expect("only S's statements");
        assert!(st.attrs().iter().all(|a| !a.contains("192.0.2.66")));
    }

    // Break 2, wrong handle: a cold reader told a handle nobody published
    // finds nothing in the directory and reaches nobody.
    let nobody = Identity::from(ml(0xD4)).endpoint_id();
    let (status, _) = relay.get(&http, nobody).await;
    assert_eq!(status, 404, "nothing is held for the wrong handle");
    let lost_config = SigningKey::from_bytes(&[0xD5; 32]);
    let lost_ep = relay.endpoint(ml(0xD6), false).await;
    let (mut lost, lost_transport, _) = reader(&lost_ep, &lost_config, &server_ed, nobody).await;
    assert!(
        !admits(&mut lost, &mut server, open, 0xA1, QUIET).await,
        "dialling the wrong handle reaches nobody"
    );
    let wrong =
        tokio::time::timeout(QUIET, lost_transport.dial(*nobody.as_bytes(), PILE_SYNC_38)).await;
    assert!(
        !matches!(wrong, Ok(Ok(_))),
        "no connection to an unpublished handle"
    );
    println!(
        "REHEARSAL wrong-handle get=404 admitted={:02X?} dial=refused",
        admitted(&mut lost, open)
    );

    // The rehearsal proper: reader A, cold, dials S by handle alone.
    let a_config = SigningKey::from_bytes(&[0xD7; 32]);
    let a_ep = relay.endpoint(ml(0xD8), false).await;
    assert!(
        a_ep.remote_info(s).await.is_none(),
        "A's address cache is empty"
    );
    let (mut a, a_transport, _) = reader(&a_ep, &a_config, &server_ed, s).await;
    commit(&mut a.store(), &a_config, open, 0xA3);
    a.refresh();
    assert!(
        admits(&mut a, &mut server, open, 0xA1, DEADLINE).await,
        "S's commit reaches A through the relay"
    );
    assert_eq!(admitted(&mut a, open), vec![0xA1]);
    assert_eq!(
        admitted(&mut server, open),
        vec![0xA1],
        "A's WRITE is not admitted"
    );
    let conn = tokio::time::timeout(DEADLINE, a_transport.dial(*s.as_bytes(), PILE_SYNC_38))
        .await
        .expect("dial in time")
        .expect("A reaches S");
    let conn = &conn.0;
    assert_eq!(conn.remote_id(), s);
    assert_eq!(conn.remote_scheme(), IdentityScheme::MlDsa44);
    let group = negotiated_group(&conn);
    assert_eq!(group, Some(rustls::NamedGroup::X25519MLKEM768));
    let paths = conn.paths();
    assert!(paths.iter().all(|p| p.is_relay()), "{paths:?}");
    println!(
        "REHEARSAL reached remote_id={} ==S {} scheme={:?} group={group:?} paths={:?}",
        conn.remote_id(),
        conn.remote_id() == s,
        conn.remote_scheme(),
        paths
            .iter()
            .map(|p| if p.is_relay() { "relay" } else { "other" })
            .collect::<Vec<_>>()
    );
    conn.close(0u32.into(), b"done");

    // Break 3, rate limit: a publisher that puts more than its burst of newer
    // statements is refused with 429; S, another handle, is unaffected.
    let busy: Identity = ml(0xD9).into();
    let busy_id = busy.endpoint_id();
    let t = now_micros();
    let mut statuses = Vec::new();
    for i in 0..(PUT_BURST as u64 + 2) {
        let st = AddressStatement::sign(&busy, &lure, t + i, t + i + 10 * MINUTE).unwrap();
        statuses.push(relay.put(&http, busy_id, st.as_bytes().to_vec()).await.0);
    }
    println!("REHEARSAL rate-limit puts={statuses:?}");
    assert_eq!(&statuses[..PUT_BURST], &vec![200; PUT_BURST][..]);
    assert!(
        statuses[PUT_BURST..].iter().all(|s| *s == 429),
        "{statuses:?}"
    );
    let (status, _) = relay.get(&http, s).await;
    assert_eq!(status, 200, "S is still served");
}
