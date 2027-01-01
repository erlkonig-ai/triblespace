//! Reactive sync over real Iroh: a commit and its blob reach a peer that
//! replicates the collection in full as soon as they change, not at the
//! repair timer's next opportunity, and a pair with nothing to say stays
//! quiet.
//!
//! One test per binary on purpose: the idle phase reads this process's CPU
//! time, which a test running beside it would spend.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use anybytes::Bytes;
use ed25519_dalek::SigningKey;
use futures::StreamExt;
use iroh::Endpoint;
use iroh::MlDsa44SecretKey;
use iroh::endpoint::presets;
use iroh::test_utils::test_transport::TestNetwork;
use iroh_base::EndpointId;
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::collection::selection::{CONFIG_COLLECTION_NAME, write_sync_selection};
use triblespace_core::collection::{
    AdmissionPolicy, CollectionCommit, CollectionData, CollectionHandle, CollectionPolicy,
    CollectionRecord, CollectionStore, CollectionStoreExt, empty_metadata_handle, private_policy,
};
use triblespace_core::inline::Inline;
use triblespace_core::repo::memoryrepo::MemoryRepo;
use triblespace_core::repo::{BlobStoreList, BlobStorePut, SnapshotSource};
use triblespace_net::host::{self, PeerConfig};
use triblespace_net::peer::Peer;
use triblespace_net::reconcile::ReplicationMode;

fn key(byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[byte; 32])
}

fn select(store: &mut MemoryRepo, key: &SigningKey, collection: CollectionHandle) {
    let config = store
        .collection(CONFIG_COLLECTION_NAME, private_policy(key.verifying_key()))
        .unwrap();
    write_sync_selection(store, config, key, collection, true).unwrap();
}

async fn endpoint(network: &TestNetwork, key: &SigningKey) -> Endpoint {
    let secret = MlDsa44SecretKey::from_seed(&key.to_bytes()).unwrap();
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

async fn bring_up(
    endpoint: Endpoint,
    authority: &SigningKey,
    store: MemoryRepo,
    daemon: Option<EndpointId>,
) -> Peer<MemoryRepo> {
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

/// Exchanges that ended on `peer`, pushes and receives, ok or not, across
/// every collection and neighbour.
fn exchanges(peer: &Peer<MemoryRepo>) -> u64 {
    peer.health()
        .collections
        .iter()
        .flat_map(|collection| &collection.peers)
        .map(|remote| {
            remote.pushes.ok + remote.pushes.failed + remote.receives.ok + remote.receives.failed
        })
        .sum()
}

/// User and system CPU time this process has spent, where it can be read.
fn cpu_time() -> Option<Duration> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    // Fields after the parenthesized command name; utime and stime are the
    // 14th and 15th fields of the whole line, in clock ticks.
    let rest = &stat[stat.rfind(')')? + 2..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let ticks: u64 = fields.get(11)?.parse::<u64>().ok()? + fields.get(12)?.parse::<u64>().ok()?;
    // Linux reports USER_HZ, which is 100 on every platform it runs on.
    Some(Duration::from_millis(ticks * 10))
}

type Snapshot = <MemoryRepo as SnapshotSource>::Snapshot;
type Sent = (u32, [u8; 32], Instant);

/// Note, for each sent sample, the first reader snapshot that holds its blob.
fn drain<'a>(
    seen: &mut tokio::sync::mpsc::UnboundedReceiver<(Instant, Snapshot)>,
    sent: &[Sent],
    arrivals: &'a mut HashMap<u32, Instant>,
) -> &'a HashMap<u32, Instant> {
    while let Ok((at, snapshot)) = seen.try_recv() {
        for (index, handle, _) in sent {
            if !arrivals.contains_key(index)
                && snapshot
                    .contains_blob(Inline::<
                        triblespace_core::inline::encodings::hash::Handle<UnknownBlob>,
                    >::new(*handle))
                    .unwrap()
            {
                arrivals.insert(*index, at);
            }
        }
    }
    arrivals
}

fn percentile(sorted: &[Duration], p: usize) -> Duration {
    sorted[(sorted.len() - 1) * p / 100]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changes_reach_a_full_peer_at_once_and_an_idle_pair_stays_quiet() {
    let network = TestNetwork::new();
    let (writer_key, reader_key) = (key(0xA7), key(0xB7));
    let writer_endpoint = endpoint(&network, &writer_key).await;
    let reader_endpoint = endpoint(&network, &reader_key).await;
    let writer_id = writer_endpoint.id();

    let policy = CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open);
    let mut writer_store = MemoryRepo::default();
    let collection = writer_store
        .collection("reactive-sync", policy.clone())
        .unwrap()
        .handle();
    let mut reader_store = MemoryRepo::default();
    assert_eq!(
        reader_store
            .collection("reactive-sync", policy)
            .unwrap()
            .handle(),
        collection
    );
    select(&mut writer_store, &writer_key, collection);
    select(&mut reader_store, &reader_key, collection);

    let mut writer = bring_up(writer_endpoint, &writer_key, writer_store, None).await;
    let mut reader = bring_up(reader_endpoint, &reader_key, reader_store, Some(writer_id)).await;
    for peer in [&mut writer, &mut reader] {
        peer.activate_collection(collection);
        peer.set_replication(ReplicationMode::Full, [collection]);
    }

    // The reader's view: when each blob first became readable there.
    let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let mut snapshots = Box::pin(reader.subscribe_snapshots());
    let watcher = tokio::spawn(async move {
        while let Some(snapshot) = snapshots.next().await {
            let _ = seen_tx.send((Instant::now(), snapshot));
        }
    });
    let mut arrivals = HashMap::new();

    // Let the reader find the writer and peer with it; one warm-up commit.
    let commit = |writer: &mut Peer<MemoryRepo>, index: u32| {
        let blob =
            Bytes::from_source(format!("sample {index:08} {}", "x".repeat(4_000)).into_bytes());
        let handle = writer.put::<UnknownBlob, _>(blob).unwrap();
        let started = Instant::now();
        writer
            .store()
            .insert(CollectionRecord::Commit(CollectionCommit::sign(
                &writer_key,
                collection,
                CollectionData::new(handle.raw),
                empty_metadata_handle(),
            )))
            .unwrap();
        writer.refresh();
        (index, handle.raw, started)
    };
    tokio::time::sleep(Duration::from_secs(2)).await;
    writer.refresh();
    reader.refresh();
    let warm = vec![commit(&mut writer, 0)];
    let deadline = Instant::now() + Duration::from_secs(30);
    while !drain(&mut seen, &warm, &mut arrivals).contains_key(&0) {
        assert!(
            Instant::now() < deadline,
            "the warm-up commit never arrived"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // A stream at 22.5 Hz for four seconds: 90 commits, each with a blob.
    let exchanges_before = exchanges(&writer) + exchanges(&reader);
    let period = Duration::from_nanos(1_000_000_000 * 2 / 45);
    let mut sent = Vec::new();
    let mut next = Instant::now();
    for index in 1..=90 {
        tokio::time::sleep_until(next.into()).await;
        next += period;
        sent.push(commit(&mut writer, index));
        drain(&mut seen, &sent, &mut arrivals);
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let arrived = drain(&mut seen, &sent, &mut arrivals);
        if sent.iter().all(|(index, _, _)| arrived.contains_key(index)) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{} of {} commits arrived",
            sent.iter()
                .filter(|(index, _, _)| arrived.contains_key(index))
                .count(),
            sent.len()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let arrived = drain(&mut seen, &sent, &mut arrivals);
    let mut latencies: Vec<Duration> = sent
        .iter()
        .map(|(index, _, started)| arrived[index].duration_since(*started))
        .collect();
    let mut slowest: Vec<(Duration, u32)> = sent
        .iter()
        .map(|(index, _, started)| (arrived[index].duration_since(*started), *index))
        .collect();
    slowest.sort();
    eprintln!("slowest samples: {:?}", &slowest[slowest.len() - 3..]);
    latencies.sort();
    let streamed = exchanges(&writer) + exchanges(&reader) - exchanges_before;
    eprintln!(
        "stream: {} commits, commit to readable blob p50 {:?} p95 {:?} max {:?}; {streamed} exchanges ended",
        latencies.len(),
        percentile(&latencies, 50),
        percentile(&latencies, 95),
        latencies.last().unwrap(),
    );
    // The repair timer alone offers a change one to two seconds after it
    // happens: a median this far under one second is the wake, not luck.
    assert!(
        percentile(&latencies, 50) < Duration::from_millis(250),
        "{latencies:?}"
    );
    assert!(
        percentile(&latencies, 95) < Duration::from_millis(900),
        "{latencies:?}"
    );
    // No storm and no echo: each commit changes two trees, COMMIT and
    // references, and each two-way exchange ends four times (a push and a
    // receive on each side); repairs of a busy collection add a few. An
    // exchange echoed back to the neighbour a change came from would add
    // four more ends per tree and commit.
    assert!(
        streamed <= 10 * 90 + 64,
        "{streamed} exchange ends for 90 commits"
    );

    // Idle: after the burst, two quiet twelve-second windows open only the
    // repair timer's exchanges, whose interval doubles while nothing
    // changes, so the second window opens no more than the first; publish
    // no snapshot beyond the landing task's reobservation and the repairs'
    // landings; and spend next to no CPU.
    tokio::time::sleep(Duration::from_secs(4)).await;
    while seen.try_recv().is_ok() {}
    let idle = Duration::from_secs(12);
    let mut windows = Vec::new();
    for _ in 0..2 {
        let (before, cpu_before) = (exchanges(&writer) + exchanges(&reader), cpu_time());
        tokio::time::sleep(idle).await;
        let ended = exchanges(&writer) + exchanges(&reader) - before;
        let mut snapshots = 0;
        while seen.try_recv().is_ok() {
            snapshots += 1;
        }
        let cpu = cpu_time()
            .zip(cpu_before)
            .map(|(after, before)| after - before);
        eprintln!(
            "idle {idle:?}: {ended} exchange ends, {snapshots} reader snapshots, cpu {cpu:?}"
        );
        // The landing task reobserves every two seconds, and each repair
        // that lands publishes once.
        assert!(snapshots <= 6 + ended, "{snapshots} snapshots while idle");
        if let Some(cpu) = cpu {
            assert!(
                cpu < Duration::from_millis(1_200),
                "{cpu:?} of CPU in {idle:?} idle"
            );
        }
        windows.push(ended);
    }
    // At most two repair opportunities per side in a window of twelve
    // seconds once intervals reach eight: four trees, four ends each.
    assert!(
        windows[0] <= 2 * 2 * 4 * 4,
        "{windows:?} exchange ends while idle"
    );
    assert!(windows[1] <= windows[0], "idle exchanges grew: {windows:?}");

    watcher.abort();
    drop((writer.into_store(), reader.into_store()));
}
