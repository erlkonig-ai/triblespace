//! Per-collection peering through whole hosts over the deterministic
//! transport: a host peers for a collection only while its pile selects it
//! and is pushed to within two minimum intervals of peering, a local append
//! goes out within the timer, a writer that cannot read delivers without
//! receiving, and neighbour groups split by a partition merge at a swap once
//! it heals.
#![cfg(feature = "sim")]

mod roots;

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anybytes::Bytes;
use ed25519_dalek::SigningKey;
use triblespace_core::blob::Blob;
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::capability::{CapabilityHandle, CapabilityProof, CapabilityResource};
use triblespace_core::clock::{self, VirtualClock};
use triblespace_core::collection::selection::{CONFIG_COLLECTION_NAME, write_sync_selection};
use triblespace_core::collection::{
    AdmissionPolicy, Collection, CollectionHandle, CollectionPolicy, CollectionStoreExt,
    private_policy, read_capability, write_capability,
};
use triblespace_core::collection::{
    CollectionCommit, CollectionData, CollectionRead, CollectionRecord, CollectionStore, HeldRead,
    empty_metadata_handle,
};
use triblespace_core::repo::memoryrepo::MemoryRepo;
use triblespace_core::repo::{
    BlobStoreGet, BlobStorePut, CapabilityProofRead, CapabilityProofStore, SnapshotSource,
};
use triblespace_net::health::{PeerHealth, PeeringHealth};
use triblespace_net::host::{self, PeerConfig};
use triblespace_net::peer::Peer;
use triblespace_net::reconcile::ReplicationMode;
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

/// A pile holding the collection `policy` names, with `readers` and
/// `writers` as its ML-DSA-44 roots ([`roots::hold`]), and its configuration.
struct Pile {
    key: SigningKey,
    store: MemoryRepo,
    config: Collection<SimpleArchive>,
    collection: CollectionHandle,
}

impl Pile {
    fn new(
        key: SigningKey,
        policy: CollectionPolicy,
        readers: &[&SigningKey],
        writers: &[&SigningKey],
    ) -> Self {
        let mut store = MemoryRepo::default();
        let config = store
            .collection(CONFIG_COLLECTION_NAME, private_policy(key.verifying_key()))
            .unwrap();
        let collection = roots::hold(&mut store, "peered", policy, readers, writers);
        Self {
            key,
            store,
            config,
            collection,
        }
    }
}

/// An owner's and a reader's piles of one collection whose descriptor makes
/// both READ roots, so each finds the other a candidate and admits it to
/// read. The owner's v5 key admits its records.
fn granted_pair(owner_key: &SigningKey, reader_key: &SigningKey) -> (Pile, Pile) {
    let policy = CollectionPolicy::new(
        AdmissionPolicy::direct(owner_key.verifying_key()),
        AdmissionPolicy::direct(owner_key.verifying_key()),
    );
    let readers = [owner_key, reader_key];
    let owner = Pile::new(owner_key.clone(), policy.clone(), &readers, &[]);
    let reader = Pile::new(reader_key.clone(), policy, &readers, &[]);
    assert_eq!(reader.collection, owner.collection);
    (owner, reader)
}

fn select(pile: &mut Pile) {
    write_sync_selection(
        &mut pile.store,
        pile.config,
        &pile.key,
        pile.collection,
        true,
    )
    .unwrap();
}

fn bring_up(net: &SimNet, key: &SigningKey, store: MemoryRepo) -> Peer<MemoryRepo> {
    bring_up_with_publication_budget(net, key, store, Some(0))
}

fn bring_up_with_publication_budget(
    net: &SimNet,
    key: &SigningKey,
    store: MemoryRepo,
    provider_publication_budget: Option<u64>,
) -> Peer<MemoryRepo> {
    let id = triblespace_net::identity::seeded_identity(key).endpoint_id();
    let harness = net.join(key);
    let (sender, receiver, wiring) = host::wire(id, key.verifying_key());
    tokio::task::spawn_local(host::run_host(
        harness,
        PeerConfig {
            daemon: None,
            provider_publication_budget,
            bind: None,
            handle_directory: None,
            relays: Vec::new(),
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

/// Step until `done`, for at most `seconds`; how long it took.
async fn until(
    clock: &Arc<VirtualClock>,
    peers: &mut [&mut Peer<MemoryRepo>],
    seconds: u64,
    what: &str,
    mut done: impl FnMut(&mut [&mut Peer<MemoryRepo>]) -> bool,
) -> Duration {
    let started = clock::mono_now();
    for _ in 0..seconds * 10 {
        if done(peers) {
            return clock::mono_now().duration_since(started);
        }
        SimNet::step(clock, Duration::from_millis(100)).await;
        for peer in peers.iter_mut() {
            peer.refresh();
        }
    }
    panic!("no {what} within {seconds} s");
}

fn peerings(peer: &Peer<MemoryRepo>) -> Vec<PeeringHealth> {
    peer.health().peerings.clone()
}

/// `root` grants `subject` the `action` on `collection`.
fn grant(
    root: &SigningKey,
    action: CapabilityHandle,
    subject: &SigningKey,
    collection: CollectionHandle,
) -> CapabilityProof {
    CapabilityProof::new(
        CapabilityResource::from(collection),
        root,
        action,
        subject.verifying_key(),
    )
}

/// A record of `collection` that `key` signs over fresh data, kept in `store`
/// with its data.
fn commit(
    store: &mut MemoryRepo,
    key: &SigningKey,
    collection: CollectionHandle,
    body: &[u8],
) -> CollectionRecord {
    let data = store
        .put::<UnknownBlob, _>(Bytes::from_source(body.to_vec()))
        .unwrap();
    let record = CollectionRecord::Commit(CollectionCommit::sign(
        key,
        collection,
        CollectionData::new(data.raw),
        empty_metadata_handle(),
    ));
    store.insert(record).unwrap();
    record
}

fn holds(peer: &mut Peer<MemoryRepo>, record: CollectionRecord) -> bool {
    peer.snapshot()
        .unwrap()
        .records()
        .unwrap()
        .any(|held| held.unwrap() == record)
}

/// What `peer` recorded of its pushes to and receives from `other` for
/// `collection`.
fn pair(
    peer: &Peer<MemoryRepo>,
    collection: CollectionHandle,
    other: [u8; 32],
) -> Option<PeerHealth> {
    peer.health()
        .collections
        .iter()
        .find(|health| health.collection == collection)?
        .peers
        .iter()
        .find(|pair| pair.peer == other)
        .cloned()
}

#[test]
fn a_host_peers_for_a_collection_only_while_its_pile_selects_it() {
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(tokio::task::LocalSet::new().run_until(async {
        let net = SimNet::new(0x9EE7_1001, SimConfig::default());
        let owner_key = key(91);
        let reader_key = key(92);
        let (mut owner_pile, reader_pile) = granted_pair(&owner_key, &reader_key);
        let collection = owner_pile.collection;
        select(&mut owner_pile);
        let (owner_id, reader_id) = (
            triblespace_net::transport::sim::peer_id(&owner_key),
            triblespace_net::transport::sim::peer_id(&reader_key),
        );
        let reader_config = reader_pile.config;
        let owned = commit(
            &mut owner_pile.store,
            &owner_key,
            collection,
            b"the owner's",
        );
        let mut owner = bring_up(&net, &owner_key, owner_pile.store);
        let mut reader = bring_up(&net, &reader_key, reader_pile.store);
        owner.activate_collection(collection);
        reader.activate_collection(collection);

        // The reader holds C but has not selected it, so it refuses, and
        // nothing is pushed to it.
        advance(&clock, &mut [&mut owner, &mut reader], 5).await;
        let refused = peerings(&owner);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(refused[0].peer == reader_id && refused[0].refused_by_them);
        let refusing = peerings(&reader);
        assert_eq!(refusing.len(), 1, "{refusing:?}");
        assert!(refusing[0].peer == owner_id && refusing[0].refused_by_me);
        assert!(!holds(&mut reader, owned));
        assert!(pair(&owner, collection, reader_id).is_none());

        // Selecting it invites the owner over the connection the refusal
        // left open, and the new peering is pushed to within two minimum
        // intervals.
        write_sync_selection(
            &mut *reader.store(),
            reader_config,
            &reader_key,
            collection,
            true,
        )
        .unwrap();
        reader.refresh();
        let peered = |peer: &Peer<MemoryRepo>, other| {
            peerings(peer).iter().any(|peering| {
                peering.peer == other
                    && peering.collection == collection
                    && peering.peered
                    && peering.sends
                    && peering.receives
            })
        };
        until(
            &clock,
            &mut [&mut owner, &mut reader],
            10,
            "peering",
            |peers| peered(peers[0], reader_id) && peered(peers[1], owner_id),
        )
        .await;
        let pushed = until(
            &clock,
            &mut [&mut owner, &mut reader],
            10,
            "the owner's record",
            |peers| holds(peers[1], owned),
        )
        .await;
        assert!(pushed <= Duration::from_secs(4), "{pushed:?}");
        let confirmed = pair(&owner, collection, reader_id).unwrap();
        assert!(confirmed.pushes.last_ok && confirmed.confirmed.commits.is_some());
        assert_eq!(net.dial_count(reader_id, owner_id), 0);
        assert_eq!(net.dial_count(owner_id, reader_id), 1);
    }));
}

/// Two quiet hosts peered for a collection reach the timer's sixty-second
/// cap. An append at the owner then resets its timer, and the reader holds
/// the record within two minimum intervals.
#[test]
fn a_local_append_reaches_the_peer_within_the_timer() {
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(tokio::task::LocalSet::new().run_until(async {
        let net = SimNet::new(0x9EE7_1007, SimConfig::default());
        let owner_key = key(106);
        let reader_key = key(107);
        let (mut owner_pile, mut reader_pile) = granted_pair(&owner_key, &reader_key);
        let collection = owner_pile.collection;
        select(&mut owner_pile);
        select(&mut reader_pile);
        let reader_id = triblespace_net::transport::sim::peer_id(&reader_key);
        let mut owner = bring_up(&net, &owner_key, owner_pile.store);
        let mut reader = bring_up(&net, &reader_key, reader_pile.store);
        owner.activate_collection(collection);
        reader.activate_collection(collection);
        // Quiet long enough for the timer to reach its cap.
        advance(&clock, &mut [&mut owner, &mut reader], 200).await;
        let before = pair(&owner, collection, reader_id).unwrap();
        assert!(before.pushes.last_ok, "{before:?}");

        let appended = commit(&mut *owner.store(), &owner_key, collection, b"appended");
        owner.refresh();
        let landed = until(
            &clock,
            &mut [&mut owner, &mut reader],
            10,
            "the appended record",
            |peers| holds(peers[1], appended),
        )
        .await;
        assert!(landed <= Duration::from_secs(4), "{landed:?}");
        let after = pair(&owner, collection, reader_id).unwrap();
        assert!(after.pushes.ok > before.pushes.ok);
        assert_ne!(after.confirmed.commits, before.confirmed.commits);
    }));
}

/// Two hosts peer for a collection neither changes, so only pushes of the
/// confirmed roots cross their connection. They keep it open far past the
/// 120-second idle deadline: nobody dials again.
#[test]
fn pushes_alone_keep_a_peered_connection_open() {
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(tokio::task::LocalSet::new().run_until(async {
        let net = SimNet::new(0x9EE7_1002, SimConfig::default());
        let owner_key = key(93);
        let reader_key = key(94);
        let (mut owner_pile, mut reader_pile) = granted_pair(&owner_key, &reader_key);
        let collection = owner_pile.collection;
        select(&mut owner_pile);
        select(&mut reader_pile);
        let mut owner = bring_up(&net, &owner_key, owner_pile.store);
        let mut reader = bring_up(&net, &reader_key, reader_pile.store);
        owner.activate_collection(collection);
        reader.activate_collection(collection);
        let peered = |peer: &Peer<MemoryRepo>| {
            let peerings = peerings(peer);
            peerings.len() == 1 && peerings[0].peered && peerings[0].sends && peerings[0].receives
        };
        advance(&clock, &mut [&mut owner, &mut reader], 5).await;
        assert!(peered(&owner) && peered(&reader));
        let (owner_id, reader_id) = (
            triblespace_net::transport::sim::peer_id(&owner_key),
            triblespace_net::transport::sim::peer_id(&reader_key),
        );
        let dials = || {
            (
                net.dial_count(owner_id, reader_id),
                net.dial_count(reader_id, owner_id),
            )
        };
        let settled = dials();

        advance(&clock, &mut [&mut owner, &mut reader], 300).await;
        assert!(peered(&owner) && peered(&reader));
        assert_eq!(dials(), settled);
        for (peer, other) in [(&owner, reader_id), (&reader, owner_id)] {
            let pair = pair(peer, collection, other).unwrap();
            assert!(pair.pushes.ok >= 5 && pair.pushes.failed == 0, "{pair:?}");
            assert!(
                pair.receives.ok >= 5 && pair.receives.failed == 0,
                "{pair:?}"
            );
        }
    }));
}

/// The owner and the reader hold one record whose data names two blobs, each
/// holding one of them. With `reader_full` both replicate the collection in
/// full, and returns whether each ends up holding both blobs in it.
fn held_blobs_after_peering(reader_full: bool) -> [bool; 2] {
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(tokio::task::LocalSet::new().run_until(async {
        let net = SimNet::new(0x9EE7_1003, SimConfig::default());
        let owner_key = key(95);
        let reader_key = key(96);
        let (mut owner_pile, mut reader_pile) = granted_pair(&owner_key, &reader_key);
        let collection = owner_pile.collection;
        select(&mut owner_pile);
        select(&mut reader_pile);
        let blobs = [b"the owner holds this".as_slice(), b"the reader holds this"]
            .map(|bytes| Blob::<UnknownBlob>::new(Bytes::from_source(bytes.to_vec())));
        let data = Blob::<UnknownBlob>::new(Bytes::from_source(
            blobs
                .iter()
                .flat_map(|blob| blob.get_handle().raw)
                .collect::<Vec<_>>(),
        ));
        let record = CollectionRecord::Commit(CollectionCommit::sign(
            &owner_key,
            collection,
            CollectionData::new(data.get_handle().raw),
            empty_metadata_handle(),
        ));
        for (pile, blob) in [(&mut owner_pile, &blobs[0]), (&mut reader_pile, &blobs[1])] {
            pile.store.put::<UnknownBlob, _>(blob.clone()).unwrap();
            pile.store.put::<UnknownBlob, _>(data.clone()).unwrap();
            pile.store.insert(record).unwrap();
        }
        let mut owner = bring_up(&net, &owner_key, owner_pile.store);
        let mut reader = bring_up(&net, &reader_key, reader_pile.store);
        owner.activate_collection(collection);
        reader.activate_collection(collection);
        owner.set_replication(ReplicationMode::Full, [collection]);
        if reader_full {
            reader.set_replication(ReplicationMode::Full, [collection]);
        }
        advance(&clock, &mut [&mut owner, &mut reader], 180).await;
        [&mut owner, &mut reader].map(|peer| {
            let snapshot = peer.snapshot().unwrap();
            let held = snapshot.held(collection).unwrap_or_default();
            blobs.iter().all(|blob| {
                let handle = blob.get_handle();
                held.has_prefix(&handle.raw)
                    && BlobStoreGet::get::<Bytes, UnknownBlob>(&snapshot, handle).is_ok()
            })
        })
    }))
}

/// Astra's R1 through whole hosts: two Full hosts with equal records and
/// different blobs held in a collection push their references trees to each
/// other, fetch the blobs over `blob/1`, and both hold the union.
#[test]
fn full_hosts_with_equal_records_converge_on_their_held_blobs() {
    assert_eq!(held_blobs_after_peering(true), [true, true]);
}

/// A Demand host is pushed no references tree and pushes none, so neither
/// side fetches the other's blobs: only Full neighbours share held sets.
#[test]
fn a_demand_host_and_a_full_host_compare_no_held_blobs() {
    assert_eq!(held_blobs_after_peering(false), [false, false]);
}

/// Astra's R3 through whole hosts. A writer that cannot read asks the
/// collection's owner to peer with its send flag set, presenting its WRITE
/// grant. The owner accepts without sending: the writer's pushes land its
/// record, its grant reaches the owner by a grant walk that moves no push or
/// receive counter, and the owner starts no push back. The shared agreed
/// tree contains the writer's delta, never the owner's private record, and
/// the writer holds nothing of the
/// owner's, however long the peering stands.
#[test]
fn a_writer_that_cannot_read_delivers_and_receives_nothing() {
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(tokio::task::LocalSet::new().run_until(async {
        let net = SimNet::new(0x9EE7_1004, SimConfig::default());
        let owner_key = key(97);
        let writer_key = key(98);
        let policy = CollectionPolicy::new(
            AdmissionPolicy::direct(owner_key.verifying_key()),
            AdmissionPolicy::direct(owner_key.verifying_key()),
        );
        // The owner is the READ root, the writer the WRITE root. The writer's
        // v5 WRITE grant admits its record into the collection.
        let (readers, writers) = ([&owner_key], [&writer_key]);
        let mut owner_pile = Pile::new(owner_key.clone(), policy.clone(), &readers, &writers);
        let mut writer_pile = Pile::new(writer_key.clone(), policy, &readers, &writers);
        let collection = owner_pile.collection;
        let write = grant(&owner_key, write_capability(), &writer_key, collection);
        writer_pile.store.insert_proof(write.clone()).unwrap();
        let owned = commit(
            &mut owner_pile.store,
            &owner_key,
            collection,
            b"the owner's",
        );
        let written = commit(
            &mut writer_pile.store,
            &writer_key,
            collection,
            b"the writer's",
        );
        select(&mut owner_pile);
        select(&mut writer_pile);
        let (owner_id, writer_id) = (
            triblespace_net::transport::sim::peer_id(&owner_key),
            triblespace_net::transport::sim::peer_id(&writer_key),
        );
        let mut owner = bring_up(&net, &owner_key, owner_pile.store);
        let mut writer = bring_up(&net, &writer_key, writer_pile.store);
        owner.activate_collection(collection);
        writer.activate_collection(collection);

        advance(&clock, &mut [&mut owner, &mut writer], 30).await;
        assert!(
            holds(&mut owner, written),
            "owner={:?} writer={:?} owner_peerings={:?} writer_peerings={:?}",
            pair(&owner, collection, writer_id),
            pair(&writer, collection, owner_id),
            peerings(&owner),
            peerings(&writer),
        );
        let delivered = owner.snapshot().unwrap();
        assert!(
            delivered
                .proofs()
                .unwrap()
                .any(|proof| proof.unwrap() == write)
        );
        let peering = |peer: &Peer<MemoryRepo>, other| {
            let peerings = peerings(peer);
            assert!(
                peerings.len() == 1 && peerings[0].peer == other && peerings[0].peered,
                "{peerings:?}"
            );
            peerings[0].clone()
        };
        let at_owner = peering(&owner, writer_id);
        assert!(!at_owner.sends && at_owner.receives, "{at_owner:?}");
        let at_writer = peering(&writer, owner_id);
        assert!(at_writer.sends && !at_writer.receives, "{at_writer:?}");
        let received = pair(&owner, collection, writer_id).expect("the owner received");
        assert!(received.receives.last_ok && received.receives.ok >= 1);
        assert_eq!((received.pushes.ok, received.pushes.failed), (0, 0));
        let delivered = pair(&writer, collection, owner_id).expect("the writer pushed");
        assert!(delivered.pushes.last_ok && delivered.pushes.ok >= 1);
        assert_eq!((delivered.receives.ok, delivered.receives.failed), (0, 0));
        assert!(received.confirmed.commits.is_some(), "{received:?}");
        assert_eq!(received.confirmed.commits, delivered.confirmed.commits);
        assert!(!holds(&mut writer, owned));

        // Five intervals at their sixty-second cap: the writer's unchanged
        // root goes out as ROOT then DONE each time, and nothing comes back.
        advance(&clock, &mut [&mut owner, &mut writer], 300).await;
        let later = pair(&owner, collection, writer_id).unwrap();
        assert!(later.receives.ok > received.receives.ok && later.receives.failed == 0);
        assert_eq!((later.pushes.ok, later.pushes.failed), (0, 0));
        assert_eq!(later.confirmed.commits, received.confirmed.commits);
        assert!(!holds(&mut writer, owned));
        let later = pair(&writer, collection, owner_id).unwrap();
        assert_eq!((later.receives.ok, later.receives.failed), (0, 0));
    }));
}

/// Astra's R6 through whole hosts: two neighbour groups formed during a
/// partition merge once it heals, after each side's candidate order was
/// walked to its end and drawn again.
///
/// Each of two readers asks for five of ten servers. Servers write but
/// cannot read: C's descriptor makes the readers its ML-DSA-44 READ roots
/// and the servers its WRITE roots, so every host is a candidate of every
/// other, and the v5 policy root, whose key handle is never on the network,
/// is a candidate through the grants it issued. The partition puts each reader with five servers
/// from the start, and its neighbours, asked for or asking, are healthy
/// servers of its own group. Its swaps walk its order to the end and
/// draw it again, dialling every server of the other group at least twice.
/// Once the partition heals, a reader's walk or its next swap brings in a
/// server of the other group, and with it that group's new record.
/// The readers are candidates of each other as roots, so once the partition
/// heals the groups may also join reader to reader.
#[test]
fn two_neighbour_groups_merge_after_their_partition_heals() {
    // SWAP_INTERVAL, which the peering task counts from its first tick with
    // the collection selected.
    const SWAP: u64 = 600;
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(tokio::task::LocalSet::new().run_until(async {
        let net = SimNet::new(0x9EE7_1005, SimConfig::default());
        let root = key(100);
        let policy = CollectionPolicy::new(
            AdmissionPolicy::direct(root.verifying_key()),
            AdmissionPolicy::direct(root.verifying_key()),
        );
        let readers = [key(101), key(102)];
        let servers = [110..115, 120..125].map(|keys| keys.map(key).collect::<Vec<_>>());
        // The readers are the READ roots and the servers the WRITE roots, so
        // every host is a candidate of every other.
        let read_roots = readers.iter().collect::<Vec<_>>();
        let write_roots = servers.iter().flatten().collect::<Vec<_>>();
        let pile =
            |key: &SigningKey| Pile::new(key.clone(), policy.clone(), &read_roots, &write_roots);
        let mut server_piles = servers.iter().flatten().map(pile).collect::<Vec<_>>();
        let collection = server_piles[0].collection;
        let mut reader_piles = readers
            .iter()
            .map(|reader| {
                let mut pile = pile(reader);
                let read = grant(&root, read_capability(), reader, collection);
                pile.store.insert_proof(read).unwrap();
                pile
            })
            .collect::<Vec<_>>();
        // Each server's WRITE grant and a record it signed. The readers hold
        // them all, which makes every server a candidate of theirs.
        for pile in &mut server_piles {
            let write = grant(&root, write_capability(), &pile.key, collection);
            pile.store.insert_proof(write.clone()).unwrap();
            let record = commit(&mut pile.store, &pile.key, collection, b"a server's");
            for reader in &mut reader_piles {
                reader.store.insert_proof(write.clone()).unwrap();
                reader.store.insert(record).unwrap();
            }
        }
        let id = |key: &SigningKey| triblespace_net::transport::sim::peer_id(&key);
        let groups = [0, 1].map(|group| {
            std::iter::once(id(&readers[group]))
                .chain(servers[group].iter().map(id))
                .collect::<Vec<_>>()
        });
        for a in &groups[0] {
            for b in &groups[1] {
                net.partition(*a, *b);
            }
        }
        let mut hosts = reader_piles
            .into_iter()
            .chain(server_piles)
            .map(|mut pile| {
                select(&mut pile);
                let key = pile.key.clone();
                bring_up(&net, &key, pile.store)
            })
            .collect::<Vec<_>>();
        // Servers select first, so that none refuses a reader for want of
        // its own observation and then invites it: an invited peering is not
        // one the reader asked for, and would leave it a slot to fill.
        for host in &mut hosts[2..] {
            host.activate_collection(collection);
        }
        let mut all = hosts.iter_mut().collect::<Vec<_>>();
        advance(&clock, &mut all, 5).await;
        let started = clock::mono_now();
        for host in &mut hosts[..2] {
            host.activate_collection(collection);
        }
        // Readers first, then the servers of group 0 and of group 1.
        let server = |group: usize, index: usize| 2 + 5 * group + index;
        let until = |seconds: u64| {
            (started + Duration::from_secs(seconds))
                .duration_since(clock::mono_now())
                .as_secs()
        };
        let mut all = hosts.iter_mut().collect::<Vec<_>>();
        advance(&clock, &mut all, 60).await;
        for group in 0..2 {
            let peered = peerings(&hosts[group])
                .into_iter()
                .filter(|peering| peering.peered)
                .map(|peering| peering.peer)
                .collect::<Vec<_>>();
            let own = servers[group].iter().map(id).collect::<Vec<_>>();
            assert!(
                !peered.is_empty() && peered.iter().all(|peer| own.contains(peer)),
                "reader {group} peers with servers of its group only: {peered:?}"
            );
        }

        // A new record in each group, which every server of the group holds.
        let fresh = [0, 1].map(|group| {
            let first = server(group, 0);
            let record = commit(
                &mut *hosts[first].store(),
                &servers[group][0],
                collection,
                b"new in its group",
            );
            for index in 1..5 {
                hosts[server(group, index)].store().insert(record).unwrap();
            }
            record
        });
        let mut all = hosts.iter_mut().collect::<Vec<_>>();
        advance(&clock, &mut all, until(2 * SWAP + 90)).await;
        for group in 0..2 {
            // Each reached the end of its first draw and drew again: it
            // dialled every server of the other group, and one of them twice,
            // which a failed key never is within one draw.
            let dials = servers[1 - group]
                .iter()
                .map(|other| net.dial_count(id(&readers[group]), id(other)))
                .collect::<Vec<_>>();
            assert!(
                dials.iter().all(|dials| *dials >= 1) && dials.iter().any(|dials| *dials >= 2),
                "reader {group} dialled the other group's servers {dials:?} times"
            );
            assert!(holds(&mut hosts[group], fresh[group]));
            assert!(!holds(&mut hosts[group], fresh[1 - group]));
        }

        for a in &groups[0] {
            for b in &groups[1] {
                net.heal(*a, *b);
            }
        }
        // A swap tries the candidates left in its draw. One that begins at
        // the draw's last, with the unreachable root, merges nothing.
        let healed = clock::mono_now();
        let merged = |hosts: &mut [Peer<MemoryRepo>]| {
            (0..2).all(|group| holds(&mut hosts[group], fresh[1 - group]))
        };
        while !merged(&mut hosts) {
            assert!(
                clock::mono_now().duration_since(healed) < Duration::from_secs(6 * SWAP),
                "the groups did not merge within six swap intervals"
            );
            let mut all = hosts.iter_mut().collect::<Vec<_>>();
            advance(&clock, &mut all, 10).await;
        }
        for group in 0..2 {
            let others = &groups[1 - group];
            assert!(
                peerings(&hosts[group])
                    .iter()
                    .any(|peering| peering.peered && others.contains(&peering.peer)),
                "reader {group} peers with nobody of the other group"
            );
        }
    }));
}

/// JP's two-phase content bootstrap (2026-10-06) through whole hosts. A has
/// no route at all; its pile holds an Open collection whose descriptor names
/// B as its one ML-DSA-44 root, which makes B its one candidate (phase 1).
/// (B also signed a record A holds, but a v5 record names B's Ed25519 key,
/// which is no host's id.) The connection to B
/// puts B in A's routing table (phase 2), so the provider lookup of A's next
/// draw has a contact, and through B it finds C: a provider of the
/// collection that nothing in A's pile names. C reached B the same way,
/// through the root its own pile names, and published to B.
#[test]
fn a_host_with_no_routes_finds_a_provider_through_the_root_its_pile_names() {
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(tokio::task::LocalSet::new().run_until(async {
        let net = SimNet::new(0x9EE7_1006, SimConfig::default());
        let [a_key, b_key, c_key] = [103, 104, 105].map(key);
        let [a_id, b_id, c_id] =
            [&a_key, &b_key, &c_key].map(|key| triblespace_net::transport::sim::peer_id(&key));
        // B is the one root the descriptor names: a v5 record B signed
        // names B's Ed25519 key, which is no host's id.
        let policy = CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open);
        let writers = [&b_key];
        let mut b_pile = Pile::new(b_key.clone(), policy.clone(), &[], &writers);
        let collection = b_pile.collection;
        let record = commit(&mut b_pile.store, &b_key, collection, b"B's");
        let mut a_pile = Pile::new(a_key.clone(), policy.clone(), &[], &writers);
        let mut c_pile = Pile::new(c_key.clone(), policy, &[], &writers);
        for pile in [&mut a_pile, &mut c_pile] {
            pile.store.insert(record).unwrap();
        }
        for pile in [&mut a_pile, &mut b_pile, &mut c_pile] {
            select(pile);
        }
        let mut b = bring_up(&net, &b_key, b_pile.store);
        let mut c = bring_up_with_publication_budget(&net, &c_key, c_pile.store, None);
        b.activate_collection(collection);
        c.activate_collection(collection);
        advance(&clock, &mut [&mut b, &mut c], 120).await;
        assert!(
            c.health().publication.acknowledged != 0,
            "C published to B: {:?}",
            c.health().publication
        );

        let mut a = bring_up(&net, &a_key, a_pile.store);
        a.activate_collection(collection);
        advance(&clock, &mut [&mut a, &mut b, &mut c], 150).await;
        let peered = |with| {
            peerings(&a).iter().any(|peering| {
                peering.peer == with && peering.collection == collection && peering.peered
            })
        };
        assert!(peered(b_id), "{:?}", peerings(&a));
        assert!(peered(c_id), "A found C through B: {:?}", peerings(&a));
        assert!(net.dial_count(a_id, c_id) >= 1);
    }));
}

/// Two hosts of two collections, A and B: `mirror` holds record `m` of each
/// and `peer` record `p` of each. READ is explicitly Open; the mirror is the
/// only ML-DSA-44 READ root, so `peer` finds it to ask, and the mirror's
/// records name `peer` for neither collection. `peer` is a WRITE root of the
/// collections `writes` says (A, B), which names it there.
///
/// Both select from the start. `peer` asks the mirror; the mirror admits it
/// by Open READ and serves it, but its selector does not choose `peer` where
/// its records do not name it. Returns, after the hosts settled, per
/// collection: whether `peer` holds `m` (its pull), whether the mirror's
/// record bag holds `p` (the push), and both sides' peering health.
fn push_and_pull(
    seed: u64,
    keys: (u8, u8),
    writes: (bool, bool),
) -> [(bool, bool, PeeringHealth, PeeringHealth); 2] {
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(tokio::task::LocalSet::new().run_until(async {
        let net = SimNet::new(seed, SimConfig::default());
        let mirror_key = key(keys.0);
        let peer_key = key(keys.1);
        // The v5 policy admits nobody's records but the mirror's, so the
        // admitted views say nothing here: the record bags do.
        let policy = CollectionPolicy::new(
            AdmissionPolicy::Open,
            AdmissionPolicy::direct(mirror_key.verifying_key()),
        );
        let readers = [&mirror_key];
        let mut mirror_pile = Pile::new(mirror_key.clone(), policy.clone(), &readers, &[]);
        let mut peer_pile = Pile::new(peer_key.clone(), policy.clone(), &readers, &[]);
        let mut collections = Vec::new();
        for (name, writes) in [("push-a", writes.0), ("push-b", writes.1)] {
            let writers: &[&SigningKey] = if writes { &[&peer_key] } else { &[] };
            let a = roots::hold(&mut mirror_pile.store, name, policy.clone(), &readers, writers);
            let b = roots::hold(&mut peer_pile.store, name, policy.clone(), &readers, writers);
            assert_eq!(a, b);
            collections.push(a);
        }
        let mut records = Vec::new();
        for &collection in &collections {
            let m = commit(&mut mirror_pile.store, &mirror_key, collection, b"the mirror's");
            let p = commit(&mut peer_pile.store, &peer_key, collection, b"the peer's");
            records.push((m, p));
            for pile in [&mut mirror_pile, &mut peer_pile] {
                write_sync_selection(&mut pile.store, pile.config, &pile.key, collection, true)
                    .unwrap();
            }
        }
        let (mirror_id, peer_id) = (
            triblespace_net::transport::sim::peer_id(&mirror_key),
            triblespace_net::transport::sim::peer_id(&peer_key),
        );
        let mut mirror = bring_up(&net, &mirror_key, mirror_pile.store);
        let mut peer = bring_up(&net, &peer_key, peer_pile.store);
        for &collection in &collections {
            mirror.activate_collection(collection);
            peer.activate_collection(collection);
        }
        advance(&clock, &mut [&mut mirror, &mut peer], 60).await;
        let find = |peer: &Peer<MemoryRepo>, other, collection| {
            peerings(peer)
                .into_iter()
                .find(|p| p.collection == collection && p.peer == other)
                .unwrap_or_else(|| panic!("no peering for {collection:?}: {:?}", peerings(peer)))
        };
        let mut out = Vec::new();
        for (&collection, &(m, p)) in collections.iter().zip(&records) {
            out.push((
                holds(&mut peer, m),
                holds(&mut mirror, p),
                find(&peer, mirror_id, collection),
                find(&mirror, peer_id, collection),
            ));
        }
        out.try_into().unwrap()
    }))
}

/// Controls 1 and 2 of the push WRITE gate: a read-only mirror answers the
/// pull of the peer that asked it, and the asker's push back on the same
/// session, its send flag set, is declined: the mirror admits the peer by
/// Open READ, and its selector never chose it. The mirror's record bag, not
/// only its admitted view, stays without the peer's record.
#[test]
fn a_read_only_peer_pulls_but_its_push_is_declined() {
    for (pulled, pushed, at_peer, at_mirror) in push_and_pull(0x9EE7_2001, (111, 112), (false, false)) {
        assert!(pulled, "the mirror answers the pull: {at_peer:?} {at_mirror:?}");
        assert!(
            !pushed,
            "the read-only peer's push reached the mirror's bag: {at_peer:?} {at_mirror:?}"
        );
        assert!(at_peer.peered && at_peer.receives && !at_peer.sends, "{at_peer:?}");
        assert!(
            at_mirror.peered && !at_mirror.solicited && at_mirror.sends && !at_mirror.receives,
            "{at_mirror:?}"
        );
    }
}

/// Controls 3 and 4: a peer that may WRITE A pushes A to the mirror, and the
/// same peer, READ-only on B, has its push of B declined on the same
/// connection.
#[test]
fn a_writers_push_lands_only_in_the_collection_it_may_write() {
    let [a, b] = push_and_pull(0x9EE7_2002, (113, 114), (true, false));
    let (pulled, pushed, at_peer, at_mirror) = a;
    assert!(pulled && pushed, "A both ways: {at_peer:?} {at_mirror:?}");
    assert!(at_peer.sends && at_peer.receives, "{at_peer:?}");
    assert!(at_mirror.sends && at_mirror.receives, "{at_mirror:?}");
    let (pulled, pushed, at_peer, at_mirror) = b;
    assert!(pulled, "B is pulled: {at_peer:?} {at_mirror:?}");
    assert!(!pushed, "WRITE on A opened B: {at_peer:?} {at_mirror:?}");
    assert!(!at_peer.sends && !at_mirror.receives, "{at_peer:?} {at_mirror:?}");
}

/// The automatic invite serves; it does not solicit. `peer` selects first and
/// asks the mirror, which holds the collection without selecting it and
/// refuses. Once the mirror selects, its own selection admits the refused
/// asker and it invites `peer` back: `peer` reads again. The mirror admits
/// `peer` by Open READ, its records do not name it, so its selector never
/// chooses it, and `peer` may not WRITE: its push, its send flag set on the
/// invited peering, stays out of the mirror's record bag.
#[test]
fn an_invited_read_only_asker_pulls_and_its_push_is_declined() {
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(tokio::task::LocalSet::new().run_until(async {
        let net = SimNet::new(0x9EE7_2003, SimConfig::default());
        let mirror_key = key(115);
        let peer_key = key(116);
        let policy = CollectionPolicy::new(
            AdmissionPolicy::Open,
            AdmissionPolicy::direct(mirror_key.verifying_key()),
        );
        let readers = [&mirror_key];
        let mut mirror_pile = Pile::new(mirror_key.clone(), policy.clone(), &readers, &[]);
        let mut peer_pile = Pile::new(peer_key.clone(), policy, &readers, &[]);
        let collection = mirror_pile.collection;
        assert_eq!(peer_pile.collection, collection);
        let m = commit(
            &mut mirror_pile.store,
            &mirror_key,
            collection,
            b"the mirror's",
        );
        let p = commit(&mut peer_pile.store, &peer_key, collection, b"the peer's");
        select(&mut peer_pile);
        let (mirror_id, peer_id) = (
            triblespace_net::transport::sim::peer_id(&mirror_key),
            triblespace_net::transport::sim::peer_id(&peer_key),
        );
        let mirror_config = mirror_pile.config;
        let mut mirror = bring_up(&net, &mirror_key, mirror_pile.store);
        let mut peer = bring_up(&net, &peer_key, peer_pile.store);
        mirror.activate_collection(collection);
        peer.activate_collection(collection);
        // The peer asks; the mirror, not selecting, refuses.
        advance(&clock, &mut [&mut mirror, &mut peer], 5).await;
        assert!(
            peerings(&mirror)
                .iter()
                .any(|p| p.collection == collection && p.peer == peer_id && p.refused_by_me),
            "{:?}",
            peerings(&mirror)
        );
        write_sync_selection(
            &mut *mirror.store(),
            mirror_config,
            &mirror_key,
            collection,
            true,
        )
        .unwrap();
        mirror.refresh();
        advance(&clock, &mut [&mut mirror, &mut peer], 60).await;
        let find = |host: &Peer<MemoryRepo>, other| {
            peerings(host)
                .into_iter()
                .find(|p| p.collection == collection && p.peer == other)
                .unwrap_or_else(|| panic!("no peering: {:?}", peerings(host)))
        };
        let (at_peer, at_mirror) = (find(&peer, mirror_id), find(&mirror, peer_id));
        assert!(
            holds(&mut peer, m),
            "the invite restores the pull: {at_peer:?} {at_mirror:?}"
        );
        assert!(
            !holds(&mut mirror, p),
            "the invited peer's push reached the mirror's bag: {at_peer:?} {at_mirror:?}"
        );
        assert!(
            at_peer.peered && at_peer.receives && !at_peer.sends,
            "{at_peer:?}"
        );
        assert!(
            at_mirror.peered
                && !at_mirror.asked
                && !at_mirror.solicited
                && at_mirror.sends
                && !at_mirror.receives,
            "{at_mirror:?}"
        );
    }));
}


/// Resource control on the pull path (goal a5fcb3bb), after the push-gate lane's
/// measurement: what a source this side chose can make it fetch. The owner,
/// a READ root of C like the reader, keeps adding COMMITs signed by a key C's
/// WRITE policy does not admit, each over its own 4 KiB data blob, beside a
/// few of its own. The reader selects C, peers with the owner on its own and
/// hydrates C in Shallow. Between rounds the link is cut and healed, so every
/// round runs on a new connection with no agreed tree.
///
/// Shallow fetches a record's blobs only once that record is admitted: the
/// owner's own blobs arrive, the inert ones do not, however many records
/// there are (the records themselves are still kept; bounding them is a
/// separate step). When the owner then grants the inert key WRITE, the same
/// hydration fetches every one of them.
#[test]
fn shallow_hydration_fetches_the_blobs_of_admitted_records_only() {
    const ROUNDS: usize = 2;
    const PER_ROUND: usize = 150;
    const OWN_PER_ROUND: usize = 3;
    const BLOB: usize = 4096;
    let _guard = test_guard();
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(tokio::task::LocalSet::new().run_until(async {
        let net = SimNet::new(0x9EE7_B0D7, SimConfig::default());
        let owner_key = key(121);
        let reader_key = key(122);
        let inert = key(123);
        let (mut owner_pile, mut reader_pile) = granted_pair(&owner_key, &reader_key);
        let collection = owner_pile.collection;
        select(&mut owner_pile);
        select(&mut reader_pile);
        let (owner_id, reader_id) = (
            triblespace_net::transport::sim::peer_id(&owner_key),
            triblespace_net::transport::sim::peer_id(&reader_key),
        );
        let mut owner = bring_up(&net, &owner_key, owner_pile.store);
        let mut reader = bring_up(&net, &reader_key, reader_pile.store);
        owner.activate_collection(collection);
        reader.activate_collection(collection);
        reader.set_replication(ReplicationMode::Shallow, [collection]);
        let mut reconciler = triblespace_net::reconcile::Reconciler::with_backoff(
            Duration::from_millis(100),
            Duration::from_secs(1),
        )
        .with_replication(ReplicationMode::Shallow, [collection])
        .with_fetch_budget(Duration::from_secs(2));

        // (records kept, data blobs kept) of what `minted` names.
        let kept = |reader: &mut Peer<MemoryRepo>, minted: &[(CollectionRecord, [u8; 32])]| {
            let snapshot = reader.snapshot().unwrap();
            let records = minted
                .iter()
                .filter(|(record, _)| {
                    snapshot
                        .records()
                        .unwrap()
                        .any(|held| held.unwrap() == *record)
                })
                .count();
            let blobs = minted
                .iter()
                .filter(|(_, data)| {
                    BlobStoreGet::get::<Bytes, UnknownBlob>(
                        &snapshot,
                        triblespace_core::inline::Inline::new(*data),
                    )
                    .is_ok()
                })
                .count();
            (records, blobs)
        };
        // Step the hosts and hydrate until `done`, at most 240 rounds.
        async fn hydrate(
            clock: &Arc<VirtualClock>,
            owner: &mut Peer<MemoryRepo>,
            reader: &mut Peer<MemoryRepo>,
            reconciler: &mut triblespace_net::reconcile::Reconciler,
            mut done: impl FnMut(&mut Peer<MemoryRepo>) -> bool,
        ) {
            for _ in 0..240 {
                advance(clock, &mut [&mut *owner, &mut *reader], 1).await;
                {
                    let mut tick = Box::pin(reconciler.tick(reader));
                    loop {
                        tokio::select! {
                            _ = &mut tick => break,
                            () = SimNet::step(clock, Duration::from_millis(100)) => owner.refresh(),
                        }
                    }
                }
                if done(reader) {
                    return;
                }
            }
        }
        let mint = |owner: &mut Peer<MemoryRepo>, signer: &SigningKey, ordinal: usize| {
            let mut body = vec![0u8; BLOB];
            body[..8].copy_from_slice(&(ordinal as u64).to_le_bytes());
            let mut store = owner.store();
            let data = store
                .put::<UnknownBlob, _>(Bytes::from_source(body))
                .unwrap();
            let record = CollectionRecord::Commit(CollectionCommit::sign(
                signer,
                collection,
                CollectionData::new(data.raw),
                empty_metadata_handle(),
            ));
            store.insert(record).unwrap();
            (record, data.raw)
        };

        let mut minted = Vec::new();
        let mut own = Vec::new();
        for round in 0..ROUNDS {
            for i in 0..PER_ROUND {
                minted.push(mint(&mut owner, &inert, round * PER_ROUND + i));
            }
            for i in 0..OWN_PER_ROUND {
                own.push(mint(&mut owner, &owner_key, 1_000_000 + round * OWN_PER_ROUND + i));
            }
            owner.refresh();
            if round > 0 {
                // A new connection: the agreed trees of the old one are gone.
                net.partition(owner_id, reader_id);
                advance(&clock, &mut [&mut owner, &mut reader], 2).await;
                net.heal(owner_id, reader_id);
            }
            let expected = minted.len();
            let own_expected = own.len();
            hydrate(&clock, &mut owner, &mut reader, &mut reconciler, |reader| {
                kept(reader, &minted).0 == expected && kept(reader, &own) == (own_expected, own_expected)
            })
            .await;
            // A few more ticks, so a late inert fetch would have had its turn.
            hydrate(&clock, &mut owner, &mut reader, &mut reconciler, |_| false).await;
            let snapshot = reader.snapshot().unwrap();
            let admitted = Collection::<SimpleArchive>::open(&snapshot, collection)
                .unwrap()
                .writer_is_admitted(&snapshot, inert.verifying_key())
                .unwrap();
            let (records, blobs) = kept(&mut reader, &minted);
            let own_kept = kept(&mut reader, &own);
            eprintln!(
                "round {round}: owner minted {expected} inert COMMITs and {own_expected} of its own; reader keeps {records} inert records and {blobs} of their data blobs ({} blob bytes), and {own_kept:?} of the owner's; inert writer admitted: {admitted}",
                blobs * BLOB,
            );
            assert_eq!(
                (records, blobs, admitted),
                (expected, 0, false),
                "round {round}: (inert records kept, their data blobs kept, writer admitted); no blob of an unadmitted record may be fetched",
            );
            assert_eq!(
                own_kept,
                (own_expected, own_expected),
                "round {round}: the admitted writer's records and blobs still hydrate",
            );
        }

        // The owner admits the inert key: the same hydration fetches every
        // blob it held back.
        let proof = grant(&owner_key, write_capability(), &inert, collection);
        owner.store().insert_proof(proof).unwrap();
        owner.refresh();
        let total = minted.len();
        hydrate(&clock, &mut owner, &mut reader, &mut reconciler, |reader| {
            kept(reader, &minted) == (total, total)
        })
        .await;
        let snapshot = reader.snapshot().unwrap();
        let admitted = Collection::<SimpleArchive>::open(&snapshot, collection)
            .unwrap()
            .writer_is_admitted(&snapshot, inert.verifying_key())
            .unwrap();
        assert_eq!(
            (kept(&mut reader, &minted), admitted),
            ((total, total), true),
            "after the WRITE grant reaches the reader, every held-back blob is fetched",
        );
    }));
}
