//! Two ordinary hosts, actual walk drivers, actual Lander/Serving publication.
//! Unlike the focused scripted-driver tests, no landing receipt is synthesized.
#![cfg(feature = "sim")]

mod roots;

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anybytes::Bytes;
use ed25519_dalek::SigningKey;
use iroh_base::EndpointId;
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::capability::{CapabilityProof, CapabilityResource};
use triblespace_core::clock::{self, VirtualClock};
use triblespace_core::collection::selection::{CONFIG_COLLECTION_NAME, write_sync_selection};
use triblespace_core::collection::{
    AdmissionPolicy, Collection, CollectionCommit, CollectionData, CollectionHandle, CollectionPolicy,
    CollectionRead, CollectionRecord, CollectionStore, CollectionStoreExt, empty_metadata_handle,
    private_policy, write_capability,
};
use triblespace_core::inline::Inline;
use triblespace_core::repo::memoryrepo::MemoryRepo;
use triblespace_core::repo::{
    BlobStoreList, BlobStorePut, CapabilityProofRead, CapabilityProofStore, SnapshotSource,
};
use triblespace_net::host::{self, PeerConfig};
use triblespace_net::peer::Peer;
use triblespace_net::protocol::TAG_WALK;
use triblespace_net::reconcile::ReplicationMode;
use triblespace_net::transport::sim::{Crossed, SimConfig, SimNet, Taps};
use triblespace_net::transport::{Harness, Transport};
use triblespace_net::walk_stream::{
    FRAME_DONE, FRAME_LANDED, FRAME_OPEN, FRAME_RIBLT_CELL, FRAME_RIBLT_ROOT, FRAME_SUBTREE,
    FRAME_VALUE, FRAME_VALUE_REQUEST,
};

fn key(byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[byte; 32])
}

fn run(test: impl AsyncFnOnce(Arc<VirtualClock>)) {
    static SERIAL: Mutex<()> = Mutex::new(());
    static CLOCK: OnceLock<Arc<VirtualClock>> = OnceLock::new();
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let clock = CLOCK
        .get_or_init(|| {
            let clock =
                VirtualClock::new(hifitime::Epoch::from_gregorian_utc_at_midnight(2026, 1, 1));
            clock::install_virtual(clock.clone()).unwrap();
            clock
        })
        .clone();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(tokio::task::LocalSet::new().run_until(test(clock)));
}

/// Hold and select the collection anyone may read and `writers` write: their
/// v5 keys admit their records, and their ML-DSA-44 keys are its WRITE
/// roots, which is how the hosts find each other.
fn selected(
    store: &mut MemoryRepo,
    signer: &SigningKey,
    writers: &[&SigningKey],
) -> CollectionHandle {
    let policy = CollectionPolicy::new(
        AdmissionPolicy::Open,
        AdmissionPolicy::quorum(writers.iter().map(|key| key.verifying_key()), 1, None).unwrap(),
    );
    let collection = roots::hold(store, "cached-riblt-two-hosts", policy, &[], writers);
    let config = store
        .collection(
            CONFIG_COLLECTION_NAME,
            private_policy(signer.verifying_key()),
        )
        .unwrap();
    write_sync_selection(store, config, signer, collection, true).unwrap();
    collection
}

fn commit(
    store: &mut MemoryRepo,
    signer: &SigningKey,
    collection: CollectionHandle,
    number: u64,
) -> [u8; 32] {
    let mut bytes = triblespace_net::transport::sim::peer_id(&signer).to_vec();
    bytes.extend_from_slice(&number.to_be_bytes());
    let data = store
        .put::<UnknownBlob, _>(Bytes::from_source(bytes))
        .unwrap();
    store
        .insert(CollectionRecord::Commit(CollectionCommit::sign(
            signer,
            collection,
            CollectionData::new(data.raw),
            empty_metadata_handle(),
        )))
        .unwrap();
    data.raw
}

fn grant(store: &mut MemoryRepo, signer: &SigningKey, collection: CollectionHandle, delegate: u8) {
    store
        .insert_proof(CapabilityProof::new(
            CapabilityResource::from(collection),
            signer,
            write_capability(),
            key(delegate).verifying_key(),
        ))
        .unwrap();
}

fn host<T: Transport>(
    harness: Harness<T>,
    signer: &SigningKey,
    store: MemoryRepo,
) -> Peer<MemoryRepo> {
    let (sender, receiver, wiring) =
        host::wire(EndpointId::from_raw(triblespace_net::transport::sim::peer_id(signer)), signer.verifying_key());
    tokio::task::spawn_local(host::run_host(
        harness,
        PeerConfig {
            daemon: None,
            provider_publication_budget: Some(0),
            bind: None,
            handle_directory: None,
            relays: Vec::new(),
        },
        wiring,
    ));
    Peer::with_wiring(store, sender, receiver)
}

fn records(peer: &mut Peer<MemoryRepo>, collection: CollectionHandle) -> usize {
    peer.store()
        .snapshot()
        .unwrap()
        .records()
        .unwrap()
        .filter(|record| record.as_ref().unwrap().collection() == collection)
        .count()
}

fn proofs(peer: &mut Peer<MemoryRepo>) -> usize {
    peer.store().snapshot().unwrap().proofs().unwrap().count()
}

fn holds(peer: &mut Peer<MemoryRepo>, handles: &[[u8; 32]]) -> bool {
    let snapshot = peer.store().snapshot().unwrap();
    handles.iter().all(|handle| {
        snapshot
            .contains_blob(Inline::<
                triblespace_core::inline::encodings::hash::Handle<UnknownBlob>,
            >::new(*handle))
            .unwrap()
    })
}

async fn until(clock: &VirtualClock, seconds: u64, mut ready: impl FnMut() -> bool) {
    for _ in 0..seconds * 10 {
        if ready() {
            return;
        }
        // No Peer::refresh here: remote insertion/publication belongs to the
        // production landing task, and external appends to its reobserver.
        SimNet::step(clock, Duration::from_millis(100)).await;
    }
    panic!("two actual hosts did not converge within {seconds} virtual seconds");
}

/// The peer confirmed `record_count` records of C, and listed this side's
/// root of C's grants, holding `proof_count` of them.
fn confirmed(
    peer: &Peer<MemoryRepo>,
    other: [u8; 32],
    collection: CollectionHandle,
    record_count: u64,
    proof_count: u64,
) -> bool {
    let health = peer.health();
    let grants_agree = health
        .grants
        .iter()
        .find(|item| item.resource == collection)
        .is_some_and(|item| {
            item.local.leaf_count() == proof_count
                && item
                    .peers
                    .iter()
                    .any(|listing| listing.peer == other && listing.listed == Some(item.local))
        });
    grants_agree
        && health
            .collections
            .iter()
            .find(|item| item.collection == collection)
            .and_then(|item| item.peers.iter().find(|item| item.peer == other))
            .is_some_and(|item| {
                item.confirmed
                    .commits
                    .zip(item.confirmed.derives)
                    .is_some_and(|(commits, derives)| {
                        commits.leaf_count() + derives.leaf_count() == record_count
                    })
                    && item.pushes.last_ok
                    && item.receives.last_ok
            })
}

/// Walk frames outside grant walks: those are Prefix only, whatever the
/// host's preference (grants gossip by participation).
fn component_frames(taps: &Taps, from: usize, other: [u8; 32]) -> Vec<Crossed> {
    let frames = taps.since(from, other, TAG_WALK);
    let grant_streams: Vec<u64> = frames
        .iter()
        .filter(|frame| frame.walk_kind == Some(1))
        .map(|frame| frame.stream)
        .collect();
    frames
        .into_iter()
        .filter(|frame| !grant_streams.contains(&frame.stream))
        .collect()
}

/// Whether a grant walk crossed, as Prefix.
fn grant_walk_crossed(taps: &Taps, from: usize, other: [u8; 32]) -> bool {
    let frames = taps.since(from, other, TAG_WALK);
    frames
        .iter()
        .filter(|frame| frame.walk_kind == Some(1))
        .any(|opened| {
            frames
                .iter()
                .any(|frame| frame.stream == opened.stream && frame.kind == FRAME_SUBTREE)
        })
}

fn walk_counts(taps: &Taps, from: usize, other: [u8; 32]) -> (usize, usize, usize, usize) {
    let frames = component_frames(taps, from, other);
    let count = |kind| frames.iter().filter(|frame| frame.kind == kind).count();
    (
        count(FRAME_RIBLT_ROOT),
        count(FRAME_RIBLT_CELL),
        count(FRAME_VALUE),
        count(FRAME_VALUE_REQUEST),
    )
}

// The tap observes framed discovery, not FIN. Actual landing and directional
// completion are checked separately by `holds` and `confirmed` above.
fn cached_references_crossed(taps: &Taps, from: usize, other: [u8; 32]) -> bool {
    let frames = taps.since(from, other, TAG_WALK);
    frames
        .iter()
        .filter(|frame| frame.walk_kind == Some(2))
        .any(|opened| {
            let stream: Vec<_> = frames
                .iter()
                .filter(|frame| frame.stream == opened.stream)
                .collect();
            stream.iter().any(|frame| frame.kind == FRAME_RIBLT_CELL)
                && [true, false].into_iter().all(|sent| {
                    stream.iter().any(|frame| {
                        frame.sent == sent && frame.kind == FRAME_RIBLT_ROOT
                    })
                })
        })
}

#[test]
fn cached_riblt_two_hosts_land_records_auth_and_held_blobs_then_reconnect() {
    run(async |clock| {
        let net = SimNet::new(0xCACE_0031, SimConfig::default());
        let (a_key, b_key) = (key(171), key(172));
        let (a_id, b_id) = (
            triblespace_net::transport::sim::peer_id(&a_key),
            triblespace_net::transport::sim::peer_id(&b_key),
        );
        let mut a_store = MemoryRepo::default();
        let mut b_store = MemoryRepo::default();
        let collection = selected(&mut a_store, &a_key, &[&a_key, &b_key]);
        assert_eq!(
            selected(&mut b_store, &b_key, &[&a_key, &b_key]),
            collection
        );
        let mut handles = Vec::new();
        for number in 0..130 {
            handles.push(commit(&mut a_store, &a_key, collection, number));
            handles.push(commit(&mut b_store, &b_key, collection, number));
        }
        grant(&mut a_store, &a_key, collection, 173);
        grant(&mut b_store, &b_key, collection, 174);
        let (a_harness, taps) = net.tap(&a_key);
        let mut a = host(a_harness, &a_key, a_store);
        let mut b = host(net.join(&b_key), &b_key, b_store);
        a.activate_collection(collection);
        b.activate_collection(collection);
        a.set_replication(ReplicationMode::Full, [collection]);
        b.set_replication(ReplicationMode::Full, [collection]);
        until(&clock, 300, || {
            records(&mut a, collection) == 260
                && records(&mut b, collection) == 260
                && proofs(&mut a) == 2
                && proofs(&mut b) == 2
                && holds(&mut a, &handles)
                && holds(&mut b, &handles)
                && confirmed(&a, b_id, collection, 260, 2)
                && confirmed(&b, a_id, collection, 260, 2)
                && cached_references_crossed(&taps, 0, b_id)
        })
        .await;
        let (roots, cells, bodies, requests) = walk_counts(&taps, 0, b_id);
        assert!(
            roots >= 6 && cells > 0,
            "nonempty cached discovery in both directions"
        );
        assert!(bodies >= 260, "actual record bodies must cross");
        assert_eq!(
            requests, 0,
            "honest CachedRiblt must not request eager bodies"
        );
        assert!(
            component_frames(&taps, 0, b_id)
                .iter()
                .all(|frame| !matches!(frame.kind, FRAME_SUBTREE | FRAME_DONE | FRAME_LANDED))
        );
        assert!(grant_walk_crossed(&taps, 0, b_id), "grants cross as Prefix");
        assert!(taps.since(0, b_id, TAG_WALK).iter()
            .filter(|frame| frame.kind == FRAME_RIBLT_ROOT)
            .all(|frame| frame.wire_bytes == 46));

        let initial_dials = net.dial_count(a_id, b_id) + net.dial_count(b_id, a_id);
        net.partition(a_id, b_id);
        SimNet::step(&clock, Duration::from_secs(10)).await;
        handles.push(commit(&mut *a.store(), &a_key, collection, 1000));
        handles.push(commit(&mut *b.store(), &b_key, collection, 2000));
        grant(&mut *a.store(), &a_key, collection, 175);
        // No explicit refresh: the actual lander's reobserver must replace the
        // latest cache from these appended PATCH deltas before the healed walk.
        SimNet::step(&clock, Duration::from_secs(5)).await;
        assert_eq!(records(&mut a, collection), 261);
        assert_eq!(records(&mut b, collection), 261);
        let from = taps.len();
        net.heal(a_id, b_id);
        until(&clock, 300, || {
            records(&mut a, collection) == 262
                && records(&mut b, collection) == 262
                && proofs(&mut a) == 3
                && proofs(&mut b) == 3
                && holds(&mut a, &handles)
                && holds(&mut b, &handles)
                && confirmed(&a, b_id, collection, 262, 3)
                && confirmed(&b, a_id, collection, 262, 3)
                && cached_references_crossed(&taps, from, b_id)
        })
        .await;
        assert!(net.dial_count(a_id, b_id) + net.dial_count(b_id, a_id) > initial_dials);
        let (roots, cells, bodies, requests) = walk_counts(&taps, from, b_id);
        assert!(roots >= 6 && cells > 0 && bodies >= 2);
        assert_eq!(requests, 0);
    });
}

/// Two hosts that each read and write the collection, with no configuration
/// at all: every data walk either of them opens is cached RIBLT, and no
/// Prefix frame crosses outside grant walks.
#[test]
fn two_way_hosts_without_configuration_walk_data_only_as_cached_riblt() {
    run(async |clock| {
        let net = SimNet::new(0xCACE_0032, SimConfig::default());
        let (a_key, b_key) = (key(181), key(182));
        let (a_id, b_id) = (
            triblespace_net::transport::sim::peer_id(&a_key),
            triblespace_net::transport::sim::peer_id(&b_key),
        );
        let mut a_store = MemoryRepo::default();
        let mut b_store = MemoryRepo::default();
        let collection = selected(&mut a_store, &a_key, &[&a_key, &b_key]);
        assert_eq!(
            selected(&mut b_store, &b_key, &[&a_key, &b_key]),
            collection
        );
        commit(&mut a_store, &a_key, collection, 1);
        commit(&mut b_store, &b_key, collection, 2);
        let (harness, taps) = net.tap(&a_key);
        let mut a = host(harness, &a_key, a_store);
        let mut b = host(net.join(&b_key), &b_key, b_store);
        a.activate_collection(collection);
        b.activate_collection(collection);
        until(&clock, 240, || {
            records(&mut a, collection) == 2
                && records(&mut b, collection) == 2
                && confirmed(&a, b_id, collection, 2, 0)
                && confirmed(&b, a_id, collection, 2, 0)
        })
        .await;
        // Periodic walks originate on both hosts: wait until each side has
        // opened data walks, then check every data walk stream.
        until(&clock, 240, || {
            let frames = component_frames(&taps, 0, b_id);
            [true, false].into_iter().all(|sent| {
                frames
                    .iter()
                    .any(|frame| frame.kind == FRAME_OPEN && frame.sent == sent)
            })
        })
        .await;
        let frames = component_frames(&taps, 0, b_id);
        let mut streams: Vec<u64> = frames
            .iter()
            .filter(|frame| frame.kind == FRAME_OPEN)
            .map(|frame| frame.stream)
            .collect();
        streams.sort_unstable();
        streams.dedup();
        assert!(streams.len() >= 2);
        for stream in streams {
            let frames: Vec<_> = frames.iter().filter(|frame| frame.stream == stream).collect();
            assert!(
                frames.iter().all(|frame| !matches!(
                    frame.kind,
                    FRAME_SUBTREE | FRAME_DONE | FRAME_LANDED | FRAME_VALUE_REQUEST
                )),
                "a two-way data walk carries no Prefix frame: {frames:?}"
            );
        }
        let (roots, _, _, requests) = walk_counts(&taps, 0, b_id);
        assert!(roots > 0, "cached discovery ran");
        assert_eq!(requests, 0);
    });
}

/// A read-only mirror that a peer requested supplies valid third-party
/// history over the one-way path. The author is never online: the mirror
/// relays its record, and record admission at the peer is the author's
/// WRITE, not the mirror's. Nobody may WRITE C on `/38`, so only the peer's
/// own request opens a direction: the mirror sends, the peer receives, and
/// data walks are the one-way Prefix offer, for which cached RIBLT is not
/// eligible.
#[test]
fn a_requested_read_only_mirror_supplies_third_party_history_one_way() {
    run(async |clock| {
        let net = SimNet::new(0xCACE_0041, SimConfig::default());
        let (author, mirror_key, peer_key) = (key(191), key(192), key(193));
        let (mirror_id, peer_id) = (
            triblespace_net::transport::sim::peer_id(&mirror_key),
            triblespace_net::transport::sim::peer_id(&peer_key),
        );
        // READ is explicitly Open; WRITE names the author's v5 key alone,
        // which admits its records but nobody's peering on `/38`. The mirror
        // is C's only ML-DSA-44 READ root: the peer finds it to ask, and the
        // mirror finds nobody to ask.
        let policy = CollectionPolicy::new(
            AdmissionPolicy::Open,
            AdmissionPolicy::direct(author.verifying_key()),
        );
        let mut stores = [MemoryRepo::default(), MemoryRepo::default()];
        let mut handles = Vec::new();
        for (store, signer) in stores.iter_mut().zip([&mirror_key, &peer_key]) {
            let collection =
                roots::hold(store, "third-party-one-way", policy.clone(), &[&mirror_key], &[]);
            let config = store
                .collection(
                    CONFIG_COLLECTION_NAME,
                    private_policy(signer.verifying_key()),
                )
                .unwrap();
            write_sync_selection(store, config, signer, collection, true).unwrap();
            handles.push(collection);
        }
        assert_eq!(handles[0], handles[1]);
        let collection = handles[0];
        let [mut mirror_store, peer_store] = stores;
        let authored = commit(&mut mirror_store, &author, collection, 1);
        // The peer holds a record of its own: a records tree it has not
        // published is unknown, not empty, and joins no exchange. Its own
        // record is the peer's, which C's WRITE does not admit, and the
        // mirror never chose the peer: it stays out of the mirror's bag.
        let mut peer_store = peer_store;
        let own = commit(&mut peer_store, &peer_key, collection, 2);
        let (harness, taps) = net.tap(&mirror_key);
        let mut mirror = host(harness, &mirror_key, mirror_store);
        let mut peer = host(net.join(&peer_key), &peer_key, peer_store);
        mirror.activate_collection(collection);
        peer.activate_collection(collection);
        let mut arrived = false;
        for _ in 0..2400 {
            // The record, not its data: the peer does not replicate C in full.
            if records(&mut peer, collection) == 2 {
                arrived = true;
                break;
            }
            SimNet::step(&clock, Duration::from_millis(100)).await;
        }
        assert!(
            arrived,
            "the author's record did not reach the peer: peer {:?} mirror {:?}",
            peer.health().peerings,
            mirror.health().peerings
        );
        peer.refresh();
        let snapshot = peer.snapshot().unwrap();
        let admitted = Collection::<SimpleArchive>::open(&snapshot, collection)
            .unwrap()
            .admitted(&snapshot)
            .unwrap();
        assert!(
            admitted.contains(Inline::new(authored)),
            "the author's record is admitted at the peer"
        );
        let find = |host: &Peer<MemoryRepo>, other| {
            host.health()
                .peerings
                .iter()
                .find(|peering| peering.collection == collection && peering.peer == other)
                .cloned()
                .unwrap_or_else(|| panic!("no peering: {:?}", host.health().peerings))
        };
        let (at_peer, at_mirror) = (find(&peer, mirror_id), find(&mirror, peer_id));
        assert!(
            at_peer.solicited && at_peer.receives && !at_peer.sends,
            "{at_peer:?}"
        );
        assert!(
            !at_mirror.solicited && at_mirror.sends && !at_mirror.receives,
            "{at_mirror:?}"
        );
        let frames = component_frames(&taps, 0, peer_id);
        assert!(
            frames.iter().any(|frame| frame.kind == FRAME_OPEN),
            "a data walk crossed"
        );
        let (roots, cells, _, _) = walk_counts(&taps, 0, peer_id);
        assert_eq!((roots, cells), (0, 0), "no cached RIBLT on the one-way path");
        assert_eq!(records(&mut mirror, collection), 1);
        assert!(!holds(&mut mirror, &[own]), "the peer's data is not pushed either");
    });
}

/// The same read-only mirror delivers the payload too when the peer's pull
/// asks for it: the peer selects C for Shallow replication, so its hydration
/// wants every COMMIT's data, and the mirror, which never chose the peer and
/// replicates C only on demand, serves the author's data blob. Unsolicited
/// writes stay out: the peer's own record and data do not reach the mirror.
#[test]
fn a_requested_read_only_mirror_delivers_the_payload_of_third_party_history() {
    run(async |clock| {
        let net = SimNet::new(0xCACE_0042, SimConfig::default());
        let (author, mirror_key, peer_key) = (key(194), key(195), key(196));
        let (mirror_id, peer_id) = (
            triblespace_net::transport::sim::peer_id(&mirror_key),
            triblespace_net::transport::sim::peer_id(&peer_key),
        );
        let policy = CollectionPolicy::new(
            AdmissionPolicy::Open,
            AdmissionPolicy::direct(author.verifying_key()),
        );
        let mut stores = [MemoryRepo::default(), MemoryRepo::default()];
        let mut handles = Vec::new();
        for (store, signer) in stores.iter_mut().zip([&mirror_key, &peer_key]) {
            let collection =
                roots::hold(store, "third-party-payload", policy.clone(), &[&mirror_key], &[]);
            let config = store
                .collection(
                    CONFIG_COLLECTION_NAME,
                    private_policy(signer.verifying_key()),
                )
                .unwrap();
            write_sync_selection(store, config, signer, collection, true).unwrap();
            handles.push(collection);
        }
        assert_eq!(handles[0], handles[1]);
        let collection = handles[0];
        let [mut mirror_store, mut peer_store] = stores;
        let authored = commit(&mut mirror_store, &author, collection, 1);
        let own = commit(&mut peer_store, &peer_key, collection, 2);
        let mut mirror = host(net.join(&mirror_key), &mirror_key, mirror_store);
        let mut peer = host(net.join(&peer_key), &peer_key, peer_store);
        mirror.activate_collection(collection);
        peer.activate_collection(collection);
        peer.set_replication(ReplicationMode::Shallow, [collection]);
        let mut delivered = false;
        let mut last = None;
        for _ in 0..600 {
            if records(&mut peer, collection) == 2 && holds(&mut peer, &[authored]) {
                delivered = true;
                break;
            }
            let mut pass = Box::pin(peer.reconcile());
            let stats = loop {
                tokio::select! {
                    stats = &mut pass => break stats,
                    () = SimNet::step(&clock, Duration::from_millis(100)) => {}
                }
            };
            drop(pass);
            last = Some(stats);
            SimNet::step(&clock, Duration::from_millis(100)).await;
        }
        assert!(
            delivered,
            "the author's record and data did not both reach the peer: records {} data {} \
             last pass {last:?} peer {:?} mirror {:?}",
            records(&mut peer, collection),
            holds(&mut peer, &[authored]),
            peer.health().peerings,
            mirror.health().peerings
        );
        let expected = {
            let mut bytes = triblespace_net::transport::sim::peer_id(&author).to_vec();
            bytes.extend_from_slice(&1u64.to_be_bytes());
            bytes
        };
        assert_eq!(
            peer.try_local(authored).as_deref(),
            Some(expected.as_slice()),
            "the payload is resident and readable at the peer"
        );
        let find = |host: &Peer<MemoryRepo>, other| {
            host.health()
                .peerings
                .iter()
                .find(|peering| peering.collection == collection && peering.peer == other)
                .cloned()
                .unwrap_or_else(|| panic!("no peering: {:?}", host.health().peerings))
        };
        let (at_peer, at_mirror) = (find(&peer, mirror_id), find(&mirror, peer_id));
        assert!(at_peer.receives && !at_peer.sends, "{at_peer:?}");
        assert!(at_mirror.sends && !at_mirror.receives, "{at_mirror:?}");
        assert_eq!(records(&mut mirror, collection), 1);
        assert!(
            !holds(&mut mirror, &[own]),
            "the peer's unsolicited data stays out of the mirror's raw storage"
        );
    });
}
