//! Keyed (v6) AUTH evidence acquired over the network, through whole hosts
//! over the deterministic transport.
//!
//! Two kinds of evidence are kept apart throughout:
//!
//! - **locally loaded**: a proof a test inserted into a node's own store
//!   through core's `KeyedProofStore`;
//! - **acquired**: a proof a cold node's store holds only because grant
//!   gossip carried it there. Its key and signature blobs are fetched from
//!   the sender, and the store verifies them again on insertion.
//!
//! A node's admission reads only what its own observation indexed, pinned
//! per collection snapshot. Nothing is consumed per incoming frame, and only
//! `Met` lets a node send.
#![cfg(feature = "sim")]

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use iroh_base::EndpointId;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::IntoBlob;
use triblespace_core::capability::keyed::KeyedCapabilityProof;
use triblespace_core::capability::{CapabilityResource, capability_action, capability_delegate_action};
use triblespace_core::clock::{self, VirtualClock};
use triblespace_core::collection::covered::Covered;
use triblespace_core::collection::descriptor::named_with_policies;
use triblespace_core::collection::selection::{CONFIG_COLLECTION_NAME, write_sync_selection};
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::{
    ACTION_READ, ACTION_WRITE, Collection, CollectionHandle, CollectionStore, CollectionStoreExt,
    private_policy, read_capability, write_capability,
};
use triblespace_core::prelude::entity;
use triblespace_core::repo::memoryrepo::MemoryRepo;
use triblespace_core::repo::pile::PileFile;
use triblespace_core::collection::{HeldRead, HeldStore};
use triblespace_core::repo::{
    BlobChildren, BlobStore, BlobStorePut, CapabilityProofStore, KeyedCommitRead, KeyedCommitStore,
    KeyedProofRead, KeyedProofStore,
    SnapshotSource, StorageFlush, StoreRead, WantStore,
};
use triblespace_core::signing::{Signer, SigningPublicKey, SigningSignature};
use triblespace_core::trible::Fragment;
use triblespace_net::host::{self, PeerConfig};
use triblespace_net::peer::{Peer, Repairing};
use triblespace_net::protocol::TAG_WALK;
use triblespace_net::transport::sim::{Crossed, SimConfig, SimNet, Taps};
use triblespace_net::walk_stream::FRAME_OPEN;
use triblespace_net::transport::{Harness, PeerId, Transport};

/// Seeds each scenario sweeps.
const SEEDS: u64 = 4;

fn key(byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[byte; 32])
}

fn id(key: &SigningKey) -> PeerId {
    triblespace_net::transport::sim::peer_id(key)
}

/// The ML-DSA-44 signer a node's transport identity is: its handle is
/// [`id`], so a keyed grant to it names the node by that handle.
fn pq(key: &SigningKey) -> Signer {
    Signer::ml_dsa_44_from_seed(&key.to_bytes()).unwrap()
}

/// A key that is never a node: a root that stays offline.
fn offline(seed: u8) -> Signer {
    Signer::ml_dsa_44_from_seed(&[seed; 32]).unwrap()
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

fn run(test: impl AsyncFnOnce(Arc<VirtualClock>)) {
    static SERIAL: Mutex<()> = Mutex::new(());
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let clock = virtual_clock();
    clock.reset();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(tokio::task::LocalSet::new().run_until(test(clock)));
}

/// What a test node's store must be to run a host.
trait NodeStore:
    BlobStore
    + CollectionStore
    + CapabilityProofStore
    + KeyedProofStore + KeyedCommitStore
    + WantStore
    + StorageFlush
    + HeldStore
    + Send
    + 'static
where
    Self::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
}

impl<S> NodeStore for S
where
    S: BlobStore
        + CollectionStore
        + CapabilityProofStore
        + KeyedProofStore + KeyedCommitStore
        + WantStore
        + StorageFlush
        + HeldStore
        + Send
        + 'static,
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
}

/// The real storage path, as `trible pile net sync` opens a pile.
type PileStore = Covered<Repairing<PileFile>>;

/// Where a node's store lives.
#[derive(Clone, Copy, Debug)]
enum Backing {
    Memory,
    Pile,
}

/// A fresh store of each kind; a pile keeps its directory alive with it.
trait Fresh: Sized {
    fn fresh(dirs: &mut Vec<tempfile::TempDir>) -> Self;
}

impl Fresh for MemoryRepo {
    fn fresh(_: &mut Vec<tempfile::TempDir>) -> Self {
        MemoryRepo::default()
    }
}

impl Fresh for PileStore {
    fn fresh(dirs: &mut Vec<tempfile::TempDir>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.pile");
        std::fs::File::create(&path).unwrap();
        dirs.push(dir);
        Covered::new(Repairing::new(PileFile::open(&path).unwrap()))
    }
}

/// A host on `harness`. It publishes no provider records and starts with no
/// route, so it reaches only the keys its pile names.
fn bring_up<T: Transport, S: NodeStore>(harness: Harness<T>, key: &SigningKey, store: S) -> Peer<S>
where
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    let (sender, receiver, wiring) = host::wire(EndpointId::from_raw(id(key)), key.verifying_key());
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

/// Step until `done`, for at most `seconds`; how long it took.
async fn until<S: NodeStore>(
    clock: &Arc<VirtualClock>,
    peers: &mut [&mut Peer<S>],
    seconds: u64,
    what: &str,
    mut done: impl FnMut(&mut [&mut Peer<S>]) -> bool,
) -> Duration
where
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    let started = clock::mono_now();
    for _ in 0..seconds * 10 {
        if done(peers) {
            return clock::mono_now().duration_since(started);
        }
        triblespace_net::transport::sim::SimNet::step(clock, Duration::from_millis(100)).await;
        for peer in peers.iter_mut() {
            peer.refresh();
        }
    }
    panic!("no {what} within {seconds} s");
}

async fn advance<S: NodeStore>(clock: &Arc<VirtualClock>, peers: &mut [&mut Peer<S>], seconds: u64)
where
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    for _ in 0..seconds * 10 {
        SimNet::step(clock, Duration::from_millis(100)).await;
        for peer in peers.iter_mut() {
            peer.refresh();
        }
    }
}

/// One node's store and its configuration collection.
struct Node<S> {
    key: SigningKey,
    store: S,
    config: Collection<SimpleArchive>,
}

impl<S: NodeStore + Fresh> Node<S>
where
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    fn new(key: &SigningKey, dirs: &mut Vec<tempfile::TempDir>) -> Self {
        let mut store = S::fresh(dirs);
        let config = store
            .collection(CONFIG_COLLECTION_NAME, private_policy(key.verifying_key()))
            .unwrap();
        Self {
            key: key.clone(),
            store,
            config,
        }
    }

    /// Hold the descriptor (with every blob its bindings attach) and select
    /// it for sync.
    fn hold(&mut self, descriptor: &Fragment) -> CollectionHandle {
        let collection = self
            .store
            .register_collection::<SimpleArchive>(descriptor.clone())
            .unwrap()
            .handle();
        write_sync_selection(&mut self.store, self.config, &self.key, collection, true).unwrap();
        collection
    }

    /// Hold the descriptor without selecting it.
    fn hold_only(&mut self, descriptor: &Fragment) -> CollectionHandle {
        self.store
            .register_collection::<SimpleArchive>(descriptor.clone())
            .unwrap()
            .handle()
    }
}

/// One keyed grant and every blob it references, as its issuer keeps them.
#[derive(Clone)]
struct Share {
    proof: KeyedCapabilityProof,
    keys: Vec<triblespace_core::blob::Blob<SigningPublicKey>>,
    signatures: Vec<triblespace_core::blob::Blob<SigningSignature>>,
    definitions: Vec<triblespace_core::blob::Blob<SimpleArchive>>,
}

impl Share {
    /// `root` grants `definition` over `resource` to `delegate`.
    fn root(
        resource: CollectionHandle,
        root: &Signer,
        definition: triblespace_core::blob::Blob<SimpleArchive>,
        delegate: &Signer,
    ) -> Self {
        let (proof, signature) = KeyedCapabilityProof::new(
            CapabilityResource::from(resource),
            root,
            definition.get_handle(),
            delegate.public_key().get_handle(),
        )
        .unwrap();
        Self {
            proof,
            keys: vec![root.public_key(), delegate.public_key()],
            signatures: vec![signature],
            definitions: vec![definition],
        }
    }

    /// The chain's subject, `signer`, extends it with `definition` to
    /// `delegate`.
    fn then(
        &self,
        signer: &Signer,
        definition: triblespace_core::blob::Blob<SimpleArchive>,
        delegate: &Signer,
    ) -> Self {
        let mut scratch = MemoryRepo::default();
        self.put_into(&mut scratch);
        let (proof, signature) = self
            .proof
            .delegate(
                &scratch.snapshot().unwrap(),
                signer,
                definition.get_handle(),
                delegate.public_key().get_handle(),
            )
            .unwrap();
        let mut next = self.clone();
        next.proof = proof;
        next.keys.push(delegate.public_key());
        next.signatures.push(signature);
        next.definitions.push(definition);
        next
    }

    fn put_into<S: BlobStorePut>(&self, store: &mut S) {
        for key in &self.keys {
            store.put::<SigningPublicKey, _>(key.clone()).unwrap();
        }
        for signature in &self.signatures {
            store.put::<SigningSignature, _>(signature.clone()).unwrap();
        }
        for definition in &self.definitions {
            store.put::<SimpleArchive, _>(definition.clone()).unwrap();
        }
    }

    /// Load the share into `store` locally: its blobs, then the proof.
    fn load<S: BlobStorePut + KeyedProofStore + KeyedCommitStore>(&self, store: &mut S) {
        self.put_into(store);
        store.insert_keyed_proof(&self.proof).unwrap();
    }
}

fn holds_keyed<S: NodeStore>(peer: &mut Peer<S>, collection: CollectionHandle, proof: &KeyedCapabilityProof) -> bool
where
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    peer.snapshot()
        .unwrap()
        .keyed_proofs(CapabilityResource::from(collection))
        .unwrap()
        .contains(proof)
}

fn keyed_count<S: NodeStore>(peer: &mut Peer<S>, collection: CollectionHandle) -> usize
where
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    peer.snapshot()
        .unwrap()
        .keyed_proofs(CapabilityResource::from(collection))
        .unwrap()
        .len()
}

/// Whether `peer` is peered with `other` for `collection` and sends it: its
/// READ admission of `other` was `Met`.
fn sends_to<S: NodeStore>(peer: &Peer<S>, other: PeerId, collection: CollectionHandle) -> bool
where
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    peer.health().peerings.iter().any(|peering| {
        peering.peer == other && peering.collection == collection && peering.peered && peering.sends
    })
}

/// Whether `peer` receives `collection` from `other`.
fn receives_from<S: NodeStore>(peer: &Peer<S>, other: PeerId, collection: CollectionHandle) -> bool
where
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    peer.health().peerings.iter().any(|peering| {
        peering.peer == other && peering.collection == collection && peering.peered && peering.receives
    })
}

/// Core's READ definition: it grants READ; its handle is
/// `read_capability()`.
fn read_definition() -> Fragment {
    entity! { capability_action: ACTION_READ }
}

/// Core's WRITE definition; its handle is `write_capability()`.
fn write_definition() -> Fragment {
    entity! { capability_action: ACTION_WRITE }
}

/// A definition that delegates READ onward and grants nothing itself.
fn delegates_read() -> triblespace_core::blob::Blob<SimpleArchive> {
    entity! { capability_delegate_action: ACTION_READ }
        .facts()
        .clone()
        .to_blob()
}

fn read_def() -> triblespace_core::blob::Blob<SimpleArchive> {
    let blob: triblespace_core::blob::Blob<SimpleArchive> = read_definition().facts().clone().to_blob();
    assert_eq!(blob.get_handle(), read_capability());
    blob
}

fn write_def() -> triblespace_core::blob::Blob<SimpleArchive> {
    let blob: triblespace_core::blob::Blob<SimpleArchive> = write_definition().facts().clone().to_blob();
    assert_eq!(blob.get_handle(), write_capability());
    blob
}

/// The delegated multi-root fixture.
///
/// C's READ has two ML-DSA-44 quorum alternatives:
/// - a 2-of-3 binding over three roots X1, X2, X3 that are never online;
/// - a 1-of-2 binding over the two custodian nodes P and R, so each admits
///   the other as a root.
///
/// The subject S holds two delegated shares, X1 -> M1 -> S and
/// X2 -> M2 -> S, each through an intermediate that may only delegate READ.
/// S is no root: its authority is those two shares alone, which meet the
/// 2-of-3 binding. T holds only X1 -> M1 -> T, one share, which meets
/// nothing. A share X1 -> M1 -> S over another collection D (same roots)
/// says nothing about C.
///
/// P holds every share, loaded locally. R holds C's descriptor and selects
/// it, but no share: it is the cold receiver. S and T select C and ask both
/// custodians. In three phases:
///
/// 1. P is cut off from everyone. S and T ask R, and R refuses both while
///    no node it can reach holds any evidence (`Unmet`).
/// 2. P–R heals; P stays cut off from S and T, so P -> R is the only path
///    into R (S and T can only learn from R). Grant gossip carries the shares to R: they are observed in R's own
///    store (their key and signature blobs fetched from P and verified again
///    on insertion), and R sends C to S only once they are there.
/// 3. Everything heals. P, deciding on locally loaded evidence, sends C to
///    S. Neither custodian ever sends C to T, though T's single share
///    reached R (insufficient shares stay `Unmet`). The share over D never
///    reaches R, which takes no part in D.
async fn delegated_shares_are_acquired_by_a_cold_receiver<S: NodeStore + Fresh>(
    clock: Arc<VirtualClock>,
    seed: u64,
    backing: Backing,
) where
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    let net = SimNet::new(0x6B65_7900 ^ seed, SimConfig::default());
    let mut dirs = Vec::new();
    let [p, r, s, t] = [0x51, 0x52, 0x53, 0x54].map(key);
    let (x1, x2, x3, m1, m2) = (offline(0x61), offline(0x62), offline(0x63), offline(0x64), offline(0x65));
    let read_roots = quorum_binding(
        read_definition(),
        [x1.public_key(), x2.public_key(), x3.public_key()],
        2,
    )
    .unwrap();
    let custodians =
        quorum_binding(read_definition(), [pq(&p).public_key(), pq(&r).public_key()], 1).unwrap();
    let writers = quorum_binding(write_definition(), [pq(&p).public_key()], 1).unwrap();
    let descriptor =
        named_with_policies::<SimpleArchive>("keyed", read_roots.clone() + custodians + writers);
    let other = named_with_policies::<SimpleArchive>("beside", read_roots);

    let mut nodes: Vec<Node<S>> =
        [&p, &r, &s, &t].iter().map(|key| Node::new(key, &mut dirs)).collect();
    let collection = nodes[0].hold(&descriptor);
    let beside = nodes[0].hold_only(&other);
    for node in &mut nodes[1..] {
        assert_eq!(node.hold(&descriptor), collection);
    }
    assert_ne!(beside, collection);

    let via_m1 = Share::root(collection, &x1, delegates_read(), &m1);
    let via_m2 = Share::root(collection, &x2, delegates_read(), &m2);
    let s_first = via_m1.then(&m1, read_def(), &pq(&s));
    let s_second = via_m2.then(&m2, read_def(), &pq(&s));
    let t_only = via_m1.then(&m1, read_def(), &pq(&t));
    let elsewhere = Share::root(beside, &x1, delegates_read(), &m1).then(&m1, read_def(), &pq(&s));
    // Locally loaded at P, and only there.
    for share in [&s_first, &s_second, &t_only, &elsewhere] {
        share.load(&mut nodes[0].store);
    }

    let (p_id, r_id, s_id, t_id) = (id(&p), id(&r), id(&s), id(&t));
    for other in [r_id, s_id, t_id] {
        net.partition(p_id, other);
    }
    let mut stores = nodes.into_iter().map(|node| node.store);
    let mut ph = bring_up(net.join(&p), &p, stores.next().unwrap());
    let mut rh = bring_up(net.join(&r), &r, stores.next().unwrap());
    let mut sh = bring_up(net.join(&s), &s, stores.next().unwrap());
    let mut th = bring_up(net.join(&t), &t, stores.next().unwrap());
    for host in [&mut ph, &mut rh, &mut sh, &mut th] {
        host.activate_collection(collection);
    }
    assert_eq!(keyed_count(&mut ph, collection), 3, "P's locally loaded shares over C");
    for host in [&mut rh, &mut sh, &mut th] {
        assert_eq!(keyed_count(host, collection), 0, "only P holds evidence");
    }

    // 1. R refuses S and T while no evidence is reachable.
    let refused = |peer: &Peer<S>, other: PeerId| {
        peer.health().peerings.iter().any(|peering| {
            peering.peer == other && peering.collection == collection && peering.refused_by_me
        })
    };
    until(&clock, &mut [&mut ph, &mut rh, &mut sh, &mut th], 120, "R refusing S and T", |hosts| {
        refused(hosts[1], s_id) && refused(hosts[1], t_id)
    })
    .await;
    assert_eq!(keyed_count(&mut rh, collection), 0, "{backing:?} seed {seed}: R is still cold");
    assert!(!sends_to(&rh, s_id, collection), "{backing:?} seed {seed}: Unmet sends nothing");

    // 2. Only P -> R can carry the shares.
    net.heal(p_id, r_id);
    let healed = clock::mono_now();
    let mut acquired = None;
    until(&clock, &mut [&mut ph, &mut rh, &mut sh, &mut th], 180, "R sending C to S", |hosts| {
        let held = holds_keyed(hosts[1], collection, &s_first.proof)
            && holds_keyed(hosts[1], collection, &s_second.proof);
        if held && acquired.is_none() {
            acquired = Some(clock::mono_now().duration_since(healed));
        }
        let sends = sends_to(hosts[1], s_id, collection);
        assert!(
            held || !sends,
            "{backing:?} seed {seed}: R sent C to S before S's shares were in its store"
        );
        sends
    })
    .await;
    let admitted = clock::mono_now().duration_since(healed);
    println!(
        "{backing:?} seed {seed}: after P-R healed, R held S's acquired shares at {acquired:?} \
         and sent C to S at {admitted:?}"
    );
    assert!(acquired.is_some());
    // S and T reach P only through R, so whatever keyed proof either holds
    // came from R: R's own came from P.
    for held in [&mut sh, &mut th].map(|host| {
        host.snapshot().unwrap().keyed_proofs(CapabilityResource::from(collection)).unwrap()
    }) {
        for proof in held {
            assert!(holds_keyed(&mut rh, collection, &proof), "only R can have relayed it");
        }
    }

    // 3. Everything heals; the controls.
    net.heal(p_id, s_id);
    net.heal(p_id, t_id);
    until(&clock, &mut [&mut ph, &mut rh, &mut sh, &mut th], 180, "P sending C to S", |hosts| {
        sends_to(hosts[0], s_id, collection)
    })
    .await;
    advance(&clock, &mut [&mut ph, &mut rh, &mut sh, &mut th], 30).await;
    assert!(
        holds_keyed(&mut rh, collection, &t_only.proof),
        "{backing:?} seed {seed}: T's single share reached R too"
    );
    assert!(!sends_to(&ph, t_id, collection), "P never sends C to T on one share");
    assert!(!sends_to(&rh, t_id, collection), "R never sends C to T on one share");
    assert_eq!(keyed_count(&mut rh, beside), 0, "the share over D never reached R");
    assert!(holds_keyed(&mut ph, beside, &elsewhere.proof), "positive control: P holds it");
    assert!(receives_from(&sh, r_id, collection), "S receives C from R");
    assert!(
        sends_to(&ph, r_id, collection) && sends_to(&rh, p_id, collection),
        "the custodians admit each other as roots"
    );
    drop(dirs);
}

#[test]
fn delegated_shares_are_acquired_by_a_cold_receiver_in_memory() {
    for seed in 0..SEEDS {
        run(async |clock| {
            delegated_shares_are_acquired_by_a_cold_receiver::<MemoryRepo>(clock, seed, Backing::Memory).await
        });
    }
}

#[test]
fn delegated_shares_are_acquired_by_a_cold_receiver_on_a_pile() {
    for seed in 0..SEEDS {
        run(async |clock| {
            delegated_shares_are_acquired_by_a_cold_receiver::<PileStore>(clock, seed, Backing::Pile).await
        });
    }
}


/// Walk OPEN component bytes, as the tap classifies them.
const WALK_COMMIT: u8 = 0;
const WALK_AUTHORIZATION: u8 = 1;
const WALK_DERIVE: u8 = 3;

/// Grant walk OPENs over `resource` between the tapped host and `peer`,
/// either way, since the `from`-th frame.
fn grant_opens(taps: &Taps, from: usize, peer: PeerId, resource: CollectionHandle) -> usize {
    taps.since(from, peer, TAG_WALK)
        .iter()
        .filter(|crossed| {
            crossed.kind == FRAME_OPEN
                && crossed.walk_kind == Some(WALK_AUTHORIZATION)
                && crossed.walk_resource == Some(resource.raw)
        })
        .count()
}

/// Record walk OPENs (Commit or Derive) that crossed the tap, to any peer,
/// between its `from`-th and `to`-th frames.
fn record_opens_between(taps: &Taps, from: usize, to: usize) -> usize {
    taps.crossed()[from..to]
        .iter()
        .filter(|crossed: &&Crossed| {
            crossed.tag == TAG_WALK
                && crossed.kind == FRAME_OPEN
                && matches!(crossed.walk_kind, Some(WALK_COMMIT | WALK_DERIVE))
        })
        .count()
}

/// The keyed twin of `sim_grant_gossip`'s
/// `a_late_write_grant_reaches_the_readers_of_a_closed_collection`, the
/// representative of that file's failures in the named baseline. The
/// topology, timing bounds and assertions are that case's; only the
/// evidence changes. W is the one root of C's ML-DSA-44 READ and WRITE
/// quorum bindings (1-of-1) instead of a direct Ed25519 policy, and every
/// grant is a keyed proof W signs to a node's transport key handle instead
/// of a v5 proof to its Ed25519 key.
///
/// S is a server holding READ and WRITE; R1 and R2 read C and reach W only
/// through S (W–R1, W–R2 and R1–R2 are partitioned). The positive control
/// is the path itself: each reader is peered with S and receives C. After
/// they stay quiet, W signs a keyed WRITE grant to X, who is never online.
/// R1 and R2 hold it within five virtual seconds, no record walk opens on S
/// meanwhile, and each hop carries exactly one grant walk over C.
///
/// If this passes where the v5 case fails at its positive control, that
/// failure is attributed to the evidence: v5 grants name Ed25519 keys, which
/// the transport's key handles never are, so admission had no keyed
/// evidence to decide on.
#[test]
fn a_late_keyed_write_grant_reaches_the_readers_of_a_closed_collection() {
    for seed in 0..8 {
        run(async |clock| {
            let net = SimNet::new(0x6A47_0100 ^ seed, SimConfig::default());
            let mut dirs = Vec::new();
            let [w, s, r1, r2, x] = [0x31, 0x32, 0x33, 0x34, 0x35].map(key);
            let wq = pq(&w);
            let reads = quorum_binding(read_definition(), [wq.public_key()], 1).unwrap();
            let writes = quorum_binding(write_definition(), [wq.public_key()], 1).unwrap();
            let descriptor = named_with_policies::<SimpleArchive>("late", reads + writes);
            let mut piles: Vec<Node<MemoryRepo>> =
                [&w, &s, &r1, &r2].iter().map(|key| Node::new(key, &mut dirs)).collect();
            let collection = piles[0].hold(&descriptor);
            for pile in &mut piles[1..] {
                assert_eq!(pile.hold(&descriptor), collection);
            }
            let initial = [
                Share::root(collection, &wq, write_def(), &pq(&s)),
                Share::root(collection, &wq, read_def(), &pq(&s)),
                Share::root(collection, &wq, read_def(), &pq(&r1)),
                Share::root(collection, &wq, read_def(), &pq(&r2)),
            ];
            for pile in &mut piles {
                for share in &initial {
                    share.load(&mut pile.store);
                }
            }
            for (a, b) in [(&w, &r1), (&w, &r2), (&r1, &r2)] {
                net.partition(id(a), id(b));
            }
            let mut stores = piles.into_iter().map(|pile| pile.store);
            let (s_harness, taps) = net.tap(&s);
            let mut wh = bring_up(net.join(&w), &w, stores.next().unwrap());
            let mut sh = bring_up(s_harness, &s, stores.next().unwrap());
            let mut r1h = bring_up(net.join(&r1), &r1, stores.next().unwrap());
            let mut r2h = bring_up(net.join(&r2), &r2, stores.next().unwrap());
            for host in [&mut wh, &mut sh, &mut r1h, &mut r2h] {
                host.activate_collection(collection);
            }
            let (w_id, s_id, r1_id, r2_id) = (id(&w), id(&s), id(&r1), id(&r2));
            // Positive control: the path exists before the late grant.
            until(
                &clock,
                &mut [&mut wh, &mut sh, &mut r1h, &mut r2h],
                60,
                "the readers peered through S",
                |hosts| {
                    receives_from(hosts[1], w_id, collection)
                        && receives_from(hosts[2], s_id, collection)
                        && receives_from(hosts[3], s_id, collection)
                },
            )
            .await;
            advance(&clock, &mut [&mut wh, &mut sh, &mut r1h, &mut r2h], 200).await;

            let from = taps.len();
            let late = Share::root(collection, &wq, write_def(), &pq(&x));
            late.load(&mut *wh.store());
            wh.refresh();
            let reached = until(
                &clock,
                &mut [&mut wh, &mut sh, &mut r1h, &mut r2h],
                20,
                "the late keyed WRITE grant at both readers",
                |hosts| {
                    holds_keyed(hosts[2], collection, &late.proof)
                        && holds_keyed(hosts[3], collection, &late.proof)
                },
            )
            .await;
            let to = taps.len();
            assert!(holds_keyed(&mut sh, collection, &late.proof));
            assert_eq!(
                record_opens_between(&taps, from, to),
                0,
                "seed {seed}: the grant opened a record walk at S"
            );
            println!("late keyed WRITE grant (seed {seed}): at both readers after {reached:?}");
            assert!(reached <= Duration::from_secs(5), "{reached:?}");
            advance(&clock, &mut [&mut wh, &mut sh, &mut r1h, &mut r2h], 5).await;
            for hop in [w_id, r1_id, r2_id] {
                assert_eq!(
                    grant_opens(&taps, from, hop, collection),
                    1,
                    "seed {seed}: grant walks over C on one hop"
                );
            }
            drop(dirs);
        });
    }
}
