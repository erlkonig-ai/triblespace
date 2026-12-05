//! Signed keyed COMMIT claims carried between whole hosts over the
//! deterministic transport, on the store `trible pile net sync` opens
//! (`Covered<Repairing<PileFile>>`).
//!
//! The writer's pile holds the claim, its WRITE proof and every operand; the
//! reader's holds only the collection's descriptor and its selection. The
//! claim crosses on its own walk, the proof by grant gossip, and the payload
//! is hydrated only once the reader's own admission accepted that exact
//! claim. Claims that admission does not accept travel too, structurally,
//! but hydrate nothing of their own.
#![cfg(feature = "sim")]

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anybytes::Bytes;
use ed25519_dalek::SigningKey;
use iroh_base::EndpointId;
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::{Blob, IntoBlob};
use triblespace_core::capability::capability_action;
use triblespace_core::capability::keyed::KeyedCapabilityProof;
use triblespace_core::clock::{self, VirtualClock};
use triblespace_core::collection::covered::Covered;
use triblespace_core::collection::descriptor::named_with_policies;
use triblespace_core::collection::selection::{CONFIG_COLLECTION_NAME, write_sync_selection};
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::{
    ACTION_READ, ACTION_WRITE, Collection, CollectionHandle, CollectionSnapshotExt,
    CollectionStoreExt, CoverageRead, KeyedCommit, private_policy, write_capability,
};
use triblespace_core::inline::Inline;
use triblespace_core::metadata;
use triblespace_core::prelude::{TribleSet, entity};
use triblespace_core::repo::pile::{Pile, PileFile};
use triblespace_core::repo::{
    BlobStoreGet, BlobStorePut, KeyedCommitRead, KeyedCommitStore, KeyedProofStore, SnapshotSource,
    StorageClose,
};
use triblespace_core::signing::{Signer, SigningPublicKey, SigningSignature};
use triblespace_core::trible::Fragment;
use triblespace_net::host::{self, PeerConfig};
use triblespace_net::peer::{Peer, Repairing};
use triblespace_net::reconcile::{Reconciler, ReplicationMode};
use triblespace_net::transport::sim::{SimConfig, SimNet};

/// The real storage path, as `trible pile net sync` opens a pile.
type PileStore = Covered<Repairing<PileFile>>;

fn key(byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[byte; 32])
}

fn id(key: &SigningKey) -> [u8; 32] {
    triblespace_net::transport::sim::peer_id(key)
}

/// The ML-DSA-44 signer a node's transport identity is.
fn pq(key: &SigningKey) -> Signer {
    Signer::ml_dsa_44_from_seed(&key.to_bytes()).unwrap()
}

/// A key that is never a node.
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

fn open(path: &Path) -> PileStore {
    Covered::new(Repairing::new(PileFile::open(path).unwrap()))
}

/// A host for `store` on `net`, first dialling `daemon`.
fn bring_up(
    net: &SimNet,
    key: &SigningKey,
    store: PileStore,
    daemon: Option<[u8; 32]>,
) -> Peer<PileStore> {
    let (sender, receiver, wiring) = host::wire(EndpointId::from_raw(id(key)), key.verifying_key());
    tokio::task::spawn_local(host::run_host(
        net.join(key),
        PeerConfig {
            daemon: daemon.map(|daemon| host::SyncDaemon::endpoint(EndpointId::from_raw(daemon))),
            provider_publication_budget: Some(0),
            bind: None,
            handle_directory: None,
            relays: Vec::new(),
        },
        wiring,
    ));
    Peer::with_wiring(store, sender, receiver)
}

async fn advance(clock: &Arc<VirtualClock>, peers: &mut [&mut Peer<PileStore>], seconds: u64) {
    for _ in 0..seconds * 10 {
        SimNet::step(clock, Duration::from_millis(100)).await;
        for peer in peers.iter_mut() {
            peer.refresh();
        }
    }
}

/// One reconcile pass of `peer`, stepping the net while it runs.
async fn reconcile_once(
    clock: &Arc<VirtualClock>,
    reconciler: &mut Reconciler,
    peer: &mut Peer<PileStore>,
    other: &mut Peer<PileStore>,
) {
    let mut tick = Box::pin(reconciler.tick(peer));
    loop {
        tokio::select! {
            _ = &mut tick => break,
            () = SimNet::step(clock, Duration::from_millis(100)) => other.refresh(),
        }
    }
}

/// A payload of more than one fact and more than one block.
fn payload(label: &str) -> Fragment {
    let mut fragment = entity! { metadata::name: format!("{label} payload") };
    for i in 0..256 {
        fragment += entity! { metadata::name: format!("{label} fact {i:04}") };
    }
    fragment
}

/// The collection both nodes hold: READ is either node (each admits the
/// other as a root), WRITE is one offline root's.
struct Fixture {
    writer: SigningKey,
    reader: SigningKey,
    root: Signer,
    author: Signer,
    descriptor: Fragment,
}

impl Fixture {
    fn new() -> Self {
        let (writer, reader) = (key(0x71), key(0x72));
        let root = offline(0x73);
        let author = offline(0x74);
        let read = quorum_binding(
            entity! { capability_action: ACTION_READ },
            [pq(&writer).public_key(), pq(&reader).public_key()],
            1,
        )
        .unwrap();
        let write = quorum_binding(
            entity! { capability_action: ACTION_WRITE },
            [root.public_key()],
            1,
        )
        .unwrap();
        let descriptor = named_with_policies::<SimpleArchive>("keyed transport", read + write);
        Self {
            writer,
            reader,
            root,
            author,
            descriptor,
        }
    }

    /// The author's WRITE proof from the root, with its signature blob.
    fn proof(
        &self,
        collection: CollectionHandle,
    ) -> (KeyedCapabilityProof, Blob<SigningSignature>) {
        KeyedCapabilityProof::new(
            collection.into(),
            &self.root,
            write_capability(),
            self.author.public_key().get_handle(),
        )
        .unwrap()
    }

    /// A pile at `path` holding the collection's descriptor, selected for
    /// sync by `node`.
    fn pile(&self, path: &Path, node: &SigningKey) -> (Pile, Collection<SimpleArchive>) {
        std::fs::File::create(path).unwrap();
        let mut pile = Pile::open(path).unwrap();
        let config = pile
            .collection(CONFIG_COLLECTION_NAME, private_policy(node.verifying_key()))
            .unwrap();
        let collection = pile
            .register_collection::<SimpleArchive>(self.descriptor.clone())
            .unwrap();
        write_sync_selection(&mut pile, config, node, collection.handle(), true).unwrap();
        (pile, collection)
    }
}

/// What the reader's current snapshot holds of `collection`: its keyed
/// claims as stored, the accepted ones, the unadmitted count and the view.
struct Seen {
    stored: Vec<KeyedCommit>,
    accepted: Vec<KeyedCommit>,
    unadmitted: usize,
    view: TribleSet,
}

fn seen(peer: &mut Peer<PileStore>, collection: Collection<SimpleArchive>) -> Seen {
    peer.refresh();
    let snapshot = peer.snapshot().unwrap();
    let handle = collection.handle();
    let index = snapshot.index(&BTreeSet::from([handle])).unwrap();
    Seen {
        stored: snapshot.keyed_commits(handle).unwrap(),
        accepted: index.accepted_keyed_commits_in(handle).copied().collect(),
        unadmitted: index.unadmitted_keyed_in(handle),
        view: snapshot
            .collection(collection)
            .unwrap()
            .view::<TribleSet>()
            .unwrap(),
    }
}

/// The same, read from a pile reopened cold at `path`.
fn seen_reopened(
    path: &Path,
    collection: Collection<SimpleArchive>,
) -> (Seen, Option<Bytes>, KeyedCommit) {
    let mut store = open(path);
    let snapshot = store.snapshot().unwrap();
    let handle = collection.handle();
    let index = snapshot.index(&BTreeSet::from([handle])).unwrap();
    let accepted: Vec<KeyedCommit> = index.accepted_keyed_commits_in(handle).copied().collect();
    let claim = accepted[0];
    let bytes =
        BlobStoreGet::get::<Bytes, UnknownBlob>(&snapshot, Inline::new(claim.data().raw)).ok();
    let seen = Seen {
        stored: snapshot.keyed_commits(handle).unwrap(),
        accepted,
        unadmitted: index.unadmitted_keyed_in(handle),
        view: snapshot
            .collection(collection)
            .unwrap()
            .view::<TribleSet>()
            .unwrap(),
    };
    drop(index);
    drop(snapshot);
    store.close().unwrap();
    (seen, bytes, claim)
}

fn reconciler(collection: CollectionHandle) -> Reconciler {
    Reconciler::with_backoff(Duration::from_millis(100), Duration::from_secs(1))
        .with_replication(ReplicationMode::Shallow, [collection])
        .with_fetch_budget(Duration::from_secs(2))
}

/// Reconcile the reader until `done`, for at most `rounds` passes.
async fn until(
    clock: &Arc<VirtualClock>,
    reconciler: &mut Reconciler,
    reader: &mut Peer<PileStore>,
    writer: &mut Peer<PileStore>,
    rounds: usize,
    what: &str,
    mut done: impl FnMut(&mut Peer<PileStore>) -> bool,
) {
    for _ in 0..rounds {
        if done(reader) {
            return;
        }
        reconcile_once(clock, reconciler, reader, writer).await;
        advance(clock, &mut [reader, writer], 1).await;
    }
    panic!("no {what} within {rounds} rounds");
}

#[test]
fn a_cold_reader_admits_a_keyed_commit_and_reads_its_payload_byte_for_byte() {
    run(async |clock| {
        let fixture = Fixture::new();
        let dir = tempfile::tempdir().unwrap();
        let (writer_path, reader_path) = (
            dir.path().join("writer.pile"),
            dir.path().join("reader.pile"),
        );

        // The writer: the claim, its proof and every operand, plus the
        // controls -- an unauthorized signer's claim over its own data, and
        // its claim over the accepted data with metadata of its own.
        let (mut pile, collection) = fixture.pile(&writer_path, &fixture.writer);
        let fragment = payload("keyed");
        let expected = fragment.facts().clone();
        let claim = pile
            .commit_keyed(collection, &fixture.author, fragment)
            .unwrap();
        let (proof, signature) = fixture.proof(collection.handle());
        pile.put::<SigningSignature, _>(signature).unwrap();
        pile.insert_keyed_proof(&proof).unwrap();
        let intruder = offline(0x75);
        let elsewhere = pile
            .commit_keyed(collection, &intruder, payload("intruder"))
            .unwrap();
        let foreign_metadata = pile
            .put::<SimpleArchive, _>(
                entity! { metadata::name: "intruder metadata" }
                    .facts()
                    .clone()
                    .to_blob(),
            )
            .unwrap();
        let (sharing, key, sharing_signature) = KeyedCommit::sign(
            &intruder,
            collection.handle(),
            claim.data(),
            foreign_metadata,
        )
        .unwrap();
        pile.put::<SigningPublicKey, _>(key).unwrap();
        pile.put::<SigningSignature, _>(sharing_signature).unwrap();
        pile.insert_keyed_commit(&sharing).unwrap();
        pile.close().unwrap();
        let data: Blob<SimpleArchive> = expected.clone().to_blob();
        assert_eq!(claim.data().raw, data.get_handle().raw);
        assert!(expected.len() > 256);

        // The reader: the descriptor and its selection, nothing else.
        let (pile, reader_collection) = fixture.pile(&reader_path, &fixture.reader);
        assert_eq!(reader_collection.handle(), collection.handle());
        pile.close().unwrap();

        let net = SimNet::new(0x6B63_0001, SimConfig::default());
        let mut writer = bring_up(&net, &fixture.writer, open(&writer_path), None);
        let mut reader = bring_up(
            &net,
            &fixture.reader,
            open(&reader_path),
            Some(id(&fixture.writer)),
        );
        let cold = seen(&mut reader, collection);
        assert!(
            cold.stored.is_empty() && cold.accepted.is_empty(),
            "the reader starts cold"
        );
        assert!(reader.try_local(claim.data().raw).is_none());
        let writer_bytes = writer
            .try_local(claim.data().raw)
            .expect("the writer holds its payload");
        for peer in [&mut writer, &mut reader] {
            peer.activate_collection(collection.handle());
        }

        let mut reconciler = reconciler(collection.handle());
        until(
            &clock,
            &mut reconciler,
            &mut reader,
            &mut writer,
            240,
            "admitted payload",
            |reader| {
                !seen(reader, collection).accepted.is_empty()
                    && reader.try_local(claim.data().raw).is_some()
            },
        )
        .await;
        // Later passes add nothing: a repeated walk retains the claims once.
        for _ in 0..5 {
            reconcile_once(&clock, &mut reconciler, &mut reader, &mut writer).await;
            advance(&clock, &mut [&mut reader, &mut writer], 1).await;
        }

        let now = seen(&mut reader, collection);
        let mut stored = now.stored.clone();
        stored.sort();
        let mut sent = vec![claim, elsewhere, sharing];
        sent.sort();
        assert_eq!(stored, sent, "every claim crossed, each once, structurally");
        assert_eq!(
            now.accepted,
            vec![claim],
            "only the authorized claim is accepted"
        );
        assert_eq!(now.unadmitted, 2, "the intruder's claims stay unadmitted");
        assert_eq!(now.view, expected, "the reader's view is the payload");
        let reader_bytes = reader.try_local(claim.data().raw).unwrap();
        assert_eq!(
            &reader_bytes[..],
            &writer_bytes[..],
            "payload byte for byte"
        );
        assert!(
            reader.try_local(elsewhere.data().raw).is_none(),
            "a data node only an unadmitted claim names is not hydrated"
        );
        assert!(
            reader.try_local(foreign_metadata.raw).is_none(),
            "an unadmitted claim's metadata is not hydrated for the accepted claim's data"
        );
        assert!(reader.try_local(claim.metadata().raw).is_some());

        // Reopened cold, the reader's own pile says the same.
        writer.into_store().close().unwrap();
        reader.into_store().close().unwrap();
        let (reopened, bytes, accepted) = seen_reopened(&reader_path, collection);
        assert_eq!(accepted, claim);
        assert_eq!(reopened.accepted, vec![claim]);
        assert_eq!(reopened.unadmitted, 2);
        assert_eq!(reopened.stored.len(), 3);
        assert_eq!(reopened.view, expected);
        assert_eq!(
            &bytes.unwrap()[..],
            &writer_bytes[..],
            "reopened payload byte for byte"
        );
        println!(
            "keyed transport witness: claim {} payload {} bytes, {} facts",
            hex(claim.fingerprint().raw()),
            writer_bytes.len(),
            expected.len()
        );
    });
}

/// The payload is resident before any claim names it; the claim then
/// arrives without its proof; the proof lands last. Only the last step
/// presents the payload as admitted.
#[test]
fn payload_before_claim_and_proof_after_claim_stay_unadmitted_until_the_proof_lands() {
    run(async |clock| {
        let fixture = Fixture::new();
        let dir = tempfile::tempdir().unwrap();
        let (writer_path, reader_path) = (
            dir.path().join("writer.pile"),
            dir.path().join("reader.pile"),
        );
        let (mut pile, collection) = fixture.pile(&writer_path, &fixture.writer);
        let fragment = payload("late");
        let expected = fragment.facts().clone();
        let claim = pile
            .commit_keyed(collection, &fixture.author, fragment)
            .unwrap();
        pile.close().unwrap();

        // The reader already holds the payload's blobs, from elsewhere.
        let (mut pile, _) = fixture.pile(&reader_path, &fixture.reader);
        let data = pile
            .put::<SimpleArchive, _>(expected.clone().to_blob())
            .unwrap();
        assert_eq!(data.raw, claim.data().raw);
        pile.close().unwrap();

        let net = SimNet::new(0x6B63_0002, SimConfig::default());
        let mut writer = bring_up(&net, &fixture.writer, open(&writer_path), None);
        let mut reader = bring_up(
            &net,
            &fixture.reader,
            open(&reader_path),
            Some(id(&fixture.writer)),
        );
        let before = seen(&mut reader, collection);
        assert!(before.stored.is_empty() && before.accepted.is_empty());
        assert!(
            before.view.is_empty(),
            "a resident payload no claim names is no view"
        );
        for peer in [&mut writer, &mut reader] {
            peer.activate_collection(collection.handle());
        }

        let mut reconciler = reconciler(collection.handle());
        until(
            &clock,
            &mut reconciler,
            &mut reader,
            &mut writer,
            240,
            "the claim",
            |reader| seen(reader, collection).stored == [claim],
        )
        .await;
        for _ in 0..10 {
            reconcile_once(&clock, &mut reconciler, &mut reader, &mut writer).await;
            advance(&clock, &mut [&mut reader, &mut writer], 1).await;
        }
        let held = seen(&mut reader, collection);
        assert!(held.accepted.is_empty(), "no proof yet: not accepted");
        assert_eq!(held.unadmitted, 1, "held back, waiting");
        assert!(
            held.view.is_empty(),
            "a resident payload of an unadmitted claim is no view"
        );

        // The proof lands at the writer, and reaches the reader by gossip.
        let (proof, signature) = fixture.proof(collection.handle());
        writer.put::<SigningSignature, _>(signature).unwrap();
        writer.insert_keyed_proof(&proof).unwrap();
        until(
            &clock,
            &mut reconciler,
            &mut reader,
            &mut writer,
            240,
            "admission",
            |reader| seen(reader, collection).accepted == [claim],
        )
        .await;
        let admitted = seen(&mut reader, collection);
        assert_eq!(admitted.unadmitted, 0);
        assert_eq!(admitted.view, expected);
        writer.into_store().close().unwrap();
        reader.into_store().close().unwrap();
    });
}

fn hex(bytes: [u8; 32]) -> String {
    bytes[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
