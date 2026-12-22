//! The held-set thread repairs what it reads; nothing else does.
//!
//! A test capability stands in for a neighbour holding valid bytes and counts
//! every exact GET it is asked, with the asking thread. A store snapshot
//! reads no blob for the held sets, so every read of a held set, and every
//! repair, is the held-set thread's.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Seek, SeekFrom, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anybytes::Bytes;
use ed25519_dalek::SigningKey;
use triblespace_core::blob::Blob;
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::collection::covered::Covered;
use triblespace_core::collection::{
    CollectionCommit, CollectionHandle, CollectionRecord, CollectionStore, HeldRead,
};
use triblespace_core::inline::Inline;
use triblespace_core::repo::pile::{PileFile, PileRecordContent, PileRecords};
use triblespace_core::repo::{BlobStoreGet, BlobStorePut, StorageClose};

use super::Repairing;
use crate::host::{self, NetCapability};
use crate::peer::{Peer, PeerSnapshot};
use crate::protocol::RawHash;
use crate::reconcile::ReplicationMode;

type Store = Covered<Repairing<PileFile>>;

/// A seed larger than the 16 MiB a snapshot once read of a building
/// collection itself: a large read on the held-set thread.
const LARGE: usize = (16 << 20) + 4096;

/// A neighbour that holds `blobs` and counts every GET, by handle and by the
/// thread that asked.
#[derive(Default)]
struct Neighbour {
    blobs: HashMap<RawHash, Blob<UnknownBlob>>,
    gets: Mutex<BTreeMap<RawHash, usize>>,
    threads: Mutex<BTreeSet<String>>,
}

impl Neighbour {
    fn holding(blobs: impl IntoIterator<Item = Blob<UnknownBlob>>) -> Arc<Self> {
        Arc::new(Self {
            blobs: blobs
                .into_iter()
                .map(|blob| (blob.get_handle().raw, blob))
                .collect(),
            ..Self::default()
        })
    }

    fn gets(&self, handle: RawHash) -> usize {
        self.gets.lock().unwrap().get(&handle).copied().unwrap_or(0)
    }

    fn total(&self) -> usize {
        self.gets.lock().unwrap().values().sum()
    }

    fn threads(&self) -> BTreeSet<String> {
        self.threads.lock().unwrap().clone()
    }
}

impl NetCapability for Neighbour {
    fn fetch_blob(
        &self,
        hash: RawHash,
    ) -> futures::future::BoxFuture<'static, Option<Blob<UnknownBlob>>> {
        *self.gets.lock().unwrap().entry(hash).or_default() += 1;
        self.threads.lock().unwrap().insert(
            std::thread::current()
                .name()
                .unwrap_or("unnamed")
                .to_owned(),
        );
        Box::pin(std::future::ready(self.blobs.get(&hash).cloned()))
    }
}

fn blob(bytes: impl Into<Vec<u8>>) -> Blob<UnknownBlob> {
    Blob::new(Bytes::from_source(bytes.into()))
}

/// `children`' handles, then `filler` up to `len` bytes.
fn parent(children: &[&Blob<UnknownBlob>], filler: &[u8], len: usize) -> Blob<UnknownBlob> {
    let mut bytes: Vec<u8> = children
        .iter()
        .flat_map(|child| child.get_handle().raw)
        .collect();
    while bytes.len() < len {
        bytes.extend_from_slice(filler);
    }
    bytes.truncate(len.max(32 * children.len()));
    blob(bytes)
}

fn commit(descriptor: &Blob<UnknownBlob>, data: RawHash, metadata: RawHash) -> CollectionRecord {
    CollectionRecord::Commit(CollectionCommit::sign(
        &SigningKey::from_bytes(&[7; 32]),
        Inline::new(descriptor.get_handle().raw),
        Inline::new(data),
        Inline::new(metadata),
    ))
}

fn collection(descriptor: &Blob<UnknownBlob>) -> CollectionHandle {
    Inline::new(descriptor.get_handle().raw)
}

/// A pile holding `blobs` and `records`, with every blob in `damaged`
/// changed in place after it was indexed: listed, and failing validation.
fn pile(
    blobs: &[&Blob<UnknownBlob>],
    records: Vec<CollectionRecord>,
    damaged: &[&Blob<UnknownBlob>],
) -> tempfile::NamedTempFile {
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut pile = PileFile::open(file.path()).unwrap();
    for blob in blobs {
        pile.put::<UnknownBlob, _>((*blob).clone()).unwrap();
    }
    for record in records {
        pile.insert(record).unwrap();
    }
    pile.close().unwrap();
    for blob in damaged {
        let handle = blob.get_handle().raw;
        let offset = PileRecords::open(file.path())
            .unwrap()
            .find_map(|record| match record.unwrap().content {
                PileRecordContent::Blob {
                    hash,
                    data_offset,
                    data_len,
                    ..
                } if hash.raw == handle => Some(data_offset + 40.min(data_len - 1)),
                _ => None,
            })
            .unwrap();
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .open(file.path())
            .unwrap();
        // Past the first word, so a parent's child handles stay intact.
        writer.seek(SeekFrom::Start(offset as u64)).unwrap();
        writer.write_all(&[0xa5]).unwrap();
    }
    file
}

/// Copies of `blob` in the file at `path`.
fn occurrences(path: &std::path::Path, blob: &Blob<UnknownBlob>) -> usize {
    let handle = blob.get_handle().raw;
    PileRecords::open(path)
        .unwrap()
        .filter(|record| {
            matches!(
                &record.as_ref().unwrap().content,
                PileRecordContent::Blob { hash, .. } if hash.raw == handle
            )
        })
        .count()
}

type Wiring = host::HostWiring<<Store as triblespace_core::repo::SnapshotSource>::Snapshot>;

fn peer(path: &std::path::Path, neighbour: Arc<Neighbour>) -> (Peer<Store>, Wiring) {
    let store = Covered::new(Repairing::new(PileFile::open(path).unwrap()));
    let key = SigningKey::from_bytes(&[91; 32]);
    let (sender, receiver, wiring) = host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
    wiring.install_test_capability(neighbour);
    (Peer::with_wiring(store, sender, receiver), wiring)
}

/// Take snapshots until every one of `collections` has a held set.
fn built(peer: &mut Peer<Store>, collections: &[CollectionHandle]) -> PeerSnapshot<Store> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let snapshot = triblespace_core::repo::SnapshotSource::snapshot(peer).unwrap();
        if collections
            .iter()
            .all(|collection| snapshot.held(*collection).is_some())
        {
            return snapshot;
        }
        assert!(
            Instant::now() < deadline,
            "held sets not built within a minute"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn holds(
    snapshot: &PeerSnapshot<Store>,
    collection: CollectionHandle,
    blob: &Blob<UnknownBlob>,
) -> bool {
    snapshot
        .held(collection)
        .expect("built")
        .has_prefix(&blob.get_handle().raw)
}

/// C7. In Shallow, a descendant and a seed whose bytes fail validation are
/// fetched once each by the held-set thread, land beside the corrupt copies,
/// and join the held set with every ancestor. An absent seed is never
/// fetched. A small collection, which a snapshot once read itself without
/// repair, is now read and repaired by that thread too.
#[test]
fn the_held_thread_repairs_corrupt_blobs_and_only_it() {
    // C: a seed `large` (read by the held thread, corrupt) names `middle`,
    // which names `leaf` (corrupt). `absent` is a seed no blob backs, though
    // the neighbour holds it.
    let leaf = blob(b"repair leaf, a damaged descendant".to_vec());
    let middle = parent(&[&leaf], b"middle", 96);
    let large = parent(&[&middle], b"large seed filler ", LARGE);
    let absent = blob(b"repair absent seed".to_vec());
    let descriptor = blob(b"repair descriptor C".to_vec());
    // C2: small, which a snapshot once read itself without repairing it.
    let inline_leaf = blob(b"repair inline leaf, damaged".to_vec());
    let inline_parent = parent(&[&inline_leaf], b"inline", 80);
    let inline_metadata = blob(b"repair inline metadata".to_vec());
    let inline_descriptor = blob(b"repair descriptor C2".to_vec());

    let file = pile(
        &[
            &descriptor,
            &large,
            &middle,
            &leaf,
            &inline_descriptor,
            &inline_parent,
            &inline_leaf,
            &inline_metadata,
        ],
        vec![
            commit(&descriptor, absent.get_handle().raw, large.get_handle().raw),
            commit(
                &inline_descriptor,
                inline_parent.get_handle().raw,
                inline_metadata.get_handle().raw,
            ),
        ],
        &[&large, &leaf, &inline_leaf],
    );
    let neighbour = Neighbour::holding([
        large.clone(),
        leaf.clone(),
        absent.clone(),
        inline_leaf.clone(),
        middle.clone(),
    ]);
    let (mut peer, _wiring) = peer(file.path(), neighbour.clone());
    let c = collection(&descriptor);
    let c2 = collection(&inline_descriptor);

    // C2 alone first: this call's store snapshot reads none of it.
    peer.set_replication(ReplicationMode::Shallow, [c2]);
    peer.set_replication(ReplicationMode::Shallow, [c2, c]);
    let snapshot = built(&mut peer, &[c, c2]);

    for blob in [&descriptor, &large, &middle, &leaf] {
        assert!(holds(&snapshot, c, blob), "the repaired closure joins");
    }
    assert!(!holds(&snapshot, c, &absent), "an absent seed stays out");
    for blob in [
        &inline_descriptor,
        &inline_metadata,
        &inline_parent,
        &inline_leaf,
    ] {
        assert!(
            holds(&snapshot, c2, blob),
            "the small collection is repaired too"
        );
    }

    assert_eq!(neighbour.gets(large.get_handle().raw), 1);
    assert_eq!(neighbour.gets(leaf.get_handle().raw), 1);
    assert_eq!(
        neighbour.gets(absent.get_handle().raw),
        0,
        "absence is not fetched"
    );
    assert_eq!(neighbour.gets(inline_leaf.get_handle().raw), 1);
    assert_eq!(neighbour.total(), 3);
    assert_eq!(
        neighbour.threads(),
        BTreeSet::from(["held-sets".to_owned()]),
        "only the held-set thread fetched"
    );

    // A second copy of each repaired blob, read and validated from the pile.
    assert_eq!(occurrences(file.path(), &large), 2);
    assert_eq!(occurrences(file.path(), &leaf), 2);
    assert_eq!(occurrences(file.path(), &inline_leaf), 2);
    for blob in [&large, &leaf, &inline_leaf] {
        let read: Bytes =
            BlobStoreGet::get::<Bytes, UnknownBlob>(&*snapshot, blob.get_handle()).unwrap();
        assert_eq!(read, blob.bytes);
    }

    // Later passes ask for nothing more.
    for _ in 0..5 {
        drop(triblespace_core::repo::SnapshotSource::snapshot(&mut peer).unwrap());
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(neighbour.total(), 3);
    drop(snapshot);
    peer.close().unwrap();
}

/// A store snapshot reads no blob for the held sets, so the one a peer takes
/// with the store mutex held neither reads nor fetches the corrupt blob. (The
/// serving view the peer rebuilds after releasing the mutex may read blobs,
/// but repairs nothing.) The held-set thread reads it, repairs it, and the
/// held set gains it and its parent. Only that thread asks the neighbour.
#[test]
fn a_snapshot_under_the_store_mutex_reads_nothing_and_the_held_thread_repairs() {
    let leaf = blob(b"gate leaf, damaged".to_vec());
    let parent_blob = parent(&[&leaf], b"gate", 80);
    let descriptor = blob(b"gate descriptor".to_vec());
    let file = pile(
        &[&descriptor, &parent_blob, &leaf],
        vec![commit(
            &descriptor,
            parent_blob.get_handle().raw,
            parent_blob.get_handle().raw,
        )],
        &[&leaf],
    );
    let neighbour = Neighbour::holding([leaf.clone()]);
    let c = collection(&descriptor);
    let (done, finished) = std::sync::mpsc::channel();
    let path = file.path().to_owned();
    let asked = neighbour.clone();
    let (leaf_blob, parent_held) = (leaf.clone(), parent_blob.clone());
    let owner = std::thread::Builder::new()
        .name("owner".into())
        .spawn(move || {
            let (mut peer, _wiring) = peer(&path, asked);
            peer.set_replication(ReplicationMode::Shallow, [c]);
            drop(triblespace_core::repo::SnapshotSource::snapshot(&mut peer).unwrap());
            done.send(()).unwrap();
            let snapshot = built(&mut peer, &[c]);
            let held = (
                holds(&snapshot, c, &leaf_blob),
                holds(&snapshot, c, &parent_held),
            );
            drop(snapshot);
            peer.close().unwrap();
            held
        })
        .unwrap();
    finished
        .recv_timeout(Duration::from_secs(20))
        .expect("a snapshot under the store mutex did not finish");
    let held = owner.join().unwrap();
    assert_eq!(held, (true, true), "the repaired leaf and its parent join");
    assert_eq!(neighbour.gets(leaf.get_handle().raw), 1);
    assert_eq!(neighbour.total(), 1);
    assert_eq!(
        neighbour.threads(),
        BTreeSet::from(["held-sets".to_owned()]),
        "only the held-set thread fetched"
    );
}

/// A blob no neighbour holds is tried once per thread, not once per closure
/// that reaches it: two collections share a seed whose child is corrupt.
#[test]
fn a_blob_no_neighbour_holds_is_tried_once() {
    let leaf = blob(b"memo leaf, damaged, held by nobody".to_vec());
    let shared = parent(&[&leaf], b"memo shared seed ", LARGE);
    let first = blob(b"memo descriptor one".to_vec());
    let second = blob(b"memo descriptor two".to_vec());
    let file = pile(
        &[&first, &second, &shared, &leaf],
        vec![
            commit(&first, shared.get_handle().raw, shared.get_handle().raw),
            commit(&second, shared.get_handle().raw, shared.get_handle().raw),
        ],
        &[&leaf],
    );
    let neighbour = Neighbour::holding([]);
    let (mut peer, _wiring) = peer(file.path(), neighbour.clone());
    let (one, two) = (collection(&first), collection(&second));
    // Each collection's closure reaches the leaf on the held thread.
    peer.set_replication(ReplicationMode::Shallow, [one, two]);
    let snapshot = built(&mut peer, &[one, two]);
    assert!(holds(&snapshot, one, &first));
    assert!(holds(&snapshot, two, &second));
    // An unreadable blob stays out; its readable parent joins.
    for collection in [one, two] {
        assert!(holds(&snapshot, collection, &shared));
        assert!(!holds(&snapshot, collection, &leaf));
    }
    assert_eq!(neighbour.gets(leaf.get_handle().raw), 1, "tried once");
    assert_eq!(neighbour.total(), 1);
    assert_eq!(occurrences(file.path(), &leaf), 1);
    drop(snapshot);
    peer.close().unwrap();
}

/// `RepairingSnapshot` must forward all incremental keyed `RecordDelta` methods
/// so `Covered<Repairing<Pile>>` and `HeldIndex<RepairingSnapshot<PileFileSnapshot>>`
/// never fall back to full-collection re-settlement on live peers.
#[test]
fn repairing_snapshot_forwards_incremental_keyed_record_delta_methods() {
    use super::Repairing;
    use tempfile::NamedTempFile;
    use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
    use triblespace_core::collection::covered::RecordDelta;
    use triblespace_core::collection::descriptor;
    use triblespace_core::collection::successor::quorum_binding;
    use triblespace_core::collection::{CollectionStoreExt, ACTION_WRITE};
    use triblespace_core::prelude::entity;
    use triblespace_core::repo::pile::Pile;
    use triblespace_core::repo::{BlobStorePut, KeyedCommitStore, SnapshotSource};
    use triblespace_core::signing::Signer;

    let file = NamedTempFile::new().unwrap();
    let root = Signer::ml_dsa_44_from_seed(&[91; 32]).unwrap();
    let mut pile = Pile::open_as_keyed(file.path(), root.public_key().get_handle()).unwrap();
    let col = pile
        .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
            "repair-delta-forward",
            quorum_binding(
                entity! { triblespace_core::capability::capability_action: ACTION_WRITE },
                [root.public_key()],
                1,
            )
            .unwrap(),
        ))
        .unwrap();
    pile.commit_keyed(col, &root, entity! { triblespace_core::metadata::name: "c0" })
        .unwrap();
    pile.flush().unwrap();
    pile.close().unwrap();

    let mut repairing = Repairing::new(
        triblespace_core::repo::pile::PileFile::open(file.path()).unwrap(),
    );
    let before = repairing.snapshot().unwrap();

    // Unrelated blob write: keyed_record_collections & keyed_seed_record_collections
    // must return Some(empty), and changed_blob_handles must report the blob.
    let extra = blob(b"unrelated-repair-delta-blob".to_vec());
    let extra_raw = extra.get_handle().raw;
    repairing.put::<UnknownBlob, _>(extra).unwrap();
    let after_blob = repairing.snapshot().unwrap();
    assert_eq!(after_blob.keyed_record_collections(&before), Some(vec![]));
    assert_eq!(
        after_blob.keyed_collection_records_changed(&before, col.handle()),
        Some(false)
    );
    assert!(after_blob.blobs_monotone_since(&before));
    assert!(!before.blobs_monotone_since(&after_blob));
    assert_eq!(
        after_blob.keyed_seed_record_collections(&before),
        Some(vec![])
    );
    let changed = after_blob
        .changed_blob_handles(&before)
        .expect("changed_blob_handles must forward");
    assert!(changed.contains(&extra_raw));

    // Keyed commit: seed record collections, delta, and proofs_for must all forward.
    let mut pile2 = Pile::open_as_keyed(file.path(), root.public_key().get_handle()).unwrap();
    pile2
        .commit_keyed(col, &root, entity! { triblespace_core::metadata::name: "c1" })
        .unwrap();
    pile2.flush().unwrap();
    pile2.close().unwrap();
    repairing.refresh().unwrap();
    let after_commit = repairing.snapshot().unwrap();
    assert_eq!(
        after_commit.keyed_seed_record_collections(&after_blob),
        Some(vec![col.handle()])
    );
    assert_eq!(
        after_commit.keyed_collection_records_changed(&after_blob, col.handle()),
        Some(true)
    );
    let (delta_claims, delta_proofs) = after_commit
        .keyed_seed_delta(&after_blob, col.handle())
        .expect("keyed_seed_delta must forward")
        .unwrap();
    assert_eq!(delta_claims.len(), 1);
    assert!(delta_proofs.is_empty());
    let (replay_claims, _, _, _) = after_commit
        .keyed_replay_delta(&after_blob, col.handle())
        .expect("keyed_replay_delta must forward")
        .unwrap();
    assert_eq!(replay_claims.len(), 1);
    assert!(after_commit.keyed_proofs_for(col.handle()).is_some());
    assert_eq!(after_commit.legacy_proofs_changed(&after_blob), Some(false));
    drop((before, after_blob, after_commit));
    repairing.close().unwrap();
}
