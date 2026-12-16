//! Keyed ATTACH: a host maintains a keyed successor's attached collection
//! with its typed key, and only a reader opened as that same key believes
//! the result, after verifying each record. Scratch piles and seeded
//! throwaway keys in temporary directories only.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use futures::executor::block_on;

use super::*;
use crate::blob::encodings::succinctarchive::{OrderedUniverse, SuccinctArchiveBlob, UnionArchive};
use crate::blob::encodings::UnknownBlob;
use crate::blob::Blob;
use crate::capability::capability_action;
use crate::collection::successor::quorum_binding;
use crate::collection::succinctarchive_union::{derive_element, simple_to_succinct};
use crate::collection::{
    descriptor, CollectionAttach, CollectionRealizationError, CollectionRecord,
    CollectionSnapshotExt, CollectionStore, CollectionStoreExt, ACTION_WRITE,
};
use crate::collection::{CollectionRead, CoverageRead};
use crate::id::Id;
use crate::inline::encodings::hash::Handle;
use crate::metadata;
use crate::prelude::blobencodings::UTF8String;
use crate::prelude::{entity, ufoid, TribleSet};
use crate::prelude::{find, pattern};
use crate::repo::pile::Pile;
use crate::repo::{BlobStoreGet, BlobStoreList, StorageFlush};
use anybytes::Bytes;

/// The successor's only WRITE root and the author of its document.
fn root() -> Signer {
    Signer::ml_dsa_44_from_seed(&[101; 32]).unwrap()
}

/// The maintenance host: distinct from the collection root.
fn host_a() -> Signer {
    Signer::ml_dsa_44_from_seed(&[102; 32]).unwrap()
}

/// Another typed key that is not the maintenance host.
fn host_b() -> Signer {
    Signer::ml_dsa_44_from_seed(&[103; 32]).unwrap()
}

fn handle(signer: &Signer) -> Inline<crate::inline::encodings::hash::Handle<SigningPublicKey>> {
    signer.public_key().get_handle()
}

type NameFact = (Id, Inline<Handle<UTF8String>>);

struct Witness {
    _dir: tempfile::TempDir,
    path: PathBuf,
    successor: Collection<SimpleArchive>,
    attached: Collection<SuccinctArchiveBlob>,
    node: CollectionData,
    /// The document's one name fact, as committed.
    fact: NameFact,
}

fn names_in<'a>(facts: &'a TribleSet) -> BTreeSet<NameFact> {
    find!(
        (e: Id, name: Inline<Handle<UTF8String>>),
        pattern!(facts, [{ ?e @ metadata::name: ?name }])
    )
    .collect()
}

/// A scratch keyed successor with one known document committed by its root,
/// and an attached Succinct collection nobody has maintained yet. The file is
/// closed on return.
fn witness() -> Witness {
    witness_with(Descriptor::Resident, true).0
}

/// Where the attached collection's descriptor is when a witness is built.
#[derive(Clone, Copy, PartialEq)]
enum Descriptor {
    /// Put into the pile, as [`witness`] does.
    Resident,
    /// Kept out of the pile: its blobs are returned for a holder to offer.
    Elsewhere,
}

/// [`witness`], with the descriptor where `descriptor` says and with or
/// without the known document. Without it the parent has no foundation and
/// `node` names nothing. The second value is every blob of the descriptor's
/// closure when it is kept out of the pile, and empty otherwise.
fn witness_with(
    descriptor: Descriptor,
    with_document: bool,
) -> (Witness, Vec<(CollectionData, Bytes)>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keyed-attach.pile");
    std::fs::File::create(&path).unwrap();
    let mut pile = Pile::open(&path).unwrap();
    let root = root();
    assert_ne!(handle(&root), handle(&host_a()));
    let binding = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [root.public_key()],
        1,
    )
    .unwrap();
    let successor =
        pile.register_collection::<SimpleArchive>(
            descriptor::named_with_policies::<SimpleArchive>("keyed attach witness", binding),
        )
        .unwrap();
    let (attached, elsewhere) = match descriptor {
        Descriptor::Resident => (
            pile.attach(successor, simple_to_succinct()).unwrap(),
            Vec::new(),
        ),
        Descriptor::Elsewhere => {
            let mut holder = crate::repo::memoryrepo::MemoryRepo::default();
            let attached = holder.attach(successor, simple_to_succinct()).unwrap();
            let snapshot = holder.snapshot().unwrap();
            let blobs = snapshot
                .blobs()
                .map(|info| {
                    let handle = info.unwrap().handle;
                    let bytes: Bytes = snapshot.get::<Bytes, UnknownBlob>(handle).unwrap();
                    (Handle::<UnknownBlob>::to_hash(handle), bytes)
                })
                .collect();
            let resident = pile.snapshot().unwrap();
            assert!(
                !resident.contains_blob(attached.handle()).unwrap(),
                "the descriptor must not be resident"
            );
            (attached, blobs)
        }
    };
    let doc = ufoid();
    let fragment = entity! { &doc @ metadata::name: "keyed attach witness document" };
    let committed: TribleSet = fragment.facts().clone();
    let fact = names_in(&committed).into_iter().next().unwrap();
    assert_eq!(fact.0, *doc);
    let node = if with_document {
        pile.commit_keyed(successor, &root, fragment)
            .unwrap()
            .data()
    } else {
        Inline::new([0; 32])
    };
    pile.close().unwrap();
    (
        Witness {
            _dir: dir,
            path,
            successor,
            attached,
            node,
            fact,
        },
        elsewhere,
    )
}

fn len(path: &Path) -> u64 {
    std::fs::metadata(path).unwrap().len()
}

/// What a reader of `pile` gets for the attached collection: the cover's
/// attachments, the residual parent foundations, the name facts found
/// through the attached cover, and those found by reading each residual raw
/// node.
struct Read {
    cover: BTreeSet<CollectionData>,
    residual: BTreeSet<CollectionData>,
    through_cover: BTreeSet<NameFact>,
    through_residual: BTreeSet<NameFact>,
}

fn read(pile: &mut Pile, attached: Collection<SuccinctArchiveBlob>) -> Read {
    read_snapshot(&pile.snapshot().unwrap(), attached)
}

/// [`read`] of one snapshot already taken.
fn read_snapshot(
    snapshot: &crate::repo::pile::PileSnapshot,
    attached: Collection<SuccinctArchiveBlob>,
) -> Read {
    let observed = snapshot.attached(attached).unwrap();
    let cover = observed
        .cover()
        .members()
        .map(|member| Handle::<SuccinctArchiveBlob>::to_hash(member))
        .collect();
    let residual: BTreeSet<CollectionData> = observed.residual().data_members().collect();
    let view: UnionArchive<OrderedUniverse> = observed.view().unwrap();
    let through_cover = find!(
        (e: Id, name: Inline<Handle<UTF8String>>),
        pattern!(&view, [{ ?e @ metadata::name: ?name }])
    )
    .collect();
    let mut through_residual = BTreeSet::new();
    for node in &residual {
        let raw: TribleSet = snapshot
            .get::<TribleSet, SimpleArchive>(Handle::<SimpleArchive>::from_hash(*node))
            .unwrap();
        through_residual.extend(names_in(&raw));
    }
    Read {
        cover,
        residual,
        through_cover,
        through_residual,
    }
}

/// The attachment image maintenance builds for `node`.
fn image(path: &Path, node: CollectionData) -> Blob<SuccinctArchiveBlob> {
    let mut pile = Pile::open(path).unwrap();
    let snapshot = pile.snapshot().unwrap();
    let bytes: Blob<SimpleArchive> = snapshot
        .get(Handle::<SimpleArchive>::from_hash(node))
        .unwrap();
    drop(snapshot);
    pile.close().unwrap();
    derive_element(&bytes).unwrap()
}

fn assert_unattached(read: &Read, witness: &Witness, who: &str) {
    assert!(read.cover.is_empty(), "{who} took a keyed attachment");
    assert!(
        read.through_cover.is_empty(),
        "{who} found the document through the attached cover"
    );
    assert_eq!(
        read.residual,
        BTreeSet::from([witness.node]),
        "{who} must see the foundation as residual"
    );
    assert_eq!(
        read.through_residual,
        BTreeSet::from([witness.fact]),
        "{who} must find the document by reading the raw node"
    );
}

#[test]
fn host_a_finds_the_document_through_its_own_keyed_attachment_after_reopen() {
    let witness = witness();
    let a = host_a();
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    block_on(pile.ensure_attached_keyed(witness.attached, &a)).unwrap();
    pile.close().unwrap();

    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    let read = read(&mut pile, witness.attached);
    assert_eq!(read.cover.len(), 1);
    assert!(read.residual.is_empty());
    assert_eq!(read.through_cover, BTreeSet::from([witness.fact]));
    let records = pile
        .snapshot()
        .unwrap()
        .inner()
        .keyed_attaches(witness.attached.handle());
    let records = records.unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].public_key(), handle(&a));
    assert_eq!(records[0].node(), witness.node);
    pile.close().unwrap();
}

#[test]
fn host_b_hostless_and_legacy_readers_keep_the_unattached_read() {
    let witness = witness();
    let a = host_a();
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    block_on(pile.ensure_attached_keyed(witness.attached, &a)).unwrap();
    pile.close().unwrap();

    let mut as_b = Pile::open_as_keyed(&witness.path, handle(&host_b())).unwrap();
    assert_unattached(&read(&mut as_b, witness.attached), &witness, "host B");
    as_b.close().unwrap();

    let mut hostless = Pile::open(&witness.path).unwrap();
    assert_unattached(
        &read(&mut hostless, witness.attached),
        &witness,
        "a hostless reader",
    );
    hostless.close().unwrap();

    let legacy = SigningKey::from_bytes(&[104; 32]);
    let mut legacy_host = Pile::open_as(&witness.path, legacy.verifying_key()).unwrap();
    assert_unattached(
        &read(&mut legacy_host, witness.attached),
        &witness,
        "a legacy Ed25519 host",
    );
    legacy_host.close().unwrap();
}

#[test]
fn a_missing_signature_leaves_the_node_residual_until_it_arrives() {
    let witness = witness();
    let a = host_a();
    let image = image(&witness.path, witness.node);
    let attachment = Handle::<SuccinctArchiveBlob>::to_hash(image.get_handle());
    let (record, key, signature) =
        KeyedAttach::sign(&a, witness.attached.handle(), witness.node, attachment).unwrap();

    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    pile.put::<SuccinctArchiveBlob, _>(image).unwrap();
    pile.put::<SigningPublicKey, _>(key).unwrap();
    pile.insert_keyed_attach(&record).unwrap();
    let before = read(&mut pile, witness.attached);
    assert_unattached(&before, &witness, "host A without the signature blob");

    // The same handle, a later snapshot: the arrival alone makes it usable.
    pile.put::<SigningSignature, _>(signature).unwrap();
    let after = read(&mut pile, witness.attached);
    assert_eq!(after.cover, BTreeSet::from([attachment]));
    assert!(after.residual.is_empty());
    assert_eq!(after.through_cover, BTreeSet::from([witness.fact]));
    pile.close().unwrap();

    // And a fresh reopen agrees.
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    assert_eq!(
        read(&mut pile, witness.attached).through_cover,
        BTreeSet::from([witness.fact])
    );
    pile.close().unwrap();
}

#[test]
fn a_signature_over_another_statement_stays_untrusted() {
    let witness = witness();
    let a = host_a();
    let image = image(&witness.path, witness.node);
    let attachment = Handle::<SuccinctArchiveBlob>::to_hash(image.get_handle());
    // A's genuine signature over a decoy node, relabelled to claim the
    // witness node. Key and signature blobs are both resident.
    let decoy: CollectionData = Inline::new([0xD5; 32]);
    let (signed, key, signature) =
        KeyedAttach::sign(&a, witness.attached.handle(), decoy, attachment).unwrap();
    let mut bytes = signed.to_bytes();
    bytes[64..96].copy_from_slice(&witness.node.raw);
    let forged = KeyedAttach::from_bytes_trusted(&bytes).unwrap();
    assert_eq!(forged.node(), witness.node);
    assert_eq!(forged.public_key(), handle(&a));
    assert_eq!(forged.signature(), signature.get_handle());

    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    pile.put::<SuccinctArchiveBlob, _>(image).unwrap();
    pile.put::<SigningPublicKey, _>(key).unwrap();
    pile.put::<SigningSignature, _>(signature).unwrap();
    pile.insert_keyed_attach(&forged).unwrap();
    pile.close().unwrap();

    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    assert_unattached(
        &read(&mut pile, witness.attached),
        &witness,
        "host A with a forged record",
    );
    pile.close().unwrap();
}

/// Append `foreign`'s bytes to `path`: a pile union.
fn union_into(path: &Path, foreign: &Path) {
    use std::io::Write;
    let bytes = std::fs::read(foreign).unwrap();
    let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(&bytes).unwrap();
}

#[test]
fn a_union_believes_host_a_only_for_records_host_a_signed() {
    let witness = witness();
    let a = host_a();
    let b = host_b();
    let image = image(&witness.path, witness.node);
    let attachment = Handle::<SuccinctArchiveBlob>::to_hash(image.get_handle());

    // A pile written elsewhere: a record that names A's key handle, with A's
    // public key blob resident, but signed by B.
    let claimed = dir_pile(&witness, "claimed.pile");
    let (genuine, a_key, _) =
        KeyedAttach::sign(&a, witness.attached.handle(), witness.node, attachment).unwrap();
    let transcript = genuine.signing_transcript();
    let b_signature = b.sign(&transcript).unwrap();
    let mut bytes = genuine.to_bytes();
    bytes[160..192].copy_from_slice(&b_signature.get_handle().raw);
    let claim = KeyedAttach::from_bytes_trusted(&bytes).unwrap();
    assert_eq!(claim.public_key(), handle(&a));
    {
        let mut foreign = Pile::open(&claimed).unwrap();
        foreign
            .put::<SuccinctArchiveBlob, _>(image.clone())
            .unwrap();
        foreign.put::<SigningPublicKey, _>(a_key).unwrap();
        foreign.put::<SigningSignature, _>(b_signature).unwrap();
        foreign.insert_keyed_attach(&claim).unwrap();
        foreign.close().unwrap();
    }
    union_into(&witness.path, &claimed);
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    assert_unattached(
        &read(&mut pile, witness.attached),
        &witness,
        "host A after a claimed union",
    );
    pile.close().unwrap();

    // A pile where A itself maintained the same successor: restored by
    // union, A believes it.
    let restored = dir_pile(&witness, "restored.pile");
    {
        let mut foreign = Pile::open(&restored).unwrap();
        foreign.put::<SuccinctArchiveBlob, _>(image).unwrap();
        foreign
            .attach_keyed(&a, witness.attached.handle(), witness.node, attachment)
            .unwrap();
        foreign.close().unwrap();
    }
    union_into(&witness.path, &restored);
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    let read_a = read(&mut pile, witness.attached);
    assert_eq!(read_a.cover, BTreeSet::from([attachment]));
    assert_eq!(read_a.through_cover, BTreeSet::from([witness.fact]));
    pile.close().unwrap();
    let mut as_b = Pile::open_as_keyed(&witness.path, handle(&b)).unwrap();
    assert_unattached(
        &read(&mut as_b, witness.attached),
        &witness,
        "host B after A's union",
    );
    as_b.close().unwrap();
}

/// An empty scratch pile beside the witness.
fn dir_pile(witness: &Witness, name: &str) -> PathBuf {
    let path = witness.path.with_file_name(name);
    std::fs::File::create(&path).unwrap();
    path
}

#[test]
fn signing_with_a_key_the_store_does_not_believe_writes_nothing() {
    let witness = witness();
    let a = host_a();
    let b = host_b();
    let before = len(&witness.path);

    let mut as_a = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    match block_on(as_a.ensure_attached_keyed(witness.attached, &b)) {
        Err(CollectionRealizationError::KeyedHostMismatch { host, signer }) => {
            assert_eq!((host, signer), (Some(handle(&a)), handle(&b)));
        }
        other => panic!("expected KeyedHostMismatch, got {other:?}"),
    }
    as_a.close().unwrap();
    assert_eq!(len(&witness.path), before);

    let mut hostless = Pile::open(&witness.path).unwrap();
    match block_on(hostless.ensure_attached_keyed(witness.attached, &a)) {
        Err(CollectionRealizationError::KeyedHostMismatch { host, signer }) => {
            assert_eq!((host, signer), (None, handle(&a)));
        }
        other => panic!("expected KeyedHostMismatch, got {other:?}"),
    }
    hostless.close().unwrap();
    assert_eq!(len(&witness.path), before);
}

#[test]
fn keyed_budget_reports_partial_then_complete_across_reopen() {
    use crate::budget::{Budget, Progress};
    use crate::collection::CanonicalAttachment;
    let witness = witness();
    let host = host_a();
    let mut pile = Pile::open(&witness.path).unwrap();
    pile.commit_keyed(
        witness.successor,
        &root(),
        entity! { metadata::name: "second document" },
    )
    .unwrap();
    pile.close().unwrap();

    for (remaining, expected) in [(1, Progress::Partial), (0, Progress::Complete)] {
        let mut pile = Pile::open_as_keyed(&witness.path, handle(&host)).unwrap();
        let (snapshot, progress) = block_on(
            pile.ensure_attached_keyed_limited_with::<CanonicalAttachment<SuccinctArchiveBlob>>(
                witness.attached,
                &host,
                Budget::SourceBytes(0),
            ),
        )
        .unwrap();
        assert_eq!(progress, expected);
        assert_eq!(
            snapshot
                .attached(witness.attached)
                .unwrap()
                .residual()
                .len(),
            remaining
        );
        drop(snapshot);
        pile.close().unwrap();
    }
}

#[test]
fn a_second_keyed_pass_publishes_nothing() {
    let witness = witness();
    let a = host_a();
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    block_on(pile.ensure_attached_keyed(witness.attached, &a)).unwrap();
    pile.close().unwrap();
    let after_first = len(&witness.path);

    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    block_on(pile.ensure_attached_keyed(witness.attached, &a)).unwrap();
    let records = pile
        .snapshot()
        .unwrap()
        .inner()
        .keyed_attaches(witness.attached.handle())
        .unwrap();
    pile.close().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(len(&witness.path), after_first);
}

#[test]
fn legacy_maintenance_refuses_a_keyed_only_store_before_writing() {
    let witness = witness();
    let legacy = SigningKey::from_bytes(&[105; 32]);
    let root = root();
    // Eight foundations, so the legacy carry would need a MERGE.
    let mut pile = Pile::open(&witness.path).unwrap();
    for row in 0..7u8 {
        pile.commit_keyed(
            witness.successor,
            &root,
            entity! { metadata::name: format!("row {row}") },
        )
        .unwrap();
    }
    pile.close().unwrap();
    let before = len(&witness.path);

    let a = host_a();
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    for result in [
        block_on(pile.maintain_attached(witness.attached, &legacy)).map(drop),
        block_on(pile.ensure_attached(witness.attached, &legacy)).map(drop),
    ] {
        match result {
            Err(CollectionRealizationError::HostMismatch { host, signer }) => {
                assert_eq!(host, None);
                assert_eq!(signer.raw, legacy.verifying_key().to_bytes());
            }
            other => panic!("expected HostMismatch, got {other:?}"),
        }
    }
    pile.close().unwrap();
    assert_eq!(len(&witness.path), before);
}

/// Every collection an ordinary maintainer finds attached to the witness's
/// parent, through the store's collection listing.
fn discovered(pile: &mut Pile, witness: &Witness) -> BTreeSet<CollectionHandle> {
    let snapshot = pile.snapshot().unwrap();
    crate::collection::attached_to(&snapshot, witness.successor.handle())
        .unwrap()
        .into_iter()
        .map(|attached| attached.handle)
        .collect()
}

#[test]
fn an_ordinary_maintainer_discovers_a_keyed_attached_collection_after_reopen() {
    let witness = witness();
    let a = host_a();
    let attached = BTreeSet::from([witness.attached.handle()]);

    // A descriptor no record names is an ordinary blob.
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    assert!(discovered(&mut pile, &witness).is_empty());
    block_on(pile.ensure_attached_keyed(witness.attached, &a)).unwrap();
    pile.close().unwrap();

    // Only keyed evidence names the attached collection: no legacy record.
    let mut pile = Pile::open(&witness.path).unwrap();
    let snapshot = pile.snapshot().unwrap();
    let legacy: Vec<CollectionRecord> = snapshot
        .records()
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        legacy
            .iter()
            .all(|record| record.collection() != witness.attached.handle()),
        "the witness must name the attached collection by keyed ATTACH alone"
    );
    drop(snapshot);
    pile.close().unwrap();

    // Each reader discovers the named descriptor; only A trusts its cover.
    let mut as_a = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    assert_eq!(
        discovered(&mut as_a, &witness),
        attached,
        "host A discovery"
    );
    assert!(as_a
        .snapshot()
        .unwrap()
        .collections()
        .unwrap()
        .contains(&witness.attached.handle()));
    let read_a = read(&mut as_a, witness.attached);
    assert_eq!(read_a.through_cover, BTreeSet::from([witness.fact]));
    as_a.close().unwrap();

    let mut as_b = Pile::open_as_keyed(&witness.path, handle(&host_b())).unwrap();
    assert_eq!(
        discovered(&mut as_b, &witness),
        attached,
        "host B discovery"
    );
    assert_unattached(&read(&mut as_b, witness.attached), &witness, "host B");
    as_b.close().unwrap();

    let mut hostless = Pile::open(&witness.path).unwrap();
    assert_eq!(
        discovered(&mut hostless, &witness),
        attached,
        "hostless discovery"
    );
    assert_unattached(
        &read(&mut hostless, witness.attached),
        &witness,
        "a hostless reader",
    );
    hostless.close().unwrap();
}

/// A store over `pile` that asks a holder for what is not here: every
/// acquisition is recorded, and offered bytes land in the pile.
struct Fetching<'a> {
    pile: &'a mut Pile,
    offered: BTreeMap<CollectionData, Bytes>,
    acquired: Vec<CollectionData>,
}

impl<'a> Fetching<'a> {
    fn new(pile: &'a mut Pile, offered: Vec<(CollectionData, Bytes)>) -> Self {
        Self {
            pile,
            offered: offered.into_iter().collect(),
            acquired: Vec::new(),
        }
    }
}

impl BlobStorePut for Fetching<'_> {
    type PutError = <Pile as BlobStorePut>::PutError;

    fn put<S, T>(&mut self, item: T) -> Result<Inline<Handle<S>>, Self::PutError>
    where
        S: crate::blob::BlobEncoding + 'static,
        T: crate::blob::IntoBlob<S>,
        Handle<S>: crate::inline::InlineEncoding,
    {
        self.pile.put(item)
    }
}

impl SnapshotSource for Fetching<'_> {
    type Snapshot = <Pile as SnapshotSource>::Snapshot;
    type SnapshotError = <Pile as SnapshotSource>::SnapshotError;

    fn snapshot(&mut self) -> Result<Self::Snapshot, Self::SnapshotError> {
        self.pile.snapshot()
    }
}

impl CollectionStore for Fetching<'_> {
    type InsertError = <Pile as CollectionStore>::InsertError;

    fn insert(&mut self, record: CollectionRecord) -> Result<(), Self::InsertError> {
        self.pile.insert(record)
    }
}

impl crate::repo::CapabilityProofStore for Fetching<'_> {
    type InsertError = <Pile as crate::repo::CapabilityProofStore>::InsertError;

    fn insert_proof(
        &mut self,
        proof: crate::capability::CapabilityProof,
    ) -> Result<(), Self::InsertError> {
        self.pile.insert_proof(proof)
    }
}

impl crate::repo::KeyedAttachStore for Fetching<'_> {
    type KeyedAttachError = <Pile as crate::repo::KeyedAttachStore>::KeyedAttachError;

    fn attach_keyed(
        &mut self,
        signer: &Signer,
        attached: CollectionHandle,
        node: CollectionData,
        attachment: CollectionData,
    ) -> Result<KeyedAttach, Self::KeyedAttachError> {
        crate::repo::KeyedAttachStore::attach_keyed(self.pile, signer, attached, node, attachment)
    }
}

impl crate::repo::async_store::AsyncBlobStoreAcquire for Fetching<'_> {
    type AcquireError = <Pile as crate::repo::async_store::AsyncBlobStoreAcquire>::AcquireError;

    fn acquire(
        &mut self,
        handle: Inline<Handle<UnknownBlob>>,
    ) -> impl std::future::Future<Output = Result<Option<Bytes>, Self::AcquireError>> + Send {
        let member = Handle::<UnknownBlob>::to_hash(handle);
        self.acquired.push(member);
        if let Some(bytes) = self.offered.get(&member).cloned() {
            self.pile.put::<UnknownBlob, _>(bytes).unwrap();
        }
        // A pile answers from its own blobs at once.
        let resident = futures::FutureExt::now_or_never(self.pile.acquire(handle))
            .expect("a pile's acquisition is ready");
        std::future::ready(resident)
    }

    fn acquires_remotely(&self) -> bool {
        true
    }
}

/// The refusal a keyed pass with `signer` must give on a store believing
/// `host`'s keyed ATTACHes, having asked nobody for anything and written
/// nothing.
fn assert_refused_first(
    witness: &Witness,
    store: &mut Fetching<'_>,
    signer: &Signer,
    host: Option<Inline<Handle<SigningPublicKey>>>,
    case: &str,
) {
    let before = len(&witness.path);
    match block_on(store.ensure_attached_keyed(witness.attached, signer)) {
        Err(CollectionRealizationError::KeyedHostMismatch {
            host: got,
            signer: by,
        }) => {
            assert_eq!((got, by), (host, handle(signer)), "{case}");
        }
        other => panic!("{case}: expected KeyedHostMismatch, got {other:?}"),
    }
    assert_eq!(
        store.acquired,
        Vec::new(),
        "{case}: acquired before refusing"
    );
    store.pile.flush().unwrap();
    assert_eq!(len(&witness.path), before, "{case}: wrote before refusing");
}

#[test]
fn a_wrong_keyed_signer_is_refused_before_a_covered_or_empty_walk() {
    // Fully covered: A has attached every foundation.
    let witness = witness();
    let a = host_a();
    let b = host_b();
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    block_on(pile.ensure_attached_keyed(witness.attached, &a)).unwrap();
    let mut store = Fetching::new(&mut pile, Vec::new());
    assert_refused_first(
        &witness,
        &mut store,
        &b,
        Some(handle(&a)),
        "fully covered, signer B",
    );
    // The same pass with A is a no-op, so the refusal above was not work.
    let before = len(&witness.path);
    block_on(store.ensure_attached_keyed(witness.attached, &a)).unwrap();
    assert_eq!(store.acquired, Vec::new());
    pile.close().unwrap();
    assert_eq!(len(&witness.path), before);

    // An empty parent: nothing to attach at all.
    let (empty, _) = witness_with(Descriptor::Resident, false);
    let mut pile = Pile::open(&empty.path).unwrap();
    let mut store = Fetching::new(&mut pile, Vec::new());
    assert_refused_first(&empty, &mut store, &a, None, "empty parent, hostless store");
    pile.close().unwrap();
    let mut pile = Pile::open_as_keyed(&empty.path, handle(&a)).unwrap();
    let mut store = Fetching::new(&mut pile, Vec::new());
    assert_refused_first(
        &empty,
        &mut store,
        &b,
        Some(handle(&a)),
        "empty parent, signer B",
    );
    pile.close().unwrap();
}

#[test]
fn a_wrong_keyed_signer_asks_no_holder_for_an_absent_descriptor() {
    let (witness, elsewhere) = witness_with(Descriptor::Elsewhere, true);
    assert!(!elsewhere.is_empty());
    let a = host_a();
    let b = host_b();
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    let mut store = Fetching::new(&mut pile, elsewhere);
    assert_refused_first(
        &witness,
        &mut store,
        &b,
        Some(handle(&a)),
        "absent descriptor, signer B",
    );

    // The control: the same store fetches the descriptor for its own host
    // and attaches, so the refusal above did not pass for want of a holder.
    block_on(store.ensure_attached_keyed(witness.attached, &a)).unwrap();
    assert!(store
        .acquired
        .contains(&Handle::<SimpleArchive>::to_hash(witness.attached.handle())));
    pile.close().unwrap();
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    assert_eq!(
        read(&mut pile, witness.attached).through_cover,
        BTreeSet::from([witness.fact])
    );
    pile.close().unwrap();
}

/// Scratch measurements for the receipt, not a production footprint:
/// `cargo test --release -p triblespace-core keyed_attach_scratch_measurements
/// -- --ignored --nocapture`.
#[test]
#[ignore]
fn keyed_attach_scratch_measurements() {
    use crate::collection::records::KEYED_ATTACH_SIGNATURE_CHECKS;
    use std::time::Instant;
    let checks = || KEYED_ATTACH_SIGNATURE_CHECKS.with(|checks| checks.get());

    // Bytes appended by one keyed ATTACH, first and later, on the witness.
    let witness = witness();
    let a = host_a();
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    let mut appended = Vec::new();
    for byte in 0..2u8 {
        let start = len(&witness.path);
        pile.attach_keyed(
            &a,
            witness.attached.handle(),
            Inline::new([byte; 32]),
            Inline::new([0xA0 | byte; 32]),
        )
        .unwrap();
        pile.flush().unwrap();
        appended.push(len(&witness.path) - start);
    }
    pile.close().unwrap();
    let legacy_key = SigningKey::from_bytes(&[106; 32]);
    let mut legacy = Pile::open_as(&witness.path, legacy_key.verifying_key()).unwrap();
    let start = len(&witness.path);
    legacy
        .insert(CollectionRecord::Attach(CollectionAttach::sign(
            &legacy_key,
            witness.attached.handle(),
            Inline::new([7; 32]),
            Inline::new([8; 32]),
        )))
        .unwrap();
    legacy.flush().unwrap();
    let legacy_bytes = len(&witness.path) - start;
    legacy.close().unwrap();
    println!(
        "SCRATCH bytes appended: first keyed ATTACH {} (key blob, signature blob, record), \
         later keyed ATTACH {} (key blob resident), legacy ATTACH {}",
        appended[0], appended[1], legacy_bytes
    );

    for rows in [1_000u32, 10_000] {
        for keyed in [false, true] {
            let witness = self::witness();
            let mut pile = Pile::open(&witness.path).unwrap();
            let start = len(&witness.path);
            let attached = witness.attached.handle();
            let row = |n: u32, tag: u8| {
                let mut raw = [tag; 32];
                raw[..4].copy_from_slice(&n.to_be_bytes());
                Inline::new(raw)
            };
            for n in 0..rows {
                if keyed {
                    pile.attach_keyed(&a, attached, row(n, 1), row(n, 2))
                        .unwrap();
                } else {
                    pile.insert(CollectionRecord::Attach(CollectionAttach::sign(
                        &legacy_key,
                        attached,
                        row(n, 1),
                        row(n, 2),
                    )))
                    .unwrap();
                }
            }
            pile.close().unwrap();
            let bytes = len(&witness.path) - start;

            let scope = BTreeSet::from([attached]);
            let before = checks();
            let opened = Instant::now();
            let mut pile = if keyed {
                Pile::open_as_keyed(&witness.path, handle(&a)).unwrap()
            } else {
                Pile::open_as(&witness.path, legacy_key.verifying_key()).unwrap()
            };
            let snapshot = pile.snapshot().unwrap();
            let open_time = opened.elapsed();
            let settled = Instant::now();
            let coverage = snapshot.index(&scope).unwrap().published().clone();
            let settle_time = settled.elapsed();
            let believed = (0..rows)
                .filter(|n| !coverage.attachments(attached, row(*n, 1)).is_empty())
                .count();
            let open_checks = checks() - before;
            let again = checks();
            let _ = snapshot.index(&scope).unwrap().published().clone();
            let unchanged = pile.snapshot().unwrap();
            let _ = unchanged.index(&scope).unwrap().published().clone();
            let repeat_checks = checks() - again;
            drop((snapshot, unchanged));
            pile.close().unwrap();
            println!(
                "SCRATCH rows={rows} kind={} appended_bytes={bytes} bytes_per_row={} \
                 open+snapshot={:?} settle={:?} believed={believed} \
                 signature_checks_open={open_checks} signature_checks_repeat={repeat_checks}",
                if keyed { "keyed" } else { "legacy" },
                bytes / rows as u64,
                open_time,
                settle_time,
            );
            assert_eq!(believed, rows as usize);
        }
    }
}

/// Scratch measurements for the fix round, not a production footprint:
/// `cargo test --release -p triblespace-core --lib
/// keyed_attach_fresh_open_and_blob_append_measurements -- --ignored
/// --nocapture`. Verification state lives in each store's snapshot memo, so
/// these count the signature checks of a fresh opener and of a read after an
/// unrelated blob arrives, at 10,000 keyed rows of one attached collection.
#[test]
#[ignore]
fn keyed_attach_fresh_open_and_blob_append_measurements() {
    use crate::collection::records::KEYED_ATTACH_SIGNATURE_CHECKS;
    use std::time::Instant;
    let checks = || KEYED_ATTACH_SIGNATURE_CHECKS.with(|checks| checks.get());
    let rows = 10_000u32;
    let witness = witness();
    let a = host_a();
    let attached = witness.attached.handle();

    // One real attachment of the known document, then 10,000 synthetic rows
    // naming nodes the parent does not have: all are A's, all verify.
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    block_on(pile.ensure_attached_keyed(witness.attached, &a)).unwrap();
    for n in 0..rows {
        let mut node = [1; 32];
        node[..4].copy_from_slice(&n.to_be_bytes());
        let mut image = [2; 32];
        image[..4].copy_from_slice(&n.to_be_bytes());
        pile.attach_keyed(&a, attached, Inline::new(node), Inline::new(image))
            .unwrap();
    }
    pile.close().unwrap();
    let records = u64::from(rows) + 1;
    println!(
        "SCRATCH keyed ATTACH rows of one attached collection: {records}; pile bytes {}",
        len(&witness.path)
    );

    let report = |label: &str, started: Instant, before: u64, read: &Read| {
        println!(
            "SCRATCH {label}: {:?}, signature checks {}, cover {}, through cover {}",
            started.elapsed(),
            checks() - before,
            read.cover.len(),
            read.through_cover.len(),
        );
    };

    // 1. A fresh opener, reading the parent's lineage alone.
    let before = checks();
    let started = Instant::now();
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    let snapshot = pile.snapshot().unwrap();
    let _ = snapshot
        .index(&BTreeSet::from([witness.successor.handle()]))
        .unwrap();
    drop(snapshot);
    println!(
        "SCRATCH fresh open, scoped read of the parent alone: {:?}, signature checks {}",
        started.elapsed(),
        checks() - before
    );

    // 2. The same opener, an ordinary scoped read of the attached collection.
    let before = checks();
    let started = Instant::now();
    let first = read(&mut pile, witness.attached);
    report(
        "same opener, first scoped read of the attached collection",
        started,
        before,
        &first,
    );

    // 3. The same opener, the same read again on a new unchanged snapshot.
    let before = checks();
    let started = Instant::now();
    let again = read(&mut pile, witness.attached);
    report(
        "same opener, repeated read, nothing appended",
        started,
        before,
        &again,
    );

    // 4. One unrelated blob arrives, then the same read.
    pile.put::<UnknownBlob, _>(Bytes::from_source(b"an unrelated blob".to_vec()))
        .unwrap();
    let before = checks();
    let started = Instant::now();
    let after_blob = read(&mut pile, witness.attached);
    report(
        "same opener, read after one unrelated blob append",
        started,
        before,
        &after_blob,
    );
    pile.close().unwrap();

    // 5. A second fresh opener in the same process: its memo starts empty.
    let before = checks();
    let started = Instant::now();
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    let fresh = read(&mut pile, witness.attached);
    report(
        "second fresh open, open + scoped read of the attached collection",
        started,
        before,
        &fresh,
    );
    pile.close().unwrap();
    for read in [&first, &again, &after_blob, &fresh] {
        assert_eq!(read.through_cover, BTreeSet::from([witness.fact]));
    }
}

/// Warm verification after unrelated writes.
mod carry_tests;
mod warm_tests;
