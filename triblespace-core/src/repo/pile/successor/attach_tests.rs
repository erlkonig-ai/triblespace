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
use crate::blob::Blob;
use crate::capability::capability_action;
use crate::collection::successor::quorum_binding;
use crate::collection::succinctarchive_union::{derive_element, simple_to_succinct};
use crate::collection::CoverageRead;
use crate::collection::{
    descriptor, CollectionAttach, CollectionRealizationError, CollectionRecord,
    CollectionSnapshotExt, CollectionStore, CollectionStoreExt, ACTION_WRITE,
};
use crate::id::Id;
use crate::inline::encodings::hash::Handle;
use crate::metadata;
use crate::prelude::blobencodings::UTF8String;
use crate::prelude::{entity, ufoid, TribleSet};
use crate::prelude::{find, pattern};
use crate::repo::pile::Pile;
use crate::repo::{BlobStoreGet, StorageFlush};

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
    let attached = pile.attach(successor, simple_to_succinct()).unwrap();
    let doc = ufoid();
    let fragment = entity! { &doc @ metadata::name: "keyed attach witness document" };
    let committed: TribleSet = fragment.facts().clone();
    let fact = names_in(&committed).into_iter().next().unwrap();
    assert_eq!(fact.0, *doc);
    let node = pile
        .commit_keyed(successor, &root, fragment)
        .unwrap()
        .data();
    pile.close().unwrap();
    Witness {
        _dir: dir,
        path,
        successor,
        attached,
        node,
        fact,
    }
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
    let snapshot = pile.snapshot().unwrap();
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
