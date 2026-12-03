//! Operator byte accounting against scratch piles, never colony state.
use anybytes::Bytes;
use ed25519_dalek::SigningKey;
use std::path::Path;
use std::process::Command;
use triblespace_core::blob::{
    encodings::{simplearchive::SimpleArchive, UnknownBlob},
    Blob,
};
use triblespace_core::collection::{
    AdmissionPolicy, CollectionCommit, CollectionHandle, CollectionPolicy, CollectionRecord,
    CollectionStore, CollectionStoreExt,
};
use triblespace_core::inline::Inline;
use triblespace_core::repo::{pile::Pile, BlobStorePut};
use triblespace_core::trible::{Fragment, TribleSet};

fn list(path: &Path, roots: &[CollectionHandle], bytes: bool) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_trible"));
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if name == "PILE" || name == "PERSONA" || name.starts_with("TRIBLESPACE_") {
            command.env_remove(key);
        }
    }
    command
        .args(["pile", "collection", "list", "--long"])
        .arg(path);
    if bytes {
        command.arg("--bytes");
    }
    for root in roots {
        command
            .arg("--collection")
            .arg(format!("blake3:{}", hex::encode(root.raw)));
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn row(output: &str, root: CollectionHandle) -> (u64, u64, u64) {
    let hex = hex::encode(root.raw);
    let line = output
        .lines()
        .find(|line| line.contains(&hex))
        .expect("selected row");
    let columns: Vec<_> = line.split_whitespace().collect();
    let n = columns.len();
    (
        columns[n - 3].parse().unwrap(),
        columns[n - 2].parse().unwrap(),
        columns[n - 1].parse().unwrap(),
    )
}

fn roots(pile: &mut Pile, key: &SigningKey) -> [CollectionHandle; 2] {
    let policy = CollectionPolicy::new(
        AdmissionPolicy::direct(key.verifying_key()),
        AdmissionPolicy::direct(key.verifying_key()),
    );
    ["bytes-first", "bytes-second"].map(|name| {
        let collection = pile.collection(name, policy.clone()).unwrap();
        pile.commit(collection, key, Fragment::empty()).unwrap();
        collection.handle()
    })
}

#[test]
fn shared_payload_counts_once_in_each_collection_and_selection_is_exact() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shared.pile");
    std::fs::File::create(&path).unwrap();
    let key = SigningKey::from_bytes(&[51; 32]);
    let mut pile = Pile::open(&path).unwrap();
    let roots = roots(&mut pile, &key);
    pile.close().unwrap();
    let before = list(&path, &roots, true);
    let baseline = roots.map(|root| row(&before, root));
    let mut pile = Pile::open(&path).unwrap();
    let child = pile
        .put::<UnknownBlob, _>(Bytes::from_source(vec![b'x'; 4097]))
        .unwrap();
    let mut payload = child.raw.to_vec();
    payload.extend_from_slice(b"shared");
    let data = pile
        .put::<UnknownBlob, _>(Bytes::from_source(payload))
        .unwrap();
    let meta = pile.put::<SimpleArchive, _>(TribleSet::new()).unwrap();
    // Not reachable from either collection, despite being locally present.
    pile.put::<UnknownBlob, _>(Bytes::from_source(vec![b'z'; 8193]))
        .unwrap();
    for root in roots {
        let record =
            CollectionRecord::Commit(CollectionCommit::sign(&key, root, data.into(), meta));
        pile.insert(record).unwrap();
        pile.insert(record).unwrap();
    }
    pile.close().unwrap();
    let ordinary = list(&path, &[], false);
    let original = std::fs::read(&path).unwrap();
    let measured = list(&path, &roots, true);
    assert!(measured.contains("local MERGE and ATTACH index results"));
    for (root, baseline) in roots.into_iter().zip(baseline) {
        let measured = row(&measured, root);
        assert_eq!(measured, (baseline.0 + 4097 + 38, baseline.1 + 2, 0));
    }
    let selected = list(&path, &[roots[0], roots[0]], true);
    assert!(selected.contains("bytes-first"));
    assert!(!selected.contains("bytes-second"));
    assert_eq!(
        original,
        std::fs::read(&path).unwrap(),
        "measurement never writes the pile"
    );
    assert_eq!(
        ordinary,
        list(&path, &[], false),
        "ordinary list output unchanged by accounting"
    );
    assert!(!ordinary.contains("HELD_BYTES"));
}

#[test]
fn absent_foundation_is_named_without_fetching_or_claiming_completeness() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("missing.pile");
    std::fs::File::create(&path).unwrap();
    let key = SigningKey::from_bytes(&[52; 32]);
    let mut pile = Pile::open(&path).unwrap();
    let roots = roots(&mut pile, &key);
    pile.close().unwrap();
    let baseline = row(&list(&path, &[roots[0]], true), roots[0]);
    let mut pile = Pile::open(&path).unwrap();
    let absent =
        Blob::<UnknownBlob>::new(Bytes::from_source(b"not in the pile".to_vec())).get_handle();
    let meta = pile.put::<SimpleArchive, _>(TribleSet::new()).unwrap();
    pile.insert(CollectionRecord::Commit(CollectionCommit::sign(
        &key,
        roots[0],
        absent.into(),
        meta,
    )))
    .unwrap();
    pile.close().unwrap();
    let original = std::fs::read(&path).unwrap();
    let measured = list(&path, &[roots[0]], true);
    assert_eq!(row(&measured, roots[0]), (baseline.0, baseline.1, 1));
    assert!(measured.contains("not all transitive missing content"));
    assert_eq!(original, std::fs::read(&path).unwrap());
}

#[test]
fn unknown_descriptor_inventory_is_not_a_complete_empty_collection() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("unknown.pile");
    std::fs::File::create(&path).unwrap();
    let absent =
        Blob::<UnknownBlob>::new(Bytes::from_source(b"absent descriptor".to_vec())).get_handle();
    let root = Inline::new(absent.raw);
    let measured = list(&path, &[root], true);
    assert!(measured.contains("descriptor blob not in pile"));
    assert!(measured.contains("DIRECT_ABSENT"));
    let hex = hex::encode(root.raw);
    let line = measured.lines().find(|line| line.contains(&hex)).unwrap();
    assert_eq!(line.split_whitespace().last(), Some("1"));
}
