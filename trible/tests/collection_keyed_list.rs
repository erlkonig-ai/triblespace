//! Ordinary CLI discovery is raw presence, independent of WRITE admission.
use std::{collections::BTreeSet, path::Path, process::Command};

use ed25519_dalek::SigningKey;
use triblespace_core::blob::{encodings::simplearchive::SimpleArchive, Blob};
use triblespace_core::capability::{capability_action, keyed::KeyedCapabilityProof};
use triblespace_core::collection::{
    descriptor, private_policy, successor::quorum_binding, write_capability, CollectionHandle,
    CollectionRead, CollectionRecordSelector, CollectionSnapshotExt, CollectionStoreExt,
    ACTION_WRITE,
};
use triblespace_core::metadata;
use triblespace_core::prelude::{entity, SnapshotSource, TribleSet};
use triblespace_core::repo::{
    pile::{Pile, PileRecordContent},
    BlobStoreGet, BlobStorePut,
};
use triblespace_core::signing::{Signer, SigningPublicKey, SigningSignature};

fn list(path: &Path, args: &[&str]) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_trible"));
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if name == "PILE" || name == "PERSONA" || name.starts_with("TRIBLESPACE_") {
            command.env_remove(key);
        }
    }
    let output = command
        .args(["pile", "collection", "list", "--long"])
        .arg(path)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = String::from_utf8(output.stdout).unwrap();
    println!(
        "{} {args:?}\n{output}",
        path.file_name().unwrap().to_string_lossy()
    );
    output
}

fn row<'a>(output: &'a str, handle: CollectionHandle) -> Vec<&'a str> {
    let handle = hex::encode(handle.raw);
    let rows: Vec<_> = output
        .lines()
        .filter(|line| line.contains(&handle))
        .collect();
    assert_eq!(rows.len(), 1, "exactly one row for {handle}:\n{output}");
    rows[0].split_whitespace().collect()
}

fn byte_row(output: &str, handle: CollectionHandle) -> (u64, u64, usize) {
    let row = row(output, handle);
    let n = row.len();
    (
        row[n - 3].parse().unwrap(),
        row[n - 2].parse().unwrap(),
        row[n - 1].parse().unwrap(),
    )
}

fn record_count(output: &str, handle: CollectionHandle) -> usize {
    let columns = row(output, handle);
    let encoded = hex::encode(handle.raw);
    let collection = columns
        .iter()
        .position(|column| *column == encoded)
        .unwrap();
    columns[collection - 1].parse().unwrap()
}

fn fixture(keyed: bool, legacy: bool) {
    let dir = tempfile::tempdir().unwrap();
    let label = match (keyed, legacy) {
        (true, false) => "keyed-only.pile",
        (false, true) => "legacy-only.pile",
        _ => "mixed.pile",
    };
    let path = dir.path().join(label);
    std::fs::File::create(&path).unwrap();
    let host = SigningKey::from_bytes(&[71; 32]);
    let root = Signer::ml_dsa_44_from_seed(&[72; 32]).unwrap();
    let writer = Signer::ml_dsa_44_from_seed(&[73; 32]).unwrap();
    let mut pile = Pile::open_as(&path, host.verifying_key()).unwrap();
    let binding = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [root.public_key()],
        1,
    )
    .unwrap();
    let collection =
        pile.register_collection::<SimpleArchive>(
            descriptor::named_with_policies::<SimpleArchive>("listed", binding.clone()),
        )
        .unwrap();
    let legacy_collection = pile
        .collection("legacy", private_policy(host.verifying_key()))
        .unwrap();
    let descriptor_only = pile
        .collection("descriptor-only", private_policy(host.verifying_key()))
        .unwrap();
    let proof_only =
        pile.register_collection::<SimpleArchive>(
            descriptor::named_with_policies::<SimpleArchive>("proof-only", binding),
        )
        .unwrap();
    if keyed {
        // AUTH's resource is opaque, not a collection reference for listing.
        pile.put::<SigningPublicKey, _>(root.public_key()).unwrap();
        pile.put::<SigningPublicKey, _>(writer.public_key())
            .unwrap();
        let (proof, signature) = KeyedCapabilityProof::new(
            proof_only.handle().into(),
            &root,
            write_capability(),
            writer.public_key().get_handle(),
        )
        .unwrap();
        pile.put::<SigningSignature, _>(signature).unwrap();
        pile.insert_keyed_proof(&proof).unwrap();
    }
    let fragment = entity! { metadata::name: "shared fact" };
    if keyed {
        pile.commit_keyed(collection, &writer, fragment.clone())
            .unwrap();
    }
    if legacy {
        pile.commit(legacy_collection, &host, fragment.clone())
            .unwrap();
        if keyed {
            // Same collection, two grammars: two raw records, one output row.
            pile.commit(collection, &host, fragment.clone()).unwrap();
        }
    }
    pile.flush().unwrap();
    let snapshot = pile.snapshot().unwrap();
    assert!(
        snapshot
            .collection(collection)
            .unwrap()
            .view::<TribleSet>()
            .unwrap()
            .is_empty(),
        "listing a claim cannot admit its unsupported writer"
    );
    // Legacy APIs keep their established grammar, even with keyed records present.
    assert_eq!(
        snapshot
            .select_records(&BTreeSet::from([CollectionRecordSelector::Foundations(
                collection.handle()
            )]))
            .unwrap()
            .len(),
        usize::from(keyed && legacy)
    );
    let roots: Vec<_> = [
        keyed.then_some(collection.handle()),
        legacy.then_some(legacy_collection.handle()),
    ]
    .into_iter()
    .flatten()
    .collect();
    // Each CLI invocation reopens the scratch prefix, including while its writer is alive.
    let original = std::fs::read(&path).unwrap();
    let before = list(&path, &[]);
    let before_bytes = list(&path, &["--bytes"]);
    pile.close().unwrap();
    let after = list(&path, &[]);
    let after_bytes = list(&path, &["--bytes"]);
    assert_eq!(before, after);
    assert_eq!(before_bytes, after_bytes);
    assert!(!after.contains(&hex::encode(descriptor_only.handle().raw)));
    assert!(!after.contains(&hex::encode(proof_only.handle().raw)));
    for handle in roots {
        let expected_records = if handle == collection.handle() && legacy {
            2
        } else {
            1
        };
        assert_eq!(record_count(&after, handle), expected_records);
        let exact = format!("blake3:{}", hex::encode(handle.raw));
        let selected = list(
            &path,
            &["--bytes", "--collection", &exact, "--collection", &exact],
        );
        let selected_bytes = byte_row(&selected, handle);
        assert_eq!(byte_row(&after_bytes, handle), selected_bytes);
        assert!(selected_bytes.0 > 0 && selected_bytes.1 > 0);
        assert_eq!(selected_bytes.2, 0);
    }
    if keyed {
        let selected = list(&path, &["--bytes", "--collection", "name:listed"]);
        assert_eq!(
            byte_row(&selected, collection.handle()),
            byte_row(&after_bytes, collection.handle())
        );
        assert!(!selected.contains(&hex::encode(legacy_collection.handle().raw)));
        // Copy only the original keyed frame twice: neither descriptor nor
        // payloads nor detached key/signature arrive. Discovery is still raw.
        let mut pile = Pile::open(&path).unwrap();
        let snapshot = pile.snapshot().unwrap();
        let commit = snapshot.keyed_commits(collection.handle()).unwrap()[0];
        let signature: Blob<SigningSignature> = snapshot.get(commit.signature()).unwrap();
        let mut records = snapshot.raw_records();
        let spans: Vec<_> = records
            .by_ref()
            .map(Result::unwrap)
            .filter(|r| matches!(r.content, PileRecordContent::Opaque { .. }))
            .map(|r| (r.offset, r.len))
            .collect();
        let body = commit.to_bytes();
        let frame = spans
            .iter()
            .map(|&(offset, len)| &records.bytes()[offset..offset + len])
            .find(|frame| frame.windows(body.len()).any(|bytes| bytes == body))
            .unwrap()
            .to_vec();
        let absent_path = dir.path().join("absent-keyed.pile");
        std::fs::write(&absent_path, [frame.clone(), frame].concat()).unwrap();
        pile.close().unwrap();
        let absent_before = std::fs::read(&absent_path).unwrap();
        let output = list(&absent_path, &["--bytes"]);
        assert_eq!(
            record_count(&output, collection.handle()),
            1,
            "duplicate frame is one raw record"
        );
        assert!(output.contains("descriptor blob not in pile"));
        let absent: BTreeSet<_> = commit
            .blob_references()
            .into_iter()
            .map(|h| h.raw)
            .collect();
        assert_eq!(byte_row(&output, collection.handle()), (0, 0, absent.len()));
        assert_eq!(absent_before, std::fs::read(&absent_path).unwrap());

        // Only detached signing operands arrive. Count their exact payload
        // lengths through the predecessor's held inventory, before admission
        // or even a descriptor is possible. Missing direct references shrink.
        let public_key = writer.public_key();
        let signing_bytes = (public_key.bytes.len() + signature.bytes.len()) as u64;
        let mut sparse = Pile::open(&absent_path).unwrap();
        sparse.put::<SigningPublicKey, _>(public_key).unwrap();
        sparse.put::<SigningSignature, _>(signature).unwrap();
        sparse.close().unwrap();
        let sparse_before = std::fs::read(&absent_path).unwrap();
        let partial = list(&absent_path, &["--bytes"]);
        assert_eq!(
            byte_row(&partial, collection.handle()),
            (signing_bytes, 2, absent.len() - 2)
        );
        assert_eq!(sparse_before, std::fs::read(&absent_path).unwrap());
    }
    assert_eq!(
        original,
        std::fs::read(&path).unwrap(),
        "list must never write"
    );
}

#[test]
fn keyed_only_before_and_after_reopen() {
    fixture(true, false);
}
#[test]
fn legacy_only_before_and_after_reopen() {
    fixture(false, true);
}
#[test]
fn mixed_grammars_before_and_after_reopen() {
    fixture(true, true);
}

#[test]
fn a_collection_named_only_by_a_keyed_attach_is_listed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keyed-attach-only.pile");
    std::fs::File::create(&path).unwrap();
    let host = SigningKey::from_bytes(&[95; 32]);
    let writer = Signer::ml_dsa_44_from_seed(&[96; 32]).unwrap();
    let mut pile = Pile::open_as(&path, host.verifying_key()).unwrap();
    let binding = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [writer.public_key()],
        1,
    )
    .unwrap();
    let attached =
        pile.register_collection::<SimpleArchive>(
            descriptor::named_with_policies::<SimpleArchive>("listed-attach-only", binding),
        )
        .unwrap();
    pile.attach_keyed(
        &writer,
        attached.handle(),
        triblespace_core::inline::Inline::new([0x55; 32]),
        triblespace_core::inline::Inline::new([0xAB; 32]),
    )
    .unwrap();
    pile.flush().unwrap();
    pile.close().unwrap();

    let output = list(&path, &[]);
    assert_eq!(record_count(&output, attached.handle()), 1);
}
