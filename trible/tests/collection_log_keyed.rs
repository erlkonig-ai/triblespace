//! `trible pile collection log --long` prints keyed (post-quantum) records.
//!
//! One scratch pile in a temporary directory, throwaway seeded keys, and the
//! environment cleared of PILE, PERSONA and TRIBLESPACE_* so nothing live is
//! read. A keyed successor holds:
//! - a carried keyed commit, re-signed by an ML-DSA-44 adopter over the exact
//!   (data, metadata) pair two legacy signers committed to the source;
//! - a fresh keyed commit by an ML-DSA-44 writer;
//! - a keyed commit by an Ed25519 typed signer;
//! - a keyed commit whose signature no longer matches its statement;
//! - a keyed commit whose key blob is not resident;
//! - a keyed ATTACH naming the successor;
//! - a legacy Ed25519 commit, beside them.
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use ed25519_dalek::SigningKey;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::capability::capability_action;
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::{
    descriptor, private_policy, CollectionStoreExt, KeyedCommit, ACTION_WRITE,
};
use triblespace_core::inline::Inline;
use triblespace_core::metadata;
use triblespace_core::prelude::entity;
use triblespace_core::repo::pile::Pile;
use triblespace_core::repo::BlobStorePut;
use triblespace_core::signing::{Signer, SigningSignature};

fn log(path: &Path, collection: &str) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_trible"));
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if name == "PILE" || name == "PERSONA" || name.starts_with("TRIBLESPACE_") {
            command.env_remove(key);
        }
    }
    let output = command
        .args(["pile", "collection", "log", "--long", "--limit", "0"])
        .arg(path)
        .arg(collection)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "log failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = String::from_utf8(output.stdout).unwrap();
    println!("{output}");
    output
}

/// The fields of the one line whose record id is `id`, with its kind under
/// `kind`. `key=value` is read the way the cutover scenario reads it.
fn line_of(output: &str, id: &str) -> BTreeMap<String, String> {
    let lines: Vec<&str> = output
        .lines()
        .filter(|line| {
            line.split_whitespace()
                .nth(1)
                .is_some_and(|field| field.eq_ignore_ascii_case(id))
        })
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "exactly one line for record {id}:\n{output}"
    );
    let line = lines[0];
    let mut fields = BTreeMap::new();
    fields.insert(
        "kind".to_owned(),
        line.split_whitespace().next().unwrap().to_owned(),
    );
    for word in line.split_whitespace() {
        if let Some((key, value)) = word.split_once('=') {
            fields.insert(key.to_owned(), value.to_lowercase());
        }
    }
    fields.insert("line".to_owned(), line.to_owned());
    fields
}

fn id(fingerprint: impl std::fmt::UpperHex) -> String {
    format!("{fingerprint:X}")
}

fn lower(bytes: [u8; 32]) -> String {
    hex::encode(bytes)
}

#[test]
fn log_long_prints_every_keyed_record_with_signer_scheme_signature_and_provenance() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keyed-log.pile");
    std::fs::File::create(&path).unwrap();

    let host = SigningKey::from_bytes(&[81; 32]);
    let colleague = SigningKey::from_bytes(&[82; 32]);
    let root = Signer::ml_dsa_44_from_seed(&[83; 32]).unwrap();
    let adopter = Signer::ml_dsa_44_from_seed(&[84; 32]).unwrap();
    let writer = Signer::ml_dsa_44_from_seed(&[85; 32]).unwrap();
    let typed_ed25519 = Signer::Ed25519(SigningKey::from_bytes(&[86; 32]));
    let keyless = Signer::ml_dsa_44_from_seed(&[87; 32]).unwrap();

    let mut pile = Pile::open_as(&path, host.verifying_key()).unwrap();
    let source = pile
        .collection("goals-legacy", private_policy(host.verifying_key()))
        .unwrap();
    let binding = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [root.public_key()],
        1,
    )
    .unwrap();
    let successor = pile
        .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
            "goals", binding,
        ))
        .unwrap();

    // Two legacy signers commit the same content to the source.
    let shared = entity! { metadata::name: "carried goal" };
    let by_host = pile.commit(source, &host, shared.clone()).unwrap();
    let by_colleague = pile.commit(source, &colleague, shared).unwrap();
    assert_eq!(
        (by_host.data(), by_host.metadata()),
        (by_colleague.data(), by_colleague.metadata()),
        "one content pair, two authors"
    );

    // Adoption re-signs the exact pair into the successor.
    let carried = pile
        .commit_keyed_content(
            successor.handle(),
            &adopter,
            by_host.data(),
            by_host.metadata(),
        )
        .unwrap();
    let fresh = pile
        .commit_keyed(successor, &writer, entity! { metadata::name: "fresh goal" })
        .unwrap();
    let ed25519_keyed = pile
        .commit_keyed(
            successor,
            &typed_ed25519,
            entity! { metadata::name: "typed ed25519 goal" },
        )
        .unwrap();

    // A keyed commit whose statement was changed after signing: same key and
    // signature blobs (resident), different data.
    let mut bytes = fresh.to_bytes();
    bytes[64..96].copy_from_slice(&[0xEE; 32]);
    let tampered = KeyedCommit::from_bytes_trusted(&bytes).unwrap();
    pile.insert_keyed_commit(&tampered).unwrap();

    // A keyed commit whose key blob never arrived.
    let (keyless_commit, _key, signature) =
        KeyedCommit::sign(&keyless, successor.handle(), fresh.data(), fresh.metadata()).unwrap();
    pile.put::<SigningSignature, _>(signature).unwrap();
    pile.insert_keyed_commit(&keyless_commit).unwrap();

    // A keyed ATTACH naming the successor, by the ML-DSA-44 writer.
    let attach = pile
        .attach_keyed(
            &writer,
            successor.handle(),
            fresh.data(),
            Inline::new([0xAB; 32]),
        )
        .unwrap();

    // A legacy Ed25519 commit in the successor itself.
    let legacy_beside = pile
        .commit(
            successor,
            &host,
            entity! { metadata::name: "legacy beside" },
        )
        .unwrap();
    pile.flush().unwrap();
    pile.close().unwrap();

    let output = log(&path, &format!("blake3:{}", lower(successor.handle().raw)));

    assert!(
        output.contains("keyed-commits=5"),
        "the header counts the keyed commits:\n{output}"
    );

    let line = line_of(&output, &id(carried.fingerprint()));
    assert_eq!(line["kind"], "keyed-commit", "{}", line["line"]);
    assert_eq!(line["data"], lower(carried.data().raw));
    assert_eq!(line["meta"], lower(carried.metadata().raw));
    assert_eq!(line["signer"], lower(adopter.public_key().get_handle().raw));
    assert_eq!(line["scheme"], "ml-dsa-44");
    assert_eq!(line["signature"], "ok");
    // Sources in fingerprint order, authors paired by position.
    let mut sources = [
        (
            id(by_host.fingerprint()),
            lower(host.verifying_key().to_bytes()),
        ),
        (
            id(by_colleague.fingerprint()),
            lower(colleague.verifying_key().to_bytes()),
        ),
    ];
    sources.sort();
    assert_eq!(
        line["sources"],
        format!("{},{}", sources[0].0, sources[1].0).to_lowercase()
    );
    assert_eq!(
        line["authors"],
        format!("{},{}", sources[0].1, sources[1].1)
    );

    let line = line_of(&output, &id(fresh.fingerprint()));
    assert_eq!(line["kind"], "keyed-commit");
    assert_eq!(line["signer"], lower(writer.public_key().get_handle().raw));
    assert_eq!(line["scheme"], "ml-dsa-44");
    assert_eq!(line["signature"], "ok");
    assert!(!line.contains_key("sources"), "fresh: {}", line["line"]);
    assert!(!line.contains_key("authors"), "fresh: {}", line["line"]);

    let line = line_of(&output, &id(ed25519_keyed.fingerprint()));
    assert_eq!(line["kind"], "keyed-commit");
    assert_eq!(
        line["signer"],
        lower(typed_ed25519.public_key().get_handle().raw)
    );
    assert_eq!(line["scheme"], "ed25519");
    assert_eq!(line["signature"], "ok");

    let line = line_of(&output, &id(tampered.fingerprint()));
    assert_eq!(line["kind"], "keyed-commit");
    assert_eq!(line["data"], "ee".repeat(32));
    assert_eq!(line["scheme"], "ml-dsa-44");
    assert_eq!(line["signature"], "invalid", "{}", line["line"]);

    let line = line_of(&output, &id(keyless_commit.fingerprint()));
    assert_eq!(line["kind"], "keyed-commit");
    assert_eq!(line["scheme"], "unavailable", "{}", line["line"]);
    assert_eq!(line["signature"], "invalid", "{}", line["line"]);
    assert!(
        line["line"].contains("key blob is unavailable"),
        "the failure is named: {}",
        line["line"]
    );

    assert!(
        output.contains("keyed-attaches=1"),
        "the header counts the keyed attaches:\n{output}"
    );
    let line = line_of(&output, &id(attach.fingerprint()));
    assert_eq!(line["kind"], "keyed-attach", "{}", line["line"]);
    assert_eq!(line["node"], lower(fresh.data().raw));
    assert_eq!(line["attachment"], "ab".repeat(32));
    assert_eq!(line["signer"], lower(writer.public_key().get_handle().raw));
    assert_eq!(line["scheme"], "ml-dsa-44");
    assert_eq!(line["signature"], "ok");

    let line = line_of(&output, &id(legacy_beside.fingerprint()));
    assert_eq!(line["kind"], "commit");
    assert_eq!(line["signer"], lower(host.verifying_key().to_bytes()));
    assert_eq!(line["signature"], "ok");
    assert!(!line.contains_key("sources"), "{}", line["line"]);
}

#[test]
fn log_finds_a_collection_holding_only_keyed_records() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keyed-only.pile");
    std::fs::File::create(&path).unwrap();
    let host = SigningKey::from_bytes(&[91; 32]);
    let root = Signer::ml_dsa_44_from_seed(&[92; 32]).unwrap();
    let mut pile = Pile::open_as(&path, host.verifying_key()).unwrap();
    let binding = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [root.public_key()],
        1,
    )
    .unwrap();
    let successor =
        pile.register_collection::<SimpleArchive>(
            descriptor::named_with_policies::<SimpleArchive>("keyed-only", binding),
        )
        .unwrap();
    let commit = pile
        .commit_keyed(successor, &root, entity! { metadata::name: "only keyed" })
        .unwrap();
    pile.flush().unwrap();
    pile.close().unwrap();

    let output = log(&path, &format!("blake3:{}", lower(successor.handle().raw)));
    let line = line_of(&output, &id(commit.fingerprint()));
    assert_eq!(line["kind"], "keyed-commit");
    assert_eq!(line["signature"], "ok");
    assert!(output.contains("keyed-commits=1"), "{output}");
}

#[test]
fn log_finds_a_collection_named_only_by_a_keyed_attach() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keyed-attach-only.pile");
    std::fs::File::create(&path).unwrap();
    let host = SigningKey::from_bytes(&[93; 32]);
    let writer = Signer::ml_dsa_44_from_seed(&[94; 32]).unwrap();
    let mut pile = Pile::open_as(&path, host.verifying_key()).unwrap();
    let binding = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [writer.public_key()],
        1,
    )
    .unwrap();
    let attached =
        pile.register_collection::<SimpleArchive>(
            descriptor::named_with_policies::<SimpleArchive>("attached-only", binding),
        )
        .unwrap();
    // The collection's only record is one keyed ATTACH naming it.
    let attach = pile
        .attach_keyed(
            &writer,
            attached.handle(),
            Inline::new([0x55; 32]),
            Inline::new([0xAB; 32]),
        )
        .unwrap();
    pile.flush().unwrap();
    pile.close().unwrap();

    let output = log(&path, &format!("blake3:{}", lower(attached.handle().raw)));
    assert!(output.contains("keyed-attaches=1"), "{output}");
    assert!(output.contains("keyed-commits=0"), "{output}");
    let line = line_of(&output, &id(attach.fingerprint()));
    assert_eq!(line["kind"], "keyed-attach", "{}", line["line"]);
    assert_eq!(line["node"], "55".repeat(32));
    assert_eq!(line["signature"], "ok");
}

#[test]
fn log_prints_keyed_derive_only_and_keyed_merge_records() {
    use triblespace_core::blob::Blob;
    use triblespace_core::collection::{
        records::{mapping_algorithm, KIND_COLLECTION_MAPPING},
        CollectionOperationError, DeriveMapping, KeyedDerive, KeyedMerge, SourceLocator,
    };
    use triblespace_core::id::Id;
    use triblespace_core::repo::StoreRead;
    use triblespace_core::signing::SigningPublicKey;
    use triblespace_core::trible::Fragment;

    struct TestDerive;
    impl DeriveMapping for TestDerive {
        type Source = SimpleArchive;
        type Target = SimpleArchive;
        fn fragment(&self) -> Fragment {
            entity! {
                metadata::tag: KIND_COLLECTION_MAPPING,
                mapping_algorithm: Id::new([0xD2; 16]).unwrap(),
            }
        }
        fn bind(_: &Fragment, _: &Fragment) -> Result<Self, CollectionOperationError> {
            Ok(Self)
        }
        fn map<R: StoreRead>(
            &self,
            source: &Blob<SimpleArchive>,
            _reader: &R,
        ) -> Result<Blob<SimpleArchive>, CollectionOperationError> {
            Ok(source.clone())
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keyed-derive-merge-log.pile");
    std::fs::File::create(&path).unwrap();
    let root = Signer::ml_dsa_44_from_seed(&[98; 32]).unwrap();
    let mut pile = Pile::open(&path).unwrap();
    let binding = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [root.public_key()],
        1,
    )
    .unwrap();
    let source = pile
        .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
            "log-merge-source",
            binding.clone(),
        ))
        .unwrap();
    let derived = pile.derive_with(source, TestDerive, binding).unwrap();

    let mut inputs = Vec::new();
    for i in 0u8..8 {
        let c = pile
            .commit_keyed(
                source,
                &root,
                entity! { metadata::name: format!("log-item-{i}") },
            )
            .unwrap();
        inputs.push(c.data());
    }
    let merged_handle = pile
        .put::<SimpleArchive, _>(entity! { metadata::name: "log-merged-8" }.facts().clone())
        .unwrap();
    let (merge, merge_key, merge_sig) =
        KeyedMerge::sign(&root, source.handle(), inputs.clone(), merged_handle.into()).unwrap();
    pile.put::<SigningPublicKey, _>(merge_key).unwrap();
    pile.put::<SigningSignature, _>(merge_sig).unwrap();
    pile.insert_keyed_merge(&merge).unwrap();

    let derived_out = pile
        .put::<SimpleArchive, _>(entity! { metadata::name: "log-derived" }.facts().clone())
        .unwrap();
    let locator = SourceLocator::of(inputs[0].raw);
    let (derive, derive_key, derive_sig) =
        KeyedDerive::sign(&root, derived.handle(), locator, derived_out.into()).unwrap();
    pile.put::<SigningPublicKey, _>(derive_key).unwrap();
    pile.put::<SigningSignature, _>(derive_sig).unwrap();
    pile.insert_keyed_derive(&derive).unwrap();
    pile.flush().unwrap();
    pile.close().unwrap();

    let derived_log = log(&path, &format!("blake3:{}", lower(derived.handle().raw)));
    assert!(derived_log.contains("keyed-derives=1"), "{derived_log}");
    let dline = line_of(&derived_log, &id(derive.fingerprint()));
    assert_eq!(dline["kind"], "keyed-derive", "{}", dline["line"]);
    assert_eq!(dline["locator"], lower(locator.raw()));
    assert_eq!(dline["output"], lower(derived_out.raw));
    assert_eq!(dline["signer"], lower(root.public_key().get_handle().raw));
    assert_eq!(dline["scheme"], "ml-dsa-44");
    assert_eq!(dline["signature"], "ok");

    let source_log = log(&path, &format!("blake3:{}", lower(source.handle().raw)));
    assert!(source_log.contains("keyed-merges=1"), "{source_log}");
    let mline = line_of(&source_log, &id(merge.fingerprint()));
    assert_eq!(mline["kind"], "keyed-merge", "{}", mline["line"]);
    assert_eq!(mline["result"], lower(merged_handle.raw));
    assert_eq!(mline["signer"], lower(root.public_key().get_handle().raw));
    assert_eq!(mline["scheme"], "ml-dsa-44");
    assert_eq!(mline["signature"], "ok");
}
