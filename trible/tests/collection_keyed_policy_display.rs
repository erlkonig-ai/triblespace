//! `collection list` and `collection show` display a keyed (ML-DSA-44)
//! descriptor's own READ and WRITE bindings, as grants and sync read them,
//! and leave a malformed keyed binding visibly unresolved.
use std::{path::Path, process::Command};

use ed25519_dalek::SigningKey;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::IntoBlob;
use triblespace_core::capability::capability_action;
use triblespace_core::capability::policy::{admission_invoke_threshold, capability_handle};
use triblespace_core::collection::successor::{
    admission_key_root, quorum_binding, KIND_ML_DSA_44_QUORUM,
};
use triblespace_core::collection::{
    descriptor, read_capability, CollectionHandle, CollectionStoreExt, ACTION_READ, ACTION_WRITE,
};
use triblespace_core::metadata;
use triblespace_core::prelude::entity;
use triblespace_core::repo::pile::Pile;
use triblespace_core::repo::BlobStorePut;
use triblespace_core::signing::{Signer, SigningPublicKey};

fn trible(path: &Path, args: &[&str]) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_trible"));
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if name == "PILE" || name == "PERSONA" || name.starts_with("TRIBLESPACE_") {
            command.env_remove(key);
        }
    }
    let output = command
        .args(["pile", "collection"])
        .args(args)
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = String::from_utf8(output.stdout).unwrap();
    println!("{args:?}\n{output}");
    output
}

fn show(path: &Path, handle: CollectionHandle) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_trible"));
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if name == "PILE" || name == "PERSONA" || name.starts_with("TRIBLESPACE_") {
            command.env_remove(key);
        }
    }
    let output = command
        .args(["pile", "collection", "show"])
        .arg(path)
        .arg(format!("blake3:{}", hex::encode(handle.raw)))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = String::from_utf8(output.stdout).unwrap();
    println!("show {}\n{output}", hex::encode(handle.raw));
    output
}

fn line<'a>(output: &'a str, prefix: &str) -> &'a str {
    let lines: Vec<_> = output.lines().filter(|l| l.starts_with(prefix)).collect();
    assert_eq!(lines.len(), 1, "exactly one {prefix:?} line:\n{output}");
    lines[0]
}

fn root_hex(signer: &Signer) -> String {
    hex::encode_upper(signer.public_key().get_handle().raw)
}

#[test]
fn keyed_bindings_are_displayed_and_a_malformed_one_stays_unresolved() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keyed-policy.pile");
    std::fs::File::create(&path).unwrap();
    let host = SigningKey::from_bytes(&[91; 32]);
    let a = Signer::ml_dsa_44_from_seed(&[92; 32]).unwrap();
    let b = Signer::ml_dsa_44_from_seed(&[93; 32]).unwrap();
    let mut pile = Pile::open_as(&path, host.verifying_key()).unwrap();

    // READ: either root alone (1 of 2). WRITE: both roots (2 of 2).
    let read = quorum_binding(
        entity! { capability_action: ACTION_READ },
        [a.public_key(), b.public_key()],
        1,
    )
    .unwrap();
    let write = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [a.public_key(), b.public_key()],
        2,
    )
    .unwrap();
    let good =
        pile.register_collection::<SimpleArchive>(
            descriptor::named_with_policies::<SimpleArchive>("keyed-display", read + write.clone()),
        )
        .unwrap();

    // A READ binding whose threshold cannot be met by its two roots: no
    // reader may count it, and the display must not show it as a policy.
    let definition = IntoBlob::<SimpleArchive>::to_blob(
        entity! { capability_action: ACTION_READ }.facts().clone(),
    );
    assert_eq!(definition.get_handle(), read_capability());
    let malformed_read = entity! {
        capability_handle: read_capability(),
        metadata::tag: KIND_ML_DSA_44_QUORUM,
        admission_key_root*: [a.public_key().get_handle(), b.public_key().get_handle()],
        admission_invoke_threshold: 3u32,
    };
    let bad = pile
        .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
            "keyed-malformed",
            malformed_read + write,
        ))
        .unwrap();
    pile.put::<SigningPublicKey, _>(a.public_key()).unwrap();
    pile.put::<SigningPublicKey, _>(b.public_key()).unwrap();
    let fact = entity! { metadata::name: "listed fact" };
    pile.commit_keyed(good, &a, fact.clone()).unwrap();
    pile.commit_keyed(bad, &a, fact).unwrap();
    pile.close().unwrap();

    let (ra, rb) = (root_hex(&a), root_hex(&b));
    let mut roots = [ra.clone(), rb.clone()];
    roots.sort();
    let roots = roots.join(",");

    let good_show = show(&path, good.handle());
    let read_line = line(&good_show, "read policy:");
    let write_line = line(&good_show, "write policy:");
    assert!(!good_show.contains("<invalid"), "{good_show}");
    assert!(read_line.contains("ml-dsa-44 1/2"), "{read_line}");
    assert!(write_line.contains("ml-dsa-44 2/2"), "{write_line}");
    for l in [read_line, write_line] {
        assert!(l.contains(&roots), "both roots, long form: {l}");
    }

    let bad_show = show(&path, bad.handle());
    let bad_read = line(&bad_show, "read policy:");
    let bad_write = line(&bad_show, "write policy:");
    assert!(bad_read.contains("<invalid"), "{bad_read}");
    assert!(
        !bad_read.contains("3/2"),
        "never shown as a policy: {bad_read}"
    );
    assert!(bad_write.contains("ml-dsa-44 2/2"), "{bad_write}");

    let listed = trible(&path, &["list", "--long"]);
    let row = |handle: CollectionHandle| -> &str {
        let hex = hex::encode(handle.raw);
        let rows: Vec<_> = listed.lines().filter(|l| l.contains(&hex)).collect();
        assert_eq!(rows.len(), 1, "one row for {hex}:\n{listed}");
        rows[0]
    };
    let good_row = row(good.handle());
    assert!(!good_row.contains("<invalid"), "{good_row}");
    assert!(good_row.contains("ml-dsa-44 1/2"), "{good_row}");
    assert!(good_row.contains("ml-dsa-44 2/2"), "{good_row}");
    assert!(good_row.contains(&roots), "{good_row}");
    let bad_row = row(bad.handle());
    assert!(bad_row.contains("<invalid"), "{bad_row}");
    assert!(bad_row.contains("ml-dsa-44 2/2"), "{bad_row}");
}
