//! `trible pile net acquire`: one exact blob, asked of the pile's owner.
//!
//! Scratch piles and scratch owner sockets only; the owner here is an
//! in-test [`OwnerAcquisition`] whose answers are fixed, so each typed outcome
//! is seen as the command reports it. Real acquisition over the network is
//! triblespace-net's tests/owner_acquisition.rs.

#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::repo::pile::Pile;
use triblespace_core::repo::BlobStorePut;
use triblespace_net::owner::{OwnerAcquisition, OwnerAnswer};

fn trible(args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_trible"));
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if name == "PILE" || name == "PERSONA" || name.starts_with("TRIBLESPACE_") {
            command.env_remove(key);
        }
    }
    command.args(args).output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

struct Scratch {
    _dir: tempfile::TempDir,
    pile: PathBuf,
    socket: PathBuf,
}

fn scratch() -> Scratch {
    let dir = tempfile::tempdir().unwrap();
    let pile = dir.path().join("node.pile");
    std::fs::File::create(&pile).unwrap();
    let socket = dir.path().join("run").join("acquire.sock");
    Scratch {
        _dir: dir,
        pile,
        socket,
    }
}

fn handle_of(bytes: &[u8]) -> (String, [u8; 32]) {
    let raw = *blake3::hash(bytes).as_bytes();
    (format!("blake3:{}", hex::encode_upper(raw)), raw)
}

fn acquire(scratch: &Scratch, handle: &str) -> (Option<i32>, String) {
    let output = trible(&[
        "pile",
        "net",
        "acquire",
        scratch.pile.to_str().unwrap(),
        handle,
        "--socket",
        scratch.socket.to_str().unwrap(),
    ]);
    let both = format!("{}{}", text(&output.stdout), text(&output.stderr));
    (output.status.code(), both)
}

fn owner(
    scratch: &Scratch,
    answer: impl Fn(&Path) -> OwnerAnswer + Send + Sync + 'static,
) -> OwnerAcquisition {
    let pile = scratch.pile.clone();
    OwnerAcquisition::serve_at(
        &scratch.pile,
        &scratch.socket,
        move |_hash: [u8; 32]| -> std::pin::Pin<Box<dyn std::future::Future<Output = OwnerAnswer> + Send>> {
            let answer = answer(&pile);
            Box::pin(async move { answer })
        },
    )
    .unwrap()
}

#[test]
fn a_resident_blob_is_read_with_no_owner_running() {
    let scratch = scratch();
    let mut pile = Pile::open(&scratch.pile).unwrap();
    pile.put::<UnknownBlob, _>(anybytes::Bytes::from(b"resident bytes".to_vec()))
        .unwrap();
    pile.close().unwrap();
    let (handle, _) = handle_of(b"resident bytes");
    let (code, output) = acquire(&scratch, &handle);
    assert_eq!(code, Some(0), "{output}");
    assert!(output.contains("outcome: readable"), "{output}");
    assert!(output.contains("resident-before: yes"), "{output}");
    assert!(output.contains("verified: yes"), "{output}");
}

#[test]
fn with_no_owner_a_miss_is_owner_unavailable_never_no_provider() {
    let scratch = scratch();
    let (handle, _) = handle_of(b"held by nobody here");
    let (code, output) = acquire(&scratch, &handle);
    assert_eq!(code, Some(4), "{output}");
    assert!(output.contains("outcome: owner-unavailable"), "{output}");
    assert!(!output.contains("no provider"), "{output}");
}

#[test]
fn a_completed_lookup_names_the_peers_the_owner_contacted() {
    let scratch = scratch();
    let _owner = owner(&scratch, |_| OwnerAnswer::NoProvider {
        contacted: vec![[0x5a; 32]],
    });
    let (handle, _) = handle_of(b"held by nobody the owner reached");
    let (code, output) = acquire(&scratch, &handle);
    assert_eq!(code, Some(3), "{output}");
    assert!(output.contains("outcome: no-provider"), "{output}");
    assert!(output.contains(&hex::encode([0x5a; 32])), "{output}");
}

#[test]
fn bytes_the_owner_lands_are_read_verified_and_the_prior_snapshot_is_unchanged() {
    let scratch = scratch();
    let payload = b"landed by the owner".to_vec();
    let landed = payload.clone();
    let _owner = owner(&scratch, move |pile| {
        let mut pile = Pile::open(pile).unwrap();
        pile.put::<UnknownBlob, _>(anybytes::Bytes::from(landed.clone()))
            .unwrap();
        pile.close().unwrap();
        OwnerAnswer::Readable
    });
    let (handle, _) = handle_of(&payload);
    let (code, output) = acquire(&scratch, &handle);
    assert_eq!(code, Some(0), "{output}");
    assert!(output.contains("outcome: readable"), "{output}");
    assert!(output.contains("resident-before: no"), "{output}");
    assert!(output.contains("verified: yes"), "{output}");
    assert!(
        output.contains("prior-snapshot-holds-after: no"),
        "{output}"
    );
    assert!(output.contains("records-unchanged: yes"), "{output}");
}

#[test]
fn an_owner_failure_is_not_a_completed_lookup() {
    let scratch = scratch();
    let _owner = owner(&scratch, |_| {
        OwnerAnswer::Failed("routing window closed".into())
    });
    let (handle, _) = handle_of(b"a lookup that did not finish");
    let (code, output) = acquire(&scratch, &handle);
    assert_eq!(code, Some(1), "{output}");
    assert!(output.contains("outcome: failed"), "{output}");
    assert!(output.contains("routing window closed"), "{output}");
    assert!(!output.contains("no provider"), "{output}");
}
