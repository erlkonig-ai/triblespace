//! /39 authenticates both key schemes without converting their files.
use std::process::{Command, Output};

use triblespace_core::signing::SCHEME_ED25519;
use triblespace_core::signing_key_file;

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

#[test]
fn the_key_signing_key_init_makes_is_the_endpoint_net_identity_names() {
    let dir = tempfile::tempdir().unwrap();
    let pile = dir.path().join("node.pile");
    std::fs::File::create(&pile).unwrap();
    let key = dir.path().join("node.key");
    let init = trible(&[
        "pile",
        "signing-key",
        "init",
        pile.to_str().unwrap(),
        "--key",
        key.to_str().unwrap(),
        "--scheme",
        "ml-dsa-44",
    ]);
    assert!(init.status.success(), "{}", text(&init.stderr));
    let handle = hex::encode(signing_key_file::signer_handle(
        &signing_key_file::load_typed(&key).unwrap(),
    ));
    let identity = trible(&["pile", "net", "identity", "--key", key.to_str().unwrap()]);
    let stdout = text(&identity.stdout);
    assert!(identity.status.success(), "{}", text(&identity.stderr));
    assert!(stdout.contains(&format!("node: {handle}")), "{stdout}");
    assert!(stdout.contains("typed ML-DSA-44"), "{stdout}");
}

#[test]
fn sync_and_identity_preserve_both_ed25519_encodings() {
    for typed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("self.key");
        let pile = dir.path().join("node.pile");
        std::fs::File::create(&pile).unwrap();
        let signer = if typed {
            signing_key_file::init_typed(&key, SCHEME_ED25519).unwrap()
        } else {
            triblespace_core::signing::Signer::Ed25519(signing_key_file::init(&key).unwrap())
        };
        let expected = hex::encode(signing_key_file::signer_handle(&signer));
        let before = std::fs::read(&key).unwrap();
        let path = key.to_str().unwrap();
        let identity = trible(&["pile", "net", "identity", "--key", path]);
        assert!(identity.status.success(), "{}", text(&identity.stderr));
        assert!(text(&identity.stdout).contains(&format!("node: {expected}")));
        let output = trible(&[
            "pile",
            "net",
            "sync",
            pile.to_str().unwrap(),
            "--key",
            path,
            "--bind",
            "127.0.0.1:0",
            "--provider-publication-budget",
            "0",
            "--duration",
            "1",
        ]);
        let stderr = text(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert!(stderr.contains(&format!("node: {expected}")), "{stderr}");
        if !typed {
            let shown = trible(&["pile", "signing-key", "show", "--legacy-ed25519", path]);
            assert!(shown.status.success());
            let raw = signing_key_file::load_existing(&key)
                .unwrap()
                .verifying_key()
                .to_bytes();
            assert!(
                text(&shown.stdout)
                    .to_lowercase()
                    .contains(&hex::encode(raw))
            );
            assert_ne!(expected, hex::encode(raw));
        }
        assert_eq!(std::fs::read(&key).unwrap(), before);
    }
}

#[test]
fn a_malformed_identity_never_binds_or_changes_the_pile() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("self.key");
    let pile = dir.path().join("node.pile");
    std::fs::write(&path, b"not a key").unwrap();
    std::fs::File::create(&pile).unwrap();
    let out = trible(&[
        "pile",
        "net",
        "sync",
        pile.to_str().unwrap(),
        "--key",
        path.to_str().unwrap(),
        "--duration",
        "1",
        "--bind",
        "127.0.0.1:0",
    ]);
    assert!(!out.status.success());
    assert!(!text(&out.stderr).contains("bound:"));
    assert_eq!(std::fs::read(&path).unwrap(), b"not a key");
    assert_eq!(std::fs::metadata(pile).unwrap().len(), 0);
}
