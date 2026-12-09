//! The handle directory is gone from the /38 line (PLAN step 2, the 5 Dec
//! seed decision): peers are found through the pile's own records, mDNS and
//! the DHT, and reached directly or through a relay. `net sync` takes no
//! directory and prints none.
use std::process::{Command, Output};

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

#[test]
fn net_sync_refuses_a_directory_argument_before_running() {
    let dir = tempfile::tempdir().unwrap();
    let pile = dir.path().join("node.pile");
    std::fs::File::create(&pile).unwrap();
    let output = trible(&[
        "pile",
        "net",
        "sync",
        pile.to_str().unwrap(),
        "--bind",
        "127.0.0.1:0",
        "--duration",
        "1",
        "--directory",
        "http://127.0.0.1:9/statements",
    ]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    println!("{stderr}");
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("unexpected argument '--directory'"),
        "the flag no longer exists:\n{stderr}"
    );
    assert!(!stderr.contains("bound:"), "nothing ran:\n{stderr}");
    assert_eq!(std::fs::metadata(&pile).unwrap().len(), 0, "no pile write");
}

#[test]
fn net_sync_help_names_no_directory() {
    let output = trible(&["pile", "net", "sync", "--help"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success());
    assert!(stdout.contains("--relay"), "{stdout}");
    assert!(
        !stdout.to_lowercase().contains("directory"),
        "no directory in sync help:\n{stdout}"
    );
}
