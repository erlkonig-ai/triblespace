//! CLI tests for keyed ML-DSA-44 sync authority (`trible pile net select`,
//! `unselect`, `selection`, `health`, and `sync`).
//!
//! Scratch piles and scratch key files only, every child started with
//! `env_clear()` so no live `PILE`, `TRIBLESPACE_KEY`, or `PERSONA` reaches it.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command as StdCommand, Stdio};
use std::time::{Duration, Instant};

use assert_cmd::Command;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::capability::capability_action;
use triblespace_core::collection::descriptor::named_with_policies;
use triblespace_core::collection::selection::{
    keyed_config_descriptor, keyed_config_facts, keyed_config_handle, keyed_sync_addresses,
    sync_collection, sync_selected, sync_selection, Selection,
};
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::{
    CollectionHandle, CollectionSnapshotExt, CollectionStoreExt, CoverageRead, ACTION_READ,
    ACTION_WRITE,
};
use triblespace_core::macros::entity;
use triblespace_core::metadata;
use triblespace_core::prelude::TribleSet;
use triblespace_core::repo::pile::Pile;
use triblespace_core::repo::SnapshotSource;
use triblespace_core::signing::{Signer, SCHEME_ED25519, SCHEME_ML_DSA_44};
use triblespace_core::signing_key_file::{self, LoadedKey};
use triblespace_core::trible::Fragment;
use triblespace_net::telemetry;

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn kill_and_output(mut self) -> std::process::Output {
        let mut child = self.0.take().unwrap();
        let _ = child.kill();
        child.wait_with_output().unwrap()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn trible_cmd(args: &[&str]) -> Command {
    let mut cmd = Command::cargo_bin("trible").unwrap();
    cmd.env_clear().args(args);
    cmd
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn load_typed(path: &Path) -> Signer {
    match signing_key_file::load_any(path).unwrap() {
        LoadedKey::Typed(signer) => signer,
        LoadedKey::Legacy(_) => panic!("expected typed key at {}", path.display()),
    }
}

fn keyed_shared_descriptor(name: &str, members: &[&Signer]) -> Fragment {
    let read = quorum_binding(
        entity! { capability_action: ACTION_READ },
        members.iter().map(|s| s.public_key()),
        1,
    )
    .unwrap();
    let write = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        members.iter().map(|s| s.public_key()),
        1,
    )
    .unwrap();
    named_with_policies::<SimpleArchive>(name, read + write)
}

#[test]
fn typed_ml_dsa_44_select_unselect_and_selection_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let pile_path = dir.path().join("self.pile");
    let key_path = dir.path().join("self.key");
    std::fs::File::create(&pile_path).unwrap();
    signing_key_file::init_typed(&key_path, SCHEME_ML_DSA_44).unwrap();
    let signer = load_typed(&key_path);
    let key_blob = signer.public_key();
    let config_handle = keyed_config_handle(&key_blob).unwrap();

    // Register one named keyed collection so `select`/`selection` display its name.
    let named = {
        let mut p = Pile::open(&pile_path).unwrap();
        let col = p
            .register_collection::<SimpleArchive>(keyed_shared_descriptor("wiki-pq", &[&signer]))
            .unwrap();
        p.close().unwrap();
        col.handle()
    };
    let absent = CollectionHandle::new(*blake3::hash(b"absent-keyed-collection").as_bytes());
    let named_hex = hex::encode(named.raw);
    let absent_hex = hex::encode(absent.raw);

    // Empty keyed configuration reads 0 selected.
    let out = trible_cmd(&["pile", "net", "selection"])
        .arg(&pile_path)
        .arg("--key")
        .arg(&key_path)
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr:\n{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("0 collection(s) named"));

    // Select both named and absent handles under the typed ML-DSA-44 key.
    let out = trible_cmd(&["pile", "net", "select"])
        .arg(&pile_path)
        .arg("--key")
        .arg(&key_path)
        .arg(&named_hex)
        .arg(&absent_hex)
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr:\n{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains(&format!("selected {named_hex} (wiki-pq)")), "{stdout}");
    assert!(stdout.contains(&format!("selected {absent_hex} (no descriptor")), "{stdout}");

    // Read back through core's keyed_config_facts directly.
    {
        let mut p = Pile::open(&pile_path).unwrap();
        let facts = keyed_config_facts(&p.snapshot().unwrap(), config_handle).unwrap();
        assert_eq!(sync_selection(&facts, named), Selection::Selected);
        assert_eq!(sync_selection(&facts, absent), Selection::Selected);
        p.close().unwrap();
    }

    // Unselect named and verify via `selection`.
    let out = trible_cmd(&["pile", "net", "unselect"])
        .arg(&pile_path)
        .arg("--key")
        .arg(&key_path)
        .arg(&named_hex)
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr:\n{}", text(&out.stderr));
    let out = trible_cmd(&["pile", "net", "selection"])
        .arg(&pile_path)
        .arg("--key")
        .arg(&key_path)
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr:\n{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains(&format!("{named_hex} unselected wiki-pq")), "{stdout}");
    assert!(stdout.contains(&format!("{absent_hex} selected   no descriptor")), "{stdout}");
    assert!(stdout.contains("2 collection(s) named in this pile's configuration: 1 selected, 1 unselected."), "{stdout}");

    // Concurrent conflict in keyed config is surfaced by `selection` and settled by `select`.
    {
        let mut p = Pile::open(&pile_path).unwrap();
        let cfg = p
            .register_collection::<SimpleArchive>(keyed_config_descriptor(&key_blob).unwrap())
            .unwrap();
        for selected in [true, false] {
            let state = entity! { &triblespace_core::id::genid() @
                sync_collection: named,
                sync_selected: selected,
            };
            p.commit_keyed(cfg, &signer, state).unwrap();
        }
        p.close().unwrap();
    }
    let out = trible_cmd(&["pile", "net", "selection"])
        .arg(&pile_path)
        .arg("--key")
        .arg(&key_path)
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr:\n{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("conflicted between"), "{}", text(&out.stdout));

    let out = trible_cmd(&["pile", "net", "select"])
        .arg(&pile_path)
        .arg("--key")
        .arg(&key_path)
        .arg(&named_hex)
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr:\n{}", text(&out.stderr));
    let mut p = Pile::open(&pile_path).unwrap();
    let facts = keyed_config_facts(&p.snapshot().unwrap(), config_handle).unwrap();
    assert_eq!(sync_selection(&facts, named), Selection::Selected);
    p.close().unwrap();
}

#[test]
fn typed_ml_dsa_44_sync_records_addresses_health_and_telemetry() {
    let dir = tempfile::tempdir().unwrap();
    let pile_path = dir.path().join("node.pile");
    let key_path = dir.path().join("node.key");
    std::fs::File::create(&pile_path).unwrap();
    signing_key_file::init_typed(&key_path, SCHEME_ML_DSA_44).unwrap();
    let signer = load_typed(&key_path);
    let key_blob = signer.public_key();
    let principal = key_blob.get_handle();
    let handle_hex = hex::encode(principal.raw);
    let config_handle = keyed_config_handle(&key_blob).unwrap();

    // Register one data collection and one keyed telemetry collection.
    let (data_col, tel_col) = {
        let mut p = Pile::open(&pile_path).unwrap();
        let data = p
            .register_collection::<SimpleArchive>(keyed_shared_descriptor("data-pq", &[&signer]))
            .unwrap();
        let tel = p
            .register_collection::<SimpleArchive>(keyed_shared_descriptor("tel-pq", &[&signer]))
            .unwrap();
        p.close().unwrap();
        (data, tel)
    };

    // Select the data collection with the CLI.
    let sel = trible_cmd(&["pile", "net", "select"])
        .arg(&pile_path)
        .arg("--key")
        .arg(&key_path)
        .arg(hex::encode(data_col.handle().raw))
        .output()
        .unwrap();
    assert!(sel.status.success(), "stderr:\n{}", text(&sel.stderr));

    // Run `net sync` for 2 seconds on loopback with --health and --telemetry-collection.
    let tel_hex = hex::encode(tel_col.handle().raw);
    let sync = trible_cmd(&[
        "pile",
        "net",
        "sync",
        "--health",
        "--telemetry-collection",
        &tel_hex,
        "--telemetry-worker",
        "pq-custody",
        "--bind",
        "127.0.0.1:0",
        "--provider-publication-budget",
        "0",
        "--duration",
        "2",
        "--key",
    ])
    .arg(&key_path)
    .arg(&pile_path)
    .output()
    .unwrap();
    let stderr = text(&sync.stderr);
    assert!(sync.status.success(), "sync failed:\n{stderr}");
    assert!(
        stderr.contains(&format!("node: {handle_hex}")),
        "expected node handle {handle_hex} in stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("selected collections: 1"),
        "expected 1 selected collection in stderr:\n{stderr}"
    );
    let bound_addr: SocketAddr = stderr
        .lines()
        .find_map(|line| line.strip_prefix("bound: "))
        .and_then(|s| s.split_whitespace().next())
        .expect("bound line in stderr")
        .parse()
        .expect("bound socket addr");

    // Verify keyed address register recorded the exact bound socket.
    {
        let mut p = Pile::open(&pile_path).unwrap();
        let snap = p.snapshot().unwrap();
        let facts = keyed_config_facts(&snap, config_handle).unwrap();
        let recorded = keyed_sync_addresses(&facts, principal);
        assert_eq!(
            recorded,
            BTreeSet::from([bound_addr]),
            "keyed config must record the sync daemon's bound address"
        );

        // Verify keyed telemetry samples are observable via telemetry::observe.
        let tel_facts: TribleSet = snap.collection(tel_col).unwrap().view().unwrap();
        let now = triblespace_core::clock::epoch_now()
            .to_tai_duration()
            .total_nanoseconds();
        let reports = telemetry::observe(&tel_facts, &snap, now, Duration::from_secs(180));
        assert_eq!(
            reports.len(),
            5,
            "expected 5 keyed telemetry worker roles, got {reports:?}"
        );
        assert!(
            reports
                .iter()
                .all(|r| r.node == principal.raw && r.worker == "pq-custody"),
            "all telemetry reports must attribute to the ML-DSA-44 key handle"
        );
        drop(snap);
        p.close().unwrap();
    }

    // Verify `trible pile net health` reads the keyed health report directly.
    let health = trible_cmd(&["pile", "net", "health"])
        .arg(&pile_path)
        .arg("--key")
        .arg(&key_path)
        .output()
        .unwrap();
    let h_out = text(&health.stdout);
    assert!(
        health.status.success(),
        "net health failed:\n{}",
        text(&health.stderr)
    );
    assert!(
        h_out.contains(&format!("node {handle_hex}: fresh observation")),
        "expected fresh keyed health observation for {handle_hex}, got:\n{h_out}"
    );
}

#[test]
fn two_typed_ml_dsa_44_cli_sync_daemons_reconcile_over_localhost() {
    let dir = tempfile::tempdir().unwrap();
    let key_a = dir.path().join("a.key");
    let key_b = dir.path().join("b.key");
    let pile_a = dir.path().join("a.pile");
    let pile_b = dir.path().join("b.pile");
    std::fs::File::create(&pile_a).unwrap();
    std::fs::File::create(&pile_b).unwrap();

    signing_key_file::init_typed(&key_a, SCHEME_ML_DSA_44).unwrap();
    signing_key_file::init_typed(&key_b, SCHEME_ML_DSA_44).unwrap();
    let signer_a = load_typed(&key_a);
    let signer_b = load_typed(&key_b);
    let desc = keyed_shared_descriptor("cli-two-node-pq", &[&signer_a, &signer_b]);

    let col_handle = {
        let mut pa = Pile::open(&pile_a).unwrap();
        let col = pa.register_collection::<SimpleArchive>(desc.clone()).unwrap();
        pa.commit_keyed(
            col,
            &signer_a,
            entity! { metadata::name: "two-cli-pq-sync-fact" },
        )
        .unwrap();
        pa.close().unwrap();

        let mut pb = Pile::open(&pile_b).unwrap();
        let col_b = pb.register_collection::<SimpleArchive>(desc).unwrap();
        assert_eq!(col_b.handle(), col.handle());
        pb.close().unwrap();
        col.handle()
    };
    let col_hex = hex::encode(col_handle.raw);

    // Both nodes select the collection through the real CLI.
    for (p, k) in [(&pile_a, &key_a), (&pile_b, &key_b)] {
        let out = trible_cmd(&["pile", "net", "select"])
            .arg(p)
            .arg("--key")
            .arg(k)
            .arg(&col_hex)
            .output()
            .unwrap();
        assert!(out.status.success(), "select failed:\n{}", text(&out.stderr));
    }

    let bin = assert_cmd::cargo::cargo_bin("trible");
    let spawn_sync = |p: &Path, k: &Path| {
        StdCommand::new(&bin)
            .env_clear()
            .args([
                "pile",
                "net",
                "sync",
                "--replication",
                "shallow",
                "--provider-publication-budget",
                "0",
                "--duration",
                "25",
                "--key",
            ])
            .arg(k)
            .arg(p)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };

    let mut proc_a = ChildGuard(Some(spawn_sync(&pile_a, &key_a)));
    let mut proc_b = ChildGuard(Some(spawn_sync(&pile_b, &key_b)));

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut arrived = false;
    while Instant::now() < deadline {
        if let Ok(mut pb) = Pile::open(&pile_b) {
            if let Ok(snap) = pb.snapshot() {
                if let Ok(index) = snap.index(&BTreeSet::from([col_handle])) {
                    if index.accepted_keyed_commits_in(col_handle).next().is_some() {
                        arrived = true;
                        drop(snap);
                        let _ = pb.close();
                        break;
                    }
                }
            }
            let _ = pb.close();
        }
        if let Ok(Some(_)) = proc_a.0.as_mut().unwrap().try_wait() {
            break;
        }
        if let Ok(Some(_)) = proc_b.0.as_mut().unwrap().try_wait() {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let out_a = proc_a.kill_and_output();
    let out_b = proc_b.kill_and_output();
    assert!(
        arrived,
        "node B did not receive and admit A's keyed commit over CLI sync.\nA stderr:\n{}\nB stderr:\n{}",
        text(&out_a.stderr),
        text(&out_b.stderr)
    );
}

#[test]
fn typed_ed25519_stays_refused_by_select_selection_health_and_sync() {
    let dir = tempfile::tempdir().unwrap();
    let pile_path = dir.path().join("scratch.pile");
    let key_path = dir.path().join("typed-ed25519.key");
    std::fs::File::create(&pile_path).unwrap();
    signing_key_file::init_typed(&key_path, SCHEME_ED25519).unwrap();
    let before = std::fs::read(&pile_path).unwrap();
    let dummy = hex::encode([0x11u8; 32]);

    for args in [
        vec!["pile", "net", "select", "--key"],
        vec!["pile", "net", "selection", "--key"],
        vec!["pile", "net", "health", "--key"],
        vec!["pile", "net", "sync", "--duration", "1", "--key"],
    ] {
        let mut cmd = trible_cmd(&args);
        cmd.arg(&key_path).arg(&pile_path);
        if args[2] == "select" {
            cmd.arg(&dummy);
        }
        let out = cmd.output().unwrap();
        assert!(
            !out.status.success(),
            "expected typed Ed25519 to be refused by {:?}",
            args
        );
    }
    assert_eq!(
        std::fs::read(&pile_path).unwrap(),
        before,
        "refused typed Ed25519 commands must not touch the pile"
    );
}

#[test]
fn legacy_ed25519_sync_still_works_beside_keyed() {
    let dir = tempfile::tempdir().unwrap();
    let pile_path = dir.path().join("legacy.pile");
    let key_path = dir.path().join("legacy.key");
    std::fs::File::create(&pile_path).unwrap();
    let legacy = signing_key_file::init(&key_path).unwrap();
    let legacy_hex = hex::encode(legacy.verifying_key().to_bytes());

    let sync = trible_cmd(&[
        "pile",
        "net",
        "sync",
        "--health",
        "--bind",
        "127.0.0.1:0",
        "--provider-publication-budget",
        "0",
        "--duration",
        "1",
        "--key",
    ])
    .arg(&key_path)
    .arg(&pile_path)
    .output()
    .unwrap();
    assert!(
        sync.status.success(),
        "legacy sync must keep working:\n{}",
        text(&sync.stderr)
    );

    let health = trible_cmd(&["pile", "net", "health"])
        .arg(&pile_path)
        .arg("--key")
        .arg(&key_path)
        .output()
        .unwrap();
    let h_out = text(&health.stdout);
    assert!(
        health.status.success(),
        "legacy health must keep working:\n{}",
        text(&health.stderr)
    );
    assert!(
        h_out.contains(&format!("node {legacy_hex}: fresh observation")),
        "expected fresh legacy health observation:\n{h_out}"
    );
}
