//! Real process-signal tests over disposable local piles. Reopening checks the
//! completed append prefix, not power-loss durability; the normal exit and lack
//! of a Pile Drop warning exercise the command's explicit close path.
#![cfg(unix)]

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::capability::capability_action;
use triblespace_core::collection::descriptor::named_with_policies;
use triblespace_core::collection::selection::{
    keyed_config_facts, keyed_config_handle, keyed_sync_addresses,
};
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::{CollectionStoreExt, ACTION_READ, ACTION_WRITE};
use triblespace_core::prelude::*;
use triblespace_core::repo::pile::Pile;
use triblespace_core::repo::SnapshotSource;
use triblespace_core::signing::{Signer, SCHEME_ML_DSA_44};
use triblespace_core::signing_key_file::{self, LoadedKey};
use triblespace_core::trible::Fragment;

/// A collection whose READ and WRITE are each a 1-of-1 ML-DSA-44 quorum of
/// `member`, the descriptor a /38 node writes its own records under.
fn keyed_descriptor(name: &str, member: &Signer) -> Fragment {
    let read = quorum_binding(
        entity! { capability_action: ACTION_READ },
        [member.public_key()],
        1,
    )
    .unwrap();
    let write = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [member.public_key()],
        1,
    )
    .unwrap();
    named_with_policies::<SimpleArchive>(name, read + write)
}

fn typed_node_key(path: &Path) -> Signer {
    signing_key_file::init_typed(path, SCHEME_ML_DSA_44).unwrap();
    match signing_key_file::load_any(path).unwrap() {
        LoadedKey::Typed(signer) => signer,
        LoadedKey::Legacy(_) => panic!("typed key expected"),
    }
}

/// A child `trible` that inherits none of the developer's live pile, keys,
/// contacts or model roots.
fn scrubbed_trible() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_trible"));
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if name == "PILE"
            || name == "PERSONA"
            || name.starts_with("TRIBLESPACE_")
            || name.starts_with("NOMIC_")
        {
            command.env_remove(key);
        }
    }
    command
}

struct SyncProcess(Child);

impl Drop for SyncProcess {
    fn drop(&mut self) {
        // A failed assertion must not leave an endpoint or a pile writer alive.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn sync_closes_on_signal(signal: &str, explicit_health_collection: bool) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("sync.pile");
    let key_path = directory.path().join("self.key");
    let log_path = directory.path().join("sync.log");
    std::fs::File::create(&path).unwrap();
    let signer = typed_node_key(&key_path);
    let key_blob = signer.public_key();
    let principal = key_blob.get_handle();
    let handle_hex = hex::encode(principal.raw);
    let mut pile = Pile::open(&path).unwrap();
    let collection = pile
        .register_collection::<SimpleArchive>(keyed_descriptor("local signal fixture", &signer))
        .unwrap();
    pile.close().unwrap();
    let before = std::fs::metadata(&path).unwrap().len();

    let log = std::fs::File::create(&log_path).unwrap();
    let mut command = scrubbed_trible();
    command
        .args(["pile", "net", "sync"])
        .arg(&path)
        .arg("--key")
        .arg(&key_path)
        // No peer is configured and provider announcements are disabled. The
        // normal transport may still use discovery/relay infrastructure.
        .args(["--provider-publication-budget", "0"]);
    if explicit_health_collection {
        // Destination alone enables reporting, with no --health or extra key.
        command.args(["--health-collection", &hex::encode(collection.handle().raw)]);
    } else {
        command.arg("--health");
    }
    command
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log);
    let mut process = SyncProcess(command.spawn().unwrap());
    let startup_deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let log = std::fs::read_to_string(&log_path).unwrap();
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "sync exited before readiness: {log}"
        );
        // The initial health COMMIT precedes this message. There is an actual
        // unclosed mutation when we stop, even though no remote peer is used.
        if log.contains("live collection repair active.") {
            assert!(log.contains("selected collections: 0"), "{log}");
            break;
        }
        assert!(Instant::now() < startup_deadline, "sync did not arm: {log}");
        std::thread::sleep(Duration::from_millis(20));
    }
    // The pile's configuration selects the fixture while sync runs, from
    // another writer as the faculties would, and sync follows it.
    let select = scrubbed_trible()
        .args(["pile", "net", "select"])
        .arg(&path)
        .arg("--key")
        .arg(&key_path)
        .arg(hex::encode(collection.handle().raw))
        .output()
        .unwrap();
    assert!(
        select.status.success(),
        "{}",
        String::from_utf8_lossy(&select.stderr)
    );
    let selection_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let log = std::fs::read_to_string(&log_path).unwrap();
        if log.contains("selected collections: 1") {
            break;
        }
        assert!(
            Instant::now() < selection_deadline,
            "sync did not follow the selection: {log}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(Command::new("kill")
        .args([signal, &process.0.id().to_string()])
        .status()
        .unwrap()
        .success());
    let shutdown_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = process.0.try_wait().unwrap() {
            assert!(
                status.success(),
                "{signal} did not close sync normally: {status}\n{}",
                std::fs::read_to_string(&log_path).unwrap()
            );
            break;
        }
        assert!(
            Instant::now() < shutdown_deadline,
            "{signal} did not stop sync"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let log = std::fs::read_to_string(&log_path).unwrap();
    assert!(log.contains("sync stopped; closing pile"), "{log}");
    assert!(
        !log.contains("Pile dropped without calling close()"),
        "{log}"
    );
    assert!(
        std::fs::metadata(&path).unwrap().len() > before,
        "the health COMMIT must survive"
    );
    // The process's endpoint is its own typed ML-DSA-44 key, named by that
    // key's handle, which is also its health author and reported observer.
    assert!(log.contains(&format!("node: {handle_hex}")), "{log}");
    let mut health = scrubbed_trible();
    health
        .args(["pile", "net", "health"])
        .arg(&path)
        .arg("--key")
        .arg(&key_path);
    if explicit_health_collection {
        health.args(["--collection", &hex::encode(collection.handle().raw)]);
    }
    let health = health.output().unwrap();
    let reported = String::from_utf8_lossy(&health.stdout);
    assert!(
        health.status.success(),
        "{}",
        String::from_utf8_lossy(&health.stderr)
    );
    assert!(
        reported.contains(&format!("node {handle_hex}: fresh observation")),
        "a real signed report must name its observer:\n{reported}"
    );
    // Where the daemon listened, for a process that opens this pile with its
    // key: sockets bound on every interface, recorded as loopback.
    let mut pile = Pile::open(&path).unwrap();
    let snapshot = pile.snapshot().unwrap();
    let facts = keyed_config_facts(&snapshot, keyed_config_handle(&key_blob).unwrap()).unwrap();
    let recorded = keyed_sync_addresses(&facts, principal);
    assert!(!recorded.is_empty(), "{log}");
    assert!(
        recorded.iter().all(|address| address.ip().is_loopback()),
        "{recorded:?}"
    );
    drop(snapshot);
    pile.close().unwrap();
}

#[test]
fn sync_closes_on_sigint() {
    sync_closes_on_signal("-INT", false);
}

#[test]
fn sync_closes_on_sigterm() {
    sync_closes_on_signal("-TERM", true);
}

#[test]
fn health_preflight_rejects_unadmitted_and_derived_destinations_without_appending() {
    use triblespace_core::capability::policy::resource_policy;
    use triblespace_core::collection::{
        collection_mapping, collection_representation, collection_source, mapping_algorithm,
        KIND_COLLECTION_DESCRIPTOR, KIND_COLLECTION_MAPPING,
    };
    use triblespace_core::metadata::{self, MetaDescribe};

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("health.pile");
    let key_path = directory.path().join("self.key");
    let signer = typed_node_key(&key_path);
    std::fs::File::create(&path).unwrap();
    let mut pile = Pile::open(&path).unwrap();
    let other = Signer::ml_dsa_44_from_seed(&[92; 32]).unwrap();
    let wrong = pile
        .register_collection::<SimpleArchive>(keyed_descriptor("other author", &other))
        .unwrap();
    let algorithm = genid();
    let mapping = entity! {
        metadata::tag: KIND_COLLECTION_MAPPING, mapping_algorithm: &algorithm
    };
    let policies = quorum_binding(
        entity! { capability_action: ACTION_READ },
        [signer.public_key()],
        1,
    )
    .unwrap()
        + quorum_binding(
            entity! { capability_action: ACTION_WRITE },
            [signer.public_key()],
            1,
        )
        .unwrap();
    let derived = pile
        .register_collection::<SimpleArchive>(entity! {
            metadata::tag: KIND_COLLECTION_DESCRIPTOR,
            collection_source: wrong.handle(),
            resource_policy*: policies,
            collection_representation*: SimpleArchive::describe(),
            collection_mapping*: mapping,
        })
        .unwrap();
    pile.close().unwrap();
    let before = std::fs::read(&path).unwrap();
    for (destination, message) in [
        (wrong, "node key is not admitted by the health destination"),
        (derived, "health destination must be a source collection"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_trible"))
            .env_clear()
            .args(["pile", "net", "sync"])
            .arg(&path)
            .arg("--key")
            .arg(&key_path)
            .args([
                "--health-collection",
                &hex::encode(destination.handle().raw),
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(message), "{stderr}");
        assert!(
            !stderr.contains("live collection repair active"),
            "{stderr}"
        );
        assert!(
            !stderr.contains("Pile dropped without calling close()"),
            "{stderr}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
}
