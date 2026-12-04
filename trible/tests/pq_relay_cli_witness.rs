//! Witness: two `trible pile net sync` processes find each other through a
//! running forked relay and its signed-address directory, and nothing else.
//!
//! Not part of the normal suite: it needs the relay binary, so it is
//! `#[ignore]`d and reads from the environment:
//!
//! - `PQ_WITNESS_RELAY_BIN`: the `iroh-relay` binary to start;
//! - `PQ_WITNESS_CERT_DIR`: a directory with `default.crt` and `default.key`
//!   for `127.0.0.1`, in the relay's manual certificate layout;
//! - `PQ_WITNESS_CA`: the PEM of the CA that certificate chains to.
//!
//! Every child process starts from an empty environment plus what is named
//! here, and the test refuses to start while any `TRIBLESPACE_*`, `PILE` or
//! `PERSONA` variable is set in its own: those point at a live pile and key.
//! Everything runs on loopback with scratch piles and scratch keys. The CA is
//! the only trust root the children have.
//!
//! The writer binds IPv4 loopback only and the reader IPv6 loopback only, so
//! they have no direct path to each other: the relay is the only route.
//!
//! The reader is cold: it holds the collection's descriptor and its own
//! selection, nothing else. The writer's endpoint handle reaches it from that
//! record (the descriptor's ML-DSA-44 quorum root), its address from the
//! directory, and the collection (READ Open) through the relay.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::Blob;
use triblespace_core::capability::capability_action;
use triblespace_core::collection::descriptor::named_with_policies;
use triblespace_core::collection::selection::{write_sync_selection, CONFIG_COLLECTION_NAME};
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::{
    empty_metadata_handle, private_policy, AdmissionPolicy, Collection, CollectionCommit,
    CollectionData, CollectionHandle, CollectionPolicy, CollectionRecord, CollectionStore,
    CollectionStoreExt, ACTION_WRITE,
};
use triblespace_core::inline::Inline;
use triblespace_core::prelude::*;
use triblespace_core::repo::pile::Pile;
use triblespace_core::repo::SnapshotSource;
use triblespace_core::signing::SigningPublicKey;

const RELAY_HTTPS: &str = "127.0.0.1:48543";
const RELAY_HTTP: &str = "127.0.0.1:48180";
const RELAY_METRICS: &str = "127.0.0.1:49190";
const DATA: u8 = 0xA1;

struct Process(&'static str, Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.1.kill();
        let _ = self.1.wait();
    }
}

/// Refuses to run while the environment names a live pile or key.
fn refuse_live_environment() {
    let live: Vec<String> = std::env::vars_os()
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .filter(|k| k == "PILE" || k == "PERSONA" || k.starts_with("TRIBLESPACE_"))
        .collect();
    assert!(
        live.is_empty(),
        "refusing to run: the environment names {live:?}; scrub it first"
    );
}

/// A command with nothing inherited but what is set here.
fn scrubbed(program: impl AsRef<std::ffi::OsStr>, home: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .stdin(Stdio::null());
    command
}

fn env_path(name: &str) -> PathBuf {
    PathBuf::from(std::env::var(name).unwrap_or_else(|_| panic!("{name} is required")))
}

fn wait_for(what: &str, within: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + within;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn new_pile(dir: &Path, name: &str) -> (PathBuf, PathBuf, ed25519_dalek::SigningKey) {
    let pile = dir.join(format!("{name}.pile"));
    let key = dir.join(format!("{name}.key"));
    std::fs::File::create(&pile).unwrap();
    let signer = triblespace_core::signing_key_file::init(&key).unwrap();
    (pile, key, signer)
}

fn select(pile: &mut Pile, config: &ed25519_dalek::SigningKey, collection: CollectionHandle) {
    let handle = pile
        .collection(
            CONFIG_COLLECTION_NAME,
            private_policy(config.verifying_key()),
        )
        .unwrap();
    write_sync_selection(pile, handle, config, collection, true).unwrap();
}

/// The COMMIT data values `path`'s admitted view of `collection` holds.
fn admitted(path: &Path, collection: CollectionHandle) -> (bool, usize) {
    let mut pile = Pile::open(path).unwrap();
    let snapshot = pile.snapshot().unwrap();
    let view = Collection::<SimpleArchive>::open(&snapshot, collection)
        .unwrap()
        .admitted(&snapshot)
        .unwrap();
    let seen = (view.contains(Inline::new([DATA; 32])), view.len());
    drop(snapshot);
    pile.close().unwrap();
    seen
}

fn metrics() -> String {
    let Ok(mut stream) = TcpStream::connect(RELAY_METRICS) else {
        return String::new();
    };
    let _ = stream.write_all(b"GET /metrics HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n");
    let mut body = String::new();
    let _ = stream.read_to_string(&mut body);
    body
}

fn relay_lines(metrics: &str) -> Vec<&str> {
    metrics
        .lines()
        .filter(|l| l.starts_with("relayserver_") && !l.ends_with(" 0"))
        .collect()
}

fn print_log(name: &str, path: &Path) {
    for line in std::fs::read_to_string(path).unwrap_or_default().lines() {
        println!("WITNESS {name}| {line}");
    }
}

#[test]
#[ignore = "needs the relay binary; see the module docs"]
fn two_cli_processes_sync_through_the_relay_and_its_directory_only() {
    refuse_live_environment();
    let relay_bin = env_path("PQ_WITNESS_RELAY_BIN");
    let cert_dir = env_path("PQ_WITNESS_CERT_DIR");
    let ca = env_path("PQ_WITNESS_CA");
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir(&home).unwrap();

    // The writer, its endpoint handle, and a descriptor naming that handle.
    let (writer_pile, writer_key, writer) = new_pile(dir.path(), "writer");
    let writer_endpoint = triblespace_net::identity::endpoint_identity(&writer);
    let writer_handle = writer_endpoint.endpoint_id();
    let key_blob = Blob::<SigningPublicKey>::new(anybytes::Bytes::from_source(
        iroh_base::Identity::from(writer_endpoint).public_key_blob(),
    ));
    assert_eq!(key_blob.get_handle().raw, *writer_handle.as_bytes());
    let descriptor = named_with_policies::<SimpleArchive>(
        "pq relay cli witness",
        CollectionPolicy::new(
            AdmissionPolicy::Open,
            AdmissionPolicy::direct(writer.verifying_key()),
        )
        .fragment()
            + quorum_binding(entity! { capability_action: ACTION_WRITE }, [key_blob], 1).unwrap(),
    );
    let collection = {
        let mut pile = Pile::open(&writer_pile).unwrap();
        let collection = pile
            .register_collection::<SimpleArchive>(descriptor.clone())
            .unwrap()
            .handle();
        select(&mut pile, &writer, collection);
        pile.insert(CollectionRecord::Commit(CollectionCommit::sign(
            &writer,
            collection,
            CollectionData::new([DATA; 32]),
            empty_metadata_handle(),
        )))
        .unwrap();
        pile.close().unwrap();
        collection
    };

    // The cold reader: the descriptor and its own selection, nothing more.
    let (reader_pile, reader_key, reader) = new_pile(dir.path(), "reader");
    {
        let mut pile = Pile::open(&reader_pile).unwrap();
        let registered = pile
            .register_collection::<SimpleArchive>(descriptor)
            .unwrap()
            .handle();
        assert_eq!(registered, collection);
        select(&mut pile, &reader, collection);
        pile.close().unwrap();
    }
    assert_eq!(
        admitted(&reader_pile, collection),
        (false, 0),
        "the reader starts cold"
    );

    // The relay, as deployed but on loopback with the local CA's certificate.
    let state = dir.path().join("statements");
    let config = dir.path().join("relay.toml");
    std::fs::write(
        &config,
        format!(
            r#"http_bind_addr = "{RELAY_HTTP}"
enable_quic_addr_discovery = false
enable_metrics = true
metrics_bind_addr = "{RELAY_METRICS}"
access = "everyone"

[tls]
https_bind_addr = "{RELAY_HTTPS}"
cert_mode = "Manual"
cert_dir = "{}"

[limits]
accept_conn_limit = 50.0
accept_conn_burst = 200
connections_per_endpoint = 4

[limits.client.rx]
bytes_per_second = 1048576
max_burst_bytes = 4194304

[directory]
state_path = "{}"
max_endpoints = 100000
put_burst = 4
put_refill_secs = 60
mark_retention_days = 30
"#,
            cert_dir.display(),
            state.display()
        ),
    )
    .unwrap();
    let relay_log = dir.path().join("relay.log");
    let log = std::fs::File::create(&relay_log).unwrap();
    let _relay = Process(
        "relay",
        scrubbed(&relay_bin, &home)
            .arg("--config-path")
            .arg(&config)
            .env("RUST_LOG", "info,iroh_relay::server::directory=debug")
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap(),
    );
    wait_for("the relay to listen", Duration::from_secs(30), || {
        TcpStream::connect(RELAY_HTTPS).is_ok()
    });

    let relay_url = format!("https://{RELAY_HTTPS}");
    let directory_url = format!("https://{RELAY_HTTPS}/statements");
    let sync = |pile: &Path, key: &Path, bind: &str, secs: u64, log: &Path| {
        let file = std::fs::File::create(log).unwrap();
        let mut command = scrubbed(env!("CARGO_BIN_EXE_trible"), &home);
        command
            .args(["pile", "net", "sync"])
            .arg(pile)
            .arg("--key")
            .arg(key)
            .args(["--bind", bind])
            .args(["--relay", &relay_url])
            .args(["--directory", &directory_url])
            .args(["--provider-publication-budget", "0"])
            .args(["--duration", &secs.to_string()])
            .env("SSL_CERT_FILE", &ca)
            .env("RUST_LOG", "info")
            .stdout(file.try_clone().unwrap())
            .stderr(file);
        println!("WITNESS spawn {command:?}");
        command.spawn().unwrap()
    };

    // The writer first; it is up once its statement is durable in the directory.
    let writer_log = dir.path().join("writer.log");
    let mut writer_process = Process(
        "writer",
        sync(&writer_pile, &writer_key, "127.0.0.1:0", 120, &writer_log),
    );
    wait_for("the writer's statement", Duration::from_secs(60), || {
        std::fs::metadata(&state)
            .map(|m| m.len() > 0)
            .unwrap_or(false)
    });
    let after_writer = std::fs::metadata(&state).unwrap().len();

    // The reader: only IPv6 loopback, so only the relay reaches the writer.
    let reader_log = dir.path().join("reader.log");
    let started = Instant::now();
    let mut reader_process = Process(
        "reader",
        sync(&reader_pile, &reader_key, "[::1]:0", 60, &reader_log),
    );
    let reader_status = reader_process.1.wait().unwrap();
    let reader_took = started.elapsed();
    let relay_metrics = metrics();
    let _ = writer_process.1.kill();
    let writer_status = writer_process.1.wait().unwrap();

    print_log("writer", &writer_log);
    print_log("reader", &reader_log);
    print_log("relay", &relay_log);
    for line in relay_lines(&relay_metrics) {
        println!("WITNESS metrics| {line}");
    }
    let seen = admitted(&reader_pile, collection);
    let writer_seen = admitted(&writer_pile, collection);
    println!(
        "WITNESS writer_handle={writer_handle} collection={} statements_file after_writer={after_writer} end={} reader_exit={reader_status} after={reader_took:?} writer_exit={writer_status}",
        hex::encode(collection.raw),
        std::fs::metadata(&state).unwrap().len(),
    );
    println!(
        "WITNESS admitted writer: has_commit={} len={}; reader: has_commit={} len={}",
        writer_seen.0, writer_seen.1, seen.0, seen.1
    );
    let reader_text = std::fs::read_to_string(&reader_log).unwrap();
    assert!(reader_status.success(), "the reader exits cleanly");
    assert!(
        reader_text.contains(&format!("relays: {relay_url}")),
        "the reader homes on the given relay only"
    );
    assert_eq!(
        seen,
        (true, 1),
        "the writer's commit reaches the cold reader"
    );
}
