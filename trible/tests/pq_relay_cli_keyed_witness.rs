//! Witness: a signed keyed COMMIT and its payload cross between two
//! `trible pile net sync` processes through a running forked relay and its
//! signed-address directory, and nothing else.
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
//! selection, nothing else -- no claim, no proof, no payload. The writer's
//! endpoint handle reaches it from that record (one of the descriptor's
//! ML-DSA-44 quorum roots), its address from the directory, and the
//! collection (READ Open) through the relay: the keyed claim on its walk, the
//! WRITE proof by grant gossip, and the payload by shallow hydration once the
//! reader's own admission accepted the claim. The reader's pile is then
//! reopened and its payload compared with the writer's byte for byte.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anybytes::Bytes;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::blob::{Blob, IntoBlob};
use triblespace_core::capability::capability_action;
use triblespace_core::capability::keyed::KeyedCapabilityProof;
use triblespace_core::collection::descriptor::named_with_policies;
use triblespace_core::collection::selection::{write_sync_selection, CONFIG_COLLECTION_NAME};
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::{
    private_policy, write_capability, AdmissionPolicy, CollectionHandle, CollectionPolicy,
    CollectionSnapshotExt, CollectionStoreExt, CoverageRead, KeyedCommit, ACTION_WRITE,
};
use triblespace_core::inline::Inline;
use triblespace_core::metadata;
use triblespace_core::prelude::*;
use triblespace_core::repo::pile::Pile;
use triblespace_core::repo::{
    BlobStoreGet, BlobStorePut, KeyedCommitRead, KeyedProofStore, SnapshotSource,
};
use triblespace_core::signing::{Signer, SigningPublicKey, SigningSignature};
use triblespace_core::trible::Fragment;

const RELAY_HTTPS: &str = "127.0.0.1:48544";
const RELAY_HTTP: &str = "127.0.0.1:48181";
const RELAY_METRICS: &str = "127.0.0.1:49191";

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

/// What `path`'s pile admits of `collection`: its keyed claims as stored,
/// the accepted ones, the unadmitted count, the view, and the bytes of the
/// first accepted claim's data.
struct Seen {
    stored: Vec<KeyedCommit>,
    accepted: Vec<KeyedCommit>,
    unadmitted: usize,
    view: TribleSet,
    payload: Option<Bytes>,
}

fn seen(path: &Path, collection: triblespace_core::collection::Collection<SimpleArchive>) -> Seen {
    let mut pile = Pile::open(path).unwrap();
    let snapshot = pile.snapshot().unwrap();
    let handle = collection.handle();
    let index = snapshot
        .index(&std::collections::BTreeSet::from([handle]))
        .unwrap();
    let accepted: Vec<KeyedCommit> = index.accepted_keyed_commits_in(handle).copied().collect();
    let payload = accepted.first().and_then(|claim| {
        BlobStoreGet::get::<Bytes, UnknownBlob>(&snapshot, Inline::new(claim.data().raw)).ok()
    });
    let seen = Seen {
        stored: snapshot.keyed_commits(handle).unwrap(),
        accepted,
        unadmitted: index.unadmitted_keyed_in(handle),
        view: snapshot
            .collection(collection)
            .unwrap()
            .view::<TribleSet>()
            .unwrap(),
        payload,
    };
    drop(index);
    drop(snapshot);
    pile.close().unwrap();
    seen
}

/// A payload of more than one fact and more than one block.
fn payload() -> Fragment {
    let mut fragment = entity! { metadata::name: "relay keyed payload" };
    for i in 0..256 {
        fragment += entity! { metadata::name: format!("relay keyed fact {i:04}") };
    }
    fragment
}

/// `text` without terminal colour sequences.
fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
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
fn a_keyed_commit_and_its_payload_cross_the_relay_to_a_cold_reader() {
    refuse_live_environment();
    let relay_bin = env_path("PQ_WITNESS_RELAY_BIN");
    let cert_dir = env_path("PQ_WITNESS_CERT_DIR");
    let ca = env_path("PQ_WITNESS_CA");
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir(&home).unwrap();

    // The writer and its endpoint handle; an offline WRITE root and the
    // claim's author, neither a node.
    let (writer_pile, writer_key, writer) = new_pile(dir.path(), "writer");
    let writer_endpoint = triblespace_net::identity::endpoint_identity(&writer);
    let writer_handle = writer_endpoint.endpoint_id();
    let key_blob = Blob::<SigningPublicKey>::new(anybytes::Bytes::from_source(
        iroh_base::Identity::from(writer_endpoint).public_key_blob(),
    ));
    assert_eq!(key_blob.get_handle().raw, *writer_handle.as_bytes());
    let root = Signer::ml_dsa_44_from_seed(&[0x91; 32]).unwrap();
    let author = Signer::ml_dsa_44_from_seed(&[0x92; 32]).unwrap();
    let descriptor = named_with_policies::<SimpleArchive>(
        "pq relay cli keyed witness",
        CollectionPolicy::new(
            AdmissionPolicy::Open,
            AdmissionPolicy::direct(writer.verifying_key()),
        )
        .fragment()
            + quorum_binding(
                entity! { capability_action: ACTION_WRITE },
                [key_blob, root.public_key()],
                1,
            )
            .unwrap(),
    );
    let fragment = payload();
    let expected = fragment.facts().clone();
    let (collection, claim) = {
        let mut pile = Pile::open(&writer_pile).unwrap();
        let collection = pile
            .register_collection::<SimpleArchive>(descriptor.clone())
            .unwrap();
        select(&mut pile, &writer, collection.handle());
        let claim = pile.commit_keyed(collection, &author, fragment).unwrap();
        let (proof, signature) = KeyedCapabilityProof::new(
            collection.handle().into(),
            &root,
            write_capability(),
            author.public_key().get_handle(),
        )
        .unwrap();
        pile.put::<SigningSignature, _>(signature).unwrap();
        pile.insert_keyed_proof(&proof).unwrap();
        pile.close().unwrap();
        (collection, claim)
    };
    let data: Blob<SimpleArchive> = expected.clone().to_blob();
    assert_eq!(claim.data().raw, data.get_handle().raw);
    let writer_seen = seen(&writer_pile, collection);
    assert_eq!(
        writer_seen.accepted,
        vec![claim],
        "the writer admits its claim"
    );
    let writer_bytes = writer_seen.payload.expect("the writer holds the payload");
    assert!(expected.len() > 256 && writer_bytes.len() > 4096);

    // The cold reader: the descriptor and its own selection, nothing more.
    let (reader_pile, reader_key, reader) = new_pile(dir.path(), "reader");
    {
        let mut pile = Pile::open(&reader_pile).unwrap();
        let registered = pile
            .register_collection::<SimpleArchive>(descriptor)
            .unwrap()
            .handle();
        assert_eq!(registered, collection.handle());
        select(&mut pile, &reader, registered);
        pile.close().unwrap();
    }
    let cold = seen(&reader_pile, collection);
    assert!(cold.stored.is_empty() && cold.accepted.is_empty() && cold.view.is_empty());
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
            .args(["--replication", "shallow"])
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
        sync(&writer_pile, &writer_key, "127.0.0.1:0", 150, &writer_log),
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
        sync(&reader_pile, &reader_key, "[::1]:0", 90, &reader_log),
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
    let after = seen(&reader_pile, collection);
    let reader_text = plain(&std::fs::read_to_string(&reader_log).unwrap());
    let paths: Vec<&str> = reader_text
        .lines()
        .filter(|line| line.contains("iroh connection selected path"))
        .collect();
    println!(
        "WITNESS writer_handle={writer_handle} collection={} claim={} reader_exit={reader_status} after={reader_took:?} writer_exit={writer_status}",
        hex::encode(collection.handle().raw),
        hex::encode(claim.fingerprint().raw()),
    );
    for path in &paths {
        println!("WITNESS path| {path}");
    }
    println!(
        "WITNESS reader: stored={} accepted={} unadmitted={} facts={} payload_bytes={:?}; writer payload_bytes={}",
        after.stored.len(),
        after.accepted.len(),
        after.unadmitted,
        after.view.len(),
        after.payload.as_ref().map(|bytes| bytes.len()),
        writer_bytes.len(),
    );
    assert!(reader_status.success(), "the reader exits cleanly");
    assert!(
        reader_text.contains(&format!("relays: {relay_url}")),
        "the reader homes on the given relay only"
    );
    assert!(
        paths
            .iter()
            .any(|line| line.contains("remote=Relay(") && line.contains("direct=false")),
        "the reader reached the writer through the relay"
    );
    assert!(
        !paths.iter().any(|line| line.contains("direct=true")),
        "the reader never had a direct path"
    );
    assert_eq!(after.stored, vec![claim], "the claim crossed, once");
    assert_eq!(after.accepted, vec![claim], "the reader admits it");
    assert_eq!(after.unadmitted, 0);
    assert_eq!(after.view, expected, "the reader's view is the payload");
    assert_eq!(
        after.payload.as_deref(),
        Some(&writer_bytes[..]),
        "the payload, byte for byte"
    );
}
