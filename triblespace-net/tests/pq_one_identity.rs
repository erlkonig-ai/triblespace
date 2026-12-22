//! One ML-DSA-44 key file is one host on `/triblespace/pile-sync/39`: the key
//! its pile writer signs keyed records with is the key its endpoint
//! authenticates with, so a reader sees one handle three times -- in the key
//! file, as the claim's author, and as the authenticated remote id of the
//! host that sent it. And a host carries keyed records it did not sign: the
//! author stays the record's signer, not its carrier.
//!
//! Real forked endpoints on loopback sockets, real piles on the store
//! `trible pile net sync` opens (`Covered<Repairing<PileFile>>`), scratch key
//! files and scratch piles only. The pile writer is triblespace-core's keyed
//! writer, [`Pile::commit_keyed`].

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Once;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use iroh::endpoint::presets;
use iroh::{Endpoint, Identity, MlDsa44SecretKey, RelayMode};
use iroh_base::{EndpointAddr, TransportAddr};
use triblespace_core::blob::TryFromBlob;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::capability::capability_action;
use triblespace_core::capability::keyed::KeyedCapabilityProof;
use triblespace_core::collection::covered::Covered;
use triblespace_core::collection::descriptor::named_with_policies;
use triblespace_core::collection::selection::{CONFIG_COLLECTION_NAME, write_sync_selection};
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::{
    ACTION_READ, ACTION_WRITE, Collection, CollectionHandle, CollectionStoreExt, CoverageRead,
    KeyedCommit, private_policy, write_capability,
};
use triblespace_core::metadata;
use triblespace_core::prelude::entity;
use triblespace_core::repo::pile::{Pile, PileFile};
use triblespace_core::repo::{BlobStorePut, KeyedCommitRead, KeyedProofStore, SnapshotSource};
use triblespace_core::signing::{self, PublicKey, SCHEME_ML_DSA_44, Signer, SigningSignature};
use triblespace_core::signing_key_file::{self, LoadedKey};
use triblespace_core::trible::Fragment;
use triblespace_net::host::{self, PeerConfig};
use triblespace_net::identity::endpoint_identity_of;
use triblespace_net::peer::{Peer, Repairing};
use triblespace_net::reconcile::{Reconciler, ReplicationMode};
use triblespace_net::transport::iroh::{bind_with_endpoint, transport_crypto_provider};

/// The real storage path, as `trible pile net sync` opens a pile.
type PileStore = Covered<Repairing<PileFile>>;

const DEADLINE: Duration = Duration::from_secs(60);

fn init_tracing() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
            )
            .with_test_writer()
            .try_init();
    });
}

/// One independent load of a typed key file through core's validated loader.
fn load(path: &Path) -> Signer {
    match signing_key_file::load_any(path).expect("load the key file") {
        LoadedKey::Typed(signer) => signer,
        LoadedKey::Legacy(_) => panic!("the key file is legacy Ed25519"),
    }
}

/// A fresh scratch ML-DSA-44 key file at `path`, and core's handle of it.
fn key_file(path: &Path) -> [u8; 32] {
    let created = signing_key_file::init_typed(path, SCHEME_ML_DSA_44).unwrap();
    signing_key_file::signer_handle(&created)
}

fn handle(signer: &Signer) -> [u8; 32] {
    signing_key_file::signer_handle(signer)
}

/// A key that is never a host.
fn offline(seed: u8) -> Signer {
    Signer::ml_dsa_44_from_seed(&[seed; 32]).unwrap()
}

/// A forked endpoint on one loopback socket with the production crypto
/// provider, no relay and no address lookup.
async fn loopback(identity: impl Into<Identity>) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .identity(identity)
        .crypto_provider(transport_crypto_provider())
        .relay_mode(RelayMode::Disabled)
        .clear_address_lookup()
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap()
}

fn ip_addr(ep: &Endpoint) -> EndpointAddr {
    EndpointAddr::from_parts(ep.id(), ep.bound_sockets().into_iter().map(TransportAddr::Ip))
}

/// A host on loopback over the `/39` adapter, its pile configured under
/// `config`, first dialling `daemon`, whose address it is told. It publishes
/// no DHT provider records.
fn bring_up(
    endpoint: Endpoint,
    harness: triblespace_net::transport::Harness<triblespace_net::transport::iroh::IrohTransport>,
    config: &SigningKey,
    store: PileStore,
    daemon: Option<&Endpoint>,
) -> Peer<PileStore> {
    if let Some(daemon) = daemon {
        harness.transport.learn(ip_addr(daemon));
    }
    let (sender, receiver, wiring) = host::wire(endpoint.id(), config.verifying_key());
    tokio::spawn(host::run_host(
        harness,
        PeerConfig {
            daemon: daemon.map(|daemon| host::SyncDaemon::endpoint(daemon.id())),
            provider_publication_budget: Some(0),
            bind: None,
            relays: Vec::new(),
            mesh: None,
        },
        wiring,
    ));
    Peer::with_wiring(store, sender, receiver)
}

async fn host_on(
    identity: impl Into<Identity>,
    config: &SigningKey,
    store: PileStore,
    daemon: Option<&Endpoint>,
) -> (Peer<PileStore>, Endpoint) {
    let endpoint = loopback(identity).await;
    let harness = bind_with_endpoint(endpoint.clone()).await;
    (bring_up(endpoint.clone(), harness, config, store, daemon), endpoint)
}

fn open(path: &Path) -> PileStore {
    Covered::new(Repairing::new(PileFile::open(path).unwrap()))
}

/// A pile at `path` holding `descriptor`, selected for sync under `config`.
fn pile(path: &Path, config: &SigningKey, descriptor: &Fragment) -> (Pile, Collection<SimpleArchive>) {
    std::fs::File::create(path).unwrap();
    let mut pile = Pile::open(path).unwrap();
    let selection = pile
        .collection(CONFIG_COLLECTION_NAME, private_policy(config.verifying_key()))
        .unwrap();
    let collection = pile
        .register_collection::<SimpleArchive>(descriptor.clone())
        .unwrap();
    write_sync_selection(&mut pile, selection, config, collection.handle(), true).unwrap();
    (pile, collection)
}

/// A collection whose READ is a one-of quorum of `readers` and whose WRITE
/// is a one-of quorum of `writers`, all ML-DSA-44.
fn descriptor(name: &str, readers: &[&Signer], writers: &[&Signer]) -> Fragment {
    let read = quorum_binding(
        entity! { capability_action: ACTION_READ },
        readers.iter().map(|s| s.public_key()),
        1,
    )
    .unwrap();
    let write = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        writers.iter().map(|s| s.public_key()),
        1,
    )
    .unwrap();
    named_with_policies::<SimpleArchive>(name, read + write)
}

fn payload(label: &str) -> Fragment {
    let mut fragment = entity! { metadata::name: format!("{label} payload") };
    for i in 0..16 {
        fragment += entity! { metadata::name: format!("{label} fact {i:02}") };
    }
    fragment
}

/// The keyed COMMITs `peer`'s own admission accepted in `collection`.
fn accepted(peer: &mut Peer<PileStore>, collection: CollectionHandle) -> Vec<KeyedCommit> {
    peer.refresh();
    let snapshot = peer.snapshot().unwrap();
    let index = snapshot.index(&BTreeSet::from([collection])).unwrap();
    index.accepted_keyed_commits_in(collection).copied().collect()
}

/// The keyed COMMITs `peer` stores in `collection`, accepted or not.
fn stored(peer: &mut Peer<PileStore>, collection: CollectionHandle) -> Vec<KeyedCommit> {
    peer.refresh();
    peer.snapshot().unwrap().keyed_commits(collection).unwrap()
}

/// The authenticated remote ids `peer` holds a peering with for `collection`.
fn peered_with(peer: &Peer<PileStore>, collection: CollectionHandle) -> BTreeSet<[u8; 32]> {
    peer.health()
        .peerings
        .iter()
        .filter(|p| p.collection == collection)
        .map(|p| p.peer)
        .collect()
}

/// Reconcile `reader` until its own admission accepts a keyed COMMIT of
/// `collection`, refreshing `writer`; the accepted claims, or none at the
/// deadline.
async fn admitted(
    reader: &mut Peer<PileStore>,
    writer: &mut Peer<PileStore>,
    collection: CollectionHandle,
) -> Vec<KeyedCommit> {
    let mut reconciler = Reconciler::with_backoff(Duration::from_millis(100), Duration::from_secs(1))
        .with_replication(ReplicationMode::Shallow, [collection])
        .with_fetch_budget(Duration::from_secs(2));
    let found = tokio::time::timeout(DEADLINE, async {
        loop {
            writer.refresh();
            let claims = accepted(reader, collection);
            if !claims.is_empty() {
                return claims;
            }
            reconciler.tick(reader).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    found.unwrap_or_default()
}

/// The witness for the fork's constructor, on this exact pairing: a key file
/// loaded by core and handed to the fork whole names one endpoint, and core
/// verifies what that endpoint signs.
#[test]
fn a_key_file_loaded_by_core_and_by_the_fork_names_one_endpoint() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("scratch.key");
    let created = key_file(&path);

    let core = load(&path);
    assert_eq!(handle(&core), created);

    let Signer::MlDsa44(pair) = load(&path) else {
        panic!("the key file is typed, but not ML-DSA-44");
    };
    let key = MlDsa44SecretKey::from_key_pair(pair).expect("an ML-DSA-44 pair");
    let identity = Identity::from(key);
    assert_eq!(identity.endpoint_id().as_bytes(), &created);

    let public = PublicKey::try_from_blob(core.public_key()).unwrap();
    let message = b"one key file, one endpoint";
    let signature = identity.sign(message).unwrap();
    signing::verify(&public, message, &signature).expect("core verifies the fork's signature");

    // Net's own path from a loaded key to an endpoint identity is the same.
    let net = endpoint_identity_of(load(&path)).unwrap();
    assert_eq!(net.endpoint_id().as_bytes(), &created);
}

/// The ML-only loader still refuses an Ed25519 key.
#[test]
fn the_ml_only_loader_needs_an_ml_dsa_44_key() {
    let ed = Signer::Ed25519(SigningKey::from_bytes(&[0x3E; 32]));
    assert!(endpoint_identity_of(ed).is_err());
}

/// W1: host A publishes a keyed record with its own key file, and host B,
/// starting cold, admits it. The key file's handle, the claim's author and
/// B's authenticated remote id for A are one value. `delegated` is W1b: an
/// offline root grants A WRITE by a keyed proof; otherwise (W1a) A is the
/// collection's own WRITE root.
async fn one_key_one_author_one_endpoint(delegated: bool) {
    init_tracing();
    let directory = tempfile::tempdir().unwrap();
    let a_key = directory.path().join("a.key");
    let a_handle = key_file(&a_key);
    let a_writer = load(&a_key);
    assert_eq!(handle(&a_writer), a_handle);
    let (a_config, b_config) = (
        SigningKey::from_bytes(&[0xD1; 32]),
        SigningKey::from_bytes(&[0xD2; 32]),
    );
    let b_identity = offline(0xD3);
    let root = offline(0xD4);
    let writers: Vec<&Signer> = if delegated { vec![&root] } else { vec![&a_writer] };
    let descriptor = descriptor(
        if delegated { "w1b delegated" } else { "w1a self-root" },
        &[&a_writer, &b_identity],
        &writers,
    );

    let (a_path, b_path) = (directory.path().join("a.pile"), directory.path().join("b.pile"));
    let (mut a_pile, collection) = pile(&a_path, &a_config, &descriptor);
    let claim = a_pile
        .commit_keyed(collection, &a_writer, payload("w1"))
        .unwrap();
    if delegated {
        let (proof, signature) = KeyedCapabilityProof::new(
            collection.handle().into(),
            &root,
            write_capability(),
            a_writer.public_key().get_handle(),
        )
        .unwrap();
        a_pile.put::<SigningSignature, _>(signature).unwrap();
        a_pile.insert_keyed_proof(&proof).unwrap();
    }
    a_pile.close().unwrap();
    let (b_pile, b_collection) = pile(&b_path, &b_config, &descriptor);
    assert_eq!(b_collection.handle(), collection.handle());
    b_pile.close().unwrap();
    let collection = collection.handle();

    // A's endpoint is made from its key file, loaded again on its own.
    let a_endpoint_key = endpoint_identity_of(load(&a_key)).unwrap(); // W1 endpoint
    let (mut a, a_ep) = host_on(a_endpoint_key, &a_config, open(&a_path), None).await;
    let Signer::MlDsa44(b_pair) = b_identity else { unreachable!() };
    let b_endpoint_key = MlDsa44SecretKey::from_key_pair(b_pair).unwrap();
    let (mut b, _b_ep) = host_on(b_endpoint_key, &b_config, open(&b_path), Some(&a_ep)).await;
    assert!(stored(&mut b, collection).is_empty(), "B starts cold");
    for host in [&mut a, &mut b] {
        host.activate_collection(collection);
    }

    let claims = admitted(&mut b, &mut a, collection).await;
    assert_eq!(claims, vec![claim], "B admits A's one keyed record");
    let author = claims[0].public_key().raw;
    let remote = peered_with(&b, collection);
    assert_eq!(author, a_handle, "the claim's author is the key file's handle");
    assert_eq!(
        remote,
        BTreeSet::from([a_handle]),
        "B authenticated A as the key file's handle"
    );
    assert_eq!(*a_ep.id().as_bytes(), a_handle);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w1a_a_self_root_host_publishes_with_its_own_key() {
    one_key_one_author_one_endpoint(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w1b_a_delegated_host_publishes_with_its_own_key() {
    one_key_one_author_one_endpoint(true).await;
}

/// W2: host B, starting cold, admits host C's keyed record when host A
/// carries it. C signed it and is offline; A is the only host B ever
/// authenticates. B's admitted claim names C as its author, not A, though A
/// could write too: a carrier that re-signed the record as itself would turn
/// this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w2_a_carried_keyed_record_keeps_its_author() {
    init_tracing();
    let directory = tempfile::tempdir().unwrap();
    let (a_key, c_key) = (directory.path().join("a.key"), directory.path().join("c.key"));
    let (a_handle, c_handle) = (key_file(&a_key), key_file(&c_key));
    let (a_writer, c_writer) = (load(&a_key), load(&c_key));
    assert_ne!(a_handle, c_handle);
    let (a_config, b_config) = (
        SigningKey::from_bytes(&[0xE1; 32]),
        SigningKey::from_bytes(&[0xE2; 32]),
    );
    let b_identity = offline(0xE3);
    let descriptor = descriptor("w2 carried", &[&a_writer, &b_identity], &[&c_writer, &a_writer]);

    let (a_path, b_path) = (directory.path().join("a.pile"), directory.path().join("b.pile"));
    let (mut a_pile, collection) = pile(&a_path, &a_config, &descriptor);
    let signer = &c_writer; // W2 signer
    let claim = a_pile.commit_keyed(collection, signer, payload("w2")).unwrap();
    a_pile.close().unwrap();
    let (b_pile, _) = pile(&b_path, &b_config, &descriptor);
    b_pile.close().unwrap();
    let collection = collection.handle();

    let (mut a, a_ep) =
        host_on(endpoint_identity_of(load(&a_key)).unwrap(), &a_config, open(&a_path), None).await;
    let Signer::MlDsa44(b_pair) = b_identity else { unreachable!() };
    let (mut b, _b_ep) = host_on(
        MlDsa44SecretKey::from_key_pair(b_pair).unwrap(),
        &b_config,
        open(&b_path),
        Some(&a_ep),
    )
    .await;
    assert!(stored(&mut b, collection).is_empty(), "B starts cold");
    for host in [&mut a, &mut b] {
        host.activate_collection(collection);
    }

    let claims = admitted(&mut b, &mut a, collection).await;
    assert_eq!(claims.len(), 1, "B admits the carried record: {claims:?}");
    assert_eq!(
        claims[0].public_key().raw,
        c_handle,
        "the admitted record's author is C, its signer"
    );
    assert_ne!(claims[0].public_key().raw, a_handle, "not A, its carrier");
    assert_eq!(claims, vec![claim]);
    assert_eq!(
        peered_with(&b, collection),
        BTreeSet::from([a_handle]),
        "B authenticated only A; C was never a host B met"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_derive_reaches_a_cold_reader_with_its_output() {
    use triblespace_core::blob::Blob;
    use triblespace_core::collection::{KeyedDerive, KeyedFoundation, SourceLocator};
    use triblespace_core::inline::Inline;
    use triblespace_core::repo::{BlobStoreList, StoreRead};
    use triblespace_core::signing::SigningPublicKey;
    struct Mirror;

    impl triblespace_core::collection::DeriveMapping for Mirror {
        type Source = triblespace_core::blob::encodings::simplearchive::SimpleArchive;
        type Target = triblespace_core::blob::encodings::simplearchive::SimpleArchive;

        fn fragment(&self) -> triblespace_core::trible::Fragment {
            use triblespace_core::collection::records::{
                KIND_COLLECTION_MAPPING, mapping_algorithm,
            };
            use triblespace_core::metadata;
            triblespace_core::macros::entity! {
                metadata::tag: KIND_COLLECTION_MAPPING,
                mapping_algorithm*: triblespace_core::macros::entity! {
                    metadata::tag: metadata::KIND_COLLECTION_MAPPING_ALGORITHM,
                    metadata::name: "loopback mirror",
                },
            }
        }

        fn bind(
            _: &triblespace_core::trible::Fragment,
            _: &triblespace_core::trible::Fragment,
        ) -> Result<Self, triblespace_core::collection::CollectionOperationError> {
            Ok(Self)
        }

        fn map<R: StoreRead>(
            &self,
            source: &Blob<Self::Source>,
            _: &R,
        ) -> Result<Blob<Self::Target>, triblespace_core::collection::CollectionOperationError>
        {
            Ok(source.clone())
        }
    }

    let directory = tempfile::tempdir().unwrap();
    let author = offline(71);
    let reader = offline(72);
    let a_config = SigningKey::from_bytes(&[73; 32]);
    let b_config = SigningKey::from_bytes(&[74; 32]);
    let read = quorum_binding(
        entity! { capability_action: ACTION_READ },
        [author.public_key(), reader.public_key()],
        1,
    )
    .unwrap();
    let write = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [author.public_key()],
        1,
    )
    .unwrap();
    let policy = read + write;
    let setup = |path: &Path, config: &SigningKey| {
        std::fs::File::create(path).unwrap();
        let mut pile = Pile::open(path).unwrap();
        let selection = pile
            .collection(
                CONFIG_COLLECTION_NAME,
                private_policy(config.verifying_key()),
            )
            .unwrap();
        let source = pile
            .collection("source", private_policy(a_config.verifying_key()))
            .unwrap();
        let target = pile
            .derive_with(source, Mirror, policy.clone())
            .unwrap()
            .handle();
        write_sync_selection(&mut pile, selection, config, target, true).unwrap();
        (pile, target)
    };
    let a_path = directory.path().join("writer.pile");
    let b_path = directory.path().join("reader.pile");
    let (mut writer, target) = setup(&a_path, &a_config);
    let (mut cold, other) = setup(&b_path, &b_config);
    assert_eq!(other, target);
    let output = writer
        .put::<SimpleArchive, _>(payload("derived").facts().clone())
        .unwrap();
    let (claim, key, signature) = KeyedDerive::sign(
        &author,
        target,
        SourceLocator::of([75; 32]),
        Inline::new(output.raw),
    )
    .unwrap();
    writer.put::<SigningPublicKey, _>(key).unwrap();
    writer.put::<SigningSignature, _>(signature).unwrap();
    writer.insert_keyed_derive(&claim).unwrap();
    let has_claim = |index: &triblespace_core::collection::coverage::CoverageIndex| {
        index
            .accepted_keyed_foundations_in(target)
            .any(|c| *c == KeyedFoundation::Derive(claim))
    };
    assert!(has_claim(&writer.snapshot().unwrap().coverage_index()));
    assert!(!cold.snapshot().unwrap().contains_blob(output).unwrap());
    assert!(
        cold.snapshot()
            .unwrap()
            .keyed_derives(target)
            .unwrap()
            .is_empty()
    );
    writer.close().unwrap();
    cold.close().unwrap();
    let (mut a, ep) = host_on(
        endpoint_identity_of(author).unwrap(),
        &a_config,
        open(&a_path),
        None,
    )
    .await;
    let (mut b, _ep) = host_on(
        endpoint_identity_of(reader).unwrap(),
        &b_config,
        open(&b_path),
        Some(&ep),
    )
    .await;
    for peer in [&mut a, &mut b] {
        peer.activate_collection(target);
    }
    let mut reconciler = Reconciler::new().with_replication(ReplicationMode::Shallow, [target]);
    tokio::time::timeout(DEADLINE, async {
        loop {
            a.refresh();
            b.refresh();
            {
                let snapshot = b.snapshot().unwrap();
                let index = snapshot.index(&BTreeSet::from([target])).unwrap();
                if has_claim(&index) && snapshot.contains_blob(output).unwrap() {
                    return;
                }
            }
            reconciler.tick(&mut b).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("reader admits the signed leaf and obtains its output");
}
