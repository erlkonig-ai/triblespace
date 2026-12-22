//! Keyed ML-DSA-44 sync authority in `triblespace-net` (Compass `6a516d39` / `a5fcb3bb`).
//!
//! Exercises:
//! 1. `SyncAuthority::keyed` reading selection and daemon addresses from the
//!    keyed `config` collection (`collection/selection/keyed.rs`), including
//!    writing through `Covered<Repairing<PileFile>>` (`Custody`) and cold reopen.
//! 2. `health_record::Recorder::new_keyed`, `health_record::keyed_collection_descriptor`,
//!    `telemetry::sync::Publisher::open_keyed` (admission + refusal + keyed COMMIT),
//!    and `telemetry::observe` reading both keyed `endpoint_key` and legacy `endpoint`.
//! 3. End-to-end two-node loopback sync over `/39` with `SyncAuthority::keyed`
//!    and ZERO Ed25519 keys anywhere on the path.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::presets;
use iroh::{Endpoint, Identity, RelayMode};
use iroh_base::{EndpointAddr, TransportAddr};
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::capability::capability_action;
use triblespace_core::collection::covered::Covered;
use triblespace_core::collection::descriptor::named_with_policies;
use triblespace_core::collection::selection::{
    Selection, keyed_config_descriptor, keyed_config_facts, keyed_config_handle,
    keyed_sync_addresses, sync_selection, write_keyed_sync_addresses, write_keyed_sync_selection,
};
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::{
    ACTION_READ, ACTION_WRITE, AdmissionPolicy, CollectionHandle, CollectionPolicy,
    CollectionSnapshotExt, CollectionStoreExt, CoverageRead, KeyedCommit, KeyedCommitStoreExt,
};
use triblespace_core::id::Id;
use triblespace_core::macros::{entity, find, pattern};
use triblespace_core::metadata;
use triblespace_core::prelude::TribleSet;
use triblespace_core::repo::SnapshotSource;
use triblespace_core::repo::pile::{Pile, PileFile};
use triblespace_core::signing::{SCHEME_ML_DSA_44, Signer};
use triblespace_core::signing_key_file::{self, LoadedKey};
use triblespace_core::trible::Fragment;
use triblespace_net::dashboard::CountMetric;
use triblespace_net::health::HealthSnapshot;
use triblespace_net::health_record::{self, Component, Condition, Recorder, State};
use triblespace_net::host::{self, PeerConfig, SyncAuthority, SyncDaemon};
use triblespace_net::identity::endpoint_identity_of;
use triblespace_net::peer::{Peer, Repairing};
use triblespace_net::reconcile::{ReconcileStats, Reconciler, ReplicationMode};
use triblespace_net::telemetry::{self as t, sync};
use triblespace_net::transport::iroh::bind_with_endpoint;

type Custody = Covered<Repairing<PileFile>>;

const DEADLINE: Duration = Duration::from_secs(30);

fn open_custody(path: &Path) -> Custody {
    Covered::new(Repairing::new(PileFile::open(path).unwrap()))
}

fn load_typed(path: &Path) -> Signer {
    match signing_key_file::load_any(path).unwrap() {
        LoadedKey::Typed(signer) => signer,
        LoadedKey::Legacy(_) => panic!("expected typed key file at {}", path.display()),
    }
}

fn shared_descriptor(name: &str, members: &[&Signer]) -> Fragment {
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

async fn loopback_endpoint(signer: Signer) -> Endpoint {
    let id = endpoint_identity_of(signer).unwrap();
    Endpoint::builder(presets::Minimal)
        .identity(Identity::from(id))
        .crypto_provider(triblespace_net::transport::iroh::transport_crypto_provider())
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

#[test]
fn keyed_authority_reads_selected_collection_and_daemon_addresses_through_custody() {
    let dir = tempfile::tempdir().unwrap();
    let pile_path = dir.path().join("node.pile");
    let key_path = dir.path().join("node.key");
    std::fs::File::create(&pile_path).unwrap();
    signing_key_file::init_typed(&key_path, SCHEME_ML_DSA_44).unwrap();
    let signer = load_typed(&key_path);
    let key_blob = signer.public_key();
    let principal = key_blob.get_handle();
    let authority = SyncAuthority::keyed(&key_blob).unwrap();

    assert_eq!(
        authority.principal(),
        principal.raw,
        "keyed SyncAuthority principal must equal the ML-DSA-44 key handle"
    );

    let target = CollectionHandle::new(*blake3::hash(b"keyed-selected-collection").as_bytes());
    let addrs: BTreeSet<SocketAddr> = ["127.0.0.1:7101", "[::1]:7101"]
        .into_iter()
        .map(|s| s.parse().unwrap())
        .collect();

    // Write selection and addresses through Custody (Covered<Repairing<PileFile>>), not just Pile.
    let mut custody = open_custody(&pile_path);
    let config = custody
        .register_collection::<SimpleArchive>(keyed_config_descriptor(&key_blob).unwrap())
        .unwrap();
    assert_eq!(config.handle(), keyed_config_handle(&key_blob).unwrap());
    write_keyed_sync_selection(&mut custody, config, &signer, target, true).unwrap();
    write_keyed_sync_addresses(&mut custody, config, &signer, principal, addrs.iter().copied())
        .unwrap();
    custody.close().unwrap();

    // Cold reopen: SyncAuthority::keyed must read both selection and addresses.
    let mut reopened = open_custody(&pile_path);
    let snapshot = reopened.snapshot().unwrap();
    let direct_facts = keyed_config_facts(&snapshot, config.handle()).unwrap();
    assert_eq!(sync_selection(&direct_facts, target), Selection::Selected);
    assert_eq!(keyed_sync_addresses(&direct_facts, principal), addrs);

    let auth_facts = authority.config_facts(&snapshot).unwrap();
    assert_eq!(
        sync_selection(&auth_facts, target),
        Selection::Selected,
        "SyncAuthority::keyed must read keyed config selection"
    );
    assert_eq!(
        authority.sync_addresses(&auth_facts),
        addrs,
        "SyncAuthority::keyed must read keyed sync addresses"
    );
    drop(snapshot);
    reopened.close().unwrap();

    // SyncDaemon with keyed authority keeps Copy and preserves the authority.
    let ep_id = endpoint_identity_of(load_typed(&key_path))
        .unwrap()
        .endpoint_id();
    let daemon = SyncDaemon::with_authority(ep_id, authority);
    let daemon_copy = daemon;
    assert_eq!(daemon.authority, Some(authority));
    assert_eq!(daemon_copy.endpoint, ep_id);
}

#[test]
fn keyed_health_recorder_and_telemetry_publisher_round_trip_beside_legacy() {
    let dir = tempfile::tempdir().unwrap();
    let pile_path = dir.path().join("obs.pile");
    std::fs::File::create(&pile_path).unwrap();

    let pq_signer = Arc::new(Signer::ml_dsa_44_from_seed(&[0x31; 32]).unwrap());
    let pq_other = Arc::new(Signer::ml_dsa_44_from_seed(&[0x32; 32]).unwrap());
    let pq_key = pq_signer.public_key();
    let pq_principal = pq_key.get_handle();
    let legacy_signer = ed25519_dalek::SigningKey::from_bytes(&[0x41; 32]);
    let legacy_vk = legacy_signer.verifying_key();

    let mut store = open_custody(&pile_path);

    // 1. Keyed health collection + Recorder::new_keyed
    let health_col = store
        .register_collection::<SimpleArchive>(
            health_record::keyed_collection_descriptor(&pq_key).unwrap(),
        )
        .unwrap();
    let mut recorder = Recorder::new_keyed(pq_principal);
    let report = recorder
        .record(
            triblespace_core::clock::epoch_now(),
            [Condition {
                component: Component::Host,
                collection: None,
                peer: None,
                state: State::Current,
                alert: false,
            }],
        )
        .unwrap();
    store
        .commit_keyed_fragment(health_col, &pq_signer, report)
        .unwrap();
    let snap = store.snapshot().unwrap();
    let health_facts: TribleSet = snap.collection(health_col).unwrap().view().unwrap();
    let observed_endpoints: Vec<_> = find!(
        (report: Id, node: Id, ep: triblespace_core::capability::keyed::Principal),
        pattern!(&health_facts, [
            { ?report @ metadata::tag: &health_record::KIND_REPORT, health_record::attrs::node: ?node },
            { ?node @ health_record::attrs::endpoint_key: ?ep },
        ])
    )
    .map(|(_, _, ep)| ep)
    .collect();
    assert_eq!(
        observed_endpoints,
        vec![pq_principal],
        "keyed health report must record attrs::endpoint_key"
    );
    drop(snap);

    // 2. Keyed telemetry collection: non-admitted signer refused, admitted signer publishes,
    //    and telemetry::observe reads BOTH keyed endpoint_key and legacy endpoint!
    let tel_keyed = store
        .register_collection::<SimpleArchive>(shared_descriptor("keyed-tel", &[&*pq_signer]))
        .unwrap();
    assert_eq!(
        sync::Publisher::open_keyed(&mut store, Arc::clone(&pq_other), tel_keyed.handle(), "sync")
            .err()
            .unwrap(),
        sync::Error::NotAdmitted,
        "unadmitted ML-DSA-44 signer must be refused by Publisher::open_keyed"
    );
    let mut keyed_pub = sync::Publisher::open_keyed(
        &mut store,
        Arc::clone(&pq_signer),
        tel_keyed.handle(),
        "pq-sync",
    )
    .expect("admitted ML-DSA-44 signer must open keyed telemetry publisher");
    keyed_pub.reconciled(
        &ReconcileStats {
            landed: 5,
            received_bytes: 256,
            pending_blobs: Some(0),
            ..Default::default()
        },
        Duration::from_millis(12),
    );
    let health_snap = HealthSnapshot {
        node: iroh_base::EndpointId::from_raw(pq_principal.raw),
        started_at: None,
        observed_at: None,
        store: Default::default(),
        collections: Vec::new(),
        publication: Default::default(),
        blob_serving: Default::default(),
        peerings: Vec::new(),
        grants: Vec::new(),
        named_unselected: Vec::new(),
    };
    keyed_pub.publish(&mut store, &health_snap).unwrap();

    // Legacy telemetry collection beside it
    let tel_legacy = store
        .collection(
            "legacy-tel",
            CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::direct(legacy_vk)),
        )
        .unwrap();
    let legacy_pub =
        sync::Publisher::open(&mut store, &legacy_signer, tel_legacy.handle(), "ed-sync").unwrap();
    legacy_pub.publish(&mut store, &health_snap).unwrap();

    let snap = store.snapshot().unwrap();
    let now = triblespace_core::clock::epoch_now()
        .to_tai_duration()
        .total_nanoseconds();
    let keyed_facts: TribleSet = snap.collection(tel_keyed).unwrap().view().unwrap();
    let legacy_facts: TribleSet = snap.collection(tel_legacy).unwrap().view().unwrap();
    let mut combined = keyed_facts;
    combined += legacy_facts;

    let reports = t::observe(&combined, &snap, now, Duration::from_secs(180));
    let keyed_reports: Vec<_> = reports
        .iter()
        .filter(|r| {
            r.node == triblespace_net::health_record::HealthEndpoint::Keyed(pq_principal)
                && r.worker == "pq-sync"
        })
        .collect();
    let legacy_reports: Vec<_> = reports
        .iter()
        .filter(|r| {
            r.node == triblespace_net::health_record::HealthEndpoint::from(legacy_vk)
                && r.worker == "ed-sync"
        })
        .collect();
    assert_eq!(
        keyed_reports.len(),
        5,
        "telemetry::observe must read all 5 keyed endpoint_key worker reports"
    );
    assert_eq!(
        legacy_reports.len(),
        5,
        "telemetry::observe must keep reading legacy Ed25519 endpoint reports"
    );
    let hydration = keyed_reports
        .iter()
        .find(|r| r.role == "hydration")
        .unwrap();
    let completed = hydration
        .metrics
        .iter()
        .find(|m| m.metric == t::Metric::Completed)
        .unwrap();
    assert_eq!(completed.value, CountMetric::Value(5));

    drop(snap);
    store.close().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_keyed_authority_peers_sync_with_zero_ed25519_keys() {
    let dir = tempfile::tempdir().unwrap();
    let key_a_path = dir.path().join("a.key");
    let key_b_path = dir.path().join("b.key");
    let pile_a_path = dir.path().join("a.pile");
    let pile_b_path = dir.path().join("b.pile");
    std::fs::File::create(&pile_a_path).unwrap();
    std::fs::File::create(&pile_b_path).unwrap();

    signing_key_file::init_typed(&key_a_path, SCHEME_ML_DSA_44).unwrap();
    signing_key_file::init_typed(&key_b_path, SCHEME_ML_DSA_44).unwrap();
    let signer_a = load_typed(&key_a_path);
    let signer_b = load_typed(&key_b_path);
    let auth_a = SyncAuthority::keyed(&signer_a.public_key()).unwrap();
    let auth_b = SyncAuthority::keyed(&signer_b.public_key()).unwrap();

    let desc = shared_descriptor("pq-only-shared", &[&signer_a, &signer_b]);

    // Node A writes one keyed COMMIT and selects the collection under its keyed config.
    let col_handle = {
        let mut p = Pile::open(&pile_a_path).unwrap();
        let cfg = p
            .register_collection::<SimpleArchive>(
                keyed_config_descriptor(&signer_a.public_key()).unwrap(),
            )
            .unwrap();
        let col = p.register_collection::<SimpleArchive>(desc.clone()).unwrap();
        write_keyed_sync_selection(&mut p, cfg, &signer_a, col.handle(), true).unwrap();
        p.commit_keyed(
            col,
            &signer_a,
            entity! { metadata::name: "keyed-authority-sync-witness" },
        )
        .unwrap();
        p.close().unwrap();
        col.handle()
    };

    // Node B is cold: holds only the descriptor and its own keyed selection.
    {
        let mut p = Pile::open(&pile_b_path).unwrap();
        let cfg = p
            .register_collection::<SimpleArchive>(
                keyed_config_descriptor(&signer_b.public_key()).unwrap(),
            )
            .unwrap();
        let col = p.register_collection::<SimpleArchive>(desc).unwrap();
        assert_eq!(col.handle(), col_handle);
        write_keyed_sync_selection(&mut p, cfg, &signer_b, col_handle, true).unwrap();
        p.close().unwrap();
    }

    let ep_a = loopback_endpoint(load_typed(&key_a_path)).await;
    let harness_a = bind_with_endpoint(ep_a.clone()).await;
    let (sender_a, receiver_a, wiring_a) = host::wire(ep_a.id(), auth_a);
    tokio::spawn(host::run_host(
        harness_a,
        PeerConfig {
            daemon: None,
            provider_publication_budget: Some(0),
            bind: None,
            relays: Vec::new(),
            mesh: None,
        },
        wiring_a,
    ));
    let mut peer_a = Peer::with_wiring(open_custody(&pile_a_path), sender_a, receiver_a);
    peer_a.activate_collections([col_handle]);

    let ep_b = loopback_endpoint(load_typed(&key_b_path)).await;
    let harness_b = bind_with_endpoint(ep_b.clone()).await;
    harness_b.transport.learn(ip_addr(&ep_a));
    let (sender_b, receiver_b, wiring_b) = host::wire(ep_b.id(), auth_b);
    tokio::spawn(host::run_host(
        harness_b,
        PeerConfig {
            daemon: Some(SyncDaemon::endpoint(ep_a.id())),
            provider_publication_budget: Some(0),
            bind: None,
            relays: Vec::new(),
            mesh: None,
        },
        wiring_b,
    ));
    let mut peer_b = Peer::with_wiring(open_custody(&pile_b_path), sender_b, receiver_b);
    peer_b.activate_collections([col_handle]);

    let mut reconciler =
        Reconciler::with_backoff(Duration::from_millis(100), Duration::from_secs(1))
            .with_replication(ReplicationMode::Shallow, [col_handle])
            .with_fetch_budget(Duration::from_secs(2));

    let received: Vec<KeyedCommit> = tokio::time::timeout(DEADLINE, async {
        loop {
            peer_a.refresh();
            peer_b.refresh();
            let snap = peer_b.snapshot().unwrap();
            let index = snap.index(&BTreeSet::from([col_handle])).unwrap();
            let claims: Vec<KeyedCommit> =
                index.accepted_keyed_commits_in(col_handle).copied().collect();
            if !claims.is_empty() {
                return claims;
            }
            drop(snap);
            reconciler.tick(&mut peer_b).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_default();

    assert_eq!(
        received.len(),
        1,
        "node B with SyncAuthority::keyed must sync and admit node A's keyed commit"
    );
    assert_eq!(
        received[0].public_key().raw,
        signer_a.public_key().get_handle().raw
    );
    peer_b.into_store().close().unwrap();
    peer_a.into_store().close().unwrap();
}

/// End-to-end `/39` keyed DERIVE qualification (ORDER.md §4.4 / C0):
/// - Pure ML-DSA-44 successor source and derived target (ZERO Ed25519 keys).
/// - Delegated ML-DSA-44 WRITE grant on `target` (root -> author); unadmitted
///   producer holds READ on both and WRITE on `source` ONLY (never `target`).
/// - Author commits a new successor source fact; unadmitted commits a second
///   cross-author source fact.
/// - Unadmitted producer negative controls:
///   (1) Write-side: `backfill_derived_keyed_with` publishes 0 `KeyedDerive`
///       records and appends 0 bytes.
///   (2) Wire/reader-side: raw validly-signed `KeyedDerive` from unadmitted
///       producer carrying a rogue output is never admitted into `derived()`
///       or `collection().view()`, leaves `underived == 2`, and is still
///       excluded after cold reopen on the second holder.
/// - Authorized derivation via real `backfill_derived_keyed_with` derives both
///   source facts (own + cross-author), replicates over `/39` sync to cold
///   second holder `reader`, and after closing and reopening cold on `reader`
///   achieves 2/2 derived coverage (`underived == 0`) and exact query hits
///   with zero legacy records.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keyed_derive_from_successor_source_replicates_to_cold_holder_and_rejects_unadmitted_producer() {
    use triblespace_core::blob::{Blob, IntoBlob};
    use triblespace_core::budget::{Budget, Progress};
    use triblespace_core::capability::keyed::KeyedCapabilityProof;
    use triblespace_core::collection::{
        Collection, CollectionOperationError, CollectionRead, DeriveMapping, KeyedDerive,
        KeyedFoundation, SourceLocator, write_capability,
    };
    use triblespace_core::id::Id;
    use triblespace_core::inline::Inline;
    use triblespace_core::macros::{find, pattern};
    use triblespace_core::repo::{BlobStorePut, KeyedProofStore, StoreRead};
    use triblespace_core::signing::{SigningPublicKey, SigningSignature};

    let derived_tag_of = |tag: Id| -> Id {
        let mut h = blake3::Hasher::new();
        h.update(b"pq38-derived-tag:");
        h.update(&tag[..]);
        let bytes = h.finalize();
        let mut raw = [0u8; 16];
        raw.copy_from_slice(&bytes.as_bytes()[..16]);
        raw[0] |= 1;
        Id::new(raw).expect("non-nil derived id")
    };

    /// Pure self-contained mapping: transforms each `metadata::tag` in a
    /// source SimpleArchive into its deterministic derived `metadata::tag`.
    struct TagDerive;

    impl DeriveMapping for TagDerive {
        type Source = SimpleArchive;
        type Target = SimpleArchive;

        fn fragment(&self) -> triblespace_core::trible::Fragment {
            use triblespace_core::collection::records::{
                KIND_COLLECTION_MAPPING, mapping_algorithm,
            };
            entity! {
                metadata::tag: KIND_COLLECTION_MAPPING,
                mapping_algorithm*: entity! {
                    metadata::tag: metadata::KIND_COLLECTION_MAPPING_ALGORITHM,
                    metadata::name: "pq38-tag-derive-qual",
                },
            }
        }

        fn bind(
            _: &triblespace_core::trible::Fragment,
            _: &triblespace_core::trible::Fragment,
        ) -> Result<Self, CollectionOperationError> {
            Ok(Self)
        }

        fn map<R: StoreRead>(
            &self,
            source: &Blob<Self::Source>,
            _reader: &R,
        ) -> Result<Blob<Self::Target>, CollectionOperationError> {
            let facts: TribleSet = source
                .clone()
                .try_from_blob()
                .map_err(|e| CollectionOperationError::Fatal(format!("decode source: {e:?}")))?;
            let mut out = TribleSet::new();
            for tag in find!(tag: Id, pattern!(&facts, [{ _?e @ metadata::tag: ?tag }])) {
                let mut h = blake3::Hasher::new();
                h.update(b"pq38-derived-tag:");
                h.update(&tag[..]);
                let bytes = h.finalize();
                let mut raw = [0u8; 16];
                raw.copy_from_slice(&bytes.as_bytes()[..16]);
                raw[0] |= 1;
                let derived = Id::new(raw).expect("non-nil derived id");
                let frag = entity! { metadata::tag: derived };
                out += frag.facts().clone();
            }
            Ok(out.to_blob())
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let root_key_path = dir.path().join("root.key");
    let author_key_path = dir.path().join("author.key");
    let reader_key_path = dir.path().join("reader.key");
    let unadmitted_key_path = dir.path().join("unadmitted.key");
    let pile_a_path = dir.path().join("author.pile");
    let pile_b_path = dir.path().join("reader.pile");
    let pile_c_path = dir.path().join("unadmitted.pile");
    for p in [&pile_a_path, &pile_b_path, &pile_c_path] {
        std::fs::File::create(p).unwrap();
    }

    for kp in [
        &root_key_path,
        &author_key_path,
        &reader_key_path,
        &unadmitted_key_path,
    ] {
        signing_key_file::init_typed(kp, SCHEME_ML_DSA_44).unwrap();
    }
    let root = load_typed(&root_key_path);
    let author = load_typed(&author_key_path);
    let reader = load_typed(&reader_key_path);
    let unadmitted = load_typed(&unadmitted_key_path);

    let auth_a = SyncAuthority::keyed(&author.public_key()).unwrap();
    let auth_b = SyncAuthority::keyed(&reader.public_key()).unwrap();

    // Successor source: READ by root/author/reader/unadmitted; WRITE by root/author/unadmitted.
    let source_desc = named_with_policies::<SimpleArchive>(
        "pq38-derived-source",
        quorum_binding(
            entity! { capability_action: ACTION_READ },
            [
                root.public_key(),
                author.public_key(),
                reader.public_key(),
                unadmitted.public_key(),
            ],
            1,
        )
        .unwrap()
            + quorum_binding(
                entity! { capability_action: ACTION_WRITE },
                [root.public_key(), author.public_key(), unadmitted.public_key()],
                1,
            )
            .unwrap(),
    );

    // Derived target policy: READ by all 4; WRITE rooted on `root` ONLY
    // (`author` receives an explicit delegated ML-DSA-44 WRITE grant;
    // `unadmitted` receives NO WRITE grant on `target` despite holding WRITE on `source`).
    let target_policy = quorum_binding(
        entity! { capability_action: ACTION_READ },
        [
            root.public_key(),
            author.public_key(),
            reader.public_key(),
            unadmitted.public_key(),
        ],
        1,
    )
    .unwrap()
        + quorum_binding(
            entity! { capability_action: ACTION_WRITE },
            [root.public_key()],
            1,
        )
        .unwrap();

    // Register descriptors, commit 2 successor source facts (own by author + cross-author by unadmitted),
    // and issue delegated WRITE grant (root -> author) on `target`.
    let (source_handle, target_handle, fact1_locator, rogue_claim, rogue_sig, rogue_blob_bytes) = {
        let mut p = Pile::open_as_keyed(&pile_a_path, author.public_key().get_handle()).unwrap();
        let cfg = p
            .register_collection::<SimpleArchive>(
                keyed_config_descriptor(&author.public_key()).unwrap(),
            )
            .unwrap();
        let source = p
            .register_collection::<SimpleArchive>(source_desc.clone())
            .unwrap();
        let target = p
            .derive_with(source, TagDerive, target_policy.clone())
            .unwrap();
        write_keyed_sync_selection(&mut p, cfg, &author, source.handle(), true).unwrap();
        write_keyed_sync_selection(&mut p, cfg, &author, target.handle(), true).unwrap();

        let author_pk_handle = p.put::<SigningPublicKey, _>(author.public_key()).unwrap();
        p.put::<SigningPublicKey, _>(unadmitted.public_key()).unwrap();
        let (grant, grant_sig) = KeyedCapabilityProof::new(
            target.handle().into(),
            &root,
            write_capability(),
            author_pk_handle,
        )
        .unwrap();
        p.put::<SigningSignature, _>(grant_sig).unwrap();
        p.insert_keyed_proof(&grant).unwrap();

        let alpha_tag = Id::new([0xA1; 16]).unwrap();
        let beta_tag = Id::new([0xB2; 16]).unwrap();
        let rogue_tag = Id::new([0xEE; 16]).unwrap();

        let commit1 = p
            .commit_keyed(source, &author, entity! { metadata::tag: alpha_tag })
            .unwrap();
        let _commit2 = p
            .commit_keyed(source, &unadmitted, entity! { metadata::tag: beta_tag })
            .unwrap();

        // Build a rogue validly-signed KeyedDerive from `unadmitted` for fact1's locator.
        let rogue_frag = entity! { metadata::tag: rogue_tag };
        let rogue_blob: Blob<SimpleArchive> = rogue_frag.facts().clone().to_blob();
        let rogue_out = p.put::<SimpleArchive, _>(rogue_blob.clone()).unwrap();
        let fact1_locator = SourceLocator::of(commit1.data().raw);
        let (rogue_claim, _, rogue_sig) = KeyedDerive::sign(
            &unadmitted,
            target.handle(),
            fact1_locator,
            Inline::new(rogue_out.raw),
        )
        .unwrap();
        p.put::<SigningSignature, _>(rogue_sig.clone()).unwrap();
        p.insert_keyed_derive(&rogue_claim).unwrap();

        // Verify the rogue KeyedDerive is NOT admitted on author's pile before authorized derivation.
        let snap = p.snapshot().unwrap();
        let src_view = snap.collection(source).unwrap();
        let tgt_derived = snap.derived(target).unwrap();
        let locators = src_view.support().unwrap().locators();
        assert_eq!(locators.len(), 2);
        assert!(
            tgt_derived.represented(&locators).unwrap().is_empty(),
            "unadmitted producer's raw KeyedDerive must not represent any source locator"
        );
        let tgt_facts: TribleSet = snap.collection(target).unwrap().view().unwrap();
        assert!(
            tgt_facts.is_empty(),
            "unadmitted producer's raw KeyedDerive must not enter target view"
        );
        drop(snap);
        p.close().unwrap();
        (
            source.handle(),
            target.handle(),
            fact1_locator,
            rogue_claim,
            rogue_sig,
            rogue_blob,
        )
    };

    // Negative control (write-side): unadmitted producer runs real `backfill_derived_keyed_with`
    // on a copy of the pile before authorized derivation -> publishes 0 leaves, appends 0 bytes.
    {
        std::fs::copy(&pile_a_path, &pile_c_path).unwrap();
        let size_before = std::fs::metadata(&pile_c_path).unwrap().len();
        let mut p =
            Pile::open_as_keyed(&pile_c_path, unadmitted.public_key().get_handle()).unwrap();
        p.refresh().unwrap();
        let snap = p.snapshot().unwrap();
        let target = Collection::<SimpleArchive>::open(&snap, target_handle).unwrap();
        drop(snap);
        let (after, progress) = p
            .backfill_derived_keyed_with::<TagDerive>(target, &unadmitted, Budget::Full)
            .await
            .unwrap();
        assert_eq!(progress, Progress::Complete);
        assert_eq!(
            after.keyed_derives(target_handle).unwrap().len(),
            1,
            "unadmitted backfill must not append any new KeyedDerive record"
        );
        drop(after);
        p.close().unwrap();
        assert_eq!(
            std::fs::metadata(&pile_c_path).unwrap().len(),
            size_before,
            "unadmitted backfill_derived_keyed_with must append zero bytes"
        );
    }

    // Authorized derivation via real `backfill_derived_keyed_with` on author's pile:
    // derives BOTH source facts (own + cross-author) despite unadmitted's rogue leaf sitting beside them.
    {
        let mut p = Pile::open_as_keyed(&pile_a_path, author.public_key().get_handle()).unwrap();
        p.refresh().unwrap();
        let snap = p.snapshot().unwrap();
        let target = Collection::<SimpleArchive>::open(&snap, target_handle).unwrap();
        drop(snap);
        let (after, progress) = p
            .backfill_derived_keyed_with::<TagDerive>(target, &author, Budget::Full)
            .await
            .unwrap();
        assert_eq!(progress, Progress::Complete);
        let source = Collection::<SimpleArchive>::open(&after, source_handle).unwrap();
        let locators = after.collection(source).unwrap().support().unwrap().locators();
        assert_eq!(
            after.derived(target).unwrap().represented(&locators).unwrap().len(),
            2,
            "authorized backfill must represent both own and cross-author successor facts"
        );
        drop(after);
        p.close().unwrap();
    }

    // Cold second holder `reader`: starts with ONLY descriptors + its own keyed selection
    // (plus the unadmitted producer's rogue KeyedDerive injected directly to prove reader-side rejection).
    {
        let mut p = Pile::open_as_keyed(&pile_b_path, reader.public_key().get_handle()).unwrap();
        let cfg = p
            .register_collection::<SimpleArchive>(
                keyed_config_descriptor(&reader.public_key()).unwrap(),
            )
            .unwrap();
        let source = p.register_collection::<SimpleArchive>(source_desc).unwrap();
        assert_eq!(source.handle(), source_handle);
        let target = p.derive_with(source, TagDerive, target_policy).unwrap();
        assert_eq!(target.handle(), target_handle);
        write_keyed_sync_selection(&mut p, cfg, &reader, source_handle, true).unwrap();
        write_keyed_sync_selection(&mut p, cfg, &reader, target_handle, true).unwrap();

        // Pre-inject unadmitted producer's rogue leaf + blob on reader to prove reader rejects it.
        p.put::<SigningPublicKey, _>(unadmitted.public_key()).unwrap();
        p.put::<SimpleArchive, _>(rogue_blob_bytes).unwrap();
        p.put::<SigningSignature, _>(rogue_sig).unwrap();
        p.insert_keyed_derive(&rogue_claim).unwrap();
        p.close().unwrap();
    }

    // Pure `/39` loopback sync (ZERO Ed25519 keys) replicating `source` and `target`
    // (including the delegated ML-DSA-44 WRITE grant proof + KeyedCommits + KeyedDerives + blobs).
    let ep_a = loopback_endpoint(load_typed(&author_key_path)).await;
    let harness_a = bind_with_endpoint(ep_a.clone()).await;
    let (sender_a, receiver_a, wiring_a) = host::wire(ep_a.id(), auth_a);
    tokio::spawn(host::run_host(
        harness_a,
        PeerConfig {
            daemon: None,
            provider_publication_budget: Some(0),
            bind: None,
            relays: Vec::new(),
            mesh: None,
        },
        wiring_a,
    ));
    let mut peer_a = Peer::with_wiring(open_custody(&pile_a_path), sender_a, receiver_a);
    peer_a.activate_collections([source_handle, target_handle]);

    let ep_b = loopback_endpoint(load_typed(&reader_key_path)).await;
    let harness_b = bind_with_endpoint(ep_b.clone()).await;
    harness_b.transport.learn(ip_addr(&ep_a));
    let (sender_b, receiver_b, wiring_b) = host::wire(ep_b.id(), auth_b);
    tokio::spawn(host::run_host(
        harness_b,
        PeerConfig {
            daemon: Some(SyncDaemon::endpoint(ep_a.id())),
            provider_publication_budget: Some(0),
            bind: None,
            relays: Vec::new(),
            mesh: None,
        },
        wiring_b,
    ));
    let mut peer_b = Peer::with_wiring(open_custody(&pile_b_path), sender_b, receiver_b);
    peer_b.activate_collections([source_handle, target_handle]);

    let mut reconciler =
        Reconciler::with_backoff(Duration::from_millis(100), Duration::from_secs(1))
            .with_replication(ReplicationMode::Shallow, [source_handle, target_handle])
            .with_fetch_budget(Duration::from_secs(2));

    let synced = tokio::time::timeout(DEADLINE, async {
        loop {
            peer_a.refresh();
            peer_b.refresh();
            let snap = peer_b.snapshot().unwrap();
            let src_col = Collection::<SimpleArchive>::open(&snap, source_handle).unwrap();
            let tgt_col = Collection::<SimpleArchive>::open(&snap, target_handle).unwrap();
            let src_locs = snap
                .collection(src_col)
                .ok()
                .and_then(|v| v.support().ok().map(|s| s.locators()));
            let rep_ok = src_locs.as_ref().is_some_and(|locs| {
                locs.len() == 2
                    && snap
                        .derived(tgt_col)
                        .ok()
                        .and_then(|d| d.represented(locs).ok())
                        .is_some_and(|r| r.len() == 2)
            });
            let view_ok = snap
                .collection(tgt_col)
                .ok()
                .and_then(|v| v.view::<TribleSet>().ok())
                .is_some_and(|f| !f.is_empty());
            if rep_ok && view_ok {
                return true;
            }
            drop(snap);
            reconciler.tick(&mut peer_b).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or(false);
    assert!(synced, "cold second holder must replicate keyed source, grant, and DERIVE leaves");

    // Close both peers cleanly before cold reopen verification on reader.
    peer_b.into_store().close().unwrap();
    peer_a.into_store().close().unwrap();

    // Cold reopen on `reader`: verify full derived query coverage, exact authorized
    // outputs only, signature verification, zero rogue rows, and zero legacy records.
    {
        let mut p = Pile::open_as_keyed(&pile_b_path, reader.public_key().get_handle()).unwrap();
        p.refresh().unwrap();
        let snap = p.snapshot().unwrap();
        assert_eq!(
            snap.records().unwrap().count(),
            0,
            "pure /39 keyed DERIVE path must contain zero legacy CollectionRecords"
        );
        let src_col = Collection::<SimpleArchive>::open(&snap, source_handle).unwrap();
        let tgt_col = Collection::<SimpleArchive>::open(&snap, target_handle).unwrap();
        let locators = snap.collection(src_col).unwrap().support().unwrap().locators();
        assert_eq!(locators.len(), 2);
        let represented = snap.derived(tgt_col).unwrap().represented(&locators).unwrap();
        assert_eq!(represented.len(), 2, "underived must be 0 after cold reopen");
        assert!(represented.contains(fact1_locator));

        // Check accepted KeyedFoundation::Derive entries: strictly 2 from `author`, 0 from `unadmitted`.
        let index = snap.index(&BTreeSet::from([target_handle])).unwrap();
        let accepted: Vec<KeyedDerive> = index
            .accepted_keyed_foundations_in(target_handle)
            .filter_map(|f| match f {
                KeyedFoundation::Derive(d) => Some(*d),
                KeyedFoundation::Commit(_) => None,
            })
            .collect();
        assert_eq!(accepted.len(), 2);
        for leaf in &accepted {
            assert_eq!(leaf.public_key(), author.public_key().get_handle());
            leaf.verify(&snap).unwrap();
        }
        assert!(
            accepted.iter().all(|d| *d != rogue_claim),
            "unadmitted producer's raw KeyedDerive must remain excluded after cold reopen"
        );

        // Materialize the derived view and check every derived tag id.
        let view_facts: TribleSet = snap.collection(tgt_col).unwrap().view().unwrap();
        let tags: BTreeSet<Id> =
            find!(tag: Id, pattern!(&view_facts, [{ _?e @ metadata::tag: ?tag }])).collect();
        let alpha_tag = Id::new([0xA1; 16]).unwrap();
        let beta_tag = Id::new([0xB2; 16]).unwrap();
        let rogue_tag = Id::new([0xEE; 16]).unwrap();
        assert_eq!(
            tags,
            BTreeSet::from([derived_tag_of(alpha_tag), derived_tag_of(beta_tag)]),
            "cold second holder must observe both authorized derived facts and zero rogue facts"
        );
        assert!(!tags.contains(&rogue_tag));
        drop(snap);
        p.close().unwrap();
    }
}
