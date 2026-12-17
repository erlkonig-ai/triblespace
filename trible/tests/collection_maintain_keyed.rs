//! Keyed CLI maintenance (`trible pile collection maintain` / `maintain-all`)
//! over an adopted ML-DSA-44 successor, subsequent write, cold reopen, and
//! host isolation.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::{Command, Output};

use ed25519_dalek::SigningKey;
use hifitime::Epoch;
use tempfile::TempDir;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::encodings::succinctarchive::Rank9AcceleratedSuccinctArchiveBlob;
use triblespace_core::blob::encodings::utf8string::UTF8String;
use triblespace_core::capability::capability_action;
use triblespace_core::collection::lww_register::{
    register_coordinates, LwwIndex, LwwRegisterBlob,
};
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::succinctarchive_union::{
    raw_to_rank9, read_attached, simple_to_succinct,
};
use triblespace_core::collection::{
    descriptor, private_policy, Collection, CollectionHandle, CollectionRead,
    CollectionSnapshotExt, CollectionStoreExt, ACTION_READ, ACTION_WRITE,
};
use triblespace_core::inline::encodings::hash::Handle;
use triblespace_core::inline::Inline;
use triblespace_core::macros::{entity, find, pattern};
use triblespace_core::metadata;
use triblespace_core::repo::pile::Pile;
use triblespace_core::repo::{BlobStoreGet, BlobStorePut, SnapshotSource};
use triblespace_core::signing::{Signer, SigningPublicKey, SCHEME_ML_DSA_44};
use triblespace_core::trible::Fragment;
use triblespace_search::portable_bm25::{PortableBM25Blob, PortableBM25View};
use triblespace_search::text_bm25::{Bm25Tokenizer, TextAttributeToBm25};
use triblespace_search::tokens::{hash_tokens, WordHash};

fn trible() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_trible"));
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if name == "PILE" || name == "PERSONA" || name.starts_with("TRIBLESPACE_") {
            command.env_remove(key);
        }
    }
    command
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn handle_text(handle: CollectionHandle) -> String {
    format!("blake3:{}", hex::encode(handle.raw))
}

fn tai_point(secs: u32) -> Inline<triblespace_core::inline::encodings::time::NsTAIInterval> {
    use triblespace_core::inline::TryToInline;
    let at = Epoch::from_tai_seconds(1_700_000_000.0 + f64::from(secs));
    (at, at).try_to_inline().unwrap()
}

#[test]
fn cli_adopt_then_maintain_all_keyed_reindexes_subsequent_write_and_isolates_hosts() {
    let dir = TempDir::new().unwrap();
    let pile_path: PathBuf = dir.path().join("cutover.pile");
    let key_path: PathBuf = dir.path().join("host.key");
    std::fs::File::create(&pile_path).unwrap();

    // Mint a real typed ML-DSA-44 key file via the CLI.
    let init = trible()
        .args([
            "pile",
            "signing-key",
            "init",
            "--scheme",
            "ml-dsa-44",
            "--key",
        ])
        .arg(&key_path)
        .arg(&pile_path)
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "signing-key init failed:\n{}",
        text(&init)
    );
    let typed = triblespace_core::signing_key_file::load_typed(&key_path).unwrap();
    assert_eq!(typed.scheme(), SCHEME_ML_DSA_44);
    let host_handle = typed.public_key().get_handle();

    let legacy_key = SigningKey::from_bytes(&[71; 32]);
    let (legacy_handle, successor_handle, rank9_handle, bm25_handle, lww_handle) = {
        let mut pile = Pile::open(&pile_path).unwrap();
        pile.refresh().unwrap();

        let legacy_root = pile
            .collection("notes", private_policy(legacy_key.verifying_key()))
            .unwrap();
        let reg_entity = triblespace_core::id::genid();
        for i in 0..9u32 {
            let label = format!("adopted cutover record {i}");
            let mut frag: Fragment = entity! {
                metadata::tag: reg_entity.raw(),
                metadata::name: label,
                metadata::created_at: tai_point(i + 100),
            };
            let extra: Fragment = entity! {
                metadata::name: format!("cutover unique token {i}"),
            };
            frag += extra;
            pile.commit(legacy_root, &legacy_key, frag).unwrap();
        }

        pile.put::<SigningPublicKey, _>(typed.public_key()).unwrap();
        let bindings = quorum_binding(
            entity! { capability_action: ACTION_READ },
            [typed.public_key()],
            1,
        )
        .unwrap()
            + quorum_binding(
                entity! { capability_action: ACTION_WRITE },
                [typed.public_key()],
                1,
            )
            .unwrap();
        let successor = pile
            .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
                "notes",
                bindings,
            ))
            .unwrap();

        let succinct = pile.attach(successor, simple_to_succinct()).unwrap();
        let rank9 = pile.attach(successor, raw_to_rank9(succinct)).unwrap();
        let bm25 = pile
            .attach(
                successor,
                TextAttributeToBm25 {
                    attribute: metadata::name.id(),
                    tokenizer: Bm25Tokenizer::Word,
                },
            )
            .unwrap();
        let lww = pile
            .attach(
                successor,
                register_coordinates(metadata::tag.id(), metadata::created_at.id()),
            )
            .unwrap();
        pile.close().unwrap();
        (
            legacy_root.handle(),
            successor.handle(),
            rank9.handle(),
            bm25.handle(),
            lww.handle(),
        )
    };

    // Real C6 adoption via `trible pile collection adopt --key host.key --apply`.
    let adopt = trible()
        .args(["pile", "collection", "adopt"])
        .arg(&pile_path)
        .args(["--from", &handle_text(legacy_handle)])
        .args(["--into", &handle_text(successor_handle)])
        .arg("--key")
        .arg(&key_path)
        .arg("--apply")
        .output()
        .unwrap();
    assert!(adopt.status.success(), "adopt failed:\n{}", text(&adopt));

    // Negative control: --telemetry-collection must be refused before mutating the pile.
    let size_before_refusal = std::fs::metadata(&pile_path).unwrap().len();
    let refused = trible()
        .args(["pile", "collection", "maintain-all"])
        .arg(&pile_path)
        .args([
            &handle_text(rank9_handle),
            "--key",
            key_path.to_str().unwrap(),
            "--telemetry-collection",
            &handle_text(successor_handle),
            "--telemetry-worker",
            "test-worker",
        ])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert_eq!(
        std::fs::metadata(&pile_path).unwrap().len(),
        size_before_refusal,
        "refused keyed telemetry must append zero bytes"
    );

    // Count legacy records before keyed maintain-all so we prove zero new legacy records.
    let legacy_records_before = {
        let mut pile = Pile::open(&pile_path).unwrap();
        pile.refresh().unwrap();
        let snap = pile.snapshot().unwrap();
        let count = snap.records().unwrap().count();
        drop(snap);
        pile.close().unwrap();
        count
    };

    // Real CLI reindex via `trible pile collection maintain-all --key host.key`.
    let maintain1 = trible()
        .args(["pile", "collection", "maintain-all"])
        .arg(&pile_path)
        .args([
            &handle_text(rank9_handle),
            &handle_text(bm25_handle),
            &handle_text(lww_handle),
        ])
        .arg("--key")
        .arg(&key_path)
        .output()
        .unwrap();
    let out1 = text(&maintain1);
    assert!(
        maintain1.status.success(),
        "first maintain-all failed:\n{out1}"
    );
    assert!(
        out1.contains("published merges=1"),
        "expected root KeyedMerge publication in CLI output:\n{out1}"
    );

    // Cold reopen as Host A: verify merged root, compressed covers, Rank9, BM25, LWW, zero new legacy records.
    {
        let mut pile = Pile::open_as_keyed(&pile_path, host_handle).unwrap();
        pile.refresh().unwrap();
        let snap = pile.snapshot().unwrap();
        assert_eq!(
            snap.records().unwrap().count(),
            legacy_records_before,
            "keyed maintain-all must append zero legacy records"
        );
        assert_eq!(snap.keyed_merges(successor_handle).unwrap().len(), 1);

        let r9 = Collection::<Rank9AcceleratedSuccinctArchiveBlob>::open(&snap, rank9_handle).unwrap();
        let r9_att = snap.attached(r9).unwrap();
        assert_eq!(r9_att.cover().members().len(), 2);
        assert_eq!(r9_att.support().len(), 9);
        assert_eq!(r9_att.residual().len(), 0);
        let facts = read_attached(&r9_att).unwrap().into_value();
        let names: BTreeSet<String> = find!(
            h: Inline<Handle<UTF8String>>,
            pattern!(&facts, [{ _?e @ metadata::name: ?h }])
        )
        .map(|h| snap.get::<anybytes::View<str>, UTF8String>(h).unwrap().as_ref().to_owned())
        .collect();
        for i in 0..9u32 {
            assert!(names.contains(&format!("cutover unique token {i}")));
        }

        let bm = Collection::<PortableBM25Blob>::open(&snap, bm25_handle).unwrap();
        let bm_att = snap.attached(bm).unwrap();
        assert_eq!(bm_att.cover().members().len(), 2);
        assert_eq!(bm_att.residual().len(), 0);
        let bm_view = bm_att.view::<PortableBM25View<Handle<UTF8String>, WordHash>>().unwrap();
        let hits = bm_view
            .query()
            .unwrap()
            .docs_with_all(&hash_tokens("cutover"))
            .unwrap()
            .unwrap();
        assert!(hits.len() >= 9, "expected >=9 BM25 hits, got {}", hits.len());

        let lww = Collection::<LwwRegisterBlob>::open(&snap, lww_handle).unwrap();
        let lww_att = snap.attached(lww).unwrap();
        assert_eq!(lww_att.cover().members().len(), 2);
        assert_eq!(lww_att.residual().len(), 0);
        let lww_q = lww_att.view::<LwwIndex>().unwrap().query().unwrap();
        assert_eq!(lww_q.len(), 9);
        assert_eq!(lww_q.register_count(), 1);
        drop(snap);
        pile.close().unwrap();
    }

    // Subsequent keyed write after cutover reindex, then incremental maintain-all and cold reopen.
    {
        let mut pile = Pile::open_as_keyed(&pile_path, host_handle).unwrap();
        pile.refresh().unwrap();
        let snap = pile.snapshot().unwrap();
        let successor = Collection::<SimpleArchive>::open(&snap, successor_handle).unwrap();
        drop(snap);
        let follow_up: Fragment = entity! {
            metadata::name: "subsequent post cutover signal".to_owned(),
            metadata::created_at: tai_point(500),
        };
        pile.commit_keyed(successor, &typed, follow_up).unwrap();
        pile.close().unwrap();
    }

    let maintain2 = trible()
        .args(["pile", "collection", "maintain-all"])
        .arg(&pile_path)
        .args([
            &handle_text(rank9_handle),
            &handle_text(bm25_handle),
            &handle_text(lww_handle),
        ])
        .arg("--key")
        .arg(&key_path)
        .output()
        .unwrap();
    let out2 = text(&maintain2);
    assert!(
        maintain2.status.success(),
        "second maintain-all failed:\n{out2}"
    );

    // Cold reopen as Host A: subsequent write visible in Rank9 and BM25 (3 cover members, residual 0).
    {
        let mut pile = Pile::open_as_keyed(&pile_path, host_handle).unwrap();
        pile.refresh().unwrap();
        let snap = pile.snapshot().unwrap();
        assert_eq!(snap.records().unwrap().count(), legacy_records_before);

        let r9 = Collection::<Rank9AcceleratedSuccinctArchiveBlob>::open(&snap, rank9_handle).unwrap();
        let r9_att = snap.attached(r9).unwrap();
        assert_eq!(r9_att.cover().members().len(), 3);
        assert_eq!(r9_att.support().len(), 10);
        assert_eq!(r9_att.residual().len(), 0);
        let facts = read_attached(&r9_att).unwrap().into_value();
        let has_followup = find!(
            h: Inline<Handle<UTF8String>>,
            pattern!(&facts, [{ _?e @ metadata::name: ?h }])
        )
        .any(|h| {
            snap.get::<anybytes::View<str>, UTF8String>(h)
                .unwrap()
                .as_ref()
                == "subsequent post cutover signal"
        });
        assert!(has_followup, "subsequent write must be visible in Rank9 after reopen");

        let bm = Collection::<PortableBM25Blob>::open(&snap, bm25_handle).unwrap();
        let bm_att = snap.attached(bm).unwrap();
        assert_eq!(bm_att.cover().members().len(), 3);
        assert_eq!(bm_att.residual().len(), 0);
        let bm_view = bm_att.view::<PortableBM25View<Handle<UTF8String>, WordHash>>().unwrap();
        let hits = bm_view
            .query()
            .unwrap()
            .docs_with_all(&hash_tokens("subsequent"))
            .unwrap()
            .unwrap();
        assert_eq!(hits.len(), 1);
        drop(snap);
        pile.close().unwrap();
    }

    // Host B isolation: believes zero of Host A's merges or attaches, still reads all 10 foundations.
    {
        let other = Signer::ml_dsa_44_from_seed(&[99; 32]).unwrap();
        let mut pile = Pile::open_as_keyed(&pile_path, other.public_key().get_handle()).unwrap();
        pile.refresh().unwrap();
        let snap = pile.snapshot().unwrap();
        let successor = Collection::<SimpleArchive>::open(&snap, successor_handle).unwrap();
        assert_eq!(snap.collection(successor).unwrap().cover().members().len(), 10);
        let r9 = Collection::<Rank9AcceleratedSuccinctArchiveBlob>::open(&snap, rank9_handle).unwrap();
        let r9_att = snap.attached(r9).unwrap();
        assert_eq!(r9_att.cover().members().len(), 0);
        assert_eq!(r9_att.residual().len(), 10);
        drop(snap);
        pile.close().unwrap();
    }
}
