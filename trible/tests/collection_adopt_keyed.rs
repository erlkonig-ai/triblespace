//! Keyed adoption through the command line (W11 of the key design).
//!
//! A legacy source is carried into a keyed successor with a typed key file.
//! The first carry is interrupted after a proper subset; the pile is closed and
//! reopened, the ordinary `adopt --apply` resumes, and a second apply must sign
//! nothing. ML-DSA-44 is hedged, so a resume that re-signs a pair leaves a
//! second record of it, and one that decides by `missing` skips a pair another
//! signer already holds. Each fixture is a scratch pile in a temporary
//! directory with throwaway keys; the subprocess has the colony's ambient
//! environment stripped.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use ed25519_dalek::SigningKey;
use tempfile::TempDir;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::{Blob, IntoBlob};
use triblespace_core::capability::capability_action;
use triblespace_core::collection::migration::{carry_keyed, CommitPair, KeyedSigner};
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::{
    descriptor, private_policy, CollectionHandle, CollectionStoreExt, ACTION_WRITE,
};
use triblespace_core::id::Id;
use triblespace_core::inline::Inline;
use triblespace_core::macros::entity;
use triblespace_core::metadata;
use triblespace_core::repo::pile::Pile;
use triblespace_core::repo::{BlobStorePut, SnapshotSource};
use triblespace_core::signing::{Signer, SigningPublicKey, SCHEME_ML_DSA_44};
use triblespace_core::trible::Fragment;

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

fn row(tag: u8) -> Fragment {
    entity! { metadata::tag: Id::new([tag; 16]).unwrap() }
}

fn row_with_metadata(tag: u8, meta: u8) -> Fragment {
    let mut fragment = row(tag);
    let extra = entity! { metadata::tag: Id::new([meta; 16]).unwrap() };
    *fragment.metafacts_mut() += extra.facts().clone();
    fragment
}

fn pair_of(fragment: &Fragment) -> CommitPair {
    let data: Blob<SimpleArchive> = fragment.facts().clone().to_blob();
    let metadata: Blob<SimpleArchive> = fragment.metafacts().clone().to_blob();
    (Inline::new(data.get_handle().raw), metadata.get_handle())
}

fn handle_text(handle: CollectionHandle) -> String {
    format!("blake3:{}", hex::encode(handle.raw))
}

/// The value printed after a report row's label.
fn figure(output: &str, label: &str) -> String {
    let line = output
        .lines()
        .find(|line| line.trim_start().starts_with(label))
        .unwrap_or_else(|| panic!("no {label:?} row in:\n{output}"));
    line.split_once(':').unwrap().1.trim().to_owned()
}

/// A legacy "wiki" with six admitted pairs (E1 and E2 share their data), and
/// its keyed successor with two WRITE roots at threshold 1: the adopter, whose
/// key is a typed file, and another signer that already adopted pair A.
struct Fixture {
    _dir: TempDir,
    path: PathBuf,
    adopter_key: PathBuf,
    source: CollectionHandle,
    target: CollectionHandle,
    adopter: KeyedSigner,
    other: KeyedSigner,
    pairs: Vec<CommitPair>,
}

impl Fixture {
    /// `roots` decides whether the adopter is a WRITE root of the successor.
    fn new(adopter_is_root: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyed-adopt.pile");
        std::fs::File::create(&path).unwrap();
        let adopter_key = dir.path().join("adopter.key");
        let adopter =
            triblespace_core::signing_key_file::init_typed(&adopter_key, SCHEME_ML_DSA_44).unwrap();
        let legacy = SigningKey::from_bytes(&[9; 32]);
        let other = Signer::ml_dsa_44_from_seed(&[0x31; 32]).unwrap();

        let rows = [
            row(0xA0),
            row(0xB0),
            row(0xC0),
            row(0xD0),
            row_with_metadata(0xE0, 0xE1),
            row_with_metadata(0xE0, 0xE2),
        ];
        let pairs: Vec<CommitPair> = rows.iter().map(pair_of).collect();

        let mut pile = Pile::open(&path).unwrap();
        let source = pile
            .collection("wiki", private_policy(legacy.verifying_key()))
            .unwrap();
        for fragment in rows {
            pile.commit(source, &legacy, fragment).unwrap();
        }
        let mut roots = vec![other.public_key()];
        if adopter_is_root {
            roots.push(adopter.public_key());
        }
        let binding =
            quorum_binding(entity! { capability_action: ACTION_WRITE }, roots, 1).unwrap();
        let target = pile
            .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
                "wiki", binding,
            ))
            .unwrap();
        // C6.1 puts the new key blobs before adoption.
        pile.put::<SigningPublicKey, _>(adopter.public_key())
            .unwrap();
        pile.put::<SigningPublicKey, _>(other.public_key()).unwrap();
        carry_keyed(
            &mut pile,
            target.handle(),
            &other,
            &BTreeSet::from([pairs[0]]),
        )
        .unwrap();
        pile.close().unwrap();

        Self {
            _dir: dir,
            path,
            adopter_key,
            source: source.handle(),
            target: target.handle(),
            adopter: adopter.public_key().get_handle(),
            other: other.public_key().get_handle(),
            pairs,
        }
    }

    /// The interrupted run: the adopter carried `pairs` and stopped.
    fn interrupted(&self, pairs: &[CommitPair]) {
        let signer = triblespace_core::signing_key_file::load_typed(&self.adopter_key).unwrap();
        let mut pile = Pile::open(&self.path).unwrap();
        carry_keyed(
            &mut pile,
            self.target,
            &signer,
            &pairs.iter().copied().collect(),
        )
        .unwrap();
        pile.close().unwrap();
    }

    fn adopt(&self, extra: &[&str]) -> Output {
        let mut command = trible();
        command
            .args(["pile", "collection", "adopt"])
            .arg(&self.path)
            .args(["--into", &handle_text(self.target)])
            .args(["--from", &handle_text(self.source)])
            .arg("--key")
            .arg(&self.adopter_key)
            .args(extra);
        command.output().unwrap()
    }

    fn adopted(&self) -> Output {
        trible()
            .args(["pile", "collection", "adopted"])
            .arg(&self.path)
            .arg(handle_text(self.target))
            .args(["--from", &handle_text(self.source)])
            .output()
            .unwrap()
    }

    /// Verified keyed claims in the target, per `(pair, signer)`.
    fn claims(&self) -> BTreeMap<(CommitPair, KeyedSigner), usize> {
        let mut pile = Pile::open(&self.path).unwrap();
        let snapshot = pile.snapshot().unwrap();
        let mut claims = BTreeMap::new();
        for commit in snapshot.keyed_commits(self.target).unwrap() {
            if commit.verify(&snapshot).is_ok() {
                *claims
                    .entry(((commit.data(), commit.metadata()), commit.public_key()))
                    .or_default() += 1;
            }
        }
        drop(snapshot);
        pile.close().unwrap();
        claims
    }
}

fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).unwrap().len()
}

/// W11 through the ordinary CLI: one valid keyed claim per admitted source
/// pair under the adopter, and zero new claims on the last apply.
#[test]
fn a_resumed_keyed_adopt_signs_each_pair_once_and_a_second_apply_nothing() {
    let fixture = Fixture::new(true);
    let p = &fixture.pairs;
    // B and E1: a proper subset, and one of two pairs sharing their data.
    fixture.interrupted(&[p[1], p[4]]);

    // The dry run prices the resume and writes nothing.
    let before = file_len(&fixture.path);
    let dry = fixture.adopt(&[]);
    let dry_text = text(&dry);
    assert!(dry.status.success(), "{dry_text}");
    assert!(dry_text.contains("(keyed)"), "{dry_text}");
    assert!(
        dry_text.contains("admitted as a writer on the target: yes"),
        "{dry_text}"
    );
    assert_eq!(
        figure(&dry_text, "content the target does not yet hold"),
        "3"
    );
    assert_eq!(
        figure(&dry_text, "records this key would append (NET NEW)"),
        "4",
        "A (held by another signer), C, D and E2: {dry_text}"
    );
    assert!(dry_text.contains("dry run: nothing appended"), "{dry_text}");
    assert_eq!(file_len(&fixture.path), before);

    let resumed = fixture.adopt(&["--apply"]);
    let resumed_text = text(&resumed);
    assert!(resumed.status.success(), "{resumed_text}");
    // The identity check first: per content pair under the adopter's handle,
    // so a re-signed pair (two) and a skipped one (none) each name themselves.
    let settled = fixture.claims();
    for (name, pair) in ["A", "B", "C", "D", "E1", "E2"].iter().zip(p) {
        assert_eq!(
            settled.get(&(*pair, fixture.adopter)).copied(),
            Some(1),
            "exactly one adopter claim for pair {name}: {settled:?}"
        );
    }
    assert_eq!(settled.get(&(p[0], fixture.other)).copied(), Some(1));
    assert_eq!(settled.len(), 7);
    assert!(
        resumed_text.contains("appended 4 record(s)"),
        "{resumed_text}"
    );

    let again = fixture.adopt(&["--apply"]);
    let again_text = text(&again);
    assert!(again.status.success(), "{again_text}");
    assert_eq!(
        figure(&again_text, "records this key would append (NET NEW)"),
        "0"
    );
    assert!(again_text.contains("appended 0 record(s)"), "{again_text}");
    assert_eq!(fixture.claims(), settled, "the last apply signed nothing");

    let adopted = fixture.adopted();
    let adopted_text = text(&adopted);
    assert!(adopted.status.success(), "{adopted_text}");
    assert!(adopted_text.contains("complete: all 6"), "{adopted_text}");
}

/// The pre-append authority check: an adopter the successor does not admit
/// for WRITE is refused before any claim is signed.
#[test]
fn a_keyed_adopter_without_write_is_refused_before_signing() {
    let fixture = Fixture::new(false);
    let before = fixture.claims();
    let output = fixture.adopt(&["--apply"]);
    let output_text = text(&output);
    assert!(!output.status.success(), "{output_text}");
    assert!(
        output_text.contains("admitted as a writer on the target: NO"),
        "{output_text}"
    );
    assert!(
        output_text.contains("not an admitted writer"),
        "{output_text}"
    );
    assert_eq!(fixture.claims(), before, "nothing signed");
}
