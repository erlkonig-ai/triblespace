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
use triblespace_core::capability::policy::AdmissionPolicy;
use triblespace_core::collection::migration::{carry_keyed, CommitPair, KeyedSigner};
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::{
    descriptor, private_policy, write_capability, CollectionHandle, CollectionStoreExt,
    KeyedCommit, ACTION_WRITE,
};
use triblespace_core::id::Id;
use triblespace_core::inline::Inline;
use triblespace_core::macros::entity;
use triblespace_core::metadata;
use triblespace_core::repo::pile::Pile;
use triblespace_core::repo::{BlobStorePut, SnapshotSource};
use triblespace_core::signing::{
    SigningPublicKey, SigningSignature, SCHEME_ED25519, SCHEME_ML_DSA_44,
};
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

/// How the keyed successor admits the adopter.
#[derive(Clone, Copy, PartialEq)]
enum Successor {
    /// The adopter is one of two WRITE roots at threshold 1.
    Root,
    /// Only the other signer is a root, and it grants nobody.
    NotRoot,
    /// Only the other signer is a root, and it grants the adopter WRITE
    /// through a keyed proof.
    Granted,
    /// The only binding is OPEN WRITE: it admits an authenticated peer, and
    /// no keyed claim.
    OpenOnly,
}

/// A legacy "wiki" with six admitted pairs (E1 and E2 share their data), and
/// its keyed successor, whose admission of the adopter `Successor` chooses.
/// Another signer already adopted pair A. The adopter's key is a typed file.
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
    fn new(adopter_is_root: bool) -> Self {
        Self::with(
            if adopter_is_root {
                Successor::Root
            } else {
                Successor::NotRoot
            },
            true,
        )
    }

    /// `adopter_key_resident` puts the adopter's key blob before adoption,
    /// as C6.1 does; without it admission cannot read the key, unless the
    /// adopter is a root, whose key blob the binding carries.
    fn with(successor: Successor, adopter_key_resident: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyed-adopt.pile");
        std::fs::File::create(&path).unwrap();
        let adopter_key = dir.path().join("adopter.key");
        let adopter =
            triblespace_core::signing_key_file::init_typed(&adopter_key, SCHEME_ML_DSA_44).unwrap();
        let legacy = SigningKey::from_bytes(&[9; 32]);
        // The other signer's key is a typed file, so the Granted case can
        // issue its grant through the command line.
        let other_key = dir.path().join("other.key");
        let other =
            triblespace_core::signing_key_file::init_typed(&other_key, SCHEME_ML_DSA_44).unwrap();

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
        if successor == Successor::Root {
            roots.push(adopter.public_key());
        }
        let binding = if successor == Successor::OpenOnly {
            let mut open = AdmissionPolicy::Open.binding(write_capability());
            open.put::<SimpleArchive, _>(
                entity! { capability_action: ACTION_WRITE }.facts().clone(),
            );
            open
        } else {
            quorum_binding(entity! { capability_action: ACTION_WRITE }, roots, 1).unwrap()
        };
        let target = pile
            .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
                "wiki", binding,
            ))
            .unwrap();
        // C6.1 puts the new key blobs before adoption.
        if adopter_key_resident {
            pile.put::<SigningPublicKey, _>(adopter.public_key())
                .unwrap();
        }
        pile.put::<SigningPublicKey, _>(other.public_key()).unwrap();
        carry_keyed(
            &mut pile,
            target.handle(),
            &other,
            &BTreeSet::from([pairs[0]]),
        )
        .unwrap();
        pile.close().unwrap();
        if successor == Successor::Granted {
            // The root issues the adopter's WRITE grant with the ordinary
            // command, on the closed pile; adoption reopens it.
            let output = trible()
                .args(["pile", "collection", "grant-write"])
                .arg(&path)
                .arg(handle_text(target.handle()))
                .arg(hex::encode(adopter.public_key().get_handle().raw))
                .arg("--key")
                .arg(&other_key)
                .output()
                .unwrap();
            let output_text = text(&output);
            assert!(output.status.success(), "{output_text}");
            assert!(output_text.contains("(stored)"), "{output_text}");
            assert!(
                output_text.contains("recipient admitted for WRITE: yes"),
                "{output_text}"
            );
        }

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

impl Fixture {
    /// Keyed claims per `(pair, key handle)`, whether or not they verify: a
    /// claim whose signature has not arrived is still a claim.
    fn raw_claims(&self) -> BTreeMap<(CommitPair, KeyedSigner), usize> {
        let mut pile = Pile::open(&self.path).unwrap();
        let snapshot = pile.snapshot().unwrap();
        let mut claims = BTreeMap::new();
        for commit in snapshot.keyed_commits(self.target).unwrap() {
            *claims
                .entry(((commit.data(), commit.metadata()), commit.public_key()))
                .or_default() += 1;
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
    assert!(output_text.contains("`grant-write`"), "{output_text}");
    assert!(output_text.contains("`grant-plan`"), "{output_text}");
    assert_eq!(fixture.claims(), before, "nothing signed");
}

/// Fix 1: an OPEN WRITE binding admits an authenticated peer, never a keyed
/// claim. An adopter that passed on it would sign claims ordinary readers
/// reject, so it is refused before any claim is signed.
#[test]
fn an_open_only_successor_refuses_the_keyed_adopter_before_signing() {
    let fixture = Fixture::with(Successor::OpenOnly, true);
    let before = fixture.raw_claims();
    let output = fixture.adopt(&["--apply"]);
    let output_text = text(&output);
    assert!(!output.status.success(), "{output_text}");
    assert!(
        output_text.contains("admitted as a writer on the target: NO"),
        "{output_text}"
    );
    assert_eq!(fixture.raw_claims(), before, "nothing signed");
}

/// Fix 1, the other side: a writer granted WRITE by a root through a keyed
/// proof is admitted and adopts.
#[test]
fn a_granted_keyed_adopter_is_admitted_and_adopts() {
    let fixture = Fixture::with(Successor::Granted, true);
    let output = fixture.adopt(&["--apply"]);
    let output_text = text(&output);
    assert!(output.status.success(), "{output_text}");
    assert!(
        output_text.contains("admitted as a writer on the target: yes"),
        "{output_text}"
    );
    let settled = fixture.claims();
    for pair in &fixture.pairs {
        assert_eq!(settled.get(&(*pair, fixture.adopter)).copied(), Some(1));
    }
}

/// Fix 2 through the CLI: the adopter's own claim for B is in the target and
/// its signature has not arrived. The apply signs the rest, not B, names B as
/// undecided and does not call the migration complete. Once the signature
/// arrives, a second apply signs nothing and completes.
#[test]
fn an_own_claim_awaiting_its_signature_is_not_signed_again_by_the_cli() {
    let fixture = Fixture::new(true);
    let p = &fixture.pairs;
    let signer = triblespace_core::signing_key_file::load_typed(&fixture.adopter_key).unwrap();
    let (own, _, signature) = KeyedCommit::sign(&signer, fixture.target, p[1].0, p[1].1).unwrap();
    let mut pile = Pile::open(&fixture.path).unwrap();
    pile.insert_keyed_commit(&own).unwrap();
    pile.close().unwrap();

    let first = fixture.adopt(&["--apply"]);
    let first_text = text(&first);
    assert_eq!(
        fixture.raw_claims().get(&(p[1], fixture.adopter)).copied(),
        Some(1),
        "B is not signed a second time: {first_text}"
    );
    assert!(!first.status.success(), "{first_text}");
    assert!(first_text.contains("appended 5 record(s)"), "{first_text}");
    assert!(first_text.contains("undecided"), "{first_text}");

    let mut pile = Pile::open(&fixture.path).unwrap();
    pile.put::<SigningSignature, _>(signature).unwrap();
    pile.close().unwrap();
    let second = fixture.adopt(&["--apply"]);
    let second_text = text(&second);
    assert!(second.status.success(), "{second_text}");
    assert!(
        second_text.contains("appended 0 record(s)"),
        "{second_text}"
    );
    let settled = fixture.claims();
    for pair in p {
        assert_eq!(settled.get(&(*pair, fixture.adopter)).copied(), Some(1));
    }
}

/// The flag overrides a decided refusal only. Admission that cannot be decided
/// (here an adopter whose key blob is not resident; a root's key blob travels
/// with the binding) stops even with it.
#[test]
fn the_flag_does_not_override_an_unknown_admission() {
    let fixture = Fixture::with(Successor::NotRoot, false);
    let before = fixture.raw_claims();
    let output = fixture.adopt(&["--apply", "--allow-inadmissible-signer"]);
    let output_text = text(&output);
    assert!(
        output_text.contains("admitted as a writer on the target: unknown"),
        "{output_text}"
    );
    assert!(!output.status.success(), "{output_text}");
    assert_eq!(fixture.raw_claims(), before, "nothing signed");
}

/// A decided refusal may be overridden for staging, and the receipt says
/// plainly that the claims are signed outside current admission.
#[test]
fn the_flag_overrides_a_decided_refusal_and_says_so() {
    let fixture = Fixture::new(false);
    let output = fixture.adopt(&["--apply", "--allow-inadmissible-signer"]);
    let output_text = text(&output);
    assert!(output.status.success(), "{output_text}");
    assert!(
        output_text.contains("signing resident claims outside current admission"),
        "{output_text}"
    );
}

/// Keyed admission accepts ML-DSA-44 only, so a typed Ed25519 key is refused
/// before anything else, and no grant is promised to change that.
#[test]
fn a_typed_ed25519_key_is_refused_up_front() {
    let fixture = Fixture::new(true);
    let ed25519_key = fixture.path.with_file_name("ed25519.key");
    triblespace_core::signing_key_file::init_typed(&ed25519_key, SCHEME_ED25519).unwrap();
    let before = fixture.raw_claims();
    let output = trible()
        .args(["pile", "collection", "adopt"])
        .arg(&fixture.path)
        .args(["--into", &handle_text(fixture.target)])
        .args(["--from", &handle_text(fixture.source)])
        .arg("--key")
        .arg(&ed25519_key)
        .arg("--apply")
        .output()
        .unwrap();
    let output_text = text(&output);
    assert!(!output.status.success(), "{output_text}");
    assert!(output_text.contains("ML-DSA-44"), "{output_text}");
    assert_eq!(fixture.raw_claims(), before, "nothing signed");
}

impl Fixture {
    /// A second keyed successor of the same source, with the adopter as its
    /// only root, holding nothing yet.
    fn second_target(&self) -> CollectionHandle {
        let adopter = triblespace_core::signing_key_file::load_typed(&self.adopter_key).unwrap();
        let binding = quorum_binding(
            entity! { capability_action: ACTION_WRITE },
            [adopter.public_key()],
            1,
        )
        .unwrap();
        let mut pile = Pile::open(&self.path).unwrap();
        let target = pile
            .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
                "wiki", binding,
            ))
            .unwrap()
            .handle();
        pile.close().unwrap();
        target
    }

    fn with_plan(&self, verb: &str, edges: &[(CollectionHandle, CollectionHandle)]) -> Command {
        let plan = self._dir.path().join("edges.plan");
        let lines: Vec<String> = edges
            .iter()
            .map(|(source, target)| format!("{} -> {}", handle_text(*source), handle_text(*target)))
            .collect();
        std::fs::write(&plan, lines.join("\n")).unwrap();
        let mut command = trible();
        command
            .args(["pile", "collection", verb])
            .arg(&self.path)
            .arg("--plan")
            .arg(&plan);
        command
    }

    fn adopted_plan(&self, edges: &[(CollectionHandle, CollectionHandle)]) -> Output {
        self.with_plan("adopted", edges).output().unwrap()
    }
}

/// One source into two targets that hold different parts of it: each target is
/// asked about the whole source, and one plan file drives the carry and the
/// check. The figures are counted by hand from the fixture.
#[test]
fn a_plan_checks_and_carries_one_source_into_two_targets() {
    let fixture = Fixture::new(true);
    let p = &fixture.pairs;
    // The first target holds A under the other signer and B under the adopter.
    fixture.interrupted(&[p[1]]);
    let second = fixture.second_target();
    let edges = [
        (fixture.source, fixture.target),
        (fixture.source, second),
        (fixture.source, second),
    ];

    let before = file_len(&fixture.path);
    let open = fixture.adopted_plan(&edges);
    let open_text = text(&open);
    assert!(!open.status.success(), "{open_text}");
    // The first lacks C, D, E1 and E2, the second all six.
    assert!(
        open_text.contains("plan total: 2 target(s), 2 incomplete, 10 content pair(s) missing"),
        "{open_text}"
    );
    assert_eq!(file_len(&fixture.path), before, "the check writes nothing");

    let apply = || {
        fixture
            .with_plan("adopt", &edges)
            .arg("--key")
            .arg(&fixture.adopter_key)
            .arg("--apply")
            .output()
            .unwrap()
    };
    let carried = apply();
    let carried_text = text(&carried);
    assert!(carried.status.success(), "{carried_text}");
    // A, C, D, E1 and E2 into the first; all six into the second.
    assert!(
        carried_text.contains("appended 11 record(s)"),
        "{carried_text}"
    );

    let closed = fixture.adopted_plan(&edges);
    let closed_text = text(&closed);
    assert!(closed.status.success(), "{closed_text}");
    assert!(
        closed_text.contains("plan total: 2 target(s), 0 incomplete, 0 content pair(s) missing"),
        "{closed_text}"
    );
    assert_eq!(closed_text.matches("complete: all 6").count(), 2);

    let settled = file_len(&fixture.path);
    let again = apply();
    assert!(again.status.success(), "{}", text(&again));
    assert_eq!(
        file_len(&fixture.path),
        settled,
        "a second run signs nothing"
    );
}

/// A source this pile cannot read admits nothing here, so its target would
/// pass for holding all of nothing.
#[test]
fn a_checked_plan_fails_on_a_source_whose_policy_cannot_be_read() {
    let fixture = Fixture::new(true);
    let absent: CollectionHandle = Inline::new([0x5A; 32]);
    let output = fixture.adopted_plan(&[(absent, fixture.target)]);
    let output_text = text(&output);
    assert!(!output.status.success(), "{output_text}");
    assert!(
        output_text.contains("1 source(s) with an unreadable policy"),
        "{output_text}"
    );
}

#[test]
fn a_checked_plan_refuses_a_chain() {
    let fixture = Fixture::new(true);
    let second = fixture.second_target();
    let output =
        fixture.adopted_plan(&[(fixture.source, fixture.target), (fixture.target, second)]);
    let output_text = text(&output);
    assert!(!output.status.success(), "{output_text}");
    assert!(
        output_text.contains("both a source and a target"),
        "{output_text}"
    );
}

#[test]
fn init_with_typed_key_registers_the_nodes_config_before_any_adoption() {
    use triblespace_core::collection::selection::keyed_config_handle;
    use triblespace_core::signing_key_file::init_typed;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.pile");
    std::fs::File::create(&path).unwrap();
    let key = dir.path().join("typed.key");
    let signer = init_typed(&key, SCHEME_ML_DSA_44).unwrap();
    let expected = keyed_config_handle(&signer.public_key()).unwrap();
    let init = || {
        trible()
            .args(["pile", "collection", "init"])
            .arg(&path)
            .args(["config", "--key"])
            .arg(&key)
            .output()
            .unwrap()
    };
    let first = init();
    assert!(first.status.success(), "{}", text(&first));
    assert_eq!(text(&first).trim(), handle_text(expected));
    let before = std::fs::read(&path).unwrap();
    assert!(init().status.success());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let mut pile = Pile::open(&path).unwrap();
    assert_eq!(
        pile.snapshot()
            .unwrap()
            .keyed_commits(expected)
            .unwrap()
            .into_iter()
            .count(),
        0
    );
    pile.close().unwrap();
}

#[test]
fn init_rejects_mixed_roots_and_unsupported_or_incomplete_typed_keys_without_writing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("unchanged.pile");
    std::fs::File::create(&path).unwrap();
    let key = dir.path().join("ed.key");
    triblespace_core::signing_key_file::init_typed(&key, SCHEME_ED25519).unwrap();
    let public = triblespace_core::signing::Signer::ml_dsa_44_from_seed(&[21; 32])
        .unwrap()
        .public_key();
    let hex = hex::encode(&public.bytes);
    let handle = hex::encode(public.get_handle().raw);
    for args in [
        vec!["--key", key.to_str().unwrap()],
        vec!["--keyed-root", &handle],
        vec!["--keyed-root", &hex, "--root", &handle],
        vec!["--keyed-root", &hex, "--key", key.to_str().unwrap()],
    ] {
        let result = trible()
            .args(["pile", "collection", "init"])
            .arg(&path)
            .arg("config")
            .args(args)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    }
}

#[test]
fn init_like_rekeys_a_tagged_root_without_copying_the_old_policy() {
    use triblespace_core::capability::policy::resource_policy;
    use triblespace_core::collection::{records, ACTION_READ};
    use triblespace_core::metadata::MetaDescribe;
    use triblespace_core::signing::Signer;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("roles.pile");
    std::fs::File::create(&path).unwrap();
    let mut pile = Pile::open(&path).unwrap();
    let bundle = Id::new([17; 16]).unwrap();
    let named = |bindings: Fragment| {
        entity! {
            metadata::tag*: [records::KIND_COLLECTION_DESCRIPTOR, bundle],
            records::collection_name: "one role".to_owned(),
            metadata::supersedes: Id::new([18;16]).unwrap(),
            resource_policy*: bindings,
            records::collection_representation*: SimpleArchive::describe(),
        }
    };
    let legacy = SigningKey::from_bytes(&[10; 32]);
    let old = pile
        .register_collection::<SimpleArchive>(named(
            private_policy(legacy.verifying_key()).fragment(),
        ))
        .unwrap()
        .handle();
    pile.close().unwrap();
    let roots = [11, 12, 13].map(|n| Signer::ml_dsa_44_from_seed(&[n; 32]).unwrap().public_key());
    let keys = roots.clone().map(|k| hex::encode(&k.bytes));
    let run = |order: &[usize], threshold: &str| {
        let mut cmd = trible();
        cmd.args(["pile", "collection", "init"]).arg(&path).args([
            "--like",
            &handle_text(old),
            "--threshold",
            threshold,
        ]);
        for &i in order {
            cmd.args(["--keyed-root", &keys[i]]);
        }
        cmd.output().unwrap()
    };
    let before = std::fs::read(&path).unwrap();
    assert!(!run(&[0, 0], "2").status.success());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    for threshold in [1, 2] {
        let bind = |action: Id| {
            quorum_binding(
                entity! { capability_action: action },
                roots.clone(),
                threshold,
            )
            .unwrap()
        };
        let expected = named(bind(ACTION_READ) + bind(ACTION_WRITE));
        let expected = IntoBlob::<SimpleArchive>::to_blob(expected.facts().clone()).get_handle();
        let result = run(&[0, 1, 2], &threshold.to_string());
        assert!(result.status.success(), "{}", text(&result));
        assert_eq!(text(&result).trim(), handle_text(expected));
        let first = std::fs::read(&path).unwrap();
        let repeated = run(&[2, 0, 1], &threshold.to_string());
        assert!(repeated.status.success(), "{}", text(&repeated));
        assert_eq!(result.stdout, repeated.stdout);
        assert_eq!(std::fs::read(&path).unwrap(), first);
    }
}

#[test]
fn init_plan_registers_config_and_like_roots_in_one_open_and_is_idempotent() {
    use triblespace_core::capability::policy::resource_policy;
    use triblespace_core::collection::selection::keyed_config_handle;
    use triblespace_core::collection::{records, ACTION_READ};
    use triblespace_core::metadata::MetaDescribe;
    use triblespace_core::signing::Signer;
    use triblespace_core::signing_key_file::init_typed;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("batch.pile");
    std::fs::File::create(&path).unwrap();
    let mut pile = Pile::open(&path).unwrap();
    let legacy = SigningKey::from_bytes(&[31; 32]);
    let bundle = Id::new([32; 16]).unwrap();
    let make_tagged = |name: &str, bindings: Fragment| {
        entity! {
            metadata::tag*: [records::KIND_COLLECTION_DESCRIPTOR, bundle],
            records::collection_name: name.to_owned(),
            resource_policy*: bindings,
            records::collection_representation*: SimpleArchive::describe(),
        }
    };
    let old_shared = pile
        .register_collection::<SimpleArchive>(make_tagged(
            "shared role",
            private_policy(legacy.verifying_key()).fragment(),
        ))
        .unwrap()
        .handle();
    let old_private = pile
        .register_collection::<SimpleArchive>(make_tagged(
            "private role",
            private_policy(legacy.verifying_key()).fragment(),
        ))
        .unwrap()
        .handle();
    pile.close().unwrap();

    let sky_key = dir.path().join("sky.key");
    let sky = init_typed(&sky_key, SCHEME_ML_DSA_44).unwrap();
    let stars = Signer::ml_dsa_44_from_seed(&[33; 32]).unwrap();
    let mac = Signer::ml_dsa_44_from_seed(&[34; 32]).unwrap();

    let expected_config = keyed_config_handle(&sky.public_key()).unwrap();
    let bind_quorum = |roots: Vec<Blob<SigningPublicKey>>, threshold: u32| {
        quorum_binding(entity! { capability_action: ACTION_READ }, roots.clone(), threshold)
            .unwrap()
            + quorum_binding(entity! { capability_action: ACTION_WRITE }, roots, threshold).unwrap()
    };
    let expected_shared = IntoBlob::<SimpleArchive>::to_blob(
        make_tagged(
            "shared role",
            bind_quorum(
                vec![sky.public_key(), stars.public_key(), mac.public_key()],
                1,
            ),
        )
        .facts()
        .clone(),
    )
    .get_handle();
    let expected_private = IntoBlob::<SimpleArchive>::to_blob(
        make_tagged("private role", bind_quorum(vec![sky.public_key()], 1))
            .facts()
            .clone(),
    )
    .get_handle();

    let plan_path = dir.path().join("init.plan");
    std::fs::write(
        &plan_path,
        format!(
            "# Host init plan\n\
             key sky {}\n\
             key stars {}\n\
             key mac {}\n\
             config sky -> {}\n\
             like {} 1 sky stars mac -> {}\n\
             like {} 1 sky -> {}\n",
            hex::encode(&sky.public_key().bytes),
            hex::encode(&stars.public_key().bytes),
            hex::encode(&mac.public_key().bytes),
            handle_text(expected_config),
            handle_text(old_shared),
            handle_text(expected_shared),
            handle_text(old_private),
            handle_text(expected_private),
        ),
    )
    .unwrap();

    // Dry run appends nothing and reports all 3 distinct new descriptors.
    let before = std::fs::read(&path).unwrap();
    let dry = trible()
        .args(["pile", "collection", "init-plan"])
        .arg(&path)
        .arg(&plan_path)
        .output()
        .unwrap();
    assert!(dry.status.success(), "{}", text(&dry));
    assert!(text(&dry).contains("3 distinct new, 0 already resident"), "{}", text(&dry));
    assert_eq!(std::fs::read(&path).unwrap(), before);

    // Apply writes all 3 descriptors + companion ML-DSA-44 public key blobs in one open.
    let applied = trible()
        .args(["pile", "collection", "init-plan"])
        .arg(&path)
        .arg(&plan_path)
        .arg("--apply")
        .output()
        .unwrap();
    assert!(applied.status.success(), "{}", text(&applied));
    assert!(
        text(&applied).contains("3 distinct descriptor(s) verified (3 new, 0 already resident)"),
        "{}",
        text(&applied)
    );
    let after_first = std::fs::read(&path).unwrap();
    assert!(after_first.len() > before.len());

    // Repeat is byte-identical.
    let repeated = trible()
        .args(["pile", "collection", "init-plan"])
        .arg(&path)
        .arg(&plan_path)
        .arg("--apply")
        .output()
        .unwrap();
    assert!(repeated.status.success(), "{}", text(&repeated));
    assert!(
        text(&repeated).contains("3 distinct descriptor(s) verified (0 new, 3 already resident); pile grew by 0 byte(s)."),
        "{}",
        text(&repeated)
    );
    assert_eq!(std::fs::read(&path).unwrap(), after_first);

    // Companion key blobs from the 1/3 descriptor make stars immediately grantable on old_private's successor.
    let grant_plan = dir.path().join("grant.plan");
    std::fs::write(
        &grant_plan,
        format!(
            "read {} blake3:{}\n",
            handle_text(expected_private),
            hex::encode(stars.public_key().get_handle().raw)
        ),
    )
    .unwrap();
    let granted = trible()
        .args(["pile", "collection", "grant-plan"])
        .arg(&path)
        .arg(&grant_plan)
        .args(["--key", sky_key.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(granted.status.success(), "{}", text(&granted));
}

#[test]
fn init_plan_rejects_mismatch_or_bad_directive_without_writing() {
    use triblespace_core::collection::selection::keyed_config_handle;
    use triblespace_core::signing::Signer;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("unchanged-plan.pile");
    std::fs::File::create(&path).unwrap();
    let mut pile = Pile::open(&path).unwrap();
    let legacy = SigningKey::from_bytes(&[41; 32]);
    let old = pile
        .collection("role", private_policy(legacy.verifying_key()))
        .unwrap()
        .handle();
    pile.close().unwrap();

    let sky = Signer::ml_dsa_44_from_seed(&[42; 32]).unwrap().public_key();
    let sky_hex = hex::encode(&sky.bytes);
    let good_config = keyed_config_handle(&sky).unwrap();
    let wrong_handle = handle_text(old);

    let before = std::fs::read(&path).unwrap();
    let cases = [
        (
            "expected mismatch after valid first line",
            format!("key sky {sky_hex}\nconfig sky -> {}\nlike {} 1 sky -> {wrong_handle}\n", handle_text(good_config), handle_text(old)),
            "expected-handle mismatch",
        ),
        (
            "duplicate key alias",
            format!("key sky {sky_hex}\nkey sky {sky_hex}\nconfig sky\n"),
            "duplicate key alias",
        ),
        (
            "unknown alias",
            format!("config missing\n"),
            "unknown key alias",
        ),
        (
            "threshold exceeds distinct roots",
            format!("key sky {sky_hex}\nlike {} 2 sky sky\n", handle_text(old)),
            "keyed quorum binding",
        ),
    ];

    for (label, contents, needle) in cases {
        let plan_path = dir.path().join(format!("{}.plan", label.replace(' ', "_")));
        std::fs::write(&plan_path, contents).unwrap();
        let output = trible()
            .args(["pile", "collection", "init-plan"])
            .arg(&path)
            .arg(&plan_path)
            .arg("--apply")
            .output()
            .unwrap();
        assert!(!output.status.success(), "{label}: {}", text(&output));
        assert!(
            text(&output).contains(needle),
            "{label}: expected {needle:?} in {}",
            text(&output)
        );
        assert_eq!(std::fs::read(&path).unwrap(), before, "{label} modified pile");
    }
}
