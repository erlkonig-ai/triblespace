//! Keyed grants through the command line (step 5 slice 5 of the key design).
//!
//! `grant-read` and `grant-write` with a typed ML-DSA-44 root key file and an
//! explicit recipient key handle store one direct root grant to the exact
//! successor collection. The receipt keeps "proof stored" apart from
//! "recipient admitted". Each fixture is a scratch pile in a temporary
//! directory with throwaway keys; the subprocess has the colony's ambient
//! environment stripped.

use std::path::PathBuf;
use std::process::{Command, Output};

use tempfile::TempDir;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::capability::policy::AdmissionPolicy;
use triblespace_core::capability::{capability_action, CapabilityResource, QuorumOutcome};
use triblespace_core::collection::successor::{
    decide_authenticated_peer, decide_keyed_writer, quorum_binding,
};
use triblespace_core::collection::{
    descriptor, write_capability, CollectionHandle, CollectionStoreExt, ACTION_READ, ACTION_WRITE,
};
use triblespace_core::macros::entity;
use triblespace_core::repo::pile::Pile;
use triblespace_core::repo::{BlobStorePut, SnapshotSource};
use triblespace_core::signing::{Signer, SigningPublicKey, SCHEME_ED25519, SCHEME_ML_DSA_44};
use triblespace_core::signing_key_file::init_typed;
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

fn hex_handle(signer: &Signer) -> String {
    hex::encode(signer.public_key().get_handle().raw)
}

/// A keyed successor "wiki" whose bindings the test chooses, three typed
/// ML-DSA-44 root key files and a recipient whose key blob is resident unless
/// the test says otherwise.
struct Fixture {
    dir: TempDir,
    path: PathBuf,
    root_keys: Vec<PathBuf>,
    recipient: Signer,
    target: CollectionHandle,
}

impl Fixture {
    fn new(bindings: impl FnOnce(&[Signer]) -> Fragment, recipient_resident: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyed-grant.pile");
        std::fs::File::create(&path).unwrap();
        let root_keys: Vec<PathBuf> = (1..=3)
            .map(|i| dir.path().join(format!("root{i}.key")))
            .collect();
        let roots: Vec<Signer> = root_keys
            .iter()
            .map(|path| init_typed(path, SCHEME_ML_DSA_44).unwrap())
            .collect();
        let recipient = init_typed(&dir.path().join("recipient.key"), SCHEME_ML_DSA_44).unwrap();

        let mut pile = Pile::open(&path).unwrap();
        let target =
            pile.register_collection::<SimpleArchive>(descriptor::named_with_policies::<
                SimpleArchive,
            >("wiki", bindings(&roots)))
                .unwrap();
        if recipient_resident {
            pile.put::<SigningPublicKey, _>(recipient.public_key())
                .unwrap();
        }
        pile.close().unwrap();
        Self {
            dir,
            path,
            root_keys,
            recipient,
            target: target.handle(),
        }
    }

    fn grant(&self, command: &str, key: &PathBuf) -> Output {
        trible()
            .args(["pile", "collection", command])
            .arg(&self.path)
            .arg(format!("blake3:{}", hex::encode(self.target.raw)))
            .arg(hex_handle(&self.recipient))
            .arg("--key")
            .arg(key)
            .output()
            .unwrap()
    }

    fn proofs(&self) -> usize {
        let mut pile = Pile::open(&self.path).unwrap();
        let snapshot = pile.snapshot().unwrap();
        let count = snapshot
            .keyed_proofs(CapabilityResource::from(self.target))
            .unwrap()
            .len();
        drop(snapshot);
        pile.close().unwrap();
        count
    }

    /// The recipient's WRITE and READ decisions on a reopened pile.
    fn decisions(&self) -> (bool, bool) {
        let mut pile = Pile::open(&self.path).unwrap();
        let snapshot = pile.snapshot().unwrap();
        let proofs = snapshot
            .keyed_proofs(CapabilityResource::from(self.target))
            .unwrap();
        let subject = self.recipient.public_key().get_handle();
        let write = decide_keyed_writer(&snapshot, self.target, subject, &proofs);
        let read = decide_authenticated_peer(&snapshot, self.target, subject, ACTION_READ, &proofs);
        drop(snapshot);
        pile.close().unwrap();
        (
            matches!(write, QuorumOutcome::Met),
            matches!(read, QuorumOutcome::Met),
        )
    }

    fn len(&self) -> u64 {
        std::fs::metadata(&self.path).unwrap().len()
    }
}

fn write_definition() -> Fragment {
    entity! { capability_action: ACTION_WRITE }
}

fn read_definition() -> Fragment {
    entity! { capability_action: ACTION_READ }
}

fn write_binding(roots: &[Signer], threshold: u32) -> Fragment {
    quorum_binding(
        write_definition(),
        roots.iter().map(Signer::public_key),
        threshold,
    )
    .unwrap()
}

fn read_binding(roots: &[Signer], threshold: u32) -> Fragment {
    quorum_binding(
        read_definition(),
        roots.iter().map(Signer::public_key),
        threshold,
    )
    .unwrap()
}

#[test]
fn a_keyed_write_grant_is_stored_and_admits_the_recipient() {
    let fixture = Fixture::new(|roots| write_binding(&roots[..1], 1), true);
    let output = fixture.grant("grant-write", &fixture.root_keys[0]);
    let output_text = text(&output);
    assert!(output.status.success(), "{output_text}");
    assert!(output_text.contains("(stored)"), "{output_text}");
    assert!(
        output_text.contains("recipient admitted for WRITE: yes"),
        "{output_text}"
    );
    assert_eq!(fixture.proofs(), 1);
    assert_eq!(fixture.decisions(), (true, false));
}

#[test]
fn a_keyed_read_grant_does_not_enable_write() {
    let fixture = Fixture::new(
        |roots| read_binding(&roots[..1], 1) + write_binding(&roots[..1], 1),
        true,
    );
    let output = fixture.grant("grant-read", &fixture.root_keys[0]);
    let output_text = text(&output);
    assert!(output.status.success(), "{output_text}");
    assert!(
        output_text.contains("recipient admitted for READ: yes"),
        "{output_text}"
    );
    assert_eq!(fixture.proofs(), 1);
    assert_eq!(
        fixture.decisions(),
        (false, true),
        "READ is admitted and WRITE is not"
    );
}

#[test]
fn a_same_root_rerun_signs_nothing_and_says_so() {
    let fixture = Fixture::new(|roots| write_binding(&roots[..1], 1), true);
    let first = fixture.grant("grant-write", &fixture.root_keys[0]);
    assert!(first.status.success(), "{}", text(&first));
    let before = fixture.len();
    let again = fixture.grant("grant-write", &fixture.root_keys[0]);
    let again_text = text(&again);
    assert!(again.status.success(), "{again_text}");
    assert!(again_text.contains("nothing signed"), "{again_text}");
    assert!(
        again_text.contains("recipient admitted for WRITE: yes"),
        "{again_text}"
    );
    assert_eq!(fixture.proofs(), 1, "no second equivalent proof");
    assert_eq!(fixture.len(), before, "the rerun appended nothing");
}

#[test]
fn one_root_of_two_of_three_contributes_a_share_and_a_second_root_admits() {
    let fixture = Fixture::new(|roots| write_binding(roots, 2), true);
    let first = fixture.grant("grant-write", &fixture.root_keys[0]);
    let first_text = text(&first);
    assert!(first.status.success(), "{first_text}");
    assert!(first_text.contains("(stored)"), "{first_text}");
    assert!(first_text.contains("one share"), "{first_text}");
    assert!(
        first_text.contains("recipient admitted for WRITE: NO"),
        "{first_text}"
    );
    assert_eq!(fixture.decisions(), (false, false));

    let second = fixture.grant("grant-write", &fixture.root_keys[1]);
    let second_text = text(&second);
    assert!(second.status.success(), "{second_text}");
    assert!(
        second_text.contains("recipient admitted for WRITE: yes"),
        "{second_text}"
    );
    assert_eq!(fixture.proofs(), 2);
    assert_eq!(fixture.decisions(), (true, false));
}

/// A refusal stores nothing: no proof, and not a byte appended.
fn assert_refused(fixture: &Fixture, output: &Output, needle: &str) {
    let output_text = text(output);
    assert!(!output.status.success(), "{output_text}");
    assert!(output_text.contains(needle), "{needle:?} in {output_text}");
    assert_eq!(fixture.proofs(), 0, "{output_text}");
}

#[test]
fn a_root_for_another_action_is_refused() {
    // root1 is a READ root only; root2 is the WRITE root.
    let fixture = Fixture::new(
        |roots| read_binding(&roots[..1], 1) + write_binding(&roots[1..2], 1),
        true,
    );
    let before = fixture.len();
    let output = fixture.grant("grant-write", &fixture.root_keys[0]);
    assert_refused(&fixture, &output, "not a root");
    assert_eq!(fixture.len(), before);
}

#[test]
fn an_open_binding_is_refused() {
    let fixture = Fixture::new(
        |_| {
            let mut open = AdmissionPolicy::Open.binding(write_capability());
            open.put::<SimpleArchive, _>(write_definition().facts().clone());
            open
        },
        true,
    );
    let before = fixture.len();
    let output = fixture.grant("grant-write", &fixture.root_keys[0]);
    assert_refused(&fixture, &output, "OPEN");
    assert_eq!(fixture.len(), before);
}

#[test]
fn an_ed25519_issuer_key_is_refused() {
    let fixture = Fixture::new(|roots| write_binding(&roots[..1], 1), true);
    let ed25519 = fixture.dir.path().join("ed25519.key");
    init_typed(&ed25519, SCHEME_ED25519).unwrap();
    let before = fixture.len();
    let output = fixture.grant("grant-write", &ed25519);
    assert_refused(&fixture, &output, "issued by ML-DSA-44 roots only");
    assert_eq!(fixture.len(), before);
}

#[test]
fn a_recipient_whose_key_blob_is_not_resident_is_refused() {
    let fixture = Fixture::new(|roots| write_binding(&roots[..1], 1), false);
    let before = fixture.len();
    let output = fixture.grant("grant-write", &fixture.root_keys[0]);
    assert_refused(&fixture, &output, "not resident");
    assert_eq!(fixture.len(), before);
}
