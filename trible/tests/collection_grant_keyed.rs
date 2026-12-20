//! Keyed grants through the command line (step 5 slice 5 of the key design).
//!
//! `grant-read` and `grant-write` with a typed ML-DSA-44 root key file and an
//! explicit recipient key handle store one direct root grant to the exact
//! successor collection. The receipt keeps "proof stored" apart from
//! "recipient admitted". Each fixture is a scratch pile in a temporary
//! directory with throwaway keys; the subprocess has the colony's ambient
//! environment stripped.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output};

use tempfile::TempDir;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::Blob;
use triblespace_core::capability::keyed::KeyedCapabilityProof;
use triblespace_core::capability::policy::AdmissionPolicy;
use triblespace_core::capability::{
    capability_action, capability_delegate_action, CapabilityHandle, CapabilityResource,
    QuorumOutcome,
};
use triblespace_core::collection::successor::{
    decide_authenticated_peer, decide_keyed_writer, quorum_binding,
};
use triblespace_core::collection::{
    descriptor, write_capability, CollectionHandle, CollectionStoreExt, ACTION_READ, ACTION_WRITE,
};
use triblespace_core::macros::entity;
use triblespace_core::repo::pile::Pile;
use triblespace_core::repo::{BlobStorePut, SnapshotSource};
use triblespace_core::signing::{
    Signer, SigningPublicKey, SigningSignature, SCHEME_ED25519, SCHEME_ML_DSA_44,
};
use triblespace_core::signing_key_file::{init_typed, load_typed};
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

fn proof_hex(proof: &KeyedCapabilityProof) -> String {
    hex::encode(proof.id().raw)
}

impl Fixture {
    fn root(&self, index: usize) -> Signer {
        load_typed(&self.root_keys[index]).unwrap()
    }

    /// The handle of the WRITE definition the binding and the command use.
    fn write_capability(&self) -> CapabilityHandle {
        let mut pile = Pile::open(&self.path).unwrap();
        let handle = pile
            .put::<SimpleArchive, _>(write_definition().facts().clone())
            .unwrap();
        pile.close().unwrap();
        handle
    }

    /// Sign `root`'s direct WRITE grant to the recipient without storing it.
    fn sign_direct(&self, root: &Signer) -> (KeyedCapabilityProof, Blob<SigningSignature>) {
        KeyedCapabilityProof::new(
            CapabilityResource::from(self.target),
            root,
            self.write_capability(),
            self.recipient.public_key().get_handle(),
        )
        .unwrap()
    }

    /// Store a proof with its detached signature, as a writer does.
    fn store_with_signature(
        &self,
        proof: &KeyedCapabilityProof,
        signature: Blob<SigningSignature>,
    ) {
        let mut pile = Pile::open(&self.path).unwrap();
        pile.put::<SigningSignature, _>(signature).unwrap();
        pile.insert_keyed_proof(proof).unwrap();
        pile.close().unwrap();
    }

    /// Deliver the proof's frame without its detached signature, as sync can
    /// deliver a record before a blob it names. The frame is the exact bytes
    /// `insert_keyed_proof` appends to a second scratch pile that holds the
    /// signature, appended to this pile's file: piles merge by concatenation.
    fn deliver_without_signature(
        &self,
        root: &Signer,
        proof: &KeyedCapabilityProof,
        signature: Blob<SigningSignature>,
    ) {
        let side = self
            .dir
            .path()
            .join(format!("side-{}.pile", proof_hex(proof)));
        std::fs::File::create(&side).unwrap();
        let mut pile = Pile::open(&side).unwrap();
        pile.put::<SigningPublicKey, _>(root.public_key()).unwrap();
        pile.put::<SigningPublicKey, _>(self.recipient.public_key())
            .unwrap();
        pile.put::<SigningSignature, _>(signature).unwrap();
        pile.close().unwrap();
        let start = std::fs::metadata(&side).unwrap().len() as usize;
        let mut pile = Pile::open(&side).unwrap();
        pile.insert_keyed_proof(proof).unwrap();
        pile.close().unwrap();
        let bytes = std::fs::read(&side).unwrap();
        assert!(bytes.len() > start, "the side pile gained the proof frame");
        let mut target = std::fs::OpenOptions::new()
            .append(true)
            .open(&self.path)
            .unwrap();
        target.write_all(&bytes[start..]).unwrap();
        target.sync_all().unwrap();
    }

    fn resident_proofs(&self) -> Vec<KeyedCapabilityProof> {
        let mut pile = Pile::open(&self.path).unwrap();
        let snapshot = pile.snapshot().unwrap();
        let proofs = snapshot
            .keyed_proofs(CapabilityResource::from(self.target))
            .unwrap();
        drop(snapshot);
        pile.close().unwrap();
        proofs
    }
}

#[test]
fn a_rerun_whose_grant_lacks_its_signature_signs_nothing_then_reuses_it() {
    let fixture = Fixture::new(|roots| write_binding(&roots[..1], 1), true);
    let root = fixture.root(0);
    let (proof, signature) = fixture.sign_direct(&root);
    let signature_hex = hex::encode(signature.get_handle().raw);
    fixture.deliver_without_signature(&root, &proof, signature.clone());
    assert_eq!(fixture.proofs(), 1, "the exact proof is resident");
    assert_eq!(fixture.decisions(), (false, false), "and cannot be decided");

    let before = fixture.len();
    let pending = fixture.grant("grant-write", &fixture.root_keys[0]);
    let pending_text = text(&pending);
    assert!(!pending.status.success(), "{pending_text}");
    assert!(
        pending_text.contains(&format!("proof blake3:{}", proof_hex(&proof))),
        "the refusal names the resident proof: {pending_text}"
    );
    assert!(
        pending_text.contains(&format!("signature blake3:{signature_hex}")),
        "the refusal names the missing signature: {pending_text}"
    );
    assert!(
        pending_text.contains("Nothing was signed"),
        "{pending_text}"
    );
    assert_eq!(fixture.proofs(), 1, "no second proof: {pending_text}");
    assert_eq!(fixture.len(), before, "nothing appended: {pending_text}");

    let mut pile = Pile::open(&fixture.path).unwrap();
    pile.put::<SigningSignature, _>(signature).unwrap();
    pile.close().unwrap();
    let before = fixture.len();
    let restored = fixture.grant("grant-write", &fixture.root_keys[0]);
    let restored_text = text(&restored);
    assert!(restored.status.success(), "{restored_text}");
    assert!(
        restored_text.contains(&format!("proof:      blake3:{} (reused", proof_hex(&proof))),
        "the same proof is reused: {restored_text}"
    );
    assert!(
        restored_text.contains("recipient admitted for WRITE: yes"),
        "{restored_text}"
    );
    assert_eq!(fixture.proofs(), 1, "{restored_text}");
    assert_eq!(fixture.len(), before, "nothing appended: {restored_text}");
}

#[test]
fn a_verified_equivalent_grant_wins_over_a_pending_one_visited_first() {
    let fixture = Fixture::new(|roots| write_binding(&roots[..1], 1), true);
    let root = fixture.root(0);
    // Hedged signing gives two different proofs of the same grant. Proofs
    // are visited in content-ID order: the pending one gets the lower ID.
    let mut signed = [fixture.sign_direct(&root), fixture.sign_direct(&root)];
    signed.sort_by_key(|(proof, _)| proof.id().raw);
    let [(pending, pending_signature), (verified, verified_signature)] = signed;
    assert_ne!(pending.id(), verified.id());
    fixture.deliver_without_signature(&root, &pending, pending_signature);
    fixture.store_with_signature(&verified, verified_signature);
    let resident = fixture.resident_proofs();
    assert_eq!(
        resident.iter().map(|proof| proof.id()).collect::<Vec<_>>(),
        vec![pending.id(), verified.id()],
        "the pending proof is visited first"
    );

    let before = fixture.len();
    let output = fixture.grant("grant-write", &fixture.root_keys[0]);
    let output_text = text(&output);
    assert!(output.status.success(), "{output_text}");
    assert!(
        output_text.contains(&format!(
            "proof:      blake3:{} (reused",
            proof_hex(&verified)
        )),
        "the verified proof is reused: {output_text}"
    );
    assert!(
        output_text.contains("recipient admitted for WRITE: yes"),
        "{output_text}"
    );
    assert_eq!(fixture.proofs(), 2, "{output_text}");
    assert_eq!(fixture.len(), before, "nothing appended: {output_text}");
}

#[test]
fn a_same_root_chain_ending_at_the_recipient_is_not_the_roots_direct_grant() {
    let fixture = Fixture::new(|roots| write_binding(&roots[..1], 1), true);
    let root = fixture.root(0);
    let capability = fixture.write_capability();
    let middle = init_typed(&fixture.dir.path().join("middle.key"), SCHEME_ML_DSA_44).unwrap();
    let resource = CapabilityResource::from(fixture.target);
    let recipient = fixture.recipient.public_key().get_handle();

    // root -> middle -> recipient on this collection. The first edge may
    // invoke and delegate WRITE; the last is the plain WRITE definition the
    // command signs, so only the edge count tells the chain from a direct grant.
    let mut pile = Pile::open(&fixture.path).unwrap();
    pile.put::<SigningPublicKey, _>(middle.public_key())
        .unwrap();
    let delegating = pile
        .put::<SimpleArchive, _>(
            entity! { capability_action: ACTION_WRITE, capability_delegate_action: ACTION_WRITE }
                .facts()
                .clone(),
        )
        .unwrap();
    let (first, first_signature) = KeyedCapabilityProof::new(
        resource,
        &root,
        delegating,
        middle.public_key().get_handle(),
    )
    .unwrap();
    pile.put::<SigningSignature, _>(first_signature).unwrap();
    let snapshot = pile.snapshot().unwrap();
    let (chain, chain_signature) = first
        .delegate(&snapshot, &middle, capability, recipient)
        .unwrap();
    drop(snapshot);
    pile.put::<SigningSignature, _>(chain_signature).unwrap();
    pile.insert_keyed_proof(&chain).unwrap();
    pile.close().unwrap();

    assert_eq!(chain.root(), root.public_key().get_handle());
    assert_eq!(chain.resource(), resource);
    assert_eq!(chain.subject(), recipient);
    // Counted from the bytes, not with direct_edge, which the command uses.
    assert_eq!(
        chain.as_bytes().len() - first.as_bytes().len(),
        first.as_bytes().len() - 96,
        "two edges of equal length after a 96-byte header"
    );
    assert_eq!(
        fixture.decisions(),
        (true, false),
        "the chain is valid and admits the recipient"
    );

    let output = fixture.grant("grant-write", &fixture.root_keys[0]);
    let output_text = text(&output);
    assert!(output.status.success(), "{output_text}");
    assert!(
        output_text.contains("(stored)"),
        "the chain is not reused as the root's direct grant: {output_text}"
    );
    assert!(
        !output_text.contains(&proof_hex(&chain)),
        "the receipt does not name the chain: {output_text}"
    );
    let resident = fixture.resident_proofs();
    assert_eq!(resident.len(), 2, "{output_text}");
    assert!(
        resident
            .iter()
            .any(|proof| proof.direct_edge() == Some((capability, recipient))
                && proof.root() == root.public_key().get_handle()),
        "a direct grant from this root is stored: {output_text}"
    );
}

impl Fixture {
    /// Write `lines` as a plan file and run it with the first root's key.
    fn plan(&self, lines: &[String]) -> Output {
        let plan = self.dir.path().join("grants.plan");
        std::fs::write(&plan, lines.join("\n")).unwrap();
        trible()
            .args(["pile", "collection", "grant-plan"])
            .arg(&self.path)
            .arg(&plan)
            .arg("--key")
            .arg(&self.root_keys[0])
            .output()
            .unwrap()
    }

    fn line(&self, action: &str) -> String {
        format!(
            "{action} blake3:{} blake3:{}",
            hex::encode(self.target.raw),
            hex_handle(&self.recipient)
        )
    }

    fn proof_ids(&self) -> std::collections::BTreeSet<String> {
        let mut pile = Pile::open(&self.path).unwrap();
        let snapshot = pile.snapshot().unwrap();
        let ids = snapshot
            .keyed_proofs(CapabilityResource::from(self.target))
            .unwrap()
            .iter()
            .map(proof_hex)
            .collect();
        drop(snapshot);
        pile.close().unwrap();
        ids
    }
}

fn read_write(roots: &[Signer]) -> Fragment {
    read_binding(&roots[..1], 1) + write_binding(&roots[..1], 1)
}

/// The snapshot the decisions read cannot show a proof signed after it, so a
/// line written twice, here in two spellings, would be signed twice if the plan
/// did not count it once.
#[test]
fn a_plan_signs_a_repeated_grant_once_and_a_rerun_signs_nothing() {
    let fixture = Fixture::new(read_write, true);
    let bare = fixture.line("write").replace("blake3:", "");
    let lines = [
        "# the successor's grants".to_owned(),
        fixture.line("write"),
        String::new(),
        fixture.line("read"),
        format!("{bare}  # again"),
    ];
    let output = fixture.plan(&lines);
    let output_text = text(&output);
    assert!(output.status.success(), "{output_text}");
    assert!(
        output_text.contains("plan total: 2 grant(s), 2 recipient(s) admitted, 0 not"),
        "{output_text}"
    );
    let issued = fixture.proof_ids();
    assert_eq!(issued.len(), 2, "one WRITE and one READ proof");
    assert_eq!(fixture.decisions(), (true, true));

    let before = fixture.len();
    let again = fixture.plan(&lines);
    let again_text = text(&again);
    assert!(again.status.success(), "{again_text}");
    assert_eq!(
        again_text.matches("nothing signed").count(),
        2,
        "{again_text}"
    );
    assert_eq!(fixture.proof_ids(), issued);
    assert_eq!(fixture.len(), before, "the rerun appended nothing");
}

/// What an interrupted plan leaves is its first grants, each as the
/// single-grant command would have stored it.
#[test]
fn a_plan_finishes_what_an_earlier_run_began() {
    let fixture = Fixture::new(read_write, true);
    let first = fixture.grant("grant-write", &fixture.root_keys[0]);
    assert!(first.status.success(), "{}", text(&first));
    let begun = fixture.proof_ids();
    assert_eq!(begun.len(), 1);

    let output = fixture.plan(&[fixture.line("write"), fixture.line("read")]);
    let output_text = text(&output);
    assert!(output.status.success(), "{output_text}");
    assert_eq!(output_text.matches("(stored)").count(), 1, "{output_text}");
    assert_eq!(output_text.matches("(reused:").count(), 1, "{output_text}");
    let finished = fixture.proof_ids();
    assert_eq!(finished.len(), 2);
    assert!(
        begun.is_subset(&finished),
        "the first proof is the same one"
    );
}

/// Every line is decided before any is signed.
#[test]
fn a_plan_with_one_refused_line_signs_none_of_them() {
    // root1 is a READ root only.
    let fixture = Fixture::new(
        |roots| read_binding(&roots[..1], 1) + write_binding(&roots[1..2], 1),
        true,
    );
    let before = fixture.len();
    let output = fixture.plan(&[fixture.line("read"), fixture.line("write")]);
    assert_refused(&fixture, &output, "not a root");
    assert_eq!(fixture.len(), before);
}

/// A share that does not admit its recipient is a stored grant and a failed
/// plan: the single command reports NO and exits 0.
#[test]
fn a_plan_fails_when_a_recipient_is_not_admitted_afterwards() {
    let fixture = Fixture::new(|roots| write_binding(roots, 2), true);
    let output = fixture.plan(&[fixture.line("write")]);
    let output_text = text(&output);
    assert!(!output.status.success(), "{output_text}");
    assert!(
        output_text.contains("recipient admitted for WRITE: NO"),
        "{output_text}"
    );
    assert!(
        output_text.contains("plan total: 1 grant(s), 0 recipient(s) admitted, 1 not"),
        "{output_text}"
    );
    assert_eq!(fixture.proofs(), 1);
}

#[test]
fn a_plan_line_that_is_not_a_grant_of_exact_handles_is_refused_by_number() {
    let fixture = Fixture::new(read_write, true);
    let recipient = hex_handle(&fixture.recipient);
    for bad in [
        format!("write wiki {recipient}"),
        format!(
            "admin blake3:{} {recipient}",
            hex::encode(fixture.target.raw)
        ),
        fixture.line("write") + " extra",
    ] {
        let output = fixture.plan(&[fixture.line("read"), bad]);
        assert_refused(&fixture, &output, "grant plan line 2");
    }
}
