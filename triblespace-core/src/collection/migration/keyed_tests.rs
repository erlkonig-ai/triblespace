//! Keyed adoption (W11 of the key design): a resumed carry into a keyed
//! successor signs each admitted source pair exactly once under the adopter.
//!
//! Every fixture is a scratch pile in a temporary directory with throwaway
//! seeded keys.

use super::*;

use std::path::PathBuf;

use crate::blob::IntoBlob;
use crate::capability::QuorumOutcome;
use crate::collection::policy::write_definition;
use crate::collection::successor::{decide_write, quorum_binding};
use crate::collection::{descriptor, private_policy, CollectionStoreExt};
use crate::id::Id;
use crate::metadata;
use crate::prelude::entity;
use crate::repo::pile::Pile;
use crate::repo::{KeyedProofRead, SnapshotSource};
use crate::trible::Fragment;

fn row(tag: u8) -> Fragment {
    entity! { metadata::tag: Id::new([tag; 16]).unwrap() }
}

/// The same facts as `row(tag)`, with metadata of their own.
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

use crate::blob::Blob;

/// A legacy source "wiki" with six admitted pairs, and its keyed successor
/// whose WRITE binding has two roots at threshold 1: the adopter, and another
/// signer that already holds pair A.
struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    source: CollectionHandle,
    target: CollectionHandle,
    adopter: Signer,
    other: Signer,
    a: CommitPair,
    b: CommitPair,
    c: CommitPair,
    d: CommitPair,
    e1: CommitPair,
    e2: CommitPair,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyed-adopt.pile");
        std::fs::File::create(&path).unwrap();
        let legacy = SigningKey::from_bytes(&[7; 32]);
        let adopter = Signer::ml_dsa_44_from_seed(&[0x21; 32]).unwrap();
        let other = Signer::ml_dsa_44_from_seed(&[0x22; 32]).unwrap();

        let rows = [
            row(0xA0),
            row(0xB0),
            row(0xC0),
            row(0xD0),
            row_with_metadata(0xE0, 0xE1),
            row_with_metadata(0xE0, 0xE2),
        ];
        let pairs: Vec<CommitPair> = rows.iter().map(pair_of).collect();
        assert_eq!(pairs[4].0, pairs[5].0, "E1 and E2 share their data");
        assert_ne!(pairs[4].1, pairs[5].1, "and differ in metadata");

        let mut pile = Pile::open(&path).unwrap();
        let source = pile
            .collection("wiki", private_policy(legacy.verifying_key()))
            .unwrap();
        for fragment in rows {
            pile.commit(source, &legacy, fragment).unwrap();
        }
        let binding = quorum_binding(
            write_definition(),
            [adopter.public_key(), other.public_key()],
            1,
        )
        .unwrap();
        let target = pile
            .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
                "wiki", binding,
            ))
            .unwrap();
        // Another root already adopted A.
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
            source: source.handle(),
            target: target.handle(),
            adopter,
            other,
            a: pairs[0],
            b: pairs[1],
            c: pairs[2],
            d: pairs[3],
            e1: pairs[4],
            e2: pairs[5],
        }
    }

    fn all(&self) -> BTreeSet<CommitPair> {
        BTreeSet::from([self.a, self.b, self.c, self.d, self.e1, self.e2])
    }

    fn handle(signer: &Signer) -> KeyedSigner {
        signer.public_key().get_handle()
    }

    fn survey(&self, pile: &mut Pile) -> MigrationSurvey {
        let snapshot = pile.snapshot().unwrap();
        survey_keyed(
            &snapshot,
            &[self.source],
            self.target,
            Some(Self::handle(&self.adopter)),
        )
        .unwrap()
    }

    /// Verified keyed claims in the target per `(pair, signer)`, read from a
    /// freshly opened pile.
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

/// The distinction W11 rests on: a pair another signer holds is not missing,
/// and it is still net new for the adopter.
#[test]
fn a_keyed_survey_holds_other_signers_claims_and_prices_the_adopter() {
    let fixture = Fixture::new();
    let mut pile = Pile::open(&fixture.path).unwrap();
    let survey = fixture.survey(&mut pile);
    pile.close().unwrap();

    assert_eq!(
        survey.keyed_signer(),
        Some(Fixture::handle(&fixture.adopter))
    );
    assert_eq!(survey.carried(Scope::Admitted), fixture.all());
    assert!(
        survey.holds(&fixture.a),
        "A is held, under the other signer"
    );
    assert_eq!(survey.target_pairs(), 1);
    assert_eq!(survey.target_pairs_by_signer(), 0);
    let mut expected_missing = fixture.all();
    expected_missing.remove(&fixture.a);
    assert_eq!(survey.missing(Scope::Admitted), expected_missing);
    assert_eq!(
        survey.net_new(Scope::Admitted),
        fixture.all(),
        "the adopter holds nothing yet, A included"
    );
    assert_eq!(
        survey.redundant(Scope::Admitted),
        BTreeSet::from([fixture.a])
    );
}

/// W11: interrupt after a proper subset, close and reopen, resume from
/// net_new, apply again. One valid claim per admitted pair under the
/// adopter, and nothing new on the last apply.
#[test]
fn a_resumed_keyed_adoption_signs_each_pair_once_under_the_adopter() {
    let fixture = Fixture::new();
    let adopter = Fixture::handle(&fixture.adopter);
    let other = Fixture::handle(&fixture.other);

    // The interrupted run: a proper subset, one of the two E pairs among it.
    let mut pile = Pile::open(&fixture.path).unwrap();
    let first = BTreeSet::from([fixture.b, fixture.e1]);
    assert_eq!(
        carry_keyed(&mut pile, fixture.target, &fixture.adopter, &first).unwrap(),
        2
    );
    pile.close().unwrap();

    // Resume on the reopened pile.
    let mut pile = Pile::open(&fixture.path).unwrap();
    let survey = fixture.survey(&mut pile);
    assert_eq!(survey.target_pairs_by_signer(), 2);
    let resume = survey.net_new(Scope::Admitted);
    assert_eq!(
        resume,
        BTreeSet::from([fixture.a, fixture.c, fixture.d, fixture.e2]),
        "exactly what the adopter has not signed: A though another signer holds it, E2 though \
         E1 shares its data"
    );
    assert_eq!(
        carry_keyed(&mut pile, fixture.target, &fixture.adopter, &resume).unwrap(),
        4
    );
    pile.close().unwrap();

    let settled = fixture.claims();
    for pair in fixture.all() {
        assert_eq!(
            settled.get(&(pair, adopter)).copied(),
            Some(1),
            "exactly one adopter claim for {pair:?}"
        );
    }
    assert_eq!(settled.get(&(fixture.a, other)).copied(), Some(1));
    assert_eq!(
        settled.len(),
        7,
        "six adopter claims and the other signer's A"
    );

    // Apply again: nothing to sign, and nothing appended.
    let mut pile = Pile::open(&fixture.path).unwrap();
    let survey = fixture.survey(&mut pile);
    assert!(survey.net_new(Scope::Admitted).is_empty());
    assert!(survey.missing(Scope::Admitted).is_empty());
    assert_eq!(
        carry_keyed(
            &mut pile,
            fixture.target,
            &fixture.adopter,
            &survey.net_new(Scope::Admitted)
        )
        .unwrap(),
        0
    );
    pile.close().unwrap();
    assert_eq!(fixture.claims(), settled);
}

/// The carried claims are admitted: each decides Met for WRITE on the exact
/// successor, so the carry does not land claims that read as absent.
#[test]
fn every_carried_keyed_claim_is_admitted_on_the_successor() {
    let fixture = Fixture::new();
    let mut pile = Pile::open(&fixture.path).unwrap();
    let survey = fixture.survey(&mut pile);
    carry_keyed(
        &mut pile,
        fixture.target,
        &fixture.adopter,
        &survey.net_new(Scope::Admitted),
    )
    .unwrap();
    let snapshot = pile.snapshot().unwrap();
    let proofs = snapshot.keyed_proofs(fixture.target.into()).unwrap();
    let claims = snapshot.keyed_commits(fixture.target).unwrap();
    assert_eq!(claims.len(), 7);
    for commit in &claims {
        assert_eq!(
            decide_write(&snapshot, fixture.target, commit, &proofs),
            QuorumOutcome::Met
        );
    }
    drop(snapshot);
    pile.close().unwrap();
}

/// Register a descriptor named `name` with `bindings`, carrying the WRITE
/// definition blob, and return its handle.
fn register(pile: &mut Pile, name: &str, bindings: Fragment) -> CollectionHandle {
    pile.register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
        name, bindings,
    ))
    .unwrap()
    .handle()
}

/// `signer`'s claim for `pair` on `target` as it would be signed, with its key
/// and signature blobs resident, so `decide_write` can judge an actual claim.
fn signed_claim(
    pile: &mut Pile,
    target: CollectionHandle,
    signer: &Signer,
    pair: CommitPair,
) -> crate::collection::KeyedCommit {
    use crate::repo::BlobStorePut;
    use crate::signing::SigningSignature;
    let (commit, key, signature) =
        crate::collection::KeyedCommit::sign(signer, target, pair.0, pair.1).unwrap();
    pile.put::<SigningPublicKey, _>(key).unwrap();
    pile.put::<SigningSignature, _>(signature).unwrap();
    commit
}

/// Keyed claims in the target per `(pair, key handle)`, whether or not they
/// verify: a claim whose signature has not arrived is still a claim.
fn raw_claims(fixture: &Fixture) -> BTreeMap<(CommitPair, KeyedSigner), usize> {
    let mut pile = Pile::open(&fixture.path).unwrap();
    let snapshot = pile.snapshot().unwrap();
    let mut claims = BTreeMap::new();
    for commit in snapshot.keyed_commits(fixture.target).unwrap() {
        *claims
            .entry(((commit.data(), commit.metadata()), commit.public_key()))
            .or_default() += 1;
    }
    drop(snapshot);
    pile.close().unwrap();
    claims
}

/// Fix 1: the pre-append authority check decides a known signer as keyed
/// COMMIT admission decides its claims. An OPEN WRITE binding admits an
/// authenticated peer, never a keyed claim, so it must not admit the adopter.
#[test]
fn an_open_only_successor_refuses_the_keyed_writer_as_its_claims_would_be() {
    use crate::capability::policy::AdmissionPolicy;
    use crate::collection::successor::{decide_authenticated_peer, decide_keyed_writer};
    use crate::collection::{write_capability, ACTION_WRITE};
    use crate::repo::BlobStorePut;
    let fixture = Fixture::new();
    let mut pile = Pile::open(&fixture.path).unwrap();
    let mut open = AdmissionPolicy::Open.binding(write_capability());
    open.put::<SimpleArchive, _>(write_definition().facts().clone());
    let target = register(&mut pile, "wiki", open);
    pile.put::<SigningPublicKey, _>(fixture.adopter.public_key())
        .unwrap();
    let claim = signed_claim(&mut pile, target, &fixture.adopter, fixture.a);
    let snapshot = pile.snapshot().unwrap();
    let proofs = snapshot.keyed_proofs(target.into()).unwrap();
    let adopter = Fixture::handle(&fixture.adopter);
    // The transport's question, answered yes by OPEN.
    assert_eq!(
        decide_authenticated_peer(&snapshot, target, adopter, ACTION_WRITE, &proofs),
        QuorumOutcome::Met
    );
    // The claim's question, answered no.
    assert_eq!(
        decide_write(&snapshot, target, &claim, &proofs),
        QuorumOutcome::Unmet
    );
    assert_eq!(
        decide_keyed_writer(&snapshot, target, adopter, &proofs),
        QuorumOutcome::Unmet,
        "the adopter is refused exactly as its claims would be"
    );
    drop(snapshot);
    pile.close().unwrap();
}

/// Fix 1, the other side: a writer granted WRITE by a root through a keyed
/// proof is admitted before it signs, as its claims are; a signer with no
/// grant is not.
#[test]
fn a_granted_keyed_writer_is_admitted_as_its_claims_are() {
    use crate::capability::keyed::KeyedCapabilityProof;
    use crate::collection::successor::decide_keyed_writer;
    use crate::collection::write_capability;
    use crate::repo::BlobStorePut;
    use crate::signing::SigningSignature;
    let fixture = Fixture::new();
    let stranger = Signer::ml_dsa_44_from_seed(&[0x23; 32]).unwrap();
    let mut pile = Pile::open(&fixture.path).unwrap();
    let binding = quorum_binding(write_definition(), [fixture.other.public_key()], 1).unwrap();
    let target = register(&mut pile, "wiki", binding);
    for signer in [&fixture.adopter, &fixture.other, &stranger] {
        pile.put::<SigningPublicKey, _>(signer.public_key())
            .unwrap();
    }
    let (proof, signature) = KeyedCapabilityProof::new(
        target.into(),
        &fixture.other,
        write_capability(),
        Fixture::handle(&fixture.adopter),
    )
    .unwrap();
    pile.put::<SigningSignature, _>(signature).unwrap();
    pile.insert_keyed_proof(&proof).unwrap();
    let granted = signed_claim(&mut pile, target, &fixture.adopter, fixture.a);
    let ungranted = signed_claim(&mut pile, target, &stranger, fixture.a);
    let snapshot = pile.snapshot().unwrap();
    let proofs = snapshot.keyed_proofs(target.into()).unwrap();
    assert_eq!(
        decide_write(&snapshot, target, &granted, &proofs),
        QuorumOutcome::Met
    );
    assert_eq!(
        decide_keyed_writer(
            &snapshot,
            target,
            Fixture::handle(&fixture.adopter),
            &proofs
        ),
        QuorumOutcome::Met
    );
    assert_eq!(
        decide_write(&snapshot, target, &ungranted, &proofs),
        QuorumOutcome::Unmet
    );
    assert_eq!(
        decide_keyed_writer(&snapshot, target, Fixture::handle(&stranger), &proofs),
        QuorumOutcome::Unmet
    );
    drop(snapshot);
    pile.close().unwrap();
}

/// Fix 2: the adopter's own claim for B is in the target but its signature
/// has not arrived. It is undecided, not invalid: signing B again would leave
/// two claims once the signature arrives. Another signer's claim for C with
/// its signature withheld is unrelated and does not block the adoption.
#[test]
fn an_own_claim_awaiting_its_signature_is_undecided_and_not_signed_again() {
    use crate::repo::BlobStorePut;
    use crate::signing::SigningSignature;
    let fixture = Fixture::new();
    let adopter = Fixture::handle(&fixture.adopter);

    let mut pile = Pile::open(&fixture.path).unwrap();
    pile.put::<SigningPublicKey, _>(fixture.adopter.public_key())
        .unwrap();
    let (own, _, own_signature) = crate::collection::KeyedCommit::sign(
        &fixture.adopter,
        fixture.target,
        fixture.b.0,
        fixture.b.1,
    )
    .unwrap();
    pile.insert_keyed_commit(&own).unwrap();
    let (theirs, _, _) = crate::collection::KeyedCommit::sign(
        &fixture.other,
        fixture.target,
        fixture.c.0,
        fixture.c.1,
    )
    .unwrap();
    pile.insert_keyed_commit(&theirs).unwrap();

    let survey = fixture.survey(&mut pile);
    assert_eq!(
        survey.net_new(Scope::Admitted),
        BTreeSet::from([fixture.a, fixture.c, fixture.d, fixture.e1, fixture.e2]),
        "B is not signed again; C is, since another signer's pending claim holds nothing"
    );
    assert_eq!(
        survey.undecided(Scope::Admitted),
        BTreeSet::from([fixture.b]),
        "B waits for its signature"
    );
    assert_eq!(
        survey.target_invalid_signatures(),
        0,
        "nothing failed to verify"
    );
    assert_eq!(
        survey.target_unavailable(),
        1,
        "C's claim waits, and is not ours"
    );
    assert_eq!(
        survey.outstanding(Scope::Admitted),
        fixture.all(),
        "nothing is complete before the carry"
    );
    let resume = survey.net_new(Scope::Admitted);
    carry_keyed(&mut pile, fixture.target, &fixture.adopter, &resume).unwrap();
    let survey = fixture.survey(&mut pile);
    assert_eq!(
        survey.outstanding(Scope::Admitted),
        BTreeSet::from([fixture.b]),
        "B is not complete while it is undecided"
    );
    assert!(survey.net_new(Scope::Admitted).is_empty());
    pile.close().unwrap();
    assert_eq!(
        raw_claims(&fixture).get(&(fixture.b, adopter)).copied(),
        Some(1)
    );

    // The signature arrives: B is held, once.
    let mut pile = Pile::open(&fixture.path).unwrap();
    pile.put::<SigningSignature, _>(own_signature).unwrap();
    let survey = fixture.survey(&mut pile);
    assert!(survey.undecided(Scope::Admitted).is_empty());
    assert!(survey.net_new(Scope::Admitted).is_empty());
    assert!(survey.outstanding(Scope::Admitted).is_empty());
    pile.close().unwrap();
    let settled = fixture.claims();
    for pair in fixture.all() {
        assert_eq!(
            settled.get(&(pair, adopter)).copied(),
            Some(1),
            "exactly one adopter claim for {pair:?}"
        );
    }
}

/// Fix 3: completion is adopter-relative. Once the adopter has carried all
/// but A, the target holds every pair (A under the other signer), so nothing
/// is missing; the migration is still not complete until the adopter signs A.
#[test]
fn a_pair_held_only_by_another_signer_keeps_the_adoption_incomplete() {
    let fixture = Fixture::new();
    let mut pile = Pile::open(&fixture.path).unwrap();
    let mut first = fixture.all();
    first.remove(&fixture.a);
    carry_keyed(&mut pile, fixture.target, &fixture.adopter, &first).unwrap();

    let survey = fixture.survey(&mut pile);
    assert!(
        survey.missing(Scope::Admitted).is_empty(),
        "the other signer holds A"
    );
    assert_eq!(survey.net_new(Scope::Admitted), BTreeSet::from([fixture.a]));
    assert_eq!(
        survey.outstanding(Scope::Admitted),
        BTreeSet::from([fixture.a]),
        "not complete while the adopter has not signed A"
    );

    carry_keyed(
        &mut pile,
        fixture.target,
        &fixture.adopter,
        &BTreeSet::from([fixture.a]),
    )
    .unwrap();
    let survey = fixture.survey(&mut pile);
    assert!(survey.outstanding(Scope::Admitted).is_empty());
    pile.close().unwrap();
}
