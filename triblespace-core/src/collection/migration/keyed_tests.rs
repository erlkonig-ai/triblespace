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
