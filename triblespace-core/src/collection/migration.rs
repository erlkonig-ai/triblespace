//! Moving content between collections, and proving it arrived.
//!
//! A collection is the handle of its descriptor blob, so any change to what a
//! descriptor says — a policy value, an encoding, a word of prose caught inside
//! the identity — mints a *different* collection under the same name. The
//! records of the previous one stay resident and stay signed; nothing points at
//! them any more. [`super::generation`] is the detector for that. This module
//! is the repair: it carries the previous generation's content forward, and it
//! answers, by content, whether the carry is finished.
//!
//! Three properties decide everything here.
//!
//! **Carrying is re-signing, never a pointer.** A record naming the old
//! collection is admitted under the *old* policy. Unioning it into the new
//! collection at read time would let anyone holding the retired key write into
//! the stronger generation. So each carried assertion is signed afresh, by a
//! key the target admits, and the old record stays exactly where it is.
//!
//! **Re-signing is byte-deterministic, which is what makes this idempotent.** A
//! COMMIT is `(collection, data, metadata, author)` plus an Ed25519 signature
//! over exactly those, and Ed25519 signing is deterministic. Signing the same
//! tuple under the same key therefore reproduces the same bytes, the same
//! fingerprint, and the grow-only record set absorbs it without appending
//! anything. Running a migration twice is free — *if the key is the same one*.
//! Under a different author every record is new, so the key choice, not the
//! content, decides how much gets written. That is why [`MigrationSurvey`]
//! reports net-new against `(target, data, metadata, signer)` and not against
//! the source count: the source count is identical on the first run, the second
//! run, and with the wrong key, and so tells an operator nothing.
//!
//! **What the source's own policy never admitted must not be promoted in
//! silence.** Local storage is a claim ledger: `commit` performs no capability
//! check, so any process with pile-write access can append a COMMIT naming any
//! collection, and admission filters it out at read time. A carry that walks
//! raw records re-signs those claims under an admitted key and *launders* them
//! into the new generation. The survey therefore splits each source's content
//! by whether the source's own WRITE policy admits an author who asserted it,
//! and [`Scope`] makes the caller say which of the two it means. Neither answer
//! is silent: dropping content is the failure this module exists to prevent,
//! and promoting unadmitted content is a privilege escalation.
//!
//! **A keyed successor changes the second property.** ML-DSA-44 signing is
//! hedged, so signing a pair twice appends two distinct records with the same
//! content. Idempotence then cannot come from the bytes; it comes from the
//! decision. [`survey_keyed`] also reads the target's keyed claims, and
//! [`MigrationSurvey::net_new`] then names exactly the pairs the adopter's key
//! handle does not yet hold, so a resumed [`carry_keyed`] signs each pair once.
//! [`MigrationSurvey::missing`] is the wrong question for that: it compares
//! content under any author, so a pair another signer already holds reads as
//! carried before this adopter has signed it.
//!
//! Comparison is by the `(data, metadata)` pair, matching
//! [`super::generation::unreached_records`]. That pair is exactly what
//! re-signing reproduces, so the same payload under two different authors is
//! one piece of content, not two.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{SigningKey, VerifyingKey};

use crate::blob::encodings::simplearchive::SimpleArchive;
use crate::capability::{CapabilityResource, QuorumOutcome};
use crate::inline::encodings::hash::Handle;
use crate::inline::Inline;
use crate::repo::pile::{PileFile, SuccessorWriteError};
use crate::repo::{
    BlobStoreGet, BlobStoreMeta, CapabilityProofRead, KeyedCommitRead, KeyedProofRead,
    StoreSnapshot,
};
use crate::signing::{Signer, SigningPublicKey};
use crate::trible::TribleSet;

use super::discovery::CollectionDiscoveryError;
use super::records::{CollectionCommit, CollectionRecordFingerprint, KeyedCommitVerificationError};
use super::successor::decide_keyed_writer;
use super::{
    Collection, CollectionData, CollectionHandle, CollectionRead, CollectionRecord,
    CollectionRecordSelector, CollectionStore,
};

/// The content one COMMIT asserts: its data archive and its metadata archive.
///
/// Identity for every comparison in this module. Two commits carrying this same
/// pair under different authors assert the same content.
pub type CommitPair = (CollectionData, Inline<Handle<SimpleArchive>>);

/// The key handle a keyed adopter signs under: the handle of its canonical
/// signing-key blob, as a [`super::KeyedCommit`] names it.
pub type KeyedSigner = Inline<Handle<SigningPublicKey>>;

/// Which of a source's content a caller means.
///
/// The distinction is not a refinement; it is the difference between a
/// migration and a privilege escalation, so there is no default.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    /// Only content asserted by an author the source's own WRITE policy
    /// admits. This is what a reader of the source could ever see, and
    /// carrying it forward changes no authority.
    Admitted,
    /// Every content pair committed to the source, including assertions its
    /// own policy never admitted. Re-signing these promotes them into the
    /// target; that is a deliberate act and belongs to whoever runs it.
    All,
}

/// One source collection, and what it holds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceSurvey {
    handle: CollectionHandle,
    admitted: BTreeSet<CommitPair>,
    unadmitted: BTreeSet<CommitPair>,
    undecided: BTreeSet<CommitPair>,
    policy_readable: bool,
    authors: usize,
    admitted_authors: usize,
    invalid: usize,
    unavailable: usize,
    other_records: usize,
}

impl SourceSurvey {
    /// The descriptor handle of this source.
    pub fn handle(&self) -> CollectionHandle {
        self.handle
    }

    /// Content pairs asserted by an author this source's WRITE policy admits.
    pub fn admitted(&self) -> &BTreeSet<CommitPair> {
        &self.admitted
    }

    /// Content pairs whose every asserting author this source excludes.
    ///
    /// These read as absent from the source itself. Carrying them forward
    /// makes them admitted content of the target, signed by the target's key.
    pub fn unadmitted(&self) -> &BTreeSet<CommitPair> {
        &self.unadmitted
    }

    /// Keyed content pairs whose signature verified, with no admitted author
    /// yet and at least one author whose admission could not be decided from
    /// resident evidence (missing proof or descriptor blobs).
    pub fn undecided(&self) -> &BTreeSet<CommitPair> {
        &self.undecided
    }

    /// Whether this build could read the source descriptor's WRITE policy.
    ///
    /// Open world: a descriptor that is absent, of an encoding this build does
    /// not model, or carrying a policy shape it cannot decode is not an error.
    /// Nothing it holds can be shown to be admitted, so all of it lands in
    /// [`Self::unadmitted`] and the caller is told the policy was unreadable
    /// rather than told the content was excluded.
    pub fn policy_readable(&self) -> bool {
        self.policy_readable
    }

    /// Distinct authors who committed to this source.
    pub fn authors(&self) -> usize {
        self.authors
    }

    /// How many of those authors the source's WRITE policy admits.
    pub fn admitted_authors(&self) -> usize {
        self.admitted_authors
    }

    /// Commits whose embedded signature does not verify, and were ignored.
    pub fn invalid_signatures(&self) -> usize {
        self.invalid
    }

    /// Keyed commits in this source whose detached key or signature blob was
    /// not resident when surveyed.
    pub fn unavailable_signatures(&self) -> usize {
        self.unavailable
    }

    /// Records of this source that are not COMMITs.
    ///
    /// MERGE and DERIVE records are equations *about* a collection's own
    /// members, not exogenous content, so they are not carried: the target's
    /// maintenance re-derives its own. Counted rather than ignored, because an
    /// operator should never have to guess what a tool passed over.
    pub fn other_records(&self) -> usize {
        self.other_records
    }

    /// Distinct content pairs committed to this source, admitted or not.
    pub fn pairs(&self) -> usize {
        self.admitted.len() + self.unadmitted.len() + self.undecided.len()
    }

    /// The content this source offers under `scope`.
    pub fn content(&self, scope: Scope) -> impl Iterator<Item = &CommitPair> {
        let unadmitted = match scope {
            Scope::Admitted => None,
            Scope::All => Some(self.unadmitted.iter().chain(self.undecided.iter())),
        };
        self.admitted.iter().chain(unadmitted.into_iter().flatten())
    }
}

/// What one carry would move, and what it would append.
///
/// Produced by [`survey`] from a single frozen snapshot, so every figure in it
/// describes one consistent view of the store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationSurvey {
    target: CollectionHandle,
    signer: Option<VerifyingKey>,
    keyed_signer: Option<KeyedSigner>,
    sources: Vec<SourceSurvey>,
    target_content: BTreeSet<CommitPair>,
    target_by_signer: BTreeSet<CommitPair>,
    target_undecided_by_signer: BTreeSet<CommitPair>,
    target_other_records: usize,
    target_invalid: usize,
    target_unavailable: usize,
}

impl MigrationSurvey {
    /// The collection content is being carried into.
    pub fn target(&self) -> CollectionHandle {
        self.target
    }

    /// The key whose re-signing was priced, if one was supplied.
    pub fn signer(&self) -> Option<VerifyingKey> {
        self.signer
    }

    /// The keyed signer whose claims were priced, if [`survey_keyed`] was
    /// given one.
    pub fn keyed_signer(&self) -> Option<KeyedSigner> {
        self.keyed_signer
    }

    /// The surveyed sources, in the order they were requested.
    pub fn sources(&self) -> &[SourceSurvey] {
        &self.sources
    }

    /// Whether the target already holds this content, under any author.
    pub fn holds(&self, pair: &CommitPair) -> bool {
        self.target_content.contains(pair)
    }

    /// Distinct content pairs the target already holds, under any author.
    pub fn target_pairs(&self) -> usize {
        self.target_content.len()
    }

    /// Distinct content pairs the target already holds under the survey's key.
    ///
    /// These are precisely the records re-signing would reproduce byte for
    /// byte, and therefore the reason a repeated migration appends nothing.
    pub fn target_pairs_by_signer(&self) -> usize {
        self.target_by_signer.len()
    }

    /// Non-COMMIT records already in the target.
    pub fn target_other_records(&self) -> usize {
        self.target_other_records
    }

    /// Commits of the target whose signature does not verify.
    ///
    /// They assert nothing, so the content they name still counts as missing
    /// and a carry writes the record its key genuinely signs.
    pub fn target_invalid_signatures(&self) -> usize {
        self.target_invalid
    }

    /// Everything the sources offer under `scope`, deduplicated across them.
    pub fn carried(&self, scope: Scope) -> BTreeSet<CommitPair> {
        self.sources
            .iter()
            .flat_map(|source| source.content(scope))
            .copied()
            .collect()
    }

    /// Content the sources hold and the target does not, under any author.
    ///
    /// This is what the target *gains*. It is independent of the key, and it is
    /// the number that answers "is the migration finished?".
    pub fn missing(&self, scope: Scope) -> BTreeSet<CommitPair> {
        self.carried(scope)
            .into_iter()
            .filter(|pair| !self.target_content.contains(pair))
            .collect()
    }

    /// Records a carry under this survey's key would actually append.
    ///
    /// The comparison is against `(target, data, metadata, signer)` — the exact
    /// tuple a re-signing produces — so a second run of an applied migration
    /// reports zero, and a run under a key that did not author the target's
    /// existing records reports all of them.
    ///
    /// For a keyed signer the tuple is `(target, data, metadata, key handle)`.
    /// Signing is hedged there, so this is not only the price but the resume
    /// rule: a carry of exactly these pairs signs no pair the signer holds,
    /// and none it has a claim for whose evidence has not arrived
    /// ([`Self::undecided`]).
    ///
    /// Empty when no key was supplied: without one there is nothing to price.
    pub fn net_new(&self, scope: Scope) -> BTreeSet<CommitPair> {
        if self.signer.is_none() && self.keyed_signer.is_none() {
            return BTreeSet::new();
        }
        self.carried(scope)
            .into_iter()
            .filter(|pair| {
                !self.target_by_signer.contains(pair)
                    && !self.target_undecided_by_signer.contains(pair)
            })
            .collect()
    }

    /// Planned pairs this survey's keyed signer already has a claim for whose
    /// key or signature blob this store does not hold yet.
    ///
    /// Such a claim may verify once its bytes arrive, so it is neither held
    /// nor invalid: it is undecided. Signing the pair again would leave two
    /// claims by the same key once it verifies (signing is hedged), so
    /// [`Self::net_new`] leaves these pairs out, and [`Self::outstanding`]
    /// keeps them until the evidence arrives. A pair the signer also holds
    /// through a claim that verifies is held, not undecided.
    pub fn undecided(&self, scope: Scope) -> BTreeSet<CommitPair> {
        self.carried(scope)
            .into_iter()
            .filter(|pair| {
                self.target_undecided_by_signer.contains(pair)
                    && !self.target_by_signer.contains(pair)
            })
            .collect()
    }

    /// Target claims by other signers whose key or signature blob this store
    /// does not hold yet.
    ///
    /// They hold nothing until they verify, so their content still counts as
    /// missing, and they do not block this signer: its own claim for the same
    /// pair is a different record.
    pub fn target_unavailable(&self) -> usize {
        self.target_unavailable
    }

    /// What keeps the migration from being complete for this survey's signer.
    ///
    /// Without a signer this is [`Self::missing`]. With one it is also every
    /// pair the signer has not signed ([`Self::net_new`]) or whose own claim
    /// awaits its evidence ([`Self::undecided`]). `missing` alone compares
    /// content under any author, so a pair another signer holds would read as
    /// complete before this signer has carried it.
    pub fn outstanding(&self, scope: Scope) -> BTreeSet<CommitPair> {
        let mut outstanding = self.missing(scope);
        outstanding.extend(self.net_new(scope));
        outstanding.extend(self.undecided(scope));
        outstanding
    }

    /// Records that would be appended while adding no content the target lacks.
    ///
    /// Re-authoring content the target already holds under someone else. Large
    /// here means the wrong key: the write is redundant, it collapses
    /// authorship, and it is exactly how tens of thousands of surplus records
    /// get written by a tool that only counted its source.
    pub fn redundant(&self, scope: Scope) -> BTreeSet<CommitPair> {
        self.net_new(scope)
            .into_iter()
            .filter(|pair| self.target_content.contains(pair))
            .collect()
    }

    /// Content the target holds that none of these sources does.
    ///
    /// The other direction, and the one a pairwise comparison cannot ask: with
    /// every source of a migration in one survey, whatever is left in the
    /// target came from somewhere else. While a new generation is not yet live
    /// that should be empty, and anything in it is content the carrying key
    /// introduced rather than moved. Once the generation is live its own
    /// writers fill it legitimately, so this is a window, not an invariant —
    /// which is why it is reported and never gated on.
    pub fn unsourced(&self) -> BTreeSet<CommitPair> {
        let carried = self.carried(Scope::All);
        self.target_content
            .iter()
            .filter(|pair| !carried.contains(pair))
            .copied()
            .collect()
    }

    /// Content pairs held only by authors their own source excludes.
    pub fn unadmitted(&self) -> BTreeSet<CommitPair> {
        self.sources
            .iter()
            .flat_map(|source| source.unadmitted().iter())
            .copied()
            .collect()
    }

    /// Keyed content pairs in the sources whose admission could not be decided
    /// from resident evidence (and which no other source already admits).
    pub fn source_undecided(&self) -> BTreeSet<CommitPair> {
        let admitted: BTreeSet<CommitPair> = self
            .sources
            .iter()
            .flat_map(|source| source.admitted.iter().copied())
            .collect();
        self.sources
            .iter()
            .flat_map(|source| source.undecided.iter().copied())
            .filter(|pair| !admitted.contains(pair))
            .collect()
    }

    /// Total keyed commits across all sources whose detached key or signature
    /// blob was not resident when surveyed.
    pub fn source_unavailable(&self) -> usize {
        self.sources.iter().map(|source| source.unavailable).sum()
    }
}

/// The content pair a COMMIT asserts, or `None` when its signature does not
/// verify: an unverifiable signature is not an assertion, so such a commit is
/// neither a source nor an author. This is the one definition of what a
/// COMMIT carries; [`survey`] and [`resolve_sources`] both decide through it.
pub fn carried_pair(commit: &CollectionCommit) -> Option<CommitPair> {
    #[cfg(test)]
    tests::VERIFICATIONS.with(|count| count.set(count.get() + 1));
    commit.verify_strict().ok()?;
    Some((commit.data(), commit.metadata()))
}

/// One COMMIT that carried content resolves to: the commit and its author.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CarrySource {
    /// The source COMMIT's record id.
    pub commit: CollectionRecordFingerprint,
    /// The raw Ed25519 public key that signed it.
    pub author: [u8; 32],
}

/// Resolve content pairs held by `target` against the COMMITs that assert
/// them elsewhere.
///
/// For each pair in `pairs`: every COMMIT of a collection other than
/// `target` whose [`carried_pair`] is exactly that pair, in record-id order.
/// Only commits whose stated pair is one of `pairs` are verified.
/// Adoption records no provenance (the adopter signs only the act of
/// adoption), so original authors are resolved here, not recorded. Content
/// asserted identically in several collections, or by several signers,
/// resolves to every one of those commits. A pair with no source is absent
/// from the result.
pub fn resolve_sources<S>(
    snapshot: &S,
    target: CollectionHandle,
    pairs: &BTreeSet<CommitPair>,
) -> Result<BTreeMap<CommitPair, Vec<CarrySource>>, S::RecordsError>
where
    S: CollectionRead,
{
    let mut resolved: BTreeMap<CommitPair, BTreeSet<CarrySource>> = BTreeMap::new();
    if pairs.is_empty() {
        return Ok(BTreeMap::new());
    }
    for record in snapshot.records()? {
        let CollectionRecord::Commit(commit) = record? else {
            continue;
        };
        if commit.collection() == target {
            continue;
        }
        // Compare the stated pair first; only a candidate is verified.
        if !pairs.contains(&(commit.data(), commit.metadata())) {
            continue;
        }
        let Some(pair) = carried_pair(&commit) else {
            continue;
        };
        resolved.entry(pair).or_default().insert(CarrySource {
            commit: commit.fingerprint(),
            author: commit.public_key().raw,
        });
    }
    Ok(resolved
        .into_iter()
        .map(|(pair, sources)| (pair, sources.into_iter().collect()))
        .collect())
}

/// Failure of [`survey`]: only reading the records can fail.
///
/// Everything else this module reads — a descriptor, a policy, a proof — is
/// open world. Unreadable means "nothing can be shown about it", never "stop".
pub type SurveyError<E> = CollectionDiscoveryError<E>;

/// Survey what carrying `sources` into `target` would move and append.
///
/// One selection of the records these collections own, then one WRITE
/// admission decision per distinct `(source, author)` pair. `signer` prices the
/// re-signing; pass `None` to ask the content question alone, as a completeness
/// check does.
///
/// A source equal to the target contributes nothing and is skipped: carrying a
/// collection into itself is a no-op, not an error.
pub fn survey<S>(
    snapshot: &S,
    sources: &[CollectionHandle],
    target: CollectionHandle,
    signer: Option<VerifyingKey>,
) -> Result<MigrationSurvey, SurveyError<S::RecordsError>>
where
    S: CollectionRead + StoreSnapshot + BlobStoreGet + CapabilityProofRead,
{
    let wanted: BTreeSet<CollectionHandle> = sources
        .iter()
        .copied()
        .filter(|source| *source != target)
        .collect();

    // Per source: which authors asserted each content pair, so an admission
    // decision per author can split the content afterwards.
    let mut held: BTreeMap<CollectionHandle, BTreeMap<CommitPair, BTreeSet<[u8; 32]>>> =
        BTreeMap::new();
    let mut invalid: BTreeMap<CollectionHandle, usize> = BTreeMap::new();
    let mut other: BTreeMap<CollectionHandle, usize> = BTreeMap::new();
    let mut target_content = BTreeSet::new();
    let mut target_by_signer = BTreeSet::new();
    let mut target_other = 0usize;
    let mut target_invalid = 0usize;

    let signer_bytes = signer.map(|key| key.to_bytes());

    // Only the records of these collections, by their index. A plan surveys
    // each of its targets, so reading every record in the pile for each would
    // make a migration of n collections cost n times the pile.
    let selectors: BTreeSet<CollectionRecordSelector> = wanted
        .iter()
        .copied()
        .chain([target])
        .map(CollectionRecordSelector::Collection)
        .collect();
    let records = snapshot
        .select_records(&selectors)
        .map_err(CollectionDiscoveryError::Records)?;
    for record in records {
        let collection = record.collection();
        let is_target = collection == target;
        let CollectionRecord::Commit(commit) = &record else {
            // A record kind this carry does not model is passed over and
            // counted. It is never fatal: refusing the whole migration because
            // one equation is not a membership assertion would strand every
            // record behind it.
            if is_target {
                target_other += 1;
            } else {
                *other.entry(collection).or_default() += 1;
            }
            continue;
        };
        let Some(pair) = carried_pair(commit) else {
            // An unverifiable signature is not an assertion. On a source it
            // carries no author claim, and the author claim is what the
            // admission split is about; on the target it does not make the
            // target hold anything, so the content is still missing and the
            // carry replaces it with the record its key genuinely signs.
            *invalid.entry(collection).or_default() += 1;
            if is_target {
                target_invalid += 1;
            }
            continue;
        };
        if is_target {
            target_content.insert(pair);
            if Some(commit.public_key().raw) == signer_bytes {
                target_by_signer.insert(pair);
            }
            continue;
        }
        held.entry(collection)
            .or_default()
            .entry(pair)
            .or_default()
            .insert(commit.public_key().raw);
    }

    let mut surveyed = Vec::new();
    for source in sources.iter().copied() {
        if source == target {
            continue;
        }
        let content = held.remove(&source).unwrap_or_default();
        let opened = Collection::<SimpleArchive>::open(snapshot, source).ok();
        let policy_readable = opened.is_some();

        // Decide the whole author set up front rather than as each pair asks.
        // A collection has a handful of writers, so the cost is the same; what
        // changes is that the reported author counts describe the source
        // rather than describing whichever authors a short-circuit happened to
        // reach first.
        let authors: BTreeSet<[u8; 32]> = content.values().flatten().copied().collect();
        let mut admitted_authors: BTreeSet<[u8; 32]> = BTreeSet::new();
        if let Some(collection) = opened {
            for raw in &authors {
                let admitted = VerifyingKey::from_bytes(raw)
                    .ok()
                    .and_then(|key| collection.writer_is_admitted(snapshot, key).ok())
                    .unwrap_or(false);
                if admitted {
                    admitted_authors.insert(*raw);
                }
            }
        }

        let mut admitted = BTreeSet::new();
        let mut unadmitted = BTreeSet::new();
        for (pair, asserted_by) in content {
            // One admitted author is enough: the content is readable from this
            // source, so carrying it forward changes nothing about authority.
            if asserted_by.iter().any(|raw| admitted_authors.contains(raw)) {
                admitted.insert(pair);
            } else {
                unadmitted.insert(pair);
            }
        }
        surveyed.push(SourceSurvey {
            handle: source,
            admitted,
            unadmitted,
            undecided: BTreeSet::new(),
            policy_readable,
            authors: authors.len(),
            admitted_authors: admitted_authors.len(),
            invalid: invalid.remove(&source).unwrap_or_default(),
            unavailable: 0,
            other_records: other.remove(&source).unwrap_or_default(),
        });
    }

    Ok(MigrationSurvey {
        target,
        signer,
        keyed_signer: None,
        sources: surveyed,
        target_content,
        target_by_signer,
        target_undecided_by_signer: BTreeSet::new(),
        target_other_records: target_other,
        target_invalid,
        target_unavailable: 0,
    })
}

/// Carry content into `target` by signing each pair afresh.
///
/// Nothing is decoded and nothing is minted: the data and metadata handles a
/// source commit already names are signed again as a COMMIT of `target`. That
/// keeps the carry open world — a payload this build cannot parse, or one whose
/// blob is not even resident, moves as the claim it is — and it removes the
/// only way re-encoding could silently relocate content by producing a
/// different handle.
///
/// Pass [`MigrationSurvey::net_new`] to write only what is not already there;
/// passing more is safe but pointless, because a record the store already holds
/// is absorbed without appending a byte. Returns how many records were signed.
pub fn carry<S>(
    store: &mut S,
    target: CollectionHandle,
    signer: &SigningKey,
    pairs: &BTreeSet<CommitPair>,
) -> Result<usize, S::InsertError>
where
    S: CollectionStore,
{
    for (data, metadata) in pairs {
        let commit = CollectionCommit::sign(signer, target, *data, *metadata);
        store.insert(CollectionRecord::Commit(commit))?;
    }
    Ok(pairs.len())
}

/// Failure of [`survey_keyed`]: the record walk, or reading the target's
/// keyed claims.
#[derive(Debug)]
pub enum KeyedSurveyError<R, K> {
    Records(SurveyError<R>),
    KeyedCommits(K),
}

impl<R: std::fmt::Debug, K: std::fmt::Display> std::fmt::Display for KeyedSurveyError<R, K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Records(error) => write!(f, "walk collection records: {error:?}"),
            Self::KeyedCommits(error) => write!(f, "read keyed claims: {error}"),
        }
    }
}

/// [`survey`], extended to read keyed ML-DSA-44 claims from BOTH `sources`
/// and `target`.
///
/// Supports legacy-to-keyed migration AND keyed-to-keyed consolidation (for
/// example merging several keyed workspace collections into one). A keyed
/// claim holds its pair when its signature verifies against the key and
/// signature blobs the snapshot holds; one that does not verify asserts
/// nothing and is counted with [`SourceSurvey::invalid_signatures`] /
/// [`MigrationSurvey::target_invalid_signatures`]. A claim whose key or
/// signature blob is not resident is neither: on a source it is counted in
/// [`SourceSurvey::unavailable_signatures`], and on the target it is undecided
/// ([`MigrationSurvey::undecided`] when it is the signer's own,
/// [`MigrationSurvey::target_unavailable`] otherwise).
/// Holding is not admission, exactly as for the legacy target records.
/// `signer` is the adopter's key handle: [`MigrationSurvey::net_new`] is then
/// what it has not signed yet, and the only pairs a resumed carry may sign.
pub fn survey_keyed<S>(
    snapshot: &S,
    sources: &[CollectionHandle],
    target: CollectionHandle,
    signer: Option<KeyedSigner>,
) -> Result<MigrationSurvey, KeyedSurveyError<S::RecordsError, S::KeyedCommitsError>>
where
    S: CollectionRead
        + StoreSnapshot
        + BlobStoreGet
        + CapabilityProofRead
        + KeyedCommitRead
        + KeyedProofRead<KeyedProofsError = S::KeyedCommitsError>,
{
    let mut survey = survey(snapshot, sources, target, None).map_err(KeyedSurveyError::Records)?;
    survey.keyed_signer = signer;
    read_keyed_sources(snapshot, &mut survey).map_err(KeyedSurveyError::KeyedCommits)?;
    read_keyed_target(snapshot, target, &mut survey).map_err(KeyedSurveyError::KeyedCommits)?;
    Ok(survey)
}

/// Merge keyed COMMIT claims from every source into `survey.sources`.
fn read_keyed_sources<S>(
    snapshot: &S,
    survey: &mut MigrationSurvey,
) -> Result<(), S::KeyedCommitsError>
where
    S: BlobStoreGet + KeyedCommitRead + KeyedProofRead<KeyedProofsError = S::KeyedCommitsError>,
{
    for source in &mut survey.sources {
        let commits = snapshot.keyed_commits(source.handle)?;
        if commits.is_empty() {
            continue;
        }
        if snapshot
            .get::<TribleSet, SimpleArchive>(source.handle)
            .is_ok()
        {
            source.policy_readable = true;
        }
        let mut keyed_content: BTreeMap<CommitPair, BTreeSet<KeyedSigner>> = BTreeMap::new();
        for commit in commits {
            let pair = (commit.data(), commit.metadata());
            match commit.verify(snapshot) {
                Ok(()) => {
                    keyed_content
                        .entry(pair)
                        .or_default()
                        .insert(commit.public_key());
                }
                Err(
                    KeyedCommitVerificationError::KeyUnavailable
                    | KeyedCommitVerificationError::SignatureUnavailable,
                ) => {
                    source.unavailable += 1;
                }
                Err(_) => {
                    source.invalid += 1;
                }
            }
        }
        let authors: BTreeSet<KeyedSigner> = keyed_content.values().flatten().copied().collect();
        let proofs = snapshot.keyed_proofs(CapabilityResource::from(source.handle))?;
        let mut admitted_authors: BTreeSet<KeyedSigner> = BTreeSet::new();
        let mut undecided_authors: BTreeSet<KeyedSigner> = BTreeSet::new();
        for &author in &authors {
            match decide_keyed_writer(snapshot, source.handle, author, &proofs) {
                QuorumOutcome::Met => {
                    admitted_authors.insert(author);
                }
                QuorumOutcome::Undefined(_) => {
                    undecided_authors.insert(author);
                }
                _ => {}
            }
        }
        source.authors += authors.len();
        source.admitted_authors += admitted_authors.len();
        for (pair, asserted_by) in keyed_content {
            if asserted_by.iter().any(|key| admitted_authors.contains(key)) {
                source.admitted.insert(pair);
                source.unadmitted.remove(&pair);
                source.undecided.remove(&pair);
            } else if !source.admitted.contains(&pair) {
                if asserted_by
                    .iter()
                    .any(|key| undecided_authors.contains(key))
                {
                    source.undecided.insert(pair);
                    source.unadmitted.remove(&pair);
                } else if !source.undecided.contains(&pair) {
                    source.unadmitted.insert(pair);
                }
            }
        }
    }
    Ok(())
}

/// Count the target's keyed claims into `survey`.
fn read_keyed_target<S>(
    snapshot: &S,
    target: CollectionHandle,
    survey: &mut MigrationSurvey,
) -> Result<(), S::KeyedCommitsError>
where
    S: BlobStoreGet + KeyedCommitRead,
{
    for commit in snapshot.keyed_commits(target)? {
        let pair = (commit.data(), commit.metadata());
        let own = Some(commit.public_key()) == survey.keyed_signer;
        match commit.verify(snapshot) {
            Ok(()) => {
                survey.target_content.insert(pair);
                if own {
                    survey.target_by_signer.insert(pair);
                }
            }
            // Evidence that has not arrived. The claim may verify once it
            // does, so the signer's own claim is undecided: signing the pair
            // again would leave a second claim. Another signer's holds
            // nothing yet and does not stand in this signer's way.
            Err(
                KeyedCommitVerificationError::KeyUnavailable
                | KeyedCommitVerificationError::SignatureUnavailable,
            ) => {
                if own {
                    survey.target_undecided_by_signer.insert(pair);
                } else {
                    survey.target_unavailable += 1;
                }
            }
            // As for a legacy target record: a claim whose signature does
            // not verify asserts nothing, so its content still counts as
            // missing and a carry signs the record its key does sign.
            Err(_) => survey.target_invalid += 1,
        }
    }
    Ok(())
}

/// Carry content into a keyed `target`, one keyed claim per pair, signed by
/// `signer` through [`PileFile::commit_keyed_content`].
///
/// Pass [`MigrationSurvey::net_new`] of a [`survey_keyed`] under this signer's
/// handle. Unlike [`carry`], passing more is not free: ML-DSA-44 is hedged, so
/// a pair the signer already holds is signed again as a second record.
/// Returns how many records were appended. Admission is the target's: check
/// the signer with [`super::successor::decide_keyed_writer`] first, which
/// decides it as keyed COMMIT admission decides its claims.
pub fn carry_keyed(
    pile: &mut PileFile,
    target: CollectionHandle,
    signer: &Signer,
    pairs: &BTreeSet<CommitPair>,
) -> Result<usize, SuccessorWriteError> {
    for (data, metadata) in pairs {
        pile.commit_keyed_content(target, signer, *data, *metadata)?;
    }
    Ok(pairs.len())
}

/// Which of these content pairs name blobs this store does not hold.
///
/// A commit is a claim about content, and the claim is what moves; the payload
/// may be somewhere else entirely. Carrying such a record forward is correct —
/// dropping it would lose the only reference to the content — but an operator
/// should be told, because a migration that moves claims does not move bytes.
pub fn unresident<S>(snapshot: &S, pairs: &BTreeSet<CommitPair>) -> Result<usize, S::MetaError>
where
    S: BlobStoreMeta,
{
    let mut missing = 0;
    for (data, metadata) in pairs {
        let data: Inline<Handle<SimpleArchive>> = Inline::new(data.raw);
        if snapshot.metadata(data)?.is_none() || snapshot.metadata(*metadata)?.is_none() {
            missing += 1;
        }
    }
    Ok(missing)
}

#[cfg(test)]
mod keyed_tests;

#[cfg(test)]
mod tests {
    use super::*;

    use crate::collection::policy::{AdmissionPolicy, CollectionPolicy};
    use crate::collection::records::{CollectionCommit, CollectionMerge};
    use crate::collection::{grant_collection_write, CollectionStoreExt};
    use crate::id::Id;
    use crate::metadata;
    use crate::prelude::entity;
    use crate::repo::memoryrepo::MemoryRepo;
    use crate::repo::SnapshotSource;
    use crate::trible::Fragment;

    thread_local! {
        /// Signature checks [`carried_pair`] made on this thread; tests read
        /// the difference across one call.
        pub(super) static VERIFICATIONS: std::cell::Cell<usize> =
            const { std::cell::Cell::new(0) };
    }

    fn verifications() -> usize {
        VERIFICATIONS.with(std::cell::Cell::get)
    }

    fn signer(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32])
    }

    fn private(key: &SigningKey) -> CollectionPolicy {
        CollectionPolicy::new(
            AdmissionPolicy::direct(key.verifying_key()),
            AdmissionPolicy::direct(key.verifying_key()),
        )
    }

    fn row(tag: u8) -> Fragment {
        entity! { metadata::tag: Id::new([tag; 16]).unwrap() }
    }

    /// Every record in the store, so a test can say "this appended nothing".
    fn record_count(store: &mut MemoryRepo) -> usize {
        store
            .snapshot()
            .unwrap()
            .records()
            .unwrap()
            .filter_map(Result::ok)
            .count()
    }

    /// A retired generation, its current generation, and the key each uses.
    struct Cutover {
        store: MemoryRepo,
        old: Collection<SimpleArchive>,
        new: Collection<SimpleArchive>,
        old_key: SigningKey,
        new_key: SigningKey,
    }

    fn cutover(rows: &[u8]) -> Cutover {
        let old_key = signer(1);
        let new_key = signer(2);
        let mut store = MemoryRepo::default();
        let old = store.collection("wiki", private(&old_key)).unwrap();
        let new = store.collection("wiki", private(&new_key)).unwrap();
        assert_ne!(old.handle(), new.handle(), "the re-mint under one name");
        for tag in rows {
            store.commit(old, &old_key, row(*tag)).unwrap();
        }
        Cutover {
            store,
            old,
            new,
            old_key,
            new_key,
        }
    }

    /// The whole operation: carry, and prove nothing was left behind.
    #[test]
    fn a_carry_moves_content_and_then_reconciles_complete() {
        let Cutover {
            mut store,
            old,
            new,
            new_key,
            ..
        } = cutover(&[0x11, 0x22, 0x33]);

        let snapshot = store.snapshot().unwrap();
        let before = survey(
            &snapshot,
            &[old.handle()],
            new.handle(),
            Some(new_key.verifying_key()),
        )
        .unwrap();
        assert_eq!(before.sources()[0].admitted().len(), 3);
        assert_eq!(before.missing(Scope::Admitted).len(), 3);
        assert_eq!(before.net_new(Scope::Admitted).len(), 3);
        assert_eq!(before.redundant(Scope::Admitted).len(), 0);

        let appended = carry(
            &mut store,
            new.handle(),
            &new_key,
            &before.net_new(Scope::Admitted),
        )
        .unwrap();
        assert_eq!(appended, 3);

        let snapshot = store.snapshot().unwrap();
        let after = survey(
            &snapshot,
            &[old.handle()],
            new.handle(),
            Some(new_key.verifying_key()),
        )
        .unwrap();
        assert_eq!(
            after.missing(Scope::Admitted).len(),
            0,
            "nothing left behind"
        );
        assert_eq!(after.target_pairs(), 3);
        // And the detector built for the same question agrees.
        assert_eq!(
            super::super::generation::unreached_records(&snapshot, old.handle(), new.handle())
                .unwrap(),
            0
        );
    }

    /// The dry run's promise: the number it prints is the number written.
    ///
    /// The old adopt printed its *source* count, which is the same figure on a
    /// first run, a second run, and under a key that reproduces nothing. This
    /// asserts the figure against what the store actually grows by.
    #[test]
    fn the_net_new_figure_is_exactly_what_a_carry_appends() {
        let Cutover {
            mut store,
            old,
            new,
            new_key,
            ..
        } = cutover(&[0x11, 0x22, 0x33, 0x44]);
        // The target already holds one of them, under its own key.
        store.commit(new, &new_key, row(0x11)).unwrap();

        let snapshot = store.snapshot().unwrap();
        let predicted = survey(
            &snapshot,
            &[old.handle()],
            new.handle(),
            Some(new_key.verifying_key()),
        )
        .unwrap()
        .net_new(Scope::Admitted);
        assert_eq!(predicted.len(), 3, "four pairs, one already committed here");

        let before = record_count(&mut store);
        carry(&mut store, new.handle(), &new_key, &predicted).unwrap();
        assert_eq!(record_count(&mut store) - before, predicted.len());
    }

    /// Re-signing is deterministic, so the second run is free.
    #[test]
    fn a_second_migration_appends_nothing() {
        let Cutover {
            mut store,
            old,
            new,
            new_key,
            ..
        } = cutover(&[0x11, 0x22, 0x33]);

        let snapshot = store.snapshot().unwrap();
        let first = survey(
            &snapshot,
            &[old.handle()],
            new.handle(),
            Some(new_key.verifying_key()),
        )
        .unwrap();
        carry(
            &mut store,
            new.handle(),
            &new_key,
            &first.net_new(Scope::Admitted),
        )
        .unwrap();
        let settled = record_count(&mut store);

        let snapshot = store.snapshot().unwrap();
        let second = survey(
            &snapshot,
            &[old.handle()],
            new.handle(),
            Some(new_key.verifying_key()),
        )
        .unwrap();
        assert_eq!(
            second.net_new(Scope::Admitted).len(),
            0,
            "a repeated migration has nothing to do"
        );
        // Carrying everything anyway is still a no-op in the store.
        carry(
            &mut store,
            new.handle(),
            &new_key,
            &second.carried(Scope::Admitted),
        )
        .unwrap();
        assert_eq!(record_count(&mut store), settled);
    }

    /// The regression test for a migration that quietly under-delivered.
    ///
    /// A previous cutover left 428 archives behind and neither the carry nor
    /// its dry run said so. Here the shortfall is constructed deliberately: a
    /// carry that moves three of five pairs must be *reported* as incomplete,
    /// by content, and the two that are missing must be nameable.
    #[test]
    fn a_deliberately_incomplete_migration_is_detected_and_named() {
        let Cutover {
            mut store,
            old,
            new,
            new_key,
            ..
        } = cutover(&[0x11, 0x22, 0x33, 0x44, 0x55]);

        let snapshot = store.snapshot().unwrap();
        let full = survey(&snapshot, &[old.handle()], new.handle(), None).unwrap();
        let everything = full.carried(Scope::Admitted);
        assert_eq!(everything.len(), 5);
        let partial: BTreeSet<CommitPair> = everything.iter().take(3).copied().collect();
        let withheld: BTreeSet<CommitPair> = everything.difference(&partial).copied().collect();
        carry(&mut store, new.handle(), &new_key, &partial).unwrap();

        // Standalone: no key, no migration in flight, just the question.
        let snapshot = store.snapshot().unwrap();
        let check = survey(&snapshot, &[old.handle()], new.handle(), None).unwrap();
        let missing = check.missing(Scope::Admitted);
        assert_eq!(missing.len(), 2, "the shortfall is counted");
        assert_eq!(missing, withheld, "and it names exactly what is absent");
        assert_eq!(check.sources()[0].admitted().len(), 5);
        assert_eq!(check.target_pairs(), 3);
    }

    /// The key decides the size of the write, and the survey says so.
    ///
    /// Adopting under the target's own writer reproduces its existing records
    /// byte for byte and appends only what is new. Under any other author every
    /// record is new, and the surplus adds no content at all. A tool that
    /// cannot tell these apart is how tens of thousands of redundant records
    /// get written.
    #[test]
    fn the_wrong_key_appends_everything_and_gains_nothing_extra() {
        let Cutover {
            mut store,
            old,
            new,
            new_key,
            ..
        } = cutover(&[0x11, 0x22, 0x33, 0x44]);
        // Three of the four are already here, authored by the target's writer.
        for tag in [0x11, 0x22, 0x33] {
            store.commit(new, &new_key, row(tag)).unwrap();
        }
        let stranger = signer(9);

        let snapshot = store.snapshot().unwrap();
        let right = survey(
            &snapshot,
            &[old.handle()],
            new.handle(),
            Some(new_key.verifying_key()),
        )
        .unwrap();
        let wrong = survey(
            &snapshot,
            &[old.handle()],
            new.handle(),
            Some(stranger.verifying_key()),
        )
        .unwrap();

        assert_eq!(right.net_new(Scope::Admitted).len(), 1);
        assert_eq!(right.redundant(Scope::Admitted).len(), 0);
        assert_eq!(wrong.net_new(Scope::Admitted).len(), 4);
        assert_eq!(
            wrong.redundant(Scope::Admitted).len(),
            3,
            "three writes that add no content the target lacks"
        );
        // Both gain the same content: the key changes the cost, not the result.
        assert_eq!(
            right.missing(Scope::Admitted),
            wrong.missing(Scope::Admitted)
        );

        // And it is true in the store, not just in the arithmetic.
        let before = record_count(&mut store);
        carry(
            &mut store,
            new.handle(),
            &stranger,
            &wrong.net_new(Scope::Admitted),
        )
        .unwrap();
        assert_eq!(record_count(&mut store) - before, 4);
    }

    /// Content the source's own policy never admitted is kept separate.
    ///
    /// Local storage is a claim ledger: `commit` performs no capability check,
    /// so anything with write access can append a COMMIT naming any collection
    /// and the source's policy filters it out at read time. Re-signing it under
    /// the target's key promotes it. The survey must not blur the two.
    #[test]
    fn content_the_source_never_admitted_is_separated_from_content_it_did() {
        let Cutover {
            mut store,
            old,
            new,
            old_key,
            new_key,
        } = cutover(&[0x11, 0x22]);
        let intruder = signer(7);
        // Admitted nowhere, and yet the record lands: that is the ledger.
        store.commit(old, &intruder, row(0x99)).unwrap();
        assert!(!old
            .writer_is_admitted(&store.snapshot().unwrap(), intruder.verifying_key())
            .unwrap());

        let snapshot = store.snapshot().unwrap();
        let view = survey(
            &snapshot,
            &[old.handle()],
            new.handle(),
            Some(new_key.verifying_key()),
        )
        .unwrap();
        let source = &view.sources()[0];
        assert_eq!(source.admitted().len(), 2);
        assert_eq!(source.unadmitted().len(), 1);
        assert_eq!(source.authors(), 2);
        assert_eq!(source.admitted_authors(), 1);
        assert!(source.policy_readable());
        assert_eq!(view.net_new(Scope::Admitted).len(), 2, "the move");
        assert_eq!(view.net_new(Scope::All).len(), 3, "the promotion");

        // A later grant makes the intruder admitted, and the same survey then
        // carries its content as an ordinary move. Nothing here is cardinality
        // or validation; it is one admission decision, read at the time.
        grant_collection_write(&mut store, old.handle(), &old_key, intruder.verifying_key())
            .unwrap();
        let snapshot = store.snapshot().unwrap();
        let view = survey(&snapshot, &[old.handle()], new.handle(), None).unwrap();
        assert_eq!(view.sources()[0].admitted().len(), 3);
        assert_eq!(view.sources()[0].unadmitted().len(), 0);
    }

    /// Author counts describe the source, not the order pairs were classified.
    ///
    /// A pair asserted by both an admitted and an unadmitted author is admitted
    /// content; deciding only until the first admitted author would leave the
    /// other one uncounted, and the counts are what an operator reads to decide
    /// whether a promotion is happening.
    #[test]
    fn every_author_is_decided_not_only_the_first_admitted_one() {
        let Cutover {
            mut store,
            old,
            new,
            old_key,
            new_key,
        } = cutover(&[0x11]);
        let intruder = signer(7);
        // The same payload, asserted a second time by a key the source excludes.
        store.commit(old, &intruder, row(0x11)).unwrap();

        let snapshot = store.snapshot().unwrap();
        let view = survey(
            &snapshot,
            &[old.handle()],
            new.handle(),
            Some(new_key.verifying_key()),
        )
        .unwrap();
        let source = &view.sources()[0];
        assert_eq!(source.pairs(), 1, "one payload, two assertions");
        assert_eq!(source.admitted().len(), 1, "an admitted author asserted it");
        assert_eq!(source.authors(), 2, "and the excluded one is still counted");
        assert_eq!(source.admitted_authors(), 1);
        let _ = old_key;
    }

    /// A source this build cannot read admits nothing, and is never an error.
    ///
    /// Open world. A descriptor that is absent, of an encoding this build does
    /// not model, or carrying a policy shape it cannot decode is a thing about
    /// which nothing can be shown — not a reason to refuse the migration of
    /// every other source beside it.
    #[test]
    fn a_source_whose_policy_cannot_be_read_is_reported_not_refused() {
        let Cutover {
            mut store,
            old,
            new,
            old_key,
            new_key,
        } = cutover(&[0x11]);
        // A handle whose descriptor blob is not in this store at all.
        let phantom: CollectionHandle = Inline::new([0x5A; 32]);
        let orphan = CollectionCommit::sign(
            &old_key,
            phantom,
            crate::inline::Inline::new([0x11; 32]),
            crate::inline::Inline::new([0x00; 32]),
        );
        store.insert(CollectionRecord::Commit(orphan)).unwrap();

        let snapshot = store.snapshot().unwrap();
        let view = survey(
            &snapshot,
            &[old.handle(), phantom],
            new.handle(),
            Some(new_key.verifying_key()),
        )
        .unwrap();
        let unreadable = &view.sources()[1];
        assert!(!unreadable.policy_readable());
        assert_eq!(unreadable.admitted().len(), 0);
        assert_eq!(unreadable.unadmitted().len(), 1);
        // The readable source is unaffected.
        assert_eq!(view.sources()[0].admitted().len(), 1);
        assert_eq!(view.net_new(Scope::Admitted).len(), 1);
    }

    /// A record kind this carry does not model is counted, never fatal.
    ///
    /// MERGE and DERIVE are equations about a collection's own members, not
    /// exogenous content; the target re-derives its own. Refusing the whole
    /// migration because one record is not a membership assertion would strand
    /// every record behind it — the failure mode this tooling exists to end.
    #[test]
    fn a_record_kind_the_carry_does_not_model_is_skipped_and_counted() {
        let Cutover {
            mut store,
            old,
            new,
            old_key,
            new_key,
        } = cutover(&[0x11, 0x22]);

        let commits: Vec<CollectionCommit> = store
            .snapshot()
            .unwrap()
            .records()
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|record| match record {
                CollectionRecord::Commit(commit) if commit.collection() == old.handle() => {
                    Some(commit)
                }
                _ => None,
            })
            .collect();
        assert_eq!(commits.len(), 2);
        let merge = CollectionMerge::sign(
            &old_key,
            old.handle(),
            commits.iter().map(|commit| commit.data()).chain((0xD0..0xD6).map(|byte| Inline::new([byte; 32]))),
            crate::inline::Inline::new([0xEE; 32]),
        )
        .unwrap();
        store.insert(CollectionRecord::Merge(merge)).unwrap();

        let snapshot = store.snapshot().unwrap();
        let view = survey(
            &snapshot,
            &[old.handle()],
            new.handle(),
            Some(new_key.verifying_key()),
        )
        .unwrap();
        assert_eq!(view.sources()[0].other_records(), 1, "seen and set aside");
        assert_eq!(view.sources()[0].pairs(), 2, "and not counted as content");
        assert_eq!(view.net_new(Scope::Admitted).len(), 2);
    }

    /// A commit whose signature does not verify carries no author claim.
    #[test]
    fn an_unverifiable_commit_is_skipped_rather_than_carried() {
        let Cutover {
            mut store,
            old,
            new,
            new_key,
            ..
        } = cutover(&[0x11]);
        let genuine = CollectionCommit::sign(
            &signer(3),
            old.handle(),
            Inline::new([0xAB; 32]),
            Inline::new([0x00; 32]),
        );
        let (r, s) = genuine.signature();
        // Same statement, one bit of the signature turned over.
        let mut broken = s.raw;
        broken[0] ^= 0x01;
        let forged = CollectionCommit::from_parts(
            genuine.collection(),
            genuine.data(),
            genuine.metadata(),
            genuine.public_key(),
            r,
            Inline::new(broken),
        );
        store.insert(CollectionRecord::Commit(forged)).unwrap();

        let snapshot = store.snapshot().unwrap();
        let view = survey(
            &snapshot,
            &[old.handle()],
            new.handle(),
            Some(new_key.verifying_key()),
        )
        .unwrap();
        assert_eq!(view.sources()[0].invalid_signatures(), 1);
        assert_eq!(view.sources()[0].pairs(), 1, "only the genuine row");
        assert_eq!(view.net_new(Scope::Admitted).len(), 1);
    }

    /// An unverifiable commit in the *target* does not make it hold anything.
    ///
    /// The target side decides what is missing, so counting an assertion that
    /// is not one would report content as arrived when no valid record names
    /// it. The carry then writes the record its key genuinely signs.
    #[test]
    fn an_unverifiable_commit_in_the_target_leaves_its_content_missing() {
        let Cutover {
            mut store,
            old,
            new,
            new_key,
            ..
        } = cutover(&[0x11]);
        let pair = {
            let snapshot = store.snapshot().unwrap();
            survey(&snapshot, &[old.handle()], new.handle(), None)
                .unwrap()
                .carried(Scope::Admitted)
                .into_iter()
                .next()
                .unwrap()
        };
        let genuine = CollectionCommit::sign(&new_key, new.handle(), pair.0, pair.1);
        let (r, s) = genuine.signature();
        let mut broken = s.raw;
        broken[0] ^= 0x01;
        store
            .insert(CollectionRecord::Commit(CollectionCommit::from_parts(
                genuine.collection(),
                genuine.data(),
                genuine.metadata(),
                genuine.public_key(),
                r,
                Inline::new(broken),
            )))
            .unwrap();

        let snapshot = store.snapshot().unwrap();
        let view = survey(
            &snapshot,
            &[old.handle()],
            new.handle(),
            Some(new_key.verifying_key()),
        )
        .unwrap();
        assert_eq!(view.target_invalid_signatures(), 1);
        assert_eq!(view.target_pairs(), 0, "an invalid record asserts nothing");
        assert_eq!(view.missing(Scope::Admitted).len(), 1);
        assert_eq!(view.net_new(Scope::Admitted).len(), 1);
    }

    /// Several sources into one target, deduplicated across them.
    #[test]
    fn many_sources_collapse_into_one_target() {
        let a_key = signer(1);
        let b_key = signer(2);
        let live_key = signer(3);
        let mut store = MemoryRepo::default();
        let a = store.collection("wiki", private(&a_key)).unwrap();
        let b = store.collection("wiki", private(&b_key)).unwrap();
        let live = store.collection("wiki", private(&live_key)).unwrap();
        store.commit(a, &a_key, row(0x11)).unwrap();
        store.commit(a, &a_key, row(0x22)).unwrap();
        // Overlapping content: the same payload in two generations is one pair.
        store.commit(b, &b_key, row(0x22)).unwrap();
        store.commit(b, &b_key, row(0x33)).unwrap();

        let snapshot = store.snapshot().unwrap();
        let view = survey(
            &snapshot,
            &[a.handle(), b.handle()],
            live.handle(),
            Some(live_key.verifying_key()),
        )
        .unwrap();
        assert_eq!(view.sources().len(), 2);
        assert_eq!(view.carried(Scope::Admitted).len(), 3);
        assert_eq!(view.net_new(Scope::Admitted).len(), 3);

        carry(
            &mut store,
            live.handle(),
            &live_key,
            &view.net_new(Scope::Admitted),
        )
        .unwrap();
        let snapshot = store.snapshot().unwrap();
        let after = survey(
            &snapshot,
            &[a.handle(), b.handle()],
            live.handle(),
            Some(live_key.verifying_key()),
        )
        .unwrap();
        assert_eq!(after.missing(Scope::Admitted).len(), 0);
        for source in [a.handle(), b.handle()] {
            assert_eq!(
                super::super::generation::unreached_records(&snapshot, source, live.handle())
                    .unwrap(),
                0
            );
        }
    }

    /// The other direction: what the target holds that no source does.
    ///
    /// A pairwise check cannot ask this — with two sources, content from one is
    /// "unsourced" with respect to the other. Holding every source of a
    /// migration in one survey is what makes the question answerable.
    #[test]
    fn content_no_source_holds_is_reported_in_the_other_direction() {
        let a_key = signer(1);
        let b_key = signer(2);
        let live_key = signer(3);
        let mut store = MemoryRepo::default();
        let a = store.collection("wiki", private(&a_key)).unwrap();
        let b = store.collection("wiki", private(&b_key)).unwrap();
        let live = store.collection("wiki", private(&live_key)).unwrap();
        store.commit(a, &a_key, row(0x11)).unwrap();
        store.commit(b, &b_key, row(0x22)).unwrap();
        // Both carried, plus one the carrying key introduced from nowhere.
        for tag in [0x11, 0x22, 0x33] {
            store.commit(live, &live_key, row(tag)).unwrap();
        }

        let snapshot = store.snapshot().unwrap();
        let both = survey(&snapshot, &[a.handle(), b.handle()], live.handle(), None).unwrap();
        assert_eq!(both.unsourced().len(), 1, "only the introduced row");
        // Against one source alone the other source's content looks introduced,
        // which is exactly why the pairwise form cannot answer this.
        let alone = survey(&snapshot, &[a.handle()], live.handle(), None).unwrap();
        assert_eq!(alone.unsourced().len(), 2);
    }

    /// Carrying a collection into itself is a no-op, not a refusal.
    #[test]
    fn a_source_equal_to_the_target_contributes_nothing() {
        let Cutover {
            mut store,
            new,
            new_key,
            ..
        } = cutover(&[0x11]);
        let snapshot = store.snapshot().unwrap();
        let view = survey(
            &snapshot,
            &[new.handle()],
            new.handle(),
            Some(new_key.verifying_key()),
        )
        .unwrap();
        assert!(view.sources().is_empty());
        assert_eq!(view.net_new(Scope::All).len(), 0);
    }

    /// A claim about content this store does not hold still moves.
    ///
    /// The record is the claim; the payload may be somewhere else entirely.
    /// Dropping it would lose the only reference to that content — and the old
    /// carry did worse, aborting every record because one blob was absent.
    #[test]
    fn a_commit_naming_absent_content_is_carried_and_counted() {
        let Cutover {
            mut store,
            old,
            new,
            old_key,
            new_key,
        } = cutover(&[0x11]);
        let absent = CollectionCommit::sign(
            &old_key,
            old.handle(),
            Inline::new([0xC0; 32]),
            Inline::new([0xC1; 32]),
        );
        store.insert(CollectionRecord::Commit(absent)).unwrap();

        let snapshot = store.snapshot().unwrap();
        let view = survey(
            &snapshot,
            &[old.handle()],
            new.handle(),
            Some(new_key.verifying_key()),
        )
        .unwrap();
        let pairs = view.net_new(Scope::Admitted);
        assert_eq!(pairs.len(), 2);
        assert_eq!(
            unresident(&snapshot, &pairs).unwrap(),
            1,
            "one of them names content this store does not hold"
        );

        carry(&mut store, new.handle(), &new_key, &pairs).unwrap();
        let snapshot = store.snapshot().unwrap();
        assert_eq!(
            survey(&snapshot, &[old.handle()], new.handle(), None)
                .unwrap()
                .missing(Scope::Admitted)
                .len(),
            0
        );
    }

    /// Resolving sources verifies only the commits whose content pair is one
    /// of those asked about, and the result is the same as verifying all.
    ///
    /// Three legacy commits in the source, plus one whose signature is
    /// broken and whose pair nobody asks about. Asking about one pair checks
    /// one signature; the broken, non-matching commit is neither verified
    /// nor reported. A broken commit over the asked-about pair is verified
    /// and still not reported.
    #[test]
    fn resolving_sources_verifies_only_commits_whose_pair_matches() {
        let Cutover {
            mut store,
            old,
            new,
            old_key,
            ..
        } = cutover(&[]);
        let wanted = store.commit(old, &old_key, row(0x11)).unwrap();
        store.commit(old, &old_key, row(0x22)).unwrap();
        store.commit(old, &old_key, row(0x33)).unwrap();
        let forge = |data: [u8; 32]| {
            let genuine = CollectionCommit::sign(
                &signer(3),
                old.handle(),
                Inline::new(data),
                Inline::new([0x00; 32]),
            );
            let (r, s) = genuine.signature();
            let mut broken = s.raw;
            broken[0] ^= 0x01;
            CollectionCommit::from_parts(
                genuine.collection(),
                genuine.data(),
                genuine.metadata(),
                genuine.public_key(),
                r,
                Inline::new(broken),
            )
        };
        store
            .insert(CollectionRecord::Commit(forge([0xCD; 32])))
            .unwrap();
        let snapshot = store.snapshot().unwrap();
        let pair = (wanted.data(), wanted.metadata());
        let pairs: BTreeSet<CommitPair> = [pair].into_iter().collect();

        let before = verifications();
        let resolved = resolve_sources(&snapshot, new.handle(), &pairs).unwrap();
        assert_eq!(
            verifications() - before,
            1,
            "only the matching commit is verified"
        );
        assert_eq!(
            resolved.get(&pair).map(Vec::as_slice),
            Some(
                &[CarrySource {
                    commit: wanted.fingerprint(),
                    author: old_key.verifying_key().to_bytes(),
                }][..]
            )
        );
        assert_eq!(resolved.len(), 1);

        // An invalid commit over the asked-about pair is a candidate: it is
        // verified, and its failed verification keeps it out of the result.
        let forged_match = {
            let genuine = CollectionCommit::sign(&signer(4), old.handle(), pair.0, pair.1);
            let (r, s) = genuine.signature();
            let mut broken = s.raw;
            broken[0] ^= 0x01;
            CollectionCommit::from_parts(
                genuine.collection(),
                genuine.data(),
                genuine.metadata(),
                genuine.public_key(),
                r,
                Inline::new(broken),
            )
        };
        store
            .insert(CollectionRecord::Commit(forged_match))
            .unwrap();
        let snapshot = store.snapshot().unwrap();
        let before = verifications();
        let again = resolve_sources(&snapshot, new.handle(), &pairs).unwrap();
        assert_eq!(
            verifications() - before,
            2,
            "both commits over the pair are verified"
        );
        assert_eq!(again, resolved, "the invalid one is not a source");
    }
}
