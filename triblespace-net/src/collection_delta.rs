//! Policy-independent collection-record delta mechanics.
//!
//! This module owns only the immutable evidence boundary: strict framing,
//! intrinsic collection matching, ingress signature verification, canonical
//! fingerprint ordering, and bounded `current - previous` selection. It deliberately
//! does not resolve referenced blobs or decide READ/WRITE policy.
//!
//! Only foundations replicate: COMMIT and DERIVE in legacy and keyed form.
//! A MERGE is
//! the signing host's own lattice node; it never enters a record PATCH, is
//! never encoded for a peer, and a peer's MERGE is refused on decode.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use anybytes::View;

use triblespace_core::collection::KeyedFoundation;
use triblespace_core::collection::{
    CollectionHandle, CollectionRead, CollectionRecord, CollectionRecordView, CollectionRecordFingerprint,
    CollectionRecordSelector, RecordDecodeError, RecordViewChanges, EncodedCommit, EncodedDerive,
};
use triblespace_core::patch::{Blake3Merkle, Entry as PatchEntry, IdentitySchema, PATCH};
use triblespace_core::repo::{KeyedCommitRead, KeyedFoundationChanges};

use crate::patch_repair::PatchSummary;

/// Three canonical per-kind PATCH roots naming one exact collection.
#[derive(Clone, Debug)]
pub struct CollectionRecordPatch {
    collection: CollectionHandle,
    commits: PATCH<32, IdentitySchema, View<EncodedCommit>, Blake3Merkle>,
    derives: PATCH<32, IdentitySchema, View<EncodedDerive>, Blake3Merkle>,
    /// Reference-counted distinct legacy Ed25519 authors across `commits ∪ derives`,
    /// maintained incrementally so peering never scans mmap'd legacy record views.
    legacy_authors: PATCH<32, IdentitySchema, u64, Blake3Merkle>,
    /// Signed keyed foundation claims by fingerprint, retained as received:
    /// inclusion is structural, admission is each reader's own decision.
    keyed: PATCH<32, IdentitySchema, KeyedFoundation, Blake3Merkle>,
}

impl CollectionRecordPatch {
    /// Exact collection named by every record in this PATCH.
    pub const fn collection(&self) -> CollectionHandle {
        self.collection
    }

    /// Independent COMMIT, DERIVE and keyed foundation summaries, never a
    /// synthetic union root.
    pub fn summaries(&self) -> [PatchSummary; 3] {
        [
            PatchSummary::from_patch(&self.commits),
            PatchSummary::from_patch(&self.derives),
            PatchSummary::from_patch(&self.keyed),
        ]
    }

    /// Number of canonical records in this collection overlay.
    pub fn len(&self) -> u64 {
        self.commits.len() + self.derives.len() + self.keyed.len()
    }

    /// Whether this collection overlay has no known records.
    pub fn is_empty(&self) -> bool {
        self.commits.is_empty() && self.derives.is_empty() && self.keyed.is_empty()
    }

    /// The immutable keyed foundation fingerprint-to-claim relation.
    pub fn keyed(&self) -> &PATCH<32, IdentitySchema, KeyedFoundation, Blake3Merkle> {
        &self.keyed
    }

    /// This PATCH with exactly the keyed foundations `snapshot` holds for its
    /// collection. Claims are grow-only, so a prior PATCH whose keys all
    /// remain is extended and its subtrees kept; otherwise it is rebuilt.
    pub fn with_keyed_foundations<R: KeyedCommitRead>(
        mut self,
        snapshot: &R,
    ) -> Result<Self, CollectionRecordPatchError<R::KeyedCommitsError>> {
        let claims = snapshot
            .keyed_foundations(self.collection)
            .map_err(CollectionRecordPatchError::Store)?;
        let mut current = PATCH::<32, IdentitySchema, (), Blake3Merkle>::new();
        for claim in &claims {
            if claim.collection() != self.collection {
                return Err(CollectionRecordPatchError::Evidence(
                    CollectionDeltaError::WrongCollection,
                ));
            }
            current.insert(&PatchEntry::new(&claim.fingerprint().raw()));
        }
        let kept = self.keyed.iter_ordered().all(|key| current.get(key).is_some());
        if !kept {
            self.keyed = PATCH::new();
        }
        for claim in claims {
            let key = claim.fingerprint().raw();
            match self.keyed.get(&key) {
                Some(existing) if *existing == claim => {}
                Some(_) => {
                    return Err(CollectionRecordPatchError::Evidence(
                        CollectionDeltaError::FingerprintCollision(claim.fingerprint()),
                    ))
                }
                None => self.keyed.insert(&PatchEntry::with_value(&key, claim)),
            }
        }
        Ok(self)
    }

    /// Advance the keyed foundations of this PATCH from `prior` using
    /// `current.keyed_foundation_changes(previous, ...)`, falling back to
    /// [`Self::with_keyed_foundations`] when origins are incomparable or the
    /// store reports [`KeyedFoundationChanges::Rebuild`].
    ///
    /// Takes `prior` explicitly so that even when legacy
    /// [`update_collection_record_patch`] rebuilt an empty `keyed` tree on
    /// `RecordViewChanges::Rebuild`, unchanged keyed claims from `prior` are
    /// preserved across an incremental keyed delta.
    pub fn update_keyed_foundations<R: KeyedCommitRead>(
        mut self,
        current: &R,
        previous: &R,
        prior: &Self,
    ) -> Result<Self, CollectionRecordPatchError<R::KeyedCommitsError>> {
        if prior.collection != self.collection {
            return Err(CollectionRecordPatchError::Evidence(
                CollectionDeltaError::WrongCollection,
            ));
        }
        let changes = current
            .keyed_foundation_changes(previous, self.collection)
            .map_err(CollectionRecordPatchError::Store)?;
        let (added, removed) = match changes {
            KeyedFoundationChanges::Append(added) => (added, Vec::new()),
            KeyedFoundationChanges::Delta { added, removed } => (added, removed),
            KeyedFoundationChanges::Rebuild => {
                self.keyed = prior.keyed.clone();
                return self.with_keyed_foundations(current);
            }
        };
        let mut next = prior.keyed.clone();
        if !removed.is_empty() {
            let mut removals = PATCH::<32, IdentitySchema, KeyedFoundation, Blake3Merkle>::new();
            for claim in removed {
                if claim.collection() != self.collection {
                    return Err(CollectionRecordPatchError::Evidence(
                        CollectionDeltaError::WrongCollection,
                    ));
                }
                let key = claim.fingerprint().raw();
                if let Some(existing) = next.get(&key) {
                    if *existing != claim {
                        return Err(CollectionRecordPatchError::Evidence(
                            CollectionDeltaError::FingerprintCollision(claim.fingerprint()),
                        ));
                    }
                    removals.insert(&PatchEntry::with_value(&key, claim));
                }
            }
            next = next.difference(&removals);
        }
        if !added.is_empty() {
            let mut additions = PATCH::<32, IdentitySchema, KeyedFoundation, Blake3Merkle>::new();
            for claim in added {
                if claim.collection() != self.collection {
                    return Err(CollectionRecordPatchError::Evidence(
                        CollectionDeltaError::WrongCollection,
                    ));
                }
                let key = claim.fingerprint().raw();
                if let Some(existing) = next.get(&key) {
                    if *existing != claim {
                        return Err(CollectionRecordPatchError::Evidence(
                            CollectionDeltaError::FingerprintCollision(claim.fingerprint()),
                        ));
                    }
                    continue;
                }
                if let Some(existing) = additions.get(&key) {
                    if *existing != claim {
                        return Err(CollectionRecordPatchError::Evidence(
                            CollectionDeltaError::FingerprintCollision(claim.fingerprint()),
                        ));
                    }
                    continue;
                }
                additions.insert(&PatchEntry::with_value(&key, claim));
            }
            next.union(additions);
        }
        self.keyed = next;
        Ok(self)
    }

    /// Test oracle only: production readers use kind-directed typed access.
    #[cfg(test)]
    pub fn get(&self, fingerprint: CollectionRecordFingerprint) -> Option<CollectionRecord> {
        self.commits.get(&fingerprint.raw()).map(|v| CollectionRecord::Commit(v.to_record().unwrap()))
            .or_else(|| self.derives.get(&fingerprint.raw()).map(|v| CollectionRecord::Derive(v.to_record().unwrap())))
    }

    /// The immutable COMMIT fingerprint-to-body relation.
    pub fn commits(&self) -> &PATCH<32, IdentitySchema, View<EncodedCommit>, Blake3Merkle> {
        &self.commits
    }

    /// The immutable DERIVE fingerprint-to-body relation.
    pub fn derives(&self) -> &PATCH<32, IdentitySchema, View<EncodedDerive>, Blake3Merkle> {
        &self.derives
    }

    /// Distinct legacy Ed25519 author keys across `commits ∪ derives`, in
    /// canonical key order, without touching mmap'd record views.
    pub fn legacy_authors(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.legacy_authors.iter_ordered().copied()
    }

    fn add_legacy_author(&mut self, author: [u8; 32], delta: u64) {
        if delta == 0 {
            return;
        }
        let next = self
            .legacy_authors
            .get(&author)
            .copied()
            .unwrap_or(0)
            .checked_add(delta)
            .expect("legacy author reference count overflow");
        self.legacy_authors
            .replace(&PatchEntry::with_value(&author, next));
    }

    fn sub_legacy_author(&mut self, author: [u8; 32], delta: u64) {
        if delta == 0 {
            return;
        }
        let current = self
            .legacy_authors
            .get(&author)
            .copied()
            .expect("removed legacy record author must be tracked");
        let remaining = current
            .checked_sub(delta)
            .expect("legacy author reference count underflow");
        if remaining == 0 {
            self.legacy_authors.remove(&author);
        } else {
            self.legacy_authors
                .replace(&PatchEntry::with_value(&author, remaining));
        }
    }

    /// Test oracle; semantic decoding is deliberately absent from serving.
    #[cfg(test)]
    pub fn records(&self) -> impl Iterator<Item = CollectionRecord> + '_ {
        let mut commits = self.commits.iter_ordered().peekable();
        let mut derives = self.derives.iter_ordered().peekable();
        std::iter::from_fn(move || {
            let key = match (commits.peek(), derives.peek()) {
                (Some(c), Some(d)) if c <= d => commits.next(),
                (Some(_), Some(_)) | (None, Some(_)) => derives.next(),
                (Some(_), None) => commits.next(),
                (None, None) => None,
            }?;
            self.get(CollectionRecordFingerprint::from_raw(*key))
        })
    }

    fn empty(collection: CollectionHandle) -> Self {
        Self {
            collection,
            commits: PATCH::new(),
            derives: PATCH::new(),
            legacy_authors: PATCH::new(),
            keyed: PATCH::new(),
        }
    }

    /// Exact bytes are checked before PATCH's key-only equality can shortcut.
    fn matches(&self, fingerprint: CollectionRecordFingerprint, record: &CollectionRecordView) -> Option<bool> {
        let key = fingerprint.raw();
        if let Some(existing) = self.commits.get(&key) {
            return Some(record.as_commit().is_some_and(|v| v.body_bytes() == existing.body_bytes()));
        }
        self.derives.get(&key).map(|existing| record.as_derive().is_some_and(|v| v.body_bytes() == existing.body_bytes()))
    }
}

/// Failure while constructing an exact per-collection record PATCH.
#[derive(Debug)]
pub enum CollectionRecordPatchError<E> {
    Store(E),
    Evidence(CollectionDeltaError),
}

impl<E: fmt::Display> fmt::Display for CollectionRecordPatchError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(f, "select collection records: {error}"),
            Self::Evidence(error) => error.fmt(f),
        }
    }
}

impl<E> Error for CollectionRecordPatchError<E>
where
    E: Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Store(error) => Some(error),
            Self::Evidence(error) => Some(error),
        }
    }
}

/// Failure at the sparse immutable-evidence boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CollectionDeltaError {
    Decode(RecordDecodeError),
    WrongCollection,
    /// Not a foundation (a MERGE is the signing host's own lattice node):
    /// it never replicates.
    NotReplicated,
    FingerprintCollision(CollectionRecordFingerprint),
}

impl fmt::Display for CollectionDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(error) => write!(f, "decode collection record: {error}"),
            Self::WrongCollection => write!(f, "record names another collection"),
            Self::NotReplicated => write!(f, "only COMMIT and DERIVE records replicate"),
            Self::FingerprintCollision(fingerprint) => {
                write!(
                    f,
                    "distinct records share full-width fingerprint {fingerprint}"
                )
            }
        }
    }
}

impl Error for CollectionDeltaError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Decode(error) => Some(error),
            _ => None,
        }
    }
}

impl From<RecordDecodeError> for CollectionDeltaError {
    fn from(error: RecordDecodeError) -> Self {
        Self::Decode(error)
    }
}

/// Build the exact valued PATCH of one collection's foundations through their
/// selector.
///
/// This is the sole collection-overlay construction path: it never asks the
/// caller for the store's global record stream. Backends remain free to answer
/// the selector from a secondary index or another sparse representation.
pub fn collection_record_patch<R>(
    snapshot: &R,
    collection: CollectionHandle,
) -> Result<CollectionRecordPatch, CollectionRecordPatchError<R::RecordsError>>
where
    R: CollectionRead,
{
    let selectors = BTreeSet::from([CollectionRecordSelector::Foundations(collection)]);
    let records = snapshot
        .select_record_views(&selectors)
        .map_err(CollectionRecordPatchError::Store)?;
    canonical_records(collection, records).map_err(CollectionRecordPatchError::Evidence)
}

/// Advance the PATCH built from `previous` using selected append evidence or
/// exact semantic changes; rebuild when physical sources are incomparable.
/// `prior` must describe that previous snapshot and
/// retains its unchanged persistent Merkle subtrees; no old record body is
/// rehashed simply because another record arrived in its collection.
pub fn update_collection_record_patch<R>(
    current: &R,
    previous: &R,
    prior: &CollectionRecordPatch,
) -> Result<CollectionRecordPatch, CollectionRecordPatchError<R::RecordsError>>
where
    R: CollectionRead,
{
    let expected = prior.collection;
    let selectors = BTreeSet::from([CollectionRecordSelector::Foundations(expected)]);
    let changes = current
        .select_record_view_changes(previous, &selectors)
        .map_err(CollectionRecordPatchError::Store)?;
    let (added, removed) = match changes {
        RecordViewChanges::Append(added) => (added, Vec::new()),
        RecordViewChanges::Delta { added, removed } => (added, removed),
        RecordViewChanges::Rebuild => return collection_record_patch(current, expected),
    };
    // Operation-local deltas: edit the retained Merkle trie once per batch,
    // rather than rehashing its wide ancestors after every changed record.
    // PATCH equality only observes keys, so validate attached values before
    // either structural operation can short-circuit an equal subtree.
    let mut removals = CollectionRecordPatch::empty(expected);
    for record in removed {
        validate_view(expected, &record).map_err(CollectionRecordPatchError::Evidence)?;
        let fingerprint = record.fingerprint();
        if let Some(matches) = prior.matches(fingerprint, &record) {
            if !matches {
                return Err(CollectionRecordPatchError::Evidence(
                    CollectionDeltaError::FingerprintCollision(fingerprint),
                ));
            }
            insert_fingerprinted_record(&mut removals, record, fingerprint)
                .map_err(CollectionRecordPatchError::Evidence)?;
        }
    }
    let mut next = prior.clone();
    next.commits = next.commits.difference(&removals.commits);
    next.derives = next.derives.difference(&removals.derives);
    for author in removals.legacy_authors.iter_ordered() {
        let count = *removals
            .legacy_authors
            .get(author)
            .expect("iterated removal author exists");
        next.sub_legacy_author(*author, count);
    }
    let mut additions = CollectionRecordPatch::empty(expected);
    for record in added {
        validate_view(expected, &record).map_err(CollectionRecordPatchError::Evidence)?;
        let fingerprint = record.fingerprint();
        match next.matches(fingerprint, &record) {
            Some(true) => continue,
            Some(false) => {
                return Err(CollectionRecordPatchError::Evidence(
                    CollectionDeltaError::FingerprintCollision(fingerprint),
                ));
            }
            None => {}
        }
        // Checks duplicates/collisions within this batch independently of the
        // retained tree. Actual values, not placeholders, enter the delta.
        insert_fingerprinted_record(&mut additions, record, fingerprint)
            .map_err(CollectionRecordPatchError::Evidence)?;
    }
    next.commits.union(additions.commits);
    next.derives.union(additions.derives);
    for author in additions.legacy_authors.iter_ordered() {
        let count = *additions
            .legacy_authors
            .get(author)
            .expect("iterated addition author exists");
        next.add_legacy_author(*author, count);
    }
    Ok(next)
}

/// Encode one trusted local record after checking its intrinsic collection.
/// Signatures are not re-verified on output. WRITE authorization is absent: it
/// governs derived admission, not whether canonical inert evidence may exist.
pub fn encode_record(
    expected: CollectionHandle,
    record: CollectionRecord,
) -> Result<Vec<u8>, CollectionDeltaError> {
    validate_record(expected, record)?;
    Ok(record.to_bytes())
}

/// Strictly decode one complete self-tagged record for an implicit collection
/// overlay. Trailing bytes, noncanonical MERGE inputs, unknown tags, wrong
/// collections, invalid signatures and MERGE records fail before insertion.
pub fn decode_record(
    expected: CollectionHandle,
    bytes: &[u8],
) -> Result<CollectionRecord, CollectionDeltaError> {
    let record = CollectionRecord::from_bytes(bytes)?;
    validate_record(expected, record)?;
    Ok(record)
}

fn validate_record(
    expected: CollectionHandle,
    record: CollectionRecord,
) -> Result<(), CollectionDeltaError> {
    if record.collection() != expected {
        return Err(CollectionDeltaError::WrongCollection);
    }
    // Foundations are named positively, so a record kind added later is
    // refused until it is listed here.
    if !matches!(
        record,
        CollectionRecord::Commit(_) | CollectionRecord::Derive(_)
    ) {
        return Err(CollectionDeltaError::NotReplicated);
    }
    Ok(())
}

fn validate_view(expected: CollectionHandle, record: &CollectionRecordView) -> Result<(), CollectionDeltaError> {
    if record.collection() != expected { return Err(CollectionDeltaError::WrongCollection); }
    if !record.is_foundation() { return Err(CollectionDeltaError::NotReplicated); }
    Ok(())
}

fn canonical_records<R: Into<CollectionRecordView>>(
    expected: CollectionHandle,
    records: impl IntoIterator<Item = R>,
) -> Result<CollectionRecordPatch, CollectionDeltaError> {
    let mut canonical = CollectionRecordPatch::empty(expected);
    for record in records {
        insert_record(expected, &mut canonical, record)?;
    }
    Ok(canonical)
}

fn insert_record(
    expected: CollectionHandle,
    canonical: &mut CollectionRecordPatch,
    record: impl Into<CollectionRecordView>,
) -> Result<(), CollectionDeltaError> {
    let record = record.into();
    validate_view(expected, &record)?;
    let fingerprint = record.fingerprint();
    insert_fingerprinted_record(canonical, record, fingerprint)
}

// The caller validated the collection/kind and computed this fingerprint for
// this exact view. Incremental membership checks and batch insertion reuse it.
fn insert_fingerprinted_record(
    canonical: &mut CollectionRecordPatch,
    record: CollectionRecordView,
    fingerprint: CollectionRecordFingerprint,
) -> Result<(), CollectionDeltaError> {
    let key = fingerprint.raw();
    if let Some(matches) = canonical.matches(fingerprint, &record) {
        if !matches {
            return Err(CollectionDeltaError::FingerprintCollision(fingerprint));
        }
        return Ok(());
    }
    if let Some(value) = record.as_commit() {
        let author = value.author().raw;
        canonical.commits.insert(&PatchEntry::with_value(&key, value.clone()));
        canonical.add_legacy_author(author, 1);
    } else if let Some(value) = record.as_derive() {
        let author = value.author().raw;
        canonical.derives.insert(&PatchEntry::with_value(&key, value.clone()));
        canonical.add_legacy_author(author, 1);
    } else {
        unreachable!("validate_view admits only foundations");
    }
    Ok(())
}

#[cfg(test)]
#[path = "collection_delta_batch_tests.rs"]
mod batch_tests;

#[cfg(test)]
#[path = "collection_body_view_tests.rs"]
mod body_view_tests;

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::convert::Infallible;

    use ed25519_dalek::SigningKey;
    use triblespace_core::collection::{
        CollectionCommit, CollectionData, CollectionDerive,
        CollectionMerge, empty_metadata_handle,
    };
    use triblespace_core::inline::Inline;

    use super::*;

    fn collection(byte: u8) -> CollectionHandle {
        Inline::new([byte; 32])
    }

    fn data(byte: u8) -> CollectionData {
        Inline::new([byte; 32])
    }

    fn records(expected: CollectionHandle) -> [CollectionRecord; 3] {
        [
            CollectionRecord::Commit(CollectionCommit::sign(
                &SigningKey::from_bytes(&[7; 32]),
                expected,
                data(1),
                empty_metadata_handle(),
            )),
            CollectionRecord::Merge(
                CollectionMerge::sign(
                    &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
                    expected,
                    [2, 3, 5, 6, 7, 8, 9, 10].map(data),
                    data(4),
                )
                .unwrap(),
            ),
            CollectionRecord::Derive(CollectionDerive::sign(
                &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
                expected,
                triblespace_core::collection::SourceLocator::of(data(4).raw),
                data(5),
            )),
        ]
    }

    fn foundations(expected: CollectionHandle) -> [CollectionRecord; 2] {
        let [commit, _, derive] = records(expected);
        [commit, derive]
    }

    #[test]
    fn foundation_records_roundtrip_for_the_implicit_collection() {
        let expected = collection(1);
        for record in foundations(expected) {
            let bytes = encode_record(expected, record).unwrap();
            assert_eq!(decode_record(expected, &bytes).unwrap(), record);
        }
    }

    #[test]
    fn merge_records_are_never_encoded_decoded_or_patched() {
        let expected = collection(1);
        let merge = records(expected)[1];
        assert_eq!(
            encode_record(expected, merge),
            Err(CollectionDeltaError::NotReplicated)
        );
        assert_eq!(
            decode_record(expected, &merge.to_bytes()),
            Err(CollectionDeltaError::NotReplicated)
        );
        assert!(matches!(
            canonical_records(expected, records(expected)),
            Err(CollectionDeltaError::NotReplicated)
        ));
    }

    #[test]
    fn map_records_are_never_encoded_decoded_or_patched() {
        use triblespace_core::collection::CollectionAttach;
        let expected = collection(1);
        let map = CollectionRecord::Attach(CollectionAttach::sign(
            &SigningKey::from_bytes(&[7; 32]),
            expected,
            data(1),
            data(6),
        ));
        // The bytes decode as an ATTACH: the refusal is the replication rule,
        // not a decoding failure.
        assert_eq!(CollectionRecord::from_bytes(&map.to_bytes()).unwrap(), map);
        assert_eq!(
            encode_record(expected, map),
            Err(CollectionDeltaError::NotReplicated)
        );
        assert_eq!(
            decode_record(expected, &map.to_bytes()),
            Err(CollectionDeltaError::NotReplicated)
        );
        let [commit, derive] = foundations(expected);
        assert!(matches!(
            canonical_records(expected, [commit, map, derive]),
            Err(CollectionDeltaError::NotReplicated)
        ));
    }

    #[test]
    fn framing_collection_and_signatures_fail_before_admission() {
        let expected = collection(1);
        let commit = records(expected)[0];
        let bytes = encode_record(expected, commit).unwrap();

        assert_eq!(
            decode_record(collection(2), &bytes),
            Err(CollectionDeltaError::WrongCollection)
        );
        for record in records(expected) {
            // Signature checks precede the replication rule, so a tampered
            // MERGE fails as a decode error too.
            let mut tampered = record.to_bytes();
            *tampered.last_mut().unwrap() ^= 1;
            assert!(matches!(
                decode_record(expected, &tampered),
                Err(CollectionDeltaError::Decode(
                    RecordDecodeError::Verification(_)
                ))
            ));
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(matches!(
            decode_record(expected, &trailing),
            Err(CollectionDeltaError::Decode(_))
        ));
        assert!(decode_record(expected, &bytes[..bytes.len() - 1]).is_err());
        assert!(decode_record(expected, &[99]).is_err());
    }

    #[test]
    fn trusted_local_index_and_outbound_encoding_do_not_reverify() {
        use triblespace_core::collection::CollectionStore;
        use triblespace_core::repo::pile::{Pile, PileRecordContent, PileRecords};

        let expected = collection(1);
        let record = records(expected)[2];
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut pile = Pile::open(file.path()).unwrap();
        pile.insert(record).unwrap();
        pile.close().unwrap();
        let physical = PileRecords::open(file.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let mut bytes = std::fs::read(file.path()).unwrap();
        bytes[physical.offset + 32 + record.to_bytes().len() - 2] ^= 1;
        std::fs::write(file.path(), bytes).unwrap();
        let physical = PileRecords::open(file.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let PileRecordContent::Collection { record: evidence } = physical.content else {
            panic!("native fixture is not a collection record");
        };
        assert!(evidence.verify_strict().is_err());
        let patch = canonical_records(expected, [evidence]).unwrap();
        let view = patch.derives().get(&evidence.fingerprint().raw()).unwrap();
        assert_eq!(view.body_bytes(), &evidence.to_bytes());
        assert_eq!(crate::walk::Value::Derive(view.clone()).bytes(expected).unwrap(), evidence.to_bytes());
        let outbound = encode_record(expected, evidence).unwrap();
        assert!(decode_record(expected, &outbound).is_err());
    }

    #[test]
    fn derives_roundtrip_before_their_input_record_or_proofs_are_present() {
        let signer = ed25519_dalek::SigningKey::from_bytes(&[43; 32]);
        let source = collection(44);
        let target = collection(45);
        let commit = CollectionCommit::sign(&signer, source, data(46), empty_metadata_handle());
        let derive = CollectionRecord::Derive(CollectionDerive::sign(
            &signer,
            target,
            triblespace_core::collection::SourceLocator::of(commit.data().raw),
            data(47),
        ));
        let bytes = encode_record(target, derive).unwrap();
        let decoded = decode_record(target, &bytes).unwrap();
        assert_eq!(decoded, derive);
        // The record names the input PAYLOAD and nothing that has to arrive
        // first. Which record produced that payload -- the commit here -- is
        // a relation a reader recovers by content, so the derive travels
        // alone and stays meaningful on the far side.
        assert_eq!(canonical_records(target, [decoded]).unwrap().len(), 1);
        let mut tampered = bytes;
        // Every field is in the signature transcript, not an unauthenticated
        // retrieval hint: flipping one bit of the output breaks the record.
        tampered[2 * 32] ^= 1;
        assert!(decode_record(target, &tampered).is_err());
    }

    #[test]
    fn noncanonical_merge_inputs_fail_before_admission() {
        let expected = collection(1);
        let merge = CollectionMerge::sign(
            &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
            expected,
            [2, 3, 5, 6, 7, 8, 9, 10].map(data),
            data(4),
        )
        .unwrap();
        let mut bytes = merge.to_bytes();
        // The inputs follow kind, collection, result and author.
        bytes[128..160].fill(9);
        bytes[160..192].fill(1);
        assert!(matches!(
            decode_record(expected, &bytes),
            Err(CollectionDeltaError::Decode(
                RecordDecodeError::NonCanonicalMergeInputs
            ))
        ));
    }

    #[test]
    fn relay_roundtrip_preserves_the_embedded_commit_author() {
        let expected = collection(1);
        let commit = records(expected)[0];
        let CollectionRecord::Commit(before) = commit else {
            unreachable!()
        };
        let after = decode_record(expected, &encode_record(expected, commit).unwrap()).unwrap();
        let CollectionRecord::Commit(after) = after else {
            unreachable!()
        };
        assert_eq!(after.public_key(), before.public_key());
        assert_eq!(after, before);
    }

    struct ExactSelectorStore {
        expected: CollectionHandle,
        selected: Vec<CollectionRecord>,
        global_enumerations: Cell<usize>,
        selections: Cell<usize>,
    }

    impl CollectionRead for ExactSelectorStore {
        type RecordsError = Infallible;
        type RecordIter<'a> = std::vec::IntoIter<Result<CollectionRecord, Infallible>>;

        fn records<'a>(&'a self) -> Result<Self::RecordIter<'a>, Self::RecordsError> {
            self.global_enumerations
                .set(self.global_enumerations.get() + 1);
            Ok(Vec::new().into_iter())
        }

        fn collections(&self) -> Result<Vec<CollectionHandle>, Self::RecordsError> {
            Ok(Vec::new())
        }

        fn select_records(
            &self,
            selectors: &BTreeSet<CollectionRecordSelector>,
        ) -> Result<Vec<CollectionRecord>, Self::RecordsError> {
            assert_eq!(
                selectors,
                &BTreeSet::from([CollectionRecordSelector::Foundations(self.expected)])
            );
            self.selections.set(self.selections.get() + 1);
            Ok(self.selected.clone())
        }
    }

    #[test]
    fn overlay_patch_uses_only_the_foundations_selector() {
        let expected = collection(1);
        let selected = foundations(expected).to_vec();
        let store = ExactSelectorStore {
            expected,
            selected: selected.clone(),
            global_enumerations: Cell::new(0),
            selections: Cell::new(0),
        };

        let overlay = collection_record_patch(&store, expected).unwrap();

        assert_eq!(overlay.len(), selected.len() as u64);
        assert!(
            selected
                .iter()
                .all(|record| { overlay.get(record.fingerprint()) == Some(*record) })
        );
        assert_eq!(store.selections.get(), 1);
        assert_eq!(store.global_enumerations.get(), 0);
    }

    #[test]
    fn update_keyed_foundations_is_incremental_and_preserves_prior_on_legacy_rebuild() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use triblespace_core::collection::{KeyedCommit, KeyedFoundation, RecordViewChanges};
        use triblespace_core::repo::{KeyedFoundationChanges, ObservedStore};
        use triblespace_core::signing::Signer;

        #[derive(Clone)]
        struct MockKeyedStore {
            expected: CollectionHandle,
            claims: Vec<KeyedFoundation>,
            legacy_rebuild: bool,
            next_changes: KeyedFoundationChanges,
            full_reads: Arc<AtomicUsize>,
            delta_reads: Arc<AtomicUsize>,
        }

        impl CollectionRead for MockKeyedStore {
            type RecordsError = Infallible;
            type RecordIter<'a> = std::vec::IntoIter<Result<CollectionRecord, Infallible>>;

            fn records<'a>(&'a self) -> Result<Self::RecordIter<'a>, Self::RecordsError> {
                Ok(Vec::new().into_iter())
            }

            fn collections(&self) -> Result<Vec<CollectionHandle>, Self::RecordsError> {
                Ok(vec![self.expected])
            }

            fn select_records(
                &self,
                _selectors: &BTreeSet<CollectionRecordSelector>,
            ) -> Result<Vec<CollectionRecord>, Self::RecordsError> {
                Ok(Vec::new())
            }

            fn select_record_view_changes(
                &self,
                _previous: &Self,
                _selectors: &BTreeSet<CollectionRecordSelector>,
            ) -> Result<RecordViewChanges, Self::RecordsError> {
                if self.legacy_rebuild {
                    Ok(RecordViewChanges::Rebuild)
                } else {
                    Ok(RecordViewChanges::Append(Vec::new()))
                }
            }
        }

        impl KeyedCommitRead for MockKeyedStore {
            type KeyedCommitsError = Infallible;

            fn keyed_foundations(
                &self,
                _collection: CollectionHandle,
            ) -> Result<Vec<KeyedFoundation>, Self::KeyedCommitsError> {
                self.full_reads.fetch_add(1, Ordering::Relaxed);
                Ok(self.claims.clone())
            }

            fn keyed_foundation_changes(
                &self,
                _previous: &Self,
                _collection: CollectionHandle,
            ) -> Result<KeyedFoundationChanges, Self::KeyedCommitsError> {
                self.delta_reads.fetch_add(1, Ordering::Relaxed);
                Ok(self.next_changes.clone())
            }

            fn keyed_foundation_collections(
                &self,
            ) -> Result<Vec<CollectionHandle>, Self::KeyedCommitsError> {
                Ok(vec![self.expected])
            }
        }

        let expected = collection(7);
        let wrong = collection(8);
        let signer = Signer::ml_dsa_44_from_seed(&[211; 32]).unwrap();
        let make = |c: CollectionHandle, b: u8| {
            let (commit, _, _) = KeyedCommit::sign(
                &signer,
                c,
                Inline::new([b; 32]),
                Inline::new([b.wrapping_add(1); 32]),
            )
            .unwrap();
            KeyedFoundation::Commit(commit)
        };
        let k1 = make(expected, 1);
        let k2 = make(expected, 2);
        let k3 = make(expected, 3);
        let k4 = make(expected, 4);
        let k5 = make(expected, 5);
        let k_wrong = make(wrong, 9);

        let full_reads = Arc::new(AtomicUsize::new(0));
        let delta_reads = Arc::new(AtomicUsize::new(0));
        let before = MockKeyedStore {
            expected,
            claims: vec![k1, k2],
            legacy_rebuild: false,
            next_changes: KeyedFoundationChanges::Append(Vec::new()),
            full_reads: full_reads.clone(),
            delta_reads: delta_reads.clone(),
        };
        let prior = collection_record_patch(&before, expected)
            .unwrap()
            .with_keyed_foundations(&before)
            .unwrap();
        assert_eq!(full_reads.swap(0, Ordering::Relaxed), 1);

        // 1. Legacy Rebuild returns an empty keyed tree, yet incremental keyed
        // Append([k3]) preserves prior {k1, k2} and adds k3 without calling
        // full keyed_foundations().
        let after_rebuild_legacy = MockKeyedStore {
            claims: vec![k1, k2, k3],
            legacy_rebuild: true,
            next_changes: KeyedFoundationChanges::Append(vec![k3]),
            ..before.clone()
        };
        let obs_after = ObservedStore::new(after_rebuild_legacy.clone());
        let obs_before = ObservedStore::new(before.clone());
        let step1 = update_collection_record_patch(&obs_after, &obs_before, &prior)
            .unwrap()
            .update_keyed_foundations(&obs_after, &obs_before, &prior)
            .unwrap();
        assert_eq!(full_reads.load(Ordering::Relaxed), 0);
        assert_eq!(delta_reads.swap(0, Ordering::Relaxed), 1);
        assert_eq!(step1.keyed().len(), 3);
        for k in [k1, k2, k3] {
            assert_eq!(step1.keyed().get(&k.fingerprint().raw()), Some(&k));
        }
        assert!(
            obs_after
                .dependencies()
                .records
                .contains(&CollectionRecordSelector::Foundations(expected))
        );

        // 2. Delta { added: [k4], removed: [k1] } removes k1 and adds k4 with 0 full reads.
        let after_delta = MockKeyedStore {
            claims: vec![k2, k3, k4],
            legacy_rebuild: false,
            next_changes: KeyedFoundationChanges::Delta {
                added: vec![k4],
                removed: vec![k1],
            },
            ..before.clone()
        };
        let step2 = update_collection_record_patch(&after_delta, &after_rebuild_legacy, &step1)
            .unwrap()
            .update_keyed_foundations(&after_delta, &after_rebuild_legacy, &step1)
            .unwrap();
        assert_eq!(full_reads.load(Ordering::Relaxed), 0);
        assert_eq!(delta_reads.swap(0, Ordering::Relaxed), 1);
        assert_eq!(step2.keyed().len(), 3);
        assert!(step2.keyed().get(&k1.fingerprint().raw()).is_none());
        for k in [k2, k3, k4] {
            assert_eq!(step2.keyed().get(&k.fingerprint().raw()), Some(&k));
        }

        // 3. KeyedFoundationChanges::Rebuild falls back to keyed_foundations()
        // and drops removed claims cleanly.
        let after_fallback = MockKeyedStore {
            claims: vec![k2, k5],
            legacy_rebuild: true,
            next_changes: KeyedFoundationChanges::Rebuild,
            ..before.clone()
        };
        let step3 = update_collection_record_patch(&after_fallback, &after_delta, &step2)
            .unwrap()
            .update_keyed_foundations(&after_fallback, &after_delta, &step2)
            .unwrap();
        assert_eq!(full_reads.swap(0, Ordering::Relaxed), 1);
        assert_eq!(delta_reads.swap(0, Ordering::Relaxed), 1);
        assert_eq!(step3.keyed().len(), 2);
        for k in [k2, k5] {
            assert_eq!(step3.keyed().get(&k.fingerprint().raw()), Some(&k));
        }

        // 4. WrongCollection in added is rejected.
        let bad = MockKeyedStore {
            next_changes: KeyedFoundationChanges::Append(vec![k_wrong]),
            ..before.clone()
        };
        assert!(matches!(
            step3.clone().update_keyed_foundations(&bad, &after_fallback, &step3),
            Err(CollectionRecordPatchError::Evidence(
                CollectionDeltaError::WrongCollection
            ))
        ));
    }

    #[test]
    fn legacy_authors_tracks_commits_and_derives_across_duplicates_and_deltas() {
        struct MockLegacyStore {
            expected: CollectionHandle,
            all: Vec<CollectionRecord>,
            changes: RecordViewChanges,
        }

        impl CollectionRead for MockLegacyStore {
            type RecordsError = Infallible;
            type RecordIter<'a> = std::vec::IntoIter<Result<CollectionRecord, Infallible>>;

            fn records<'a>(&'a self) -> Result<Self::RecordIter<'a>, Self::RecordsError> {
                Ok(self.all.clone().into_iter().map(Ok).collect::<Vec<_>>().into_iter())
            }

            fn collections(&self) -> Result<Vec<CollectionHandle>, Self::RecordsError> {
                Ok(vec![self.expected])
            }

            fn select_records(
                &self,
                _selectors: &BTreeSet<CollectionRecordSelector>,
            ) -> Result<Vec<CollectionRecord>, Self::RecordsError> {
                Ok(self.all.clone())
            }

            fn select_record_view_changes(
                &self,
                _previous: &Self,
                _selectors: &BTreeSet<CollectionRecordSelector>,
            ) -> Result<RecordViewChanges, Self::RecordsError> {
                Ok(self.changes.clone())
            }
        }

        let expected = collection(9);
        let author_a = SigningKey::from_bytes(&[11; 32]);
        let author_b = SigningKey::from_bytes(&[12; 32]);
        let author_c = SigningKey::from_bytes(&[13; 32]);
        let a_bytes = author_a.verifying_key().to_bytes();
        let b_bytes = author_b.verifying_key().to_bytes();
        let c_bytes = author_c.verifying_key().to_bytes();

        let c_a1 = CollectionRecord::Commit(CollectionCommit::sign(
            &author_a,
            expected,
            data(1),
            empty_metadata_handle(),
        ));
        let c_a2 = CollectionRecord::Commit(CollectionCommit::sign(
            &author_a,
            expected,
            data(2),
            empty_metadata_handle(),
        ));
        let d_b1 = CollectionRecord::Derive(CollectionDerive::sign(
            &author_b,
            expected,
            triblespace_core::collection::SourceLocator::of(data(3).raw),
            data(4),
        ));
        let c_c1 = CollectionRecord::Commit(CollectionCommit::sign(
            &author_c,
            expected,
            data(5),
            empty_metadata_handle(),
        ));

        let view = |r: &CollectionRecord| CollectionRecordView::from(r.clone());
        let authors_of = |p: &CollectionRecordPatch| -> BTreeSet<[u8; 32]> {
            p.legacy_authors().collect()
        };

        // Initial build with duplicates: author_a (2 unique commits) + author_b (1 derive).
        let s0 = MockLegacyStore {
            expected,
            all: vec![c_a1.clone(), c_a1.clone(), c_a2.clone(), d_b1.clone()],
            changes: RecordViewChanges::Rebuild,
        };
        let p0 = collection_record_patch(&s0, expected).unwrap();
        assert_eq!(authors_of(&p0), BTreeSet::from([a_bytes, b_bytes]));

        // Append with duplicate c_a1 (must not double-count!) + new c_c1.
        let s1 = MockLegacyStore {
            expected,
            all: vec![c_a1.clone(), c_a2.clone(), d_b1.clone(), c_c1.clone()],
            changes: RecordViewChanges::Append(vec![view(&c_a1), view(&c_c1), view(&c_c1)]),
        };
        let p1 = update_collection_record_patch(&s1, &s0, &p0).unwrap();
        assert_eq!(authors_of(&p1), BTreeSet::from([a_bytes, b_bytes, c_bytes]));

        // Delta removes one of author_a's two commits (a stays), removes author_b's sole
        // derive (b disappears), and ignores an absent record safely.
        let absent = CollectionRecord::Commit(CollectionCommit::sign(
            &author_b,
            expected,
            data(99),
            empty_metadata_handle(),
        ));
        let s2 = MockLegacyStore {
            expected,
            all: vec![c_a2.clone(), c_c1.clone()],
            changes: RecordViewChanges::Delta {
                added: vec![view(&c_a2)],
                removed: vec![view(&c_a1), view(&c_a1), view(&d_b1), view(&absent)],
            },
        };
        let p2 = update_collection_record_patch(&s2, &s1, &p1).unwrap();
        assert_eq!(authors_of(&p2), BTreeSet::from([a_bytes, c_bytes]));

        // Removing author_a's final commit drops author_a completely.
        let s3 = MockLegacyStore {
            expected,
            all: vec![c_c1.clone()],
            changes: RecordViewChanges::Delta {
                added: Vec::new(),
                removed: vec![view(&c_a2)],
            },
        };
        let p3 = update_collection_record_patch(&s3, &s2, &p2).unwrap();
        assert_eq!(authors_of(&p3), BTreeSet::from([c_bytes]));

        // Rebuild resets cleanly to exact current authors.
        let s4 = MockLegacyStore {
            expected,
            all: vec![d_b1.clone()],
            changes: RecordViewChanges::Rebuild,
        };
        let p4 = update_collection_record_patch(&s4, &s3, &p3).unwrap();
        assert_eq!(authors_of(&p4), BTreeSet::from([b_bytes]));
    }
}
