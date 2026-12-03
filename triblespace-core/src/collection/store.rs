//! Native storage for collection-calculus records.
//!
//! A collection store is a grow-only set of canonical records: a record's
//! exact bytes are its identity, and inserting one the store already holds
//! adds nothing. It deliberately exposes no mutable head, deletion, compare-and-swap, or
//! read-through-writer path. A [`CollectionRead`] implementation belongs to an
//! immutable store snapshot, while [`CollectionStore`] only admits new records.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::Debug;

use super::coverage::{Coverage, CoverageIndex};
use super::{CollectionData, CollectionHandle, CollectionRecord, CollectionRecordView};
use crate::inline::INLINE_LEN;
use crate::repo::DependencyKey;

/// One raw selection route into the grow-only collection-record set.
///
/// A batch of selectors is interpreted as set union. Exact operation lookup
/// deliberately names only the inputs: every distinct asserted result remains
/// visible to callers as conflicting evidence. Selection does not establish
/// authority, output residency, or the validity of an input witness closure.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CollectionRecordSelector {
    /// Select every record whose intrinsic collection is exactly `C`.
    ///
    /// This is the canonical construction route for one collection's sparse
    /// overlay inventory. It includes signed `COMMIT`, `MERGE`, `DERIVE`
    /// and `ATTACH` records without exposing or enumerating unrelated
    /// collections.
    Collection(CollectionHandle),
    /// Select every signed membership claim for one exact collection element.
    ///
    /// Several authors or metadata archives may attest the same data member;
    /// all of those claims remain provenance over one payload identity.
    CommitMember(CollectionHandle, CollectionData),
    /// Select every raw record producing one exact collection member.
    ///
    /// This matches `COMMIT.data`, `MERGE.result`, `DERIVE.output` and
    /// `ATTACH.attachment` at exactly `(C, H)`. Distinct producers and input
    /// witnesses remain distinct records; neither authority nor witness
    /// closure is evaluated here.
    ProducedMember(CollectionHandle, CollectionData),
    /// Select every `MERGE` asserted for one collection descriptor.
    MergeCollection(CollectionHandle),
    /// Select every `DERIVE` into one exact target descriptor.
    ///
    /// The source is not part of the selector: a target has one source, named
    /// by its descriptor, so selecting the target selects the mapping.
    DeriveTarget(CollectionHandle),
    /// Select the records that replicate for `C`: its `COMMIT`s and
    /// `DERIVE`s.
    ///
    /// A collection is a set of foundations. A `MERGE` is the signing host's
    /// own lattice node, never replicated, so it never matches. This is the
    /// selection sync exports and hydrates.
    Foundations(CollectionHandle),
}

/// Width of a selector's in-memory dependency key: a variant tag and up to two
/// 32-byte fields.
pub(crate) const SELECTOR_KEY_LEN: usize = 1 + 2 * INLINE_LEN;

/// A variant tag followed by the variant's fields at fixed offsets, zero-padded
/// to the widest variant. Distinct tags separate the variants, and within one
/// variant the fields are the raw inline bytes, so `from_key` inverts `to_key`.
/// Tags follow declaration order, so key order matches the derived `Ord`.
impl DependencyKey<SELECTOR_KEY_LEN> for CollectionRecordSelector {
    fn to_key(&self) -> [u8; SELECTOR_KEY_LEN] {
        use CollectionRecordSelector::*;
        let (tag, first, second) = match *self {
            Collection(c) => (0, c.raw, [0; INLINE_LEN]),
            CommitMember(c, h) => (1, c.raw, h.raw),
            ProducedMember(c, h) => (2, c.raw, h.raw),
            MergeCollection(c) => (3, c.raw, [0; INLINE_LEN]),
            DeriveTarget(c) => (4, c.raw, [0; INLINE_LEN]),
            Foundations(c) => (5, c.raw, [0; INLINE_LEN]),
        };
        let mut key = [0; SELECTOR_KEY_LEN];
        key[0] = tag;
        key[1..1 + INLINE_LEN].copy_from_slice(&first);
        key[1 + INLINE_LEN..].copy_from_slice(&second);
        key
    }

    fn from_key(key: &[u8; SELECTOR_KEY_LEN]) -> Self {
        use CollectionRecordSelector::*;
        let collection = CollectionHandle::new(key[1..1 + INLINE_LEN].try_into().unwrap());
        let data = || CollectionData::new(key[1 + INLINE_LEN..].try_into().unwrap());
        match key[0] {
            0 => Collection(collection),
            1 => CommitMember(collection, data()),
            2 => ProducedMember(collection, data()),
            3 => MergeCollection(collection),
            4 => DeriveTarget(collection),
            5 => Foundations(collection),
            tag => unreachable!("selector key tag {tag} was not produced by to_key"),
        }
    }
}

pub(crate) fn selectors_match_record(
    selectors: &BTreeSet<CollectionRecordSelector>,
    record: CollectionRecord,
) -> bool {
    let collection = record.collection();
    if selectors.contains(&CollectionRecordSelector::Collection(collection)) {
        return true;
    }
    // Named positively: a record kind added later replicates only once it
    // is listed here.
    if matches!(
        record,
        CollectionRecord::Commit(_) | CollectionRecord::Derive(_)
    ) && selectors.contains(&CollectionRecordSelector::Foundations(collection))
    {
        return true;
    }
    let output = match record {
        CollectionRecord::Commit(commit) => commit.data(),
        CollectionRecord::Merge(merge) => merge.result(),
        CollectionRecord::Derive(derive) => derive.output(),
        CollectionRecord::Attach(map) => map.attachment(),
    };
    if selectors.contains(&CollectionRecordSelector::ProducedMember(
        collection, output,
    )) {
        return true;
    }
    let matches_fields = match record {
        CollectionRecord::Commit(commit) => selectors.contains(
            &CollectionRecordSelector::CommitMember(commit.collection(), commit.data()),
        ),
        CollectionRecord::Merge(merge) => selectors.contains(
            &CollectionRecordSelector::MergeCollection(merge.collection()),
        ),
        CollectionRecord::Derive(derive) => {
            selectors.contains(&CollectionRecordSelector::DeriveTarget(derive.collection()))
        }
        // An ATTACH is selected by its collection or by its attachment only.
        CollectionRecord::Attach(_) => false,
    };
    matches_fields
}

/// Immutable read surface for canonical collection-calculus records.
///
/// Implementations enumerate one coherent store snapshot in a deterministic
/// order of their own. Mutation lives on [`CollectionStore`], so admission and
/// physical-cover resolution cannot accidentally observe different prefixes.
/// Signatures are trusted here: foreign dense records are checked at ingress,
/// and local constructors sign their own records. Opening or concatenating a
/// raw pile is an explicit trust decision; audit unfamiliar piles before using
/// them as trusted storage. This contract does not grant WRITE authority,
/// which is evaluated against each snapshot's policy and proofs. Equation
/// witnesses are references to other records, not ingress prerequisites:
/// a record may be persisted before its witnesses or WRITE proofs arrive.
pub trait CollectionRead {
    /// Failure while enumerating stored records.
    type RecordsError: Error + Debug + Send + Sync + 'static;
    /// Borrowing iterator over one deterministic view of known records.
    type RecordIter<'a>: Iterator<Item = Result<CollectionRecord, Self::RecordsError>>
    where
        Self: 'a;

    /// Enumerate the known record bag in a deterministic backend order for
    /// this snapshot. Equal canonical records may occur more than once.
    /// Consumers that need a set must fold idempotently or deduplicate there.
    /// Order and multiplicity need not agree between independently built stores.
    fn records<'a>(&'a self) -> Result<Self::RecordIter<'a>, Self::RecordsError>;

    /// Every collection at least one known record names, each once, in
    /// ascending handle order.
    ///
    /// A store that indexes its records by collection answers from that
    /// index's first segment; nothing enumerates records to find out. There
    /// is no default: a reader that could only walk should say so in its own
    /// implementation, where the cost is visible.
    fn collections(&self) -> Result<Vec<CollectionHandle>, Self::RecordsError>;

    /// Select one deterministic union of raw record routes.
    ///
    /// The default implementation performs exactly one ordinary enumeration
    /// and filters it. Backends with primary or secondary indexes may override
    /// this method without changing the bag contract. Each selected occurrence
    /// is returned once even if several routes match it; equal records at
    /// different occurrences remain repeated, in the backend's order. An empty
    /// union returns immediately without asking the backend for a view.
    fn select_records(
        &self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<Vec<CollectionRecord>, Self::RecordsError> {
        if selectors.is_empty() {
            return Ok(Vec::new());
        }
        let records = self.records()?;
        let mut selected = Vec::new();
        for record in records {
            let record = record?;
            if selectors_match_record(selectors, record) {
                selected.push(record);
            }
        }
        Ok(selected)
    }

    /// Selected immutable canonical bodies, with the same semantics and order
    /// as `select_records`. The generic path owns encoded bodies; native stores
    /// may retain borrowed body storage instead, without changing admission.
    fn select_record_views(
        &self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<Vec<CollectionRecordView>, Self::RecordsError> {
        if selectors.is_empty() { return Ok(Vec::new()); }
        Ok(self.select_records(selectors)?.into_iter().map(Into::into).collect())
    }

    /// Advance a consumer's selected semantic set from this record bag.
    /// The result distinguishes repeated append evidence, an exact semantic
    /// delta, and replacement that requires rebuilding from the current view.
    /// The default preserves the backend's exact selected-delta algorithm.
    fn select_record_view_changes(
        &self,
        previous: &Self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<RecordViewChanges, Self::RecordsError> {
        if selectors.is_empty() { return Ok(RecordViewChanges::Append(Vec::new())); }
        let (added, removed) = self.select_record_changes(previous, selectors)?;
        Ok(RecordViewChanges::Delta {
            added: added.into_iter().map(Into::into).collect(),
            removed: removed.into_iter().map(Into::into).collect(),
        })
    }

    /// Canonical records added and removed between two immutable observations
    /// of exactly these routes, returned as `(added, removed)`.
    ///
    /// This is a semantic set difference, not a difference of physical frame
    /// locations. Removing one duplicate occurrence must not remove a record
    /// still present in the current view. The snapshots need not be ordered,
    /// related, or grow-only relative to each other. Indexed backends override
    /// this selected-read boundary with persistent native index differences;
    /// the fallback explicitly selects both sides and compares their records.
    fn select_record_changes(
        &self,
        previous: &Self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<(Vec<CollectionRecord>, Vec<CollectionRecord>), Self::RecordsError> {
        selected_record_changes(self, previous, selectors)
    }
}

/// Selected evidence for advancing a semantic record set between snapshots.
#[derive(Clone, Debug)]
pub enum RecordViewChanges {
    /// Append-only evidence. Bodies may repeat records already in the consumer
    /// or elsewhere in this batch; apply them idempotently. Nothing is removed.
    Append(Vec<CollectionRecordView>),
    /// Exact semantic additions and removals, independent of physical copies.
    Delta {
        added: Vec<CollectionRecordView>,
        removed: Vec<CollectionRecordView>,
    },
    /// Occurrence coordinates are incomparable or the source is not an append
    /// of the previous observation. Rebuild from the current selected bag;
    /// physical removals are not semantic removals.
    Rebuild,
}

pub(crate) fn selected_record_changes<R: CollectionRead + ?Sized>(
    current: &R,
    previous: &R,
    selectors: &BTreeSet<CollectionRecordSelector>,
) -> Result<(Vec<CollectionRecord>, Vec<CollectionRecord>), R::RecordsError> {
    if selectors.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let current: BTreeSet<_> = current.select_records(selectors)?.into_iter().collect();
    let previous: BTreeSet<_> = previous.select_records(selectors)?.into_iter().collect();
    Ok((
        current.difference(&previous).copied().collect(),
        previous.difference(&current).copied().collect(),
    ))
}

/// Downward coverage for every lattice node this store has admitted.
///
/// Deliberately not a method of [`CollectionRead`], and deliberately without
/// a default. A store that maintains the index -- a pile during replay, a
/// [`crate::repo::memoryrepo::MemoryRepo`] across inserts -- hands out its
/// published root, a constant-time clone. A wrapper delegates. A reader that
/// can do neither says so by not implementing this, and then cannot be passed
/// where coverage is needed: a compile error, where the alternative was a
/// default that refolded every record with an admission query for each one
/// the store did not admit -- found doing exactly that, silently, in four
/// wrappers that had simply never overridden it.
///
/// `lineage` names every collection whose rows the caller may consult -- the
/// target and each of its sources down to the foundation. The index itself
/// is snapshot-wide and no implementor needs to narrow what it hands back,
/// but a reader that TRACKS what was read does need it: the fold only
/// propagates along a lineage, so a row under one can change only when a
/// record arrives in one of these collections. Without the parameter the
/// honest read set of a coverage read is every record in the store, which
/// makes every observation wake on every arrival.
pub trait CoverageRead: CollectionRead {
    /// The settled index itself, a constant-time clone.
    ///
    /// This is what a reader that composes on top of another needs: an
    /// operation frontier clones its control's index, parks the records it
    /// authored, and settles -- the same fold the control ran, continued for
    /// a few records, instead of restarted for all of them.
    fn index(
        &self,
        lineage: &BTreeSet<CollectionHandle>,
    ) -> Result<CoverageIndex, Self::RecordsError>;

    /// The published half of [`Self::index`]: what a reader that only asks
    /// questions needs. Exact and constant-time by construction, so it may be
    /// provided; the trait's refusal is of defaults that would refold.
    fn coverage(
        &self,
        lineage: &BTreeSet<CollectionHandle>,
    ) -> Result<Coverage, Self::RecordsError> {
        Ok(self.index(lineage)?.published().clone())
    }
}

impl<R: CoverageRead> CoverageRead for &R {
    fn index(
        &self,
        lineage: &BTreeSet<CollectionHandle>,
    ) -> Result<CoverageIndex, Self::RecordsError> {
        (**self).index(lineage)
    }

    fn coverage(
        &self,
        lineage: &BTreeSet<CollectionHandle>,
    ) -> Result<Coverage, Self::RecordsError> {
        (**self).coverage(lineage)
    }
}

impl<R> CollectionRead for &R
where
    R: CollectionRead + ?Sized,
{
    type RecordsError = R::RecordsError;
    type RecordIter<'a>
        = R::RecordIter<'a>
    where
        Self: 'a;

    fn records<'a>(&'a self) -> Result<Self::RecordIter<'a>, Self::RecordsError> {
        (**self).records()
    }

    fn collections(&self) -> Result<Vec<CollectionHandle>, Self::RecordsError> {
        (**self).collections()
    }

    fn select_records(
        &self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<Vec<CollectionRecord>, Self::RecordsError> {
        (**self).select_records(selectors)
    }

    fn select_record_views(
        &self, selectors: &std::collections::BTreeSet<crate::collection::CollectionRecordSelector>,
    ) -> Result<Vec<crate::collection::CollectionRecordView>, Self::RecordsError> {
        (**self).select_record_views(selectors)
    }

    fn select_record_view_changes(
        &self, previous: &Self,
        selectors: &std::collections::BTreeSet<crate::collection::CollectionRecordSelector>,
    ) -> Result<crate::collection::RecordViewChanges, Self::RecordsError> {
        (**self).select_record_view_changes(*previous, selectors)
    }

    fn select_record_changes(
        &self,
        previous: &Self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<(Vec<CollectionRecord>, Vec<CollectionRecord>), Self::RecordsError> {
        (**self).select_record_changes(*previous, selectors)
    }
}

/// The distinct collections a set of records names, in ascending handle
/// order: what [`CollectionRead::collections`] answers for a reader that holds
/// its records in memory rather than under an index.
pub fn distinct_collections(
    records: impl IntoIterator<Item = CollectionRecord>,
) -> Vec<CollectionHandle> {
    records
        .into_iter()
        .map(|record| record.collection())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Grow-only write surface for canonical collection-calculus records.
///
/// Inserting the same canonical record more than once is an idempotent
/// success. Records are never replaced through this interface. Read access is
/// deliberately obtained from the store's immutable snapshot instead.
pub trait CollectionStore {
    /// Failure while admitting one canonical record.
    type InsertError: Error + Debug + Send + Sync + 'static;

    /// Insert one canonical record.
    ///
    /// Re-inserting a record with the same canonical bytes is success and does not
    /// add another logical set member.
    ///
    /// This is the trusted typed boundary, not a foreign-byte decoder. The
    /// public dense record decoder verifies signatures before returning a
    /// value; local signing constructs one directly. Backends and transparent
    /// adapters must not repeat that cryptographic work. No capability proof
    /// is required for insertion: a signed record can arrive before the proof
    /// that later authorizes its producer.
    fn insert(&mut self, record: CollectionRecord) -> Result<(), Self::InsertError>;
}

impl<S> CollectionStore for &mut S
where
    S: CollectionStore + ?Sized,
{
    type InsertError = S::InsertError;

    fn insert(&mut self, record: CollectionRecord) -> Result<(), Self::InsertError> {
        (**self).insert(record)
    }
}

#[cfg(test)]
mod tests {
    // Canonical but deliberately uninserted COMMIT witnesses keep these
    // physical-storage fixtures independent of ancestor arrival order.
    /// A merge or derive names its input PAYLOAD. This used to wrap it
    /// beside a fingerprint citing a record that produced it; nothing
    /// cites anything now, so it is just the payload.
    use std::cell::Cell;
    use std::convert::Infallible;

    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::collection::{
        empty_metadata_handle, CollectionCommit, CollectionData, CollectionDerive, CollectionMerge,
    };
    use crate::inline::Inline;

    fn collection(byte: u8) -> CollectionHandle {
        Inline::new([byte; 32])
    }

    fn data(byte: u8) -> CollectionData {
        Inline::new([byte; 32])
    }

    fn fixture() -> Vec<CollectionRecord> {
        let source = collection(1);
        let target = collection(2);
        let other = collection(3);
        let input = data(10);
        let mut records = vec![
            CollectionRecord::Commit(CollectionCommit::sign(
                &SigningKey::from_bytes(&[7; 32]),
                source,
                data(4),
                empty_metadata_handle(),
            )),
            CollectionRecord::Merge(
                CollectionMerge::sign(
                    &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
                    source,
                    [4, 5, 8, 9, 10, 11, 12, 13].map(data),
                    data(6),
                )
                .unwrap(),
            ),
            CollectionRecord::Merge(
                CollectionMerge::sign(
                    &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
                    other,
                    [4, 5, 8, 9, 10, 11, 12, 13].map(data),
                    data(7),
                )
                .unwrap(),
            ),
            CollectionRecord::Derive(CollectionDerive::sign(
                &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
                target,
                crate::collection::SourceLocator::of(input.raw),
                data(11),
            )),
            CollectionRecord::Derive(CollectionDerive::sign(
                &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
                target,
                crate::collection::SourceLocator::of(input.raw),
                data(12),
            )),
            CollectionRecord::Derive(CollectionDerive::sign(
                &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
                target,
                crate::collection::SourceLocator::of(data(13).raw),
                data(14),
            )),
            CollectionRecord::Derive(CollectionDerive::sign(
                &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
                other,
                crate::collection::SourceLocator::of(input.raw),
                data(15),
            )),
        ];
        records.sort_unstable_by_key(CollectionRecord::fingerprint);
        records
    }

    #[derive(Default)]
    struct FallbackStore {
        records: Vec<CollectionRecord>,
        enumerations: Cell<usize>,
    }

    impl CollectionRead for FallbackStore {
        type RecordsError = Infallible;
        type RecordIter<'a> = std::vec::IntoIter<Result<CollectionRecord, Infallible>>;

        fn records<'a>(&'a self) -> Result<Self::RecordIter<'a>, Self::RecordsError> {
            self.enumerations.set(self.enumerations.get() + 1);
            Ok(self
                .records
                .iter()
                .copied()
                .map(Ok)
                .collect::<Vec<_>>()
                .into_iter())
        }

        fn collections(&self) -> Result<Vec<CollectionHandle>, Self::RecordsError> {
            Ok(distinct_collections(self.records.iter().copied()))
        }
    }

    impl CollectionStore for FallbackStore {
        type InsertError = Infallible;

        fn insert(&mut self, record: CollectionRecord) -> Result<(), Self::InsertError> {
            self.records.push(record);
            self.records
                .sort_unstable_by_key(CollectionRecord::fingerprint);
            self.records.dedup_by_key(|record| record.fingerprint());
            Ok(())
        }
    }

    #[test]
    fn field_selectors_do_not_recompute_record_fingerprints() {
        use crate::collection::records::FINGERPRINT_CALLS;

        let records = fixture();
        let selectors = [
            CollectionRecordSelector::Collection(collection(1)),
            CollectionRecordSelector::Collection(collection(99)),
            CollectionRecordSelector::CommitMember(collection(1), data(4)),
            CollectionRecordSelector::ProducedMember(collection(2), data(11)),
            CollectionRecordSelector::MergeCollection(collection(1)),
            CollectionRecordSelector::DeriveTarget(collection(2)),
        ];
        let before = FINGERPRINT_CALLS.get();
        for selector in selectors {
            for &record in &records {
                selectors_match_record(&BTreeSet::from([selector]), record);
            }
        }
        for &record in &records {
            assert!(!selectors_match_record(&BTreeSet::new(), record));
        }
        assert_eq!(FINGERPRINT_CALLS.get() - before, 0);
    }

    #[test]
    fn default_relationship_selection_does_not_require_present_witnesses() {
        let records = fixture();
        let store = FallbackStore {
            records: records.clone(),
            ..FallbackStore::default()
        };
        let selectors = BTreeSet::from([
            CollectionRecordSelector::ProducedMember(collection(1), data(4)),
            CollectionRecordSelector::ProducedMember(collection(1), data(6)),
            CollectionRecordSelector::ProducedMember(collection(2), data(11)),
        ]);
        let selected = store.select_records(&selectors).unwrap();
        assert_eq!(store.enumerations.get(), 1);
        let expected: Vec<_> = records
            .into_iter()
            .filter(|record| match record {
                CollectionRecord::Commit(commit) => {
                    commit.collection() == collection(1) && commit.data() == data(4)
                }
                CollectionRecord::Merge(merge) => {
                    merge.collection() == collection(1) && merge.result() == data(6)
                }
                // Selected as the producer of (collection(2), data(11)),
                // which is what the removed citation selector was standing in
                // for here.
                CollectionRecord::Derive(derive) => {
                    derive.collection() == collection(2) && derive.output() == data(11)
                }
                CollectionRecord::Attach(_) => false,
            })
            .collect();
        assert_eq!(selected, expected);
        assert!(selected
            .windows(2)
            .all(|pair| pair[0].fingerprint() < pair[1].fingerprint()));
    }

    #[test]
    fn default_pair_selection_includes_all_inputs_and_excludes_other_pairs() {
        let records = fixture();
        let target = collection(2);
        let pair = [CollectionRecordSelector::DeriveTarget(target)]
            .into_iter()
            .collect();
        let store = FallbackStore {
            records,
            ..FallbackStore::default()
        };

        let selected = store.select_records(&pair).unwrap();

        assert_eq!(selected.len(), 3);
        assert!(selected.iter().all(|record| match record {
            CollectionRecord::Derive(derive) => derive.collection() == target,
            _ => false,
        }));
    }

    #[test]
    fn exact_collection_selection_includes_every_record_kind_and_no_other_collection() {
        let expected = collection(1);
        let other = collection(2);
        let author = SigningKey::from_bytes(&[9; 32]);
        let mut records = vec![
            CollectionRecord::Commit(CollectionCommit::sign(
                &author,
                expected,
                data(1),
                empty_metadata_handle(),
            )),
            CollectionRecord::Merge(
                CollectionMerge::sign(
                    &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
                    expected,
                    [1, 2, 5, 6, 7, 8, 9, 10].map(data),
                    data(3),
                )
                .unwrap(),
            ),
            CollectionRecord::Derive(CollectionDerive::sign(
                &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
                expected,
                crate::collection::SourceLocator::of(data(3).raw),
                data(4),
            )),
            CollectionRecord::Commit(CollectionCommit::sign(
                &author,
                other,
                data(1),
                empty_metadata_handle(),
            )),
            CollectionRecord::Merge(
                CollectionMerge::sign(
                    &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
                    other,
                    [1, 2, 5, 6, 7, 8, 9, 10].map(data),
                    data(3),
                )
                .unwrap(),
            ),
            CollectionRecord::Derive(CollectionDerive::sign(
                &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
                other,
                crate::collection::SourceLocator::of(data(3).raw),
                data(4),
            )),
        ];
        records.sort_unstable_by_key(CollectionRecord::fingerprint);
        let store = FallbackStore {
            records,
            ..FallbackStore::default()
        };
        let selectors = BTreeSet::from([CollectionRecordSelector::Collection(expected)]);

        let selected = store.select_records(&selectors).unwrap();

        assert_eq!(selected.len(), 3);
        assert!(selected
            .iter()
            .any(|record| matches!(record, CollectionRecord::Commit(_))));
        assert!(selected
            .iter()
            .any(|record| matches!(record, CollectionRecord::Merge(_))));
        assert!(selected
            .iter()
            .any(|record| matches!(record, CollectionRecord::Derive(_))));
        assert!(selected
            .iter()
            .all(|record| record.collection() == expected));
        assert_eq!(store.enumerations.get(), 1);
    }

    #[test]
    fn empty_selection_returns_without_enumeration() {
        let store = FallbackStore {
            records: fixture(),
            ..FallbackStore::default()
        };

        assert!(store.select_records(&BTreeSet::new()).unwrap().is_empty());
        assert_eq!(store.enumerations.get(), 0);
    }

    #[derive(Default)]
    struct OverrideStore {
        records_calls: Cell<usize>,
        selection_calls: Cell<usize>,
    }

    impl CollectionRead for OverrideStore {
        type RecordsError = Infallible;
        type RecordIter<'a> = std::vec::IntoIter<Result<CollectionRecord, Infallible>>;

        fn records<'a>(&'a self) -> Result<Self::RecordIter<'a>, Self::RecordsError> {
            self.records_calls.set(self.records_calls.get() + 1);
            Ok(Vec::new().into_iter())
        }

        fn collections(&self) -> Result<Vec<CollectionHandle>, Self::RecordsError> {
            Ok(Vec::new())
        }

        fn select_records(
            &self,
            _selectors: &BTreeSet<CollectionRecordSelector>,
        ) -> Result<Vec<CollectionRecord>, Self::RecordsError> {
            self.selection_calls.set(self.selection_calls.get() + 1);
            Ok(Vec::new())
        }
    }

    impl CollectionStore for OverrideStore {
        type InsertError = Infallible;

        fn insert(&mut self, _record: CollectionRecord) -> Result<(), Self::InsertError> {
            Ok(())
        }
    }

    #[test]
    fn shared_reference_forwards_selection_override() {
        let store = OverrideStore::default();
        let borrowed = &store;
        let selectors = [CollectionRecordSelector::Collection(collection(1))]
            .into_iter()
            .collect();
        CollectionRead::select_records(&borrowed, &selectors).unwrap();
        assert_eq!(store.selection_calls.get(), 1);
        assert_eq!(store.records_calls.get(), 0);
    }
}
