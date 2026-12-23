//! The coverage index over any store, fed by the difference between
//! consecutive snapshots.
//!
//! Every store used to keep this index itself: a pile parked each record as
//! replay decoded it, noted each blob and proof as an arrival, and settled the
//! backlog at the end of a refresh; a memory repo did the same on insert, put
//! and proof, and settled when a snapshot was taken; a hybrid could do neither
//! and refolded on every read. The bookkeeping was the same in each place and
//! belonged to none of them. Here it is written once, over the one thing every
//! store can do: say what its snapshot holds that the previous one did not.
//!
//! No write is intercepted. Writes reach the inner store directly, and the
//! index catches up when a snapshot is taken -- the moment a reader could
//! first observe them. Order within one catch-up does not matter: a record
//! parked in this pass is decided against the snapshot it came from, where its
//! descriptor is already resident if it arrived in the same pass; the arrivals
//! list only wakes records an *earlier* pass parked.
//!
//! A store is opened as a host or without one ([`Covered::with_host`]). The
//! host is the one key whose MERGEs the fold believes; it is fixed for the
//! store's life because every snapshot and reader shares the index it seeds.
//! A store without a host believes no MERGE, which is always correct and only
//! wider: every believed foundation is its own frontier node.
//!
//! Beside the coverage index, and under its own lock, sits the held-blob
//! index of the collections a sync host tracks ([`super::held`]). It is fed
//! by the same snapshot difference, and a store that tracks nothing pays
//! nothing for it.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::Mutex;

use ed25519_dalek::VerifyingKey;

use crate::blob::encodings::UnknownBlob;
use crate::blob::{BlobEncoding, IntoBlob, TryFromBlob};
use crate::capability::keyed::KeyedCapabilityProof;
use crate::capability::{CapabilityProof, CapabilityProofId, CapabilityResource};
use crate::inline::encodings::hash::Handle;
use crate::inline::{Inline, InlineEncoding};
use crate::patch::{Entry, IdentitySchema, PATCH};
use crate::repo::async_store::AsyncBlobStoreAcquire;
use crate::repo::{
    BlobChildren, BlobInfo, BlobMetadata, BlobStoreGet, BlobStoreKeep, BlobStoreList,
    BlobStoreMeta, BlobStorePut, CapabilityProofRead, CapabilityProofStore, KeyedProofRead,
    KeyedProofStore, PinSnapshot, PinSnapshotSource, SnapshotSource, SnapshotStep, StorageClose,
    StorageFlush, StoreChanges, StoreDependencies, StoreSnapshot, WantRead, WantRequest, WantStore,
};
use crate::signing::SigningPublicKey;

use super::coverage::{Coverage, CoverageIndex, RecordAdmission, SourceResolution, StoreWriters};
use super::held::{HeldBlobs, HeldIndex, HeldRead, HeldSource, HeldStore, HeldView, HeldWork};
use super::{
    CollectionHandle, CollectionRead, CollectionRecord, CollectionRecordSelector, CollectionStore,
    CoverageRead, KeyedAttach, KeyedFoundation, KeyedMerge,
};

/// Exact keyed claims, proof candidates, keyed ATTACH records and local keyed
/// MERGE records for a collection in one observation.
pub type KeyedReplayEvidence = (
    Vec<KeyedFoundation>,
    Vec<KeyedCapabilityProof>,
    Vec<KeyedAttach>,
    Vec<KeyedMerge>,
);

/// Keyed claims and proof candidates for held-set seeding (omitting host-local
/// keyed ATTACH and MERGE records, which seed nothing).
pub type KeyedSeedEvidence = (Vec<KeyedFoundation>, Vec<KeyedCapabilityProof>);

/// What a snapshot exposes so the index can be fed by difference.
pub trait RecordDelta: CollectionRead {
    /// Offer every collection record `self` holds that `since` did not -- all
    /// of them for `None` -- in a deterministic order. Consumers must fold
    /// idempotently: an occurrence-backed backend may also offer repeated
    /// evidence after a physical append. This is an incremental fold feed,
    /// not the exact semantic set difference of `CollectionRead`.
    /// Shared persistent subtrees are skipped where available. Independent
    /// snapshots without comparable occurrence identities may offer the whole
    /// current bag instead. This feed does not describe semantic removals.
    fn for_each_record_since(&self, since: Option<&Self>, each: &mut dyn FnMut(&CollectionRecord));

    /// Keyed resources whose coverage or held-inventory inputs changed, or
    /// all keyed resources when there is no previous observation. Includes
    /// resources with proofs but no COMMIT yet and changes in blob residency.
    fn keyed_replay_collections(&self, _before: Option<&Self>) -> Vec<CollectionHandle> {
        Vec::new()
    }

    /// Keyed resources whose keyed records -- COMMIT, proof or ATTACH frames
    /// -- differ from `before`'s, ignoring blob residency. `None` when the
    /// backend cannot say exactly, or when `self` and `before` are not
    /// observations of one append-only source: the coverage memo then
    /// redecides every keyed resource [`Self::keyed_replay_collections`]
    /// names and verifies every signature again.
    ///
    /// Unlike `keyed_replay_collections` this says nothing about blobs: the
    /// caller wakes a resource on a blob only when one of its decisions named
    /// that blob as missing. Only an occurrence-indexed backend implements it;
    /// the pile does. A memory repo, a hybrid store and any wrapper that does
    /// not forward it stay conservative.
    fn keyed_record_collections(&self, _before: &Self) -> Option<Vec<CollectionHandle>> {
        None
    }

    /// Keyed resources whose seed-bearing records -- COMMIT, DERIVE or proof
    /// frames, excluding host-local ATTACH and MERGE frames -- differ from
    /// `before`'s, ignoring blob residency. Defaults to
    /// [`Self::keyed_record_collections`].
    fn keyed_seed_record_collections(&self, before: &Self) -> Option<Vec<CollectionHandle>> {
        self.keyed_record_collections(before)
    }

    /// Scoped claims and proofs for successor WRITE decisions and held
    /// inventory. Proofs can precede every claim. Backends without keyed
    /// evidence have nothing to offer.
    fn keyed_replay_evidence(
        &self,
        _collection: CollectionHandle,
    ) -> Result<KeyedReplayEvidence, Self::RecordsError> {
        Ok(Default::default())
    }

    /// Keyed foundation claims and capability proofs for `collection`, omitting
    /// local ATTACH and MERGE records. Defaults to [`Self::keyed_replay_evidence`].
    fn keyed_seed_evidence(
        &self,
        collection: CollectionHandle,
    ) -> Result<KeyedSeedEvidence, Self::RecordsError> {
        let (claims, proofs, _, _) = self.keyed_replay_evidence(collection)?;
        Ok((claims, proofs))
    }

    /// Keyed records appended to `collection` since `before` when `self` is an
    /// append-only successor of `before` on the same origin. `None` falls back
    /// to [`Self::keyed_replay_evidence`].
    fn keyed_replay_delta(
        &self,
        _before: &Self,
        _collection: CollectionHandle,
    ) -> Option<Result<KeyedReplayEvidence, Self::RecordsError>> {
        None
    }

    /// Keyed foundation claims and capability proofs appended to `collection`
    /// since `before`, omitting local ATTACH and MERGE records. Defaults to
    /// [`Self::keyed_replay_delta`].
    fn keyed_seed_delta(
        &self,
        before: &Self,
        collection: CollectionHandle,
    ) -> Option<Result<KeyedSeedEvidence, Self::RecordsError>> {
        self.keyed_replay_delta(before, collection)
            .map(|res| res.map(|(claims, proofs, _, _)| (claims, proofs)))
    }

    /// Resident keyed capability proofs for `collection` alone, when the store
    /// can read them without decoding every keyed claim. `None` falls back to
    /// [`Self::keyed_replay_evidence`].
    fn keyed_proofs_for(
        &self,
        _collection: CollectionHandle,
    ) -> Option<Result<Vec<KeyedCapabilityProof>, Self::RecordsError>> {
        None
    }

    /// Blob handles that gained a new physical occurrence since `before`,
    /// including duplicate occurrences repairing a corrupt earlier copy, when
    /// the store tracks append-only blob deltas. `None` falls back to checking
    /// each awaited blob through [`StoreSnapshot::changes_for`].
    fn changed_blob_handles(&self, _before: &Self) -> Option<Vec<[u8; 32]>> {
        None
    }

    /// Whether legacy (Ed25519) capability proofs changed since `before`,
    /// separate from keyed ML-DSA-44 proofs reported per collection by
    /// [`Self::keyed_seed_record_collections`]. `None` falls back to
    /// [`StoreChanges::CAPABILITY_PROOFS`].
    fn legacy_proofs_changed(&self, _before: &Self) -> Option<bool> {
        None
    }

    /// Whether any keyed frame (COMMIT, DERIVE, ATTACH, MERGE, or proof) of
    /// `collection` differs from `before`, in O(1) per queried collection
    /// without enumerating every collection in the store. `None` falls back to
    /// [`Self::keyed_record_collections`].
    fn keyed_collection_records_changed(
        &self,
        _before: &Self,
        _collection: CollectionHandle,
    ) -> Option<bool> {
        None
    }

    /// Whether every blob handle resident in `before` is guaranteed still
    /// resident in `self` (for example, an append-only pile prefix in the same
    /// reader lineage). Returning `true` lets callers skip reverse
    /// `before.blobs_diff(self)` scans that only check for removed blobs.
    /// Defaults to `false`.
    fn blobs_monotone_since(&self, _before: &Self) -> bool {
        false
    }
}

/// A store whose snapshots carry the coverage index, maintained here.
///
/// Every trait the inner store implements is forwarded unchanged, and its
/// inherent methods are reachable through `Deref`; only [`SnapshotSource`] is
/// this type's own, so that the index catches up exactly when a snapshot is
/// taken.
pub struct Covered<S: SnapshotSource> {
    inner: S,
    /// The key whose MERGEs this store's fold believes, constant for the
    /// store's life. It seeds the first memo's index, and every later memo
    /// and every operation clones that index, so the key rides along
    /// without anyone passing it again. `None` believes no MERGE.
    host: Option<VerifyingKey>,
    /// The typed key handle whose keyed ATTACH records this store's fold
    /// believes after verifying them, constant for the store's life and
    /// carried the same way as `host`. `None` believes no keyed ATTACH.
    keyed_host: Option<Inline<Handle<SigningPublicKey>>>,
    /// The last snapshot handed out and the memo it settles into, so the
    /// next snapshot starts from what readers have already decided and pays
    /// only for what arrived since, and only for lineages someone reads.
    last: Option<(S::Snapshot, std::sync::Arc<std::sync::Mutex<Memo>>)>,
    /// The held-blob index, outside the coverage memo and behind its own
    /// lock, so a scan never stalls a coverage read.
    held: std::sync::Arc<HeldIndex<S::Snapshot>>,
    locators: std::sync::Arc<crate::blob::locator::LocatorCache<S::Snapshot>>,
}

/// What a snapshot has decided so far: the index, and the collections whose
/// records have all been offered to it -- for those, a later snapshot needs
/// only the records that arrived since; for the rest, the first reader that
/// asks selects them wholesale from the store's own by-collection index.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Memo {
    index: CoverageIndex,
    settled: PATCH<32, IdentitySchema>,
    keyed_settled: PATCH<32, IdentitySchema>,
    /// Fingerprints of keyed records whose signatures this memo's lineage
    /// verified: keyed ATTACH records, and keyed foundations whose key is
    /// ML-DSA-44. A record names its key and signature blobs by content
    /// hash, and its fingerprint is the hash of all its bytes, so one
    /// fingerprint fixes the transcript, the key and the signature, and a
    /// check that passed once passes for every later snapshot that can still
    /// read them. Only losing a blob could change the answer, and on loss,
    /// or a delta the store cannot state exactly, [`Covered`] empties this
    /// set and every record is verified again, as before.
    ///
    /// Only passed checks enter. A missing or unreadable key or signature is
    /// waited on instead, and an invalid signature is checked again whenever
    /// its collection is redecided. Memory only: it is never written to a
    /// store, never shared between openers or hosts, and starts empty with
    /// every [`Covered`].
    verified_keyed: PATCH<32, IdentitySchema>,
    /// Keyed collections whose carried index grew monotonically since they were
    /// last settled (no lost blobs and no non-append origin change), so an
    /// awaited blob or new proof can re-check only non-accepted records without
    /// discarding already-accepted decisions.
    keyed_monotone: PATCH<32, IdentitySchema>,
    /// Newly appended keyed records parked against an already-settled keyed
    /// collection (collection || record fingerprint), settled lazily on the
    /// next read without re-reading the collection's existing history.
    pending_keyed_claims: PATCH<64, IdentitySchema, KeyedFoundation>,
    pending_keyed_attaches: PATCH<64, IdentitySchema, KeyedAttach>,
    pending_keyed_merges: PATCH<64, IdentitySchema, KeyedMerge>,
}

fn keyed_pending_key(collection: CollectionHandle, fingerprint: [u8; 32]) -> [u8; 64] {
    let mut key = [0u8; 64];
    key[..32].copy_from_slice(&collection.raw);
    key[32..].copy_from_slice(&fingerprint);
    key
}

impl Memo {
    fn has_pending_keyed(&self, collection: CollectionHandle) -> bool {
        self.pending_keyed_claims.has_prefix(&collection.raw)
            || self.pending_keyed_attaches.has_prefix(&collection.raw)
            || self.pending_keyed_merges.has_prefix(&collection.raw)
    }

    fn has_any_pending_keyed(&self) -> bool {
        !(self.pending_keyed_claims.is_empty()
            && self.pending_keyed_attaches.is_empty()
            && self.pending_keyed_merges.is_empty())
    }

    fn clear_pending_keyed_in(&mut self, collection: CollectionHandle) {
        fn clear<V>(tree: &mut PATCH<64, IdentitySchema, V>, c: CollectionHandle) {
            let keys: Vec<_> = tree.entries_under(&c.raw).map(|(k, _)| *k).collect();
            for key in keys {
                tree.remove(&key);
            }
        }
        clear(&mut self.pending_keyed_claims, collection);
        clear(&mut self.pending_keyed_attaches, collection);
        clear(&mut self.pending_keyed_merges, collection);
    }

    fn take_pending_keyed_in(
        &mut self,
        collection: CollectionHandle,
    ) -> (Vec<KeyedFoundation>, Vec<KeyedAttach>, Vec<KeyedMerge>) {
        fn take<V: Copy>(tree: &mut PATCH<64, IdentitySchema, V>, c: CollectionHandle) -> Vec<V> {
            let items: Vec<_> = tree
                .entries_under(&c.raw)
                .map(|(k, v)| (*k, *v))
                .collect();
            let mut out = Vec::with_capacity(items.len());
            for (key, value) in items {
                tree.remove(&key);
                out.push(value);
            }
            out
        }
        (
            take(&mut self.pending_keyed_claims, collection),
            take(&mut self.pending_keyed_attaches, collection),
            take(&mut self.pending_keyed_merges, collection),
        )
    }

    fn wake_keyed_awaiting_blob(&mut self, collection: CollectionHandle, blob: [u8; 32]) {
        let (claims, attaches, merges) = self.index.take_keyed_awaiting_blob(collection, blob);
        for claim in claims {
            let key = keyed_pending_key(collection, claim.fingerprint().raw());
            self.pending_keyed_claims
                .insert(&Entry::with_value(&key, claim));
        }
        for attach in attaches {
            let key = keyed_pending_key(collection, attach.fingerprint().raw());
            self.pending_keyed_attaches
                .insert(&Entry::with_value(&key, attach));
        }
        for merge in merges {
            let key = keyed_pending_key(collection, merge.fingerprint().raw());
            self.pending_keyed_merges
                .insert(&Entry::with_value(&key, merge));
        }
    }
}

impl<S: SnapshotSource> Covered<S> {
    /// A store whose fold believes no MERGE: every believed foundation stays
    /// on its collection's frontier. Right for inspection and for anything
    /// that never merges; a maintainer opens with its key instead.
    pub fn new(inner: S) -> Self {
        Self::with_host(inner, None)
    }

    /// A store whose fold believes the MERGEs `host` signed, and no other
    /// key's. Maintenance with a signing key needs `host` to be that key's
    /// verifying key.
    pub fn with_host(inner: S, host: Option<VerifyingKey>) -> Self {
        Self::with_identities(inner, host, None)
    }

    /// A store whose fold believes the keyed ATTACH records `keyed_host`
    /// signed, each verified before it is first believed, and no other
    /// key's. It believes no MERGE and no legacy ATTACH.
    pub fn with_keyed_host(inner: S, keyed_host: Inline<Handle<SigningPublicKey>>) -> Self {
        Self::with_identities(inner, None, Some(keyed_host))
    }

    /// A switched node's store: its fold believes the keyed ATTACH records
    /// `keyed_host` signed, each verified before it is first believed, and
    /// the MERGEs and legacy ATTACHes of `retained`, the node's retained
    /// Ed25519 key, on legacy collections only. A MERGE of `retained` on a
    /// keyed successor, or its ATTACH into a collection attached to one, is
    /// never believed (DESIGN §4.2, §4.4); which one a collection is comes
    /// from its descriptor ([`super::coverage::Succession`]), and a record
    /// whose descriptor is not resident waits for it. `retained` is the
    /// validated retained key from the node's own key directory, never an
    /// alias.
    pub fn with_switched_hosts(
        inner: S,
        retained: VerifyingKey,
        keyed_host: Inline<Handle<SigningPublicKey>>,
    ) -> Self {
        Self::with_identities(inner, Some(retained), Some(keyed_host))
    }

    /// The one constructor: the public ones each name a single host, or
    /// both for a switched node.
    fn with_identities(
        inner: S,
        host: Option<VerifyingKey>,
        keyed_host: Option<Inline<Handle<SigningPublicKey>>>,
    ) -> Self {
        Self {
            inner,
            host,
            keyed_host,
            last: None,
            held: std::sync::Arc::default(),
            locators: std::sync::Arc::default(),
        }
    }

    /// The key whose MERGEs this store's fold believes, if any.
    pub fn host(&self) -> Option<VerifyingKey> {
        self.host
    }

    /// The typed key handle whose keyed ATTACH records this store's fold
    /// believes, if any.
    ///
    /// A store believes one host's records: an Ed25519 host's MERGEs and
    /// ATTACHes, or a typed key's keyed ATTACHes. Only a switched node's
    /// store names both ([`Self::with_switched_hosts`]), each required, and
    /// its Ed25519 host is believed on legacy collections only. No public
    /// constructor takes both as options:
    ///
    /// ```compile_fail
    /// use triblespace_core::collection::covered::Covered;
    /// use triblespace_core::repo::pile::PileFile;
    /// fn both(file: PileFile) -> Covered<PileFile> {
    ///     Covered::with_hosts(file, None, None)
    /// }
    /// ```
    ///
    /// The Ed25519 form stays as it was:
    ///
    /// ```
    /// use triblespace_core::collection::covered::Covered;
    /// use triblespace_core::repo::pile::PileFile;
    /// fn legacy(file: PileFile) -> Covered<PileFile> {
    ///     Covered::with_host(file, None)
    /// }
    /// ```
    pub fn keyed_host(&self) -> Option<Inline<Handle<SigningPublicKey>>> {
        self.keyed_host
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: SnapshotSource + Default> Covered<S> {
    /// An empty store whose fold believes `host`'s MERGEs.
    pub fn for_host(host: VerifyingKey) -> Self {
        Self::with_host(S::default(), Some(host))
    }
}

impl<S: SnapshotSource + Default> Default for Covered<S> {
    fn default() -> Self {
        Self::new(S::default())
    }
}

impl<S> Clone for Covered<S>
where
    S: SnapshotSource + Clone,
    S::Snapshot: Clone,
{
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            host: self.host,
            keyed_host: self.keyed_host,
            last: self.last.clone(),
            // A clone diverges from here on, keeping what was learned.
            held: std::sync::Arc::new((*self.held).clone()),
            // Before the first observation this cold cell is not bound to any
            // inventory. Diverging store clones must not warm each other's cell.
            locators: if self.last.is_some() {
                self.locators.clone()
            } else {
                std::sync::Arc::default()
            },
        }
    }
}

impl<S: SnapshotSource + std::fmt::Debug> std::fmt::Debug for Covered<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Covered")
            .field("inner", &self.inner)
            .field("host", &self.host)
            .field("keyed_host", &self.keyed_host)
            .field("last", &self.last.is_some())
            .finish()
    }
}

impl<S: SnapshotSource> Deref for Covered<S> {
    type Target = S;

    fn deref(&self) -> &S {
        &self.inner
    }
}

impl<S: SnapshotSource> DerefMut for Covered<S> {
    fn deref_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S> Covered<S>
where
    S: SnapshotSource,
    S::Snapshot: RecordDelta + BlobStoreList + BlobStoreGet + CapabilityProofRead + Clone,
{
    /// Feed the index everything `now` holds that the last fed snapshot did
    /// not, then decide what that could have changed.
    /// Start the next snapshot's memo from the last one and feed it only what
    /// arrived since -- and only for collections some reader already had
    /// decided. Nothing is decided here, and nothing is parked for a
    /// collection nobody has asked about: the first reader to ask selects its
    /// records from the store's own index. A first snapshot therefore costs
    /// exactly replay.
    fn carry_forward(&mut self, now: &S::Snapshot) -> std::sync::Arc<std::sync::Mutex<Memo>> {
        let Some((fed, last)) = &self.last else {
            return std::sync::Arc::new(std::sync::Mutex::new(Memo {
                index: CoverageIndex::with_hosts(
                    self.host.map(|host| Inline::new(host.to_bytes())),
                    self.keyed_host,
                ),
                ..Memo::default()
            }));
        };
        // Equal observed inputs may share lazy work, even when an older
        // control is first read after a newer residency snapshot was taken.
        // Copying a still-cold memo here would strand that later warming on
        // the control while self.last (and every successor) stayed cold.
        // NONE is conservative: records, proofs AND blob retrievability are
        // unchanged. Any change, including an unknown mask, keeps the fork
        // below so no newer evidence can enter an older frozen observation.
        if now.changes_since(fed).is_empty() {
            return std::sync::Arc::clone(last);
        }
        let mut memo = last.lock().expect("coverage memo is not poisoned").clone();
        // Not only the bits: a conservative carry clears both and keeps the
        // decisions of resources `now` still holds, which a later change of
        // origin must still decide again.
        if !memo.keyed_settled.is_empty()
            || !memo.verified_keyed.is_empty()
            || memo.index.holds_keyed()
            || memo.has_any_pending_keyed()
        {
            Self::unsettle_keyed(&mut memo, fed, now);
        }
        // A blob matters only as the descriptor some parked record is waiting
        // on; when nothing waits, the blob walk is skipped entirely.
        if memo.index.parked_on_lineages() > 0 {
            for handle in now.blobs_diff(fed).flatten() {
                let descriptor: CollectionHandle = Inline::new(handle.handle.raw);
                if memo.index.blob_arrived(descriptor) {
                    memo.index.wake_descriptor(descriptor);
                }
            }
        }
        if !memo.settled.is_empty() {
            now.for_each_record_since(Some(fed), &mut |record| {
                if memo.settled.get(&record.collection().raw).is_some() {
                    memo.index.park_record(record);
                }
            });
        }
        if now
            .changes_since(fed)
            .contains(StoreChanges::CAPABILITY_PROOFS)
        {
            memo.index.wake_proofs();
        }
        std::sync::Arc::new(std::sync::Mutex::new(memo))
    }

    /// Un-settle the keyed resources whose decisions `now` may change.
    ///
    /// Exact when the store states its keyed record delta and lost no blob
    /// `fed` held: a resource is redecided when its keyed records changed,
    /// or when a blob one of its decisions waits on changed in `now` --
    /// arrived, or gained another occurrence that may read where an earlier
    /// one did not. A resident blob that stays resident cannot change a
    /// decision: every read the decision made of it reads the same bytes.
    ///
    /// Otherwise conservative: every keyed resource the memo had settled is
    /// redecided, and every signature is verified again. A store that cannot
    /// state the delta cannot say which resources kept their records either:
    /// across a change of record origin, a resource `fed` held may have no
    /// keyed records in `now` at all, so no listing of `now` names it and no
    /// read, scoped or eager, would decide it again. Every resource the
    /// index holds a keyed decision for, settled or not, that `now` has no
    /// keyed records for is decided here as empty: if the memo had accepted
    /// a claim or believed an attachment for it, that loss is the one
    /// [`CoveredSnapshot::forget`] exists for, and the memo starts over.
    fn unsettle_keyed(memo: &mut Memo, fed: &S::Snapshot, now: &S::Snapshot) {
        let changes = now.changes_since(fed);
        let blobs_changed = changes.contains(StoreChanges::BLOBS);
        // A blob `fed` listed and `now` lacks, or a difference that could not
        // be read, is a loss: a decision may rest on it.
        let lost = || {
            !now.blobs_monotone_since(fed)
                && fed.blobs_diff(now).any(|info| match info {
                    Ok(info) => !now.contains_blob(info.handle).unwrap_or(false),
                    Err(_) => true,
                })
        };
        match now.keyed_record_collections(fed) {
            Some(changed) if !(blobs_changed && lost()) => {
                for collection in changed {
                    if memo.keyed_settled.get(&collection.raw).is_none() {
                        memo.clear_pending_keyed_in(collection);
                        continue;
                    }
                    match now.keyed_replay_delta(fed, collection) {
                        Some(Ok((d_claims, d_proofs, d_attaches, d_merges)))
                            if d_proofs.is_empty() =>
                        {
                            for claim in d_claims {
                                let key = keyed_pending_key(collection, claim.fingerprint().raw());
                                memo.pending_keyed_claims
                                    .insert(&Entry::with_value(&key, claim));
                            }
                            for attach in d_attaches {
                                let key = keyed_pending_key(collection, attach.fingerprint().raw());
                                memo.pending_keyed_attaches
                                    .insert(&Entry::with_value(&key, attach));
                            }
                            for merge in d_merges {
                                let key = keyed_pending_key(collection, merge.fingerprint().raw());
                                memo.pending_keyed_merges
                                    .insert(&Entry::with_value(&key, merge));
                            }
                        }
                        _ => {
                            memo.keyed_settled.remove(&collection.raw);
                            memo.clear_pending_keyed_in(collection);
                        }
                    }
                }
                if !blobs_changed || !memo.index.has_awaited_keyed() {
                    return;
                }
                if let Some(changed_blobs) = now.changed_blob_handles(fed) {
                    for blob in changed_blobs {
                        for collection in memo.index.keyed_collections_awaiting_blob(blob) {
                            if memo.keyed_settled.get(&collection.raw).is_none() {
                                continue;
                            }
                            memo.wake_keyed_awaiting_blob(collection, blob);
                        }
                    }
                    return;
                }
                let awaited: Vec<(CollectionHandle, _)> =
                    memo.index.awaited_keyed_evidence().collect();
                for (collection, blob) in awaited {
                    if memo.keyed_settled.get(&collection.raw).is_none() {
                        continue;
                    }
                    let mut dependencies = StoreDependencies::default();
                    dependencies.blobs.insert(blob);
                    if now
                        .changes_for(fed, &dependencies)
                        .contains(StoreChanges::BLOBS)
                    {
                        memo.wake_keyed_awaiting_blob(collection, blob.raw);
                    }
                }
            }
            _ => {
                memo.verified_keyed = PATCH::new();
                memo.keyed_settled = PATCH::new();
                memo.keyed_monotone = PATCH::new();
                memo.pending_keyed_claims = PATCH::new();
                memo.pending_keyed_attaches = PATCH::new();
                memo.pending_keyed_merges = PATCH::new();
                // Not the settled set: an exact delta un-settles a resource
                // and leaves its decisions in the index for a later read, so
                // the index's own keyed tables are what the memo carries.
                let carried = memo.index.keyed_resources();
                if carried.is_empty() {
                    return;
                }
                // Scratch for this observation: the resources `now` has keyed
                // records for, which a later read decides again.
                let current: BTreeSet<CollectionHandle> =
                    now.keyed_replay_collections(None).into_iter().collect();
                for collection in carried.difference(&current) {
                    if memo
                        .index
                        .accepted_keyed_foundations_in(*collection)
                        .next()
                        .is_some()
                        || !memo
                            .index
                            .accepted_keyed_attaches_in(*collection)
                            .is_empty()
                        || !memo
                            .index
                            .accepted_keyed_merges_in(*collection)
                            .is_empty()
                    {
                        CoveredSnapshot::<S::Snapshot>::forget(memo);
                        return;
                    }
                    memo.index.clear_keyed_in(*collection);
                }
            }
        }
    }
}

impl<S> SnapshotSource for Covered<S>
where
    S: SnapshotSource,
    S::Snapshot: HeldSource,
{
    type Snapshot = CoveredSnapshot<S::Snapshot>;
    type SnapshotError = S::SnapshotError;

    fn snapshot(&mut self) -> Result<Self::Snapshot, Self::SnapshotError> {
        let now = self.inner.snapshot()?;
        Ok(self.observe(now, true))
    }
}

impl<S> Covered<S>
where
    S: SnapshotSource,
    S::Snapshot: HeldSource,
{
    /// Hand out `now`, an observation of the inner store at or after the
    /// last one handed out, with the indexes caught up to it. `whole` says
    /// that it observes the whole store, not a prefix of a climb.
    fn observe(&mut self, now: S::Snapshot, whole: bool) -> CoveredSnapshot<S::Snapshot> {
        let memo = self.carry_forward(&now);
        if let Some((previous, _)) = &self.last {
            self.locators = self.locators.advance(previous, now.changes_since(previous));
        }
        // The held sets as the driver has computed them; what arrived since
        // the last snapshot is queued for it, and no blob is read for them.
        // Nothing is tracked, nothing is paid. Nothing is queued before the
        // store was observed whole once.
        let held = self.held.observe(&now, whole);
        self.last = Some((now.clone(), std::sync::Arc::clone(&memo)));
        CoveredSnapshot {
            inner: now,
            memo,
            held,
            locators: self.locators.clone(),
        }
    }
}

impl<S> HeldStore for Covered<S>
where
    S: SnapshotSource,
    S::Snapshot: HeldSource + Send + 'static,
{
    fn track_held(&mut self, collections: impl IntoIterator<Item = CollectionHandle>) {
        self.held.track(collections);
    }

    fn note_held(&mut self, collection: CollectionHandle, handle: Inline<Handle<UnknownBlob>>) {
        self.held.note(collection, handle.raw);
    }

    fn drive_held(&mut self) -> Option<HeldWork> {
        self.held.drive().then(|| self.held.work())
    }
}

impl<S: SnapshotSource + BlobStorePut> BlobStorePut for Covered<S> {
    type PutError = S::PutError;

    fn put<E, T>(&mut self, item: T) -> Result<Inline<Handle<E>>, Self::PutError>
    where
        E: BlobEncoding + 'static,
        T: IntoBlob<E>,
        Handle<E>: InlineEncoding,
    {
        self.inner.put(item)
    }
}

impl<S: SnapshotSource + BlobStoreKeep> BlobStoreKeep for Covered<S> {
    fn keep<I>(&mut self, handles: I)
    where
        I: IntoIterator<Item = Inline<Handle<UnknownBlob>>>,
    {
        self.inner.keep(handles)
    }
}

impl<S: SnapshotSource + CollectionStore> CollectionStore for Covered<S> {
    type InsertError = S::InsertError;

    fn insert(&mut self, record: CollectionRecord) -> Result<(), Self::InsertError> {
        self.inner.insert(record)
    }
}

impl<S: SnapshotSource + CapabilityProofStore> CapabilityProofStore for Covered<S> {
    type InsertError = S::InsertError;

    fn insert_proof(&mut self, proof: CapabilityProof) -> Result<(), Self::InsertError> {
        self.inner.insert_proof(proof)
    }
}

impl<S: SnapshotSource + KeyedProofStore> KeyedProofStore for Covered<S> {
    type KeyedInsertError = S::KeyedInsertError;

    fn insert_keyed_proof(
        &mut self,
        proof: &KeyedCapabilityProof,
    ) -> Result<(), Self::KeyedInsertError> {
        self.inner.insert_keyed_proof(proof)
    }
}

impl<S: SnapshotSource + crate::repo::KeyedCommitStore> crate::repo::KeyedCommitStore
    for Covered<S>
{
    type KeyedCommitInsertError = S::KeyedCommitInsertError;

    fn insert_keyed_foundation(
        &mut self,
        claim: &KeyedFoundation,
    ) -> Result<(), Self::KeyedCommitInsertError> {
        self.inner.insert_keyed_foundation(claim)
    }
}

impl<S: SnapshotSource + crate::repo::KeyedAttachStore> crate::repo::KeyedAttachStore
    for Covered<S>
{
    type KeyedAttachError = S::KeyedAttachError;

    fn attach_keyed(
        &mut self,
        signer: &crate::signing::Signer,
        attached: CollectionHandle,
        node: super::CollectionData,
        attachment: super::CollectionData,
    ) -> Result<KeyedAttach, Self::KeyedAttachError> {
        self.inner.attach_keyed(signer, attached, node, attachment)
    }
}

impl<S: SnapshotSource + crate::repo::KeyedMergeStore> crate::repo::KeyedMergeStore for Covered<S> {
    type KeyedMergeError = S::KeyedMergeError;

    fn merge_keyed(
        &mut self,
        signer: &crate::signing::Signer,
        collection: CollectionHandle,
        inputs: [super::CollectionData; super::MERGE_INPUTS],
        result: super::CollectionData,
    ) -> Result<KeyedMerge, Self::KeyedMergeError> {
        self.inner.merge_keyed(signer, collection, inputs, result)
    }
}

impl<S: SnapshotSource + WantStore> WantStore for Covered<S> {
    type WantError = S::WantError;

    fn want(&mut self, request: WantRequest) -> Result<(), Self::WantError> {
        self.inner.want(request)
    }
}

impl<S: SnapshotSource + StorageFlush> StorageFlush for Covered<S> {
    type Error = S::Error;

    fn flush(&mut self) -> Result<(), Self::Error> {
        self.inner.flush()
    }
}

impl<S: SnapshotSource + AsyncBlobStoreAcquire> AsyncBlobStoreAcquire for Covered<S> {
    type AcquireError = S::AcquireError;

    fn acquire(
        &mut self,
        handle: Inline<Handle<UnknownBlob>>,
    ) -> impl std::future::Future<Output = Result<Option<anybytes::Bytes>, Self::AcquireError>> + Send
    {
        self.inner.acquire(handle)
    }

    fn acquires_remotely(&self) -> bool {
        self.inner.acquires_remotely()
    }

    fn explain_miss(
        &self,
        handle: crate::inline::Inline<crate::inline::encodings::hash::Handle<crate::blob::encodings::UnknownBlob>>,
    ) -> Option<String> {
        self.inner.explain_miss(handle)
    }
}

impl<S: SnapshotSource + PinSnapshotSource> PinSnapshotSource for Covered<S> {
    type PinSnapshotError = S::PinSnapshotError;

    fn snapshot_pin_heads(&mut self) -> Result<PinSnapshot, Self::PinSnapshotError> {
        self.inner.snapshot_pin_heads()
    }
}

impl<S: SnapshotSource + StorageClose> StorageClose for Covered<S> {
    type Error = S::Error;

    fn close(self) -> Result<(), Self::Error> {
        self.inner.close()
    }
}

impl<S: SnapshotSource + StorageClose> Covered<S> {
    /// Close the inner store. Inherent as well as via [`StorageClose`]: a
    /// by-value `close` reached through `Deref` would try to move the inner
    /// store out of the wrapper, and the trait method is only found when the
    /// trait is in scope.
    pub fn close(self) -> Result<(), S::Error> {
        self.inner.close()
    }
}

impl<S> Covered<S>
where
    S: SnapshotStep,
    S::Snapshot: HeldSource,
{
    /// One step of a climb: replay more of the store within `budget`
    /// ([`SnapshotStep`]; for a pile,
    /// [`PileFile::refresh_step`](crate::repo::pile::PileFile::refresh_step))
    /// and hand out a snapshot of exactly that prefix, as
    /// [`SnapshotSource::snapshot`] would hand out the whole file.
    /// [`Progress::Complete`](crate::budget::Progress::Complete) says this
    /// step reached the end of the file it observed.
    ///
    /// Every step is an ordinary snapshot of one lineage: the coverage memo
    /// catches up by difference, as between any two snapshots. The held sets
    /// stay unknown until a step reaches the end once, since a prefix can
    /// hold a parent without its child; from then on they catch up by
    /// difference too. A prefix is a partial pile, nothing more, so a consumer
    /// that advances by snapshot difference can climb a large pile in
    /// bounded pieces and reach the same answer as one snapshot of the end.
    /// A step bounds the records replayed, not what a consumer then reads
    /// because of them, nor the closures the held sets compute.
    pub fn snapshot_step(
        &mut self,
        budget: crate::budget::Budget,
    ) -> Result<(CoveredSnapshot<S::Snapshot>, crate::budget::Progress), S::SnapshotError> {
        let (now, progress) = self.inner.snapshot_step(budget)?;
        Ok((self.observe(now, progress.is_complete()), progress))
    }
}

impl Covered<crate::repo::pile::PileFile> {
    /// Close a pile as the last act of a process that exits right after.
    ///
    /// The pile is flushed and its file closed exactly as by [`Self::close`],
    /// which also releases its descriptor (no file lock is held between
    /// operations). Only after that succeeds is the in-memory state
    /// abandoned instead of freed: the pile's indexes, the retained snapshot
    /// with its coverage memo, and the held-blob index. Freeing them visits
    /// every heap leaf one by one, over a second on a large pile. What is
    /// abandoned is memory and read-only mappings of the pile file, nothing
    /// whose destructor reaches outside the process, and process exit
    /// reclaims it. If the flush fails, everything is freed and the error
    /// returned, as by [`Self::close`].
    ///
    /// Every call abandons its state for good, so a long-lived or reusable
    /// owner, or a process that opens and closes a pile repeatedly, must
    /// call [`Self::close`] instead.
    pub fn close_for_process_exit(self) -> Result<(), crate::repo::pile::FlushError> {
        let Self {
            inner,
            host: _,
            keyed_host: _,
            last,
            held,
            locators,
        } = self;
        let result = inner.close_for_process_exit();
        if result.is_ok() {
            std::mem::forget(last);
            std::mem::forget(held);
            std::mem::forget(locators);
        }
        result
    }
}

/// One immutable observation of a [`Covered`] store: the inner snapshot and
/// the coverage index for exactly that prefix, decided one lineage at a time
/// as readers ask. The index is a persistent root behind a lock shared by
/// every clone and consecutive unchanged observation, so a lineage settled
/// through an older equivalent observation also warms its newer peers. A
/// changed observation forks the memo; handing it out is a constant-time clone.
#[derive(Clone)]
pub struct CoveredSnapshot<T> {
    inner: T,
    memo: std::sync::Arc<std::sync::Mutex<Memo>>,
    /// The held sets fixed when this snapshot was taken.
    held: std::sync::Arc<HeldView>,
    locators: std::sync::Arc<crate::blob::locator::LocatorCache<T>>,
}

impl<T: std::fmt::Debug> std::fmt::Debug for CoveredSnapshot<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoveredSnapshot")
            .field("inner", &self.inner)
            .field(
                "memo",
                &*self.memo.lock().expect("coverage memo is not poisoned"),
            )
            .field("held", &self.held)
            .finish()
    }
}

impl<T: PartialEq> PartialEq for CoveredSnapshot<T> {
    fn eq(&self, other: &Self) -> bool {
        if self.inner != other.inner || self.held != other.held {
            return false;
        }
        // Clones share the memo; locking it twice would wait on ourselves.
        if std::sync::Arc::ptr_eq(&self.memo, &other.memo) {
            return true;
        }
        *self.memo.lock().expect("coverage memo is not poisoned")
            == *other.memo.lock().expect("coverage memo is not poisoned")
    }
}

impl<T: Eq> Eq for CoveredSnapshot<T> {}

impl<T> CoveredSnapshot<T> {
    pub fn inner(&self) -> &T {
        &self.inner
    }
}

#[cfg(test)]
impl<T> CoveredSnapshot<T> {
    /// A view over `inner` sharing this snapshot's memo, as a later read of
    /// the same observation would. Lets a test make one read fail.
    pub(crate) fn sharing_memo<U>(&self, inner: U) -> CoveredSnapshot<U> {
        CoveredSnapshot {
            inner,
            memo: std::sync::Arc::clone(&self.memo),
            held: std::sync::Arc::clone(&self.held),
            locators: std::sync::Arc::default(),
        }
    }
}

use crate::debug::thread_usage::{ThreadUsageDelta, ThreadUsageSample};

/// Heavy `Plan::Full` keyed evidence gathering observation (before replay).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SlowKeyedReplay {
    pub collection: CollectionHandle,
    pub reason: &'static str,
    pub claims: usize,
    pub proofs: usize,
    pub attaches: usize,
    pub merges: usize,
    pub usage: ThreadUsageDelta,
}

static SLOW_KEYED_REPLAY_INSTALLED: AtomicBool = AtomicBool::new(false);
static SLOW_KEYED_REPLAY_OBSERVER: Mutex<Option<fn(SlowKeyedReplay)>> = Mutex::new(None);

/// Register a process-wide observer for heavy `keyed_replay_evidence` calls.
/// Passing `None` clears it. Fast calls never acquire the lock.
pub fn set_slow_keyed_replay_observer(observer: Option<fn(SlowKeyedReplay)>) {
    let mut slot = SLOW_KEYED_REPLAY_OBSERVER
        .lock()
        .expect("slow keyed replay observer mutex");
    *slot = observer;
    SLOW_KEYED_REPLAY_INSTALLED.store(observer.is_some(), AtomicOrdering::Release);
}

fn maybe_report_slow_keyed_replay(
    collection: CollectionHandle,
    reason: &'static str,
    evidence: &KeyedReplayEvidence,
    usage: ThreadUsageDelta,
) {
    if !usage.is_heavy() || !SLOW_KEYED_REPLAY_INSTALLED.load(AtomicOrdering::Acquire) {
        return;
    }
    let observer = *SLOW_KEYED_REPLAY_OBSERVER
        .lock()
        .expect("slow keyed replay observer mutex");
    if let Some(observer) = observer {
        observer(SlowKeyedReplay {
            collection,
            reason,
            claims: evidence.0.len(),
            proofs: evidence.1.len(),
            attaches: evidence.2.len(),
            merges: evidence.3.len(),
            usage,
        });
    }
}

impl<T: RecordDelta + BlobStoreGet + CapabilityProofRead> CoveredSnapshot<T> {
    /// Redecide the keyed claims of `collections` not yet settled here.
    /// Whether a claim the carried memo had accepted is no longer accepted:
    /// its foundation was believed into rows no redecision retracts, so the
    /// caller starts over with [`Self::forget`].
    ///
    /// Every collection's evidence is read before any keyed decision
    /// changes, so a failed read changes none: no collection is marked
    /// settled over a loss its caller never learns of.
    fn settle_keyed(
        &self,
        memo: &mut Memo,
        writers: &StoreWriters<'_, T>,
        collections: impl IntoIterator<Item = CollectionHandle>,
    ) -> Result<bool, T::RecordsError> {
        enum Plan {
            Pending {
                collection: CollectionHandle,
                proofs: Option<Vec<KeyedCapabilityProof>>,
            },
            Full {
                collection: CollectionHandle,
                evidence: KeyedReplayEvidence,
            },
        }
        let mut plans = Vec::new();
        for collection in collections {
            let settled = memo.keyed_settled.get(&collection.raw).is_some();
            if settled && !memo.has_pending_keyed(collection) {
                continue;
            }
            if settled {
                let needs_proofs = memo.pending_keyed_claims.has_prefix(&collection.raw);
                if needs_proofs {
                    if let Some(proofs) = self.inner.keyed_proofs_for(collection) {
                        plans.push(Plan::Pending {
                            collection,
                            proofs: Some(proofs?),
                        });
                    } else {
                        let start = ThreadUsageSample::now();
                        let evidence = self.inner.keyed_replay_evidence(collection)?;
                        maybe_report_slow_keyed_replay(
                            collection,
                            "no_proofs_for",
                            &evidence,
                            start.elapsed(),
                        );
                        plans.push(Plan::Full {
                            collection,
                            evidence,
                        });
                    }
                } else {
                    plans.push(Plan::Pending {
                        collection,
                        proofs: None,
                    });
                }
            } else {
                let start = ThreadUsageSample::now();
                let evidence = self.inner.keyed_replay_evidence(collection)?;
                maybe_report_slow_keyed_replay(
                    collection,
                    "unsettled",
                    &evidence,
                    start.elapsed(),
                );
                plans.push(Plan::Full {
                    collection,
                    evidence,
                });
            }
        }
        let mut lost = false;
        for plan in plans {
            match plan {
                Plan::Pending { collection, proofs } => {
                    let (claims, attaches, merges) = memo.take_pending_keyed_in(collection);
                    for attach in &attaches {
                        if !memo.index.trusts_keyed_attach(attach) {
                            continue;
                        }
                        let fingerprint = attach.fingerprint().raw();
                        if memo.index.has_accepted_keyed_attach(collection, fingerprint) {
                            continue;
                        }
                        if memo.verified_keyed.get(&fingerprint).is_none() {
                            use super::KeyedCommitVerificationError as Unverified;
                            match attach.verify(&self.inner) {
                                Ok(()) => memo.verified_keyed.insert(&Entry::new(&fingerprint)),
                                Err(Unverified::KeyUnavailable) => {
                                    memo.index.await_keyed_attach(
                                        collection,
                                        attach,
                                        attach.public_key().raw,
                                    );
                                    continue;
                                }
                                Err(Unverified::SignatureUnavailable) => {
                                    memo.index.await_keyed_attach(
                                        collection,
                                        attach,
                                        attach.signature().raw,
                                    );
                                    continue;
                                }
                                Err(_) => continue,
                            }
                        }
                        memo.index.believe_keyed_attach(attach);
                    }
                    for merge in &merges {
                        if !memo.index.trusts_keyed_merge(merge) {
                            continue;
                        }
                        let fingerprint = merge.fingerprint().raw();
                        if memo.index.has_accepted_keyed_merge(collection, fingerprint) {
                            continue;
                        }
                        if memo.verified_keyed.get(&fingerprint).is_none() {
                            use super::KeyedCommitVerificationError as Unverified;
                            match merge.verify(&self.inner) {
                                Ok(()) => memo.verified_keyed.insert(&Entry::new(&fingerprint)),
                                Err(Unverified::KeyUnavailable) => {
                                    memo.index.await_keyed_merge(
                                        collection,
                                        merge,
                                        merge.public_key().raw,
                                    );
                                    continue;
                                }
                                Err(Unverified::SignatureUnavailable) => {
                                    memo.index.await_keyed_merge(
                                        collection,
                                        merge,
                                        merge.signature().raw,
                                    );
                                    continue;
                                }
                                Err(_) => continue,
                            }
                        }
                        memo.index.believe_keyed_merge(merge);
                    }
                    if !claims.is_empty() {
                        let proofs = proofs.as_deref().unwrap_or(&[]);
                        let source = writers.source(collection);
                        // Scratch for this collection: WRITE authority depends
                        // only on (collection, public_key), never per claim.
                        let mut write_decisions: BTreeMap<
                            crate::capability::keyed::Principal,
                            crate::capability::QuorumOutcome<super::successor::AdmissionDependency>,
                        > = BTreeMap::new();
                        for claim in claims {
                            let fingerprint = claim.fingerprint().raw();
                            if memo
                                .index
                                .has_accepted_keyed_foundation(collection, fingerprint)
                            {
                                continue;
                            }
                            use super::successor::{
                                decide_signed_write, write_signature, AdmissionDependency,
                            };
                            use crate::capability::QuorumOutcome;
                            let decision = match (source, &claim) {
                                (SourceResolution::Root, KeyedFoundation::Commit(_))
                                | (SourceResolution::Derived(_), KeyedFoundation::Derive(_)) => {
                                    let signed = if memo.verified_keyed.get(&fingerprint).is_some()
                                    {
                                        Ok(())
                                    } else {
                                        write_signature(&self.inner, &claim).map(|()| {
                                            memo.verified_keyed.insert(&Entry::new(&fingerprint));
                                        })
                                    };
                                    match signed {
                                        Ok(()) => {
                                            if claim.collection() != collection {
                                                QuorumOutcome::Unmet
                                            } else {
                                                write_decisions
                                                    .entry(claim.public_key())
                                                    .or_insert_with(|| {
                                                        decide_signed_write(
                                                            &self.inner,
                                                            collection,
                                                            &claim,
                                                            proofs,
                                                        )
                                                    })
                                                    .clone()
                                            }
                                        }
                                        Err(decision) => decision,
                                    }
                                }
                                (SourceResolution::Missing(handle), _) => {
                                    QuorumOutcome::Undefined(vec![
                                        AdmissionDependency::Descriptor(handle),
                                    ])
                                }
                                _ => QuorumOutcome::Unmet,
                            };
                            memo.index.observe_keyed_foundation(&claim, decision);
                        }
                    }
                }
                Plan::Full {
                    collection,
                    evidence: (claims, proofs, attaches, merges),
                } => {
                    memo.clear_pending_keyed_in(collection);
                    let monotone = memo.keyed_monotone.get(&collection.raw).is_some();
                    let (accepted, attached, merged) = if monotone {
                        memo.index.clear_keyed_pending_in(collection);
                        (Vec::new(), Vec::new(), Vec::new())
                    } else {
                        let accepted: Vec<KeyedFoundation> = memo
                            .index
                            .accepted_keyed_foundations_in(collection)
                            .copied()
                            .collect();
                        let attached = memo.index.accepted_keyed_attaches_in(collection);
                        let merged = memo.index.accepted_keyed_merges_in(collection);
                        memo.index.clear_keyed_in(collection);
                        (accepted, attached, merged)
                    };
                    // Only the keyed host's own records are verified at all. Each is
                    // verified against this snapshot's blobs before it is believed:
                    // a missing key or signature blob leaves its node residual until
                    // the blob arrives and the collection is settled again, and an
                    // invalid signature is never believed.
                    //
                    // A record this lineage already verified is believed without
                    // checking again; see `Memo::verified_keyed`.
                    for attach in &attaches {
                        if !memo.index.trusts_keyed_attach(attach) {
                            continue;
                        }
                        let fingerprint = attach.fingerprint().raw();
                        if monotone && memo.index.has_accepted_keyed_attach(collection, fingerprint) {
                            continue;
                        }
                        if memo.verified_keyed.get(&fingerprint).is_none() {
                            use super::KeyedCommitVerificationError as Unverified;
                            match attach.verify(&self.inner) {
                                Ok(()) => memo.verified_keyed.insert(&Entry::new(&fingerprint)),
                                Err(Unverified::KeyUnavailable) => {
                                    memo.index.await_keyed_attach(
                                        collection,
                                        attach,
                                        attach.public_key().raw,
                                    );
                                    continue;
                                }
                                Err(Unverified::SignatureUnavailable) => {
                                    memo.index.await_keyed_attach(
                                        collection,
                                        attach,
                                        attach.signature().raw,
                                    );
                                    continue;
                                }
                                Err(_) => continue,
                            }
                        }
                        memo.index.believe_keyed_attach(attach);
                    }
                    for merge in &merges {
                        if !memo.index.trusts_keyed_merge(merge) {
                            continue;
                        }
                        let fingerprint = merge.fingerprint().raw();
                        if monotone && memo.index.has_accepted_keyed_merge(collection, fingerprint) {
                            continue;
                        }
                        if memo.verified_keyed.get(&fingerprint).is_none() {
                            use super::KeyedCommitVerificationError as Unverified;
                            match merge.verify(&self.inner) {
                                Ok(()) => memo.verified_keyed.insert(&Entry::new(&fingerprint)),
                                Err(Unverified::KeyUnavailable) => {
                                    memo.index.await_keyed_merge(
                                        collection,
                                        merge,
                                        merge.public_key().raw,
                                    );
                                    continue;
                                }
                                Err(Unverified::SignatureUnavailable) => {
                                    memo.index.await_keyed_merge(
                                        collection,
                                        merge,
                                        merge.signature().raw,
                                    );
                                    continue;
                                }
                                Err(_) => continue,
                            }
                        }
                        memo.index.believe_keyed_merge(merge);
                    }
                    if !monotone {
                        lost |= memo.index.lost_keyed_attach(collection, &attached);
                        lost |= memo.index.lost_keyed_merge(collection, &merged);
                    }
                    if claims.is_empty() {
                        if !monotone {
                            lost |= !accepted.is_empty();
                        }
                        // A collection with keyed ATTACH or MERGE records stays settled
                        // until its keyed evidence changes, so a repeated read verifies
                        // nothing again. One without any keyed record is read afresh,
                        // as before.
                        if !attaches.is_empty() || !merges.is_empty() {
                            memo.keyed_settled.insert(&Entry::new(&collection.raw));
                            memo.keyed_monotone.insert(&Entry::new(&collection.raw));
                        }
                        continue;
                    }
                    let source = writers.source(collection);
                    // Scratch for this collection: WRITE authority depends only
                    // on (collection, public_key), never per claim.
                    let mut write_decisions: BTreeMap<
                        crate::capability::keyed::Principal,
                        crate::capability::QuorumOutcome<super::successor::AdmissionDependency>,
                    > = BTreeMap::new();
                    for claim in claims {
                        use super::successor::{
                            decide_signed_write, write_signature, AdmissionDependency,
                        };
                        use crate::capability::QuorumOutcome;
                        let fingerprint = claim.fingerprint().raw();
                        if monotone
                            && memo
                                .index
                                .has_accepted_keyed_foundation(collection, fingerprint)
                        {
                            continue;
                        }
                        let decision = match (source, &claim) {
                            // The signature is checked once per lineage; authority
                            // is decided once per distinct signer against current proofs.
                            (SourceResolution::Root, KeyedFoundation::Commit(_))
                            | (SourceResolution::Derived(_), KeyedFoundation::Derive(_)) => {
                                let signed = if memo.verified_keyed.get(&fingerprint).is_some() {
                                    Ok(())
                                } else {
                                    write_signature(&self.inner, &claim).map(|()| {
                                        memo.verified_keyed.insert(&Entry::new(&fingerprint));
                                    })
                                };
                                match signed {
                                    Ok(()) => {
                                        if claim.collection() != collection {
                                            QuorumOutcome::Unmet
                                        } else {
                                            write_decisions
                                                .entry(claim.public_key())
                                                .or_insert_with(|| {
                                                    decide_signed_write(
                                                        &self.inner,
                                                        collection,
                                                        &claim,
                                                        &proofs,
                                                    )
                                                })
                                                .clone()
                                        }
                                    }
                                    Err(decision) => decision,
                                }
                            }
                            (SourceResolution::Missing(handle), _) => {
                                QuorumOutcome::Undefined(vec![AdmissionDependency::Descriptor(
                                    handle,
                                )])
                            }
                            _ => QuorumOutcome::Unmet,
                        };
                        memo.index.observe_keyed_foundation(&claim, decision);
                    }
                    if !monotone {
                        lost |= memo.index.lost_keyed_acceptance(collection, &accepted);
                    }
                    memo.keyed_settled.insert(&Entry::new(&collection.raw));
                    memo.keyed_monotone.insert(&Entry::new(&collection.raw));
                }
            }
        }
        Ok(lost)
    }

    /// Drop everything this snapshot's memo carried, keeping its host, so
    /// every lineage is decided again from this snapshot alone, exactly as
    /// a fresh view of it would be. Only a lost acceptance needs this; older
    /// snapshots keep their own memos and results.
    fn forget(memo: &mut Memo) {
        *memo = Memo {
            index: CoverageIndex::with_hosts(memo.index.host(), memo.index.keyed_host()),
            ..Memo::default()
        };
    }

    /// Offer every record of `collections` this memo has not seen to the
    /// index, selected from the store's own by-collection index, then decide
    /// everything fresh for them. Records of a collection already settled
    /// were parked by [`Covered`] as they arrived, so only those are new.
    fn settle_lineage(
        &self,
        memo: &mut Memo,
        collections: &BTreeSet<CollectionHandle>,
    ) -> Result<(), T::RecordsError> {
        let unseen: BTreeSet<_> = collections
            .iter()
            .filter(|collection| memo.settled.get(&collection.raw).is_none())
            .map(|collection| CollectionRecordSelector::Collection(*collection))
            .collect();
        if !unseen.is_empty() {
            for record in self.inner.select_records(&unseen)? {
                memo.index.park_record(&record);
            }
            for collection in collections {
                memo.settled.insert(&Entry::new(&collection.raw));
            }
        }
        let writers = StoreWriters::new(&self.inner);
        memo.index.settle_collections(&writers, collections);
        if self.settle_keyed(memo, &writers, collections.iter().copied())? {
            // Nothing was accepted after forgetting, so nothing can be lost
            // on the second pass.
            Self::forget(memo);
            return self.settle_lineage(memo, collections);
        }
        Ok(())
    }

    /// The whole index for this prefix, every collection decided -- the eager
    /// form, for inspection and for readers that really do want everything.
    /// [`CoverageRead::index`] is the lazy one. (Named apart from it: an
    /// inherent `index()` would shadow the trait method at every concrete
    /// call site.)
    pub fn coverage_index(&self) -> CoverageIndex {
        let mut memo = self.memo.lock().expect("coverage memo is not poisoned");
        while self.settle_everything(&mut memo) {
            Self::forget(&mut memo);
        }
        memo.index.clone()
    }

    /// Decide every collection of this prefix into `memo`; whether a keyed
    /// acceptance the memo carried was lost (see [`Self::settle_keyed`]).
    fn settle_everything(&self, memo: &mut Memo) -> bool {
        let mut newly_settled: PATCH<32, IdentitySchema> = PATCH::new();
        if let Ok(records) = self.inner.records() {
            for record in records.flatten() {
                let raw = record.collection().raw;
                if memo.settled.get(&raw).is_none() {
                    memo.index.park_record(&record);
                }
                newly_settled.insert(&Entry::new(&raw));
            }
        }
        memo.settled.union(newly_settled);
        let writers = StoreWriters::new(&self.inner);
        memo.index.settle(&writers, std::iter::empty(), false);
        // As with the legacy diagnostic enumeration, ordinary scoped reads
        // report malformed selected evidence through their fallible API.
        let mut lost = false;
        for collection in self.inner.keyed_replay_collections(None) {
            lost |= self
                .settle_keyed(memo, &writers, [collection])
                .unwrap_or(false);
        }
        lost
    }

    /// The published half of the whole index: which foundation commits each
    /// lattice node stands for, every lineage decided for exactly this prefix.
    pub fn coverage(&self) -> Coverage {
        self.coverage_index().published().clone()
    }
}

impl<T> Deref for CoveredSnapshot<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.inner
    }
}

impl<T> std::ops::DerefMut for CoveredSnapshot<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T: RecordDelta + BlobStoreGet + CapabilityProofRead> CoverageRead for CoveredSnapshot<T> {
    /// Decide this lineage's records if nobody has yet, against this prefix,
    /// and hand out the index as it stands: a persistent-root clone whose
    /// rows for the lineage are complete and whose other lineages may still
    /// be parked, which a reader asking for its own lineage never sees.
    fn index(
        &self,
        lineage: &BTreeSet<CollectionHandle>,
    ) -> Result<CoverageIndex, Self::RecordsError> {
        let mut memo = self.memo.lock().expect("coverage memo is not poisoned");
        self.settle_lineage(&mut memo, lineage)?;
        Ok(memo.index.clone())
    }
}

impl<T> HeldRead for CoveredSnapshot<T> {
    fn held(&self, collection: CollectionHandle) -> Option<HeldBlobs> {
        self.held.held(collection)
    }

    fn held_generation(&self) -> u64 {
        self.held.generation()
    }
}

impl<T: RecordDelta> RecordDelta for CoveredSnapshot<T> {
    fn for_each_record_since(&self, since: Option<&Self>, each: &mut dyn FnMut(&CollectionRecord)) {
        self.inner
            .for_each_record_since(since.map(|since| &since.inner), each)
    }

    fn keyed_replay_collections(&self, before: Option<&Self>) -> Vec<CollectionHandle> {
        self.inner
            .keyed_replay_collections(before.map(|before| &before.inner))
    }

    fn keyed_record_collections(&self, before: &Self) -> Option<Vec<CollectionHandle>> {
        self.inner.keyed_record_collections(&before.inner)
    }

    fn keyed_seed_record_collections(&self, before: &Self) -> Option<Vec<CollectionHandle>> {
        self.inner.keyed_seed_record_collections(&before.inner)
    }

    fn keyed_replay_evidence(
        &self,
        collection: CollectionHandle,
    ) -> Result<KeyedReplayEvidence, Self::RecordsError> {
        self.inner.keyed_replay_evidence(collection)
    }

    fn keyed_seed_evidence(
        &self,
        collection: CollectionHandle,
    ) -> Result<KeyedSeedEvidence, Self::RecordsError> {
        self.inner.keyed_seed_evidence(collection)
    }

    fn keyed_replay_delta(
        &self,
        before: &Self,
        collection: CollectionHandle,
    ) -> Option<Result<KeyedReplayEvidence, Self::RecordsError>> {
        self.inner.keyed_replay_delta(&before.inner, collection)
    }

    fn keyed_seed_delta(
        &self,
        before: &Self,
        collection: CollectionHandle,
    ) -> Option<Result<KeyedSeedEvidence, Self::RecordsError>> {
        self.inner.keyed_seed_delta(&before.inner, collection)
    }

    fn keyed_proofs_for(
        &self,
        collection: CollectionHandle,
    ) -> Option<Result<Vec<KeyedCapabilityProof>, Self::RecordsError>> {
        self.inner.keyed_proofs_for(collection)
    }

    fn changed_blob_handles(&self, before: &Self) -> Option<Vec<[u8; 32]>> {
        self.inner.changed_blob_handles(&before.inner)
    }

    fn legacy_proofs_changed(&self, before: &Self) -> Option<bool> {
        self.inner.legacy_proofs_changed(&before.inner)
    }

    fn keyed_collection_records_changed(
        &self,
        before: &Self,
        collection: CollectionHandle,
    ) -> Option<bool> {
        self.inner
            .keyed_collection_records_changed(&before.inner, collection)
    }

    fn blobs_monotone_since(&self, before: &Self) -> bool {
        self.inner.blobs_monotone_since(&before.inner)
    }
}

impl<T: StoreSnapshot + BlobStoreList + RecordDelta> CoveredSnapshot<T> {
    fn keyed_collection_blobs_changed(
        &self,
        previous: &Self,
        physical: &StoreDependencies,
    ) -> bool {
        let lost = !self.inner.blobs_monotone_since(&previous.inner)
            && previous.inner.blobs_diff(&self.inner).any(|info| match info {
                Ok(info) => !self.inner.contains_blob(info.handle).unwrap_or(false),
                Err(_) => true,
            });
        if lost {
            return true;
        }
        let mut fallback_changed_keyed: Option<Option<Vec<CollectionHandle>>> = None;
        let prev_memo = previous.memo.lock().expect("coverage memo is not poisoned");
        for selector in physical.records.iter() {
            let CollectionRecordSelector::Collection(collection) = selector else {
                continue;
            };
            let record_changed = match self
                .inner
                .keyed_collection_records_changed(&previous.inner, collection)
            {
                Some(changed) => changed,
                None => {
                    let changed_keyed = fallback_changed_keyed
                        .get_or_insert_with(|| self.inner.keyed_record_collections(&previous.inner));
                    match changed_keyed {
                        Some(list) => list.contains(&collection),
                        None => return true,
                    }
                }
            };
            if record_changed {
                return true;
            }
            if prev_memo.keyed_settled.get(&collection.raw).is_some()
                && !prev_memo.has_pending_keyed(collection)
            {
                if !prev_memo.index.has_awaited_keyed() {
                    continue;
                }
                let mut awaited = StoreDependencies::default();
                for blob in prev_memo.index.awaited_keyed_evidence_in(collection) {
                    awaited.blobs.insert(blob);
                }
                if !awaited.blobs.is_empty()
                    && self
                        .inner
                        .changes_for(&previous.inner, &awaited)
                        .contains(StoreChanges::BLOBS)
                {
                    return true;
                }
            } else {
                let mut one = StoreDependencies::default();
                one.records
                    .insert(CollectionRecordSelector::Collection(collection));
                if self
                    .inner
                    .changes_for(&previous.inner, &one)
                    .contains(StoreChanges::BLOBS)
                {
                    return true;
                }
            }
        }
        false
    }
}

impl<T: StoreSnapshot + BlobStoreList + RecordDelta> StoreSnapshot for CoveredSnapshot<T> {
    fn changes_since(&self, previous: &Self) -> StoreChanges {
        self.inner.changes_since(&previous.inner)
    }

    fn changes_for(&self, previous: &Self, dependencies: &StoreDependencies) -> StoreChanges {
        let mut physical = dependencies.clone();
        physical.locators = Default::default();
        let mut changes = self.inner.changes_for(&previous.inner, &physical);
        if changes.contains(StoreChanges::BLOBS)
            && !physical.all_blobs
            && !physical.records.is_empty()
        {
            let mut explicit_blobs = StoreDependencies::default();
            explicit_blobs.blobs = physical.blobs.clone();
            if !self
                .inner
                .changes_for(&previous.inner, &explicit_blobs)
                .contains(StoreChanges::BLOBS)
                && !self.keyed_collection_blobs_changed(previous, &physical)
            {
                changes = changes.without(StoreChanges::BLOBS);
            }
        }
        if !dependencies.locators.is_empty()
            && self.changes_since(previous).contains(StoreChanges::BLOBS)
        {
            match (self.blob_locators(), previous.blob_locators()) {
                (Ok(now), Ok(before)) => {
                    if dependencies.locators.iter().any(|locator| {
                        now.get(locator.as_bytes()) != before.get(locator.as_bytes())
                    }) {
                        changes = changes.union(StoreChanges::BLOBS);
                    }
                }
                _ => changes = changes.union(StoreChanges::BLOBS),
            }
        }
        changes
    }
}

impl<T: BlobStoreGet> BlobStoreGet for CoveredSnapshot<T> {
    type GetError<E: std::error::Error + Send + Sync + 'static> = T::GetError<E>;

    fn get<V, S>(
        &self,
        handle: Inline<Handle<S>>,
    ) -> Result<V, Self::GetError<<V as TryFromBlob<S>>::Error>>
    where
        S: BlobEncoding + 'static,
        V: TryFromBlob<S>,
        Handle<S>: InlineEncoding,
    {
        self.inner.get(handle)
    }
}

impl<T: BlobStoreList> BlobStoreList for CoveredSnapshot<T> {
    type Iter<'a>
        = T::Iter<'a>
    where
        Self: 'a;
    type Err = T::Err;

    fn blob_locators(&self) -> Result<crate::blob::locator::BlobLocatorIndex, Self::Err> {
        self.locators.get(&self.inner)
    }

    fn blobs<'a>(&'a self) -> Self::Iter<'a> {
        self.inner.blobs()
    }

    fn contains_blob<S>(&self, handle: Inline<Handle<S>>) -> Result<bool, Self::Err>
    where
        S: BlobEncoding + 'static,
        Handle<S>: InlineEncoding,
    {
        self.inner.contains_blob(handle)
    }

    fn blob_info<S>(&self, handle: Inline<Handle<S>>) -> Result<Option<BlobInfo>, Self::Err>
    where
        S: BlobEncoding + 'static,
        Handle<S>: InlineEncoding,
    {
        self.inner.blob_info(handle)
    }

    fn blobs_diff<'a>(&'a self, old: &Self) -> Self::Iter<'a> {
        self.inner.blobs_diff(&old.inner)
    }
}

impl<T: BlobStoreMeta> BlobStoreMeta for CoveredSnapshot<T> {
    type MetaError = T::MetaError;

    fn metadata<S>(
        &self,
        handle: Inline<Handle<S>>,
    ) -> Result<Option<BlobMetadata>, Self::MetaError>
    where
        S: BlobEncoding + 'static,
        Handle<S>: InlineEncoding,
    {
        self.inner.metadata(handle)
    }

    fn resident(
        &self,
        handles: &PATCH<32, IdentitySchema, ()>,
    ) -> Result<PATCH<32, IdentitySchema, ()>, Self::MetaError> {
        self.inner.resident(handles)
    }
}

impl<T: BlobChildren> BlobChildren for CoveredSnapshot<T> {
    fn children(&self, handle: Inline<Handle<UnknownBlob>>) -> Vec<Inline<Handle<UnknownBlob>>> {
        self.inner.children(handle)
    }
}

impl<T: CollectionRead> CollectionRead for CoveredSnapshot<T> {
    type RecordsError = T::RecordsError;
    type RecordIter<'a>
        = T::RecordIter<'a>
    where
        Self: 'a;

    fn records<'a>(&'a self) -> Result<Self::RecordIter<'a>, Self::RecordsError> {
        self.inner.records()
    }

    fn collections(&self) -> Result<Vec<CollectionHandle>, Self::RecordsError> {
        self.inner.collections()
    }

    fn select_records(
        &self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<Vec<CollectionRecord>, Self::RecordsError> {
        self.inner.select_records(selectors)
    }

    fn select_record_views(
        &self,
        selectors: &std::collections::BTreeSet<crate::collection::CollectionRecordSelector>,
    ) -> Result<Vec<crate::collection::CollectionRecordView>, Self::RecordsError> {
        self.inner.select_record_views(selectors)
    }

    fn select_record_view_changes(
        &self,
        previous: &Self,
        selectors: &std::collections::BTreeSet<crate::collection::CollectionRecordSelector>,
    ) -> Result<crate::collection::RecordViewChanges, Self::RecordsError> {
        self.inner
            .select_record_view_changes(&previous.inner, selectors)
    }

    fn select_record_changes(
        &self,
        previous: &Self,
        selectors: &BTreeSet<CollectionRecordSelector>,
    ) -> Result<(Vec<CollectionRecord>, Vec<CollectionRecord>), Self::RecordsError> {
        self.inner.select_record_changes(&previous.inner, selectors)
    }
}

impl<T: CapabilityProofRead> CapabilityProofRead for CoveredSnapshot<T> {
    type ProofsError = T::ProofsError;
    type ProofIter<'a>
        = T::ProofIter<'a>
    where
        Self: 'a;

    fn proofs<'a>(&'a self) -> Result<Self::ProofIter<'a>, Self::ProofsError> {
        self.inner.proofs()
    }

    fn proof(&self, id: CapabilityProofId) -> Result<Option<CapabilityProof>, Self::ProofsError> {
        self.inner.proof(id)
    }
}

impl<T: KeyedProofRead> KeyedProofRead for CoveredSnapshot<T> {
    type KeyedProofsError = T::KeyedProofsError;

    fn keyed_proofs(
        &self,
        resource: CapabilityResource,
    ) -> Result<Vec<KeyedCapabilityProof>, Self::KeyedProofsError> {
        self.inner.keyed_proofs(resource)
    }

    fn keyed_proof_resources(&self) -> Result<Vec<CapabilityResource>, Self::KeyedProofsError> {
        self.inner.keyed_proof_resources()
    }
}

impl<T: crate::repo::KeyedCommitRead> crate::repo::KeyedCommitRead for CoveredSnapshot<T> {
    type KeyedCommitsError = T::KeyedCommitsError;

    fn keyed_foundations(
        &self,
        collection: CollectionHandle,
    ) -> Result<Vec<KeyedFoundation>, Self::KeyedCommitsError> {
        self.inner.keyed_foundations(collection)
    }

    fn keyed_foundation_changes(
        &self,
        previous: &Self,
        collection: CollectionHandle,
    ) -> Result<crate::repo::KeyedFoundationChanges, Self::KeyedCommitsError> {
        self.inner
            .keyed_foundation_changes(&previous.inner, collection)
    }

    fn keyed_foundation_collections(&self) -> Result<Vec<CollectionHandle>, Self::KeyedCommitsError> {
        self.inner.keyed_foundation_collections()
    }
}

impl<T: WantRead> WantRead for CoveredSnapshot<T> {
    type WantsError = T::WantsError;
    type WantIter<'a>
        = T::WantIter<'a>
    where
        Self: 'a;

    fn wants<'a>(&'a self) -> Result<Self::WantIter<'a>, Self::WantsError> {
        self.inner.wants()
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::blob::encodings::simplearchive::SimpleArchive;
    use crate::blob::encodings::utf8string::UTF8String;
    use crate::blob::Blob;
    use crate::capability::CapabilityResource;
    use crate::collection::{
        write_capability, AdmissionPolicy, Collection, CollectionPolicy, CollectionStoreExt,
    };
    use crate::prelude::entity;
    use crate::repo::memoryrepo::{MemoryRepo, MemoryRepoSnapshot};

    #[test]
    fn stores_cloned_before_observation_keep_distinct_locator_inventories() {
        use crate::blob::locator::blob_locator;

        let mut first = MemoryRepo::default();
        let mut second = first.clone();
        let a = first.put::<UTF8String, _>("only first".to_owned()).unwrap();
        let b = second
            .put::<UTF8String, _>("only second".to_owned())
            .unwrap();
        let first = first.snapshot().unwrap();
        let second = second.snapshot().unwrap();
        // Warming the first branch must not substitute its inventory for the
        // second, even though both were cloned from an unobserved empty store.
        assert_eq!(first.find_blob(blob_locator(a.raw)).unwrap(), Some(a.raw));
        assert_eq!(second.find_blob(blob_locator(a.raw)).unwrap(), None);
        assert_eq!(second.find_blob(blob_locator(b.raw)).unwrap(), Some(b.raw));
        assert_eq!(first.find_blob(blob_locator(b.raw)).unwrap(), None);
    }

    fn policy(root: &SigningKey) -> CollectionPolicy {
        CollectionPolicy::new(
            AdmissionPolicy::direct(root.verifying_key()),
            AdmissionPolicy::direct(root.verifying_key()),
        )
    }

    /// The wrapper's index and the level below's, over the same snapshot,
    /// both in the eager form so every lineage is decided.
    fn agree(snapshot: &CoveredSnapshot<MemoryRepoSnapshot>, step: &str) -> CoverageIndex {
        let ours = snapshot.coverage_index();
        let theirs = snapshot.inner().coverage_index();
        assert_eq!(ours, theirs, "after {step}");
        ours
    }

    /// Asking for one lineage decides that lineage and leaves the other
    /// parked; asking for the other afterwards decides it too, on the same
    /// snapshot, without touching the first again.
    #[test]
    fn a_reader_pays_for_the_lineage_it_asks_for_and_no_other() {
        let root = SigningKey::from_bytes(&[73; 32]);
        let mut store = Covered::new(MemoryRepo::default());
        let first: Collection<SimpleArchive> = store.collection("first", policy(&root)).unwrap();
        let second: Collection<SimpleArchive> = store.collection("second", policy(&root)).unwrap();
        for (collection, text) in [(first, "one"), (second, "two")] {
            let child = store.put::<UTF8String, _>(text.to_owned()).unwrap();
            store
                .commit(collection, &root, entity! { crate::metadata::name: child })
                .unwrap();
        }
        let snapshot = store.snapshot().unwrap();

        let only_first = snapshot.index(&BTreeSet::from([first.handle()])).unwrap();
        assert_eq!(only_first.published().len(), 1);
        assert_eq!(
            only_first.parked(),
            0,
            "the other lineage was never even offered"
        );

        let both = snapshot.index(&BTreeSet::from([second.handle()])).unwrap();
        assert_eq!(both.published().len(), 2);
        assert_eq!(both.parked(), 0);
        assert_eq!(
            snapshot.coverage_index(),
            both,
            "the eager form has nothing left to decide"
        );

        // A later snapshot starts from what this one decided and pays only
        // for what arrived since, for the collections already settled.
        let child = store.put::<UTF8String, _>("three".to_owned()).unwrap();
        store
            .commit(first, &root, entity! { crate::metadata::name: child })
            .unwrap();
        let later = store.snapshot().unwrap();
        let carried = later.index(&BTreeSet::from([first.handle()])).unwrap();
        assert_eq!(carried.published().len(), 3);
    }

    /// A maintenance control observation may be older than the store's last
    /// residency observation when it first asks for the index. Warming that
    /// control must remain available to equivalent observations taken before
    /// OR after the work, not only clones of the control itself.
    #[test]
    fn unchanged_snapshots_share_late_control_warming() {
        let root = SigningKey::from_bytes(&[73; 32]);
        let mut store = MemoryRepo::default();
        let collection: Collection<SimpleArchive> = store
            .collection("late control warming", policy(&root))
            .unwrap();
        store
            .commit(collection, &root, entity! { crate::metadata::name: "one" })
            .unwrap();
        let control = store.snapshot().unwrap();
        let residency = store.snapshot().unwrap();
        let lineage = BTreeSet::from([collection.handle()]);
        assert!(residency.memo.lock().unwrap().settled.is_empty());

        let warmed = control.index(&lineage).unwrap();
        assert_eq!(warmed.published().len(), 1);
        // Inspect before calling residency.index(): a cold memo would replay
        // the whole lineage and hide the regression behind an equal answer.
        assert!(residency
            .memo
            .lock()
            .unwrap()
            .settled
            .get(&collection.handle().raw)
            .is_some());
        assert_eq!(residency.memo.lock().unwrap().index, warmed);
        let next = store.snapshot().unwrap();
        assert!(next
            .memo
            .lock()
            .unwrap()
            .settled
            .get(&collection.handle().raw)
            .is_some());
        assert_eq!(next.index(&lineage).unwrap(), warmed);
    }

    #[test]
    fn changed_records_fork_late_control_warming_without_advancing_it() {
        let root = SigningKey::from_bytes(&[73; 32]);
        let mut store = MemoryRepo::default();
        let collection: Collection<SimpleArchive> = store
            .collection("changed control records", policy(&root))
            .unwrap();
        store
            .commit(collection, &root, entity! { crate::metadata::name: "one" })
            .unwrap();
        let control = store.snapshot().unwrap();
        let residency = store.snapshot().unwrap();
        store
            .commit(collection, &root, entity! { crate::metadata::name: "two" })
            .unwrap();
        let changed = store.snapshot().unwrap();
        let lineage = BTreeSet::from([collection.handle()]);
        assert!(!std::sync::Arc::ptr_eq(&control.memo, &changed.memo));

        // Warming B after C was created must not settle C's changed prefix
        // using B's older records. C still owes its own complete first fold.
        assert_eq!(residency.index(&lineage).unwrap().published().len(), 1);
        assert!(changed.memo.lock().unwrap().settled.is_empty());
        assert_eq!(changed.index(&lineage).unwrap().published().len(), 2);
        // Warming C must not back-propagate its new membership either.
        assert_eq!(control.index(&lineage).unwrap().published().len(), 1);
        assert_eq!(residency.index(&lineage).unwrap().published().len(), 1);
    }

    #[test]
    fn changed_proofs_fork_the_memo_without_advancing_old_authority() {
        let root = SigningKey::from_bytes(&[71; 32]);
        let writer = SigningKey::from_bytes(&[72; 32]);
        let mut store = MemoryRepo::default();
        let collection: Collection<SimpleArchive> = store
            .collection("changed control authority", policy(&root))
            .unwrap();
        store
            .commit(
                collection,
                &writer,
                entity! { crate::metadata::name: "waiting" },
            )
            .unwrap();
        let control = store.snapshot().unwrap();
        let residency = store.snapshot().unwrap();
        store
            .insert_proof(CapabilityProof::new(
                CapabilityResource::from(collection.handle()),
                &root,
                write_capability(),
                writer.verifying_key(),
            ))
            .unwrap();
        let changed = store.snapshot().unwrap();
        assert_eq!(
            changed.changes_since(&control),
            StoreChanges::CAPABILITY_PROOFS
        );
        assert!(!std::sync::Arc::ptr_eq(&control.memo, &changed.memo));
        let lineage = BTreeSet::from([collection.handle()]);
        assert_eq!(changed.index(&lineage).unwrap().published().len(), 1);
        let old = control.index(&lineage).unwrap();
        assert!(old.published().is_empty());
        assert_eq!(old.parked_on_signers(), 1);
        assert_eq!(residency.index(&lineage).unwrap(), old);
    }

    #[test]
    fn changed_blob_residency_forks_the_memo_without_filling_old_misses() {
        let root = SigningKey::from_bytes(&[71; 32]);
        let mut elsewhere = MemoryRepo::default();
        let collection: Collection<SimpleArchive> = elsewhere
            .collection("late control descriptor", policy(&root))
            .unwrap();
        let record = elsewhere
            .commit(collection, &root, entity! { crate::metadata::name: "one" })
            .unwrap();
        let descriptor: Blob<UnknownBlob> = elsewhere
            .snapshot()
            .unwrap()
            .get(collection.handle().transmute())
            .unwrap();
        let mut store = MemoryRepo::default();
        // Give both observations the ordinary capability definitions, while
        // withholding only the descriptor whose arrival this test isolates.
        let _: Collection<SimpleArchive> = store
            .collection("known capability definitions", policy(&root))
            .unwrap();
        store.insert(CollectionRecord::Commit(record)).unwrap();
        let control = store.snapshot().unwrap();
        let residency = store.snapshot().unwrap();
        store.put::<UnknownBlob, _>(descriptor).unwrap();
        let changed = store.snapshot().unwrap();
        assert_eq!(changed.changes_since(&control), StoreChanges::BLOBS);
        assert!(!std::sync::Arc::ptr_eq(&control.memo, &changed.memo));
        assert!(!control.contains_blob(collection.handle()).unwrap());
        assert!(changed.contains_blob(collection.handle()).unwrap());
        let lineage = BTreeSet::from([collection.handle()]);
        assert_eq!(changed.index(&lineage).unwrap().published().len(), 1);
        let old = control.index(&lineage).unwrap();
        assert!(old.published().is_empty());
        assert_eq!(old.parked_on_lineages(), 1);
        assert_eq!(residency.index(&lineage).unwrap(), old);
    }

    #[test]
    fn unchanged_pile_snapshots_share_late_control_warming() {
        let dir = tempfile::tempdir().unwrap();
        let root = SigningKey::from_bytes(&[73; 32]);
        let path = dir.path().join("memo.pile");
        std::fs::File::create(&path).unwrap();
        let mut store = crate::repo::pile::Pile::open(&path).unwrap();
        let collection: Collection<SimpleArchive> = store
            .collection("pile control warming", policy(&root))
            .unwrap();
        store
            .commit(collection, &root, entity! { crate::metadata::name: "one" })
            .unwrap();
        let control = store.snapshot().unwrap();
        let residency = store.snapshot().unwrap();
        assert_eq!(residency.changes_since(&control), StoreChanges::NONE);
        let lineage = BTreeSet::from([collection.handle()]);
        let warmed = control.index(&lineage).unwrap();
        assert_eq!(warmed.published().len(), 1);
        assert!(residency
            .memo
            .lock()
            .unwrap()
            .settled
            .get(&collection.handle().raw)
            .is_some());
        let next = store.snapshot().unwrap();
        assert!(next
            .memo
            .lock()
            .unwrap()
            .settled
            .get(&collection.handle().raw)
            .is_some());
        assert_eq!(next.index(&lineage).unwrap(), warmed);
    }

    /// Drive one store through every arrival the index reacts to -- a
    /// descriptor, admitted and not-yet-admitted commits, a proof, a record
    /// ahead of its descriptor, the descriptor itself, and nothing at all --
    /// and require the index fed by snapshot difference to equal the one the
    /// store feeds itself as writes happen.
    #[test]
    fn the_index_fed_by_difference_equals_the_one_fed_by_writes() {
        let root = SigningKey::from_bytes(&[71; 32]);
        let writer = SigningKey::from_bytes(&[72; 32]);
        let mut store = Covered::new(MemoryRepo::default());

        let empty = agree(&store.snapshot().unwrap(), "nothing");
        assert!(empty.is_empty());

        let collection: Collection<SimpleArchive> =
            store.collection("equivalence", policy(&root)).unwrap();
        let child = store.put::<UTF8String, _>("child".to_owned()).unwrap();
        store
            .commit(collection, &root, entity! { crate::metadata::name: child })
            .unwrap();
        let admitted = agree(&store.snapshot().unwrap(), "an admitted commit");
        assert_eq!(admitted.published().len(), 1);

        let other = store.put::<UTF8String, _>("other".to_owned()).unwrap();
        store
            .commit(
                collection,
                &writer,
                entity! { crate::metadata::name: other },
            )
            .unwrap();
        let parked = agree(
            &store.snapshot().unwrap(),
            "a commit by an unadmitted writer",
        );
        assert_eq!(parked.parked_on_signers(), 1);
        assert_eq!(parked.published().len(), 1);

        store
            .insert_proof(CapabilityProof::new(
                CapabilityResource::from(collection.handle()),
                &root,
                write_capability(),
                writer.verifying_key(),
            ))
            .unwrap();
        let proven = agree(
            &store.snapshot().unwrap(),
            "the proof that admits the writer",
        );
        assert_eq!(proven.parked_on_signers(), 0);
        assert_eq!(proven.published().len(), 2);

        // A record for a collection whose descriptor this store has not seen.
        let mut elsewhere = MemoryRepo::default();
        let later: Collection<SimpleArchive> =
            elsewhere.collection("later", policy(&root)).unwrap();
        let payload = elsewhere.put::<UTF8String, _>("later".to_owned()).unwrap();
        let ahead = elsewhere
            .commit(later, &root, entity! { crate::metadata::name: payload })
            .unwrap();
        let descriptor: Blob<UnknownBlob> = elsewhere
            .snapshot()
            .unwrap()
            .get(later.handle().transmute())
            .unwrap();
        store.insert(CollectionRecord::Commit(ahead)).unwrap();
        // Nothing is known about who may write a collection whose descriptor
        // is absent, so the commit waits on that descriptor -- an ordinary
        // blob, whose arrival is what re-offers it.
        let waiting = agree(
            &store.snapshot().unwrap(),
            "a record ahead of its descriptor",
        );
        assert_eq!(waiting.parked_on_lineages(), 1);
        assert_eq!(waiting.parked_on_signers(), 0);
        assert_eq!(waiting.published().len(), 2);

        store.put::<UnknownBlob, _>(descriptor).unwrap();
        let landed = agree(
            &store.snapshot().unwrap(),
            "the descriptor it was waiting on",
        );
        assert_eq!(landed.parked(), 0);
        assert_eq!(landed.published().len(), 3);

        let quiet = agree(&store.snapshot().unwrap(), "no change at all");
        assert_eq!(quiet, landed);
    }

    #[test]
    fn slow_keyed_replay_observer_reports_only_heavy_deltas() {
        use std::sync::Mutex as StdMutex;
        use std::time::Duration;

        static RECORDED: StdMutex<Vec<SlowKeyedReplay>> = StdMutex::new(Vec::new());
        fn capture(report: SlowKeyedReplay) {
            RECORDED.lock().unwrap().push(report);
        }

        let collection = Inline::new([0x42; 32]);
        let empty: KeyedReplayEvidence = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        set_slow_keyed_replay_observer(Some(capture));
        RECORDED.lock().unwrap().clear();

        let light = ThreadUsageDelta {
            tid: Some(7),
            elapsed: Duration::from_millis(5),
            majflt: Some(1),
            inblock: Some(8),
            user_ns: Some(100),
            sys_ns: Some(100),
        };
        maybe_report_slow_keyed_replay(collection, "unsettled", &empty, light);
        assert!(RECORDED.lock().unwrap().is_empty());

        let heavy = ThreadUsageDelta {
            tid: Some(7),
            elapsed: Duration::from_millis(600),
            majflt: Some(2_000),
            inblock: Some(32_768),
            user_ns: Some(1_000),
            sys_ns: Some(500_000),
        };
        maybe_report_slow_keyed_replay(collection, "no_proofs_for", &empty, heavy);
        set_slow_keyed_replay_observer(None);

        let reports = RECORDED.lock().unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].collection, collection);
        assert_eq!(reports[0].reason, "no_proofs_for");
        assert_eq!(reports[0].usage, heavy);
    }
}
