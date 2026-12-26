//! Mappings registered by the algorithm id their descriptors name.
//!
//! A maintainer that finds collections by their descriptors can only run
//! the mappings it was built with. For each representation this crate
//! defines one canonical mapping; a crate that defines another (the
//! Archive's BM25 over text payloads is a `PortableBM25Blob` under its own
//! algorithm, a WeMM index derives NVFP4 rows with a model) hands it to a
//! maintainer as a registration ([`Mappings`]): an [`AttachedMapping`], a
//! [`DerivedMapping`], its own implementation, or a pair of registrations.
//! There is no global registry; a maintainer runs what it is given.
//!
//! [`registered_targets`] lists the collections a store's records name whose
//! algorithm a registration runs. A collection is named by a record once it
//! has one: an attached collection from its first durable `ATTACH` (for example,
//! through [`super::CollectionStoreExt::ensure_attached`]), a derived
//! one from its first leaf. Ordinary attached reads publish no records.
//!
//! A mapping may need what only some hosts have, a bound model say; its
//! registration owns that (when it binds, what it keeps bound, when it tries
//! again, [`Mappings::due`]). This module knows nothing about it.

use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::time::Instant;

use ed25519_dalek::SigningKey;

use crate::blob::encodings::simplearchive::SimpleArchive;
use crate::trible::TribleSet;
use crate::budget::{Budget, Progress};
use crate::id::Id;
use crate::inline::encodings::hash::Handle;
use crate::inline::InlineEncoding;
use crate::repo::async_store::AsyncBlobStoreAcquire;
use crate::repo::{
    BlobStoreGet, KeyedAttachStore, KeyedCommitStore, KeyedMergeStore, KeyedProofRead,
    SnapshotSource, Store, StoreRead,
};
use crate::signing::Signer;

use super::{
    descriptor, AttachMapping, Collection, CollectionHandle, CollectionRead,
    CollectionRealizationError, CollectionSnapshotExt, CollectionStoreExt, DeriveMapping,
};

/// The future one registered mapping maintains a collection with.
pub type Maintenance<'a, S> = Pin<
    Box<
        dyn Future<Output = Result<<S as SnapshotSource>::Snapshot, CollectionRealizationError>>
            + Send
            + 'a,
    >,
>;

/// The future one registered mapping maintains a collection with under a budget.
pub type LimitedMaintenance<'a, S> = Pin<
    Box<
        dyn Future<
                Output = Result<
                    (<S as SnapshotSource>::Snapshot, Progress),
                    CollectionRealizationError,
                >,
            > + Send
            + 'a,
    >,
>;

/// Registered mappings, each run for the collections whose descriptors name
/// its algorithm.
///
/// A maintainer calls [`Self::begin_pass`] once at the start of each pass,
/// then, for each target, [`Self::pending`] and, when it is not zero,
/// [`Self::maintain`]; it passes again at [`Self::due`] even when the store
/// has not grown.
pub trait Mappings: Send + Sync {
    /// Whether one of these mappings runs `algorithm`.
    fn runs(&self, algorithm: Id) -> bool;

    /// A pass over `snapshot` begins: a registration may look at everything
    /// it will be asked about before the first [`Self::maintain`].
    fn begin_pass<R: StoreRead>(&self, _snapshot: &R) {}

    /// How much of collection `handle`'s input it does not answer for in
    /// `snapshot`, for an `algorithm` one of these runs: the parent
    /// foundations no attachment reaches, or the source foundations with no
    /// leaf. Zero means nothing to do here.
    fn pending<R: StoreRead>(
        &self,
        snapshot: &R,
        handle: CollectionHandle,
        algorithm: Id,
    ) -> Result<usize, CollectionRealizationError>;

    /// Maintain collection `handle`, whose descriptor names `algorithm`, one
    /// these run ([`CollectionStoreExt::maintain_attached_with`],
    /// [`CollectionStoreExt::maintain_with`]).
    fn maintain<'a, S>(
        &'a self,
        pile: &'a mut S,
        snapshot: &S::Snapshot,
        handle: CollectionHandle,
        algorithm: Id,
        signer: &'a SigningKey,
    ) -> Maintenance<'a, S>
    where
        S: Store + AsyncBlobStoreAcquire + Send;

    /// Maintain with a per-target attachment allowance. Derived registrations
    /// retain their own scheduling; attached registrations honor this budget.
    /// `Partial` requests another pass even when this one published nothing.
    fn maintain_limited<'a, S>(
        &'a self,
        pile: &'a mut S,
        snapshot: &S::Snapshot,
        handle: CollectionHandle,
        algorithm: Id,
        signer: &'a SigningKey,
        _limit: Budget,
    ) -> impl Future<Output = Result<(S::Snapshot, Progress), CollectionRealizationError>> + Send + 'a
    where
        S: Store + AsyncBlobStoreAcquire + Send,
    {
        let work = self.maintain(pile, snapshot, handle, algorithm, signer);
        async move { work.await.map(|snapshot| (snapshot, Progress::Complete)) }
    }

    /// Maintain collection `handle` with a typed keyed signer under a budget.
    /// Attached registrations carry the parent root with local keyed MERGEs and
    /// attach with keyed ATTACHes; derived registrations backfill keyed DERIVE
    /// leaves under WRITE admission.
    fn maintain_keyed_limited<'a, S>(
        &'a self,
        _pile: &'a mut S,
        _snapshot: &S::Snapshot,
        _handle: CollectionHandle,
        algorithm: Id,
        _signer: &'a Signer,
        _limit: Budget,
    ) -> LimitedMaintenance<'a, S>
    where
        S: Store
            + KeyedCommitStore
            + KeyedMergeStore
            + KeyedAttachStore
            + AsyncBlobStoreAcquire
            + Send,
        S::Snapshot: KeyedProofRead,
    {
        Box::pin(async move {
            Err(CollectionRealizationError::resolution(format!(
                "mapping algorithm {algorithm:X} has no keyed maintenance here"
            )))
        })
    }

    /// When work these deferred (a bind that failed, a model that waits for
    /// the next pass) is due again, if any: a maintainer passes then even if
    /// the store has not changed.
    fn due(&self) -> Option<Instant> {
        None
    }

    /// When deferred work for `algorithm` specifically is due again, if any.
    /// Defaults to [`Self::due`] whenever [`Self::runs`] accepts `algorithm`,
    /// and forwards per-branch through `(A, B)` tuples so a deferring
    /// registration does not force unrelated pure registrations to re-check
    /// unchanged collections.
    fn due_for(&self, algorithm: Id) -> Option<Instant> {
        self.runs(algorithm).then(|| self.due()).flatten()
    }
}

fn unregistered(algorithm: Id) -> CollectionRealizationError {
    CollectionRealizationError::resolution(format!(
        "mapping algorithm {algorithm:X} is not registered here"
    ))
}

fn resolution(
    what: &str,
    error: impl std::error::Error + Send + Sync + 'static,
) -> CollectionRealizationError {
    CollectionRealizationError::resolution_from(what, error)
}

/// No registered mappings.
impl Mappings for () {
    fn runs(&self, _algorithm: Id) -> bool {
        false
    }

    fn pending<R: StoreRead>(
        &self,
        _snapshot: &R,
        _handle: CollectionHandle,
        algorithm: Id,
    ) -> Result<usize, CollectionRealizationError> {
        Err(unregistered(algorithm))
    }

    fn maintain<'a, S>(
        &'a self,
        _pile: &'a mut S,
        _snapshot: &S::Snapshot,
        _handle: CollectionHandle,
        algorithm: Id,
        _signer: &'a SigningKey,
    ) -> Maintenance<'a, S>
    where
        S: Store + AsyncBlobStoreAcquire + Send,
    {
        Box::pin(async move { Err(unregistered(algorithm)) })
    }

    fn maintain_keyed_limited<'a, S>(
        &'a self,
        _pile: &'a mut S,
        _snapshot: &S::Snapshot,
        _handle: CollectionHandle,
        algorithm: Id,
        _signer: &'a Signer,
        _limit: Budget,
    ) -> LimitedMaintenance<'a, S>
    where
        S: Store
            + KeyedCommitStore
            + KeyedMergeStore
            + KeyedAttachStore
            + AsyncBlobStoreAcquire
            + Send,
        S::Snapshot: KeyedProofRead,
    {
        Box::pin(async move { Err(unregistered(algorithm)) })
    }
}

/// Two registrations: the first that runs an algorithm runs it.
impl<A: Mappings, B: Mappings> Mappings for (A, B) {
    fn runs(&self, algorithm: Id) -> bool {
        self.0.runs(algorithm) || self.1.runs(algorithm)
    }

    fn begin_pass<R: StoreRead>(&self, snapshot: &R) {
        self.0.begin_pass(snapshot);
        self.1.begin_pass(snapshot);
    }

    fn pending<R: StoreRead>(
        &self,
        snapshot: &R,
        handle: CollectionHandle,
        algorithm: Id,
    ) -> Result<usize, CollectionRealizationError> {
        if self.0.runs(algorithm) {
            self.0.pending(snapshot, handle, algorithm)
        } else {
            self.1.pending(snapshot, handle, algorithm)
        }
    }

    fn maintain<'a, S>(
        &'a self,
        pile: &'a mut S,
        snapshot: &S::Snapshot,
        handle: CollectionHandle,
        algorithm: Id,
        signer: &'a SigningKey,
    ) -> Maintenance<'a, S>
    where
        S: Store + AsyncBlobStoreAcquire + Send,
    {
        if self.0.runs(algorithm) {
            self.0.maintain(pile, snapshot, handle, algorithm, signer)
        } else {
            self.1.maintain(pile, snapshot, handle, algorithm, signer)
        }
    }

    fn maintain_limited<'a, S>(
        &'a self,
        pile: &'a mut S,
        snapshot: &S::Snapshot,
        handle: CollectionHandle,
        algorithm: Id,
        signer: &'a SigningKey,
        limit: Budget,
    ) -> impl Future<Output = Result<(S::Snapshot, Progress), CollectionRealizationError>> + Send + 'a
    where
        S: Store + AsyncBlobStoreAcquire + Send,
    {
        let first = self.0.runs(algorithm);
        let snapshot = snapshot.clone();
        async move {
            if first {
                self.0
                    .maintain_limited(pile, &snapshot, handle, algorithm, signer, limit)
                    .await
            } else {
                self.1
                    .maintain_limited(pile, &snapshot, handle, algorithm, signer, limit)
                    .await
            }
        }
    }

    fn maintain_keyed_limited<'a, S>(
        &'a self,
        pile: &'a mut S,
        snapshot: &S::Snapshot,
        handle: CollectionHandle,
        algorithm: Id,
        signer: &'a Signer,
        limit: Budget,
    ) -> LimitedMaintenance<'a, S>
    where
        S: Store
            + KeyedCommitStore
            + KeyedMergeStore
            + KeyedAttachStore
            + AsyncBlobStoreAcquire
            + Send,
        S::Snapshot: KeyedProofRead,
    {
        if self.0.runs(algorithm) {
            self.0
                .maintain_keyed_limited(pile, snapshot, handle, algorithm, signer, limit)
        } else {
            self.1
                .maintain_keyed_limited(pile, snapshot, handle, algorithm, signer, limit)
        }
    }

    fn due(&self) -> Option<Instant> {
        match (self.0.due(), self.1.due()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn due_for(&self, algorithm: Id) -> Option<Instant> {
        if self.0.runs(algorithm) {
            self.0.due_for(algorithm)
        } else {
            self.1.due_for(algorithm)
        }
    }
}

/// One attached mapping `M`, registered for the descriptors naming
/// `algorithm` (the id `M::bind` accepts).
pub struct AttachedMapping<M> {
    algorithm: Id,
    mapping: PhantomData<fn() -> M>,
    oversized: super::maintenance::OversizedAttachments,
}

/// One derived mapping `M` that every host can compute, registered for the
/// descriptors naming `algorithm` (the id `M::bind` accepts).
pub struct DerivedMapping<M> {
    algorithm: Id,
    mapping: PhantomData<fn() -> M>,
}

impl<M> AttachedMapping<M> {
    pub const fn new(algorithm: Id) -> Self {
        Self {
            algorithm,
            mapping: PhantomData,
            oversized: std::sync::Mutex::new(None),
        }
    }

    /// The algorithm this registration runs.
    pub const fn algorithm(&self) -> Id {
        self.algorithm
    }
}

impl<M> DerivedMapping<M> {
    pub const fn new(algorithm: Id) -> Self {
        Self {
            algorithm,
            mapping: PhantomData,
        }
    }

    /// The algorithm this registration runs.
    pub const fn algorithm(&self) -> Id {
        self.algorithm
    }
}

impl<M> Mappings for AttachedMapping<M>
where
    M: AttachMapping + 'static,
    Handle<M::Target>: InlineEncoding,
{
    fn runs(&self, algorithm: Id) -> bool {
        algorithm == self.algorithm
    }

    /// The parent foundations no usable attachment reaches (the residual).
    fn pending<R: StoreRead>(
        &self,
        snapshot: &R,
        handle: CollectionHandle,
        _algorithm: Id,
    ) -> Result<usize, CollectionRealizationError> {
        let attached = Collection::<M::Target>::open(snapshot, handle)
            .map_err(|error| resolution("open attached collection descriptor", error))?;
        Ok(snapshot.attached(attached)?.residual().len())
    }

    fn maintain<'a, S>(
        &'a self,
        pile: &'a mut S,
        snapshot: &S::Snapshot,
        handle: CollectionHandle,
        _algorithm: Id,
        signer: &'a SigningKey,
    ) -> Maintenance<'a, S>
    where
        S: Store + AsyncBlobStoreAcquire + Send,
    {
        let attached = Collection::<M::Target>::open(snapshot, handle)
            .map_err(|error| resolution("open attached collection descriptor", error));
        Box::pin(async move { pile.maintain_attached_with::<M>(attached?, signer).await })
    }
    fn maintain_limited<'a, S>(
        &'a self,
        pile: &'a mut S,
        snapshot: &S::Snapshot,
        handle: CollectionHandle,
        _algorithm: Id,
        signer: &'a SigningKey,
        limit: Budget,
    ) -> impl Future<Output = Result<(S::Snapshot, Progress), CollectionRealizationError>> + Send + 'a
    where
        S: Store + AsyncBlobStoreAcquire + Send,
    {
        let attached = Collection::<M::Target>::open(snapshot, handle)
            .map_err(|error| resolution("open attached collection descriptor", error));
        Box::pin(async move {
            super::api::maintain_attached_limited_with_memo::<S, M>(
                pile,
                attached?,
                signer,
                limit,
                &self.oversized,
            )
            .await
        })
    }

    fn maintain_keyed_limited<'a, S>(
        &'a self,
        pile: &'a mut S,
        snapshot: &S::Snapshot,
        handle: CollectionHandle,
        _algorithm: Id,
        signer: &'a Signer,
        limit: Budget,
    ) -> LimitedMaintenance<'a, S>
    where
        S: Store
            + KeyedCommitStore
            + KeyedMergeStore
            + KeyedAttachStore
            + AsyncBlobStoreAcquire
            + Send,
        S::Snapshot: KeyedProofRead,
    {
        let attached = Collection::<M::Target>::open(snapshot, handle)
            .map_err(|error| resolution("open attached collection descriptor", error));
        Box::pin(async move {
            super::api::maintain_attached_keyed_limited_with_memo::<S, M>(
                pile,
                attached?,
                signer,
                limit,
                &self.oversized,
            )
            .await
        })
    }
}

/// The derived collection `handle` and its source, typed.
pub fn open_derived<M, R>(
    snapshot: &R,
    handle: CollectionHandle,
) -> Result<(Collection<M::Source>, Collection<M::Target>), CollectionRealizationError>
where
    M: DeriveMapping,
    R: BlobStoreGet,
{
    let target = Collection::<M::Target>::open(snapshot, handle)
        .map_err(|error| resolution("open derived collection descriptor", error))?;
    let facts: TribleSet = snapshot
        .get(handle)
        .map_err(|error| resolution("read derived collection descriptor", error))?;
    let source = descriptor::source(&facts)
        .map_err(|error| resolution("read derived collection source", error))?
        .ok_or_else(|| {
            CollectionRealizationError::resolution("derived collection descriptor: names no source")
        })?;
    let source = Collection::<M::Source>::open(snapshot, source)
        .map_err(|error| resolution("open derived collection source", error))?;
    Ok((source, target))
}

impl<M> Mappings for DerivedMapping<M>
where
    M: DeriveMapping + 'static,
    Handle<M::Source>: InlineEncoding,
    Handle<M::Target>: InlineEncoding,
{
    fn runs(&self, algorithm: Id) -> bool {
        algorithm == self.algorithm
    }

    /// The source foundations with no usable leaf (the backlog).
    fn pending<R: StoreRead>(
        &self,
        snapshot: &R,
        handle: CollectionHandle,
        _algorithm: Id,
    ) -> Result<usize, CollectionRealizationError> {
        let (source, target) = open_derived::<M, R>(snapshot, handle)?;
        let source = snapshot.collection::<M::Source>(source)?;
        let target = snapshot.derived::<M::Target>(target)?;
        let source = source.support()?.locators();
        let represented = target.represented(&source)?;
        Ok(source
            .difference(&represented)
            .map_err(|error| CollectionRealizationError::InvalidCover(error.to_string()))?
            .len())
    }

    fn maintain<'a, S>(
        &'a self,
        pile: &'a mut S,
        snapshot: &S::Snapshot,
        handle: CollectionHandle,
        _algorithm: Id,
        signer: &'a SigningKey,
    ) -> Maintenance<'a, S>
    where
        S: Store + AsyncBlobStoreAcquire + Send,
    {
        let opened = open_derived::<M, S::Snapshot>(snapshot, handle);
        Box::pin(async move { pile.maintain_with::<M>(opened?.1, signer).await })
    }

    fn maintain_keyed_limited<'a, S>(
        &'a self,
        pile: &'a mut S,
        snapshot: &S::Snapshot,
        handle: CollectionHandle,
        _algorithm: Id,
        signer: &'a Signer,
        limit: Budget,
    ) -> LimitedMaintenance<'a, S>
    where
        S: Store
            + KeyedCommitStore
            + KeyedMergeStore
            + KeyedAttachStore
            + AsyncBlobStoreAcquire
            + Send,
        S::Snapshot: KeyedProofRead,
    {
        let opened = open_derived::<M, S::Snapshot>(snapshot, handle);
        Box::pin(async move {
            pile.backfill_derived_keyed_with::<M>(opened?.1, signer, limit)
                .await
        })
    }
}

/// The collections `snapshot`'s records name whose descriptor names an
/// algorithm `mappings` runs, each with that algorithm: attached
/// collections (a descriptor with a parent) and derived ones (a source).
///
/// Descriptors are read only from what `snapshot` holds: one that is not
/// here or does not decode is passed over, and so is a mapping nothing
/// registered. The answer is one observation's, recomputed by each caller.
pub fn registered_targets<R, M>(
    snapshot: &R,
    mappings: &M,
) -> Result<Vec<(CollectionHandle, Id)>, R::RecordsError>
where
    R: CollectionRead + BlobStoreGet,
    M: Mappings,
{
    let mut targets = Vec::new();
    for handle in snapshot.collections()? {
        let Ok(facts) = snapshot.get::<TribleSet, SimpleArchive>(handle) else {
            continue;
        };
        let Ok(Some(algorithm)) = descriptor::mapping_algorithm(&facts) else {
            continue;
        };
        let attached = descriptor::parents(&facts).is_ok_and(|parents| !parents.is_empty());
        let derived = matches!(descriptor::source(&facts), Ok(Some(_)));
        if (attached || derived) && mappings.runs(algorithm) {
            targets.push((handle, algorithm));
        }
    }
    Ok(targets)
}


#[cfg(test)]
mod oversized_memo_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::blob::encodings::simplearchive::SimpleArchive;
    use crate::blob::{Blob, IntoBlob};
    use crate::budget::Budget;
    use crate::collection::records::{mapping_algorithm, KIND_COLLECTION_MAPPING};
    use crate::collection::{
        private_policy, AttachMapping, CollectionData, CollectionOperationError,
        CollectionSnapshotExt, CollectionStoreExt,
    };
    use crate::id::{id_hex, ExclusiveId};
    use crate::metadata;
    use crate::repo::memoryrepo::MemoryRepo;
    use crate::repo::SnapshotSource;
    use crate::macros::entity;

    const OVERSIZED_TEST_ALG: Id = id_hex!("D1000000000000000000000000000001");
    static MERGE_PRICE_CALLS: AtomicUsize = AtomicUsize::new(0);

    struct CountingOversizedMapping;

    impl AttachMapping for CountingOversizedMapping {
        type Target = SimpleArchive;

        fn fragment(&self) -> crate::trible::Fragment {
            entity! {
                metadata::tag: KIND_COLLECTION_MAPPING,
                mapping_algorithm: OVERSIZED_TEST_ALG,
            }
        }

        fn bind(
            _parent: &crate::trible::Fragment,
            attached: &crate::trible::Fragment,
        ) -> Result<Self, CollectionOperationError> {
            let alg = descriptor::mapping_algorithm(attached.facts())
                .map_err(|e| CollectionOperationError::Fatal(e.to_string()))?;
            if alg != Some(OVERSIZED_TEST_ALG) {
                return Err(CollectionOperationError::Fatal("wrong alg".into()));
            }
            Ok(Self)
        }

        fn input_bytes<R: StoreRead>(
            &self,
            node: &Blob<SimpleArchive>,
            _siblings: &[CollectionData],
            _reader: &R,
            _maximum: u64,
        ) -> Result<u64, CollectionOperationError> {
            // Merge nodes (8 tribles = 512 bytes) report 5000 bytes; single-trible leaves (64 bytes) report 64 bytes.
            let len = node.bytes.len() as u64;
            if len > 128 {
                MERGE_PRICE_CALLS.fetch_add(1, Ordering::Relaxed);
                Ok(5000)
            } else {
                Ok(len)
            }
        }

        fn map<R: StoreRead>(
            &self,
            node: &Blob<SimpleArchive>,
            _siblings: &[CollectionData],
            _reader: &R,
        ) -> Result<Blob<SimpleArchive>, CollectionOperationError> {
            Ok(node.clone())
        }
    }

    #[test]
    fn attached_mapping_memoizes_oversized_merge_nodes_and_respects_budget_increase() {
        MERGE_PRICE_CALLS.store(0, Ordering::Relaxed);
        let signer = SigningKey::from_bytes(&[71; 32]);
        let mut store = crate::collection::covered::Covered::with_host(
            MemoryRepo::default(),
            Some(signer.verifying_key()),
        );
        let policy = private_policy(signer.verifying_key());
        let root = store.collection("root", policy).unwrap();
        let attached = store.attach(root, CountingOversizedMapping).unwrap();

        // 8 commits carry into 1 tier-1 merge node (> 128 bytes).
        for i in 0..8u8 {
            let e = ExclusiveId::force(Id::new([0xAA, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, i + 1]).unwrap());
            store
                .commit(
                    root,
                    &signer,
                    entity! { &e @ metadata::name: "leaf".to_blob().get_handle() },
                )
                .unwrap();
        }
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(store.maintain(root, &signer)).unwrap();

        let reg = AttachedMapping::<CountingOversizedMapping>::new(OVERSIZED_TEST_ALG);
        let snap1 = store.snapshot().unwrap();
        let (snap_after1, prog1) = rt
            .block_on(reg.maintain_limited(
                &mut store,
                &snap1,
                attached.handle(),
                OVERSIZED_TEST_ALG,
                &signer,
                Budget::SourceBytes(1024),
            ))
            .unwrap();
        assert!(prog1.is_complete());
        assert_eq!(snap_after1.attached(attached).unwrap().residual().len(), 0);
        let after_pass1 = MERGE_PRICE_CALLS.load(Ordering::Relaxed);
        assert_eq!(after_pass1, 1, "merge node should be priced once on pass 1");

        // Add a 9th commit and run again with the same 1024-byte budget:
        // the already-memoized oversized merge node must NOT be re-priced!
        let e9 = ExclusiveId::force(id_hex!("AA000000000000000000000000000009"));
        store
            .commit(
                root,
                &signer,
                entity! { &e9 @ metadata::name: "leaf9".to_blob().get_handle() },
            )
            .unwrap();

        let snap2 = store.snapshot().unwrap();
        let (snap_after2, prog2) = rt
            .block_on(reg.maintain_limited(
                &mut store,
                &snap2,
                attached.handle(),
                OVERSIZED_TEST_ALG,
                &signer,
                Budget::SourceBytes(1024),
            ))
            .unwrap();
        assert!(prog2.is_complete());
        assert_eq!(snap_after2.attached(attached).unwrap().residual().len(), 0);
        assert_eq!(
            MERGE_PRICE_CALLS.load(Ordering::Relaxed),
            after_pass1,
            "memoized oversized merge node must not be re-priced under the same budget"
        );

        // Positive control: raising the budget above 5000 bytes changes the memo
        // key so the merge node IS re-priced and attached.
        let snap3 = store.snapshot().unwrap();
        let (snap_after3, prog3) = rt
            .block_on(reg.maintain_limited(
                &mut store,
                &snap3,
                attached.handle(),
                OVERSIZED_TEST_ALG,
                &signer,
                Budget::SourceBytes(8192),
            ))
            .unwrap();
        assert!(prog3.is_complete());
        assert!(
            MERGE_PRICE_CALLS.load(Ordering::Relaxed) > after_pass1,
            "larger budget must miss the smaller-budget memo and price the merge node"
        );
        assert_eq!(snap_after3.attached(attached).unwrap().cover().len(), 2);
    }
}
