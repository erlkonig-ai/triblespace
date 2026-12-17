//! Exact acquisition and local storage, without serving the local inventory.

use triblespace_core::repo::{KeyedCommitRead, KeyedCommitStore, KeyedProofRead, KeyedProofStore};
use super::*;

/// A locally writable store with lazy exact-blob acquisition and no pile serving.
///
/// A leech uses the same store traits and [`PeerSnapshot`] as [`Peer`], but never
/// builds a serving inventory, advertises resident handles, or activates
/// collection repair. Local reads and writes do not start its host. The first
/// missing exact-handle acquisition starts the shared endpoint; this can still
/// participate in discovery and DHT routing, so "not serving the pile" does not
/// mean an outbound-only network endpoint.
///
/// H remains a read capability. Exact acquisition reuses the provider-first,
/// endpoint-bound bearer exchange and requested-handle verification. Neither H
/// nor a local L-to-H mapping is exposed as a public inventory.
///
/// A [`local`](Self::local) leech has no network at all: a blob that is not
/// here is missing at once, and nothing ever starts a host. A
/// [`delegating`](Self::delegating) leech has no network of its own either:
/// it asks the pile's owner to acquire what is not here.
///
/// Construction is deliberately dormant or local, with no conversion from an arbitrary
/// running peer and no mutable access to its serving controls. A zero publication
/// budget on an ordinary peer, or a pile that selects no collection, is not this
/// boundary: those peers still serve their resident inventory.
pub struct Leech<S>
where
    S: BlobStore
        + CollectionStore
        + CapabilityProofStore
        + KeyedProofStore + KeyedCommitStore
        + WantStore
        + StorageFlush
        + HeldStore
        + Send
        + 'static,
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    // This field is visible only inside the parent peer module. Production
    // construction below always starts dormant, and no Leech method installs a
    // serving snapshot, activates a collection, or publishes provider state.
    pub(super) peer: Peer<S>,
}

impl<S> Leech<S>
where
    S: BlobStore
        + CollectionStore
        + CapabilityProofStore
        + KeyedProofStore + KeyedCommitStore
        + WantStore
        + StorageFlush
        + HeldStore
        + Send
        + 'static,
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    /// What the pile's owner answered for the latest acquisition of
    /// `handle` that brought nothing ([`Peer::owner_answer`]).
    #[cfg(unix)]
    pub fn owner_answer(
        &self,
        handle: Inline<Handle<UnknownBlob>>,
    ) -> Option<crate::owner::OwnerAcquired> {
        self.peer.owner_answer(handle)
    }

    /// Attach lazy exact acquisition without starting a host or serving the
    /// pile. The endpoint authenticates with the ML-DSA-44 `identity`; the
    /// pile is configured under `authority`.
    pub fn lazy(
        store: S,
        identity: iroh::MlDsa44SecretKey,
        authority: impl Into<host::SyncAuthority>,
        config: PeerConfig,
    ) -> Self {
        Self {
            peer: Peer::lazy(store, identity, authority, config),
        }
    }

    /// A resident-only leech that never starts a host, dials, or discovers
    /// ([`Peer::local`]): exact misses answer `Ok(None)` at once.
    pub fn local(store: S) -> Self {
        Self {
            peer: Peer::local(store),
        }
    }

    /// A leech with no host of its own that asks the owner of the pile at
    /// `pile`, over the owner's socket ([`crate::owner::socket_path`]), to
    /// acquire what is not here. It holds no network identity and mints no
    /// endpoint; see [`crate::owner`].
    #[cfg(unix)]
    pub fn delegating(store: S, pile: &std::path::Path) -> std::io::Result<Self> {
        let socket = crate::owner::socket_path(pile)?;
        Ok(Self::delegating_at(store, pile, &socket))
    }

    /// [`delegating`](Self::delegating) to the owner listening at `socket`.
    #[cfg(unix)]
    pub fn delegating_at(store: S, pile: &std::path::Path, socket: &std::path::Path) -> Self {
        Self {
            peer: Peer::delegating(store, pile, socket),
        }
    }

    pub fn id(&self) -> EndpointId {
        self.peer.id()
    }

    /// Inspect runtime evidence without starting the host or refreshing storage.
    pub fn health(&self) -> Arc<crate::health::HealthSnapshot> {
        self.peer.health()
    }

    /// Borrow the local backend. Drop the guard before another operation or I/O.
    pub fn store(&self) -> impl DerefMut<Target = S> + '_ {
        self.peer.store()
    }

    /// Stop and join a started exact-acquisition host before closing storage.
    /// A dormant or local leech starts nothing; retained readers cannot start
    /// it later.
    pub fn shutdown_and_join(&mut self) -> anyhow::Result<()> {
        self.peer.shutdown_and_join()
    }

    /// Close live acquisition ownership and return the backend without flushing it.
    pub fn into_store(self) -> S {
        self.peer.into_store()
    }

    pub fn try_local(&mut self, hash: RawHash) -> Option<Bytes> {
        BlobStoreGet::get::<Bytes, UnknownBlob>(&self.snapshot().ok()?, Inline::new(hash)).ok()
    }

    /// Read or acquire an exact blob without publishing WANT or serving state.
    ///
    /// The existing wire verifier binds the returned blob to the requested H;
    /// the verified blob is cached locally and read back from the store, so the
    /// returned bytes are whatever the store's reader hands out. On a pile that
    /// is the file's own mapping, independent of the receive buffer; a store
    /// that keeps the bytes it is given (such as `MemoryBlobStore`) may keep the
    /// receive backing, as before. Captured semantic snapshots
    /// are not advanced by acquisition.
    pub async fn acquire(
        &mut self,
        handle: Inline<Handle<UnknownBlob>>,
    ) -> Result<Option<Bytes>, PeerAcquireError> {
        let snapshot = self
            .snapshot()
            .map_err(|error| PeerAcquireError(format!("cannot observe resident blob: {error}")))?;
        let Some(reader) = snapshot.acquire_reader(handle).await? else {
            return Ok(None);
        };
        reader
            .get(handle)
            .map(Some)
            .map_err(|error| PeerAcquireError(format!("cannot read acquired blob: {error}")))
    }
}

impl<S> SnapshotSource for Leech<S>
where
    S: BlobStore
        + CollectionStore
        + CapabilityProofStore
        + KeyedProofStore + KeyedCommitStore
        + WantStore
        + StorageFlush
        + HeldStore
        + Send
        + 'static,
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    type Snapshot = PeerSnapshot<S>;
    type SnapshotError = PeerSnapshotError<S::SnapshotError>;

    fn snapshot(&mut self) -> Result<Self::Snapshot, Self::SnapshotError> {
        self.peer.snapshot_from_store()
    }
}

impl<S> AsyncBlobStoreAcquire for Leech<S>
where
    S: BlobStore
        + CollectionStore
        + CapabilityProofStore
        + KeyedProofStore + KeyedCommitStore
        + WantStore
        + StorageFlush
        + HeldStore
        + Send
        + 'static,
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    type AcquireError = PeerAcquireError;

    fn acquire(
        &mut self,
        handle: Inline<Handle<UnknownBlob>>,
    ) -> impl Future<Output = Result<Option<Bytes>, Self::AcquireError>> + Send {
        Leech::acquire(self, handle)
    }

    /// A leech asks the network for what is not here, unless it is
    /// [`local`](Leech::local).
    fn acquires_remotely(&self) -> bool {
        !self.peer.is_local()
    }

    fn explain_miss(&self, handle: Inline<Handle<UnknownBlob>>) -> Option<String> {
        self.peer.delegated_miss(handle)
    }
}

impl<S> BlobStorePut for Leech<S>
where
    S: BlobStore
        + CollectionStore
        + CapabilityProofStore
        + KeyedProofStore + KeyedCommitStore
        + WantStore
        + StorageFlush
        + HeldStore
        + Send
        + 'static,
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    type PutError = S::PutError;

    fn put<E, T>(&mut self, item: T) -> Result<Inline<Handle<E>>, Self::PutError>
    where
        E: BlobEncoding + 'static,
        T: IntoBlob<E>,
        Handle<E>: InlineEncoding,
    {
        self.peer.put(item)
    }
}

impl<S> CollectionStore for Leech<S>
where
    S: BlobStore
        + CollectionStore
        + CapabilityProofStore
        + KeyedProofStore + KeyedCommitStore
        + WantStore
        + StorageFlush
        + HeldStore
        + Send
        + 'static,
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    type InsertError = <S as CollectionStore>::InsertError;

    fn insert(
        &mut self,
        record: triblespace_core::collection::CollectionRecord,
    ) -> Result<(), Self::InsertError> {
        self.peer.insert(record)
    }
}

impl<S> CapabilityProofStore for Leech<S>
where
    S: BlobStore
        + CollectionStore
        + CapabilityProofStore
        + KeyedProofStore + KeyedCommitStore
        + WantStore
        + StorageFlush
        + HeldStore
        + Send
        + 'static,
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    type InsertError = <S as CapabilityProofStore>::InsertError;

    fn insert_proof(
        &mut self,
        proof: triblespace_core::capability::CapabilityProof,
    ) -> Result<(), Self::InsertError> {
        self.peer.insert_proof(proof)
    }
}

/// Keyed ATTACH goes through the foreground peer to the local store.
impl<S> KeyedAttachStore for Leech<S>
where
    S: BlobStore
        + CollectionStore
        + CapabilityProofStore
        + KeyedProofStore
        + KeyedCommitStore
        + KeyedAttachStore
        + WantStore
        + StorageFlush
        + HeldStore
        + Send
        + 'static,
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    type KeyedAttachError = <S as KeyedAttachStore>::KeyedAttachError;

    fn attach_keyed(
        &mut self,
        signer: &triblespace_core::signing::Signer,
        attached: triblespace_core::collection::CollectionHandle,
        node: triblespace_core::collection::CollectionData,
        attachment: triblespace_core::collection::CollectionData,
    ) -> Result<triblespace_core::collection::KeyedAttach, Self::KeyedAttachError> {
        self.peer.attach_keyed(signer, attached, node, attachment)
    }
}

/// Keyed MERGE goes through the foreground peer strictly to the local store.
impl<S> KeyedMergeStore for Leech<S>
where
    S: BlobStore
        + CollectionStore
        + CapabilityProofStore
        + KeyedProofStore
        + KeyedCommitStore
        + KeyedMergeStore
        + WantStore
        + StorageFlush
        + HeldStore
        + Send
        + 'static,
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    type KeyedMergeError = <S as KeyedMergeStore>::KeyedMergeError;

    fn merge_keyed(
        &mut self,
        signer: &triblespace_core::signing::Signer,
        collection: triblespace_core::collection::CollectionHandle,
        inputs: [triblespace_core::collection::CollectionData;
            triblespace_core::collection::MERGE_INPUTS],
        result: triblespace_core::collection::CollectionData,
    ) -> Result<triblespace_core::collection::KeyedMerge, Self::KeyedMergeError> {
        self.peer.merge_keyed(signer, collection, inputs, result)
    }
}

impl<S> KeyedProofStore for Leech<S>
where
    S: BlobStore
        + CollectionStore
        + CapabilityProofStore
        + KeyedProofStore + KeyedCommitStore
        + WantStore
        + StorageFlush
        + HeldStore
        + Send
        + 'static,
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    type KeyedInsertError = <S as KeyedProofStore>::KeyedInsertError;

    fn insert_keyed_proof(&mut self, proof: &triblespace_core::capability::keyed::KeyedCapabilityProof) -> Result<(), Self::KeyedInsertError> {
        self.peer.insert_keyed_proof(proof)
    }
}

impl<S> KeyedCommitStore for Leech<S>
where
    S: BlobStore
        + CollectionStore
        + CapabilityProofStore
        + KeyedProofStore + KeyedCommitStore
        + WantStore
        + StorageFlush
        + HeldStore
        + Send
        + 'static,
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    type KeyedCommitInsertError = <S as KeyedCommitStore>::KeyedCommitInsertError;

    fn insert_keyed_foundation(
        &mut self,
        claim: &triblespace_core::collection::KeyedFoundation,
    ) -> Result<(), Self::KeyedCommitInsertError> {
        self.peer.insert_keyed_foundation(claim)
    }
}

impl<S> StorageFlush for Leech<S>
where
    S: BlobStore
        + CollectionStore
        + CapabilityProofStore
        + KeyedProofStore + KeyedCommitStore
        + WantStore
        + StorageFlush
        + HeldStore
        + Send
        + 'static,
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    type Error = <S as StorageFlush>::Error;

    fn flush(&mut self) -> Result<(), Self::Error> {
        self.peer.flush()
    }
}

impl<S> StorageClose for Leech<S>
where
    S: BlobStore
        + CollectionStore
        + CapabilityProofStore
        + KeyedProofStore + KeyedCommitStore
        + WantStore
        + StorageFlush
        + StorageClose
        + HeldStore
        + Send
        + 'static,
    S::Snapshot: StoreRead + BlobChildren + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    type Error = <S as StorageClose>::Error;

    fn close(self) -> Result<(), Self::Error> {
        self.peer.close()
    }
}
