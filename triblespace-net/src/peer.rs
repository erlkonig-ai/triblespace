//! A synchronous store wrapped in collection-scoped anti-entropy.
//!
//! The host runtime repairs immutable per-collection semantic overlays. This
//! side owns the only mutable store boundary: authenticated leaves are deduplicated,
//! inserted monotonically and exposed in a replacement serving snapshot.
//! Explicit close owns the final persistence boundary. Snapshot-backed acquisition is separate
//! from frozen record reads and durable WANT delegation.

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use anybytes::Bytes;
use ed25519_dalek::SigningKey;
#[cfg(test)]
use ed25519_dalek::VerifyingKey;
use iroh_base::EndpointId;
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::blob::{Blob, BlobEncoding, IntoBlob};
use triblespace_core::collection::{CollectionHandle, CollectionStore, HeldRead, HeldStore};
use triblespace_core::inline::Inline;
use triblespace_core::inline::InlineEncoding;
use triblespace_core::inline::encodings::hash::Handle;
use triblespace_core::patch::{Entry as PatchEntry, PATCH};
use triblespace_core::repo::async_store::AsyncBlobStoreAcquire;
use triblespace_core::repo::{
    BlobChildren, BlobStore, BlobStoreGet, BlobStorePut, CapabilityProofStore, KeyedAttachStore,
    KeyedMergeStore, SnapshotSource, StorageClose, StorageFlush, StoreChanges, StoreRead,
    StoreSnapshot as CoreStoreSnapshot, WantStore,
};

use triblespace_core::repo::{KeyedCommitRead, KeyedCommitStore, KeyedProofRead, KeyedProofStore};
use crate::channel::{MAX_ADMISSION_BRIDGE_BATCHES, NetEvent};
use crate::host::{self, ActiveCollections, HostStarted, NetReceiver, NetSender, StoreSnapshot};
use crate::landing::Land;
use crate::protocol::RawHash;
use crate::reconcile::{ReconcileStats, Reconciler, ReplicationMode};

pub use crate::host::{MeshPeerConfig, PeerConfig, ServedProtocol};
pub use iroh_mesh::{Invite as MeshInvite, Scope as MeshScope};

mod snapshot;
pub use snapshot::{PeerGetError, PeerSnapshot};

mod leech;
pub use leech::Leech;

#[cfg(unix)]
mod owner;
#[cfg(unix)]
pub use owner::ExactAcquirer;

mod repair;
pub use repair::{Repairing, RepairingSnapshot};

/// Failure while starting a production network host.
#[derive(Debug)]
pub enum PeerOpenError {
    /// The production network thread, runtime, or iroh endpoint could not start.
    HostStartup(anyhow::Error),
}

/// Failure while actively acquiring and caching an exact blob handle.
#[derive(Debug)]
pub struct PeerAcquireError(String);

impl fmt::Display for PeerAcquireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for PeerAcquireError {}

impl fmt::Display for PeerOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HostStartup(error) => write!(f, "cannot start network host: {error}"),
        }
    }
}

impl Error for PeerOpenError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::HostStartup(error) => Some(error.as_ref()),
        }
    }
}

/// Failure while freezing the local observation behind a [`Peer`].
#[derive(Debug)]
pub enum PeerSnapshotError<SnapshotError> {
    /// The backing store could not freeze its coherent observation.
    Store(SnapshotError),
    /// An active collection could not be projected from the coherent store
    /// observation. The previous serving view is withdrawn.
    Overlay(anyhow::Error),
}

impl<SnapshotError> fmt::Display for PeerSnapshotError<SnapshotError>
where
    SnapshotError: fmt::Display,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(formatter, "cannot freeze peer store snapshot: {error}"),
            Self::Overlay(error) => write!(formatter, "cannot build collection snapshot: {error}"),
        }
    }
}

impl<SnapshotError> Error for PeerSnapshotError<SnapshotError>
where
    SnapshotError: Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Store(error) => Some(error),
            Self::Overlay(error) => Some(error.as_ref()),
        }
    }
}

/// The addresses the pile's configuration records for its sync daemon
/// ([`PeerConfig::daemon`]): the register its authority wrote. A daemon named
/// without an authority, or a configuration that cannot be read, records
/// none, and the daemon is then found by its endpoint handle.
fn daemon_addresses<S>(
    store: &mut S,
    daemon: Option<host::SyncDaemon>,
) -> Vec<std::net::SocketAddr>
where
    S: SnapshotSource,
    S::Snapshot: StoreRead,
{
    let Some(daemon) = daemon.and_then(|daemon| daemon.authority) else {
        return Vec::new();
    };
    let facts = store
        .snapshot()
        .map_err(anyhow::Error::new)
        .and_then(|snapshot| daemon.config_facts(&snapshot));
    match facts {
        Ok(facts) => daemon.sync_addresses(&facts).into_iter().collect(),
        Err(error) => {
            tracing::warn!(%error, "sync daemon addresses unreadable; finding the daemon by key");
            Vec::new()
        }
    }
}

enum HostState {
    /// Allocating channels does not start any runtime or network activity.
    Dormant(Box<dyn FnOnce() -> Result<Option<HostStarted>, PeerOpenError> + Send>),
    Running,
    /// Startup is attempted once per peer. Local operations remain available.
    Failed(String),
    /// Resident only, by construction ([`Peer::local`]): no host exists or
    /// ever starts. A blob that is not here is missing, at once; explicit
    /// network operations are refused.
    LocalOnly,
    /// No host of its own, by construction ([`Peer::delegating`]): a blob
    /// that is not here is asked of the pile's owner over its local socket.
    /// Explicit network operations are refused.
    #[cfg(unix)]
    Delegating(Arc<owner::Delegation>),
    Closed,
}

/// One lazy endpoint shared by the writer and its snapshot blob readers.
/// `R` is the store snapshot type its serving observations are built from.
struct SharedHost<R> {
    state: HostState,
    sender: NetSender<R>,
    started: Option<HostStarted>,
}

impl<R> SharedHost<R> {
    fn start(&mut self) -> Result<(), PeerOpenError> {
        match &self.state {
            HostState::Running => return Ok(()),
            HostState::Failed(error) => {
                return Err(PeerOpenError::HostStartup(anyhow::anyhow!(error.clone())));
            }
            HostState::LocalOnly => {
                return Err(PeerOpenError::HostStartup(anyhow::anyhow!(
                    "peer is local-only"
                )));
            }
            HostState::Closed => {
                return Err(PeerOpenError::HostStartup(anyhow::anyhow!(
                    "peer is closed"
                )));
            }
            #[cfg(unix)]
            HostState::Delegating(_) => {
                return Err(PeerOpenError::HostStartup(anyhow::anyhow!(
                    "peer asks its pile's owner to acquire and starts no host of its own"
                )));
            }
            HostState::Dormant(_) => {}
        }
        let HostState::Dormant(start) = std::mem::replace(&mut self.state, HostState::Running)
        else {
            unreachable!("only a dormant host reaches startup")
        };
        match start() {
            Ok(started) => {
                self.started = started;
                Ok(())
            }
            Err(error) => {
                let PeerOpenError::HostStartup(cause) = &error;
                self.state = HostState::Failed(cause.to_string());
                Err(error)
            }
        }
    }
}

/// The writer owns the backend until explicit close/extraction. Snapshot blob
/// readers share access, not ownership of the right to keep it open.
struct StoreGuard<'a, S>(MutexGuard<'a, Option<S>>);

impl<S> Deref for StoreGuard<'_, S> {
    type Target = S;

    fn deref(&self) -> &S {
        self.0.as_ref().expect("a live Peer owns its backend")
    }
}

impl<S> DerefMut for StoreGuard<'_, S> {
    fn deref_mut(&mut self) -> &mut S {
        self.0.as_mut().expect("a live Peer owns its backend")
    }
}

/// The latest store snapshot any producer took.
///
/// A store snapshot is a difference against the store's previous one (the
/// pile's applied length, Covered's last observation, the held index's fed
/// snapshot), and a write moves the same cursors, so snapshots are produced
/// one at a time: whoever holds the store mutex produces. Every producer
/// publishes what it took here before it lets the mutex go. A reader that
/// needs only the latest observation reads it here without the mutex; a
/// blob it does not find may be newer, and the reader then produces.
///
/// Closing the cell empties it for good: a producer that publishes after
/// the close is refused, whichever mutex it holds.
struct Latest<T> {
    cell: tokio::sync::watch::Sender<Option<(u64, T)>>,
    /// Snapshots taken so far, counted under the store mutex: the order in
    /// which the mutex let producers advance the store.
    taken: AtomicU64,
    /// Set by [`close`](Self::close). Read and written only inside the
    /// cell's lock, so a publish sees either the open cell or the closed one.
    closed: AtomicBool,
}

impl<T: Clone> Latest<T> {
    fn new() -> Self {
        Self {
            cell: tokio::sync::watch::channel(None).0,
            taken: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        }
    }

    /// Advance `store` by one snapshot and publish it. Call this holding the
    /// store mutex, which orders the snapshots.
    fn advance<S>(&self, store: &mut S) -> Result<T, S::SnapshotError>
    where
        S: SnapshotSource<Snapshot = T>,
    {
        let order = self.taken.fetch_add(1, Ordering::Relaxed) + 1;
        let snapshot = store.snapshot()?;
        self.publish(order, snapshot.clone());
        Ok(snapshot)
    }

    /// Land wire-verified bytes and read them back: put them into `store`,
    /// then [`advance`](Self::advance) it. Call this holding the store
    /// mutex. The put consumes `verified`, so what the returned snapshot
    /// reads is the store's copy, not the receive buffer.
    fn land<S>(&self, store: &mut S, verified: Blob<UnknownBlob>) -> Result<T, PeerAcquireError>
    where
        S: SnapshotSource<Snapshot = T> + BlobStorePut,
    {
        // The wire handshake verified these bytes against their handle; they
        // land under it without a second hash.
        store
            .put::<UnknownBlob, _>(verified)
            .map_err(|error| PeerAcquireError(format!("cannot cache acquired blob: {error}")))?;
        self.advance(store)
            .map_err(|error| PeerAcquireError(format!("cannot observe acquired blob: {error}")))
    }

    /// Install the snapshot taken `order`th, unless a later one is already
    /// installed or the cell is closed: the cell only moves forward.
    fn publish(&self, order: u64, snapshot: T) {
        let mut retired = None;
        self.cell.send_if_modified(|latest| {
            if self.closed.load(Ordering::Relaxed)
                || latest.as_ref().is_some_and(|(newest, _)| *newest >= order)
            {
                return false;
            }
            retired = latest.replace((order, snapshot));
            true
        });
        // A store snapshot is dropped outside the cell's lock.
        drop(retired);
    }

    fn get(&self) -> Option<T> {
        self.cell
            .borrow()
            .as_ref()
            .map(|(_, snapshot)| snapshot.clone())
    }

    /// Forget the latest snapshot and refuse every later publish: readers
    /// retained past a close must not read what was written after them, and
    /// the cell must not keep a store snapshot alive for them.
    fn close(&self) {
        let mut retired = None;
        self.cell.send_modify(|latest| {
            self.closed.store(true, Ordering::Relaxed);
            retired = latest.take();
        });
        drop(retired);
    }
}

/// What a peer's serving snapshot is built from. [`Peer::refresh`] and the
/// host's landing task both publish through it, one at a time: whoever holds
/// the publication observes the store and publishes.
struct Serving<S: SnapshotSource> {
    store: Arc<Mutex<Option<S>>>,
    /// The latest snapshot of `store`, which every producer publishes.
    latest: Arc<Latest<S::Snapshot>>,
    sender: NetSender<S::Snapshot>,
    publication: Mutex<Publication<S::Snapshot>>,
    /// When evidence passed outside walks was last drained, or values a
    /// walk received last landed.
    last_event_at: Mutex<crate::clock::Mono>,
}

struct Publication<T> {
    active: ActiveCollections,
    /// The collections replicated in full, a subset of what
    /// [`Peer::set_replication`] selected.
    full: ActiveCollections,
    /// `active` or `full` changed since the last publication.
    dirty: bool,
    /// Last local observation used to build the installed immutable inventory.
    /// Equality is a cheap invalidation check supplied by the store; it is not
    /// a portable generation or a semantic version.
    last_store_snapshot: Option<T>,
    #[cfg(test)]
    rebuilds: usize,
    /// Grant-index evaluations behind the installed serving snapshot.
    #[cfg(test)]
    grant_evaluations: u64,
}

impl<S> Serving<S>
where
    S: SnapshotSource,
    S::Snapshot: StoreRead + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    /// Publish one serving snapshot of `snapshot`, unless nothing it is built
    /// from changed since the last one and nothing was `received`.
    fn publish(
        &self,
        publication: &mut Publication<S::Snapshot>,
        snapshot: S::Snapshot,
        received: bool,
    ) -> anyhow::Result<()> {
        self.sender.observe_store(|health| {
            health.last_snapshot_observed_at = Some(crate::clock::mono_now());
        });
        let previous_snapshot = self.sender.current_snapshot();
        let changes = if previous_snapshot.is_none() {
            StoreChanges::ALL
        } else {
            publication
                .last_store_snapshot
                .as_ref()
                .map_or(StoreChanges::ALL, |previous| {
                    snapshot.changes_since(previous)
                })
        };
        // A peer's report changes held sets without changing the store.
        let held_unchanged = publication
            .last_store_snapshot
            .as_ref()
            .is_some_and(|previous| previous.held_generation() == snapshot.held_generation());
        if !received
            && changes == StoreChanges::NONE
            && held_unchanged
            && !publication.dirty
            && previous_snapshot.is_some()
        {
            publication.last_store_snapshot = Some(snapshot);
            return Ok(());
        }
        // Unchanged semantic repair PATCHes retain their Arc while exact-GET
        // advances to the new immutable store observation. No flush is needed
        // to make a successful local append part of that observation.
        let serving = StoreSnapshot::from_store_changes(
            snapshot.clone(),
            &publication.active,
            &publication.full,
            *self.sender.id().as_bytes(),
            self.sender.authority(),
            publication.last_store_snapshot.as_ref(),
            previous_snapshot.as_ref(),
            changes,
        )?;
        #[cfg(test)]
        {
            publication.grant_evaluations = serving.grants().evaluations();
        }
        self.sender.update_snapshot(serving, &publication.active);
        #[cfg(test)]
        {
            publication.rebuilds += 1;
        }
        publication.dirty = false;
        publication.last_store_snapshot = Some(snapshot);
        Ok(())
    }

    /// Withdraw the serving snapshot after a failed observation.
    fn withdraw(&self, publication: &mut Publication<S::Snapshot>) {
        self.sender.clear_snapshot();
        publication.last_store_snapshot = None;
    }

    /// Observe the store and publish a serving snapshot if anything it is
    /// built from changed: appends made elsewhere, or held sets the
    /// held-set thread published. Only a peer that serves reobserves: a
    /// leech or a peer that never refreshed publishes nothing.
    fn reobserve(&self) {
        if self.sender.current_snapshot().is_none() {
            return;
        }
        let mut publication = self.publication.lock().expect("publication mutex");
        let mut guard = self.store.lock().expect("store mutex");
        let Some(store) = guard.as_mut() else {
            return;
        };
        let snapshot = self.latest.advance(store);
        drop(guard);
        let published = snapshot
            .map_err(anyhow::Error::new)
            .and_then(|snapshot| self.publish(&mut publication, snapshot, false));
        if let Err(error) = published {
            tracing::warn!(%error, "collection serving snapshot unavailable");
            self.withdraw(&mut publication);
        }
    }
}

/// The landing task's handle on a peer: it lands into the peer's store and
/// publishes through [`Serving`]. It holds the peer weakly, so a dropped peer
/// keeps no store, host or snapshot alive through it.
struct Lander<S: SnapshotSource>(Weak<Serving<S>>);

impl<S> Land for Lander<S>
where
    S: BlobStore + CollectionStore + CapabilityProofStore + KeyedProofStore + KeyedCommitStore + HeldStore + Send + 'static,
    S::Snapshot: StoreRead + HeldRead + KeyedProofRead + KeyedCommitRead,
{
    fn land(&self, events: Vec<NetEvent>) -> Vec<bool> {
        let Some(serving) = self.0.upgrade() else {
            return vec![false; events.len()];
        };
        *serving.last_event_at.lock().expect("event clock mutex") = crate::clock::mono_now();
        let mut publication = serving.publication.lock().expect("publication mutex");
        let mut guard = serving.store.lock().expect("store mutex");
        let Some(store) = guard.as_mut() else {
            return vec![false; events.len()];
        };
        let mut landed = events
            .into_iter()
            .map(|event| match event {
                NetEvent::CollectionRecord(record) => store.insert(record).is_ok(),
                NetEvent::CapabilityProof(proof) => store.insert_proof(proof).is_ok(),
                NetEvent::KeyedProof(proof) => store.insert_keyed_proof(&proof).is_ok(),
                NetEvent::KeyedFoundation(claim) => store.insert_keyed_foundation(&claim).is_ok(),
                NetEvent::Blob(blob) => store.put::<UnknownBlob, _>(blob).is_ok(),
                NetEvent::Held { collection, handle } => {
                    store.note_held(collection, Inline::new(handle));
                    true
                }
            })
            .collect::<Vec<_>>();
        let snapshot = serving.latest.advance(store);
        drop(guard);
        let published = snapshot
            .map_err(anyhow::Error::new)
            .and_then(|snapshot| serving.publish(&mut publication, snapshot, false));
        if let Err(error) = published {
            // What landed stays in the store, but nobody can see it yet.
            tracing::warn!(%error, "collection serving snapshot unavailable after landing");
            serving.withdraw(&mut publication);
            landed.fill(false);
        }
        landed
    }

    fn reobserve(&self) {
        if let Some(serving) = self.0.upgrade() {
            serving.reobserve();
        }
    }
}

/// A store with an eager or acquisition-triggered collection network host.
pub struct Peer<S>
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
    store: Arc<Mutex<Option<S>>>,
    sender: NetSender<S::Snapshot>,
    receiver: NetReceiver,
    host: Arc<Mutex<SharedHost<S::Snapshot>>>,
    serving: Arc<Serving<S>>,
    /// Local retry/cursor state; demand and residency are observed in the store.
    reconciler: Reconciler,
    /// The store's held sets are built by this peer's held-set thread
    /// ([`HeldStore::drive_held`]).
    held_driven: bool,
}

/// How long the held-set thread computes before it lets go of the index,
/// and how long it waits for work when there is none. It lets go at once
/// for a snapshot that waits, and never holds the index across a blob read,
/// so a snapshot waits for at most one in-memory step of it. A read in
/// progress outlasts the step; nothing waits on it.
const HELD_STEP: std::time::Duration = std::time::Duration::from_millis(20);
const HELD_IDLE: std::time::Duration = std::time::Duration::from_secs(1);

impl<S> Peer<S>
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
    /// Spawn a production host whose endpoint authenticates with the
    /// typed `identity` and whose pile is configured under `authority`.
    /// No team scope or connection proof exists.
    pub fn new(
        store: S,
        identity: impl Into<iroh::Identity>,
        authority: impl Into<host::SyncAuthority>,
        config: PeerConfig,
    ) -> Result<Self, PeerOpenError> {
        Self::serving(store, identity, authority, config, Vec::new())
    }

    /// [`Peer::new`], with the node's endpoint also serving `protocols`
    /// beside pile sync ([`ServedProtocol`]).
    pub fn serving(
        mut store: S,
        identity: impl Into<iroh::Identity>,
        authority: impl Into<host::SyncAuthority>,
        config: PeerConfig,
        protocols: Vec<ServedProtocol>,
    ) -> Result<Self, PeerOpenError> {
        let daemon = daemon_addresses(&mut store, config.daemon);
        let (sender, receiver, started) =
            host::spawn_serving(identity, authority, config, daemon, protocols)
                .map_err(PeerOpenError::HostStartup)?;
        Ok(Self::assemble(
            store,
            sender,
            receiver,
            Some(started),
            HostState::Running,
        ))
    }

    /// Attach a live acquisition capability without starting a network host.
    ///
    /// Resident reads, snapshots, local writes, flush, and close stay entirely
    /// local and build no serving inventory. The first missing exact-handle
    /// acquisition, explicit fetch, or collection activation starts the host.
    /// Startup is attempted once; a failure is reported by later network
    /// operations without disabling resident store access. No operation here
    /// implicitly creates a durable WANT.
    pub fn lazy(
        store: S,
        identity: impl Into<iroh::Identity>,
        authority: impl Into<host::SyncAuthority>,
        config: PeerConfig,
    ) -> Self {
        let identity = identity.into();
        let (sender, receiver, wiring) = host::wire(identity.endpoint_id(), authority);
        let store = Arc::new(Mutex::new(Some(store)));
        let pile = Arc::downgrade(&store);
        let startup = Box::new(move || {
            // Read when the network is first needed, not at construction.
            let daemon = pile
                .upgrade()
                .and_then(|store| {
                    let mut store = store.lock().expect("store mutex");
                    Some(daemon_addresses(store.as_mut()?, config.daemon))
                })
                .unwrap_or_default();
            host::start(identity, config, daemon, Vec::new(), wiring)
                .map(Some)
                .map_err(PeerOpenError::HostStartup)
        });
        Self::assemble_shared(store, sender, receiver, None, HostState::Dormant(startup))
    }

    /// A resident-only peer: no host is wired to a network, none ever
    /// starts, and nothing is dialled or discovered.
    ///
    /// Resident reads, snapshots, local writes, flush, and close behave as on
    /// a [`lazy`](Self::lazy) peer. A blob that is not here is missing at
    /// once: [`acquire`](Self::acquire) answers `Ok(None)` and a snapshot's
    /// [`get`](PeerSnapshot::get) [`PeerGetError::Missing`], without waiting.
    /// Explicit network operations (collection activation, exact fetches)
    /// are refused as they are on a closed peer, and
    /// [`acquires_remotely`](AsyncBlobStoreAcquire::acquires_remotely) is
    /// `false`, so a miss says only that the bytes are not here.
    ///
    /// [`id`](Self::id) names a fresh handle no endpoint binds, and the
    /// configuration authority is a fresh key: there is no network identity
    /// to choose and no configuration to read.
    pub fn local(store: S) -> Self {
        let authority = SigningKey::from_bytes(&rand::random()).verifying_key();
        let id = EndpointId::from_raw(rand::random());
        let (sender, receiver, _wiring) = host::wire(id, authority);
        Self::assemble(store, sender, receiver, None, HostState::LocalOnly)
    }

    /// A peer with no host of its own that asks the owner of `pile`, over
    /// the owner socket at `socket`, to acquire what is not here
    /// ([`crate::owner`]). It holds no network identity and mints no
    /// endpoint.
    ///
    /// Resident reads, snapshots, local writes, flush, and close behave as
    /// on a [`local`](Self::local) peer. A missing blob is requested from
    /// the owner: once the owner reports it readable, it is read from the
    /// store like any resident blob. Any other answer is a miss, as on a
    /// local peer: [`acquire`](Self::acquire) answers `Ok(None)` and a
    /// snapshot's [`get`](PeerSnapshot::get) [`PeerGetError::Missing`].
    /// [`owner_answer`](Self::owner_answer) says which answer it was --
    /// owner unavailable (nothing was looked up), no provider (naming the
    /// peers the owner contacted) or failed -- and
    /// [`explain_miss`](AsyncBlobStoreAcquire::explain_miss) says it in
    /// words. Like a local peer's, [`id`](Self::id) names a fresh handle no
    /// endpoint binds.
    #[cfg(unix)]
    pub(crate) fn delegating(store: S, pile: &std::path::Path, socket: &std::path::Path) -> Self {
        let authority = SigningKey::from_bytes(&rand::random()).verifying_key();
        let id = EndpointId::from_raw(rand::random());
        let (sender, receiver, _wiring) = host::wire(id, authority);
        let delegation = Arc::new(owner::Delegation::new(pile, socket));
        Self::assemble(store, sender, receiver, None, HostState::Delegating(delegation))
    }

    /// Why the latest acquisition of `handle` brought nothing, when this
    /// peer delegates to an owner.
    fn delegated_miss(&self, handle: Inline<Handle<UnknownBlob>>) -> Option<String> {
        #[cfg(unix)]
        if let HostState::Delegating(delegation) = &self.host.lock().expect("host mutex").state {
            return delegation.answer(handle.raw).map(|answer| answer.describe());
        }
        let _ = handle;
        None
    }

    /// What the pile's owner answered for the latest acquisition of
    /// `handle` that brought nothing, when this peer delegates to an owner:
    /// unavailable, no provider (with the peers contacted) or failed.
    #[cfg(unix)]
    pub fn owner_answer(
        &self,
        handle: Inline<Handle<UnknownBlob>>,
    ) -> Option<crate::owner::OwnerAcquired> {
        match &self.host.lock().expect("host mutex").state {
            HostState::Delegating(delegation) => delegation.answer(handle.raw),
            _ => None,
        }
    }

    /// A cloneable acquirer for this peer's pile, which an owner serves to
    /// other processes of its user ([`crate::owner::OwnerAcquisition`]).
    /// It holds no right beyond exact acquisition into this store.
    #[cfg(unix)]
    pub fn exact_acquirer(&self) -> ExactAcquirer<S> {
        ExactAcquirer {
            store: self.store.clone(),
            latest: self.serving.latest.clone(),
            host: Arc::downgrade(&self.host),
        }
    }

    /// Attach a store to a caller-owned host, most commonly the deterministic
    /// simulator.
    pub fn with_wiring(store: S, sender: NetSender<S::Snapshot>, receiver: NetReceiver) -> Self {
        Self::assemble(store, sender, receiver, None, HostState::Running)
    }

    fn assemble(
        store: S,
        sender: NetSender<S::Snapshot>,
        receiver: NetReceiver,
        started: Option<HostStarted>,
        host: HostState,
    ) -> Self {
        let store = Arc::new(Mutex::new(Some(store)));
        Self::assemble_shared(store, sender, receiver, started, host)
    }

    fn assemble_shared(
        store: Arc<Mutex<Option<S>>>,
        sender: NetSender<S::Snapshot>,
        receiver: NetReceiver,
        started: Option<HostStarted>,
        host: HostState,
    ) -> Self {
        let serving = Arc::new(Serving {
            store: store.clone(),
            latest: Arc::new(Latest::new()),
            sender: sender.clone(),
            publication: Mutex::new(Publication {
                active: PATCH::new(),
                full: PATCH::new(),
                dirty: true,
                last_store_snapshot: None,
                #[cfg(test)]
                rebuilds: 0,
                #[cfg(test)]
                grant_evaluations: 0,
            }),
            last_event_at: Mutex::new(crate::clock::mono_now()),
        });
        sender.install_lander(Arc::new(Lander(Arc::downgrade(&serving))));
        let mut peer = Self {
            store,
            host: Arc::new(Mutex::new(SharedHost {
                state: host,
                sender: sender.clone(),
                started,
            })),
            sender,
            receiver,
            serving,
            reconciler: Reconciler::new(),
            held_driven: false,
        };
        if peer.host_is_running() {
            peer.refresh();
        }
        peer
    }

    fn start_host(&mut self) -> Result<(), PeerOpenError> {
        self.host.lock().expect("host mutex").start()
    }

    /// Whether this peer was built resident-only ([`Self::local`]) and has
    /// not been closed since.
    pub(crate) fn is_local(&self) -> bool {
        matches!(
            self.host.lock().expect("host mutex").state,
            HostState::LocalOnly
        )
    }

    fn host_is_running(&self) -> bool {
        matches!(
            self.host.lock().expect("host mutex").state,
            HostState::Running
        )
    }

    pub fn id(&self) -> EndpointId {
        self.sender.id()
    }

    /// Select optional payload replication, independently of collection READ
    /// admission or activation. The default remains explicit demand only.
    ///
    /// In Shallow and Full the store keeps held sets for `collections` from
    /// the next snapshot on. Only in Full are they published: this side's
    /// peerings for them say it replicates them in full, so that Full
    /// neighbours compare and pull held sets (design 2.9). In Shallow a
    /// held set stays unknown in the serving snapshot, so no references tree
    /// is exchanged and the peering's full flag is unset.
    ///
    /// A Demand selection tracks nothing: Demand reads go through the
    /// snapshot's reader, which validates a copy and fetches a replacement
    /// for a corrupt one, so Demand repairs at the point of read. Demand is
    /// also the default of every short-lived sync, which should not hash
    /// whole closures. (Tracking only grows, so collections an earlier
    /// Shallow or Full selection tracked stay tracked.)
    ///
    /// The first non-empty Shallow or Full selection starts the peer's
    /// held-set thread: a collection's first closure is computed there and
    /// published once whole (until then its held set is unknown, and its
    /// references tree is not exchanged), and neither landing nor this call
    /// waits for it. Whenever it publishes held sets, it observes the store
    /// and publishes a serving snapshot, so a grown held set is exchanged at
    /// once; a step that publishes nothing observes nothing. The thread ends
    /// once the store is gone.
    ///
    /// That thread is the only one that reads for the held sets (a store
    /// snapshot reads no blob for them), and only it repairs what it reads
    /// through a [`Repairing`] store: a blob whose bytes fail validation is
    /// fetched, landed and read back, so it and what is above it join the
    /// held set. A peer's snapshot still reads blobs after it releases the
    /// store mutex, when it rebuilds the serving view (descriptors,
    /// configuration, capability definitions); those reads do not repair.
    /// If the thread cannot start, or another driver owns the store, nothing
    /// builds this peer's held sets: they stay unknown until a driver runs.
    pub fn set_replication(
        &mut self,
        mode: ReplicationMode,
        collections: impl IntoIterator<Item = CollectionHandle>,
    ) {
        let collections: Vec<_> = collections.into_iter().collect();
        let held = mode != ReplicationMode::Demand && !collections.is_empty();
        if held && !self.held_driven {
            // `None`: another driver builds this store's sets now. Only a
            // started thread marks this peer driven, so a later selection
            // asks again once that driver is gone or a failed spawn can be
            // retried.
            let work = self.store().drive_held();
            if let Some(mut work) = work {
                let fetch = self.held_repair();
                let serving = Arc::downgrade(&self.serving);
                // A thread that cannot start drops the work; the queue waits
                // for the next driver, and the held sets stay unknown.
                let spawned =
                    std::thread::Builder::new()
                        .name("held-sets".into())
                        .spawn(move || {
                            // This thread holds no store mutex and no held
                            // index while it reads, so it is the one that may
                            // wait for a fetch and land what it fetched.
                            repair::Repair::install(fetch);
                            // What it publishes is served at once: the
                            // references tree of a new commit's blobs is
                            // exchanged when it moves, not at the landing
                            // task's next reobservation. A step that
                            // published nothing observes nothing.
                            let mut published = work.published();
                            while work.step(HELD_STEP, HELD_IDLE) {
                                let now = work.published();
                                if now != published {
                                    published = now;
                                    match serving.upgrade() {
                                        Some(serving) => serving.reobserve(),
                                        None => break,
                                    }
                                }
                            }
                        });
                match spawned {
                    Ok(_) => self.held_driven = true,
                    Err(error) => {
                        tracing::warn!(%error, "held sets stay unknown: no held-set thread")
                    }
                }
            }
        }
        if held {
            self.store().track_held(collections.iter().copied());
        }
        let mut full = ActiveCollections::new();
        if mode == ReplicationMode::Full {
            for collection in &collections {
                full.insert(&PatchEntry::new(&collection.raw));
            }
        }
        {
            let mut publication = self.serving.publication.lock().expect("publication mutex");
            publication.dirty |= publication.full != full;
            publication.full = full;
        }
        self.reconciler.set_replication(mode, collections);
        self.refresh();
    }

    /// How the held-set thread repairs a corrupt blob: fetch a verified copy
    /// on the thread's own runtime, waiting for it, land it under the store
    /// mutex, and read it back from the store snapshot that lands it
    /// ([`Latest::land`], the step a fetched read takes). The put consumes
    /// the fetched blob, so what the scan reads is the store's bytes, not the
    /// network's buffer. Holds the peer weakly: the thread keeps no store
    /// alive.
    fn held_repair(&self) -> impl FnMut(RawHash) -> Option<Bytes> + Send + 'static + use<S> {
        let serving = Arc::downgrade(&self.serving);
        let host = Arc::downgrade(&self.host);
        let mut runtime = None;
        move |hash| {
            let sender = {
                let host = host.upgrade()?;
                let mut host = host.lock().expect("host mutex");
                if let Err(error) = host.start() {
                    tracing::warn!(%error, "cannot start held-set repair fetch");
                    return None;
                }
                host.sender.clone()
            };
            let runtime = match &mut runtime {
                Some(runtime) => runtime,
                None => match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(built) => runtime.insert(built),
                    Err(error) => {
                        tracing::warn!(%error, "no runtime for held-set repair");
                        return None;
                    }
                },
            };
            let verified =
                runtime.block_on(sender.fetch_blob(hash, host::INTERACTIVE_FETCH_DEADLINE))?;
            let serving = serving.upgrade()?;
            let mut guard = serving.store.lock().expect("store mutex");
            // Beside the corrupt copy, as a fetched read lands it.
            let landed = serving.latest.land(guard.as_mut()?, verified);
            drop(guard);
            let landed = landed
                .map_err(|error| tracing::warn!(%error, "held-set repair"))
                .ok()?;
            BlobStoreGet::get::<Bytes, UnknownBlob>(&landed, Inline::new(hash)).ok()
        }
    }

    /// Continue hydration from `hydration`, an answer already advanced over
    /// earlier snapshots of this peer's store -- typically a climb over the
    /// pile before the peer was assembled
    /// ([`crate::reconcile::climb`]) -- instead of from empty. It replaces
    /// any answer held. The next
    /// [`Self::reconcile`] advances it to that pass's snapshot, and anything
    /// that is not an append since (another store, a changed selection)
    /// resets it there, so adopting a stale answer costs a reread, never a
    /// wrong one. Ignored in [`ReplicationMode::Demand`].
    pub fn adopt_hydration(&mut self, hydration: crate::reconcile::Hydration<S::Snapshot>) {
        self.reconciler.adopt_hydration(hydration);
    }

    /// Service one bounded hydration quantum from a coherent local snapshot.
    /// Network reads hold no store lock; verified results land serially and
    /// the completed batch is published once through `refresh`.
    ///
    /// Cancellation leaves retry/traversal state here in the peer, drops all
    /// outstanding fetches, and leaves landed bytes for the next refresh.
    pub async fn reconcile(&mut self) -> ReconcileStats {
        let snapshot = match self.snapshot() {
            Ok(snapshot) => snapshot,
            Err(error) => {
                tracing::warn!(%error, "store snapshot unavailable; skipping reconcile pass");
                return ReconcileStats::default();
            }
        };
        let stats = self.reconciler.tick_snapshot(snapshot).await;
        if stats.landed != 0 {
            self.refresh();
        }
        stats
    }

    /// Inspect local runtime evidence without refreshing the store, starting a
    /// lazy host, issuing probes, or changing the observation's age.
    pub fn health(&self) -> Arc<crate::health::HealthSnapshot> {
        self.sender.health()
    }

    /// Obtain a read-only live health handle that remains usable while this
    /// peer is mutably borrowed by reconciliation. Starts no lazy host.
    pub fn health_observer(&self) -> crate::health::HealthObserver {
        self.sender.health_observer()
    }

    pub(crate) fn reconciler(&self) -> &Reconciler {
        &self.reconciler
    }

    /// The local sockets this peer's endpoint is bound to now
    /// ([`PeerConfig::bind`](crate::host::PeerConfig::bind)). Empty for
    /// caller-owned wiring and for a lazy peer whose host has not started.
    /// This accessor never starts a host.
    pub fn bound_sockets(&self) -> Vec<std::net::SocketAddr> {
        self.host
            .lock()
            .expect("host mutex")
            .started
            .as_ref()
            .map(HostStarted::bound)
            .unwrap_or_default()
    }

    /// When this peer last received anything: evidence the host passed
    /// outside walks, drained by [`Self::refresh`], or values a walk landed.
    pub fn last_event_at(&self) -> crate::clock::Mono {
        *self
            .serving
            .last_event_at
            .lock()
            .expect("event clock mutex")
    }

    /// Activate one collection for serving, repair, and peering.
    ///
    /// This is ephemeral process state. It writes no OFFER/GOSSIP marker and
    /// creates no global collection registry.
    /// A lazy peer starts its host here. A startup failure is logged and leaves
    /// the collection inactive; local store operations remain available.
    pub fn activate_collection(&mut self, collection: CollectionHandle) {
        self.activate_collections([collection]);
    }

    /// Activate several collections and publish one coherent serving snapshot.
    ///
    /// Activation is ephemeral process state, just like
    /// [`Self::activate_collection`]. Batching only collapses the refresh
    /// boundary: every supplied handle is visible together in the one snapshot
    /// published after the iterator has been consumed.
    pub fn activate_collections(
        &mut self,
        collections: impl IntoIterator<Item = CollectionHandle>,
    ) {
        if let Err(error) = self.start_host() {
            tracing::warn!(%error, "cannot activate collections on network host");
            return;
        }
        {
            let mut publication = self.serving.publication.lock().expect("publication mutex");
            for collection in collections {
                publication.dirty |= publication.active.get(&collection.raw).is_none();
                publication.active.insert(&PatchEntry::new(&collection.raw));
            }
            self.sender.observe_active_collections(&publication.active);
        }
        self.refresh();
    }

    /// Discover and fetch the exact bytes named by bearer handle `H`.
    /// Polling this explicit network operation starts a dormant host. Merely
    /// constructing or dropping its owned future starts no network work.
    pub fn fetch_blob(
        &self,
        hash: RawHash,
    ) -> impl Future<Output = Option<Bytes>> + Send + 'static + use<S> {
        self.fetch_blob_with_deadline(hash, host::INTERACTIVE_FETCH_DEADLINE)
    }

    /// Discover and fetch the exact bytes named by bearer handle `H`, bounded
    /// by the caller's deadline.
    /// The future owns its network handles, not a borrow of the store. This
    /// permits serial local landing while other exact fetches remain pending.
    pub fn fetch_blob_with_deadline(
        &self,
        hash: RawHash,
        budget: std::time::Duration,
    ) -> impl Future<Output = Option<Bytes>> + Send + 'static + use<S> {
        let fetch = self.fetch_verified_with_deadline(hash, budget);
        async move { fetch.await.map(|blob| blob.bytes) }
    }

    /// The same fetch, keeping Blob's cached content handle so an internal
    /// landing can append it without hashing the bytes again.
    pub(crate) fn fetch_verified_with_deadline(
        &self,
        hash: RawHash,
        budget: std::time::Duration,
    ) -> impl Future<Output = Option<Blob<UnknownBlob>>> + Send + 'static + use<S> {
        let host = self.host.clone();
        let sender = self.sender.clone();
        async move {
            let started = host.lock().expect("host mutex").start();
            if let Err(error) = started {
                tracing::warn!(%error, "cannot start exact-blob fetch");
                return None;
            }
            // No host or store guard crosses the network await.
            sender.fetch_blob(hash, budget).await
        }
    }

    /// Drain the evidence the host passed outside walks (descriptor warmups
    /// and grants) and replace the immutable active-collection
    /// snapshot without flushing the backend. Walks land through the host's
    /// landing task, which also reobserves external appends on its own timer;
    /// calling this reobserves them at once.
    pub fn refresh(&mut self) {
        if let Err(error) = self.try_refresh() {
            tracing::warn!(%error, "collection serving snapshot unavailable");
        }
    }

    /// Drain pending network evidence and publish one coherent store snapshot.
    pub fn try_refresh(&mut self) -> Result<(), PeerSnapshotError<S::SnapshotError>> {
        self.refresh_observed().map(drop)
    }

    /// [`Self::try_refresh`], returning the store snapshot it published, or
    /// `None` when the host is not running and nothing was observed.
    fn refresh_observed(
        &mut self,
    ) -> Result<Option<S::Snapshot>, PeerSnapshotError<S::SnapshotError>> {
        // A local observation must not start networking, build bearer indexes,
        // or enqueue serving/provider notices for a dormant host.
        if !self.host_is_running() {
            return Ok(None);
        }
        self.sender.observe_store(|health| {
            health.last_refresh_started_at = Some(crate::clock::mono_now());
        });
        let serving = self.serving.clone();
        let mut publication = serving.publication.lock().expect("publication mutex");
        let result = self.refresh_checked(&mut publication);
        self.sender.observe_store(|health| {
            let now = crate::clock::mono_now();
            health.last_refresh_completed_at = Some(now);
            if result.is_err() {
                health.last_failure_at = Some(now);
                health.last_failure = Some(match &result {
                    Err(PeerSnapshotError::Store(_)) => crate::health::StoreFailure::Snapshot,
                    _ => crate::health::StoreFailure::Refresh,
                });
            }
        });
        if result.is_err() {
            serving.withdraw(&mut publication);
        }
        result.map(Some)
    }

    fn refresh_checked(
        &mut self,
        publication: &mut Publication<S::Snapshot>,
    ) -> Result<S::Snapshot, PeerSnapshotError<S::SnapshotError>> {
        let mut incoming = Vec::new();
        for _ in 0..MAX_ADMISSION_BRIDGE_BATCHES {
            let Some(event) = self.receiver.try_recv() else {
                break;
            };
            *self
                .serving
                .last_event_at
                .lock()
                .expect("event clock mutex") = crate::clock::mono_now();
            incoming.push(event);
        }

        let received_batches = incoming.len();
        let received = incoming.iter().map(|batch| batch.len()).sum::<usize>();
        let mut guard = self.store.lock().expect("store mutex");
        let store = guard.as_mut().expect("a live Peer owns its backend");
        for batch in incoming {
            for event in batch.into_events() {
                match event {
                    NetEvent::Held { collection, handle } => {
                        store.note_held(collection, Inline::new(handle));
                    }
                    NetEvent::Blob(verified) => {
                        // Verified on the wire against the handle it was fetched
                        // by; it lands under that handle without a second hash.
                        match store.put::<UnknownBlob, _>(verified) {
                            Ok(_) => {}
                            Err(error) => {
                                return Err(PeerSnapshotError::Overlay(anyhow::anyhow!(
                                    "landing network blob failed: {error:?}"
                                )));
                            }
                        }
                    }
                    NetEvent::CollectionRecord(record) => match store.insert(record) {
                        Ok(()) => {}
                        Err(error) => {
                            tracing::warn!(?error, "admitting collection repair record failed")
                        }
                    },
                    // Proof repair carries complete inline evidence, not blob
                    // demand. No content closure is implied by admission. A
                    // proof that fails is dropped; the rest still land.
                    NetEvent::CapabilityProof(proof) => {
                        if let Err(error) = store.insert_proof(proof) {
                            tracing::warn!(
                                ?error,
                                "admitting collection authorization proof failed"
                            )
                        }
                    }
                    NetEvent::KeyedProof(proof) => {
                        if let Err(error) = store.insert_keyed_proof(&proof) {
                            tracing::warn!(%error, "admitting keyed authorization proof failed")
                        }
                    }
                    NetEvent::KeyedFoundation(claim) => {
                        if let Err(error) = store.insert_keyed_foundation(&claim) {
                            tracing::warn!(%error, "retaining keyed foundation claim failed")
                        }
                    }
                }
            }
        }
        if received != 0 {
            tracing::debug!(
                received,
                received_batches,
                "collection repair admission applied"
            );
        }
        let snapshot = self
            .serving
            .latest
            .advance(store)
            .map_err(PeerSnapshotError::Store)?;
        // Publication reads only the frozen snapshot; landing and reconcile
        // need not wait for it.
        drop(guard);
        self.serving
            .publish(publication, snapshot.clone(), received != 0)
            .map_err(PeerSnapshotError::Overlay)?;
        Ok(snapshot)
    }

    /// Serving snapshots built so far.
    #[cfg(test)]
    fn serving_snapshot_rebuilds(&self) -> usize {
        self.serving.publication.lock().unwrap().rebuilds
    }

    /// Grant-index evaluations behind the installed serving snapshot; zero
    /// when no grant index was ever built.
    #[cfg(test)]
    fn grant_index_evaluations(&self) -> u64 {
        self.serving.publication.lock().unwrap().grant_evaluations
    }

    /// Whether a store observation underlies the serving snapshot.
    #[cfg(test)]
    fn observed(&self) -> bool {
        self.serving
            .publication
            .lock()
            .unwrap()
            .last_store_snapshot
            .is_some()
    }

    /// Borrow the local backend without starting the host.
    /// Drop this guard before calling another peer operation or awaiting I/O.
    pub fn store(&self) -> impl DerefMut<Target = S> + '_ {
        StoreGuard(self.store.lock().expect("store mutex"))
    }

    /// Subscribe to this peer's frozen backing-store snapshots.
    ///
    /// The first item is the latest snapshot available when polled. If none
    /// has been published, the stream waits for the first. Later items may
    /// coalesce: each subscriber sees the newest snapshot when it catches up.
    /// Holding an item leaves the peer free to publish and the item frozen.
    ///
    /// A running peer publishes on refresh and incoming landing. A local or
    /// dormant peer publishes when it takes a snapshot. Subscribing neither
    /// starts the host nor takes a snapshot. Publications can have identical
    /// contents. Explicit shutdown or close ends the stream, including for a
    /// subscriber that has yet to consume the latest item.
    ///
    /// ```
    /// use futures::StreamExt;
    /// use triblespace_core::repo::{SnapshotSource, memoryrepo::MemoryRepo};
    /// use triblespace_net::peer::Peer;
    ///
    /// # async fn observe() {
    /// let mut peer = Peer::local(MemoryRepo::default());
    /// let mut snapshots = std::pin::pin!(peer.subscribe_snapshots());
    /// peer.snapshot().unwrap();
    /// let frozen = snapshots.next().await.unwrap();
    /// # }
    /// ```
    pub fn subscribe_snapshots(&self) -> impl futures::Stream<Item = S::Snapshot> + use<S> {
        use futures::StreamExt;

        let latest = &self.serving.latest;
        let mut receiver = latest.cell.subscribe();
        if receiver.borrow().is_some() || latest.closed.load(Ordering::Relaxed) {
            receiver.mark_changed();
        }
        futures::stream::unfold(receiver, |mut receiver| async move {
            receiver.changed().await.ok()?;
            let snapshot = receiver.borrow_and_update().as_ref()?.1.clone();
            Some((snapshot, receiver))
        })
        .fuse()
    }

    /// Host shutdown: withdraw the published observation and explicitly
    /// stop/join the native host. Call off UI/runtime threads, after
    /// cancelling outstanding local acquisition futures. Retained readers
    /// cannot restart a closed host.
    ///
    /// The peer keeps its backend: [`store`](Self::store), writes and
    /// snapshots still work, and a retained reader still reads newer local
    /// blobs through the store mutex. Only the lock-free latest snapshot is
    /// closed, so no reader, writer or landing publishes into it again.
    /// [`into_store`](Self::into_store) is the consuming close.
    pub fn shutdown_and_join(&mut self) -> anyhow::Result<()> {
        self.serving
            .withdraw(&mut self.serving.publication.lock().expect("publication mutex"));
        self.serving.latest.close();
        let started = {
            let mut host = self.host.lock().expect("host mutex");
            host.state = HostState::Closed;
            host.started.take()
        };
        match started {
            Some(started) => started.shutdown_and_join(),
            None => Ok(()),
        }
    }

    /// Consuming close: withdraw serving snapshots and release host
    /// ownership before returning the local backend. This does not itself
    /// flush or close the backend ([`StorageClose::close`] does both).
    ///
    /// Unlike [`shutdown_and_join`](Self::shutdown_and_join), the backend
    /// leaves the peer: a retained reader reads only what it captured, and
    /// a read beyond that errors as closed.
    pub fn into_store(self) -> S {
        self.serving
            .withdraw(&mut self.serving.publication.lock().expect("publication mutex"));
        self.serving.latest.close();
        {
            let mut host = self.host.lock().expect("host mutex");
            host.state = HostState::Closed;
            host.started = None;
        }
        self.store
            .lock()
            .expect("store mutex")
            .take()
            .expect("a live Peer owns its backend")
    }

    /// Freeze the backend without changing the host's serving observation.
    fn snapshot_from_store(
        &mut self,
    ) -> Result<PeerSnapshot<S>, PeerSnapshotError<S::SnapshotError>> {
        let frozen = self
            .serving
            .latest
            .advance(&mut *self.store())
            .map_err(PeerSnapshotError::Store)?;
        Ok(self.peer_snapshot(frozen))
    }

    fn peer_snapshot(&self, frozen: S::Snapshot) -> PeerSnapshot<S> {
        PeerSnapshot {
            frozen,
            store: self.store.clone(),
            latest: self.serving.latest.clone(),
            host: Arc::downgrade(&self.host),
        }
    }

    pub fn try_local(&mut self, hash: RawHash) -> Option<Bytes> {
        BlobStoreGet::get::<Bytes, UnknownBlob>(&self.snapshot().ok()?, Inline::new(hash)).ok()
    }

    /// Read an exact handle locally or acquire it from the network.
    ///
    /// Acquired bytes are verified against `handle` on the wire, cached by the
    /// backing store's `put`, and read back from the store, so the returned
    /// bytes are the store's: on a pile, its own mapping, independent of the
    /// receive buffer; a store that keeps the bytes it is given (such as
    /// `MemoryBlobStore`) may keep the receive backing. This operation never records a
    /// WANT; durable delegation is an explicit [`WantStore::want`] operation.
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

impl<S> AsyncBlobStoreAcquire for Peer<S>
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
    ) -> impl std::future::Future<Output = Result<Option<Bytes>, Self::AcquireError>> + Send {
        Peer::acquire(self, handle)
    }

    /// A peer asks the network for what is not here, unless it is
    /// [`local`](Peer::local).
    fn acquires_remotely(&self) -> bool {
        !self.is_local()
    }

    fn explain_miss(&self, handle: Inline<Handle<UnknownBlob>>) -> Option<String> {
        self.delegated_miss(handle)
    }
}

impl<S> CollectionStore for Peer<S>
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
        self.store().insert(record)
    }
}

impl<S> CapabilityProofStore for Peer<S>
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
        self.store().insert_proof(proof)
    }
}

/// Keyed ATTACH goes to the local store, like a capability proof: the
/// store signs and appends it, and believes it only when opened as the key.
impl<S> KeyedAttachStore for Peer<S>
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
        self.store()
            .attach_keyed(signer, attached, node, attachment)
    }
}

/// Keyed MERGE goes strictly to the local store; never transmitted on the wire.
impl<S> KeyedMergeStore for Peer<S>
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
        self.store()
            .merge_keyed(signer, collection, inputs, result)
    }
}

impl<S> KeyedProofStore for Peer<S>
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

    fn insert_keyed_proof(
        &mut self,
        proof: &triblespace_core::capability::keyed::KeyedCapabilityProof,
    ) -> Result<(), Self::KeyedInsertError> {
        self.store().insert_keyed_proof(proof)
    }
}

impl<S> KeyedCommitStore for Peer<S>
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
        self.store().insert_keyed_foundation(claim)
    }
}

impl<S> BlobStorePut for Peer<S>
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

    fn put<Sch, T>(&mut self, item: T) -> Result<Inline<Handle<Sch>>, Self::PutError>
    where
        Sch: BlobEncoding + 'static,
        T: IntoBlob<Sch>,
        Handle<Sch>: InlineEncoding,
    {
        self.store().put(item)
    }
}

impl<S> SnapshotSource for Peer<S>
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

    /// A running host's refresh takes the one store snapshot this returns:
    /// the store advances once. A dormant peer only freezes the store.
    fn snapshot(&mut self) -> Result<Self::Snapshot, Self::SnapshotError> {
        match self.refresh_observed()? {
            Some(frozen) => Ok(self.peer_snapshot(frozen)),
            None => self.snapshot_from_store(),
        }
    }
}

impl<S> StorageFlush for Peer<S>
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
        self.store().flush()
    }
}

impl<S> StorageClose for Peer<S>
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
        self.into_store().close()
    }
}

#[cfg(test)]
mod reader_counts;

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ed25519_dalek::SigningKey;
    use iroh_base::EndpointId;
    use triblespace_core::capability::{CapabilityProof, CapabilityResource};
    use triblespace_core::collection::{
        AdmissionPolicy, CollectionPolicy, CollectionRead, CollectionSnapshotExt,
        CollectionStoreExt,
    };
    use triblespace_core::metadata;
    use triblespace_core::prelude::entity;
    use triblespace_core::repo::memoryrepo::MemoryRepo;
    use triblespace_core::repo::pile::Pile;
    use triblespace_core::repo::{BlobStoreList, CapabilityProofRead, Store, WantRead};

    use crate::channel::NetEventBatch;

    use super::*;

    /// A process that opens a pile with its key reads where the pile's sync
    /// daemon listens from the pile's configuration, and nothing for a key
    /// whose daemon recorded nothing.
    #[test]
    fn the_daemon_addresses_are_read_from_the_pile_configuration() {
        use triblespace_core::collection::private_policy;
        use triblespace_core::collection::selection::{
            CONFIG_COLLECTION_NAME, write_sync_addresses,
        };

        let key = SigningKey::from_bytes(&[0x61; 32]);
        let daemon = key.verifying_key();
        let other = SigningKey::from_bytes(&[0x62; 32]).verifying_key();
        let addresses: Vec<std::net::SocketAddr> = ["127.0.0.1:7001", "[::1]:7001"]
            .map(|text| text.parse().unwrap())
            .into();
        let mut store = MemoryRepo::default();
        // The endpoint handle plays no part in finding the addresses: they
        // are in the register the authority wrote.
        let named = |authority: VerifyingKey| {
            Some(host::SyncDaemon::with_authority(
                EndpointId::from_raw([0x63; 32]),
                authority,
            ))
        };
        assert!(daemon_addresses(&mut store, named(daemon)).is_empty());
        let config = store
            .collection(CONFIG_COLLECTION_NAME, private_policy(daemon))
            .unwrap();
        write_sync_addresses(&mut store, config, &key, daemon, addresses.clone()).unwrap();
        assert_eq!(daemon_addresses(&mut store, named(daemon)), addresses);
        assert!(daemon_addresses(&mut store, None).is_empty());
        assert!(daemon_addresses(&mut store, named(other)).is_empty());
        let unnamed = Some(host::SyncDaemon::endpoint(EndpointId::from_raw([0x63; 32])));
        assert!(daemon_addresses(&mut store, unnamed).is_empty());
    }

    fn foreground_config() -> PeerConfig {
        PeerConfig {
            daemon: None,
            provider_publication_budget: Some(0),
            bind: None,
            relays: Vec::new(),
            mesh: None,
        }
    }

    struct ExactBlob {
        hash: RawHash,
        bytes: Bytes,
        requests: Arc<AtomicUsize>,
    }

    impl host::NetCapability for ExactBlob {
        fn fetch_blob(
            &self,
            hash: RawHash,
        ) -> futures::future::BoxFuture<'static, Option<Blob<UnknownBlob>>> {
            self.requests.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(
                (hash == self.hash)
                    .then(|| Blob::<UnknownBlob>::new(self.bytes.clone()))
                    .filter(|blob| blob.get_handle().raw == hash),
            ))
        }
    }

    #[test]
    fn peer_is_a_live_collection_store() {
        fn assert_live_collection_store<S>()
        where
            S: Store + AsyncBlobStoreAcquire,
        {
        }

        assert_live_collection_store::<Peer<MemoryRepo>>();
    }

    #[test]
    fn lazy_resident_reads_writes_and_snapshots_stay_dormant_without_a_runtime() {
        let key = SigningKey::from_bytes(&[81; 32]);
        let bytes = Bytes::from_source(vec![1_u8, 2, 3]);
        let mut store = MemoryRepo::default();
        let handle = store.put::<UnknownBlob, _>(bytes.clone()).unwrap();
        let mut peer = Peer::lazy(
            store,
            crate::identity::seeded_identity(&key),
            key.verifying_key(),
            foreground_config(),
        );
        let health = peer.health();
        assert_eq!(health.observed_at, None);
        let before = peer.snapshot().unwrap();

        assert_eq!(
            futures::executor::block_on(peer.acquire(handle)).unwrap(),
            Some(bytes)
        );
        let later = peer
            .put::<UnknownBlob, _>(Bytes::from_source(vec![4_u8, 5, 6]))
            .unwrap();
        peer.flush().unwrap();
        peer.refresh();
        let after = peer.snapshot().unwrap();

        assert!(!before.contains_blob(later).unwrap());
        assert!(after.contains_blob(later).unwrap());
        assert_eq!(after.wants().unwrap().count(), 0);
        assert!(matches!(
            peer.host.lock().unwrap().state,
            HostState::Dormant(_)
        ));
        assert!(peer.bound_sockets().is_empty());
        assert!(peer.sender.current_snapshot().is_none());
        assert!(!peer.observed());
        assert_eq!(peer.serving_snapshot_rebuilds(), 0);
        peer.close().unwrap();
    }

    #[tokio::test]
    async fn exact_fetch_futures_are_owned_lazy_and_do_not_borrow_the_writer() {
        let key = SigningKey::from_bytes(&[82; 32]);
        let bytes = Bytes::from_source(b"owned exact fetch".to_vec());
        let mut source = MemoryRepo::default();
        let handle = source.put::<UnknownBlob, _>(bytes.clone()).unwrap();
        let starts = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let (sender, receiver, wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let start_count = starts.clone();
        let capability = Arc::new(ExactBlob {
            hash: handle.raw,
            bytes: bytes.clone(),
            requests: requests.clone(),
        });
        let mut peer = Peer::assemble(
            MemoryRepo::default(),
            sender,
            receiver,
            None,
            HostState::Dormant(Box::new(move || {
                start_count.fetch_add(1, Ordering::SeqCst);
                wiring.install_test_capability(capability);
                Ok(None)
            })),
        );
        drop(peer.fetch_blob(handle.raw));
        drop(peer.fetch_blob_with_deadline(handle.raw, std::time::Duration::from_secs(1)));
        let fetching = peer.fetch_blob(handle.raw);
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        assert_eq!(requests.load(Ordering::SeqCst), 0);
        // These mutable operations compile and remain local while an owned
        // future exists. Polling, not preparation, starts the endpoint.
        peer.put::<UnknownBlob, _>(Bytes::from_source(b"local write".to_vec()))
            .unwrap();
        peer.refresh();
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        assert_eq!(fetching.await, Some(bytes.clone()));
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        assert!(!peer.snapshot().unwrap().contains_blob(handle).unwrap());

        let never_started = peer.fetch_blob(handle.raw);
        peer.close().unwrap();
        assert!(never_started.await.is_none());
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    /// Values a walk lands are events, as evidence passed outside walks is:
    /// `trible pile net sync --quiescent-for` keeps running while walks
    /// repair records.
    #[tokio::test]
    async fn values_a_walk_lands_are_events() {
        use futures::{FutureExt, StreamExt};

        let key = SigningKey::from_bytes(&[84; 32]);
        let (sender, receiver, _wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let mut peer = Peer::with_wiring(MemoryRepo::default(), sender, receiver);
        let before = peer.last_event_at();
        let mut snapshots = std::pin::pin!(peer.subscribe_snapshots());
        let before_landing = snapshots.next().now_or_never().unwrap().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let blob = Blob::<UnknownBlob>::new(Bytes::from_source(b"landed by a walk".to_vec()));
        let handle = blob.get_handle();
        let lander = Lander(Arc::downgrade(&peer.serving));
        assert_eq!(lander.land(vec![NetEvent::Blob(blob)]), [true]);
        assert!(peer.last_event_at() > before);
        assert!(!before_landing.contains_blob(handle).unwrap());
        let landed = snapshots.next().now_or_never().unwrap().unwrap();
        assert!(landed.contains_blob(handle).unwrap());
        peer.refresh();
        assert!(snapshots.next().now_or_never().unwrap().is_some());
    }

    /// A Full selection made while another driver owns the store leaves the
    /// peer undriven (only that driver builds the held sets), and a later one
    /// starts its thread once that driver is gone: the peer's held sets are
    /// not left unknown for good.
    #[tokio::test]
    async fn full_replication_drives_held_sets_once_another_driver_is_gone() {
        use triblespace_core::collection::HeldStore;
        let key = SigningKey::from_bytes(&[87; 32]);
        let mut store = MemoryRepo::default();
        let collection = store
            .collection(
                "held-set driver retry",
                CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open),
            )
            .unwrap()
            .handle();
        let (sender, receiver, _wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let mut peer = Peer::with_wiring(store, sender, receiver);
        let external = peer.store().drive_held().expect("the first driver");
        peer.set_replication(ReplicationMode::Full, [collection]);
        assert!(!peer.held_driven, "another driver owns the store");
        drop(external);
        peer.set_replication(ReplicationMode::Full, [collection]);
        assert!(peer.held_driven, "the peer drives once the other is gone");
    }

    /// Full replication builds a collection's first closure on the peer's
    /// held-set thread: its held set is unknown until the thread publishes
    /// it whole, while nothing but snapshots that read nothing runs here and
    /// landing goes on.
    #[tokio::test]
    async fn full_replication_builds_held_sets_on_their_own_thread() {
        use triblespace_core::collection::{
            CollectionCommit, CollectionRecord, CollectionStore, empty_metadata_handle,
        };
        let key = SigningKey::from_bytes(&[86; 32]);
        let mut store = MemoryRepo::default();
        let collection = store
            .collection(
                "held-set thread",
                CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open),
            )
            .unwrap()
            .handle();
        let leaves: Vec<RawHash> = (0..600_u32)
            .map(|leaf| {
                store
                    .put::<UnknownBlob, _>(Bytes::from_source(leaf.to_be_bytes().to_vec()))
                    .unwrap()
                    .raw
            })
            .collect();
        let payload: Vec<u8> = leaves.iter().flatten().copied().collect();
        let data = store
            .put::<UnknownBlob, _>(Bytes::from_source(payload))
            .unwrap()
            .raw;
        store
            .insert(CollectionRecord::Commit(CollectionCommit::sign(
                &key,
                collection,
                Inline::new(data),
                empty_metadata_handle(),
            )))
            .unwrap();
        let (sender, receiver, _wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let mut peer = Peer::with_wiring(store, sender, receiver);
        peer.set_replication(ReplicationMode::Full, [collection]);
        let lander = Lander(Arc::downgrade(&peer.serving));
        let blob = Blob::<UnknownBlob>::new(Bytes::from_source(b"landed beside".to_vec()));
        assert_eq!(lander.land(vec![NetEvent::Blob(blob)]), [true]);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if let Some(held) = HeldRead::held(&peer.snapshot().unwrap(), collection) {
                assert!(held.has_prefix(&data), "a published set is whole");
                assert!(leaves.iter().all(|leaf| held.has_prefix(leaf)));
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the held-set thread completes the build"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// Held sets are tracked outside Demand and built on the held-set
    /// thread, but published only for a collection replicated in full:
    /// Shallow leaves the serving snapshot's set unknown although the store
    /// built it, Full publishes the same set, and moving back to Shallow
    /// withdraws it.
    #[tokio::test]
    async fn held_sets_are_built_in_shallow_and_published_only_in_full() {
        use triblespace_core::collection::{
            CollectionCommit, CollectionRecord, CollectionStore, empty_metadata_handle,
        };
        let key = SigningKey::from_bytes(&[88; 32]);
        let mut store = MemoryRepo::default();
        let collection = store
            .collection(
                "held sets outside full",
                CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open),
            )
            .unwrap()
            .handle();
        let data = store
            .put::<UnknownBlob, _>(Bytes::from_source(b"held outside full".to_vec()))
            .unwrap()
            .raw;
        store
            .insert(CollectionRecord::Commit(CollectionCommit::sign(
                &key,
                collection,
                Inline::new(data),
                empty_metadata_handle(),
            )))
            .unwrap();
        let (sender, receiver, _wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let mut peer = Peer::with_wiring(store, sender, receiver);
        peer.activate_collection(collection);
        let served = |peer: &mut Peer<MemoryRepo>| {
            peer.refresh();
            let serving = peer.sender.current_snapshot().expect("a serving snapshot");
            let pinned = serving
                .collection(collection)
                .expect("the collection is active");
            (
                pinned.held_known(),
                serving.full(collection),
                pinned.repair().blob_inventory().has_prefix(&data),
            )
        };

        peer.set_replication(ReplicationMode::Shallow, [collection]);
        assert!(
            peer.held_driven,
            "a Shallow selection starts the held-set thread"
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let built = loop {
            if let Some(held) = HeldRead::held(&peer.snapshot().unwrap(), collection) {
                break held;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the store builds the held set in Shallow"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert!(built.has_prefix(&data));
        assert_eq!(
            served(&mut peer),
            (false, false, false),
            "a Shallow collection's held set is unknown in the serving snapshot"
        );

        peer.set_replication(ReplicationMode::Full, [collection]);
        assert_eq!(served(&mut peer), (true, true, true), "Full publishes it");

        peer.set_replication(ReplicationMode::Shallow, [collection]);
        assert_eq!(
            served(&mut peer),
            (false, false, false),
            "leaving Full withdraws it"
        );
    }

    /// Demand keeps no held sets: a Demand selection starts no held-set
    /// thread and tracks nothing, so a snapshot knows no held set for the
    /// selected collection. Shallow afterwards starts both.
    #[tokio::test]
    async fn a_demand_selection_tracks_no_held_sets() {
        use triblespace_core::collection::{
            CollectionCommit, CollectionRecord, CollectionStore, empty_metadata_handle,
        };
        let key = SigningKey::from_bytes(&[89; 32]);
        let mut store = MemoryRepo::default();
        let collection = store
            .collection(
                "no held sets in demand",
                CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open),
            )
            .unwrap()
            .handle();
        let data = store
            .put::<UnknownBlob, _>(Bytes::from_source(b"demand holds nothing".to_vec()))
            .unwrap()
            .raw;
        store
            .insert(CollectionRecord::Commit(CollectionCommit::sign(
                &key,
                collection,
                Inline::new(data),
                empty_metadata_handle(),
            )))
            .unwrap();
        let (sender, receiver, _wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let mut peer = Peer::with_wiring(store, sender, receiver);
        peer.activate_collection(collection);

        peer.set_replication(ReplicationMode::Demand, [collection]);
        let known = |peer: &mut Peer<MemoryRepo>| {
            HeldRead::held(&peer.snapshot().unwrap(), collection).is_some()
        };
        assert_eq!(
            (peer.held_driven, known(&mut peer)),
            (false, false),
            "Demand starts no held-set thread and tracks nothing"
        );

        peer.set_replication(ReplicationMode::Shallow, std::iter::empty());
        assert!(!peer.held_driven, "an empty selection starts no thread");

        peer.set_replication(ReplicationMode::Shallow, [collection]);
        assert!(peer.held_driven, "Shallow starts the held-set thread");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !known(&mut peer) {
            assert!(
                std::time::Instant::now() < deadline,
                "Shallow tracks the collection"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[tokio::test]
    async fn lazy_misses_start_once_and_acquire_without_changing_frozen_snapshots_or_wants() {
        let key = SigningKey::from_bytes(&[82; 32]);
        let bytes = Bytes::from_source(vec![7_u8, 8, 9]);
        let mut source = MemoryRepo::default();
        let handle = source.put::<UnknownBlob, _>(bytes.clone()).unwrap();
        let starts = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let (sender, receiver, wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let start_count = starts.clone();
        let capability = Arc::new(ExactBlob {
            hash: handle.raw,
            bytes: bytes.clone(),
            requests: requests.clone(),
        });
        let startup = Box::new(move || {
            start_count.fetch_add(1, Ordering::SeqCst);
            wiring.install_test_capability(capability);
            Ok(None)
        });
        let mut peer = Peer::assemble(
            MemoryRepo::default(),
            sender,
            receiver,
            None,
            HostState::Dormant(startup),
        );
        let before = peer.snapshot().unwrap();

        assert_eq!(peer.acquire(handle).await.unwrap(), Some(bytes.clone()));
        assert_eq!(peer.acquire(handle).await.unwrap(), Some(bytes));
        let missing = Inline::<Handle<UnknownBlob>>::new([0x53; 32]);
        assert!(peer.acquire(missing).await.unwrap().is_none());

        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(requests.load(Ordering::SeqCst), 2);
        assert!(!before.contains_blob(handle).unwrap());
        assert!(BlobStoreGet::get::<Bytes, UnknownBlob>(&before, handle).is_err());
        let after = peer.snapshot().unwrap();
        assert!(after.contains_blob(handle).unwrap());
        assert_eq!(after.wants().unwrap().count(), 0);
        assert!(peer.host_is_running());
        peer.close().unwrap();
    }

    #[tokio::test]
    async fn snapshot_get_fetches_once_without_advancing_records_proofs_or_cover() {
        let key = SigningKey::from_bytes(&[70; 32]);
        let mut store = MemoryRepo::default();
        let collection = store
            .collection(
                "snapshot-get",
                CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open),
            )
            .unwrap();
        store
            .commit(collection, &key, entity! { metadata::name: "before" })
            .unwrap();
        let bytes = Bytes::from_source(b"remote snapshot payload".to_vec());
        let mut source = MemoryRepo::default();
        let handle = source.put::<UnknownBlob, _>(bytes.clone()).unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let (sender, receiver, wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let capability = Arc::new(ExactBlob {
            hash: handle.raw,
            bytes: bytes.clone(),
            requests: requests.clone(),
        });
        let mut peer = Peer::assemble(
            store,
            sender,
            receiver,
            None,
            HostState::Dormant(Box::new(move || {
                wiring.install_test_capability(capability);
                Ok(None)
            })),
        );
        let snapshot = peer.snapshot().unwrap();
        let observed = snapshot.collection(collection).unwrap();
        let cover = observed.cover().clone();

        peer.commit(collection, &key, entity! { metadata::name: "after" })
            .unwrap();
        let proof = CapabilityProof::new(
            CapabilityResource::from(collection.handle()),
            &key,
            triblespace_core::collection::read_capability(),
            SigningKey::from_bytes(&[71; 32]).verifying_key(),
        );
        peer.insert_proof(proof).unwrap();

        let fetched: Bytes = snapshot.get(handle).await.unwrap();
        assert_eq!(fetched, bytes);
        assert_eq!(
            snapshot
                .clone()
                .get::<Bytes, UnknownBlob>(handle)
                .await
                .unwrap(),
            bytes
        );
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        assert!(!snapshot.contains_blob(handle).unwrap());
        assert_eq!(snapshot.records().unwrap().count(), 1);
        assert_eq!(snapshot.proofs().unwrap().count(), 0);
        assert_eq!(snapshot.collection(collection).unwrap().cover(), &cover);
        assert_eq!(observed.cover(), &cover);
        let after = peer.snapshot().unwrap();
        assert_eq!(after.records().unwrap().count(), 2);
        assert_eq!(after.proofs().unwrap().count(), 1);
        assert!(after.contains_blob(handle).unwrap());
        assert_eq!(after.wants().unwrap().count(), 0);
        peer.close().unwrap();
    }

    #[test]
    fn snapshot_get_sees_later_local_bytes_without_starting_a_host() {
        let mut peer = Peer::lazy(
            MemoryRepo::default(),
            crate::identity::seeded_identity(&SigningKey::from_bytes(&[72; 32])),
            SigningKey::from_bytes(&[72; 32]).verifying_key(),
            foreground_config(),
        );
        let snapshot = peer.snapshot().unwrap();
        let bytes = Bytes::from_source(b"later local bytes".to_vec());
        let handle = peer.put::<UnknownBlob, _>(bytes.clone()).unwrap();
        assert_eq!(
            futures::executor::block_on(snapshot.get::<Bytes, UnknownBlob>(handle)).unwrap(),
            bytes
        );
        assert!(!snapshot.contains_blob(handle).unwrap());
        assert!(!peer.host_is_running());
        assert!(peer.sender.current_snapshot().is_none());
        assert_eq!(peer.snapshot().unwrap().wants().unwrap().count(), 0);
        peer.close().unwrap();
    }

    #[tokio::test]
    async fn snapshot_fetch_releases_locks_and_handles_close_during_io() {
        struct GatedBlob {
            started: Arc<tokio::sync::Notify>,
            finish: Arc<tokio::sync::Notify>,
            bytes: Bytes,
        }
        impl host::NetCapability for GatedBlob {
            fn fetch_blob(
                &self,
                hash: RawHash,
            ) -> futures::future::BoxFuture<'static, Option<Blob<UnknownBlob>>> {
                let started = self.started.clone();
                let finish = self.finish.clone();
                let bytes = self.bytes.clone();
                Box::pin(async move {
                    started.notify_one();
                    finish.notified().await;
                    let blob = Blob::<UnknownBlob>::new(bytes);
                    (blob.get_handle().raw == hash).then_some(blob)
                })
            }
        }
        let key = SigningKey::from_bytes(&[73; 32]);
        let (sender, receiver, wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let bytes = Bytes::from_source(b"in flight during close".to_vec());
        let mut source = MemoryRepo::default();
        let handle = source.put::<UnknownBlob, _>(bytes.clone()).unwrap();
        let started = Arc::new(tokio::sync::Notify::new());
        let finish = Arc::new(tokio::sync::Notify::new());
        wiring.install_test_capability(Arc::new(GatedBlob {
            started: started.clone(),
            finish: finish.clone(),
            bytes,
        }));
        let mut peer = Peer::with_wiring(MemoryRepo::default(), sender, receiver);
        let resident = peer
            .put::<UnknownBlob, _>(Bytes::from_source(b"captured".to_vec()))
            .unwrap();
        let snapshot = peer.snapshot().unwrap();
        let reader = snapshot.clone();
        let fetching = tokio::spawn(async move { reader.get::<Bytes, UnknownBlob>(handle).await });
        started.notified().await;

        // Both calls need the backend lock while the network future is pending.
        peer.put::<UnknownBlob, _>(Bytes::from_source(b"concurrent writer".to_vec()))
            .unwrap();
        peer.close().unwrap();
        finish.notify_one();
        assert!(
            fetching
                .await
                .unwrap()
                .unwrap_err()
                .to_string()
                .contains("closed")
        );
        assert_eq!(
            snapshot
                .get::<Bytes, UnknownBlob>(resident)
                .await
                .unwrap()
                .as_ref(),
            b"captured"
        );
        assert!(
            snapshot
                .get::<Bytes, UnknownBlob>(handle)
                .await
                .unwrap_err()
                .to_string()
                .contains("closed")
        );
    }

    #[tokio::test]
    async fn snapshot_never_caches_network_bytes_for_a_different_handle() {
        let key = SigningKey::from_bytes(&[74; 32]);
        let (sender, receiver, wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let requested = Inline::<Handle<UnknownBlob>>::new([0x5e; 32]);
        wiring.install_test_capability(Arc::new(ExactBlob {
            hash: requested.raw,
            bytes: Bytes::from_source(b"not the requested content".to_vec()),
            requests: Arc::new(AtomicUsize::new(0)),
        }));
        let mut peer = Peer::with_wiring(MemoryRepo::default(), sender, receiver);
        let snapshot = peer.snapshot().unwrap();
        // This capability verifies against the requested handle, so these
        // mismatched bytes cannot become a verified payload. The next test
        // separately covers a valid payload offered for the wrong request.
        assert!(snapshot.get::<Bytes, UnknownBlob>(requested).await.is_err());
        assert!(!peer.snapshot().unwrap().contains_blob(requested).unwrap());
        assert_eq!(peer.snapshot().unwrap().wants().unwrap().count(), 0);
        peer.close().unwrap();
    }

    #[tokio::test]
    async fn snapshot_never_caches_a_valid_payload_for_a_different_handle() {
        struct AnyBlob {
            bytes: Bytes,
        }
        impl host::NetCapability for AnyBlob {
            fn fetch_blob(
                &self,
                _hash: RawHash,
            ) -> futures::future::BoxFuture<'static, Option<Blob<UnknownBlob>>> {
                // A valid payload, verified under its own handle, offered for
                // whatever was asked.
                let blob = Blob::<UnknownBlob>::new(self.bytes.clone());
                Box::pin(std::future::ready(Some(blob)))
            }
        }
        let key = SigningKey::from_bytes(&[75; 32]);
        let (sender, receiver, wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let bytes = Bytes::from_source(b"a payload for some other handle".to_vec());
        let own = Inline::<Handle<UnknownBlob>>::new(*blake3::hash(&bytes[..]).as_bytes());
        wiring.install_test_capability(Arc::new(AnyBlob { bytes }));
        let requested = Inline::<Handle<UnknownBlob>>::new([0x5f; 32]);
        let mut peer = Peer::with_wiring(MemoryRepo::default(), sender, receiver);
        let snapshot = peer.snapshot().unwrap();
        assert!(snapshot.get::<Bytes, UnknownBlob>(requested).await.is_err());
        let after = peer.snapshot().unwrap();
        assert!(!after.contains_blob(requested).unwrap());
        assert!(!after.contains_blob(own).unwrap());
        assert_eq!(after.wants().unwrap().count(), 0);
        peer.close().unwrap();
    }

    /// Fetched bytes own a share of the process-wide receive budget until
    /// their last owner drops (protocol.rs, ExactBlobStorage). A fetched read
    /// lands them in the store and answers from a store snapshot, so neither
    /// the bytes it returns nor a value decoded from them without a copy
    /// keeps that credit once the read returns.
    #[tokio::test]
    async fn a_fetched_read_keeps_no_receive_credit() {
        /// Hands each received blob out once, keeping no copy.
        struct ReceivedOnce(Mutex<Vec<Blob<UnknownBlob>>>);
        impl host::NetCapability for ReceivedOnce {
            fn fetch_blob(
                &self,
                hash: RawHash,
            ) -> futures::future::BoxFuture<'static, Option<Blob<UnknownBlob>>> {
                let mut received = self.0.lock().unwrap();
                let at = received
                    .iter()
                    .position(|blob| blob.get_handle().raw == hash);
                Box::pin(std::future::ready(at.map(|at| received.swap_remove(at))))
            }
        }
        use crate::protocol::exact_blob_storage_units as credit;
        use triblespace_core::blob::encodings::utf8string::UTF8String;

        let _guard = crate::protocol::exact_blob_receive_test_guard();
        let contents: [&[u8]; 3] = [
            b"fetched and returned",
            b"fetched and decoded in place",
            b"fetched through Peer::acquire",
        ];
        let mut received = Vec::new();
        for content in contents {
            let mut wire = content;
            let bytes = crate::protocol::recv_exact_blob_body(&mut wire, content.len())
                .await
                .unwrap();
            received.push(Blob::<UnknownBlob>::new(bytes));
        }
        let handles: Vec<_> = received.iter().map(Blob::get_handle).collect();
        assert_eq!(credit(), 3, "one unit per received body");
        let key = SigningKey::from_bytes(&[80; 32]);
        let (sender, receiver, wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        wiring.install_test_capability(Arc::new(ReceivedOnce(Mutex::new(received))));
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut peer = Peer::with_wiring(Pile::open(file.path()).unwrap(), sender, receiver);
        let frozen = peer.snapshot().unwrap();

        let returned = frozen.get::<Bytes, UnknownBlob>(handles[0]).await.unwrap();
        assert_eq!(returned.as_ref(), contents[0]);
        assert_eq!(credit(), 2, "the bytes a fetched read returned");
        let decoded = frozen
            .get::<anybytes::View<str>, UTF8String>(Inline::new(handles[1].raw))
            .await
            .unwrap();
        assert_eq!(decoded.as_bytes(), contents[1]);
        assert_eq!(credit(), 1, "a value decoded in place from a fetched read");
        let acquired = peer.acquire(handles[2]).await.unwrap().unwrap();
        assert_eq!(acquired.as_ref(), contents[2]);
        assert_eq!(credit(), 0, "the bytes Peer::acquire returned");

        drop((returned, decoded, acquired, frozen));
        peer.close().unwrap();
    }

    /// A read whose blob the latest store snapshot holds does not wait for
    /// the store mutex: here the owner holds the store the whole time.
    #[test]
    fn a_read_the_latest_snapshot_answers_does_not_wait_for_the_store() {
        let key = SigningKey::from_bytes(&[76; 32]);
        let (sender, receiver, _wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let mut peer = Peer::with_wiring(MemoryRepo::default(), sender, receiver);
        let frozen = peer.snapshot().unwrap();
        let bytes = Bytes::from_source(b"published by a later refresh".to_vec());
        let handle = peer.put::<UnknownBlob, _>(bytes.clone()).unwrap();
        peer.refresh();
        assert!(!frozen.contains_blob(handle).unwrap());

        let held = peer.store();
        let (done, read) = std::sync::mpsc::channel();
        let reader = frozen.clone();
        let reading = std::thread::spawn(move || {
            let got = futures::executor::block_on(reader.get::<Bytes, UnknownBlob>(handle));
            let _ = done.send(got.ok());
        });
        let answered = read.recv_timeout(std::time::Duration::from_secs(2));
        drop(held);
        reading.join().unwrap();
        assert_eq!(
            answered.expect("the read finished while the store was held"),
            Some(bytes)
        );
    }

    /// The latest cell refuses a snapshot taken before the one it holds.
    #[test]
    fn the_latest_snapshot_never_moves_back() {
        let latest = Latest::new();
        latest.publish(2, "second");
        latest.publish(1, "first");
        assert_eq!(latest.get(), Some("second"));
        latest.publish(3, "third");
        assert_eq!(latest.get(), Some("third"));
    }

    /// Producers on several threads (the landing task, the owner's refresh
    /// and writes, readers that advance on a miss) only ever move the
    /// latest snapshot forward: every blob one shows, every later one shows.
    #[test]
    fn the_latest_snapshot_is_monotone_under_concurrent_producers() {
        const ROUNDS: usize = 200;
        let key = SigningKey::from_bytes(&[77; 32]);
        let (sender, receiver, wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        // Answers every fetch at once, with nothing.
        wiring.install_test_capability(Arc::new(ExactBlob {
            hash: [0; 32],
            bytes: Bytes::empty(),
            requests: Arc::new(AtomicUsize::new(0)),
        }));
        let mut peer = Peer::with_wiring(MemoryRepo::default(), sender, receiver);
        let frozen = peer.snapshot().unwrap();
        let mut watch = peer.serving.latest.cell.subscribe();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observer = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let (mut seen, mut changes) = (0_usize, 0_usize);
                while !stop.load(Ordering::SeqCst) {
                    let latest = watch.borrow_and_update().clone();
                    if let Some((_, snapshot)) = latest {
                        let blobs = snapshot.blobs().count();
                        assert!(blobs >= seen, "latest moved back: {blobs} after {seen}");
                        changes += usize::from(blobs > seen);
                        seen = blobs;
                    }
                }
                changes
            })
        };
        let lander = Lander(Arc::downgrade(&peer.serving));
        let landing = std::thread::spawn(move || {
            for round in 0..ROUNDS {
                let blob = Blob::<UnknownBlob>::new(Bytes::from_source(
                    format!("landed {round}").into_bytes(),
                ));
                assert_eq!(lander.land(vec![NetEvent::Blob(blob)]), [true]);
            }
        });
        let writing = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let reading = {
            let writing = writing.clone();
            std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let missing = Inline::<Handle<UnknownBlob>>::new([0x77; 32]);
                while writing.load(Ordering::SeqCst) {
                    // A miss everywhere advances the store and publishes,
                    // outside the publication mutex landing and refresh share.
                    let read = runtime.block_on(frozen.get::<Bytes, UnknownBlob>(missing));
                    assert!(read.is_err());
                }
            })
        };
        for round in 0..ROUNDS {
            peer.put::<UnknownBlob, _>(Bytes::from_source(format!("owned {round}").into_bytes()))
                .unwrap();
            // Most writes are not followed by a refresh: a write takes the
            // store mutex alone, as readers that advance do.
            if round % 8 == 0 {
                peer.refresh();
            }
        }
        landing.join().unwrap();
        writing.store(false, Ordering::SeqCst);
        reading.join().unwrap();
        peer.refresh();
        stop.store(true, Ordering::SeqCst);
        let changes = observer.join().unwrap();
        assert!(changes > 1, "the observer saw the cell move");
        let last = peer.serving.latest.get().unwrap();
        assert_eq!(last.blobs().count(), 2 * ROUNDS);
    }

    /// Close forgets the latest snapshot, so a snapshot retained past it
    /// cannot read bytes written after it was taken.
    #[test]
    fn close_clears_the_latest_snapshot() {
        let key = SigningKey::from_bytes(&[78; 32]);
        let (sender, receiver, _wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let mut peer = Peer::with_wiring(MemoryRepo::default(), sender, receiver);
        let frozen = peer.snapshot().unwrap();
        let handle = peer
            .put::<UnknownBlob, _>(Bytes::from_source(b"written before close".to_vec()))
            .unwrap();
        peer.refresh();
        let latest = peer.serving.latest.clone();
        assert!(latest.get().unwrap().contains_blob(handle).unwrap());

        peer.close().unwrap();

        assert!(latest.get().is_none(), "close cleared the latest snapshot");
        let error =
            futures::executor::block_on(frozen.get::<Bytes, UnknownBlob>(handle)).unwrap_err();
        assert!(error.to_string().contains("closed"), "{error}");
    }

    /// Host shutdown closes the latest snapshot for good. The backend stays
    /// with the peer and still reads, but no landing, reader, snapshot or
    /// refresh after the shutdown publishes into the cell again.
    #[test]
    fn shutdown_closes_the_latest_snapshot_to_every_producer() {
        let key = SigningKey::from_bytes(&[79; 32]);
        let (sender, receiver, _wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let mut peer = Peer::with_wiring(MemoryRepo::default(), sender, receiver);
        let frozen = peer.snapshot().unwrap();
        peer.refresh();
        let latest = peer.serving.latest.clone();
        assert!(latest.get().is_some());

        peer.shutdown_and_join().unwrap();
        assert!(
            latest.get().is_none(),
            "shutdown emptied the latest snapshot"
        );

        let lander = Lander(Arc::downgrade(&peer.serving));
        let landed = Blob::<UnknownBlob>::new(Bytes::from_source(b"landed later".to_vec()));
        let landed_handle = landed.get_handle();
        lander.land(vec![NetEvent::Blob(landed)]);
        assert!(latest.get().is_none(), "a landing after shutdown published");

        let bytes = Bytes::from_source(b"written after shutdown".to_vec());
        let written = peer.put::<UnknownBlob, _>(bytes.clone()).unwrap();
        let read = futures::executor::block_on(frozen.get::<Bytes, UnknownBlob>(written));
        assert_eq!(read.unwrap(), bytes, "the backend still reads");
        assert!(
            latest.get().is_none(),
            "a reader's advance after shutdown published"
        );

        let after = peer.snapshot().unwrap();
        assert!(after.contains_blob(landed_handle).unwrap());
        peer.refresh();
        assert!(
            latest.get().is_none(),
            "a snapshot or refresh after shutdown published"
        );
        drop((frozen, after));
        peer.close().unwrap();
    }

    #[test]
    fn lazy_startup_failure_is_reported_once_and_keeps_local_store_usable() {
        let key = SigningKey::from_bytes(&[83; 32]);
        let (sender, receiver, wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let starts = Arc::new(AtomicUsize::new(0));
        let start_count = starts.clone();
        let startup = Box::new(move || {
            let _wiring = wiring;
            start_count.fetch_add(1, Ordering::SeqCst);
            Err(PeerOpenError::HostStartup(anyhow::anyhow!(
                "test startup failure"
            )))
        });
        let mut peer = Peer::assemble(
            MemoryRepo::default(),
            sender,
            receiver,
            None,
            HostState::Dormant(startup),
        );
        let missing = Inline::<Handle<UnknownBlob>>::new([0x54; 32]);
        for _ in 0..2 {
            let error = futures::executor::block_on(peer.acquire(missing)).unwrap_err();
            assert_eq!(
                error.to_string(),
                "cannot start network host: test startup failure"
            );
        }
        let bytes = Bytes::from_source(vec![10_u8, 11, 12]);
        let handle = peer.put::<UnknownBlob, _>(bytes.clone()).unwrap();
        assert_eq!(
            futures::executor::block_on(peer.acquire(handle)).unwrap(),
            Some(bytes)
        );
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(peer.snapshot().unwrap().wants().unwrap().count(), 0);
        assert!(peer.sender.current_snapshot().is_none());
        peer.close().unwrap();
    }

    #[test]
    fn lazy_snapshot_failure_is_not_a_network_miss() {
        let path = tempfile::NamedTempFile::new().unwrap();
        let mut pile = Pile::open(path.path()).unwrap();
        let handle = pile
            .put::<UnknownBlob, _>(Bytes::from_source(vec![16_u8, 17, 18]))
            .unwrap();
        pile.close().unwrap();
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(path.path())
            .unwrap();
        file.set_len(file.metadata().unwrap().len() - 1).unwrap();
        let mut peer = Peer::lazy(
            Pile::open(path.path()).unwrap(),
            crate::identity::seeded_identity(&SigningKey::from_bytes(&[86; 32])),
            SigningKey::from_bytes(&[86; 32]).verifying_key(),
            foreground_config(),
        );

        let error = futures::executor::block_on(peer.acquire(handle)).unwrap_err();

        assert!(error.to_string().contains("cannot observe resident blob"));
        assert!(matches!(
            peer.host.lock().unwrap().state,
            HostState::Dormant(_)
        ));
        assert!(peer.sender.current_snapshot().is_none());
        assert_eq!(peer.serving_snapshot_rebuilds(), 0);
        peer.close().unwrap();
    }

    #[test]
    fn lazy_activation_starts_once_and_publishes_the_requested_collection() {
        let key = SigningKey::from_bytes(&[84; 32]);
        let mut store = MemoryRepo::default();
        let collection = store
            .collection(
                "lazy-activation",
                CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open),
            )
            .unwrap()
            .handle();
        let (sender, receiver, wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let starts = Arc::new(AtomicUsize::new(0));
        let start_count = starts.clone();
        let startup = Box::new(move || {
            let _wiring = wiring;
            start_count.fetch_add(1, Ordering::SeqCst);
            Ok(None)
        });
        let mut peer = Peer::assemble(store, sender, receiver, None, HostState::Dormant(startup));

        peer.activate_collection(collection);
        peer.activate_collection(collection);

        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(peer.serving_snapshot_rebuilds(), 1);
        assert_eq!(
            peer.sender
                .current_snapshot()
                .unwrap()
                .collections()
                .count(),
            1
        );
        peer.close().unwrap();
    }

    /// A local peer reads and writes what is here, answers a miss as
    /// missing at once, refuses the network, and closes like any peer.
    #[test]
    fn a_local_peer_answers_misses_as_missing_and_never_starts_a_host() {
        use triblespace_core::repo::is_missing_blob;

        let bytes = Bytes::from_source(b"resident local bytes".to_vec());
        let mut store = MemoryRepo::default();
        let resident = store.put::<UnknownBlob, _>(bytes.clone()).unwrap();
        let collection = store
            .collection(
                "local-only",
                CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open),
            )
            .unwrap()
            .handle();
        let missing = MemoryRepo::default()
            .put::<UnknownBlob, _>(Bytes::from_source(b"elsewhere".to_vec()))
            .unwrap();
        let mut peer = Peer::local(store);
        let local = |peer: &Peer<MemoryRepo>| {
            matches!(peer.host.lock().unwrap().state, HostState::LocalOnly)
                && peer.host.lock().unwrap().started.is_none()
                && peer.bound_sockets().is_empty()
        };
        assert!(!peer.acquires_remotely());

        // Resident bytes and later local writes read as on any peer.
        assert_eq!(
            futures::executor::block_on(peer.acquire(resident)).unwrap(),
            Some(bytes)
        );
        let later = peer
            .put::<UnknownBlob, _>(Bytes::from_source(b"written here".to_vec()))
            .unwrap();
        let snapshot = peer.snapshot().unwrap();
        assert!(snapshot.contains_blob(later).unwrap());

        // A miss is missing, from the writer and from a snapshot.
        assert_eq!(
            futures::executor::block_on(peer.acquire(missing)).unwrap(),
            None
        );
        let error =
            futures::executor::block_on(snapshot.get::<Bytes, UnknownBlob>(missing)).unwrap_err();
        assert!(matches!(error, PeerGetError::Missing(_)), "{error}");
        assert!(is_missing_blob(&error));
        assert!(local(&peer));

        // Explicit network operations are refused, and start nothing.
        let refused = peer.start_host().unwrap_err();
        assert!(refused.to_string().contains("local-only"), "{refused}");
        assert_eq!(
            futures::executor::block_on(peer.fetch_blob(missing.raw)),
            None
        );
        peer.activate_collection(collection);
        assert!(peer.sender.current_snapshot().is_none());
        assert_eq!(peer.serving_snapshot_rebuilds(), 0);
        assert!(local(&peer));

        // Shutdown closes it; a closed peer is no longer local.
        peer.shutdown_and_join().unwrap();
        assert!(matches!(peer.host.lock().unwrap().state, HostState::Closed));
        assert!(peer.acquires_remotely());
        let closed = futures::executor::block_on(peer.acquire(missing)).unwrap_err();
        assert!(closed.to_string().contains("closed"), "{closed}");
        assert!(peer.snapshot().unwrap().contains_blob(later).unwrap());
        peer.close().unwrap();
    }

    #[test]
    fn a_local_leech_acquires_nothing_it_does_not_hold() {
        let mut leech = Leech::local(MemoryRepo::default());
        let missing = MemoryRepo::default()
            .put::<UnknownBlob, _>(Bytes::from_source(b"elsewhere".to_vec()))
            .unwrap();
        assert!(!AsyncBlobStoreAcquire::acquires_remotely(&leech));
        assert_eq!(
            futures::executor::block_on(leech.acquire(missing)).unwrap(),
            None
        );
        assert!(matches!(
            leech.peer.host.lock().unwrap().state,
            HostState::LocalOnly
        ));
        leech.shutdown_and_join().unwrap();
        leech.close().unwrap();
    }

    #[test]
    fn explicit_native_shutdown_joins_and_releases_its_socket() {
        let key = SigningKey::from_bytes(&[86; 32]);
        let mut config = foreground_config();
        config.bind = Some("127.0.0.1:0".parse().unwrap());
        let mut peer = Peer::new(
            MemoryRepo::default(),
            crate::identity::seeded_identity(&key),
            key.verifying_key(),
            config,
        )
        .unwrap();
        let sockets = peer.bound_sockets();
        assert!(!sockets.is_empty());
        // A retained snapshot must not keep the application endpoint alive.
        let retained = peer.snapshot().unwrap();
        peer.shutdown_and_join().unwrap();
        peer.shutdown_and_join().unwrap();
        for socket in sockets {
            let rebound = std::net::UdpSocket::bind(socket).unwrap();
            drop(rebound);
        }
        assert!(matches!(peer.host.lock().unwrap().state, HostState::Closed));
        drop(retained);
        peer.close().unwrap();
    }

    #[test]
    fn explicit_native_shutdown_cancels_stalled_leech_acquisition_and_releases_socket() {
        use triblespace_core::collection::private_policy;
        use triblespace_core::collection::selection::{
            CONFIG_COLLECTION_NAME, write_sync_addresses,
        };

        // The only route is a daemon recorded at a socket that never answers.
        let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let absent = SigningKey::from_bytes(&[87; 32]);
        let daemon = absent.verifying_key();
        let mut store = MemoryRepo::default();
        let daemon_config = store
            .collection(CONFIG_COLLECTION_NAME, private_policy(daemon))
            .unwrap();
        write_sync_addresses(
            &mut store,
            daemon_config,
            &absent,
            daemon,
            vec![blackhole.local_addr().unwrap()],
        )
        .unwrap();
        let mut config = foreground_config();
        config.bind = Some("127.0.0.1:0".parse().unwrap());
        config.daemon = Some(host::SyncDaemon::with_authority(
            crate::identity::seeded_identity(&absent).endpoint_id(),
            daemon,
        ));
        let mut source = MemoryRepo::default();
        let missing = source
            .put::<UnknownBlob, _>(Bytes::from_source(
                b"stalled native shutdown fixture".to_vec(),
            ))
            .unwrap();
        let leech = SigningKey::from_bytes(&[88; 32]);
        let mut peer = Leech::lazy(
            store,
            crate::identity::seeded_identity(&leech),
            leech.verifying_key(),
            config,
        );
        let retained = peer.snapshot().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let fetch = peer.acquire(missing);
            tokio::pin!(fetch);
            tokio::select! {
                _ = &mut fetch => panic!("the blackhole acquisition must still be pending"),
                _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
            }
            // Dropping the admitted future is the application's cancellation seam.
        });
        let sockets = peer.peer.bound_sockets();
        assert!(
            !sockets.is_empty(),
            "the lazy acquisition started a real host"
        );
        let before = std::time::Instant::now();
        peer.shutdown_and_join().unwrap();
        assert!(before.elapsed() < std::time::Duration::from_secs(7));
        for socket in sockets {
            drop(std::net::UdpSocket::bind(socket).unwrap());
        }
        assert!(matches!(
            peer.peer.host.lock().unwrap().state,
            HostState::Closed
        ));
        drop(retained);
        peer.close().unwrap();
    }

    #[test]
    fn close_withdraws_host_snapshot_and_persists_local_pile_writes() {
        let path = tempfile::NamedTempFile::new().unwrap();
        let key = SigningKey::from_bytes(&[85; 32]);
        let (sender, receiver, _wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let observer = sender.clone();
        let mut peer = Peer::with_wiring(Pile::open(path.path()).unwrap(), sender, receiver);
        let bytes = Bytes::from_source(vec![13_u8, 14, 15]);
        let handle = peer.put::<UnknownBlob, _>(bytes.clone()).unwrap();
        let frozen = peer.snapshot().unwrap();
        assert!(observer.current_snapshot().is_some());

        peer.close().unwrap();

        assert!(observer.current_snapshot().is_none());
        let health = observer.health();
        assert!(!health.store.serving_snapshot);
        assert!(health.store.withdrawn_at.is_some());
        assert_eq!(
            futures::executor::block_on(frozen.get::<Bytes, UnknownBlob>(handle)).unwrap(),
            bytes
        );
        let mut reopened = Pile::open(path.path()).unwrap();
        assert_eq!(
            reopened
                .snapshot()
                .unwrap()
                .get::<Bytes, UnknownBlob>(handle)
                .unwrap(),
            bytes
        );
        reopened.close().unwrap();
    }

    #[test]
    fn failed_refresh_returns_store_error_and_withdraws_previous_serving_snapshot() {
        use std::io::Write;

        let path = tempfile::NamedTempFile::new().unwrap();
        let key = SigningKey::from_bytes(&[85; 32]);
        let (sender, receiver, _wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let observer = sender.clone();
        let mut peer = Peer::with_wiring(Pile::open(path.path()).unwrap(), sender, receiver);
        let previous = peer.snapshot().unwrap();
        assert!(observer.current_snapshot().is_some());
        // A new incomplete external tail cannot change the already frozen
        // prefix, but it must make the requested refresh fail honestly.
        std::fs::OpenOptions::new()
            .append(true)
            .open(path.path())
            .unwrap()
            .write_all(&[0])
            .unwrap();
        assert!(matches!(
            peer.try_refresh(),
            Err(PeerSnapshotError::Store(_))
        ));
        assert!(observer.current_snapshot().is_none());
        assert!(!peer.observed());
        assert_eq!(
            observer.health().store.last_failure,
            Some(crate::health::StoreFailure::Snapshot)
        );
        assert!(!observer.health().store.serving_snapshot);
        assert_eq!(previous.blobs().count(), 0);
        peer.close().unwrap();
    }

    #[test]
    fn unchanged_peer_snapshots_reuse_the_serving_observation() {
        let key = SigningKey::from_bytes(&[89; 32]);
        let id = crate::identity::seeded_identity(&key).endpoint_id();
        let (sender, receiver, _wiring) = host::wire(id, key.verifying_key());
        let observer = sender.clone();
        let mut peer = Peer::with_wiring(MemoryRepo::default(), sender, receiver);
        let snapshot = peer.snapshot().unwrap();
        assert_eq!(
            snapshot.clone().changes_since(&snapshot),
            StoreChanges::NONE
        );

        let serving = observer.current_snapshot().unwrap();
        let later = peer.snapshot().unwrap();
        assert_eq!(later.changes_since(&snapshot), StoreChanges::NONE);
        assert!(serving.same_observation(&observer.current_snapshot().unwrap()));
    }

    #[tokio::test]
    async fn active_acquire_miss_does_not_record_a_want() {
        let key = SigningKey::from_bytes(&[90; 32]);
        let id = crate::identity::seeded_identity(&key).endpoint_id();
        let (sender, receiver, _wiring) = host::wire(id, key.verifying_key());
        let mut peer = Peer::with_wiring(MemoryRepo::default(), sender, receiver);
        let missing = Inline::<Handle<UnknownBlob>>::new([0x5a; 32]);

        assert!(peer.acquire(missing).await.unwrap().is_none());
        assert!(peer.snapshot().unwrap().wants().unwrap().next().is_none());
    }

    #[test]
    fn idle_refresh_reuses_the_installed_serving_snapshot() {
        let key = SigningKey::from_bytes(&[91; 32]);
        let id = crate::identity::seeded_identity(&key).endpoint_id();
        let (sender, receiver, _wiring) = host::wire(id, key.verifying_key());
        let observer = sender.clone();
        let mut peer = Peer::with_wiring(MemoryRepo::default(), sender, receiver);
        let before = observer.current_snapshot().unwrap();

        for _ in 0..100 {
            let refresh_started = crate::clock::mono_now();
            peer.refresh();
            let health = peer.health();
            assert!(health.store.last_snapshot_observed_at >= Some(refresh_started));
            assert_eq!(
                health.observed_at, None,
                "store reads cannot forge a host tick"
            );
        }

        let after = observer.current_snapshot().unwrap();
        assert!(before.same_observation(&after));
    }

    #[test]
    fn bulk_activation_publishes_all_collections_in_one_rebuild() {
        let key = SigningKey::from_bytes(&[92; 32]);
        let id = crate::identity::seeded_identity(&key).endpoint_id();
        let policy = CollectionPolicy::new(
            AdmissionPolicy::direct(key.verifying_key()),
            AdmissionPolicy::direct(key.verifying_key()),
        );
        let mut store = MemoryRepo::default();
        let collections = (0..4)
            .map(|index| {
                let name = format!("bulk-activation-{index}");
                store.collection(&name, policy.clone()).unwrap().handle()
            })
            .collect::<Vec<_>>();
        let (sender, receiver, _wiring) = host::wire(id, key.verifying_key());
        let observer = sender.clone();
        let mut peer = Peer::with_wiring(store, sender, receiver);
        let rebuilds_before = peer.serving_snapshot_rebuilds();

        peer.activate_collections(collections.iter().copied());

        assert_eq!(peer.serving_snapshot_rebuilds() - rebuilds_before, 1);
        let snapshot = observer.current_snapshot().unwrap();
        let active = snapshot
            .collections()
            .map(|collection| collection.collection())
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(active, collections.into_iter().collect());
        let health = peer.health();
        assert_eq!(health.collections.len(), 4);
        assert!(
            health
                .collections
                .iter()
                .all(|entry| entry.local_frontier.is_some())
        );
    }

    #[test]
    fn health_observer_sees_updates_during_mutable_reconcile_borrow() {
        let key = SigningKey::from_bytes(&[93; 32]);
        let (sender, receiver, _wiring) =
            host::wire(crate::identity::seeded_identity(&key).endpoint_id(), key.verifying_key());
        let producer = sender.clone();
        let mut peer = Peer::with_wiring(MemoryRepo::default(), sender, receiver);
        let observer = peer.health_observer();
        let old = observer.snapshot();
        let old_count = old.store.resident_blobs;
        let pending = peer.reconcile(); // Holds the mutable borrow until dropped.
        producer.observe_store(|store| store.resident_blobs = old_count + 1);
        for reader in [&observer, &observer.clone()] {
            let current = reader.snapshot();
            assert_eq!(current.store.resident_blobs, old_count + 1);
            assert_eq!(
                current.observed_at, old.observed_at,
                "reading is not a host tick"
            );
        }
        assert_eq!(old.store.resident_blobs, old_count);
        drop(pending);
        drop(peer);
        drop(producer);
        drop(_wiring);
        assert_eq!(observer.snapshot().store.resident_blobs, old_count + 1);
    }

    #[test]
    fn health_retains_active_collection_without_a_serving_view() {
        let key = SigningKey::from_bytes(&[93; 32]);
        let id = crate::identity::seeded_identity(&key).endpoint_id();
        let (sender, receiver, _wiring) = host::wire(id, key.verifying_key());
        let mut peer = Peer::with_wiring(MemoryRepo::default(), sender, receiver);
        let missing = CollectionHandle::new([0x53; 32]);
        peer.activate_collection(missing);
        let health = peer.health();
        assert_eq!(health.collections.len(), 1);
        assert_eq!(health.collections[0].collection, missing);
        assert_eq!(health.collections[0].local_frontier, None);
        assert_eq!(health.observed_at, None);
    }

    #[tokio::test]
    async fn native_authorization_proof_does_not_assert_blob_demand() {
        let key = SigningKey::from_bytes(&[94; 32]);
        let id = crate::identity::seeded_identity(&key).endpoint_id();
        let (sender, receiver, wiring) = host::wire(id, key.verifying_key());
        let mut peer = Peer::with_wiring(MemoryRepo::default(), sender, receiver);
        let proof = CapabilityProof::new(
            CapabilityResource::new([95; 32]),
            &key,
            triblespace_core::collection::read_capability(),
            SigningKey::from_bytes(&[96; 32]).verifying_key(),
        );
        let mut batch = NetEventBatch::default();
        batch
            .try_push(NetEvent::CapabilityProof(proof.clone()))
            .unwrap();
        wiring.send_admission(batch).await;

        peer.try_refresh().unwrap();
        let mut store = peer.into_store();
        let snapshot = store.snapshot().unwrap();
        assert_eq!(snapshot.wants().unwrap().count(), 0);
        assert_eq!(
            snapshot
                .proofs()
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            [proof]
        );
    }
}
