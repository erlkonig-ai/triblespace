//! Collection-scoped network host.
//!
//! TLS authenticates endpoint identities, but establishing a transport
//! connection grants no team or collection authority. Each semantic repair is
//! one stream admitted from the server's complete local READ(C) closure.
//! Grants gossip by participation: each connection lists on `recon/1` the
//! grant root of every resource the peer takes part in, and the two walk a
//! resource's grants where the roots differ ([`crate::grants`]). Nobody dials
//! on a grant's behalf. DHT routing and provider-directory
//! operations discover exact blob holders through opaque KDF(H) locators.
//! Descriptor holders and a collection's participants in the grant index are
//! peering candidates ([`crate::peering`]), never declarations of membership
//! or authority.

use std::collections::{BTreeSet, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;

use anybytes::Bytes;
use ed25519_dalek::VerifyingKey;
#[cfg(test)]
use ed25519_dalek::SigningKey;
use futures::{FutureExt as _, StreamExt as _, stream::FuturesUnordered};
use iroh_base::{EndpointAddr, EndpointId, TransportAddr};
use tokio::io::AsyncReadExt as _;
use tracing::{debug, warn};
use triblespace_core::blob::Blob;
use triblespace_core::capability::keyed::{KeyedCapabilityProof, Principal};
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::collection::selection::{
    Selection, config_facts, keyed_config_facts, keyed_config_handle, keyed_sync_addresses,
    sync_addresses, sync_selection,
};
use triblespace_core::collection::successor::BindingError;
use triblespace_core::collection::{
    CollectionHandle, CollectionRecordSelector, HeldBlobs, HeldRead,
};
use triblespace_core::inline::Inline;
use triblespace_core::inline::encodings::hash::Handle;
use triblespace_core::patch::{Entry as PatchEntry, IdentitySchema, PATCH};
use triblespace_core::query::TriblePattern;
use triblespace_core::repo::{
    BlobStoreGet, ObservedStore, StoreChanges, StoreDependencies, StoreRead,
};
use triblespace_core::signing::SigningPublicKey;
use triblespace_core::trible::TribleSet;

use crate::bearer::{BearerLocatorIndex, blob_locator};
use crate::channel::{NetEvent, NetEventBatch};
use crate::collection_activation::{CollectionRepairOverlay, CollectionRepairOverlayError};
use crate::collection_delta::update_collection_record_patch;
use crate::collection_wire::manifest;
use crate::connection::{ConnectionTable, RESET_UNKNOWN, ReconEvent, Service};
use crate::grants::GrantIndex;
use triblespace_core::repo::{KeyedCommitRead, KeyedProofRead};
use crate::health::{CollectionHealth, Health, HealthSnapshot, StoreHealth};
use crate::landing::{Land, LandSlot};
use crate::protocol::{
    OP_FIND_VALUE, OP_PROVIDER_PUT, PILE_SYNC_ALPN, PROVIDER_PUT_FULL, PROVIDER_PUT_OK, RawHash,
    TAG_BLOB, TAG_DHT, op_find_value, op_get_blob_with_limit, op_provider_put, recv_hash, recv_u8,
    send_u8, serve_find_value, serve_get_blob,
};
use crate::provider::{
    ProviderDirectory, ProviderKey, ProviderObservation, ProviderPublication, ProviderPublisher,
    ProviderPutResult, ProviderToken, PublicationResult, blob_provider_token,
};
use crate::routing::{ALPHA, IterativeLookup, K, RoutingKey, RoutingTable};
use crate::transport::{Conn, Harness, PeerId, RecvStream, SendStream, Transport};

/// Ephemeral local collection interest. It is deliberately not a durable
/// marker or ambient registry.
pub(crate) type ActiveCollections = PATCH<32, IdentitySchema>;

/// Transport and local scheduling configuration.
///
/// Collection authority is intentionally absent. A connection is ordinary
/// mutually authenticated TLS; READ authority is supplied on each collection
/// repair stream. Which collections a host syncs is the pile's sync
/// selection, not configuration, and whom it syncs with comes from the
/// pile too: the keys its records and grants name, then the DHT those peers
/// seed.
///
/// How a collection tree is walked is not configured either: the directions
/// decide it (cached RIBLT both ways, Prefix one way; see the `walk` module).
/// Peer-layer mesh configuration (`iroh-mesh`, below TribleSpace).
///
/// Knows only endpoint handles and socket addresses — never piles,
/// collections, or sync authority. When set on [`PeerConfig::mesh`], the
/// transport attaches `MeshLookup` beside OS DNS-SD and configured relays,
/// mounts `MESH_ALPN` and `RENDEZVOUS_ALPN` on the existing router, keeps
/// introductions and rendezvous registrations fresh against `seeds`, and
/// falls back through `Mesh::reach` (`FIND_PEERS`) and
/// `Rendezvous::connect_via` (zero-forwarding NAT punch) when ordinary
/// direct or relay dialing does not connect quickly.
#[derive(Clone, Debug)]
pub struct MeshPeerConfig {
    /// Seed / introducer invites (`<64-hex-handle>@<ip:port>[,...]`).
    pub seeds: Vec<iroh_mesh::Invite>,
    /// Address realm admitted for referrals, introductions and punches.
    pub scope: iroh_mesh::Scope,
    /// Whether this node accepts `INTRODUCE` dial-backs from other peers.
    pub accept_introductions: bool,
    /// Whether this node holds `Rendezvous` registrations for other peers.
    pub accept_registrations: bool,
}

impl Default for MeshPeerConfig {
    fn default() -> Self {
        Self {
            seeds: Vec::new(),
            scope: iroh_mesh::Scope::Global,
            accept_introductions: false,
            accept_registrations: false,
        }
    }
}

impl MeshPeerConfig {
    /// Ordinary client configuration using `seeds` on the global internet.
    pub fn with_seeds(seeds: Vec<iroh_mesh::Invite>) -> Self {
        Self {
            seeds,
            ..Self::default()
        }
    }
}

#[derive(Clone, Default)]
pub struct PeerConfig {
    /// This pile's sync daemon. A process whose pile names no peer reaches
    /// the DHT through it. Its first lookup dials the daemon's endpoint
    /// handle at the addresses the daemon recorded in its configuration
    /// ([`sync_addresses`](triblespace_core::collection::selection::sync_addresses)),
    /// or through discovery by handle when there are none. The daemon itself
    /// leaves this unset.
    pub daemon: Option<SyncDaemon>,
    /// Maximum DHT provider-announcement attempts during this process.
    ///
    /// `None` preserves the ordinary unlimited scheduler. `Some(0)` disables
    /// announcements without disabling exact H-authorized serving or query-time
    /// resident self hints. Retries and renewals consume the same budget as
    /// first publication.
    pub provider_publication_budget: Option<u64>,
    /// The one local socket the endpoint binds, for example `127.0.0.1:7001`.
    ///
    /// `None` keeps iroh's ordinary sockets (every IPv4 interface on a free
    /// port, and IPv6 where available). `Some` binds this address and no
    /// other, so a peer's route can be written down before it starts.
    pub bind: Option<SocketAddr>,
    /// The relays this endpoint homes on and is reached through, all of them
    /// forked relays that speak the key-handle protocol (stock relays refuse
    /// it). Empty (the default everywhere today) turns relays off: no n0
    /// relay map is used, and the endpoint is reached only on direct paths.
    ///
    /// An internet-facing node needs at least one: without a relay it has no
    /// relayed path and no QUIC address discovery.
    pub relays: Vec<iroh_base::RelayUrl>,
    /// Optional peer-layer mesh discovery and zero-forwarding NAT rendezvous
    /// (`iroh-mesh`). `None` leaves the mesh off: no mesh lookup, no seed
    /// keepers, and no mesh ALPN handlers.
    pub mesh: Option<MeshPeerConfig>,
}

/// A protocol the node's endpoint serves beside pile sync, on its own ALPN.
///
/// The endpoint is the node's one identity on the network, so everything the
/// node speaks over QUIC (a body's senses, say) can share it rather than bind
/// a second endpoint under the same key. The transport verifies the peer's
/// authenticated typed key exactly as it does for sync, then hands the
/// established connection to `accept`, which owns it from there: admission of
/// that peer, its streams, and its tasks. `accept` runs on the network
/// runtime and must not block; spawn or send instead.
#[derive(Clone)]
pub struct ServedProtocol {
    pub alpn: Vec<u8>,
    pub accept: Arc<dyn Fn(iroh::endpoint::Connection) + Send + Sync>,
}

impl std::fmt::Debug for ServedProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServedProtocol")
            .field("alpn", &String::from_utf8_lossy(&self.alpn))
            .finish_non_exhaustive()
    }
}

/// The key under which a pile's sync configuration and selection live.
///
/// `Legacy` exists only as a bridge for the Ed25519 -> ML-DSA-44 cutover and
/// goes once the colony is keyed; it is not a second permanent mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncAuthority {
    /// Legacy Ed25519 configuration (`private_policy(key)`). Cutover bridge only.
    Legacy(VerifyingKey),
    /// Keyed ML-DSA-44 configuration (`keyed_config_descriptor(key)`).
    Keyed {
        /// Handle of the ML-DSA-44 public-key blob.
        principal: Principal,
        /// Derived handle of the node's keyed `config` collection.
        config: CollectionHandle,
    },
}

impl SyncAuthority {
    /// Legacy Ed25519 sync authority (cutover bridge only).
    pub fn legacy(key: VerifyingKey) -> Self {
        Self::Legacy(key)
    }

    /// Keyed ML-DSA-44 sync authority, deriving its `config` collection handle
    /// once from `key`. Refused unless `key` is a valid ML-DSA-44 public-key blob.
    pub fn keyed(key: &Blob<SigningPublicKey>) -> Result<Self, BindingError> {
        let config = keyed_config_handle(key)?;
        Ok(Self::Keyed {
            principal: key.get_handle(),
            config,
        })
    }

    /// Core's handle of this authority's typed public-key blob.
    pub fn principal(&self) -> PeerId {
        match self {
            Self::Legacy(key) => crate::peer_keys::ed25519_handle(key),
            Self::Keyed { principal, .. } => principal.raw,
        }
    }

    /// Read this authority's configuration collection facts from `snapshot`.
    pub fn config_facts<S: StoreRead>(&self, snapshot: &S) -> anyhow::Result<TribleSet> {
        match self {
            Self::Legacy(key) => config_facts(snapshot, *key).map_err(anyhow::Error::new),
            Self::Keyed { config, .. } => {
                keyed_config_facts(snapshot, *config).map_err(anyhow::Error::new)
            }
        }
    }

    /// Read this authority's recorded daemon addresses from its configuration `facts`.
    pub fn sync_addresses<P: TriblePattern + Sync>(&self, facts: &P) -> BTreeSet<SocketAddr> {
        match self {
            Self::Legacy(key) => sync_addresses(facts, *key),
            Self::Keyed { principal, .. } => keyed_sync_addresses(facts, *principal),
        }
    }
}

impl From<VerifyingKey> for SyncAuthority {
    fn from(key: VerifyingKey) -> Self {
        Self::Legacy(key)
    }
}

/// A pile's sync daemon, as a process of that pile first dials it.
///
/// Its endpoint is the handle of the daemon's ML-DSA-44 key. Its addresses,
/// when the pile records any, are in the configuration register written under
/// `authority` (legacy Ed25519 or keyed ML-DSA-44).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncDaemon {
    /// The handle the daemon's endpoint authenticates as.
    pub endpoint: EndpointId,
    /// Whose configuration records the daemon's addresses, if any.
    pub authority: Option<SyncAuthority>,
}

impl SyncDaemon {
    /// A daemon found by its endpoint handle alone, through discovery.
    pub fn endpoint(endpoint: EndpointId) -> Self {
        Self {
            endpoint,
            authority: None,
        }
    }

    /// A daemon whose recorded addresses live in `authority`'s configuration.
    pub fn with_authority(endpoint: EndpointId, authority: impl Into<SyncAuthority>) -> Self {
        Self {
            endpoint,
            authority: Some(authority.into()),
        }
    }
}

/// What a started production host hands back from its thread.
#[derive(Clone)]
pub struct HostStarted {
    endpoint: iroh::Endpoint,
    shutdown: tokio::sync::watch::Sender<bool>,
    thread: Arc<Mutex<Option<thread::JoinHandle<anyhow::Result<()>>>>>,
}

impl HostStarted {
    /// The local sockets the endpoint is bound to now.
    pub fn bound(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_sockets()
    }

    /// Explicit owner shutdown, called off UI/runtime threads. Stops the host,
    /// closes its transport and joins its runtime thread, reporting panics and
    /// transport-close timeout. Transport-specific errors retain that
    /// implementation's reporting policy. Drop remains nonblocking for existing callers.
    pub fn shutdown_and_join(&self) -> anyhow::Result<()> {
        self.shutdown.send_replace(true);
        let mut thread = self
            .thread
            .lock()
            .map_err(|_| anyhow::anyhow!("network join state poisoned"))?;
        if thread
            .as_ref()
            .is_some_and(|thread| thread.thread().id() == std::thread::current().id())
        {
            anyhow::bail!("network host cannot join itself");
        }
        if let Some(thread) = thread.take() {
            thread
                .join()
                .map_err(|_| anyhow::anyhow!("network host thread panicked"))??;
        }
        Ok(())
    }
}

/// One collection's immutable server overlay. Grants are walked from the
/// grant index, Prefix only, so no component cache serves them.
pub(crate) struct CollectionSnapshot {
    repair: Arc<CollectionRepairOverlay>,
    caches: [Arc<crate::riblt_cache::Generation>; 4],
    /// The store published a held set for the collection. One it has not
    /// published -- untracked, or tracked and not yet settled -- is unknown,
    /// not empty, and no references exchange runs on it either way.
    held_known: bool,
    /// The keyed (v6) AUTH proofs over the collection that this
    /// observation's grant index holds: what admission passes to core's
    /// decision, pinned with the observation, never read per frame.
    keyed: Arc<[KeyedCapabilityProof]>,
}

impl CollectionSnapshot {
    /// The keyed proofs over the collection this observation pinned.
    pub(crate) fn keyed_proofs(&self) -> &[KeyedCapabilityProof] {
        &self.keyed
    }

    #[cfg(test)]
    pub(crate) fn collection(&self) -> CollectionHandle {
        self.repair.collection()
    }

    /// The collection's records and authorization evidence.
    pub(crate) fn repair(&self) -> &CollectionRepairOverlay {
        &self.repair
    }

    #[cfg(test)]
    fn wake_root(&self) -> [u8; 32] {
        self.repair.wake_root()
    }

    /// Bind the collection's held set, fixed by the same store observation
    /// as the repair evidence. The store's held-blob index computed it: no
    /// blob is scanned while publishing. `None` is a set the store has not
    /// published, or one of a collection not replicated in full here: the
    /// inventory is empty and [`Self::held_known`] says no.
    fn with_held(
        repair: CollectionRepairOverlay,
        held: Option<HeldBlobs>,
        previous: Option<&Self>,
        keyed: Arc<[KeyedCapabilityProof]>,
    ) -> anyhow::Result<Self> {
        use crate::exchange::Tree;
        use crate::riblt_cache::Generation;
        use crate::walk::WalkKind;
        let held_known = held.is_some();
        let repair = Arc::new(repair.with_blob_inventory(Arc::new(held.unwrap_or_default())));
        let advance = |index, kind| {
            Generation::advance(
                repair.collection(),
                kind,
                Tree::pinned(kind, &repair),
                previous.map(|old| &old.caches[index]),
            )
            .map_err(|error| anyhow::anyhow!("RIBLT cache publication: {error:?}"))
        };
        let caches = [
            advance(0, WalkKind::Commit)?,
            advance(1, WalkKind::References)?,
            advance(2, WalkKind::Derive)?,
            advance(3, WalkKind::KeyedFoundation)?,
        ];
        Ok(Self {
            repair,
            caches,
            held_known,
            keyed,
        })
    }

    /// This overlay holding exactly `held`, with fresh component caches.
    #[cfg(test)]
    pub(crate) fn with_inventory(&self, held: HeldBlobs) -> Arc<Self> {
        Arc::new(
            Self::with_held(self.repair.as_ref().clone(), Some(held), None, self.keyed.clone())
                .unwrap(),
        )
    }

    /// Whether the store published the collection's held set and the
    /// collection is replicated in full here. An unknown set is never
    /// exchanged: compared against a peer's, its emptiness would read as
    /// lacking everything the peer holds.
    pub(crate) fn held_known(&self) -> bool {
        self.held_known
    }

    pub(crate) fn cache(&self, kind: crate::walk::WalkKind) -> Arc<crate::riblt_cache::Generation> {
        use crate::walk::WalkKind;
        self.caches[match kind {
            WalkKind::Commit => 0,
            WalkKind::References => 1,
            WalkKind::Derive => 2,
            WalkKind::KeyedFoundation => 3,
            WalkKind::Authorization => unreachable!("grant walks keep no component cache"),
        }]
        .clone()
    }
}

/// Fixed results and their raw lookup interests, including a missing descriptor.
/// Pending entries remain local observations, never serving advertisements.
struct CollectionObservation {
    value: Option<Arc<CollectionSnapshot>>,
    dependencies: StoreDependencies,
}

type CollectionSnapshotIndex = PATCH<32, IdentitySchema, Arc<CollectionObservation>>;

/// Immutable host observation indexed exactly by active collection handle.
///
/// Each value pins record, native authorization-evidence, and positive resident
/// blob PATCHes. There is no global team or plaintext payload inventory.
///
/// `R` is the store snapshot the observation was built from and that exact
/// GET reads through. Its type says what backs the observation and so how a
/// read behaves: an in-memory repository, a pile, and an object store answer
/// the same read differently.
///
/// Shared by value: every field is a PATCH, a copy-on-write snapshot, or
/// `Copy`, so a clone is O(1) and shares no mutable state. Watch channels
/// carry it and their readers clone it out of the borrow guard, so never add
/// a field that is expensive to clone.
#[derive(Clone)]
pub(crate) struct StoreSnapshot<R> {
    collections: CollectionSnapshotIndex,
    /// This node's endpoint handle.
    local: PeerId,
    /// The key this pile's configuration is written under.
    authority: SyncAuthority,
    /// Core's handle of `authority`'s typed key blob, derived once.
    authority_handle: PeerId,
    /// The store snapshot itself, a copy-on-write observation.
    blobs: R,
    bearer_locators: BearerLocatorIndex,
    /// This pile's configuration collection, where its sync selection lives.
    config: TribleSet,
    /// The collections this side replicates in full
    /// ([`ReplicationMode::Full`](crate::reconcile::ReplicationMode::Full)):
    /// their peerings say so, their references trees are pushed to full
    /// neighbours, and only their held sets are published.
    full: ActiveCollections,
    /// Every grant this host holds, over any resource, with each resource's
    /// participants: the one AUTH index (see [`GrantIndex`]).
    grants: GrantIndex,
    /// This observation's identity in tests, created once per construction
    /// and shared only by its clones.
    #[cfg(test)]
    observation: Arc<()>,
}

impl<R> StoreSnapshot<R> {
    pub(crate) fn from_store_changes(
        snapshot: R,
        active: &ActiveCollections,
        full: &ActiveCollections,
        local: PeerId,
        authority: impl Into<SyncAuthority>,
        previous_store: Option<&R>,
        previous: Option<&Self>,
        changes: StoreChanges,
    ) -> anyhow::Result<Self>
    where
        R: StoreRead + HeldRead + KeyedProofRead + KeyedCommitRead + Clone,
    {
        let authority = authority.into();
        let mut collections = CollectionSnapshotIndex::new();
        let bearer_locators = match (previous_store, previous) {
            (Some(_), Some(previous)) if !changes.contains(StoreChanges::BLOBS) => {
                previous.bearer_locators.clone()
            }
            _ => snapshot
                .blob_locators()
                .map_err(|error| anyhow::anyhow!("cannot observe bearer locators: {error:?}"))?,
        };
        // The selection lives in the configuration collection. Its commits are
        // collection records, whose descriptors, payloads, key blobs, and
        // signatures are blobs, and whose delegated WRITE authority can arrive
        // as capability proofs; only WANT-only or empty changes keep the
        // previous configuration view intact.
        let config_may_have_changed = changes.contains(StoreChanges::COLLECTION_RECORDS)
            || changes.contains(StoreChanges::BLOBS)
            || changes.contains(StoreChanges::CAPABILITY_PROOFS);
        let config = match previous {
            Some(previous)
                if previous_store.is_some()
                    && previous.authority == authority
                    && !config_may_have_changed =>
            {
                previous.config.clone()
            }
            _ => authority.config_facts(&snapshot).unwrap_or_else(|error| {
                warn!(%error, "configuration unreadable; no collection is selected for sync");
                TribleSet::new()
            }),
        };
        // Grants are indexed from the previous index: only proofs not yet
        // judged, and waiting proofs whose handles became readable, are
        // evaluated.
        let grants = GrantIndex::observe(
            &snapshot,
            active,
            previous.map(|previous| &previous.grants),
            if previous_store.is_some() {
                changes
            } else {
                StoreChanges::ALL
            },
        )
        ?;
        // Admission's keyed evidence for one collection: what the index holds.
        let keyed = |collection: CollectionHandle| -> Arc<[KeyedCapabilityProof]> {
            grants
                .grants(collection)
                .map(|entry| entry.keyed().cloned().collect())
                .unwrap_or_else(|| Arc::from(Vec::new()))
        };
        for raw in active.iter_ordered() {
            let collection = CollectionHandle::new(*raw);
            // Positive. `None` is unknown: a collection replicated on demand
            // or shallow here, or one whose set the store has not published
            // yet. A store may track held sets in any mode; only a Full
            // collection's is published, so no references tree is exchanged
            // outside Full.
            let held = snapshot
                .held(collection)
                .filter(|_| full.get(raw).is_some());
            let prior = previous.and_then(|prior| prior.collections.get(&collection.raw));
            let relevant = match (previous_store, prior) {
                (Some(before), Some(prior)) => snapshot.changes_for(before, &prior.dependencies),
                _ => StoreChanges::ALL,
            };
            if let Some(prior) = prior.filter(|_| relevant.is_empty()) {
                let value = prior
                    .value
                    .as_ref()
                    .map(|prior| {
                        CollectionSnapshot::with_held(
                            prior.repair.as_ref().clone(),
                            held.clone(),
                            Some(prior),
                            keyed(collection),
                        )
                        .map(Arc::new)
                    })
                    .transpose()?;
                collections.insert(&PatchEntry::with_value(
                    raw,
                    Arc::new(CollectionObservation {
                        value,
                        dependencies: prior.dependencies.clone(),
                    }),
                ));
                continue;
            }
            let observed = ObservedStore::new(snapshot.clone());
            let prior_value = prior.and_then(|prior| prior.value.as_ref());
            let updated_records = match (previous_store, prior_value) {
                (Some(before), Some(prior))
                    if relevant.contains(StoreChanges::COLLECTION_RECORDS) =>
                {
                    let before_observed = ObservedStore::new(before.clone());
                    Some(
                        update_collection_record_patch(
                            &observed,
                            &before_observed,
                            prior.repair.records(),
                        )?
                        .update_keyed_foundations(
                            &observed,
                            &before_observed,
                            prior.repair.records(),
                        )?,
                    )
                }
                _ => None,
            };
            let records = updated_records.as_ref().or_else(|| {
                prior_value
                    .filter(|_| !relevant.contains(StoreChanges::COLLECTION_RECORDS))
                    .map(|prior| prior.repair.records())
            });
            let authorization = prior_value
                .filter(|_| {
                    !relevant.contains(StoreChanges::BLOBS)
                        && !relevant.contains(StoreChanges::CAPABILITY_PROOFS)
                })
                .map(|prior| prior.repair.authorization_evidence());
            let repair = match CollectionRepairOverlay::observe(
                &observed,
                collection,
                records,
                authorization,
            ) {
                Ok(repair) => repair,
                Err(CollectionRepairOverlayError::Descriptor(error)) => {
                    warn!(collection = %hex::encode(&collection.raw[..4]), %error, "active collection descriptor is unavailable or invalid; isolating collection");
                    collections.insert(&PatchEntry::with_value(
                        raw,
                        Arc::new(CollectionObservation {
                            value: None,
                            dependencies: observed.dependencies(),
                        }),
                    ));
                    continue;
                }
                Err(error) => return Err(anyhow::Error::new(error)),
            };
            // Reused components keep their interests. In particular, reusing
            // the record PATCH must not lose its foundations selector merely
            // because this pass read only authority inputs.
            let mut dependencies = if authorization.is_some() {
                prior.unwrap().dependencies.clone()
            } else {
                observed.dependencies()
            };
            dependencies
                .records
                .insert(CollectionRecordSelector::Foundations(collection));
            let value = Arc::new(CollectionSnapshot::with_held(
                repair,
                held,
                prior_value.map(Arc::as_ref),
                keyed(collection),
            )?);
            collections.insert(&PatchEntry::with_value(
                raw,
                Arc::new(CollectionObservation {
                    value: Some(value),
                    dependencies,
                }),
            ));
        }
        Ok(Self {
            collections,
            local,
            authority,
            authority_handle: authority.principal(),
            blobs: snapshot,
            bearer_locators,
            config,
            full: full.clone(),
            grants,
            #[cfg(test)]
            observation: Arc::new(()),
        })
    }

    /// The store snapshot this observation was built from. Admission reads
    /// capability definitions from it: the collection overlays' authorization
    /// evidence is data and holds no reader of its own.
    pub(crate) fn store(&self) -> &R {
        &self.blobs
    }

    /// Every grant this host holds, over any resource, with each resource's
    /// participants.
    pub(crate) fn grants(&self) -> &GrantIndex {
        &self.grants
    }

    /// This node's transport id: the `/39` handle of the key its endpoint
    /// authenticates, which peers dial and admit it by. Never used for grant
    /// participation.
    pub(crate) fn local(&self) -> PeerId {
        self.local
    }

    /// This node's authority: core's handle of the typed key blob of the key
    /// its pile's configuration and records are signed with, derived once
    /// through [`ed25519_handle`](crate::peer_keys::ed25519_handle). A v5
    /// grant names its subjects and roots by the same handle, so this is the
    /// identity whose participation in a grant is this node's own: a grant
    /// that names it names this node.
    ///
    /// For an Ed25519 endpoint using its own legacy configuration this is
    /// also its transport handle. A different endpoint never inherits the
    /// configuration key’s access through this field.
    pub(crate) fn authority_handle(&self) -> PeerId {
        self.authority_handle
    }

    /// Whether this side replicates the collection in full.
    pub(crate) fn full(&self, collection: CollectionHandle) -> bool {
        self.full.get(&collection.raw).is_some()
    }

    pub(crate) fn collection(
        &self,
        collection: CollectionHandle,
    ) -> Option<Arc<CollectionSnapshot>> {
        self.collections.get(&collection.raw)?.value.clone()
    }

    /// The collection, if it is active here and the pile selects it for
    /// sync. A conflicted or unset register selects nothing.
    pub(crate) fn selected(&self, collection: CollectionHandle) -> Option<Arc<CollectionSnapshot>> {
        let selected = sync_selection(&self.config, collection) == Selection::Selected;
        self.collection(collection).filter(|_| selected)
    }

    /// The active collections, selected or not.
    pub(crate) fn active(&self) -> impl Iterator<Item = CollectionHandle> + '_ {
        self.collections
            .iter_ordered()
            .map(|raw| CollectionHandle::new(*raw))
    }

    #[cfg(test)]
    pub(crate) fn collections(&self) -> impl Iterator<Item = Arc<CollectionSnapshot>> + '_ {
        self.collections
            .iter_ordered()
            .filter_map(move |key| self.collections.get(key)?.value.clone())
    }

    fn bearer_handle(&self, locator: RawHash) -> Option<RawHash> {
        self.bearer_locators.get(&locator).copied()
    }

    pub(crate) fn bearer_locators(&self) -> &BearerLocatorIndex {
        &self.bearer_locators
    }

    /// Whether `other` is a clone of this very observation: each
    /// construction creates its own identity.
    #[cfg(test)]
    pub(crate) fn same_observation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.observation, &other.observation)
    }

    /// This observation's identity, to check in tests that it is freed.
    #[cfg(test)]
    pub(crate) fn observation(&self) -> std::sync::Weak<()> {
        Arc::downgrade(&self.observation)
    }

    /// This observation over a different reader of the same store, such as
    /// one that counts reads.
    #[cfg(test)]
    pub(crate) fn map_blobs<B>(self, map: impl FnOnce(R) -> B) -> StoreSnapshot<B> {
        StoreSnapshot {
            collections: self.collections,
            local: self.local,
            authority: self.authority,
            authority_handle: self.authority_handle,
            blobs: map(self.blobs),
            bearer_locators: self.bearer_locators,
            config: self.config,
            full: self.full,
            grants: self.grants,
            observation: self.observation,
        }
    }
}

impl<R: BlobStoreGet> StoreSnapshot<R> {
    pub(crate) fn get_blob(&self, hash: &RawHash) -> Option<Bytes> {
        self.blobs
            .get::<Bytes, UnknownBlob>(Inline::<Handle<UnknownBlob>>::new(*hash))
            .ok()
    }
}

type SnapshotSlot<R> = tokio::sync::watch::Receiver<Option<StoreSnapshot<R>>>;

/// The async capability cloned into lazy readers.
/// Implementations return Blobs constructed from the received bytes, with the
/// cached handle preserved. The wire implementation also binds that handle to
/// the request; NetSender repeats only the cheap handle comparison here.
pub(crate) trait NetCapability: Send + Sync {
    fn fetch_blob(
        &self,
        hash: RawHash,
    ) -> futures::future::BoxFuture<'static, Option<Blob<UnknownBlob>>>;

    /// [`fetch_blob`](Self::fetch_blob), saying why nothing came back. A
    /// capability that cannot tell a completed lookup from a failed one
    /// reports every empty answer as a failure, never as "no provider".
    fn fetch_blob_settled(&self, hash: RawHash) -> futures::future::BoxFuture<'static, ExactFetch> {
        let fetch = self.fetch_blob(hash);
        Box::pin(async move {
            match fetch.await {
                Some(verified) => ExactFetch::Fetched(verified),
                None => ExactFetch::Failed(
                    "this network capability does not report why a fetch found nothing".into(),
                ),
            }
        })
    }
}

/// How one exact-handle fetch settled.
pub enum ExactFetch {
    /// Bytes verified against the requested handle.
    Fetched(Blob<UnknownBlob>),
    /// The lookup completed: every request it made was answered, and no
    /// peer it reached supplied the bytes. `contacted` lists those peers --
    /// the replicas that answered the provider lookup and the providers
    /// asked for the bytes -- in ascending order, without this node.
    NoProvider { contacted: Vec<PeerId> },
    /// Availability was not established: the host could not start, a
    /// lookup request failed or went unanswered, a provider failed, or the
    /// deadline passed.
    Failed(String),
}

impl std::fmt::Debug for ExactFetch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fetched(blob) => f
                .debug_tuple("Fetched")
                .field(&hex::encode(blob.get_handle().raw))
                .finish(),
            Self::NoProvider { contacted } => f
                .debug_struct("NoProvider")
                .field(
                    "contacted",
                    &contacted.iter().map(hex::encode).collect::<Vec<_>>(),
                )
                .finish(),
            Self::Failed(cause) => f.debug_tuple("Failed").field(cause).finish(),
        }
    }
}

type RoutingCandidates = Arc<Mutex<RoutingTable>>;

#[derive(Clone)]
struct ProviderClient<T: Transport, R> {
    connections: ConnectionTable<T, SnapshotHandler<R>>,
    providers: Arc<Mutex<ProviderDirectory>>,
    candidates: RoutingCandidates,
    my_id: PeerId,
    /// The pile's sync daemon, this host's first contact.
    daemon: Option<PeerId>,
    /// Drawn once per requester and never sent; see [`provider_rank`].
    salt: [u8; 32],
}

#[cfg(test)]
impl<T: Transport, R> ProviderClient<T, R>
where
    R: BlobStoreGet + Clone + Send + Sync + 'static,
{
    /// A client whose own connections serve an empty snapshot.
    fn for_test(transport: T, routes: RoutingTable) -> Self {
        let handler = SnapshotHandler::for_test(transport.local_id(), routes);
        Self {
            providers: handler.providers.clone(),
            candidates: handler.candidates.clone(),
            my_id: handler.local_id,
            daemon: None,
            salt: rand::random(),
            connections: ConnectionTable::new(transport, handler),
        }
    }
}

struct NetCap<T: Transport, R> {
    client: ProviderClient<T, R>,
}

impl<T: Transport, R> NetCapability for NetCap<T, R>
where
    R: BlobStoreGet + Clone + Send + Sync + 'static,
{
    fn fetch_blob(
        &self,
        hash: RawHash,
    ) -> futures::future::BoxFuture<'static, Option<Blob<UnknownBlob>>> {
        let client = self.client.clone();
        Box::pin(async move {
            match client.fetch_blob(hash, None).await {
                Ok(Some(bytes)) => {
                    debug!("exact blob fetch completed");
                    Some(bytes)
                }
                Ok(None) => {
                    debug!("responding DHT replicas or providers had no exact blob available");
                    None
                }
                Err(error) => {
                    debug!(%error, "exact blob fetch failed before availability could be established");
                    None
                }
            }
        })
    }

    fn fetch_blob_settled(&self, hash: RawHash) -> futures::future::BoxFuture<'static, ExactFetch> {
        let client = self.client.clone();
        Box::pin(async move {
            let mut contacted = BTreeSet::new();
            let result = client
                .fetch_blob_traced(
                    hash,
                    None,
                    crate::protocol::MAX_EXACT_BLOB_BYTES,
                    &mut contacted,
                )
                .await;
            match result {
                Ok(Some(verified)) => ExactFetch::Fetched(verified),
                Ok(None) => {
                    contacted.remove(&client.my_id);
                    ExactFetch::NoProvider {
                        contacted: contacted.into_iter().collect(),
                    }
                }
                Err(error) => ExactFetch::Failed(format!("{error:#}")),
            }
        })
    }
}

/// Default end-to-end budget for an interactive exact blob read.
pub const INTERACTIVE_FETCH_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// The store side's handle on a host. `R` is the store snapshot type the
/// serving observations are built from (see [`StoreSnapshot`]).
#[derive(Clone)]
pub struct NetSender<R> {
    snapshot: tokio::sync::watch::Sender<Option<StoreSnapshot<R>>>,
    cap: tokio::sync::watch::Receiver<Option<Arc<dyn NetCapability>>>,
    /// Where the store side installs the landing of what walks receive.
    lander: tokio::sync::watch::Sender<Option<Arc<dyn Land>>>,
    id: EndpointId,
    authority: SyncAuthority,
    health: Health,
}

impl<R> NetSender<R> {
    /// The handle this node's endpoint authenticates as.
    pub fn id(&self) -> EndpointId {
        self.id
    }

    /// The key this pile's configuration is written under.
    pub fn authority(&self) -> SyncAuthority {
        self.authority
    }

    /// Read bounded runtime evidence without starting work or refreshing its age.
    pub fn health(&self) -> Arc<HealthSnapshot> {
        self.health.snapshot()
    }

    /// Observe current health independently of this sender's lifetime.
    pub fn health_observer(&self) -> crate::health::HealthObserver {
        self.health.observer()
    }

    pub(crate) fn observe_store(&self, update: impl FnOnce(&mut StoreHealth)) {
        self.health.update(|health| update(&mut health.store));
    }

    pub(crate) fn observe_active_collections(&self, active: &ActiveCollections) {
        self.health.update(|health| {
            health
                .collections
                .retain(|entry| active.get(&entry.collection.raw).is_some());
            for raw in active.iter_ordered() {
                if !health
                    .collections
                    .iter()
                    .any(|entry| entry.collection.raw == *raw)
                {
                    health.collections.push(CollectionHealth {
                        collection: CollectionHandle::new(*raw),
                        local_frontier: None,
                        last_local_change_at: None,
                        peers: Vec::new(),
                    });
                }
            }
            health
                .collections
                .sort_unstable_by_key(|entry| entry.collection.raw);
        });
    }

    pub(crate) fn current_snapshot(&self) -> Option<StoreSnapshot<R>>
    where
        R: Clone,
    {
        self.snapshot.borrow().clone()
    }

    /// Hand the host's landing task the store side's [`Land`].
    pub(crate) fn install_lander(&self, lander: Arc<dyn Land>) {
        self.lander.send_replace(Some(lander));
    }

    pub(crate) fn update_snapshot(&self, snapshot: StoreSnapshot<R>, active: &ActiveCollections)
    where
        R: Clone,
    {
        self.observe_active_collections(active);
        // Serving and the coordinator observe exactly the same generation.
        // Slow consumers skip obsolete observations, never authenticated data.
        let retired = self.snapshot.send_replace(Some(snapshot.clone()));
        drop(retired);
        let now = crate::clock::mono_now();
        self.health.update(|health| {
            health.store.serving_snapshot = true;
            health.store.resident_blobs = snapshot.bearer_locators().len();
            health.store.last_snapshot_published_at = Some(now);
            for entry in &mut health.collections {
                let frontier = snapshot
                    .collection(entry.collection)
                    .map(|collection| manifest(&collection.repair).into());
                let changed = match (entry.local_frontier, frontier) {
                    (Some(before), Some(after)) => !before.same_evidence(&after),
                    (None, None) => false,
                    _ => true,
                };
                if changed {
                    entry.last_local_change_at = Some(now);
                }
                entry.local_frontier = frontier;
            }
        });
    }

    pub fn clear_snapshot(&self) {
        self.health.update(|health| {
            if health.store.serving_snapshot {
                health.store.withdrawn_at = Some(crate::clock::mono_now());
            }
            health.store.serving_snapshot = false;
            for collection in &mut health.collections {
                collection.local_frontier = None;
            }
        });
        // Fail closed immediately; neither the server nor the next scheduler
        // observation can pair a withdrawn snapshot with old provider state.
        let retired = self.snapshot.send_replace(None);
        drop(retired);
    }

    async fn ready_capability(&self) -> anyhow::Result<Arc<dyn NetCapability>> {
        let mut slot = self.cap.clone();
        loop {
            if let Some(capability) = slot.borrow().clone() {
                return Ok(capability);
            }
            slot.changed()
                .await
                .map_err(|_| anyhow::anyhow!("network host stopped before becoming ready"))?;
        }
    }

    pub async fn fetch_blob(
        &self,
        hash: RawHash,
        budget: std::time::Duration,
    ) -> Option<Blob<UnknownBlob>> {
        let fetch = async {
            match self.ready_capability().await {
                Ok(capability) => match capability.fetch_blob(hash).await {
                    Some(verified) if verified.get_handle().raw == hash => Some(verified),
                    Some(verified) => {
                        // The cached content handle need not answer this
                        // request. One cheap equality keeps a valid Blob for
                        // B from landing as the answer for A.
                        warn!(
                            requested = %hex::encode(&hash[..4]),
                            returned = %hex::encode(&verified.get_handle().raw[..4]),
                            "network capability answered with a payload for a different handle"
                        );
                        None
                    }
                    None => None,
                },
                Err(error) => {
                    debug!(%error, "exact blob fetch could not start");
                    None
                }
            }
        };
        match tokio::time::timeout(budget, fetch).await {
            Ok(bytes) => bytes,
            Err(_) => {
                debug!(
                    ?budget,
                    "exact blob fetch exhausted its end-to-end deadline"
                );
                None
            }
        }
    }
}

impl<R> NetSender<R> {
    /// [`fetch_blob`](Self::fetch_blob), saying how it settled. A host that
    /// does not become ready, a deadline that passes, or an answer for a
    /// different handle is a failure, never "no provider".
    pub async fn fetch_blob_settled(
        &self,
        hash: RawHash,
        budget: std::time::Duration,
    ) -> ExactFetch {
        let fetch = async {
            let capability = match self.ready_capability().await {
                Ok(capability) => capability,
                Err(error) => return ExactFetch::Failed(format!("{error:#}")),
            };
            match capability.fetch_blob_settled(hash).await {
                ExactFetch::Fetched(verified) if verified.get_handle().raw != hash => {
                    ExactFetch::Failed(format!(
                        "the network answered {} with a payload for {}",
                        hex::encode(&hash[..4]),
                        hex::encode(&verified.get_handle().raw[..4]),
                    ))
                }
                settled => settled,
            }
        };
        match tokio::time::timeout(budget, fetch).await {
            Ok(settled) => settled,
            Err(_) => ExactFetch::Failed(format!(
                "the exact fetch exhausted its {budget:?} deadline"
            )),
        }
    }
}

pub struct NetReceiver {
    evt_rx: tokio::sync::mpsc::Receiver<NetEventBatch>,
}

impl NetReceiver {
    pub(crate) fn try_recv(&mut self) -> Option<NetEventBatch> {
        self.evt_rx.try_recv().ok()
    }
}

pub struct HostWiring<R> {
    evt_tx: tokio::sync::mpsc::Sender<NetEventBatch>,
    snapshot: SnapshotSlot<R>,
    cap_tx: tokio::sync::watch::Sender<Option<Arc<dyn NetCapability>>>,
    lander: LandSlot,
    health: Health,
}

#[cfg(test)]
impl<R> HostWiring<R> {
    pub(crate) async fn send_admission(&self, batch: NetEventBatch) {
        self.evt_tx.send(batch).await.unwrap();
    }

    pub(crate) fn install_test_capability(&self, capability: Arc<dyn NetCapability>) {
        assert!(self.cap_tx.send(Some(capability)).is_ok());
    }
}

/// Allocate a host's inert wiring for the node whose endpoint authenticates
/// as `id` and whose pile is configured under `authority`.
pub fn wire<R>(
    id: EndpointId,
    authority: impl Into<SyncAuthority>,
) -> (NetSender<R>, NetReceiver, HostWiring<R>) {
    let authority = authority.into();
    let (evt_tx, evt_rx) = tokio::sync::mpsc::channel(crate::channel::MAX_ADMISSION_BRIDGE_BATCHES);
    let (snapshot_tx, snapshot) = tokio::sync::watch::channel(None);
    let (cap_tx, cap_rx) = tokio::sync::watch::channel(None);
    let (lander_tx, lander) = tokio::sync::watch::channel(None);
    let health = Health::new(id);
    (
        NetSender {
            snapshot: snapshot_tx,
            cap: cap_rx,
            lander: lander_tx,
            id,
            authority,
            health: health.clone(),
        },
        NetReceiver { evt_rx },
        HostWiring {
            evt_tx,
            snapshot,
            cap_tx,
            lander,
            health,
        },
    )
}

pub async fn run_host<T: Transport, R>(
    harness: Harness<T>,
    config: PeerConfig,
    wiring: HostWiring<R>,
) where
    R: BlobStoreGet + Clone + Send + Sync + 'static,
{
    host_loop(harness, config, wiring).await;
}

/// Start a production host whose endpoint authenticates with `identity` and
/// whose pile is configured under `authority`. `daemon_addresses` are the
/// addresses [`PeerConfig::daemon`] recorded in the pile's configuration.
pub fn spawn<R>(
    identity: impl Into<iroh::Identity>,
    authority: impl Into<SyncAuthority>,
    config: PeerConfig,
    daemon_addresses: Vec<SocketAddr>,
) -> anyhow::Result<(NetSender<R>, NetReceiver, HostStarted)>
where
    R: BlobStoreGet + Clone + Send + Sync + 'static,
{
    spawn_serving(identity, authority, config, daemon_addresses, Vec::new())
}

/// [`spawn`], with the endpoint also serving `protocols` beside pile sync.
pub fn spawn_serving<R>(
    identity: impl Into<iroh::Identity>,
    authority: impl Into<SyncAuthority>,
    config: PeerConfig,
    daemon_addresses: Vec<SocketAddr>,
    protocols: Vec<ServedProtocol>,
) -> anyhow::Result<(NetSender<R>, NetReceiver, HostStarted)>
where
    R: BlobStoreGet + Clone + Send + Sync + 'static,
{
    let identity = identity.into();
    let (sender, receiver, wiring) = wire(identity.endpoint_id(), authority);
    let started = start(identity, config, daemon_addresses, protocols, wiring)?;
    Ok((sender, receiver, started))
}

/// Start a production host over previously allocated, inert wiring.
///
/// Separating this boundary from [`wire`] lets a local store defer the thread,
/// runtime, endpoint, and discovery services until a live acquisition needs them.
pub(crate) fn start<R>(
    identity: iroh::Identity,
    config: PeerConfig,
    daemon_addresses: Vec<SocketAddr>,
    protocols: Vec<ServedProtocol>,
    wiring: HostWiring<R>,
) -> anyhow::Result<HostStarted>
where
    R: BlobStoreGet + Clone + Send + Sync + 'static,
{
    let (startup_tx, startup_rx) = mpsc::sync_channel(1);
    let (shutdown, mut stopping) = tokio::sync::watch::channel(false);
    let thread = thread::Builder::new()
        .name("triblespace-net".to_owned())
        .spawn(move || {
            let runtime = match tokio::runtime::Runtime::new() {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = startup_tx.send(Err(anyhow::Error::new(error)));
                    return Ok(());
                }
            };
            runtime.block_on(async move {
                let bound = crate::transport::iroh::bind_serving(identity, &config, &protocols);
                let harness = match bound.await {
                    Ok(harness) => harness,
                    Err(error) => {
                        let _ = startup_tx.send(Err(error));
                        return Ok(());
                    }
                };
                if let Some(daemon) = config.daemon.filter(|_| !daemon_addresses.is_empty()) {
                    harness.transport.learn(EndpointAddr::from_parts(
                        daemon.endpoint,
                        daemon_addresses.iter().copied().map(TransportAddr::Ip),
                    ));
                }
                let started = harness.transport.endpoint().clone();
                let transport = harness.transport.clone();
                let capability = wiring.cap_tx.clone();
                if startup_tx.send(Ok(started)).is_ok() {
                    tokio::select! {
                        _ = run_host(harness, config, wiring) => {}
                        _ = async {
                            while !*stopping.borrow() {
                                // Dropping the optional join owner preserves the
                                // existing sender-lifetime shutdown contract.
                                if stopping.changed().await.is_err() {
                                    std::future::pending::<()>().await;
                                }
                            }
                        } => {}
                    }
                }
                // A watch receiver retains its last value even after every
                // sender closes. Revoke the capability before joining, or
                // retained snapshots keep NetCap -> transport -> UDP alive.
                capability.send_replace(None);
                tokio::time::timeout(std::time::Duration::from_secs(5), transport.shutdown())
                    .await
                    .map_err(|_| {
                        anyhow::anyhow!("network transport shutdown exceeded 5 seconds")
                    })?;
                Ok(())
            })
        })?;
    match startup_rx.recv() {
        Ok(Ok(endpoint)) => Ok(HostStarted {
            endpoint,
            shutdown,
            thread: Arc::new(Mutex::new(Some(thread))),
        }),
        result => {
            shutdown.send_replace(true);
            thread
                .join()
                .map_err(|_| anyhow::anyhow!("network host startup thread panicked"))??;
            match result {
                Ok(Err(error)) => Err(error),
                _ => Err(anyhow::anyhow!("network host stopped during startup")),
            }
        }
    }
}

const BACKGROUND_LOOKUP_DEADLINE: std::time::Duration = std::time::Duration::from_secs(3);
const OP_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);
/// How often active collections' descriptor metadata is warmed.
const WARMUP_PERIOD: std::time::Duration = std::time::Duration::from_secs(30);
const HOST_POLL_PERIOD: std::time::Duration = std::time::Duration::from_millis(10);
const PROVIDER_PROGRESS_PERIOD: std::time::Duration = std::time::Duration::from_secs(30);

struct PublicationOutcome {
    work: ProviderPublication,
    result: PublicationResult,
    completed_at: crate::clock::Mono,
}

// Warmup policy, not descriptor validity or ordinary exact-read limits.
pub(crate) const METADATA_BLOB_BYTES: u64 = 1024 * 1024;
const METADATA_DEPENDENCIES: usize = 64;
const METADATA_CANDIDATES: usize = 256;
const METADATA_SELECTIONS_PER_ROUND: usize = 256;
const METADATA_COLLECTIONS_IN_FLIGHT: usize = 4;
const METADATA_CHILDREN_IN_FLIGHT: usize = 4;
const METADATA_FETCH_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);
const METADATA_CHILD_DEADLINE: std::time::Duration = std::time::Duration::from_secs(1);

/// One owned warmup per active collection, including pending admission.
/// No detached fetch survives removal, host shutdown, or the attempt deadline.
#[derive(Default)]
struct DescriptorFetches {
    pending: PATCH<32, IdentitySchema, Mutex<futures::future::BoxFuture<'static, ()>>>,
    after: Option<RawHash>,
}

impl DescriptorFetches {
    fn start(&mut self, collection: RawHash, fetch: impl Future<Output = ()> + Send + 'static) {
        if self.pending.get(&collection).is_none()
            && self.pending.len() < METADATA_COLLECTIONS_IN_FLIGHT as u64
        {
            self.pending.insert(&PatchEntry::with_value(
                &collection,
                Mutex::new(
                    async move {
                        let _ = tokio::time::timeout(METADATA_FETCH_DEADLINE, fetch).await;
                    }
                    .boxed(),
                ),
            ));
            self.after = Some(collection);
        }
    }

    fn poll(&mut self, mut is_active: impl FnMut(&RawHash) -> bool) {
        // Scratch removal list only; the retained owner index is PATCH.
        let removed: Vec<_> = self
            .pending
            .iter_ordered()
            .filter(|collection| {
                !is_active(collection)
                    || self
                        .pending
                        .get(*collection)
                        .unwrap()
                        .lock()
                        .unwrap()
                        .as_mut()
                        .now_or_never()
                        .is_some()
            })
            .copied()
            .collect();
        for collection in removed {
            self.pending.remove(&collection);
        }
    }

    fn selected_round<V>(&self, active: &PATCH<32, IdentitySchema, V>) -> Vec<RawHash> {
        // A bounded observation of the selected relation, not a second
        // collection catalogue. Resume after the last admitted attempt.
        active
            .iter_ordered()
            .filter(|raw| self.after.is_none_or(|after| **raw > after))
            .chain(
                active
                    .iter_ordered()
                    .take_while(|raw| self.after.is_some_and(|after| **raw <= after)),
            )
            .take(METADATA_SELECTIONS_PER_ROUND)
            .copied()
            .collect()
    }
}

fn descriptor_metadata(bytes: Bytes) -> Vec<RawHash> {
    use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
    use triblespace_core::blob::encodings::utf8string::UTF8String;
    use triblespace_core::capability::CapabilityHandle;
    use triblespace_core::capability::policy::{capability_handle, resource_policy};
    use triblespace_core::collection::{KIND_COLLECTION_DESCRIPTOR, collection_name};
    use triblespace_core::prelude::{find, pattern};
    use triblespace_core::trible::TribleSet;

    // Bound resident input too, before archive decoding or typed joins. Unknown
    // facts are ignored; a warmup limit never declares a descriptor invalid.
    if bytes.len() as u64 > METADATA_BLOB_BYTES {
        return Vec::new();
    }
    let Ok(facts) = Blob::<SimpleArchive>::new(bytes).try_from_blob::<TribleSet>() else {
        return Vec::new();
    };
    let names = find!(
        (name: Inline<Handle<UTF8String>>),
        pattern!(&facts, [{
            triblespace_core::metadata::tag: KIND_COLLECTION_DESCRIPTOR,
            collection_name: ?name,
        }])
    )
    .map(|(name,)| name.raw);
    // Acquire associated definition bytes, not policy authority. Bound raw
    // linked rows without interpreting policy (a rejecting policy iterator
    // can perform arbitrarily many joins before yielding one supported row).
    let definitions = find!(
        (binding: triblespace_core::id::Id, handle: CapabilityHandle),
        pattern!(&facts, [
            { triblespace_core::metadata::tag: KIND_COLLECTION_DESCRIPTOR,
              resource_policy: ?binding },
            { ?binding @ capability_handle: ?handle },
        ])
    )
    .map(|(_, handle)| handle.raw);
    // Ephemeral de-duplication of this bounded descriptor observation only.
    let mut seen = BTreeSet::new();
    names
        .chain(definitions)
        .take(METADATA_CANDIDATES)
        .filter(|handle| seen.insert(*handle))
        .take(METADATA_DEPENDENCIES)
        .collect()
}

async fn warm_descriptor<R, F>(
    collection: RawHash,
    resident: R,
    fetch: F,
    events: tokio::sync::mpsc::Sender<NetEventBatch>,
) where
    R: Fn(RawHash) -> Option<Bytes>,
    F: Fn(RawHash) -> futures::future::BoxFuture<'static, Option<Blob<UnknownBlob>>>,
{
    let bytes = match resident(collection) {
        Some(bytes) => bytes,
        None => {
            let Ok(Some(verified)) =
                tokio::time::timeout(INTERACTIVE_FETCH_DEADLINE, fetch(collection)).await
            else {
                return;
            };
            let bytes = verified.bytes.clone();
            let mut batch = NetEventBatch::default();
            if batch.try_push(NetEvent::Blob(verified)).is_err()
                || events.send(batch).await.is_err()
            {
                return;
            }
            bytes
        }
    };
    let dependencies = descriptor_metadata(bytes);
    let mut pending = futures::stream::iter(
        dependencies
            .into_iter()
            .filter(|handle| resident(*handle).is_none()),
    )
    .map(|handle| {
        let future = fetch(handle);
        async move {
            tokio::time::timeout(METADATA_CHILD_DEADLINE, future)
                .await
                .ok()
                .flatten()
        }
    })
    .buffer_unordered(METADATA_CHILDREN_IN_FLIGHT);
    while let Some(answer) = pending.next().await {
        let Some(verified) = answer else {
            continue;
        };
        let mut batch = NetEventBatch::default();
        if batch.try_push(NetEvent::Blob(verified)).is_err() || events.send(batch).await.is_err() {
            return;
        }
    }
}

/// Process-lifetime admission gate for DHT provider announcements.
///
/// This sits outside [`ProviderPublisher`], so installing a newer resident
/// snapshot cannot refill a canary's network budget.
struct ProviderPublicationBudget {
    remaining: Option<u64>,
}

impl ProviderPublicationBudget {
    fn new(limit: Option<u64>) -> Self {
        Self { remaining: limit }
    }

    fn permits_attempt(&self) -> bool {
        self.remaining != Some(0)
    }

    fn consume_attempt(&mut self) {
        if let Some(remaining) = &mut self.remaining {
            debug_assert!(*remaining > 0);
            *remaining -= 1;
        }
    }

    fn is_exhausted(&self) -> bool {
        self.remaining == Some(0)
    }
}

async fn host_loop<T: Transport, R>(
    harness: Harness<T>,
    config: PeerConfig,
    mut wiring: HostWiring<R>,
) where
    R: BlobStoreGet + Clone + Send + Sync + 'static,
{
    let Harness {
        transport,
        mut incoming,
    } = harness;
    let my_id = transport.local_id();
    wiring.health.update(|health| {
        let now = crate::clock::mono_now();
        health.started_at = Some(now);
        health.observed_at = Some(now);
    });
    // The pile's sync daemon is the first contact of a process whose pile
    // names no peer; every connection a pile's content opens adds another.
    let mut routes = RoutingTable::new(my_id);
    if let Some(daemon) = config.daemon {
        routes.note_candidate(*daemon.endpoint.as_bytes());
    }
    let candidates = Arc::new(Mutex::new(routes));
    let providers = Arc::new(Mutex::new(ProviderDirectory::new(my_id)));
    let (recon_tx, recon_rx) = tokio::sync::mpsc::channel(crate::peering::RECON_EVENTS);
    let handler = SnapshotHandler {
        snapshot: wiring.snapshot.clone(),
        health: wiring.health.clone(),
        candidates: candidates.clone(),
        providers: providers.clone(),
        local_id: my_id,
        recon: Some(recon_tx),
    };
    // One table holds the connections of both directions; each serves the
    // same handler, whichever side dialled it.
    let connections = ConnectionTable::new(transport.clone(), handler);
    // The walks task pushes this node's trees on walk/1 streams and lands
    // what its neighbours push through one task, which also reobserves the
    // store for appends made elsewhere.
    let (walks, received, walked) = crate::walk::spawn(
        connections.clone(),
        wiring.snapshot.clone(),
        crate::walk::Walks::new(wiring.health.clone()),
        wiring.lander.clone(),
    );
    let provider_client = ProviderClient {
        connections: connections.clone(),
        providers: providers.clone(),
        candidates: candidates.clone(),
        my_id,
        daemon: config.daemon.map(|daemon| *daemon.endpoint.as_bytes()),
        salt: rand::random(),
    };
    // Peerings ride the connections' recon/1 streams, and the push
    // scheduler beside them starts pushes to the neighbours they make. A
    // collection's DHT providers, the last tier of its candidates, are
    // looked up when its candidate order is drawn, ALPHA at a time.
    let finder = provider_client.clone();
    let lookups = Arc::new(tokio::sync::Semaphore::new(ALPHA));
    tokio::spawn(crate::peering::run(
        connections.clone(),
        wiring.snapshot.clone(),
        recon_rx,
        move |peer| {
            candidates.lock().unwrap().note_candidate(peer);
        },
        move |collection: CollectionHandle| {
            let client = finder.clone();
            let lookups = lookups.clone();
            async move {
                let _slot = lookups.acquire_owned().await;
                client
                    .find_key(
                        blob_locator(collection.raw),
                        blob_provider_token,
                        collection.raw,
                        Some(BACKGROUND_LOOKUP_DEADLINE),
                    )
                    .await
                    .unwrap_or_else(|error| {
                        debug!(%error, "collection provider lookup failed");
                        Vec::new()
                    })
            }
            .boxed()
        },
        walks,
        received,
        walked,
        wiring.health.clone(),
        wiring.evt_tx.clone(),
    ));
    let cap = Arc::new(NetCap {
        client: provider_client.clone(),
    });
    let _ = wiring.cap_tx.send(Some(cap as Arc<dyn NetCapability>));

    tokio::spawn(async move {
        while let Some(accepted) = incoming.recv().await {
            debug!(
                target: "triblespace_net::handoff",
                peer = %hex::encode(accepted.conn.remote_id()),
                "host received forwarded connection"
            );
            // Production forwards only this ALPN; the simulator forwards any.
            if accepted.alpn != PILE_SYNC_ALPN {
                accepted.conn.close(1, b"unknown protocol");
                continue;
            }
            connections.accept(accepted.conn);
        }
    });

    // Retain the last observation accounted for, not a second catalog.
    // ProviderPublisher separately retains genuinely pending work.
    let mut processed_snapshot: Option<StoreSnapshot<R>> = None;
    let empty_collections = CollectionSnapshotIndex::new();
    let mut descriptor_fetches = DescriptorFetches::default();
    let mut next_warmup = crate::clock::mono_now();
    let mut publisher = ProviderPublisher::new(crate::clock::mono_now());
    let publication_limit = config.provider_publication_budget;
    let mut publication_budget = ProviderPublicationBudget::new(publication_limit);
    let mut publication_budget_reported = false;
    if publication_budget.is_exhausted() {
        warn!(
            "provider publication disabled by zero process budget; exact H-authorized serving remains enabled"
        );
        publication_budget_reported = true;
    }
    let (publication_tx, mut publication_rx) =
        tokio::sync::mpsc::unbounded_channel::<PublicationOutcome>();
    let mut publications_in_flight = HashSet::new();
    let mut next_publication_progress = crate::clock::mono_now() + PROVIDER_PROGRESS_PERIOD;
    let mut publication_attempts = 0u64;
    let mut remote_acknowledged_attempts = 0u64;
    let mut remote_rejected_attempts = 0u64;
    let mut unavailable_attempts = 0u64;

    loop {
        match wiring.snapshot.has_changed() {
            Ok(true) => {
                // Exactly one current observation per turn, even if refresh
                // published many generations while the host was busy. Clone
                // before doing work so no watch read lock crosses a wait.
                let next = wiring.snapshot.borrow_and_update().clone();
                let before = processed_snapshot
                    .as_ref()
                    .map_or(&empty_collections, |snapshot| &snapshot.collections);
                let after = next
                    .as_ref()
                    .map_or(&empty_collections, |snapshot| &snapshot.collections);
                // A cold activation needs descriptor bytes. Do not wait for
                // the next warmup period.
                if after.iter_ordered().any(|raw| before.get(raw).is_none()) {
                    next_warmup = crate::clock::mono_now();
                }
                let providers = next
                    .as_ref()
                    .map_or_else(ProviderObservation::default, |snapshot| {
                        ProviderObservation::from_locators(snapshot.bearer_locators())
                    });
                publisher.install(providers.into_set(), crate::clock::mono_now());
                processed_snapshot = next;
            }
            Ok(false) => {}
            Err(_) => {
                drop(descriptor_fetches);
                transport.shutdown().await;
                return;
            }
        }
        let current_collections = processed_snapshot
            .as_ref()
            .map_or(&empty_collections, |snapshot| &snapshot.collections);

        descriptor_fetches.poll(|raw| current_collections.get(raw).is_some());

        while let Ok(outcome) = publication_rx.try_recv() {
            publications_in_flight.remove(&outcome.work.key);
            wiring.health.update(|health| {
                health
                    .publication
                    .completed(outcome.completed_at, outcome.result);
            });
            match outcome.result {
                PublicationResult::Published => {
                    remote_acknowledged_attempts = remote_acknowledged_attempts.saturating_add(1);
                }
                PublicationResult::RemoteRejected => {
                    remote_rejected_attempts = remote_rejected_attempts.saturating_add(1);
                }
                PublicationResult::NoAuthenticatedRemoteReplica => {
                    unavailable_attempts = unavailable_attempts.saturating_add(1);
                }
            }
            let effect = publisher.complete(outcome.work, outcome.result, crate::clock::mono_now());
            if effect.topology_outage_started {
                warn!(
                    "no authenticated remote DHT replica is reachable; provider publication is paused behind one bounded topology probe"
                );
            }
            if effect.topology_recovered {
                debug!("authenticated remote DHT replica reached; provider publication resumed");
            }
        }

        let now = crate::clock::mono_now();
        if now >= next_warmup {
            next_warmup = now + WARMUP_PERIOD;
            for raw in descriptor_fetches
                .selected_round(current_collections)
                .into_iter()
                .take(METADATA_SELECTIONS_PER_ROUND)
            {
                if descriptor_fetches.pending.len() >= METADATA_COLLECTIONS_IN_FLIGHT as u64 {
                    break;
                }
                let snapshot = wiring.snapshot.borrow().clone();
                let client = provider_client.clone();
                let events = wiring.evt_tx.clone();
                descriptor_fetches.start(
                    raw,
                    warm_descriptor(
                        raw,
                        move |handle| {
                            snapshot
                                .as_ref()
                                .and_then(|snapshot| snapshot.get_blob(&handle))
                        },
                        move |handle| {
                            let client = client.clone();
                            async move {
                                client
                                    .fetch_blob_with_limit(
                                        handle,
                                        Some(BACKGROUND_LOOKUP_DEADLINE),
                                        METADATA_BLOB_BYTES,
                                    )
                                    .await
                                    .ok()
                                    .flatten()
                            }
                            .boxed()
                        },
                        events,
                    ),
                );
                // A resident/no-work attempt must not occupy a scarce owner
                // slot until the next warmup period. Bound how many such
                // ready observations this round performs.
                descriptor_fetches.poll(|raw| current_collections.get(raw).is_some());
            }
        }

        while publications_in_flight.len() < ALPHA && publication_budget.permits_attempt() {
            let Some(work) = publisher.next(now) else {
                break;
            };
            let key = work.key;
            // The attempt in flight publishes this key too.
            if !publications_in_flight.insert(key) {
                break;
            }
            publication_budget.consume_attempt();
            publication_attempts = publication_attempts.saturating_add(1);
            wiring
                .health
                .update(|health| health.publication.last_started_at = Some(now));
            if publication_budget.is_exhausted() && !publication_budget_reported {
                warn!(
                    limit = publication_limit.expect("a finite budget can be exhausted"),
                    "provider publication budget reached; this is the final permitted announcement attempt, and later additions, retries, and renewals remain suppressed"
                );
                publication_budget_reported = true;
            }
            let client = provider_client.clone();
            let publication_tx = publication_tx.clone();
            let token = blob_provider_token(work.identity, my_id);
            tokio::spawn(async move {
                let result = client.announce_key(key, token).await;
                let _ = publication_tx.send(PublicationOutcome {
                    work,
                    result,
                    completed_at: crate::clock::mono_now(),
                });
            });
        }

        if now >= next_publication_progress {
            let progress = publisher.progress();
            // These O(1) soft-state counts may include unpruned expiry. Never
            // wait for a directory RPC's lock just to emit diagnostics.
            let directory = providers
                .try_lock()
                .ok()
                .map(|directory| directory.retained_counts());
            tracing::info!(
                resident = progress.resident,
                startup_pending = progress.startup_pending,
                incremental_pending = progress.incremental_pending,
                renewal_remaining = progress.renewal_remaining,
                in_flight = publications_in_flight.len(),
                topology_paused = progress.topology_paused,
                publication_budget_exhausted = publication_budget.is_exhausted(),
                publication_attempts,
                remote_acknowledged_attempts,
                remote_rejected_attempts,
                unavailable_attempts,
                directory_memberships = ?directory.map(|counts| counts.0),
                directory_locators = ?directory.map(|counts| counts.1),
                "provider publication progress; acknowledgements count attempts, not unique lease coverage"
            );
            next_publication_progress = now + PROVIDER_PROGRESS_PERIOD;
        }

        let progress = publisher.progress();
        wiring.health.update(|health| {
            health.observed_at = Some(crate::clock::mono_now());
            let publication = &mut health.publication;
            publication.resident = progress.resident;
            publication.startup_pending = progress.startup_pending;
            publication.incremental_pending = progress.incremental_pending;
            publication.renewal_remaining = progress.renewal_remaining;
            publication.in_flight = publications_in_flight.len();
            publication.topology_paused = progress.topology_paused;
            publication.budget_exhausted = publication_budget.is_exhausted();
            publication.attempts = publication_attempts;
            publication.acknowledged = remote_acknowledged_attempts;
            publication.rejected = remote_rejected_attempts;
            publication.unavailable = unavailable_attempts;
        });
        tokio::time::sleep(HOST_POLL_PERIOD).await;
    }
}

/// One `FIND_VALUE` reply: the replica's routes nearer the key and its
/// provider hints, whose tokens only the requester can check.
type FoundValue = (Vec<PeerId>, Vec<(PeerId, ProviderToken)>);

impl<T: Transport, R> ProviderClient<T, R>
where
    R: BlobStoreGet + Clone + Send + Sync + 'static,
{
    async fn find_value(&self, peer: PeerId, key: ProviderKey) -> anyhow::Result<FoundValue> {
        let connection = self.connections.connect(peer).await?;
        let response = tokio::time::timeout(OP_DEADLINE, op_find_value(&connection, &key))
            .await
            .map_err(|_| anyhow::anyhow!("FIND_VALUE deadline exceeded"))?;
        match response {
            Ok(found) => {
                self.candidates.lock().unwrap().promote_authenticated(peer);
                Ok(found)
            }
            Err(error) => {
                self.connections.invalidate(&connection);
                Err(error)
            }
        }
    }

    /// The routes nearest `key` a lookup starts from. Routes return only
    /// through a lookup, so when failures have left none eligible the
    /// pile's daemon is noted again, and failing that, cooling routes of
    /// live connections stand in, rate-limited and still cooling.
    fn seeds(&self, key: ProviderKey) -> Vec<PeerId> {
        let mut routes = self.candidates.lock().unwrap();
        let seeds = routes.closest(key, K);
        if !seeds.is_empty() {
            return seeds;
        }
        if let Some(daemon) = self.daemon {
            routes.note_candidate(daemon);
        }
        let seeds = routes.closest(key, K);
        if !seeds.is_empty() {
            return seeds;
        }
        routes.cooling_fallback(key, K, crate::clock::mono_now(), |peer| {
            self.connections.is_connected(peer)
        })
    }

    /// Look up the K replicas nearest `key` with one `FIND_VALUE` per hop,
    /// keeping the hints each authenticated responder returns on the way.
    ///
    /// A foreground fetch's end-to-end deadline bounds cold bootstrap. Start
    /// the short routing window only after an authenticated reply, so a slow
    /// secondary route cannot consume all the remaining time.
    /// Background work starts its short lookup window immediately.
    async fn lookup(
        &self,
        key: ProviderKey,
        limit: Option<std::time::Duration>,
    ) -> (ReplicaLookup, Vec<(PeerId, ProviderToken)>) {
        let mut lookup = ReplicaLookup::new(self.my_id, key, self.seeds(key), limit);
        let mut hints = Vec::new();
        let mut pending: FuturesUnordered<
            futures::future::BoxFuture<'_, (PeerId, anyhow::Result<FoundValue>)>,
        > = FuturesUnordered::new();
        loop {
            for peer in lookup.machine.next_batch() {
                pending.push(Box::pin(async move {
                    let reply = self.find_value(peer, key).await;
                    (peer, reply)
                }));
            }
            let reply = match lookup.deadline {
                Some(deadline) => match tokio::time::timeout_at(deadline, pending.next()).await {
                    Ok(reply) => reply,
                    Err(_) => {
                        lookup.expire(&mut self.candidates.lock().unwrap(), |peer| {
                            self.connections.is_connected(peer)
                        });
                        break;
                    }
                },
                None => pending.next().await,
            };
            let Some((peer, reply)) = reply else {
                break;
            };
            if let Some(found) =
                lookup.observe(peer, reply, &mut self.candidates.lock().unwrap(), |peer| {
                    self.connections.is_connected(peer)
                })
            {
                hints.extend(found);
            }
            if lookup.machine.is_finished() && pending.is_empty() {
                break;
            }
        }
        drop(pending);
        (lookup, hints)
    }

    async fn put(&self, peer: PeerId, key: ProviderKey, token: ProviderToken) -> ProviderPutResult {
        if peer == self.my_id {
            return if self.providers.lock().unwrap().put(
                key,
                self.my_id,
                token,
                crate::clock::mono_now(),
            ) {
                ProviderPutResult::Accepted
            } else {
                ProviderPutResult::ExplicitlyRejected
            };
        }
        let Ok(connection) = self.connections.connect(peer).await else {
            return ProviderPutResult::Unavailable;
        };
        match tokio::time::timeout(OP_DEADLINE, op_provider_put(&connection, &key, &token)).await {
            Ok(Ok(stored)) => {
                self.candidates.lock().unwrap().promote_authenticated(peer);
                if stored {
                    ProviderPutResult::Accepted
                } else {
                    ProviderPutResult::ExplicitlyRejected
                }
            }
            Ok(Err(_)) => {
                self.connections.invalidate(&connection);
                ProviderPutResult::Unavailable
            }
            // A slow reply says nothing against the shared connection.
            Err(_) => ProviderPutResult::Unavailable,
        }
    }

    async fn announce_key(&self, key: ProviderKey, token: ProviderToken) -> PublicationResult {
        let (lookup, _) = self.lookup(key, Some(BACKGROUND_LOOKUP_DEADLINE)).await;
        let mut attempts = futures::stream::iter(lookup.replicas())
            .map(|peer| async move { (peer, self.put(peer, key, token).await) })
            .buffer_unordered(ALPHA);
        let mut publication = PublicationResult::NoAuthenticatedRemoteReplica;
        while let Some((peer, result)) = attempts.next().await {
            publication = publication.observe_put(self.my_id, peer, result);
        }
        // A local directory copy is useful for single-node reads but cannot
        // make this endpoint discoverable after an isolated startup. Preserve
        // that topology failure separately from a rejection by a remote which
        // authenticated during this exact lookup.
        publication
    }

    /// The verified providers of one key: hints from every authenticated
    /// lookup responder, and from our own directory when we are among the
    /// key's replicas, whose tokens prove knowledge of `identity`.
    async fn find_key(
        &self,
        key: ProviderKey,
        token_for: fn([u8; 32], PeerId) -> ProviderToken,
        identity: [u8; 32],
        lookup_limit: Option<std::time::Duration>,
    ) -> anyhow::Result<Vec<PeerId>> {
        let (lookup, mut hints) = self.lookup(key, lookup_limit).await;
        if lookup.replicas().contains(&self.my_id) {
            hints.extend(
                self.providers
                    .lock()
                    .unwrap()
                    .get(key, crate::clock::mono_now()),
            );
        }
        let providers = hints
            .into_iter()
            .filter(|(provider, token)| token_for(identity, *provider) == *token)
            .map(|(provider, _)| provider)
            .collect::<Vec<_>>();
        if providers.is_empty() {
            lookup.miss()?;
        }
        Ok(canonical_provider_subset(
            &self.salt,
            key,
            providers,
            crate::provider::MAX_PROVIDERS_PER_REPLY,
        ))
    }

    async fn fetch_from_provider(
        &self,
        hash: RawHash,
        peer: PeerId,
    ) -> anyhow::Result<Option<Blob<UnknownBlob>>> {
        self.fetch_from_provider_with_limit(hash, peer, crate::protocol::MAX_EXACT_BLOB_BYTES)
            .await
    }

    async fn fetch_from_provider_with_limit(
        &self,
        hash: RawHash,
        peer: PeerId,
        max_bytes: u64,
    ) -> anyhow::Result<Option<Blob<UnknownBlob>>> {
        let connection = self.connections.connect(peer).await?;
        let response = tokio::time::timeout(
            OP_DEADLINE,
            op_get_blob_with_limit(&connection, self.my_id, &hash, max_bytes),
        )
        .await
        .map_err(|_| anyhow::anyhow!("exact blob provider request deadline exceeded"))?;
        match response {
            Ok(Some(bytes)) => {
                self.candidates.lock().unwrap().promote_authenticated(peer);
                Ok(Some(bytes))
            }
            Ok(None) => Ok(None),
            Err(error) => {
                // Local receive saturation says nothing about the authenticated
                // provider or this connection. Keep it warm for a later retry.
                if !error.is::<crate::protocol::ExactBlobReceiveResourceError>()
                    && !error.is::<crate::protocol::ExactBlobReceivePolicyError>()
                {
                    self.connections.invalidate(&connection);
                }
                Err(error)
            }
        }
    }

    /// Discover candidates only from H and start verified providers as soon
    /// as a lookup reply names them, without waiting for routing to finish.
    /// Lookup requests and bodies share ALPHA slots, with one slot reserved
    /// for routing while it remains open.
    async fn fetch_blob(
        &self,
        hash: RawHash,
        lookup_limit: Option<std::time::Duration>,
    ) -> anyhow::Result<Option<Blob<UnknownBlob>>> {
        self.fetch_blob_with_limit(hash, lookup_limit, crate::protocol::MAX_EXACT_BLOB_BYTES)
            .await
    }

    async fn fetch_blob_with_limit(
        &self,
        hash: RawHash,
        lookup_limit: Option<std::time::Duration>,
        max_bytes: u64,
    ) -> anyhow::Result<Option<Blob<UnknownBlob>>> {
        self.fetch_blob_traced(hash, lookup_limit, max_bytes, &mut BTreeSet::new())
            .await
    }

    /// [`fetch_blob_with_limit`](Self::fetch_blob_with_limit), recording in
    /// `contacted` every peer that answered: each replica whose lookup reply
    /// this lookup accepted, and each provider asked for the bytes that
    /// answered without failing.
    async fn fetch_blob_traced(
        &self,
        hash: RawHash,
        lookup_limit: Option<std::time::Duration>,
        max_bytes: u64,
        contacted: &mut BTreeSet<PeerId>,
    ) -> anyhow::Result<Option<Blob<UnknownBlob>>> {
        enum Progress {
            Routing(PeerId, anyhow::Result<FoundValue>),
            RoutingExpired,
            Blob(PeerId, anyhow::Result<Option<Blob<UnknownBlob>>>),
        }

        let key = blob_locator(hash);
        let mut lookup = ReplicaLookup::new(self.my_id, key, self.seeds(key), lookup_limit);
        let mut routing: FuturesUnordered<
            futures::future::BoxFuture<'_, (PeerId, anyhow::Result<FoundValue>)>,
        > = FuturesUnordered::new();
        let mut routing_closed = false;
        // Our own directory answers like a replica's when the first
        // authenticated reply, or the closed lookup, places us among the
        // key's replicas. Later responders can only push us out.
        let mut local_decided = false;
        let mut candidates = ProgressiveBlobProviders::new(hash, self.my_id, self.salt);
        let mut bodies: FuturesUnordered<
            futures::future::BoxFuture<'_, (PeerId, anyhow::Result<Option<Blob<UnknownBlob>>>)>,
        > = FuturesUnordered::new();
        let mut provider_failure = None;
        loop {
            // Closing the routing window never cancels an already progressing
            // body, nor manufactures a connection error. record_timeouts alone
            // does not seal the lookup machine.
            if !routing_closed {
                let expired = lookup
                    .deadline
                    .is_some_and(|deadline| tokio::time::Instant::now() >= deadline);
                if expired || lookup.machine.is_finished() {
                    if expired {
                        lookup.expire(&mut self.candidates.lock().unwrap(), |peer| {
                            self.connections.is_connected(peer)
                        });
                        routing.clear();
                    }
                    routing_closed = true;
                }
            }
            if !local_decided && (routing_closed || lookup.remote_responded) {
                local_decided = true;
                if lookup.replicas().contains(&self.my_id) {
                    candidates.observe(
                        self.providers
                            .lock()
                            .unwrap()
                            .get(key, crate::clock::mono_now()),
                    );
                }
            }
            while routing.len() + bodies.len() < ALPHA {
                // Two slow provider attempts must not occupy every routing
                // slot. This reserves capacity, not extra concurrency, and
                // cannot promise progress when the routing peer itself stalls.
                let body_limit = if routing_closed { ALPHA } else { ALPHA - 1 };
                if bodies.len() < body_limit
                    && let Some(peer) = candidates.next()
                {
                    bodies.push(Box::pin(async move {
                        let body = if max_bytes == crate::protocol::MAX_EXACT_BLOB_BYTES {
                            self.fetch_from_provider(hash, peer).await
                        } else {
                            self.fetch_from_provider_with_limit(hash, peer, max_bytes)
                                .await
                        };
                        (peer, body)
                    }));
                    continue;
                }
                if routing_closed {
                    break;
                }
                let batch = lookup
                    .machine
                    .next_batch_up_to(ALPHA - routing.len() - bodies.len());
                if batch.is_empty() {
                    break;
                }
                for peer in batch {
                    routing.push(Box::pin(
                        async move { (peer, self.find_value(peer, key).await) },
                    ));
                }
            }
            if routing.is_empty() && bodies.is_empty() {
                debug_assert!(routing_closed);
                break;
            }
            let progress = tokio::select! {
                reply = routing.next(), if !routing.is_empty() => {
                    let (peer, reply) = reply.expect("nonempty routing requests");
                    Progress::Routing(peer, reply)
                }
                body = bodies.next(), if !bodies.is_empty() => {
                    let (peer, body) = body.expect("nonempty provider requests");
                    Progress::Blob(peer, body)
                }
                () = async {
                    match lookup.deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                }, if !routing_closed => Progress::RoutingExpired,
            };
            match progress {
                Progress::RoutingExpired => {}
                Progress::Routing(peer, reply) => {
                    if let Some(hints) =
                        lookup.observe(peer, reply, &mut self.candidates.lock().unwrap(), |peer| {
                            self.connections.is_connected(peer)
                        })
                    {
                        contacted.insert(peer);
                        candidates.observe(hints);
                    }
                }
                Progress::Blob(peer, Ok(Some(bytes))) => {
                    contacted.insert(peer);
                    return Ok(Some(bytes));
                }
                Progress::Blob(peer, Ok(None)) => {
                    contacted.insert(peer);
                }
                Progress::Blob(_, Err(error)) => {
                    provider_failure.get_or_insert(error);
                }
            }
        }
        if let Some(error) = provider_failure {
            return Err(error);
        }
        if !candidates.verified {
            lookup.miss()?;
        }
        Ok(None)
    }
}

/// Lookup-local scheduling state shared by final-union discovery and the
/// progressive exact-H fetch. No result cache or detached work is kept.
struct ReplicaLookup {
    local: PeerId,
    target: RoutingKey,
    machine: IterativeLookup,
    deadline: Option<tokio::time::Instant>,
    /// Some remote answered a request of this lookup.
    remote_responded: bool,
    /// The first request that failed or was left unanswered.
    failure: Option<anyhow::Error>,
}

impl ReplicaLookup {
    fn new(
        local: PeerId,
        target: RoutingKey,
        seeds: Vec<PeerId>,
        limit: Option<std::time::Duration>,
    ) -> Self {
        Self {
            local,
            target,
            machine: IterativeLookup::new(local, target, seeds),
            deadline: limit.map(|limit| tokio::time::Instant::now() + limit),
            remote_responded: false,
            failure: None,
        }
    }

    /// Record one `FIND_VALUE` outcome. Returns the reply's hints when it
    /// answers a request this lookup issued. A failed request's route
    /// survives while `connected` reports the peer's connection alive.
    fn observe(
        &mut self,
        peer: PeerId,
        reply: anyhow::Result<FoundValue>,
        routes: &mut RoutingTable,
        connected: impl Fn(PeerId) -> bool,
    ) -> Option<Vec<(PeerId, ProviderToken)>> {
        match reply {
            Ok((referrals, hints)) => {
                self.deadline.get_or_insert_with(|| {
                    tokio::time::Instant::now() + BACKGROUND_LOOKUP_DEADLINE
                });
                let issued = self.machine.record_authenticated_response(
                    peer,
                    // Every 32 bytes name a key handle; none is parsed.
                    referrals.into_iter(),
                    routes,
                );
                self.remote_responded |= issued;
                issued.then_some(hints)
            }
            Err(error) => {
                debug!(%error, "DHT lookup request failed");
                self.machine.record_failure(peer, routes, connected(peer));
                self.failure.get_or_insert(error);
                None
            }
        }
    }

    /// Close the routing window. An unanswered request over a connection
    /// that is still alive cools its route rather than removing it: a
    /// responder behind under load is slow, not gone.
    fn expire(&mut self, routes: &mut RoutingTable, connected: impl Fn(PeerId) -> bool) {
        let timed_out = self.machine.record_timeouts(routes, connected);
        debug!(timed_out, "DHT lookup routing window exhausted");
        if timed_out != 0 {
            self.failure.get_or_insert_with(|| {
                anyhow::anyhow!("{timed_out} DHT lookup requests unanswered when its window closed")
            });
        }
    }

    fn replicas(&self) -> Vec<PeerId> {
        let mut replicas = self.machine.closest_authenticated_responders().to_vec();
        replicas.push(self.local);
        replicas.sort_unstable_by(|a, b| crate::routing::distance_cmp(self.target, *a, *b));
        replicas.dedup();
        replicas.truncate(K);
        replicas
    }

    /// Why a lookup that yielded no verified provider is not a plain miss:
    /// no remote answered, or some request failed or went unanswered.
    fn miss(self) -> anyhow::Result<()> {
        if !self.remote_responded {
            anyhow::bail!("DHT provider lookup reached no remote replica");
        }
        match self.failure {
            Some(error) => Err(error.context("DHT provider lookup incomplete")),
            None => Ok(()),
        }
    }
}

/// Per-fetch scheduling only. At most 64 distinct providers can be attempted;
/// pending slots are ranked by [`provider_rank`] among the verified hints
/// which have arrived so far. A later reply may replace a pending candidate,
/// never an already-started attempt. Thus transient attempts deliberately
/// need not equal the canonical final union used by collection discovery,
/// and remain bounded under hint floods.
struct ProgressiveBlobProviders {
    hash: RawHash,
    local: PeerId,
    salt: [u8; 32],
    attempted: BTreeSet<PeerId>,
    pending: Vec<PeerId>,
    /// Some hint so far carried a valid token, our own included.
    verified: bool,
}

impl ProgressiveBlobProviders {
    fn new(hash: RawHash, local: PeerId, salt: [u8; 32]) -> Self {
        Self {
            hash,
            local,
            salt,
            attempted: BTreeSet::new(),
            pending: Vec::new(),
            verified: false,
        }
    }

    /// Keep the hints whose token proves knowledge of H, other than our own,
    /// that have not been attempted, within the remaining attempt budget.
    fn observe(&mut self, hints: impl IntoIterator<Item = (PeerId, ProviderToken)>) {
        let mut arrived = Vec::new();
        for (provider, token) in hints {
            if blob_provider_token(self.hash, provider) != token {
                continue;
            }
            self.verified = true;
            if provider != self.local && !self.attempted.contains(&provider) {
                arrived.push(provider);
            }
        }
        self.pending = canonical_provider_subset(
            &self.salt,
            blob_locator(self.hash),
            self.pending.drain(..).chain(arrived),
            crate::provider::MAX_PROVIDERS_PER_REPLY - self.attempted.len(),
        );
    }

    fn next(&mut self) -> Option<PeerId> {
        if self.pending.is_empty() {
            return None;
        }
        let peer = self.pending.remove(0);
        let newly_attempted = self.attempted.insert(peer);
        debug_assert!(newly_attempted);
        Some(peer)
    }
}

/// A requester's rank of one provider for one key: `keyed(salt; key ||
/// provider)`, under a salt it draws once and never sends. A public rank, such
/// as the provider's XOR distance from the key, would let a provider grind an
/// identity that every requester tries first.
fn provider_rank(salt: &[u8; 32], key: ProviderKey, provider: PeerId) -> [u8; 32] {
    let mut block = [0; 64];
    block[..32].copy_from_slice(&key);
    block[32..].copy_from_slice(&provider);
    *blake3::keyed_hash(salt, &block).as_bytes()
}

/// Canonical union of the supplied replies for one exact key, bounded by `limit`.
///
/// Each queried DHT replica independently bounds its response, but their union
/// may still be `K` times larger. Ranking the deduplicated union by
/// [`provider_rank`] makes the selected subset independent of asynchronous
/// reply order. Collection discovery supplies all replies; progressive exact
/// fetches use the same ranking for their currently available,
/// not-yet-attempted hints.
fn canonical_provider_subset(
    salt: &[u8; 32],
    key: ProviderKey,
    providers: impl IntoIterator<Item = PeerId>,
    limit: usize,
) -> Vec<PeerId> {
    providers
        .into_iter()
        .map(|provider| (provider_rank(salt, key, provider), provider))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(limit)
        .map(|(_, provider)| provider)
        .collect()
}

#[derive(Clone)]
struct SnapshotHandler<R> {
    snapshot: SnapshotSlot<R>,
    health: Health,
    candidates: RoutingCandidates,
    providers: Arc<Mutex<ProviderDirectory>>,
    local_id: PeerId,
    /// Where `recon/1` events go: the host's peering task.
    recon: Option<tokio::sync::mpsc::Sender<ReconEvent>>,
}

#[cfg(test)]
impl<R> SnapshotHandler<R> {
    /// A handler serving an empty snapshot and an empty directory.
    fn for_test(local_id: PeerId, routes: RoutingTable) -> Self {
        Self {
            snapshot: tokio::sync::watch::channel(None).1,
            health: Health::new(EndpointId::from_bytes(&local_id).unwrap()),
            candidates: Arc::new(Mutex::new(routes)),
            providers: Arc::new(Mutex::new(ProviderDirectory::new(local_id))),
            local_id,
            recon: None,
        }
    }
}

/// The request streams of every connection, answered from the current
/// serving snapshot.
impl<R> Service for SnapshotHandler<R>
where
    R: BlobStoreGet + Clone + Send + Sync + 'static,
{
    async fn serve<W, V>(
        &self,
        peer: PeerId,
        tag: u8,
        send: &mut W,
        recv: &mut V,
    ) -> anyhow::Result<()>
    where
        W: SendStream,
        V: RecvStream,
    {
        // `peer` is the handle the transport authenticated; it is passed on
        // as it is, never read as a key.
        match tag {
            TAG_BLOB => {
                let activity = self.health.begin_blob_serve();
                let snapshot = self.snapshot.borrow().clone();
                let blob_snapshot = snapshot.clone();
                let mut payload_bytes = None;
                serve_get_blob(
                    recv,
                    send,
                    peer,
                    self.local_id,
                    move |locator| {
                        snapshot
                            .as_ref()
                            .and_then(|snapshot| snapshot.bearer_handle(locator))
                    },
                    |handle| {
                        let bytes = blob_snapshot
                            .as_ref()
                            .and_then(|snapshot| snapshot.get_blob(&handle));
                        payload_bytes = bytes.as_ref().map(|bytes| bytes.len() as u64);
                        bytes
                    },
                )
                .await?;
                activity.complete(payload_bytes);
            }
            TAG_DHT => self.serve_dht(peer, send, recv).await?,
            other => anyhow::bail!("not a request stream tag {other:#x}"),
        }
        // A caller is no route: anyone can ask with a fresh key, so only a
        // peer this node reached itself becomes one (see `recon`).
        Ok(())
    }

    async fn recon(&self, event: ReconEvent) {
        // The peer of a connection this node dialled answered at the key it
        // was dialled by, so it routes lookups: the peers a pile's content
        // names seed the DHT. An inbound key is not a route, since anyone
        // can dial with a fresh key.
        if let ReconEvent::Opened(link) = &event
            && link.dialled()
        {
            self.candidates
                .lock()
                .unwrap()
                .promote_authenticated(link.peer());
        }
        if let Some(recon) = &self.recon {
            let _ = recon.send(event).await;
        }
    }
}

impl<R> SnapshotHandler<R> {
    /// Serve one `dht/1` operation.
    async fn serve_dht<W, V>(
        &self,
        peer: PeerId,
        send: &mut W,
        recv: &mut V,
    ) -> anyhow::Result<()>
    where
        W: SendStream,
        V: RecvStream,
    {
        let op = recv_u8(recv).await?;
        tracing::trace!(target: "triblespace_net::handoff", op = op_name(op), "host received DHT operation");
        match op {
            OP_PROVIDER_PUT => {
                let key = recv_hash(recv).await?;
                let token = recv_hash(recv).await?;
                require_stream_eof(recv).await?;
                let stored = self.providers.lock().unwrap().put(
                    key,
                    peer,
                    token,
                    crate::clock::mono_now(),
                );
                send_u8(
                    send,
                    if stored {
                        PROVIDER_PUT_OK
                    } else {
                        PROVIDER_PUT_FULL
                    },
                )
                .await?;
            }
            OP_FIND_VALUE => {
                let requester = peer;
                let routes = |key| {
                    let mut routes = self.candidates.lock().unwrap().closest_verified(key, K);
                    routes.retain(|route| *route != requester);
                    routes
                };
                let hints = |key| self.provider_hints(key);
                serve_find_value(recv, send, routes, hints).await?;
            }
            _ => {
                // Like an unknown tag, an unknown operation resets only its
                // own stream.
                send.reset(RESET_UNKNOWN);
                recv.stop(RESET_UNKNOWN);
                anyhow::bail!("unknown DHT operation {op:#x}")
            }
        }
        Ok(())
    }

    /// The directory's hints for one exact key, led by our own current hint
    /// when the blob is resident. Residency comes from the same index as
    /// bearer GET, without reading bytes or installing a lease.
    fn provider_hints(&self, key: ProviderKey) -> Vec<(PeerId, ProviderToken)> {
        let resident = self
            .snapshot
            .borrow()
            .as_ref()
            .and_then(|snapshot| snapshot.bearer_handle(key));
        self.providers
            .lock()
            .unwrap()
            .hints(key, crate::clock::mono_now(), resident)
    }
}

async fn require_stream_eof<R: tokio::io::AsyncRead + Unpin>(recv: &mut R) -> anyhow::Result<()> {
    let mut trailing = [0u8; 1];
    if recv.read(&mut trailing).await? != 0 {
        anyhow::bail!("request contains trailing bytes");
    }
    Ok(())
}

fn op_name(op: u8) -> &'static str {
    match op {
        OP_PROVIDER_PUT => "PROVIDER_PUT",
        OP_FIND_VALUE => "FIND_VALUE",
        _ => "UNKNOWN",
    }
}

#[cfg(all(test, feature = "sim"))]
mod acquisition_tests;

#[cfg(test)]
mod directory_rpc_tests;

#[cfg(test)]
mod observation_tests;

#[cfg(all(test, feature = "sim"))]
mod pool_tests;

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap};

    use crate::provider::{
        MAX_PROVIDERS_PER_REPLY, ProviderObservation, ProviderPublisher, ProviderPutResult,
        PublicationResult,
    };
    use crate::routing::K;
    use crate::transport::PeerId;
    use ed25519_dalek::SigningKey;
    use triblespace_core::blob::Blob;
    use triblespace_core::blob::encodings::UnknownBlob;

    use super::{
        DescriptorFetches, ProgressiveBlobProviders, ProviderPublicationBudget,
        blob_provider_token, canonical_provider_subset, provider_rank,
    };

    #[tokio::test]
    async fn descriptor_fetch_is_coalesced_until_admission_handoff_completes() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let collection = [31; 32];
        let active = HashMap::from([(collection, [0; 32])]);
        let attempts = Arc::new(AtomicUsize::new(0));
        let (events, mut received) = tokio::sync::mpsc::channel(1);
        events.try_send(super::NetEventBatch::default()).unwrap();
        let mut fetches = DescriptorFetches::default();

        // Model many repair periods with a full admission bridge. Starting a
        // new period must not repeat the fetch or retain another result.
        for _ in 0..100 {
            let attempts = attempts.clone();
            let events = events.clone();
            fetches.start(collection, async move {
                attempts.fetch_add(1, Ordering::Relaxed);
                let mut batch = super::NetEventBatch::default();
                let bytes = anybytes::Bytes::from_source(b"descriptor".to_vec());
                let verified = Blob::<UnknownBlob>::new(bytes);
                batch.try_push(super::NetEvent::Blob(verified)).unwrap();
                let _ = events.send(batch).await;
            });
            fetches.poll(|raw| active.contains_key(raw));
            assert_eq!(fetches.pending.len(), 1);
        }
        assert_eq!(attempts.load(Ordering::Relaxed), 1);

        assert_eq!(received.recv().await.unwrap().len(), 0);
        fetches.poll(|raw| active.contains_key(raw));
        assert!(fetches.pending.is_empty());
        assert_eq!(received.recv().await.unwrap().len(), 1);
        assert!(received.try_recv().is_err());
    }

    #[tokio::test]
    async fn descriptor_fetches_release_removed_collections_and_host_ownership() {
        let first = [31; 32];
        let second = [32; 32];
        let mut active = HashMap::from([(first, [0; 32]), (second, [0; 32])]);
        let mut fetches = DescriptorFetches::default();
        let (first_owner, mut first_observer) = tokio::sync::oneshot::channel::<()>();
        let (second_owner, mut second_observer) = tokio::sync::oneshot::channel::<()>();
        fetches.start(first, async move {
            let _owner = first_owner;
            std::future::pending::<()>().await;
        });
        fetches.start(second, async move {
            let _owner = second_owner;
            std::future::pending::<()>().await;
        });
        fetches.poll(|raw| active.contains_key(raw));
        assert_eq!(fetches.pending.len(), 2);

        active.remove(&first);
        fetches.poll(|raw| active.contains_key(raw));
        assert_eq!(fetches.pending.len(), 1);
        assert_eq!(
            first_observer.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        );
        assert_eq!(
            second_observer.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        );

        drop(fetches);
        assert_eq!(
            second_observer.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        );
    }

    #[tokio::test]
    async fn completed_descriptor_attempt_allows_a_later_retry() {
        let collection = [31; 32];
        let active = HashMap::from([(collection, [0; 32])]);
        let mut fetches = DescriptorFetches::default();
        for _ in 0..2 {
            let (complete, completion) = tokio::sync::oneshot::channel();
            fetches.start(collection, async move {
                complete.send(()).unwrap();
            });
            fetches.poll(|raw| active.contains_key(raw));
            assert!(fetches.pending.is_empty());
            completion.await.unwrap();
        }
    }

    fn metadata_fixture(
        name: &str,
    ) -> (
        Blob<UnknownBlob>,
        super::PATCH<32, super::IdentitySchema, anybytes::Bytes>,
    ) {
        use triblespace_core::blob::IntoBlob;
        use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
        use triblespace_core::capability::policy::resource_policy;
        use triblespace_core::collection::{
            AdmissionPolicy, CollectionPolicy, KIND_COLLECTION_DESCRIPTOR, collection_name,
        };
        use triblespace_core::prelude::{BlobStoreGet, BlobStoreList, SnapshotSource, entity};

        let fragment = entity! {
            triblespace_core::metadata::tag: KIND_COLLECTION_DESCRIPTOR,
            collection_name: name.to_owned(),
            resource_policy*: CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open).fragment(),
            // A real attached blob, but not part of this typed warmup grammar.
            triblespace_core::metadata::description: "do not prefetch this annotation".to_owned(),
        };
        let descriptor: Blob<SimpleArchive> = fragment.facts().to_blob();
        let mut answers = super::PATCH::new();
        let reader = fragment.blobs().clone().snapshot().unwrap();
        for info in reader.blobs() {
            let handle = info.unwrap().handle;
            let bytes = reader.get::<anybytes::Bytes, _>(handle).unwrap();
            answers.insert(&super::PatchEntry::with_value(&handle.raw, bytes));
        }
        answers.insert(&super::PatchEntry::with_value(
            &descriptor.get_handle().raw,
            descriptor.bytes.clone(),
        ));
        (descriptor.transmute(), answers)
    }

    #[tokio::test]
    async fn selected_empty_descriptor_warmup_lands_name_but_not_annotations_or_other_collections()
    {
        use futures::FutureExt;
        use std::sync::{Arc, Mutex};
        use triblespace_core::repo::{BlobStoreGet, BlobStorePut, SnapshotSource};
        let (descriptor, answers) = metadata_fixture("selected empty");
        let (other, _) = metadata_fixture("unselected empty");
        let collection = descriptor.get_handle().raw;
        let dependencies = super::descriptor_metadata(descriptor.bytes.clone());
        let name = dependencies[0];
        let answers = Arc::new(answers);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let observed = calls.clone();
        let (events, mut received) = tokio::sync::mpsc::channel(16);
        let mut owners = DescriptorFetches::default();
        owners.start(
            collection,
            super::warm_descriptor(
                collection,
                |_| None,
                move |hash| {
                    observed.lock().unwrap().push(hash);
                    let answer = answers.get(&hash).cloned();
                    async move { answer.map(Blob::<UnknownBlob>::new) }.boxed()
                },
                events,
            ),
        );
        owners.poll(|raw| *raw == collection);
        assert!(owners.pending.is_empty());

        let mut store = triblespace_core::repo::memoryrepo::MemoryRepo::default();
        while let Ok(batch) = received.try_recv() {
            for event in batch.into_events() {
                let super::NetEvent::Blob(blob) = event else {
                    panic!("only blobs");
                };
                store.put::<UnknownBlob, _>(blob).unwrap();
            }
        }
        let snapshot = store.snapshot().unwrap();
        assert!(
            snapshot
                .get::<anybytes::Bytes, UnknownBlob>(super::Inline::new(collection))
                .is_ok()
        );
        assert_eq!(
            &*snapshot
                .get::<anybytes::Bytes, UnknownBlob>(super::Inline::new(name))
                .unwrap(),
            b"selected empty"
        );
        let calls = calls.lock().unwrap();
        assert!(calls.contains(&collection));
        assert!(dependencies.iter().all(|hash| calls.contains(hash)));
        assert_eq!(calls.len(), dependencies.len() + 1);
        assert!(!calls.contains(&other.get_handle().raw));
    }

    #[tokio::test(start_paused = true)]
    async fn slow_metadata_child_does_not_starve_a_later_sibling() {
        use futures::FutureExt;
        use std::sync::Arc;
        let (descriptor, answers) = metadata_fixture("reachable sibling");
        let collection = descriptor.get_handle().raw;
        let dependencies = super::descriptor_metadata(descriptor.bytes.clone());
        let name = dependencies[0];
        let answers = Arc::new(answers);
        let (events, mut received) = tokio::sync::mpsc::channel(16);
        let warmup = super::warm_descriptor(
            collection,
            move |hash| (hash == collection).then(|| descriptor.bytes.clone()),
            move |hash| {
                let answer = answers.get(&hash).cloned();
                async move {
                    if hash == name {
                        std::future::pending::<()>().await;
                    }
                    answer.map(Blob::<UnknownBlob>::new)
                }
                .boxed()
            },
            events,
        );
        warmup.await;
        // The name times out, but another recognized dependency was attempted
        // and the whole attempt finishes within its warmup-only child budget.
        assert_eq!(dependencies.len(), 3);
        assert!(received.try_recv().is_ok());
        assert!(received.try_recv().is_ok());
        assert!(received.try_recv().is_err());
    }

    #[tokio::test]
    async fn metadata_owners_bound_fanout_and_rotate() {
        let mut active = super::PATCH::<32, super::IdentitySchema>::new();
        for byte in 1..=9 {
            active.insert(&super::PatchEntry::new(&[byte; 32]));
        }
        let mut owners = DescriptorFetches::default();
        for raw in owners.selected_round(&active) {
            owners.start(raw, std::future::pending());
        }
        assert_eq!(
            owners.pending.len(),
            super::METADATA_COLLECTIONS_IN_FLIGHT as u64
        );
        assert_eq!(owners.selected_round(&active)[0], [5; 32]);
        owners.poll(|_| false);
        assert!(owners.pending.is_empty());
        for raw in owners.selected_round(&active) {
            owners.start(raw, std::future::pending());
        }
        assert_eq!(owners.selected_round(&active)[0], [9; 32]);
    }

    #[tokio::test]
    async fn resident_metadata_prefix_releases_owner_slots_in_the_same_selection_round() {
        use futures::FutureExt;
        use std::sync::Arc;
        let mut resident: super::PATCH<32, super::IdentitySchema, anybytes::Bytes> =
            super::PATCH::new();
        let mut active = super::PATCH::<32, super::IdentitySchema>::new();
        for ordinal in 0..12 {
            let (descriptor, answers) = metadata_fixture(&format!("warm prefix {ordinal}"));
            let collection = descriptor.get_handle().raw;
            for raw in answers.iter_ordered() {
                resident.insert(&super::PatchEntry::with_value(
                    raw,
                    answers.get(raw).unwrap().clone(),
                ));
            }
            active.insert(&super::PatchEntry::new(&collection));
        }
        let cold = *active.iter_ordered().max().unwrap();
        resident.remove(&cold);
        let resident = Arc::new(resident);
        let (events, _received) = tokio::sync::mpsc::channel(16);
        let mut owners = DescriptorFetches::default();
        for raw in owners
            .selected_round(&active)
            .into_iter()
            .take(super::METADATA_SELECTIONS_PER_ROUND)
        {
            let resident = resident.clone();
            owners.start(
                raw,
                super::warm_descriptor(
                    raw,
                    move |hash| resident.get(&hash).cloned(),
                    |_| std::future::pending().boxed(),
                    events.clone(),
                ),
            );
            owners.poll(|raw| active.get(raw).is_some());
        }
        assert_eq!(owners.pending.len(), 1);
        assert!(
            owners.pending.get(&cold).is_some(),
            "warm prefix cannot consume all launch slots"
        );
    }

    #[tokio::test]
    async fn selected_metadata_warmup_is_cancelled_while_real_admission_handoff_is_blocked() {
        use futures::FutureExt;
        let (descriptor, _) = metadata_fixture("blocked handoff");
        let collection = descriptor.get_handle().raw;
        let (events, mut received) = tokio::sync::mpsc::channel(1);
        events.try_send(super::NetEventBatch::default()).unwrap();
        let (owned, mut observer) = tokio::sync::oneshot::channel::<()>();
        let mut owners = DescriptorFetches::default();
        owners.start(collection, async move {
            let _owned = owned;
            super::warm_descriptor(
                collection,
                |_| None,
                move |_| {
                    let descriptor = descriptor.clone();
                    async move { Some(descriptor) }.boxed()
                },
                events,
            )
            .await;
        });
        owners.poll(|raw| *raw == collection);
        assert_eq!(owners.pending.len(), 1);
        assert_eq!(
            observer.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        );
        owners.poll(|_| false);
        assert!(owners.pending.is_empty());
        assert_eq!(
            observer.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        );
        assert_eq!(received.try_recv().unwrap().len(), 0);
        assert!(
            received.try_recv().is_err(),
            "cancelled metadata must not land later"
        );
    }

    #[test]
    fn resident_oversized_descriptor_is_not_decoded_and_typed_fanout_is_bounded() {
        use triblespace_core::blob::IntoBlob;
        use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
        use triblespace_core::collection::{KIND_COLLECTION_DESCRIPTOR, collection_name};
        use triblespace_core::prelude::entity;
        assert!(
            super::descriptor_metadata(anybytes::Bytes::from_source(vec![
                0_u8;
                super::METADATA_BLOB_BYTES
                    as usize
                    + 1
            ]))
            .is_empty()
        );
        let mut fragment = triblespace_core::trible::Fragment::empty();
        for ordinal in 0..512 {
            fragment += entity! {
                triblespace_core::metadata::tag: KIND_COLLECTION_DESCRIPTOR,
                collection_name: format!("name-{ordinal}"),
            };
        }
        let blob: Blob<SimpleArchive> = fragment.facts().to_blob();
        assert_eq!(
            super::descriptor_metadata(blob.bytes).len(),
            super::METADATA_DEPENDENCIES
        );
    }

    #[test]
    fn rejected_policy_cross_product_is_not_interpreted_before_the_raw_row_bound() {
        use triblespace_core::blob::IntoBlob;
        use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
        use triblespace_core::capability::policy::{
            KIND_ADMISSION_POLICY_QUORUM, admission_invoke_threshold, capability_handle,
            resource_policy,
        };
        use triblespace_core::collection::KIND_COLLECTION_DESCRIPTOR;
        use triblespace_core::prelude::{entity, rngid};
        let binding = rngid();
        let handles = (0_u32..5000).map(|ordinal| {
            let mut raw = [0; 32];
            raw[..4].copy_from_slice(&ordinal.to_be_bytes());
            super::Inline::<super::Handle<SimpleArchive>>::new(raw)
        });
        let mut fragment = entity! { &binding @
            triblespace_core::metadata::tag: KIND_ADMISSION_POLICY_QUORUM,
            admission_invoke_threshold: 0_u32,
            capability_handle*: handles,
        };
        for _ in 0..5000 {
            let descriptor = rngid();
            fragment += entity! { &descriptor @
                triblespace_core::metadata::tag: KIND_COLLECTION_DESCRIPTOR,
                resource_policy: &binding,
            };
        }
        let blob: Blob<SimpleArchive> = fragment.facts().to_blob();
        assert!(blob.bytes.len() as u64 <= super::METADATA_BLOB_BYTES);
        // Twenty-five million potential unsupported interpretations remain
        // ordinary facts. Only a bounded prefix of typed associated handles
        // is observed, without attempting to decide this quorum's authority.
        assert_eq!(
            super::descriptor_metadata(blob.bytes).len(),
            super::METADATA_DEPENDENCIES
        );
    }

    #[cfg(feature = "sim")]
    #[tokio::test]
    async fn warmup_byte_rejection_preserves_shared_provider_connection_and_concurrent_exact_read()
    {
        use crate::transport::Conn;
        use crate::transport::sim::{SimConfig, SimNet};
        use tokio::io::AsyncReadExt as _;
        use triblespace_core::repo::memoryrepo::MemoryRepoSnapshot;
        // Its two ordinary receives hold process-wide receive credit that
        // other tests' budget assertions would otherwise observe.
        let _guard = crate::protocol::exact_blob_receive_test_guard();
        let requester_key = SigningKey::from_bytes(&[91; 32]);
        let provider_key = SigningKey::from_bytes(&[92; 32]);
        let requester = crate::transport::sim::peer_id(&requester_key);
        let provider = crate::transport::sim::peer_id(&provider_key);
        let net = SimNet::new(0xB10B_CAFE, SimConfig::default());
        let requester_harness = net.join(&requester_key);
        let mut provider_harness = net.join(&provider_key);
        let bytes =
            anybytes::Bytes::from_source(vec![19_u8; super::METADATA_BLOB_BYTES as usize + 1]);
        let hash = Blob::<UnknownBlob>::new(bytes.clone()).get_handle().raw;
        let serving = tokio::spawn(async move {
            let connection = provider_harness.incoming.recv().await.unwrap().conn;
            while let Some((mut send, mut recv)) = connection.accept_bi().await {
                let bytes = bytes.clone();
                tokio::spawn(async move {
                    // The dialler's own recon/1 stream carries no request. It
                    // is held, as its end would close the connection.
                    match crate::protocol::recv_u8(&mut recv).await.unwrap() {
                        crate::protocol::TAG_RECON => {
                            let _ = recv.read_to_end(&mut Vec::new()).await;
                            return;
                        }
                        tag => assert_eq!(tag, crate::protocol::TAG_BLOB),
                    }
                    let _ = crate::protocol::serve_get_blob(
                        &mut recv,
                        &mut send,
                        requester,
                        provider,
                        |locator| (locator == super::blob_locator(hash)).then_some(hash),
                        |requested| (requested == hash).then_some(bytes),
                    )
                    .await;
                });
            }
        });
        let client = super::ProviderClient::<_, MemoryRepoSnapshot>::for_test(
            requester_harness.transport,
            super::RoutingTable::with_candidates(requester, [provider]),
        );
        let before = client.connections.connect(provider).await.unwrap();
        let (limited, ordinary) = tokio::join!(
            client.fetch_from_provider_with_limit(hash, provider, super::METADATA_BLOB_BYTES),
            client.fetch_from_provider(hash, provider),
        );
        assert!(
            limited
                .unwrap_err()
                .is::<crate::protocol::ExactBlobReceivePolicyError>()
        );
        assert_eq!(
            ordinary.unwrap().unwrap().bytes.len() as u64,
            super::METADATA_BLOB_BYTES + 1
        );
        assert!(
            client.connections.current(provider) == Some(before.clone()),
            "local warmup policy must not evict a shared connection"
        );
        let exact = crate::protocol::op_get_blob(&before, requester, &hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(exact.bytes.len() as u64, super::METADATA_BLOB_BYTES + 1);
        serving.abort();
    }

    #[test]
    fn arriving_definition_refreshes_admission_and_inventory_without_semantic_changes() {
        use std::sync::Arc;
        use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
        use triblespace_core::capability::policy::resource_policy;
        use triblespace_core::capability::{
            CapabilityProof, CapabilityResource, capability_action,
        };
        use triblespace_core::collection::{
            ACTION_READ, AdmissionPolicy, KIND_COLLECTION_DESCRIPTOR, read_capability,
        };
        use triblespace_core::metadata;
        use triblespace_core::prelude::entity;
        use triblespace_core::repo::memoryrepo::MemoryRepo;
        use triblespace_core::repo::{
            BlobStorePut, CapabilityProofStore, SnapshotSource, StoreChanges, StoreSnapshot as _,
        };

        let root = SigningKey::from_bytes(&[99; 32]);
        let reader = SigningKey::from_bytes(&[100; 32]).verifying_key();
        let mut store = MemoryRepo::default();
        let descriptor = entity! {
            metadata::tag: KIND_COLLECTION_DESCRIPTOR,
            resource_policy*: AdmissionPolicy::direct(root.verifying_key()).binding(read_capability()),
        };
        let collection = store
            .put::<SimpleArchive, _>(descriptor.facts().clone())
            .unwrap();
        // The definition a proof names is a seed of the held set; it is held
        // once it arrives.
        triblespace_core::collection::HeldStore::track_held(&mut store, [collection]);
        let proof = CapabilityProof::new(
            CapabilityResource::from(collection),
            &root,
            read_capability(),
            reader,
        );
        store.insert_proof(proof).unwrap();
        let mut active = super::ActiveCollections::new();
        active.insert(&super::PatchEntry::new(&collection.raw));
        crate::drive_held_to_idle(&mut store);
        let before = store.snapshot().unwrap();
        let serving_before = super::StoreSnapshot::from_store_changes(
            before.clone(),
            &active,
            &active,
            crate::peer_keys::ed25519_handle(&reader), reader,
            None,
            None,
            StoreChanges::ALL,
        )
        .unwrap();
        let before_collection = serving_before.collection(collection).unwrap();

        store
            .put::<SimpleArchive, _>(entity! { capability_action: ACTION_READ }.facts().clone())
            .unwrap();
        crate::drive_held_to_idle(&mut store);
        let after = store.snapshot().unwrap();
        let changes = after.changes_since(&before);
        assert!(changes.contains(StoreChanges::BLOBS));
        let serving_after = super::StoreSnapshot::from_store_changes(
            after,
            &active,
            &active,
            crate::peer_keys::ed25519_handle(&reader), reader,
            Some(&before),
            Some(&serving_before),
            changes,
        )
        .unwrap();
        let after_collection = serving_after.collection(collection).unwrap();
        assert_eq!(
            after_collection.repair.records().summaries(),
            before_collection.repair.records().summaries()
        );
        assert_eq!(
            after_collection.repair.authorization_evidence().summary(),
            before_collection.repair.authorization_evidence().summary()
        );
        // The definition joined the held set; the root leaves held blobs out.
        assert_eq!(after_collection.wake_root(), before_collection.wake_root());
        assert!(
            after_collection
                .repair
                .blob_inventory()
                .get(&read_capability().raw)
                .is_some()
        );
        assert!(!Arc::ptr_eq(
            &before_collection.repair,
            &after_collection.repair
        ));
    }

    #[test]
    fn typed_put_results_separate_topology_loss_from_explicit_rejection() {
        let local = [1; 32];
        let remote = [2; 32];
        assert_eq!(
            PublicationResult::from_put_results(
                local,
                [
                    (local, ProviderPutResult::Accepted),
                    (remote, ProviderPutResult::Unavailable),
                ],
            ),
            PublicationResult::NoAuthenticatedRemoteReplica,
            "local acceptance and a vanished FIND_NODE responder prove no remote publication"
        );
        assert_eq!(
            PublicationResult::from_put_results(
                local,
                [(remote, ProviderPutResult::ExplicitlyRejected)],
            ),
            PublicationResult::RemoteRejected
        );
        assert_eq!(
            PublicationResult::from_put_results(local, [(remote, ProviderPutResult::Accepted)],),
            PublicationResult::Published
        );
    }

    #[test]
    fn zero_provider_publication_budget_permits_no_attempts() {
        let budget = ProviderPublicationBudget::new(Some(0));
        assert!(!budget.permits_attempt());
        assert!(budget.is_exhausted());
    }

    #[test]
    fn finite_provider_publication_budget_survives_resident_snapshot_updates() {
        let now = crate::clock::mono_now();
        let first = triblespace_core::collection::CollectionHandle::new([0x61; 32]);
        let second = triblespace_core::collection::CollectionHandle::new([0x62; 32]);
        let third = triblespace_core::collection::CollectionHandle::new([0x63; 32]);
        let mut publisher = ProviderPublisher::new(now);
        let mut budget = ProviderPublicationBudget::new(Some(2));

        publisher.install(
            ProviderObservation::from_blob_handles([first.raw]).into_set(),
            now,
        );
        assert!(budget.permits_attempt());
        assert!(publisher.next(now).is_some());
        budget.consume_attempt();

        publisher.install(
            ProviderObservation::from_blob_handles([first.raw, second.raw]).into_set(),
            now,
        );
        assert!(budget.permits_attempt());
        assert!(publisher.next(now).is_some());
        budget.consume_attempt();
        assert!(budget.is_exhausted());

        publisher.install(
            ProviderObservation::from_blob_handles([first.raw, second.raw, third.raw]).into_set(),
            now,
        );
        assert!(
            !budget.permits_attempt(),
            "installing a later resident snapshot must not refill a process budget"
        );
    }

    #[test]
    fn absent_provider_publication_budget_remains_unlimited() {
        let mut budget = ProviderPublicationBudget::new(None);
        for _ in 0..10_000 {
            assert!(budget.permits_attempt());
            budget.consume_attempt();
        }
        assert!(!budget.is_exhausted());
    }

    #[cfg(feature = "sim")]
    #[tokio::test(start_paused = true)]
    async fn replica_lookup_deadline_starts_once_and_never_restarts() {
        use super::{BACKGROUND_LOOKUP_DEADLINE, ReplicaLookup};
        use crate::routing::RoutingTable;
        let local = SigningKey::from_bytes(&[101; 32])
            .verifying_key()
            .to_bytes();
        let first = SigningKey::from_bytes(&[102; 32])
            .verifying_key()
            .to_bytes();
        let second = SigningKey::from_bytes(&[103; 32])
            .verifying_key()
            .to_bytes();
        let mut routes = RoutingTable::with_candidates(local, [first, second]);
        let mut lookup = ReplicaLookup::new(local, local, vec![first, second], None);
        assert!(lookup.deadline.is_none());
        assert_eq!(lookup.machine.next_batch().len(), 2);
        tokio::time::advance(std::time::Duration::from_secs(5)).await;
        assert!(
            lookup
                .observe(first, Ok((vec![], vec![])), &mut routes, |_| false)
                .is_some()
        );
        let deadline = lookup.deadline.unwrap();
        assert_eq!(
            deadline,
            tokio::time::Instant::now() + BACKGROUND_LOOKUP_DEADLINE
        );
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        assert!(
            lookup
                .observe(second, Ok((vec![], vec![])), &mut routes, |_| false)
                .is_some()
        );
        assert_eq!(lookup.deadline, Some(deadline));

        let mut background =
            ReplicaLookup::new(local, local, vec![first], Some(BACKGROUND_LOOKUP_DEADLINE));
        let deadline = background.deadline.unwrap();
        assert_eq!(background.machine.next_batch(), vec![first]);
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        assert!(
            background
                .observe(first, Ok((vec![], vec![])), &mut routes, |_| false)
                .is_some()
        );
        assert_eq!(background.deadline, Some(deadline));
    }

    #[test]
    fn progressive_provider_attempts_are_verified_deduplicated_bounded_and_arrival_sensitive() {
        let peer = |ordinal: u16| {
            let mut id = [0; 32];
            id[30..].copy_from_slice(&ordinal.to_be_bytes());
            id
        };
        let hash = [7; 32];
        let local = peer(0);
        let hint = |provider| (provider, blob_provider_token(hash, provider));
        let mut candidates = ProgressiveBlobProviders::new(hash, local, [0; 32]);
        // A forged token names no candidate; our own valid hint verifies the
        // lookup but names none either.
        candidates.observe([(peer(1), [0; 32])]);
        assert!(!candidates.verified);
        candidates.observe([hint(local)]);
        assert!(candidates.verified);
        assert_eq!(candidates.next(), None);

        candidates.observe((100..164).map(peer).map(hint));
        let early = candidates.next().unwrap();
        candidates.observe([early, peer(1), peer(1)].map(hint));
        let second = candidates.next().unwrap();
        assert_ne!(second, early);
        // The first requests remain part of this fetch whatever later hints
        // the final union would rank ahead of them.
        let mut attempts = BTreeSet::from([early, second]);
        while let Some(next) = candidates.next() {
            assert!(attempts.insert(next));
            candidates.observe((1..=64).map(peer).map(hint));
            assert!(candidates.attempted.len() + candidates.pending.len() <= 64);
        }
        assert_eq!(attempts.len(), MAX_PROVIDERS_PER_REPLY);
        assert_eq!(candidates.attempted, attempts);
        candidates.observe((200..264).map(peer).map(hint));
        assert!(
            candidates.next().is_none(),
            "later replies cannot refill the attempt cap"
        );
    }

    #[test]
    fn aggregated_provider_replies_are_canonical_deduplicated_and_globally_bounded() {
        fn provider(index: u16) -> PeerId {
            let mut peer = [0; 32];
            peer[30..].copy_from_slice(&index.to_be_bytes());
            peer
        }

        let key_index = 0x0234_u16;
        let mut key = [0; 32];
        key[30..].copy_from_slice(&key_index.to_be_bytes());
        let replies = (0..K)
            .map(|replica| {
                // Every replica repeats the same 16 providers and contributes
                // 48 providers disjoint from every other replica.
                (1..=16)
                    .chain(100 + replica as u16 * 48..148 + replica as u16 * 48)
                    .map(provider)
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        assert_eq!(replies.len(), K);
        assert!(
            replies
                .iter()
                .all(|reply| reply.len() == MAX_PROVIDERS_PER_REPLY)
        );

        let salt = [0x5A; 32];
        let forward = canonical_provider_subset(
            &salt,
            key,
            replies.iter().flatten().copied(),
            MAX_PROVIDERS_PER_REPLY,
        );
        let reversed = canonical_provider_subset(
            &salt,
            key,
            replies
                .iter()
                .rev()
                .flat_map(|reply| reply.iter().rev().copied()),
            MAX_PROVIDERS_PER_REPLY,
        );
        let mut expected = (1..=16)
            .chain(100..100 + K as u16 * 48)
            .map(provider)
            .collect::<Vec<_>>();
        expected.sort_unstable_by_key(|peer| provider_rank(&salt, key, *peer));
        expected.truncate(MAX_PROVIDERS_PER_REPLY);

        assert_eq!(forward.len(), MAX_PROVIDERS_PER_REPLY);
        assert_eq!(forward, expected);
        assert_eq!(reversed, forward);
        assert_eq!(
            forward.iter().copied().collect::<BTreeSet<_>>().len(),
            forward.len()
        );
    }

    #[test]
    fn providers_near_a_key_gain_no_rank_and_requesters_rank_independently() {
        fn provider(index: u16) -> PeerId {
            let mut peer = [0; 32];
            peer[30..].copy_from_slice(&index.to_be_bytes());
            peer
        }
        // Under a public XOR rank the 64 identities nearest this key would be
        // every requester's choice among 1000, so a provider would grind an
        // identity near the keys it wants to be asked for.
        let key = [0; 32];
        let nearest = (1..=64).map(provider).collect::<BTreeSet<_>>();
        let choices = [[1; 32], [2; 32]].map(|salt| {
            canonical_provider_subset(
                &salt,
                key,
                (1..=1000).map(provider),
                MAX_PROVIDERS_PER_REPLY,
            )
        });
        for choice in &choices {
            assert_eq!(choice.len(), MAX_PROVIDERS_PER_REPLY);
            // About 64 * 64 / 1000, or four, of them by chance.
            assert!(choice.iter().filter(|peer| nearest.contains(*peer)).count() < 16);
        }
        assert_ne!(choices[0], choices[1]);
    }

    #[test]
    fn keyed_config_reloads_when_late_blob_or_delegated_proof_arrives() {
        use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
        use triblespace_core::blob::{Blob, IntoBlob};
        use triblespace_core::capability::keyed::KeyedCapabilityProof;
        use triblespace_core::capability::{CapabilityResource, capability_action};
        use triblespace_core::collection::selection::{
            Selection, keyed_config_descriptor, keyed_config_facts, keyed_config_handle,
            sync_collection, sync_selected, sync_selection,
        };
        use triblespace_core::collection::{
            ACTION_WRITE, CollectionHandle, CollectionStoreExt, KeyedCommit, write_capability,
        };
        use triblespace_core::prelude::{TribleSet, entity};
        use triblespace_core::repo::memoryrepo::MemoryRepo;
        use triblespace_core::repo::{
            BlobStorePut, KeyedCommitStore, KeyedProofStore, SnapshotSource, StoreChanges,
            StoreSnapshot as _,
        };
        use triblespace_core::signing::{Signer, SigningPublicKey, SigningSignature};

        let root = Signer::ml_dsa_44_from_seed(&[31; 32]).unwrap();
        let delegate = Signer::ml_dsa_44_from_seed(&[32; 32]).unwrap();
        let root_blob = root.public_key();
        let authority = super::SyncAuthority::keyed(&root_blob).unwrap();
        let local = root_blob.get_handle().raw;
        let config_handle = keyed_config_handle(&root_blob).unwrap();

        let mut store = MemoryRepo::default();
        store
            .register_collection::<SimpleArchive>(keyed_config_descriptor(&root_blob).unwrap())
            .unwrap();
        let empty_meta = store.put::<SimpleArchive, _>(TribleSet::new()).unwrap();
        let active = super::ActiveCollections::new();

        // Part A: keyed config COMMIT arrives before its payload blob (`StoreChanges::BLOBS` only).
        let target_a = CollectionHandle::new(*blake3::hash(b"late-blob-config-target").as_bytes());
        let facts_a = entity! {
            sync_collection: target_a,
            sync_selected: true,
        };
        let data_blob_a: Blob<SimpleArchive> = facts_a.facts().clone().to_blob();
        let (commit_a, key_blob_a, sig_blob_a) = KeyedCommit::sign(
            &root,
            config_handle,
            data_blob_a.get_handle().transmute(),
            empty_meta,
        )
        .unwrap();
        store.put::<SigningPublicKey, _>(key_blob_a).unwrap();
        store.put::<SigningSignature, _>(sig_blob_a).unwrap();
        store.insert_keyed_commit(&commit_a).unwrap();

        let before_a = store.snapshot().unwrap();
        let serving_before_a = super::StoreSnapshot::from_store_changes(
            before_a.clone(),
            &active,
            &active,
            local,
            authority,
            None,
            None,
            StoreChanges::ALL,
        )
        .unwrap();
        assert_eq!(
            sync_selection(&serving_before_a.config, target_a),
            Selection::Unset,
            "without its payload blob, the keyed selection is not yet readable"
        );

        // Now deliver ONLY the missing payload blob (no COLLECTION_RECORDS change).
        store.put::<SimpleArchive, _>(data_blob_a).unwrap();
        let after_a = store.snapshot().unwrap();
        let changes_a = after_a.changes_since(&before_a);
        assert_eq!(
            changes_a,
            StoreChanges::BLOBS,
            "delivering the payload blob must produce a BLOBS-only change"
        );
        let cli_facts_a = keyed_config_facts(&after_a, config_handle).unwrap();
        assert_eq!(sync_selection(&cli_facts_a, target_a), Selection::Selected);

        let serving_after_a = super::StoreSnapshot::from_store_changes(
            after_a.clone(),
            &active,
            &active,
            local,
            authority,
            Some(&before_a),
            Some(&serving_before_a),
            changes_a,
        )
        .unwrap();
        assert_eq!(
            sync_selection(&serving_after_a.config, target_a),
            Selection::Selected,
            "StoreSnapshot must reload keyed config when BLOBS arrive without COLLECTION_RECORDS"
        );

        // Part B: keyed config COMMIT from a delegated writer arrives before its WRITE proof
        // (`StoreChanges::CAPABILITY_PROOFS` only).
        let target_b = CollectionHandle::new(*blake3::hash(b"late-proof-config-target").as_bytes());
        let facts_b = entity! {
            sync_collection: target_b,
            sync_selected: true,
        };
        let data_blob_b: Blob<SimpleArchive> = facts_b.facts().clone().to_blob();
        let (commit_b, key_blob_b, sig_blob_b) = KeyedCommit::sign(
            &delegate,
            config_handle,
            data_blob_b.get_handle().transmute(),
            empty_meta,
        )
        .unwrap();
        let write_def_blob: Blob<SimpleArchive> = entity! { capability_action: ACTION_WRITE }
            .facts()
            .clone()
            .to_blob();
        assert_eq!(write_def_blob.get_handle(), write_capability());
        let (proof_b, proof_sig_b) = KeyedCapabilityProof::new(
            CapabilityResource::from(config_handle),
            &root,
            write_capability(),
            delegate.public_key().get_handle(),
        )
        .unwrap();
        store.put::<SimpleArchive, _>(data_blob_b).unwrap();
        store.put::<SigningPublicKey, _>(key_blob_b).unwrap();
        store.put::<SigningSignature, _>(sig_blob_b).unwrap();
        store.put::<SimpleArchive, _>(write_def_blob).unwrap();
        store.put::<SigningSignature, _>(proof_sig_b).unwrap();
        store.insert_keyed_commit(&commit_b).unwrap();

        let before_b = store.snapshot().unwrap();
        let serving_before_b = super::StoreSnapshot::from_store_changes(
            before_b.clone(),
            &active,
            &active,
            local,
            authority,
            Some(&after_a),
            Some(&serving_after_a),
            before_b.changes_since(&after_a),
        )
        .unwrap();
        assert_eq!(
            sync_selection(&serving_before_b.config, target_b),
            Selection::Unset,
            "without its delegated WRITE proof, delegate's keyed config commit is not admitted"
        );

        // Now deliver ONLY the delegated WRITE capability proof (no COLLECTION_RECORDS change).
        store.insert_keyed_proof(&proof_b).unwrap();
        let after_b = store.snapshot().unwrap();
        let changes_b = after_b.changes_since(&before_b);
        assert_eq!(
            changes_b,
            StoreChanges::CAPABILITY_PROOFS,
            "delivering the delegated WRITE proof must produce a CAPABILITY_PROOFS-only change"
        );
        let cli_facts_b = keyed_config_facts(&after_b, config_handle).unwrap();
        assert_eq!(sync_selection(&cli_facts_b, target_b), Selection::Selected);

        let serving_after_b = super::StoreSnapshot::from_store_changes(
            after_b,
            &active,
            &active,
            local,
            authority,
            Some(&before_b),
            Some(&serving_before_b),
            changes_b,
        )
        .unwrap();
        assert_eq!(
            sync_selection(&serving_after_b.config, target_b),
            Selection::Selected,
            "StoreSnapshot must reload keyed config when CAPABILITY_PROOFS arrive without COLLECTION_RECORDS"
        );
    }
}

#[cfg(test)]
mod blob_inventory_tests;
