//! Walk streams: each side exchanges its collection trees with its
//! neighbours (design: walk streams).
//!
//! An exchange carries one tree of one collection both ways on one `walk/1`
//! stream ([`crate::walk_stream`]): each side sends its delta against the
//! tree the two agreed on last time, breadth first and without waiting, and
//! lands the other's ([`crate::exchange`]). Both LANDEDs crossing confirms
//! it, and the agreed tree for that peer, collection and kind becomes the
//! prior agreement plus both deltas, which both hold; an exchange that ends any
//! other way forgets it, and what landed stays. Agreed trees are forgotten
//! when their own connection closes, and for a collection when it
//! is deselected; none is persisted.
//!
//! Which walk a data tree (COMMIT, DERIVE, References) takes follows from the
//! directions alone, and nothing configures it: where this side both sends to
//! and receives from the peer it is cached RIBLT (the `cached` driver module),
//! where it only sends or only receives it is the one-way Prefix walk above
//! (an offer, for COMMIT and DERIVE). A two-way Prefix walk of a data tree is
//! neither opened nor joined.
//!
//! The kinds of tree are the collection's records and the blobs it holds, as
//! handles without values, and the grants over any resource R (keyed by
//! proof id under R) from the grant index: a held reference a side lacks is
//! noted held when the blob is resident, and fetched by hash from the peer
//! first otherwise. A record lands as it is. A grant walk is Prefix only and
//! keeps no agreement; it is sent to a participant of R (a peer peered for R
//! counts only where this side sends R to it) and received, and a received
//! grant goes through [`crate::grants::Gate`]: what this side does not keep
//! is skipped, never failed, and costs the walk a leaf, not its bytes.
//!
//! At most [`MAX_GRANT_WALKS_PER_PEER`] grant walks with one peer run at
//! once; the rest wait in order, at most [`MAX_QUEUED_GRANT_WALKS_PER_PEER`]
//! of them, and start as running ones end. Of the grant walks a peer opens,
//! at most [`MAX_JOINED_GRANT_WALKS_PER_PEER`] run here at once, and those
//! over a resource this side takes no part in, on a link not peered for it,
//! are charged to the peer's budget of
//! [`crate::grants::MAX_UNKNOWN_RESOURCES_PER_LINK`] such resources until
//! its connection closes; past either the stream is refused. Every grant
//! walk's end, and every one that does not start, is reported to the grant
//! exchange ([`crate::grants::GrantWalkEnd`]), which retries what failed.
//!
//! The walks task runs one node's exchanges. Either side opens the stream
//! when its timer fires ([`crate::schedule`]), on the current connection to
//! the neighbour, and the task never dials; the other side joins it. One
//! exchange per peer, collection and kind runs at a time: when both open
//! one within a round trip, the stream the smaller peer id opened survives
//! and the larger id's own is reset [`RESET_WALK_DUPLICATE`], which neither
//! counts nor forgets anything; a later stream from the peer for a running
//! incoming exchange replaces it. An exchange ends once nothing moved in it for
//! about a minute ([`Movement`]), whatever it waits for: no frame, no landing,
//! no byte of a blob. Landings and fetches take what time they take: a side
//! whose own move on says so in PROGRESS frames, which settle nothing and are
//! never an answer to one. A blob fetch ends after [`WALK_DEADLINE`] without
//! progress, never for its size. Walk streams count as in use on their connection, so a
//! draining connection waits for them.
//!
//! Cached whole-component walks instead use gated FINs: local readiness does
//! not require peer FIN; all owed outgoing frames finish first, then the receive
//! direction and local insertion/fetch work remain live. Only clean EOF is a
//! peer completion promise. Prefix's DONE/LANDED and late requests are unchanged.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::bail;
use anybytes::View;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tracing::{debug, info};
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::blob::Blob;
use triblespace_core::capability::QuorumOutcome;
use triblespace_core::collection::{
    CollectionHandle, CollectionRecordView, EncodedCommit, EncodedDerive,
};
#[cfg(test)]
use triblespace_core::collection::CollectionRecord;
use triblespace_core::patch::{Blake3Merkle, Entry, IdentitySchema, PATCH};
use triblespace_core::repo::BlobStoreGet;

use crate::channel::NetEvent;
use crate::clock::Mono;
use crate::collection_activation::CollectionRepairOverlay;
use crate::collection_delta::decode_record;
#[cfg(test)]
use crate::collection_delta::encode_record;
use crate::connection::{
    ConnectionTable, FrameError, Link, RESET_WALK_DUPLICATE, RESET_WALK_FAILED, RESET_WALK_REFUSED,
    Service, open_walk, read_frame, write_frame,
};
use crate::exchange::{Ended, Exchange, Out, Outcome, Pinned, Tree};
use crate::grants::{
    GrantEvent, GrantOutcome, GrantWalkEnd, MAX_UNKNOWN_RESOURCES_PER_LINK, NotStarted,
};
use crate::health::Health;
use crate::host::{CollectionSnapshot, StoreSnapshot};
use crate::landing::{LandSlot, Landed};
use crate::patch_repair::PatchSummary;
#[cfg(test)]
use crate::patch_repair::{PatchNode, PatchNodeResponse, patch_node_response};
use crate::protocol::{
    MAX_EXACT_BLOB_BYTES, RawHash, TAG_BLOB, fetch_get_blob_stream_with_limit, send_u8,
};
use crate::recon::Malformed;
use crate::transport::{Conn, PeerId, RecvStream, SendStream, Transport, reset_code};
use crate::walk_stream::Frame;

/// Bytes of every key a walk enumerates, relative to its kind's base.
pub(crate) const KEY_BYTES: usize = 32;

/// What a walk enumerates.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) enum WalkKind {
    /// The collection's signed COMMIT foundations.
    Commit,
    /// The collection's signed DERIVE foundations.
    Derive,
    /// The collection's signed keyed foundation claims, admitted or not.
    KeyedFoundation,
    /// The grants over a resource R, keyed by proof id under R.
    Authorization,
    /// The blobs it holds, as handles without values.
    References,
}

impl WalkKind {
    pub(crate) const fn wire(self) -> u8 {
        match self {
            Self::Commit => 0,
            Self::Authorization => 1,
            Self::References => 2,
            Self::Derive => 3,
            Self::KeyedFoundation => 4,
        }
    }

    pub(crate) const fn from_wire(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Commit),
            1 => Some(Self::Authorization),
            2 => Some(Self::References),
            3 => Some(Self::Derive),
            4 => Some(Self::KeyedFoundation),
            _ => None,
        }
    }
}

/// One exchange, as the walks task and the agreed trees name it: its peer,
/// collection and kind.
pub(crate) type Key = (PeerId, RawHash, WalkKind);

fn agreed_key(peer: PeerId, collection: RawHash, kind: WalkKind) -> [u8; 65] {
    let mut key = [0; 65];
    key[..32].copy_from_slice(&peer);
    key[32..64].copy_from_slice(&collection);
    key[64] = kind.wire();
    key
}

/// Append a summary: its root, all zeros for the empty set, and its leaf
/// count.
pub(crate) fn push_summary(payload: &mut Vec<u8>, summary: PatchSummary) {
    payload.extend_from_slice(&summary.root().unwrap_or_default());
    payload.extend_from_slice(&summary.leaf_count().to_be_bytes());
}

/// The unread rest of a walk frame.
pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl Reader<'_> {
    pub(crate) fn take(&mut self, length: usize) -> Result<Vec<u8>, Malformed> {
        if self.0.len() < length {
            return Err(Malformed("walk frame shorter than its fields"));
        }
        let (taken, rest) = self.0.split_at(length);
        self.0 = rest;
        Ok(taken.to_vec())
    }

    pub(crate) fn byte(&mut self) -> Result<u8, Malformed> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn hash(&mut self) -> Result<[u8; 32], Malformed> {
        Ok(self.take(32)?.try_into().unwrap())
    }

    pub(crate) fn u64(&mut self) -> Result<u64, Malformed> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    /// A summary as [`push_summary`] writes it.
    pub(crate) fn summary(&mut self) -> Result<PatchSummary, Malformed> {
        let root = self.hash()?;
        let count = self.u64()?;
        // A real root is a digest; all zeros stands for the empty set.
        let root = (root != [0; 32]).then_some(root);
        PatchSummary::new(root, count)
            .map_err(|_| Malformed("walk summary root and count disagree"))
    }
}

/// A write on a walk stream and a blob fetch end after this long without a
/// byte.
pub(crate) const WALK_DEADLINE: Duration = Duration::from_secs(60);
/// How often a driver looks whether its exchange moved, and tells the peer
/// that what it received did.
pub(crate) const PROGRESS_TICK: Duration = Duration::from_secs(20);
/// An exchange ends at this many ticks in a row in which nothing moved.
const QUIET_TICKS: u8 = 3;
/// Value requests and blob fetches one exchange keeps in flight.
pub(crate) const MAX_WALK_REQUESTS: usize = 64;
/// Grant walks one peer runs at once; the rest wait in order.
pub(crate) const MAX_GRANT_WALKS_PER_PEER: usize = 8;
/// Grant walks a peer opened that run here at once; past these its next is
/// refused, and it asks again after its backoff. Twice the opener's own cap,
/// so a peer's next walk racing the end of its last is not refused.
pub(crate) const MAX_JOINED_GRANT_WALKS_PER_PEER: usize = 2 * MAX_GRANT_WALKS_PER_PEER;
/// Grant walks that wait for one peer; past these a walk is declined, and
/// the grant exchange asks again after its backoff.
pub(crate) const MAX_QUEUED_GRANT_WALKS_PER_PEER: usize = 4096;
/// Values one exchange hands to landing before they are acknowledged. An
/// exchange whose landing queue is full reads no further.
pub(crate) const MAX_WALK_UNLANDED: usize = 1024;

/// What the walks tell the scheduler: a peer's delta of a tree is being
/// received here, or its exchange ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Event {
    Receiving {
        collection: CollectionHandle,
        kind: WalkKind,
    },
    Received {
        collection: CollectionHandle,
        kind: WalkKind,
        /// Everything the peer sent landed, and LANDED went back.
        landed: bool,
    },
}

/// One node's exchanges: what each neighbour and this side agreed on, per
/// collection and kind, and whether each neighbour is sent or received
/// from.
pub(crate) struct Walks<R> {
    health: Health,
    snapshot: Option<StoreSnapshot<R>>,
    /// The collections the last snapshot selected: one that leaves the
    /// selection is forgotten.
    selected: PATCH<32, IdentitySchema, ()>,
    /// Connection-scoped sound common-held keys: prior acknowledged base
    /// plus both completed deltas, possibly ahead of lagging physical pins.
    agreed: PATCH<65, IdentitySchema, Agreement>,
    /// The summary of the tree each neighbour last confirmed holding, on the
    /// connection it confirmed on: every confirmed exchange, whichever walk,
    /// so a change is offered to nobody that already holds exactly it
    /// ([`Walks::holds`]). No base for any walk: an observation only.
    confirmed: PATCH<65, IdentitySchema, Confirmed>,
    /// Peer cell prefixes kept for resuming cut-off cached RIBLT exchanges,
    /// keyed by profile and peer root, never by peer.
    resume: Arc<crate::riblt_resume::ResumeCache>,
}

/// What a neighbour confirmed holding of one tree, on one connection.
#[derive(Clone, Copy)]
struct Confirmed {
    connection: u64,
    summary: PatchSummary,
}

/// A Prefix base belongs only to the connection that confirmed it. A
/// replacement may authenticate as the same peer after losing that base.
#[derive(Clone)]
struct Agreement {
    connection: u64,
    tree: Arc<Tree>,
}

/// Log an incoming OPEN that asks for a two-way Prefix walk of a data tree,
/// which is refused: two-way data walks are cached RIBLT, decided by the
/// directions alone.
fn refuse_bilateral_prefix(peer: PeerId, collection: CollectionHandle, kind: WalkKind) {
    tracing::warn!(
        peer = %hex::encode(&peer[..8]),
        collection = %hex::encode(&collection.raw[..8]),
        ?kind,
        "refused walk: two-way Prefix of a data tree; two-way data walks are cached RIBLT"
    );
}

impl<R: BlobStoreGet + Clone> Walks<R> {
    pub(crate) fn new(health: Health) -> Self {
        Self {
            health,
            snapshot: None,
            selected: PATCH::new(),
            agreed: PATCH::new(),
            confirmed: PATCH::new(),
            resume: crate::riblt_resume::ResumeCache::new(crate::riblt_resume::RESUME_BUDGET_BYTES),
        }
    }

    /// Start an exchange of C's `kind` tree with `peer`, against what they
    /// agreed on: none when C is not selected and active here, this side neither
    /// sends C to the peer nor receives C from it, or `kind` is
    /// [`WalkKind::References`] and C's held set is unknown here (an incoming
    /// exchange is refused alike). [`Walks::ended`] ends it.
    ///
    /// The directions alone choose the walk of a data tree, and nothing
    /// configures it: both ways is cached RIBLT, one way is the Prefix offer
    /// (References: Prefix without an offer role). Grant walks are Prefix.
    pub(crate) fn start(
        &self,
        connection: u64,
        peer: PeerId,
        collection: CollectionHandle,
        kind: WalkKind,
    ) -> Option<Exchange<R>> {
        if kind == WalkKind::Authorization {
            // Grants are the one deliberate Prefix exception for a two-way
            // exchange, a current choice: the grant Prefix walk consumes the
            // incrementally maintained, structurally shared grant PATCH
            // directly, and the grant path has no prepared-cell integration
            // of the kind data RIBLT uses (the data cell cache). A reasoned
            // constant, not a configuration point.
            let (pinned, peered) = self.grant_pin(connection, peer, collection)?;
            let sends = self.participates(connection, peer, collection);
            let exchange = if sends {
                Exchange::start(collection, kind, pinned, None, true, true)
            } else {
                Exchange::start_one_way(collection, kind, pinned, None, false, true)
            };
            return Some(exchange.peered(peered));
        }
        self.selected.get(&collection.raw)?;
        if self.awaits_peering(connection, peer, collection) {
            return None;
        }
        let pinned = self.exchangeable(collection, kind)?;
        // Keyed claims walk like DERIVE records, held or not: a receive of
        // an empty keyed tree is the evidence that none is owed.
        let reader = self.snapshot.as_ref()?.store();
        let sends = self.sends(connection, peer, &pinned, reader);
        let receives = self.receives(connection, peer, &pinned, reader);
        if !sends && !receives {
            return None;
        }
        if sends && receives {
            return Some(
                Exchange::start_riblt(collection, kind, pinned).resuming(self.resume.clone()),
            );
        }
        let agreed = self
            .agreed
            .get(&agreed_key(peer, collection.raw, kind))
            .filter(|agreement| agreement.connection == connection)
            .map(|agreement| agreement.tree.clone());
        Some(Exchange::start_one_way(
            collection, kind, pinned, agreed, sends, receives,
        ))
    }

    /// OPEN commits to the body protocol before driver registration. Ordinary
    /// Prefix never infers eager acceptance from our local authorization view.
    ///
    /// A data tree walk follows the directions, never the opener's choice:
    /// cached RIBLT both ways, the Prefix offer one way, and References one
    /// way as profile 0. Profile 0 that would be a two-way Prefix walk of
    /// data is refused, and the refusal logged: neither side may pick it.
    fn start_incoming(
        &self,
        connection: u64,
        peer: PeerId,
        collection: CollectionHandle,
        kind: WalkKind,
        algorithm: crate::walk_stream::Algorithm,
        offer: Option<crate::walk_stream::OfferRole>,
    ) -> Option<Exchange<R>> {
        use crate::walk_stream::{Algorithm, OfferRole};
        if kind == WalkKind::Authorization {
            // Prefix only, the deliberate exception (see `Walks::start`).
            // The opener's role decides the direction: an
            // opener that only receives is joined by a sender, or refused.
            if algorithm != Algorithm::Prefix {
                return None;
            }
            let (pinned, peered) = self.grant_pin(connection, peer, collection)?;
            let sends = self.participates(connection, peer, collection);
            let exchange = match offer {
                None => Exchange::start(collection, kind, pinned, None, sends, true),
                Some(OfferRole::Send) => {
                    Exchange::start_one_way(collection, kind, pinned, None, false, true)
                }
                Some(OfferRole::Receive) if sends => {
                    Exchange::start_one_way(collection, kind, pinned, None, true, false)
                }
                Some(OfferRole::Receive) => return None,
            };
            return Some(exchange.peered(peered));
        }
        if (algorithm, offer) == (Algorithm::Prefix, None) && kind != WalkKind::References {
            refuse_bilateral_prefix(peer, collection, kind);
            return None;
        }
        self.selected.get(&collection.raw)?;
        let pinned = self.exchangeable(collection, kind)?;
        let reader = self.snapshot.as_ref()?.store();
        let sends = self.sends(connection, peer, &pinned, reader);
        let receives = self.receives(connection, peer, &pinned, reader);
        if !sends && !receives {
            return None;
        }
        let agreed = self
            .agreed
            .get(&agreed_key(peer, collection.raw, kind))
            .filter(|agreement| agreement.connection == connection)
            .map(|agreement| agreement.tree.clone());
        match (algorithm, offer) {
            (Algorithm::CachedRiblt, None) if sends && receives => {
                Some(Exchange::start_riblt(collection, kind, pinned).resuming(self.resume.clone()))
            }
            // References carry no offer role: profile 0 is their one-way walk.
            (Algorithm::Prefix, None) if sends != receives => Some(Exchange::start(
                collection, kind, pinned, agreed, sends, receives,
            )),
            (Algorithm::Prefix, None) => {
                refuse_bilateral_prefix(peer, collection, kind);
                None
            }
            (Algorithm::Prefix, Some(role))
                if kind != WalkKind::References
                    && match role {
                        OfferRole::Send => receives && !sends,
                        OfferRole::Receive => sends && !receives,
                    } =>
            {
                Some(Exchange::start_one_way(
                    collection, kind, pinned, agreed, sends, receives,
                ))
            }
            _ => None,
        }
    }

    /// The exchange of C's `kind` tree with `peer` ended: health sees a push
    /// where this side sent, confirmed by peer LANDED/FIN, and a receive where
    /// it received, landed after actual LANDED write/gated FIN; the agreed
    /// tree is set when the exchange confirmed and forgotten otherwise.
    /// Returns whether to exchange again at once: a confirmed exchange of a
    /// tree that moved from the agreed one since. A failed exchange is left
    /// to C's timer however the tree moved: repeating it at once would retry
    /// a neighbour that cannot land it as fast as the attempts fail.
    pub(crate) fn ended(
        &mut self,
        connection: u64,
        peer: PeerId,
        collection: CollectionHandle,
        kind: WalkKind,
        ended: Ended,
        now: Mono,
    ) -> bool {
        let key = agreed_key(peer, collection.raw, kind);
        let confirmed = ended
            .agreed
            .as_ref()
            .map_or(ended.root, |agreed| agreed.summary());
        // A grant walk is no push or receive of the collection: its end
        // reaches the grant exchange, which reports grant agreement.
        if kind != WalkKind::Authorization {
            self.health.with_peer(collection, peer, |health| {
                if ended.sends {
                    health.pushed(now, kind, confirmed, ended.confirmed)
                }
                if ended.receives {
                    health.received(now, kind, ended.peer_root, ended.landed)
                }
                // Directional end counters are LANDED/gated-FIN receipts. This
                // diagnostic root, unlike those counters, exists only with
                // shared agreement.
                let agreed_root = ended.agreed.as_ref().map(|tree| tree.summary());
                match kind {
                    WalkKind::Commit => health.confirmed.commits = agreed_root,
                    WalkKind::Derive => health.confirmed.derives = agreed_root,
                    WalkKind::KeyedFoundation => health.confirmed.keyed = agreed_root,
                    WalkKind::Authorization | WalkKind::References => {}
                }
            });
        }
        let Some(agreed) = ended.agreed else {
            self.agreed.remove(&key);
            self.confirmed.remove(&key);
            return false;
        };
        self.confirmed.replace(&Entry::with_value(
            &key,
            Confirmed {
                connection,
                summary: agreed.summary(),
            },
        ));
        let current = match kind {
            WalkKind::Authorization => self
                .grant_pin(connection, peer, collection)
                .map(|(pinned, _)| pinned.tree(kind)),
            _ => self
                .local(collection)
                .map(|current| Tree::pinned(kind, current.repair())),
        };
        let moved = ended.sends && current.is_some_and(|current| agreed.has_new_keys(&current));
        // The key stays constant across exchanges; replace must publish the
        // new attached tree even though PATCH set equality observes keys only.
        if ended.retain_agreement {
            self.agreed.replace(&Entry::with_value(
                &key,
                Agreement { connection, tree: agreed },
            ));
        } else {
            // Cached mode never subtracts G. A prior one-way Prefix agreement
            // is also released once a two-way whole-source walk ends.
            self.agreed.remove(&key);
        }
        moved
    }

    /// Forget only this connection's Prefix bases. A replacement never
    /// reuses them, and its own confirmed bases survive a delayed close.
    pub(crate) fn closed(&mut self, peer: PeerId, connection: u64) {
        let dropped = self
            .agreed
            .iter()
            .filter(|key| {
                key[..32] == peer
                    && self.agreed.get(key).is_some_and(|agreement| {
                        agreement.connection == connection
                    })
            })
            .copied()
            .collect::<Vec<_>>();
        for key in dropped {
            self.agreed.remove(&key);
        }
        let dropped = self
            .confirmed
            .iter()
            .filter(|key| {
                key[..32] == peer
                    && self
                        .confirmed
                        .get(key)
                        .is_some_and(|confirmed| confirmed.connection == connection)
            })
            .copied()
            .collect::<Vec<_>>();
        for key in dropped {
            self.confirmed.remove(&key);
        }
    }

    /// No current connection remains, so receive completion needs fresh
    /// evidence when the peer reconnects. Last roots remain diagnostics.
    fn disconnected(&mut self, peer: PeerId) {
        self.health.update(|health| {
            for collection in &mut health.collections {
                for pair in collection.peers.iter_mut().filter(|pair| pair.peer == peer) {
                    pair.disconnected();
                }
            }
        });
    }

    /// Take the latest serving snapshot: what new exchanges pin and are
    /// admitted against. A collection it no longer selects is forgotten for
    /// every peer.
    pub(crate) fn observe(&mut self, snapshot: StoreSnapshot<R>) {
        let mut selected = PATCH::new();
        for collection in snapshot
            .active()
            .filter(|collection| snapshot.selected(*collection).is_some())
        {
            selected.insert(&Entry::new(&collection.raw));
        }
        let dropped = self
            .selected
            .iter()
            .filter(|key| selected.get(key).is_none())
            .copied()
            .collect::<HashSet<_>>(); // Ephemeral scratch for this observation only.
        if !dropped.is_empty() {
            let forgotten = self
                .agreed
                .iter()
                .filter(|key| dropped.contains(&key[32..64]))
                .copied()
                .collect::<Vec<_>>();
            for key in forgotten {
                self.agreed.remove(&key);
            }
            let forgotten = self
                .confirmed
                .iter()
                .filter(|key| dropped.contains(&key[32..64]))
                .copied()
                .collect::<Vec<_>>();
            for key in forgotten {
                self.confirmed.remove(&key);
            }
        }
        self.selected = selected;
        self.snapshot = Some(snapshot);
    }

    /// Whether `peer` confirmed holding exactly C's current `kind` tree on
    /// `connection`: the last exchange of it with the peer confirmed, and
    /// the tree has not moved since. Offering the peer that tree again
    /// would exchange nothing.
    pub(crate) fn holds(
        &self,
        connection: u64,
        peer: PeerId,
        collection: CollectionHandle,
        kind: WalkKind,
    ) -> bool {
        let Some(confirmed) = self
            .confirmed
            .get(&agreed_key(peer, collection.raw, kind))
            .filter(|confirmed| confirmed.connection == connection)
            .copied()
        else {
            return false;
        };
        self.exchangeable(collection, kind).is_some_and(|current| {
            Tree::pinned(kind, current.repair()).summary() == confirmed.summary
        })
    }

    fn local(&self, collection: CollectionHandle) -> Option<Arc<CollectionSnapshot>> {
        self.snapshot.as_ref()?.collection(collection)
    }

    /// C's serving snapshot, if its `kind` tree can be exchanged: a
    /// references tree only once the store published C's held set. Until
    /// then the set is unknown, and this side neither opens nor joins an
    /// exchange of it, so neither side computes a difference against an
    /// emptiness that only means "not counted yet".
    fn exchangeable(
        &self,
        collection: CollectionHandle,
        kind: WalkKind,
    ) -> Option<Arc<CollectionSnapshot>> {
        self.local(collection)
            .filter(|pinned| kind != WalkKind::References || pinned.held_known())
    }

    /// R's grants from the latest grant index, empty when R has no entry
    /// here, and whether the link to `peer` is peered for R.
    fn grant_pin(
        &self,
        connection: u64,
        peer: PeerId,
        resource: CollectionHandle,
    ) -> Option<(Pinned, bool)> {
        let grants = self
            .snapshot
            .as_ref()?
            .grants()
            .grants(resource)
            .unwrap_or_default();
        Some((
            Pinned::Grants(resource, grants),
            self.peered(connection, peer, resource),
        ))
    }

    /// The active peering for R with `peer` on `connection`, if any.
    fn row(
        &self,
        connection: u64,
        peer: PeerId,
        resource: CollectionHandle,
    ) -> Option<crate::health::PeeringHealth> {
        let mut row = None;
        self.health.update(|health| {
            row = health
                .peerings
                .iter()
                .find(|peering| {
                    peering.collection == resource
                        && peering.peer == peer
                        && peering.connection == connection
                        && peering.peered
                })
                .cloned();
        });
        row
    }

    /// Whether `connection` waits for its own peering with `peer` for C:
    /// the peer is peered for C on another connection and not yet on this
    /// one, as when a replacement opened and has not presented again. A
    /// data walk does not start there: it would neither inherit the other
    /// connection's decision nor fall back to the stored evidence, which
    /// the two sides may judge differently (one offering a one-way walk the
    /// other, admitting both directions, refuses). The schedule opens it
    /// again once this connection peers or the other closes.
    fn awaits_peering(&self, connection: u64, peer: PeerId, collection: CollectionHandle) -> bool {
        let (mut here, mut elsewhere) = (false, false);
        self.health.update(|health| {
            for peering in &health.peerings {
                if peering.collection == collection && peering.peer == peer && peering.peered {
                    if peering.connection == connection {
                        here = true;
                    } else {
                        elsewhere = true;
                    }
                }
            }
        });
        elsewhere && !here
    }

    /// Whether an active peering with `peer` for R exists on `connection`,
    /// and whether this side sends R on it. Merely asking does not count.
    fn peering(&self, connection: u64, peer: PeerId, resource: CollectionHandle) -> Option<bool> {
        self.row(connection, peer, resource)
            .map(|peering| peering.sends)
    }

    /// Whether an active peering with `peer` for R exists on `connection`:
    /// what a walk over R with it keeps widens to all of R's grants,
    /// whichever way R flows.
    fn peered(&self, connection: u64, peer: PeerId, resource: CollectionHandle) -> bool {
        self.peering(connection, peer, resource).is_some()
    }

    /// Whether `peer` takes part in R as this side sees it on `connection`:
    /// a root of R, a key named on a delegation-valid grant over R, or
    /// peered for R on that connection with this side sending R to it. A
    /// peer that may write R but not read it takes no part, and is sent none
    /// of R's grants.
    fn participates(&self, connection: u64, peer: PeerId, resource: CollectionHandle) -> bool {
        self.peering(connection, peer, resource) == Some(true)
            || self
                .snapshot
                .as_ref()
                .is_some_and(|snapshot| snapshot.grants().participates(resource, peer))
    }

    /// Whether this side takes part in R, as its pile's authority, or
    /// `connection` to `peer` is peered for R: a grant walk over any other R
    /// that the peer opens is charged to its budget of unknown resources.
    fn knows(&self, connection: u64, peer: PeerId, resource: CollectionHandle) -> bool {
        self.peered(connection, peer, resource)
            || self.snapshot.as_ref().is_some_and(|snapshot| {
                snapshot
                    .grants()
                    .participates(resource, snapshot.authority_handle())
            })
    }

    /// Whether this side sends C to `peer` on `connection`: that
    /// connection's active peering's directional flag, otherwise READ
    /// admission under the pinned evidence, with capability definitions read
    /// from `reader`. A peering on another connection to the same peer
    /// decides nothing here.
    fn sends(
        &self,
        connection: u64,
        peer: PeerId,
        pinned: &CollectionSnapshot,
        reader: &R,
    ) -> bool {
        let collection = pinned.repair().collection();
        match self.row(connection, peer, collection) {
            Some(peering) => peering.sends,
            None => matches!(
                crate::peering::admits(pinned, reader, peer, false, &[]),
                QuorumOutcome::Met
            ),
        }
    }

    /// Whether this side receives C from `peer` on `connection`, the mirror
    /// of [`Self::sends`]: that connection's active peering's effective
    /// receive direction, otherwise WRITE admission under the pinned
    /// evidence, with capability definitions read from `reader`.
    ///
    /// The peering's flags tell the peer what to send; they are not this
    /// side's protection. Where this side did not solicit C from `peer`, the
    /// walk checks WRITE again against the evidence it pins, with the proofs
    /// the peer presented on this connection, the same scope the peering
    /// decided on, so a peering whose flags went stale (a WRITE definition
    /// withdrawn, a revisit not yet run) receives nothing unsolicited.
    fn receives(
        &self,
        connection: u64,
        peer: PeerId,
        pinned: &CollectionSnapshot,
        reader: &R,
    ) -> bool {
        let collection = pinned.repair().collection();
        let writes = |presented: &[triblespace_core::capability::keyed::KeyedCapabilityProof]| {
            matches!(
                crate::peering::admits(pinned, reader, peer, true, presented),
                QuorumOutcome::Met
            )
        };
        match self.row(connection, peer, collection) {
            Some(peering) => peering.receives && (peering.solicited || writes(&peering.presented)),
            None => writes(&[]),
        }
    }
}

/// What an exchange does with a value, a missing leaf or a fetched blob
/// once it is checked.
pub(crate) enum Admit {
    /// Events for the landing task.
    Land(Vec<NetEvent>),
    /// Fetch a held reference by hash from the peer.
    Fetch(RawHash),
    /// A held reference that could not be fetched: the exchange does not
    /// confirm, and the blob stays in the next delta.
    Fail,
    /// A grant this side does not keep: accounted for, never agreed.
    Skip([u8; KEY_BYTES]),
    /// A kept grant whose resource descriptor is not resident here.
    Pending(crate::grants::Grant),
}

/// The value under a key of one kind's tree.
#[derive(Clone)]
pub(crate) enum Value {
    Commit(View<EncodedCommit>),
    Derive(View<EncodedDerive>),
    KeyedFoundation(triblespace_core::collection::KeyedFoundation),
    Proof(crate::grants::Grant),
    /// A held reference carries no value.
    Handle,
}

impl Value {
    /// Dispatch only a sealed trusted carrier; public structural views alone
    /// never enter foreign admission through this helper.
    pub(crate) fn from_record_view(record: &CollectionRecordView) -> Option<Self> {
        if let Some(view) = record.as_commit() { return Some(Self::Commit(view.clone())); }
        record.as_derive().map(|view| Self::Derive(view.clone()))
    }

    /// The value as it travels in a VALUE frame; a held reference does not.
    pub(crate) fn bytes(&self, collection: CollectionHandle) -> Option<Vec<u8>> {
        match self {
            Self::Commit(record) => {
                (record.collection() == collection).then(|| record.body_bytes().to_vec())
            }
            Self::Derive(record) => {
                (record.collection() == collection).then(|| record.body_bytes().to_vec())
            }
            Self::KeyedFoundation(claim) => {
                (claim.collection() == collection).then(|| claim.to_bytes().to_vec())
            }
            Self::Proof(proof) => Some(proof.as_bytes().to_vec()),
            Self::Handle => None,
        }
    }
}

/// Check the value under `key` of a `kind` exchange of C (design 2.5): the
/// value, and what to do with it. A record lands. Grants go through their
/// walk's gate ([`crate::grants::Gate`]) once [`decode_proof`] read them.
/// Held references carry no values.
pub(crate) fn admit_value(
    kind: WalkKind,
    collection: CollectionHandle,
    key: [u8; KEY_BYTES],
    bytes: &[u8],
) -> anyhow::Result<(Value, Admit)> {
    match kind {
        WalkKind::Commit | WalkKind::Derive => {
            let record = decode_record(collection, bytes)?;
            if !matches!((kind, record),
                (WalkKind::Commit, triblespace_core::collection::CollectionRecord::Commit(_)) |
                (WalkKind::Derive, triblespace_core::collection::CollectionRecord::Derive(_))) {
                bail!("record body belongs to another walk kind");
            }
            if record.fingerprint().raw() != key {
                bail!("a record under another record's key");
            }
            Ok((
                Value::from_record_view(&record.into()).expect("checked foundation kind"),
                Admit::Land(vec![NetEvent::CollectionRecord(record)]),
            ))
        }
        WalkKind::KeyedFoundation => {
            let claim = decode_keyed_foundation(collection, key, bytes)?;
            Ok((
                Value::KeyedFoundation(claim),
                Admit::Land(vec![NetEvent::KeyedFoundation(claim)]),
            ))
        }
        WalkKind::Authorization => bail!("grants are admitted by their walk's gate"),
        WalkKind::References => bail!("held references carry no values"),
    }
}

/// The keyed foundation a walk's VALUE carries under `key`, structurally: the
/// fixed length and tag, the walked collection, and a fingerprint of these
/// exact bytes equal to the key. Its signature and WRITE authority are not
/// checked here; admission decides those against the receiver's own store.
pub(crate) fn decode_keyed_foundation(
    collection: CollectionHandle,
    key: [u8; KEY_BYTES],
    bytes: &[u8],
) -> anyhow::Result<triblespace_core::collection::KeyedFoundation> {
    use triblespace_core::collection::{KEYED_FOUNDATION_BYTES_LEN, KeyedFoundation};
    let Ok(bytes) = <&[u8; KEYED_FOUNDATION_BYTES_LEN]>::try_from(bytes) else {
        bail!("a keyed foundation of {} bytes", bytes.len());
    };
    let claim = KeyedFoundation::from_bytes_trusted(bytes)?;
    if claim.collection() != collection {
        bail!("a keyed foundation of another collection");
    }
    if claim.fingerprint().raw() != key {
        bail!("a keyed foundation under another record's key");
    }
    Ok(claim)
}

/// The proof a grant walk's VALUE carries under `key`: bytes that are no
/// proof, or a proof under another proof's id, violate the walk.
pub(crate) fn decode_proof(
    key: [u8; KEY_BYTES],
    bytes: &[u8],
) -> anyhow::Result<crate::grants::Grant> {
    let proof = crate::grants::Grant::decode(bytes)?;
    if proof.id().raw != key {
        bail!("a proof under another proof's key");
    }
    Ok(proof)
}

/// What a leaf of a `kind` exchange of C that the local store lacks needs. A
/// held reference joins the held set as it is when the blob is resident, and
/// is fetched by hash otherwise; `None` is a value to request from the peer.
pub(crate) fn admit_missing<R: BlobStoreGet>(
    kind: WalkKind,
    collection: CollectionHandle,
    key: [u8; KEY_BYTES],
    snapshot: Option<&StoreSnapshot<R>>,
) -> Option<Admit> {
    if kind != WalkKind::References {
        return None;
    }
    let held = NetEvent::Held {
        collection,
        handle: key,
    };
    Some(
        if snapshot.is_some_and(|snapshot| snapshot.get_blob(&key).is_some()) {
            Admit::Land(vec![held])
        } else {
            Admit::Fetch(key)
        },
    )
}

/// What a blob fetch of an exchange of C brought back. A fetched held
/// reference lands, noted held in C; one that could not be fetched fails.
pub(crate) fn admit_fetched(
    collection: CollectionHandle,
    handle: RawHash,
    blob: Option<Blob<UnknownBlob>>,
) -> Admit {
    match blob {
        Some(blob) => Admit::Land(vec![
            NetEvent::Blob(blob),
            NetEvent::Held { collection, handle },
        ]),
        None => Admit::Fail,
    }
}

/// The fixed key prefix each kind's PATCH puts before the walked key.
pub(crate) fn base(kind: WalkKind, collection: CollectionHandle) -> Vec<u8> {
    match kind {
        WalkKind::Authorization => collection.raw.to_vec(),
        WalkKind::Commit | WalkKind::Derive | WalkKind::KeyedFoundation | WalkKind::References => {
            Vec::new()
        }
    }
}

pub(crate) fn summary(kind: WalkKind, overlay: &CollectionRepairOverlay) -> PatchSummary {
    match kind {
        WalkKind::Commit => PatchSummary::from_patch(overlay.records().commits()),
        WalkKind::Derive => PatchSummary::from_patch(overlay.records().derives()),
        WalkKind::KeyedFoundation => PatchSummary::from_patch(overlay.records().keyed()),
        WalkKind::Authorization => unreachable!("grants are pinned from the grant index"),
        WalkKind::References => PatchSummary::from_patch(overlay.blob_inventory()),
    }
}

/// The summary of the subtree at `prefix` of a kind's PATCH, relative to its
/// base, if present: what a subtree held here is compared with.
#[cfg(test)]
pub(crate) fn local_summary(
    kind: WalkKind,
    overlay: &CollectionRepairOverlay,
    prefix: &[u8],
) -> Option<PatchSummary> {
    match kind {
        WalkKind::Commit => node_summary(overlay.records().commits(), prefix),
        WalkKind::Derive => node_summary(overlay.records().derives(), prefix),
        WalkKind::KeyedFoundation => node_summary(overlay.records().keyed(), prefix),
        WalkKind::Authorization => unreachable!("grants are pinned from the grant index"),
        WalkKind::References => node_summary(overlay.blob_inventory(), prefix),
    }
}

/// The summary of the node at `prefix` of a canonical PATCH, if present.
pub(crate) fn node_summary<const KEY_LEN: usize, V>(
    patch: &PATCH<KEY_LEN, IdentitySchema, V, Blake3Merkle>,
    prefix: &[u8],
) -> Option<PatchSummary> {
    patch.merkle_node(prefix).map(|node| {
        PatchSummary::new(Some(node.digest()), node.leaf_count()).expect("a PATCH node is nonempty")
    })
}

/// The node at `prefix` of a kind's PATCH, relative to its base, if present.
#[cfg(test)]
pub(crate) fn node(
    kind: WalkKind,
    overlay: &CollectionRepairOverlay,
    prefix: &[u8],
) -> Option<PatchNode<()>> {
    let found = match kind {
        WalkKind::Commit => {
            patch_node_response(overlay.records().commits(), &[], prefix, |_, _| Ok(()))
        }
        WalkKind::Derive => {
            patch_node_response(overlay.records().derives(), &[], prefix, |_, _| Ok(()))
        }
        WalkKind::KeyedFoundation => {
            patch_node_response(overlay.records().keyed(), &[], prefix, |_, _| Ok(()))
        }
        WalkKind::Authorization => unreachable!("grants are pinned from the grant index"),
        WalkKind::References => {
            patch_node_response(overlay.blob_inventory(), &[], prefix, |_, _| Ok(()))
        }
    };
    match found {
        Ok(PatchNodeResponse::Found(node)) => Some(node),
        _ => None,
    }
}

/// The value under `key` of a kind's PATCH, if present.
pub(crate) fn value(
    kind: WalkKind,
    overlay: &CollectionRepairOverlay,
    key: [u8; KEY_BYTES],
) -> Option<Value> {
    match kind {
        WalkKind::Commit => overlay
            .records()
            .commits()
            .get(&key)
            .cloned()
            .map(Value::Commit),
        WalkKind::Derive => overlay
            .records()
            .derives()
            .get(&key)
            .cloned()
            .map(Value::Derive),
        WalkKind::KeyedFoundation => overlay
            .records()
            .keyed()
            .get(&key)
            .copied()
            .map(Value::KeyedFoundation),
        WalkKind::Authorization => unreachable!("grants are pinned from the grant index"),
        WalkKind::References => overlay
            .blob_inventory()
            .get(&key)
            .is_some()
            .then_some(Value::Handle),
    }
}

/// Starts exchanges through the walks task, and hands it the `walk/1`
/// streams peers open.
#[derive(Clone)]
pub(crate) struct WalksHandle(pub(crate) mpsc::UnboundedSender<Command>);

impl WalksHandle {
    /// Open an exchange of C's `kind` tree with `peer`, on the current
    /// connection to it: a peer with none, a collection this side neither
    /// sends the peer nor receives from it, and an exchange of this kind
    /// with it already running each start nothing.
    pub(crate) fn open(&self, peer: PeerId, collection: CollectionHandle, kind: WalkKind) {
        let _ = self.0.send(Command::Open {
            peer,
            collection,
            kind,
        });
    }

    /// Offer `peer` a change of C's `kind` tree: open an exchange of it,
    /// unless the peer already confirmed holding exactly the current tree
    /// on its current connection.
    pub(crate) fn offer(&self, peer: PeerId, collection: CollectionHandle, kind: WalkKind) {
        let _ = self.0.send(Command::Offer {
            peer,
            collection,
            kind,
        });
    }

    /// This connection closed; a replacement may already carry walks.
    pub(crate) fn closed(&self, link: Link) {
        let _ = self.0.send(Command::Closed { link });
    }

    /// A `walk/1` stream `peer` opened for C's `kind` tree, after its tag
    /// and Open frame were read. The stream is refused unless this side
    /// sends C to the peer or receives C from it, and reset when the walks
    /// task is gone.
    pub(crate) fn incoming(
        &self,
        link: Link,
        collection: CollectionHandle,
        kind: WalkKind,
        algorithm: crate::walk_stream::Algorithm,
        offer: Option<crate::walk_stream::OfferRole>,
        send: Box<dyn SendStream>,
        recv: Box<dyn RecvStream>,
    ) {
        let incoming = Command::Incoming {
            link,
            collection,
            kind,
            algorithm,
            offer,
            send,
            recv,
        };
        if let Err(mpsc::error::SendError(Command::Incoming {
            mut send, mut recv, ..
        })) = self.0.send(incoming)
        {
            send.reset(RESET_WALK_FAILED);
            recv.stop(RESET_WALK_FAILED);
        }
    }
}

pub(crate) enum Command {
    Open {
        peer: PeerId,
        collection: CollectionHandle,
        kind: WalkKind,
    },
    /// [`WalksHandle::offer`].
    Offer {
        peer: PeerId,
        collection: CollectionHandle,
        kind: WalkKind,
    },
    /// One connection closed, possibly after its replacement started walks.
    Closed { link: Link },
    /// A `walk/1` stream `peer` opened on its connection, after its tag and
    /// Open frame: an exchange of C's tree of `kind`, read from `recv` and
    /// written on `send`.
    Incoming {
        link: Link,
        collection: CollectionHandle,
        kind: WalkKind,
        algorithm: crate::walk_stream::Algorithm,
        offer: Option<crate::walk_stream::OfferRole>,
        send: Box<dyn SendStream>,
        recv: Box<dyn RecvStream>,
    },
    /// An exchange's stream ended. `duplicate` says the peer reset it for
    /// the stream it opened at the same time, which neither side counts.
    Ended {
        id: u64,
        peer: PeerId,
        collection: CollectionHandle,
        kind: WalkKind,
        ended: Ended,
        duplicate: bool,
    },
}

/// Run one node's walks: its landing task, and a task that opens exchanges,
/// joins the exchanges its peers open and follows `snapshots`. Returns what
/// opens exchanges, where receives are reported for the scheduler, and
/// where grant walks report to the grant exchange.
pub(crate) fn spawn<T: Transport, S: Service, R>(
    connections: ConnectionTable<T, S>,
    snapshots: watch::Receiver<Option<StoreSnapshot<R>>>,
    walks: Walks<R>,
    lander: LandSlot,
) -> (
    WalksHandle,
    mpsc::UnboundedReceiver<Event>,
    mpsc::UnboundedReceiver<GrantEvent>,
)
where
    R: BlobStoreGet + Clone + Send + Sync + 'static,
{
    let (commands, commanded) = mpsc::unbounded_channel();
    let (landing, items) = mpsc::unbounded_channel();
    let (acks, landed) = mpsc::unbounded_channel();
    let (events, heard) = mpsc::unbounded_channel();
    let (grants, walked) = mpsc::unbounded_channel();
    tokio::spawn(crate::landing::run(lander, items, acks));
    // The connections hand the walk/1 streams peers open to this task.
    connections.walks(WalksHandle(commands.clone()));
    let task = Task {
        connections,
        snapshots: snapshots.clone(),
        walks,
        commands: WalksHandle(commands.clone()),
        landing,
        events,
        grants,
        grant_queue: GrantQueue::default(),
        unknown_joins: PATCH::new(),
        running: HashMap::new(),
        next_id: 0,
    };
    tokio::spawn(task.run(snapshots, commanded, landed));
    (WalksHandle(commands), heard, walked)
}

struct Task<T: Transport, S, R> {
    connections: ConnectionTable<T, S>,
    snapshots: watch::Receiver<Option<StoreSnapshot<R>>>,
    walks: Walks<R>,
    /// Where exchanges report back.
    commands: WalksHandle,
    /// Values for the landing task, by exchange.
    landing: mpsc::UnboundedSender<(u64, Vec<NetEvent>)>,
    events: mpsc::UnboundedSender<Event>,
    /// What grant walks report to the grant exchange.
    grants: mpsc::UnboundedSender<GrantEvent>,
    /// Grant walks waiting for one of their peer's running ones to end.
    grant_queue: GrantQueue,
    /// Peer | R of every resource this side took no part in that a peer
    /// opened a grant walk over here, charged to the peer's budget of
    /// [`crate::grants::MAX_UNKNOWN_RESOURCES_PER_LINK`] and forgotten when
    /// its connection closes.
    unknown_joins: PATCH<64, IdentitySchema, ()>,
    /// Exchanges running, by peer, collection and kind.
    running: HashMap<Key, Running>,
    next_id: u64,
}

/// Grant walks a peer's running ones hold back, in the order asked, at most
/// [`MAX_QUEUED_GRANT_WALKS_PER_PEER`] per peer, each once.
#[derive(Default)]
struct GrantQueue {
    /// Peer | arrival sequence | resource.
    waiting: PATCH<72, IdentitySchema, ()>,
    next: u64,
}

impl GrantQueue {
    fn queued(&self, peer: PeerId) -> impl Iterator<Item = &[u8; 72]> + '_ {
        self.waiting.iter_ordered().filter(move |key| key[..32] == peer)
    }

    /// Queue a walk with `peer` over R; whether it waits now.
    fn push(&mut self, peer: PeerId, resource: CollectionHandle) -> bool {
        if self.queued(peer).any(|key| key[40..] == resource.raw) {
            return true;
        }
        if self.queued(peer).count() >= MAX_QUEUED_GRANT_WALKS_PER_PEER {
            return false;
        }
        let mut key = [0; 72];
        key[..32].copy_from_slice(&peer);
        key[32..40].copy_from_slice(&self.next.to_be_bytes());
        key[40..].copy_from_slice(&resource.raw);
        self.next += 1;
        self.waiting.insert(&Entry::new(&key));
        true
    }

    /// The walk with `peer` that waited longest.
    fn pop(&mut self, peer: PeerId) -> Option<CollectionHandle> {
        let key = *self.queued(peer).next()?;
        self.waiting.remove(&key);
        Some(CollectionHandle::new(key[40..].try_into().unwrap()))
    }

    fn forget(&mut self, peer: PeerId) {
        let keys: Vec<[u8; 72]> = self.queued(peer).copied().collect();
        for key in keys {
            self.waiting.remove(&key);
        }
    }
}

/// A running exchange's driver, as the task reaches it.
struct Running {
    id: u64,
    /// The connection actually carrying this driver, in either direction.
    connection: u64,
    /// This side opened its stream.
    opened: bool,
    /// Its landing acknowledgements.
    acks: mpsc::UnboundedSender<(u64, u64)>,
    /// Dropped to replace it: the driver resets the stream.
    _replace: oneshot::Sender<()>,
}

impl<T: Transport, S: Service, R> Task<T, S, R>
where
    R: BlobStoreGet + Clone + Send + Sync + 'static,
{
    async fn run(
        mut self,
        mut snapshots: watch::Receiver<Option<StoreSnapshot<R>>>,
        mut commands: mpsc::UnboundedReceiver<Command>,
        mut landed: mpsc::UnboundedReceiver<Landed<u64>>,
    ) {
        if let Some(snapshot) = snapshots.borrow_and_update().clone() {
            self.observe(snapshot);
        }
        loop {
            tokio::select! {
                changed = snapshots.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    if let Some(snapshot) = snapshots.borrow_and_update().clone() {
                        self.observe(snapshot);
                    }
                }
                Some(command) = commands.recv() => {
                    // A command may win select while a newer publication
                    // is pending. Pin the latest observed store for Open /
                    // Incoming and use it when deciding whether to repush.
                    if snapshots.has_changed().unwrap_or(false)
                        && let Some(snapshot) = snapshots.borrow_and_update().clone()
                    {
                        self.observe(snapshot);
                    }
                    self.command(command);
                },
                Some(ack) = landed.recv() => {
                    if let Some(running) = self.running.values().find(|running| running.id == ack.key) {
                        let _ = running.acks.send((ack.landed, ack.failed));
                    }
                }
                else => return,
            }
        }
    }

    fn observe(&mut self, snapshot: StoreSnapshot<R>) {
        self.walks.observe(snapshot);
        // Dropping the replacement sender retires drivers admitted under
        // a selection that no longer exists. Their queued ends are stale.
        // Grant walks are not bound to a selection.
        self.running.retain(|(_, collection, kind), _| {
            *kind == WalkKind::Authorization || self.walks.selected.get(collection).is_some()
        });
    }

    fn command(&mut self, command: Command) {
        match command {
            Command::Open {
                peer,
                collection,
                kind,
            } => self.open(peer, collection, kind),
            Command::Offer {
                peer,
                collection,
                kind,
            } => {
                let held = self.connections.current(peer).is_some_and(|connection| {
                    self.walks
                        .holds(connection.link().id(), peer, collection, kind)
                });
                if !held {
                    self.open(peer, collection, kind);
                }
            }
            Command::Closed { link } => {
                let peer = link.peer();
                self.running.retain(|(other, _, _), running| {
                    *other != peer || running.connection != link.id()
                });
                self.walks.closed(peer, link.id());
                // The notification may have waited in the queue while the
                // replacement registered walks and accumulated peer state.
                if self.connections.current(peer).is_some() {
                    return;
                }
                self.grant_queue.forget(peer);
                let charged: Vec<[u8; 64]> = self
                    .unknown_joins
                    .iter()
                    .filter(|key| key[..32] == peer)
                    .copied()
                    .collect();
                for key in charged {
                    self.unknown_joins.remove(&key);
                }
                self.walks.disconnected(peer);
            }
            Command::Incoming {
                link,
                collection,
                kind,
                algorithm,
                offer,
                send,
                recv,
            } => self.incoming(link, collection, kind, algorithm, offer, send, recv),
            Command::Ended {
                id,
                peer,
                collection,
                kind,
                ended,
                duplicate,
            } => {
                let key = (peer, collection.raw, kind);
                let connection = self
                    .running
                    .get(&key)
                    .filter(|running| running.id == id)
                    .map(|running| running.connection);
                let current = connection.is_some();
                if current {
                    self.running.remove(&key);
                }
                if kind == WalkKind::Authorization {
                    let outcome = if !current || duplicate {
                        GrantOutcome::Replaced
                    } else if let Some(agreed) = &ended.agreed {
                        GrantOutcome::Confirmed {
                            agreed: agreed.summary(),
                        }
                    } else if ended.refused {
                        GrantOutcome::Refused
                    } else {
                        GrantOutcome::Unconfirmed(ended.failure)
                    };
                    self.grant_end(peer, collection, outcome, ended.skipped);
                    self.start_queued(peer);
                }
                if ended.receives {
                    let _ = self.events.send(Event::Received {
                        collection,
                        kind,
                        landed: current && !duplicate && ended.landed,
                    });
                }
                // A replaced exchange, or one the peer reset for the stream
                // it opened at the same time, settles nothing.
                if !current || duplicate {
                    return;
                }
                // A confirmed exchange of a tree that moved meanwhile is
                // followed at once; a failed one waits for the timer.
                let now = crate::clock::mono_now();
                if self.walks.ended(connection.unwrap(), peer, collection, kind, ended, now) {
                    self.open(peer, collection, kind);
                }
            }
        }
    }

    /// Open an exchange of C's `kind` tree with `peer` on the current
    /// connection to it, if there is one, the walks start the exchange and
    /// none runs.
    fn open(&mut self, peer: PeerId, collection: CollectionHandle, kind: WalkKind) {
        let key = (peer, collection.raw, kind);
        let grant = kind == WalkKind::Authorization;
        let not_started = |task: &Self, why| {
            if grant {
                task.grant_end(peer, collection, GrantOutcome::NotStarted(why), 0);
            }
        };
        if self.running.contains_key(&key) {
            return not_started(self, NotStarted::AlreadyRunning);
        }
        let Some(connection) = self.connections.current(peer) else {
            return not_started(self, NotStarted::NoConnection);
        };
        if grant && self.grant_walks(peer) >= MAX_GRANT_WALKS_PER_PEER {
            let why = if self.grant_queue.push(peer, collection) {
                NotStarted::Queued
            } else {
                NotStarted::StartDeclined
            };
            return not_started(self, why);
        }
        let Some(exchange) = self.walks.start(connection.link().id(), peer, collection, kind) else {
            return not_started(self, NotStarted::StartDeclined);
        };
        let (mut driver, acked, replaced) = self.register(key, connection.link().id(), true, &exchange);
        tokio::spawn(async move {
            let (ended, duplicate) = match open_walk(
                &connection,
                collection,
                kind,
                exchange.algorithm(),
                exchange.offer_role(),
            )
            .await
            {
                Ok((send, recv)) => {
                    drive(
                        &driver,
                        exchange,
                        Box::new(send),
                        Box::new(recv),
                        acked,
                        replaced,
                    )
                    .await
                }
                Err(_) => (exchange.end(), false),
            };
            driver.ended(ended, duplicate);
        });
    }

    /// Tell the grant exchange how a grant walk with `peer` over R ended.
    fn grant_end(
        &self,
        peer: PeerId,
        resource: CollectionHandle,
        outcome: GrantOutcome,
        skipped: u64,
    ) {
        let _ = self.grants.send(GrantEvent::Ended(GrantWalkEnd {
            peer,
            resource,
            outcome,
            skipped,
        }));
    }

    /// Grant walks with `peer` running now, either side's.
    fn grant_walks(&self, peer: PeerId) -> usize {
        self.running
            .keys()
            .filter(|(other, _, kind)| *other == peer && *kind == WalkKind::Authorization)
            .count()
    }

    /// Start the grant walks with `peer` that waited, as slots free.
    fn start_queued(&mut self, peer: PeerId) {
        while self.grant_walks(peer) < MAX_GRANT_WALKS_PER_PEER {
            let Some(resource) = self.grant_queue.pop(peer) else {
                return;
            };
            self.open(peer, resource, WalkKind::Authorization);
        }
    }

    /// Join the exchange `peer` opened for C's `kind` tree: refused unless
    /// this side sends C to the peer or receives C from it. It replaces the
    /// exchange running for the same key, if any: an earlier stream of the
    /// peer's, or this side's own, which the peer, holding the smaller id,
    /// resets; when this side holds the smaller id its own stream survives
    /// and the peer's is reset instead.
    fn incoming(
        &mut self,
        link: Link,
        collection: CollectionHandle,
        kind: WalkKind,
        algorithm: crate::walk_stream::Algorithm,
        offer: Option<crate::walk_stream::OfferRole>,
        mut send: Box<dyn SendStream>,
        mut recv: Box<dyn RecvStream>,
    ) {
        // An incoming stream may have waited behind its connection's close.
        // Do not register it after that close already cancelled its siblings.
        if link.closed() {
            send.reset(RESET_WALK_FAILED);
            recv.stop(RESET_WALK_FAILED);
            return;
        }
        let peer = link.peer();
        let key = (peer, collection.raw, kind);
        if self.running.get(&key).is_some_and(|running| running.opened)
            && self.connections.transport().local_id() < peer
        {
            send.reset(RESET_WALK_DUPLICATE);
            recv.stop(RESET_WALK_DUPLICATE);
            return;
        }
        if kind == WalkKind::Authorization && !self.joins(link.id(), peer, collection) {
            send.reset(RESET_WALK_REFUSED);
            recv.stop(RESET_WALK_REFUSED);
            return;
        }
        let Some(exchange) = self
            .walks
            .start_incoming(link.id(), peer, collection, kind, algorithm, offer)
        else {
            send.reset(RESET_WALK_REFUSED);
            recv.stop(RESET_WALK_REFUSED);
            return;
        };
        let (mut driver, acked, replaced) = self.register(key, link.id(), false, &exchange);
        tokio::spawn(async move {
            let (ended, duplicate) = drive(&driver, exchange, send, recv, acked, replaced).await;
            driver.ended(ended, duplicate);
        });
    }

    /// Whether a grant walk `peer` opened over R may run here: at most
    /// [`MAX_JOINED_GRANT_WALKS_PER_PEER`] of the peer's run at once, and an
    /// R this side takes no part in, on a link not peered for it, is charged
    /// to the peer's budget of [`MAX_UNKNOWN_RESOURCES_PER_LINK`] such
    /// resources, the same bound a listing of them meets. One that replaces a
    /// running walk takes its place.
    fn joins(&mut self, connection: u64, peer: PeerId, resource: CollectionHandle) -> bool {
        let joined = self
            .running
            .iter()
            .filter(|((other, raw, kind), running)| {
                *other == peer
                    && *kind == WalkKind::Authorization
                    && !running.opened
                    && *raw != resource.raw
            })
            .count();
        if joined >= MAX_JOINED_GRANT_WALKS_PER_PEER {
            return false;
        }
        if self.walks.knows(connection, peer, resource) {
            return true;
        }
        let mut key = [0; 64];
        key[..32].copy_from_slice(&peer);
        key[32..].copy_from_slice(&resource.raw);
        if self.unknown_joins.get(&key).is_some() {
            return true;
        }
        let mut charged = 0;
        self.unknown_joins.infixes(&peer, |_: &[u8; 32]| charged += 1);
        if charged >= MAX_UNKNOWN_RESOURCES_PER_LINK {
            return false;
        }
        self.unknown_joins.insert(&Entry::new(&key));
        true
    }

    /// Register an exchange under `key`, replacing one running there, and
    /// tell the scheduler when it receives: its driver, its landing
    /// acknowledgements and what replaces it.
    fn register(
        &mut self,
        key: Key,
        connection: u64,
        opened: bool,
        exchange: &Exchange<R>,
    ) -> (
        Driver<T, S, R>,
        mpsc::UnboundedReceiver<(u64, u64)>,
        oneshot::Receiver<()>,
    ) {
        let id = self.next_id;
        self.next_id += 1;
        let (acks, acked) = mpsc::unbounded_channel();
        let (replace, replaced) = oneshot::channel();
        self.running.insert(
            key,
            Running {
                id,
                connection,
                opened,
                acks,
                _replace: replace,
            },
        );
        let (peer, collection, kind) = (key.0, CollectionHandle::new(key.1), key.2);
        if exchange.receives() {
            let _ = self.events.send(Event::Receiving { collection, kind });
        }
        let driver = Driver {
            connections: self.connections.clone(),
            snapshots: self.snapshots.clone(),
            landing: self.landing.clone(),
            grants: self.grants.clone(),
            commands: self.commands.0.clone(),
            id,
            peer,
            collection,
            kind,
            lost: Some(exchange.lost()),
        };
        (driver, acked, replaced)
    }
}

/// Fetch the held reference `handle` from `peer`, which may be any blob. The
/// fetch ends after [`WALK_DEADLINE`] without progress, between any two
/// chunks, never for its size, so a blob of any size lands at a steady rate;
/// the wait for an opener permit before it is not timed.
///
/// A byte that arrives is noted in `arrived`. So is the connection's line until
/// the fetch has its stream: permits go in order, and the requests ahead move
/// it as bytes arrive for them.
async fn fetch_blob<T: Transport, S: Service>(
    connections: ConnectionTable<T, S>,
    peer: PeerId,
    handle: RawHash,
    arrived: Arc<AtomicBool>,
) -> Option<Blob<UnknownBlob>> {
    let connection = connections.current(peer)?;
    let local = connections.transport().local_id();
    let provider = connection.remote_id();
    let mut opening = std::pin::pin!(connection.open_bi());
    let mut line = connection.line();
    let (send, recv) = loop {
        tokio::select! {
            opened = &mut opening => break opened.ok()?,
            () = tokio::time::sleep(PROGRESS_TICK / 2) => {
                let now = connection.line();
                if std::mem::replace(&mut line, now) != now {
                    arrived.store(true, Ordering::Relaxed);
                }
            }
        }
    };
    let mut send = Progress::new(send, WALK_DEADLINE);
    send_u8(&mut send, TAG_BLOB).await.ok()?;
    let mut recv = Noted(Progress::new(recv, WALK_DEADLINE), arrived);
    fetch_get_blob_stream_with_limit(
        &mut send,
        &mut recv,
        local,
        provider,
        &handle,
        MAX_EXACT_BLOB_BYTES,
    )
        .await
        .ok()
        .flatten()
}

/// Stream IO under a deadline on byte progress: a read, write or shutdown that
/// moves no byte for `idle` fails, and every byte moved starts the wait again.
struct Progress<R> {
    inner: R,
    idle: Duration,
    deadline: Pin<Box<tokio::time::Sleep>>,
}

impl<R> Progress<R> {
    fn new(inner: R, idle: Duration) -> Self {
        Self {
            inner,
            idle,
            deadline: Box::pin(tokio::time::sleep(idle)),
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Progress<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) if buf.filled().len() != before => {
                let next = tokio::time::Instant::now() + this.idle;
                this.deadline.as_mut().reset(next);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(ready) => Poll::Ready(ready),
            Poll::Pending => match this.deadline.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "no progress within the walk deadline",
                ))),
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Progress<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_write(cx, bytes) {
            Poll::Ready(Ok(n)) if n > 0 => {
                this.deadline
                    .as_mut()
                    .reset(tokio::time::Instant::now() + this.idle);
                Poll::Ready(Ok(n))
            }
            Poll::Ready(result) => Poll::Ready(result),
            Poll::Pending => match this.deadline.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "no write progress within the walk deadline",
                ))),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
            Poll::Pending => this.deadline.as_mut().poll(cx).map(|()| {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "no finish within the walk deadline",
                ))
            }),
            ready => ready,
        }
    }
}

/// A stream half that notes every byte it moves.
struct Noted<R>(R, Arc<AtomicBool>);

impl<R: AsyncRead + Unpin> AsyncRead for Noted<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.0).poll_read(cx, buf);
        if buf.filled().len() != before {
            self.1.store(true, Ordering::Relaxed);
        }
        polled
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Noted<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.0).poll_write(cx, bytes);
        if matches!(polled, Poll::Ready(Ok(n)) if n > 0) {
            self.1.store(true, Ordering::Relaxed);
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// What one exchange's driver holds of the task.
struct Driver<T: Transport, S, R> {
    connections: ConnectionTable<T, S>,
    snapshots: watch::Receiver<Option<StoreSnapshot<R>>>,
    landing: mpsc::UnboundedSender<(u64, Vec<NetEvent>)>,
    /// Where a kept grant that cannot land yet goes.
    grants: mpsc::UnboundedSender<GrantEvent>,
    commands: mpsc::UnboundedSender<Command>,
    id: u64,
    peer: PeerId,
    collection: CollectionHandle,
    kind: WalkKind,
    /// What the task hears if the driver is dropped without its exchange's end,
    /// as by a panic.
    lost: Option<Ended>,
}

impl<T: Transport, S, R> Drop for Driver<T, S, R> {
    fn drop(&mut self) {
        if let Some(lost) = self.lost.take() {
            self.ended(lost, false);
        }
    }
}

impl<T: Transport, S, R> Driver<T, S, R> {
    fn ended(&mut self, ended: Ended, duplicate: bool) {
        self.lost = None;
        let _ = self.commands.send(Command::Ended {
            id: self.id,
            peer: self.peer,
            collection: self.collection,
            kind: self.kind,
            ended,
            duplicate,
        });
    }
}

/// A blob fetch's result, as a driver hears it.
type Fetched = (RawHash, Option<Blob<UnknownBlob>>);

/// Whether an exchange moves, as its driver sees it: a byte of its stream that
/// crossed either way, a value that landed, a byte of a blob that arrived, or
/// the line a fetch waits in. Work that is only under way is no movement, nor
/// is a PROGRESS of this side.
struct Movement {
    tick: tokio::time::Interval,
    /// Something moved since the last tick.
    moved: bool,
    /// A byte crossed the stream since the last tick.
    crossed: Arc<AtomicBool>,
    /// What this side received moved on since it last told the peer.
    advanced: bool,
    /// A blob this exchange fetches moved on since the last tick.
    arrived: Arc<AtomicBool>,
    /// Ticks in a row in which nothing moved.
    quiet: u8,
}

impl Movement {
    fn new() -> Self {
        let first = tokio::time::Instant::now() + PROGRESS_TICK;
        let mut tick = tokio::time::interval_at(first, PROGRESS_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Self {
            tick,
            moved: false,
            crossed: Arc::default(),
            advanced: false,
            arrived: Arc::default(),
            quiet: 0,
        }
    }

    /// At a tick: whether to tell the peer, or `None` to end the exchange.
    fn judge(&mut self) -> Option<bool> {
        self.advanced |= self.arrived.swap(false, Ordering::Relaxed);
        let crossed = self.crossed.swap(false, Ordering::Relaxed);
        let moved = std::mem::take(&mut self.moved) || crossed || self.advanced;
        self.quiet = if moved { 0 } else { self.quiet + 1 };
        (self.quiet < QUIET_TICKS).then(|| std::mem::take(&mut self.advanced))
    }
}

/// Drive one exchange on its stream, after the tag and Open: write the
/// frames of this side's delta as the stream takes them, interleaved with
/// its answers, feed the peer's frames while the exchange wants them and
/// what landing and blob fetches report, and end the stream as the exchange
/// did: finished once confirmed, reset otherwise. An exchange in which nothing
/// moved for [`QUIET_TICKS`] ticks ([`Movement`]) is reset too, whatever it
/// waits for. Its blob fetches end with it. Returns the
/// exchange as it ended, and whether the peer reset the stream for the one
/// it opened at the same time.
async fn drive<T: Transport, S: Service, R>(
    driver: &Driver<T, S, R>,
    mut exchange: Exchange<R>,
    send: Box<dyn SendStream>,
    recv: Box<dyn RecvStream>,
    mut acked: mpsc::UnboundedReceiver<(u64, u64)>,
    mut replaced: oneshot::Receiver<()>,
) -> (Ended, bool)
where
    R: BlobStoreGet + Clone + Send + Sync + 'static,
{
    if exchange.algorithm() == crate::walk_stream::Algorithm::CachedRiblt {
        return cached::drive(driver, exchange, send, recv, acked, replaced).await;
    }
    let mut movement = Movement::new();
    let (frames, mut framed) = mpsc::channel(1);
    let reader = tokio::spawn(read_stream(Noted(recv, movement.crossed.clone()), frames));
    let (outgoing, written) = mpsc::channel(1);
    let (reset, resetting) = oneshot::channel();
    let (write_failed, mut writer_failed) = oneshot::channel();
    let (progress, mut progressed) = watch::channel(Written::default());
    let mut writer = tokio::spawn(write_stream_progress(
        send,
        written,
        resetting,
        write_failed,
        Some(progress),
        movement.crossed.clone(),
    ));
    let mut fetches = JoinSet::<Fetched>::new();
    let mut outbox = VecDeque::new();
    // ROOT first, whatever arrives meanwhile.
    let mut pending = exchange.next_delta();
    let mut deferred_delta = None;
    let mut duplicate = false;
    let mut refused = false;
    let failed = 'drive: loop {
        match exchange.outcome() {
            Some(Outcome::Confirmed) => break false,
            Some(Outcome::Failed(failure)) => {
                info!(
                    ?failure,
                    peer = %hex::encode(&driver.peer[..8]),
                    collection = %hex::encode(&driver.collection.raw[..8]),
                    kind = ?driver.kind,
                    "walk/1 exchange failed"
                );
                break true;
            }
            None => {}
        }
        // Answers first, then the delta, one frame ahead of the writer: the
        // stream's credit is the delta's only pace.
        if pending
            .as_ref()
            .is_some_and(|frame| !exchange.keep_pending(frame))
        {
            pending = None;
        }
        if exchange.discovery_stopped() {
            if matches!(pending, Some(Frame::RibltCells { .. })) {
                pending = None;
            }
            deferred_delta = None;
        }
        // An eager body supersedes a not-yet-queued cell; prepared capacity is
        // irrelevant to this one-frame lookahead. Never split an in-flight write.
        if matches!(pending, Some(Frame::RibltCells { .. })) {
            if let Some(body) = outbox.pop_front().or_else(|| exchange.next_body()) {
                deferred_delta = pending.replace(body);
            }
        }
        if pending.is_none() {
            pending = outbox
                .pop_front()
                .or_else(|| exchange.next_body())
                .or_else(|| deferred_delta.take())
                .or_else(|| exchange.next_delta());
        }
        if exchange.outcome().is_some() {
            continue;
        }
        let outs = tokio::select! {
            permit = outgoing.reserve(), if pending.is_some() => match permit {
                // Its bytes are the movement.
                Ok(permit) => {
                    permit.send(pending.take().expect("a frame is pending"));
                    continue;
                }
                Err(_) => break 'drive true,
            },
            frame = framed.recv(), if exchange.want_read() => match frame {
                Some(Ok(frame)) => {
                    // Clone out and let the watch guard drop before the
                    // frame is handled: held across a long on_frame, it made
                    // the next publish wait, and every reader queued behind
                    // that writer blocked its worker thread.
                    let snapshot = driver.snapshots.borrow().clone();
                    exchange.on_frame(frame, snapshot)
                }
                Some(Err(code)) => {
                    duplicate = code == Some(RESET_WALK_DUPLICATE);
                    refused = code == Some(RESET_WALK_REFUSED);
                    break 'drive true;
                }
                None => break 'drive true,
            },
            Some((landed, failed)) = acked.recv() => {
                movement.advanced = true;
                exchange.on_landed_ack(landed, failed)
            }
            Some(fetched) = fetches.join_next() => match fetched {
                Ok((handle, blob)) => {
                    movement.advanced |= blob.is_some();
                    exchange.on_fetched(handle, blob)
                }
                Err(_) => break 'drive true,
            },
            changed = progressed.changed() => {
                if changed.is_err() { break 'drive true; }
                let written = *progressed.borrow_and_update();
                let mut outs = exchange.on_written(written.cells);
                if written.root { outs.extend(exchange.on_root_written()); }
                outs
            },
            _ = &mut writer_failed => break 'drive true,
            _ = &mut replaced => break 'drive true,
            _ = movement.tick.tick() => match movement.judge() {
                Some(told) => {
                    outbox.extend(told.then_some(Frame::Progress));
                    continue;
                }
                None => {
                    debug!("walk/1 exchange ended: nothing moved");
                    break 'drive true;
                }
            },
        };
        movement.moved = true;
        for out in outs {
            match out {
                Out::Send(frame) => outbox.push_back(frame),
                Out::Land(events) => {
                    let _ = driver.landing.send((driver.id, events));
                }
                // Never landed unchecked: it waits in the grant exchange's
                // bounded memory until its descriptor arrives.
                Out::Pending(proof) => {
                    let _ = driver.grants.send(GrantEvent::Pending {
                        peer: driver.peer,
                        proof,
                    });
                }
                Out::Fetch(handle) => {
                    let fetch = fetch_blob(
                        driver.connections.clone(),
                        driver.peer,
                        handle,
                        movement.arrived.clone(),
                    );
                    fetches.spawn(async move { (handle, fetch.await) });
                }
            }
        }
    };
    reader.abort();
    let mut reset = Some(reset);
    let mut failed = failed;
    if !failed {
        // The LANDED that confirmed the exchange may still be waiting for
        // the writer.
        let drain = async {
            for frame in pending.into_iter().chain(outbox) {
                outgoing.send(frame).await.map_err(|_| ())?;
            }
            while let Some(body) = exchange.next_body() {
                outgoing.send(body).await.map_err(|_| ())?;
            }
            Ok::<(), ()>(())
        };
        failed = tokio::select! {
            result = drain => result.is_err(),
            _ = &mut replaced => true,
            _ = &mut writer_failed => true,
        };
    }
    if failed {
        let _ = reset.take().unwrap().send(RESET_WALK_FAILED);
    }
    drop(outgoing);
    let (landed_written, finished) = if failed {
        writer.await.unwrap_or((false, false))
    } else {
        tokio::select! {
            result = &mut writer => result.unwrap_or((false, false)),
            _ = &mut replaced => {
                failed = true;
                let _ = reset.take().unwrap().send(RESET_WALK_FAILED);
                writer.await.unwrap_or((false, false))
            }
        }
    };
    let mut ended = exchange.end();
    ended.landed = landed_written;
    ended.refused = refused;
    if failed || !finished || !landed_written {
        // A queued LANDED is not a write receipt. The peer's independent
        // receipt can still count our push, but no shared agreement survives.
        ended.agreed = None;
    }
    (ended, duplicate)
}

/// Read a walk stream's frames to `frames`, one ahead of the driver, so no
/// frame is left half read when the driver turns to something else. An
/// `Err` ends it: the stream ended, failed (with the code the peer reset it
/// with, if it did) or carried a malformed frame. The driver times its waits.
async fn read_stream(
    mut recv: impl AsyncRead + Unpin,
    frames: mpsc::Sender<Result<Frame, Option<u32>>>,
) {
    loop {
        let frame = match read_frame(&mut recv).await {
            Ok(Some((kind, payload))) => match Frame::decode(kind, &payload) {
                Ok(Some(frame)) => Ok(frame),
                Ok(None) => continue,
                Err(Malformed(violation)) => {
                    debug!(violation, "malformed walk/1 frame");
                    Err(None)
                }
            },
            Ok(None) => Err(None),
            Err(error) => {
                debug!(?error, "walk/1 stream failed");
                Err(match error {
                    FrameError::Transport(error) => reset_code(&error),
                    FrameError::Violation(_) | FrameError::Stalled => None,
                })
            }
        };
        let ended = frame.is_err();
        if frames.send(frame).await.is_err() || ended {
            return;
        }
    }
}

/// Write `frames` to the stream in order and finish it once they end, or
/// reset it with the code `reset` brings, even in the middle of a frame the
/// peer is not reading. A stream that fails under a write is still reset or
/// finished as the driver says, once it says so. A failed write also wakes
/// the driver immediately. The bytes of every frame but PROGRESS are noted in
/// `crossed`. Writes have a byte-progress deadline, and final
/// shutdown is bounded and cancellable. Returns actual LANDED write and
/// successful stream-finish receipts separately.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Written {
    root: bool,
    cells: usize,
}

type Reset = futures::future::Fuse<oneshot::Receiver<u32>>;

async fn write_stream_progress(
    mut send: Box<dyn SendStream>,
    frames: mpsc::Receiver<Frame>,
    reset: oneshot::Receiver<u32>,
    write_failed: oneshot::Sender<()>,
    progress: Option<watch::Sender<Written>>,
    crossed: Arc<AtomicBool>,
) -> (bool, bool) {
    let mut reset = futures::FutureExt::fuse(reset);
    write_stream_inner(&mut send, frames, &mut reset, write_failed, progress, crossed).await
}

/// The cached driver retains the send handle after half-close so replacement
/// and failure can still reset it while the peer's direction remains open.
async fn write_stream_inner(
    mut send: &mut Box<dyn SendStream>,
    mut frames: mpsc::Receiver<Frame>,
    reset: &mut Reset,
    write_failed: oneshot::Sender<()>,
    progress: Option<watch::Sender<Written>>,
    crossed: Arc<AtomicBool>,
) -> (bool, bool) {
    let mut broken = false;
    let mut write_failed = Some(write_failed);
    let mut landed_written = false;
    let mut receipt = Written::default();
    loop {
        tokio::select! {
            biased;
            Ok(code) = &mut *reset => {
                send.reset(code);
                return (landed_written, false);
            }
            next = frames.recv() => {
                let Some(frame) = next else {
                    if !broken {
                        let finished = tokio::select! {
                            biased;
                            Ok(code) = &mut *reset => {
                                send.reset(code);
                                false
                            }
                            result = tokio::time::timeout(WALK_DEADLINE, send.shutdown()) => {
                                matches!(result, Ok(Ok(())))
                            }
                        };
                        if !finished {
                            send.reset(RESET_WALK_FAILED);
                        }
                        return (landed_written, finished);
                    } else {
                        send.reset(RESET_WALK_FAILED);
                    }
                    return (landed_written, false);
                };
                if broken {
                    continue;
                }
                if let Frame::RibltCells { first, frames } = frame {
                    // One owned buffer for the whole run, receipts per whole
                    // frame. Each write is cancel safe, so a reset between or
                    // during them abandons the rest and nothing more.
                    let written = tokio::select! {
                        biased;
                        Ok(code) = &mut *reset => {
                            send.reset(code);
                            return (landed_written, false);
                        }
                        written = write_cells(&mut **send, first, frames, &crossed, |cells| {
                            receipt.cells = cells;
                            if let Some(progress) = &progress {
                                let _ = progress.send(receipt);
                            }
                        }) => written,
                    };
                    broken = written.is_err();
                    if broken && let Some(failed) = write_failed.take() {
                        let _ = failed.send(());
                    }
                    continue;
                }
                let (kind, payload) = frame.encode();
                // This side's sign of life is not the walk's movement.
                let crossed = match frame {
                    Frame::Progress => Arc::default(),
                    _ => crossed.clone(),
                };
                tokio::select! {
                    biased;
                    Ok(code) = &mut *reset => {
                        send.reset(code);
                        return (landed_written, false);
                    }
                    written = async {
                        let send = Progress::new(&mut send, WALK_DEADLINE);
                        write_frame(&mut Noted(send, crossed), kind, &payload).await
                    } => {
                        broken = written.is_err();
                        if broken {
                            if let Some(failed) = write_failed.take() {
                                let _ = failed.send(());
                            }
                        } else if matches!(frame, Frame::Landed) {
                            landed_written = true;
                        }
                        if !broken {
                            receipt.root |= matches!(frame, Frame::RibltRoot { .. });
                            let notify = matches!(frame, Frame::RibltCell { .. } | Frame::RibltRoot { .. });
                            if let Frame::RibltCell { index, .. } = frame {
                                receipt.cells = index as usize + 1;
                            }
                            // ROOT itself wakes zero-cell/equal-root completion.
                            if notify && let Some(progress) = &progress {
                                let _ = progress.send(receipt);
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Write a run of canonical RIBLT_CELL frames, cells `first..`, as one owned
/// buffer through [`SendStream::write_owned`], with the walk's byte-progress
/// deadline on every write. `done` hears the cells completely written so far
/// (an absolute count) after each write that completes another frame, and
/// `crossed` notes every write.
async fn write_cells(
    send: &mut dyn SendStream,
    first: u32,
    frames: anybytes::Bytes,
    crossed: &AtomicBool,
    mut done: impl FnMut(usize),
) -> io::Result<()> {
    use crate::riblt_cache::CELL_FRAME_BYTES;
    let total = frames.len();
    let mut buffer = bytes::Bytes::from(frames);
    let mut reported = 0;
    while !buffer.is_empty() {
        let written = tokio::time::timeout(WALK_DEADLINE, send.write_owned(&mut buffer))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "no write progress within the walk deadline")
            })??;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        crossed.store(true, Ordering::Relaxed);
        let complete = (total - buffer.len()) / CELL_FRAME_BYTES;
        if complete > reported {
            reported = complete;
            done(first as usize + complete);
        }
    }
    Ok(())
}

#[path = "walk_cached.rs"]
mod cached;

#[cfg(test)]
mod cell_write_tests {
    use super::*;
    use crate::riblt_cache::{CELL_FRAME_BYTES, Generation};
    use crate::riblt_cache_tests::encoded_cell_frame;

    /// A stream that takes at most `step` bytes per write and is not ready on
    /// every other poll, recording what it was given.
    struct Trickle {
        wire: Vec<u8>,
        step: usize,
        ready: bool,
        calls: usize,
    }

    impl AsyncWrite for Trickle {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.ready = !self.ready;
            if !self.ready {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let n = bytes.len().min(self.step);
            self.wire.extend_from_slice(&bytes[..n]);
            self.calls += 1;
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl SendStream for Trickle {
        fn reset(&mut self, _: u32) {}
    }

    fn crossed() -> AtomicBool {
        AtomicBool::new(false)
    }

    fn generation() -> Arc<Generation> {
        let mut patch = PATCH::<32, IdentitySchema, (), Blake3Merkle>::new();
        for number in 0u64..90 {
            let mut key = [0; 32];
            key[..8].copy_from_slice(&number.to_be_bytes());
            patch.insert(&Entry::new(&key));
        }
        Generation::advance(
            CollectionHandle::new([30; 32]),
            WalkKind::References,
            Tree::References(patch),
            None,
        )
        .unwrap()
    }

    /// Partial writes of every size end in exactly the per-cell encoding,
    /// and each receipt counts only frames written whole.
    #[tokio::test]
    async fn a_cell_run_written_in_partial_writes_is_the_per_cell_encoding() {
        let generation = generation();
        for step in [1, 13, CELL_FRAME_BYTES - 1, CELL_FRAME_BYTES, CELL_FRAME_BYTES + 1, 4096] {
            let first = 100;
            let frames = generation.frames(first, 40).unwrap();
            let cells = frames.len() / CELL_FRAME_BYTES;
            assert_eq!(cells, 40);
            let mut stream = Trickle { wire: Vec::new(), step, ready: false, calls: 0 };
            let mut receipts = Vec::new();
            write_cells(&mut stream, first as u32, frames, &crossed(), |done| {
                receipts.push(done);
            })
            .await
            .unwrap();
            let expected: Vec<u8> = (first..first + cells)
                .flat_map(|index| encoded_cell_frame(index, &generation.cell(index).unwrap()))
                .collect();
            assert_eq!(stream.wire, expected, "step {step}");
            assert_eq!(stream.calls, expected.len().div_ceil(step));
            // One receipt per write that completed another frame, counting
            // only whole frames: never ahead of the bytes written.
            let mut expected_receipts = Vec::new();
            for call in 1..=stream.calls {
                let complete = (call * step).min(expected.len()) / CELL_FRAME_BYTES;
                if complete > 0 && expected_receipts.last() != Some(&(first + complete)) {
                    expected_receipts.push(first + complete);
                }
            }
            assert_eq!(receipts, expected_receipts, "step {step}");
            assert_eq!(receipts.last(), Some(&(first + cells)));
        }
    }

    /// What a [`Scripted`] stream does once its byte budget is spent.
    #[derive(Clone, Copy)]
    enum Then {
        /// Pending forever, with no wake-up: no progress at all.
        Stall,
        /// `Ok(0)`.
        Zero,
        /// This error.
        Fail(io::ErrorKind),
    }

    struct Script {
        wire: Vec<u8>,
        budget: usize,
        then: Then,
        reset: Option<u32>,
        finished: bool,
    }

    /// A stream that accepts `budget` bytes and then does `then`, observable
    /// from outside after the writer took it.
    struct Scripted(Arc<std::sync::Mutex<Script>>);

    impl Scripted {
        fn new(budget: usize, then: Then) -> (Box<dyn SendStream>, Arc<std::sync::Mutex<Script>>) {
            let script = Arc::new(std::sync::Mutex::new(Script {
                wire: Vec::new(),
                budget,
                then,
                reset: None,
                finished: false,
            }));
            (Box::new(Self(script.clone())), script)
        }
    }

    impl AsyncWrite for Scripted {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut script = self.0.lock().unwrap();
            assert!(script.reset.is_none(), "nothing is written after a reset");
            if script.budget > 0 {
                let n = bytes.len().min(script.budget);
                script.budget -= n;
                script.wire.extend_from_slice(&bytes[..n]);
                return Poll::Ready(Ok(n));
            }
            match script.then {
                Then::Stall => Poll::Pending,
                Then::Zero => Poll::Ready(Ok(0)),
                Then::Fail(kind) => Poll::Ready(Err(kind.into())),
            }
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.0.lock().unwrap().finished = true;
            Poll::Ready(Ok(()))
        }
    }

    impl SendStream for Scripted {
        fn reset(&mut self, code: u32) {
            self.0.lock().unwrap().reset = Some(code);
        }
    }

    fn expected(generation: &Generation, first: usize, cells: usize) -> Vec<u8> {
        (first..first + cells)
            .flat_map(|index| encoded_cell_frame(index, &generation.cell(index).unwrap()))
            .collect()
    }

    /// A run whose stream stops making progress fails by the walk deadline
    /// and has reported only the frames written whole.
    #[tokio::test(start_paused = true)]
    async fn a_run_without_write_progress_fails_by_the_deadline() {
        let generation = generation();
        let frames = generation.frames(0, 10).unwrap();
        let (mut send, script) = Scripted::new(2 * CELL_FRAME_BYTES + 10, Then::Stall);
        let mut receipts = Vec::new();
        let started = tokio::time::Instant::now();
        let error = write_cells(&mut *send, 0, frames, &crossed(), |done| receipts.push(done))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(started.elapsed(), WALK_DEADLINE);
        assert_eq!(receipts, vec![2]);
        assert_eq!(script.lock().unwrap().wire, expected(&generation, 0, 10)[..2 * CELL_FRAME_BYTES + 10]);
    }

    /// The whole writer: a run that fails mid-way (an error, or a write of
    /// zero bytes) reports only the completed frames, marks the stream
    /// broken, writes nothing more and resets instead of finishing.
    #[tokio::test]
    async fn a_run_failing_mid_way_marks_the_stream_broken() {
        for then in [Then::Fail(io::ErrorKind::ConnectionReset), Then::Zero] {
            let generation = generation();
            let (mut send, script) = Scripted::new(3 * CELL_FRAME_BYTES + 5, then);
            let (frames, queued) = mpsc::channel(4);
            let (_reset, resetting) = oneshot::channel::<u32>();
            let mut resetting = futures::FutureExt::fuse(resetting);
            let (failed, mut write_failed) = oneshot::channel();
            let (progress, receipts) = watch::channel(Written::default());
            frames
                .send(Frame::RibltCells { first: 0, frames: generation.frames(0, 10).unwrap() })
                .await
                .unwrap();
            frames
                .send(Frame::RibltCells { first: 10, frames: generation.frames(10, 10).unwrap() })
                .await
                .unwrap();
            drop(frames);
            let ended =
                write_stream_inner(&mut send, queued, &mut resetting, failed, Some(progress), Arc::default()).await;
            assert_eq!(ended, (false, false));
            assert!(write_failed.try_recv().is_ok(), "the driver hears the failure");
            assert_eq!(receipts.borrow().cells, 3);
            let script = script.lock().unwrap();
            assert_eq!(script.wire.len(), 3 * CELL_FRAME_BYTES + 5, "nothing after the failure");
            assert_eq!(script.reset, Some(RESET_WALK_FAILED));
            assert!(!script.finished);
        }
    }

    /// A reset during a run abandons the rest of it: the accepted prefix is
    /// all that was written, and the stream is reset, never finished.
    #[tokio::test(start_paused = true)]
    async fn a_reset_mid_run_abandons_the_rest() {
        let generation = generation();
        let (mut send, script) = Scripted::new(4 * CELL_FRAME_BYTES + 7, Then::Stall);
        let (frames, queued) = mpsc::channel(4);
        let (reset, resetting) = oneshot::channel::<u32>();
        let mut resetting = futures::FutureExt::fuse(resetting);
        let (failed, _write_failed) = oneshot::channel();
        let (progress, receipts) = watch::channel(Written::default());
        frames
            .send(Frame::RibltCells { first: 0, frames: generation.frames(0, 10).unwrap() })
            .await
            .unwrap();
        let writer = tokio::spawn(async move {
            write_stream_inner(&mut send, queued, &mut resetting, failed, Some(progress), Arc::default()).await
        });
        tokio::time::sleep(WALK_DEADLINE / 2).await;
        assert_eq!(receipts.borrow().cells, 4);
        reset.send(RESET_WALK_FAILED).unwrap();
        assert_eq!(writer.await.unwrap(), (false, false));
        drop(frames);
        let script = script.lock().unwrap();
        assert_eq!(script.wire, expected(&generation, 0, 10)[..4 * CELL_FRAME_BYTES + 7]);
        assert_eq!(script.reset, Some(RESET_WALK_FAILED));
        assert!(!script.finished);
    }

    /// A run is a view of the generation's mapped chunk and outlives it: the
    /// bytes still arrive intact after the generation is dropped.
    #[tokio::test]
    async fn a_run_outlives_its_generation() {
        let generation = generation();
        let first = 7;
        let frames = generation.frames(first, 30).unwrap();
        let wanted = expected(&generation, first, 30);
        let weak = Arc::downgrade(&generation);
        drop(generation);
        assert!(weak.upgrade().is_none(), "nothing else holds the generation");
        let mut stream = Trickle { wire: Vec::new(), step: 100, ready: false, calls: 0 };
        write_cells(&mut stream, first as u32, frames, &crossed(), |_| {}).await.unwrap();
        assert_eq!(stream.wire, wanted);
    }

    /// A stream error ends the run; no receipt claims the unwritten frame.
    #[tokio::test]
    async fn a_failed_owned_write_reports_no_more_cells() {
        struct Broken(usize);
        impl AsyncWrite for Broken {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.0 == 0 {
                    return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
                }
                let n = bytes.len().min(self.0);
                self.0 -= n;
                Poll::Ready(Ok(n))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl SendStream for Broken {
            fn reset(&mut self, _: u32) {}
        }
        let generation = generation();
        let frames = generation.frames(0, 10).unwrap();
        let mut stream = Broken(3 * CELL_FRAME_BYTES + 5);
        let mut receipts = Vec::new();
        let error = write_cells(&mut stream, 0, frames, &crossed(), |done| receipts.push(done))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(receipts, vec![3]);
    }
}

#[cfg(test)]
impl<R: BlobStoreGet + Clone> Walks<R> {
    /// [`Walks::start`], kept only where it starts the `requested` walk.
    pub(crate) fn start_selected(
        &self,
        peer: PeerId,
        collection: CollectionHandle,
        kind: WalkKind,
        requested: Option<crate::walk_stream::Algorithm>,
    ) -> Option<Exchange<R>> {
        let exchange = self.start(0, peer, collection, kind)?;
        requested
            .is_none_or(|requested| requested == exchange.algorithm())
            .then_some(exchange)
    }
}

#[cfg(all(test, feature = "sim"))]
#[path = "riblt_runtime_tests.rs"]
mod riblt_runtime_tests;

#[cfg(test)]
#[path = "walk_default_tests.rs"]
mod walk_default_tests;

#[cfg(test)]
#[path = "prefix_role_tests.rs"]
mod prefix_role_tests;

#[cfg(test)]
#[path = "grant_walk_tests.rs"]
mod grant_walk_tests;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use triblespace_core::repo::memoryrepo::MemoryRepoSnapshot;

    /// One node's store, serving snapshot and walks, for the exchange
    /// tests.
    pub(crate) mod walking {
        use super::*;

        use std::collections::BTreeSet;

        use ed25519_dalek::SigningKey;
        use iroh_base::EndpointId;
        use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
        use triblespace_core::collection::selection::{
            CONFIG_COLLECTION_NAME, write_sync_selection,
        };
        use triblespace_core::collection::{
            AdmissionPolicy, Collection, CollectionCommit, CollectionData, CollectionPolicy,
            CollectionRead, CollectionRecord, CollectionStore, CollectionStoreExt, HeldStore,
            empty_metadata_handle, private_policy,
        };
        use triblespace_core::patch::Entry as PatchEntry;
        use triblespace_core::repo::memoryrepo::MemoryRepo;
        use triblespace_core::repo::{
            BlobStorePut, CapabilityProofStore, SnapshotSource, StoreChanges,
        };

        use crate::health::CollectionHealth;
        use crate::host::ActiveCollections;

        pub(crate) fn key(byte: u8) -> SigningKey {
            SigningKey::from_bytes(&[byte; 32])
        }

        pub(crate) fn open() -> CollectionPolicy {
            CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open)
        }

        /// One node: its store, its configuration, its active collections
        /// and its walks.
        pub(crate) struct Node {
            pub(crate) key: SigningKey,
            pub(crate) store: MemoryRepo,
            /// The pile's configuration collection, where selections live.
            config: Collection<SimpleArchive>,
            pub(crate) active: ActiveCollections,
            pub(crate) walks: Walks<MemoryRepoSnapshot>,
            pub(crate) health: Health,
        }

        impl Node {
            pub(crate) fn new(byte: u8) -> Self {
                let key = key(byte);
                // Peers meet over no transport here: note each node's key as
                // its authentication would.
                let health =
                    Health::new(EndpointId::from_raw(crate::identity::authenticate_seeded(&key)));
                let mut store = MemoryRepo::default();
                let config = store
                    .collection(CONFIG_COLLECTION_NAME, private_policy(key.verifying_key()))
                    .unwrap();
                Self {
                    walks: Walks::new(health.clone()),
                    health,
                    key,
                    store,
                    config,
                    active: ActiveCollections::new(),
                }
            }

            pub(crate) fn id(&self) -> PeerId {
                crate::identity::seeded_id(&self.key)
            }

            /// Hold the collection `name` names: active here, selected for
            /// sync, and observed by health.
            pub(crate) fn hold(
                &mut self,
                name: &str,
                policy: CollectionPolicy,
            ) -> CollectionHandle {
                let collection = self.store.collection(name, policy).unwrap().handle();
                self.activate(collection)
            }

            /// [`Self::hold`] the collection whose descriptor links exactly
            /// `bindings`, such as ML-DSA-44 quorum bindings.
            pub(crate) fn hold_bound(
                &mut self,
                name: &str,
                bindings: triblespace_core::trible::Fragment,
            ) -> CollectionHandle {
                let descriptor = triblespace_core::collection::descriptor::named_with_policies::<
                    SimpleArchive,
                >(name, bindings);
                let collection = self
                    .store
                    .register_collection::<SimpleArchive>(descriptor)
                    .unwrap()
                    .handle();
                self.activate(collection)
            }

            fn activate(&mut self, collection: CollectionHandle) -> CollectionHandle {
                self.active.insert(&PatchEntry::new(&collection.raw));
                self.select(collection, true);
                self.health.update(|health| {
                    health.collections.push(CollectionHealth {
                        collection,
                        local_frontier: None,
                        last_local_change_at: None,
                        peers: Vec::new(),
                    })
                });
                self.observe();
                collection
            }

            /// Select or unselect the collection for sync in the pile's
            /// configuration; the next observation sees it.
            pub(crate) fn select(&mut self, collection: CollectionHandle, selected: bool) {
                write_sync_selection(
                    &mut self.store,
                    self.config,
                    &self.key,
                    collection,
                    selected,
                )
                .unwrap();
            }

            pub(crate) fn commit(
                &mut self,
                collection: CollectionHandle,
                data: u64,
            ) -> CollectionRecord {
                let record = CollectionRecord::Commit(CollectionCommit::sign(
                    &self.key,
                    collection,
                    CollectionData::new(*blake3::hash(&data.to_be_bytes()).as_bytes()),
                    empty_metadata_handle(),
                ));
                self.store.insert(record).unwrap();
                record
            }

            pub(crate) fn observe(&mut self) {
                crate::drive_held_to_idle(&mut self.store);
                let snapshot = StoreSnapshot::from_store_changes(
                    self.store.snapshot().unwrap(),
                    &self.active,
                    &self.active,
                    crate::identity::seeded_id(&self.key), self.key.verifying_key(),
                    None,
                    None,
                    StoreChanges::ALL,
                )
                .unwrap();
                self.walks.observe(snapshot);
            }

            /// The serving snapshot the walks last observed.
            pub(crate) fn serving(&self) -> &StoreSnapshot<MemoryRepoSnapshot> {
                self.walks.snapshot.as_ref().unwrap()
            }

            pub(crate) fn snapshot(&self) -> StoreSnapshot<MemoryRepoSnapshot> {
                self.walks.snapshot.clone().unwrap()
            }

            /// The serving snapshot of C.
            pub(crate) fn pinned(&self, collection: CollectionHandle) -> Arc<CollectionSnapshot> {
                self.serving().collection(collection).unwrap()
            }

            pub(crate) fn records(
                &mut self,
                collection: CollectionHandle,
            ) -> BTreeSet<CollectionRecord> {
                self.store
                    .snapshot()
                    .unwrap()
                    .records()
                    .unwrap()
                    .map(Result::unwrap)
                    .filter(|record| record.collection() == collection)
                    .collect()
            }

            /// Insert each event; how many landed and how many failed.
            pub(crate) fn insert(&mut self, events: Vec<NetEvent>) -> (u64, u64) {
                let (mut landed, mut failed) = (0, 0);
                for event in events {
                    let ok = match event {
                        NetEvent::CollectionRecord(record) => self.store.insert(record).is_ok(),
                        NetEvent::CapabilityProof(proof) => self.store.insert_proof(proof).is_ok(),
                        NetEvent::KeyedProof(proof) => {
                            triblespace_core::repo::KeyedProofStore::insert_keyed_proof(
                                &mut self.store,
                                &proof,
                            )
                            .is_ok()
                        }
                        NetEvent::KeyedFoundation(claim) => {
                            triblespace_core::repo::KeyedCommitStore::insert_keyed_foundation(
                                &mut self.store,
                                &claim,
                            )
                            .is_ok()
                        }
                        NetEvent::Blob(blob) => self.store.put::<UnknownBlob, _>(blob).is_ok(),
                        NetEvent::Held { collection, handle } => {
                            self.store.note_held(
                                collection,
                                triblespace_core::inline::Inline::new(handle),
                            );
                            true
                        }
                    };
                    if ok {
                        landed += 1;
                    } else {
                        failed += 1;
                    }
                }
                (landed, failed)
            }
        }
    }

    use walking::{Node, open};

    /// Every branch locator of a records tree, by the PATCH's own view.
    pub(crate) fn branches<V>(
        patch: &PATCH<32, IdentitySchema, V, Blake3Merkle>,
        prefix: Vec<u8>,
        out: &mut Vec<Vec<u8>>,
    ) {
        let node = patch.merkle_node(&prefix).unwrap();
        if prefix.is_empty() {
            out.push(Vec::new()); // Uniform root exists even for a singleton.
            if !node.prefix().is_empty() {
                branches(patch, node.prefix().to_vec(), out);
                return;
            }
        } else if !node.is_leaf() {
            out.push(prefix);
        }
        for (_, child) in node.children() {
            branches(patch, child.prefix().to_vec(), out);
        }
    }

    /// The branch locators of a records tree on the paths to `keys`.
    pub(crate) fn paths<V: Clone>(
        patch: &PATCH<32, IdentitySchema, V, Blake3Merkle>,
        keys: &[[u8; 32]],
    ) -> std::collections::BTreeSet<Vec<u8>> {
        // Only the native delta keys, not paths through unchanged collection siblings.
        let mut delta = PATCH::new();
        for key in keys {
            delta.insert(&Entry::with_value(key, patch.get(key).unwrap().clone()));
        }
        let mut all = Vec::new();
        branches(&delta, Vec::new(), &mut all);
        all.into_iter().collect()
    }

    /// What a peer and this side agreed on is forgotten when a connection to
    /// it closes, so a peer that restarted is not held to a tree it lost;
    /// and a collection's agreed trees, for every peer, when the collection
    /// is deselected.
    #[test]
    fn agreed_trees_are_forgotten_when_a_peering_ends_or_a_collection_is_dropped() {
        let mut node = Node::new(63);
        let kept = node.hold("kept", open());
        let dropped = node.hold("dropped", open());
        node.commit(kept, 1);
        node.commit(dropped, 1);
        node.observe();
        let (a, b) = (Node::new(64).id(), Node::new(65).id());
        let kind = WalkKind::Commit;
        let now = crate::clock::mono_now();
        let pairs = [(a, kept), (a, dropped), (b, kept), (b, dropped)];
        let remember = |node: &mut Node| {
            for (peer, collection) in pairs {
                let pinned = node.pinned(collection);
                let ended = Ended {
                    retain_agreement: true,
                    sends: true,
                    receives: true,
                    confirmed: true,
                    landed: true,
                    root: summary(kind, pinned.repair()),
                    peer_root: Some(summary(kind, pinned.repair())),
                    agreed: Some(Arc::new(Tree::pinned(kind, pinned.repair()))),
                    failure: None,
                    refused: false,
                    skipped: 0,
                };
                assert!(!node.walks.ended(0, peer, collection, kind, ended, now));
            }
        };
        let remembered = |node: &Node, peer: PeerId, collection: CollectionHandle| {
            node.walks
                .agreed
                .get(&agreed_key(peer, collection.raw, kind))
                .is_some()
        };
        remember(&mut node);
        for (peer, collection) in pairs {
            assert!(remembered(&node, peer, collection));
        }

        // A connection to A closes: A's trees go, B's stay.
        node.walks.closed(a, 0);
        assert!(!remembered(&node, a, kept));
        assert!(!remembered(&node, a, dropped));
        assert!(remembered(&node, b, kept));
        assert!(remembered(&node, b, dropped));

        // One collection is deselected: its trees go for every peer, and
        // the other's stay, over this observation and the next.
        remember(&mut node);
        node.select(dropped, false);
        node.observe();
        node.observe();
        assert!(!remembered(&node, a, dropped));
        assert!(!remembered(&node, b, dropped));
        assert!(remembered(&node, a, kept));
        assert!(remembered(&node, b, kept));

        // Health saw every end: eight confirmed pushes and landed receives
        // for A, and the agreed root is each collection's own.
        let health = node.health.snapshot();
        let kept_health = health
            .collections
            .iter()
            .find(|entry| entry.collection == kept)
            .unwrap();
        let pair = kept_health
            .peers
            .iter()
            .find(|pair| pair.peer == a)
            .unwrap();
        assert_eq!((pair.pushes.ok, pair.pushes.failed), (2, 0));
        assert_eq!((pair.receives.ok, pair.receives.failed), (2, 0));
        assert_eq!(
            pair.confirmed.commits,
            Some(summary(kind, node.pinned(kept).repair()))
        );
    }

    #[test]
    fn active_peering_directions_override_credential_admission() {
        let mut node = Node::new(109);
        let collection = node.hold("explicit directions", open());
        let peer = Node::new(110).id();
        let pinned = node.pinned(collection);
        let snapshot = node.snapshot();
        let reader = snapshot.store();
        assert!(node.walks.sends(0, peer, &pinned, reader));
        assert!(node.walks.receives(0, peer, &pinned, reader));
        node.health.update(|health| {
            health.peerings.push(crate::health::PeeringHealth {
                collection,
                peer,
                connection: 0,
                presented: Default::default(),
                asked: false,
                peered: true,
                sends: false,
                receives: true,
                solicited: true,
                refused_by_me: false,
                refused_by_them: false,
            })
        });
        assert!(!node.walks.sends(0, peer, &pinned, reader));
        assert!(node.walks.receives(0, peer, &pinned, reader));
        node.health.update(|health| {
            health.peerings[0].sends = true;
            health.peerings[0].receives = false;
        });
        assert!(node.walks.sends(0, peer, &pinned, reader));
        assert!(!node.walks.receives(0, peer, &pinned, reader));
    }

    /// The receive flag is the receiver's word to the sender, not its
    /// protection: on a peering this side did not solicit, a stale receive
    /// flag lets in nothing from a peer WRITE does not admit under the
    /// evidence the walk pins. Where this side asked, it receives.
    #[test]
    fn an_unsolicited_receive_flag_needs_write_on_the_data_path() {
        let mut node = Node::new(201);
        let policy = triblespace_core::collection::CollectionPolicy::new(
            triblespace_core::collection::AdmissionPolicy::Open,
            triblespace_core::collection::AdmissionPolicy::direct(node.key.verifying_key()),
        );
        let collection = node.hold("stale receive", policy);
        let peer = Node::new(202).id();
        let pinned = node.pinned(collection);
        let snapshot = node.snapshot();
        let reader = snapshot.store();
        assert!(!node.walks.receives(0, peer, &pinned, reader));
        node.health.update(|health| {
            health.peerings.push(crate::health::PeeringHealth {
                collection,
                peer,
                connection: 0,
                presented: Default::default(),
                asked: false,
                peered: true,
                sends: false,
                receives: true,
                solicited: false,
                refused_by_me: false,
                refused_by_them: false,
            })
        });
        assert!(!node.walks.receives(0, peer, &pinned, reader));
        node.health.update(|health| health.peerings[0].solicited = true);
        assert!(node.walks.receives(0, peer, &pinned, reader));
        node.health.update(|health| health.peerings[0].receives = false);
        assert!(!node.walks.receives(0, peer, &pinned, reader));
    }

    /// A row of `node`'s health: an active peering for C with `peer` on
    /// `connection`, with these directions and this presentation.
    fn push_peering(
        node: &Node,
        connection: u64,
        collection: CollectionHandle,
        peer: PeerId,
        (sends, receives, solicited): (bool, bool, bool),
        presented: &[triblespace_core::capability::keyed::KeyedCapabilityProof],
    ) {
        node.health.update(|health| {
            health.peerings.push(crate::health::PeeringHealth {
                collection,
                peer,
                connection,
                presented: presented.into(),
                asked: false,
                peered: true,
                sends,
                receives,
                solicited,
                refused_by_me: false,
                refused_by_them: false,
            })
        });
    }

    /// A credential belongs to the connection it arrived on. The peer is on
    /// two connections at once, as while a tie-break settles: on connection
    /// 1 it presented a keyed WRITE, and its peering there admits it both
    /// ways, unsolicited; on connection 2 it presented nothing, and this side
    /// only solicits C from it. Each walk decides by its own connection's
    /// peering, with that connection's presentation counted for the WRITE
    /// it checks again, whichever row comes first. A connection with no
    /// active peering falls back to the stored evidence, which admits the
    /// peer to nothing.
    #[test]
    fn a_walk_decides_by_its_own_connections_peering_and_presentation() {
        use triblespace_core::blob::IntoBlob;
        use triblespace_core::capability::capability_action;
        use triblespace_core::collection::successor::quorum_binding;
        use triblespace_core::collection::{ACTION_READ, ACTION_WRITE};
        use triblespace_core::prelude::entity;
        use triblespace_core::repo::BlobStorePut;
        use triblespace_core::signing::{Signer, SigningPublicKey, SigningSignature};
        use walking::key;
        let mut node = Node::new(211);
        let peer_key = key(212);
        let peer = Node::new(212).id();
        let root = Signer::ml_dsa_44_from_seed(&node.key.to_bytes()).unwrap();
        let subject = Signer::ml_dsa_44_from_seed(&peer_key.to_bytes()).unwrap();
        let bindings = quorum_binding(
            entity! { capability_action: ACTION_READ },
            [root.public_key()],
            1,
        )
        .unwrap()
            + quorum_binding(
                entity! { capability_action: ACTION_WRITE },
                [root.public_key()],
                1,
            )
            .unwrap();
        let collection = node.hold_bound("one presentation per connection", bindings);
        let definition: triblespace_core::blob::Blob<
            triblespace_core::blob::encodings::simplearchive::SimpleArchive,
        > = entity! { capability_action: ACTION_WRITE }
            .facts()
            .clone()
            .to_blob();
        let (write, signature) = triblespace_core::capability::keyed::KeyedCapabilityProof::new(
            triblespace_core::capability::CapabilityResource::from(collection),
            &root,
            definition.get_handle(),
            subject.public_key().get_handle(),
        )
        .unwrap();
        // The credential's blobs are resident; the proof itself is only
        // presented, never stored.
        node.store
            .put::<SigningPublicKey, _>(root.public_key())
            .unwrap();
        node.store
            .put::<SigningPublicKey, _>(subject.public_key())
            .unwrap();
        node.store.put::<SigningSignature, _>(signature).unwrap();
        node.store
            .put::<triblespace_core::blob::encodings::simplearchive::SimpleArchive, _>(definition)
            .unwrap();
        node.observe();
        let pinned = node.pinned(collection);
        let snapshot = node.snapshot();
        let reader = snapshot.store();
        assert!(
            !node.walks.sends(1, peer, &pinned, reader),
            "control: stored evidence admits no READ"
        );
        assert!(
            !node.walks.receives(1, peer, &pinned, reader),
            "control: nor a WRITE"
        );

        for presenting_first in [true, false] {
            node.health.update(|health| health.peerings.clear());
            let presenting = || {
                push_peering(
                    &node,
                    1,
                    collection,
                    peer,
                    (true, true, false),
                    std::slice::from_ref(&write),
                )
            };
            let silent = || push_peering(&node, 2, collection, peer, (false, true, true), &[]);
            if presenting_first {
                presenting();
                silent();
            } else {
                silent();
                presenting();
            }
            let on = |connection| {
                (
                    node.walks.sends(connection, peer, &pinned, reader),
                    node.walks.receives(connection, peer, &pinned, reader),
                )
            };
            assert_eq!(on(1), (true, true), "presenting first: {presenting_first}");
            assert_eq!(on(2), (false, true), "presenting first: {presenting_first}");
            assert_eq!(
                on(3),
                (false, false),
                "presenting first: {presenting_first}"
            );
        }
    }

    /// An active peering on the walk's own connection that denies a
    /// direction decides it, even where the stored evidence would admit: the
    /// walk never falls through to the stored decision past an exact row,
    /// nor takes a sibling connection's directions. Only a connection with
    /// no active peering is decided by the stored evidence.
    #[test]
    fn an_exact_peering_that_denies_a_direction_is_not_overruled() {
        let mut node = Node::new(213);
        let collection = node.hold("exact denial", open());
        let peer = Node::new(214).id();
        let pinned = node.pinned(collection);
        let snapshot = node.snapshot();
        let reader = snapshot.store();
        for denying_first in [false, true] {
            node.health.update(|health| health.peerings.clear());
            let both = || push_peering(&node, 1, collection, peer, (true, true, true), &[]);
            let denying = || {
                push_peering(&node, 2, collection, peer, (false, true, true), &[]);
                push_peering(&node, 3, collection, peer, (true, false, true), &[]);
            };
            if denying_first {
                denying();
                both();
            } else {
                both();
                denying();
            }
            let on = |connection| {
                (
                    node.walks.sends(connection, peer, &pinned, reader),
                    node.walks.receives(connection, peer, &pinned, reader),
                )
            };
            assert_eq!(on(1), (true, true), "denying first: {denying_first}");
            assert_eq!(on(2), (false, true), "denying first: {denying_first}");
            assert_eq!(on(3), (true, false), "denying first: {denying_first}");
            assert_eq!(
                on(4),
                (true, true),
                "no row: the open stored evidence decides"
            );
        }
    }

    /// A replacement connection that has not peered yet opens no data walk
    /// while the peer is peered for C on another connection: the walk would
    /// neither take that connection's directions nor fall back to stored
    /// evidence the two sides may judge differently. The peered connection
    /// walks, the replacement walks once it peers, and with no connection
    /// peered at all the stored evidence decides.
    #[test]
    fn a_data_walk_waits_for_its_own_connections_peering() {
        let mut node = Node::new(216);
        let collection = node.hold("replacement waits", open());
        node.commit(collection, 1);
        node.observe();
        let peer = Node::new(217).id();
        let starts = |node: &Node, connection| {
            node.walks
                .start(connection, peer, collection, WalkKind::Commit)
                .is_some()
        };
        assert!(
            starts(&node, 2),
            "control: no peering anywhere, the open stored evidence decides"
        );
        push_peering(&node, 1, collection, peer, (true, true, true), &[]);
        assert!(starts(&node, 1), "the peered connection walks");
        assert!(
            !starts(&node, 2),
            "the replacement waits for its own peering"
        );
        push_peering(&node, 2, collection, peer, (true, true, true), &[]);
        assert!(starts(&node, 2), "once it peers, it walks");
    }

    /// A grant walk takes part, keeps and charges by its own connection's
    /// peering: a peering for R that sends R to the peer on connection 1
    /// makes it take part there, a peering on connection 2 that sends
    /// nothing keeps R known there but not taken part in, and connection 3,
    /// with no peering, neither. The peer is no participant by R's grants,
    /// and this node's authority takes no part in R.
    #[test]
    fn a_grant_walk_takes_part_by_its_own_connections_peering() {
        let mut node = Node::new(215);
        let other = walking::key(0x7D);
        let policy = triblespace_core::collection::CollectionPolicy::new(
            triblespace_core::collection::AdmissionPolicy::direct(other.verifying_key()),
            triblespace_core::collection::AdmissionPolicy::direct(other.verifying_key()),
        );
        let collection = node.hold("grant rows", policy);
        let peer = Node::new(216).id();
        let walks = &node.walks;
        assert!(!walks.participates(1, peer, collection), "control");
        assert!(!walks.knows(1, peer, collection), "control");
        for sending_first in [true, false] {
            node.health.update(|health| health.peerings.clear());
            let sending = || push_peering(&node, 1, collection, peer, (true, true, true), &[]);
            let silent = || push_peering(&node, 2, collection, peer, (false, true, true), &[]);
            if sending_first {
                sending();
                silent();
            } else {
                silent();
                sending();
            }
            let walks = &node.walks;
            let on = |connection| {
                (
                    walks.participates(connection, peer, collection),
                    walks.peered(connection, peer, collection),
                    walks.knows(connection, peer, collection),
                )
            };
            assert_eq!(on(1), (true, true, true), "sending first: {sending_first}");
            assert_eq!(on(2), (false, true, true), "sending first: {sending_first}");
            assert_eq!(
                on(3),
                (false, false, false),
                "sending first: {sending_first}"
            );
        }
    }

    /// A held set the store has not published is unknown, not empty: this
    /// side neither opens nor joins an exchange of C's references tree until
    /// it is published, in either algorithm. The records trees are not held
    /// sets and exchange as before.
    #[test]
    fn an_unpublished_held_set_is_never_exchanged() {
        use crate::walk_stream::Algorithm;
        use triblespace_core::collection::HeldStore;
        let mut node = Node::new(111);
        let collection = node.hold("held set unknown", open());
        node.commit(collection, 1);
        node.observe();
        let peer = Node::new(112).id();
        assert!(!node.pinned(collection).held_known());
        let refused = |node: &Node, kind| {
            node.walks.start(0, peer, collection, kind).is_none()
                && [Algorithm::Prefix, Algorithm::CachedRiblt]
                    .into_iter()
                    .all(|algorithm| {
                        node.walks
                            .start_incoming(0, peer, collection, kind, algorithm, None)
                            .is_none()
                    })
        };
        assert!(refused(&node, WalkKind::References));
        for kind in [WalkKind::Commit, WalkKind::Derive] {
            assert!(!refused(&node, kind), "{kind:?} is no held set");
        }

        node.store.track_held([collection]);
        node.observe();
        assert!(node.pinned(collection).held_known());
        assert!(!refused(&node, WalkKind::References));
    }

    /// A held set the store built for a collection this side does not
    /// replicate in full is unknown in the serving snapshot, so this side
    /// neither opens nor joins an exchange of its references tree, in either
    /// algorithm: the responder path checks no `full` flag of its own.
    /// Replicated in full, the same set is published and exchanged.
    #[test]
    fn a_held_set_outside_full_is_never_exchanged() {
        use crate::host::{ActiveCollections, StoreSnapshot};
        use crate::walk_stream::Algorithm;
        use triblespace_core::collection::{HeldRead, HeldStore};
        use triblespace_core::repo::{SnapshotSource, StoreChanges};
        let mut node = Node::new(113);
        let collection = node.hold("held set outside full", open());
        node.commit(collection, 1);
        node.store.track_held([collection]);
        let peer = Node::new(114).id();
        let observe = |node: &mut Node, full: &ActiveCollections| {
            crate::drive_held_to_idle(&mut node.store);
            let store = node.store.snapshot().unwrap();
            assert!(store.held(collection).is_some(), "the driver built the set");
            let snapshot = StoreSnapshot::from_store_changes(
                store,
                &node.active,
                full,
                crate::identity::seeded_id(&node.key), node.key.verifying_key(),
                None,
                None,
                StoreChanges::ALL,
            )
            .unwrap();
            node.walks.observe(snapshot);
        };
        // A peer's References start, in either algorithm.
        let joined = |node: &Node| {
            [Algorithm::Prefix, Algorithm::CachedRiblt]
                .into_iter()
                .any(|algorithm| {
                    node.walks
                        .start_incoming(0, peer, collection, WalkKind::References, algorithm, None)
                        .is_some()
                })
        };
        let opened = |node: &Node| {
            node.walks
                .start(0, peer, collection, WalkKind::References)
                .is_some()
        };

        observe(&mut node, &ActiveCollections::new());
        assert!(!node.serving().full(collection));
        assert!(
            !joined(&node),
            "a peer's References start is refused outside Full"
        );
        assert!(!opened(&node), "none is opened outside Full");
        assert!(!node.pinned(collection).held_known());

        let full = node.active.clone();
        observe(&mut node, &full);
        assert!(node.pinned(collection).held_known());
        assert!(
            joined(&node) && opened(&node),
            "the same set exchanges in Full"
        );
    }

    #[test]
    fn a_failed_exchange_forgets_an_already_agreed_tree() {
        // Agreement is kept by one-way Prefix walks only: this side sends,
        // the peer may read but not write.
        let mut node = Node::new(98);
        let policy = triblespace_core::collection::CollectionPolicy::new(
            triblespace_core::collection::AdmissionPolicy::Open,
            triblespace_core::collection::AdmissionPolicy::direct(node.key.verifying_key()),
        );
        let collection = node.hold("forget after failure", policy);
        node.commit(collection, 1);
        node.observe();
        let peer = Node::new(99).id();
        let kind = WalkKind::Commit;
        let pinned = node.pinned(collection);
        let root = summary(kind, pinned.repair());
        node.walks.ended(
            0,
            peer,
            collection,
            kind,
            Ended {
                retain_agreement: true,
                sends: true,
                receives: false,
                confirmed: true,
                landed: true,
                root,
                peer_root: Some(root),
                agreed: Some(Arc::new(Tree::pinned(kind, pinned.repair()))),
                failure: None,
                refused: false,
                skipped: 0,
            },
            crate::clock::mono_now(),
        );
        let mut exchange = node.walks.start(0, peer, collection, kind).unwrap();
        assert_eq!(
            exchange.offer_role(),
            Some(crate::walk_stream::OfferRole::Send)
        );
        assert!(
            node.walks
                .agreed
                .get(&agreed_key(peer, collection.raw, kind))
                .is_some()
        );
        // Connection interrupted before either LANDED, after a previously
        // confirmed exchange. The end is not a confirmation of old memory.
        assert!(matches!(exchange.next_delta(), Some(Frame::Subtree { .. })));
        let ended = exchange.end();
        assert!(!ended.confirmed && ended.agreed.is_none());
        node.walks
            .ended(0, peer, collection, kind, ended, crate::clock::mono_now());
        assert!(
            node.walks
                .agreed
                .get(&agreed_key(peer, collection.raw, kind))
                .is_none()
        );
        let health = node.health.snapshot();
        let pair = health
            .collections
            .iter()
            .find(|entry| entry.collection == collection)
            .unwrap()
            .peers
            .iter()
            .find(|pair| pair.peer == peer)
            .unwrap();
        assert!(pair.confirmed.commits.is_none());
        let mut retry = node.walks.start(0, peer, collection, kind).unwrap();
        assert!(matches!(retry.next_delta(), Some(Frame::Subtree { .. })));
        assert!(
            matches!(retry.next_delta(), Some(Frame::Subtree { prefix, .. }) if prefix.len()==KEY_BYTES)
        );
    }

    /// Walk streams driven through the walks task over the simulated
    /// transport: a scripted peer over a duplex pipe, and the task's own
    /// driver over a connection into another task, both ways.
    #[cfg(feature = "sim")]
    mod receiving {
        use super::walking::{Node, open};
        use super::*;

        use std::collections::BTreeSet;
        use std::future::Future;
        use std::io;
        use std::pin::Pin;
        use std::sync::Mutex;
        use std::task::{Context, Poll};

        use anybytes::Bytes;
        use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf, ReadHalf, WriteHalf};
        use triblespace_core::collection::{
            AdmissionPolicy, CollectionPolicy, CollectionRecord, CollectionStore, HeldStore,
        };

        use crate::health::PeerHealth;
        use crate::landing::Land;
        use crate::protocol::{TAG_BLOB, TAG_WALK, serve_get_blob};
        use crate::transport::sim::{Crossed, SimConfig, SimNet, Tapped, Taps};
        use crate::walk_stream::{
            FRAME_DONE, FRAME_HAVE, FRAME_LANDED, FRAME_OPEN, FRAME_RIBLT_CELL, FRAME_RIBLT_ROOT,
            FRAME_SUBTREE, FRAME_VALUE, FRAME_VALUE_REQUEST,
        };

        // Test-only classifications decoded from the actual uniform payload,
        // not wire kinds. This keeps root/branch/key assertions distinct.
        const FRAME_ROOT: u8 = 252;
        const FRAME_NODE: u8 = 253;
        const FRAME_LEAF: u8 = 254;

        #[derive(Clone)]
        struct NoRequests;

        impl Service for NoRequests {
            async fn serve<W, R>(
                &self,
                _peer: PeerId,
                _tag: u8,
                _send: &mut W,
                _recv: &mut R,
            ) -> anyhow::Result<()>
            where
                W: SendStream,
                R: RecvStream,
            {
                anyhow::bail!("no request streams here")
            }
        }

        /// The halves of a duplex pipe as stream halves; a reset or stop is
        /// noted, not carried.
        struct Tx(WriteHalf<DuplexStream>, Arc<Mutex<Option<u32>>>);
        struct Rx(ReadHalf<DuplexStream>, Arc<Mutex<Option<u32>>>);

        impl AsyncWrite for Tx {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.0).poll_write(cx, buf)
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_shutdown(cx)
            }
        }

        impl SendStream for Tx {
            fn reset(&mut self, code: u32) {
                *self.1.lock().unwrap() = Some(code);
            }
        }

        struct FailLanded(Tx, Arc<Mutex<bool>>);

        impl AsyncWrite for FailLanded {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if buf == [crate::walk_stream::FRAME_LANDED, 0, 0, 0, 0] {
                    *self.1.lock().unwrap() = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "scripted LANDED write failure",
                    )));
                }
                Pin::new(&mut self.0).poll_write(cx, buf)
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_shutdown(cx)
            }
        }

        impl SendStream for FailLanded {
            fn reset(&mut self, code: u32) {
                self.0.reset(code);
            }
        }

        struct FailFinish(Tx, Arc<Mutex<bool>>);

        impl AsyncWrite for FailFinish {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.0).poll_write(cx, buf)
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_flush(cx)
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                *self.1.lock().unwrap() = true;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "scripted stream finish failure",
                )))
            }
        }
        impl SendStream for FailFinish {
            fn reset(&mut self, code: u32) {
                self.0.reset(code);
            }
        }

        struct BlockLanded(Tx, Arc<Mutex<bool>>);

        impl AsyncWrite for BlockLanded {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                if bytes == [crate::walk_stream::FRAME_LANDED, 0, 0, 0, 0] {
                    *self.1.lock().unwrap() = true;
                    return Poll::Pending;
                }
                Pin::new(&mut self.0).poll_write(cx, bytes)
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_shutdown(cx)
            }
        }

        impl SendStream for BlockLanded {
            fn reset(&mut self, code: u32) {
                self.0.reset(code);
            }
        }

        impl AsyncRead for Rx {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }

        impl RecvStream for Rx {
            fn stop(&mut self, code: u32) {
                *self.1.lock().unwrap() = Some(code);
            }
        }

        /// The node as the landing task's store side: inserts, then
        /// publishes the next serving snapshot.
        struct Lander {
            node: Mutex<Node>,
            snapshots: watch::Sender<Option<StoreSnapshot<MemoryRepoSnapshot>>>,
        }

        impl Land for Lander {
            fn land(&self, events: Vec<NetEvent>) -> Vec<bool> {
                let mut node = self.node.lock().unwrap();
                let landed = events
                    .into_iter()
                    .map(|event| node.insert(vec![event]) == (1, 0))
                    .collect();
                node.observe();
                self.snapshots.send_replace(Some(node.snapshot()));
                landed
            }

            fn reobserve(&self) {}
        }

        /// A node on `net` behind a running walks task, through a tap: its
        /// table dials and accepts, the walk streams peers open reach the
        /// task, and the task's exchanges go out on its connections. Its
        /// request streams are served by `S`.
        struct Hosted<S: Service = NoRequests> {
            peer: PeerId,
            lander: Arc<Lander>,
            walks: WalksHandle,
            table: ConnectionTable<Tapped, S>,
            taps: Taps,
            events: mpsc::UnboundedReceiver<Event>,
            server: tokio::task::JoinHandle<()>,
        }

        impl Hosted {
            fn new(node: Node, net: &SimNet) -> Self {
                Self::serving(node, net, |_, _| NoRequests)
            }
        }

        impl<S: Service> Hosted<S> {
            /// Host `node` with the request service `service` builds from
            /// the node's id and its serving snapshots.
            fn serving(
                node: Node,
                net: &SimNet,
                service: impl FnOnce(
                    PeerId,
                    watch::Receiver<Option<StoreSnapshot<MemoryRepoSnapshot>>>,
                ) -> S,
            ) -> Self {
                let (mut harness, taps) = net.tap(&node.key);
                let peer = harness.transport.local_id();
                let (snapshots, snapshot) = watch::channel(Some(node.snapshot()));
                let table =
                    ConnectionTable::new(harness.transport, service(peer, snapshot.clone()));
                let accepting = table.clone();
                let server = tokio::spawn(async move {
                    while let Some(incoming) = harness.incoming.recv().await {
                        accepting.accept(incoming.conn);
                    }
                });
                let walks = Walks::new(node.health.clone());
                let lander = Arc::new(Lander {
                    node: Mutex::new(node),
                    snapshots,
                });
                let (slot, lands) = watch::channel(Some(lander.clone() as Arc<dyn Land>));
                std::mem::forget(slot);
                let (walks, events, _grants) = spawn(table.clone(), snapshot, walks, lands);
                Self {
                    peer,
                    lander,
                    walks,
                    table,
                    taps,
                    events,
                    server,
                }
            }

            /// Open a scripted stream for C's records from `peer`, which
            /// offers them one way (profile 2, the opener sends); the
            /// opener's halves, and where the task's reset of it is noted.
            fn open(
                &self,
                peer: PeerId,
                collection: CollectionHandle,
            ) -> (
                WriteHalf<DuplexStream>,
                ReadHalf<DuplexStream>,
                Arc<Mutex<Option<u32>>>,
            ) {
                let (opener, acceptor) = tokio::io::duplex(1 << 20);
                let (recv, send) = tokio::io::split(acceptor);
                let reset = Arc::new(Mutex::new(None));
                self.walks.incoming(
                    Link::detached(0, peer).0,
                    collection,
                    WalkKind::Commit,
                    crate::walk_stream::Algorithm::Prefix,
                    Some(crate::walk_stream::OfferRole::Send),
                    Box::new(Tx(send, reset.clone())),
                    Box::new(Rx(recv, reset.clone())),
                );
                let (from, to) = tokio::io::split(opener);
                (to, from, reset)
            }

            fn records(&self, collection: CollectionHandle) -> BTreeSet<CollectionRecord> {
                self.lander.node.lock().unwrap().records(collection)
            }

            /// Commit a record and publish the serving snapshot.
            fn commit(&self, collection: CollectionHandle, data: u64) -> [u8; 32] {
                let mut node = self.lander.node.lock().unwrap();
                let key = node.commit(collection, data).fingerprint().raw();
                node.observe();
                let snapshot = node.snapshot();
                self.lander.snapshots.send_replace(Some(snapshot));
                key
            }

            /// What health recorded of the pair with `peer` for C.
            fn health(&self, collection: CollectionHandle, peer: PeerId) -> Option<PeerHealth> {
                let node = self.lander.node.lock().unwrap();
                let health = node.health.snapshot();
                health
                    .collections
                    .iter()
                    .find(|entry| entry.collection == collection)?
                    .peers
                    .iter()
                    .find(|entry| entry.peer == peer)
                    .cloned()
            }

            /// Wait for an exchange with `peer` for C to end: what health
            /// recorded of the pair.
            async fn ended(
                &self,
                peer: PeerId,
                collection: CollectionHandle,
                before: Option<PeerHealth>,
            ) -> PeerHealth {
                let ends = |health: &PeerHealth| {
                    health.pushes.ok
                        + health.pushes.failed
                        + health.receives.ok
                        + health.receives.failed
                };
                let before = before.as_ref().map_or(0, ends);
                for _ in 0..60_000 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    if let Some(health) = self.health(collection, peer)
                        && ends(&health) > before
                    {
                        return health;
                    }
                }
                panic!("the exchange never ended");
            }

            /// Open an exchange of C's `kind` tree with `peer` through the
            /// walks task and wait for it to end; what health recorded of
            /// the pair.
            async fn exchange(
                &self,
                peer: PeerId,
                collection: CollectionHandle,
                kind: WalkKind,
            ) -> PeerHealth {
                let before = self.health(collection, peer);
                self.walks.open(peer, collection, kind);
                self.ended(peer, collection, before).await
            }
        }

        impl<S: Service> Drop for Hosted<S> {
            fn drop(&mut self) {
                self.server.abort();
            }
        }

        /// A writer that writes at most `piece` bytes at a time, each after
        /// a `pause` from the write before: a transfer at a steady, slow
        /// rate.
        struct Paced<'a, W> {
            inner: &'a mut W,
            pause: Duration,
            piece: usize,
            sleep: Option<Pin<Box<tokio::time::Sleep>>>,
        }

        impl<W: AsyncWrite + Unpin> AsyncWrite for Paced<'_, W> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let this = &mut *self;
                if let Some(sleep) = &mut this.sleep {
                    std::task::ready!(sleep.as_mut().poll(cx));
                    this.sleep = None;
                }
                let piece = buf.len().min(this.piece);
                let written =
                    std::task::ready!(Pin::new(&mut *this.inner).poll_write(cx, &buf[..piece]))?;
                this.sleep = Some(Box::pin(tokio::time::sleep(this.pause)));
                Poll::Ready(Ok(written))
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut *self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut *self.inner).poll_shutdown(cx)
            }
        }

        /// Serves `blob/1` from the node's serving snapshot, `at_once` requests
        /// at a time, writing each piece of a response after a pause: a
        /// transfer that makes steady progress for longer than the walk
        /// deadline.
        #[derive(Clone)]
        struct PacedBlobs {
            local: PeerId,
            snapshots: watch::Receiver<Option<StoreSnapshot<MemoryRepoSnapshot>>>,
            pause: Duration,
            piece: usize,
            at_once: Arc<tokio::sync::Semaphore>,
            asked: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl Service for PacedBlobs {
            async fn serve<W, R>(
                &self,
                peer: PeerId,
                tag: u8,
                send: &mut W,
                recv: &mut R,
            ) -> anyhow::Result<()>
            where
                W: SendStream,
                R: RecvStream,
            {
                anyhow::ensure!(tag == TAG_BLOB, "only blob/1 is served here: {tag:#x}");
                self.asked.fetch_add(1, Ordering::SeqCst);
                let _one = self.at_once.acquire().await;
                let snapshot = self.snapshots.borrow().clone();
                let (resolving, getting) = (snapshot.clone(), snapshot);
                let mut paced = Paced {
                    inner: send,
                    pause: self.pause,
                    piece: self.piece,
                    sleep: None,
                };
                serve_get_blob(
                    recv,
                    &mut paced,
                    peer,
                    self.local,
                    |locator| {
                        resolving
                            .as_ref()
                            .and_then(|snapshot| snapshot.bearer_locators().get(&locator).copied())
                    },
                    |handle| {
                        getting
                            .as_ref()
                            .and_then(|snapshot| snapshot.get_blob(&handle))
                    },
                )
                .await
            }
        }

        /// A sender holding `blobs` in C, served `pause` apart in `piece`s,
        /// and an empty receiver, connected: the sender, its references
        /// root and the handles held. C goes one way, sender to receiver,
        /// so its References walk is Prefix (profile 0) with DONE/LANDED.
        fn holding(
            net: &SimNet,
            bytes: (u8, u8),
            blobs: &[u8],
            pause: Duration,
            piece: usize,
        ) -> (
            Hosted<PacedBlobs>,
            CollectionHandle,
            PatchSummary,
            Vec<RawHash>,
            Node,
        ) {
            let mut sender = Node::new(bytes.0);
            let mut receiver = Node::new(bytes.1);
            let policy = one_way(&sender, &receiver);
            let collection = sender.hold_bound("held", policy.clone());
            sender.store.track_held([collection]);
            let handles = blobs
                .iter()
                .map(|fill| {
                    let blob = Blob::<UnknownBlob>::new(Bytes::from_source(vec![*fill; 1 << 20]));
                    let handle = blob.get_handle().raw;
                    sender.insert(vec![
                        NetEvent::Blob(blob),
                        NetEvent::Held { collection, handle },
                    ]);
                    handle
                })
                .collect::<Vec<_>>();
            sender.observe();
            let root = summary(
                WalkKind::References,
                sender.serving().collection(collection).unwrap().repair(),
            );
            // A tracked held set is a closure: the collection's seeds are
            // held too, and the receiver holds the same ones.
            assert!(root.leaf_count() >= blobs.len() as u64);
            let sender = Hosted::serving(sender, net, |local, snapshots| PacedBlobs {
                local,
                snapshots,
                pause,
                piece,
                at_once: Arc::new(tokio::sync::Semaphore::new(1)),
                asked: Arc::default(),
            });
            receiver.hold_bound("held", policy);
            receiver.store.track_held([collection]);
            receiver.observe();
            (sender, collection, root, handles, receiver)
        }

        /// Whether `node` holds every blob in `handles`, resident and in
        /// its held set of C with the references root `root`.
        fn holds(
            node: &Node,
            collection: CollectionHandle,
            root: PatchSummary,
            handles: &[RawHash],
        ) -> bool {
            handles
                .iter()
                .all(|handle| node.serving().get_blob(handle).is_some())
                && summary(
                    WalkKind::References,
                    node.serving().collection(collection).unwrap().repair(),
                ) == root
        }

        async fn write<W: AsyncWrite + Unpin>(send: &mut W, frame: Frame) {
            assert!(try_write(send, frame).await, "the stream is open");
        }

        /// Write a frame; whether the stream took it.
        async fn try_write<W: AsyncWrite + Unpin>(send: &mut W, frame: Frame) -> bool {
            let (kind, payload) = frame.encode();
            write_frame(send, kind, &payload).await.is_ok()
        }

        async fn read<R: AsyncRead + Unpin>(recv: &mut R) -> Option<Frame> {
            let (kind, payload) = read_frame(recv).await.ok()??;
            Frame::decode(kind, &payload).unwrap()
        }

        /// Wait for the task to reset or stop the stream.
        async fn reset(reset: &Mutex<Option<u32>>) -> Option<u32> {
            for _ in 0..500 {
                if let Some(code) = *reset.lock().unwrap() {
                    return Some(code);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            None
        }

        /// The bindings of a collection `writer` sends one way to `reader`:
        /// only the reader reads, only the writer writes, each as the one
        /// ML-DSA-44 root of its binding (`/38` admits no v5 policy root).
        fn one_way(writer: &Node, reader: &Node) -> triblespace_core::trible::Fragment {
            use triblespace_core::capability::capability_action;
            use triblespace_core::collection::successor::quorum_binding;
            use triblespace_core::collection::{ACTION_READ, ACTION_WRITE};
            use triblespace_core::prelude::entity;
            let key = |node: &Node| {
                triblespace_core::signing::Signer::ml_dsa_44_from_seed(&node.key.to_bytes())
                    .unwrap()
                    .public_key()
            };
            let read = entity! { capability_action: ACTION_READ };
            let write = entity! { capability_action: ACTION_WRITE };
            quorum_binding(read, [key(reader)], 1).unwrap()
                + quorum_binding(write, [key(writer)], 1).unwrap()
        }

        /// A scripted one-way sender: offer `sender`'s whole records tree of
        /// C over the stream as a real offer exchange would, leaving out the
        /// leaf `omit` names (its announcement and its body), and taking
        /// receipts as they come; stop once LANDED is in, the stream ends,
        /// or `cut` bodies were written. Returns whether LANDED came, and
        /// how many bodies were written.
        async fn stream(
            sender: &Node,
            collection: CollectionHandle,
            send: &mut WriteHalf<DuplexStream>,
            recv: &mut ReadHalf<DuplexStream>,
            cut: usize,
            omit: Option<[u8; 32]>,
        ) -> (bool, usize) {
            let snapshot = sender.snapshot();
            let mut exchange = Exchange::<MemoryRepoSnapshot>::start_one_way(
                collection,
                WalkKind::Commit,
                sender.pinned(collection),
                None,
                true,
                false,
            );
            let mut outbox = VecDeque::new();
            let mut bodies = 0;
            loop {
                while let Some(frame) = outbox
                    .pop_front()
                    .or_else(|| exchange.next_body())
                    .or_else(|| exchange.next_delta())
                {
                    let omitted = match &frame {
                        Frame::Subtree { prefix, .. } => {
                            prefix.len() == 32 && omit.is_some_and(|key| key[..] == prefix[..])
                        }
                        Frame::Value { key, .. } => omit == Some(*key),
                        _ => false,
                    };
                    if omitted {
                        continue;
                    }
                    if matches!(frame, Frame::Value { .. }) {
                        if bodies == cut {
                            return (false, bodies);
                        }
                        bodies += 1;
                    }
                    if !try_write(send, frame).await {
                        return (false, bodies);
                    }
                }
                let Some(frame) = read(recv).await else {
                    return (false, bodies);
                };
                let landed = frame == Frame::Landed;
                for out in exchange.on_frame(frame, Some(snapshot.clone())) {
                    if let Out::Send(frame) = out {
                        outbox.push_back(frame);
                    }
                }
                if landed {
                    while let Some(frame) = outbox.pop_front() {
                        if !try_write(send, frame).await {
                            return (false, bodies);
                        }
                    }
                    return (true, bodies);
                }
            }
        }

        /// A one-way stream from an admitted peer lands through the landing
        /// task and ends with both LANDEDs and a finished stream; one from a
        /// peer the task neither sends to nor receives from is refused.
        #[tokio::test]
        async fn an_incoming_stream_lands_through_the_task_or_is_refused() {
            let mut sender = Node::new(50);
            let mut receiver = Node::new(51);
            let policy = one_way(&sender, &receiver);
            let collection = sender.hold_bound("stream", policy.clone());
            receiver.hold_bound("stream", policy);
            let owner = Node::new(52);
            let private = CollectionPolicy::new(
                AdmissionPolicy::direct(owner.key.verifying_key()),
                AdmissionPolicy::direct(owner.key.verifying_key()),
            );
            let refused = sender.hold("refused", private.clone());
            receiver.hold("refused", private);
            let records = (0..200)
                .map(|data| sender.commit(collection, data))
                .collect::<BTreeSet<_>>();
            for record in records.iter().take(50) {
                receiver.store.insert(*record).unwrap();
            }
            sender.observe();
            receiver.observe();
            let mut receiving = Hosted::new(receiver, &SimNet::new(1, SimConfig::default()));

            let (mut send, mut recv, landed) = receiving.open(sender.id(), collection);
            let (confirmed, bodies) =
                stream(&sender, collection, &mut send, &mut recv, usize::MAX, None).await;
            assert!(confirmed);
            assert!((150..=200).contains(&bodies), "{bodies} bodies");
            assert!(read(&mut recv).await.is_none(), "the stream finished");
            assert_eq!(*landed.lock().unwrap(), None);
            // The task finishes the stream before it records the end, so
            // wait for health; its events are sent before that record.
            let health = receiving.ended(sender.id(), collection, None).await;
            assert_eq!(receiving.records(collection), records);
            assert!(health.receives.last_ok && health.receives.ok == 1);
            assert_eq!(health.pushes.ok + health.pushes.failed, 0, "receive only");
            let root = summary(
                WalkKind::Commit,
                sender.serving().collection(collection).unwrap().repair(),
            );
            assert_eq!(health.received.commits, Some(root));
            // The agreed tree is the union, which is the sender's tree.
            assert_eq!(health.confirmed.commits, Some(root));
            assert_eq!(
                receiving.events.try_recv(),
                Ok(Event::Receiving {
                    collection,
                    kind: WalkKind::Commit
                })
            );
            assert_eq!(
                receiving.events.try_recv(),
                Ok(Event::Received {
                    collection,
                    kind: WalkKind::Commit,
                    landed: true
                })
            );

            // The same tree again: everything is held, and it confirms
            // without landing anything new.
            let (mut send, mut recv, _) = receiving.open(sender.id(), collection);
            let (confirmed, _) =
                stream(&sender, collection, &mut send, &mut recv, usize::MAX, None).await;
            assert!(confirmed);
            assert_eq!(receiving.records(collection), records);

            let (_send, _recv, refusal) = receiving.open(sender.id(), refused);
            assert_eq!(reset(&refusal).await, Some(RESET_WALK_REFUSED));
            assert!(receiving.health(refused, sender.id()).is_none());
        }

        /// A second stream from the peer for the same tree replaces the
        /// first, which is reset and counted nowhere; a delta that omits a
        /// leaf is reset too, and counts as a failed receive and push.
        #[tokio::test]
        async fn a_replaced_or_failed_stream_is_reset() {
            let mut sender = Node::new(53);
            let mut receiver = Node::new(54);
            let policy = one_way(&sender, &receiver);
            let collection = sender.hold_bound("replaced", policy.clone());
            receiver.hold_bound("replaced", policy);
            let records = (0..20)
                .map(|data| sender.commit(collection, data))
                .collect::<Vec<_>>();
            sender.observe();
            receiver.observe();
            let receiving = Hosted::new(receiver, &SimNet::new(2, SimConfig::default()));
            let overlay = sender.serving().collection(collection).unwrap();
            let root = summary(WalkKind::Commit, overlay.repair());

            let (mut first, _first_recv, first_reset) = receiving.open(sender.id(), collection);
            write(
                &mut first,
                Frame::Subtree {
                    prefix: Vec::new(),
                    summary: root,
                },
            )
            .await;
            let (mut second, mut second_recv, second_reset) =
                receiving.open(sender.id(), collection);
            assert_eq!(reset(&first_reset).await, Some(RESET_WALK_FAILED));

            // The second streams every leaf but one.
            let omitted = records[0].fingerprint().raw();
            let (confirmed, bodies) = stream(
                &sender,
                collection,
                &mut second,
                &mut second_recv,
                usize::MAX,
                Some(omitted),
            )
            .await;
            assert!(!confirmed);
            assert_eq!(bodies, 19);
            assert_eq!(reset(&second_reset).await, Some(RESET_WALK_FAILED));
            // The receiver never asks for a value in an offer.
            while let Some(frame) = read(&mut second_recv).await {
                assert!(!matches!(frame, Frame::ValueRequest { .. }));
            }
            for _ in 0..500 {
                if receiving
                    .health(collection, sender.id())
                    .is_some_and(|health| health.receives.failed == 1)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(receiving.records(collection).len() < 20);
            let health = receiving.health(collection, sender.id()).unwrap();
            assert_eq!((health.receives.ok, health.receives.failed), (0, 1));
            // This side only receives: there is no push to count.
            assert_eq!((health.pushes.ok, health.pushes.failed), (0, 0));
            assert!(!health.receives.last_ok);
        }

        /// The frames that crossed `taps` since `from` on walk streams to
        /// `peer`, in order, with whether this side sent each.
        fn walked(taps: &Taps, from: usize, peer: PeerId) -> Vec<Crossed> {
            taps.since(from, peer, TAG_WALK)
        }

        /// The frame kinds among `crossed` that this side sent, and those it
        /// heard.
        fn split(crossed: &[Crossed]) -> (Vec<u8>, Vec<u8>) {
            let kinds = |sent: bool| {
                crossed
                    .iter()
                    .filter(|crossed| crossed.sent == sent)
                    .map(|crossed| match crossed.walk_depth {
                        Some(0) => FRAME_ROOT,
                        Some(32) => FRAME_LEAF,
                        Some(_) => FRAME_NODE,
                        None => crossed.kind,
                    })
                    .collect::<Vec<_>>()
            };
            (kinds(true), kinds(false))
        }

        fn crossed(taps: &Taps, from: usize, peer: PeerId) -> (Vec<u8>, Vec<u8>) {
            split(&walked(taps, from, peer))
        }

        fn count(kinds: &[u8], kind: u8) -> usize {
            kinds.iter().filter(|crossed| **crossed == kind).count()
        }

        /// Two hosted nodes on a net with a fixed latency: `full` holds
        /// `records` of C, `empty` none. Both read and write C, so its data
        /// walks are cached RIBLT.
        fn pair(
            seed: u64,
            bytes: (u8, u8),
            records: u64,
        ) -> (
            SimNet,
            Hosted,
            Hosted,
            CollectionHandle,
            Vec<CollectionRecord>,
        ) {
            pair_with(seed, bytes, records, false)
        }

        /// [`pair`], where with `one_way` only `full` writes C and only
        /// `empty` reads it: its walks are the one-way Prefix offer.
        fn pair_with(
            seed: u64,
            bytes: (u8, u8),
            records: u64,
            one_way: bool,
        ) -> (
            SimNet,
            Hosted,
            Hosted,
            CollectionHandle,
            Vec<CollectionRecord>,
        ) {
            let net = SimNet::new(
                seed,
                SimConfig {
                    latency: Duration::from_millis(10)..Duration::from_millis(10),
                },
            );
            let mut full = Node::new(bytes.0);
            let mut empty = Node::new(bytes.1);
            let policy = if one_way {
                self::one_way(&full, &empty)
            } else {
                open().fragment()
            };
            let collection = full.hold_bound("pair", policy.clone());
            let records = (0..records)
                .map(|data| full.commit(collection, data))
                .collect::<Vec<_>>();
            full.observe();
            let full = Hosted::new(full, &net);
            empty.hold_bound("pair", policy);
            empty.observe();
            let empty = Hosted::new(empty, &net);
            (net, full, empty, collection, records)
        }

        /// A first sync to an empty peer that reads and writes C: one cached
        /// RIBLT exchange, in which the full side sends every record's body
        /// once and unasked, and the empty side sends none, and no Prefix
        /// frame crosses.
        #[tokio::test(start_paused = true)]
        async fn first_sync_to_an_empty_peer_streams_without_waiting() {
            let (_net, full, empty, collection, records) = pair(0x3A1E, (55, 56), 300);
            let kind = WalkKind::Commit;
            let _connection = full.table.connect(empty.peer).await.unwrap();
            let health = full.exchange(empty.peer, collection, kind).await;
            assert!(health.pushes.last_ok, "{health:?}");
            assert_eq!((health.pushes.ok, health.pushes.failed), (1, 0));
            assert_eq!(empty.records(collection).len(), records.len());

            let (sent, heard) = crossed(&full.taps, 0, empty.peer);
            assert_eq!(count(&sent, FRAME_VALUE), records.len());
            assert_eq!(count(&heard, FRAME_VALUE), 0);
            assert_eq!(count(&sent, FRAME_RIBLT_ROOT), 1);
            assert_eq!(count(&heard, FRAME_RIBLT_ROOT), 1);
            assert!(count(&sent, FRAME_RIBLT_CELL) > 0);
            for kinds in [&sent, &heard] {
                for prefix_only in [
                    FRAME_ROOT,
                    FRAME_NODE,
                    FRAME_LEAF,
                    FRAME_VALUE_REQUEST,
                    FRAME_DONE,
                    FRAME_LANDED,
                    FRAME_HAVE,
                ] {
                    assert_eq!(count(kinds, prefix_only), 0, "{kinds:?}");
                }
            }
        }

        include!("connection_close_tests.rs");

        /// A driver that goes without its exchange's end, as by a panic, leaves
        /// no walk running: the exchange ends unconfirmed and can be opened
        /// again.
        #[tokio::test(start_paused = true)]
        async fn a_lost_driver_leaves_no_walk_running() {
            let net = SimNet::new(0x3A2F, SimConfig::default());
            let mut node = Node::new(86);
            let collection = node.hold("lost driver", open());
            node.observe();
            let peer = Node::new(87).id();
            let harness = net.join(&node.key);
            let (commands, mut commanded) = mpsc::unbounded_channel();
            let (_snapshots, snapshot) = watch::channel(Some(node.snapshot()));
            let (events, mut heard) = mpsc::unbounded_channel();
            let mut task = Task {
                connections: ConnectionTable::new(harness.transport, NoRequests),
                snapshots: snapshot,
                walks: Walks::new(node.health.clone()),
                commands: WalksHandle(commands),
                landing: mpsc::unbounded_channel().0,
                events,
                grants: mpsc::unbounded_channel().0,
                grant_queue: GrantQueue::default(),
                unknown_joins: PATCH::new(),
                running: HashMap::new(),
                next_id: 0,
            };
            task.observe(node.snapshot());
            let kind = WalkKind::Commit;
            let key = (peer, collection.raw, kind);
            let exchange = task.walks.start(0, peer, collection, kind).unwrap();
            let (driver, _acked, _replaced) = task.register(key, 0, true, &exchange);
            let driving = tokio::spawn(async move {
                let _driver = driver;
                panic!("a driver's bug");
            });
            assert!(driving.await.unwrap_err().is_panic());
            assert!(task.running.contains_key(&key));
            task.command(commanded.try_recv().expect("its end is reported"));
            assert!(task.running.is_empty());
            assert_eq!(heard.try_recv(), Ok(Event::Receiving { collection, kind }));
            assert_eq!(
                heard.try_recv(),
                Ok(Event::Received { collection, kind, landed: false })
            );
            assert!(commanded.try_recv().is_err(), "once");
            // One whose end it reported says nothing more.
            let (mut driver, _acked, _replaced) = task.register(key, 0, true, &exchange);
            driver.ended(exchange.end(), false);
            drop(driver);
            assert!(matches!(commanded.try_recv(), Ok(Command::Ended { .. })));
            assert!(commanded.try_recv().is_err(), "once");
        }

        async fn stale_completion_is_ignored(deselect: bool) {
            let net = SimNet::new(0x3A29, SimConfig::default());
            let mut node = Node::new(105);
            let collection = node.hold("retired completion", open());
            node.commit(collection, 1);
            node.observe();
            let snapshot = node.snapshot();
            let pinned = node.pinned(collection);
            let hosted = Hosted::new(node, &net);
            let (landing, _landings) = mpsc::unbounded_channel();
            let (events, _events) = mpsc::unbounded_channel();
            let mut task = Task {
                connections: hosted.table.clone(),
                snapshots: hosted.lander.snapshots.subscribe(),
                walks: Walks::new(hosted.lander.node.lock().unwrap().health.clone()),
                commands: hosted.walks.clone(),
                landing,
                events,
                grants: mpsc::unbounded_channel().0,
                grant_queue: GrantQueue::default(),
                unknown_joins: PATCH::new(),
                running: HashMap::new(),
                next_id: 0,
            };
            task.observe(snapshot);
            let peer = Node::new(106).id();
            let kind = WalkKind::Commit;
            let exchange = task.walks.start(0, peer, collection, kind).unwrap();
            let (driver, _acks, mut replaced) =
                task.register((peer, collection.raw, kind), 0, false, &exchange);
            if deselect {
                let snapshot = {
                    let mut node = hosted.lander.node.lock().unwrap();
                    node.select(collection, false);
                    node.observe();
                    node.snapshot()
                };
                task.observe(snapshot);
            } else {
                task.command(Command::Closed {
                    link: Link::detached(0, peer).0,
                });
            }
            assert!(task.running.is_empty());
            assert_eq!(
                replaced.try_recv(),
                Err(oneshot::error::TryRecvError::Closed)
            );
            task.command(Command::Ended {
                id: driver.id,
                peer,
                collection,
                kind,
                duplicate: false,
                ended: Ended {
                    retain_agreement: true,
                    sends: true,
                    receives: true,
                    confirmed: true,
                    landed: true,
                    root: summary(kind, pinned.repair()),
                    peer_root: Some(summary(kind, pinned.repair())),
                    agreed: Some(Arc::new(Tree::pinned(kind, pinned.repair()))),
                    failure: None,
                    refused: false,
                    skipped: 0,
                },
            });
            assert!(
                task.walks
                    .agreed
                    .get(&agreed_key(peer, collection.raw, kind))
                    .is_none()
            );
            assert_eq!(
                hosted.records(collection).len(),
                1,
                "retirement keeps landed values"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn prefix_offer_actual_open_both_roles_cross_three_windows_and_land() {
            use crate::walk_stream::{FRAME_HAVE, FRAME_VALUE};
            for opener_sends in [true, false] {
                let net = SimNet::new(0x3A32, SimConfig::default());
                let mut writer = Node::new(225);
                let mut reader = Node::new(226);
                let policy = one_way(&writer, &reader);
                let collection = writer.hold_bound("one-way offer transport", policy.clone());
                assert_eq!(reader.hold_bound("one-way offer transport", policy), collection);
                for n in 0..131 {
                    writer.commit(collection, n);
                }
                writer.observe();
                reader.observe();
                let expected = summary(WalkKind::Commit, writer.pinned(collection).repair());
                let writer = Hosted::new(writer, &net);
                let reader = Hosted::new(reader, &net);
                // The walk opener must have an installed current connection;
                // the acceptor may not have processed its incoming queue yet.
                let _connection = if opener_sends {
                    writer.table.connect(reader.peer).await.unwrap()
                } else {
                    reader.table.connect(writer.peer).await.unwrap()
                };
                let before_reader = reader.health(collection, writer.peer);
                let before_writer = writer.health(collection, reader.peer);
                if opener_sends {
                    writer
                        .walks
                        .open(reader.peer, collection, WalkKind::Commit);
                } else {
                    reader
                        .walks
                        .open(writer.peer, collection, WalkKind::Commit);
                }
                let sent = writer.ended(reader.peer, collection, before_writer).await;
                let received = reader.ended(writer.peer, collection, before_reader).await;
                assert!(sent.pushes.last_ok && received.receives.last_ok);
                assert_eq!(sent.confirmed.commits, Some(expected));
                assert_eq!(received.received.commits, Some(expected));
                assert_eq!(reader.records(collection).len(), 131);
                let count = |tap: &Taps, kind| {
                    tap.crossed()
                        .iter()
                        .filter(|f| f.sent && f.tag == TAG_WALK && f.kind == kind)
                        .count()
                };
                assert_eq!(count(&writer.taps, FRAME_VALUE), 131);
                assert_eq!(count(&reader.taps, FRAME_HAVE), 131);
                assert_eq!(count(&reader.taps, FRAME_VALUE_REQUEST), 0);
                assert_eq!(
                    count(&writer.taps, FRAME_OPEN) + count(&reader.taps, FRAME_OPEN),
                    1
                );
                assert_eq!(count(&writer.taps, FRAME_LANDED), 1);
                assert_eq!(count(&reader.taps, FRAME_LANDED), 1);
                eprintln!(
                    "PREFIX_OFFER_RUNTIME opener_sends={opener_sends} values=131 have=131 value_requests=0 landed=2"
                );
            }
        }

        #[tokio::test(start_paused = true)]
        async fn a_closed_connection_cannot_restore_agreement_from_an_old_end() {
            stale_completion_is_ignored(false).await;
        }

        #[tokio::test(start_paused = true)]
        async fn a_deselected_collection_cannot_restore_agreement_from_an_old_end() {
            stale_completion_is_ignored(true).await;
        }

        #[tokio::test(start_paused = true)]
        async fn a_deselected_but_active_collection_refuses_new_open_and_incoming() {
            let net = SimNet::new(0x3A2B, SimConfig::default());
            let mut node = Node::new(114);
            let collection = node.hold("active but deselected", open());
            node.select(collection, false);
            node.observe();
            let snapshot = node.snapshot();
            assert!(snapshot.collection(collection).is_some(), "still active");
            assert!(snapshot.selected(collection).is_none());
            let hosted = Hosted::new(node, &net);
            let mut other = Node::new(115);
            other.hold("active but deselected", open());
            let other = Hosted::new(other, &net);
            let _connection = hosted.table.connect(other.peer).await.unwrap();
            assert!(
                hosted.table.current(other.peer).is_some(),
                "Open has a current connection"
            );
            let (landing, _landings) = mpsc::unbounded_channel();
            let (events, mut received) = mpsc::unbounded_channel();
            let mut task = Task {
                connections: hosted.table.clone(),
                snapshots: hosted.lander.snapshots.subscribe(),
                walks: Walks::new(hosted.lander.node.lock().unwrap().health.clone()),
                commands: hosted.walks.clone(),
                landing,
                events,
                grants: mpsc::unbounded_channel().0,
                grant_queue: GrantQueue::default(),
                unknown_joins: PATCH::new(),
                running: HashMap::new(),
                next_id: 0,
            };
            task.observe(snapshot);
            let kind = WalkKind::Commit;
            assert!(task.walks.start(0, other.peer, collection, kind).is_none());
            task.command(Command::Open {
                peer: other.peer,
                collection,
                kind,
            });
            assert!(task.running.is_empty());
            assert_eq!(task.next_id, 0);
            let (_script, driven) = tokio::io::duplex(1024);
            let (recv, send) = tokio::io::split(driven);
            let reset = Arc::new(Mutex::new(None));
            // Both sides are open both ways, so cached RIBLT is the profile a
            // selected collection would join: only deselection refuses it.
            task.command(Command::Incoming {
                link: Link::detached(0, other.peer).0,
                collection,
                kind,
                algorithm: crate::walk_stream::Algorithm::CachedRiblt,
                offer: None,
                send: Box::new(Tx(send, reset.clone())),
                recv: Box::new(Rx(recv, reset.clone())),
            });
            assert_eq!(*reset.lock().unwrap(), Some(RESET_WALK_REFUSED));
            assert!(task.running.is_empty());
            assert_eq!(task.next_id, 0);
            assert!(received.try_recv().is_err(), "no admitted exchange events");
        }

        async fn offer_writer_stall(retire: bool) {
            let net = SimNet::new(0x3A33, SimConfig::default());
            let mut node = Node::new(227);
            let collection = node.hold("offer writer retirement", open());
            for n in 0..131 {
                node.commit(collection, n);
            }
            node.observe();
            let exchange = Exchange::start_one_way(
                collection,
                WalkKind::Commit,
                node.pinned(collection),
                None,
                true,
                false,
            );
            let hosted = Hosted::new(node, &net);
            let (landing, _landings) = mpsc::unbounded_channel();
            let (commands, _commands) = mpsc::unbounded_channel();
            let driver = Driver {
                connections: hosted.table.clone(),
                snapshots: hosted.lander.snapshots.subscribe(),
                landing,
                grants: mpsc::unbounded_channel().0,
                commands,
                id: 1,
                peer: Node::new(228).id(),
                collection,
                kind: WalkKind::Commit,
                lost: None,
            };
            let (script, driven) = tokio::io::duplex(128);
            let (mut recv, mut send) = tokio::io::split(script);
            let (driven_recv, driven_send) = tokio::io::split(driven);
            let reset = Arc::new(Mutex::new(None));
            let (_acks, acked) = mpsc::unbounded_channel();
            let (replace, replaced) = oneshot::channel();
            let task_reset = reset.clone();
            let task = tokio::spawn(async move {
                drive(
                    &driver,
                    exchange,
                    Box::new(Tx(driven_send, task_reset.clone())),
                    Box::new(Rx(driven_recv, task_reset)),
                    acked,
                    replaced,
                )
                .await
            });
            write(
                &mut send,
                Frame::Subtree {
                    prefix: Vec::new(),
                    summary: PatchSummary::new(None, 0).unwrap(),
                },
            )
            .await;
            write(&mut send, Frame::Done).await;
            let mut values = 0;
            loop {
                match read(&mut recv)
                    .await
                    .expect("offered stream before credit stalls")
                {
                    Frame::Subtree { prefix, .. } if retire && prefix.len() == 32 => break,
                    Frame::Value { .. } => {
                        values += 1;
                        if values == 64 {
                            break;
                        }
                    }
                    Frame::ValueRequest { .. } => panic!("no NEED in offer mode"),
                    _ => {}
                }
            }
            if retire {
                // Leave the following body write blocked by the tiny pipe.
                for _ in 0..20 {
                    tokio::task::yield_now().await;
                }
                drop(replace);
            } else {
                assert_eq!(values, 64);
                tokio::time::advance(WALK_DEADLINE + Duration::from_secs(1)).await;
            }
            let (ended, duplicate) = tokio::time::timeout(2 * WALK_DEADLINE, task)
                .await
                .expect("bounded failure/retirement")
                .unwrap();
            assert!(!duplicate && !ended.confirmed);
            assert!(ended.agreed.is_none());
            assert_eq!(*reset.lock().unwrap(), Some(RESET_WALK_FAILED));
        }

        #[tokio::test(start_paused = true)]
        async fn prefix_offer_driver_missing_receipts_fail_at_bounded_window() {
            offer_writer_stall(false).await;
        }

        #[tokio::test(start_paused = true)]
        async fn prefix_offer_retirement_cancels_blocked_speculative_body() {
            offer_writer_stall(true).await;
        }

        /// A Prefix landing that keeps moving, one value every fifty seconds,
        /// keeps its walk and tells the peer, who waits for LANDED, each time.
        #[tokio::test(start_paused = true)]
        async fn a_slow_prefix_landing_keeps_its_walk_and_says_so() {
            let net = SimNet::new(0x3A34, SimConfig::default());
            let kind = WalkKind::References;
            let (mut sender, mut receiver) = (Node::new(88), Node::new(89));
            let policy = one_way(&sender, &receiver);
            let collection = sender.hold_bound("slow landing", policy.clone());
            assert_eq!(receiver.hold_bound("slow landing", policy), collection);
            for node in [&mut sender, &mut receiver] {
                node.store.track_held([collection]);
            }
            for fill in 0..6 {
                let blob = Blob::<UnknownBlob>::new(Bytes::from_source(vec![fill; 64]));
                let handle = blob.get_handle().raw;
                // Resident here already, so it is landed without a fetch.
                receiver.insert(vec![NetEvent::Blob(blob.clone())]);
                sender.insert(vec![
                    NetEvent::Blob(blob),
                    NetEvent::Held { collection, handle },
                ]);
            }
            sender.observe();
            receiver.observe();
            let start = |node: &Node, sends| {
                Exchange::start_one_way(
                    collection,
                    kind,
                    node.pinned(collection),
                    None,
                    sends,
                    !sends,
                )
            };
            let mut offer = start(&sender, true);
            let exchange = start(&receiver, false);
            let hosted = Hosted::new(receiver, &net);
            let (landing, mut landings) = mpsc::unbounded_channel();
            let (commands, _commands) = mpsc::unbounded_channel();
            let driver = Driver {
                connections: hosted.table.clone(),
                snapshots: hosted.lander.snapshots.subscribe(),
                landing,
                grants: mpsc::unbounded_channel().0,
                commands,
                id: 1,
                peer: sender.id(),
                collection,
                kind,
                lost: None,
            };
            let (script, driven) = tokio::io::duplex(1 << 16);
            let (mut recv, mut send) = tokio::io::split(script);
            let (driven_recv, driven_send) = tokio::io::split(driven);
            let reset = Arc::new(Mutex::new(None));
            let (acks, acked) = mpsc::unbounded_channel();
            let (_replace, replaced) = oneshot::channel();
            let task = tokio::spawn(async move {
                drive(
                    &driver,
                    exchange,
                    Box::new(Tx(driven_send, reset.clone())),
                    Box::new(Rx(driven_recv, reset)),
                    acked,
                    replaced,
                )
                .await
            });
            while let Some(frame) = offer.next_delta() {
                write(&mut send, frame).await;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            let mut waiting = 0;
            while let Ok((_, events)) = landings.try_recv() {
                waiting += events.len();
            }
            assert!(waiting >= 6, "{waiting}");
            let started = tokio::time::Instant::now();
            for _ in 0..waiting {
                tokio::time::sleep(Duration::from_secs(50)).await;
                assert!(!task.is_finished());
                acks.send((1, 0)).unwrap();
            }
            let mut told = 0;
            loop {
                match read(&mut recv).await.expect("the stream is open") {
                    Frame::Progress => told += 1,
                    Frame::Landed => break,
                    _ => {}
                }
            }
            assert!(started.elapsed() >= Duration::from_secs(300));
            assert_eq!(told, waiting - 1, "the last one is its LANDED");
            write(&mut send, Frame::Landed).await;
            let (ended, _) = task.await.unwrap();
            assert!(ended.landed && ended.confirmed, "{:?}", ended.failure);
        }

        async fn blocked_final_write_finishes(retire: bool) {
            let net = SimNet::new(0x3A2A, SimConfig::default());
            let mut node = Node::new(107);
            let collection = node.hold("blocked final LANDED", open());
            let kind = WalkKind::Commit;
            let exchange =
                Exchange::start(collection, kind, node.pinned(collection), None, true, true);
            let hosted = Hosted::new(node, &net);
            let (landing, _landings) = mpsc::unbounded_channel();
            let (commands, _commands) = mpsc::unbounded_channel();
            let driver = Driver {
                connections: hosted.table.clone(),
                snapshots: hosted.lander.snapshots.subscribe(),
                landing,
                grants: mpsc::unbounded_channel().0,
                commands,
                id: 1,
                peer: Node::new(108).id(),
                collection,
                kind,
                lost: None,
            };
            let (script, driven) = tokio::io::duplex(1 << 20);
            let (mut recv, mut send) = tokio::io::split(script);
            let (driven_recv, driven_send) = tokio::io::split(driven);
            let reset = Arc::new(Mutex::new(None));
            let attempted = Arc::new(Mutex::new(false));
            let (_acks, acked) = mpsc::unbounded_channel();
            let (replace, replaced) = oneshot::channel();
            let task_attempted = attempted.clone();
            let task_reset = reset.clone();
            let task = tokio::spawn(async move {
                drive(
                    &driver,
                    exchange,
                    Box::new(BlockLanded(
                        Tx(driven_send, task_reset.clone()),
                        task_attempted,
                    )),
                    Box::new(Rx(driven_recv, task_reset)),
                    acked,
                    replaced,
                )
                .await
            });
            write(
                &mut send,
                Frame::Subtree {
                    prefix: Vec::new(),
                    summary: PatchSummary::new(None, 0).unwrap(),
                },
            )
            .await;
            loop {
                if read(&mut recv).await == Some(Frame::Done) {
                    break;
                }
            }
            write(&mut send, Frame::Landed).await;
            write(&mut send, Frame::Done).await;
            for _ in 0..100 {
                if *attempted.lock().unwrap() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert!(
                *attempted.lock().unwrap(),
                "LANDED blocks after logical confirmation"
            );
            if retire {
                drop(replace);
            } else {
                tokio::time::advance(WALK_DEADLINE + Duration::from_secs(1)).await;
            }
            let (ended, duplicate) = tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("blocked final writer retires or times out")
                .unwrap();
            assert!(!duplicate);
            assert!(ended.confirmed);
            assert!(!ended.landed);
            assert!(ended.agreed.is_none());
            assert_eq!(*reset.lock().unwrap(), Some(RESET_WALK_FAILED));
        }

        #[tokio::test(start_paused = true)]
        async fn a_retired_driver_cancels_its_blocked_final_landed_write() {
            blocked_final_write_finishes(true).await;
        }

        #[tokio::test(start_paused = true)]
        async fn a_blocked_final_landed_write_has_a_progress_deadline() {
            blocked_final_write_finishes(false).await;
        }

        #[tokio::test(start_paused = true)]
        async fn a_failed_landed_write_cannot_leave_a_shared_agreement() {
            let net = SimNet::new(0x3A28, SimConfig::default());
            let mut node = Node::new(103);
            let collection = node.hold("LANDED write failure", open());
            node.commit(collection, 1);
            node.observe();
            let kind = WalkKind::Commit;
            let exchange =
                Exchange::start(collection, kind, node.pinned(collection), None, true, true);
            let hosted = Hosted::new(node, &net);
            let (landing, _landings) = mpsc::unbounded_channel();
            let (commands, _commands) = mpsc::unbounded_channel();
            let driver = Driver {
                connections: hosted.table.clone(),
                snapshots: hosted.lander.snapshots.subscribe(),
                landing,
                grants: mpsc::unbounded_channel().0,
                commands,
                id: 1,
                peer: Node::new(104).id(),
                collection,
                kind,
                lost: None,
            };
            let (script, driven) = tokio::io::duplex(1 << 20);
            let (mut recv, mut send) = tokio::io::split(script);
            let (driven_recv, driven_send) = tokio::io::split(driven);
            let reset = Arc::new(Mutex::new(None));
            let attempted = Arc::new(Mutex::new(false));
            let (_acks, acked) = mpsc::unbounded_channel();
            let (_replace, replaced) = oneshot::channel();
            let task_attempted = attempted.clone();
            let task_reset = reset.clone();
            let task = tokio::spawn(async move {
                drive(
                    &driver,
                    exchange,
                    Box::new(FailLanded(
                        Tx(driven_send, task_reset.clone()),
                        task_attempted,
                    )),
                    Box::new(Rx(driven_recv, task_reset)),
                    acked,
                    replaced,
                )
                .await
            });
            write(
                &mut send,
                Frame::Subtree {
                    prefix: Vec::new(),
                    summary: PatchSummary::new(None, 0).unwrap(),
                },
            )
            .await;
            let mut keys = Vec::new();
            loop {
                match read(&mut recv).await {
                    Some(Frame::Subtree { prefix: key, .. }) if key.len() == 32 => {
                        keys.push(<[u8; 32]>::try_from(key).unwrap())
                    }
                    Some(Frame::Done) => break,
                    Some(Frame::Subtree { .. }) => {}
                    other => panic!("our delta: {other:?}"),
                }
            }
            for key in keys {
                write(&mut send, Frame::ValueRequest { key }).await;
                let Some(Frame::Value { key: served, bytes }) = read(&mut recv).await else {
                    panic!("requested value");
                };
                assert_eq!(served, key);
                assert_eq!(
                    decode_record(collection, &bytes)
                        .unwrap()
                        .fingerprint()
                        .raw(),
                    key
                );
            }
            // The peer acknowledges our delta before ending its empty one.
            write(&mut send, Frame::Landed).await;
            write(&mut send, Frame::Done).await;
            let (ended, duplicate) = tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("failed write wakes/finishes the driver")
                .unwrap();
            assert!(
                *attempted.lock().unwrap(),
                "a real LANDED write was attempted"
            );
            assert!(!duplicate);
            assert!(ended.confirmed, "the peer's directional receipt arrived");
            assert!(!ended.landed, "our failed write is not a receipt");
            assert!(ended.agreed.is_none());
            assert_eq!(*reset.lock().unwrap(), Some(RESET_WALK_FAILED));
        }

        #[tokio::test(start_paused = true)]
        async fn a_failed_finish_after_writing_landed_cannot_leave_a_shared_agreement() {
            let net = SimNet::new(0x3A28, SimConfig::default());
            let mut node = Node::new(103);
            let collection = node.hold("LANDED write failure", open());
            node.commit(collection, 1);
            node.observe();
            let kind = WalkKind::Commit;
            let exchange =
                Exchange::start(collection, kind, node.pinned(collection), None, true, true);
            let hosted = Hosted::new(node, &net);
            let (landing, _landings) = mpsc::unbounded_channel();
            let (commands, _commands) = mpsc::unbounded_channel();
            let driver = Driver {
                connections: hosted.table.clone(),
                snapshots: hosted.lander.snapshots.subscribe(),
                landing,
                grants: mpsc::unbounded_channel().0,
                commands,
                id: 1,
                peer: Node::new(104).id(),
                collection,
                kind,
                lost: None,
            };
            let (script, driven) = tokio::io::duplex(1 << 20);
            let (mut recv, mut send) = tokio::io::split(script);
            let (driven_recv, driven_send) = tokio::io::split(driven);
            let reset = Arc::new(Mutex::new(None));
            let attempted = Arc::new(Mutex::new(false));
            let (_acks, acked) = mpsc::unbounded_channel();
            let (_replace, replaced) = oneshot::channel();
            let task_attempted = attempted.clone();
            let task_reset = reset.clone();
            let task = tokio::spawn(async move {
                drive(
                    &driver,
                    exchange,
                    Box::new(FailFinish(
                        Tx(driven_send, task_reset.clone()),
                        task_attempted,
                    )),
                    Box::new(Rx(driven_recv, task_reset)),
                    acked,
                    replaced,
                )
                .await
            });
            write(
                &mut send,
                Frame::Subtree {
                    prefix: Vec::new(),
                    summary: PatchSummary::new(None, 0).unwrap(),
                },
            )
            .await;
            let mut keys = Vec::new();
            loop {
                match read(&mut recv).await {
                    Some(Frame::Subtree { prefix: key, .. }) if key.len() == 32 => {
                        keys.push(<[u8; 32]>::try_from(key).unwrap())
                    }
                    Some(Frame::Done) => break,
                    Some(Frame::Subtree { .. }) => {}
                    other => panic!("our delta: {other:?}"),
                }
            }
            for key in keys {
                write(&mut send, Frame::ValueRequest { key }).await;
                let Some(Frame::Value { key: served, bytes }) = read(&mut recv).await else {
                    panic!("requested value");
                };
                assert_eq!(served, key);
                assert_eq!(
                    decode_record(collection, &bytes)
                        .unwrap()
                        .fingerprint()
                        .raw(),
                    key
                );
            }
            // The peer acknowledges our delta before ending its empty one.
            write(&mut send, Frame::Landed).await;
            write(&mut send, Frame::Done).await;
            let (ended, duplicate) = tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("failed write wakes/finishes the driver")
                .unwrap();
            assert!(
                *attempted.lock().unwrap(),
                "a real stream shutdown was attempted"
            );
            assert!(!duplicate);
            assert!(ended.confirmed, "the peer's directional receipt arrived");
            assert!(
                ended.landed,
                "LANDED really crossed before the failed finish"
            );
            assert!(ended.agreed.is_none());
            assert_eq!(*reset.lock().unwrap(), Some(RESET_WALK_FAILED));
        }

        /// The task's driver over a simulated connection into another
        /// task's, both ways, as cached RIBLT. (a) Fifty records to an empty
        /// peer: all land, each body once and unasked, and both sides
        /// confirm the same root. (b) Equal sets again: one ROOT each way
        /// and no cell or body; a record the peer then commits comes back as
        /// its one body. (c) A peer holding forty of the fifty from
        /// elsewhere is sent exactly the missing values. (d) A peer with no
        /// current connection gets no exchange at all.
        #[tokio::test(start_paused = true)]
        async fn an_exchange_over_a_connection_lands_confirms_and_prunes() {
            let (net, sender, mut empty, collection, records) = pair(0x3A1F, (57, 58), 50);
            let kind = WalkKind::Commit;
            let root = summary(
                kind,
                sender
                    .lander
                    .node
                    .lock()
                    .unwrap()
                    .pinned(collection)
                    .repair(),
            );
            let all = records.iter().copied().collect::<BTreeSet<_>>();
            let _connection = sender.table.connect(empty.peer).await.unwrap();

            // (a) Everything lands, and both sides confirm the union.
            let from = sender.taps.len();
            let health = sender.exchange(empty.peer, collection, kind).await;
            assert!(health.pushes.last_ok, "{health:?}");
            assert_eq!((health.pushes.ok, health.pushes.failed), (1, 0));
            assert_eq!(health.confirmed.commits, Some(root));
            let (sent, heard) = crossed(&sender.taps, from, empty.peer);
            assert_eq!(count(&heard, FRAME_VALUE_REQUEST), 0);
            assert_eq!(count(&sent, FRAME_VALUE), 50);
            assert_eq!(count(&heard, FRAME_VALUE), 0);
            assert_eq!(empty.records(collection), all);
            let other = empty.health(collection, sender.peer).unwrap();
            assert!(other.receives.last_ok && other.pushes.last_ok, "{other:?}");
            assert_eq!(other.confirmed.commits, Some(root));
            assert_eq!(other.received.commits, Some(root));
            assert_eq!(
                empty.events.try_recv(),
                Ok(Event::Receiving { collection, kind })
            );
            assert_eq!(
                empty.events.try_recv(),
                Ok(Event::Received {
                    collection,
                    kind,
                    landed: true
                })
            );

            // (b) Equal sets: one ROOT each way, no cell, no body.
            let from = sender.taps.len();
            let health = sender.exchange(empty.peer, collection, kind).await;
            assert_eq!((health.pushes.ok, health.pushes.failed), (2, 0));
            let (sent, heard) = crossed(&sender.taps, from, empty.peer);
            assert_eq!(sent, [FRAME_OPEN, FRAME_RIBLT_ROOT]);
            assert_eq!(heard, [FRAME_RIBLT_ROOT]);

            // The peer commits a record of its own: it comes back as one
            // body, and nothing goes the other way.
            let own = empty.commit(collection, 1_000);
            let from = sender.taps.len();
            let health = sender.exchange(empty.peer, collection, kind).await;
            assert_eq!((health.pushes.ok, health.pushes.failed), (3, 0));
            let (sent, heard) = crossed(&sender.taps, from, empty.peer);
            assert_eq!(count(&sent, FRAME_VALUE), 0);
            assert_eq!(count(&heard, FRAME_VALUE), 1);
            assert_eq!(count(&sent, FRAME_VALUE_REQUEST), 0);
            assert_eq!(count(&heard, FRAME_VALUE_REQUEST), 0);
            assert!(
                sender
                    .records(collection)
                    .iter()
                    .any(|record| record.fingerprint().raw() == own)
            );
            assert_eq!(sender.records(collection).len(), 51);

            // (c) A peer that holds forty of the fifty is sent the rest.
            let mut partial = Node::new(59);
            partial.hold("pair", open());
            for record in &records[..40] {
                partial.store.insert(*record).unwrap();
            }
            partial.observe();
            let partial = Hosted::new(partial, &net);
            let _connection = sender.table.connect(partial.peer).await.unwrap();
            let from = sender.taps.len();
            let health = sender.exchange(partial.peer, collection, kind).await;
            assert!(health.pushes.last_ok, "{health:?}");
            let (sent, heard) = crossed(&sender.taps, from, partial.peer);
            // The ten of the fifty, and the peer's own record landed above.
            assert_eq!(count(&sent, FRAME_VALUE), 11);
            assert_eq!(count(&heard, FRAME_VALUE), 0);
            assert_eq!(count(&heard, FRAME_VALUE_REQUEST), 0);
            assert_eq!(partial.records(collection).len(), 51);
            assert!(partial.records(collection).is_superset(&all));

            // (d) A peer with no current connection gets no exchange.
            let stranger = Node::new(61).id();
            sender.walks.open(stranger, collection, kind);
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(sender.health(collection, stranger).is_none());
        }

        /// A one-way Prefix offer against an agreed tree: after A has
        /// offered B its 300 records once, A commits ten more and offers
        /// again. Its delta is the agreed tree's difference, so the shared
        /// subtrees cost nothing beyond the root path: A announces exactly
        /// the nodes on the paths to its ten, ten leaves and ten bodies, and
        /// B asks for nothing.
        #[tokio::test(start_paused = true)]
        async fn a_shared_subtree_costs_one_frame_per_direction() {
            let (_net, a, b, collection, _) = pair_with(0x3A22, (62, 63), 300, true);
            let kind = WalkKind::Commit;
            let _connection = a.table.connect(b.peer).await.unwrap();
            let health = a.exchange(b.peer, collection, kind).await;
            assert!(health.pushes.last_ok, "{health:?}");
            let shared = summary(
                kind,
                a.lander.node.lock().unwrap().pinned(collection).repair(),
            );
            assert_eq!(health.confirmed.commits, Some(shared));
            assert_eq!(b.records(collection).len(), 300);

            let own = (0..10)
                .map(|data| a.commit(collection, 1_000 + data))
                .collect::<Vec<_>>();
            let from = a.taps.len();
            let health = a.exchange(b.peer, collection, kind).await;
            assert!(health.pushes.last_ok, "{health:?}");
            assert_eq!((health.pushes.ok, health.pushes.failed), (2, 0));
            let received = b.health(collection, a.peer).unwrap();
            assert!(received.receives.last_ok, "{received:?}");
            assert_eq!(health.confirmed.commits, received.confirmed.commits);
            assert_eq!(b.records(collection), a.records(collection));
            assert_eq!(b.records(collection).len(), 310);

            let (sent, heard) = crossed(&a.taps, from, b.peer);
            let pinned = a.lander.node.lock().unwrap().pinned(collection);
            let expected = paths(pinned.repair().records().commits(), &own);
            assert!(expected.contains(&Vec::new()));
            assert_eq!(
                count(&sent, FRAME_ROOT) + count(&sent, FRAME_NODE),
                expected.len(),
                "{sent:?}"
            );
            assert_eq!(count(&sent, FRAME_LEAF), 10);
            assert_eq!(count(&sent, FRAME_VALUE), 10);
            assert_eq!(count(&heard, FRAME_VALUE_REQUEST), 0);
            assert_eq!(count(&heard, FRAME_LEAF) + count(&heard, FRAME_NODE), 0);
            eprintln!(
                "W8_AGREED_SHARED one_way nodes={} leaves=10 values=10 value_requests=0 fixture=prior_agreement_plus_10 scheduler=sim_zero_stream_latency",
                expected.len()
            );
        }

        /// After one cached RIBLT exchange, seven records appended on one
        /// side and three on the other cross as exactly seven and three
        /// bodies, unasked, and both sides confirm the same union.
        #[tokio::test(start_paused = true)]
        async fn an_incremental_exchange_skips_what_was_agreed_and_lands_only_the_new() {
            let (_net, a, b, collection, _) = pair(0x3A23, (64, 65), 300);
            let kind = WalkKind::Commit;
            let _connection = a.table.connect(b.peer).await.unwrap();
            let health = a.exchange(b.peer, collection, kind).await;
            assert!(health.pushes.last_ok, "{health:?}");
            let agreed = health.confirmed.commits;
            assert_eq!(
                b.health(collection, a.peer).unwrap().confirmed.commits,
                agreed
            );
            assert_eq!(b.records(collection).len(), 300);

            let seven = (0..7)
                .map(|data| a.commit(collection, 1_000 + data))
                .collect::<Vec<_>>();
            let three = (0..3)
                .map(|data| b.commit(collection, 2_000 + data))
                .collect::<Vec<_>>();
            let from = a.taps.len();
            let health = a.exchange(b.peer, collection, kind).await;
            assert!(health.pushes.last_ok, "{health:?}");
            let health_b = b.health(collection, a.peer).unwrap();
            assert!(
                health_b.pushes.last_ok && health_b.receives.last_ok,
                "{health_b:?}"
            );
            assert_eq!(health.confirmed.commits, health_b.confirmed.commits);
            assert_ne!(health.confirmed.commits, agreed);
            assert_eq!(a.records(collection).len(), 310);
            assert_eq!(b.records(collection), a.records(collection));
            let (sent, heard) = crossed(&a.taps, from, b.peer);
            assert_eq!(count(&sent, FRAME_VALUE), seven.len());
            assert_eq!(count(&heard, FRAME_VALUE), three.len());
            assert_eq!(count(&sent, FRAME_VALUE_REQUEST), 0);
            assert_eq!(count(&heard, FRAME_VALUE_REQUEST), 0);
            assert_eq!(count(&sent, FRAME_SUBTREE) + count(&heard, FRAME_SUBTREE), 0);
            eprintln!(
                "W8_INCREMENTAL cached values_sent={} values_received={} value_requests=0 scheduler=sim_zero_stream_latency",
                seven.len(),
                three.len()
            );
        }

        /// Both sides open a cached RIBLT exchange of the same tree within
        /// one round trip: the stream the smaller peer id opened survives and
        /// lands, the other is reset and counted nowhere.
        #[tokio::test(start_paused = true)]
        async fn simultaneous_opens_keep_the_smaller_peer_s_stream() {
            let (_net, a, b, collection, _) = pair(0x3A24, (66, 67), 100);
            let kind = WalkKind::Commit;
            let _connection = a.table.connect(b.peer).await.unwrap();
            // The accepted connection is current at B once its opening
            // frame is read.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let (smaller, larger) = if a.peer < b.peer { (&a, &b) } else { (&b, &a) };
            a.walks.open(b.peer, collection, kind);
            b.walks.open(a.peer, collection, kind);
            let health_a = a.ended(b.peer, collection, None).await;
            let health_b = b.ended(a.peer, collection, None).await;
            for health in [&health_a, &health_b] {
                assert!(
                    health.pushes.last_ok && health.receives.last_ok,
                    "{health:?}"
                );
                assert_eq!((health.pushes.ok, health.pushes.failed), (1, 0));
                assert_eq!((health.receives.ok, health.receives.failed), (1, 0));
            }
            assert_eq!(health_a.confirmed.commits, health_b.confirmed.commits);
            assert_eq!(b.records(collection).len(), 100);

            // Each side opened one stream and heard the other's Open.
            for (side, other) in [(&a, b.peer), (&b, a.peer)] {
                let (sent, heard) = crossed(&side.taps, 0, other);
                assert_eq!(count(&sent, FRAME_OPEN), 1);
                assert_eq!(count(&heard, FRAME_OPEN), 1);
            }
            // On the smaller side, the stream that carried a ROOT both ways
            // is the one it opened; on the larger side, the one it accepted.
            for (side, other, opened) in
                [(smaller, larger.peer, true), (larger, smaller.peer, false)]
            {
                let crossed = walked(&side.taps, 0, other);
                let streams = crossed
                    .iter()
                    .map(|crossed| crossed.stream)
                    .collect::<BTreeSet<_>>();
                assert_eq!(streams.len(), 2);
                let rooted = |stream, sent| {
                    crossed.iter().any(|crossed| {
                        crossed.stream == stream
                            && crossed.sent == sent
                            && crossed.kind == FRAME_RIBLT_ROOT
                    })
                };
                let survivor = streams
                    .iter()
                    .copied()
                    .find(|stream| rooted(*stream, true) && rooted(*stream, false))
                    .expect("one stream carried a ROOT both ways");
                let open = crossed
                    .iter()
                    .find(|crossed| crossed.stream == survivor && crossed.kind == FRAME_OPEN)
                    .unwrap();
                assert_eq!(open.sent, opened);
                let loser = streams
                    .iter()
                    .copied()
                    .find(|stream| *stream != survivor)
                    .unwrap();
                assert!(!(rooted(loser, true) && rooted(loser, false)));
                assert!(
                    !crossed
                        .iter()
                        .any(|crossed| crossed.stream == loser && crossed.kind == FRAME_VALUE),
                    "no body crosses on the reset stream"
                );
            }
        }

        /// A one-way offer cut after some values landed leaves them, fails
        /// and agrees on nothing. The next offer, driven by the walks task
        /// over a connection, carries at least the rest and at most the
        /// whole tree, nobody asks for anything, and it lands.
        #[tokio::test(start_paused = true)]
        async fn an_exchange_cut_mid_way_leaves_what_landed_and_the_next_asks_for_the_rest() {
            let net = SimNet::new(
                0x3A25,
                SimConfig {
                    latency: Duration::from_millis(10)..Duration::from_millis(10),
                },
            );
            let kind = WalkKind::Commit;
            let mut sender = Node::new(68);
            let mut receiver = Node::new(69);
            let policy = one_way(&sender, &receiver);
            let collection = sender.hold_bound("cut", policy.clone());
            let records = (0..300)
                .map(|data| sender.commit(collection, data))
                .collect::<BTreeSet<_>>();
            sender.observe();
            let root = summary(kind, sender.pinned(collection).repair());
            receiver.hold_bound("cut", policy);
            receiver.observe();
            let receiver = Hosted::new(receiver, &net);

            // The first, scripted, answers fifty values and drops the
            // stream.
            let (send, recv, reset) = receiving_cut(&receiver, &sender, collection).await;
            // Writes into the duplex buffer are not insertion receipts. Make
            // this test's "cut after landing" premise explicit before closing
            // either half; a write error may otherwise retire the reader before
            // it consumes any of those buffered bodies.
            tokio::time::timeout(Duration::from_secs(5), async {
                while receiver.records(collection).len() != 50 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the fifty answered bodies actually landed before the cut");
            let before_cut = receiver.records(collection).len();
            assert_eq!(before_cut, 50);
            assert!(before_cut < records.len(), "the transfer is still incomplete");
            assert!(receiver.health(collection, sender.id()).is_none_or(|health| {
                health.receives.ok == 0
                    && health.received.commits.is_none()
                    && health.confirmed.commits.is_none()
            }), "no full receive or shared root before the cut");
            drop((send, recv));
            assert_eq!(reset.await, Some(RESET_WALK_FAILED));
            for _ in 0..100 {
                tokio::time::sleep(Duration::from_millis(10)).await;
                if receiver
                    .health(collection, sender.id())
                    .is_some_and(|health| health.receives.failed == 1)
                {
                    break;
                }
            }
            let landed = receiver.records(collection).len();
            assert!(landed > 0 && landed < 300, "{landed} landed");
            let health = receiver.health(collection, sender.id()).unwrap();
            assert!(!health.receives.last_ok && health.received.commits.is_none());
            // This side only receives, and no union was agreed.
            assert_eq!(health.pushes.ok + health.pushes.failed, 0);
            assert!(health.confirmed.commits.is_none());

            // The sender agreed on nothing, and the next offer carries the
            // rest.
            let sender = Hosted::new(sender, &net);
            assert!(sender.health(collection, receiver.peer).is_none());
            let _connection = sender.table.connect(receiver.peer).await.unwrap();
            let from = sender.taps.len();
            let health = sender.exchange(receiver.peer, collection, kind).await;
            assert!(health.pushes.last_ok, "{health:?}");
            assert_eq!(health.confirmed.commits, Some(root));
            let (sent, heard) = crossed(&sender.taps, from, receiver.peer);
            assert_eq!(count(&heard, FRAME_VALUE_REQUEST), 0);
            assert!((300 - landed..=300).contains(&count(&sent, FRAME_VALUE)));
            assert_eq!(receiver.records(collection), records);
        }

        /// Open a scripted offer from `sender` to `receiver` and stream
        /// until fifty bodies were written: the halves, still open, and the
        /// task's reset of the stream once they drop.
        async fn receiving_cut(
            receiver: &Hosted,
            sender: &Node,
            collection: CollectionHandle,
        ) -> (
            WriteHalf<DuplexStream>,
            ReadHalf<DuplexStream>,
            impl Future<Output = Option<u32>>,
        ) {
            let (mut send, mut recv, reset_code) = receiver.open(sender.id(), collection);
            assert!(
                !stream(sender, collection, &mut send, &mut recv, 50, None)
                    .await
                    .0
            );
            (send, recv, async move { reset(&reset_code).await })
        }

        /// A references exchange whose one held blob takes longer than the
        /// walk deadline to transfer still lands: the fetch is held to
        /// progress between chunks, not to a deadline for the whole blob,
        /// and after DONE the sender waits for LANDED as long as the receiver
        /// says that it moves.
        #[tokio::test(start_paused = true)]
        async fn a_references_exchange_lands_while_one_held_blob_outlasts_the_walk_deadline() {
            let net = SimNet::new(
                0x3A26,
                SimConfig {
                    latency: Duration::from_millis(10)..Duration::from_millis(10),
                },
            );
            let kind = WalkKind::References;
            // Six writes twenty seconds apart: two minutes for one blob.
            let (sender, collection, root, handles, receiver) =
                holding(&net, (70, 71), &[7], Duration::from_secs(20), 1 << 18);
            let mut receiver = Hosted::new(receiver, &net);
            let _connection = sender.table.connect(receiver.peer).await.unwrap();
            let from = sender.taps.len();
            let started = tokio::time::Instant::now();
            let health = sender.exchange(receiver.peer, collection, kind).await;
            assert!(health.pushes.last_ok, "{health:?}");
            assert_eq!((health.pushes.ok, health.pushes.failed), (1, 0));
            let took = started.elapsed();
            assert!(took > WALK_DEADLINE, "{took:?}");
            let (sent, heard) = crossed(&sender.taps, from, receiver.peer);
            assert_eq!(heard.last(), Some(&FRAME_LANDED));
            assert!(count(&sent, FRAME_LEAF) >= 1);
            assert!(holds(
                &receiver.lander.node.lock().unwrap(),
                collection,
                root,
                &handles
            ));
            assert_eq!(
                receiver.events.try_recv(),
                Ok(Event::Receiving { collection, kind })
            );
            assert_eq!(
                receiver.events.try_recv(),
                Ok(Event::Received {
                    collection,
                    kind,
                    landed: true
                })
            );
        }

        /// A fetch phase longer than the walk deadline, two held blobs the
        /// sender serves one at a time, resets neither end: the receiver says
        /// that it moves while bytes arrive, and the sender waits for LANDED.
        #[tokio::test(start_paused = true)]
        async fn a_references_fetch_phase_longer_than_the_walk_deadline_resets_neither_end() {
            let net = SimNet::new(
                0x3A27,
                SimConfig {
                    latency: Duration::from_millis(10)..Duration::from_millis(10),
                },
            );
            let kind = WalkKind::References;
            // Four writes fifteen seconds apart per blob, one blob at a
            // time: each fetch within the deadline, the two together past it.
            let (sender, collection, root, handles, receiver) =
                holding(&net, (72, 73), &[8, 9], Duration::from_secs(15), 1 << 20);
            let receiver = Hosted::new(receiver, &net);
            let _connection = sender.table.connect(receiver.peer).await.unwrap();
            let from = sender.taps.len();
            let started = tokio::time::Instant::now();
            let health = sender.exchange(receiver.peer, collection, kind).await;
            assert!(health.pushes.last_ok, "{health:?}");
            assert_eq!((health.pushes.ok, health.pushes.failed), (1, 0));
            let took = started.elapsed();
            assert!(took > WALK_DEADLINE, "{took:?}");
            let (_, heard) = crossed(&sender.taps, from, receiver.peer);
            assert_eq!(heard.last(), Some(&FRAME_LANDED));
            let received = receiver.health(collection, sender.peer).unwrap();
            assert!(received.receives.last_ok, "{received:?}");
            assert_eq!((received.receives.ok, received.receives.failed), (1, 0));
            assert!(holds(
                &receiver.lander.node.lock().unwrap(),
                collection,
                root,
                &handles
            ));
        }

        /// A References fetch of four minutes at a steady trickle keeps its walk
        /// on both ends even before neighbour status is set (under five minutes).
        #[tokio::test(start_paused = true)]
        async fn a_references_fetch_of_minutes_at_a_trickle_lands() {
            let net = SimNet::new(0x3A29, SimConfig::default());
            let kind = WalkKind::References;
            // Sixteen pieces fifteen seconds apart.
            let (sender, collection, root, handles, receiver) =
                holding(&net, (74, 75), &[10], Duration::from_secs(15), 1 << 16);
            let receiver = Hosted::new(receiver, &net);
            let _connection = sender.table.connect(receiver.peer).await.unwrap();
            let started = tokio::time::Instant::now();
            let health = sender.exchange(receiver.peer, collection, kind).await;
            assert!(health.pushes.last_ok, "{health:?}");
            assert!(started.elapsed() > 3 * WALK_DEADLINE, "{:?}", started.elapsed());
            assert!(holds(
                &receiver.lander.node.lock().unwrap(),
                collection,
                root,
                &handles
            ));
        }

        /// A neighbour `blob/1` transfer that outlasts the 300 s total request
        /// deadline lands as long as bytes keep moving within the idle bound.
        #[tokio::test(start_paused = true)]
        async fn a_neighbour_blob_fetch_longer_than_the_total_request_deadline_lands() {
            let net = SimNet::new(0x3A36, SimConfig::default());
            let kind = WalkKind::References;
            // Thirty-two pieces fifteen seconds apart (~480 s > 300 s REQUEST_DEADLINE).
            let (sender, collection, root, handles, receiver) =
                holding(&net, (92, 93), &[15], Duration::from_secs(15), 1 << 15);
            let receiver = Hosted::new(receiver, &net);
            let _connection = sender.table.connect(receiver.peer).await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
            sender.table.current(receiver.peer).unwrap().set_neighbour(true);
            let started = tokio::time::Instant::now();
            let health = sender.exchange(receiver.peer, collection, kind).await;
            assert!(health.pushes.last_ok, "{health:?}");
            assert_eq!((health.pushes.ok, health.pushes.failed), (1, 0));
            assert!(
                started.elapsed() > crate::connection::REQUEST_DEADLINE + Duration::from_secs(60),
                "{:?}",
                started.elapsed()
            );
            assert!(holds(
                &receiver.lander.node.lock().unwrap(),
                collection,
                root,
                &handles
            ));
        }

        /// The same 480 s trickle from a stranger (not a neighbour) is still
        /// cut off at the 300 s total request deadline so a stranger cannot hold
        /// a permit indefinitely.
        #[tokio::test(start_paused = true)]
        async fn a_stranger_blob_fetch_longer_than_the_total_request_deadline_ends() {
            let net = SimNet::new(0x3A37, SimConfig::default());
            let kind = WalkKind::References;
            let (sender, collection, _, _, receiver) =
                holding(&net, (94, 95), &[16], Duration::from_secs(15), 1 << 15);
            let receiver = Hosted::new(receiver, &net);
            let _connection = sender.table.connect(receiver.peer).await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
            let started = tokio::time::Instant::now();
            let health = sender.exchange(receiver.peer, collection, kind).await;
            assert_eq!((health.pushes.ok, health.pushes.failed), (0, 1));
            let took = started.elapsed();
            assert!(
                took >= crate::connection::REQUEST_DEADLINE
                    && took < crate::connection::REQUEST_DEADLINE + Duration::from_secs(60),
                "{took:?}"
            );
        }

        /// Eight concurrent blobs each taking > 60 s fill every served slot on
        /// the connection. Because the opener cap matches the server's served
        /// cap, a small blob from another collection waits in the opener's
        /// progress-watched line instead of starving in the server's queue, and
        /// lands on its first walk.
        #[tokio::test(start_paused = true)]
        async fn a_small_fetch_behind_eight_minute_long_blobs_lands() {
            let net = SimNet::new(0x3A38, SimConfig::default());
            let kind = WalkKind::References;
            // Eight 1 MiB blobs, 8 pieces * 12 s = ~96 s each (> 60 s WALK_DEADLINE).
            let fills = (170..178).collect::<Vec<_>>();
            let (sender, busy, _, _, mut receiver) =
                holding(&net, (96, 97), &fills, Duration::from_secs(12), 1 << 17);
            sender.table.service().at_once.add_permits(63);
            let policy = one_way(&Node::new(96), &receiver);
            let small = holding_another(&sender, &mut receiver, policy);
            let receiver = Hosted::new(receiver, &net);
            let _connection = sender.table.connect(receiver.peer).await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
            sender.table.current(receiver.peer).unwrap().set_neighbour(true);
            sender.walks.open(receiver.peer, busy, kind);
            tokio::time::sleep(Duration::from_secs(5)).await;
            let started = tokio::time::Instant::now();
            let health = sender.exchange(receiver.peer, small, kind).await;
            assert_eq!((health.pushes.ok, health.pushes.failed), (1, 0));
            assert!(
                started.elapsed() > WALK_DEADLINE,
                "small fetch should have waited past WALK_DEADLINE behind the 8 active blobs: {:?}",
                started.elapsed()
            );
        }

        /// Beside `holding`, which is the busy collection: one more that the
        /// sender holds one blob of, whose descriptor links `policy`.
        fn holding_another(
            sender: &Hosted<PacedBlobs>,
            receiver: &mut Node,
            policy: triblespace_core::trible::Fragment,
        ) -> CollectionHandle {
            let collection = receiver.hold_bound("another", policy.clone());
            receiver.store.track_held([collection]);
            receiver.observe();
            let mut node = sender.lander.node.lock().unwrap();
            assert_eq!(node.hold_bound("another", policy), collection);
            node.store.track_held([collection]);
            let blob = Blob::<UnknownBlob>::new(Bytes::from_source(vec![200; 1 << 10]));
            let handle = blob.get_handle().raw;
            node.insert(vec![
                NetEvent::Blob(blob),
                NetEvent::Held { collection, handle },
            ]);
            node.observe();
            let snapshot = node.snapshot();
            sender.lander.snapshots.send_replace(Some(snapshot));
            collection
        }

        /// The walk of a collection whose blob never arrives ends while
        /// another collection's blob arrives steadily on the same connection,
        /// and that one lands. Its fetch holds a request permit and waits for
        /// its first byte: the sender serves one request at a time.
        #[tokio::test(start_paused = true)]
        async fn another_collection_s_fetch_keeps_no_walk_alive() {
            for two_way in [false, true] {
                let net = SimNet::new(0x3A2A, SimConfig::default());
                let kind = WalkKind::References;
                let (sender, busy, busy_root, busy_handles, mut receiver) =
                    holding(&net, (76, 77), &[11], Duration::from_secs(15), 1 << 16);
                let policy = if two_way { open().fragment() } else { one_way(&Node::new(76), &receiver) };
                let stalled = holding_another(&sender, &mut receiver, policy);
                let receiver = Hosted::new(receiver, &net);
                let _connection = sender.table.connect(receiver.peer).await.unwrap();
                tokio::time::sleep(Duration::from_secs(1)).await;
                sender.walks.open(receiver.peer, busy, kind);
                tokio::time::sleep(Duration::from_secs(10)).await;
                let started = tokio::time::Instant::now();
                let health = sender.exchange(receiver.peer, stalled, kind).await;
                let took = started.elapsed();
                assert_eq!((health.pushes.ok, health.pushes.failed), (0, 1));
                assert!((59..=81).contains(&took.as_secs()), "{took:?}");
                assert!(sender.health(busy, receiver.peer).is_none_or(|busy| {
                    busy.pushes.ok + busy.pushes.failed == 0
                }), "the busy walk still runs");
                let health = sender.ended(receiver.peer, busy, None).await;
                assert!(health.pushes.last_ok, "{health:?}");
                assert!(holds(
                    &receiver.lander.node.lock().unwrap(),
                    busy,
                    busy_root,
                    &busy_handles
                ));
            }
        }

        /// Every request permit of the connection is held by a stream that
        /// moves nothing: the walk whose fetch waits for one ends, and its
        /// fetch with it, which leaves the line.
        #[tokio::test(start_paused = true)]
        async fn a_fetch_behind_a_line_that_stands_still_ends_its_walk() {
            let net = SimNet::new(0x3A2D, SimConfig::default());
            let kind = WalkKind::References;
            let (sender, collection, _, _, receiver) =
                holding(&net, (82, 83), &[13], Duration::ZERO, 1 << 20);
            let receiver = Hosted::new(receiver, &net);
            let _connection = sender.table.connect(receiver.peer).await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
            let to_sender = receiver.table.current(sender.peer).unwrap();
            let mut permits = Vec::new();
            for _ in 0..crate::connection::MAX_REQUESTS_PER_CONNECTION {
                permits.push(to_sender.open_bi().await.unwrap());
            }
            let started = tokio::time::Instant::now();
            let health = sender.exchange(receiver.peer, collection, kind).await;
            let took = started.elapsed();
            assert_eq!((health.pushes.ok, health.pushes.failed), (0, 1));
            assert!((59..=81).contains(&took.as_secs()), "{took:?}");
            let asked = || sender.table.service().asked.load(Ordering::SeqCst);
            let before = asked();
            permits.clear();
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(asked(), before, "its fetch ended with it");
        }

        /// A line in which nothing ends moves while one of its sixteen requests
        /// receives bytes: for four minutes the fetch behind it keeps its walk,
        /// then it lands.
        #[tokio::test(start_paused = true)]
        async fn a_fetch_behind_a_line_that_trickles_keeps_its_place_and_lands() {
            let net = SimNet::new(0x3A35, SimConfig::default());
            let kind = WalkKind::References;
            let (sender, busy, _, _, mut receiver) =
                holding(&net, (90, 91), &[14], Duration::from_secs(15), 1 << 16);
            let policy = one_way(&Node::new(90), &receiver);
            let small = holding_another(&sender, &mut receiver, policy);
            let receiver = Hosted::new(receiver, &net);
            let _connection = sender.table.connect(receiver.peer).await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
            sender.walks.open(receiver.peer, busy, kind);
            tokio::time::sleep(Duration::from_secs(10)).await;
            let to_sender = receiver.table.current(sender.peer).unwrap();
            let mut permits = Vec::new();
            for _ in 1..crate::connection::MAX_REQUESTS_PER_CONNECTION {
                permits.push(to_sender.open_bi().await.unwrap());
            }
            let started = tokio::time::Instant::now();
            let health = sender.exchange(receiver.peer, small, kind).await;
            assert_eq!((health.pushes.ok, health.pushes.failed), (1, 0));
            assert!(started.elapsed() > 3 * WALK_DEADLINE, "{:?}", started.elapsed());
        }

        /// A collection with one small blob asks behind another's long line of
        /// slow ones, in either walk: it waits for over a minute and a half
        /// without a byte, keeps its place and its one walk on both ends, and
        /// lands.
        #[tokio::test(start_paused = true)]
        async fn a_fetch_behind_a_line_that_moves_keeps_its_place_and_lands() {
            for two_way in [false, true] {
                let net = SimNet::new(0x3A2E, SimConfig::default());
                let kind = WalkKind::References;
                // Served eight at a time, each for about half a minute.
                let fills = (100..164).collect::<Vec<_>>();
                let (sender, busy, _, _, mut receiver) =
                    holding(&net, (84, 85), &fills, Duration::from_secs(3), 1 << 18);
                sender.table.service().at_once.add_permits(63);
                let policy = if two_way { open().fragment() } else { one_way(&Node::new(84), &receiver) };
                let small = holding_another(&sender, &mut receiver, policy);
                let receiver = Hosted::new(receiver, &net);
                let _connection = sender.table.connect(receiver.peer).await.unwrap();
                tokio::time::sleep(Duration::from_secs(1)).await;
                sender.walks.open(receiver.peer, busy, kind);
                tokio::time::sleep(Duration::from_secs(2)).await;
                let started = tokio::time::Instant::now();
                let health = sender.exchange(receiver.peer, small, kind).await;
                let took = started.elapsed();
                assert_eq!((health.pushes.ok, health.pushes.failed), (1, 0), "{took:?}");
                assert!(took > Duration::from_secs(90), "{took:?}");
                let received = receiver.health(small, sender.peer).unwrap();
                assert_eq!((received.receives.ok, received.receives.failed), (1, 0));
                assert!(
                    sender.health(busy, receiver.peer).is_none_or(|busy| busy.pushes.failed == 0),
                    "its line moved to its end"
                );
            }
        }

        /// A peer that lives and accepts no stream allows 100 of them. Walks
        /// and requests past those end within a minute of being opened, and no
        /// collection's walk is left running.
        #[tokio::test(start_paused = true)]
        async fn a_peer_that_allows_no_more_streams_holds_no_walk_and_no_request() {
            let net = SimNet::new(0x3A2C, SimConfig::default());
            let mut node = Node::new(80);
            let collections = (0..120)
                .map(|n| node.hold(&format!("opened {n}"), open()))
                .collect::<Vec<_>>();
            for collection in &collections {
                node.commit(*collection, 1);
            }
            node.observe();
            let mut hung = net.join(&Node::new(81).key);
            let hung_id = hung.transport.local_id();
            let sender = Hosted::new(node, &net);
            let connection = sender.table.connect(hung_id).await.unwrap();
            let _alive = hung.incoming.recv().await.unwrap();
            let started = tokio::time::Instant::now();
            for collection in &collections {
                sender.walks.open(hung_id, *collection, WalkKind::Commit);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            let request = connection.open_bi().await;
            assert!(request.is_err() && started.elapsed() < Duration::from_secs(62));
            let failed = |collection: &CollectionHandle| {
                sender
                    .health(*collection, hung_id)
                    .is_some_and(|health| health.pushes.failed == 1)
            };
            while !collections.iter().all(failed) {
                tokio::time::sleep(Duration::from_secs(1)).await;
                assert!(started.elapsed() < Duration::from_secs(82), "still running");
            }
        }

        /// A peer whose landing died after the difference was proven: the walk
        /// that waits for it ends, while the walks of 34 other collections keep
        /// the connection busy and go on agreeing.
        #[tokio::test(start_paused = true)]
        async fn a_peer_whose_landing_died_ends_its_walk_on_a_busy_connection() {
            let net = SimNet::new(0x3A2B, SimConfig::default());
            let mut nodes = [Node::new(78), Node::new(79)];
            let held = nodes.each_mut().map(|node| {
                (0..35)
                    .map(|n| node.hold(&format!("busy {n}"), open()))
                    .collect::<Vec<_>>()
            });
            assert_eq!(held[0], held[1]);
            let [collections, _] = held;
            let record = nodes[0].commit(collections[0], 1);
            for node in &mut nodes {
                node.observe();
            }
            let [sender, receiver] = nodes.map(|node| Hosted::new(node, &net));
            let _connection = sender.table.connect(receiver.peer).await.unwrap();
            // Its landing panics at the first value and never runs again.
            let lander = receiver.lander.clone();
            std::thread::spawn(move || {
                let _held = lander.node.lock().unwrap();
                panic!("the store is gone");
            })
            .join()
            .unwrap_err();
            let kind = WalkKind::Commit;
            sender.walks.open(receiver.peer, collections[0], kind);
            let started = tokio::time::Instant::now();
            let ended = loop {
                for collection in &collections[1..] {
                    sender.walks.open(receiver.peer, *collection, kind);
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
                let health = sender.health(collections[0], receiver.peer);
                if let Some(health) = health
                    && health.pushes.failed + health.pushes.ok > 0
                {
                    assert_eq!((health.pushes.ok, health.pushes.failed), (0, 1));
                    break started.elapsed();
                }
                assert!(started.elapsed() < 3 * WALK_DEADLINE, "still running");
            };
            assert!((55..=85).contains(&ended.as_secs()), "{ended:?}");
            for collection in &collections[1..] {
                let health = sender.health(*collection, receiver.peer).unwrap();
                assert!(health.pushes.ok >= 10 && health.pushes.failed == 0, "{health:?}");
            }
            drop(record);
        }

        /// `count` resources rooted at `node`, each with one delegable
        /// definition and one grant, put in both `node` and `other`, so
        /// both index them with `node` as a root: the resources.
        fn rooted_resources(node: &mut Node, other: &mut Node, count: u8) -> Vec<CollectionHandle> {
            use crate::grants_index_tests::{deliver, grant, handle_of, key, resource};
            use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
            use triblespace_core::repo::{BlobStorePut, CapabilityProofStore};
            let definition = deliver(true);
            let handle = handle_of(&definition);
            let resources = (0..count)
                .map(|index| {
                    let descriptor = resource(&[(&node.key, handle)], &format!("rooted {index}"));
                    let resource = CollectionHandle::new(
                        triblespace_core::blob::IntoBlob::<SimpleArchive>::to_blob(
                            descriptor.clone(),
                        )
                        .get_handle()
                        .raw,
                    );
                    let granted = grant(resource, &node.key, handle, &key(0x7E));
                    for store in [&mut node.store, &mut other.store] {
                        store.put::<SimpleArchive, _>(definition.clone()).unwrap();
                        store.put::<SimpleArchive, _>(descriptor.clone()).unwrap();
                        store.insert_proof(granted.clone()).unwrap();
                    }
                    resource
                })
                .collect();
            node.observe();
            other.observe();
            resources
        }

        /// The grant walk ends the exchange reported, in order.
        fn grant_ends(
            walked: &mut mpsc::UnboundedReceiver<GrantEvent>,
        ) -> Vec<crate::grants::GrantWalkEnd> {
            let mut ends = Vec::new();
            while let Ok(event) = walked.try_recv() {
                if let GrantEvent::Ended(end) = event {
                    ends.push(end);
                }
            }
            ends
        }

        /// Every way a grant walk can end, or not start, reaches the grant
        /// exchange exactly once.
        #[tokio::test(start_paused = true)]
        async fn every_grant_walk_outcome_is_reported_once() {
            use crate::grants::{GrantOutcome, NotStarted};
            let net = SimNet::new(0x3A40, SimConfig::default());
            let mut node = Node::new(0x41);
            let mut other = Node::new(0x42);
            let resources = rooted_resources(&mut node, &mut other, 12);
            let snapshot = node.snapshot();
            let hosted = Hosted::new(node, &net);
            let other = Hosted::new(other, &net);
            let _connection = hosted.table.connect(other.peer).await.unwrap();
            let (landing, _landings) = mpsc::unbounded_channel();
            let (events, _events) = mpsc::unbounded_channel();
            let (commands, _commanded) = mpsc::unbounded_channel();
            let (grants, mut walked) = mpsc::unbounded_channel();
            let mut task = Task {
                connections: hosted.table.clone(),
                snapshots: hosted.lander.snapshots.subscribe(),
                walks: Walks::new(hosted.lander.node.lock().unwrap().health.clone()),
                commands: WalksHandle(commands),
                landing,
                events,
                grants,
                grant_queue: GrantQueue::default(),
                unknown_joins: PATCH::new(),
                running: HashMap::new(),
                next_id: 0,
            };
            let kind = WalkKind::Authorization;
            let open = |task: &mut Task<_, _, _>, peer, resource| {
                task.command(Command::Open {
                    peer,
                    collection: resource,
                    kind,
                })
            };
            let outcome = |walked: &mut mpsc::UnboundedReceiver<GrantEvent>| {
                let ends = grant_ends(walked);
                assert_eq!(ends.len(), 1, "{ends:?}");
                ends[0].outcome
            };
            // No observation yet: the walks start nothing.
            open(&mut task, other.peer, resources[0]);
            assert_eq!(outcome(&mut walked), GrantOutcome::NotStarted(NotStarted::StartDeclined));
            task.observe(snapshot);
            open(&mut task, Node::new(0x43).id(), resources[0]);
            assert_eq!(outcome(&mut walked), GrantOutcome::NotStarted(NotStarted::NoConnection));
            for resource in &resources[..MAX_GRANT_WALKS_PER_PEER] {
                open(&mut task, other.peer, *resource);
                assert!(grant_ends(&mut walked).is_empty(), "a started walk reports at its end");
            }
            open(&mut task, other.peer, resources[0]);
            assert_eq!(outcome(&mut walked), GrantOutcome::NotStarted(NotStarted::AlreadyRunning));
            open(&mut task, other.peer, resources[MAX_GRANT_WALKS_PER_PEER]);
            assert_eq!(outcome(&mut walked), GrantOutcome::NotStarted(NotStarted::Queued));

            let id = |task: &Task<_, _, _>, resource: CollectionHandle| {
                task.running[&(other.peer, resource.raw, kind)].id
            };
            let end = |agreed: bool, failure: Option<crate::exchange::Failure>, refused: bool| {
                let empty = PatchSummary::new(None, 0).unwrap();
                Ended {
                    retain_agreement: false,
                    sends: false,
                    receives: true,
                    confirmed: agreed,
                    landed: agreed,
                    root: empty,
                    peer_root: Some(empty),
                    agreed: agreed.then(|| {
                        Arc::new(Tree::Authorization(resources[0], PATCH::new()))
                    }),
                    failure,
                    refused,
                    skipped: 0,
                }
            };
            let cases = [
                (end(true, None, false), false, GrantOutcome::Confirmed {
                    agreed: PatchSummary::new(None, 0).unwrap(),
                }),
                (
                    end(false, Some(crate::exchange::Failure::BadValue), false),
                    false,
                    GrantOutcome::Unconfirmed(Some(crate::exchange::Failure::BadValue)),
                ),
                (end(false, None, true), false, GrantOutcome::Refused),
                (end(false, None, false), true, GrantOutcome::Replaced),
            ];
            for (index, (ended, duplicate, expected)) in cases.into_iter().enumerate() {
                let resource = resources[index];
                let running = id(&task, resource);
                task.command(Command::Ended {
                    id: running,
                    peer: other.peer,
                    collection: resource,
                    kind,
                    ended,
                    duplicate,
                });
                let ends = grant_ends(&mut walked);
                let ours: Vec<_> = ends.iter().filter(|end| end.resource == resource).collect();
                assert_eq!(ours.len(), 1, "{ends:?}");
                assert_eq!(ours[0].outcome, expected);
            }
            // An end from a stream that was replaced in the meantime.
            let resource = resources[5];
            let running = id(&task, resource);
            task.command(Command::Ended {
                id: running + 1_000,
                peer: other.peer,
                collection: resource,
                kind,
                ended: end(true, None, false),
                duplicate: false,
            });
            let ends = grant_ends(&mut walked);
            assert_eq!(ends.len(), 1, "{ends:?}");
            assert_eq!(ends[0].outcome, GrantOutcome::Replaced);
        }

        /// Twenty walks to one peer run at most eight at a time, and the
        /// queued ones start as running ones end, until all twenty
        /// confirmed. The peak is exactly eight.
        #[tokio::test(start_paused = true)]
        async fn grant_walks_to_one_peer_run_eight_at_a_time_until_all_confirm() {
            use crate::grants::{GrantOutcome, NotStarted};
            let net = SimNet::new(0x3A41, SimConfig::default());
            let mut node = Node::new(0x44);
            let mut other = Node::new(0x45);
            let resources = rooted_resources(&mut node, &mut other, 20);
            // A `/38` id is no v5 grant participant: each side takes part in
            // every R through its peering for R with the other, sending R.
            for resource in &resources {
                for (side, peer) in [(&node, other.id()), (&other, node.id())] {
                    side.health.update(|health| {
                        health.peerings.push(crate::health::PeeringHealth {
                            collection: *resource,
                            peer,
                            connection: 0,
                            presented: Default::default(),
                            asked: false,
                            peered: true,
                            sends: true,
                            receives: true,
                            solicited: true,
                            refused_by_me: false,
                            refused_by_them: false,
                        })
                    });
                }
            }
            let snapshot = node.snapshot();
            let hosted = Hosted::new(node, &net);
            let other = Hosted::new(other, &net);
            let _connection = hosted.table.connect(other.peer).await.unwrap();
            let (landing, _landings) = mpsc::unbounded_channel();
            let (events, _events) = mpsc::unbounded_channel();
            let (commands, mut commanded) = mpsc::unbounded_channel();
            let (grants, mut walked) = mpsc::unbounded_channel();
            let mut task = Task {
                connections: hosted.table.clone(),
                snapshots: hosted.lander.snapshots.subscribe(),
                walks: Walks::new(hosted.lander.node.lock().unwrap().health.clone()),
                commands: WalksHandle(commands),
                landing,
                events,
                grants,
                grant_queue: GrantQueue::default(),
                unknown_joins: PATCH::new(),
                running: HashMap::new(),
                next_id: 0,
            };
            task.observe(snapshot);
            let kind = WalkKind::Authorization;
            let running = |task: &Task<_, _, _>| {
                task.running
                    .keys()
                    .filter(|(peer, _, kind)| *peer == other.peer && *kind == WalkKind::Authorization)
                    .count()
            };
            for resource in &resources {
                task.command(Command::Open {
                    peer: other.peer,
                    collection: *resource,
                    kind,
                });
            }
            let mut peak = running(&task);
            let (mut queued, mut confirmed) = (0, 0);
            let mut ends = Vec::new();
            while confirmed < resources.len() {
                for end in grant_ends(&mut walked) {
                    match end.outcome {
                        GrantOutcome::NotStarted(NotStarted::Queued) => queued += 1,
                        GrantOutcome::Confirmed { .. } => confirmed += 1,
                        _ => {}
                    }
                    ends.push(end);
                }
                if confirmed == resources.len() {
                    break;
                }
                let command = tokio::time::timeout(Duration::from_secs(120), commanded.recv())
                    .await
                    .unwrap_or_else(|_| panic!("stalled: {ends:?}"))
                    .unwrap();
                task.command(command);
                peak = peak.max(running(&task));
            }
            assert_eq!(peak, MAX_GRANT_WALKS_PER_PEER, "exactly eight at once");
            assert_eq!(queued, resources.len() - MAX_GRANT_WALKS_PER_PEER);
            assert_eq!(confirmed, resources.len(), "{ends:?}");
            assert_eq!(running(&task), 0);
        }

        /// A walks task for `hosted` that has observed `snapshot`, and where
        /// its grant walks report.
        fn grant_task<S: Service>(
            hosted: &Hosted<S>,
            snapshot: StoreSnapshot<MemoryRepoSnapshot>,
        ) -> (
            Task<Tapped, S, MemoryRepoSnapshot>,
            mpsc::UnboundedReceiver<GrantEvent>,
        ) {
            let (landing, _) = mpsc::unbounded_channel();
            let (events, _) = mpsc::unbounded_channel();
            let (commands, _) = mpsc::unbounded_channel();
            let (grants, walked) = mpsc::unbounded_channel();
            let mut task = Task {
                connections: hosted.table.clone(),
                snapshots: hosted.lander.snapshots.subscribe(),
                walks: Walks::new(hosted.lander.node.lock().unwrap().health.clone()),
                commands: WalksHandle(commands),
                landing,
                events,
                grants,
                grant_queue: GrantQueue::default(),
                unknown_joins: PATCH::new(),
                running: HashMap::new(),
                next_id: 0,
            };
            task.observe(snapshot);
            (task, walked)
        }

        /// The halves of a grant walk `peer` opened over R and offered to the
        /// task: the opener's end, kept open, and where a refusal is noted.
        fn join<S: Service>(
            task: &mut Task<Tapped, S, MemoryRepoSnapshot>,
            peer: PeerId,
            resource: CollectionHandle,
        ) -> (Arc<Mutex<Option<u32>>>, DuplexStream) {
            let (opener, acceptor) = tokio::io::duplex(1 << 16);
            let (recv, send) = tokio::io::split(acceptor);
            let reset = Arc::new(Mutex::new(None));
            task.command(Command::Incoming {
                link: Link::detached(0, peer).0,
                collection: resource,
                kind: WalkKind::Authorization,
                algorithm: crate::walk_stream::Algorithm::Prefix,
                offer: None,
                send: Box::new(Tx(send, reset.clone())),
                recv: Box::new(Rx(recv, reset.clone())),
            });
            (reset, opener)
        }

        /// End the grant walk with `peer` over R running in the task, as
        /// failed.
        fn end_grant_walk<S: Service>(
            task: &mut Task<Tapped, S, MemoryRepoSnapshot>,
            peer: PeerId,
            resource: CollectionHandle,
        ) {
            let empty = PatchSummary::new(None, 0).unwrap();
            let id = task.running[&(peer, resource.raw, WalkKind::Authorization)].id;
            task.command(Command::Ended {
                id,
                peer,
                collection: resource,
                kind: WalkKind::Authorization,
                ended: Ended {
                    retain_agreement: false,
                    sends: false,
                    receives: true,
                    confirmed: false,
                    landed: false,
                    root: empty,
                    peer_root: None,
                    agreed: None,
                    failure: None,
                    refused: false,
                    skipped: 0,
                },
                duplicate: false,
            });
        }

        fn absent(index: u64) -> CollectionHandle {
            let mut raw = [0xA7; 32];
            raw[..8].copy_from_slice(&index.to_be_bytes());
            CollectionHandle::new(raw)
        }

        /// A peer may open grant walks here over at most
        /// [`crate::grants::MAX_UNKNOWN_RESOURCES_PER_LINK`] resources this
        /// side takes no part in, however many it ends first: past that it
        /// is refused. A resource already charged, one this side takes part
        /// in, another peer, and the same peer after its connection closed
        /// are each joined (positive controls).
        #[tokio::test]
        async fn grant_walks_a_peer_opens_over_resources_this_side_takes_no_part_in_are_budgeted() {
            use crate::grants::MAX_UNKNOWN_RESOURCES_PER_LINK;
            let net = SimNet::new(0x3A50, SimConfig::default());
            let mut node = Node::new(0x46);
            let mut other = Node::new(0x47);
            let known = rooted_resources(&mut node, &mut other, 1)[0];
            let snapshot = node.snapshot();
            let hosted = Hosted::new(node, &net);
            let (mut task, _walked) = grant_task(&hosted, snapshot);
            let stranger = Node::new(0x48).id();
            let mut kept = Vec::new();
            for index in 0..MAX_UNKNOWN_RESOURCES_PER_LINK as u64 {
                let (reset, opener) = join(&mut task, stranger, absent(index));
                assert_eq!(*reset.lock().unwrap(), None, "within the budget: {index}");
                end_grant_walk(&mut task, stranger, absent(index));
                kept.push(opener);
            }
            let (reset, _opener) = join(&mut task, stranger, absent(9_999));
            assert_eq!(*reset.lock().unwrap(), Some(RESET_WALK_REFUSED), "past the budget");

            let (reset, _charged) = join(&mut task, stranger, absent(0));
            assert_eq!(*reset.lock().unwrap(), None, "an R already charged");
            end_grant_walk(&mut task, stranger, absent(0));
            let (reset, _known) = join(&mut task, stranger, known);
            assert_eq!(*reset.lock().unwrap(), None, "an R this side takes part in");
            end_grant_walk(&mut task, stranger, known);
            let (reset, _another) = join(&mut task, other.id(), absent(9_999));
            assert_eq!(*reset.lock().unwrap(), None, "another peer has its own budget");
            end_grant_walk(&mut task, other.id(), absent(9_999));
            task.command(Command::Closed {
                link: Link::detached(0, stranger).0,
            });
            let (reset, _again) = join(&mut task, stranger, absent(9_999));
            assert_eq!(*reset.lock().unwrap(), None, "a closed connection's budget is gone");
        }

        /// A node has two identities: its transport id, the `/38` handle of
        /// its ML-DSA-44 endpoint key, and its pile authority, the handle of
        /// the Ed25519 key its configuration is signed with. A v5 grant
        /// rooted at the authority is this node's own though the transport
        /// id differs: a peer's grant walk over its R is not charged to the
        /// unknown-resource budget, even once that budget is spent.
        #[tokio::test]
        async fn a_grant_rooted_at_the_pile_authority_is_this_node_s_own() {
            use crate::grants::MAX_UNKNOWN_RESOURCES_PER_LINK;
            let net = SimNet::new(0x3A52, SimConfig::default());
            let mut node = Node::new(0x4C);
            let mut other = Node::new(0x4D);
            let known = rooted_resources(&mut node, &mut other, 1)[0];
            let snapshot = node.snapshot();
            let authority = snapshot.authority_handle();
            assert_eq!(authority, crate::grants_index_tests::id(&node.key));
            assert_ne!(snapshot.local(), authority, "two identities");
            assert!(snapshot.grants().participates(known, authority));
            assert!(!snapshot.grants().participates(known, snapshot.local()));
            let hosted = Hosted::new(node, &net);
            let (mut task, _walked) = grant_task(&hosted, snapshot);
            let stranger = Node::new(0x4F).id();
            let mut kept = Vec::new();
            for index in 0..MAX_UNKNOWN_RESOURCES_PER_LINK as u64 {
                let (_reset, opener) = join(&mut task, stranger, absent(index));
                end_grant_walk(&mut task, stranger, absent(index));
                kept.push(opener);
            }
            let (reset, _known) = join(&mut task, stranger, known);
            assert_eq!(*reset.lock().unwrap(), None, "its own R past the budget");
        }

        /// The negative: a v5 grant over R rooted at and naming other
        /// Ed25519 keys. This node's ML-DSA-44 transport key cannot appear
        /// in a v5 grant, and its authority is not named, so it takes no
        /// part in R: a peer's grant walk over R is charged, and refused
        /// once the budget is spent. No `/38` id stands in for a v5 key.
        #[tokio::test]
        async fn a_node_named_by_no_v5_grant_takes_no_part_in_it() {
            use crate::grants::MAX_UNKNOWN_RESOURCES_PER_LINK;
            use crate::grants_index_tests::{deliver, grant, handle_of, key, resource};
            use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
            use triblespace_core::repo::{BlobStorePut, CapabilityProofStore};
            let net = SimNet::new(0x3A53, SimConfig::default());
            let mut node = Node::new(0x4E);
            let definition = deliver(true);
            let handle = handle_of(&definition);
            let descriptor = resource(&[(&key(0x7D), handle)], "foreign");
            let foreign = CollectionHandle::new(
                triblespace_core::blob::IntoBlob::<SimpleArchive>::to_blob(descriptor.clone())
                    .get_handle()
                    .raw,
            );
            node.store.put::<SimpleArchive, _>(definition).unwrap();
            node.store.put::<SimpleArchive, _>(descriptor).unwrap();
            node.store
                .insert_proof(grant(foreign, &key(0x7D), handle, &key(0x7E)))
                .unwrap();
            node.observe();
            let snapshot = node.snapshot();
            let index = snapshot.grants();
            assert!(index.participates(foreign, crate::grants_index_tests::id(&key(0x7E))));
            assert!(!index.participates(foreign, snapshot.authority_handle()));
            assert!(!index.participates(foreign, snapshot.local()));
            let hosted = Hosted::new(node, &net);
            let (mut task, _walked) = grant_task(&hosted, snapshot);
            let stranger = Node::new(0x4F).id();
            let mut kept = Vec::new();
            for index in 0..MAX_UNKNOWN_RESOURCES_PER_LINK as u64 {
                let (_reset, opener) = join(&mut task, stranger, absent(index));
                end_grant_walk(&mut task, stranger, absent(index));
                kept.push(opener);
            }
            let (reset, _foreign) = join(&mut task, stranger, foreign);
            assert_eq!(
                *reset.lock().unwrap(),
                Some(RESET_WALK_REFUSED),
                "an R this node takes no part in, past the budget"
            );
        }

        /// At most [`MAX_JOINED_GRANT_WALKS_PER_PEER`] grant walks a peer
        /// opened run here at once; the next is refused until one ends.
        /// Another peer's are its own (positive control).
        #[tokio::test]
        async fn a_peer_s_grant_walks_joined_here_at_once_are_capped() {
            let net = SimNet::new(0x3A51, SimConfig::default());
            let mut node = Node::new(0x49);
            let mut other = Node::new(0x4A);
            let peer = other.id();
            let resources =
                rooted_resources(&mut node, &mut other, MAX_JOINED_GRANT_WALKS_PER_PEER as u8 + 1);
            let snapshot = node.snapshot();
            let hosted = Hosted::new(node, &net);
            let (mut task, _walked) = grant_task(&hosted, snapshot);
            let mut kept = Vec::new();
            for resource in &resources[..MAX_JOINED_GRANT_WALKS_PER_PEER] {
                let (reset, opener) = join(&mut task, peer, *resource);
                assert_eq!(*reset.lock().unwrap(), None, "within the cap");
                kept.push(opener);
            }
            let last = resources[MAX_JOINED_GRANT_WALKS_PER_PEER];
            let (reset, _refused) = join(&mut task, peer, last);
            assert_eq!(*reset.lock().unwrap(), Some(RESET_WALK_REFUSED), "past the cap");
            let (reset, _another) = join(&mut task, Node::new(0x4B).id(), last);
            assert_eq!(*reset.lock().unwrap(), None, "another peer's walks are its own");
            end_grant_walk(&mut task, peer, resources[0]);
            let (reset, _next) = join(&mut task, peer, last);
            assert_eq!(*reset.lock().unwrap(), None, "a slot freed by an end");
        }
    }
}

#[cfg(test)]
mod keyed_foundation_value_tests {
    use triblespace_core::collection::{
        KeyedAttach, KeyedCommit, KeyedDerive, KeyedFoundation, SourceLocator,
    };
    use triblespace_core::inline::Inline;
    use triblespace_core::signing::Signer;

    use super::*;

    #[test]
    fn keyed_walk_carries_both_foundations_and_no_local_attachments() {
        let collection = Inline::new([1; 32]);
        let signer = Signer::ml_dsa_44_from_seed(&[5; 32]).unwrap();
        let data = Inline::new([6; 32]);
        let commit = KeyedCommit::sign(&signer, collection, data, Inline::new([7; 32]))
            .unwrap()
            .0;
        let derive = KeyedDerive::sign(&signer, collection, SourceLocator::of([7; 32]), data)
            .unwrap()
            .0;
        let attach = KeyedAttach::sign(&signer, collection, data, Inline::new([7; 32]))
            .unwrap()
            .0;
        let kind = WalkKind::KeyedFoundation;
        assert_eq!(WalkKind::from_wire(kind.wire()), Some(kind));
        assert!(
            admit_value(
                kind,
                collection,
                attach.fingerprint().raw(),
                &attach.to_bytes()
            )
            .is_err()
        );
        for claim in [
            KeyedFoundation::Commit(commit),
            KeyedFoundation::Derive(derive),
        ] {
            let bytes = claim.to_bytes();
            let key = claim.fingerprint().raw();
            let (value, admit) = admit_value(kind, collection, key, &bytes).unwrap();
            assert_eq!(value.bytes(collection).unwrap(), bytes.to_vec());
            assert!(matches!(
                admit,
                Admit::Land(events) if matches!(events[..], [NetEvent::KeyedFoundation(landed)] if landed == claim)
            ));
            let refused =
                |collection, key, bytes: &[u8]| admit_value(kind, collection, key, bytes).is_err();
            assert!(
                refused(Inline::new([2; 32]), key, &bytes),
                "another collection"
            );
            assert!(refused(collection, [9; 32], &bytes), "another record's key");
            assert!(refused(collection, key, &bytes[..bytes.len() - 1]), "short");
            let mut long = bytes.to_vec();
            long.push(0);
            assert!(refused(collection, key, &long), "long");
            let mut tagged = bytes;
            tagged[0] ^= 1;
            assert!(refused(collection, key, &tagged), "another kind's tag");
            for other in [WalkKind::Commit, WalkKind::Derive] {
                assert!(
                    admit_value(other, collection, key, &bytes).is_err(),
                    "{other:?}"
                );
            }
        }
    }
}
