//! Per-collection peering on `recon/1` (design 2.3, 2.6).
//!
//! Peering for a collection C is two keys' wish to sync C over the one
//! connection between them. A side asks only for collections it selects. It
//! accepts only if it selects C and the asker passes READ for C under its
//! evidence, or the asker set its send flag and passes WRITE. A side's send
//! flag says whether it admits the other side, and C flows only in a
//! direction whose sender set it and whose receiver accepts it. Peerings
//! belong to their connection and end when it closes, as it does when its one
//! `recon/1` stream ends.
//!
//! A side receives C from a peer only where its selector chose that peer as
//! a source of C and has not withdrawn the choice, or the peer may WRITE C
//! here; its receive flag says so. Choosing is asking the peer or, where
//! the peer's own request already stands on the connection, upgrading that
//! peering with PEER_FLAGS. Inviting a refused asker back is no choice: it
//! serves the request this side refused, and solicits nothing until the
//! selector chooses the peer as it would any asked-first peering. A peer's
//! request, its invitation, its own flags or its being named in this side's
//! records for C never make that choice either, so a sender that may only READ C cannot push C by also
//! asking to read it: an unsolicited push needs WRITE, whichever way the
//! request went. Explicit pulls are unchanged: a read-only mirror this side
//! asked still sends C here, including third-party history it holds. The
//! walks enforce the same decision on the data path ([`crate::walk`]); the
//! flag only tells the sender. Among peers that may only READ C, then, C
//! flows toward each side from the peers its selector chose, within its
//! neighbour budget; a peer it serves but did not choose sends it nothing.
//!
//! The two directions end independently. A side that stops pulling C from
//! a peer whose own pull from it stands (a swap, the reserved slot moving on)
//! clears only its receive flag with PEER_FLAGS; the peering stays for the
//! peer's pull and leaves this side's asked-for set for the places others
//! asked for, and with none of those free it ends instead. A peering on which
//! C flows neither way any more ends at both sides, which compute it from the
//! same flags, so crossed withdrawals need no UNPEER. An UNPEER ends both
//! directions: it is sent where nothing else would flow, and when C is no
//! longer selected.
//!
//! A side that refuses a request remembers it for the connection. When a
//! credential, an arriving definition, a new proof or its own selection
//! admits the asker, or a place frees for a request refused only for want of
//! room, it invites it: a request in the other direction. The asker passes a
//! refuser over for [`ASK_AGAIN`]; after it the refuser is a candidate like any
//! other, on the same connection.
//!
//! A side that asked or invited is owed an answer, also after it withdrew the
//! request with an UNPEER, and sends no other request for C on the connection
//! until the answer came. What comes before it was sent before the peer took
//! the request up: an UNPEER leaves the request standing, and a request that
//! crosses a withdrawal is refused, as the UNPEER on its way would end it.
//!
//! Each selected collection has up to [`MAX_ASKED`] neighbours this side asked
//! for, plus up to [`MAX_INBOUND_PEERINGS`] peerings others asked for or were
//! invited to. Candidates come in tiers -- C's participants in the grant
//! index (its roots and the keys named on its indexed grants) and owners that
//! pass READ here, the other participants and owners, then DHT providers --
//! each tier ranked by `blake3(salt || key)`. The walk through that order
//! is the only retry state: a refusal, a failed dial or an ended peering is
//! replaced by the next candidate, and the end of the order draws a new salt.
//! Drawing an order also looks up the collection's DHT providers again; their
//! answer is drawn into the order once it is exhausted.
//! Every [`SWAP_INTERVAL`] a swap asks the next candidate past a full set, and
//! the rest of its draw while they fail. One healthy asked-for neighbour
//! leaves once a candidate peered, so groups formed during a partition meet
//! again after it. A request or an invitation still unanswered by then is taken
//! back, whatever place it held.
//!
//! One more slot per collection is reserved for participants of C that no
//! connection reaches, walked in the same tiers: a full neighbour set still
//! reaches a new grantee, whose grants the grant exchange then lists on the
//! connection. Its holder keeps it while it is dialled or asked; once peered
//! for [`MIN_RESHUFFLE_INTERVAL`] it is unpeered when another such
//! participant waits, so the slot rotates. Nobody dials on a grant's behalf:
//! the slot follows participation, like the rest of discovery.
//!
//! Credentials are computed when sent: every prefix of C's evidence that
//! names this node, truncated there.
//!
//! The peering task also runs each collection's push schedule
//! ([`crate::schedule`]), which pushes to the neighbours its peerings make.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use futures::future::BoxFuture;
use futures::stream::FuturesUnordered;
use futures::{FutureExt as _, StreamExt as _};
use rand::seq::SliceRandom as _;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::capability::keyed::KeyedCapabilityProof;
use triblespace_core::capability::{CapabilityResource, QuorumOutcome};
use triblespace_core::collection::{CollectionHandle, successor};
use triblespace_core::inline::Inline;
use triblespace_core::patch::{Entry, IdentitySchema, PATCH};
use triblespace_core::repo::BlobStoreGet;
use triblespace_core::trible::TribleSet;

use crate::channel::NetEventBatch;
use crate::clock::Mono;
use crate::collection_activation::MAX_PROOFS_PER_EXCHANGE;
use crate::connection::{ConnectionTable, Link, ReconEvent, Service};
use crate::grants::{Effects, Fetch, Grant, Grants, Sink, sources};
use crate::health::{Health, PeeringHealth};
use crate::host::{CollectionSnapshot, StoreSnapshot};
use crate::protocol::RawHash;
use crate::recon::{Flags, Frame, credential_frames, request_frames};
use crate::schedule::{self, Schedules};
use crate::transport::{PeerId, Transport};
use crate::walk::{self, WalksHandle};

/// Neighbours per collection this side asks for.
pub(crate) const MAX_ASKED: usize = 5;
/// Peerings per collection others asked for or were invited to. A request
/// beyond it is refused.
pub(crate) const MAX_INBOUND_PEERINGS: usize = 16;
/// How often one healthy asked-for neighbour is replaced.
pub(crate) const SWAP_INTERVAL: Duration = Duration::from_secs(10 * 60);
/// A peer that refused a request for a collection is passed over for this
/// long, then a candidate again on the same connection.
pub(crate) const ASK_AGAIN: Duration = Duration::from_secs(2 * 60);
/// An exhausted candidate order is drawn again no sooner than this, unless
/// its candidates changed. Without it a collection whose candidates are all
/// unreachable would redial them as fast as the dials fail.
pub(crate) const MIN_RESHUFFLE_INTERVAL: Duration = Duration::from_secs(60);
/// How often neighbour sets are refilled and swaps come due.
pub(crate) const PEERING_TICK: Duration = Duration::from_secs(1);
/// Connection events waiting for the peering task.
pub(crate) const RECON_EVENTS: usize = 256;

/// One connection's peering for one collection, as this side sees it.
#[derive(Clone, Copy, Debug, Default)]
enum Side {
    #[default]
    Idle,
    /// This side sent a request, or an invitation (`asked` unset), and waits.
    Asked { asked: bool, mine: Flags },
    /// Both sides accepted. `asked` says this side asked for it.
    Peered {
        asked: bool,
        mine: Flags,
        theirs: Flags,
    },
}

#[derive(Default)]
struct Peering {
    side: Side,
    /// The peer has yet to answer this side's last request, standing or not.
    owed: bool,
    /// The peer's request this side refused: the peer's flags, and the
    /// blobs (definitions, keys, signatures) whose arrival could admit it,
    /// or `Ok` if only room was lacking.
    refused: Option<(Flags, Result<(), Vec<RawHash>>)>,
    /// When the peer last refused this side's request.
    refused_by_them: Option<Mono>,
    /// The keyed proofs the peer presented for exactly this collection,
    /// each ending at the peer, at most [`MAX_PROOFS_PER_EXCHANGE`]. Held
    /// for this connection only: never stored, listed or gossiped. They
    /// count toward the peer's admission beside the stored evidence
    /// ([`admits`]), and verify there or not at all.
    presented: Vec<KeyedCapabilityProof>,
    /// This side's selector chose the peer as a source of C on this
    /// connection, and has not withdrawn: it asked it, or upgraded the peer's
    /// own peering with PEER_FLAGS. Its own intent to receive C from the
    /// peer. An answer, refused or accepted, leaves it standing, and an
    /// invitation that returns satisfies it. This side's own invitation does
    /// not set it: inviting a refused asker serves its read. Neither the
    /// peer's frames nor the peer being named in this side's records for C
    /// set it: naming makes the peer eligible to be chosen, nothing more.
    solicits: bool,
    /// Blobs whose arrival could change this side's flags on the peering:
    /// READ's for its send flag, and WRITE's for its receive flag where it
    /// does not solicit. Observing one arrive revisits the peering.
    awaiting: Vec<RawHash>,
}

impl Peering {
    fn asked(&self) -> bool {
        matches!(
            self.side,
            Side::Asked { asked: true, .. } | Side::Peered { asked: true, .. }
        )
    }

    fn inbound(&self) -> bool {
        matches!(
            self.side,
            Side::Asked { asked: false, .. } | Side::Peered { asked: false, .. }
        )
    }

    fn peered(&self) -> bool {
        matches!(self.side, Side::Peered { .. })
    }

    fn is_empty(&self) -> bool {
        matches!(self.side, Side::Idle)
            && !self.owed
            && self.refused.is_none()
            && self.refused_by_them.is_none()
            && self.presented.is_empty()
            && !self.solicits
    }
}

/// The walk through one collection's candidates.
#[derive(Default)]
struct Order {
    /// Every candidate when the order was drawn, in order.
    peers: Vec<PeerId>,
    /// The next position.
    next: usize,
    drawn_at: Option<Mono>,
    /// The candidates may have changed since the order was drawn.
    stale: bool,
}

#[derive(Default)]
struct Mesh {
    /// By connection id.
    peerings: HashMap<u64, Peering>,
    order: Order,
    /// Candidates being dialled, to be asked once connected.
    dialling: PATCH<32, IdentitySchema>,
    /// The latest DHT providers of the collection's locator.
    providers: Vec<PeerId>,
    /// A lookup of those providers is running.
    looking_up: bool,
    next_swap: Option<Mono>,
    /// The candidate a swap under way asked for past the full set.
    candidate: Option<PeerId>,
    /// The walk through C's participants for the reserved slot.
    named: Order,
    /// The reserved slot's holder, and when it took the slot.
    reserved: Option<(PeerId, Mono)>,
}

/// Every collection's peerings on every connection of one node.
pub(crate) struct Peerings<R> {
    local: PeerId,
    snapshot: Option<StoreSnapshot<R>>,
    /// When the neighbour sets were last refilled.
    now: Mono,
    links: HashMap<u64, Link>,
    meshes: HashMap<RawHash, Mesh>,
    changed: bool,
    /// Definitions whose arrival could admit a refused request.
    wanted: Vec<Fetch>,
    /// Collections whose DHT providers to look up.
    lookups: Vec<CollectionHandle>,
}

/// Whether the authenticated `peer` may READ (or WRITE) C: triblespace-core's
/// decision on C's exact collection and action ([`crate::peer_keys::admits`]),
/// with blobs read from `reader`. `peer` is a key handle. The keyed proofs
/// are those the collection's observation pinned
/// ([`CollectionSnapshot::keyed_proofs`]), stored here whether loaded
/// locally or acquired by grant gossip, and the ones `peer` itself
/// `presented` on its peering for C ([`Peering::presented`]). Both go to the
/// one core decision, which counts a proof only for its exact resource and
/// subject: a presented proof is evidence like a stored one, and nothing
/// else. An undecided outcome names the blobs whose arrival could change it.
pub(crate) fn admits(
    collection: &CollectionSnapshot,
    reader: &impl BlobStoreGet,
    peer: PeerId,
    write: bool,
    presented: &[KeyedCapabilityProof],
) -> QuorumOutcome<RawHash> {
    let stored = collection.keyed_proofs();
    let mut proofs = stored.to_vec();
    proofs.extend(
        presented
            .iter()
            .filter(|proof| !stored.contains(proof))
            .cloned(),
    );
    crate::peer_keys::admits(
        reader,
        collection.repair().authorization_evidence(),
        peer,
        write,
        &proofs,
    )
}

/// This side's flags towards `peer`: it sends exactly when `peer` reads, is
/// full when it replicates the collection in full, and receives when it
/// `solicits` C from `peer` or `peer` may WRITE C ([`Peering::solicits`]).
fn flags(
    collection: &CollectionSnapshot,
    reader: &impl BlobStoreGet,
    full: bool,
    peer: PeerId,
    presented: &[KeyedCapabilityProof],
    solicits: bool,
) -> Flags {
    let admitted = |write| {
        matches!(
            admits(collection, reader, peer, write, presented),
            QuorumOutcome::Met
        )
    };
    Flags {
        send: admitted(false),
        full,
        receive: solicits || admitted(true),
    }
}

/// The blobs, absent from `reader`, whose arrival could change this side's
/// [`flags`] towards `peer`.
fn awaiting(
    collection: &CollectionSnapshot,
    reader: &impl BlobStoreGet,
    peer: PeerId,
    presented: &[KeyedCapabilityProof],
    solicits: bool,
) -> Vec<RawHash> {
    let mut handles = Vec::new();
    for write in [false, true] {
        if write && solicits {
            continue;
        }
        if let QuorumOutcome::Undefined(undefined) =
            admits(collection, reader, peer, write, presented)
        {
            handles.extend(undefined);
        }
    }
    handles
}

/// Which ways C flows on a peering with these flags: this side sends where it
/// admits the peer and the peer accepts, and receives where the peer sends
/// and this side accepts.
fn directions(mine: Flags, theirs: Flags) -> (bool, bool) {
    (mine.send && theirs.receive, theirs.send && mine.receive)
}

/// Whether C flows either way on a peering with these flags. A peering on
/// which nothing flows any more ends at both sides without an UNPEER: each
/// side computes it from the same two flag sets.
fn flows(mine: Flags, theirs: Flags) -> bool {
    let (sends, receives) = directions(mine, theirs);
    sends || receives
}

/// This side's answer to a request from `peer` with `theirs`: its own flags
/// if it admits the peering, else the blobs whose arrival could.
fn decide(
    collection: Option<&CollectionSnapshot>,
    reader: &impl BlobStoreGet,
    full: bool,
    peer: PeerId,
    presented: &[KeyedCapabilityProof],
    theirs: Flags,
    solicits: bool,
) -> Result<Flags, Vec<RawHash>> {
    let Some(collection) = collection else {
        return Err(Vec::new());
    };
    let mut undefined = Vec::new();
    let mut outcomes = vec![admits(collection, reader, peer, false, presented)];
    if theirs.send {
        outcomes.push(admits(collection, reader, peer, true, presented));
    }
    for outcome in outcomes {
        match outcome {
            QuorumOutcome::Met => {
                return Ok(flags(collection, reader, full, peer, presented, solicits));
            }
            QuorumOutcome::Unmet => {}
            QuorumOutcome::Undefined(handles) => undefined.extend(handles),
        }
    }
    Err(undefined)
}

/// The fetch of the blobs a request or a standing peering with `peer` waits
/// for, if any: the definitions, keys and signatures its evidence needs,
/// asked first of the peer, which held them to present its proofs, then of
/// the proofs' root and delegates. Each blob lands by its handle or not at all, and its arrival
/// revisits the refused request or the peering ([`Peerings::observe`]).
fn wanted(
    peer: PeerId,
    undefined: &[RawHash],
    presented: &[KeyedCapabilityProof],
) -> Option<Fetch> {
    let blobs = undefined.iter().copied().collect::<BTreeSet<_>>();
    (!blobs.is_empty()).then(|| {
        // The presenter first; v5 proofs, retired as credentials, add none.
        let mut sources = sources(peer, &[]);
        for proof in presented {
            for participant in Grant::Keyed(proof.clone()).participants() {
                if !sources.contains(&participant) {
                    sources.push(participant);
                }
            }
        }
        Fetch {
            blobs: blobs.into_iter().collect(),
            sources,
        }
    })
}

/// The peers a node may ask to peer for C, in order: C's participants in
/// `grants` and owners that pass READ, the other participants and owners,
/// then DHT `providers`, each tier ranked by `blake3(salt || peer)`.
/// Participants are C's roots and the keys named on its indexed grants, so a
/// key named only by junk delegation or by a grant still waiting for its
/// definitions is none. Owners are the signers of records whose signer may
/// WRITE C under v5 record evidence. Both are v5 Ed25519 keys, and each is
/// a candidate by its key handle ([`crate::peer_keys::ed25519_handle`]): the
/// key bytes are never dialled. READ is the peer decision ([`admits`]).
/// `local` (a handle) is left out, and so is `authority`, the handle of this
/// node's own v5 Ed25519 configuration key: a v5 policy naming this pile's
/// owner would otherwise make the node a candidate of its own. Blobs are read
/// from `reader`.
///
/// V5 record-derived candidates are reached by their typed Ed25519 handle.
/// They still need a live authenticated connection and collection permission.
///
/// C's descriptor adds the roots of its ML-DSA-44 quorum bindings
/// (`successor::ml_dsa_44_quorum_roots`) to the first two tiers, beside the
/// participants: they are descriptor-derived, not learned from records, and
/// are dialable handles under `/38`. Being listed admits nobody: a root is
/// dialled, the transport authenticates it, and only a `Met` from [`admits`]
/// on C and the action lets anything sync. A descriptor that is not readable
/// here adds no roots.
pub(crate) fn candidate_order(
    collection: &CollectionSnapshot,
    reader: &impl BlobStoreGet,
    grants: &crate::grants::GrantIndex,
    providers: &[PeerId],
    local: PeerId,
    authority: PeerId,
    salt: &[u8; 32],
) -> Vec<PeerId> {
    let evidence = collection.repair().authorization_evidence();
    let proofs = evidence.proofs().cloned().collect::<Vec<_>>();
    let records = collection.repair().records();
    let scan_start = triblespace_core::debug::thread_usage::ThreadUsageSample::now();
    let raw_signers = records.commits().iter_ordered()
        .map(|key| records.commits().get(key).unwrap().author().raw)
        .chain(records.derives().iter_ordered()
            .map(|key| records.derives().get(key).unwrap().author().raw))
        .collect::<BTreeSet<_>>();
    let scan_usage = scan_start.elapsed();
    if scan_usage.is_heavy() {
        tracing::info!(
            target: "triblespace_net::phase_io",
            phase = "candidate_order_legacy",
            collection = %hex::encode(&collection.repair().collection().raw[..8]),
            tid = ?scan_usage.tid,
            elapsed_ms = scan_usage.elapsed.as_millis() as u64,
            majflt = ?scan_usage.majflt,
            read_bytes = ?scan_usage.read_bytes(),
            user_ms = ?scan_usage.user_ns.map(|ns| ns / 1_000_000),
            sys_ms = ?scan_usage.sys_ns.map(|ns| ns / 1_000_000),
            commits_len = records.commits().len(),
            derives_len = records.derives().len(),
            raw_signers = raw_signers.len(),
            "heavy candidate_order legacy signer scan"
        );
    }
    let signers = raw_signers
        .into_iter()
        // Record authors are v5 Ed25519 keys: these bytes are keys, not ids.
        .filter_map(|signer| VerifyingKey::from_bytes(&signer).ok())
        .filter(|signer| {
            matches!(
                evidence.writer_is_admitted_by(reader, *signer, &proofs),
                QuorumOutcome::Met
            )
        });
    // Participants are already handles ([`crate::grants::GrantIndex`]).
    let participants = grants
        .grants(collection.repair().collection())
        .map(|grants| grants.participants.iter_ordered().copied().collect::<Vec<_>>())
        .unwrap_or_default();
    // Descriptor-derived ML-DSA-44 roots, kept apart from record-learned
    // candidates until here; only their rank is shared.
    let roots = reader
        .get::<TribleSet, SimpleArchive>(collection.repair().collection())
        .map(|descriptor| successor::ml_dsa_44_quorum_roots(&descriptor))
        .unwrap_or_default();
    let keys = participants
        .into_iter()
        .chain(signers.map(|key| crate::peer_keys::ed25519_handle(&key)))
        .chain(roots.into_iter().map(|root| root.raw))
        .filter(|key| *key != local && *key != authority)
        .collect::<BTreeSet<_>>();
    let rank = |key: &PeerId| {
        let mut hasher = blake3::Hasher::new();
        hasher.update(salt);
        hasher.update(key);
        *hasher.finalize().as_bytes()
    };
    let mut ranked = keys
        .iter()
        .map(|key| {
            let reads = matches!(
                admits(collection, reader, *key, false, &[]),
                QuorumOutcome::Met
            );
            ((if reads { 1 } else { 2 }, rank(key)), *key)
        })
        .chain(
            providers
                .iter()
                .filter(|provider| {
                    **provider != local && **provider != authority && !keys.contains(*provider)
                })
                .map(|provider| ((3, rank(provider)), *provider)),
        )
        .collect::<Vec<_>>();
    ranked.sort_unstable();
    ranked.dedup_by_key(|(_, key)| *key);
    ranked.into_iter().map(|(_, key)| key).collect()
}

impl<R: BlobStoreGet + Clone> Peerings<R> {
    pub(crate) fn new(local: PeerId) -> Self {
        Self {
            local,
            snapshot: None,
            now: crate::clock::mono_now(),
            links: HashMap::new(),
            meshes: HashMap::new(),
            changed: false,
            wanted: Vec::new(),
            lookups: Vec::new(),
        }
    }

    /// The blobs refused requests and standing peerings wait for since the
    /// last call, each to be fetched from the asker, then from its
    /// credentials' root and delegated keys.
    pub(crate) fn take_wanted(&mut self) -> Vec<Fetch> {
        std::mem::take(&mut self.wanted)
    }

    /// The collections whose DHT providers to look up since the last call.
    pub(crate) fn take_lookups(&mut self) -> Vec<CollectionHandle> {
        std::mem::take(&mut self.lookups)
    }

    pub(crate) fn event(&mut self, event: ReconEvent) {
        match event {
            ReconEvent::Opened(link) => {
                if link.closed() {
                    return;
                }
                self.links.insert(link.id(), link.clone());
                if !link.retired() {
                    self.ask_dialled(link.peer());
                }
            }
            ReconEvent::Frame(link, frame) => {
                if link.closed() {
                    return;
                }
                self.links.entry(link.id()).or_insert_with(|| link.clone());
                self.frame(&link, frame);
            }
            ReconEvent::Closed(link) => {
                self.links.remove(&link.id());
                let successor = self.link_to(link.peer());
                let mut asked = Vec::new();
                for (raw, mesh) in &mut self.meshes {
                    if let Some(peering) = mesh.peerings.remove(&link.id()) {
                        self.changed = true;
                        if peering.asked() {
                            asked.push(CollectionHandle::new(*raw));
                        }
                    }
                    // A dial that ended on this connection asks nobody now.
                    if successor.is_none() {
                        mesh.dialling.remove(&link.peer());
                    }
                }
                // A tie-break closes the connection, not the neighbour: what
                // this side asked for on it, it asks for on the one kept.
                let Some(successor) = successor else {
                    return;
                };
                for collection in asked {
                    self.ask(collection, &successor, false);
                }
            }
        }
    }

    /// A dial this node started for `peer` ended.
    pub(crate) fn dialled(&mut self, peer: PeerId, connected: bool) {
        if connected {
            self.ask_dialled(peer);
        } else {
            for mesh in self.meshes.values_mut() {
                mesh.dialling.remove(&peer);
            }
        }
    }

    /// The latest DHT providers of a collection's locator. Different ones
    /// are drawn into its order once the order is exhausted.
    pub(crate) fn providers(&mut self, collection: CollectionHandle, providers: Vec<PeerId>) {
        let mesh = self.meshes.entry(collection.raw).or_default();
        mesh.looking_up = false;
        if mesh.providers != providers {
            mesh.providers = providers;
            mesh.order.stale = true;
        }
    }

    /// Take a new store observation: end the peerings of collections no
    /// longer selected, revisit admissions whose evidence or selection
    /// changed, and send this side's credentials where they changed.
    pub(crate) fn observe(&mut self, snapshot: StoreSnapshot<R>) {
        let previous = self.snapshot.replace(snapshot.clone());
        let collections = self.meshes.keys().copied().collect::<Vec<_>>();
        for raw in collections {
            let collection = CollectionHandle::new(raw);
            let before = previous
                .as_ref()
                .and_then(|previous| previous.selected(collection));
            let after = snapshot.selected(collection);
            if before.is_some() && after.is_none() {
                self.unpeer(collection);
            }
            let Some(after) = after else {
                continue;
            };
            // The keyed proofs the observation pinned are evidence too: one
            // landing later can admit an open or refused peer.
            let evidence = |collection: &CollectionSnapshot| {
                let repair = collection.repair();
                (
                    repair.authorization_evidence().summary(),
                    repair.records().summaries(),
                    collection
                        .keyed_proofs()
                        .iter()
                        .map(|proof| proof.id().raw)
                        .collect::<Vec<_>>(),
                )
            };
            let changed = before
                .as_ref()
                .is_none_or(|before| evidence(before) != evidence(&after));
            // C's participants come from the grant index, whose entry for an
            // untouched resource keeps its Arc.
            let participants_changed = previous.as_ref().is_none_or(|previous| {
                match (previous.grants().grants(collection), snapshot.grants().grants(collection)) {
                    (Some(before), Some(after)) => !Arc::ptr_eq(&before, &after),
                    (before, after) => before.is_some() != after.is_some(),
                }
            });
            let full_changed = previous
                .as_ref()
                .is_none_or(|previous| previous.full(collection) != snapshot.full(collection));
            // Changed evidence can change which neighbours count as full.
            self.changed |= changed;
            let mesh = self.meshes.get_mut(&raw).unwrap();
            if changed || participants_changed {
                mesh.order.stale = true;
                mesh.named.stale = true;
            }
            let revisit = mesh
                .peerings
                .iter()
                .filter(|(_, peering)| {
                    changed
                        || (full_changed && peering.peered())
                        // A definition arriving can grant a standing peering
                        // READ or WRITE. None is revisited for one leaving:
                        // a store never loses a definition, revocation is by
                        // re-mint, and the walks check WRITE themselves.
                        || (peering.peered()
                            && peering
                                .awaiting
                                .iter()
                                .any(|handle| snapshot.get_blob(handle).is_some()))
                        || peering.refused.as_ref().is_some_and(|(_, refusal)| {
                            refusal
                                .as_ref()
                                .err()
                                .into_iter()
                                .flatten()
                                .any(|handle| snapshot.get_blob(handle).is_some())
                        })
                })
                .map(|(id, _)| *id)
                .collect::<Vec<_>>();
            for id in revisit {
                self.revisit(collection, id);
            }
            let own = |collection: &CollectionSnapshot| self.credential_digest(collection);
            // A newly selected collection's requests carry the credentials.
            if before
                .as_ref()
                .is_some_and(|before| own(before) != own(&after))
            {
                self.send_credentials(collection, &after);
            }
        }
    }

    /// Ask for the peerings each selected collection's neighbour set lacks,
    /// and swap a neighbour where one is due. Returns the keys to dial.
    pub(crate) fn fill(&mut self, now: Mono) -> Vec<PeerId> {
        self.now = now;
        let Some(snapshot) = self.snapshot.clone() else {
            return Vec::new();
        };
        let mut dials = Vec::new();
        for collection in snapshot.active() {
            let Some(selected) = snapshot.selected(collection) else {
                continue;
            };
            let mesh = self.meshes.entry(collection.raw).or_default();
            let due = now >= *mesh.next_swap.get_or_insert(now + SWAP_INTERVAL);
            if due {
                mesh.next_swap = Some(now + SWAP_INTERVAL);
                self.take_back(collection);
            }
            let held = self.reserved_holder(collection);
            let trying = self.candidate(collection);
            let mesh = self.meshes.entry(collection.raw).or_default();
            if held.is_none() {
                mesh.reserved = None;
            }
            // Neither the reserved slot's holder nor a swap's candidate is
            // one of the asked-for set.
            let mut asked = mesh.dialling.len() as usize
                + mesh
                    .peerings
                    .values()
                    .filter(|peering| peering.asked())
                    .count()
                - usize::from(held.is_some())
                - usize::from(trying.is_some());
            if asked < MAX_ASKED {
                // A candidate takes a free place, and nobody leaves.
                mesh.candidate = None;
                asked += usize::from(trying.is_some());
            } else {
                self.swap(collection, &selected, now, due, &mut dials);
            }
            while asked < MAX_ASKED {
                let Some(peer) = self.next_candidate(collection, &selected, now, false, true)
                else {
                    break;
                };
                self.ask_or_dial(collection, peer, &mut dials);
                asked += 1;
            }
            self.fill_reserved(collection, &selected, now, &mut dials);
            self.invite_waiting(collection);
        }
        dials.sort_unstable();
        dials.dedup();
        dials
    }

    /// Live connections already named by a selected collection's candidate
    /// order. Reuse that order, not the direction of the connection: a peer
    /// the pile chose may reconnect inbound after its former route failed.
    /// An unsolicited caller alone contributes no candidate.
    fn route_candidates(&self) -> impl Iterator<Item = PeerId> + '_ {
        self.links
            .values()
            .filter(|link| !link.closed() && !link.retired())
            .filter(|link| {
                self.meshes.iter().any(|(raw, mesh)| {
                    mesh.order.peers.contains(&link.peer())
                        && self.snapshot.as_ref().is_some_and(|snapshot| {
                            snapshot.selected(CollectionHandle::new(*raw)).is_some()
                        })
                })
            })
            .map(Link::peer)
    }

    /// Set each connection's neighbour flag and publish the peerings, if
    /// anything changed since the last call. Returns whether it did.
    pub(crate) fn publish(&mut self, health: &Health) -> bool {
        if !std::mem::take(&mut self.changed) {
            return false;
        }
        for (id, link) in &self.links {
            link.set_neighbour(self.meshes.values().any(|mesh| {
                mesh.peerings
                    .get(id)
                    .is_some_and(|peering| peering.peered())
            }));
        }
        let peerings = self.health();
        health.update(|health| health.peerings = peerings);
        true
    }

    /// Every peering, with its collection and its connection, whether this
    /// side sends on it, whether it receives on it, and whether both sides
    /// replicate the collection in full. Only a peer that may READ or WRITE C
    /// here counts as full: held sets are compared with no other key.
    pub(crate) fn neighbours(
        &self,
    ) -> impl Iterator<Item = (CollectionHandle, &Link, bool, bool, bool)> {
        self.meshes.iter().flat_map(move |(raw, mesh)| {
            let collection = CollectionHandle::new(*raw);
            mesh.peerings
                .iter()
                .filter_map(move |(id, peering)| match peering.side {
                    Side::Peered { mine, theirs, .. } => {
                        let link = self.links.get(id)?;
                        let writes = || {
                            self.snapshot.as_ref().is_some_and(|snapshot| {
                                snapshot.collection(collection).is_some_and(|local| {
                                    let admitted = admits(
                                        &local,
                                        snapshot.store(),
                                        link.peer(),
                                        true,
                                        &peering.presented,
                                    );
                                    matches!(admitted, QuorumOutcome::Met)
                                })
                            })
                        };
                        let full = mine.full && theirs.full && (mine.send || writes());
                        let (sends, receives) = directions(mine, theirs);
                        Some((collection, link, sends, receives, full))
                    }
                    _ => None,
                })
        })
    }

    /// Every collection peered on each connection, by connection id, and
    /// whether this side sends it on that connection.
    pub(crate) fn peered(&self) -> Vec<(u64, CollectionHandle, bool)> {
        self.meshes
            .iter()
            .flat_map(|(raw, mesh)| {
                mesh.peerings
                    .iter()
                    .filter_map(|(id, peering)| match peering.side {
                        Side::Peered { mine, theirs, .. } => {
                            Some((*id, CollectionHandle::new(*raw), directions(mine, theirs).0))
                        }
                        _ => None,
                    })
            })
            .collect()
    }

    /// Whether this side replicates C in full.
    fn full(&self, collection: CollectionHandle) -> bool {
        self.snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.full(collection))
    }

    fn health(&self) -> Vec<PeeringHealth> {
        let mut peerings = Vec::new();
        for (raw, mesh) in &self.meshes {
            for (id, peering) in &mesh.peerings {
                let Some(link) = self.links.get(id) else {
                    continue;
                };
                let (sends, receives) = match peering.side {
                    Side::Peered { mine, theirs, .. } => directions(mine, theirs),
                    _ => (false, false),
                };
                peerings.push(PeeringHealth {
                    collection: CollectionHandle::new(*raw),
                    peer: link.peer(),
                    connection: *id,
                    presented: peering.presented.as_slice().into(),
                    asked: peering.asked(),
                    peered: peering.peered(),
                    sends,
                    receives,
                    solicited: peering.solicits,
                    refused_by_me: peering.refused.is_some(),
                    refused_by_them: peering.refused_by_them.is_some(),
                });
            }
        }
        peerings.sort_unstable_by_key(|peering| (peering.collection.raw, peering.peer));
        peerings
    }

    fn frame(&mut self, link: &Link, frame: Frame) {
        let Some(collection) = frame.collection() else {
            return;
        };
        let known = self
            .snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.collection(collection).is_some());
        // A collection this side does not hold keeps no state: nothing could
        // admit a request for it, and nothing it sent is outstanding.
        if !known {
            if let Frame::PeerRequest { .. } = frame {
                link.send(Frame::PeerRefuse { collection });
            }
            return;
        }
        self.changed = true;
        match frame {
            Frame::PeerRequest {
                flags: theirs,
                invitation,
                credentials,
                ..
            } => {
                self.present(collection, link, credentials);
                self.answer(collection, link, theirs, invitation);
            }
            Frame::Credential { credentials, .. } => {
                self.present(collection, link, credentials);
                self.revisit(collection, link.id());
            }
            frame => {
                let now = self.now;
                let unpeered = matches!(frame, Frame::Unpeer { .. });
                let peering = self.peering(collection, link.id());
                let invitation_accepted = matches!(frame, Frame::PeerAccept { .. })
                    && peering.owed
                    && peering.inbound()
                    && !peering.solicits;
                let owed = peering.owed;
                if let Frame::PeerAccept { .. } | Frame::PeerRefuse { .. } = frame {
                    peering.owed = false;
                }
                peering.side = match (peering.side, frame) {
                    (Side::Asked { asked, mine }, Frame::PeerAccept { flags: theirs, .. }) => {
                        peering.refused_by_them = None;
                        peering.refused = None;
                        Side::Peered {
                            asked,
                            mine,
                            theirs,
                        }
                    }
                    (Side::Asked { .. }, Frame::PeerRefuse { .. }) => {
                        peering.refused_by_them = Some(now);
                        Side::Idle
                    }
                    (Side::Peered { asked, mine, .. }, Frame::PeerFlags { flags: theirs, .. }) => {
                        if flows(mine, theirs) {
                            Side::Peered {
                                asked,
                                mine,
                                theirs,
                            }
                        } else {
                            Side::Idle
                        }
                    }
                    // Sent before the peer took up the request that stands.
                    (
                        Side::Asked { asked, mine } | Side::Peered { asked, mine, .. },
                        Frame::Unpeer { .. },
                    ) if owed => Side::Asked { asked, mine },
                    (_, Frame::Unpeer { .. }) => Side::Idle,
                    // An answer to a request this side has since withdrawn.
                    (side, _) => side,
                };
                // The peer ended the peering: no request of this side stands
                // on it any more.
                if unpeered && matches!(peering.side, Side::Idle) {
                    peering.solicits = false;
                }
                // The selector may have passed over this candidate while
                // the invitation was outstanding. Return only that skipped
                // candidate to the front of the remaining order. The normal
                // selector still decides whether to solicit it.
                if invitation_accepted {
                    let order = &mut self.meshes.get_mut(&collection.raw).unwrap().order;
                    if let Some(i) = order.peers[..order.next]
                        .iter()
                        .position(|candidate| *candidate == link.peer())
                    {
                        order.next -= 1;
                        order.peers.swap(i, order.next);
                    }
                }
            }
        }
        self.prune(collection, link.id());
    }

    fn peering(&mut self, collection: CollectionHandle, id: u64) -> &mut Peering {
        self.meshes
            .entry(collection.raw)
            .or_default()
            .peerings
            .entry(id)
            .or_default()
    }

    fn prune(&mut self, collection: CollectionHandle, id: u64) {
        if let Some(mesh) = self.meshes.get_mut(&collection.raw)
            && mesh.peerings.get(&id).is_some_and(Peering::is_empty)
        {
            mesh.peerings.remove(&id);
        }
    }

    /// Keep the presented keyed proofs that are over exactly C and end at
    /// the authenticated peer, at most [`MAX_PROOFS_PER_EXCHANGE`] per
    /// peering. Nothing is verified here: the proofs are only ever counted
    /// by the core decision, which verifies each for the request it decides
    /// ([`admits`]). A proof delegating on past the peer is not the peer's
    /// credential, and is dropped.
    fn present(
        &mut self,
        collection: CollectionHandle,
        link: &Link,
        credentials: Vec<KeyedCapabilityProof>,
    ) {
        let resource = CapabilityResource::from(collection);
        let peer = Inline::new(link.peer());
        let peering = self.peering(collection, link.id());
        for proof in credentials {
            if peering.presented.len() >= MAX_PROOFS_PER_EXCHANGE {
                break;
            }
            if proof.resource() == resource
                && proof.subject() == peer
                && !peering.presented.contains(&proof)
            {
                peering.presented.push(proof);
            }
        }
    }

    fn answer(
        &mut self,
        collection: CollectionHandle,
        link: &Link,
        theirs: Flags,
        invitation: bool,
    ) {
        // A frame for C is answered only once a snapshot holds C.
        let Some(snapshot) = self.snapshot.clone() else {
            return;
        };
        let local = snapshot.selected(collection);
        let room = self.inbound(collection, link.id()) < MAX_INBOUND_PEERINGS;
        let full = self.full(collection);
        let peering = self.peering(collection, link.id());
        // Only this side's own choice of the peer makes it receive from a
        // peer that may not WRITE: the peer's request or invitation creates
        // none, and an invitation answers a choice that stands.
        let decision = match decide(
            local.as_deref(),
            snapshot.store(),
            full,
            link.peer(),
            &peering.presented,
            theirs,
            peering.solicits,
        ) {
            // An invitation answers this side's own request, which stands:
            // the peer admitted this side after refusing it. This side takes
            // what it asked for, and sends only where it admits the peer.
            Err(_) if invitation && peering.solicits => local
                .as_deref()
                .map(|local| {
                    flags(
                        local,
                        snapshot.store(),
                        full,
                        link.peer(),
                        &peering.presented,
                        true,
                    )
                })
                .ok_or_else(Vec::new),
            decision => decision,
        };
        // It crosses the UNPEER that withdrew this side's request, which would
        // end the peering at the peer.
        let withdrawn = peering.owed && matches!(peering.side, Side::Idle);
        match decision {
            Ok(mine) if !withdrawn && (room || peering.peered()) => {
                link.send(Frame::PeerAccept {
                    collection,
                    flags: mine,
                });
                let asked = matches!(
                    peering.side,
                    Side::Asked { asked: true, .. } | Side::Peered { asked: true, .. }
                );
                peering.side = Side::Peered {
                    asked,
                    mine,
                    theirs,
                };
                peering.refused = None;
                if invitation {
                    peering.refused_by_them = None;
                }
                if let Some(local) = &local {
                    peering.awaiting = awaiting(
                        local,
                        snapshot.store(),
                        link.peer(),
                        &peering.presented,
                        peering.solicits,
                    );
                    // What the accepted peering waits for is fetched at
                    // once, as a refused request's is, the presenter first:
                    // a credential presented with the request may need
                    // blobs no other route brings, and no revisit need
                    // follow to ask for them.
                    let wanted = wanted(link.peer(), &peering.awaiting, &peering.presented);
                    self.wanted.extend(wanted);
                }
            }
            decision => {
                link.send(Frame::PeerRefuse { collection });
                if peering.peered() {
                    peering.side = Side::Idle;
                }
                let decision = decision.map(drop);
                let undefined = decision.as_ref().err();
                let wanted = undefined
                    .and_then(|undefined| wanted(link.peer(), undefined, &peering.presented));
                peering.refused = Some((theirs, decision));
                self.wanted.extend(wanted);
            }
        }
    }

    /// Peerings for C that others asked for or this side invited, on other
    /// connections than `except`.
    fn inbound(&self, collection: CollectionHandle, except: u64) -> usize {
        self.meshes.get(&collection.raw).map_or(0, |mesh| {
            mesh.peerings
                .iter()
                .filter(|(id, peering)| **id != except && peering.inbound())
                .count()
        })
    }

    /// Re-evaluate one connection's peering for C after its evidence, its
    /// credentials, the selection or the replication mode changed: a
    /// peering's send flag follows admission and its full flag the mode, and
    /// a refused request that is now admitted is invited.
    fn revisit(&mut self, collection: CollectionHandle, id: u64) {
        let Some(link) = self.links.get(&id).cloned() else {
            return;
        };
        // Peerings exist only once a snapshot was observed.
        let Some(snapshot) = self.snapshot.clone() else {
            return;
        };
        let local = snapshot.selected(collection);
        let room = self.inbound(collection, id) < MAX_INBOUND_PEERINGS;
        let full = self.full(collection);
        let peering = self.peering(collection, id);
        match peering.side {
            Side::Peered {
                asked,
                mut mine,
                theirs,
            } => {
                let Some(local) = &local else {
                    return;
                };
                let current = flags(
                    local,
                    snapshot.store(),
                    full,
                    link.peer(),
                    &peering.presented,
                    peering.solicits,
                );
                peering.awaiting = awaiting(
                    local,
                    snapshot.store(),
                    link.peer(),
                    &peering.presented,
                    peering.solicits,
                );
                // What a standing peering waits for is fetched as a refused
                // request's is, the presenter first: a credential presented
                // on it may need blobs no other route brings.
                let wanted = wanted(link.peer(), &peering.awaiting, &peering.presented);
                if current != mine {
                    mine = current;
                    link.send(Frame::PeerFlags {
                        collection,
                        flags: mine,
                    });
                    peering.side = if flows(mine, theirs) {
                        Side::Peered {
                            asked,
                            mine,
                            theirs,
                        }
                    } else {
                        Side::Idle
                    };
                    self.changed = true;
                }
                self.wanted.extend(wanted);
            }
            Side::Idle => {
                let Some((theirs, _)) = peering.refused else {
                    return;
                };
                match decide(
                    local.as_deref(),
                    snapshot.store(),
                    full,
                    link.peer(),
                    &peering.presented,
                    theirs,
                    peering.solicits,
                ) {
                    Ok(_) if room && !peering.owed => self.ask(collection, &link, true),
                    Ok(_) => peering.refused = Some((theirs, Ok(()))),
                    Err(undefined) => {
                        let wanted = wanted(link.peer(), &undefined, &peering.presented);
                        peering.refused = Some((theirs, Err(undefined)));
                        self.wanted.extend(wanted);
                    }
                }
            }
            Side::Asked { .. } => {}
        }
    }

    /// Invite requests for C refused only for want of room, while there is
    /// room. An invitation holds its place and uses the remembered request up.
    fn invite_waiting(&mut self, collection: CollectionHandle) {
        let Some(mesh) = self.meshes.get(&collection.raw) else {
            return;
        };
        let waiting = mesh
            .peerings
            .iter()
            .filter(|(_, peering)| matches!(peering.side, Side::Idle) && !peering.owed)
            .filter(|(_, peering)| matches!(peering.refused, Some((_, Ok(())))))
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for id in waiting {
            if self.inbound(collection, id) >= MAX_INBOUND_PEERINGS {
                return;
            }
            self.revisit(collection, id);
        }
    }

    /// Send a request, or an invitation, for C on `link`.
    fn ask(&mut self, collection: CollectionHandle, link: &Link, invitation: bool) {
        let Some(snapshot) = self.snapshot.clone() else {
            return;
        };
        let Some(local) = snapshot.selected(collection) else {
            return;
        };
        let credentials = self.credentials(&local);
        let full = self.full(collection);
        let peering = self.peering(collection, link.id());
        // The answer to one withdrawn is owed.
        if peering.owed {
            return;
        }
        match peering.side {
            Side::Idle => {}
            // The selector chose a peer whose own request stands on this
            // connection: this side now solicits C from it there, with
            // PEER_FLAGS on that peering, not a second one.
            Side::Peered {
                asked: false,
                mine,
                theirs,
            } if !invitation && !peering.solicits => {
                peering.solicits = true;
                // Now this side's choice: it presents its credentials there.
                if !credentials.is_empty() {
                    for frame in credential_frames(collection, &credentials) {
                        link.send(frame);
                    }
                }
                let current = flags(
                    &local,
                    snapshot.store(),
                    full,
                    link.peer(),
                    &peering.presented,
                    true,
                );
                peering.awaiting = awaiting(
                    &local,
                    snapshot.store(),
                    link.peer(),
                    &peering.presented,
                    true,
                );
                if current != mine {
                    link.send(Frame::PeerFlags {
                        collection,
                        flags: current,
                    });
                }
                peering.side = Side::Peered {
                    asked: true,
                    mine: current,
                    theirs,
                };
                self.changed = true;
                return;
            }
            // A request of this side, or a peering it solicits, stands.
            _ => return,
        }
        // A request is this side's choice of the peer as a source of C: its
        // intent to receive C from exactly that peer. An invitation serves
        // the request this side refused, and leaves `solicits` as it was;
        // the selector may still choose the peer later, upgrading the
        // peering with PEER_FLAGS.
        if !invitation {
            peering.solicits = true;
        }
        let mine = flags(
            &local,
            snapshot.store(),
            full,
            link.peer(),
            &peering.presented,
            peering.solicits,
        );
        peering.awaiting = awaiting(
            &local,
            snapshot.store(),
            link.peer(),
            &peering.presented,
            peering.solicits,
        );
        // A prefix shows the chain above this node: it goes only to a peer
        // this side chose to request C from. An invitation serving the
        // peer's own request presents nothing.
        let credentials = if peering.solicits {
            &credentials[..]
        } else {
            &[]
        };
        for frame in request_frames(collection, mine, invitation, credentials) {
            link.send(frame);
        }
        peering.side = Side::Asked {
            asked: !invitation,
            mine,
        };
        peering.owed = true;
        if invitation {
            peering.refused = None;
        }
        self.changed = true;
    }

    /// This side's credentials for C: every keyed proof C's observation
    /// pinned that names this node, cut where it first does
    /// ([`KeyedCapabilityProof::prefix_to`]), in proof-id order, at most
    /// [`MAX_PROOFS_PER_EXCHANGE`]. The signed chain that reaches this node
    /// and nothing past it: no onward delegation, no other grant. Pinned
    /// means its definitions, keys and signatures are resident here, so a
    /// receiver missing any can fetch them from this node.
    fn credentials(&self, collection: &CollectionSnapshot) -> Vec<KeyedCapabilityProof> {
        let local = Inline::new(self.local);
        collection
            .keyed_proofs()
            .iter()
            .filter_map(|proof| proof.prefix_to(local))
            .map(|prefix| (prefix.id().raw, prefix))
            .collect::<BTreeMap<_, _>>()
            .into_values()
            .take(MAX_PROOFS_PER_EXCHANGE)
            .collect()
    }

    /// A digest of [`Self::credentials`], to notice a change.
    fn credential_digest(&self, collection: &CollectionSnapshot) -> RawHash {
        let mut hasher = blake3::Hasher::new();
        for proof in self.credentials(collection) {
            hasher.update(&proof.id().raw);
        }
        *hasher.finalize().as_bytes()
    }

    /// Send this side's credentials for C to the peers it chose to request C
    /// from ([`Peering::solicits`]), refused or not: a prefix shows the chain
    /// above this node, and a peer that only asked this side, or was only
    /// found as a provider, is shown none.
    fn send_credentials(&mut self, collection: CollectionHandle, local: &CollectionSnapshot) {
        let Some(mesh) = self.meshes.get(&collection.raw) else {
            return;
        };
        let targets = mesh
            .peerings
            .iter()
            .filter(|(_, peering)| peering.solicits)
            .filter_map(|(id, _)| self.links.get(id))
            .collect::<Vec<_>>();
        if targets.is_empty() {
            return;
        }
        let frames = credential_frames(collection, &self.credentials(local));
        for link in targets {
            for frame in &frames {
                link.send(frame.clone());
            }
        }
    }

    /// End every peering for C: the collection is no longer selected.
    fn unpeer(&mut self, collection: CollectionHandle) {
        let Some(mesh) = self.meshes.get_mut(&collection.raw) else {
            return;
        };
        mesh.dialling = PATCH::new();
        for (id, peering) in &mut mesh.peerings {
            if !matches!(peering.side, Side::Idle)
                && let Some(link) = self.links.get(id)
            {
                link.send(Frame::Unpeer { collection });
            }
            peering.side = Side::Idle;
            peering.refused_by_them = None;
            peering.solicits = false;
        }
        mesh.peerings.retain(|_, peering| !peering.is_empty());
        self.changed = true;
    }

    /// Take back every request and invitation for C its peer has not answered,
    /// on the connection that stands: the place it held is free, and the peer
    /// still owes the answer.
    fn take_back(&mut self, collection: CollectionHandle) {
        let Some(mesh) = self.meshes.get(&collection.raw) else {
            return;
        };
        let unanswered = mesh
            .peerings
            .iter()
            .filter(|(_, peering)| matches!(peering.side, Side::Asked { .. }))
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for id in unanswered {
            self.end_peering(collection, id);
        }
    }

    /// Swap one of C's full asked-for set. Once due, the next candidate is
    /// asked past the set, and one of the set leaves when the candidate
    /// peered. One that fails is followed by the next of the same draw, whose
    /// end ends the swap; a dial still running when the next swap is due is
    /// given up.
    fn swap(
        &mut self,
        collection: CollectionHandle,
        local: &CollectionSnapshot,
        now: Mono,
        due: bool,
        dials: &mut Vec<PeerId>,
    ) {
        let leaving = self.leaving(collection);
        let trying = self.candidate(collection);
        let asked = trying.and_then(|peer| self.asked_on(collection, peer));
        let Some(mesh) = self.meshes.get_mut(&collection.raw) else {
            return;
        };
        match (asked, leaving) {
            // The candidate takes the place it frees.
            (Some((_, true)), Some(leaving)) => {
                self.end_peering(collection, leaving);
                return;
            }
            // Nobody of the set is healthy enough to leave yet.
            (Some((_, true)), None) => return,
            _ if !due && (trying.is_some() || mesh.candidate.is_none()) => return,
            _ => {}
        }
        mesh.candidate = None;
        if let Some(peer) = trying {
            mesh.dialling.remove(&peer);
        }
        if leaving.is_none() {
            return;
        }
        if let Some(peer) = self.next_candidate(collection, local, now, false, due) {
            self.ask_or_dial(collection, peer, dials);
            self.meshes.get_mut(&collection.raw).unwrap().candidate = Some(peer);
        }
    }

    /// The candidate of C's swap, while it is being dialled or this side's
    /// request to it stands.
    fn candidate(&self, collection: CollectionHandle) -> Option<PeerId> {
        let candidate = self.meshes.get(&collection.raw)?.candidate?;
        self.asking(collection, candidate).then_some(candidate)
    }

    /// The connection of the neighbour a swap of C ends: a healthy one of the
    /// asked-for set, chosen at random. Neither the swap's candidate nor the
    /// reserved slot's holder is one of the set; ending the holder's peering
    /// would put its successor there.
    fn leaving(&self, collection: CollectionHandle) -> Option<u64> {
        let mesh = self.meshes.get(&collection.raw)?;
        let spared = [mesh.reserved.map(|(holder, _)| holder), mesh.candidate];
        let healthy = mesh
            .peerings
            .iter()
            .filter(|(_, peering)| matches!(peering.side, Side::Peered { asked: true, .. }))
            .filter(|(id, _)| !spared.contains(&self.links.get(id).map(Link::peer)))
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        healthy.choose(&mut rand::thread_rng()).copied()
    }

    /// The connection on which this side asked `peer` for C, and whether
    /// they are peered.
    fn asked_on(&self, collection: CollectionHandle, peer: PeerId) -> Option<(u64, bool)> {
        self.meshes
            .get(&collection.raw)?
            .peerings
            .iter()
            .filter(|(_, peering)| peering.asked())
            .find(|(id, _)| self.links.get(id).is_some_and(|link| link.peer() == peer))
            .map(|(id, peering)| (*id, peering.peered()))
    }

    /// Whether this side asked `peer` for C, or is dialling it to.
    fn asking(&self, collection: CollectionHandle, peer: PeerId) -> bool {
        self.asked_on(collection, peer).is_some()
            || self
                .meshes
                .get(&collection.raw)
                .is_some_and(|mesh| mesh.dialling.has_prefix(&peer))
    }

    /// End this side's pull of C on connection `id`. Where the peer's own
    /// authorized pull from this side still stands, only this side's
    /// direction ends: PEER_FLAGS clears its receive flag (it keeps receiving
    /// what the peer may WRITE), the peering stays for the peer's pull, and
    /// it no longer counts among the neighbours this side asked for. Where
    /// nothing else flows, the peering ends with an UNPEER.
    fn end_peering(&mut self, collection: CollectionHandle, id: u64) {
        if self.end_pull(collection, id) {
            return;
        }
        let Some(mesh) = self.meshes.get_mut(&collection.raw) else {
            return;
        };
        if let Some(link) = self.links.get(&id) {
            link.send(Frame::Unpeer { collection });
        }
        if let Some(peering) = mesh.peerings.get_mut(&id) {
            peering.side = Side::Idle;
            peering.solicits = false;
        }
        mesh.peerings.retain(|_, peering| !peering.is_empty());
        self.changed = true;
    }

    /// End only this side's direction of a peering on which the peer's pull
    /// continues; false if the peering is not one. The peering then counts
    /// among those others asked for, so it needs a place there: with none
    /// free, the whole peering ends, as a request beyond them is refused.
    fn end_pull(&mut self, collection: CollectionHandle, id: u64) -> bool {
        let Some(link) = self.links.get(&id).cloned() else {
            return false;
        };
        if self.inbound(collection, id) >= MAX_INBOUND_PEERINGS {
            return false;
        }
        let local = self
            .snapshot
            .clone()
            .and_then(|snapshot| snapshot.selected(collection).map(|local| (snapshot, local)));
        let full = self.full(collection);
        let peering = self.peering(collection, id);
        let Side::Peered { mine, theirs, .. } = peering.side else {
            return false;
        };
        let current = match &local {
            Some((snapshot, local)) => flags(
                local,
                snapshot.store(),
                full,
                link.peer(),
                &peering.presented,
                false,
            ),
            None => Flags {
                receive: false,
                ..mine
            },
        };
        let (sends, _) = directions(current, theirs);
        if !sends {
            return false;
        }
        peering.solicits = false;
        if let Some((snapshot, local)) = &local {
            peering.awaiting = awaiting(
                local,
                snapshot.store(),
                link.peer(),
                &peering.presented,
                false,
            );
        }
        if current != mine {
            link.send(Frame::PeerFlags {
                collection,
                flags: current,
            });
        }
        peering.side = Side::Peered {
            asked: false,
            mine: current,
            theirs,
        };
        self.changed = true;
        true
    }

    /// The reserved slot's holder for C, while it holds it: it is being
    /// dialled, or a peering this side asked for with it stands.
    fn reserved_holder(&self, collection: CollectionHandle) -> Option<PeerId> {
        let (holder, _) = self.meshes.get(&collection.raw)?.reserved?;
        self.asking(collection, holder).then_some(holder)
    }

    /// Fill C's reserved slot with the next participant no connection
    /// reaches. A holder peered for [`MIN_RESHUFFLE_INTERVAL`] gives the slot
    /// up, and is unpeered, when another such participant waits.
    fn fill_reserved(
        &mut self,
        collection: CollectionHandle,
        local: &CollectionSnapshot,
        now: Mono,
        dials: &mut Vec<PeerId>,
    ) {
        let Some(mesh) = self.meshes.get(&collection.raw) else {
            return;
        };
        let held = match mesh.reserved {
            None => None,
            Some((holder, since)) => match self.asked_on(collection, holder) {
                Some((id, true)) if now >= since + MIN_RESHUFFLE_INTERVAL => Some(id),
                _ => return,
            },
        };
        let Some(peer) = self.next_candidate(collection, local, now, true, true) else {
            return;
        };
        if let Some(id) = held {
            self.end_peering(collection, id);
        }
        self.ask_or_dial(collection, peer, dials);
        self.meshes.get_mut(&collection.raw).unwrap().reserved = Some((peer, now));
    }

    /// The next candidate in C's order that is not already a neighbour, being
    /// dialled, or one that refused this side within [`ASK_AGAIN`] or owes it an
    /// answer on the connection a request would go on. If `redraw`, the end of
    /// the order draws
    /// it again once [`MIN_RESHUFFLE_INTERVAL`] has passed, or sooner if its
    /// candidates changed, and a draw that was due looks up C's DHT providers
    /// again. For the `reserved` slot the order is of C's participants, those
    /// an open connection reaches are passed over too, and nothing is looked
    /// up.
    fn next_candidate(
        &mut self,
        collection: CollectionHandle,
        local: &CollectionSnapshot,
        now: Mono,
        reserved: bool,
        redraw: bool,
    ) -> Option<PeerId> {
        let mesh = self.meshes.get(&collection.raw)?;
        let skipped = mesh
            .peerings
            .iter()
            .filter_map(|(id, peering)| Some((self.links.get(id)?, peering)))
            .filter(|(link, peering)| {
                let refused = peering.refused_by_them;
                // A peering the peer asked for, which this side does not yet
                // solicit, stays a candidate: choosing it upgrades it.
                let standing = match peering.side {
                    Side::Idle => false,
                    Side::Peered { asked: false, .. } => peering.solicits,
                    _ => true,
                };
                standing
                    || refused.is_some_and(|refused| now < refused + ASK_AGAIN)
                    || peering.owed
                        && self
                            .link_to(link.peer())
                            .is_some_and(|next| next.id() == link.id())
            })
            .map(|(link, _)| link.peer())
            .chain(mesh.dialling.iter_ordered().copied())
            .chain(
                self.links
                    .values()
                    .filter(|link| reserved && !link.closed())
                    .map(Link::peer),
            )
            .collect::<BTreeSet<_>>();
        let mesh = self.meshes.get_mut(&collection.raw)?;
        let order = if reserved {
            &mut mesh.named
        } else {
            &mut mesh.order
        };
        loop {
            while let Some(peer) = order.peers.get(order.next).copied() {
                order.next += 1;
                if !skipped.contains(&peer) {
                    return Some(peer);
                }
            }
            let due = order
                .drawn_at
                .is_none_or(|drawn| now >= drawn + MIN_RESHUFFLE_INTERVAL);
            if !redraw || (!due && !order.stale) {
                return None;
            }
            let snapshot = self.snapshot.as_ref()?;
            let grants = snapshot.grants();
            let mut peers = candidate_order(
                local,
                snapshot.store(),
                grants,
                &mesh.providers,
                self.local,
                snapshot.authority_handle(),
                &rand::random(),
            );
            if reserved {
                peers.retain(|peer| grants.participates(collection, *peer));
            }
            // Any change to C's records or evidence makes the order stale;
            // only a change of its candidates draws it before it is due.
            let changed = order.stale
                && peers.iter().collect::<BTreeSet<_>>()
                    != order.peers.iter().collect::<BTreeSet<_>>();
            order.stale = false;
            if !due && !changed {
                return None;
            }
            if due && !reserved && !mesh.looking_up {
                mesh.looking_up = true;
                self.lookups.push(collection);
            }
            order.peers = peers;
            order.next = 0;
            order.drawn_at = Some(now);
        }
    }

    fn ask_or_dial(&mut self, collection: CollectionHandle, peer: PeerId, dials: &mut Vec<PeerId>) {
        match self.link_to(peer) {
            Some(link) => self.ask(collection, &link, false),
            None => {
                self.meshes
                    .entry(collection.raw)
                    .or_default()
                    .dialling
                    .insert(&Entry::new(&peer));
                dials.push(peer);
            }
        }
    }

    /// Ask `peer` for each collection waiting on its dial.
    fn ask_dialled(&mut self, peer: PeerId) {
        let Some(link) = self.link_to(peer) else {
            return;
        };
        let waiting = self
            .meshes
            .iter_mut()
            .filter_map(|(raw, mesh)| {
                let was_dialling = mesh.dialling.has_prefix(&peer);
                if was_dialling {
                    mesh.dialling.remove(&peer);
                    Some(CollectionHandle::new(*raw))
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        for collection in waiting {
            self.ask(collection, &link, false);
        }
    }

    /// The connection to `peer` new requests go on: an open one the
    /// tie-break has not retired.
    fn link_to(&self, peer: PeerId) -> Option<Link> {
        self.links
            .values()
            .filter(|link| link.peer() == peer && !link.closed() && !link.retired())
            .max_by_key(|link| link.id())
            .cloned()
    }
}

/// Run one node's peerings, grant exchange and push schedules until its
/// store observations end: hear its connections' events, follow its
/// observations, refill its neighbour sets every [`PEERING_TICK`], start
/// pushes through `walks` when a collection's schedule fires, and publish
/// what changed into `health`. A collection's DHT providers are looked up
/// through `find_providers`. Live peers in its existing candidate orders are
/// re-noted through `note_route`, subject to the routing table's cooldown.
/// The pushes received here arrive on `received`,
/// for the schedules, and what grant walks report on `walked`, for the grant
/// exchange, which opens grant walks through `walks` too. Landed grants and
/// fetched definitions go through `admissions`.
pub(crate) async fn run<T: Transport, S: Service, R>(
    connections: ConnectionTable<T, S>,
    mut snapshots: tokio::sync::watch::Receiver<Option<StoreSnapshot<R>>>,
    mut events: tokio::sync::mpsc::Receiver<ReconEvent>,
    mut note_route: impl FnMut(PeerId),
    mut find_providers: impl FnMut(CollectionHandle) -> BoxFuture<'static, Vec<PeerId>>,
    walks: WalksHandle,
    mut received: tokio::sync::mpsc::UnboundedReceiver<walk::Event>,
    mut walked: tokio::sync::mpsc::UnboundedReceiver<crate::grants::GrantEvent>,
    health: Health,
    admissions: tokio::sync::mpsc::Sender<NetEventBatch>,
) where
    R: BlobStoreGet + Clone + Send + Sync + 'static,
{
    let mut peerings = Peerings::new(connections.transport().local_id());
    let mut grants = Grants::new(connections.transport().local_id());
    let (failed_tx, mut failed) = tokio::sync::mpsc::unbounded_channel();
    let sink = Sink::new(connections.clone(), admissions, walks.clone(), failed_tx);
    let mut schedules = Schedules::default();
    let (dialled_tx, mut dialled) = tokio::sync::mpsc::unbounded_channel();
    let mut lookups = FuturesUnordered::new();
    let mut tick = tokio::time::interval(PEERING_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    if let Some(snapshot) = snapshots.borrow_and_update().clone() {
        schedules.observe(schedule::roots(&snapshot), crate::clock::mono_now());
        peerings.observe(snapshot.clone());
        sink.apply(grants.observe(snapshot));
    }
    loop {
        let push_at = schedules.deadline();
        let push_due = async {
            match push_at {
                Some(at) => tokio::time::sleep(at.duration_since(crate::clock::mono_now())).await,
                None => std::future::pending().await,
            }
        };
        let retry_at = grants.deadline();
        let retry_due = async {
            match retry_at {
                Some(at) => tokio::time::sleep(at.duration_since(crate::clock::mono_now())).await,
                None => std::future::pending().await,
            }
        };
        let repeat_at = grants.repeat_deadline();
        let repeat_due = async {
            match repeat_at {
                Some(at) => tokio::time::sleep(at.duration_since(crate::clock::mono_now())).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            changed = snapshots.changed() => {
                if changed.is_err() {
                    return;
                }
                // A withdrawn observation is not an unselection; the next
                // one is compared with the last one seen.
                if let Some(snapshot) = snapshots.borrow_and_update().clone() {
                    schedules.observe(schedule::roots(&snapshot), crate::clock::mono_now());
                    peerings.observe(snapshot.clone());
                    sink.apply(grants.observe(snapshot));
                }
            }
            Some(event) = events.recv() => {
                sink.apply(grants.event(&event));
                peerings.event(event);
            }
            Some(event) = received.recv() => schedules.event(event, crate::clock::mono_now()),
            Some(event) = walked.recv() => {
                sink.apply(grants.walked(event, crate::clock::mono_now()));
            }
            Some(handle) = failed.recv() => {
                sink.apply(grants.fetch_failed(handle, crate::clock::mono_now()));
            }
            () = retry_due => sink.apply(grants.retry(crate::clock::mono_now())),
            () = repeat_due => grants.repeat(crate::clock::mono_now()),
            () = push_due => {
                for (peer, collection, kind) in schedules.poll(crate::clock::mono_now()) {
                    walks.open(peer, collection, kind);
                }
            }
            Some((peer, connected)) = dialled.recv() => peerings.dialled(peer, connected),
            Some((collection, found)) = lookups.next(), if !lookups.is_empty() => {
                peerings.providers(collection, found);
            }
            _ = tick.tick() => {
                for peer in peerings.fill(crate::clock::mono_now()) {
                    let connections = connections.clone();
                    let dialled = dialled_tx.clone();
                    tokio::spawn(async move {
                        let connected = connections.connect(peer).await.is_ok();
                        let _ = dialled.send((peer, connected));
                    });
                }
                for peer in peerings.route_candidates() {
                    note_route(peer);
                }
            }
        }
        sink.apply(Effects {
            fetch: peerings.take_wanted(),
            ..Effects::default()
        });
        for collection in peerings.take_lookups() {
            lookups.push(find_providers(collection).map(move |found| (collection, found)));
        }
        if peerings.publish(&health) {
            schedules.neighbours(peerings.neighbours(), crate::clock::mono_now());
            sink.apply(grants.peered(peerings.peered()));
        }
        grants.publish(&health);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The candidate a v5 key is: its key handle, never the key bytes.
    fn handle(key: &SigningKey) -> PeerId {
        crate::peer_keys::ed25519_handle(&key.verifying_key())
    }

    use ed25519_dalek::SigningKey;
    use tokio::sync::mpsc::Receiver;
    use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
    use triblespace_core::blob::{Blob, IntoBlob};
    use triblespace_core::capability::policy::resource_policy;
    use triblespace_core::capability::{
        CapabilityHandle, CapabilityProof, CapabilityResource, capability_action,
        capability_delegate_action,
    };
    use triblespace_core::collection::selection::{CONFIG_COLLECTION_NAME, write_sync_selection};
    use triblespace_core::collection::{
        ACTION_READ, AdmissionPolicy, Collection, CollectionPolicy, CollectionStoreExt,
        KIND_COLLECTION_DESCRIPTOR, private_policy, read_capability,
    };
    use triblespace_core::metadata;
    use triblespace_core::patch::Entry as PatchEntry;
    use triblespace_core::prelude::entity;
    use triblespace_core::repo::memoryrepo::{MemoryRepo, MemoryRepoSnapshot};
    use triblespace_core::repo::{
        BlobStorePut, CapabilityProofStore, SnapshotSource, StoreChanges,
    };
    use triblespace_core::trible::TribleSet;

    use crate::host::ActiveCollections;

    fn key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32])
    }

    fn grant(
        root: &SigningKey,
        subject: &SigningKey,
        action: CapabilityHandle,
        collection: CollectionHandle,
    ) -> CapabilityProof {
        CapabilityProof::new(
            CapabilityResource::from(collection),
            root,
            action,
            subject.verifying_key(),
        )
    }

    /// A keyed (v6) grant of READ (or WRITE) on C from `root`'s ML-DSA-44
    /// key to `subject`'s, with the blobs a store needs to verify it.
    struct KeyedGrant {
        proof: triblespace_core::capability::keyed::KeyedCapabilityProof,
        keys: [Blob<triblespace_core::signing::SigningPublicKey>; 2],
        signature: Blob<triblespace_core::signing::SigningSignature>,
        definition: Blob<SimpleArchive>,
    }

    /// `root` grants `subject` READ, or WRITE if `write`, on C: the keyed
    /// grant `/38` admission reads, rooted where C's descriptor binds
    /// `root`'s ML-DSA-44 key ([`root_bindings`]) and naming `subject` by
    /// its `/38` id.
    fn keyed(
        root: &SigningKey,
        subject: &SigningKey,
        write: bool,
        collection: CollectionHandle,
    ) -> KeyedGrant {
        use triblespace_core::collection::ACTION_WRITE;
        use triblespace_core::signing::Signer;
        let action = if write { ACTION_WRITE } else { ACTION_READ };
        // The definition core's READ and WRITE policies bind.
        let definition = entity! { capability_action: action }
            .facts()
            .clone()
            .to_blob();
        let root = Signer::ml_dsa_44_from_seed(&root.to_bytes()).unwrap();
        let subject = Signer::ml_dsa_44_from_seed(&subject.to_bytes()).unwrap();
        let (proof, signature) = triblespace_core::capability::keyed::KeyedCapabilityProof::new(
            CapabilityResource::from(collection),
            &root,
            definition.get_handle(),
            subject.public_key().get_handle(),
        )
        .unwrap();
        KeyedGrant {
            proof,
            keys: [root.public_key(), subject.public_key()],
            signature,
            definition,
        }
    }

    /// One node's pile: its store, its configuration, its active
    /// collections and those it replicates in full.
    struct Pile {
        key: SigningKey,
        store: MemoryRepo,
        config: Collection<SimpleArchive>,
        active: ActiveCollections,
        full: ActiveCollections,
    }

    impl Pile {
        fn new(byte: u8) -> Self {
            let key = key(byte);
            // Peers meet over no transport here: note each node's key as its
            // authentication would.
            crate::identity::authenticate_seeded(&key);
            let mut store = MemoryRepo::default();
            let config = store
                .collection(CONFIG_COLLECTION_NAME, private_policy(key.verifying_key()))
                .unwrap();
            Self {
                key,
                store,
                config,
                active: ActiveCollections::new(),
                full: ActiveCollections::new(),
            }
        }

        fn id(&self) -> PeerId {
            crate::identity::seeded_id(&self.key)
        }

        /// Hold and activate the collection `policy` names.
        fn hold(&mut self, policy: CollectionPolicy) -> CollectionHandle {
            self.hold_named("peering", policy)
        }

        fn hold_named(&mut self, name: &str, policy: CollectionPolicy) -> CollectionHandle {
            let collection = self.store.collection(name, policy).unwrap().handle();
            self.active.insert(&PatchEntry::new(&collection.raw));
            collection
        }

        /// Hold and activate the collection `policy` names, its descriptor
        /// also carrying `bindings` (ML-DSA-44 quorums, [`root_bindings`]).
        fn hold_rooted(
            &mut self,
            name: &str,
            policy: CollectionPolicy,
            bindings: triblespace_core::trible::Fragment,
        ) -> CollectionHandle {
            let descriptor = triblespace_core::collection::descriptor::named_with_policies::<
                SimpleArchive,
            >(name, policy.fragment() + bindings);
            self.register(descriptor)
        }

        /// Hold and activate the collection whose descriptor links only
        /// `bindings` ([`root_bindings`]): no v5 policy names a root, so no
        /// Ed25519 key handle is a candidate of C.
        fn hold_bound(
            &mut self,
            name: &str,
            bindings: triblespace_core::trible::Fragment,
        ) -> CollectionHandle {
            let descriptor = triblespace_core::collection::descriptor::named_with_policies::<
                SimpleArchive,
            >(name, bindings);
            self.register(descriptor)
        }

        fn register(&mut self, descriptor: triblespace_core::trible::Fragment) -> CollectionHandle {
            let collection = self
                .store
                .register_collection::<SimpleArchive>(descriptor)
                .unwrap()
                .handle();
            self.active.insert(&PatchEntry::new(&collection.raw));
            collection
        }

        /// Hold and activate the collection these descriptor facts declare,
        /// without the definitions its policies bind.
        fn hold_descriptor(&mut self, facts: TribleSet) -> CollectionHandle {
            let collection = self.store.put::<SimpleArchive, _>(facts).unwrap();
            self.active.insert(&PatchEntry::new(&collection.raw));
            collection
        }

        fn write_selection(&mut self, collection: CollectionHandle, selected: bool) {
            write_sync_selection(
                &mut self.store,
                self.config,
                &self.key,
                collection,
                selected,
            )
            .unwrap();
        }

        fn snapshot(&mut self) -> StoreSnapshot<MemoryRepoSnapshot> {
            StoreSnapshot::from_store_changes(
                self.store.snapshot().unwrap(),
                &self.active,
                &self.full,
                crate::identity::seeded_id(&self.key), self.key.verifying_key(),
                None,
                None,
                StoreChanges::ALL,
            )
            .unwrap()
        }
    }

    /// One node's pile and peerings, with its connections faked by links
    /// whose frames the test carries.
    struct Node {
        pile: Pile,
        key: SigningKey,
        peerings: Peerings<MemoryRepoSnapshot>,
    }

    impl Node {
        fn new(byte: u8) -> Self {
            let pile = Pile::new(byte);
            Self {
                peerings: Peerings::new(pile.id()),
                key: pile.key.clone(),
                pile,
            }
        }

        fn id(&self) -> PeerId {
            self.pile.id()
        }

        fn hold(&mut self, policy: CollectionPolicy) -> CollectionHandle {
            self.pile.hold(policy)
        }

        fn hold_bound(&mut self, bindings: triblespace_core::trible::Fragment) -> CollectionHandle {
            self.pile.hold_bound("peering", bindings)
        }

        fn select(&mut self, collection: CollectionHandle, selected: bool) {
            self.pile.write_selection(collection, selected);
            self.observe();
        }

        fn learn(&mut self, proof: CapabilityProof) {
            self.pile.store.insert_proof(proof).unwrap();
            self.observe();
        }

        /// Store a keyed grant with its keys, signature and definition, as
        /// loading it locally or grant gossip landing it would, and observe.
        fn learn_keyed(&mut self, grant: &KeyedGrant) {
            use triblespace_core::repo::KeyedProofStore;
            use triblespace_core::signing::{SigningPublicKey, SigningSignature};
            let store = &mut self.pile.store;
            for key in &grant.keys {
                store.put::<SigningPublicKey, _>(key.clone()).unwrap();
            }
            store
                .put::<SigningSignature, _>(grant.signature.clone())
                .unwrap();
            store
                .put::<SimpleArchive, _>(grant.definition.clone())
                .unwrap();
            store.insert_keyed_proof(&grant.proof).unwrap();
            self.observe();
        }

        /// Land what this node's refused requests wait for, as fetching it
        /// from `presenter` would: each wanted blob must be one of `grant`'s,
        /// and is asked of `presenter` first. Observes, and returns the
        /// blobs landed.
        fn land_wanted(&mut self, grant: &KeyedGrant, presenter: PeerId) -> Vec<RawHash> {
            use triblespace_core::signing::{SigningPublicKey, SigningSignature};
            let mut landed = Vec::new();
            for fetch in self.peerings.take_wanted() {
                assert_eq!(fetch.sources.first(), Some(&presenter), "{fetch:?}");
                for blob in fetch.blobs {
                    let store = &mut self.pile.store;
                    if let Some(key) = grant.keys.iter().find(|key| key.get_handle().raw == blob) {
                        store.put::<SigningPublicKey, _>(key.clone()).unwrap();
                    } else if grant.signature.get_handle().raw == blob {
                        store
                            .put::<SigningSignature, _>(grant.signature.clone())
                            .unwrap();
                    } else if grant.definition.get_handle().raw == blob {
                        store
                            .put::<SimpleArchive, _>(grant.definition.clone())
                            .unwrap();
                    } else {
                        panic!("wanted a blob the presented grant does not reference");
                    }
                    landed.push(blob);
                }
            }
            self.observe();
            landed
        }

        fn observe(&mut self) {
            let snapshot = self.pile.snapshot();
            self.peerings.observe(snapshot);
        }

        fn health(&self) -> Vec<PeeringHealth> {
            self.peerings.health()
        }
    }

    /// A connection between two nodes: each side's link and the frames
    /// queued on it.
    struct Wire {
        to_right: Link,
        from_left: Receiver<Frame>,
        to_left: Link,
        from_right: Receiver<Frame>,
    }

    fn connect(left: &mut Node, right: &mut Node, id: u64) -> Wire {
        let (to_right, from_left) = Link::detached(id, right.id());
        let (to_left, from_right) = Link::detached(id, left.id());
        left.peerings.event(ReconEvent::Opened(to_right.clone()));
        right.peerings.event(ReconEvent::Opened(to_left.clone()));
        Wire {
            to_right,
            from_left,
            to_left,
            from_right,
        }
    }

    /// Carry frames both ways until neither side sends; returns them in
    /// delivery order, marked with the sending side.
    fn carry(left: &mut Node, right: &mut Node, wire: &mut Wire) -> Vec<(&'static str, Frame)> {
        let mut carried = Vec::new();
        loop {
            if let Ok(frame) = wire.from_left.try_recv() {
                carried.push(("left", frame.clone()));
                right
                    .peerings
                    .event(ReconEvent::Frame(wire.to_left.clone(), frame));
            } else if let Ok(frame) = wire.from_right.try_recv() {
                carried.push(("right", frame.clone()));
                left.peerings
                    .event(ReconEvent::Frame(wire.to_right.clone(), frame));
            } else {
                return carried;
            }
        }
    }

    fn kinds(carried: &[(&'static str, Frame)]) -> Vec<(&'static str, u8)> {
        carried
            .iter()
            .map(|(side, frame)| (*side, frame.encode().0))
            .collect()
    }

    fn peering(node: &Node, peer: PeerId) -> Option<PeeringHealth> {
        node.health()
            .into_iter()
            .find(|peering| peering.peer == peer)
    }

    use crate::recon::{
        FRAME_CREDENTIAL, FRAME_PEER_ACCEPT, FRAME_PEER_FLAGS, FRAME_PEER_REFUSE,
        FRAME_PEER_REQUEST, FRAME_UNPEER,
    };

    /// The owner selects C and asks a reader that holds C without selecting
    /// it. The reader refuses and asks nothing; the refusal is a frame on the
    /// open connection. Once the reader selects C it invites the owner.
    #[test]
    fn a_node_that_does_not_select_c_refuses_and_invites_once_it_does() {
        let mut owner = Node::new(1);
        let mut reader = Node::new(2);
        // Each may READ C as an ML-DSA-44 root of its READ binding.
        let bindings = root_bindings(&[&owner.key, &reader.key], &[]);
        let collection = owner.hold_bound(bindings.clone());
        assert_eq!(reader.hold_bound(bindings), collection);
        owner.select(collection, true);
        reader.observe();
        let mut wire = connect(&mut owner, &mut reader, 1);

        assert!(reader.peerings.fill(crate::clock::mono_now()).is_empty());
        assert!(owner.peerings.fill(crate::clock::mono_now()).is_empty());
        let carried = carry(&mut owner, &mut reader, &mut wire);
        assert_eq!(
            kinds(&carried),
            [("left", FRAME_PEER_REQUEST), ("right", FRAME_PEER_REFUSE)]
        );
        let refused = peering(&owner, reader.id()).unwrap();
        assert!(refused.refused_by_them && !refused.peered && !refused.asked);
        assert!(peering(&reader, owner.id()).unwrap().refused_by_me);
        // The owner does not ask again yet, and the reader never asks for C.
        assert!(owner.peerings.fill(crate::clock::mono_now()).is_empty());
        assert!(reader.peerings.fill(crate::clock::mono_now()).is_empty());
        assert!(carry(&mut owner, &mut reader, &mut wire).is_empty());

        reader.select(collection, true);
        // Drain the reader's candidate order while its invitation is in
        // flight. The owner is a candidate but cannot be asked yet.
        let now = crate::clock::mono_now();
        assert!(reader.peerings.fill(now).is_empty());
        let carried = carry(&mut owner, &mut reader, &mut wire);
        assert_eq!(
            kinds(&carried),
            [("right", FRAME_PEER_REQUEST), ("left", FRAME_PEER_ACCEPT)]
        );
        assert!(matches!(
            carried[0].1,
            Frame::PeerRequest {
                invitation: true,
                ..
            }
        ));
        // Neither side holds `asked` once the invitation is taken up, but the
        // owner's own request still stands: it receives what it solicited.
        // The reader only invited, which serves the owner's request and
        // chooses nothing, and neither may WRITE C, so it receives nothing;
        // it sends, as the owner reads.
        let at_owner = peering(&owner, reader.id()).unwrap();
        let at_reader = peering(&reader, owner.id()).unwrap();
        for peered in [&at_owner, &at_reader] {
            assert!(peered.peered, "{peered:?}");
            assert!(!peered.asked && !peered.refused_by_me && !peered.refused_by_them);
        }
        assert!(
            at_owner.solicited && at_owner.receives && !at_owner.sends,
            "{at_owner:?}"
        );
        assert!(
            !at_reader.solicited && at_reader.sends && !at_reader.receives,
            "{at_reader:?}"
        );

        // Once the answer arrives, the selector can choose the owner on
        // this connection without waiting for a one-minute reshuffle.
        assert!(reader.peerings.fill(now).is_empty());
        let carried = carry(&mut owner, &mut reader, &mut wire);
        assert_eq!(kinds(&carried), [("right", FRAME_PEER_FLAGS)]);
        assert!(peering(&reader, owner.id()).unwrap().receives);
        assert!(peering(&owner, reader.id()).unwrap().sends);
    }

    /// A peer this side did not ask is received from only while WRITE
    /// admits it: a WRITE definition arriving mid-session sets this side's
    /// receive flag and the peer starts sending; a store without it again
    /// clears the flag and the peer stops. Each change goes out as one
    /// PEER_FLAGS on the standing peering. Observing the definition arrive
    /// is enough to revisit it; a definition never leaves a store, so the
    /// revocation (a test's snapshot swap) is revisited directly, and the
    /// walk's own WRITE check covers the meantime.
    #[test]
    fn a_write_granted_then_revoked_mid_session_moves_the_receive_flag() {
        use triblespace_core::collection::ACTION_WRITE;
        let mut owner = Node::new(40);
        let mut peer = Node::new(41);
        let definition = entity! {
            capability_action: ACTION_WRITE,
            metadata::name: "late write",
        };
        let write = stripped(read_binding(definition.clone(), &[&peer.key]));
        let bindings = root_bindings(&[&owner.key, &peer.key], &[]) + write;
        let collection = owner.hold_bound(bindings.clone());
        assert_eq!(peer.hold_bound(bindings.clone()), collection);
        owner.select(collection, true);
        peer.select(collection, true);
        let mut wire = connect(&mut peer, &mut owner, 1);
        peer.peerings.fill(crate::clock::mono_now());
        let carried = carry(&mut peer, &mut owner, &mut wire);
        assert_eq!(
            kinds(&carried),
            [("left", FRAME_PEER_REQUEST), ("right", FRAME_PEER_ACCEPT)]
        );
        let receive_flags = |carried: &[(&'static str, Frame)]| {
            carried
                .iter()
                .filter_map(|(side, frame)| match frame {
                    Frame::PeerFlags { flags, .. } => Some((*side, flags.send, flags.receive)),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let at_owner = peering(&owner, peer.id()).unwrap();
        assert!(
            at_owner.peered && !at_owner.solicited && at_owner.sends && !at_owner.receives,
            "{at_owner:?}"
        );
        assert!(!peering(&peer, owner.id()).unwrap().sends);

        // Granted: only the definition arrives, and observing it revisits
        // the standing peering, which sends the new flags once.
        arrives(&mut owner, definition);
        let granted = owner.pile.snapshot();
        let carried = carry(&mut peer, &mut owner, &mut wire);
        assert_eq!(receive_flags(&carried), [("right", true, true)]);
        owner.observe();
        assert!(carry(&mut peer, &mut owner, &mut wire).is_empty());
        let at_owner = peering(&owner, peer.id()).unwrap();
        assert!(at_owner.sends && at_owner.receives, "{at_owner:?}");
        let at_peer = peering(&peer, owner.id()).unwrap();
        assert!(at_peer.sends && at_peer.receives, "{at_peer:?}");

        // Revoked: a store that holds C, its READ definitions and roots, but
        // not the WRITE definition.
        let mut bare = Node::new(42);
        assert_eq!(bare.hold_bound(bindings), collection);
        bare.select(collection, true);
        owner.peerings.observe(bare.pile.snapshot());
        let mut carried = carry(&mut peer, &mut owner, &mut wire);
        owner.peerings.revisit(collection, 1);
        carried.extend(carry(&mut peer, &mut owner, &mut wire));
        assert_eq!(receive_flags(&carried), [("right", true, false)]);
        let at_owner = peering(&owner, peer.id()).unwrap();
        assert!(
            at_owner.peered && at_owner.sends && !at_owner.receives,
            "{at_owner:?}"
        );
        assert!(!peering(&peer, owner.id()).unwrap().sends);

        // And granted again, by observation alone.
        owner.peerings.observe(granted);
        let carried = carry(&mut peer, &mut owner, &mut wire);
        assert_eq!(receive_flags(&carried), [("right", true, true)]);
        assert!(peering(&peer, owner.id()).unwrap().sends);
    }

    /// A credential presented with the request that the owner accepts can
    /// need blobs too: the reader, admitted to read by C's roots, presents a
    /// keyed WRITE whose signature the owner lacks. The owner accepts for
    /// reading and fetches what the credential needs from the presenter at
    /// once, as a refused request does, with no revisit to start it; the
    /// arrival opens the other direction with one PEER_FLAGS.
    #[test]
    fn an_accepted_request_fetches_what_its_credential_needs() {
        let mut owner = Node::new(47);
        let mut reader = Node::new(48);
        let bindings = root_bindings(&[&owner.key, &reader.key], &[&owner.key]);
        let collection = owner.hold_bound(bindings.clone());
        assert_eq!(reader.hold_bound(bindings), collection);
        owner.select(collection, true);
        reader.select(collection, true);
        let write = keyed(&owner.key, &reader.key, true, collection);
        reader.learn_keyed(&write);
        let mut wire = connect(&mut reader, &mut owner, 1);
        reader.peerings.fill(crate::clock::mono_now());
        let carried = carry(&mut reader, &mut owner, &mut wire);
        assert_eq!(
            kinds(&carried),
            [("left", FRAME_PEER_REQUEST), ("right", FRAME_PEER_ACCEPT)]
        );
        let at_owner = peering(&owner, reader.id()).unwrap();
        assert!(
            at_owner.peered && at_owner.sends && !at_owner.receives,
            "accepted for reading; the signature is not resident yet: {at_owner:?}"
        );

        // No revisit runs: what the accept left waiting is wanted already.
        let landed = owner.land_wanted(&write, reader.id());
        assert!(
            landed.contains(&write.signature.get_handle().raw),
            "the owner fetched the credential's signature: {landed:?}"
        );
        let mut carried = carry(&mut reader, &mut owner, &mut wire);
        for _ in 0..4 {
            if owner.land_wanted(&write, reader.id()).is_empty() {
                break;
            }
            carried.extend(carry(&mut reader, &mut owner, &mut wire));
        }
        assert!(
            carried.iter().any(|(side, frame)| *side == "right"
                && matches!(frame, Frame::PeerFlags { flags, .. } if flags.receive)),
            "{:?}",
            kinds(&carried)
        );
        let at_owner = peering(&owner, reader.id()).unwrap();
        assert!(at_owner.sends && at_owner.receives, "{at_owner:?}");
    }

    /// A credential presented on a standing peering can need blobs before
    /// it decides anything: here the reader, admitted to read and solicited
    /// by nobody, presents a keyed WRITE whose signature the owner lacks,
    /// and no gossip runs. The owner fetches what the credential needs from
    /// the presenter, as a refused request does, and the arrival opens the
    /// other direction with one PEER_FLAGS. Without the fetch the peering
    /// stays one-way for good.
    #[test]
    fn a_credential_presented_on_a_standing_peering_fetches_what_it_needs() {
        let mut owner = Node::new(45);
        let mut reader = Node::new(46);
        let bindings = root_bindings(&[&owner.key, &reader.key], &[&owner.key]);
        let collection = owner.hold_bound(bindings.clone());
        assert_eq!(reader.hold_bound(bindings), collection);
        owner.select(collection, true);
        reader.select(collection, true);
        let mut wire = connect(&mut reader, &mut owner, 1);
        reader.peerings.fill(crate::clock::mono_now());
        let carried = carry(&mut reader, &mut owner, &mut wire);
        assert_eq!(
            kinds(&carried),
            [("left", FRAME_PEER_REQUEST), ("right", FRAME_PEER_ACCEPT)]
        );
        let at_owner = peering(&owner, reader.id()).unwrap();
        assert!(
            at_owner.peered && at_owner.sends && !at_owner.receives,
            "control: one-way before the credential; {at_owner:?}"
        );
        assert!(owner.peerings.take_wanted().is_empty());

        // Only the reader learns its WRITE, and presents it on the peering.
        let write = keyed(&owner.key, &reader.key, true, collection);
        reader.learn_keyed(&write);
        let carried = carry(&mut reader, &mut owner, &mut wire);
        assert_eq!(kinds(&carried), [("left", FRAME_CREDENTIAL)]);
        assert!(
            !peering(&owner, reader.id()).unwrap().receives,
            "the signature is not resident at the owner yet"
        );

        let mut landed = Vec::new();
        let mut carried = Vec::new();
        for _ in 0..4 {
            let more = owner.land_wanted(&write, reader.id());
            carried.extend(carry(&mut reader, &mut owner, &mut wire));
            if more.is_empty() {
                break;
            }
            landed.extend(more);
        }
        assert!(
            landed.contains(&write.signature.get_handle().raw),
            "the owner fetched the credential's signature: {landed:?}"
        );
        assert!(
            carried.iter().any(|(side, frame)| *side == "right"
                && matches!(frame, Frame::PeerFlags { flags, .. } if flags.receive)),
            "{:?}",
            kinds(&carried)
        );
        let at_owner = peering(&owner, reader.id()).unwrap();
        assert!(at_owner.sends && at_owner.receives, "{at_owner:?}");
    }

    /// A side a peer asked first serves it at once, and receives from it
    /// only once its own selector chooses it: the choice upgrades the
    /// standing peering with one PEER_FLAGS, and asks no second one.
    #[test]
    fn choosing_a_peer_that_asked_first_upgrades_its_peering() {
        let mut owner = Node::new(43);
        let mut peer = Node::new(44);
        let bindings = root_bindings(&[&owner.key, &peer.key], &[]);
        let collection = owner.hold_bound(bindings.clone());
        assert_eq!(peer.hold_bound(bindings), collection);
        owner.select(collection, true);
        peer.select(collection, true);
        let mut wire = connect(&mut peer, &mut owner, 1);
        let now = crate::clock::mono_now();
        peer.peerings.fill(now);
        let carried = carry(&mut peer, &mut owner, &mut wire);
        assert_eq!(
            kinds(&carried),
            [("left", FRAME_PEER_REQUEST), ("right", FRAME_PEER_ACCEPT)]
        );
        let served = peering(&owner, peer.id()).unwrap();
        assert!(
            served.peered && !served.solicited && served.sends && !served.receives,
            "{served:?}"
        );

        owner.peerings.fill(now);
        let carried = carry(&mut peer, &mut owner, &mut wire);
        assert_eq!(kinds(&carried), [("right", FRAME_PEER_FLAGS)]);
        let chosen = peering(&owner, peer.id()).unwrap();
        assert!(chosen.asked && chosen.solicited, "{chosen:?}");
        for (node, other) in [(&owner, peer.id()), (&peer, owner.id())] {
            let both = peering(node, other).unwrap();
            assert!(both.peered && both.sends && both.receives, "{both:?}");
        }
        owner.peerings.fill(now);
        assert!(carry(&mut peer, &mut owner, &mut wire).is_empty());
    }

    /// Two READ roots that each chose the other: C flows both ways.
    fn both_ways() -> (Node, Node, CollectionHandle, Wire) {
        let mut owner = Node::new(45);
        let mut peer = Node::new(46);
        let bindings = root_bindings(&[&owner.key, &peer.key], &[]);
        let collection = owner.hold_bound(bindings.clone());
        assert_eq!(peer.hold_bound(bindings), collection);
        owner.select(collection, true);
        peer.select(collection, true);
        let mut wire = connect(&mut peer, &mut owner, 1);
        let now = crate::clock::mono_now();
        peer.peerings.fill(now);
        carry(&mut peer, &mut owner, &mut wire);
        owner.peerings.fill(now);
        carry(&mut peer, &mut owner, &mut wire);
        for (node, other) in [(&owner, peer.id()), (&peer, owner.id())] {
            let both = peering(node, other).unwrap();
            assert!(both.peered && both.sends && both.receives, "{both:?}");
        }
        (peer, owner, collection, wire)
    }

    /// Ending this side's pull ends only its direction: one PEER_FLAGS
    /// clears its receive flag, the peer's pull from it goes on, and the
    /// peering leaves this side's asked-for set. When the peer then ends its
    /// own pull too, nothing flows and the peering closes with an UNPEER.
    #[test]
    fn ending_our_pull_leaves_the_peers_pull_and_both_ending_closes() {
        let (mut peer, mut owner, collection, mut wire) = both_ways();
        owner.peerings.end_peering(collection, 1);
        let carried = carry(&mut peer, &mut owner, &mut wire);
        assert_eq!(kinds(&carried), [("right", FRAME_PEER_FLAGS)]);
        let served = peering(&owner, peer.id()).unwrap();
        assert!(
            served.peered && served.sends && !served.receives && !served.asked && !served.solicited,
            "{served:?}"
        );
        assert!(asked_for(&owner, collection).is_empty());
        let pulling = peering(&peer, owner.id()).unwrap();
        assert!(
            pulling.peered && pulling.receives && !pulling.sends,
            "{pulling:?}"
        );

        peer.peerings.end_peering(collection, 1);
        let carried = carry(&mut peer, &mut owner, &mut wire);
        assert_eq!(kinds(&carried), [("left", FRAME_UNPEER)]);
        for (node, other) in [(&owner, peer.id()), (&peer, owner.id())] {
            assert!(
                !peering(node, other).is_some_and(|peering| peering.peered),
                "{:?}",
                node.health()
            );
        }
    }

    /// The other way round: the peer ends its pull, this side's goes on.
    #[test]
    fn the_peer_ending_its_pull_leaves_ours() {
        let (mut peer, mut owner, collection, mut wire) = both_ways();
        peer.peerings.end_peering(collection, 1);
        let carried = carry(&mut peer, &mut owner, &mut wire);
        assert_eq!(kinds(&carried), [("left", FRAME_PEER_FLAGS)]);
        let pulling = peering(&owner, peer.id()).unwrap();
        assert!(
            pulling.peered && pulling.receives && !pulling.sends && pulling.solicited,
            "{pulling:?}"
        );
        let served = peering(&peer, owner.id()).unwrap();
        assert!(
            served.peered && served.sends && !served.receives && !served.solicited,
            "{served:?}"
        );
        owner.peerings.end_peering(collection, 1);
        let carried = carry(&mut peer, &mut owner, &mut wire);
        assert_eq!(kinds(&carried), [("right", FRAME_UNPEER)]);
        assert!(!peering(&peer, owner.id()).is_some_and(|peering| peering.peered));
    }

    /// Both sides ending their pulls at once cross two PEER_FLAGS. Each then
    /// sees that nothing flows and closes the peering, without an UNPEER.
    #[test]
    fn crossed_withdrawals_close_the_peering_at_both_sides() {
        let (mut peer, mut owner, collection, mut wire) = both_ways();
        owner.peerings.end_peering(collection, 1);
        peer.peerings.end_peering(collection, 1);
        let carried = carry(&mut peer, &mut owner, &mut wire);
        let mut kinds = kinds(&carried);
        kinds.sort();
        assert_eq!(kinds, [("left", FRAME_PEER_FLAGS), ("right", FRAME_PEER_FLAGS)]);
        for (node, other) in [(&owner, peer.id()), (&peer, owner.id())] {
            assert!(
                !peering(node, other).is_some_and(|peering| peering.peered),
                "{:?}",
                node.health()
            );
        }
        let now = crate::clock::mono_now();
        assert!(carry(&mut peer, &mut owner, &mut wire).is_empty());
        let _ = now;
    }

    /// A swap frees its asked-for place though the leaving neighbour's own
    /// pull goes on: the neighbour stays, served, among the peerings others
    /// asked for, and the full set does not take it back.
    #[test]
    fn a_swap_frees_the_asked_place_while_the_leavers_pull_goes_on() {
        let now = crate::clock::mono_now();
        let (mut node, collection, five, mut links, candidate) = swapping(now);
        accept(&mut node, collection, &links[&candidate].0);
        for second in 60..120 {
            node.peerings
                .fill(now + SWAP_INTERVAL + PEERING_TICK * second);
        }
        let (mut flagged, mut unpeered) = (Vec::new(), Vec::new());
        for (peer, (_, frames)) in &mut links {
            while let Ok(frame) = frames.try_recv() {
                match frame {
                    Frame::Unpeer { .. } => unpeered.push(*peer),
                    Frame::PeerFlags { flags, .. } => {
                        assert!(flags.send && !flags.receive, "{flags:?}");
                        flagged.push(*peer);
                    }
                    _ => {}
                }
            }
        }
        assert!(unpeered.is_empty(), "{unpeered:?}");
        assert_eq!(flagged.len(), 1);
        let leaver = flagged[0];
        assert!(five.contains(&leaver), "one of the old five");
        let after = asked_for(&node, collection);
        assert_eq!(after.len(), MAX_ASKED);
        assert!(after.contains(&candidate) && !after.contains(&leaver));
        let served = peering(&node, leaver).unwrap();
        assert!(
            served.peered && served.sends && !served.receives && !served.asked && !served.solicited,
            "{served:?}"
        );
        for second in 120..200 {
            node.peerings
                .fill(now + SWAP_INTERVAL + PEERING_TICK * second);
            assert_eq!(asked_for(&node, collection).len(), MAX_ASKED);
        }
        assert_eq!(sent(links.get_mut(&leaver).unwrap()), [0u8; 0]);
        assert!(peering(&node, leaver).unwrap().peered);
    }

    /// Being named in this side's records for C makes a peer eligible,
    /// nothing more: a READ root of C the selector did not choose, its
    /// budget full, is served but not received from, though it asks to send.
    #[test]
    fn a_named_peer_the_selector_did_not_choose_is_not_received_from() {
        let (mut node, collection) = owner(100..106);
        let mut links = (100..106)
            .map(|byte| open(&mut node, byte.into(), byte))
            .collect::<Vec<_>>();
        let now = crate::clock::mono_now();
        node.peerings.fill(now);
        let five = asked_for(&node, collection);
        assert_eq!(five.len(), MAX_ASKED);
        let sixth = links
            .iter()
            .position(|end| !five.contains(&end.0.peer()))
            .unwrap();
        let mut sixth = links.swap_remove(sixth);
        let request = Frame::PeerRequest {
            collection,
            flags: Flags {
                send: true,
                full: false,
                receive: true,
            },
            invitation: false,
            credentials: Vec::new(),
        };
        node.peerings
            .event(ReconEvent::Frame(sixth.0.clone(), request));
        let answer = std::iter::from_fn(|| sixth.1.try_recv().ok()).collect::<Vec<_>>();
        assert!(
            matches!(
                answer.as_slice(),
                [Frame::PeerAccept {
                    flags: Flags {
                        send: true,
                        receive: false,
                        ..
                    },
                    ..
                }]
            ),
            "{answer:?}"
        );
        assert!(node.peerings.fill(now + PEERING_TICK).is_empty());
        assert_eq!(sent(&mut sixth), [0u8; 0]);
        let served = peering(&node, sixth.0.peer()).unwrap();
        assert!(
            served.peered && !served.solicited && served.sends && !served.receives,
            "{served:?}"
        );
    }

    /// WRITE admits a peering only with the asker's send flag set, and the
    /// acceptor then sends nothing back unless the asker also reads.
    #[test]
    fn a_send_only_request_needs_write() {
        let reader_root = key(10);
        let writer_root = key(11);
        for writes in [false, true] {
            let mut acceptor = Node::new(3);
            let mut asker = Node::new(4);
            // Both know the acceptor reads, so the asker sends to it: it is a
            // root of the READ binding. The asker writes only as a root of
            // the WRITE binding.
            let mut writers = vec![&writer_root];
            if writes {
                writers.push(&asker.key);
            }
            let bindings = root_bindings(&[&reader_root, &acceptor.key], &writers);
            let collection = acceptor.hold_bound(bindings.clone());
            assert_eq!(asker.hold_bound(bindings), collection);
            acceptor.select(collection, true);
            asker.select(collection, true);
            let mut wire = connect(&mut asker, &mut acceptor, 1);
            // The policy roots are candidates too; they are dialled.
            asker.peerings.fill(crate::clock::mono_now());
            let carried = carry(&mut asker, &mut acceptor, &mut wire);
            let answer = if writes {
                FRAME_PEER_ACCEPT
            } else {
                FRAME_PEER_REFUSE
            };
            assert_eq!(
                kinds(&carried),
                [("left", FRAME_PEER_REQUEST), ("right", answer)]
            );
            let seen = peering(&asker, acceptor.id()).unwrap();
            assert_eq!(seen.peered, writes);
            if writes {
                assert!(seen.sends && !seen.receives, "{seen:?}");
            }
        }
    }

    /// A request refused for want of credentials is followed by an
    /// invitation once the asker's credential reaches the refuser. Under
    /// `/38` the asker presents its keyed grant itself: once it learns the
    /// grant it sends it, cut at itself, to the key that refused it, which
    /// fetches the signature and keys the proof needs from the asker and
    /// invites it back. The refuser never stores the grant: it counts in
    /// memory, for this peering only.
    ///
    /// Before keyed presentation the reader sent nothing here and the
    /// owner was seeded with the grant by hand, standing in for gossip: a
    /// node with its own READ had no way to show it. Now the credential
    /// frame is the route, and the owner's store stays without the grant.
    #[test]
    fn an_invitation_follows_a_later_credential() {
        let mut owner = Node::new(5);
        let mut reader = Node::new(6);
        let bindings = root_bindings(&[&owner.key], &[&owner.key]);
        let collection = owner.hold_bound(bindings.clone());
        assert_eq!(reader.hold_bound(bindings), collection);
        owner.select(collection, true);
        reader.select(collection, true);
        let mut wire = connect(&mut reader, &mut owner, 1);
        assert!(reader.peerings.fill(crate::clock::mono_now()).is_empty());
        let carried = carry(&mut reader, &mut owner, &mut wire);
        assert_eq!(
            kinds(&carried),
            [("left", FRAME_PEER_REQUEST), ("right", FRAME_PEER_REFUSE)]
        );
        assert!(
            owner.peerings.take_wanted().is_empty(),
            "nothing presented yet"
        );

        // Only the reader learns its grant, and presents it to the refuser.
        let read = keyed(&owner.key, &reader.key, false, collection);
        reader.learn_keyed(&read);
        let carried = carry(&mut reader, &mut owner, &mut wire);
        assert_eq!(kinds(&carried), [("left", FRAME_CREDENTIAL)]);
        assert_eq!(
            carried[0].1,
            Frame::Credential {
                collection,
                credentials: vec![read.proof.clone()],
            }
        );

        // The refuser lacks the grant's signature (and may lack keys): it
        // fetches them from the reader, and each arrival retries the
        // refused request.
        let mut landed = Vec::new();
        let mut carried = Vec::new();
        for _ in 0..4 {
            let more = owner.land_wanted(&read, reader.id());
            carried.extend(carry(&mut reader, &mut owner, &mut wire));
            if more.is_empty() {
                break;
            }
            landed.extend(more);
        }
        assert!(
            landed.contains(&read.signature.get_handle().raw),
            "{landed:?}"
        );
        assert_eq!(
            kinds(&carried),
            [("right", FRAME_PEER_REQUEST), ("left", FRAME_PEER_ACCEPT)]
        );
        assert!(matches!(
            carried[0].1,
            Frame::PeerRequest {
                invitation: true,
                ..
            }
        ));
        // The invitation serves the reader and solicits nothing: the owner
        // receives only once the reader may WRITE.
        let inviting = peering(&owner, reader.id()).unwrap();
        assert!(
            inviting.peered && inviting.sends && !inviting.receives,
            "{inviting:?}"
        );
        let invited = peering(&reader, owner.id()).unwrap();
        assert!(invited.peered && invited.receives, "{invited:?}");
        for peered in [inviting, invited] {
            assert!(
                !peered.asked,
                "an invitation counts as inbound on both sides"
            );
        }
        let stored = owner.pile.snapshot();
        assert!(
            stored
                .collection(collection)
                .unwrap()
                .keyed_proofs()
                .is_empty(),
            "presented, never stored"
        );
    }

    /// The decisive case for presentation: an authenticated reader holding
    /// its own keyed READ asks a server that stores no grant for it and has
    /// no other route to one (no gossip runs here). The request carries the
    /// reader's proof and nothing else; the server fetches what the proof
    /// needs from the reader and invites it. A peer presenting only WRITE
    /// is refused for READ: the decision is core's, on the exact action.
    #[test]
    fn a_presented_read_credential_admits_where_no_grant_is_stored() {
        let mut server = Node::new(110);
        let mut reader = Node::new(111);
        let mut writer = Node::new(112);
        // C's root is no node here: the server is neither root nor grantee,
        // holds none of the grant's blobs beyond C's descriptor, and the
        // reader admits it to nothing.
        let root = key(113);
        let bindings = root_bindings(&[&root], &[&root]);
        let collection = server.hold_bound(bindings.clone());
        assert_eq!(reader.hold_bound(bindings.clone()), collection);
        assert_eq!(writer.hold_bound(bindings), collection);
        let read = keyed(&root, &reader.key, false, collection);
        reader.learn_keyed(&read);
        let write = keyed(&root, &writer.key, true, collection);
        writer.learn_keyed(&write);
        for node in [&mut server, &mut reader, &mut writer] {
            node.select(collection, true);
        }
        // Each finds the server as a provider of C; C's root is dialled.
        reader.peerings.providers(collection, vec![server.id()]);
        writer.peerings.providers(collection, vec![server.id()]);
        let mut to_reader = connect(&mut reader, &mut server, 1);
        assert_eq!(
            reader.peerings.fill(crate::clock::mono_now()),
            [pq_id(&root)]
        );
        let carried = carry(&mut reader, &mut server, &mut to_reader);
        assert_eq!(
            kinds(&carried),
            [("left", FRAME_PEER_REQUEST), ("right", FRAME_PEER_REFUSE)]
        );
        let Frame::PeerRequest { credentials, .. } = &carried[0].1 else {
            unreachable!()
        };
        assert_eq!(
            credentials,
            &[read.proof.clone()],
            "its own grant, nothing else"
        );

        let mut landed = Vec::new();
        let mut carried = Vec::new();
        for _ in 0..4 {
            let more = server.land_wanted(&read, reader.id());
            carried.extend(carry(&mut reader, &mut server, &mut to_reader));
            if more.is_empty() {
                break;
            }
            landed.extend(more);
        }
        assert!(
            landed.contains(&read.signature.get_handle().raw),
            "{landed:?}"
        );
        assert_eq!(
            kinds(&carried),
            [("right", FRAME_PEER_REQUEST), ("left", FRAME_PEER_ACCEPT)]
        );
        let serving = peering(&server, reader.id()).unwrap();
        assert!(
            serving.peered && serving.sends && !serving.receives,
            "{serving:?}"
        );
        // The reader takes the invitation as the answer to its own request:
        // it receives, and sends the server nothing it does not admit.
        let served = peering(&reader, server.id()).unwrap();
        assert!(
            served.peered && served.receives && !served.sends,
            "{served:?}"
        );
        let stored = server.pile.snapshot();
        assert!(
            stored
                .collection(collection)
                .unwrap()
                .keyed_proofs()
                .is_empty(),
            "presented, never stored"
        );

        // A WRITE grant presented for a read is no READ: the writer is
        // admitted only to push, and the server never sends it C.
        let mut to_writer = connect(&mut writer, &mut server, 2);
        writer.peerings.fill(crate::clock::mono_now());
        carry(&mut writer, &mut server, &mut to_writer);
        for _ in 0..4 {
            if server.land_wanted(&write, writer.id()).is_empty() {
                break;
            }
            carry(&mut writer, &mut server, &mut to_writer);
        }
        let pushing = peering(&server, writer.id()).unwrap();
        assert!(!pushing.sends, "{pushing:?}");
    }

    /// Proofs the acceptor learns later, from another peer, change what it
    /// admits on connections already open: an open peering's send flag
    /// follows, and a refused key is invited.
    #[test]
    fn a_proof_learned_later_changes_admission_on_open_connections() {
        let mut owner = Node::new(7);
        let mut writer = Node::new(8);
        let mut stranger = Node::new(9);
        let bindings = root_bindings(&[&owner.key], &[&owner.key]);
        let collection = owner.hold_bound(bindings.clone());
        assert_eq!(writer.hold_bound(bindings.clone()), collection);
        assert_eq!(stranger.hold_bound(bindings), collection);
        let write = keyed(&owner.key, &writer.key, true, collection);
        writer.learn_keyed(&write);
        owner.learn_keyed(&write);
        for node in [&mut owner, &mut writer, &mut stranger] {
            node.select(collection, true);
        }
        let mut to_writer = connect(&mut writer, &mut owner, 1);
        let mut to_stranger = connect(&mut stranger, &mut owner, 2);
        assert!(writer.peerings.fill(crate::clock::mono_now()).is_empty());
        assert!(stranger.peerings.fill(crate::clock::mono_now()).is_empty());
        carry(&mut writer, &mut owner, &mut to_writer);
        carry(&mut stranger, &mut owner, &mut to_stranger);
        let delivering = peering(&writer, owner.id()).unwrap();
        assert!(delivering.peered && delivering.sends && !delivering.receives);
        assert!(peering(&stranger, owner.id()).unwrap().refused_by_them);

        owner.learn_keyed(&keyed(&owner.key, &writer.key, false, collection));
        owner.learn_keyed(&keyed(&owner.key, &stranger.key, false, collection));
        let carried = carry(&mut writer, &mut owner, &mut to_writer);
        assert_eq!(kinds(&carried), [("right", FRAME_PEER_FLAGS)]);
        let both = peering(&writer, owner.id()).unwrap();
        assert!(both.peered && both.sends && both.receives);
        let carried = carry(&mut stranger, &mut owner, &mut to_stranger);
        assert_eq!(
            kinds(&carried),
            [("right", FRAME_PEER_REQUEST), ("left", FRAME_PEER_ACCEPT)]
        );
        let invited = peering(&stranger, owner.id()).unwrap();
        assert!(invited.peered && invited.receives);
    }

    /// A request refused for want of a definition the asker holds names it,
    /// to be fetched from the asker, then from its credentials' root and
    /// delegated keys. Its arrival admits the asker by invitation.
    #[test]
    fn a_request_refused_for_a_missing_definition_fetches_it() {
        let mut owner = Node::new(14);
        let mut asker = Node::new(15);
        let definition: Blob<SimpleArchive> = entity! {
            capability_action: ACTION_READ,
            metadata::name: "custom read",
        }
        .facts()
        .clone()
        .to_blob();
        let custom = definition.get_handle();
        // No v5 grant admits anybody on `/38`: C's READ is an explicit Open
        // binding of the custom definition, which the owner lacks. With no
        // root to list, the asker finds the owner as C's provider.
        let descriptor = entity! {
            metadata::tag: KIND_COLLECTION_DESCRIPTOR,
            resource_policy*: AdmissionPolicy::Open.binding(custom),
        }
        .facts()
        .clone();
        let collection = owner.pile.hold_descriptor(descriptor.clone());
        assert_eq!(asker.pile.hold_descriptor(descriptor), collection);
        asker
            .pile
            .store
            .put::<SimpleArchive, _>(definition.clone())
            .unwrap();
        owner.select(collection, true);
        asker.select(collection, true);
        asker.peerings.providers(collection, vec![owner.id()]);
        let mut wire = connect(&mut asker, &mut owner, 1);
        assert!(asker.peerings.fill(crate::clock::mono_now()).is_empty());
        let carried = carry(&mut asker, &mut owner, &mut wire);
        assert_eq!(
            kinds(&carried),
            [("left", FRAME_PEER_REQUEST), ("right", FRAME_PEER_REFUSE)]
        );
        assert_eq!(
            owner.peerings.take_wanted(),
            // The asker presents no v5 credentials on `/38`, so it is the
            // only source.
            [Fetch {
                blobs: vec![custom.raw],
                sources: vec![asker.id()],
            }]
        );
        assert!(asker.peerings.take_wanted().is_empty());
        // It does not lack room: no refill decides or fetches for it again.
        let now = crate::clock::mono_now();
        for second in 0..5 {
            owner.peerings.fill(now + PEERING_TICK * second);
        }
        assert!(owner.peerings.take_wanted().is_empty());

        owner
            .pile
            .store
            .put::<SimpleArchive, _>(definition)
            .unwrap();
        owner.observe();
        let carried = carry(&mut asker, &mut owner, &mut wire);
        assert_eq!(
            kinds(&carried),
            [("right", FRAME_PEER_REQUEST), ("left", FRAME_PEER_ACCEPT)]
        );
        let invited = peering(&asker, owner.id()).unwrap();
        assert!(invited.peered && invited.receives, "{invited:?}");
    }

    /// Unselecting C ends its peerings with an UNPEER and drops them.
    #[test]
    fn unselecting_sends_unpeer_and_drops_the_peering() {
        let mut owner = Node::new(12);
        let mut reader = Node::new(13);
        let bindings = root_bindings(&[&owner.key, &reader.key], &[]);
        let collection = owner.hold_bound(bindings.clone());
        assert_eq!(reader.hold_bound(bindings), collection);
        owner.select(collection, true);
        reader.select(collection, true);
        let mut wire = connect(&mut owner, &mut reader, 1);
        owner.peerings.fill(crate::clock::mono_now());
        carry(&mut owner, &mut reader, &mut wire);
        assert!(peering(&reader, owner.id()).unwrap().peered);

        reader.select(collection, false);
        let carried = carry(&mut owner, &mut reader, &mut wire);
        assert_eq!(kinds(&carried), [("right", FRAME_UNPEER)]);
        assert!(owner.health().is_empty());
        assert!(reader.health().is_empty());
    }

    /// A side's full flag follows its replication mode: it rides the
    /// request, a change goes out as PEER_FLAGS, and a peering is full for
    /// the push schedule only while both sides are.
    #[test]
    fn the_full_flag_follows_the_replication_mode() {
        let mut owner = Node::new(14);
        let mut reader = Node::new(15);
        let bindings = root_bindings(&[&owner.key, &reader.key], &[]);
        let collection = owner.hold_bound(bindings.clone());
        assert_eq!(reader.hold_bound(bindings), collection);
        owner.select(collection, true);
        reader.select(collection, true);
        let set_full = |node: &mut Node, full: bool| {
            node.pile.full = ActiveCollections::new();
            if full {
                node.pile.full.insert(&PatchEntry::new(&collection.raw));
            }
            node.observe();
        };
        let full = |node: &Node| {
            let neighbours = node.peerings.neighbours().collect::<Vec<_>>();
            assert_eq!(neighbours.len(), 1);
            neighbours[0].4
        };
        set_full(&mut owner, true);
        let mut wire = connect(&mut owner, &mut reader, 1);
        owner.peerings.fill(crate::clock::mono_now());
        let carried = carry(&mut owner, &mut reader, &mut wire);
        let Frame::PeerRequest { flags, .. } = &carried[0].1 else {
            panic!("{carried:?}");
        };
        assert!(flags.full);
        assert!(!full(&owner) && !full(&reader));

        set_full(&mut reader, true);
        let carried = carry(&mut owner, &mut reader, &mut wire);
        assert_eq!(kinds(&carried), [("right", FRAME_PEER_FLAGS)]);
        assert!(full(&owner) && full(&reader));

        set_full(&mut owner, false);
        let carried = carry(&mut owner, &mut reader, &mut wire);
        assert_eq!(kinds(&carried), [("left", FRAME_PEER_FLAGS)]);
        assert!(!full(&owner) && !full(&reader));
    }

    /// A DHT provider that may neither read nor write C accepts this side's
    /// request and says it replicates C in full. The peering stands, but it
    /// is not full here, so no references tree is pushed to the provider.
    #[test]
    fn a_full_peer_that_may_neither_read_nor_write_is_no_full_neighbour() {
        let mut node = Node::new(16);
        let mut provider = Node::new(17);
        // Only the node reads and writes C, as the one root of each binding.
        let bindings = root_bindings(&[&node.key], &[&node.key]);
        let collection = node.hold_bound(bindings.clone());
        assert_eq!(provider.hold_bound(bindings), collection);
        for side in [&mut node, &mut provider] {
            side.pile.full.insert(&PatchEntry::new(&collection.raw));
            side.select(collection, true);
        }
        let mut wire = connect(&mut node, &mut provider, 1);
        let now = crate::clock::mono_now();
        assert!(node.peerings.fill(now).is_empty());
        node.peerings.providers(collection, vec![provider.id()]);
        assert!(
            node.peerings.fill(now).is_empty(),
            "asked on the connection"
        );
        carry(&mut node, &mut provider, &mut wire);
        assert!(peering(&node, provider.id()).unwrap().peered);
        let full = node.peerings.neighbours().map(|(.., full)| full);
        assert_eq!(full.collect::<Vec<_>>(), [false]);
    }

    /// Tiers order the candidates whatever the salt, a failed dial is not
    /// retried before the order is drawn again, and the end of the order
    /// draws it again once that is due.
    #[test]
    fn the_candidate_order_walks_tiers_and_draws_again_at_its_end() {
        let mut node = Node::new(20);
        let root = key(21);
        let reader = key(22);
        let writer = key(23);
        let provider = [24; 32];
        // The root reads and writes, the reader reads, the writer writes: as
        // roots of C's ML-DSA-44 READ and WRITE bindings, whose keys are
        // authenticated (the READ tier needs the key to meet READ).
        let collection = node.hold_bound(root_bindings(&[&root, &reader], &[&root, &writer]));
        node.select(collection, true);
        let [root, reader, writer] = [&root, &reader, &writer].map(pq_id);
        let local = node
            .peerings
            .snapshot
            .as_ref()
            .unwrap()
            .selected(collection)
            .unwrap();
        let read_tier = BTreeSet::from([root, reader]);
        for salt in [[0; 32], [1; 32], [2; 32]] {
            let snapshot = node.peerings.snapshot.clone().unwrap();
            let order = candidate_order(
                &local,
                snapshot.store(),
                snapshot.grants(),
                &[provider],
                node.id(),
                handle(&node.key),
                &salt,
            );
            assert_eq!(order.len(), 4);
            assert_eq!(
                order[..2].iter().copied().collect::<BTreeSet<_>>(),
                read_tier
            );
            assert_eq!(order[2..], [writer, provider]);
        }

        let now = crate::clock::mono_now();
        node.peerings.providers(collection, vec![provider]);
        let mut dialled = node.peerings.fill(now);
        dialled.sort_unstable();
        let mut every = read_tier.iter().copied().collect::<Vec<_>>();
        every.extend([writer, provider]);
        every.sort_unstable();
        assert_eq!(dialled, every);
        node.peerings.dialled(provider, false);
        assert!(node.peerings.fill(now + PEERING_TICK).is_empty());
        assert!(
            node.peerings
                .fill(now + (MIN_RESHUFFLE_INTERVAL - PEERING_TICK))
                .is_empty()
        );
        assert_eq!(node.peerings.fill(now + MIN_RESHUFFLE_INTERVAL), [provider]);
    }

    /// A definition granting and delegating READ, and one naming no action.
    fn delegable_read_and_empty(node: &mut Node) -> (CapabilityHandle, CapabilityHandle) {
        use triblespace_core::capability::capability_delegate_action;
        let delegable = entity! {
            capability_action: ACTION_READ,
            capability_delegate_action: ACTION_READ,
        };
        let empty = entity! { metadata::name: "names no action" };
        let delegable = node
            .pile
            .store
            .put::<SimpleArchive, _>(delegable.facts().clone())
            .unwrap();
        let empty = node
            .pile
            .store
            .put::<SimpleArchive, _>(empty.facts().clone())
            .unwrap();
        (delegable, empty)
    }

    /// Candidates are C's participants in the grant index: a key named only
    /// by an extension from a grantee that may not delegate, or by a step
    /// through a definition naming no action, is no candidate. The control is
    /// a validly delegated key, which is one, as are the grantees themselves.
    #[test]
    fn junk_delegates_are_no_candidates_and_a_valid_delegate_is() {
        let mut node = Node::new(90);
        let [root, g, valid, may_not, z, via_empty, e] = [91, 92, 93, 94, 95, 96, 97].map(key);
        let policy = CollectionPolicy::new(
            AdmissionPolicy::direct(root.verifying_key()),
            AdmissionPolicy::direct(root.verifying_key()),
        );
        let collection = node.hold(policy);
        let (delegable, empty) = delegable_read_and_empty(&mut node);
        let delegated = grant(&root, &g, delegable, collection)
            .delegate(&g, read_capability(), valid.verifying_key())
            .unwrap();
        let undelegated = grant(&root, &may_not, read_capability(), collection)
            .delegate(&may_not, read_capability(), z.verifying_key())
            .unwrap();
        let through_empty = grant(&root, &via_empty, delegable, collection)
            .delegate(&via_empty, empty, e.verifying_key())
            .unwrap();
        for proof in [delegated, undelegated, through_empty] {
            node.learn(proof);
        }
        node.select(collection, true);
        let snapshot = node.peerings.snapshot.clone().unwrap();
        let local = snapshot.selected(collection).unwrap();
        let order = candidate_order(
            &local,
            snapshot.store(),
            snapshot.grants(),
            &[],
            node.id(),
            handle(&node.key),
            &[0; 32],
        )
        .into_iter()
        .collect::<BTreeSet<_>>();
        for (key, what) in [(&valid, "a validly delegated key"), (&g, "a grantee")] {
            assert!(order.contains(&handle(&key)), "{what} is a candidate");
        }
        for (key, what) in [(&z, "an undelegated extension"), (&e, "a step naming no action")] {
            assert!(!order.contains(&handle(&key)), "{what} names no candidate");
        }
    }

    /// The proofs a frame from this side presents.
    fn presented_in(carried: &[(&'static str, Frame)], side: &str) -> Vec<KeyedCapabilityProof> {
        carried
            .iter()
            .filter(|(from, _)| *from == side)
            .flat_map(|(_, frame)| match frame {
                Frame::PeerRequest { credentials, .. } | Frame::Credential { credentials, .. } => {
                    credentials.clone()
                }
                _ => Vec::new(),
            })
            .collect()
    }

    /// A prefix shows the chain above its holder, so a node presents it only
    /// to a peer it chose to request C from. A peer that asked it (one that
    /// found it as a provider of C) gets none when the node's credentials
    /// change, nor does one it invites back; the peer it then asks does.
    #[test]
    fn credentials_go_only_to_a_peer_this_side_requested_c_from() {
        let mut server = Node::new(120);
        let mut holder = Node::new(121);
        let mut asker = Node::new(122);
        let mut invited = Node::new(123);
        let bindings = root_bindings(&[&server.key], &[&server.key]);
        let collection = server.hold_bound(bindings.clone());
        for node in [&mut holder, &mut asker, &mut invited] {
            assert_eq!(node.hold_bound(bindings.clone()), collection);
        }
        // The holder admits the asker, whose grant it stores; not yet the
        // one it will invite.
        let to_asker = keyed(&server.key, &asker.key, false, collection);
        holder.learn_keyed(&to_asker);
        asker.learn_keyed(&to_asker);
        for node in [&mut server, &mut holder, &mut asker, &mut invited] {
            node.select(collection, true);
        }
        // Both find the holder as a provider and ask it.
        asker.peerings.providers(collection, vec![holder.id()]);
        invited.peerings.providers(collection, vec![holder.id()]);
        let mut from_asker = connect(&mut asker, &mut holder, 1);
        let mut from_invited = connect(&mut invited, &mut holder, 2);
        asker.peerings.fill(crate::clock::mono_now());
        invited.peerings.fill(crate::clock::mono_now());
        let carried = carry(&mut asker, &mut holder, &mut from_asker);
        assert_eq!(
            kinds(&carried),
            [("left", FRAME_PEER_REQUEST), ("right", FRAME_PEER_ACCEPT)]
        );
        let carried = carry(&mut invited, &mut holder, &mut from_invited);
        assert_eq!(
            kinds(&carried),
            [("left", FRAME_PEER_REQUEST), ("right", FRAME_PEER_REFUSE)]
        );

        // The holder learns its own READ, and the invited peer's: it invites
        // that peer back, and its credentials change. Neither peer is one it
        // chose: neither is shown the holder's chain.
        let own = keyed(&server.key, &holder.key, false, collection);
        let to_invited = keyed(&server.key, &invited.key, false, collection);
        holder.learn_keyed(&own);
        holder.learn_keyed(&to_invited);
        let carried = carry(&mut asker, &mut holder, &mut from_asker);
        assert!(
            presented_in(&carried, "right").is_empty(),
            "{:?}",
            kinds(&carried)
        );
        let carried = carry(&mut invited, &mut holder, &mut from_invited);
        assert!(
            carried.iter().any(|(side, frame)| *side == "right"
                && matches!(
                    frame,
                    Frame::PeerRequest {
                        invitation: true,
                        ..
                    }
                )),
            "{:?}",
            kinds(&carried)
        );
        assert!(
            presented_in(&carried, "right").is_empty(),
            "the invitation shows nothing"
        );

        // The peer the holder asks is shown its chain, cut at the holder.
        let mut to_server = connect(&mut holder, &mut server, 3);
        holder
            .peerings
            .ask(collection, &to_server.to_right.clone(), false);
        let carried = carry(&mut holder, &mut server, &mut to_server);
        assert_eq!(presented_in(&carried, "left"), [own.proof]);
    }

    /// Credentials are computed on demand from the keyed proofs C's
    /// observation pinned: each naming this node, cut where it does, in
    /// proof-id order. A chain delegating on past this node goes out as its
    /// prefix, and a grant naming only another key does not go out. A
    /// receiver keeps only proofs over exactly C that end at the peer.
    #[test]
    fn credentials_are_the_keyed_prefixes_ending_at_this_node() {
        use triblespace_core::repo::KeyedProofStore;
        use triblespace_core::signing::{Signer, SigningSignature};
        let mut node = Node::new(100);
        let mut peer = Node::new(105);
        let [root, other] = [101, 104].map(key);
        let bindings = root_bindings(&[&root], &[&root]);
        let collection = node.hold_bound(bindings.clone());
        assert_eq!(peer.hold_bound(bindings), collection);
        let direct = keyed(&root, &node.key, false, collection);
        let unrelated = keyed(&root, &other, false, collection);
        // root -> node, which may delegate READ, -> other.
        let delegable = entity! { capability_delegate_action: ACTION_READ }
            .facts()
            .clone()
            .to_blob();
        let pq = |key: &SigningKey| Signer::ml_dsa_44_from_seed(&key.to_bytes()).unwrap();
        let (first, first_signature) = KeyedCapabilityProof::new(
            CapabilityResource::from(collection),
            &pq(&root),
            delegable.get_handle(),
            pq(&node.key).public_key().get_handle(),
        )
        .unwrap();
        for grant in [&direct, &unrelated] {
            node.learn_keyed(grant);
        }
        {
            let store = &mut node.pile.store;
            store.put::<SimpleArchive, _>(delegable.clone()).unwrap();
            store.put::<SigningSignature, _>(first_signature).unwrap();
        }
        let (past, second_signature) = first
            .delegate(
                &node.pile.store.snapshot().unwrap(),
                &pq(&node.key),
                direct.definition.get_handle(),
                pq(&other).public_key().get_handle(),
            )
            .unwrap();
        {
            let store = &mut node.pile.store;
            store.put::<SigningSignature, _>(second_signature).unwrap();
            store.insert_keyed_proof(&past).unwrap();
        }
        node.select(collection, true);
        let snapshot = node.peerings.snapshot.clone().unwrap();
        let local = snapshot.selected(collection).unwrap();
        assert_eq!(local.keyed_proofs().len(), 3, "all three are pinned");

        let credentials = node.peerings.credentials(&local);
        let mut expected = vec![direct.proof.clone(), first.clone()];
        expected.sort_by_key(|proof| proof.id().raw);
        assert_eq!(
            credentials, expected,
            "the direct grant and the prefix ending here"
        );
        assert_eq!(past.prefix_to(Inline::new(node.id())), Some(first.clone()));
        assert!(
            credentials
                .iter()
                .all(|proof| proof.subject() == Inline::new(node.id())),
            "no onward delegation, no other grant"
        );

        // The receiver drops what does not end at the presenter, or is
        // over another resource.
        let elsewhere = keyed(&root, &node.key, false, CollectionHandle::new([0x5A; 32]));
        let wire = connect(&mut node, &mut peer, 1);
        peer.peerings.present(
            collection,
            &wire.to_left,
            vec![
                past,
                elsewhere.proof,
                direct.proof.clone(),
                direct.proof.clone(),
            ],
        );
        let kept = &peer.peerings.meshes[&collection.raw].peerings[&1].presented;
        assert_eq!(kept, &[direct.proof]);
    }

    /// One neighbour slot per collection is reserved for participants named
    /// by its grants that no connection reaches. With the asked set full of
    /// connected neighbours, a new grantee is dialled at once; the slot holds
    /// one at a time, and once its holder is peered for the reshuffle
    /// interval it moves on to the next such grantee, unpeering the holder.
    #[test]
    fn a_reserved_slot_dials_a_named_unconnected_grantee_past_a_full_set() {
        let mut node = Node::new(80);
        let bindings = root_bindings(&[&node.key], &[&node.key]);
        let collection = node.hold_bound(bindings.clone());
        let mut unread = Vec::new();
        for (index, byte) in (81..86).enumerate() {
            let grantee = key(byte);
            node.learn_keyed(&keyed(&node.key, &grantee, false, collection));
            let (link, frames) = Link::detached(10 + index as u64, pq_id(&grantee));
            node.peerings.event(ReconEvent::Opened(link));
            unread.push(frames);
        }
        node.select(collection, true);
        let now = crate::clock::mono_now();
        assert!(node.peerings.fill(now).is_empty(), "connected candidates are asked, not dialled");
        let asked = |node: &Node| node.health().iter().filter(|peering| peering.asked).count();
        assert_eq!(asked(&node), MAX_ASKED, "the asked set is full");

        let mut newcomer = Node::new(87);
        assert_eq!(newcomer.hold_bound(bindings), collection);
        let to_newcomer = keyed(&node.key, &newcomer.key, false, collection);
        newcomer.learn_keyed(&to_newcomer);
        newcomer.select(collection, true);
        node.learn_keyed(&to_newcomer);
        assert_eq!(
            node.peerings.fill(now + PEERING_TICK),
            [newcomer.id()],
            "the named, unconnected grantee is dialled past the full set"
        );
        let later = key(88);
        node.learn_keyed(&keyed(&node.key, &later, false, collection));
        assert!(
            node.peerings.fill(now + PEERING_TICK * 2).is_empty(),
            "one reserved slot: the next grantee waits"
        );

        let mut wire = connect(&mut node, &mut newcomer, 20);
        carry(&mut node, &mut newcomer, &mut wire);
        assert!(
            peering(&node, newcomer.id()).is_some_and(|peering| peering.peered && peering.asked),
            "the newcomer peered"
        );
        assert!(node.peerings.fill(now + PEERING_TICK * 3).is_empty(), "not before the interval");
        assert_eq!(
            node.peerings.fill(now + PEERING_TICK + MIN_RESHUFFLE_INTERVAL),
            [pq_id(&later)],
            "the slot moves on to the next named, unconnected grantee"
        );
        // The newcomer READs C, so its own pull stands: the node withdraws
        // only its choice, clearing its receive flag, and the peering moves
        // to the places others asked for.
        let carried = carry(&mut node, &mut newcomer, &mut wire);
        assert_eq!(kinds(&carried), [("left", FRAME_PEER_FLAGS)]);
        let left = peering(&node, newcomer.id()).unwrap();
        assert!(
            left.peered && !left.asked && left.sends && !left.receives,
            "{left:?}"
        );
        assert!(peering(&newcomer, node.id()).unwrap().receives);
        assert_eq!(asked(&node), MAX_ASKED, "the five regular neighbours stay");
    }

    /// Descriptor-derived candidates: the roots of C's linked ML-DSA-44 quorum
    /// bindings are candidates by their key handles; a binding written into
    /// the descriptor blob but not linked to C is none. Listing admits nobody:
    /// the linked root ranks in the READ tier only once its key is
    /// authenticated and its one share meets READ, and the WRITE root, whose
    /// binding grants no READ, ranks after it.
    #[test]
    fn descriptor_roots_are_candidates_only_when_linked() {
        use triblespace_core::collection::descriptor::named_with_policies;
        let mut node = Node::new(60);
        let (reader, writer, loose) = (key(61), key(62), key(63));
        let owner = AdmissionPolicy::direct(node.key.verifying_key());
        let policy = CollectionPolicy::new(owner.clone(), owner);
        let descriptor = named_with_policies::<SimpleArchive>(
            "roots",
            policy.fragment() + root_bindings(&[&reader], &[&writer]),
        ) + root_bindings(&[&loose], &[]).facts().clone();
        let collection = node
            .pile
            .store
            .register_collection::<SimpleArchive>(descriptor)
            .unwrap()
            .handle();
        node.pile.active.insert(&PatchEntry::new(&collection.raw));
        node.select(collection, true);
        let snapshot = node.peerings.snapshot.clone().unwrap();
        let local = snapshot.selected(collection).unwrap();
        let order = |snapshot: &StoreSnapshot<MemoryRepoSnapshot>| {
            candidate_order(
                &local,
                snapshot.store(),
                snapshot.grants(),
                &[],
                node.id(),
                handle(&node.key),
                &[7; 32],
            )
        };
        let (reader_id, writer_id) = (pq_key(&reader).get_handle().raw, pq_key(&writer).get_handle().raw);
        let found = order(&snapshot);
        assert_eq!(
            found.iter().copied().collect::<BTreeSet<_>>(),
            BTreeSet::from([reader_id, writer_id]),
            "linked roots only, never the unlinked binding's"
        );
        assert!(!found.contains(&pq_key(&loose).get_handle().raw));
        assert!(!found.contains(&handle(&reader)), "never an Ed25519 handle");
        // Authenticated, the reader's own share meets READ and ranks first.
        assert_eq!(pq_id(&reader), reader_id);
        assert_eq!(pq_id(&writer), writer_id);
        assert_eq!(order(&snapshot), [reader_id, writer_id]);
        assert!(matches!(
            admits(&local, snapshot.store(), writer_id, false, &[]),
            QuorumOutcome::Unmet
        ));
        assert!(matches!(
            admits(&local, snapshot.store(), writer_id, true, &[]),
            QuorumOutcome::Met
        ));
    }

    /// An owner that selects C, which `grantees` may READ: each is an
    /// ML-DSA-44 root of a one-share READ binding on C's descriptor, so each
    /// is a descriptor-derived candidate and admitted as itself. (Under v5
    /// these were READ grants; `/38` admission reads no v5 proof, and the v6
    /// proof forest is not stored yet.) No grantees, no binding.
    fn owner(grantees: std::ops::Range<u8>) -> (Node, CollectionHandle) {
        let readers = grantees.map(key).collect::<Vec<_>>();
        let readers = readers.iter().collect::<Vec<_>>();
        owner_bound(root_bindings(&readers, &[]))
    }

    /// [`owner`], whose own ML-DSA-44 key is a READ root of C too, so it can
    /// grant READ by keyed proof ([`keyed`]).
    fn granting_owner(grantees: std::ops::Range<u8>) -> (Node, CollectionHandle) {
        let readers = std::iter::once(80)
            .chain(grantees)
            .map(key)
            .collect::<Vec<_>>();
        let readers = readers.iter().collect::<Vec<_>>();
        owner_bound(root_bindings(&readers, &[]))
    }

    /// An owner that selects C, whose descriptor also carries `bindings`.
    fn owner_bound(bindings: triblespace_core::trible::Fragment) -> (Node, CollectionHandle) {
        let mut node = Node::new(80);
        let owner = AdmissionPolicy::direct(node.key.verifying_key());
        let collection = node.pile.hold_rooted(
            "peering",
            CollectionPolicy::new(owner.clone(), owner),
            bindings,
        );
        node.select(collection, true);
        (node, collection)
    }

    /// A one-share READ binding of `definition` whose roots are `readers`'
    /// ML-DSA-44 keys.
    fn read_binding(
        definition: triblespace_core::trible::Fragment,
        readers: &[&SigningKey],
    ) -> triblespace_core::trible::Fragment {
        use triblespace_core::collection::successor::quorum_binding;
        quorum_binding(definition, readers.iter().map(|k| pq_key(k)), 1).unwrap()
    }

    /// `binding` without the blobs it carries (its definition, its root
    /// keys): a store holding the descriptor alone cannot resolve it.
    fn stripped(binding: triblespace_core::trible::Fragment) -> triblespace_core::trible::Fragment {
        let exports = binding.exports().collect::<Vec<_>>();
        triblespace_core::trible::Fragment::new(exports, binding.facts().clone())
    }

    /// A READ definition of `key(200)`'s own, and C's READ binding of it
    /// rooted at `key(200)`, without that definition: the node refuses it as
    /// not admitted until the definition arrives ([`arrives`]). Under `/38`
    /// no v5 proof learned later admits a key; a definition arriving does.
    fn late_read() -> (
        triblespace_core::trible::Fragment,
        triblespace_core::trible::Fragment,
    ) {
        let definition = entity! {
            capability_action: ACTION_READ,
            metadata::name: "late read",
        };
        let binding = stripped(read_binding(definition.clone(), &[&key(200)]));
        (definition, binding)
    }

    /// `definition` arrives in the node's store, and the node observes it.
    fn arrives(node: &mut Node, definition: triblespace_core::trible::Fragment) {
        node.pile
            .store
            .put::<SimpleArchive, _>(definition.facts().clone())
            .unwrap();
        node.observe();
    }

    /// The `/38` peer id of a seeded node: the handle of its ML-DSA-44 key,
    /// noted as its connection's authentication would note it.
    fn pq_id(key: &SigningKey) -> PeerId {
        crate::identity::authenticate_seeded(key)
    }

    /// The ML-DSA-44 key blob a seeded node presents.
    fn pq_key(key: &SigningKey) -> Blob<triblespace_core::signing::SigningPublicKey> {
        triblespace_core::signing::Signer::ml_dsa_44_from_seed(&key.to_bytes())
            .unwrap()
            .public_key()
    }

    /// One-share READ and WRITE quorum bindings whose roots are the seeded
    /// nodes' ML-DSA-44 keys; an empty side has no binding.
    fn root_bindings(
        readers: &[&SigningKey],
        writers: &[&SigningKey],
    ) -> triblespace_core::trible::Fragment {
        use triblespace_core::collection::ACTION_WRITE;
        use triblespace_core::collection::successor::quorum_binding;
        let mut bindings = triblespace_core::trible::Fragment::default();
        // The capability definitions core's READ and WRITE policies bind.
        let read = entity! { capability_action: ACTION_READ };
        let write = entity! { capability_action: ACTION_WRITE };
        for (keys, definition) in [(readers, read), (writers, write)] {
            if !keys.is_empty() {
                bindings += quorum_binding(definition, keys.iter().map(|k| pq_key(k)), 1).unwrap();
            }
        }
        bindings
    }

    /// Open a connection to the seeded node of `byte`, by its `/38` id.
    fn open(node: &mut Node, id: u64, byte: u8) -> (Link, Receiver<Frame>) {
        let (link, frames) = Link::detached(id, pq_id(&key(byte)));
        node.peerings.event(ReconEvent::Opened(link.clone()));
        (link, frames)
    }

    fn accept(node: &mut Node, collection: CollectionHandle, link: &Link) {
        let flags = Flags {
            send: true,
            full: false,
            receive: true,
        };
        let accept = Frame::PeerAccept { collection, flags };
        node.peerings.event(ReconEvent::Frame(link.clone(), accept));
    }

    /// The keys this node asked for, or is dialling to ask, for C.
    fn asked_for(node: &Node, collection: CollectionHandle) -> Vec<PeerId> {
        let Some(mesh) = node.peerings.meshes.get(&collection.raw) else {
            return Vec::new();
        };
        mesh.peerings
            .iter()
            .filter(|(_, peering)| peering.asked())
            .map(|(id, _)| node.peerings.links[id].peer())
            .chain(mesh.dialling.iter_ordered().copied())
            .collect()
    }

    /// The reserved slot's holder is not one of the asked-for set, so no swap
    /// ends its peering: the candidate would join the set in its place, and
    /// the freed slot would go to a further participant.
    #[test]
    fn a_swap_never_takes_the_reserved_holder() {
        let (mut node, collection) = granting_owner(100..105);
        let mut links = Vec::new();
        for byte in 100..105 {
            links.push(open(&mut node, byte.into(), byte).0);
        }
        let now = crate::clock::mono_now();
        assert!(node.peerings.fill(now).is_empty());
        let holder = pq_id(&key(105));
        for byte in 105..110 {
            node.learn_keyed(&keyed(&node.key, &key(byte), false, collection));
            if byte == 105 {
                assert_eq!(node.peerings.fill(now), [holder]);
            }
            links.push(open(&mut node, byte.into(), byte).0);
        }
        let mut sets = BTreeSet::new();
        for round in 0..60 {
            for second in 0..3 {
                for link in &links {
                    accept(&mut node, collection, link);
                }
                let at = now + SWAP_INTERVAL * round + PEERING_TICK * second;
                assert!(node.peerings.fill(at).is_empty());
            }
            let mut asked = asked_for(&node, collection);
            asked.sort_unstable();
            assert!(asked.contains(&holder), "swap {round} took the holder");
            assert_eq!(asked.len(), MAX_ASKED + 1, "after swap {round}");
            sets.insert(asked);
        }
        assert!(sets.len() > 10, "the other places are swapped");
    }

    /// Requests nobody answered are taken back when the swap is due, on the
    /// connections that stand, and others are asked in their place, the same
    /// tick and no more than were asked before. The silent peers owe their
    /// answers: they are never asked again before them.
    #[test]
    fn unanswered_requests_give_their_places_up_when_the_swap_is_due() {
        let (mut node, collection) = owner(100..110);
        let mut links = (100..110)
            .map(|byte| open(&mut node, byte.into(), byte))
            .collect::<Vec<_>>();
        let now = crate::clock::mono_now();
        node.peerings.fill(now);
        let silent = asked_for(&node, collection);
        assert_eq!(silent.len(), MAX_ASKED);
        for second in [1, 100, 599] {
            node.peerings.fill(now + PEERING_TICK * second);
            assert_eq!(asked_for(&node, collection).len(), MAX_ASKED);
            assert!(node.peerings.candidate(collection).is_none());
        }
        node.peerings.fill(now + SWAP_INTERVAL);
        let asked = asked_for(&node, collection);
        assert_eq!(asked.len(), MAX_ASKED, "others, at once");
        assert!(asked.iter().all(|peer| !silent.contains(peer)));
        for swap in 1..6 {
            for second in 0..100 {
                for (link, _) in &links {
                    if asked.contains(&link.peer()) {
                        accept(&mut node, collection, link);
                    }
                }
                node.peerings
                    .fill(now + SWAP_INTERVAL * swap + PEERING_TICK * second);
            }
        }
        for end in &mut links {
            let expected = if silent.contains(&end.0.peer()) {
                vec![FRAME_PEER_REQUEST, FRAME_UNPEER]
            } else {
                vec![FRAME_PEER_REQUEST]
            };
            assert_eq!(sent(end), expected);
        }
        // The answer frees the peer, not the place it lost.
        let late = links.iter_mut().find(|end| silent.contains(&end.0.peer()));
        let late = late.unwrap();
        accept(&mut node, collection, &late.0);
        assert!(!peering(&node, late.0.peer()).is_some_and(|peering| peering.peered));
        for swap in 6..10 {
            for second in 0..10 {
                node.peerings
                    .fill(now + SWAP_INTERVAL * swap + PEERING_TICK * second);
            }
        }
        assert_eq!(sent(late)[0], FRAME_PEER_REQUEST);
    }

    /// A peer that owes an answer takes no draw from one that can be asked,
    /// whatever their order: each swap asks one of those, at once.
    #[test]
    fn an_owing_peer_takes_no_draw_from_another() {
        for _ in 0..30 {
            let now = crate::clock::mono_now();
            let (mut node, collection, five, links, owing) = swapping(now);
            // The others of the draw refuse, so the next swap draws anew.
            let mut second = 0;
            loop {
                let at = now + SWAP_INTERVAL * 2 + PEERING_TICK * second;
                node.peerings.fill(at);
                let next = tried(&node, collection, &five);
                let Some(next) = next.first() else {
                    break;
                };
                refuse(&mut node, collection, &links[next].0);
                second += 1;
            }
            assert_eq!(second, 4);
            node.peerings.fill(now + SWAP_INTERVAL * 3);
            let next = tried(&node, collection, &five);
            assert_eq!(next.len(), 1, "one that does not owe");
            assert_ne!(next[0], owing);
        }
    }

    /// So does the reserved slot's holder that connected and never answered:
    /// the next participant no connection reaches is dialled.
    #[test]
    fn a_silent_reserved_holder_gives_its_slot_up_when_the_swap_is_due() {
        let (mut node, collection) = granting_owner(100..105);
        let links = (100..105)
            .map(|byte| open(&mut node, byte.into(), byte))
            .collect::<Vec<_>>();
        let now = crate::clock::mono_now();
        assert!(node.peerings.fill(now).is_empty());
        for (link, _) in &links {
            accept(&mut node, collection, link);
        }
        node.learn_keyed(&keyed(&node.key, &key(105), false, collection));
        let holder = pq_id(&key(105));
        assert_eq!(node.peerings.fill(now), [holder]);
        let mut end = open(&mut node, 105, 105);
        assert_eq!(sent(&mut end), [FRAME_PEER_REQUEST]);
        for byte in [106, 107] {
            node.learn_keyed(&keyed(&node.key, &key(byte), false, collection));
        }
        for second in [1, 100, 599] {
            assert!(node.peerings.fill(now + PEERING_TICK * second).is_empty());
            assert_eq!(node.peerings.reserved_holder(collection), Some(holder));
        }
        // The swap due then takes one of the two that wait, the slot the other.
        let mut dialled = Vec::new();
        for second in 600..610 {
            dialled.extend(node.peerings.fill(now + PEERING_TICK * second));
        }
        assert_eq!(dialled.len(), 2, "{dialled:?}");
        let next = node.peerings.reserved_holder(collection).unwrap();
        assert!(next != holder && dialled.contains(&next));
        assert_eq!(sent(&mut end), [FRAME_UNPEER]);
    }

    /// An invitation nobody answered gives its inbound place to the next
    /// request that waits, where the swap due then does not ask that one itself.
    #[test]
    fn a_silent_invitation_gives_its_place_up_when_the_swap_is_due() {
        for attempt in 0.. {
            assert!(attempt < 50, "never invited");
            let (mut node, collection, mut ends) = crowded();
            let start = crate::clock::mono_now();
            unpeer(&mut node, collection, &ends[2].0);
            let first = invited(&mut node, &mut ends[..2]);
            assert_eq!(first.iter().sum::<usize>(), 1);
            let (first, other) = if first[0] == 1 { (0, 1) } else { (1, 0) };
            node.peerings.fill(start + PEERING_TICK * 598);
            assert_eq!(sent(&mut ends[other]), [0; 0], "the place is held");
            node.peerings.fill(start + SWAP_INTERVAL + PEERING_TICK);
            assert_eq!(sent(&mut ends[first]), [FRAME_UNPEER]);
            assert_eq!(sent(&mut ends[other]), [FRAME_PEER_REQUEST]);
            let asked = node.peerings.candidate(collection);
            // A swap that chose a peer whose request already stands upgrades
            // that peering instead, which leaves the inbound set for the
            // asked one: try again.
            let upgraded = ends[2..]
                .iter_mut()
                .any(|end| sent(end).contains(&FRAME_PEER_FLAGS));
            accept(&mut node, collection, &ends[first].0);
            accept(&mut node, collection, &ends[other].0);
            if !upgraded && asked != Some(ends[other].0.peer()) {
                assert_eq!(
                    node.peerings.inbound(collection, u64::MAX),
                    MAX_INBOUND_PEERINGS
                );
                return;
            }
        }
    }

    /// Two nodes ask, end what they asked for or take it back, and deselect and
    /// select C, with every frame delivered late, in order and one at a time:
    /// once all are delivered both agree whether they peer, and no answer is
    /// owed. Each frame may meet its receiver in any state.
    #[test]
    fn both_ends_agree_whenever_every_frame_arrived() {
        use rand::rngs::StdRng;
        use rand::{Rng as _, SeedableRng as _};
        let mut ends = BTreeMap::new();
        for seed in 0..400 {
            let mut rng = StdRng::seed_from_u64(seed);
            let mut nodes = [Node::new(30), Node::new(31)];
            let open = || CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open);
            let collection = nodes[0].hold(open());
            assert_eq!(nodes[1].hold(open()), collection);
            let mut selected = [true, true];
            for node in &mut nodes {
                node.select(collection, true);
            }
            let [left, right] = &mut nodes;
            let mut wire = connect(left, right, 1);
            let mut log = Vec::new();
            let mut now = crate::clock::mono_now();
            for _ in 0..40 {
                let side = rng.gen_range(0..2);
                let links = [&wire.to_right, &wire.to_left];
                let node = &mut nodes[side];
                let asked = node
                    .peerings
                    .meshes
                    .get(&collection.raw)
                    .and_then(|mesh| mesh.peerings.get(&1))
                    .is_some_and(Peering::asked);
                match rng.gen_range(0..10) {
                    0..=1 if asked => {
                        node.peerings.end_peering(collection, 1);
                        log.push((side, "end"));
                    }
                    2..=3 => {
                        node.peerings.ask(collection, links[side], false);
                        log.push((side, "ask"));
                    }
                    4 => {
                        selected[side] = !selected[side];
                        node.select(collection, selected[side]);
                        log.push((side, "select or deselect"));
                    }
                    5 => {
                        now = now + SWAP_INTERVAL.mul_f64(rng.gen_range(0.0..0.6));
                        let dials = node.peerings.fill(now);
                        assert!(dials.is_empty());
                        log.push((side, "fill"));
                    }
                    _ => {
                        let frames = [&mut wire.from_right, &mut wire.from_left];
                        if let Ok(frame) = frames[side].try_recv() {
                            let frame = ReconEvent::Frame(links[side].clone(), frame);
                            node.peerings.event(frame);
                            log.push((side, "hear"));
                        }
                    }
                }
            }
            let [left, right] = &mut nodes;
            carry(left, right, &mut wire);
            let states = nodes.each_ref().map(|node| {
                let mesh = node.peerings.meshes.get(&collection.raw);
                let peering = mesh.and_then(|mesh| mesh.peerings.get(&1));
                (
                    peering.is_some_and(Peering::peered),
                    peering.is_some_and(|peering| peering.owed),
                )
            });
            assert_eq!(
                states[0], states[1],
                "seed {seed}: peered and owed at either end after {log:?}"
            );
            assert!(!states[0].1, "seed {seed}: an answer is owed after {log:?}");
            *ends.entry(states[0].0).or_insert(0) += 1;
        }
        assert!(ends.values().all(|count| *count > 40), "{ends:?}");
        assert_eq!(ends.len(), 2);
    }

    /// A node whose five asked-for places are peered, with five more
    /// candidates connected, a swap asking one of them and that one's link.
    /// The links' frames are read up to the swap.
    fn swapping(
        now: Mono,
    ) -> (
        Node,
        CollectionHandle,
        Vec<PeerId>,
        BTreeMap<PeerId, (Link, Receiver<Frame>)>,
        PeerId,
    ) {
        let (mut node, collection) = owner(100..110);
        let mut links = (100..110)
            .map(|byte| open(&mut node, byte.into(), byte))
            .map(|(link, frames)| (link.peer(), (link, frames)))
            .collect::<BTreeMap<_, _>>();
        node.peerings.fill(now);
        let five = asked_for(&node, collection);
        assert_eq!(five.len(), MAX_ASKED);
        for peer in &five {
            accept(&mut node, collection, &links[peer].0);
        }
        for (_, frames) in links.values_mut() {
            while frames.try_recv().is_ok() {}
        }
        node.peerings.fill(now + SWAP_INTERVAL);
        let tried = tried(&node, collection, &five);
        assert_eq!(tried.len(), 1, "a swap asks one candidate");
        (node, collection, five, links, tried[0])
    }

    /// Whom this node asks for beside `five`, which it all still asks for.
    fn tried(node: &Node, collection: CollectionHandle, five: &[PeerId]) -> Vec<PeerId> {
        let mut asked = asked_for(node, collection);
        for peer in five {
            let at = asked.iter().position(|asked| asked == peer);
            asked.swap_remove(at.expect("one of the five left"));
        }
        asked
    }

    fn refuse(node: &mut Node, collection: CollectionHandle, link: &Link) {
        let refuse = Frame::PeerRefuse { collection };
        node.peerings.event(ReconEvent::Frame(link.clone(), refuse));
    }

    /// A swap tries its candidate before anybody leaves: one of the five goes
    /// once the candidate peered, and exactly one.
    #[test]
    fn a_swap_ends_a_neighbour_once_its_candidate_peered() {
        let now = crate::clock::mono_now();
        let (mut node, collection, five, mut links, candidate) = swapping(now);
        for second in 1..60 {
            let at = now + SWAP_INTERVAL + PEERING_TICK * second;
            assert!(node.peerings.fill(at).is_empty());
            assert_eq!(tried(&node, collection, &five), [candidate]);
        }
        accept(&mut node, collection, &links[&candidate].0);
        for second in 60..120 {
            node.peerings
                .fill(now + SWAP_INTERVAL + PEERING_TICK * second);
            let after = asked_for(&node, collection);
            assert_eq!(after.len(), MAX_ASKED);
            assert!(after.contains(&candidate));
        }
        // The neighbours accepted with their receive flag set, so the one
        // that leaves keeps its own pull: this side ends only its direction.
        let mut left = Vec::new();
        for (peer, (_, frames)) in &mut links {
            while let Ok(frame) = frames.try_recv() {
                if matches!(
                    frame,
                    Frame::Unpeer { .. }
                        | Frame::PeerFlags {
                            flags: Flags { receive: false, .. },
                            ..
                        }
                ) {
                    left.push(*peer);
                }
            }
        }
        assert_eq!(left.len(), 1);
        assert!(five.contains(&left[0]), "one of the old five");
    }

    /// A candidate that refuses is followed by the next of the same draw, one
    /// at a time, and the draw's end ends the swap: nobody left, and nobody is
    /// asked until the next swap is due, though the order may be drawn again.
    #[test]
    fn a_refused_swap_goes_on_through_its_draw_and_loses_nobody() {
        let now = crate::clock::mono_now();
        let (mut node, collection, five, links, mut candidate) = swapping(now);
        let mut refused = BTreeSet::new();
        for second in 1.. {
            refuse(&mut node, collection, &links[&candidate].0);
            assert!(refused.insert(candidate), "asked again");
            node.peerings
                .fill(now + SWAP_INTERVAL + PEERING_TICK * second);
            match tried(&node, collection, &five)[..] {
                [] => break,
                [next] => candidate = next,
                ref several => panic!("{} candidates at once", several.len()),
            }
        }
        assert_eq!(refused.len(), 5, "every candidate of the draw was tried");
        for second in 10..600 {
            node.peerings
                .fill(now + SWAP_INTERVAL + PEERING_TICK * second);
            assert!(
                tried(&node, collection, &five).is_empty(),
                "before the next swap"
            );
        }
        node.peerings.fill(now + SWAP_INTERVAL * 2);
        assert_eq!(tried(&node, collection, &five).len(), 1, "the next swap");
    }

    /// The seconds of the hour in which `end`, which refuses every request, is
    /// asked, while `others` accept theirs and whatever `meddle` does.
    fn asked_at(
        node: &mut Node,
        collection: CollectionHandle,
        end: &mut (Link, Receiver<Frame>),
        others: &[(Link, Receiver<Frame>)],
        meddle: impl Fn(&mut Node, &Link),
    ) -> Vec<u32> {
        let now = crate::clock::mono_now();
        let mut asked = Vec::new();
        for second in 0..3600 {
            node.peerings.fill(now + PEERING_TICK * second);
            for (link, _) in others {
                accept(node, collection, link);
            }
            if sent(end).contains(&FRAME_PEER_REQUEST) {
                asked.push(second);
                refuse(node, collection, &end.0);
            }
            meddle(node, &end.0);
        }
        asked
    }

    /// A peer that refused is asked again on the same connection, two minutes
    /// later at the earliest whatever it sends meanwhile: thirty times an hour
    /// while a place is free.
    #[test]
    fn a_refuser_is_asked_again_every_two_minutes_while_a_place_is_free() {
        let (mut node, collection) = owner(100..103);
        let mut end = open(&mut node, 100, 100);
        let others = [open(&mut node, 101, 101), open(&mut node, 102, 102)];
        let proof = keyed(&key(100), &key(101), false, collection).proof;
        let asked = asked_at(&mut node, collection, &mut end, &others, |node, link| {
            refuse(node, collection, link);
            unpeer(node, collection, link);
            let frames = credential_frames(collection, std::slice::from_ref(&proof));
            for frame in frames {
                node.peerings.event(ReconEvent::Frame(link.clone(), frame));
            }
        });
        assert!(
            asked
                .windows(2)
                .all(|pair| PEERING_TICK * (pair[1] - pair[0]) >= ASK_AGAIN),
            "{asked:?}"
        );
        assert_eq!(asked.len(), 30, "{asked:?}");
    }

    /// While the five places are full, only a swap asks it: at most once each.
    #[test]
    fn a_refuser_is_asked_by_each_swap_while_the_places_are_full() {
        let (mut node, collection) = owner(100..106);
        let others = (100..105)
            .map(|byte| open(&mut node, byte.into(), byte))
            .collect::<Vec<_>>();
        let mut end = open(&mut node, 105, 105);
        // The five accept before the sixth can take a place.
        for (link, _) in &others {
            node.peerings.ask(collection, link, false);
            accept(&mut node, collection, link);
        }
        let asked = asked_at(&mut node, collection, &mut end, &others, |_, _| {});
        assert_eq!(asked, [600, 1200, 1800, 2400, 3000]);
    }

    /// A refuser that holds no such collection keeps no note of the request
    /// and cannot invite. Once it selects the collection, it is reached by
    /// asking again.
    #[test]
    fn a_refuser_without_the_collection_is_reached_by_asking_again() {
        let mut owner = Node::new(1);
        let mut reader = Node::new(2);
        let open = || CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open);
        let collection = owner.hold(open());
        let read = grant(&owner.key, &reader.key, read_capability(), collection);
        owner.learn(read);
        owner.select(collection, true);
        reader.observe();
        owner
            .peerings
            .providers(collection, vec![reader.id()]);
        let mut wire = connect(&mut owner, &mut reader, 1);
        let now = crate::clock::mono_now();
        owner.peerings.fill(now);
        let refused = [("left", FRAME_PEER_REQUEST), ("right", FRAME_PEER_REFUSE)];
        let carried = carry(&mut owner, &mut reader, &mut wire);
        assert_eq!(kinds(&carried), refused);
        assert!(reader.health().is_empty(), "no note");
        assert_eq!(reader.hold(open()), collection);
        reader.select(collection, true);
        assert!(carry(&mut owner, &mut reader, &mut wire).is_empty());
        for second in 1..120 {
            owner.peerings.fill(now + PEERING_TICK * second);
            assert!(carry(&mut owner, &mut reader, &mut wire).is_empty());
        }
        for second in 120..181 {
            owner.peerings.fill(now + PEERING_TICK * second);
            carry(&mut owner, &mut reader, &mut wire);
        }
        assert!(peering(&owner, reader.id()).is_some_and(|peering| peering.peered));
        assert!(peering(&reader, owner.id()).is_some_and(|peering| peering.peered));
    }

    /// Candidates that cannot be dialled cost a dial each and no neighbour;
    /// the swap's draw ends with them.
    #[test]
    fn a_swap_whose_dials_fail_loses_nobody() {
        let (mut node, collection) = owner(100..105);
        let links = (100..105)
            .map(|byte| open(&mut node, byte.into(), byte))
            .collect::<Vec<_>>();
        let now = crate::clock::mono_now();
        node.peerings
            .providers(collection, vec![[31; 32], [32; 32], [33; 32]]);
        assert!(node.peerings.fill(now).is_empty());
        for (link, _) in &links {
            accept(&mut node, collection, link);
        }
        let five = asked_for(&node, collection);
        let mut dialled = Vec::new();
        for second in 0..590 {
            let dials = node
                .peerings
                .fill(now + SWAP_INTERVAL + PEERING_TICK * second);
            assert!(dials.len() <= 1);
            assert_eq!(tried(&node, collection, &five), dials);
            for peer in dials {
                // Nothing else is dialled meanwhile.
                let at = now + SWAP_INTERVAL + PEERING_TICK * second;
                assert!(node.peerings.fill(at).is_empty());
                node.peerings.dialled(peer, false);
                dialled.push(peer);
            }
        }
        dialled.sort_unstable();
        assert_eq!(
            dialled,
            [[31; 32], [32; 32], [33; 32]],
            "each once, in one draw"
        );
        assert_eq!(
            node.peerings.fill(now + SWAP_INTERVAL * 2).len(),
            1,
            "the next swap"
        );
    }

    /// A candidate that holds its connection open and never answers is
    /// withdrawn when the next swap is due, for the next of the draw. Its late
    /// answer changes nothing.
    #[test]
    fn a_candidate_that_never_answers_is_withdrawn_at_the_next_swap() {
        let now = crate::clock::mono_now();
        let (mut node, collection, five, mut links, candidate) = swapping(now);
        for second in [1, 100, 599] {
            node.peerings
                .fill(now + SWAP_INTERVAL + PEERING_TICK * second);
            assert_eq!(tried(&node, collection, &five), [candidate]);
        }
        node.peerings.fill(now + SWAP_INTERVAL * 2);
        let next = tried(&node, collection, &five);
        assert_eq!(next.len(), 1, "one above the five");
        assert_ne!(next[0], candidate);
        let mut sent = Vec::new();
        while let Ok(frame) = links.get_mut(&candidate).unwrap().1.try_recv() {
            sent.push(frame.encode().0);
        }
        assert_eq!(sent, [FRAME_PEER_REQUEST, FRAME_UNPEER]);
        accept(&mut node, collection, &links[&candidate].0);
        node.peerings.fill(now + SWAP_INTERVAL * 2 + PEERING_TICK);
        assert_eq!(tried(&node, collection, &five), next);
    }

    fn request(node: &mut Node, collection: CollectionHandle, link: &Link) {
        let request = Frame::PeerRequest {
            collection,
            flags: Flags {
                send: false,
                full: false,
                receive: true,
            },
            invitation: false,
            credentials: Vec::new(),
        };
        node.peerings
            .event(ReconEvent::Frame(link.clone(), request));
    }

    fn unpeer(node: &mut Node, collection: CollectionHandle, link: &Link) {
        let unpeer = Frame::Unpeer { collection };
        node.peerings.event(ReconEvent::Frame(link.clone(), unpeer));
    }

    fn sent(end: &mut (Link, Receiver<Frame>)) -> Vec<u8> {
        std::iter::from_fn(|| end.1.try_recv().ok())
            .map(|frame| frame.encode().0)
            .collect()
    }

    /// A withdrawn candidate owes an answer, which must not pass for one to a
    /// later request: though it is the only other candidate, it is asked again
    /// once that answer came, or on another connection.
    #[test]
    fn a_withdrawn_candidate_is_asked_again_after_the_answer_it_owes() {
        let (mut node, collection) = owner(100..106);
        let mut links = (100..106)
            .map(|byte| open(&mut node, byte.into(), byte))
            .collect::<Vec<_>>();
        let now = crate::clock::mono_now();
        node.peerings.fill(now);
        let five = asked_for(&node, collection);
        for (link, _) in &links {
            if five.contains(&link.peer()) {
                accept(&mut node, collection, link);
            }
        }
        let sixth = links.iter().position(|end| !five.contains(&end.0.peer()));
        let mut sixth = links.swap_remove(sixth.unwrap());
        let candidate = sixth.0.peer();
        let fill = |node: &mut Node, swap, second| {
            let at = now + SWAP_INTERVAL * swap + PEERING_TICK * second;
            assert!(node.peerings.fill(at).is_empty());
            tried(node, collection, &five)
        };
        assert_eq!(fill(&mut node, 1, 0), [candidate]);
        assert_eq!(sent(&mut sixth), [FRAME_PEER_REQUEST]);
        assert!(fill(&mut node, 2, 0).is_empty());
        assert_eq!(sent(&mut sixth), [FRAME_UNPEER]);
        // An UNPEER it sent before is not that answer.
        unpeer(&mut node, collection, &sixth.0);
        assert!(fill(&mut node, 3, 0).is_empty());
        assert_eq!(sent(&mut sixth), [0; 0]);
        // The late answer is no peering. The next swap asks again, and hears
        // the answer to that.
        accept(&mut node, collection, &sixth.0);
        assert!(fill(&mut node, 3, 1).is_empty());
        assert_eq!(fill(&mut node, 4, 0), [candidate]);
        refuse(&mut node, collection, &sixth.0);
        assert!(fill(&mut node, 4, 1).is_empty());
        assert!(!peering(&node, candidate).is_some_and(|peering| peering.peered));
    }

    /// What a withdrawn candidate asks before the answer it owes, it asked
    /// before it heard of the withdrawal, which ends what would be accepted.
    #[test]
    fn a_withdrawn_candidate_that_asks_is_refused_until_it_answered() {
        let now = crate::clock::mono_now();
        let (mut node, collection, _, mut links, candidate) = swapping(now);
        node.peerings.fill(now + SWAP_INTERVAL * 2);
        let end = links.get_mut(&candidate).unwrap();
        sent(end);
        let peered = |node: &Node| peering(node, candidate).is_some_and(|peer| peer.peered);
        request(&mut node, collection, &end.0);
        assert_eq!(sent(end), [FRAME_PEER_REFUSE]);
        accept(&mut node, collection, &end.0);
        assert!(!peered(&node));
        request(&mut node, collection, &end.0);
        assert_eq!(sent(end), [FRAME_PEER_ACCEPT]);
        assert!(peered(&node));
    }

    /// The answer a withdrawn candidate owes on one connection stops neither
    /// another candidate nor, while that one is open too, its next connection.
    #[test]
    fn a_withdrawn_candidate_is_asked_on_another_connection() {
        let now = crate::clock::mono_now();
        let (mut node, collection, five, links, candidate) = swapping(now);
        node.peerings.fill(now + SWAP_INTERVAL * 2);
        assert_eq!(
            tried(&node, collection, &five).len(),
            1,
            "another peer is tried"
        );
        let (other, _frames) = Link::detached(200, candidate);
        node.peerings.event(ReconEvent::Opened(other));
        let mut asked = BTreeSet::new();
        for swap in 3..20 {
            node.peerings.fill(now + SWAP_INTERVAL * swap);
            asked.extend(tried(&node, collection, &five));
        }
        assert!(asked.contains(&candidate));
    }

    /// A dial that outlasts the swap is withdrawn too: its connection asks for
    /// nothing.
    #[test]
    fn a_dial_that_outlasts_its_swap_is_withdrawn() {
        let (mut node, collection) = owner(100..105);
        let links = (100..105)
            .map(|byte| open(&mut node, byte.into(), byte))
            .collect::<Vec<_>>();
        let now = crate::clock::mono_now();
        node.peerings
            .providers(collection, vec![[31; 32], [32; 32]]);
        node.peerings.fill(now);
        for (link, _) in &links {
            accept(&mut node, collection, link);
        }
        let five = asked_for(&node, collection);
        let first = node.peerings.fill(now + SWAP_INTERVAL);
        let second = node.peerings.fill(now + SWAP_INTERVAL * 2);
        assert_eq!((first.len(), second.len()), (1, 1));
        assert_ne!(first, second);
        assert_eq!(tried(&node, collection, &five), second);
        let (link, mut frames) = Link::detached(200, first[0]);
        node.peerings.event(ReconEvent::Opened(link));
        node.peerings.dialled(first[0], true);
        assert!(frames.try_recv().is_err(), "withdrawn");
        assert_eq!(tried(&node, collection, &five), second);
    }

    /// A place that frees while a candidate is tried is the candidate's.
    #[test]
    fn a_freed_place_takes_the_candidate_and_nobody_leaves() {
        let now = crate::clock::mono_now();
        let (mut node, collection, five, links, candidate) = swapping(now);
        unpeer(&mut node, collection, &links[&five[0]].0);
        for second in 1..60 {
            node.peerings
                .fill(now + SWAP_INTERVAL + PEERING_TICK * second);
            assert_eq!(tried(&node, collection, &five[1..]), [candidate]);
            accept(&mut node, collection, &links[&candidate].0);
        }
    }

    /// Nobody leaves for a candidate that peered while none of the five is
    /// healthy. It stays the one above them until one of them can leave.
    #[test]
    fn a_peered_candidate_waits_until_a_neighbour_is_healthy() {
        let now = crate::clock::mono_now();
        let (mut node, collection, five, links, candidate) = swapping(now);
        // Each of the five moves to another connection, where it is asked anew.
        let mut moved = Vec::new();
        for (id, peer) in (200..).zip(&five) {
            let (link, _frames) = Link::detached(id, *peer);
            node.peerings.event(ReconEvent::Opened(link.clone()));
            node.peerings
                .event(ReconEvent::Closed(links[peer].0.clone()));
            moved.push(link);
        }
        accept(&mut node, collection, &links[&candidate].0);
        for second in [1, 2, 300, 598] {
            node.peerings
                .fill(now + SWAP_INTERVAL + PEERING_TICK * second);
            assert_eq!(tried(&node, collection, &five), [candidate]);
        }
        accept(&mut node, collection, &moved[0]);
        node.peerings
            .fill(now + SWAP_INTERVAL + PEERING_TICK * 599);
        assert_eq!(tried(&node, collection, &five[1..]), [candidate]);
    }

    /// A node whose asked-for set is full, whose [`MAX_INBOUND_PEERINGS`]
    /// inbound places are taken by `ends[2..]`, and that refused two further
    /// readers, `ends[..2]`, for want of room; with every frame read.
    fn crowded() -> (Node, CollectionHandle, Vec<(Link, Receiver<Frame>)>) {
        crowded_bound(|readers| root_bindings(readers, &[]))
    }

    /// [`crowded`], C's descriptor carrying the `bindings` of its readers.
    fn crowded_bound(
        bindings: impl FnOnce(&[&SigningKey]) -> triblespace_core::trible::Fragment,
    ) -> (Node, CollectionHandle, Vec<(Link, Receiver<Frame>)>) {
        let readers = (MAX_ASKED + MAX_INBOUND_PEERINGS + 2) as u8;
        let keys = (100..100 + readers).map(key).collect::<Vec<_>>();
        let (mut node, collection) = owner_bound(bindings(&keys.iter().collect::<Vec<_>>()));
        let mut ends = (100..100 + readers)
            .map(|byte| open(&mut node, byte.into(), byte))
            .collect::<Vec<_>>();
        node.peerings.fill(crate::clock::mono_now());
        let five = asked_for(&node, collection);
        for end in &mut ends {
            if five.contains(&end.0.peer()) {
                assert_eq!(sent(end), [FRAME_PEER_REQUEST]);
                accept(&mut node, collection, &end.0);
            }
        }
        ends.retain(|end| !five.contains(&end.0.peer()));
        for index in (0..ends.len()).rev() {
            request(&mut node, collection, &ends[index].0);
            let answer = if index < 2 {
                FRAME_PEER_REFUSE
            } else {
                FRAME_PEER_ACCEPT
            };
            assert_eq!(sent(&mut ends[index]), [answer]);
        }
        (node, collection, ends)
    }

    /// Fill for a while, and the invitations then sent to each end.
    fn invited(node: &mut Node, ends: &mut [(Link, Receiver<Frame>)]) -> Vec<usize> {
        let now = crate::clock::mono_now();
        for second in 0..50 {
            assert!(node.peerings.fill(now + PEERING_TICK * second).is_empty());
        }
        let invitations = |end: &mut (Link, Receiver<Frame>)| {
            let frames = std::iter::from_fn(|| end.1.try_recv().ok());
            frames
                .filter(|frame| {
                    matches!(
                        frame,
                        Frame::PeerRequest {
                            invitation: true,
                            ..
                        }
                    )
                })
                .count()
        };
        ends.iter_mut().map(invitations).collect()
    }

    /// Of two requests refused for want of room, each place that frees
    /// invites one, once, and a third place nobody.
    #[test]
    fn a_freed_place_invites_one_request_refused_for_room() {
        let (mut node, collection, mut ends) = crowded();
        assert_eq!(invited(&mut node, &mut ends[..2]), [0, 0], "no room");
        let mut invitations = [0, 0];
        for (place, expected) in [(2, 1), (3, 2), (4, 2)] {
            unpeer(&mut node, collection, &ends[place].0);
            for _ in 0..2 {
                let now = invited(&mut node, &mut ends[..2]);
                invitations = [invitations[0] + now[0], invitations[1] + now[1]];
                assert_eq!(invitations.iter().sum::<usize>(), expected, "{place}");
                node.observe();
            }
        }
        assert_eq!(invitations, [1, 1]);
    }

    /// An invitation for a request refused for want of room serves that
    /// request and chooses nothing: the invited asker reads again, and its
    /// own push is not received, though it is named here and may only READ.
    /// The selector choosing it later upgrades the standing peering with one
    /// PEER_FLAGS that sets the receive flag.
    #[test]
    fn a_room_invitation_serves_the_asker_and_solicits_nothing() {
        let (mut node, collection, mut ends) = crowded();
        unpeer(&mut node, collection, &ends[2].0);
        let now = crate::clock::mono_now();
        let mut invitations = Vec::new();
        for second in 0..50 {
            assert!(node.peerings.fill(now + PEERING_TICK * second).is_empty());
            for (index, end) in ends[..2].iter_mut().enumerate() {
                invitations.extend(std::iter::from_fn(|| end.1.try_recv().ok()).filter_map(
                    |frame| match frame {
                        Frame::PeerRequest {
                            invitation: true,
                            flags,
                            ..
                        } => Some((index, flags)),
                        _ => None,
                    },
                ));
            }
        }
        let [(index, flags)] = invitations[..] else {
            panic!("one invitation: {invitations:?}");
        };
        assert!(flags.send && !flags.receive, "{flags:?}");
        let link = ends[index].0.clone();
        accept(&mut node, collection, &link);
        let invited = peering(&node, link.peer()).unwrap();
        assert!(
            invited.peered && !invited.asked && !invited.solicited,
            "{invited:?}"
        );
        assert!(invited.sends && !invited.receives, "{invited:?}");

        // The selector chooses the invited peer: the peering it stands on is
        // upgraded, not asked for again.
        node.peerings.ask(collection, &link, false);
        let frames = std::iter::from_fn(|| ends[index].1.try_recv().ok()).collect::<Vec<_>>();
        assert!(
            matches!(
                frames[..],
                [Frame::PeerFlags {
                    flags: Flags { receive: true, .. },
                    ..
                }]
            ),
            "{frames:?}"
        );
        let chosen = peering(&node, link.peer()).unwrap();
        assert!(
            chosen.peered && chosen.asked && chosen.solicited && chosen.receives,
            "{chosen:?}"
        );
    }

    /// A place frees when its connection closes too, and an invited peer holds
    /// it: the node never has more inbound peerings than places.
    #[test]
    fn an_invitation_holds_the_place_it_was_sent_for() {
        let (mut node, collection, mut ends) = crowded();
        let (closing, _) = ends.remove(2);
        node.peerings.event(ReconEvent::Closed(closing));
        let first = invited(&mut node, &mut ends[..2]);
        assert_eq!(first.iter().sum::<usize>(), 1);
        let (first, other) = if first[0] == 1 { (0, 1) } else { (1, 0) };
        // It has not answered, and the other one asks again.
        request(&mut node, collection, &ends[other].0);
        assert_eq!(sent(&mut ends[other]), [FRAME_PEER_REFUSE]);
        accept(&mut node, collection, &ends[first].0);
        assert_eq!(invited(&mut node, &mut ends[..2]), [0, 0]);
        assert_eq!(
            node.peerings.inbound(collection, u64::MAX),
            MAX_INBOUND_PEERINGS
        );
        assert!(peering(&node, ends[first].0.peer()).is_some_and(|peering| peering.peered));
    }

    /// An invitation that is refused gives its place to the other request
    /// that waits, and neither is invited again.
    #[test]
    fn a_refused_invitation_gives_its_place_to_the_next() {
        let (mut node, collection, mut ends) = crowded();
        unpeer(&mut node, collection, &ends[2].0);
        let first = invited(&mut node, &mut ends[..2]);
        assert_eq!(first.iter().sum::<usize>(), 1);
        let (first, other) = if first[0] == 1 { (0, 1) } else { (1, 0) };
        refuse(&mut node, collection, &ends[first].0);
        let next = invited(&mut node, &mut ends[..2]);
        assert_eq!((next[first], next[other]), (0, 1));
        refuse(&mut node, collection, &ends[other].0);
        assert_eq!(invited(&mut node, &mut ends[..2]), [0, 0]);
    }

    /// A freed place invites whom the node admits by then: not a request it
    /// refused as not admitted, nor one whose key has lost its admission.
    #[test]
    fn a_freed_place_invites_only_who_is_admitted_by_then() {
        // The readers' READ binding names a definition of C's own, so a
        // store without it admits none of them.
        let crowd_read = entity! {
            capability_action: ACTION_READ,
            metadata::name: "crowd read",
        };
        let (mut node, collection, mut ends) =
            crowded_bound(|readers| read_binding(crowd_read, readers));
        let mut stranger = open(&mut node, 200, 200);
        request(&mut node, collection, &stranger.0);
        assert_eq!(sent(&mut stranger), [FRAME_PEER_REFUSE]);
        // A store that holds C's descriptor but not that definition, observed
        // with the collection selected.
        let current = node.pile.snapshot();
        let descriptor = current
            .store()
            .get::<TribleSet, SimpleArchive>(collection)
            .unwrap();
        let mut bare = Node::new(80);
        assert_eq!(bare.pile.hold_descriptor(descriptor), collection);
        bare.select(collection, true);
        let bare = bare.pile.snapshot();
        node.peerings.observe(bare);
        unpeer(&mut node, collection, &ends[2].0);
        assert_eq!(
            invited(&mut node, &mut ends[..2]),
            [0, 0],
            "not admitted now"
        );
        node.peerings.observe(current);
        let again = invited(&mut node, &mut ends[..2]);
        assert!(again.iter().sum::<usize>() >= 1, "admitted again");
        let stranger = invited(&mut node, std::slice::from_mut(&mut stranger));
        assert_eq!(stranger, [0], "never admitted");
    }

    /// A request refused as not admitted, and admitted while there is no room,
    /// waits for a place like one refused for room.
    #[test]
    fn a_request_admitted_without_room_waits_for_a_place() {
        let (definition, binding) = late_read();
        let (mut node, collection, mut ends) =
            crowded_bound(|readers| root_bindings(readers, &[]) + binding);
        let mut late = open(&mut node, 200, 200);
        request(&mut node, collection, &late.0);
        assert_eq!(sent(&mut late), [FRAME_PEER_REFUSE]);
        arrives(&mut node, definition);
        ends.push(late);
        assert_eq!(
            invited(&mut node, &mut ends).iter().sum::<usize>(),
            0,
            "no room"
        );
        for place in [2, 3, 4] {
            unpeer(&mut node, collection, &ends[place].0);
        }
        let invitations = invited(&mut node, &mut ends);
        assert_eq!(
            (&invitations[..2], invitations.last()),
            (&[1, 1][..], Some(&1))
        );
    }

    /// A waiting peer whose own answer is owed for a request this side withdrew
    /// is invited after that answer, not before it.
    #[test]
    fn a_waiting_peer_is_invited_after_the_answer_it_owes() {
        let (mut node, collection, mut ends) = crowded();
        let link = ends[0].0.clone();
        node.peerings.ask(collection, &link, false);
        node.peerings.end_peering(collection, link.id());
        for place in [2, 3] {
            unpeer(&mut node, collection, &ends[place].0);
        }
        assert_eq!(invited(&mut node, &mut ends[..2]), [0, 1]);
        node.peerings.observe(node.pile.snapshot());
        accept(&mut node, collection, &link);
        assert!(!peering(&node, link.peer()).is_some_and(|peering| peering.peered));
        assert_eq!(invited(&mut node, &mut ends[..2]), [1, 0]);
    }

    /// So is one whose request is admitted while the answer is owed.
    #[test]
    fn a_request_admitted_before_the_answer_it_owes_is_invited_after_it() {
        let (definition, binding) = late_read();
        let (mut node, collection, ends) =
            crowded_bound(|readers| root_bindings(readers, &[]) + binding);
        unpeer(&mut node, collection, &ends[2].0);
        let mut late = open(&mut node, 200, 200);
        request(&mut node, collection, &late.0);
        node.peerings.ask(collection, &late.0, false);
        node.peerings.end_peering(collection, late.0.id());
        for place in 3..6 {
            unpeer(&mut node, collection, &ends[place].0);
        }
        arrives(&mut node, definition);
        let late = std::slice::from_mut(&mut late);
        assert_eq!(invited(&mut node, late), [0]);
        accept(&mut node, collection, &late[0].0);
        assert_eq!(invited(&mut node, late), [1]);
    }

    /// A request refused for want of room is moot once this side's own request
    /// made the peering: when that one ends, it is not invited.
    #[test]
    fn a_peering_that_stood_forgets_the_refused_request() {
        let (mut node, collection, mut ends) = crowded();
        let link = ends[0].0.clone();
        node.peerings.ask(collection, &link, false);
        accept(&mut node, collection, &link);
        unpeer(&mut node, collection, &link);
        unpeer(&mut node, collection, &ends[2].0);
        unpeer(&mut node, collection, &ends[3].0);
        assert_eq!(invited(&mut node, &mut ends[..2]), [0, 1]);
    }

    /// Whatever happens on its connections, a node asks for at most
    /// [`MAX_ASKED`] neighbours, a reserved one and a swap's candidate; and
    /// once its peers answer again, for exactly the first two.
    #[test]
    fn no_sequence_of_events_outgrows_the_asked_for_set() {
        use rand::rngs::StdRng;
        use rand::{Rng as _, SeedableRng as _};
        for seed in 0..12 {
            let mut rng = StdRng::seed_from_u64(seed);
            // Connected and answering often, rarely, or seldom dialled.
            let answers = [0.9, 0.5, 0.1][seed as usize % 3];
            let (mut node, collection) = owner(100..108);
            let mut granted = 108;
            let mut links: Vec<Link> = Vec::new();
            let mut id = 0;
            let mut now = crate::clock::mono_now();
            let check = |node: &Node, what: &str| {
                let asked = asked_for(node, collection);
                let held = usize::from(node.peerings.reserved_holder(collection).is_some());
                let trying = usize::from(node.peerings.candidate(collection).is_some());
                assert!(
                    asked.len() <= MAX_ASKED + held + trying,
                    "seed {seed}: {} asked for, {held} held and {trying} tried after {what}",
                    asked.len()
                );
            };
            let mut dialled = Vec::new();
            for _ in 0..600 {
                let what = match rng.gen_range(0..12) {
                    0..=2 => {
                        now = now + Duration::from_millis(rng.gen_range(1..200_000));
                        dialled.extend(node.peerings.fill(now));
                        "a fill"
                    }
                    3..=4 if !dialled.is_empty() => {
                        let peer: PeerId = dialled.swap_remove(rng.gen_range(0..dialled.len()));
                        if rng.gen_bool(answers) {
                            id += 1;
                            let (link, _) = Link::detached(id, peer);
                            node.peerings.event(ReconEvent::Opened(link.clone()));
                            links.push(link);
                        }
                        node.peerings
                            .dialled(peer, links.iter().any(|link| link.peer() == peer));
                        "a dial"
                    }
                    5 => {
                        id += 1;
                        links.push(open(&mut node, id, rng.gen_range(100..granted)).0);
                        "an opened connection"
                    }
                    6 if !links.is_empty() && rng.gen_bool(0.3) => {
                        let link = links.swap_remove(rng.gen_range(0..links.len()));
                        node.peerings.event(ReconEvent::Closed(link));
                        "a closed connection"
                    }
                    7 if granted < 130 && rng.gen_bool(0.3) => {
                        let proof = grant(&node.key, &key(granted), read_capability(), collection);
                        node.learn(proof);
                        granted += 1;
                        "a new grant"
                    }
                    8 if rng.gen_bool(0.02) => {
                        node.select(collection, false);
                        node.select(collection, true);
                        "a new selection"
                    }
                    _ if links.is_empty() => continue,
                    frame => {
                        let link = links[rng.gen_range(0..links.len())].clone();
                        let flags = Flags {
                            send: rng.gen_bool(0.5),
                            full: false,
                            receive: rng.gen_bool(0.5),
                        };
                        let invitation = rng.gen_bool(0.5);
                        let frame = match frame {
                            9 if rng.gen_bool(0.3) => Frame::PeerRefuse { collection },
                            9 if rng.gen_bool(0.3) => Frame::Unpeer { collection },
                            9 => Frame::PeerRequest {
                                collection,
                                flags,
                                invitation,
                                credentials: Vec::new(),
                            },
                            _ => Frame::PeerAccept { collection, flags },
                        };
                        if rng.gen_bool(answers) {
                            node.peerings.event(ReconEvent::Frame(link, frame));
                        }
                        "a frame"
                    }
                };
                check(&node, what);
            }
            for _ in 0..8 {
                now = now + SWAP_INTERVAL;
                for second in 0..40 {
                    for peer in node.peerings.fill(now + PEERING_TICK * second) {
                        id += 1;
                        let (link, _) = Link::detached(id, peer);
                        node.peerings.event(ReconEvent::Opened(link.clone()));
                        links.push(link);
                    }
                    for link in &links {
                        accept(&mut node, collection, link);
                    }
                    for peer in std::mem::take(&mut dialled) {
                        node.peerings.dialled(peer, false);
                    }
                    check(&node, "its peers answered again");
                }
            }
            let held = usize::from(node.peerings.reserved_holder(collection).is_some());
            assert_eq!(
                asked_for(&node, collection).len(),
                MAX_ASKED + held,
                "seed {seed}"
            );
        }
    }

    /// The reserved slot dials no candidate that is not a participant: an
    /// owner known by a record it signed waits for a place of the five.
    #[test]
    fn the_reserved_slot_passes_over_owners_named_on_no_grant() {
        use triblespace_core::blob::encodings::UnknownBlob;
        use triblespace_core::collection::{
            CollectionCommit, CollectionData, CollectionRecord, CollectionStore,
            empty_metadata_handle,
        };
        let mut node = Node::new(80);
        let collection = node.hold(CollectionPolicy::new(
            AdmissionPolicy::Open,
            AdmissionPolicy::Open,
        ));
        node.select(collection, true);
        let now = crate::clock::mono_now();
        for byte in 100..106 {
            let bytes = anybytes::Bytes::from_source(vec![byte]);
            let data = node.pile.store.put::<UnknownBlob, _>(bytes).unwrap();
            let record = CollectionRecord::Commit(CollectionCommit::sign(
                &key(byte),
                collection,
                CollectionData::new(data.raw),
                empty_metadata_handle(),
            ));
            node.pile.store.insert(record).unwrap();
            node.observe();
            let dials = node.peerings.fill(now);
            let id = handle(&key(byte));
            if byte < 105 {
                assert_eq!(dials, [id]);
                open(&mut node, byte.into(), byte);
            } else {
                assert_eq!(dials, [[0; 32]; 0], "past the five");
            }
        }
        assert!(node.peerings.fill(now + MIN_RESHUFFLE_INTERVAL).is_empty());
    }

    #[test]
    fn a_drawn_order_looks_up_providers_and_draws_their_answer_in() {
        let mut node = Node::new(30);
        let collection = node.hold(CollectionPolicy::new(
            AdmissionPolicy::Open,
            AdmissionPolicy::Open,
        ));
        node.select(collection, true);
        let provider = [31; 32];
        let now = crate::clock::mono_now();
        // Only the DHT names a candidate. The first draw is empty and looks
        // its providers up; no draw looks them up again while that runs.
        assert!(node.peerings.fill(now).is_empty());
        assert_eq!(node.peerings.take_lookups(), [collection]);
        assert!(node.peerings.fill(now + MIN_RESHUFFLE_INTERVAL).is_empty());
        assert!(node.peerings.take_lookups().is_empty());
        // The answer is drawn in at once, by a draw that looks up nothing.
        let answered = now + MIN_RESHUFFLE_INTERVAL + PEERING_TICK;
        node.peerings.providers(collection, vec![provider]);
        assert_eq!(node.peerings.fill(answered), [provider]);
        assert!(node.peerings.take_lookups().is_empty());
        // The provider cannot be dialled. The exhausted order waits out the
        // interval, and that draw looks up again.
        node.peerings.dialled(provider, false);
        assert!(node.peerings.fill(answered + PEERING_TICK).is_empty());
        assert!(node.peerings.take_lookups().is_empty());
        assert_eq!(
            node.peerings.fill(answered + MIN_RESHUFFLE_INTERVAL),
            [provider]
        );
        assert_eq!(node.peerings.take_lookups(), [collection]);
        // The reserved slot's order, drawn again too, looks nothing up.
        node.peerings.providers(collection, vec![provider]);
        let snapshot = node.peerings.snapshot.clone().unwrap();
        let local = snapshot.selected(collection).unwrap();
        let later = answered + MIN_RESHUFFLE_INTERVAL * 2;
        for (reserved, lookups) in [(true, vec![]), (false, vec![collection])] {
            node.peerings
                .next_candidate(collection, &local, later, reserved, true);
            assert_eq!(node.peerings.take_lookups(), lookups);
        }
    }

    /// A collection that changes every second, whose one candidate cannot
    /// be dialled: a change of its records leaves its candidates as they
    /// were, so the exhausted order waits out [`MIN_RESHUFFLE_INTERVAL`] like
    /// a quiet one, and each draw that waited looks up providers again.
    #[test]
    fn a_busy_collection_waits_out_the_reshuffle_interval() {
        use triblespace_core::blob::encodings::UnknownBlob;
        use triblespace_core::collection::{
            CollectionCommit, CollectionData, CollectionRecord, CollectionStore,
            empty_metadata_handle,
        };
        let mut node = Node::new(70);
        let root = key(71);
        let policy = CollectionPolicy::new(
            AdmissionPolicy::direct(root.verifying_key()),
            AdmissionPolicy::direct(root.verifying_key()),
        );
        let collection = node.hold(policy);
        node.select(collection, true);
        let root = handle(&root);
        let now = crate::clock::mono_now();
        assert_eq!(node.peerings.fill(now), [root]);
        assert_eq!(node.peerings.take_lookups(), [collection]);
        node.peerings.providers(collection, Vec::new());
        let (mut redials, mut lookups) = (0, 0);
        for second in 1..=120_u64 {
            node.peerings.dialled(root, false);
            let bytes = anybytes::Bytes::from_source(second.to_be_bytes().to_vec());
            let data = node.pile.store.put::<UnknownBlob, _>(bytes).unwrap();
            let record = CollectionRecord::Commit(CollectionCommit::sign(
                &node.key,
                collection,
                CollectionData::new(data.raw),
                empty_metadata_handle(),
            ));
            node.pile.store.insert(record).unwrap();
            node.observe();
            redials += node.peerings.fill(now + Duration::from_secs(second)).len();
            for looked_up in node.peerings.take_lookups() {
                lookups += 1;
                node.peerings.providers(looked_up, Vec::new());
            }
        }
        assert_eq!(
            (redials, lookups),
            (2, 2),
            "redials and lookups in two minutes"
        );
    }

    /// Peerings over real connection tables on the simulated transport,
    /// each node driven by [`run`].
    #[cfg(feature = "sim")]
    mod sim {
        use super::*;

        use iroh_base::EndpointId;
        use tokio::sync::watch;

        use crate::connection::{Connection, Service};
        use crate::transport::sim::{SimConfig, SimConn, SimNet, SimTransport};
        use crate::transport::{RecvStream, SendStream};

        /// Hands `recon/1` events to the node's peering task and serves no
        /// request stream.
        #[derive(Clone)]
        struct Forward(tokio::sync::mpsc::Sender<ReconEvent>);

        impl Service for Forward {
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

            async fn recon(&self, event: ReconEvent) {
                let _ = self.0.send(event).await;
            }
        }

        struct Host {
            pile: Pile,
            table: ConnectionTable<SimTransport, Forward>,
            snapshots: watch::Sender<Option<StoreSnapshot<MemoryRepoSnapshot>>>,
            health: Health,
            tasks: Vec<tokio::task::JoinHandle<()>>,
        }

        impl Host {
            fn join(net: &SimNet, pile: Pile) -> Self {
                let mut harness = net.join(&pile.key);
                let (events, recon) = tokio::sync::mpsc::channel(RECON_EVENTS);
                let table = ConnectionTable::new(harness.transport.clone(), Forward(events));
                let connections = table.clone();
                let accept = tokio::spawn(async move {
                    while let Some(incoming) = harness.incoming.recv().await {
                        connections.accept(incoming.conn);
                    }
                });
                let (snapshots, observed) = watch::channel(None);
                let health = Health::new(EndpointId::from_bytes(&pile.id()).unwrap());
                let (admissions, _) = tokio::sync::mpsc::channel(1);
                // These hosts have no DHT and no walks task: pushes go
                // nowhere.
                let (walks, _) = tokio::sync::mpsc::unbounded_channel();
                let (_, received) = tokio::sync::mpsc::unbounded_channel();
                let (_, walked) = tokio::sync::mpsc::unbounded_channel();
                let peering = tokio::spawn(run(
                    table.clone(),
                    observed,
                    recon,
                    |_| {},
                    |_| futures::future::ready(Vec::new()).boxed(),
                    WalksHandle(walks),
                    received,
                    walked,
                    health.clone(),
                    admissions,
                ));
                Self {
                    pile,
                    table,
                    snapshots,
                    health,
                    tasks: vec![accept, peering],
                }
            }

            fn id(&self) -> PeerId {
                self.pile.id()
            }

            fn select(&mut self, collection: CollectionHandle, selected: bool) {
                self.pile.write_selection(collection, selected);
                self.snapshots.send_replace(Some(self.pile.snapshot()));
            }

            fn peerings(&self) -> Vec<PeeringHealth> {
                self.health.snapshot().peerings.clone()
            }

            /// Peered for C, whichever way C flows: between READ roots that
            /// may not WRITE C, only toward a side whose selector chose the
            /// other.
            fn peered(&self, collection: CollectionHandle) -> bool {
                self.peerings()
                    .iter()
                    .any(|peering| peering.collection == collection && peering.peered)
            }

            fn directions(&self, collection: CollectionHandle) -> Option<(bool, bool)> {
                self.peerings()
                    .iter()
                    .find(|peering| peering.collection == collection && peering.peered)
                    .map(|peering| (peering.sends, peering.receives))
            }
        }

        impl Drop for Host {
            fn drop(&mut self) {
                for task in &self.tasks {
                    task.abort();
                }
            }
        }

        /// An owner and a reader of every collection named in `names`, each
        /// an ML-DSA-44 root of its READ binding.
        fn pair(net: &SimNet, names: &[&str]) -> (Host, Host, Vec<CollectionHandle>) {
            let mut owner = Pile::new(30);
            let mut reader = Pile::new(31);
            let bindings = root_bindings(&[&owner.key, &reader.key], &[]);
            let mut collections = Vec::new();
            for name in names {
                let collection = owner.hold_bound(name, bindings.clone());
                assert_eq!(reader.hold_bound(name, bindings.clone()), collection);
                collections.push(collection);
            }
            (Host::join(net, owner), Host::join(net, reader), collections)
        }

        async fn until(what: &str, mut done: impl FnMut() -> bool) {
            for _ in 0..600 {
                if done() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("{what} did not happen within a minute");
        }

        fn current(from: &Host, to: &Host) -> Connection<SimConn> {
            from.table.current(to.id()).expect("a connection")
        }

        #[tokio::test(start_paused = true)]
        async fn a_refused_peering_keeps_the_connection_and_an_invitation_crosses_it() {
            let net = SimNet::new(0x9EE7_0001, SimConfig::default());
            let (mut owner, mut reader, collections) = pair(&net, &["refused"]);
            let collection = collections[0];
            owner.select(collection, true);
            reader.snapshots.send_replace(Some(reader.pile.snapshot()));
            until("the refusal", || {
                owner
                    .peerings()
                    .iter()
                    .any(|peering| peering.refused_by_them)
            })
            .await;
            let connection = current(&owner, &reader);
            assert!(reader.peerings()[0].refused_by_me);

            // Long after the refusal, the connection is the one it came on.
            tokio::time::sleep(Duration::from_secs(30)).await;
            assert!(current(&owner, &reader) == connection);
            reader.select(collection, true);
            until("the invited peering", || {
                owner.peered(collection) && reader.peered(collection)
            })
            .await;
            // The owner asked and receives. The reader's invitation only
            // served that request; its own selector, which names the owner,
            // chooses it later and upgrades the peering it stands on (once
            // the candidate order is drawn again). Then C flows both ways,
            // though neither may WRITE C.
            tokio::time::sleep(MIN_RESHUFFLE_INTERVAL + Duration::from_secs(30)).await;
            let at_reader = reader
                .peerings()
                .into_iter()
                .find(|peering| peering.collection == collection)
                .unwrap();
            assert!(at_reader.asked && at_reader.solicited, "{at_reader:?}");
            assert_eq!(owner.directions(collection), Some((true, true)));
            assert_eq!(reader.directions(collection), Some((true, true)));
            assert!(current(&owner, &reader) == connection);
            assert_eq!(net.dial_count(owner.id(), reader.id()), 1);
            assert_eq!(net.dial_count(reader.id(), owner.id()), 0);
            assert_eq!(owner.table.len(), 1);
        }

        /// Crossed dials leave one connection, and both peerings live on it:
        /// what a side asked for on the connection the tie-break closed, it
        /// asks for again on the one kept. Frames cross it both ways.
        #[tokio::test(start_paused = true)]
        async fn peerings_move_to_the_connection_the_tie_break_keeps() {
            let net = SimNet::new(0x9EE7_0002, SimConfig::default());
            let (mut owner, mut reader, collections) = pair(&net, &["first", "second"]);
            for collection in &collections {
                owner.pile.write_selection(*collection, true);
                reader.pile.write_selection(*collection, true);
            }
            owner.snapshots.send_replace(Some(owner.pile.snapshot()));
            reader.snapshots.send_replace(Some(reader.pile.snapshot()));
            // Both dial at once, and the tie-break closes one connection.
            // Each chose the other, so C flows both ways.
            until("both peerings, on one connection", || {
                collections.iter().all(|collection| {
                    owner.directions(*collection) == Some((true, true))
                        && reader.directions(*collection) == Some((true, true))
                })
                    && owner.peerings().len() == 2
                    && reader.peerings().len() == 2
                    && owner.table.len() == 1
                    && reader.table.len() == 1
            })
            .await;
            assert!(
                net.dial_count(owner.id(), reader.id()) == 1
                    && net.dial_count(reader.id(), owner.id()) == 1,
                "the dials crossed"
            );

            // Each side ends one peering, and the other hears it.
            let connection = current(&owner, &reader);
            owner.select(collections[0], false);
            until("the owner's unpeer", || !reader.peered(collections[0])).await;
            assert!(reader.peered(collections[1]));
            reader.select(collections[1], false);
            until("the reader's unpeer", || !owner.peered(collections[1])).await;
            assert!(current(&owner, &reader) == connection);
        }
    }
}
