//! Exact soft-state provider leases for resident bearer blobs.
//!
//! Resident blob handles map to opaque full-width rendezvous keys. Providers
//! renew them at their K closest DHT nodes; directory nodes receive neither raw
//! blob handles nor collection membership.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use triblespace_core::patch::{
    Entry as PatchEntry, IdentitySchema, PATCH, PATCHIntoOrderedIterator,
};

use crate::bearer::BearerLocatorIndex;
pub use crate::bearer::blob_locator;
use crate::clock::Mono;
use crate::transport::PeerId;

#[cfg(test)]
#[path = "provider/directory_model.rs"]
mod directory_model;

#[cfg(test)]
#[path = "provider/patch_directory.rs"]
mod patch_directory;

#[cfg(test)]
#[path = "provider/btree_directory.rs"]
mod btree_directory;

/// Opaque rendezvous key for one exact bearer identity.
pub(crate) type ProviderKey = [u8; 32];
pub(crate) type ProviderToken = [u8; 32];
type ProviderIdentity = [u8; 32];
/// Random 32-byte context key that fills the second half of a directory
/// token's block. Generated from the OS random source on 2026-09-24.
const PROVIDER_TOKEN_CONTEXT: [u8; 32] =
    hex_literal::hex!("536FCCF3AEE4B931A16B2E5CBA3FB6999A26967D4E0ED23BFE8C13FC59FAFA27");

/// Receiver-chosen lifetime of one exact provider lease.
pub(crate) const PROVIDER_LEASE_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);
/// Complete one deterministic renewal traversal within one third of a lease.
/// The first sweep therefore finishes with at least eight hours of latency
/// margin before even its last initial lease can expire.
pub(crate) const PROVIDER_RENEWAL_PERIOD: Duration = Duration::from_secs(8 * 60 * 60);
/// Maximum providers returned for one exact rendezvous key in one reply,
/// which counts them in one byte.
pub(crate) const MAX_PROVIDERS_PER_REPLY: usize = 64;
const _: () = assert!(MAX_PROVIDERS_PER_REPLY <= u8::MAX as usize);
/// Receiver-local aggregate soft bound. Each key may store an even share of
/// what remains; exact-key responsibility decides which membership survives
/// when a full shard receives a closer key.
const MAX_PROVIDER_MEMBERSHIPS: usize = 1 << 24;
/// Ceiling on one key's even share. A directory request walks at most one
/// key's members (to sample a reply, reclaim expired members, or trim after
/// the share shrank), so this bounds the work one RPC does under the
/// directory lock. Twenty replicas still sample up to 20 × 1024 publishers of
/// one key. `stored_ceiling_request_cost_probe` measured, per call on sky
/// (GB10) in the test profile with 8M memberships held: 74 µs to answer from
/// a key at the ceiling against 4 µs from a 64-member key, and 1.3 ms for the
/// one request that trims a key from the ceiling to 64.
const MAX_PROVIDERS_STORED_PER_KEY: usize = 1024;
const _: () = assert!(MAX_PROVIDERS_PER_REPLY <= MAX_PROVIDERS_STORED_PER_KEY);

/// Bound opportunistic expiry reclamation performed by one RPC.
const MAX_EXPIRED_PROVIDER_MEMBERSHIPS_PER_CALL: usize = 64;

/// Derive the endpoint-bound directory token for one exact bearer identity:
/// `keyed(provider; H || PROVIDER_TOKEN_CONTEXT)`, one 64-byte BLAKE3 block.
///
/// `identity` is H for a blob lease or the collection handle for a collection
/// lease. A reader who knows H can compare this value with a
/// `protocol::op_find_value` reply without fetching the blob or sending the
/// handle; directory nodes, which see only the locator, can neither check nor
/// forge it. The token need not name the locator: a token copied under another
/// locator fails the requester's check, which uses its own H. It cannot equal
/// a provider proof, `keyed(provider; H || requester)`, unless some requester
/// authenticates as the endpoint whose key is the random context.
///
/// A matching token proves knowledge of the handle, not current provider
/// reachability or residency. Never log the input handle.
pub fn blob_provider_token(identity: [u8; 32], provider: PeerId) -> ProviderToken {
    let mut block = [0; 64];
    block[..32].copy_from_slice(&identity);
    block[32..].copy_from_slice(&PROVIDER_TOKEN_CONTEXT);
    *blake3::keyed_hash(&provider, &block).as_bytes()
}

/// Canonical exact publication set for one serving snapshot. Values retain the
/// hidden identity H; endpoint-bound tokens are derived only when the
/// publisher schedules a key.
type ProviderLeasePatch = PATCH<32, IdentitySchema, ProviderIdentity>;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ProviderSet {
    leases: ProviderLeasePatch,
}

/// One snapshot-bound set of exact rendezvous keys and their hidden identity.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ProviderObservation {
    set: ProviderSet,
}

impl ProviderObservation {
    #[cfg(test)]
    pub(crate) fn from_blob_handles(handles: impl IntoIterator<Item = [u8; 32]>) -> Self {
        let mut locators = BearerLocatorIndex::new();
        for handle in handles {
            locators.replace(&PatchEntry::with_value(&blob_locator(handle), handle));
        }
        Self::from_locators(&locators)
    }

    pub(crate) fn into_set(self) -> ProviderSet {
        self.set
    }

    /// Share the snapshot's L→H PATCH unchanged. Exact H transport is independent
    /// of collection repair, so every resident bearer locator is publishable.
    /// Publication tokens are computed only when a key is scheduled, so this
    /// adds no second per-H trie.
    pub(crate) fn from_locators(locators: &BearerLocatorIndex) -> Self {
        Self {
            set: ProviderSet {
                leases: locators.clone(),
            },
        }
    }
}

impl ProviderSet {
    #[cfg(test)]
    pub(crate) fn contains(&self, key: &ProviderKey) -> bool {
        self.leases.get(key).is_some()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> u64 {
        self.leases.len()
    }

    #[cfg(test)]
    pub(crate) fn identity(&self, key: &ProviderKey) -> Option<ProviderIdentity> {
        self.leases.get(key).copied()
    }
}

struct PublicationCycle {
    keys: PATCHIntoOrderedIterator<32, IdentitySchema, ProviderIdentity>,
    started: Mono,
    total: u64,
    remaining: u64,
    next_due: Mono,
}

struct PublicationTopologyOutage {
    attempts: u32,
    retry_at: Mono,
    probe: Option<ProviderKey>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PublicationResult {
    Published,
    NoAuthenticatedRemoteReplica,
    RemoteRejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProviderPutResult {
    /// The target returned `PROVIDER_PUT_OK`.
    Accepted,
    /// The target returned `PROVIDER_PUT_FULL`.
    ExplicitlyRejected,
    /// No complete provider-PUT protocol response arrived.
    Unavailable,
}

impl PublicationResult {
    pub(crate) fn observe_put(
        self,
        local: PeerId,
        peer: PeerId,
        result: ProviderPutResult,
    ) -> Self {
        if peer == local {
            return self;
        }
        match (self, result) {
            (Self::Published, _) | (_, ProviderPutResult::Accepted) => Self::Published,
            (Self::RemoteRejected, _) | (_, ProviderPutResult::ExplicitlyRejected) => {
                Self::RemoteRejected
            }
            (Self::NoAuthenticatedRemoteReplica, ProviderPutResult::Unavailable) => {
                Self::NoAuthenticatedRemoteReplica
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn from_put_results(
        local: PeerId,
        results: impl IntoIterator<Item = (PeerId, ProviderPutResult)>,
    ) -> Self {
        results.into_iter().fold(
            Self::NoAuthenticatedRemoteReplica,
            |publication, (peer, result)| publication.observe_put(local, peer, result),
        )
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct PublicationEffect {
    pub(crate) topology_outage_started: bool,
    pub(crate) topology_recovered: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PublicationLane {
    Startup,
    Incremental,
}

/// One bounded in-flight attempt, retaining its pending lane through a topology
/// outage. Renewals return to historical work, not fresh arrivals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProviderPublication {
    pub(crate) key: ProviderKey,
    pub(crate) identity: ProviderIdentity,
    lane: PublicationLane,
}

/// Constant-time operational counts, not unique remote lease coverage.
pub(crate) struct PublicationProgress {
    pub(crate) resident: u64,
    pub(crate) startup_pending: u64,
    pub(crate) incremental_pending: u64,
    pub(crate) renewal_remaining: u64,
    pub(crate) topology_paused: bool,
}

/// Bounded-work publication scheduler for an arbitrarily large resident set.
///
/// Snapshot changes use PATCH difference to queue newly resident keys separately
/// from startup inventory. These two queues alternate within the pending lane:
/// neither waits for the other to drain, irrespective of their locator ordering.
/// Pending and due-renewal turns alternate. A rejected publication waits for
/// its key's renewal. One
/// persistent ordered cursor renews the complete set over one third of a lease;
/// no timer tick scans the inventory or allocates a flat resident queue.
pub(crate) struct ProviderPublisher {
    resident: ProviderSet,
    initialized: bool,
    startup: ProviderSet,
    additions: ProviderSet,
    cycle: Option<PublicationCycle>,
    next_renewal: Mono,
    prefer_cycle: bool,
    prefer_startup: bool,
    topology_outage: Option<PublicationTopologyOutage>,
}

/// The first wait of a topology outage. It doubles per failed probe up to
/// [`TOPOLOGY_BACKOFF_CAP`].
pub(crate) const TOPOLOGY_BACKOFF_BASE: Duration = Duration::from_secs(1);
const TOPOLOGY_BACKOFF_CAP: Duration = Duration::from_secs(60);

impl ProviderPublisher {
    pub(crate) fn new(now: Mono) -> Self {
        Self {
            resident: ProviderSet::default(),
            initialized: false,
            startup: ProviderSet::default(),
            additions: ProviderSet::default(),
            cycle: None,
            next_renewal: now + PROVIDER_RENEWAL_PERIOD,
            prefer_cycle: false,
            prefer_startup: true,
            topology_outage: None,
        }
    }

    pub(crate) fn install(&mut self, resident: ProviderSet, now: Mono) {
        // Record/AUTH refreshes may publish a new serving snapshot with the
        // same resident PATCH. Its pending work and renewal clocks already
        // describe this set; do not rebuild those sets for an unchanged input.
        if self.initialized && self.resident == resident {
            return;
        }
        if self.initialized {
            let added = resident.leases.difference(&self.resident.leases);
            // `startup` and `additions` stay subsets of `self.resident`, so
            // `set ∩ new = set \ (old \ new)`. Since `difference` is key-only,
            // `new.len() - added.len() == old.len()` proves `old ⊆ new` (zero
            // removals) in O(1), skipping full-PATCH intersections on append-only
            // piles.
            if resident.leases.len() - added.len() != self.resident.leases.len() {
                let removed = self.resident.leases.difference(&resident.leases);
                self.startup.leases = self.startup.leases.difference(&removed);
                self.additions.leases = self.additions.leases.difference(&removed);
            }
            self.additions.leases.union(added);
        } else {
            self.initialized = true;
            self.startup = resident.clone();
            self.next_renewal = now + PROVIDER_RENEWAL_PERIOD;
        }
        self.resident = resident;
    }

    pub(crate) fn progress(&self) -> PublicationProgress {
        PublicationProgress {
            resident: self.resident.leases.len(),
            startup_pending: self.startup.leases.len(),
            incremental_pending: self.additions.leases.len(),
            renewal_remaining: self.cycle.as_ref().map_or(0, |cycle| cycle.remaining),
            topology_paused: self.topology_outage.is_some(),
        }
    }

    fn preserve_for_topology_retry(&mut self, work: ProviderPublication) {
        let Some(identity) = self.resident.leases.get(&work.key).copied() else {
            return;
        };
        let pending = match work.lane {
            PublicationLane::Startup => &mut self.startup,
            PublicationLane::Incremental => &mut self.additions,
        };
        pending
            .leases
            .replace(&PatchEntry::with_value(&work.key, identity));
    }

    fn topology_backoff(attempts: u32) -> Duration {
        let shift = attempts.saturating_sub(1).min(6);
        TOPOLOGY_BACKOFF_BASE
            .saturating_mul(1u32 << shift)
            .min(TOPOLOGY_BACKOFF_CAP)
    }

    pub(crate) fn complete(
        &mut self,
        work: ProviderPublication,
        result: PublicationResult,
        now: Mono,
    ) -> PublicationEffect {
        let key = work.key;
        match result {
            PublicationResult::Published | PublicationResult::RemoteRejected => PublicationEffect {
                topology_recovered: self.topology_outage.take().is_some(),
                ..PublicationEffect::default()
            },
            PublicationResult::NoAuthenticatedRemoteReplica => {
                self.preserve_for_topology_retry(work);
                let topology_outage_started = self.topology_outage.is_none();
                match &mut self.topology_outage {
                    Some(outage) if outage.probe == Some(key) => {
                        outage.probe = None;
                        outage.attempts = outage.attempts.saturating_add(1);
                        outage.retry_at = now + Self::topology_backoff(outage.attempts);
                    }
                    Some(_) => {
                        // Other attempts from the bounded pre-outage flight may
                        // finish after the first one trips the breaker. Preserve
                        // them, but let only the eventual probe advance backoff.
                    }
                    None => {
                        self.topology_outage = Some(PublicationTopologyOutage {
                            attempts: 1,
                            retry_at: now + Self::topology_backoff(1),
                            probe: None,
                        });
                    }
                }
                PublicationEffect {
                    topology_outage_started,
                    ..PublicationEffect::default()
                }
            }
        }
    }

    fn start_cycle_if_due(&mut self, now: Mono) {
        if self.cycle.is_some() || !self.initialized || now < self.next_renewal {
            return;
        }
        let total = self.resident.leases.len();
        if total == 0 {
            self.next_renewal = now + PROVIDER_RENEWAL_PERIOD;
            return;
        }
        self.cycle = Some(PublicationCycle {
            keys: self.resident.leases.clone().into_iter_ordered(),
            started: now,
            total,
            remaining: total,
            next_due: now,
        });
    }

    fn pop_pending(
        pending: &mut ProviderSet,
        resident: &ProviderSet,
        lane: PublicationLane,
    ) -> Option<ProviderPublication> {
        loop {
            let key = pending
                .leases
                .first_infix_range(&[], &[0; 32], &[u8::MAX; 32])?;
            pending.leases.remove(&key);
            if let Some(identity) = resident.leases.get(&key).copied() {
                return Some(ProviderPublication {
                    key,
                    identity,
                    lane,
                });
            }
        }
    }

    fn pop_arrival(&mut self) -> Option<ProviderPublication> {
        let next = if self.prefer_startup {
            Self::pop_pending(&mut self.startup, &self.resident, PublicationLane::Startup).or_else(
                || {
                    Self::pop_pending(
                        &mut self.additions,
                        &self.resident,
                        PublicationLane::Incremental,
                    )
                },
            )
        } else {
            Self::pop_pending(
                &mut self.additions,
                &self.resident,
                PublicationLane::Incremental,
            )
            .or_else(|| {
                Self::pop_pending(&mut self.startup, &self.resident, PublicationLane::Startup)
            })
        };
        if let Some(work) = next {
            self.prefer_startup = work.lane == PublicationLane::Incremental;
        }
        next
    }

    fn pop_cycle(&mut self, now: Mono) -> Option<ProviderPublication> {
        loop {
            let (key, completed, started, total) = {
                let cycle = self.cycle.as_mut()?;
                if now < cycle.next_due {
                    return None;
                }
                let key = cycle
                    .keys
                    .next()
                    .expect("a fixed PATCH traversal yields its recorded leaf count");
                cycle.remaining -= 1;
                let interval_nanos = (PROVIDER_RENEWAL_PERIOD.as_nanos() / u128::from(cycle.total))
                    .max(1)
                    .min(u128::from(u64::MAX));
                cycle.next_due = cycle.next_due + Duration::from_nanos(interval_nanos as u64);
                (key, cycle.remaining == 0, cycle.started, cycle.total)
            };
            if completed {
                self.cycle = None;
                self.next_renewal = started + PROVIDER_RENEWAL_PERIOD;
                let elapsed = now.duration_since(started);
                if elapsed > PROVIDER_RENEWAL_PERIOD {
                    tracing::warn!(
                        keys = total,
                        ?elapsed,
                        "provider renewal traversal exceeded its eight-hour budget; discovery coverage may decay"
                    );
                }
            }
            if let Some(identity) = self.resident.leases.get(&key).copied() {
                return Some(ProviderPublication {
                    key,
                    identity,
                    lane: PublicationLane::Startup,
                });
            }
            if completed {
                return None;
            }
        }
    }

    fn next_ready(&mut self, now: Mono) -> Option<ProviderPublication> {
        self.start_cycle_if_due(now);
        if self.prefer_cycle
            && let Some(next) = self.pop_cycle(now)
        {
            self.prefer_cycle = false;
            return Some(next);
        }

        if let Some(next) = self.pop_arrival() {
            self.prefer_cycle = true;
            return Some(next);
        }
        let next = self.pop_cycle(now);
        if next.is_some() {
            self.prefer_cycle = false;
        }
        next
    }

    pub(crate) fn next(&mut self, now: Mono) -> Option<ProviderPublication> {
        if self
            .topology_outage
            .as_ref()
            .is_some_and(|outage| outage.probe.is_some() || now < outage.retry_at)
        {
            return None;
        }
        let probing = self.topology_outage.is_some();
        let next = self.next_ready(now);
        if probing && let Some(work) = next {
            self.topology_outage
                .as_mut()
                .expect("an active topology outage remains until an outcome")
                .probe = Some(work.key);
        }
        next
    }
}

/// Secret-salted rank of one exact membership; see [`ProviderDirectory`].
type ProviderRank = [u8; 32];
/// A membership's place: its key's XOR distance from this node, then its rank.
#[cfg(test)]
type RankedMembership = ([u8; 32], ProviderRank, PeerId);

/// One stored membership. Its key is the group it sits in, its provider an
/// index into the directory's [`PeerTable`], and its rank is recomputed from
/// both whenever an order is needed, so none of them is stored here.
#[derive(Clone, Copy)]
struct Member {
    token: ProviderToken,
    expires_at: Mono,
    provider: u32,
}

/// Free slots below which the provider table is never rebuilt.
const PEER_TABLE_COMPACTION_FLOOR: usize = 1024;

/// Interned provider identities. A directory holds millions of memberships
/// from comparatively few publishers, so each membership names its provider
/// by a four-byte index. An index is reused once its last membership leaves.
///
/// Identities are free to mint, so a burst of distinct providers can grow
/// the table to one slot per membership. Once most slots are free the table
/// is rebuilt at its live size ([`PeerTable::sparse`]), so the high-water
/// allocation does not outlive the burst.
#[derive(Default)]
struct PeerTable {
    /// Each slot's identity and how many memberships name it; zero is free.
    slots: Vec<(PeerId, u32)>,
    index: HashMap<PeerId, u32>,
    free: Vec<u32>,
}

impl PeerTable {
    fn find(&self, peer: PeerId) -> Option<u32> {
        self.index.get(&peer).copied()
    }

    fn peer(&self, index: u32) -> PeerId {
        self.slots[index as usize].0
    }

    /// Count one more membership of `peer`.
    fn acquire(&mut self, peer: PeerId) -> u32 {
        if let Some(index) = self.find(peer) {
            self.slots[index as usize].1 += 1;
            return index;
        }
        let index = match self.free.pop() {
            Some(index) => {
                self.slots[index as usize] = (peer, 1);
                index
            }
            None => {
                self.slots.push((peer, 1));
                u32::try_from(self.slots.len() - 1).expect("memberships are bounded below 2^32")
            }
        };
        self.index.insert(peer, index);
        index
    }

    /// Count one membership of `index` fewer, freeing it with the last.
    fn release(&mut self, index: u32) {
        let slot = &mut self.slots[index as usize];
        slot.1 -= 1;
        if slot.1 == 0 {
            self.index.remove(&slot.0);
            self.free.push(index);
        }
    }

    /// Whether rebuilding is due: at least the floor and three quarters of
    /// the slots are free, and the free slots number at least an eighth of
    /// the `memberships` whose indexes a rebuild rewrites. Every free slot
    /// was freed by a removal since the last rebuild, so each rebuild is paid
    /// for by those removals, and a table that stays short of the last
    /// condition wastes at most a few bytes per membership.
    fn sparse(&self, memberships: usize) -> bool {
        let free = self.free.len();
        free >= PEER_TABLE_COMPACTION_FLOOR
            && free >= 3 * self.index.len()
            && free.saturating_mul(8) >= memberships
    }

    /// Rebuild at the live size, keeping live slots in index order. Returns
    /// each old index's new one; free slots map to `u32::MAX`.
    fn compact(&mut self) -> Vec<u32> {
        let mut renumbered = vec![u32::MAX; self.slots.len()];
        let mut slots = Vec::with_capacity(self.index.len());
        for (old, &(peer, count)) in self.slots.iter().enumerate() {
            if count > 0 {
                renumbered[old] = slots.len() as u32;
                slots.push((peer, count));
            }
        }
        self.index = slots
            .iter()
            .enumerate()
            .map(|(index, &(peer, _))| (peer, index as u32))
            .collect();
        self.slots = slots;
        self.free = Vec::new();
        renumbered
    }

    /// Allocated capacity of the slots, the identity index and the free list.
    #[cfg(test)]
    fn allocated(&self) -> (usize, usize, usize) {
        (
            self.slots.capacity(),
            self.index.capacity(),
            self.free.capacity(),
        )
    }
}

/// Receiver-local exact soft directory. Memberships are grouped by key; the
/// groups are ordered by the key's XOR responsibility and each group by rank,
/// so one key's members form one contiguous rank-ordered slice that a request
/// walks without further lookups, and the last member of the last group is
/// the farthest membership. The deadline index orders expiry.
///
/// Each key keeps a bottom-k sample of its publishers: the members with the
/// smallest `keyed(salt; key || provider)`, under a salt drawn once per
/// directory. Arrival order does not matter, renewals keep their place, and
/// replicas sample independently. The salt never leaves this node, so a
/// publisher cannot grind identities into its sample.
///
/// The layout stores what cannot be derived and nothing else: per membership
/// its token, its deadline and a provider index; per key its distance once;
/// per distinct (deadline, key) one index entry. Ranks are recomputed, and
/// equal deadlines of one key are told apart by provider at prune time, which
/// keeps the `(deadline, key, provider)` prune order exact.
pub(crate) struct ProviderDirectory {
    local_id: PeerId,
    salt: [u8; 32],
    sampler: StdRng,
    /// Key XOR local id → that key's members, smallest (rank, provider) first.
    /// A group is never empty.
    groups: BTreeMap<[u8; 32], Box<[Member]>>,
    memberships: usize,
    /// Every (deadline, key) that some member of the key holds.
    deadlines: BTreeSet<(Mono, ProviderKey)>,
    peers: PeerTable,
    limits: DirectoryLimits,
}

#[derive(Clone, Copy)]
struct DirectoryLimits {
    lease: Duration,
    memberships: usize,
}

impl Default for ProviderDirectory {
    fn default() -> Self {
        Self::new([0; 32])
    }
}

impl ProviderDirectory {
    pub(crate) fn new(local_id: PeerId) -> Self {
        Self::with_sampler(local_id, StdRng::from_entropy())
    }

    /// The salt is the sampler's first draw.
    fn with_sampler(local_id: PeerId, mut sampler: StdRng) -> Self {
        Self {
            local_id,
            salt: sampler.r#gen(),
            sampler,
            groups: BTreeMap::new(),
            memberships: 0,
            deadlines: BTreeSet::new(),
            peers: PeerTable::default(),
            limits: DirectoryLimits {
                lease: PROVIDER_LEASE_LIFETIME,
                memberships: MAX_PROVIDER_MEMBERSHIPS,
            },
        }
    }

    /// O(1) retained soft-state counts; expired entries may await bounded prune.
    pub(crate) fn retained_counts(&self) -> (usize, usize) {
        (self.memberships, self.groups.len())
    }

    /// Install or renew one exact membership. A renewal keeps its place and
    /// only extends its lease. A newcomer to a key at its stored cap is kept
    /// only if it ranks below the key's largest-ranked member, which it evicts.
    pub(crate) fn put(
        &mut self,
        key: ProviderKey,
        provider: PeerId,
        token: ProviderToken,
        now: Mono,
    ) -> bool {
        self.prune_expired(now);
        let full = self.fit_key(key, now);
        let distance = self.distance(key);
        let rank = self.rank(key, provider);
        let expires_at = now + self.limits.lease;
        if let Ok(position) = self.search(key, rank, provider) {
            let group = self
                .groups
                .get_mut(&distance)
                .expect("a found member has a group");
            let previous = group[position].expires_at;
            group[position].expires_at = expires_at;
            group[position].token = token;
            self.forget_deadline(key, previous);
            self.deadlines.insert((expires_at, key));
            return true;
        }
        if full {
            let largest = self.peers.peer(
                self.members(key)
                    .last()
                    .expect("a key at its stored cap has members")
                    .provider,
            );
            if (rank, provider) >= (self.rank(key, largest), largest) {
                return false;
            }
            self.remove_membership(key, largest);
        } else if self.memberships >= self.limits.memberships {
            let Some((&farthest, group)) = self.groups.last_key_value() else {
                return false;
            };
            let farthest_peer = self
                .peers
                .peer(group.last().expect("groups are nonempty").provider);
            // XOR with the local id is its own inverse.
            let farthest_key = self.distance(farthest);
            if (distance, rank, provider)
                >= (
                    farthest,
                    self.rank(farthest_key, farthest_peer),
                    farthest_peer,
                )
            {
                return false;
            }
            self.remove_membership(farthest_key, farthest_peer);
        }

        let position = self
            .search(key, rank, provider)
            .expect_err("a newcomer is not yet a member");
        let member = Member {
            token,
            expires_at,
            provider: self.peers.acquire(provider),
        };
        let group = self.groups.entry(distance).or_default();
        let mut grown = Vec::with_capacity(group.len() + 1);
        grown.extend_from_slice(&group[..position]);
        grown.push(member);
        grown.extend_from_slice(&group[position..]);
        *group = grown.into_boxed_slice();
        self.memberships += 1;
        self.deadlines.insert((expires_at, key));
        true
    }

    /// Per-key storage: an even share of the remaining membership budget,
    /// never less than one full reply nor more than the per-key ceiling. It
    /// shrinks as memberships and keys grow.
    fn stored_cap(&self) -> usize {
        self.stored_cap_at(self.memberships)
    }

    /// The stored cap were `memberships` retained across the current keys.
    fn stored_cap_at(&self, memberships: usize) -> usize {
        (self.limits.memberships.saturating_sub(memberships) / self.groups.len().max(1))
            .clamp(MAX_PROVIDERS_PER_REPLY, MAX_PROVIDERS_STORED_PER_KEY)
    }

    fn key_len(&self, key: ProviderKey) -> usize {
        self.members(key).len()
    }

    /// Bring one key within its stored cap, which may have shrunk since the
    /// key last grew: expired members go first, then the largest-ranked live
    /// ones. Returns whether the key is still full, so a newcomer must outrank
    /// a member. Global expiry cleanup remains bounded, but unrelated older
    /// entries must never make a live insertion spuriously observe a full key.
    fn fit_key(&mut self, key: ProviderKey, now: Mono) -> bool {
        if self.key_len(key) < self.stored_cap() {
            return false;
        }
        self.remove_members(key, |_, member| member.expires_at <= now);
        // Each trimmed member frees budget, which can raise the cap; count
        // exactly the largest-ranked members that trimming them one at a
        // time would take, then drop them in one pass. A key above its cap
        // keeps at least one reply's worth, so its group never empties here.
        let len = self.key_len(key);
        let mut trimmed = 0;
        while len - trimmed > self.stored_cap_at(self.memberships - trimmed) {
            trimmed += 1;
        }
        if trimmed > 0 {
            self.remove_members(key, |position, _| position >= len - trimmed);
        }
        self.compact_peers_if_sparse();
        self.key_len(key) >= self.stored_cap()
    }

    /// Return the live providers retained for one exact rendezvous key, in
    /// peer-id order. Above the reply limit each call draws a fresh uniform
    /// sample, so repeated requests reach every stored member.
    pub(crate) fn get(&mut self, key: ProviderKey, now: Mono) -> Vec<(PeerId, ProviderToken)> {
        self.prune_expired(now);
        self.fit_key(key, now);
        let mut live = self
            .members(key)
            .iter()
            .filter(|member| member.expires_at > now)
            .map(|member| (self.peers.peer(member.provider), member.token))
            .collect::<Vec<_>>();
        live.sort_unstable_by_key(|(provider, _)| *provider);
        if live.len() > MAX_PROVIDERS_PER_REPLY {
            live = live
                .choose_multiple(&mut self.sampler, MAX_PROVIDERS_PER_REPLY)
                .copied()
                .collect();
            live.sort_unstable_by_key(|(provider, _)| *provider);
        }
        live
    }

    /// The token-bearing hints this node answers for one exact key: its
    /// directory sample, led by this node's own current hint when `resident`
    /// names the blob behind the key. That hint replaces any stored self
    /// entry and, in a full reply, one uniformly chosen other entry.
    pub(crate) fn hints(
        &mut self,
        key: ProviderKey,
        now: Mono,
        resident: Option<[u8; 32]>,
    ) -> Vec<(PeerId, ProviderToken)> {
        let mut hints = self.get(key, now);
        if let Some(handle) = resident {
            hints.retain(|(provider, _)| *provider != self.local_id);
            if hints.len() == MAX_PROVIDERS_PER_REPLY {
                hints.remove(self.sampler.gen_range(0..hints.len()));
            }
            hints.insert(
                0,
                (self.local_id, blob_provider_token(handle, self.local_id)),
            );
        }
        hints
    }

    /// Remove expired memberships in `(deadline, key, provider)` order, at
    /// most a bounded number per call, with one pass over each key they
    /// touch.
    fn prune_expired(&mut self, now: Mono) {
        let budget = MAX_EXPIRED_PROVIDER_MEMBERSHIPS_PER_CALL;
        // Every index entry names at least one member, so the first `budget`
        // expired memberships lie among the members of the first `budget`
        // expired entries: those whose (deadline, key) is at most `last`.
        let due = self
            .deadlines
            .iter()
            .take_while(|(deadline, _)| *deadline <= now)
            .take(budget)
            .copied()
            .collect::<Vec<_>>();
        let Some(&last) = due.last() else {
            return;
        };
        let mut keys = due.into_iter().map(|(_, key)| key).collect::<Vec<_>>();
        keys.sort_unstable();
        keys.dedup();
        let mut expired = Vec::new();
        for key in keys {
            expired.extend(
                self.members(key)
                    .iter()
                    .filter(|member| (member.expires_at, key) <= last)
                    .map(|member| {
                        let provider = self.peers.peer(member.provider);
                        (member.expires_at, key, provider, member.provider)
                    }),
            );
        }
        if expired.len() > budget {
            expired.select_nth_unstable(budget);
            expired.truncate(budget);
        }
        expired.sort_unstable_by_key(|&(_, key, _, index)| (key, index));
        for chosen in expired.chunk_by(|left, right| left.1 == right.1) {
            self.remove_members(chosen[0].1, |_, member| {
                chosen
                    .binary_search_by_key(&member.provider, |&(.., index)| index)
                    .is_ok()
            });
        }
        self.compact_peers_if_sparse();
    }

    /// Rebuild the provider table at its live size once it is mostly free,
    /// renumbering every member's provider index.
    fn compact_peers_if_sparse(&mut self) {
        if !self.peers.sparse(self.memberships) {
            return;
        }
        let renumbered = self.peers.compact();
        for group in self.groups.values_mut() {
            for member in group.iter_mut() {
                member.provider = renumbered[member.provider as usize];
            }
        }
    }

    fn distance(&self, key: ProviderKey) -> [u8; 32] {
        std::array::from_fn(|index| key[index] ^ self.local_id[index])
    }

    fn rank(&self, key: ProviderKey, provider: PeerId) -> ProviderRank {
        let mut block = [0; 64];
        block[..32].copy_from_slice(&key);
        block[32..].copy_from_slice(&provider);
        *blake3::keyed_hash(&self.salt, &block).as_bytes()
    }

    /// One key's members, smallest rank first.
    fn members(&self, key: ProviderKey) -> &[Member] {
        self.groups
            .get(&self.distance(key))
            .map_or(&[], |group| &group[..])
    }

    /// Where `(rank, provider)` sits among the key's members: `Ok` when it is
    /// one, otherwise where it would be inserted.
    fn search(
        &self,
        key: ProviderKey,
        rank: ProviderRank,
        provider: PeerId,
    ) -> Result<usize, usize> {
        self.members(key).binary_search_by(|member| {
            let peer = self.peers.peer(member.provider);
            (self.rank(key, peer), peer).cmp(&(rank, provider))
        })
    }

    /// Drop the `(deadline, key)` index entry once no member of the key holds
    /// that deadline.
    fn forget_deadline(&mut self, key: ProviderKey, deadline: Mono) {
        if !self
            .members(key)
            .iter()
            .any(|member| member.expires_at == deadline)
        {
            self.deadlines.remove(&(deadline, key));
        }
    }

    fn remove_membership(&mut self, key: ProviderKey, provider: PeerId) {
        let Some(index) = self.peers.find(provider) else {
            return;
        };
        self.remove_members(key, |_, member| member.provider == index);
    }

    /// Remove the members of one key that `doomed` selects by position and
    /// member, in one pass, then drop each deadline index entry that no
    /// remaining member of the key holds.
    fn remove_members(&mut self, key: ProviderKey, mut doomed: impl FnMut(usize, &Member) -> bool) {
        let distance = self.distance(key);
        let Some(group) = self.groups.get_mut(&distance) else {
            return;
        };
        let mut kept = Vec::with_capacity(group.len());
        let mut gone = Vec::new();
        for (position, member) in group.iter().enumerate() {
            if doomed(position, member) {
                self.peers.release(member.provider);
                gone.push(member.expires_at);
            } else {
                kept.push(*member);
            }
        }
        if gone.is_empty() {
            return;
        }
        self.memberships -= gone.len();
        if kept.is_empty() {
            self.groups.remove(&distance);
        } else {
            *group = kept.into_boxed_slice();
        }
        if let [deadline] = gone[..] {
            self.forget_deadline(key, deadline);
            return;
        }
        gone.sort_unstable();
        gone.dedup();
        let mut held = self
            .members(key)
            .iter()
            .map(|member| member.expires_at)
            .collect::<Vec<_>>();
        held.sort_unstable();
        for deadline in gone {
            if held.binary_search(&deadline).is_err() {
                self.deadlines.remove(&(deadline, key));
            }
        }
    }

    /// One key's ranked members with their leases, smallest rank first.
    #[cfg(test)]
    fn key_range(
        &self,
        key: ProviderKey,
    ) -> std::vec::IntoIter<(RankedMembership, (Mono, ProviderToken))> {
        let distance = self.distance(key);
        self.members(key)
            .iter()
            .map(|member| {
                let provider = self.peers.peer(member.provider);
                (
                    (distance, self.rank(key, provider), provider),
                    (member.expires_at, member.token),
                )
            })
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[cfg(test)]
    fn with_limits(lease: Duration, memberships: usize) -> Self {
        Self {
            limits: DirectoryLimits { lease, memberships },
            ..Self::new([0; 32])
        }
    }
}

#[cfg(test)]
mod tests {
    use std::hint::black_box;
    use std::time::Instant;

    use anybytes::Bytes;
    use triblespace_core::blob::encodings::UnknownBlob;
    use triblespace_core::inline::Inline;
    use triblespace_core::inline::encodings::hash::Handle;
    use triblespace_core::repo::memoryrepo::MemoryRepo;
    use triblespace_core::repo::{BlobStoreList, BlobStorePut, SnapshotSource};

    use super::*;

    type BlobHandle = Inline<Handle<UnknownBlob>>;

    const PROVIDER_SCALE_BATCH_LIMIT: usize = 256;

    #[derive(Debug)]
    struct PlacementBatchStats {
        entries: usize,
        frames: usize,
        max_entries_per_frame: usize,
    }

    fn deterministic_bytes(domain: &'static str, index: usize) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key(domain);
        hasher.update(&(index as u64).to_be_bytes());
        *hasher.finalize().as_bytes()
    }

    fn scale_parameter(name: &str, default: usize) -> usize {
        std::env::var(name).map_or(default, |value| {
            value
                .parse::<usize>()
                .unwrap_or_else(|error| panic!("{name} must be a positive integer: {error}"))
        })
    }

    #[cfg(target_os = "linux")]
    fn linux_rss_bytes() -> Option<u64> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let kilobytes = status
            .lines()
            .find_map(|line| line.strip_prefix("VmRSS:"))?
            .split_ascii_whitespace()
            .next()?
            .parse::<u64>()
            .ok()?;
        Some(kilobytes * 1024)
    }

    #[cfg(not(target_os = "linux"))]
    fn linux_rss_bytes() -> Option<u64> {
        None
    }

    fn placement_batch_stats(
        keys: impl IntoIterator<Item = ProviderKey>,
        peers: &[PeerId],
    ) -> PlacementBatchStats {
        assert!(peers.len() >= crate::routing::K);
        let mut entries_by_peer = BTreeMap::<PeerId, usize>::new();
        let mut ordered_peers = peers.to_vec();
        let mut entries = 0;
        for key in keys {
            ordered_peers.copy_from_slice(peers);
            ordered_peers
                .sort_unstable_by(|left, right| crate::routing::distance_cmp(key, *left, *right));
            for peer in ordered_peers.iter().take(crate::routing::K).copied() {
                *entries_by_peer.entry(peer).or_default() += 1;
                entries += 1;
            }
        }
        PlacementBatchStats {
            entries,
            frames: entries_by_peer.len(),
            max_entries_per_frame: entries_by_peer.values().copied().max().unwrap_or(0),
        }
    }

    fn put_blob(store: &mut MemoryRepo, byte: u8) -> BlobHandle {
        store
            .put::<UnknownBlob, _>(Bytes::from_source(vec![byte; 257]))
            .unwrap()
    }

    #[test]
    fn observation_contains_every_resident_blob_without_collection_participation() {
        let mut store = MemoryRepo::default();
        let handles = [
            put_blob(&mut store, 21).raw,
            put_blob(&mut store, 22).raw,
            put_blob(&mut store, 23).raw,
        ];
        let snapshot = store.snapshot().unwrap();
        let locators = snapshot.blob_locators().unwrap();
        let observation = ProviderObservation::from_locators(&locators);
        assert_eq!(observation, ProviderObservation::from_blob_handles(handles));
        let set = observation.into_set();
        assert_eq!(set.len(), 3);
        assert_eq!(set.leases, locators);
        for handle in handles {
            assert_eq!(set.identity(&blob_locator(handle)), Some(handle));
            assert!(std::ptr::eq(
                set.leases.get(&blob_locator(handle)).unwrap(),
                locators.get(&blob_locator(handle)).unwrap(),
            ));
            assert!(
                !set.contains(&handle),
                "raw bearer handles are not directory keys"
            );
        }
        assert_eq!(
            ProviderObservation::from_locators(&BearerLocatorIndex::new()),
            ProviderObservation::default()
        );
    }

    #[test]
    fn observation_remains_bound_to_its_resident_snapshot() {
        let mut store = MemoryRepo::default();
        let resident = put_blob(&mut store, 44);
        let snapshot = store.snapshot().unwrap();
        let mut locators = snapshot.blob_locators().unwrap();
        let mut observed = ProviderObservation::from_locators(&locators).into_set();
        assert_eq!(observed.leases, locators);

        let later = [45; 32];
        locators.replace(&PatchEntry::with_value(&blob_locator(later), later));
        assert!(!observed.contains(&blob_locator(later)));
        observed.leases.remove(&blob_locator(resident.raw));
        assert_eq!(
            locators.get(&blob_locator(resident.raw)),
            Some(&resident.raw)
        );
        assert!(observed.leases.is_empty());
    }

    #[test]
    fn blob_handle_fixture_uses_exact_locators_and_deduplicates() {
        let handle = [44; 32];
        let set = ProviderObservation::from_blob_handles([handle, handle]).into_set();
        assert_eq!(set.len(), 1);
        assert_eq!(set.identity(&blob_locator(handle)), Some(handle));
        assert!(!set.contains(&handle));
    }

    #[test]
    fn blob_lease_tokens_are_handle_and_endpoint_bound() {
        // Computed independently with the reference blake3 crate. The bytes
        // are wire format: a provider and a reader must agree on them.
        assert_eq!(
            blob_provider_token([1; 32], [3; 32]),
            hex_literal::hex!("0AFA56985BFAA12F85DD66ECFC0CBE82B7901B607C3C5EABD8F751ADBEC39F19")
        );
        let handle = [44; 32];
        let provider = [45; 32];
        assert_ne!(
            blob_provider_token(handle, provider),
            blob_provider_token(handle, [46; 32])
        );
        assert_ne!(
            blob_provider_token(handle, provider),
            blob_provider_token([47; 32], provider)
        );
    }

    #[test]
    fn directory_is_addressed_by_exact_blob_locator_not_raw_handle() {
        let artifact = [6; 32];
        let key = blob_locator(artifact);
        let provider = [7; 32];
        let now = crate::clock::mono_now();
        let mut directory = ProviderDirectory::default();
        assert!(directory.put(key, provider, [8; 32], now));

        assert!(directory.get(artifact, now).is_empty());
        assert_eq!(directory.get(key, now), vec![(provider, [8; 32])]);
    }

    #[test]
    fn keys_sharing_the_first_byte_remain_separate_dht_records() {
        let mut left = [0; 32];
        left[0] = 9;
        left[31] = 1;
        let mut right = left;
        right[31] = 2;
        let now = crate::clock::mono_now();
        let mut directory = ProviderDirectory::default();
        assert!(directory.put(left, [1; 32], [11; 32], now));
        assert!(directory.put(right, [2; 32], [12; 32], now));

        assert_eq!(directory.get(left, now), vec![([1; 32], [11; 32])]);
        assert_eq!(directory.get(right, now), vec![([2; 32], [12; 32])]);
    }

    #[test]
    fn renewal_at_capacity_preserves_membership_and_extends_lease() {
        let now = crate::clock::mono_now();
        let key = [1; 32];
        let provider = [2; 32];
        let mut directory = ProviderDirectory::with_limits(Duration::from_secs(10), 1);
        assert!(directory.put(key, provider, [8; 32], now));
        assert!(!directory.put([3; 32], [4; 32], [9; 32], now));
        assert!(directory.put(key, provider, [8; 32], now + Duration::from_secs(5)));
        assert_eq!(
            directory.get(key, now + Duration::from_secs(14)),
            vec![(provider, [8; 32])]
        );
        assert!(directory.get(key, now + Duration::from_secs(15)).is_empty());
    }

    /// A directory with a reproducible salt, where one key's stored cap is
    /// the reply limit once `memberships - 64` memberships are held elsewhere.
    fn seeded_directory(seed: u64, memberships: usize) -> ProviderDirectory {
        ProviderDirectory {
            limits: DirectoryLimits {
                lease: PROVIDER_LEASE_LIFETIME,
                memberships,
            },
            ..ProviderDirectory::with_sampler([0; 32], StdRng::seed_from_u64(seed))
        }
    }

    fn publisher(index: usize) -> PeerId {
        deterministic_bytes("triblespace.net/bottom-k-publisher/v1", index)
    }

    fn stored(directory: &ProviderDirectory, key: ProviderKey) -> BTreeSet<PeerId> {
        directory
            .key_range(key)
            .map(|((_, _, provider), _)| provider)
            .collect()
    }

    /// The `count` smallest-ranked publishers under this directory's salt.
    fn bottom_k(
        directory: &ProviderDirectory,
        key: ProviderKey,
        publishers: &[PeerId],
        count: usize,
    ) -> BTreeSet<PeerId> {
        let mut ranked = publishers
            .iter()
            .map(|provider| (directory.rank(key, *provider), *provider))
            .collect::<Vec<_>>();
        ranked.sort_unstable();
        ranked
            .into_iter()
            .take(count)
            .map(|(_, provider)| provider)
            .collect()
    }

    #[test]
    fn exact_key_keeps_its_bottom_k_ranked_publishers_in_any_arrival_order() {
        let now = crate::clock::mono_now();
        let key = [3; 32];
        let publishers = (0..256).map(publisher).collect::<Vec<_>>();
        // One key with a 128-membership budget stores exactly one full reply.
        let mut forward = seeded_directory(1, 2 * MAX_PROVIDERS_PER_REPLY);
        let mut reverse = seeded_directory(1, 2 * MAX_PROVIDERS_PER_REPLY);
        for provider in &publishers {
            forward.put(key, *provider, [1; 32], now);
        }
        for provider in publishers.iter().rev() {
            reverse.put(key, *provider, [1; 32], now);
        }
        let expected = bottom_k(&forward, key, &publishers, MAX_PROVIDERS_PER_REPLY);
        assert_eq!(stored(&forward, key), expected);
        assert_eq!(stored(&reverse, key), expected);

        let (_, largest_rank, largest) = forward.key_range(key).next_back().unwrap().0;
        let mut fresh = (1024..).map(publisher);
        let outranked = fresh
            .find(|provider| forward.rank(key, *provider) > largest_rank)
            .unwrap();
        let outranking = fresh
            .find(|provider| forward.rank(key, *provider) < largest_rank)
            .unwrap();
        assert!(!forward.put(key, outranked, [2; 32], now));
        assert!(!stored(&forward, key).contains(&outranked));
        assert!(forward.put(key, outranking, [2; 32], now));
        let replaced = stored(&forward, key);
        assert!(replaced.contains(&outranking));
        assert!(!replaced.contains(&largest));
        assert_eq!(replaced.len(), MAX_PROVIDERS_PER_REPLY);
        assert_eq!(forward.retained_counts(), (MAX_PROVIDERS_PER_REPLY, 1));
    }

    #[test]
    fn replicas_with_different_salts_keep_different_samples() {
        let now = crate::clock::mono_now();
        let key = [3; 32];
        let publishers = (0..256).map(publisher).collect::<Vec<_>>();
        let samples = (0..4)
            .map(|seed| {
                let mut directory = seeded_directory(seed, 2 * MAX_PROVIDERS_PER_REPLY);
                for provider in &publishers {
                    directory.put(key, *provider, [1; 32], now);
                }
                stored(&directory, key)
            })
            .collect::<Vec<_>>();
        for (index, sample) in samples.iter().enumerate() {
            assert_eq!(sample.len(), MAX_PROVIDERS_PER_REPLY);
            assert!(samples[..index].iter().all(|earlier| earlier != sample));
        }
        // Four independent quarter samples cover about 68% of 256 publishers.
        let union = samples.iter().flatten().collect::<BTreeSet<_>>();
        assert!(union.len() > 2 * MAX_PROVIDERS_PER_REPLY, "{}", union.len());
    }

    #[test]
    fn late_publishers_are_kept_as_often_as_early_ones() {
        // Every replica hears the same 256 publishers in the same order and
        // keeps 64. Unbiased, each arrival quarter takes a quarter of the
        // 12,800 kept slots: hypergeometric, standard deviation about 0.0033
        // of the share. The 0.02 tolerance is six standard deviations; under
        // first-come retention the first quarter would take everything.
        const REPLICAS: u64 = 200;
        let now = crate::clock::mono_now();
        let key = [3; 32];
        let publishers = (0..256).map(publisher).collect::<Vec<_>>();
        let mut kept_by_quarter = [0_usize; 4];
        for seed in 0..REPLICAS {
            let mut directory = seeded_directory(seed, 2 * MAX_PROVIDERS_PER_REPLY);
            for provider in &publishers {
                directory.put(key, *provider, [1; 32], now);
            }
            let kept = stored(&directory, key);
            assert_eq!(kept.len(), MAX_PROVIDERS_PER_REPLY);
            for (index, provider) in publishers.iter().enumerate() {
                kept_by_quarter[index / 64] += usize::from(kept.contains(provider));
            }
        }
        let slots = (REPLICAS as usize * MAX_PROVIDERS_PER_REPLY) as f64;
        for (quarter, kept) in kept_by_quarter.into_iter().enumerate() {
            let share = kept as f64 / slots;
            assert!(
                (share - 0.25).abs() < 0.02,
                "arrival quarter {quarter} took {share:.4} of kept slots"
            );
        }
    }

    #[test]
    fn shrinking_stored_cap_trims_the_largest_ranked_members() {
        let now = crate::clock::mono_now();
        let key = [3; 32];
        let publishers = (0..200).map(publisher).collect::<Vec<_>>();
        let mut directory = seeded_directory(7, 1024);
        for provider in &publishers {
            assert!(directory.put(key, *provider, [1; 32], now));
        }
        assert_eq!(directory.retained_counts(), (200, 1));

        // Twenty more keys leave each an even share below one reply, so the
        // cap falls to its floor. Untouched keys keep their members until a
        // request reaches them.
        for index in 0..20 {
            let mut other = [0x80; 32];
            other[31] = index;
            assert!(directory.put(other, publisher(1024), [1; 32], now));
        }
        assert_eq!(directory.stored_cap(), MAX_PROVIDERS_PER_REPLY);
        assert_eq!(directory.key_len(key), 200);

        let expected = bottom_k(&directory, key, &publishers, MAX_PROVIDERS_PER_REPLY);
        let largest = directory.key_range(key).next_back().unwrap().0;
        assert!(!expected.contains(&largest.2));
        assert!(!directory.put(key, largest.2, [2; 32], now));
        assert_eq!(stored(&directory, key), expected);
        assert_eq!(
            directory.retained_counts(),
            (MAX_PROVIDERS_PER_REPLY + 20, 21)
        );
        let survivor = *expected.first().unwrap();
        assert!(directory.put(key, survivor, [2; 32], now));
        assert_eq!(stored(&directory, key), expected);
    }

    #[test]
    fn a_lone_key_stores_at_most_the_per_key_ceiling() {
        // Alone under the whole membership budget, one key's even share would
        // be the budget itself; the ceiling bounds what one request walks.
        let now = crate::clock::mono_now();
        let key = [3; 32];
        let publishers = (0..MAX_PROVIDERS_STORED_PER_KEY + 100)
            .map(publisher)
            .collect::<Vec<_>>();
        let mut directory = seeded_directory(13, MAX_PROVIDER_MEMBERSHIPS);
        for provider in &publishers {
            directory.put(key, *provider, [1; 32], now);
        }
        assert_eq!(directory.stored_cap(), MAX_PROVIDERS_STORED_PER_KEY);
        assert_eq!(
            stored(&directory, key),
            bottom_k(&directory, key, &publishers, MAX_PROVIDERS_STORED_PER_KEY)
        );
    }

    #[test]
    fn renewals_do_not_churn_the_bottom_k_sample() {
        let now = crate::clock::mono_now();
        let key = [3; 32];
        let publishers = (0..100).map(publisher).collect::<Vec<_>>();
        let mut directory = seeded_directory(11, 2 * MAX_PROVIDERS_PER_REPLY);
        for provider in &publishers {
            directory.put(key, *provider, [0; 32], now);
        }
        let kept = stored(&directory, key);
        assert_eq!(
            kept,
            bottom_k(&directory, key, &publishers, MAX_PROVIDERS_PER_REPLY)
        );
        for round in 1..=3_u8 {
            let later = now + Duration::from_secs(60 * u64::from(round));
            for provider in publishers.iter().rev() {
                assert_eq!(
                    directory.put(key, *provider, [round; 32], later),
                    kept.contains(provider)
                );
            }
            assert_eq!(stored(&directory, key), kept);
        }
        let renewed = directory.get(key, now + PROVIDER_LEASE_LIFETIME + Duration::from_secs(60));
        assert_eq!(renewed.len(), MAX_PROVIDERS_PER_REPLY);
        assert!(renewed.iter().all(|(_, token)| *token == [3; 32]));
    }

    #[test]
    fn replies_above_the_limit_are_fresh_samples_reaching_every_member() {
        let now = crate::clock::mono_now();
        let key = [3; 32];
        let publishers = (0..200).map(publisher).collect::<Vec<_>>();
        let mut directory = seeded_directory(3, 1 << 16);
        for (index, provider) in publishers.iter().enumerate() {
            assert!(directory.put(key, *provider, [index as u8; 32], now));
        }
        let mut seen = BTreeMap::new();
        let mut samples = BTreeSet::new();
        for _ in 0..64 {
            let reply = directory.get(key, now);
            assert_eq!(reply.len(), MAX_PROVIDERS_PER_REPLY);
            assert!(reply.windows(2).all(|pair| pair[0].0 < pair[1].0));
            seen.extend(reply.iter().copied());
            samples.insert(reply);
        }
        assert!(samples.len() > 1);
        let expected = publishers
            .iter()
            .enumerate()
            .map(|(index, provider)| (*provider, [index as u8; 32]))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(seen, expected);
        assert_eq!(directory.retained_counts(), (200, 1));
    }

    #[test]
    fn resident_hint_leads_a_full_reply_and_replaces_the_stored_self_entry() {
        let now = crate::clock::mono_now();
        let key = [3; 32];
        let handle = [4; 32];
        let local = [0; 32];
        let own = (local, blob_provider_token(handle, local));
        let publishers = (0..100).map(publisher).collect::<Vec<_>>();
        let mut directory = seeded_directory(5, 1 << 16);
        assert!(directory.put(key, local, [0; 32], now));
        for provider in &publishers {
            assert!(directory.put(key, *provider, [1; 32], now));
        }
        let mut seen = BTreeSet::new();
        for _ in 0..64 {
            let hints = directory.hints(key, now, Some(handle));
            assert_eq!(hints.len(), MAX_PROVIDERS_PER_REPLY);
            assert_eq!(hints[0], own);
            assert!(hints[1..].windows(2).all(|pair| pair[0].0 < pair[1].0));
            assert!(
                hints[1..]
                    .iter()
                    .all(|(provider, token)| *provider != local && *token == [1; 32])
            );
            seen.extend(hints[1..].iter().map(|(provider, _)| *provider));
        }
        assert_eq!(seen, publishers.iter().copied().collect());

        let lone = [5; 32];
        assert!(directory.put(lone, local, [0; 32], now));
        assert_eq!(directory.hints(lone, now, Some(handle)), vec![own]);
        assert_eq!(directory.hints(lone, now, None), vec![(local, [0; 32])]);
    }

    #[test]
    fn expired_exact_key_capacity_is_reclaimed_despite_global_backlog() {
        let now = crate::clock::mono_now();
        let expired_at = now + Duration::from_secs(1);
        let mut directory = ProviderDirectory::with_limits(Duration::from_secs(1), 1024);
        for index in 0_u16..128 {
            let mut key = [0; 32];
            key[..2].copy_from_slice(&index.to_be_bytes());
            assert!(directory.put(key, [1; 32], [2; 32], now));
        }
        let key = [0xFF; 32];
        for byte in 1..=MAX_PROVIDERS_PER_REPLY as u8 {
            assert!(directory.put(key, [byte; 32], [byte; 32], now));
        }

        assert!(directory.put(key, [65; 32], [65; 32], expired_at));
        assert_eq!(directory.get(key, expired_at), vec![([65; 32], [65; 32])]);
    }

    #[test]
    fn one_provider_can_publish_more_than_1024_exact_keys() {
        let now = crate::clock::mono_now();
        let provider = [7; 32];
        let mut directory = ProviderDirectory::default();
        for index in 0_u32..2048 {
            let mut key = [0; 32];
            key[..4].copy_from_slice(&index.to_be_bytes());
            assert!(directory.put(key, provider, [8; 32], now));
        }
        assert_eq!(directory.retained_counts().0, 2048);
    }

    #[test]
    fn fresh_arrival_gets_a_turn_before_the_startup_backlog_drains() {
        let now = crate::clock::mono_now();
        let mut resident = ProviderSet::default();
        for index in 0_u32..4096 {
            let mut key = [0; 32];
            key[..4].copy_from_slice(&index.to_be_bytes());
            resident.leases.replace(&PatchEntry::with_value(&key, key));
        }
        let mut publisher = ProviderPublisher::new(now);
        publisher.install(resident.clone(), now);

        // The only incremental arrival sorts after every startup key. This
        // regression also compiles against the old single-queue scheduler,
        // where both turns consume startup entries and the assertion fails.
        let fresh = [0xFF; 32];
        resident
            .leases
            .replace(&PatchEntry::with_value(&fresh, fresh));
        publisher.install(resident, now);
        for _ in 0..2 {
            assert!(publisher.next(now).is_some());
        }
        assert!(
            !publisher.additions.contains(&fresh),
            "the incremental queue gets a turn within two pending turns"
        );
    }

    #[test]
    fn sustained_incremental_arrivals_do_not_starve_startup_work() {
        let now = crate::clock::mono_now();
        let mut resident = ProviderSet::default();
        for byte in 0..32 {
            resident
                .leases
                .replace(&PatchEntry::with_value(&[byte; 32], [byte; 32]));
        }
        let mut publisher = ProviderPublisher::new(now);
        publisher.install(resident.clone(), now);

        for byte in 128..160 {
            let fresh = [byte; 32];
            resident
                .leases
                .replace(&PatchEntry::with_value(&fresh, fresh));
            publisher.install(resident.clone(), now);
            let first = publisher.next(now).unwrap();
            let second = publisher.next(now).unwrap();
            assert_eq!(first.lane, PublicationLane::Startup);
            assert_eq!(second.lane, PublicationLane::Incremental);
            assert_eq!(second.key, fresh);
        }
        let progress = publisher.progress();
        assert_eq!(progress.resident, 64);
        assert_eq!(progress.startup_pending, 0);
        assert_eq!(progress.incremental_pending, 0);
        assert_eq!(progress.renewal_remaining, 0);
        assert!(!progress.topology_paused);
    }

    #[test]
    fn topology_failure_preserves_startup_and_incremental_pending_lanes() {
        let now = crate::clock::mono_now();
        let old = [0; 32];
        let fresh = [0xFF; 32];
        let mut resident = ProviderSet::default();
        resident.leases.replace(&PatchEntry::with_value(&old, old));
        let mut publisher = ProviderPublisher::new(now);
        publisher.install(resident.clone(), now);
        let startup = publisher.next(now).unwrap();
        resident
            .leases
            .replace(&PatchEntry::with_value(&fresh, fresh));
        publisher.install(resident, now);
        let incremental = publisher.next(now).unwrap();
        assert_eq!(startup.lane, PublicationLane::Startup);
        assert_eq!(incremental.lane, PublicationLane::Incremental);

        for work in [startup, incremental] {
            publisher.complete(work, PublicationResult::NoAuthenticatedRemoteReplica, now);
        }
        let progress = publisher.progress();
        assert_eq!(progress.startup_pending, 1);
        assert_eq!(progress.incremental_pending, 1);
        assert!(progress.topology_paused);
        assert!(publisher.startup.contains(&old));
        assert!(!publisher.startup.contains(&fresh));
        assert!(publisher.additions.contains(&fresh));
        assert!(!publisher.additions.contains(&old));

        // Failed bounded probes retain their lane too, and still alternate
        // when the topology gate next grants a pending turn.
        for expected in [PublicationLane::Startup, PublicationLane::Incremental] {
            let retry_at = publisher.topology_outage.as_ref().unwrap().retry_at;
            let probe = publisher.next(retry_at).unwrap();
            assert_eq!(probe.lane, expected);
            publisher.complete(
                probe,
                PublicationResult::NoAuthenticatedRemoteReplica,
                retry_at,
            );
        }
        assert_eq!(publisher.progress().startup_pending, 1);
        assert_eq!(publisher.progress().incremental_pending, 1);
    }

    #[test]
    fn topology_failed_renewal_returns_as_historical_work() {
        let now = crate::clock::mono_now();
        let fresh = [0xFF; 32];
        let mut publisher = ProviderPublisher::new(now);
        publisher.install(ProviderSet::default(), now);
        let mut resident = ProviderSet::default();
        resident
            .leases
            .replace(&PatchEntry::with_value(&fresh, fresh));
        publisher.install(resident, now);
        let first = publisher.next(now).unwrap();
        assert_eq!(first.lane, PublicationLane::Incremental);
        publisher.complete(first, PublicationResult::Published, now);
        let due = now + PROVIDER_RENEWAL_PERIOD;
        let work = publisher.next(due).unwrap();
        assert_eq!(work.lane, PublicationLane::Startup);
        publisher.complete(work, PublicationResult::NoAuthenticatedRemoteReplica, due);
        assert_eq!(publisher.progress().startup_pending, 1);
        assert_eq!(publisher.progress().incremental_pending, 0);
    }

    #[test]
    fn snapshot_removal_prunes_both_pending_lanes() {
        let now = crate::clock::mono_now();
        let old = [0; 32];
        let fresh = [0xFF; 32];
        let mut resident = ProviderSet::default();
        resident.leases.replace(&PatchEntry::with_value(&old, old));
        let mut publisher = ProviderPublisher::new(now);
        publisher.install(resident.clone(), now);
        resident
            .leases
            .replace(&PatchEntry::with_value(&fresh, fresh));
        publisher.install(resident, now);
        assert_eq!(publisher.progress().startup_pending, 1);
        assert_eq!(publisher.progress().incremental_pending, 1);
        publisher.install(ProviderSet::default(), now);
        assert_eq!(publisher.progress().resident, 0);
        assert_eq!(publisher.progress().startup_pending, 0);
        assert_eq!(publisher.progress().incremental_pending, 0);
        assert!(publisher.next(now).is_none());
    }

    #[test]
    fn due_renewal_is_not_starved_by_sustained_additions() {
        let now = crate::clock::mono_now();
        let old_key = [0; 32];
        let old_token = [1; 32];
        let mut resident = ProviderSet::default();
        resident
            .leases
            .replace(&PatchEntry::with_value(&old_key, old_token));
        let mut publisher = ProviderPublisher::new(now);
        publisher.install(resident.clone(), now);
        assert_eq!(
            publisher.next(now).map(|work| (work.key, work.identity)),
            Some((old_key, old_token))
        );

        // Make the next due call service a new arrival first. The following
        // call must nevertheless advance the already-due renewal traversal.
        publisher.prefer_cycle = false;
        let due = now + PROVIDER_RENEWAL_PERIOD;
        let first_new = [2; 32];
        resident
            .leases
            .replace(&PatchEntry::with_value(&first_new, [3; 32]));
        publisher.install(resident.clone(), due);
        assert_eq!(
            publisher.next(due).map(|work| (work.key, work.identity)),
            Some((first_new, [3; 32]))
        );

        let second_new = [4; 32];
        resident
            .leases
            .replace(&PatchEntry::with_value(&second_new, [5; 32]));
        publisher.install(resident, due);
        assert_eq!(
            publisher.next(due).map(|work| (work.key, work.identity)),
            Some((old_key, old_token))
        );
    }

    #[test]
    fn latest_inventory_preserves_pending_work_without_intermediate_installs() {
        let now = crate::clock::mono_now();
        let inventory = |keys: &[u8]| {
            let mut set = ProviderSet::default();
            for key in keys {
                set.leases
                    .replace(&PatchEntry::with_value(&[*key; 32], [*key; 32]));
            }
            set
        };
        let mut replayed = ProviderPublisher::new(now);
        let mut latest = ProviderPublisher::new(now);
        for publisher in [&mut replayed, &mut latest] {
            publisher.install(inventory(&[1, 2, 3, 4]), now);
            assert_eq!(publisher.next(now).unwrap().key, [1; 32]);
        }
        replayed.install(inventory(&[1, 2, 3, 4, 5]), now);
        replayed.install(inventory(&[1, 2, 3, 4, 5, 6]), now);
        latest.install(inventory(&[1, 2, 3, 4, 5, 6]), now);
        assert_eq!(replayed.resident, latest.resident);
        assert_eq!(replayed.startup, latest.startup);
        assert_eq!(replayed.additions, latest.additions);
        assert_eq!(latest.startup, inventory(&[2, 3, 4]));
        assert_eq!(latest.additions, inventory(&[5, 6]));

        let renewal = latest.next_renewal;
        latest.install(inventory(&[1, 2, 3, 4, 5, 6]), now + Duration::from_secs(1));
        assert_eq!(latest.next_renewal, renewal);
        assert_eq!(latest.startup, replayed.startup);
        assert_eq!(latest.additions, replayed.additions);

        latest.install(inventory(&[3, 4, 5, 6]), now);
        assert_eq!(latest.startup, inventory(&[3, 4]));
        assert_eq!(latest.additions, inventory(&[5, 6]));
        let mut scheduled = BTreeSet::new();
        while let Some(work) = latest.next(now) {
            scheduled.insert(work.key);
        }
        assert_eq!(
            scheduled,
            BTreeSet::from([[3; 32], [4; 32], [5; 32], [6; 32]])
        );
        latest.install(ProviderSet::default(), now);
        assert!(latest.next(now + PROVIDER_RENEWAL_PERIOD).is_none());
        latest.install(inventory(&[7]), now + PROVIDER_RENEWAL_PERIOD);
        assert_eq!(
            latest.next(now + PROVIDER_RENEWAL_PERIOD).unwrap().key,
            [7; 32]
        );
    }

    #[test]
    fn find_node_responder_then_put_unavailable_preserves_the_large_pending_sweep() {
        let now = crate::clock::mono_now();
        let local = [0x11; 32];
        let remote = [0x22; 32];
        let unavailable = PublicationResult::from_put_results(
            local,
            [
                (local, ProviderPutResult::Accepted),
                (remote, ProviderPutResult::Unavailable),
            ],
        );
        assert_eq!(unavailable, PublicationResult::NoAuthenticatedRemoteReplica);
        let key_count = 2049;
        let resident = ProviderObservation::from_blob_handles((0..key_count).map(|index| {
            deterministic_bytes("triblespace.net/isolated-provider-handle/v1", index)
        }))
        .into_set();
        let mut publisher = ProviderPublisher::new(now);
        publisher.install(resident, now);

        // These are the only attempts that can have left before the first
        // no-route outcome closes the global breaker.
        let initial = (0..crate::routing::ALPHA)
            .map(|_| publisher.next(now).expect("initial publication attempt"))
            .collect::<Vec<_>>();
        for (index, work) in initial.into_iter().enumerate() {
            let effect = publisher.complete(work, unavailable, now);
            assert_eq!(effect.topology_outage_started, index == 0);
        }

        assert_eq!(publisher.startup.leases.len(), key_count as u64);
        assert!(publisher.additions.leases.is_empty());
        assert!(publisher.next(now).is_none());

        let retry_at = publisher.topology_outage.as_ref().unwrap().retry_at;
        let probe = publisher.next(retry_at).expect("one bounded retry probe");
        assert!(publisher.next(retry_at).is_none());
        let effect = publisher.complete(probe, unavailable, retry_at);
        assert!(!effect.topology_outage_started);
        assert_eq!(publisher.startup.leases.len(), key_count as u64);
        assert!(publisher.additions.leases.is_empty());
        assert!(publisher.next(retry_at).is_none());
    }

    #[test]
    fn authenticated_peer_appearance_releases_the_complete_pending_sweep() {
        let now = crate::clock::mono_now();
        let local = [0x11; 32];
        let remote = [0x22; 32];
        let unavailable =
            PublicationResult::from_put_results(local, [(remote, ProviderPutResult::Unavailable)]);
        let published =
            PublicationResult::from_put_results(local, [(remote, ProviderPutResult::Accepted)]);
        let key_count = 2049;
        let resident =
            ProviderObservation::from_blob_handles((0..key_count).map(|index| {
                deterministic_bytes("triblespace.net/resumed-provider-handle/v1", index)
            }))
            .into_set();
        let mut publisher = ProviderPublisher::new(now);
        publisher.install(resident, now);

        let first = publisher.next(now).unwrap();
        assert!(
            publisher
                .complete(first, unavailable, now)
                .topology_outage_started
        );
        let retry_at = publisher.topology_outage.as_ref().unwrap().retry_at;
        let probe = publisher.next(retry_at).expect("topology retry probe");
        let effect = publisher.complete(probe, published, retry_at);

        assert!(effect.topology_recovered);
        assert!(publisher.topology_outage.is_none());
        let mut published_count = 1;
        while let Some(work) = publisher.next(retry_at) {
            let effect = publisher.complete(work, published, retry_at);
            assert!(!effect.topology_outage_started);
            published_count += 1;
        }
        assert_eq!(published_count, key_count);
        assert!(publisher.startup.leases.is_empty());
        assert!(publisher.additions.leases.is_empty());
    }

    #[test]
    fn an_authenticated_remote_rejection_waits_for_the_renewal() {
        let now = crate::clock::mono_now();
        let local = [0x11; 32];
        let remote = [0x22; 32];
        let rejected = PublicationResult::from_put_results(
            local,
            [(remote, ProviderPutResult::ExplicitlyRejected)],
        );
        assert_eq!(rejected, PublicationResult::RemoteRejected);
        let key = [0xA5; 32];
        let identity = [0x5A; 32];
        let mut resident = ProviderSet::default();
        resident
            .leases
            .replace(&PatchEntry::with_value(&key, identity));
        let mut publisher = ProviderPublisher::new(now);
        publisher.install(resident, now);

        let work = publisher.next(now).unwrap();
        assert_eq!((work.key, work.identity), (key, identity));
        let effect = publisher.complete(work, rejected, now);
        assert!(!effect.topology_outage_started);
        assert!(publisher.topology_outage.is_none());
        assert_eq!(publisher.next(now + Duration::from_secs(60)), None);
        assert_eq!(
            publisher
                .next(now + PROVIDER_RENEWAL_PERIOD)
                .map(|work| (work.key, work.identity)),
            Some((key, identity))
        );
    }

    #[test]
    fn renewal_cycle_uses_an_eight_hour_anchor() {
        let now = crate::clock::mono_now();
        let mut resident = ProviderSet::default();
        for byte in 1..=4 {
            resident
                .leases
                .replace(&PatchEntry::with_value(&[byte; 32], [byte + 10; 32]));
        }
        let mut publisher = ProviderPublisher::new(now);
        publisher.install(resident, now);
        while publisher.next(now).is_some() {}

        let started = now + PROVIDER_RENEWAL_PERIOD;
        let interval =
            Duration::from_nanos((PROVIDER_RENEWAL_PERIOD.as_nanos() / 4).try_into().unwrap());
        for offset in 0..4 {
            assert!(publisher.next(started + interval * offset).is_some());
        }
        assert!(publisher.cycle.is_none());
        assert_eq!(publisher.next_renewal, started + PROVIDER_RENEWAL_PERIOD);
        assert!(
            publisher.next(started + PROVIDER_RENEWAL_PERIOD).is_some(),
            "the next traversal begins at the prior cycle's anchored deadline"
        );
    }

    #[test]
    fn first_sweep_renews_its_last_key_with_a_full_cycle_of_margin() {
        let now = crate::clock::mono_now();
        let resident = ProviderObservation::from_blob_handles((0_u16..257).map(|index| {
            let mut handle = [0; 32];
            handle[..2].copy_from_slice(&index.to_be_bytes());
            handle
        }))
        .into_set();
        let mut publisher = ProviderPublisher::new(now);
        publisher.install(resident, now);
        while publisher.next(now).is_some() {}

        let mut emitted_at = now + PROVIDER_RENEWAL_PERIOD;
        assert!(publisher.next(emitted_at).is_some());
        while let Some(next_due) = publisher.cycle.as_ref().map(|cycle| cycle.next_due) {
            emitted_at = next_due;
            assert!(publisher.next(emitted_at).is_some());
        }

        assert!(
            emitted_at <= now + (PROVIDER_LEASE_LIFETIME - PROVIDER_RENEWAL_PERIOD),
            "the final initial lease needs one complete renewal-cycle budget before expiry"
        );
    }

    #[test]
    fn expiry_reclamation_is_bounded_and_stale_entries_are_never_returned() {
        let now = crate::clock::mono_now();
        let key = [3; 32];
        let mut directory = ProviderDirectory::with_limits(Duration::from_secs(1), 100);
        for byte in 1..=64 {
            assert!(directory.put(key, [byte; 32], [byte + 1; 32], now));
        }
        let other = [4; 32];
        assert!(directory.put(other, [65; 32], [66; 32], now));

        assert!(directory.get(key, now + Duration::from_secs(1)).is_empty());
        assert_eq!(directory.retained_counts().0, 1);
        assert!(
            directory
                .get(other, now + Duration::from_secs(1))
                .is_empty()
        );
        assert_eq!(directory.retained_counts().0, 0);
    }

    #[test]
    fn prospective_provider_put_batching_preserves_every_placement() {
        let keys = (0..16)
            .map(|index| deterministic_bytes("triblespace.net/provider-scale-key/v1", index));
        let peers = (0..64)
            .map(|index| deterministic_bytes("triblespace.net/provider-scale-peer/v1", index))
            .collect::<Vec<_>>();
        let stats = placement_batch_stats(keys, &peers);

        assert_eq!(stats.entries, 16 * crate::routing::K);
        assert!(stats.frames <= stats.entries);
        assert!(stats.max_entries_per_frame <= 16);
    }

    #[test]
    fn pending_publication_descent_matches_ordered_selection_with_stale_entries() {
        let mut pending = ProviderSet::default();
        let mut resident = ProviderSet::default();
        for index in 0..1024 {
            let key = deterministic_bytes("provider-descent-test-key", index);
            pending
                .leases
                .replace(&PatchEntry::with_value(&key, [0; 32]));
            if index % 3 == 0 {
                resident
                    .leases
                    .replace(&PatchEntry::with_value(&key, [1; 32]));
            }
        }
        let expected: Vec<_> = resident.leases.iter_ordered().copied().collect();
        let actual: Vec<_> = std::iter::from_fn(|| {
            ProviderPublisher::pop_pending(&mut pending, &resident, PublicationLane::Incremental)
        })
        .map(|work| {
            assert_eq!(work.identity, [1; 32]);
            assert_eq!(work.lane, PublicationLane::Incremental);
            work.key
        })
        .collect();
        assert_eq!(actual, expected);
        assert!(pending.leases.is_empty());
    }

    #[test]
    #[ignore = "manual pending-publication selection comparison"]
    fn pending_publication_selection_probe() {
        let count = scale_parameter("TRIBLESPACE_PROVIDER_SCALE_KEYS", 10_000);
        let mut original = ProviderSet::default();
        for index in 0..count {
            let key = deterministic_bytes("provider-descent-test-key", index);
            original.leases.replace(&PatchEntry::with_value(&key, key));
        }
        let expected = original.leases.iter_ordered().copied().collect::<Vec<_>>();
        for direct in [false, true, true, false] {
            let mut pending = original.clone();
            let start = Instant::now();
            for expected_key in &expected {
                let key = if direct {
                    pending
                        .leases
                        .first_infix_range(&[], &[0; 32], &[255; 32])
                        .unwrap()
                } else {
                    *pending.leases.iter_ordered().next().unwrap()
                };
                assert_eq!(&key, expected_key);
                pending.leases.remove(&key);
                black_box(key);
            }
            assert!(pending.leases.is_empty());
            println!(
                "pending_selection direct={direct} keys={count} seconds={:.6}",
                start.elapsed().as_secs_f64()
            );
        }
    }

    /// Deterministic, opt-in scale probe for the provider directory, publisher,
    /// and a prospective bounded PUT-frame grouping. This intentionally stays
    /// beside the private implementation seam instead of becoming public API.
    ///
    /// Run with `cargo test -p triblespace-net --release provider_scale_probe
    /// -- --ignored --nocapture`. `TRIBLESPACE_PROVIDER_SCALE_KEYS` controls
    /// directory/publisher cardinality (default 100,000), while
    /// `TRIBLESPACE_PROVIDER_SCALE_PEERS` controls the synthetic XOR mesh
    /// (default 1,024). At most 256 keys participate in the placement sample.
    #[test]
    #[ignore = "manual deterministic provider scale measurement"]
    fn provider_scale_probe() {
        let key_count = scale_parameter("TRIBLESPACE_PROVIDER_SCALE_KEYS", 100_000);
        let peer_count = scale_parameter("TRIBLESPACE_PROVIDER_SCALE_PEERS", 1_024);
        assert!(key_count > 0);
        assert!(peer_count >= crate::routing::K);

        let entries = (0..key_count)
            .map(|index| {
                (
                    deterministic_bytes("triblespace.net/provider-scale-key/v1", index),
                    deterministic_bytes("triblespace.net/provider-scale-token/v1", index),
                )
            })
            .collect::<Vec<_>>();
        let provider = deterministic_bytes("triblespace.net/provider-scale-provider/v1", 0);
        let now = crate::clock::mono_now();
        let rss_before = linux_rss_bytes();
        let mut directory = ProviderDirectory::new(deterministic_bytes(
            "triblespace.net/provider-scale-directory/v1",
            0,
        ));

        let insert_started = Instant::now();
        for (key, token) in entries.iter().copied() {
            assert!(directory.put(key, provider, token, now));
        }
        let insert_elapsed = insert_started.elapsed();
        let rss_after = linux_rss_bytes();

        let get_started = Instant::now();
        let returned = entries
            .iter()
            .map(|(key, _)| directory.get(*key, now).len())
            .sum::<usize>();
        black_box(returned);
        let get_elapsed = get_started.elapsed();
        assert_eq!(returned, key_count);

        let rss_delta = rss_before
            .zip(rss_after)
            .map(|(before, after)| after.saturating_sub(before));
        println!(
            "provider_directory keys={key_count} insert_seconds={:.6} insert_per_second={:.2} get_seconds={:.6} get_per_second={:.2} linux_rss_delta_bytes={} linux_rss_delta_bytes_per_key={}",
            insert_elapsed.as_secs_f64(),
            key_count as f64 / insert_elapsed.as_secs_f64(),
            get_elapsed.as_secs_f64(),
            key_count as f64 / get_elapsed.as_secs_f64(),
            rss_delta.map_or_else(|| "n/a".to_owned(), |bytes| bytes.to_string()),
            rss_delta.map_or_else(
                || "n/a".to_owned(),
                |bytes| format!("{:.2}", bytes as f64 / key_count as f64),
            ),
        );
        drop(directory);

        let mut resident = ProviderSet::default();
        for (key, identity) in entries.iter().copied() {
            resident
                .leases
                .replace(&PatchEntry::with_value(&key, identity));
        }
        let mut publisher = ProviderPublisher::new(now);
        publisher.install(resident, now);
        while publisher.next(now).is_some() {}

        let renewal_started = Instant::now();
        let mut renewal_now = now + PROVIDER_RENEWAL_PERIOD;
        let mut renewed = 0;
        while renewed < key_count {
            assert!(publisher.next(renewal_now).is_some());
            renewed += 1;
            if renewed < key_count {
                renewal_now = publisher
                    .cycle
                    .as_ref()
                    .expect("the renewal traversal remains active")
                    .next_due;
            }
        }
        let renewal_elapsed = renewal_started.elapsed();
        let required_keys_per_second = key_count as f64 / PROVIDER_RENEWAL_PERIOD.as_secs_f64();
        let required_put_entries_per_second = required_keys_per_second * crate::routing::K as f64;
        println!(
            "provider_scheduler keys={key_count} selection_seconds={:.6} selections_per_second={:.2} required_key_lookups_per_second_8h={required_keys_per_second:.6} required_put_entries_per_second_8h={required_put_entries_per_second:.6}",
            renewal_elapsed.as_secs_f64(),
            key_count as f64 / renewal_elapsed.as_secs_f64(),
        );

        let batch_size = key_count.min(PROVIDER_SCALE_BATCH_LIMIT);
        let peers = (0..peer_count)
            .map(|index| deterministic_bytes("triblespace.net/provider-scale-peer/v1", index))
            .collect::<Vec<_>>();
        let placement_started = Instant::now();
        let stats =
            placement_batch_stats(entries.iter().take(batch_size).map(|(key, _)| *key), &peers);
        let placement_elapsed = placement_started.elapsed();
        let frame_compression = stats.entries as f64 / stats.frames as f64;
        let overlap = 1.0 - stats.frames as f64 / stats.entries as f64;
        println!(
            "provider_put_projection keys={batch_size} peers={peer_count} replicas_per_key={} placement_seconds={:.6} unbatched_frames={} grouped_frames={} frame_compression={frame_compression:.3} target_overlap={overlap:.6} max_entries_per_frame={}",
            crate::routing::K,
            placement_elapsed.as_secs_f64(),
            stats.entries,
            stats.frames,
            stats.max_entries_per_frame,
        );
    }

    #[test]
    fn install_matches_intersect_across_additions_removals_and_same_count_swaps() {
        let now = crate::clock::mono_now();
        let make_set = |range: std::ops::Range<usize>| {
            ProviderObservation::from_blob_handles(
                range.map(|i| deterministic_bytes("triblespace.net/install-parity/v1", i)),
            )
            .into_set()
        };

        let mut publisher = ProviderPublisher::new(now);
        let initial = make_set(0..64);
        publisher.install(initial.clone(), now);

        // Drain 10 startup keys so `startup` is a proper subset of `resident`.
        let mut popped_startup = BTreeSet::new();
        for _ in 0..10 {
            let work = publisher.next(now).expect("startup work");
            assert_eq!(work.lane, PublicationLane::Startup);
            popped_startup.insert(work.key);
        }

        // 1. Pure append-only growth: old ⊆ new, zero removals.
        let mut ref_startup = publisher.startup.leases.clone();
        let mut ref_additions = publisher.additions.leases.clone();
        let grown = make_set(0..80);
        let added = grown.leases.difference(&initial.leases);
        ref_startup = ref_startup.intersect(&grown.leases);
        ref_additions = ref_additions.intersect(&grown.leases);
        ref_additions.union(added);
        publisher.install(grown.clone(), now);
        assert_eq!(publisher.startup.leases, ref_startup);
        assert_eq!(publisher.additions.leases, ref_additions);
        assert_eq!(publisher.progress().incremental_pending, 16);

        // 2. Same-count delete+add swap: `new.len() == old.len()`, yet keys
        // were both removed (0..12) and added (80..92). Must still prune
        // removed keys from both `startup` and `additions`.
        let swapped = make_set(12..92);
        assert_eq!(swapped.leases.len(), grown.leases.len());
        let added = swapped.leases.difference(&grown.leases);
        ref_startup = ref_startup.intersect(&swapped.leases);
        ref_additions = ref_additions.intersect(&swapped.leases);
        ref_additions.union(added);
        publisher.install(swapped.clone(), now);
        assert_eq!(publisher.startup.leases, ref_startup);
        assert_eq!(publisher.additions.leases, ref_additions);

        // 3. Shrink removing keys from both `startup` (12..30) and `additions` (64..70, 80..85).
        let shrunk = ProviderObservation::from_blob_handles(
            (30..64)
                .chain(70..80)
                .chain(85..92)
                .map(|i| deterministic_bytes("triblespace.net/install-parity/v1", i)),
        )
        .into_set();
        let added = shrunk.leases.difference(&swapped.leases);
        ref_startup = ref_startup.intersect(&shrunk.leases);
        ref_additions = ref_additions.intersect(&shrunk.leases);
        ref_additions.union(added);
        publisher.install(shrunk, now);
        assert_eq!(publisher.startup.leases, ref_startup);
        assert_eq!(publisher.additions.leases, ref_additions);
    }

    #[test]
    fn install_append_only_incremental_stays_fast_with_large_startup() {
        let now = crate::clock::mono_now();
        let mut leases = BearerLocatorIndex::new();
        for i in 0..10_000usize {
            let h = deterministic_bytes("triblespace.net/install-scale/v1", i);
            leases.replace(&PatchEntry::with_value(&blob_locator(h), h));
        }
        let mut publisher = ProviderPublisher::new(now);
        publisher.install(ProviderSet { leases: leases.clone() }, now);
        for _ in 0..200 {
            let _ = publisher.next(now).expect("startup work");
        }
        let started = Instant::now();
        for i in 10_000..10_050usize {
            let h = deterministic_bytes("triblespace.net/install-scale/v1", i);
            leases.replace(&PatchEntry::with_value(&blob_locator(h), h));
            publisher.install(ProviderSet { leases: leases.clone() }, now);
        }
        let elapsed = started.elapsed();
        assert_eq!(publisher.progress().resident, 10_050);
        assert_eq!(publisher.progress().startup_pending, 9_800);
        assert_eq!(publisher.progress().incremental_pending, 50);
        // 50 incremental append-only installs over 10k keys should stay well
        // under a second even in unoptimized debug builds.
        assert!(
            elapsed < Duration::from_secs(2),
            "50 append-only installs took {elapsed:?}"
        );
    }

    #[test]
    #[ignore = "manual per-request directory cost at the per-key ceiling"]
    fn stored_ceiling_request_cost_probe() {
        // The defaults build the deepest directory in which one key can still
        // reach the ceiling: 8,000 other keys of 1,000 members each.
        let keys = scale_parameter("TRIBLESPACE_PROVIDER_SCALE_KEYS", 8_000);
        let fanout = scale_parameter("TRIBLESPACE_PROVIDER_SCALE_PEERS", 1_000);
        const ROUNDS: usize = 1_000;
        const SHRINKS: usize = 20;
        let now = crate::clock::mono_now();
        let mut directory = ProviderDirectory::new(deterministic_bytes(
            "triblespace.net/provider-ceiling-directory/v1",
            0,
        ));
        for index in 0..keys {
            let key = deterministic_bytes("triblespace.net/provider-ceiling-key/v1", index);
            for provider in 0..fanout {
                assert!(directory.put(key, publisher(provider), [0; 32], now));
            }
        }
        let key = [3; 32];
        for index in 0..MAX_PROVIDERS_STORED_PER_KEY {
            assert!(directory.put(key, publisher(index), [1; 32], now));
        }
        assert_eq!(directory.stored_cap(), MAX_PROVIDERS_STORED_PER_KEY);

        let started = Instant::now();
        for _ in 0..ROUNDS {
            black_box(directory.get(key, now));
        }
        let get = started.elapsed() / ROUNDS as u32;
        let started = Instant::now();
        for round in 0..ROUNDS {
            assert!(directory.put(key, publisher(round), [2; 32], now));
        }
        let renewal = started.elapsed() / ROUNDS as u32;
        // The request that first meets a share fallen from the ceiling to the
        // floor trims every member above it.
        let mut shrink = Duration::ZERO;
        for _ in 0..SHRINKS {
            directory.limits.memberships = MAX_PROVIDER_MEMBERSHIPS;
            for index in 0..MAX_PROVIDERS_STORED_PER_KEY {
                directory.put(key, publisher(index), [1; 32], now);
            }
            directory.limits.memberships = 0;
            let started = Instant::now();
            black_box(directory.get(key, now));
            shrink += started.elapsed();
            assert_eq!(directory.key_len(key), MAX_PROVIDERS_PER_REPLY);
        }
        let shrink = shrink / SHRINKS as u32;
        let started = Instant::now();
        for _ in 0..ROUNDS {
            black_box(directory.get(key, now));
        }
        let floor_get = started.elapsed() / ROUNDS as u32;
        println!(
            "provider_ceiling memberships={} ceiling_get_micros={:.1} ceiling_renewal_micros={:.1} shrink_get_micros={:.1} floor_get_micros={:.1}",
            directory.retained_counts().0,
            get.as_secs_f64() * 1e6,
            renewal.as_secs_f64() * 1e6,
            shrink.as_secs_f64() * 1e6,
            floor_get.as_secs_f64() * 1e6,
        );
    }
}
