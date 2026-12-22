//! Content-DHT XOR routing adapter over the shared `xor-routing` crate.
//!
//! Both the peer network (`iroh-mesh`) and TribleSpace's content DHT run on
//! the same `xor-routing` mechanics — XOR distance, bounded Kademlia buckets,
//! candidate-vs-verified promotion, failure cooling, cooling fallback, and
//! iterative lookup — while keeping completely separate routing tables, record
//! meanings, lifetimes, and wires (see Knowledge `1769b1b9`).
//!
//! This adapter binds `xor_routing::RoutingTable<Mono>` to TribleSpace's
//! virtualizable monotonic clock ([`crate::clock::mono_now`]).

#[cfg(test)]
use std::collections::{BTreeMap, BTreeSet};

use crate::clock::Mono;
use crate::transport::PeerId;

#[cfg(test)]
pub(crate) use xor_routing::RouteState;
pub(crate) use xor_routing::{ALPHA, K, RoutingKey, distance_cmp};

#[cfg(test)]
const BUCKET_COUNT: usize = std::mem::size_of::<PeerId>() * 8;
#[cfg(test)]
const ROUTING_CAPACITY: usize = BUCKET_COUNT * K;
#[cfg(test)]
const MAX_LOOKUP_QUERIES: usize = ROUTING_CAPACITY;

/// Content-DHT routing table backed by [`xor_routing::RoutingTable`], driven
/// by [`crate::clock::mono_now`].
pub(crate) struct RoutingTable {
    #[cfg(test)]
    local: PeerId,
    inner: xor_routing::RoutingTable<Mono>,
}

impl RoutingTable {
    /// Start empty. Routes come from authenticated connections, from the
    /// identities lookups name, and from the host's pile daemon, never from
    /// a configured list.
    pub(crate) fn new(local: PeerId) -> Self {
        Self {
            #[cfg(test)]
            local,
            inner: xor_routing::RoutingTable::new(local),
        }
    }

    /// A table holding `peers` as candidates.
    #[cfg(test)]
    pub(crate) fn with_candidates<I>(local: PeerId, peers: I) -> Self
    where
        I: IntoIterator<Item = PeerId>,
    {
        Self {
            local,
            inner: xor_routing::RoutingTable::with_candidates(
                local,
                peers,
                crate::clock::mono_now(),
            ),
        }
    }

    /// Remember an unverified identity without demoting an already verified
    /// route. Cooling learned routes are not admitted. Returns whether the
    /// identity survived admission and the positive-route bucket bound.
    pub(crate) fn note_candidate(&mut self, peer: PeerId) -> bool {
        self.inner.note_candidate(peer, crate::clock::mono_now())
    }

    /// Promote a peer only after the caller observed a direct authenticated
    /// response. Returns whether the identity survived the bucket bound.
    pub(crate) fn promote_authenticated(&mut self, peer: PeerId) -> bool {
        self.inner.promote_authenticated(peer)
    }

    #[cfg(test)]
    fn query_eligible(&self, peer: PeerId, now: Mono) -> bool {
        self.inner.query_eligible(peer, now)
    }

    #[cfg(test)]
    fn note_failure(&mut self, peer: PeerId, now: Mono, connected: bool) {
        self.inner.note_failure(peer, now, connected);
    }

    #[cfg(test)]
    fn all(&self) -> Vec<PeerId> {
        self.closest(self.local, ROUTING_CAPACITY)
    }

    #[cfg(test)]
    pub(crate) fn state(&self, peer: PeerId) -> Option<RouteState> {
        self.inner.state(peer)
    }

    #[cfg(test)]
    /// Number of unique eligible identities.
    pub(crate) fn len(&self) -> usize {
        self.inner.len(crate::clock::mono_now())
    }

    #[cfg(test)]
    pub(crate) fn learned_len(&self) -> usize {
        self.inner.learned_len()
    }

    /// Return at most `limit` known identities ordered by XOR distance from
    /// `target`. Candidate status does not affect distance order.
    pub(crate) fn closest(&self, target: RoutingKey, limit: usize) -> Vec<PeerId> {
        self.inner.closest(target, limit, crate::clock::mono_now())
    }

    /// Like [`Self::closest`], but excludes identities that have never
    /// answered this process directly.
    pub(crate) fn closest_verified(&self, target: RoutingKey, limit: usize) -> Vec<PeerId> {
        self.inner
            .closest_verified(target, limit, crate::clock::mono_now())
    }

    /// Up to `limit` retained routes nearest `target` that are cooling but
    /// whose peer `connected` still vouches for, each at most once per
    /// fallback interval.
    pub(crate) fn cooling_fallback(
        &mut self,
        target: RoutingKey,
        limit: usize,
        now: Mono,
        connected: impl Fn(PeerId) -> bool,
    ) -> Vec<PeerId> {
        self.inner.cooling_fallback(target, limit, now, connected)
    }
}

/// Synchronous control plane for one iterative XOR lookup, backed by
/// [`xor_routing::IterativeLookup`] and [`crate::clock::mono_now`].
pub(crate) struct IterativeLookup {
    inner: xor_routing::IterativeLookup,
}

impl IterativeLookup {
    pub(crate) fn new<I>(local: PeerId, target: RoutingKey, seeds: I) -> Self
    where
        I: IntoIterator<Item = PeerId>,
    {
        Self {
            inner: xor_routing::IterativeLookup::new(local, target, seeds),
        }
    }

    #[cfg(test)]
    fn add_seeds<I>(&mut self, seeds: I)
    where
        I: IntoIterator<Item = PeerId>,
    {
        self.inner.add_seeds(seeds);
    }

    /// Mark and return the next closest batch, never exceeding [`ALPHA`]
    /// concurrent requests.
    pub(crate) fn next_batch(&mut self) -> Vec<PeerId> {
        self.inner.next_batch()
    }

    /// Mark and return only requests that fit the caller's available slots,
    /// the remaining [`ALPHA`] capacity, and the lookup's query budget.
    pub(crate) fn next_batch_up_to(&mut self, available: usize) -> Vec<PeerId> {
        self.inner.next_batch_up_to(available)
    }

    /// Accept the bounded routes of a FIND_VALUE reply from a peer in the
    /// current batch.
    pub(crate) fn record_authenticated_response<I>(
        &mut self,
        peer: PeerId,
        candidates: I,
        routes: &mut RoutingTable,
    ) -> bool
    where
        I: IntoIterator<Item = PeerId>,
    {
        self.inner.record_authenticated_response(
            peer,
            candidates,
            &mut routes.inner,
            crate::clock::mono_now(),
        )
    }

    /// Complete one in-flight request as failed, remove its stale route
    /// unless the caller still holds a connection to the peer, and retain
    /// bounded local failure evidence across subsequent referrals.
    pub(crate) fn record_failure(
        &mut self,
        peer: PeerId,
        routes: &mut RoutingTable,
        connected: bool,
    ) -> bool {
        self.inner
            .record_failure(peer, &mut routes.inner, connected, crate::clock::mono_now())
    }

    /// Fail issued requests still pending when the routing deadline expires.
    pub(crate) fn record_timeouts(
        &mut self,
        routes: &mut RoutingTable,
        connected: impl Fn(PeerId) -> bool,
    ) -> usize {
        self.inner
            .record_timeouts(&mut routes.inner, connected, crate::clock::mono_now())
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.inner.is_finished()
    }

    /// The at-most-K peers closest to the target that answered this lookup
    /// directly and authenticated successfully.
    pub(crate) fn closest_authenticated_responders(&self) -> &[PeerId] {
        self.inner.closest_authenticated_responders()
    }
}

#[cfg(test)]
mod warm_start;

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u16) -> PeerId {
        let mut bytes = [0u8; 32];
        bytes[30..].copy_from_slice(&n.to_be_bytes());
        bytes
    }

    #[test]
    fn content_routing_adapter_uses_shared_xor_routing_and_mono_clock() {
        let local = id(0);
        let target = id(5);
        let a = id(1);
        let b = id(4);
        let c = id(6);

        let mut routes = RoutingTable::with_candidates(local, [a]);
        assert_eq!(routes.state(a), Some(RouteState::Candidate));
        assert_eq!(routes.len(), 1);
        assert_eq!(routes.learned_len(), 1);

        let mut lookup = IterativeLookup::new(local, target, [a]);
        assert_eq!(lookup.next_batch(), vec![a]);
        assert!(lookup.record_authenticated_response(a, [b, c], &mut routes));
        assert_eq!(routes.state(a), Some(RouteState::Verified));
        assert_eq!(routes.state(b), Some(RouteState::Candidate));
        assert_eq!(routes.state(c), Some(RouteState::Candidate));

        let second = lookup.next_batch();
        assert_eq!(second.len(), 2);
        assert!(lookup.record_authenticated_response(b, [], &mut routes));
        assert!(lookup.record_failure(c, &mut routes, true));
        assert!(lookup.is_finished());

        // Cooling connected route `c` stays retained for cooling_fallback but
        // excluded from ordinary closest() until cooldown lapses.
        assert_eq!(routes.state(c), Some(RouteState::Candidate));
        assert!(!routes.closest(target, K).contains(&c));
        let now = crate::clock::mono_now();
        assert_eq!(routes.cooling_fallback(target, K, now, |p| p == c), vec![c]);
        assert!(routes.cooling_fallback(target, K, now, |p| p == c).is_empty());
        assert_eq!(lookup.closest_authenticated_responders(), &[b, a]);
    }
}
