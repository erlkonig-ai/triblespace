//! The exchange scheduler: when each selected collection's trees are
//! exchanged (design: walk streams).
//!
//! Each selected collection has one [`WakeSchedule`]. When it fires, this
//! side opens an exchange of C's two records trees with each neighbour it
//! sends C to or receives C from, and of its references tree with each of
//! those with which it replicates C in full;
//! an exchange already running with a neighbour for a tree is skipped, not
//! queued, and one the neighbour opened at the same time takes its place
//! ([`crate::walk`]). A changed record root or held set and a changed
//! exchange-capable peering also request an immediate opportunity.
//! Outstanding observations coalesce into one offer of current state.
//! A records delta being received defers the merged records offer until
//! landing. The periodic schedule remains a repair opportunity.
//!
//! Grants are not the schedule's. They are no part of C's root, and grant
//! walks are opened by grant gossip ([`crate::grants`]) where two hosts'
//! listed roots differ; one received here defers nothing.
//!
//! When an exchange is confirmed, the walks task compares the tree with the
//! one agreed and exchanges again at once if they differ
//! ([`crate::walk::Walks::ended`]); an exchange that ends any other way
//! waits for the timer, so retries with a neighbour that cannot land it are
//! paced like any exchange. The scheduler does not see exchanges end.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use triblespace_core::collection::CollectionHandle;

use crate::clock::Mono;
use crate::collection_activation::record_root;
use crate::connection::Link;
use crate::host::StoreSnapshot;
use crate::patch_repair::PatchSummary;
use crate::protocol::RawHash;
use crate::transport::PeerId;
use crate::wake_schedule::WakeSchedule;
use crate::walk::{Event, WalkKind};

/// An exchange to open: with a peer, of one tree of a collection.
pub(crate) type Start = (PeerId, CollectionHandle, WalkKind);

struct Neighbour {
    /// The connection the peering is on; the newer of two wins while a
    /// tie-break settles.
    link: u64,
    /// This side sends the collection to the neighbour.
    sends: bool,
    /// This side receives the collection from the neighbour.
    receives: bool,
    /// Both sides replicate the collection in full.
    full: bool,
}

impl Neighbour {
    /// Whether the collection flows either way: an exchange is opened.
    fn exchanges(&self) -> bool {
        self.sends || self.receives
    }
}

struct Scheduled {
    root: (RawHash, Option<PatchSummary>),
    immediate: Option<Mono>,
    schedule: WakeSchedule,
    neighbours: HashMap<PeerId, Neighbour>,
    /// Deltas of the records trees being received.
    receiving: usize,
    /// The root changed while one was: the merged root goes out once they
    /// end.
    merged: bool,
}

/// The exchange schedules of every selected collection of one node.
pub(crate) struct Schedules {
    collections: HashMap<RawHash, Scheduled>,
    immediate: bool,
}

impl Default for Schedules {
    fn default() -> Self {
        Self {
            collections: HashMap::new(),
            immediate: std::env::var_os("FIELDWORK_TIMED").is_none(),
        }
    }
}

/// The selected collections of `snapshot` and their record roots.
pub(crate) fn roots<R>(
    snapshot: &StoreSnapshot<R>,
) -> impl Iterator<Item = (CollectionHandle, (RawHash, Option<PatchSummary>))> {
    snapshot.active().filter_map(|collection| {
        let selected = snapshot.selected(collection)?;
        Some((
            collection,
            (
                record_root(collection, selected.repair().records().summaries()),
                selected.held_known().then(|| crate::walk::summary(WalkKind::References, selected.repair())),
            ),
        ))
    })
}

impl Schedules {
    /// Follow the selected collections and their roots: start and stop
    /// scheduling collections, and reset the timer of one whose root
    /// changed while no delta of it is being received.
    pub(crate) fn observe(
        &mut self,
        selected: impl IntoIterator<Item = (CollectionHandle, (RawHash, Option<PatchSummary>))>,
        now: Mono,
    ) {
        let selected = selected
            .into_iter()
            .map(|(collection, root)| (collection.raw, root))
            .collect::<HashMap<_, _>>();
        self.collections.retain(|raw, _| selected.contains_key(raw));
        for (raw, root) in selected {
            match self.collections.entry(raw) {
                Entry::Vacant(entry) => {
                    entry.insert(Scheduled {
                        root,
                        immediate: None,
                        schedule: WakeSchedule::new(now, rand::random()),
                        neighbours: HashMap::new(),
                        receiving: 0,
                        merged: false,
                    });
                }
                Entry::Occupied(mut entry) => {
                    let scheduled = entry.get_mut();
                    if scheduled.root.0 != root.0 {
                        if scheduled.receiving == 0 {
                            scheduled.schedule.local_changed(now, rand::random());
                            if self.immediate {
                                scheduled.immediate.get_or_insert(now);
                                eprintln!("sync-change root records");
                            }
                        } else {
                            scheduled.merged = true;
                        }
                    }
                    if self.immediate && scheduled.root.1 != root.1 && root.1.is_some() {
                        scheduled.immediate.get_or_insert(now);
                        eprintln!("sync-change root references");
                    }
                    scheduled.root = root;
                }
            }
        }
    }

    /// Follow the peerings: each with its collection and its connection,
    /// whether this side sends on it, whether it receives on it, and whether
    /// both sides replicate the collection in full. A neighbour this side
    /// starts exchanging with is exchanged with within two minimum
    /// intervals.
    pub(crate) fn neighbours<'a>(
        &mut self,
        peerings: impl IntoIterator<Item = (CollectionHandle, &'a Link, bool, bool, bool)>,
        now: Mono,
    ) {
        let mut current = HashMap::<RawHash, HashMap<PeerId, Neighbour>>::new();
        for (collection, link, sends, receives, full) in peerings {
            let peers = current.entry(collection.raw).or_default();
            if peers
                .get(&link.peer())
                .is_none_or(|kept| kept.link < link.id())
            {
                peers.insert(
                    link.peer(),
                    Neighbour {
                        link: link.id(),
                        sends,
                        receives,
                        full,
                    },
                );
            }
        }
        for (raw, scheduled) in &mut self.collections {
            let peers = current.remove(raw).unwrap_or_default();
            scheduled
                .neighbours
                .retain(|peer, _| peers.contains_key(peer));
            for (peer, neighbour) in peers {
                let joined = neighbour.exchanges() && scheduled.neighbours.get(&peer).is_none_or(|old|
                    !old.exchanges() || self.immediate && (old.link != neighbour.link ||
                    old.sends != neighbour.sends || old.receives != neighbour.receives || old.full != neighbour.full));
                if joined {
                    scheduled.schedule.neighbour_joined(now, rand::random());
                    if self.immediate {
                        scheduled.immediate.get_or_insert(now);
                        eprintln!("sync-change peering");
                    }
                }
                scheduled.neighbours.insert(peer, neighbour);
            }
        }
    }

    /// A delta of a tree is being received here, or its exchange ended. A
    /// root that changes while one of C's records trees is received resets
    /// nothing; once the last of them ends, having landed, the change resets
    /// C's timer once. Held blobs and grants count for nothing.
    pub(crate) fn event(&mut self, event: Event, now: Mono) {
        let (collection, kind, landed) = match event {
            Event::Receiving { collection, kind } => (collection, kind, None),
            Event::Received {
                collection,
                kind,
                landed,
            } => (collection, kind, Some(landed)),
        };
        if !matches!(kind, WalkKind::Commit | WalkKind::Derive) {
            return;
        }
        let Some(scheduled) = self.collections.get_mut(&collection.raw) else {
            return;
        };
        match landed {
            None => scheduled.receiving += 1,
            Some(landed) => {
                scheduled.receiving = scheduled.receiving.saturating_sub(1);
                if scheduled.receiving == 0 && std::mem::take(&mut scheduled.merged) && landed {
                    scheduled.schedule.local_changed(now, rand::random());
                    if self.immediate {
                        scheduled.immediate.get_or_insert(now);
                        eprintln!("sync-change root merged");
                    }
                }
            }
        }
    }

    /// When [`Self::poll`] next has work.
    pub(crate) fn deadline(&self) -> Option<Mono> {
        self.collections
            .values()
            .map(|scheduled| scheduled.immediate.map_or(scheduled.schedule.deadline(), |at|
                at.min(scheduled.schedule.deadline())))
            .min()
    }

    /// The exchanges to open: of each collection whose opportunity is due,
    /// its records trees with every neighbour this side sends to or receives
    /// from, and its references tree with those it replicates in full with.
    pub(crate) fn poll(&mut self, now: Mono) -> Vec<Start> {
        let mut starts = Vec::new();
        for (raw, scheduled) in &mut self.collections {
            let periodic = scheduled.schedule.deadline() <= now && scheduled.schedule.poll(now, rand::random());
            let immediate = scheduled.immediate.is_some_and(|at| at <= now);
            if immediate {
                scheduled.immediate = None;
                eprintln!("sync-change dispatch immediate");
            } else if periodic {
                eprintln!("sync-change dispatch periodic");
            }
            if !immediate && !periodic {
                continue;
            }
            let collection = CollectionHandle::new(*raw);
            for (peer, neighbour) in &scheduled.neighbours {
                if !neighbour.exchanges() {
                    continue;
                }
                starts.push((*peer, collection, WalkKind::Commit));
                starts.push((*peer, collection, WalkKind::Derive));
                if neighbour.full {
                    starts.push((*peer, collection, WalkKind::References));
                }
            }
        }
        starts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;

    const STEP: Duration = Duration::from_millis(100);
    const A: PeerId = [0xA; 32];
    const B: PeerId = [0xB; 32];

    fn collection(byte: u8) -> CollectionHandle {
        CollectionHandle::new([byte; 32])
    }

    fn root(number: u32) -> (RawHash, Option<PatchSummary>) {
        let mut root = [0; 32];
        root[..4].copy_from_slice(&number.to_be_bytes());
        (root, None)
    }

    fn link(id: u64, peer: PeerId) -> Link {
        Link::detached(id, peer).0
    }

    /// Poll `node` every step for `by`; the exchanges opened, in order.
    fn advance(node: &mut Schedules, now: &mut Mono, by: Duration) -> Vec<Start> {
        let until = *now + by;
        let mut starts = Vec::new();
        while *now < until {
            *now = *now + STEP;
            starts.extend(node.poll(*now));
        }
        starts
    }

    fn to(starts: &[Start], peer: PeerId) -> Vec<(CollectionHandle, WalkKind)> {
        starts
            .iter()
            .filter(|(to, _, _)| *to == peer)
            .map(|(_, collection, kind)| (*collection, *kind))
            .collect()
    }

    /// A timer's opportunity exchanges the two record trees with every
    /// neighbour this side sends to or receives from, and the references
    /// tree only with one it replicates the collection in full with. Grants
    /// are not the schedule's: no authorization tree is exchanged. A
    /// neighbour the collection flows neither way with gets nothing.
    #[test]
    fn an_opportunity_exchanges_the_record_trees_with_each_neighbour_and_held_blobs_with_a_full_one() {
        let c = collection(1);
        let mut now = crate::clock::mono_now();
        let mut node = Schedules::default();
        node.observe([(c, root(1))], now);
        let (a, b) = (link(1, A), link(2, B));
        node.neighbours(
            [(c, &a, true, true, true), (c, &b, false, false, true)],
            now,
        );
        let starts = advance(&mut node, &mut now, Duration::from_secs(2));
        assert_eq!(
            to(&starts, A),
            [
                (c, WalkKind::Commit),
                (c, WalkKind::Derive),
                (c, WalkKind::References)
            ]
        );
        assert!(to(&starts, B).is_empty());

        // B starts receiving on demand: records only, within two minimum
        // intervals, at one or both of their opportunities.
        node.neighbours(
            [(c, &a, true, true, true), (c, &b, false, true, false)],
            now,
        );
        let starts = advance(&mut node, &mut now, Duration::from_secs(4));
        let to_b = to(&starts, B);
        assert!(!to_b.is_empty() && to_b.len() <= 4, "{to_b:?}");
        for pair in to_b.chunks(2) {
            assert_eq!(pair, [(c, WalkKind::Commit), (c, WalkKind::Derive)]);
        }
        assert_eq!(to(&starts, A).len() / 3, to_b.len() / 2);
    }

    #[test]
    fn a_busy_collection_exchanges_every_two_seconds_beside_a_quiet_one() {
        let (busy, quiet) = (collection(3), collection(4));
        let start = crate::clock::mono_now();
        let mut node = Schedules::default();
        node.observe([(busy, root(0)), (quiet, root(0))], start);
        let peer = link(1, A);
        node.neighbours(
            [
                (busy, &peer, true, true, false),
                (quiet, &peer, true, true, false),
            ],
            start,
        );
        let mut opened = HashMap::<CollectionHandle, Vec<Duration>>::new();
        let mut now = start;
        for step in 1..=2_400_u32 {
            now = now + STEP;
            for (_, collection, kind) in node.poll(now) {
                if kind == WalkKind::Commit {
                    opened
                        .entry(collection)
                        .or_default()
                        .push(now.duration_since(start));
                }
            }
            // A local append to the busy collection every second.
            if step % 10 == 0 {
                node.observe([(busy, root(step)), (quiet, root(0))], now);
            }
        }
        let gaps = |collection| {
            opened[&collection]
                .windows(2)
                .map(|pair| pair[1] - pair[0])
                .collect::<Vec<_>>()
        };
        let busy_gaps = gaps(busy);
        assert!(busy_gaps.len() >= 100, "{busy_gaps:?}");
        assert!(
            busy_gaps
                .iter()
                .all(|gap| *gap <= Duration::from_millis(3_100)),
            "{busy_gaps:?}"
        );
        // Intervals of 2, 4, 8, 16, 32 and then 60 seconds.
        let quiet_gaps = gaps(quiet);
        assert!((6..=8).contains(&quiet_gaps.len()), "{quiet_gaps:?}");
        assert!(
            quiet_gaps[quiet_gaps.len() - 2..]
                .iter()
                .all(|gap| *gap >= Duration::from_secs(30)),
            "{quiet_gaps:?}"
        );
    }

    /// A delta from A lands here for fifty seconds without resetting the
    /// timer: B gets at most the exchange already due. Landing resets it
    /// once, and B gets the merged root.
    #[test]
    fn after_a_long_receive_lands_other_neighbours_get_one_exchange() {
        let c = collection(5);
        let mut now = crate::clock::mono_now();
        let mut node = Schedules::default();
        node.observe([(c, root(0))], now);
        let b = link(2, B);
        node.neighbours([(c, &b, true, false, false)], now);
        // Quiet long enough to reach sixty-second intervals.
        advance(&mut node, &mut now, Duration::from_secs(200));

        node.event(
            Event::Receiving {
                collection: c,
                kind: WalkKind::Commit,
            },
            now,
        );
        let mut during = Vec::new();
        for landed in 1..=50 {
            during.extend(advance(&mut node, &mut now, Duration::from_secs(1)));
            node.observe([(c, root(landed))], now);
        }
        assert!(during.len() <= 3, "{during:?}");

        node.event(
            Event::Received {
                collection: c,
                kind: WalkKind::Commit,
                landed: true,
            },
            now,
        );
        let starts = advance(&mut node, &mut now, Duration::from_secs(2));
        assert_eq!(to(&starts, B), [(c, WalkKind::Commit), (c, WalkKind::Derive)]);
        // Twelve seconds on, the interval has doubled past the minimum, so
        // a reset would move the deadline. A receive during which the root
        // did not change resets nothing, landed or not, a references receive
        // never counts, and a change during a receive that fails waits for
        // the next opportunity.
        advance(&mut node, &mut now, Duration::from_secs(12));
        for (kind, landed, changed) in [
            (WalkKind::Commit, false, false),
            (WalkKind::Commit, true, false),
            (WalkKind::References, true, false),
            (WalkKind::Commit, false, true),
        ] {
            let deadline = node.deadline();
            node.event(
                Event::Receiving {
                    collection: c,
                    kind,
                },
                now,
            );
            if changed {
                node.observe([(c, root(100 + u32::from(landed)))], now);
            }
            node.event(
                Event::Received {
                    collection: c,
                    kind,
                    landed,
                },
                now,
            );
            assert_eq!(node.deadline(), deadline, "{kind:?} {landed} {changed}");
        }
        // A change during a receive that lands resets once it ends, even
        // when another receive is still running.
        let deadline = node.deadline();
        for kind in [WalkKind::Commit, WalkKind::Derive] {
            node.event(
                Event::Receiving {
                    collection: c,
                    kind,
                },
                now,
            );
        }
        node.observe([(c, root(200))], now);
        node.event(
            Event::Received {
                collection: c,
                kind: WalkKind::Derive,
                landed: true,
            },
            now,
        );
        assert_eq!(node.deadline(), deadline);
        node.event(
            Event::Received {
                collection: c,
                kind: WalkKind::Commit,
                landed: true,
            },
            now,
        );
        assert!(node.deadline() <= Some(now + Duration::from_secs(2)));
    }

    /// Grants are not the schedule's: a grant walk received here defers no
    /// change of the record root, which resets the timer at once.
    #[test]
    fn a_grant_walk_received_here_defers_no_record_change() {
        let c = collection(8);
        let mut now = crate::clock::mono_now();
        let mut node = Schedules::default();
        node.observe([(c, root(0))], now);
        let b = link(2, B);
        node.neighbours([(c, &b, true, false, false)], now);
        // Quiet long enough to reach sixty-second intervals.
        advance(&mut node, &mut now, Duration::from_secs(200));
        node.event(
            Event::Receiving {
                collection: c,
                kind: WalkKind::Authorization,
            },
            now,
        );
        node.observe([(c, root(1))], now);
        assert!(
            node.deadline() <= Some(now + Duration::from_secs(2)),
            "a record change during a grant walk resets the timer"
        );
    }

    /// An unselected collection is scheduled no more, and a selected one
    /// starts within its first interval.
    #[test]
    fn selection_starts_and_stops_a_schedule() {
        let (c, d) = (collection(6), collection(7));
        let mut now = crate::clock::mono_now();
        let mut node = Schedules::default();
        node.observe([(c, root(0))], now);
        let a = link(1, A);
        node.neighbours(
            [(c, &a, true, true, false), (d, &a, true, true, false)],
            now,
        );
        assert!(node.deadline().is_some());
        let starts = advance(&mut node, &mut now, Duration::from_secs(2));
        assert_eq!(to(&starts, A).len(), 2);
        assert!(starts.iter().all(|(_, collection, _)| *collection == c));

        node.observe([(d, root(0))], now);
        node.neighbours(
            [(c, &a, true, true, false), (d, &a, true, true, false)],
            now,
        );
        let starts = advance(&mut node, &mut now, Duration::from_secs(2));
        assert!(starts.iter().all(|(_, collection, _)| *collection == d));
        node.observe([], now);
        assert_eq!(node.deadline(), None);
        assert!(advance(&mut node, &mut now, Duration::from_secs(60)).is_empty());
    }
}
