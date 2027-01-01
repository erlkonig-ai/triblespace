//! The exchange scheduler: when each selected collection's trees are
//! exchanged (design: walk streams).
//!
//! A tree that changed is exchanged at once. Each selected collection keeps
//! the summary of each tree it exchanges (its COMMIT, DERIVE and keyed
//! records, and its references where the held set is known), and a tree
//! whose summary moved opens an exchange of that tree, and only that tree,
//! with each neighbour it flows to: the records trees with every neighbour
//! this side sends C to or receives C from, the references tree with those
//! it replicates C with in full. A neighbour this side starts exchanging
//! with is exchanged with at once, every tree, and its repair is expedited.
//!
//! An exchange already running with a neighbour for a tree is skipped, not
//! queued, and one the neighbour opened at the same time takes its place
//! ([`crate::walk`]); when an exchange is confirmed, the walks task compares
//! the tree with the one agreed and exchanges again at once if it moved
//! ([`crate::walk::Walks::ended`]). A change is offered rather than
//! opened: a neighbour that confirmed holding exactly the changed tree is
//! skipped ([`crate::walk::Walks::holds`]), so the change a receive just
//! brought here does not echo back to the neighbour it came from, while a
//! repair always opens. So a stream of changes is carried by at
//! most one running exchange per neighbour and tree and one successor: the
//! exchange's own duration is the batching window, and nothing here
//! counts or paces changes.
//!
//! A records tree that changes while one of C's records deltas is being
//! received here is that delta landing: it opens nothing while the receive
//! runs, and once the last receive ends, having landed, the trees that
//! changed meanwhile go out once, to every neighbour (D4). A receive that
//! lands without changing a tree, the common case of an unchanged tree
//! exchanged again, opens nothing: otherwise two neighbours would exchange
//! forever. Nothing that did not change is exchanged at once, so an idle
//! collection opens nothing but its timer's repairs.
//!
//! Beside that, each collection has one [`WakeSchedule`], the periodic
//! repair: when it fires, every tree is exchanged with every neighbour. A
//! local change of a records tree resets it to its shortest interval, so an
//! exchange that fails gets a repair within about two seconds; an exchange
//! that fails is otherwise tried again only at the next change of its
//! tree, never in a loop, since the scheduler does not see exchanges end.
//!
//! Grants are not the schedule's. They are no part of C's trees, and grant
//! walks are opened by grant gossip ([`crate::grants`]) where two hosts'
//! listed roots differ; one received here defers nothing.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use triblespace_core::collection::CollectionHandle;

use crate::clock::Mono;
use crate::connection::Link;
use crate::host::StoreSnapshot;
use crate::patch_repair::PatchSummary;
use crate::transport::PeerId;
use crate::wake_schedule::WakeSchedule;
use crate::walk::{Event, WalkKind};

/// An exchange to open: with a peer, of one tree of a collection, and why.
pub(crate) type Start = (PeerId, CollectionHandle, WalkKind, Why);

/// Why an exchange is opened, which says what the walks task may skip.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Why {
    /// A repair, or a neighbour that joined: opened whatever it last
    /// confirmed ([`crate::walk::WalksHandle::open`]).
    Repair,
    /// The tree changed: offered, and skipped for a neighbour that already
    /// confirmed holding exactly it ([`crate::walk::WalksHandle::offer`]).
    Change,
}

/// The trees a collection exchanges, in the order an opportunity opens them.
const TREES: [WalkKind; 4] = [
    WalkKind::Commit,
    WalkKind::Derive,
    // Keyed claims at the same opportunities, held or not: an empty keyed
    // tree received is the evidence that the peer has no claim to deliver.
    WalkKind::KeyedFoundation,
    WalkKind::References,
];

/// A set of [`TREES`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Kinds(u8);

impl Kinds {
    const ALL: Self = Self(0b1111);

    fn bit(kind: WalkKind) -> u8 {
        match kind {
            WalkKind::Commit => 1,
            WalkKind::Derive => 2,
            WalkKind::KeyedFoundation => 4,
            WalkKind::References => 8,
            WalkKind::Authorization => 0,
        }
    }

    fn insert(&mut self, kind: WalkKind) {
        self.0 |= Self::bit(kind);
    }

    fn contains(self, kind: WalkKind) -> bool {
        self.0 & Self::bit(kind) != 0
    }

    fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// The summary of each tree one collection exchanges, from one serving
/// snapshot: what a change is seen by.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Trees {
    pub(crate) commit: PatchSummary,
    pub(crate) derive: PatchSummary,
    pub(crate) keyed: PatchSummary,
    /// `None` while the held set is unknown: the references tree is not
    /// exchanged, so it has nothing to change.
    pub(crate) references: Option<PatchSummary>,
}

impl Trees {
    /// The trees whose summary differs from `previous`. A references tree
    /// that becomes unknown changed nothing that could be exchanged.
    fn changed(&self, previous: &Self) -> Kinds {
        let mut changed = Kinds::default();
        if self.commit != previous.commit {
            changed.insert(WalkKind::Commit);
        }
        if self.derive != previous.derive {
            changed.insert(WalkKind::Derive);
        }
        if self.keyed != previous.keyed {
            changed.insert(WalkKind::KeyedFoundation);
        }
        if self.references.is_some() && self.references != previous.references {
            changed.insert(WalkKind::References);
        }
        changed
    }
}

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
    /// It started exchanging and has not been offered every tree yet.
    joined: bool,
}

impl Neighbour {
    /// Whether the collection flows either way: an exchange is opened.
    fn exchanges(&self) -> bool {
        self.sends || self.receives
    }

    /// Whether `kind` is exchanged with this neighbour at all.
    fn takes(&self, kind: WalkKind) -> bool {
        self.exchanges() && (kind != WalkKind::References || self.full)
    }
}

struct Scheduled {
    trees: Trees,
    schedule: WakeSchedule,
    neighbours: HashMap<PeerId, Neighbour>,
    /// Deltas of the records trees being received.
    receiving: usize,
    /// The records trees that changed while one was: they go out once the
    /// receives end, having landed.
    merged: Kinds,
    /// The trees that changed: exchanged at the next poll.
    changed: Kinds,
    /// Since when a change or a joined neighbour waits for a poll.
    due: Option<Mono>,
}

impl Scheduled {
    fn request(&mut self, now: Mono) {
        self.due.get_or_insert(now);
    }
}

/// The exchange schedules of every selected collection of one node.
#[derive(Default)]
pub(crate) struct Schedules {
    collections: HashMap<[u8; 32], Scheduled>,
}

/// The selected collections of `snapshot` and the summaries of their trees.
pub(crate) fn trees<R>(
    snapshot: &StoreSnapshot<R>,
) -> impl Iterator<Item = (CollectionHandle, Trees)> {
    snapshot.active().filter_map(|collection| {
        let selected = snapshot.selected(collection)?;
        let repair = selected.repair();
        Some((
            collection,
            Trees {
                commit: crate::walk::summary(WalkKind::Commit, repair),
                derive: crate::walk::summary(WalkKind::Derive, repair),
                keyed: crate::walk::summary(WalkKind::KeyedFoundation, repair),
                references: selected
                    .held_known()
                    .then(|| crate::walk::summary(WalkKind::References, repair)),
            },
        ))
    })
}

impl Schedules {
    /// Follow the selected collections and their trees: start and stop
    /// scheduling collections, and exchange at once a tree that changed,
    /// unless it is a records tree changing while a delta of it is being
    /// received.
    pub(crate) fn observe(
        &mut self,
        selected: impl IntoIterator<Item = (CollectionHandle, Trees)>,
        now: Mono,
    ) {
        let selected = selected
            .into_iter()
            .map(|(collection, trees)| (collection.raw, trees))
            .collect::<HashMap<_, _>>();
        self.collections.retain(|raw, _| selected.contains_key(raw));
        for (raw, trees) in selected {
            match self.collections.entry(raw) {
                Entry::Vacant(entry) => {
                    entry.insert(Scheduled {
                        trees,
                        schedule: WakeSchedule::new(now, rand::random()),
                        neighbours: HashMap::new(),
                        receiving: 0,
                        merged: Kinds::default(),
                        changed: Kinds::default(),
                        due: None,
                    });
                }
                Entry::Occupied(mut entry) => {
                    let scheduled = entry.get_mut();
                    let changed = trees.changed(&scheduled.trees);
                    scheduled.trees = trees;
                    if changed.is_empty() {
                        continue;
                    }
                    let mut records = false;
                    for kind in TREES {
                        if !changed.contains(kind) {
                            continue;
                        }
                        if kind == WalkKind::References {
                            // A held set that grew resets no timer: the
                            // change goes out now, and the repair needs no
                            // hurry for it.
                            scheduled.changed.insert(kind);
                        } else if scheduled.receiving > 0 {
                            scheduled.merged.insert(kind);
                        } else {
                            scheduled.changed.insert(kind);
                            records = true;
                        }
                    }
                    if records {
                        scheduled.schedule.local_changed(now, rand::random());
                    }
                    if !scheduled.changed.is_empty() {
                        scheduled.request(now);
                    }
                }
            }
        }
    }

    /// Follow the peerings: each with its collection and its connection,
    /// whether this side sends on it, whether it receives on it, and whether
    /// both sides replicate the collection in full. A neighbour this side
    /// starts exchanging with is exchanged with at once.
    pub(crate) fn neighbours<'a>(
        &mut self,
        peerings: impl IntoIterator<Item = (CollectionHandle, &'a Link, bool, bool, bool)>,
        now: Mono,
    ) {
        let mut current = HashMap::<[u8; 32], HashMap<PeerId, Neighbour>>::new();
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
                        joined: false,
                    },
                );
            }
        }
        for (raw, scheduled) in &mut self.collections {
            let peers = current.remove(raw).unwrap_or_default();
            scheduled
                .neighbours
                .retain(|peer, _| peers.contains_key(peer));
            for (peer, mut neighbour) in peers {
                let known = scheduled.neighbours.get(&peer);
                if known.is_some_and(Neighbour::exchanges) {
                    neighbour.joined = known.is_some_and(|known| known.joined);
                } else if neighbour.exchanges() {
                    // Offered every tree at once, and the repair comes soon
                    // in case that exchange fails.
                    neighbour.joined = true;
                    scheduled.schedule.neighbour_joined(now, rand::random());
                    scheduled.request(now);
                }
                scheduled.neighbours.insert(peer, neighbour);
            }
        }
    }

    /// A delta of a tree is being received here, or its exchange ended. A
    /// records tree that changes while one of C's records trees is received
    /// opens nothing; once the last of them ends, having landed, the trees
    /// that changed go out once. Held blobs and grants count for nothing.
    pub(crate) fn event(&mut self, event: Event, now: Mono) {
        let (collection, kind, landed) = match event {
            Event::Receiving { collection, kind } => (collection, kind, None),
            Event::Received {
                collection,
                kind,
                landed,
            } => (collection, kind, Some(landed)),
        };
        if !matches!(
            kind,
            WalkKind::Commit | WalkKind::Derive | WalkKind::KeyedFoundation
        ) {
            return;
        }
        let Some(scheduled) = self.collections.get_mut(&collection.raw) else {
            return;
        };
        match landed {
            None => scheduled.receiving += 1,
            Some(landed) => {
                scheduled.receiving = scheduled.receiving.saturating_sub(1);
                if scheduled.receiving > 0 {
                    return;
                }
                let merged = std::mem::take(&mut scheduled.merged);
                if landed && !merged.is_empty() {
                    scheduled.changed.0 |= merged.0;
                    scheduled.schedule.local_changed(now, rand::random());
                    scheduled.request(now);
                }
            }
        }
    }

    /// When [`Self::poll`] next has work.
    pub(crate) fn deadline(&self) -> Option<Mono> {
        self.collections
            .values()
            .map(|scheduled| {
                let periodic = scheduled.schedule.deadline();
                scheduled.due.map_or(periodic, |due| due.min(periodic))
            })
            .min()
    }

    /// The exchanges to open: of each collection whose repair opportunity
    /// is due, every tree with every neighbour it flows to; otherwise the
    /// trees that changed with every neighbour they flow to, and every tree
    /// with a neighbour that joined.
    pub(crate) fn poll(&mut self, now: Mono) -> Vec<Start> {
        let mut starts = Vec::new();
        for (raw, scheduled) in &mut self.collections {
            let periodic = scheduled.schedule.deadline() <= now
                && scheduled.schedule.poll(now, rand::random());
            let immediate = scheduled.due.is_some_and(|due| due <= now);
            if !periodic && !immediate {
                continue;
            }
            let changed = if immediate {
                scheduled.due = None;
                std::mem::take(&mut scheduled.changed)
            } else {
                Kinds::default()
            };
            let collection = CollectionHandle::new(*raw);
            for (peer, neighbour) in &mut scheduled.neighbours {
                let (kinds, why) = if periodic || (immediate && neighbour.joined) {
                    neighbour.joined = false;
                    (Kinds::ALL, Why::Repair)
                } else {
                    (changed, Why::Change)
                };
                for kind in TREES {
                    if kinds.contains(kind) && neighbour.takes(kind) {
                        starts.push((*peer, collection, kind, why));
                    }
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

    fn summary(number: u32) -> PatchSummary {
        if number == 0 {
            return PatchSummary::new(None, 0).unwrap();
        }
        let mut root = [0; 32];
        root[..4].copy_from_slice(&number.to_be_bytes());
        PatchSummary::new(Some(root), u64::from(number)).unwrap()
    }

    /// Trees whose COMMIT tree is the `number`th, nothing else held or known.
    fn root(number: u32) -> Trees {
        Trees {
            commit: summary(number),
            derive: summary(0),
            keyed: summary(0),
            references: None,
        }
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
            .filter(|(to, ..)| *to == peer)
            .map(|(_, collection, kind, _)| (*collection, *kind))
            .collect()
    }

    fn whys(starts: &[Start]) -> Vec<Why> {
        starts.iter().map(|(.., why)| *why).collect()
    }

    /// A node quiet long enough that its repair interval is sixty seconds.
    fn settled(
        c: CollectionHandle,
        peerings: &[(PeerId, u64, bool, bool, bool)],
    ) -> (Schedules, Mono) {
        let mut now = crate::clock::mono_now();
        let mut node = Schedules::default();
        node.observe([(c, root(1))], now);
        let links: Vec<_> = peerings
            .iter()
            .map(|(peer, id, ..)| link(*id, *peer))
            .collect();
        node.neighbours(
            peerings
                .iter()
                .zip(&links)
                .map(|((_, _, sends, receives, full), link)| (c, link, *sends, *receives, *full)),
            now,
        );
        advance(&mut node, &mut now, Duration::from_secs(200));
        (node, now)
    }

    /// A repair opportunity exchanges the three record trees with every
    /// neighbour this side sends to or receives from, and the references
    /// tree only with one it replicates the collection in full with. Grants
    /// are not the schedule's: no authorization tree is exchanged. A
    /// neighbour the collection flows neither way with gets nothing.
    #[test]
    fn an_opportunity_exchanges_the_record_trees_with_each_neighbour_and_held_blobs_with_a_full_one()
     {
        let c = collection(1);
        let mut now = crate::clock::mono_now();
        let mut node = Schedules::default();
        node.observe([(c, root(1))], now);
        let (a, b) = (link(1, A), link(2, B));
        node.neighbours(
            [(c, &a, true, true, true), (c, &b, false, false, true)],
            now,
        );
        let all = [
            (c, WalkKind::Commit),
            (c, WalkKind::Derive),
            (c, WalkKind::KeyedFoundation),
            (c, WalkKind::References),
        ];
        // A joins: every tree is opened with it at once, at the first poll.
        now = now + STEP;
        let joined = node.poll(now);
        assert_eq!(to(&joined, A), all);
        assert_eq!(whys(&joined), [Why::Repair; 4]);
        let starts = advance(&mut node, &mut now, Duration::from_secs(2));
        assert_eq!(to(&starts, A), all, "the first repair opportunity");
        assert!(to(&starts, B).is_empty());

        // B starts receiving on demand: records only, at once.
        node.neighbours(
            [(c, &a, true, true, true), (c, &b, false, true, false)],
            now,
        );
        now = now + STEP;
        let starts = node.poll(now);
        assert_eq!(to(&starts, B), all[..3]);
        assert!(to(&starts, A).is_empty(), "A did not join again");
    }

    /// Nothing changes for a day: the collection opens only its repairs,
    /// whose interval grows to sixty seconds, and no exchange at once. A
    /// receive that lands nothing new opens nothing either.
    #[test]
    fn an_idle_collection_opens_only_its_repairs() {
        let c = collection(2);
        let (mut node, mut now) = settled(c, &[(A, 1, true, true, true)]);
        let day = Duration::from_secs(24 * 3_600);
        let mut opportunities = 0;
        let until = now + day;
        while now < until {
            // Sleep to the deadline, as the peering task does.
            let due = node
                .deadline()
                .expect("a selected collection has a deadline");
            assert!(due > now, "a poll left a deadline that is already due");
            now = due;
            node.observe([(c, root(1))], now);
            node.event(
                Event::Receiving {
                    collection: c,
                    kind: WalkKind::Commit,
                },
                now,
            );
            node.event(
                Event::Received {
                    collection: c,
                    kind: WalkKind::Commit,
                    landed: true,
                },
                now,
            );
            let starts = node.poll(now);
            if !starts.is_empty() {
                assert_eq!(starts.len(), 4, "{starts:?}");
                opportunities += 1;
            }
        }
        // One opportunity per sixty-second interval, nothing more.
        let cap = day.as_secs() / 60 + 1;
        assert!(
            (cap - 2..=cap).contains(&opportunities),
            "{opportunities} opportunities in a day"
        );
    }

    /// A local change goes out at the next poll, and only the tree that
    /// changed: a new commit exchanges COMMIT, a grown held set exchanges
    /// references with the full neighbour only.
    #[test]
    fn a_change_exchanges_the_changed_tree_at_once() {
        let c = collection(3);
        let (mut node, now) = settled(c, &[(A, 1, true, true, true), (B, 2, true, true, false)]);
        node.observe([(c, root(2))], now);
        assert_eq!(node.deadline(), Some(now));
        let starts = node.poll(now);
        assert_eq!(to(&starts, A), [(c, WalkKind::Commit)]);
        assert_eq!(to(&starts, B), [(c, WalkKind::Commit)]);
        assert_eq!(whys(&starts), [Why::Change, Why::Change]);
        assert!(node.poll(now).is_empty(), "one change goes out once");

        let mut held = root(2);
        held.references = Some(summary(5));
        node.observe([(c, held)], now);
        let starts = node.poll(now);
        assert_eq!(to(&starts, A), [(c, WalkKind::References)]);
        assert!(to(&starts, B).is_empty());
        // The held set becoming known for the first time is a change too;
        // becoming unknown is not.
        node.observe([(c, root(2))], now);
        assert!(node.poll(now).is_empty());
    }

    /// A stream of commits at 22.5 Hz for a minute: each opens one COMMIT
    /// exchange per neighbour at the poll it is observed at, beside the
    /// repairs of a busy collection every two seconds. Coalescing a running
    /// exchange is the walks task's; the scheduler opens no more than the
    /// changes and repairs it saw.
    #[test]
    fn a_stream_of_commits_is_exchanged_as_it_changes() {
        let c = collection(4);
        let (mut node, mut now) = settled(c, &[(A, 1, true, true, false)]);
        let start = now;
        let period = Duration::from_nanos(1_000_000_000 * 2 / 45);
        let (mut changes, mut commits, mut repairs) = (0_u32, 0_usize, 0_u32);
        let mut next_change = now + period;
        while now.duration_since(start) < Duration::from_secs(60) {
            let due = node.deadline().unwrap();
            if due < next_change {
                now = due;
            } else {
                now = next_change;
                next_change = next_change + period;
                changes += 1;
                node.observe([(c, root(1 + changes))], now);
                assert_eq!(node.deadline(), Some(now), "change {changes} waits");
            }
            let opened = to(&node.poll(now), A);
            if opened.len() == 3 {
                repairs += 1;
            }
            commits += opened
                .iter()
                .filter(|(_, kind)| *kind == WalkKind::Commit)
                .count();
        }
        let commits = commits as u32;
        assert!(
            (changes..=changes + repairs).contains(&commits),
            "{commits} COMMIT exchanges for {changes} changes and {repairs} repairs"
        );
        assert!(
            (20..=40).contains(&repairs),
            "{repairs} repairs in a busy minute"
        );
    }

    /// A delta from A lands here for fifty seconds: the trees that change
    /// meanwhile open nothing, and B gets at most the repairs already due.
    /// Landing sends the merged tree once, at once, and nothing else.
    #[test]
    fn after_a_long_receive_lands_other_neighbours_get_one_exchange() {
        let c = collection(5);
        let (mut node, mut now) = settled(c, &[(B, 2, true, false, false)]);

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
            node.observe([(c, root(1 + landed))], now);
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
        assert_eq!(to(&node.poll(now), B), [(c, WalkKind::Commit)]);

        // A receive during which no tree changed opens nothing, landed or
        // not; a references receive never counts; and a change during a
        // receive that fails waits for the next repair.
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
            assert!(node.poll(now).is_empty(), "{kind:?} {landed} {changed}");
        }
        // A change during a receive that lands goes out once it ends, even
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
        assert_eq!(node.deadline(), Some(now));
        assert_eq!(to(&node.poll(now), B), [(c, WalkKind::Commit)]);
    }

    /// Grants are not the schedule's: a grant walk received here defers no
    /// change of a records tree, which goes out at once.
    #[test]
    fn a_grant_walk_received_here_defers_no_record_change() {
        let c = collection(8);
        let (mut node, now) = settled(c, &[(B, 2, true, false, false)]);
        node.event(
            Event::Receiving {
                collection: c,
                kind: WalkKind::Authorization,
            },
            now,
        );
        node.observe([(c, root(2))], now);
        assert_eq!(to(&node.poll(now), B), [(c, WalkKind::Commit)]);
    }

    /// An unselected collection is scheduled no more, and a selected one
    /// is offered to its neighbours at once.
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
        assert!(starts.iter().all(|(_, collection, ..)| *collection == c));
        assert_eq!(to(&starts, A).len(), 6, "at once, then the first repair");

        node.observe([(d, root(0))], now);
        node.neighbours(
            [(c, &a, true, true, false), (d, &a, true, true, false)],
            now,
        );
        let starts = advance(&mut node, &mut now, Duration::from_secs(2));
        assert!(starts.iter().all(|(_, collection, ..)| *collection == d));
        assert_eq!(to(&starts, A).len(), 6);
        node.observe([], now);
        assert_eq!(node.deadline(), None);
        assert!(advance(&mut node, &mut now, Duration::from_secs(60)).is_empty());
    }
}
