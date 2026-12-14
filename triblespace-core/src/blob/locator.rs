//! Opaque discovery names for bearer-addressed blobs.
//!
//! A content handle is also the capability to read its exact bytes. A locator
//! is only a one-way image of that handle: it can be disclosed for discovery
//! and reference summaries without disclosing the bearer capability itself.

use std::sync::{Arc, Mutex, PoisonError};

use crate::patch::{Entry, IdentitySchema, PATCH};
use crate::repo::{BlobStoreList, StoreChanges};

/// A local, snapshot-coherent association from opaque locator to resident handle.
///
/// Values are bearer capabilities and must not be published as a remote resolver.
/// This index describes storage presence, not collection admission or validated
/// payload bytes. A known but nonresident handle need not occur in it.
pub type BlobLocatorIndex = PATCH<32, IdentitySchema, [u8; 32]>;

/// Build an association for a backend without a native shared index.
///
/// Only handles are listed: a store that holds its resident set as an index
/// answers without reading a record header (see [`BlobStoreList::blob_handles`]).
pub(crate) fn index<R: BlobStoreList + ?Sized>(snapshot: &R) -> Result<BlobLocatorIndex, R::Err> {
    let mut index = BlobLocatorIndex::new();
    for handle in snapshot.blob_handles() {
        let handle = handle?;
        index.insert(&Entry::with_value(&blob_locator(handle), handle));
    }
    Ok(index)
}

fn update<R: BlobStoreList>(
    now: &R,
    previous: &R,
    index: &BlobLocatorIndex,
) -> Result<BlobLocatorIndex, R::Err> {
    let mut next = index.clone();
    // Remove before adding: list-only backends conservatively offer both whole
    // inventories. Native Pile/Yard differences skip shared PATCH subtrees.
    for handle in previous.blob_handles_diff(now) {
        next.remove(&blob_locator(handle?));
    }
    for handle in now.blob_handles_diff(previous) {
        let handle = handle?;
        next.replace(&Entry::with_value(&blob_locator(handle), handle));
    }
    Ok(next)
}

/// The association of one frozen inventory, built at most once, by the first
/// reader that needs it; later readers of it wait for that build.
///
/// A slot holds only an index, never a cell, snapshot or other slot, so
/// sharing one can never form a chain.
#[derive(Debug, Default)]
struct Baseline(Mutex<Option<BlobLocatorIndex>>);

impl Baseline {
    fn built(index: BlobLocatorIndex) -> Arc<Self> {
        Arc::new(Self(Mutex::new(Some(index))))
    }

    /// The association of the slot's inventory, listing `inventory` (that
    /// same inventory) if it isn't built yet. A failed listing leaves it
    /// unbuilt, so the next reader retries.
    fn index<R: BlobStoreList>(&self, inventory: &R) -> Result<BlobLocatorIndex, R::Err> {
        let mut built = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(index) = &*built {
            return Ok(index.clone());
        }
        let ready = index(inventory)?;
        *built = Some(ready.clone());
        Ok(ready)
    }
}

/// An earlier, frozen inventory and the slot of its association.
#[derive(Debug)]
struct Frozen<R> {
    source: R,
    baseline: Arc<Baseline>,
}

#[derive(Debug)]
enum LocatorState<R> {
    Cold,
    /// This cell's own inventory, being built (or failed) in the slot.
    Building(Arc<Baseline>),
    /// An earlier inventory with its association, built or in flight; this
    /// cell's association is that one plus the difference to its own
    /// inventory. Every changed observation in between shares the same
    /// frozen inventory: one, never a chain.
    Delta(Arc<Frozen<R>>),
    Ready(BlobLocatorIndex),
}

/// Lazy association owned by one snapshot family. Clones and observations
/// with unchanged blob inventories share the same cell; a changed observation
/// forks a cell that shares the current baseline, built or still in flight,
/// doing no scan. The state lock is only held to read or replace the state,
/// never across a listing, so a snapshot capture never waits for a build.
#[derive(Debug)]
pub(crate) struct LocatorCache<R>(Mutex<LocatorState<R>>);

impl<R> Default for LocatorCache<R> {
    fn default() -> Self {
        Self(Mutex::new(LocatorState::Cold))
    }
}

impl<R> LocatorCache<R> {
    fn state(&self) -> std::sync::MutexGuard<'_, LocatorState<R>> {
        // No listing runs under this lock, so a panic can't leave it half
        // written: every state it holds is whole.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<R: Clone> LocatorCache<R> {
    pub(crate) fn advance(self: &Arc<Self>, previous: &R, changes: StoreChanges) -> Arc<Self> {
        if !changes.contains(StoreChanges::BLOBS) {
            return self.clone();
        }
        // Snapshot capture may hold the writer's lock. This lock is only ever
        // held for a clone or an assignment, never for a reader's cold
        // inventory or delta walk, so taking it does not wait for one.
        let next = match &*self.state() {
            LocatorState::Cold => LocatorState::Cold,
            // A build in flight is shared with the new observation, which
            // applies its own difference once the build is done.
            LocatorState::Building(baseline) => LocatorState::Delta(Arc::new(Frozen {
                source: previous.clone(),
                baseline: baseline.clone(),
            })),
            LocatorState::Delta(frozen) => LocatorState::Delta(frozen.clone()),
            LocatorState::Ready(index) => LocatorState::Delta(Arc::new(Frozen {
                source: previous.clone(),
                baseline: Baseline::built(index.clone()),
            })),
        };
        Arc::new(Self(Mutex::new(next)))
    }
}

impl<R: BlobStoreList> LocatorCache<R> {
    pub(crate) fn get(&self, now: &R) -> Result<BlobLocatorIndex, R::Err> {
        let ready = {
            let mut state = self.state();
            match &*state {
                LocatorState::Ready(index) => return Ok(index.clone()),
                LocatorState::Building(baseline) => {
                    let baseline = baseline.clone();
                    drop(state);
                    baseline.index(now)?
                }
                LocatorState::Cold => {
                    let baseline = Arc::<Baseline>::default();
                    *state = LocatorState::Building(baseline.clone());
                    drop(state);
                    baseline.index(now)?
                }
                LocatorState::Delta(frozen) => {
                    // The delta stays in place while it is resolved, so a
                    // changed observation meanwhile still shares its baseline.
                    let frozen = frozen.clone();
                    drop(state);
                    resolve(now, &frozen)?
                }
            }
        };
        let mut state = self.state();
        if let LocatorState::Ready(published) = &*state {
            // A concurrent reader of this cell published first: share its
            // answer. Ours is dropped after the guard.
            let published = published.clone();
            drop(state);
            return Ok(published);
        }
        let retired = std::mem::replace(&mut *state, LocatorState::Ready(ready.clone()));
        drop(state);
        // The retired state may hold the last frozen snapshot and a large
        // index; dropping it is work that must not hold up `advance`.
        drop(retired);
        Ok(ready)
    }
}

/// Wait for the frozen inventory's association (another reader may be
/// building it), then apply `now`'s difference. An old frozen inventory that
/// can't be listed doesn't stop a newer one being indexed on its own.
fn resolve<R: BlobStoreList>(now: &R, frozen: &Frozen<R>) -> Result<BlobLocatorIndex, R::Err> {
    match frozen
        .baseline
        .index(&frozen.source)
        .and_then(|index| update(now, &frozen.source, &index))
    {
        Ok(ready) => Ok(ready),
        Err(_) => index(now),
    }
}

/// Random 32-byte context key that separates locators from every other
/// BLAKE3 input. Generated from the OS random source on 2026-09-24.
///
/// `LOCATOR_CONTEXT || H` is exactly one 64-byte BLAKE3 block, so a locator
/// costs one compression. The previous `derive_key` string context cost two:
/// one for the context string and one for the handle.
pub const LOCATOR_CONTEXT: [u8; 32] =
    hex_literal::hex!("224DFBA2A0DE0FEC0A2073D78B8DCFEE91A037BC7749639A0D5E83DF307BA93A");

/// Derive an opaque discovery locator without disclosing the bearer handle.
///
/// `L = BLAKE3(LOCATOR_CONTEXT || H)`. Possession of this locator does not
/// authorize an exact blob read.
pub fn blob_locator(handle: [u8; 32]) -> [u8; 32] {
    let mut block = [0; 64];
    block[..32].copy_from_slice(&LOCATOR_CONTEXT);
    block[32..].copy_from_slice(&handle);
    *blake3::hash(&block).as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::Inline;
    use crate::repo::BlobInfo;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use std::sync::mpsc;
    use std::time::Duration;

    /// Stops the first cold listing that passes through it until released.
    #[derive(Default)]
    struct Gate {
        state: Mutex<(bool, bool)>,
        changed: std::sync::Condvar,
    }

    impl Gate {
        fn pass(&self) {
            let mut state = self.state.lock().unwrap();
            state.0 = true;
            self.changed.notify_all();
            while !state.1 {
                state = self.changed.wait(state).unwrap();
            }
        }
        fn wait_entered(&self) {
            let mut state = self.state.lock().unwrap();
            while !state.0 {
                state = self
                    .changed
                    .wait_timeout(state, Duration::from_secs(10))
                    .unwrap()
                    .0;
            }
        }
        fn release(&self) {
            self.state.lock().unwrap().1 = true;
            self.changed.notify_all();
        }
    }

    #[derive(Clone)]
    struct Inventory {
        handles: Vec<[u8; 32]>,
        counts: Arc<[AtomicUsize; 2]>,
        fail: bool,
        gate: Option<Arc<Gate>>,
        /// One token per generation: its strong count is how many copies of
        /// this inventory are alive.
        life: Arc<()>,
    }

    impl Inventory {
        fn new(handles: &[u8]) -> Self {
            Self {
                handles: handles.iter().map(|byte| [*byte; 32]).collect(),
                counts: Arc::default(),
                fail: false,
                gate: None,
                life: Arc::default(),
            }
        }
        /// A later generation of the same store: same counters, own token.
        fn next(&self, handles: &[u8]) -> Self {
            Self {
                counts: self.counts.clone(),
                ..Self::new(handles)
            }
        }
        fn cold_listings(&self) -> usize {
            self.counts[0].load(Ordering::Relaxed)
        }
    }

    fn has(index: &BlobLocatorIndex, byte: u8) -> bool {
        index.get(&blob_locator([byte; 32])) == Some(&[byte; 32])
    }

    impl BlobStoreList for Inventory {
        type Err = std::io::Error;
        type Iter<'a> = std::vec::IntoIter<Result<BlobInfo, Self::Err>>;
        fn blobs(&self) -> Self::Iter<'_> {
            self.counts[0].fetch_add(1, Ordering::Relaxed);
            if let Some(gate) = &self.gate {
                gate.pass();
            }
            if self.fail {
                return vec![Err(std::io::Error::other("inventory failed"))].into_iter();
            }
            self.handles
                .iter()
                .map(|raw| {
                    Ok(BlobInfo {
                        handle: Inline::new(*raw),
                        length: 1,
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
        }
        fn blobs_diff<'a>(&'a self, old: &Self) -> Self::Iter<'a> {
            self.counts[1].fetch_add(1, Ordering::Relaxed);
            self.handles
                .iter()
                .filter(|raw| !old.handles.contains(raw))
                .map(|raw| {
                    Ok(BlobInfo {
                        handle: Inline::new(*raw),
                        length: 1,
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
        }
    }

    #[test]
    fn locator_cache_is_lazy_shared_and_keeps_old_residency() {
        let counts = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
        let old = Inventory {
            handles: vec![[1; 32], [2; 32]],
            counts: counts.clone(),
            fail: false,
            gate: None,
            life: Arc::default(),
        };
        let cache: Arc<LocatorCache<Inventory>> = Arc::default();
        let equal = cache.advance(&old, StoreChanges::COLLECTION_RECORDS);
        assert!(Arc::ptr_eq(&cache, &equal));
        assert_eq!(counts[0].load(Ordering::Relaxed), 0);
        let old_index = equal.get(&old).unwrap();
        assert!(old_index.shares_root(&cache.get(&old).unwrap()));
        assert_eq!(counts[0].load(Ordering::Relaxed), 1);
        let next = Inventory {
            handles: vec![[2; 32], [3; 32]],
            ..old.clone()
        };
        let next_cache = cache.advance(&old, StoreChanges::BLOBS);
        // Several unconsumed snapshots retain one warm baseline, not a chain.
        let last = Inventory {
            handles: vec![[3; 32], [4; 32]],
            ..old.clone()
        };
        let last_cache = next_cache.advance(&next, StoreChanges::BLOBS);
        assert_eq!(counts[1].load(Ordering::Relaxed), 0);
        let latest = last_cache.get(&last).unwrap();
        assert_eq!(counts[0].load(Ordering::Relaxed), 1);
        assert_eq!(counts[1].load(Ordering::Relaxed), 2);
        assert_eq!(latest.len(), 2);
        assert_eq!(latest.get(&blob_locator([4; 32])), Some(&[4; 32]));
        assert!(latest.get(&blob_locator([1; 32])).is_none());
        assert_eq!(
            cache.get(&old).unwrap().get(&blob_locator([1; 32])),
            Some(&[1; 32])
        );
        assert!(cache
            .get(&old)
            .unwrap()
            .get(&blob_locator([4; 32]))
            .is_none());
    }

    #[test]
    fn batch_lookup_records_hits_and_misses_without_tracking_the_whole_inventory() {
        let snapshot = Inventory {
            handles: vec![[1; 32], [2; 32]],
            counts: Arc::default(),
            fail: false,
            gate: None,
            life: Arc::default(),
        };
        let counts = snapshot.counts.clone();
        let observed = crate::repo::ObservedStore::new(snapshot);
        let wanted = [
            blob_locator([1; 32]),
            blob_locator([3; 32]),
            blob_locator([2; 32]),
        ];
        assert_eq!(
            observed.find_blobs(&wanted).unwrap(),
            vec![Some([1; 32]), None, Some([2; 32])]
        );
        assert_eq!(counts[0].load(Ordering::Relaxed), 1);
        let dependencies = observed.dependencies();
        assert_eq!(dependencies.locators.len(), 3);
        assert!(!dependencies.all_blobs);
        assert!(dependencies.blobs.is_empty());
        for locator in wanted {
            assert!(dependencies
                .locators
                .contains(&crate::collection::SourceLocator::from_raw(locator)));
        }
        assert!(observed.find_blobs(&[]).unwrap().is_empty());
        assert_eq!(counts[0].load(Ordering::Relaxed), 1);
    }

    #[test]
    fn conservative_inventory_delta_removes_before_adding() {
        #[derive(Clone)]
        struct ListOnly(Inventory);
        impl BlobStoreList for ListOnly {
            type Err = std::io::Error;
            type Iter<'a> = std::vec::IntoIter<Result<BlobInfo, Self::Err>>;
            fn blobs(&self) -> Self::Iter<'_> {
                self.0.blobs()
            }
        }
        let before = ListOnly(Inventory {
            handles: vec![[1; 32], [2; 32]],
            counts: Arc::default(),
            fail: false,
            gate: None,
            life: Arc::default(),
        });
        let after = ListOnly(Inventory {
            handles: vec![[2; 32], [3; 32]],
            ..before.0.clone()
        });
        let cache: Arc<LocatorCache<ListOnly>> = Arc::default();
        let old = cache.get(&before).unwrap();
        let new = cache
            .advance(&before, StoreChanges::BLOBS)
            .get(&after)
            .unwrap();
        assert_eq!(new.len(), 2);
        assert!(new.get(&blob_locator([1; 32])).is_none());
        assert_eq!(new.get(&blob_locator([2; 32])), Some(&[2; 32]));
        assert_eq!(new.get(&blob_locator([3; 32])), Some(&[3; 32]));
        assert_eq!(old.get(&blob_locator([1; 32])), Some(&[1; 32]));
    }

    #[test]
    fn snapshot_advance_does_not_wait_for_a_locator_build() {
        let mut stalled = Inventory::new(&[]);
        let gate = Arc::new(Gate::default());
        stalled.gate = Some(gate.clone());
        let cache: Arc<LocatorCache<Inventory>> = Arc::default();
        let builder = {
            let (cache, stalled) = (cache.clone(), stalled.clone());
            std::thread::spawn(move || cache.get(&stalled).map(|index| index.len()))
        };
        gate.wait_entered();
        // The builder is stopped inside its cold listing. A writer's snapshot
        // capture must still advance, within a bound, with the builder stopped.
        let (sent, advanced) = mpsc::channel();
        {
            let (cache, stalled) = (cache.clone(), stalled.clone());
            std::thread::spawn(move || {
                let changed = cache.advance(&stalled, StoreChanges::BLOBS);
                let same = cache.advance(&stalled, StoreChanges::NONE);
                sent.send((changed, same)).unwrap();
            });
        }
        let (changed, same) = advanced
            .recv_timeout(Duration::from_secs(10))
            .expect("advance waited for a stopped locator build");
        assert!(!Arc::ptr_eq(&cache, &changed));
        assert!(Arc::ptr_eq(&cache, &same));
        gate.release();
        assert_eq!(builder.join().unwrap().unwrap(), 0);
        let next = stalled.next(&[5]);
        assert!(has(&changed.get(&next).unwrap(), 5));
        assert_eq!(stalled.cold_listings(), 1);
    }

    #[test]
    fn a_stalled_build_is_shared_by_later_generations_not_restarted_cold() {
        let mut g0 = Inventory::new(&[1, 2]);
        let gate = Arc::new(Gate::default());
        g0.gate = Some(gate.clone());
        let (g1, g2, g3) = (g0.next(&[2, 3]), g0.next(&[3, 4]), g0.next(&[3, 4, 5]));
        let c0: Arc<LocatorCache<Inventory>> = Arc::default();
        let builder = {
            let (c0, g0) = (c0.clone(), g0.clone());
            std::thread::spawn(move || c0.get(&g0))
        };
        gate.wait_entered();
        // Several changed generations arrive while the first build is stalled.
        let c1 = c0.advance(&g0, StoreChanges::BLOBS);
        let c2 = c1.advance(&g1, StoreChanges::BLOBS);
        let c3 = c2.advance(&g2, StoreChanges::BLOBS);
        // A reader of the newest generation joins the in-flight build.
        let reader = {
            let (c3, g3) = (c3.clone(), g3.clone());
            std::thread::spawn(move || c3.get(&g3))
        };
        std::thread::sleep(Duration::from_millis(50));
        gate.release();
        let i0 = builder.join().unwrap().unwrap();
        let i3 = reader.join().unwrap().unwrap();
        assert_eq!(g0.cold_listings(), 1, "a later generation started cold");

        // Each answer is its own inventory's: new handles only in the right
        // snapshot, removed ones gone from later ones.
        assert!(has(&i0, 1) && has(&i0, 2) && !has(&i0, 3));
        assert_eq!(i0.len(), 2);
        assert!(has(&i3, 3) && has(&i3, 4) && has(&i3, 5));
        assert!(!has(&i3, 1) && !has(&i3, 2));
        assert_eq!(i3.len(), 3);
        let i1 = c1.get(&g1).unwrap();
        assert!(has(&i1, 2) && has(&i1, 3) && !has(&i1, 1) && !has(&i1, 4));
        let i2 = c2.get(&g2).unwrap();
        assert!(has(&i2, 3) && has(&i2, 4) && !has(&i2, 2) && !has(&i2, 5));
        assert_eq!(g0.cold_listings(), 1);

        // Resolved cells keep their answers, not the inventories behind them:
        // only the test's own copies of g0 and g2 are left.
        for (index, cache, now) in [(&i0, &c0, &g0), (&i3, &c3, &g3)] {
            assert!(index.shares_root(&cache.get(now).unwrap()));
        }
        assert_eq!(Arc::strong_count(&g0.life), 1);
        assert_eq!(Arc::strong_count(&g2.life), 1);
    }

    #[test]
    fn changed_generations_retain_one_baseline_not_a_chain() {
        let g0 = Inventory::new(&[1]);
        let c0: Arc<LocatorCache<Inventory>> = Arc::default();
        c0.get(&g0).unwrap();
        let mut cells = vec![c0.clone()];
        let mut generations = vec![g0.clone()];
        for byte in 2..10 {
            let previous = generations.last().unwrap();
            cells.push(cells.last().unwrap().advance(previous, StoreChanges::BLOBS));
            generations.push(g0.next(&[byte]));
        }
        // Eight unread writes retain one baseline inventory (the Ready cell's
        // observation) and no cell: dropping the old cells frees them.
        let first = Arc::downgrade(&cells[0]);
        let last = cells.pop().unwrap();
        drop(cells);
        drop(c0);
        assert!(first.upgrade().is_none(), "a newer cell kept an older cell");
        for generation in &generations[1..generations.len() - 1] {
            assert_eq!(Arc::strong_count(&generation.life), 1);
        }
        assert_eq!(
            Arc::strong_count(&g0.life),
            3,
            "test copies plus one baseline"
        );
        let index = last.get(generations.last().unwrap()).unwrap();
        assert!(has(&index, 9) && !has(&index, 1) && index.len() == 1);
        assert_eq!(
            Arc::strong_count(&g0.life),
            2,
            "the baseline outlived its use"
        );
        assert_eq!(g0.cold_listings(), 1);
    }

    #[test]
    fn a_failed_baseline_build_does_not_poison_a_readable_generation() {
        let mut g0 = Inventory::new(&[1]);
        g0.fail = true;
        let c0: Arc<LocatorCache<Inventory>> = Arc::default();
        assert!(c0.get(&g0).is_err());
        let g1 = g0.next(&[1, 2]);
        let c1 = c0.advance(&g0, StoreChanges::BLOBS);
        let i1 = c1.get(&g1).unwrap();
        assert!(has(&i1, 1) && has(&i1, 2));
        // The failed generation itself is retried on the next read.
        g0.fail = false;
        assert!(has(&c0.get(&g0).unwrap(), 1));
        // A newer generation whose whole listing would fail still resolves
        // from its delta against the readable baseline.
        let mut g2 = g0.next(&[3]);
        g2.fail = true;
        let c2 = c1.advance(&g1, StoreChanges::BLOBS);
        let listings = g0.cold_listings();
        let i2 = c2.get(&g2).unwrap();
        // The delta from g1 needs no listing of g2's whole inventory.
        assert!(has(&i2, 3) && !has(&i2, 1));
        assert_eq!(g0.cold_listings(), listings);
    }

    #[test]
    fn an_unchanged_inventory_reuses_its_cache() {
        let g0 = Inventory::new(&[1, 2]);
        let c0: Arc<LocatorCache<Inventory>> = Arc::default();
        let first = c0.get(&g0).unwrap();
        for changes in [StoreChanges::NONE, StoreChanges::COLLECTION_RECORDS] {
            let same = c0.advance(&g0, changes);
            assert!(Arc::ptr_eq(&c0, &same));
            assert!(first.shares_root(&same.get(&g0).unwrap()));
        }
        assert_eq!(g0.cold_listings(), 1);
        assert_eq!(g0.counts[1].load(Ordering::Relaxed), 0);
    }

    #[test]
    fn failed_locator_inventory_does_not_publish_an_empty_index() {
        let mut snapshot = Inventory {
            handles: vec![[7; 32]],
            counts: Arc::default(),
            fail: true,
            gate: None,
            life: Arc::default(),
        };
        let cache = LocatorCache::default();
        assert!(cache.get(&snapshot).is_err());
        snapshot.fail = false;
        assert_eq!(
            cache.get(&snapshot).unwrap().get(&blob_locator([7; 32])),
            Some(&[7; 32])
        );
    }

    #[test]
    fn locator_matches_its_known_answer() {
        // Computed independently with the reference blake3 crate as
        // blake3::hash(LOCATOR_CONTEXT || [1; 32]). The bytes are wire
        // format: every peer must derive the same DHT key.
        assert_eq!(
            blob_locator([1; 32]),
            hex_literal::hex!("501F0C513B16AB49D80B1C440F848C18A3DDE215F802026B8CEE5C71515CCC51")
        );
    }

    #[test]
    fn locator_is_not_the_handle() {
        for handle in [[0; 32], [1; 32], [255; 32]] {
            assert_ne!(blob_locator(handle), handle);
        }
    }
}
