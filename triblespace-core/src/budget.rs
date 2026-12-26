//! How much work one resumable call may do, and whether it left any.
//!
//! Pile replay ([`PileFile::refresh_step`](crate::repo::pile::PileFile::refresh_step)),
//! attachment upkeep
//! ([`CollectionStoreExt::ensure_attached_limited`](crate::collection::CollectionStoreExt::ensure_attached_limited))
//! and derived upkeep
//! ([`CollectionStoreExt::maintain_limited_with`](crate::collection::CollectionStoreExt::maintain_limited_with))
//! each do their work in whole units: a pile record, an attachment image, a
//! derived leaf. Each takes a [`Budget`] and returns a [`Progress`]. The
//! caller chooses how much to do; the result says whether a later call has
//! useful work left.
//!
//! One rule holds for all of them: the first unit of a call always runs, so a
//! call with work to do makes progress. After that a unit starts only while
//! the budget allows it. A budget is checked before each unit, never inside
//! one, so one large unit can take longer than a time budget.

use std::time::Duration;

use crate::clock::{mono_now, Mono};

/// How much work one resumable call may do.
///
/// The first unit of a call always runs. After it:
/// - `Full` runs every unit.
/// - `SourceBytes(n)` starts a unit only if its source bytes fit in what is
///   left of `n`. A unit that does not fit is skipped; a smaller one may
///   still run. Source bytes are what the work reads (pile bytes replayed,
///   input bytes mapped), not memory and not bytes written.
/// - `Time(d)` starts a unit only while less than `d` has passed since the
///   call started ([`crate::clock`] time). Once it stops a call, it stops it
///   for the rest of it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Budget {
    /// Do all the work.
    #[default]
    Full,
    /// Bound the source bytes of the units after the first.
    SourceBytes(u64),
    /// Bound the time spent, checked before each unit after the first.
    Time(Duration),
}

/// Whether a bounded call left useful work for a later one.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// Nothing this operation can do is left.
    Complete,
    /// The budget stopped the call with work left; call again to continue.
    Partial,
}

impl Progress {
    /// Whether nothing is left.
    pub fn is_complete(self) -> bool {
        self == Self::Complete
    }
}

/// One call's budget and what it has spent. Kept across the passes of one
/// call: an acquisition retry is the same call.
pub(crate) struct Meter {
    budget: Budget,
    started: Option<Mono>,
    source_bytes: u64,
    units: u64,
    stopped: bool,
    deferred: bool,
}

impl Meter {
    pub(crate) fn new(budget: Budget) -> Self {
        Self {
            budget,
            // Only a time budget reads the clock, through the clock seam so
            // a simulation's virtual time drives it.
            started: matches!(budget, Budget::Time(_)).then(mono_now),
            source_bytes: 0,
            units: 0,
            stopped: false,
            deferred: false,
        }
    }

    /// May a unit of `bytes` source bytes start? `has_finer`: smaller units
    /// cover the same work, and the caller descends to them when this one is
    /// declined. Under a byte budget the first-unit exception does not apply
    /// to such a unit.
    ///
    /// A declined unit is work left, except one with finer units that is
    /// larger than the whole byte budget: no call with this budget would
    /// ever run it, so its finer units are the work, and once they are done
    /// nothing is left. A unit declined because earlier units spent the
    /// budget, or because time ran out, would run first in a fresh call.
    pub(crate) fn permits(&mut self, bytes: u64, has_finer: bool) -> bool {
        let first = self.units == 0;
        let permitted = match self.budget {
            Budget::Full => true,
            Budget::SourceBytes(maximum) => {
                bytes <= maximum.saturating_sub(self.source_bytes) || (first && !has_finer)
            }
            Budget::Time(limit) => {
                if !first && !self.stopped {
                    self.stopped = self
                        .started
                        .is_some_and(|started| started.elapsed() >= limit);
                }
                first || !self.stopped
            }
        };
        if !permitted && !self.never_fits(bytes, has_finer) {
            self.deferred = true;
        }
        permitted
    }

    pub(crate) fn budget(&self) -> Budget {
        self.budget
    }

    pub(crate) fn never_fits(&self, bytes: u64, has_finer: bool) -> bool {
        has_finer && matches!(self.budget, Budget::SourceBytes(maximum) if bytes > maximum)
    }

    /// Whether a time budget has stopped this call. Nothing more will start,
    /// so a caller can stop looking for units.
    pub(crate) fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Byte ceiling for pricing referenced inputs before [`Self::permits`].
    /// Full and time budgets need no byte census.
    ///
    /// A node with finer children (`has_finer`) must be priced up to the whole
    /// budget `maximum`, not just what remains after earlier units: stopping at
    /// `remaining` can land inside `(remaining, maximum]` and make
    /// [`Self::permits`] mistake a `never_fits` merge node for deferrable work
    /// (`Progress::Partial`). A leaf (`!has_finer`) only needs to know whether
    /// it fits in `remaining`.
    pub(crate) fn input_pricing_cap(&self, has_finer: bool) -> Option<u64> {
        match self.budget {
            Budget::SourceBytes(maximum) => Some(if has_finer {
                maximum
            } else {
                maximum.saturating_sub(self.source_bytes)
            }),
            Budget::Full | Budget::Time(_) => None,
        }
    }

    /// Record one completed unit of `bytes` source bytes.
    pub(crate) fn spend(&mut self, bytes: u64) {
        self.source_bytes = self.source_bytes.saturating_add(bytes);
        self.units += 1;
    }

    /// Whether a unit the budget declined is left for a later call.
    pub(crate) fn progress(&self) -> Progress {
        if self.deferred {
            Progress::Partial
        } else {
            Progress::Complete
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_unit_always_runs() {
        for budget in [Budget::SourceBytes(0), Budget::Time(Duration::ZERO)] {
            let mut meter = Meter::new(budget);
            assert!(meter.permits(100, false), "{budget:?}");
            meter.spend(100);
            assert!(!meter.permits(1, false), "{budget:?}");
            assert_eq!(meter.progress(), Progress::Partial, "{budget:?}");
        }
    }

    #[test]
    fn source_bytes_skip_what_does_not_fit_and_take_what_does() {
        let mut meter = Meter::new(Budget::SourceBytes(10));
        assert!(meter.permits(6, false));
        meter.spend(6);
        assert!(!meter.permits(5, false));
        assert!(meter.permits(4, false));
        meter.spend(4);
        assert_eq!(meter.progress(), Progress::Partial);
    }

    #[test]
    fn a_unit_with_finer_alternatives_descends_and_defers_nothing() {
        let mut meter = Meter::new(Budget::SourceBytes(10));
        assert!(!meter.permits(11, true), "no first-unit exception");
        assert_eq!(meter.progress(), Progress::Complete);
    }

    #[test]
    fn a_unit_with_finer_alternatives_that_would_fit_a_fresh_call_is_left() {
        let mut meter = Meter::new(Budget::SourceBytes(10));
        assert!(meter.permits(6, true));
        meter.spend(6);
        assert!(
            !meter.permits(10, true),
            "fits the budget, not what is left"
        );
        assert_eq!(meter.progress(), Progress::Partial);

        let mut meter = Meter::new(Budget::Time(Duration::ZERO));
        assert!(meter.permits(1, true));
        meter.spend(1);
        assert!(!meter.permits(1, true));
        assert!(meter.is_stopped());
        assert_eq!(meter.progress(), Progress::Partial);
    }

    #[test]
    fn time_stays_stopped_once_it_stops() {
        let mut meter = Meter::new(Budget::Time(Duration::from_secs(3600)));
        assert!(meter.permits(1, false));
        meter.spend(1);
        assert!(meter.permits(1, false));
        meter.spend(1);
        assert_eq!(meter.progress(), Progress::Complete);
        let mut meter = Meter::new(Budget::Time(Duration::ZERO));
        assert!(meter.permits(1, false));
        meter.spend(1);
        assert!(!meter.permits(1, false));
        assert!(!meter.permits(1, false));
        assert_eq!(meter.progress(), Progress::Partial);
    }

    #[test]
    fn full_runs_everything_and_completes() {
        let mut meter = Meter::new(Budget::Full);
        for _ in 0..3 {
            assert!(meter.permits(u64::MAX, false));
            meter.spend(u64::MAX);
        }
        assert_eq!(meter.progress(), Progress::Complete);
    }

    #[test]
    fn input_pricing_cap_uses_full_budget_for_nodes_with_finer_children() {
        let mut meter = Meter::new(Budget::SourceBytes(100));
        assert_eq!(meter.input_pricing_cap(true), Some(100));
        assert_eq!(meter.input_pricing_cap(false), Some(100));
        assert!(meter.permits(30, false));
        meter.spend(30);
        assert_eq!(meter.input_pricing_cap(true), Some(100));
        assert_eq!(meter.input_pricing_cap(false), Some(70));

        assert_eq!(Meter::new(Budget::Full).input_pricing_cap(true), None);
        assert_eq!(Meter::new(Budget::Full).input_pricing_cap(false), None);
        assert_eq!(
            Meter::new(Budget::Time(Duration::from_secs(1))).input_pricing_cap(true),
            None
        );
        assert_eq!(
            Meter::new(Budget::Time(Duration::from_secs(1))).input_pricing_cap(false),
            None
        );
    }
}
