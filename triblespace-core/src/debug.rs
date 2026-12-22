/// Diagnostic wrappers for the query engine used in tests.
pub mod query {
    use crate::query::Binding;
    use crate::query::Candidates;
    use crate::query::Cardinality;
    use crate::query::Constraint;
    use crate::query::Frontier;
    use crate::query::ProposalBuffer;
    use crate::query::VariableId;
    use crate::query::VariableSet;
    use std::cell::RefCell;
    use std::rc::Rc;

    /// Constraint wrapper that records which variables are proposed during query execution.
    pub struct DebugConstraint<C> {
        /// The underlying constraint being observed.
        pub constraint: C,
        /// Shared log of variable ids in the order they were proposed.
        pub record: Rc<RefCell<Vec<VariableId>>>,
    }

    impl<C> DebugConstraint<C> {
        /// Wraps `constraint` and appends every proposed variable id to `record`.
        pub fn new(constraint: C, record: Rc<RefCell<Vec<VariableId>>>) -> Self {
            DebugConstraint { constraint, record }
        }
    }

    impl<'a, C: Constraint<'a>> Constraint<'a> for DebugConstraint<C> {
        fn variables(&self) -> VariableSet {
            self.constraint.variables()
        }

        fn estimate(&self, variable: VariableId, binding: &Binding) -> Option<usize> {
            self.constraint.estimate(variable, binding)
        }

        fn cardinality(&self, variable: VariableId, binding: &Binding) -> Option<Cardinality> {
            self.constraint.cardinality(variable, binding)
        }

        fn propose(
            &self,
            variable: VariableId,
            frontier: &Frontier<'_>,
            proposals: &mut ProposalBuffer,
        ) {
            self.record.borrow_mut().push(variable);
            self.constraint.propose(variable, frontier, proposals);
        }

        fn confirm(
            &self,
            variable: VariableId,
            frontier: &Frontier<'_>,
            cands: &mut Candidates<'_>,
        ) {
            self.constraint.confirm(variable, frontier, cands);
        }

        fn satisfied(&self, binding: &Binding) -> bool {
            self.constraint.satisfied(binding)
        }

        fn influence(&self, variable: VariableId) -> VariableSet {
            self.constraint.influence(variable)
        }
    }

    /// Constraint wrapper that overrides cardinality estimates for selected variables.
    pub struct EstimateOverrideConstraint<C> {
        /// The underlying constraint whose estimates may be overridden.
        pub constraint: C,
        /// Per-variable estimate overrides; `None` falls through to the inner constraint.
        pub estimates: [Option<usize>; 128],
    }

    impl<C> EstimateOverrideConstraint<C> {
        /// Creates a wrapper with no estimate overrides.
        pub fn new(constraint: C) -> Self {
            EstimateOverrideConstraint {
                constraint,
                estimates: [None; 128],
            }
        }

        /// Creates a wrapper with the given estimate override array.
        pub fn with_estimates(constraint: C, estimates: [Option<usize>; 128]) -> Self {
            EstimateOverrideConstraint {
                constraint,
                estimates,
            }
        }

        /// Overrides the cardinality estimate for `variable`.
        pub fn set_estimate(&mut self, variable: VariableId, estimate: usize) {
            self.estimates[variable] = Some(estimate);
        }
    }

    impl<'a, C: Constraint<'a>> Constraint<'a> for EstimateOverrideConstraint<C> {
        fn variables(&self) -> VariableSet {
            self.constraint.variables()
        }

        fn estimate(&self, variable: VariableId, binding: &Binding) -> Option<usize> {
            self.estimates[variable].or_else(|| self.constraint.estimate(variable, binding))
        }

        fn propose(
            &self,
            variable: VariableId,
            frontier: &Frontier<'_>,
            proposals: &mut ProposalBuffer,
        ) {
            self.constraint.propose(variable, frontier, proposals);
        }

        fn confirm(
            &self,
            variable: VariableId,
            frontier: &Frontier<'_>,
            cands: &mut Candidates<'_>,
        ) {
            self.constraint.confirm(variable, frontier, cands);
        }

        fn satisfied(&self, binding: &Binding) -> bool {
            self.constraint.satisfied(binding)
        }

        fn influence(&self, variable: VariableId) -> VariableSet {
            self.constraint.influence(variable)
        }
    }
}

/// Same-thread wall time and Linux `RUSAGE_THREAD` fault/block deltas around
/// synchronous batches. Counts on one TID exclude work spawned elsewhere.
pub mod thread_usage {
    use std::time::{Duration, Instant};

    /// Thresholds for reporting a synchronous batch as heavy: 1,000 major
    /// faults, 8 MiB of 512-byte input blocks, or 500 ms wall time.
    pub const HEAVY_MAJFLT: u64 = 1_000;
    pub const HEAVY_INBLOCK: u64 = 16_384;
    pub const HEAVY_ELAPSED: Duration = Duration::from_millis(500);

    #[derive(Clone, Copy, Debug)]
    pub struct ThreadUsageSample {
        instant: Instant,
        tid: Option<u64>,
        rusage: Option<RawThreadRusage>,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct RawThreadRusage {
        majflt: u64,
        inblock: u64,
        user_ns: u128,
        sys_ns: u128,
    }

    /// Elapsed wall time and, on Linux, same-thread `RUSAGE_THREAD` deltas.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct ThreadUsageDelta {
        pub tid: Option<u64>,
        pub elapsed: Duration,
        pub majflt: Option<u64>,
        pub inblock: Option<u64>,
        pub user_ns: Option<u128>,
        pub sys_ns: Option<u128>,
    }

    impl ThreadUsageSample {
        pub fn now() -> Self {
            Self {
                instant: Instant::now(),
                tid: current_tid(),
                rusage: current_thread_rusage(),
            }
        }

        pub fn elapsed(&self) -> ThreadUsageDelta {
            let now = Self::now();
            let (majflt, inblock, user_ns, sys_ns) = match (self.rusage, now.rusage) {
                (Some(before), Some(after)) => (
                    Some(after.majflt.saturating_sub(before.majflt)),
                    Some(after.inblock.saturating_sub(before.inblock)),
                    Some(after.user_ns.saturating_sub(before.user_ns)),
                    Some(after.sys_ns.saturating_sub(before.sys_ns)),
                ),
                _ => (None, None, None, None),
            };
            ThreadUsageDelta {
                tid: now.tid.or(self.tid),
                elapsed: now.instant.saturating_duration_since(self.instant),
                majflt,
                inblock,
                user_ns,
                sys_ns,
            }
        }
    }

    impl ThreadUsageDelta {
        /// Linux `task_io_get_inblock` reports `read_bytes >> 9` (512-byte blocks).
        pub fn read_bytes(&self) -> Option<u64> {
            self.inblock.map(|blocks| blocks.saturating_mul(512))
        }

        pub fn is_heavy(&self) -> bool {
            self.majflt.is_some_and(|m| m >= HEAVY_MAJFLT)
                || self.inblock.is_some_and(|b| b >= HEAVY_INBLOCK)
                || self.elapsed >= HEAVY_ELAPSED
        }
    }

    /// Accumulator for non-nested same-thread sub-spans inside an outer span.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct ThreadUsageTotals {
        pub elapsed: Duration,
        pub majflt: u64,
        pub inblock: u64,
        pub user_ns: u128,
        pub sys_ns: u128,
    }

    impl ThreadUsageTotals {
        pub fn add(&mut self, delta: &ThreadUsageDelta) {
            self.elapsed = self.elapsed.saturating_add(delta.elapsed);
            if let Some(m) = delta.majflt {
                self.majflt = self.majflt.saturating_add(m);
            }
            if let Some(b) = delta.inblock {
                self.inblock = self.inblock.saturating_add(b);
            }
            if let Some(u) = delta.user_ns {
                self.user_ns = self.user_ns.saturating_add(u);
            }
            if let Some(s) = delta.sys_ns {
                self.sys_ns = self.sys_ns.saturating_add(s);
            }
        }

        /// Unattributed remainder of `outer` outside the recorded non-nested sub-spans.
        pub fn remainder_of(&self, outer: &ThreadUsageDelta) -> ThreadUsageDelta {
            ThreadUsageDelta {
                tid: outer.tid,
                elapsed: outer.elapsed.saturating_sub(self.elapsed),
                majflt: outer.majflt.map(|m| m.saturating_sub(self.majflt)),
                inblock: outer.inblock.map(|b| b.saturating_sub(self.inblock)),
                user_ns: outer.user_ns.map(|u| u.saturating_sub(self.user_ns)),
                sys_ns: outer.sys_ns.map(|s| s.saturating_sub(self.sys_ns)),
            }
        }
    }

    fn current_tid() -> Option<u64> {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: SYS_gettid is a thread-safe Linux syscall with no arguments.
            let tid = unsafe { libc::syscall(libc::SYS_gettid) };
            u64::try_from(tid).ok()
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    fn current_thread_rusage() -> Option<RawThreadRusage> {
        #[cfg(target_os = "linux")]
        {
            let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
            // SAFETY: getrusage writes a full rusage to this aligned buffer on success.
            if unsafe { libc::getrusage(libc::RUSAGE_THREAD, usage.as_mut_ptr()) } != 0 {
                return None;
            }
            // SAFETY: the preceding successful call initialized the buffer.
            let usage = unsafe { usage.assume_init() };
            let user_ns = timeval_ns(usage.ru_utime)?;
            let sys_ns = timeval_ns(usage.ru_stime)?;
            let majflt = u64::try_from(usage.ru_majflt).ok()?;
            let inblock = u64::try_from(usage.ru_inblock).ok()?;
            Some(RawThreadRusage {
                majflt,
                inblock,
                user_ns,
                sys_ns,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    #[cfg(target_os = "linux")]
    fn timeval_ns(value: libc::timeval) -> Option<u128> {
        let seconds = u128::try_from(value.tv_sec).ok()?;
        let micros = u128::try_from(value.tv_usec).ok()?;
        if micros >= 1_000_000 {
            return None;
        }
        seconds
            .checked_mul(1_000_000_000)?
            .checked_add(micros * 1_000)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn read_bytes_and_heavy_thresholds_and_remainder() {
            let light = ThreadUsageDelta {
                tid: Some(42),
                elapsed: Duration::from_millis(10),
                majflt: Some(5),
                inblock: Some(16),
                user_ns: Some(1_000),
                sys_ns: Some(2_000),
            };
            assert_eq!(light.read_bytes(), Some(8_192));
            assert!(!light.is_heavy());

            let heavy_faults = ThreadUsageDelta {
                majflt: Some(HEAVY_MAJFLT),
                ..light
            };
            assert!(heavy_faults.is_heavy());

            let heavy_blocks = ThreadUsageDelta {
                inblock: Some(HEAVY_INBLOCK),
                ..light
            };
            assert!(heavy_blocks.is_heavy());

            let outer = ThreadUsageDelta {
                tid: Some(42),
                elapsed: Duration::from_millis(900),
                majflt: Some(1_500),
                inblock: Some(20_000),
                user_ns: Some(50_000),
                sys_ns: Some(100_000),
            };
            let mut totals = ThreadUsageTotals::default();
            totals.add(&ThreadUsageDelta {
                tid: Some(42),
                elapsed: Duration::from_millis(300),
                majflt: Some(400),
                inblock: Some(2_000),
                user_ns: Some(10_000),
                sys_ns: Some(20_000),
            });
            let rem = totals.remainder_of(&outer);
            assert_eq!(rem.elapsed, Duration::from_millis(600));
            assert_eq!(rem.majflt, Some(1_100));
            assert_eq!(rem.inblock, Some(18_000));
            assert_eq!(rem.read_bytes(), Some(18_000 * 512));
            assert!(rem.is_heavy());
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn linux_thread_usage_sample_reports_tid_and_rusage() {
            let before = ThreadUsageSample::now();
            let delta = before.elapsed();
            assert!(delta.tid.is_some());
            assert!(delta.majflt.is_some());
            assert!(delta.inblock.is_some());
            assert!(delta.user_ns.is_some());
            assert!(delta.sys_ns.is_some());
        }
    }
}
