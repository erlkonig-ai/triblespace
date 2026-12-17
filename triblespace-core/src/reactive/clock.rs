//! The virtual clock contains a point for each elapsed TAI nanosecond.
//! A rule supplies a closed interval and may also bind the point. Keep the
//! unbound part as a cursor, including when a firing budget interrupts it.

use super::{Binding, Id, Inline, NsTAIInterval, RawInline, TryFromInline};
use std::collections::BTreeMap;

fn interval(raw: RawInline) -> Option<(i128, i128)> {
    <(i128, i128)>::try_from_inline(&Inline::<NsTAIInterval>::new(raw)).ok()
}

fn point(nanos: i128) -> RawInline {
    use crate::inline::TryToInline;
    let value: Inline<NsTAIInterval> = (nanos, nanos).try_to_inline().expect("point interval");
    value.raw
}

pub(super) fn note_deadline(next: &mut Option<i128>, deadline: i128) {
    *next = Some(next.map_or(deadline, |old| old.min(deadline)));
}

struct Dimension {
    slot: usize,
    first: i128,
    current: i128,
    last: i128,
}

pub(super) struct Matches {
    binding: Binding,
    dimensions: Vec<Dimension>,
    exhausted: bool,
}

impl Matches {
    /// Each interval is bound by the data query. Repeated occurrences of the
    /// same tick intersect their intervals before enumeration.
    pub(super) fn new(
        mut binding: Binding,
        clauses: &[(Id, Id)],
        now: i128,
        next: &mut Option<i128>,
    ) -> Option<Self> {
        let value = |term| {
            binding
                .binary_search_by_key(&term, |&(id, _)| id)
                .ok()
                .map(|pos| binding[pos].1)
        };
        // A deadline joined against itself is a membership test: no tick cursor
        // or interval map is needed, regardless of its distance from the epoch.
        if let [(window, tick)] = clauses {
            if let Some(raw) = value(*tick) {
                let (lo, hi) = interval(value(*window)?)?;
                let (t, end) = interval(raw)?;
                if t != end || t < lo || t > hi {
                    return None;
                }
                if t > now {
                    note_deadline(next, t);
                    return None;
                }
                return Some(Self {
                    binding,
                    dimensions: Vec::new(),
                    exhausted: false,
                });
            }
        }
        let mut ranges: BTreeMap<Id, (i128, i128)> = BTreeMap::new();
        for &(window, tick) in clauses {
            let (mut lo, mut hi) = interval(value(window)?)?;
            if let Some(raw) = value(tick) {
                let (t, end) = interval(raw)?;
                if t != end {
                    return None;
                }
                lo = lo.max(t);
                hi = hi.min(t);
            }
            let r = ranges.entry(tick).or_insert((lo, hi));
            r.0 = r.0.max(lo);
            r.1 = r.1.min(hi);
            if r.0 > r.1 {
                return None;
            }
        }
        let first = ranges.values().map(|r| r.0).max()?;
        if first > now {
            note_deadline(next, first);
            return None;
        }
        let mut ticks = Vec::new();
        for (tick, (first, last)) in ranges {
            if binding.binary_search_by_key(&tick, |&(id, _)| id).is_ok() {
                continue;
            }
            if last > now {
                note_deadline(next, now + 1);
            }
            ticks.push((tick, first, last.min(now)));
        }
        binding.extend(ticks.iter().map(|&(id, first, _)| (id, point(first))));
        binding.sort_unstable_by_key(|&(id, _)| id);
        let dimensions = ticks
            .into_iter()
            .map(|(id, first, last)| Dimension {
                slot: binding
                    .binary_search_by_key(&id, |&(term, _)| term)
                    .unwrap(),
                first,
                current: first,
                last,
            })
            .collect();
        Some(Self {
            binding,
            dimensions,
            exhausted: false,
        })
    }
}

impl Iterator for Matches {
    type Item = Binding;
    fn next(&mut self) -> Option<Self::Item> {
        if self.exhausted {
            return None;
        }
        if self.dimensions.is_empty() {
            self.exhausted = true;
            return Some(std::mem::take(&mut self.binding));
        }
        let result = self.binding.clone();
        for d in self.dimensions.iter_mut().rev() {
            if d.current < d.last {
                d.current += 1;
                self.binding[d.slot].1 = point(d.current);
                return Some(result);
            }
            d.current = d.first;
            self.binding[d.slot].1 = point(d.first);
        }
        self.exhausted = true;
        Some(result)
    }
}
