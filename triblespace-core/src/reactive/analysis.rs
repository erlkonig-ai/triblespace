//! Static structure reconstruction and FKMP weak-acyclicity termination analysis
//! for flat Avalanche (`reactive`) programs.
//!
//! Avalanche programs are stored as flat, un-nested rule tribles. This module
//! reconstructs their implicit dataflow structure purely from those facts:
//!
//! - **Attribute roles:** external inputs (read only), derived intermediates
//!   (both read and written), and terminal outputs (written only).
//! - **Rule activation strata:** Tarjan strongly connected components of the
//!   implicit producer-to-consumer activation graph, ordered topologically from
//!   upstream producers to downstream consumers.
//! - **Weak-acyclicity termination check (Fagin-Kolaitis-Miller-Popa):**
//!   builds the `(attribute, Subject | Object)` position dependency graph with
//!   `Copy` vs `Construct` edges (propagating through nested `core` entities and
//!   recognising literal-bounded cores as finite). Because a live
//!   [`super::Environment`] re-decodes selected revisions from `self.facts` on
//!   each new batch, any selected rule that writes a `reactive::schema`
//!   rule-vocabulary attribute is conservatively classified as
//!   [`TerminationVerdict::DynamicProgram`]. Otherwise, if no strongly
//!   connected component contains a `Construct` edge, the program is classified
//!   as [`TerminationVerdict::WeaklyAcyclic`]: under a fixed decoded program
//!   (no external mutation of selected rule definitions), a finite input fact
//!   set, and successful evaluation (no runtime `Error` / blob read error),
//!   execution is guaranteed to quiesce. Any cyclic `Construct` component is
//!   surfaced explicitly as [`TerminationVerdict::PotentialAvalanche`].
//! - **Backward slicing:** syntactic attribute-level may-dependence
//!   over-approximation from any target attribute back to every selected rule
//!   and external input attribute that can reach it along producer-to-consumer
//!   attribute edges (potential contributors, not semantic necessity).

use std::collections::{BTreeMap, BTreeSet};

use crate::id::Id;
use crate::trible::TribleSet;

use super::{program_vocabulary_attributes, DecodedRule, Error};

/// Position of a value inside a trible `(Subject, attribute, Object)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Subject,
    Object,
}

/// One node in the FKMP attribute-position dependency graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position {
    pub attribute: Id,
    pub role: Role,
}

/// Whether a position dependency copies an existing value or constructs a fresh
/// content-addressed entity via a `core` clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EdgeKind {
    /// Value flows unchanged from matched input to emitted output.
    Copy,
    /// Value feeds into the deterministic BLAKE3 `core` identity of `term`.
    Construct { term: Id },
}

/// A directed edge in the FKMP attribute-position dependency graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DependencyEdge {
    pub from: Position,
    pub to: Position,
    pub rule: Id,
    pub kind: EdgeKind,
}

/// A strongly connected component of attribute positions containing at least one
/// `Construct` edge (potentially unbounded BLAKE3 entity creation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConstructCycle {
    pub positions: BTreeSet<Position>,
    pub construct_edges: Vec<DependencyEdge>,
}

/// Static termination classification for a selected set of Avalanche rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminationVerdict {
    /// No selected rule writes `reactive::schema` rule-vocabulary attributes and
    /// no cycle in the position dependency graph contains a `Construct` edge.
    ///
    /// **Preconditions:** guarantees quiescence for a fixed decoded program (no
    /// external `Environment::extend` mutating selected rule definitions between
    /// batches), a finite input fact set, and successful evaluation (no runtime
    /// `Error` or blob-reader error).
    WeaklyAcyclic {
        /// Maximum number of `Construct` edges along any path in the position graph.
        max_construct_rank: usize,
        /// Number of cyclic strongly connected components containing only `Copy` edges.
        cyclic_copy_sccs: usize,
    },
    /// At least one selected rule writes a `reactive::schema` rule-vocabulary
    /// attribute, so a live [`super::Environment`] may re-decode a different
    /// program on a subsequent batch. Static weak-acyclicity cannot certify a
    /// self-modifying program.
    DynamicProgram {
        /// Selected rules that emit one or more `reactive::schema` attributes,
        /// mapped to the rule-vocabulary attributes each writes.
        program_writing_rules: BTreeMap<Id, BTreeSet<Id>>,
    },
    /// At least one strongly connected component contains a `Construct` edge, so
    /// repeated firing may synthesize unbounded fresh BLAKE3 entity IDs.
    PotentialAvalanche {
        construct_cycles: Vec<ConstructCycle>,
    },
}

/// One strongly connected component of the implicit rule-activation graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stratum {
    pub rules: BTreeSet<Id>,
    /// True when the stratum contains a cycle (more than one rule or a self-activating rule).
    pub cyclic: bool,
}

/// Syntactic attribute-level backward may-dependence slice from a single target
/// attribute.
///
/// This is a sound over-approximation at attribute granularity: for disjunctive
/// producers (`A -> T` and `B -> T`) or literal-disjoint rules, all syntactically
/// reaching rules and external input attributes are included even when a subset
/// would suffice semantically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackwardSlice {
    pub target: Id,
    /// Selected rules that can syntactically reach `target` via attribute edges.
    pub rules: BTreeSet<Id>,
    /// Attributes encountered along backward attribute edges from `target`.
    pub attributes: BTreeSet<Id>,
    /// External input attributes that can syntactically reach `target` (may-dependence,
    /// not semantic necessity).
    pub external_inputs: BTreeSet<Id>,
}

/// Complete static reconstruction of an Avalanche program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramAnalysis {
    pub rules: BTreeSet<Id>,
    pub external_inputs: BTreeSet<Id>,
    pub derived_intermediates: BTreeSet<Id>,
    pub terminal_outputs: BTreeSet<Id>,
    pub rule_inputs: BTreeMap<Id, BTreeSet<Id>>,
    pub rule_outputs: BTreeMap<Id, BTreeSet<Id>>,
    pub rule_activations: BTreeMap<Id, BTreeSet<Id>>,
    pub strata: Vec<Stratum>,
    pub dependency_edges: Vec<DependencyEdge>,
    pub termination: TerminationVerdict,
}

impl ProgramAnalysis {
    /// Returns `true` when the program is statically proven weakly acyclic
    /// (fixed non-self-modifying decoded program, no cyclic `Construct` SCC).
    /// See [`TerminationVerdict::WeaklyAcyclic`] for exact preconditions.
    pub fn is_weakly_acyclic(&self) -> bool {
        matches!(self.termination, TerminationVerdict::WeaklyAcyclic { .. })
    }

    /// Compute the syntactic attribute-level backward may-dependence slice for
    /// `target`: every selected rule, attribute, and external input attribute
    /// that can reach `target` along producer-to-consumer attribute edges.
    ///
    /// Because joins, disjunctions, and literal constraints are not evaluated
    /// semantically, returned rules and external inputs are potential
    /// contributors (may-dependence), not necessary conditions.
    pub fn backward_slice(&self, target: Id) -> BackwardSlice {
        let mut visited_attrs = BTreeSet::new();
        let mut slice_rules = BTreeSet::new();
        let mut worklist = Vec::new();
        visited_attrs.insert(target);
        worklist.push(target);

        while let Some(attr) = worklist.pop() {
            for (&rule, outputs) in &self.rule_outputs {
                if outputs.contains(&attr) && slice_rules.insert(rule) {
                    if let Some(inputs) = self.rule_inputs.get(&rule) {
                        for &in_attr in inputs {
                            if visited_attrs.insert(in_attr) {
                                worklist.push(in_attr);
                            }
                        }
                    }
                }
            }
        }

        let external_inputs = visited_attrs
            .intersection(&self.external_inputs)
            .copied()
            .collect();

        BackwardSlice {
            target,
            rules: slice_rules,
            attributes: visited_attrs,
            external_inputs,
        }
    }
}

/// Statically decode and analyze a selected set of Avalanche rule revisions
/// from `facts` using the exact same decoding and core-resolution rules as
/// [`super::Environment`].
pub fn analyze(
    facts: &TribleSet,
    revisions: impl IntoIterator<Item = Id>,
) -> Result<ProgramAnalysis, Error> {
    let rules: BTreeSet<Id> = revisions.into_iter().collect();
    let mut decoded = Vec::with_capacity(rules.len());
    for &revision in &rules {
        let rule = DecodedRule::decode(facts, revision)?;
        let (compute_order, core_order) = rule.resolve_computes_and_cores()?;
        decoded.push((rule, compute_order, core_order));
    }

    let mut rule_inputs: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
    let mut rule_outputs: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
    let mut all_inputs: BTreeSet<Id> = BTreeSet::new();
    let mut all_outputs: BTreeSet<Id> = BTreeSet::new();
    let mut positions: BTreeSet<Position> = BTreeSet::new();
    let mut dependency_edges: Vec<DependencyEdge> = Vec::new();

    for (rule, compute_order, core_order) in &decoded {
        let rev = rule.revision;
        let mut r_in = BTreeSet::new();
        let mut r_out = BTreeSet::new();
        let mut term_input_positions: BTreeMap<Id, BTreeSet<Position>> = BTreeMap::new();

        for &(subj, pred, obj) in &rule.body {
            r_in.insert(pred);
            all_inputs.insert(pred);
            let s_pos = Position {
                attribute: pred,
                role: Role::Subject,
            };
            let o_pos = Position {
                attribute: pred,
                role: Role::Object,
            };
            positions.insert(s_pos);
            positions.insert(o_pos);
            // Terms constrained by `r::literal` range over a fixed finite constant set
            // in the immutable program and cannot carry unbounded constructed IDs.
            if !rule.literal_terms.contains(&subj) {
                term_input_positions.entry(subj).or_default().insert(s_pos);
            }
            if !rule.literal_terms.contains(&obj) {
                term_input_positions.entry(obj).or_default().insert(o_pos);
            }
        }

        // Propagate input positions transitively through topologically ordered compute
        // clauses. A compute clause can synthesize fresh scalar values (e.g. `x + 1`),
        // so its dependencies carry `Construct` edges in the FKMP position graph just
        // like BLAKE3 `core` terms.
        let mut compute_deps: BTreeMap<Id, BTreeSet<Position>> = BTreeMap::new();
        // A generated tick is derived from its interval, including through later computations.
        for &(window, tick) in &rule.clock {
            if !rule.bound.contains(&tick) {
                compute_deps.entry(tick).or_default().extend(
                    term_input_positions
                        .get(&window)
                        .into_iter()
                        .flatten()
                        .copied(),
                );
            }
        }
        for compute in compute_order {
            let mut deps = BTreeSet::new();
            for operand in [compute.left, compute.right] {
                if let Some(nested) = compute_deps.get(&operand) {
                    deps.extend(nested.iter().copied());
                } else if let Some(in_pos) = term_input_positions.get(&operand) {
                    deps.extend(in_pos.iter().copied());
                }
            }
            compute_deps.insert(compute.output, deps);
        }

        // Propagate input positions transitively through topologically ordered core terms.
        // A core whose fields depend solely on literal-constrained terms has an empty
        // dependency set because it can synthesize only finitely many constant IDs.
        let mut core_deps: BTreeMap<Id, BTreeSet<Position>> = BTreeMap::new();
        for &core_term in core_order {
            let mut deps = BTreeSet::new();
            if let Some(fields) = rule.cores.get(&core_term) {
                for &(_, obj) in fields {
                    if let Some(nested) = core_deps.get(&obj) {
                        deps.extend(nested.iter().copied());
                    } else if let Some(computed) = compute_deps.get(&obj) {
                        deps.extend(computed.iter().copied());
                    } else if let Some(in_pos) = term_input_positions.get(&obj) {
                        deps.extend(in_pos.iter().copied());
                    }
                }
            }
            core_deps.insert(core_term, deps);
        }

        // Collect all emitted triples: intrinsic `core` rows plus `emits` templates.
        let mut emitted_clauses: Vec<(Id, Id, Id)> = Vec::new();
        for (&subj, fields) in &rule.cores {
            for &(pred, obj) in fields {
                emitted_clauses.push((subj, pred, obj));
            }
        }
        emitted_clauses.extend(rule.templates.iter().copied());

        for (subj, pred, obj) in emitted_clauses {
            r_out.insert(pred);
            all_outputs.insert(pred);
            for (term, role) in [(subj, Role::Subject), (obj, Role::Object)] {
                let to = Position {
                    attribute: pred,
                    role,
                };
                positions.insert(to);
                if let Some(deps) = core_deps.get(&term).or_else(|| compute_deps.get(&term)) {
                    for &from in deps {
                        dependency_edges.push(DependencyEdge {
                            from,
                            to,
                            rule: rev,
                            kind: EdgeKind::Construct { term },
                        });
                    }
                } else if let Some(in_pos) = term_input_positions.get(&term) {
                    for &from in in_pos {
                        dependency_edges.push(DependencyEdge {
                            from,
                            to,
                            rule: rev,
                            kind: EdgeKind::Copy,
                        });
                    }
                }
            }
        }

        rule_inputs.insert(rev, r_in);
        rule_outputs.insert(rev, r_out);
    }

    dependency_edges.sort();
    dependency_edges.dedup();

    let external_inputs: BTreeSet<Id> = all_inputs.difference(&all_outputs).copied().collect();
    let derived_intermediates: BTreeSet<Id> =
        all_inputs.intersection(&all_outputs).copied().collect();
    let terminal_outputs: BTreeSet<Id> = all_outputs.difference(&all_inputs).copied().collect();

    // Build implicit producer -> consumer rule activation graph.
    let mut rule_activations: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
    for &u in &rules {
        let mut targets = BTreeSet::new();
        if let Some(outs) = rule_outputs.get(&u) {
            for &v in &rules {
                if let Some(ins) = rule_inputs.get(&v) {
                    if outs.intersection(ins).next().is_some() {
                        targets.insert(v);
                    }
                }
            }
        }
        rule_activations.insert(u, targets);
    }

    let rule_sccs = tarjan_sccs_topological(&rules, &rule_activations);
    let strata: Vec<Stratum> = rule_sccs
        .into_iter()
        .map(|scc| {
            let cyclic = scc.len() > 1
                || scc.iter().any(|r| {
                    rule_activations
                        .get(r)
                        .is_some_and(|targets| targets.contains(r))
                });
            Stratum { rules: scc, cyclic }
        })
        .collect();

    // Build adjacency map for FKMP position dependency graph and run Tarjan SCCs.
    let mut pos_adj: BTreeMap<Position, BTreeSet<Position>> = BTreeMap::new();
    for &p in &positions {
        pos_adj.entry(p).or_default();
    }
    for edge in &dependency_edges {
        pos_adj.entry(edge.from).or_default().insert(edge.to);
    }
    let pos_sccs = tarjan_sccs_topological(&positions, &pos_adj);
    let mut pos_to_scc: BTreeMap<Position, usize> = BTreeMap::new();
    for (idx, scc) in pos_sccs.iter().enumerate() {
        for &p in scc {
            pos_to_scc.insert(p, idx);
        }
    }

    let mut construct_cycles = Vec::new();
    let mut cyclic_copy_sccs = 0usize;
    for (idx, scc) in pos_sccs.iter().enumerate() {
        let mut has_internal_edge = false;
        let mut scc_construct_edges = Vec::new();
        for &edge in &dependency_edges {
            if pos_to_scc[&edge.from] == idx && pos_to_scc[&edge.to] == idx {
                has_internal_edge = true;
                if matches!(edge.kind, EdgeKind::Construct { .. }) {
                    scc_construct_edges.push(edge);
                }
            }
        }
        if !scc_construct_edges.is_empty() {
            construct_cycles.push(ConstructCycle {
                positions: scc.clone(),
                construct_edges: scc_construct_edges,
            });
        } else if has_internal_edge {
            cyclic_copy_sccs += 1;
        }
    }

    let vocab: BTreeSet<Id> = program_vocabulary_attributes().into_iter().collect();
    let mut program_writing_rules: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
    for (&rule, outputs) in &rule_outputs {
        let written: BTreeSet<Id> = outputs.intersection(&vocab).copied().collect();
        if !written.is_empty() {
            program_writing_rules.insert(rule, written);
        }
    }

    let termination = if !program_writing_rules.is_empty() {
        TerminationVerdict::DynamicProgram {
            program_writing_rules,
        }
    } else if !construct_cycles.is_empty() {
        TerminationVerdict::PotentialAvalanche { construct_cycles }
    } else {
        // Compute longest Construct-weighted path across the SCC DAG (topological order).
        let mut rank = vec![0usize; pos_sccs.len()];
        let mut edges_by_from_scc: Vec<Vec<(usize, usize)>> = vec![Vec::new(); pos_sccs.len()];
        for &edge in &dependency_edges {
            let u = pos_to_scc[&edge.from];
            let v = pos_to_scc[&edge.to];
            if u != v {
                let w = usize::from(matches!(edge.kind, EdgeKind::Construct { .. }));
                edges_by_from_scc[u].push((v, w));
            }
        }
        for u in 0..pos_sccs.len() {
            let ru = rank[u];
            for &(v, w) in &edges_by_from_scc[u] {
                rank[v] = rank[v].max(ru + w);
            }
        }
        let max_construct_rank = rank.into_iter().max().unwrap_or(0);
        TerminationVerdict::WeaklyAcyclic {
            max_construct_rank,
            cyclic_copy_sccs,
        }
    };

    Ok(ProgramAnalysis {
        rules,
        external_inputs,
        derived_intermediates,
        terminal_outputs,
        rule_inputs,
        rule_outputs,
        rule_activations,
        strata,
        dependency_edges,
        termination,
    })
}

/// Deterministic Tarjan SCC decomposition returned in topological order
/// (upstream sources strictly precede downstream targets).
fn tarjan_sccs_topological<N: Copy + Ord>(
    nodes: &BTreeSet<N>,
    adj: &BTreeMap<N, BTreeSet<N>>,
) -> Vec<BTreeSet<N>> {
    struct State<'a, N: Copy + Ord> {
        adj: &'a BTreeMap<N, BTreeSet<N>>,
        next_index: usize,
        indices: BTreeMap<N, usize>,
        lowlink: BTreeMap<N, usize>,
        stack: Vec<N>,
        on_stack: BTreeSet<N>,
        // Tarjan emits SCCs in reverse topological order (sinks first).
        reverse_sccs: Vec<BTreeSet<N>>,
    }

    fn strongconnect<N: Copy + Ord>(v: N, st: &mut State<'_, N>) {
        let idx = st.next_index;
        st.next_index += 1;
        st.indices.insert(v, idx);
        st.lowlink.insert(v, idx);
        st.stack.push(v);
        st.on_stack.insert(v);

        if let Some(neighbors) = st.adj.get(&v) {
            for &w in neighbors {
                if !st.indices.contains_key(&w) {
                    strongconnect(w, st);
                    let lw = st.lowlink[&w];
                    let lv = st.lowlink.get_mut(&v).unwrap();
                    if lw < *lv {
                        *lv = lw;
                    }
                } else if st.on_stack.contains(&w) {
                    let iw = st.indices[&w];
                    let lv = st.lowlink.get_mut(&v).unwrap();
                    if iw < *lv {
                        *lv = iw;
                    }
                }
            }
        }

        if st.lowlink[&v] == st.indices[&v] {
            let mut scc = BTreeSet::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack.remove(&w);
                scc.insert(w);
                if w == v {
                    break;
                }
            }
            st.reverse_sccs.push(scc);
        }
    }

    let mut st = State {
        adj,
        next_index: 0,
        indices: BTreeMap::new(),
        lowlink: BTreeMap::new(),
        stack: Vec::new(),
        on_stack: BTreeSet::new(),
        reverse_sccs: Vec::new(),
    };

    for &node in nodes {
        if !st.indices.contains_key(&node) {
            strongconnect(node, &mut st);
        }
    }

    st.reverse_sccs.reverse();
    st.reverse_sccs
}
