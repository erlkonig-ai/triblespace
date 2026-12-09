use std::collections::BTreeSet;

use triblespace_core::prelude::*;
use triblespace_core::reactive::analysis::{
    analyze, EdgeKind, Position, Role, TerminationVerdict,
};
use triblespace_core::reactive::{schema as r, Environment, Error, Progress};
use triblespace_core::trible::Trible;

fn insert_id(facts: &mut TribleSet, e: Id, a: Id, v: Id) {
    let v: Inline<inlineencodings::GenId> = v.to_inline();
    facts.insert(&Trible::force(&e, &a, &v));
}

fn add_clause(facts: &mut TribleSet, rev: Id, relation: Id, subj: Id, pred: Id, obj: Id) {
    let clause = *genid();
    insert_id(facts, rev, relation, clause);
    insert_id(facts, clause, r::subject.id(), subj);
    insert_id(facts, clause, r::predicate.id(), pred);
    insert_id(facts, clause, r::object.id(), obj);
}

fn new_rule(facts: &mut TribleSet) -> Id {
    let rev = *genid();
    insert_id(facts, rev, r::operation.id(), r::POSITIVE);
    rev
}

#[test]
fn flat_pipeline_reconstructs_external_inputs_strata_and_backward_slice() {
    // 3-stage flat program:
    //   R1 (ignite-like): matches (?tick @eligible ?goal), (?tick @quota_ok ?q)
    //                     core (?req @run_for ?goal); emits (?req @requested_in ?tick)
    //   R2 (dispatch):    matches (?req @run_for ?goal)
    //                     emits (?req @queued_goal ?goal)
    //   R3 (unrelated):   matches (?tick @ask_open ?q)
    //                     core (?nudge @nudge_about ?q)
    let mut facts = TribleSet::new();
    let [eligible, quota_ok, run_for, requested_in, queued_goal, ask_open, nudge_about] =
        std::array::from_fn(|_| *genid());

    let r1 = new_rule(&mut facts);
    let [t1, g1, q1, req1] = std::array::from_fn(|_| *genid());
    add_clause(&mut facts, r1, r::matches.id(), t1, eligible, g1);
    add_clause(&mut facts, r1, r::matches.id(), t1, quota_ok, q1);
    add_clause(&mut facts, r1, r::core.id(), req1, run_for, g1);
    add_clause(&mut facts, r1, r::emits.id(), req1, requested_in, t1);

    let r2 = new_rule(&mut facts);
    let [req2, g2] = std::array::from_fn(|_| *genid());
    add_clause(&mut facts, r2, r::matches.id(), req2, run_for, g2);
    add_clause(&mut facts, r2, r::emits.id(), req2, queued_goal, g2);

    let r3 = new_rule(&mut facts);
    let [t3, q3, n3] = std::array::from_fn(|_| *genid());
    add_clause(&mut facts, r3, r::matches.id(), t3, ask_open, q3);
    add_clause(&mut facts, r3, r::core.id(), n3, nudge_about, q3);

    // Feed rules in scrambled order to verify strata reconstruction does not depend on input order.
    let analysis = analyze(&facts, [r2, r3, r1]).unwrap();
    assert!(analysis.is_weakly_acyclic());
    assert_eq!(
        analysis.external_inputs,
        BTreeSet::from([eligible, quota_ok, ask_open])
    );
    assert_eq!(analysis.derived_intermediates, BTreeSet::from([run_for]));
    assert_eq!(
        analysis.terminal_outputs,
        BTreeSet::from([requested_in, queued_goal, nudge_about])
    );

    // R1 must precede R2 in topological strata order.
    let pos_r1 = analysis
        .strata
        .iter()
        .position(|s| s.rules.contains(&r1))
        .unwrap();
    let pos_r2 = analysis
        .strata
        .iter()
        .position(|s| s.rules.contains(&r2))
        .unwrap();
    assert!(pos_r1 < pos_r2, "upstream producer R1 must precede consumer R2");
    assert!(analysis.strata.iter().all(|s| !s.cyclic));

    assert_eq!(
        analysis.termination,
        TerminationVerdict::WeaklyAcyclic {
            max_construct_rank: 1,
            cyclic_copy_sccs: 0,
        }
    );

    // Backward slice of `queued_goal` is syntactic may-dependence at attribute granularity:
    // captures R1 + R2 and {eligible, quota_ok} while excluding unrelated R3 / ask_open.
    let slice = analysis.backward_slice(queued_goal);
    assert_eq!(slice.rules, BTreeSet::from([r1, r2]));
    assert_eq!(
        slice.external_inputs,
        BTreeSet::from([eligible, quota_ok])
    );
    assert!(!slice.rules.contains(&r3));
}

#[test]
fn copy_only_transitive_closure_is_weakly_acyclic_and_quiesces() {
    // R1: matches (?x @edge ?y) -> emits (?x @reach ?y)
    // R2: matches (?x @edge ?y), (?y @reach ?z) -> emits (?x @reach ?z)
    let mut facts = TribleSet::new();
    let [edge, reach] = std::array::from_fn(|_| *genid());

    let r1 = new_rule(&mut facts);
    let [x1, y1] = std::array::from_fn(|_| *genid());
    add_clause(&mut facts, r1, r::matches.id(), x1, edge, y1);
    add_clause(&mut facts, r1, r::emits.id(), x1, reach, y1);

    let r2 = new_rule(&mut facts);
    let [x2, y2, z2] = std::array::from_fn(|_| *genid());
    add_clause(&mut facts, r2, r::matches.id(), x2, edge, y2);
    add_clause(&mut facts, r2, r::matches.id(), y2, reach, z2);
    add_clause(&mut facts, r2, r::emits.id(), x2, reach, z2);

    let analysis = analyze(&facts, [r1, r2]).unwrap();
    assert!(analysis.is_weakly_acyclic());
    match &analysis.termination {
        TerminationVerdict::WeaklyAcyclic {
            max_construct_rank,
            cyclic_copy_sccs,
        } => {
            assert_eq!(*max_construct_rank, 0);
            assert!(*cyclic_copy_sccs >= 1, "reach forms a safe Copy-only cycle");
        }
        other => panic!("expected WeaklyAcyclic, got {other:?}"),
    }
    let r2_stratum = analysis
        .strata
        .iter()
        .find(|s| s.rules.contains(&r2))
        .unwrap();
    assert!(r2_stratum.cyclic, "R2 self-activates via reach");

    // Verify runtime quiescence on a cyclic 3-node graph A -> B -> C -> A.
    let [a, b, c] = std::array::from_fn(|_| *genid());
    insert_id(&mut facts, a, edge, b);
    insert_id(&mut facts, b, edge, c);
    insert_id(&mut facts, c, edge, a);
    let mut env = Environment::new();
    env.extend(&facts);
    env.select([r1, r2]);
    let res = env.advance(128).unwrap();
    assert_eq!(res.progress, Progress::Quiescent);
}

#[test]
fn cyclic_core_construction_flags_potential_avalanche_and_diverges_at_runtime() {
    // Diverging Skolem/BLAKE3 chain:
    //   matches (?x @step ?y)
    //   core    (?z @prev ?x)
    //   emits   (?z @step ?x)
    let mut facts = TribleSet::new();
    let [step, prev] = std::array::from_fn(|_| *genid());
    let r1 = new_rule(&mut facts);
    let [x, y, z] = std::array::from_fn(|_| *genid());
    add_clause(&mut facts, r1, r::matches.id(), x, step, y);
    add_clause(&mut facts, r1, r::core.id(), z, prev, x);
    add_clause(&mut facts, r1, r::emits.id(), z, step, x);

    let analysis = analyze(&facts, [r1]).unwrap();
    assert!(!analysis.is_weakly_acyclic());
    match &analysis.termination {
        TerminationVerdict::PotentialAvalanche { construct_cycles } => {
            assert_eq!(construct_cycles.len(), 1);
            let cyc = &construct_cycles[0];
            assert!(cyc.positions.contains(&Position {
                attribute: step,
                role: Role::Subject,
            }));
            assert!(cyc
                .construct_edges
                .iter()
                .any(|e| e.rule == r1 && e.kind == EdgeKind::Construct { term: z }));
        }
        other => panic!("expected PotentialAvalanche, got {other:?}"),
    }

    // Confirm runtime divergence: with one seed edge, advance(16) exhausts budget with 16 distinct fresh BLAKE3 IDs!
    let [seed_a, seed_b] = std::array::from_fn(|_| *genid());
    insert_id(&mut facts, seed_a, step, seed_b);
    let mut env = Environment::new();
    env.extend(&facts);
    env.select([r1]);
    let res = env.advance(16).unwrap();
    assert_eq!(res.progress, Progress::Pending);
    let created: BTreeSet<Id> = res.firings.iter().map(|f| f.constructed[&z]).collect();
    assert_eq!(created.len(), 16);
}

#[test]
fn nested_core_cycle_caught_and_literal_bounded_core_cycle_stays_weakly_acyclic() {
    // 1. Nested 2-hop core cycle: ?x -> ?z1 -> ?z2 -> (?z2 @step ?y) MUST be caught as PotentialAvalanche.
    let mut nested_facts = TribleSet::new();
    let [step, wrap1, wrap2] = std::array::from_fn(|_| *genid());
    let r_nest = new_rule(&mut nested_facts);
    let [x, y, z1, z2] = std::array::from_fn(|_| *genid());
    add_clause(&mut nested_facts, r_nest, r::matches.id(), x, step, y);
    add_clause(&mut nested_facts, r_nest, r::core.id(), z1, wrap1, x);
    add_clause(&mut nested_facts, r_nest, r::core.id(), z2, wrap2, z1);
    add_clause(&mut nested_facts, r_nest, r::emits.id(), z2, step, y);

    let nested = analyze(&nested_facts, [r_nest]).unwrap();
    assert!(
        !nested.is_weakly_acyclic(),
        "nested core cycle must be caught as PotentialAvalanche"
    );

    // 2. Literal-bounded core on a cycle: ?z depends ONLY on a constant literal ?k,
    //    so ?z can only take ONE fixed BLAKE3 ID -> WeaklyAcyclic and terminates!
    let mut lit_facts = TribleSet::new();
    let [step_l, tag_l] = std::array::from_fn(|_| *genid());
    let r_lit = new_rule(&mut lit_facts);
    let [xl, yl, kl, zl] = std::array::from_fn(|_| *genid());
    let const_val = *genid();
    add_clause(&mut lit_facts, r_lit, r::matches.id(), xl, step_l, yl);
    insert_id(&mut lit_facts, kl, r::literal.id(), const_val);
    add_clause(&mut lit_facts, r_lit, r::core.id(), zl, tag_l, kl);
    add_clause(&mut lit_facts, r_lit, r::emits.id(), zl, step_l, yl);

    let lit_analysis = analyze(&lit_facts, [r_lit]).unwrap();
    assert!(
        lit_analysis.is_weakly_acyclic(),
        "literal-only core produces one fixed ID and must be WeaklyAcyclic: {:?}",
        lit_analysis.termination
    );
    let [s1, s2] = std::array::from_fn(|_| *genid());
    insert_id(&mut lit_facts, s1, step_l, s2);
    let mut env = Environment::new();
    env.extend(&lit_facts);
    env.select([r_lit]);
    assert_eq!(env.advance(16).unwrap().progress, Progress::Quiescent);
}

#[test]
fn static_program_errors_match_environment_validation() {
    let mut facts = TribleSet::new();
    let bad_rev = new_rule(&mut facts);
    let [x, y, attr] = std::array::from_fn(|_| *genid());
    // BoundCore: x is matched AND used as core subject
    add_clause(&mut facts, bad_rev, r::matches.id(), x, attr, y);
    add_clause(&mut facts, bad_rev, r::core.id(), x, attr, y);
    assert!(matches!(
        analyze(&facts, [bad_rev]),
        Err(Error::BoundCore { revision, term }) if revision == bad_rev && term == x
    ));
}

#[test]
fn self_modifying_rule_writing_program_vocabulary_is_flagged_as_dynamic_program() {
    // A rule that emits a reactive::schema attribute (e.g., r::literal) can mutate a
    // selected revision before Environment::next_firing re-decodes it, so static
    // weak-acyclicity must conservatively refuse to certify quiescence.
    let mut facts = TribleSet::new();
    let seed = *genid();
    let r_meta = new_rule(&mut facts);
    let [x, y] = std::array::from_fn(|_| *genid());
    add_clause(&mut facts, r_meta, r::matches.id(), x, seed, y);
    add_clause(&mut facts, r_meta, r::emits.id(), x, r::literal.id(), y);

    let analysis = analyze(&facts, [r_meta]).unwrap();
    assert!(!analysis.is_weakly_acyclic());
    match &analysis.termination {
        TerminationVerdict::DynamicProgram {
            program_writing_rules,
        } => {
            assert_eq!(
                program_writing_rules.get(&r_meta),
                Some(&BTreeSet::from([r::literal.id()]))
            );
        }
        other => panic!("expected DynamicProgram, got {other:?}"),
    }
}

#[test]
fn backward_slice_is_syntactic_attribute_may_dependence_over_disjunctive_producers() {
    // Two independent rules A -> T and B -> T: either suffices semantically, and
    // syntactic attribute-level may-dependence conservatively includes both {A, B}.
    let mut facts = TribleSet::new();
    let [a, b, t, unrelated_in, unrelated_out] = std::array::from_fn(|_| *genid());

    let ra = new_rule(&mut facts);
    let [xa, ya] = std::array::from_fn(|_| *genid());
    add_clause(&mut facts, ra, r::matches.id(), xa, a, ya);
    add_clause(&mut facts, ra, r::emits.id(), xa, t, ya);

    let rb = new_rule(&mut facts);
    let [xb, yb] = std::array::from_fn(|_| *genid());
    add_clause(&mut facts, rb, r::matches.id(), xb, b, yb);
    add_clause(&mut facts, rb, r::emits.id(), xb, t, yb);

    let ru = new_rule(&mut facts);
    let [xu, yu] = std::array::from_fn(|_| *genid());
    add_clause(&mut facts, ru, r::matches.id(), xu, unrelated_in, yu);
    add_clause(&mut facts, ru, r::emits.id(), xu, unrelated_out, yu);

    let analysis = analyze(&facts, [ra, rb, ru]).unwrap();
    let slice = analysis.backward_slice(t);
    assert_eq!(slice.rules, BTreeSet::from([ra, rb]));
    assert_eq!(slice.external_inputs, BTreeSet::from([a, b]));
    assert!(!slice.rules.contains(&ru));
}
