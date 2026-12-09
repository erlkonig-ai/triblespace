//! Meta-circular upward-compiler experiment (`89df474a`):
//! expresses Avalanche's own structural abstraction and FKMP weak-acyclicity
//! detection AS pure monotone Avalanche rules run inside `Environment::advance`,
//! self-certified `WeaklyAcyclic` by `reactive::analysis::analyze`, and compared
//! directly against `reactive::analysis::analyze` — including on itself.

use std::collections::{BTreeMap, BTreeSet};

use triblespace_core::prelude::*;
use triblespace_core::reactive::analysis::{
    analyze, Position, Role, TerminationVerdict,
};
use triblespace_core::reactive::{schema as r, Environment, Progress};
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

/// Vocabulary for the pure Copy-only attribute-level upward compiler.
struct UpwardVocab {
    selected: Id,
    reads: Id,
    writes: Id,
    activates: Id,
    reaches: Id,
    in_cycle: Id,
    may_depend_on: Id,
    writes_program_vocab: Id,
}

impl UpwardVocab {
    fn new() -> Self {
        Self {
            selected: *genid(),
            reads: *genid(),
            writes: *genid(),
            activates: *genid(),
            reaches: *genid(),
            in_cycle: *genid(),
            may_depend_on: *genid(),
            writes_program_vocab: *genid(),
        }
    }

    /// Emit the 10 pure Copy-only upward-compiler Avalanche rules into `facts`.
    fn install_rules(&self, facts: &mut TribleSet) -> Vec<Id> {
        let mut rules = Vec::new();

        // U1: (?r @selected ?p), (?r @r::matches ?c), (?c @r::predicate ?a) -> (?r @reads ?a)
        let u1 = new_rule(facts);
        let [r1, p1, c1, a1] = std::array::from_fn(|_| *genid());
        add_clause(facts, u1, r::matches.id(), r1, self.selected, p1);
        add_clause(facts, u1, r::matches.id(), r1, r::matches.id(), c1);
        add_clause(facts, u1, r::matches.id(), c1, r::predicate.id(), a1);
        add_clause(facts, u1, r::emits.id(), r1, self.reads, a1);
        rules.push(u1);

        // U2a: (?r @selected ?p), (?r @r::emits ?c), (?c @r::predicate ?a) -> (?r @writes ?a)
        let u2a = new_rule(facts);
        let [r2a, p2a, c2a, a2a] = std::array::from_fn(|_| *genid());
        add_clause(facts, u2a, r::matches.id(), r2a, self.selected, p2a);
        add_clause(facts, u2a, r::matches.id(), r2a, r::emits.id(), c2a);
        add_clause(facts, u2a, r::matches.id(), c2a, r::predicate.id(), a2a);
        add_clause(facts, u2a, r::emits.id(), r2a, self.writes, a2a);
        rules.push(u2a);

        // U2b: (?r @selected ?p), (?r @r::core ?c), (?c @r::predicate ?a) -> (?r @writes ?a)
        let u2b = new_rule(facts);
        let [r2b, p2b, c2b, a2b] = std::array::from_fn(|_| *genid());
        add_clause(facts, u2b, r::matches.id(), r2b, self.selected, p2b);
        add_clause(facts, u2b, r::matches.id(), r2b, r::core.id(), c2b);
        add_clause(facts, u2b, r::matches.id(), c2b, r::predicate.id(), a2b);
        add_clause(facts, u2b, r::emits.id(), r2b, self.writes, a2b);
        rules.push(u2b);

        // U3: (?r1 @selected ?p), (?r2 @selected ?p), (?r1 @writes ?a), (?r2 @reads ?a) -> (?r1 @activates ?r2)
        let u3 = new_rule(facts);
        let [r3a, r3b, p3, a3] = std::array::from_fn(|_| *genid());
        add_clause(facts, u3, r::matches.id(), r3a, self.selected, p3);
        add_clause(facts, u3, r::matches.id(), r3b, self.selected, p3);
        add_clause(facts, u3, r::matches.id(), r3a, self.writes, a3);
        add_clause(facts, u3, r::matches.id(), r3b, self.reads, a3);
        add_clause(facts, u3, r::emits.id(), r3a, self.activates, r3b);
        rules.push(u3);

        // U4a: (?r1 @activates ?r2) -> (?r1 @reaches ?r2)
        let u4a = new_rule(facts);
        let [r4a, r4b] = std::array::from_fn(|_| *genid());
        add_clause(facts, u4a, r::matches.id(), r4a, self.activates, r4b);
        add_clause(facts, u4a, r::emits.id(), r4a, self.reaches, r4b);
        rules.push(u4a);

        // U4b: (?r1 @activates ?r2), (?r2 @reaches ?r3) -> (?r1 @reaches ?r3)
        let u4b = new_rule(facts);
        let [r4x, r4y, r4z] = std::array::from_fn(|_| *genid());
        add_clause(facts, u4b, r::matches.id(), r4x, self.activates, r4y);
        add_clause(facts, u4b, r::matches.id(), r4y, self.reaches, r4z);
        add_clause(facts, u4b, r::emits.id(), r4x, self.reaches, r4z);
        rules.push(u4b);

        // U5: (?r @reaches ?r) -> (?r @in_cycle ?r)
        let u5 = new_rule(facts);
        let r5 = *genid();
        add_clause(facts, u5, r::matches.id(), r5, self.reaches, r5);
        add_clause(facts, u5, r::emits.id(), r5, self.in_cycle, r5);
        rules.push(u5);

        // U6a: (?r @selected ?p), (?r @writes ?out), (?r @reads ?in) -> (?out @may_depend_on ?in)
        let u6a = new_rule(facts);
        let [r6, p6, out6, in6] = std::array::from_fn(|_| *genid());
        add_clause(facts, u6a, r::matches.id(), r6, self.selected, p6);
        add_clause(facts, u6a, r::matches.id(), r6, self.writes, out6);
        add_clause(facts, u6a, r::matches.id(), r6, self.reads, in6);
        add_clause(facts, u6a, r::emits.id(), out6, self.may_depend_on, in6);
        rules.push(u6a);

        // U6b: (?a @may_depend_on ?b), (?b @may_depend_on ?c) -> (?a @may_depend_on ?c)
        let u6b = new_rule(facts);
        let [a6, b6, c6] = std::array::from_fn(|_| *genid());
        add_clause(facts, u6b, r::matches.id(), a6, self.may_depend_on, b6);
        add_clause(facts, u6b, r::matches.id(), b6, self.may_depend_on, c6);
        add_clause(facts, u6b, r::emits.id(), a6, self.may_depend_on, c6);
        rules.push(u6b);

        // U7: (?r @selected ?p), (?r @writes ?a), literal(?a in reactive::schema) -> (?r @writes_program_vocab ?a)
        let u7 = new_rule(facts);
        let [r7, p7, a7] = std::array::from_fn(|_| *genid());
        add_clause(facts, u7, r::matches.id(), r7, self.selected, p7);
        add_clause(facts, u7, r::matches.id(), r7, self.writes, a7);
        for vocab_attr in [
            r::operation.id(),
            r::matches.id(),
            r::emits.id(),
            r::core.id(),
            r::subject.id(),
            r::predicate.id(),
            r::object.id(),
            r::literal.id(),
            r::constraints.id(),
            r::container.id(),
            r::needle.id(),
        ] {
            insert_id(facts, a7, r::literal.id(), vocab_attr);
        }
        add_clause(facts, u7, r::emits.id(), r7, self.writes_program_vocab, a7);
        rules.push(u7);

        rules
    }
}

fn pairs(facts: &TribleSet, attr: Id) -> BTreeMap<Id, BTreeSet<Id>> {
    let mut map: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
    for (s, o) in find!((s: Id, o: Id), facts.pattern(s, attr.to_inline(), o)) {
        map.entry(s).or_default().insert(o);
    }
    map
}

#[test]
fn copy_only_upward_compiler_self_certifies_and_compiles_itself_matching_rust_analysis() {
    let mut facts = TribleSet::new();
    let v = UpwardVocab::new();
    let uc_rules = v.install_rules(&mut facts);

    // 1. Self-certification: reactive::analysis certifies the upward compiler itself as
    //    Copy-only WeaklyAcyclic (max_construct_rank == 0, safe Copy cycles >= 2).
    let self_analysis = analyze(&facts, uc_rules.iter().copied()).unwrap();
    assert!(self_analysis.is_weakly_acyclic());
    match &self_analysis.termination {
        TerminationVerdict::WeaklyAcyclic {
            max_construct_rank,
            cyclic_copy_sccs,
        } => {
            assert_eq!(*max_construct_rank, 0, "upward compiler invents zero core IDs");
            assert!(
                *cyclic_copy_sccs >= 2,
                "u_reaches and u_may_depend_on form safe Copy-only cycles"
            );
        }
        other => panic!("expected WeaklyAcyclic, got {other:?}"),
    }

    // 2. Meta-circular self-compilation: tag the 10 upward-compiler rules themselves as
    //    the target program and run Environment::advance to quiescence!
    let self_prog = *genid();
    for &rule in &uc_rules {
        insert_id(&mut facts, rule, v.selected, self_prog);
    }
    let mut env = Environment::new();
    env.extend(&facts);
    env.select(uc_rules.iter().copied());
    let run = env.advance(10_000).unwrap();
    assert_eq!(run.progress, Progress::Quiescent);

    let derived = env.facts();

    // Verify 100% exact parity between meta-circular Avalanche rules and Rust reactive::analysis:
    let derived_reads = pairs(derived, v.reads);
    let derived_writes = pairs(derived, v.writes);
    let derived_activates = pairs(derived, v.activates);
    let derived_cycles: BTreeSet<Id> = pairs(derived, v.in_cycle).into_keys().collect();
    let derived_prog_writes = pairs(derived, v.writes_program_vocab);

    for &rule in &uc_rules {
        assert_eq!(
            derived_reads.get(&rule).cloned().unwrap_or_default(),
            self_analysis.rule_inputs[&rule],
            "u_reads must match rule_inputs for {rule:X}"
        );
        assert_eq!(
            derived_writes.get(&rule).cloned().unwrap_or_default(),
            self_analysis.rule_outputs[&rule],
            "u_writes must match rule_outputs for {rule:X}"
        );
        assert_eq!(
            derived_activates.get(&rule).cloned().unwrap_or_default(),
            self_analysis.rule_activations[&rule],
            "u_activates must match rule_activations for {rule:X}"
        );
    }

    // Cyclic rules discovered by the upward compiler itself must match cyclic Tarjan strata!
    let expected_cyclic: BTreeSet<Id> = self_analysis
        .strata
        .iter()
        .filter(|s| s.cyclic)
        .flat_map(|s| s.rules.iter().copied())
        .collect();
    assert_eq!(derived_cycles, expected_cyclic);
    assert_eq!(derived_cycles.len(), 2, "U4b (reaches) and U6b (may_depend_on) are cyclic");

    // Self-check: upward compiler writes zero reactive::schema attributes.
    assert!(derived_prog_writes.is_empty());

    // Backward may-dependence from `in_cycle` matches Rust `backward_slice(in_cycle)`.
    let derived_dep = pairs(derived, v.may_depend_on);
    let slice_in_cycle = self_analysis.backward_slice(v.in_cycle);
    let expected_deps: BTreeSet<Id> = slice_in_cycle
        .attributes
        .into_iter()
        .filter(|&a| a != v.in_cycle)
        .collect();
    assert_eq!(
        derived_dep.get(&v.in_cycle).cloned().unwrap_or_default(),
        expected_deps
    );
    // Quiescence-gated set difference outside the monotone fixpoint recovers external_inputs:
    let all_reads: BTreeSet<Id> = derived_reads.values().flatten().copied().collect();
    let all_writes: BTreeSet<Id> = derived_writes.values().flatten().copied().collect();
    let external_inputs: BTreeSet<Id> = all_reads.difference(&all_writes).copied().collect();
    assert_eq!(external_inputs, self_analysis.external_inputs);
}

#[test]
fn upward_compiler_matches_rust_analysis_on_pipeline_disjunction_and_dynamic_program() {
    let mut facts = TribleSet::new();
    let v = UpwardVocab::new();
    let uc_rules = v.install_rules(&mut facts);

    // Target program: pipeline R1 -> R2, disjunctive R3 -> T, plus self-modifying R_meta.
    let [a, b, mid, out, seed] = std::array::from_fn(|_| *genid());
    let r1 = new_rule(&mut facts);
    let [x1, y1] = std::array::from_fn(|_| *genid());
    add_clause(&mut facts, r1, r::matches.id(), x1, a, y1);
    add_clause(&mut facts, r1, r::emits.id(), x1, mid, y1);

    let r2 = new_rule(&mut facts);
    let [x2, y2] = std::array::from_fn(|_| *genid());
    add_clause(&mut facts, r2, r::matches.id(), x2, mid, y2);
    add_clause(&mut facts, r2, r::emits.id(), x2, out, y2);

    let r3 = new_rule(&mut facts);
    let [x3, y3] = std::array::from_fn(|_| *genid());
    add_clause(&mut facts, r3, r::matches.id(), x3, b, y3);
    add_clause(&mut facts, r3, r::emits.id(), x3, out, y3);

    let r_meta = new_rule(&mut facts);
    let [xm, ym] = std::array::from_fn(|_| *genid());
    add_clause(&mut facts, r_meta, r::matches.id(), xm, seed, ym);
    add_clause(&mut facts, r_meta, r::emits.id(), xm, r::literal.id(), ym);

    let target_rules = [r1, r2, r3, r_meta];
    let prog = *genid();
    for &rule in &target_rules {
        insert_id(&mut facts, rule, v.selected, prog);
    }

    let rust_analysis = analyze(&facts, target_rules).unwrap();

    let mut env = Environment::new();
    env.extend(&facts);
    env.select(uc_rules);
    assert_eq!(env.advance(10_000).unwrap().progress, Progress::Quiescent);
    let derived = env.facts();

    // Disjunctive syntactic may-dependence of `out` includes both {a, mid, b} (excludes `seed`).
    let deps_out = pairs(derived, v.may_depend_on)
        .get(&out)
        .cloned()
        .unwrap_or_default();
    assert_eq!(deps_out, BTreeSet::from([a, mid, b]));
    let rust_slice = rust_analysis.backward_slice(out);
    assert_eq!(rust_slice.external_inputs, BTreeSet::from([a, b]));

    // Self-modification detection matches TerminationVerdict::DynamicProgram identically!
    let prog_writes = pairs(derived, v.writes_program_vocab);
    match &rust_analysis.termination {
        TerminationVerdict::DynamicProgram {
            program_writing_rules,
        } => {
            assert_eq!(&prog_writes, program_writing_rules);
        }
        other => panic!("expected DynamicProgram, got {other:?}"),
    }
}

/// Position-reifying FKMP weak-acyclicity upward compiler (max_construct_rank = 1,
/// itself certified WeaklyAcyclic by reactive::analysis!).
struct FkmpUpwardVocab {
    selected: Id,
    role_subject: Id,
    role_object: Id,
    pos_attr: Id,
    pos_role: Id,
    term_in_pos: Id,
    core_dep: Id,
    pos_copy: Id,
    pos_construct: Id,
    pos_reaches: Id,
    pos_construct_reaches: Id,
    potential_avalanche_pos: Id,
}

impl FkmpUpwardVocab {
    fn new() -> Self {
        Self {
            selected: *genid(),
            role_subject: *genid(),
            role_object: *genid(),
            pos_attr: *genid(),
            pos_role: *genid(),
            term_in_pos: *genid(),
            core_dep: *genid(),
            pos_copy: *genid(),
            pos_construct: *genid(),
            pos_reaches: *genid(),
            pos_construct_reaches: *genid(),
            potential_avalanche_pos: *genid(),
        }
    }

    fn install_rules(&self, facts: &mut TribleSet) -> Vec<Id> {
        let mut rules = Vec::new();

        // 1. Bind matched terms to their reified (attribute, Subject|Object) Position core entity.
        for (term_rel, role_const) in [
            (r::subject.id(), self.role_subject),
            (r::object.id(), self.role_object),
        ] {
            let rule = new_rule(facts);
            let [rv, prog, clause, term, attr, role_t, pos] = std::array::from_fn(|_| *genid());
            add_clause(facts, rule, r::matches.id(), rv, self.selected, prog);
            add_clause(facts, rule, r::matches.id(), rv, r::matches.id(), clause);
            add_clause(facts, rule, r::matches.id(), clause, term_rel, term);
            add_clause(facts, rule, r::matches.id(), clause, r::predicate.id(), attr);
            insert_id(facts, role_t, r::literal.id(), role_const);
            add_clause(facts, rule, r::core.id(), pos, self.pos_attr, attr);
            add_clause(facts, rule, r::core.id(), pos, self.pos_role, role_t);
            add_clause(facts, rule, r::emits.id(), term, self.term_in_pos, pos);
            rules.push(rule);
        }

        // 2. Transitive core term dependency: core(?z @attr ?v) -> core_dep(?z, ?v)
        let cd_base = new_rule(facts);
        let [rv, prog, c, z, v] = std::array::from_fn(|_| *genid());
        add_clause(facts, cd_base, r::matches.id(), rv, self.selected, prog);
        add_clause(facts, cd_base, r::matches.id(), rv, r::core.id(), c);
        add_clause(facts, cd_base, r::matches.id(), c, r::subject.id(), z);
        add_clause(facts, cd_base, r::matches.id(), c, r::object.id(), v);
        add_clause(facts, cd_base, r::emits.id(), z, self.core_dep, v);
        rules.push(cd_base);

        let cd_trans = new_rule(facts);
        let [z, m, v] = std::array::from_fn(|_| *genid());
        add_clause(facts, cd_trans, r::matches.id(), z, self.core_dep, m);
        add_clause(facts, cd_trans, r::matches.id(), m, self.core_dep, v);
        add_clause(facts, cd_trans, r::emits.id(), z, self.core_dep, v);
        rules.push(cd_trans);

        // 3. Copy and Construct edges from input positions into emitted/core output positions.
        for out_rel in [r::emits.id(), r::core.id()] {
            for (term_rel, role_const) in [
                (r::subject.id(), self.role_subject),
                (r::object.id(), self.role_object),
            ] {
                // Copy edge
                let r_copy = new_rule(facts);
                let [rv, prog, c, term, attr, from_pos, role_t, to_pos] =
                    std::array::from_fn(|_| *genid());
                add_clause(facts, r_copy, r::matches.id(), rv, self.selected, prog);
                add_clause(facts, r_copy, r::matches.id(), rv, out_rel, c);
                add_clause(facts, r_copy, r::matches.id(), c, term_rel, term);
                add_clause(facts, r_copy, r::matches.id(), c, r::predicate.id(), attr);
                add_clause(facts, r_copy, r::matches.id(), term, self.term_in_pos, from_pos);
                insert_id(facts, role_t, r::literal.id(), role_const);
                add_clause(facts, r_copy, r::core.id(), to_pos, self.pos_attr, attr);
                add_clause(facts, r_copy, r::core.id(), to_pos, self.pos_role, role_t);
                add_clause(facts, r_copy, r::emits.id(), from_pos, self.pos_copy, to_pos);
                rules.push(r_copy);

                // Construct edge (via direct or transitive core_dep)
                let r_cons = new_rule(facts);
                let [rv, prog, c, z, v, attr, from_pos, role_t, to_pos] =
                    std::array::from_fn(|_| *genid());
                add_clause(facts, r_cons, r::matches.id(), rv, self.selected, prog);
                add_clause(facts, r_cons, r::matches.id(), rv, out_rel, c);
                add_clause(facts, r_cons, r::matches.id(), c, term_rel, z);
                add_clause(facts, r_cons, r::matches.id(), c, r::predicate.id(), attr);
                add_clause(facts, r_cons, r::matches.id(), z, self.core_dep, v);
                add_clause(facts, r_cons, r::matches.id(), v, self.term_in_pos, from_pos);
                insert_id(facts, role_t, r::literal.id(), role_const);
                add_clause(facts, r_cons, r::core.id(), to_pos, self.pos_attr, attr);
                add_clause(facts, r_cons, r::core.id(), to_pos, self.pos_role, role_t);
                add_clause(facts, r_cons, r::emits.id(), from_pos, self.pos_construct, to_pos);
                rules.push(r_cons);
            }
        }

        // 4. Transitive reachability & Construct-bearing cycle detection (pure Copy!)
        for edge_rel in [self.pos_copy, self.pos_construct] {
            let r_base = new_rule(facts);
            let [p1, p2] = std::array::from_fn(|_| *genid());
            add_clause(facts, r_base, r::matches.id(), p1, edge_rel, p2);
            add_clause(facts, r_base, r::emits.id(), p1, self.pos_reaches, p2);
            rules.push(r_base);
        }
        let r_trans = new_rule(facts);
        let [p1, p2, p3] = std::array::from_fn(|_| *genid());
        add_clause(facts, r_trans, r::matches.id(), p1, self.pos_reaches, p2);
        add_clause(facts, r_trans, r::matches.id(), p2, self.pos_reaches, p3);
        add_clause(facts, r_trans, r::emits.id(), p1, self.pos_reaches, p3);
        rules.push(r_trans);

        // pos_construct_reaches: construct(p1, p2) | construct(p1, m) & reaches(m, p2) | reaches(p1, m) & construct_reaches(m, p2)
        let cr1 = new_rule(facts);
        let [p1, p2] = std::array::from_fn(|_| *genid());
        add_clause(facts, cr1, r::matches.id(), p1, self.pos_construct, p2);
        add_clause(facts, cr1, r::emits.id(), p1, self.pos_construct_reaches, p2);
        rules.push(cr1);

        let cr2 = new_rule(facts);
        let [p1, p2, p3] = std::array::from_fn(|_| *genid());
        add_clause(facts, cr2, r::matches.id(), p1, self.pos_construct, p2);
        add_clause(facts, cr2, r::matches.id(), p2, self.pos_reaches, p3);
        add_clause(facts, cr2, r::emits.id(), p1, self.pos_construct_reaches, p3);
        rules.push(cr2);

        let cr3 = new_rule(facts);
        let [p1, p2, p3] = std::array::from_fn(|_| *genid());
        add_clause(facts, cr3, r::matches.id(), p1, self.pos_reaches, p2);
        add_clause(facts, cr3, r::matches.id(), p2, self.pos_construct_reaches, p3);
        add_clause(facts, cr3, r::emits.id(), p1, self.pos_construct_reaches, p3);
        rules.push(cr3);

        let av_flag = new_rule(facts);
        let p = *genid();
        add_clause(facts, av_flag, r::matches.id(), p, self.pos_construct_reaches, p);
        add_clause(facts, av_flag, r::emits.id(), p, self.potential_avalanche_pos, p);
        rules.push(av_flag);

        rules
    }

    fn decode_avalanche_positions(&self, facts: &TribleSet) -> BTreeSet<Position> {
        let mut out = BTreeSet::new();
        for pos in pairs(facts, self.potential_avalanche_pos).into_keys() {
            for (attr, role_id) in find!(
                (attr: Id, role_id: Id),
                and!(
                    facts.pattern(pos.to_inline(), self.pos_attr.to_inline(), attr),
                    facts.pattern(pos.to_inline(), self.pos_role.to_inline(), role_id)
                )
            ) {
                let role = if role_id == self.role_subject {
                    Role::Subject
                } else {
                    Role::Object
                };
                out.insert(Position {
                    attribute: attr,
                    role,
                });
            }
        }
        out
    }
}

#[test]
fn position_reifying_fkmp_upward_compiler_self_certifies_and_separates_safe_vs_diverging_cores() {
    let mut base_facts = TribleSet::new();
    let v = FkmpUpwardVocab::new();
    let fkmp_rules = v.install_rules(&mut base_facts);

    // 1. Self-certification: even though it constructs Position core entities,
    //    constructed Position IDs never feed back into any core clause, so
    //    reactive::analysis certifies it WeaklyAcyclic { max_construct_rank: 1 }!
    let self_check = analyze(&base_facts, fkmp_rules.iter().copied()).unwrap();
    assert!(
        self_check.is_weakly_acyclic(),
        "FKMP upward compiler must self-certify WeaklyAcyclic: {:?}",
        self_check.termination
    );
    match &self_check.termination {
        TerminationVerdict::WeaklyAcyclic {
            max_construct_rank,
            cyclic_copy_sccs,
        } => {
            assert_eq!(*max_construct_rank, 1);
            assert!(*cyclic_copy_sccs >= 1);
        }
        other => panic!("expected WeaklyAcyclic rank 1, got {other:?}"),
    }

    // Helper: run FKMP upward compiler on a target rule set and return flagged positions.
    let run_fkmp = |target_facts: &TribleSet, targets: &[Id]| -> BTreeSet<Position> {
        let mut facts = base_facts.clone();
        facts += target_facts.clone();
        let prog = *genid();
        for &t in targets {
            insert_id(&mut facts, t, v.selected, prog);
        }
        let mut env = Environment::new();
        env.extend(&facts);
        env.select(fkmp_rules.iter().copied());
        assert_eq!(env.advance(50_000).unwrap().progress, Progress::Quiescent);
        v.decode_avalanche_positions(env.facts())
    };

    // Case A: Safe role-separated self-attribute construction:
    //   matches (?x @a ?y) -> core (?z @tag ?x), emits (?x @a ?z)
    //   Attribute-only abstraction would falsely see a -> a through Construct,
    //   but Position-level FKMP sees (a, Subj) --Construct--> (a, Obj) with NO path back to (a, Subj)!
    let mut safe_facts = TribleSet::new();
    let [a_attr, tag_attr] = std::array::from_fn(|_| *genid());
    let r_safe = new_rule(&mut safe_facts);
    let [x, y, z] = std::array::from_fn(|_| *genid());
    add_clause(&mut safe_facts, r_safe, r::matches.id(), x, a_attr, y);
    add_clause(&mut safe_facts, r_safe, r::core.id(), z, tag_attr, x);
    add_clause(&mut safe_facts, r_safe, r::emits.id(), x, a_attr, z);

    assert!(analyze(&safe_facts, [r_safe]).unwrap().is_weakly_acyclic());
    assert!(run_fkmp(&safe_facts, &[r_safe]).is_empty());
    // Confirm runtime quiescence on a seed fact!
    insert_id(&mut safe_facts, *genid(), a_attr, *genid());
    let mut env_safe = Environment::new();
    env_safe.extend(&safe_facts);
    env_safe.select([r_safe]);
    assert_eq!(env_safe.advance(16).unwrap().progress, Progress::Quiescent);

    // Case B: Nested 2-hop diverging BLAKE3 core cycle:
    //   matches (?x @step ?y) -> core (?z1 @w1 ?x), core (?z2 @w2 ?z1), emits (?z2 @step ?y)
    let mut div_facts = TribleSet::new();
    let [step, w1, w2] = std::array::from_fn(|_| *genid());
    let r_div = new_rule(&mut div_facts);
    let [xd, yd, z1, z2] = std::array::from_fn(|_| *genid());
    add_clause(&mut div_facts, r_div, r::matches.id(), xd, step, yd);
    add_clause(&mut div_facts, r_div, r::core.id(), z1, w1, xd);
    add_clause(&mut div_facts, r_div, r::core.id(), z2, w2, z1);
    add_clause(&mut div_facts, r_div, r::emits.id(), z2, step, yd);

    assert!(!analyze(&div_facts, [r_div]).unwrap().is_weakly_acyclic());
    let flagged = run_fkmp(&div_facts, &[r_div]);
    assert_eq!(
        flagged,
        BTreeSet::from([Position {
            attribute: step,
            role: Role::Subject,
        }]),
        "FKMP upward compiler must flag exactly (step, Subject) on nested 2-hop core cycle"
    );

    // Case C: Meta-circular FKMP self-proof — run the position-reifying FKMP upward compiler
    // on its OWN rules inside Environment::advance and prove zero Construct cycles in itself!
    assert!(
        run_fkmp(&base_facts, &fkmp_rules).is_empty(),
        "FKMP upward compiler must meta-circularly prove zero Construct cycles in itself"
    );
}
