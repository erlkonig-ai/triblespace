//! Experimental positive rules whose programs are ordinary tribles.
//!
//! A revision states `operation: POSITIVE`, and links `matches` and `emits`
//! clauses, plus `core` clauses for content-derived output entities. Every
//! decoded `(subject, predicate, object)` clause tuple is a conjunct/template. Subject and object name opaque, revision-local terms;
//! predicate names the actual attribute. Reusing a term means equality.
//! A term's `literal` values are alternatives constraining that term, read
//! directly from the program facts. Without literals it is a variable.
//! Values remain native inline bytes; the target attribute supplies their
//! encoding. There is no host callback registry or serialized Rust program.
//!
//! Keep revisions and their semantic clause/term graph immutable: edit by publishing a new revision with
//! `metadata::supersedes` edges to the revisions observed. Unrelated annotations
//! are harmless. [`Environment::heads`] uses the existing observation register;
//! execution only uses the revisions explicitly named by [`Environment::select`].
//! Concurrent heads are never silently combined. Selecting several revisions
//! deliberately composes them. Switching selection retains previous consequences;
//! it is not support-dependent retraction or an alternative-world evaluator.
//!
//! [`Environment`] is a continuing, additive, in-memory environment, not a daemon.
//! Extend its facts with observations or rule revisions, select revisions, then
//! advance/resume. Each firing emits facts that can activate another rule.
//! Matching uses the native incremental query constraints beneath `pattern_changes!`.
//! A newly selected revision seeds from all current facts. Subsequent batches
//! match additions since that revision's exhausted snapshot, with a delta witness
//! in any input clause. Each finite batch owns its native query cursor; its
//! snapshot becomes the frontier only after exhaustion. Emitted or externally
//! added facts are included in the next batch, even across budget pauses.
//! Snapshots, constraints, complete bindings already fired and the fair rule
//! cursor are disposable execution state, never an authoritative domain catalog.
//!
//! Output-only terms are constructed from their `core` clauses using the same
//! native producer as `entity!`. Identity contains only those attribute/value
//! rows: no rule id, source, binding salt or provenance. `emits` adds annotations
//! and relations outside that core. Core subjects must be output-only terms,
//! never matched/literal ids: annotating an existing opaque id uses `emits`.
//! Nested constructions run in dependency order.
//! A term with no value or constructible core is an explicit selected-program
//! error; there is no implicit gensym. Matching never derives an id for lookup
//! or validates an id by re-derivation. Independent rules and reopened environments
//! converge on the same core; the in-memory firing memo only avoids repeated work.
//! [`Firing`] exposes complete bindings and constructed roots for inspection.
//!
//! A revision may also link `constraints` with `operation: STRING_CONTAINS`
//! and `container`/`needle` terms. Both must already be bound by matches or
//! literals to UTF-8 blob handles. Evaluation reads through the explicit
//! [`Environment::advance_with_reader`] capability and uses exact
//! case-sensitive `str::contains`, without normalization. Both strings must
//! be readable even for an empty needle. These pure predicates stream complete
//! native bindings before projection; they do not prune partial query search.
//! Missing/corrupt/undecodable bytes return an error and retain the exact row
//! and batch frontier for retry, including with a newer reader snapshot.
//!
//! Positive rules can diverge. The budget bounds *firings*, not query search,
//! memory, or wall time. Exhaustion returns [`Progress::Pending`] even if the
//! next call would prove quiescence. No global cycle/closure check is imposed.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::sync::Arc;

use crate::id::Id;
use crate::inline::encodings::{
    f64::F64,
    genid::GenId,
    hash::Blake3,
    time::{Lower, NsDuration, NsTAIInterval},
    UnknownInline,
};
use crate::inline::{Encodes, Inline, IntoInline, RawInline, TryFromInline};
use crate::metadata;
use crate::patch::{Entry, IdentitySchema, PATCH};
use crate::prelude::blobencodings::UTF8String;
use crate::prelude::inlineencodings::Handle;
use crate::prelude::*;
use crate::query::equalityconstraint::EqualityConstraint;
use crate::query::register::{resolve, ObservationOrder};
use crate::query::{Constraint, Query};
use crate::trible::{build_intrinsic_entity, Fragment, IntrinsicEntityRow, Trible, TribleSet};

/// Explicit snapshot observation and durable publication of additive rules.
#[path = "reactive/collection.rs"]
pub mod collection;

/// A polling driver that re-steps one collection environment when its read-set changes.
#[path = "reactive/driver.rs"]
pub mod driver;

/// Exact fact-set text projection and explicit native rule authoring.
#[path = "reactive/text.rs"]
pub mod text;

/// Static implicit-structure reconstruction and FKMP weak-acyclicity termination analysis.
#[path = "reactive/analysis.rs"]
pub mod analysis;

#[path = "reactive/clock.rs"]
mod clock;

/// Native rule vocabulary. Anchors were minted with `trible genid` on 2026-11-05.
pub mod schema {
    use super::*;
    crate::macros::attributes! {
        /// Revision's positive input clauses.
        "478B4ADB973B54FA29C9599B3487E5EA" as pub matches: GenId;
        /// Output identity-core clauses, grouped by their subject term.
        "C0562F23EE7D90EE89C11D07EA3FE2A2" as pub core: GenId;
        /// Revision's output templates.
        "A08E6BF7AA2DAD670F229A32F6218BB3" as pub emits: GenId;
        /// Clause's subject term.
        "F477470581C50922084EFFCCCC1ECB98" as pub subject: GenId;
        /// Clause's fixed attribute.
        "E30FDD85068BF48E680DAE61A0437B18" as pub predicate: GenId;
        /// Clause's value term.
        "BE38F57708506342357C8895DFD3924C" as pub object: GenId;
        /// Alternative native inline constants for a term. Encoding is supplied
        /// by each matched/emitted attribute, rather than coerced to a string.
        "39606138DDA5D4CB3F275B3A029AD6B0" as pub literal: UnknownInline;
        /// Revision's pure bound-content constraints.
        "71748F0D860D04E1935C7D04CB4491B2" as pub constraints: GenId;
        /// String-containing term, already bound by matches or literals.
        "BD2EE2B6256C34B0463AEF42A1A2D127" as pub container: GenId;
        /// String sought within the container, already bound by matches or literals.
        "C4DD00AC00156749CE1F8C23E1B4EBEC" as pub needle: GenId;
        /// Explicit evaluator operation; unknown selected operations are errors.
        "411026B46A23661F442A9469E8F4D3D2" as pub operation: GenId;
        /// Revision's pure bound-value compute clauses (minted 2026-12-12).
        "BF31733B493C85097433C9857150F827" as pub computes: GenId;
        /// First bound operand term for scalar comparisons and computations (minted 2026-12-12).
        "57D383AA2BEFE9312026B98364AD6D8E" as pub left: GenId;
        /// Second bound operand term for scalar comparisons and computations (minted 2026-12-12).
        "1C89FCB1D0B50247380342710D36C8B1" as pub right: GenId;
        /// Output-only term bound by a pure compute clause (minted 2026-12-12).
        "026D94D514B7FAE8F6FCCB5D1544D43E" as pub output: GenId;
    }
    /// Exact case-sensitive UTF-8 `str::contains`, without normalization.
    pub const STRING_CONTAINS: Id = crate::id_hex!("8EF54F3AA52E28F3D9CBCAB4D3C177E9");
    /// The positive conjunction / fact-emission operation.
    pub const POSITIVE: Id = crate::id_hex!("92BE7FE5E9579770A96E8C67316434EA");
    /// Virtual tick membership in an explicitly bounded TAI nanosecond interval.
    pub const CLOCK_ELAPSED: Id = crate::id_hex!("6D47489680B3FC0531A22834DD02142E");
    /// Strict less-than over finite `F64` inline values (minted 2026-12-12).
    pub const F64_LT: Id = crate::id_hex!("251F7AC483C2D051BB08DC471A3E6F5A");
    /// Less-than-or-equal over finite `F64` inline values (minted 2026-12-12).
    pub const F64_LE: Id = crate::id_hex!("2BCFC20C879FAF929C3205B5FC902A8D");
    /// Strict less-than over `NsDuration` inline values (minted 2026-12-12).
    pub const NS_DURATION_LT: Id = crate::id_hex!("C0D54012514CCB3B287F575CD9FB4EEA");
    /// Less-than-or-equal over `NsDuration` inline values (minted 2026-12-12).
    pub const NS_DURATION_LE: Id = crate::id_hex!("4FF338883732CD3CAE83D1E93957DAE2");
    /// Strict less-than over `NsTAIInterval` lower bounds (minted 2026-12-12).
    pub const NS_TAI_LT: Id = crate::id_hex!("EC392C07032661FF20FC75CC2464A5D5");
    /// Less-than-or-equal over `NsTAIInterval` lower bounds (minted 2026-12-12).
    pub const NS_TAI_LE: Id = crate::id_hex!("423EC8516EF311CFAE3DDA484DADE6D8");
    /// Finite `F64` addition: `left + right` (minted 2026-12-12).
    pub const F64_ADD: Id = crate::id_hex!("6F4845C38FDD5BE783E40873B25CEBE8");
    /// Finite `F64` subtraction: `left - right` (minted 2026-12-12).
    pub const F64_SUB: Id = crate::id_hex!("63AFCBBED21CBC50C9B4D31894C547C7");
    /// Finite `F64` multiplication: `left * right` (minted 2026-12-12).
    pub const F64_MUL: Id = crate::id_hex!("1875D8DF3454218A20D9B1BC92B40E5F");
    /// Finite `F64` division: `left / right` (minted 2026-12-12).
    pub const F64_DIV: Id = crate::id_hex!("843715C409A2D4B995BAED7F6B0CB165");
    /// Signed nanosecond delta between `NsTAIInterval` lower bounds: `left - right -> NsDuration` (minted 2026-12-12).
    pub const NS_TAI_DIFF: Id = crate::id_hex!("34AAA4F07B080AED42C028BA1C9A9ECC");
    /// Checked `NsDuration` addition: `left + right -> NsDuration` (minted 2026-12-12).
    pub const NS_DURATION_ADD: Id = crate::id_hex!("6D3D3B1BDA6BE2D702DD464FF5764A60");
    /// Checked `NsDuration` subtraction: `left - right -> NsDuration` (minted 2026-12-12).
    pub const NS_DURATION_SUB: Id = crate::id_hex!("1CF3D01456FD595EF8FFB92B255A3BE0");
    /// Finite `F64` ratio of two `NsDuration` values: `(left as f64) / (right as f64)` (minted 2026-12-12).
    pub const NS_DURATION_RATIO_F64: Id = crate::id_hex!("CF75FA075D9CE9D52BE5C51881CC0455");
}

/// Every `reactive::schema` attribute read by [`DecodedRule::decode`]. A delta
/// containing any of these can mutate selected rule definitions in a live
/// [`Environment`].
pub(crate) fn program_vocabulary_attributes() -> [Id; 15] {
    [
        schema::operation.id(),
        schema::matches.id(),
        schema::emits.id(),
        schema::core.id(),
        schema::subject.id(),
        schema::predicate.id(),
        schema::object.id(),
        schema::literal.id(),
        schema::constraints.id(),
        schema::container.id(),
        schema::needle.id(),
        schema::computes.id(),
        schema::left.id(),
        schema::right.id(),
        schema::output.id(),
    ]
}

fn touches_program_vocabulary(set: &TribleSet) -> bool {
    program_vocabulary_attributes()
        .into_iter()
        .any(|attr| set.contains_attribute(attr))
}

/// A selected program problem, not a rejection of the surrounding store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A revision has no supported, decodable operation yet.
    MissingOperation(Id),
    /// An elapsed-time constraint requires a clock sample supplied by the caller.
    MissingClockSample(Id),
    /// A selected revision explicitly requests an unknown operation.
    UnsupportedOperation { revision: Id, operation: Id },
    /// A linked clause has no complete typed subject/predicate/object tuple.
    IncompleteClause { revision: Id, clause: Id },
    /// A content constraint has no complete typed operation/argument tuple.
    IncompleteConstraint { revision: Id, constraint: Id },
    /// A selected content constraint names an unsupported operation.
    UnsupportedConstraint {
        revision: Id,
        constraint: Id,
        operation: Id,
    },
    /// A compute clause has no complete typed operation/left/right/output tuple.
    IncompleteCompute { revision: Id, compute: Id },
    /// A selected compute clause names an unsupported operation.
    UnsupportedCompute {
        revision: Id,
        compute: Id,
        operation: Id,
    },
    /// A compute clause attempts to overwrite an already matched/literal term.
    BoundCompute { revision: Id, term: Id },
    /// Multiple compute clauses target the same output term.
    DuplicateComputeOutput { revision: Id, term: Id },
    /// Content arguments must be bound by positive matches or literal facts.
    UnboundContentTerm {
        revision: Id,
        constraint: Id,
        term: Id,
    },
    /// A content reading was reached without an explicit blob reader.
    MissingContentReader { revision: Id, constraint: Id },
    /// This native query engine supports at most 128 variable slots.
    VariableLimit(Id),
    /// Output terms have no ready core (missing fields or cyclic construction).
    UnresolvedTerms { revision: Id, terms: BTreeSet<Id> },
    /// A core constructor attempts to overwrite an already matched/literal term.
    BoundCore { revision: Id, term: Id },
    /// An output subject binding is not a native entity id.
    InvalidSubject { revision: Id, term: Id },
}

/// Failure while advancing with an explicit blob reader. Backend errors retain
/// their concrete type and source chain (including `repo::MissingBlob`). No
/// unavailable, corrupt or undecodable content is interpreted as predicate false.
#[derive(Debug)]
pub enum ReadAdvanceError<E> {
    Program(Error),
    Content {
        revision: Id,
        constraint: Id,
        term: Id,
        handle: Inline<Handle<UTF8String>>,
        source: E,
    },
}

impl<E> From<Error> for ReadAdvanceError<E> {
    fn from(error: Error) -> Self {
        Self::Program(error)
    }
}

impl<E: std::fmt::Display> std::fmt::Display for ReadAdvanceError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Program(error) => write!(f, "selected rule error: {error:?}"),
            Self::Content {
                revision,
                constraint,
                term,
                source,
                ..
            } => write!(
                f,
                "rule {revision:?} constraint {constraint:?} term {term:?}: {source}"
            ),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for ReadAdvanceError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Program(_) => None,
            Self::Content { source, .. } => Some(source),
        }
    }
}

/// One actual firing, including all binding alternatives separately.
#[derive(Debug)]
pub struct Firing {
    pub revision: Id,
    /// Complete input/literal binding, not merely a coverage set.
    pub binding: BTreeMap<Id, RawInline>,
    /// Roots produced from explicit content cores by this firing.
    pub constructed: BTreeMap<Id, Id>,
    /// Emitted facts; existing duplicates may already be in the environment.
    pub emitted: Fragment,
}

/// Whether another advance is needed for this observation/selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// Every selected rule was checked with no unseen complete binding.
    Quiescent,
    /// Budget exhausted; computation has not established quiescence.
    Pending,
}

#[derive(Debug)]
pub struct Advance {
    pub progress: Progress,
    pub firings: Vec<Firing>,
}

#[derive(Clone, Debug)]
struct Wave {
    rules: Vec<usize>,
    cursor: usize,
}

/// A continuing native fact environment. See module documentation for restart
/// and immutable revision semantics.
#[derive(Default)]
pub struct Environment {
    sampled_at: Option<i128>,
    facts: TribleSet,
    fired: PATCH<32, IdentitySchema, ()>,
    executions: Vec<(Id, Execution)>,
    fact_epoch: u64,
    external_epoch: u64,
    program_epoch: u64,
    /// Cached condensation-DAG waves `(program_epoch, waves)`.
    schedule: Option<(u64, Vec<Wave>)>,
    /// Lowest wave index that may still have pending firings.
    active_wave: usize,
    #[cfg(test)]
    enumerated: usize,
    #[cfg(test)]
    batches_built: usize,
    #[cfg(test)]
    rules_decoded: usize,
    #[cfg(test)]
    delta_branches_built: usize,
    #[cfg(test)]
    full_diffs: usize,
}

fn firing_key(revision: Id, binding: &[(Id, RawInline)]) -> [u8; 32] {
    let mut hasher = Blake3::new();
    hasher.update(&revision[..]);
    hasher.update(&(binding.len() as u64).to_le_bytes());
    for &(term, raw) in binding {
        hasher.update(&term[..]);
        hasher.update(&raw);
    }
    hasher.finalize()
}

fn firing_key_from_query(
    revision: Id,
    projection: &[(Id, usize)],
    binding: &crate::query::Binding<'_>,
) -> [u8; 32] {
    let mut hasher = Blake3::new();
    hasher.update(&revision[..]);
    hasher.update(&(projection.len() as u64).to_le_bytes());
    for &(term, slot) in projection {
        hasher.update(&term[..]);
        hasher.update(binding.get(slot).expect("bound by constraint"));
    }
    hasher.finalize()
}

type Binding = Vec<(Id, RawInline)>;
type NativeQuery = Query<
    IntersectionConstraint<Box<dyn Constraint<'static>>>,
    Box<dyn Fn(&crate::query::Binding<'_>) -> Option<Binding>>,
    Binding,
>;
type StringReader<'a, E> = dyn Fn(Inline<Handle<UTF8String>>) -> Result<View<str>, E> + 'a;

pub(crate) struct ContentConstraint {
    id: Id,
    container: Id,
    needle: Id,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScalarCompareOp {
    F64Lt,
    F64Le,
    NsDurationLt,
    NsDurationLe,
    NsTaiLt,
    NsTaiLe,
}

impl ScalarCompareOp {
    pub(crate) fn from_id(id: Id) -> Option<Self> {
        if id == schema::F64_LT {
            Some(Self::F64Lt)
        } else if id == schema::F64_LE {
            Some(Self::F64Le)
        } else if id == schema::NS_DURATION_LT {
            Some(Self::NsDurationLt)
        } else if id == schema::NS_DURATION_LE {
            Some(Self::NsDurationLe)
        } else if id == schema::NS_TAI_LT {
            Some(Self::NsTaiLt)
        } else if id == schema::NS_TAI_LE {
            Some(Self::NsTaiLe)
        } else {
            None
        }
    }

    fn eval(self, left: RawInline, right: RawInline) -> bool {
        match self {
            Self::F64Lt => {
                matches!((decode_f64(left), decode_f64(right)), (Some(l), Some(r)) if l < r)
            }
            Self::F64Le => {
                matches!((decode_f64(left), decode_f64(right)), (Some(l), Some(r)) if l <= r)
            }
            Self::NsDurationLt => matches!(
                (decode_ns_duration(left), decode_ns_duration(right)),
                (Some(l), Some(r)) if l < r
            ),
            Self::NsDurationLe => matches!(
                (decode_ns_duration(left), decode_ns_duration(right)),
                (Some(l), Some(r)) if l <= r
            ),
            Self::NsTaiLt => matches!(
                (decode_ns_tai_lower(left), decode_ns_tai_lower(right)),
                (Some(l), Some(r)) if l < r
            ),
            Self::NsTaiLe => matches!(
                (decode_ns_tai_lower(left), decode_ns_tai_lower(right)),
                (Some(l), Some(r)) if l <= r
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ComputeOp {
    F64Add,
    F64Sub,
    F64Mul,
    F64Div,
    NsTaiDiff,
    NsDurationAdd,
    NsDurationSub,
    NsDurationRatioF64,
}

impl ComputeOp {
    pub(crate) fn from_id(id: Id) -> Option<Self> {
        if id == schema::F64_ADD {
            Some(Self::F64Add)
        } else if id == schema::F64_SUB {
            Some(Self::F64Sub)
        } else if id == schema::F64_MUL {
            Some(Self::F64Mul)
        } else if id == schema::F64_DIV {
            Some(Self::F64Div)
        } else if id == schema::NS_TAI_DIFF {
            Some(Self::NsTaiDiff)
        } else if id == schema::NS_DURATION_ADD {
            Some(Self::NsDurationAdd)
        } else if id == schema::NS_DURATION_SUB {
            Some(Self::NsDurationSub)
        } else if id == schema::NS_DURATION_RATIO_F64 {
            Some(Self::NsDurationRatioF64)
        } else {
            None
        }
    }

    fn eval(self, left: RawInline, right: RawInline) -> Option<RawInline> {
        match self {
            Self::F64Add => encode_f64(decode_f64(left)? + decode_f64(right)?),
            Self::F64Sub => encode_f64(decode_f64(left)? - decode_f64(right)?),
            Self::F64Mul => encode_f64(decode_f64(left)? * decode_f64(right)?),
            Self::F64Div => {
                let r = decode_f64(right)?;
                if r == 0.0 {
                    return None;
                }
                encode_f64(decode_f64(left)? / r)
            }
            Self::NsTaiDiff => Some(encode_ns_duration(
                decode_ns_tai_lower(left)?.checked_sub(decode_ns_tai_lower(right)?)?,
            )),
            Self::NsDurationAdd => Some(encode_ns_duration(
                decode_ns_duration(left)?.checked_add(decode_ns_duration(right)?)?,
            )),
            Self::NsDurationSub => Some(encode_ns_duration(
                decode_ns_duration(left)?.checked_sub(decode_ns_duration(right)?)?,
            )),
            Self::NsDurationRatioF64 => {
                let r = decode_ns_duration(right)?;
                if r == 0 {
                    return None;
                }
                encode_f64(decode_ns_duration(left)? as f64 / r as f64)
            }
        }
    }
}

fn decode_f64(raw: RawInline) -> Option<f64> {
    if raw[8..32] != [0u8; 24] {
        return None;
    }
    let v = f64::try_from_inline(&Inline::<F64>::new(raw)).ok()?;
    v.is_finite().then_some(v)
}

fn encode_f64(v: f64) -> Option<RawInline> {
    if !v.is_finite() {
        return None;
    }
    let canonical = if v == 0.0 { 0.0 } else { v };
    Some(F64::encode(canonical).raw)
}

fn decode_ns_duration(raw: RawInline) -> Option<i128> {
    i128::try_from_inline(&Inline::<NsDuration>::new(raw)).ok()
}

fn encode_ns_duration(v: i128) -> RawInline {
    NsDuration::encode(v).raw
}

fn decode_ns_tai_lower(raw: RawInline) -> Option<i128> {
    Lower::try_from_inline(&Inline::<NsTAIInterval>::new(raw))
        .ok()
        .map(|l| l.0)
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ScalarConstraint {
    pub(crate) id: Id,
    pub(crate) op: ScalarCompareOp,
    pub(crate) left: Id,
    pub(crate) right: Id,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ComputeClause {
    pub(crate) op: ComputeOp,
    pub(crate) left: Id,
    pub(crate) right: Id,
    pub(crate) output: Id,
}

pub(crate) struct DecodedRule {
    pub(crate) revision: Id,
    pub(crate) slots: BTreeMap<Id, usize>,
    pub(crate) clock: Vec<(Id, Id)>,
    pub(crate) body: Vec<(Id, Id, Id)>,
    pub(crate) templates: Vec<(Id, Id, Id)>,
    pub(crate) cores: BTreeMap<Id, Vec<(Id, Id)>>,
    pub(crate) content: Vec<ContentConstraint>,
    pub(crate) scalar_constraints: Vec<ScalarConstraint>,
    pub(crate) computes: Vec<ComputeClause>,
    pub(crate) literal_terms: BTreeSet<Id>,
    pub(crate) bound: BTreeSet<Id>,
}

fn resolve_computes_and_cores(
    revision: Id,
    slots: &BTreeMap<Id, usize>,
    bound: &BTreeSet<Id>,
    computes: &[ComputeClause],
    scalar_constraints: &[ScalarConstraint],
    cores: &BTreeMap<Id, Vec<(Id, Id)>>,
) -> Result<(Vec<ComputeClause>, Vec<Id>), Error> {
    let mut compute_outputs = BTreeMap::<Id, ComputeClause>::new();
    for &clause in computes {
        if bound.contains(&clause.output) {
            return Err(Error::BoundCompute {
                revision,
                term: clause.output,
            });
        }
        if compute_outputs.insert(clause.output, clause).is_some() {
            return Err(Error::DuplicateComputeOutput {
                revision,
                term: clause.output,
            });
        }
    }
    for &term in cores.keys() {
        if bound.contains(&term) || compute_outputs.contains_key(&term) {
            return Err(Error::BoundCore { revision, term });
        }
    }
    let mut ready = bound.clone();
    let mut pending_computes: BTreeMap<Id, ComputeClause> = compute_outputs;
    let mut compute_order = Vec::with_capacity(pending_computes.len());
    while !pending_computes.is_empty() {
        let before = pending_computes.len();
        let ready_keys: Vec<Id> = pending_computes
            .iter()
            .filter(|(_, c)| ready.contains(&c.left) && ready.contains(&c.right))
            .map(|(&out, _)| out)
            .collect();
        for out in ready_keys {
            let clause = pending_computes.remove(&out).expect("pending compute");
            ready.insert(out);
            compute_order.push(clause);
        }
        if before == pending_computes.len() {
            let terms = pending_computes.into_keys().collect();
            return Err(Error::UnresolvedTerms { revision, terms });
        }
    }
    for constraint in scalar_constraints {
        for term in [constraint.left, constraint.right] {
            if !ready.contains(&term) {
                return Err(Error::UnboundContentTerm {
                    revision,
                    constraint: constraint.id,
                    term,
                });
            }
        }
    }
    let mut remaining: BTreeSet<Id> = slots
        .keys()
        .filter(|term| !ready.contains(*term))
        .copied()
        .collect();
    let mut core_order = Vec::with_capacity(remaining.len());
    while !remaining.is_empty() {
        let before = remaining.len();
        for term in remaining.clone() {
            let Some(fields) = cores.get(&term) else {
                continue;
            };
            if fields.iter().all(|(_, object)| ready.contains(object)) {
                ready.insert(term);
                remaining.remove(&term);
                core_order.push(term);
            }
        }
        if before == remaining.len() {
            return Err(Error::UnresolvedTerms {
                revision,
                terms: remaining,
            });
        }
    }
    Ok((compute_order, core_order))
}

impl DecodedRule {
    pub(crate) fn decode(snapshot: &TribleSet, revision: Id) -> Result<Self, Error> {
        let r: Inline<GenId> = revision.to_inline();
        let mut supported = false;
        for operation in find!(operation: Id,
            snapshot.pattern(r, schema::operation.id().to_inline(), operation))
        {
            if operation != schema::POSITIVE {
                return Err(Error::UnsupportedOperation {
                    revision,
                    operation,
                });
            }
            supported = true;
        }
        if !supported {
            return Err(Error::MissingOperation(revision));
        }

        // One selected rule's disposable executable constraints, never a
        // persistent domain catalog. Query program clauses at the point of use.
        let mut slots = BTreeMap::<Id, usize>::new();
        let mut body = Vec::new();
        let mut templates = Vec::new();
        let mut cores = BTreeMap::<Id, Vec<(Id, Id)>>::new();
        for relation in [schema::matches.id(), schema::emits.id(), schema::core.id()] {
            for clause in find!(clause: Id, snapshot.pattern(r, relation.to_inline(), clause)) {
                let c: Inline<GenId> = clause.to_inline();
                let mut decoded = false;
                for (subject, predicate, object) in find!((subject: Id, predicate: Id, object: Id),
                and!(
                    snapshot.pattern(c, schema::subject.id().to_inline(), subject),
                    snapshot.pattern(c, schema::predicate.id().to_inline(), predicate),
                    snapshot.pattern(c, schema::object.id().to_inline(), object)
                )) {
                    decoded = true;
                    for term in [subject, object] {
                        let n = slots.len();
                        slots.entry(term).or_insert(n);
                    }
                    if relation == schema::matches.id() {
                        body.push((subject, predicate, object));
                    } else if relation == schema::core.id() {
                        cores.entry(subject).or_default().push((predicate, object));
                    } else {
                        templates.push((subject, predicate, object));
                    }
                }
                if !decoded {
                    return Err(Error::IncompleteClause { revision, clause });
                }
            }
        }
        let mut clock = Vec::new();
        let mut content = Vec::new();
        let mut scalar_constraints = Vec::new();
        for constraint in find!(c: Id,
            snapshot.pattern(r, schema::constraints.id().to_inline(), c))
        {
            let c: Inline<GenId> = constraint.to_inline();
            let mut decoded = false;
            let mut saw_operation = false;
            for operation in find!(op: Id,
                snapshot.pattern(c, schema::operation.id().to_inline(), op))
            {
                saw_operation = true;
                if operation == schema::STRING_CONTAINS {
                    for (container, needle) in find!((container: Id, needle: Id),
                    and!(
                        snapshot.pattern(c, schema::container.id().to_inline(), container),
                        snapshot.pattern(c, schema::needle.id().to_inline(), needle)
                    )) {
                        decoded = true;
                        for term in [container, needle] {
                            let n = slots.len();
                            slots.entry(term).or_insert(n);
                        }
                        content.push(ContentConstraint {
                            id: constraint,
                            container,
                            needle,
                        });
                    }
                } else if operation == schema::CLOCK_ELAPSED {
                    for (window, tick) in find!((window: Id, tick: Id), and!(
                        snapshot.pattern(c, schema::left.id().to_inline(), window),
                        snapshot.pattern(c, schema::right.id().to_inline(), tick)
                    )) {
                        decoded = true;
                        for term in [window, tick] {
                            let n = slots.len();
                            slots.entry(term).or_insert(n);
                        }
                        clock.push((window, tick));
                    }
                } else if let Some(op) = ScalarCompareOp::from_id(operation) {
                    for (left, right) in find!((left: Id, right: Id),
                    and!(
                        snapshot.pattern(c, schema::left.id().to_inline(), left),
                        snapshot.pattern(c, schema::right.id().to_inline(), right)
                    )) {
                        decoded = true;
                        for term in [left, right] {
                            let n = slots.len();
                            slots.entry(term).or_insert(n);
                        }
                        scalar_constraints.push(ScalarConstraint {
                            id: constraint,
                            op,
                            left,
                            right,
                        });
                    }
                } else {
                    return Err(Error::UnsupportedConstraint {
                        revision,
                        constraint,
                        operation,
                    });
                }
            }
            if !saw_operation || !decoded {
                return Err(Error::IncompleteConstraint {
                    revision,
                    constraint,
                });
            }
        }
        let mut computes = Vec::new();
        for compute in find!(c: Id,
            snapshot.pattern(r, schema::computes.id().to_inline(), c))
        {
            let c: Inline<GenId> = compute.to_inline();
            let mut decoded = false;
            let mut saw_operation = false;
            for operation in find!(op: Id,
                snapshot.pattern(c, schema::operation.id().to_inline(), op))
            {
                saw_operation = true;
                let Some(op) = ComputeOp::from_id(operation) else {
                    return Err(Error::UnsupportedCompute {
                        revision,
                        compute,
                        operation,
                    });
                };
                for (left, right, output) in find!((left: Id, right: Id, output: Id),
                and!(
                    snapshot.pattern(c, schema::left.id().to_inline(), left),
                    snapshot.pattern(c, schema::right.id().to_inline(), right),
                    snapshot.pattern(c, schema::output.id().to_inline(), output)
                )) {
                    decoded = true;
                    for term in [left, right, output] {
                        let n = slots.len();
                        slots.entry(term).or_insert(n);
                    }
                    computes.push(ComputeClause {
                        op,
                        left,
                        right,
                        output,
                    });
                }
            }
            if !saw_operation || !decoded {
                return Err(Error::IncompleteCompute { revision, compute });
            }
        }
        let mut slot_count = slots.len();
        if slot_count > 128 {
            return Err(Error::VariableLimit(revision));
        }
        let mut bound = BTreeSet::new();
        for &(subject, _, object) in &body {
            bound.extend([subject, object]);
            if slots[&subject] == slots[&object] {
                if slot_count == 128 {
                    return Err(Error::VariableLimit(revision));
                }
                slot_count += 1;
            }
        }
        let mut literal_terms = BTreeSet::new();
        for &term in slots.keys() {
            let t: Inline<GenId> = term.to_inline();
            if exists!(temp!(
                (value),
                snapshot.pattern::<UnknownInline>(t, schema::literal.id().to_inline(), value)
            )) {
                bound.insert(term);
                literal_terms.insert(term);
            }
        }
        // An elapsed range must have explicit bounds from an ordinary match or literal.
        for &(window, _) in &clock {
            if !bound.contains(&window) {
                return Err(Error::UnresolvedTerms {
                    revision,
                    terms: [window].into_iter().collect(),
                });
            }
        }
        for constraint in &content {
            for term in [constraint.container, constraint.needle] {
                if !bound.contains(&term) {
                    return Err(Error::UnboundContentTerm {
                        revision,
                        constraint: constraint.id,
                        term,
                    });
                }
            }
        }
        Ok(Self {
            revision,
            slots,
            body,
            templates,
            cores,
            content,
            scalar_constraints,
            computes,
            clock,
            literal_terms,
            bound,
        })
    }

    pub(crate) fn resolve_computes_and_cores(
        &self,
    ) -> Result<(Vec<ComputeClause>, Vec<Id>), Error> {
        let mut bound = self.bound.clone();
        bound.extend(self.clock.iter().map(|&(_, tick)| tick));
        resolve_computes_and_cores(
            self.revision,
            &self.slots,
            &bound,
            &self.computes,
            &self.scalar_constraints,
            &self.cores,
        )
    }
}

#[derive(Clone)]
struct CachedContentConstraint {
    id: Id,
    container: Id,
    container_slot: usize,
    needle: Id,
    needle_slot: usize,
}

#[derive(Clone, Copy)]
struct CachedScalarConstraint {
    op: ScalarCompareOp,
    left_slot: usize,
    right_slot: usize,
}

#[derive(Clone, Copy)]
struct CachedCompute {
    op: ComputeOp,
    left_slot: usize,
    right_slot: usize,
    output_slot: usize,
}

type ComputePlan = Vec<CachedCompute>;
type CorePlan = Vec<(Id, usize, Vec<(Id, usize)>)>;

struct CachedRule {
    clock: Vec<(Id, Id)>,
    full_projection: Vec<(Id, usize)>,
    inputs: Vec<(usize, Id, usize)>,
    input_predicates: Vec<Id>,
    equalities: Vec<(usize, usize)>,
    literal_terms: Vec<(Id, usize)>,
    projection: Vec<(Id, usize)>,
    content: Vec<CachedContentConstraint>,
    scalar_constraints: Vec<CachedScalarConstraint>,
    plan: Result<(ComputePlan, CorePlan), Error>,
    templates: Vec<(Id, usize, Id, usize)>,
    num_terms: usize,
}

impl CachedRule {
    fn from_decoded(decoded: DecodedRule) -> Self {
        let num_terms = decoded.slots.len();
        let mut slot_count = num_terms;
        let mut inputs = Vec::with_capacity(decoded.body.len());
        let mut equalities = Vec::new();
        let mut input_predicates = Vec::with_capacity(decoded.body.len());
        for &(subject, predicate, object) in &decoded.body {
            let s = decoded.slots[&subject];
            let mut o = decoded.slots[&object];
            // Like pattern!, desugar same-term subject/value to native equality:
            // TribleSetConstraint requires distinct variables per position.
            if s == o {
                o = slot_count;
                slot_count += 1;
                equalities.push((s, o));
            }
            inputs.push((s, predicate, o));
            input_predicates.push(predicate);
        }
        input_predicates.sort_unstable();
        input_predicates.dedup();

        let literal_terms = decoded
            .literal_terms
            .iter()
            .map(|&term| (term, decoded.slots[&term]))
            .collect();
        let projection = decoded
            .bound
            .iter()
            .map(|&term| (term, decoded.slots[&term]))
            .collect();
        let content = decoded
            .content
            .iter()
            .map(|c| CachedContentConstraint {
                id: c.id,
                container: c.container,
                container_slot: decoded.slots[&c.container],
                needle: c.needle,
                needle_slot: decoded.slots[&c.needle],
            })
            .collect();
        let scalar_constraints = decoded
            .scalar_constraints
            .iter()
            .map(|c| CachedScalarConstraint {
                op: c.op,
                left_slot: decoded.slots[&c.left],
                right_slot: decoded.slots[&c.right],
            })
            .collect();
        let plan = decoded
            .resolve_computes_and_cores()
            .map(|(compute_order, core_order)| {
                let computes = compute_order
                    .into_iter()
                    .map(|c| CachedCompute {
                        op: c.op,
                        left_slot: decoded.slots[&c.left],
                        right_slot: decoded.slots[&c.right],
                        output_slot: decoded.slots[&c.output],
                    })
                    .collect();
                let cores = core_order
                    .into_iter()
                    .map(|term| {
                        let fields = decoded.cores[&term]
                            .iter()
                            .map(|&(attribute, object)| (attribute, decoded.slots[&object]))
                            .collect();
                        (term, decoded.slots[&term], fields)
                    })
                    .collect();
                (computes, cores)
            });
        let templates = decoded
            .templates
            .iter()
            .map(|&(subject, predicate, object)| {
                (
                    subject,
                    decoded.slots[&subject],
                    predicate,
                    decoded.slots[&object],
                )
            })
            .collect();
        let mut full_terms = decoded.bound.clone();
        full_terms.extend(decoded.clock.iter().map(|&(_, tick)| tick));
        let full_projection = full_terms
            .iter()
            .map(|&term| (term, decoded.slots[&term]))
            .collect();
        Self {
            full_projection,
            clock: decoded.clock,
            inputs,
            input_predicates,
            equalities,
            literal_terms,
            projection,
            content,
            scalar_constraints,
            plan,
            templates,
            num_terms,
        }
    }

    fn matches_any_predicate(&self, delta: &TribleSet) -> bool {
        self.input_predicates
            .iter()
            .any(|&predicate| delta.contains_attribute(predicate))
    }
}

#[derive(Default)]
struct Execution {
    next_deadline: Option<i128>,
    frontier: Option<TribleSet>,
    cached: Option<Arc<CachedRule>>,
    batch: Option<Batch>,
    checked_epoch: u64,
    pending_delta: Option<TribleSet>,
}

struct Batch {
    clock_rows: Option<clock::Matches>,
    snapshot: TribleSet,
    /// Per-branch queries stored in reverse order so `last_mut`/`pop` drains
    /// them in clause order while giving every active delta branch its own
    /// cardinality-guided join plan instead of summing estimates across a union.
    queries: Vec<NativeQuery>,
    rule: Arc<CachedRule>,
    pending: Option<Binding>,
    #[cfg(test)]
    delta_branches: usize,
}

impl Environment {
    pub fn new() -> Self {
        Self::default()
    }

    /// Earliest instant at which a clock match can change without new facts.
    pub fn next_deadline(&self) -> Option<i128> {
        self.executions
            .iter()
            .filter_map(|(_, e)| e.next_deadline)
            .min()
    }

    /// Supply one TAI nanosecond observation for subsequent advances. A backward
    /// adjustment discards in-flight clock cursors, never published history.
    pub fn observe_time(&mut self, now: i128) -> bool {
        let previous = self.sampled_at.replace(now);
        let mut invalidated = false;
        for (_, exec) in &mut self.executions {
            if !exec.cached.as_ref().is_some_and(|r| !r.clock.is_empty()) {
                continue;
            }
            let rewind = previous.is_none_or(|t| now < t);
            if rewind || (exec.batch.is_none() && exec.next_deadline.is_some_and(|t| t <= now)) {
                exec.frontier = None;
                exec.batch = None;
                exec.pending_delta = None;
                exec.next_deadline = None;
                self.active_wave = 0;
                invalidated = true;
            }
        }
        invalidated
    }

    /// Add observations, programs, annotations or register edges. Duplicate
    /// facts are harmless; selection does not mutate the supplied programs.
    pub fn extend(&mut self, facts: &TribleSet) {
        let before = self.facts.len();
        self.facts += facts.clone();
        if self.facts.len() != before {
            self.fact_epoch += 1;
            self.external_epoch = self.fact_epoch;
            if touches_program_vocabulary(facts) {
                self.program_epoch = self.fact_epoch;
                self.schedule = None;
            }
            self.active_wave = 0;
        }
    }

    pub fn facts(&self) -> &TribleSet {
        &self.facts
    }

    /// Explicit execution reading. Multiple IDs deliberately compose rules;
    /// no implicit latest/head choice is performed. Old consequences survive.
    /// Still-selected revisions retain their query cursors. Deselecting drops
    /// that revision's cursor/frontier; reselecting seeds again, while the
    /// environment's complete-binding memo suppresses already completed firings.
    pub fn select(&mut self, revisions: impl IntoIterator<Item = Id>) {
        let mut wanted: Vec<Id> = revisions.into_iter().collect();
        wanted.sort_unstable();
        wanted.dedup();
        let mut old = std::mem::take(&mut self.executions).into_iter().peekable();
        let mut merged = Vec::with_capacity(wanted.len());
        for revision in wanted {
            while old.peek().is_some_and(|(id, _)| *id < revision) {
                old.next();
            }
            if let Some((_, existing)) = old.next_if(|(id, _)| *id == revision) {
                merged.push((revision, existing));
            } else {
                merged.push((revision, Execution::default()));
            }
        }
        self.executions = merged;
        self.schedule = None;
        self.active_wave = 0;
    }

    fn ensure_schedule(&mut self) {
        if self
            .schedule
            .as_ref()
            .is_some_and(|(epoch, _)| *epoch == self.program_epoch)
        {
            return;
        }
        let waves = self.compute_waves();
        self.schedule = Some((self.program_epoch, waves));
        self.active_wave = 0;
    }

    /// Partition selected rules into topological condensation-DAG waves when
    /// `analysis::analyze` proves the program `WeaklyAcyclic`.
    ///
    /// Independent strata share wave 0 (preserving 1-for-1 round-robin fairness),
    /// while dependent strata wait for every upstream stratum to converge so
    /// downstream joins open one batch over the converged delta instead of
    /// thrashing on 1-fact partial deltas. Potentially divergent, program-writing,
    /// or malformed programs fall back to a single flat round-robin wave.
    fn compute_waves(&self) -> Vec<Wave> {
        let count = self.executions.len();
        if count == 0 {
            return Vec::new();
        }
        if count == 1 {
            return vec![Wave {
                rules: vec![0],
                cursor: 0,
            }];
        }
        let flat = || {
            vec![Wave {
                rules: (0..count).collect(),
                cursor: 0,
            }]
        };
        let Ok(report) = analysis::analyze(&self.facts, self.executions.iter().map(|(id, _)| *id))
        else {
            return flat();
        };
        if !report.is_weakly_acyclic() {
            return flat();
        }
        let mut rule_to_stratum: BTreeMap<Id, usize> = BTreeMap::new();
        for (stratum_idx, stratum) in report.strata.iter().enumerate() {
            for &rule in &stratum.rules {
                rule_to_stratum.insert(rule, stratum_idx);
            }
        }
        let mut depth = vec![0usize; report.strata.len()];
        for (u_stratum, stratum) in report.strata.iter().enumerate() {
            for &rule in &stratum.rules {
                if let Some(targets) = report.rule_activations.get(&rule) {
                    for &target in targets {
                        let v_stratum = rule_to_stratum[&target];
                        if v_stratum != u_stratum {
                            depth[v_stratum] = depth[v_stratum].max(depth[u_stratum] + 1);
                        }
                    }
                }
            }
        }
        let max_depth = depth.iter().copied().max().unwrap_or(0);
        let mut waves = vec![
            Wave {
                rules: Vec::new(),
                cursor: 0,
            };
            max_depth + 1
        ];
        for (exec_idx, &(revision, _)) in self.executions.iter().enumerate() {
            let d = depth[rule_to_stratum[&revision]];
            waves[d].rules.push(exec_idx);
        }
        waves.retain(|w| !w.rules.is_empty());
        waves
    }

    /// Every incomparable revision in this frame, using the existing DAG
    /// register. Even states outside `candidates` can dominate a candidate.
    pub fn heads(&self, candidates: impl IntoIterator<Item = Id>) -> BTreeSet<Id> {
        resolve(
            &ObservationOrder::new(&self.facts, metadata::supersedes.id()),
            candidates,
        )
    }

    /// Fire at most `budget` complete bindings. Round-robin rule scheduling
    /// keeps an expanding first rule from starving a later selected rule.
    /// Errors leave earlier completed firings committed and available in facts;
    /// retry never repeats those firings within this environment.
    pub fn advance(&mut self, budget: usize) -> Result<Advance, Error> {
        match self.advance_reading::<Infallible>(budget, None) {
            Ok(result) => Ok(result),
            Err(ReadAdvanceError::Program(error)) => Err(error),
            Err(ReadAdvanceError::Content { source, .. }) => match source {},
        }
    }

    /// Advance using an explicit synchronous blob capability. The reader is
    /// borrowed only for this call; a later call may supply a newer snapshot
    /// to retry unavailable content. Successful reads must obey BlobStoreGet's
    /// content-identity contract. No ambient blob store or content cache is used.
    pub fn advance_with_reader<R: BlobStoreGet>(
        &mut self,
        budget: usize,
        reader: &R,
    ) -> Result<Advance, ReadAdvanceError<R::GetError<<View<str> as TryFromBlob<UTF8String>>::Error>>>
    {
        self.advance_reading(budget, Some(&|handle| reader.get(handle)))
    }

    fn advance_reading<E>(
        &mut self,
        budget: usize,
        reader: Option<&StringReader<'_, E>>,
    ) -> Result<Advance, ReadAdvanceError<E>> {
        self.ensure_schedule();
        let mut firings = Vec::new();
        while firings.len() < budget {
            let mut next = None;
            let wave_count = self.schedule.as_ref().map_or(0, |(_, waves)| waves.len());
            'search: while self.active_wave < wave_count {
                let w = self.active_wave;
                let rule_count = self.schedule.as_ref().expect("schedule").1[w].rules.len();
                for _ in 0..rule_count {
                    let index = {
                        let wave = &mut self.schedule.as_mut().expect("schedule").1[w];
                        let idx = wave.rules[wave.cursor];
                        wave.cursor = (wave.cursor + 1) % rule_count;
                        idx
                    };
                    if let Some(firing) = self.next_firing(index, reader)? {
                        next = Some(firing);
                        break 'search;
                    }
                }
                self.active_wave += 1;
            }
            let Some((firing, fired_key)) = next else {
                return Ok(Advance {
                    progress: Progress::Quiescent,
                    firings,
                });
            };
            self.fired.insert(&Entry::new(&fired_key));
            let mut added = TribleSet::new();
            for trible in firing.emitted.facts().iter() {
                if !self.facts.contains(trible) {
                    self.facts.insert(trible);
                    added.insert(trible);
                }
            }
            if !added.is_empty() {
                self.fact_epoch += 1;
                if touches_program_vocabulary(&added) {
                    self.external_epoch = self.fact_epoch;
                    self.program_epoch = self.fact_epoch;
                    self.schedule = None;
                    self.active_wave = 0;
                    self.ensure_schedule();
                } else {
                    for (_, execution) in &mut self.executions {
                        if (execution.frontier.is_some() || execution.batch.is_some())
                            && execution.checked_epoch >= self.external_epoch
                            && execution
                                .cached
                                .as_ref()
                                .is_some_and(|rule| rule.matches_any_predicate(&added))
                        {
                            match &mut execution.pending_delta {
                                Some(pending) => *pending += added.clone(),
                                None => execution.pending_delta = Some(added.clone()),
                            }
                        }
                    }
                }
            }
            firings.push(firing);
        }
        Ok(Advance {
            progress: Progress::Pending,
            firings,
        })
    }

    fn next_firing<E>(
        &mut self,
        index: usize,
        reader: Option<&StringReader<'_, E>>,
    ) -> Result<Option<(Firing, [u8; 32])>, ReadAdvanceError<E>> {
        let (revision, execution) = &mut self.executions[index];
        let revision = *revision;
        loop {
            if execution.batch.is_none() {
                let changed = if let Some(previous) = execution.frontier.as_ref() {
                    if execution.checked_epoch == self.fact_epoch {
                        return Ok(None);
                    }
                    if execution.checked_epoch >= self.external_epoch && execution.cached.is_some()
                    {
                        let pending = execution.pending_delta.take();
                        execution.checked_epoch = self.fact_epoch;
                        match pending {
                            Some(delta) if !delta.is_empty() => Some(delta),
                            _ => {
                                execution.frontier = Some(self.facts.clone());
                                return Ok(None);
                            }
                        }
                    } else {
                        execution.pending_delta = None;
                        #[cfg(test)]
                        {
                            self.full_diffs += 1;
                        }
                        let diff = self.facts.difference(previous);
                        if diff.is_empty() {
                            execution.checked_epoch = self.fact_epoch;
                            return Ok(None);
                        }
                        Some(diff)
                    }
                } else {
                    execution.pending_delta = None;
                    None
                };
                let need_decode = execution.cached.is_none()
                    || changed.as_ref().is_some_and(touches_program_vocabulary);
                if need_decode {
                    execution.cached = None;
                    let decoded = DecodedRule::decode(&self.facts, revision)?;
                    #[cfg(test)]
                    {
                        self.rules_decoded += 1;
                    }
                    execution.cached = Some(Arc::new(CachedRule::from_decoded(decoded)));
                }
                execution.checked_epoch = self.fact_epoch;
                let rule = Arc::clone(execution.cached.as_ref().expect("cached rule"));
                if let Some(delta) = changed.as_ref() {
                    if rule.inputs.is_empty() || !rule.matches_any_predicate(delta) {
                        execution.frontier = Some(self.facts.clone());
                        return Ok(None);
                    }
                }
                let batch = Batch::new(rule, self.facts.clone(), changed.as_ref());
                #[cfg(test)]
                {
                    self.batches_built += 1;
                    self.delta_branches_built += batch.delta_branches;
                }
                execution.batch = Some(batch);
            }
            let batch = execution.batch.as_mut().expect("batch prepared");
            loop {
                let binding = if let Some(binding) = batch.pending.take() {
                    Some(binding)
                } else {
                    let rule = &batch.rule;
                    let mut found = None;
                    if !rule.clock.is_empty() && self.sampled_at.is_none() {
                        return Err(Error::MissingClockSample(revision).into());
                    }
                    loop {
                        if let Some(row) = batch.clock_rows.as_mut().and_then(Iterator::next) {
                            found = Some(row);
                            break;
                        }
                        batch.clock_rows = None;
                        let Some(query) = batch.queries.last_mut() else {
                            break;
                        };
                        if let Some(binding) = query.try_next_where(
                            |binding| -> Result<bool, ReadAdvanceError<E>> {
                                if rule.content.is_empty() {
                                    return Ok(true);
                                }
                                let key =
                                    firing_key_from_query(revision, &rule.projection, binding);
                                // A completed firing does not need its content again,
                                // even if this delta rediscovers it after blob eviction.
                                if rule.full_projection.len() == rule.projection.len()
                                    && self.fired.has_prefix(&key)
                                {
                                    return Ok(false);
                                }
                                for content in &rule.content {
                                    let reader = reader.ok_or(Error::MissingContentReader {
                                        revision,
                                        constraint: content.id,
                                    })?;
                                    let read = |term, slot| {
                                        let handle = Inline::<Handle<UTF8String>>::new(
                                            *binding.get(slot).expect("checked bound term"),
                                        );
                                        reader(handle).map_err(|source| ReadAdvanceError::Content {
                                            revision,
                                            constraint: content.id,
                                            term,
                                            handle,
                                            source,
                                        })
                                    };
                                    let container =
                                        read(content.container, content.container_slot)?;
                                    let needle = read(content.needle, content.needle_slot)?;
                                    if !container.contains(&*needle) {
                                        return Ok(false);
                                    }
                                }
                                Ok(true)
                            },
                        )? {
                            if rule.clock.is_empty() {
                                found = Some(binding);
                                break;
                            }
                            batch.clock_rows = clock::Matches::new(
                                binding,
                                &rule.clock,
                                self.sampled_at.expect("clock checked"),
                                &mut execution.next_deadline,
                            );
                            continue;
                        }
                        batch.queries.pop();
                    }
                    found
                };
                #[cfg(test)]
                if binding.is_some() {
                    self.enumerated += 1;
                }
                let Some(binding) = binding else {
                    break;
                };
                let key = firing_key(revision, &binding);
                if self.fired.has_prefix(&key) {
                    continue;
                }
                match batch.fire(revision, &binding) {
                    Ok(Some(firing)) => return Ok(Some((firing, key))),
                    Ok(None) => continue,
                    Err(error) => {
                        // A failed output is not consumed, even though Query::next
                        // has moved. Retry reports it again without partial output.
                        batch.pending = Some(binding);
                        return Err(error.into());
                    }
                }
            }
            let finished = execution.batch.take().expect("exhausted batch");
            if self
                .sampled_at
                .zip(execution.next_deadline)
                .is_some_and(|(now, deadline)| deadline <= now)
            {
                // A bounded poll can resume a cursor opened at an earlier time.
                // Finish that cursor, then include the ticks since its sample
                // before declaring this poll quiescent.
                execution.frontier = None;
                execution.next_deadline = None;
                execution.pending_delta = None;
            } else {
                execution.frontier = Some(finished.snapshot);
            }
        }
    }
}

impl Batch {
    fn new(rule: Arc<CachedRule>, snapshot: TribleSet, changed: Option<&TribleSet>) -> Self {
        let build_query = |position: Option<usize>| -> NativeQuery {
            let mut constraints: Vec<Box<dyn Constraint<'static>>> = Vec::new();
            for &(s, o) in &rule.equalities {
                constraints.push(Box::new(EqualityConstraint::new(s, o)));
            }
            for &(term, slot) in &rule.literal_terms {
                let t: Inline<GenId> = term.to_inline();
                constraints.push(Box::new(snapshot.pattern(
                    t,
                    schema::literal.id().to_inline(),
                    Variable::<UnknownInline>::new(slot),
                )));
            }
            for (index, &(s, predicate, o)) in rule.inputs.iter().enumerate() {
                let source = if position == Some(index) {
                    changed.expect("delta position")
                } else {
                    &snapshot
                };
                constraints.push(Box::new(source.pattern(
                    Variable::<GenId>::new(s),
                    predicate.to_inline(),
                    Variable::<UnknownInline>::new(o),
                )));
            }
            let projection_rule = Arc::clone(&rule);
            Query::new(
                IntersectionConstraint::new(constraints),
                Box::new(move |binding: &crate::query::Binding<'_>| {
                    Some(
                        projection_rule
                            .projection
                            .iter()
                            .map(|&(term, slot)| {
                                (term, *binding.get(slot).expect("bound by constraint"))
                            })
                            .collect::<Binding>(),
                    )
                }) as Box<dyn Fn(&crate::query::Binding<'_>) -> Option<Binding>>,
            )
            .with_frontier_width(1)
        };

        // Run each active delta position as its own independent native query
        // rather than combining them under a UnionConstraint. Summing branch
        // cardinalities across a union destroys each branch's small delta anchor
        // when multiple input predicates change in one batch; Environment::fired
        // already deduplicates complete bindings across branches.
        let mut queries = Vec::new();
        #[cfg(test)]
        let mut delta_branches = 0usize;
        if rule.inputs.is_empty() {
            if changed.is_none() {
                // Empty-body/literal-only rules depend solely on the immutable
                // program. There is no data delta position after the initial seed.
                queries.push(build_query(None));
            }
        } else {
            let positions: Vec<Option<usize>> = match changed {
                Some(delta) => rule
                    .inputs
                    .iter()
                    .enumerate()
                    .filter_map(|(index, &(_, predicate, _))| {
                        delta.contains_attribute(predicate).then_some(Some(index))
                    })
                    .collect(),
                None => vec![None],
            };
            #[cfg(test)]
            if changed.is_some() {
                delta_branches = positions.len();
            }
            queries.extend(positions.into_iter().rev().map(build_query));
        }

        Self {
            clock_rows: None,
            snapshot,
            queries,
            rule,
            pending: None,
            #[cfg(test)]
            delta_branches,
        }
    }

    fn fire(&self, revision: Id, binding: &Binding) -> Result<Option<Firing>, Error> {
        let (compute_order, core_order) = self.rule.plan.as_ref().map_err(Clone::clone)?;
        debug_assert_eq!(self.rule.full_projection.len(), binding.len());
        let mut values = vec![[0u8; 32]; self.rule.num_terms];
        let mut binding_map = BTreeMap::new();
        for (&(p_term, slot), &(b_term, raw)) in
            self.rule.full_projection.iter().zip(binding.iter())
        {
            debug_assert_eq!(p_term, b_term);
            values[slot] = raw;
            binding_map.insert(b_term, raw);
        }
        for compute in compute_order {
            let Some(out_raw) = compute
                .op
                .eval(values[compute.left_slot], values[compute.right_slot])
            else {
                return Ok(None);
            };
            values[compute.output_slot] = out_raw;
        }
        for constraint in &self.rule.scalar_constraints {
            if !constraint
                .op
                .eval(values[constraint.left_slot], values[constraint.right_slot])
            {
                return Ok(None);
            }
        }
        let mut constructed = BTreeMap::new();
        let mut emitted = TribleSet::new();
        for (term, term_slot, fields) in core_order {
            let rows = fields
                .iter()
                .map(|&(attribute, object_slot)| {
                    IntrinsicEntityRow::new(attribute, values[object_slot])
                })
                .collect();
            let (root, facts) = build_intrinsic_entity(rows);
            emitted += facts;
            let root_value: Inline<GenId> = root.to_inline();
            values[*term_slot] = root_value.raw;
            constructed.insert(*term, root);
        }
        for &(subject, subject_slot, predicate, object_slot) in &self.rule.templates {
            let raw = Inline::<GenId>::new(values[subject_slot]);
            let subject_id = Id::try_from_inline(&raw).map_err(|_| Error::InvalidSubject {
                revision,
                term: subject,
            })?;
            emitted.insert(&Trible::force(
                &subject_id,
                &predicate,
                &Inline::<UnknownInline>::new(values[object_slot]),
            ));
        }
        Ok(Some(Firing {
            revision,
            binding: binding_map,
            constructed,
            emitted: emitted.into(),
        }))
    }
}

#[cfg(test)]
mod delta_tests {
    use super::*;

    #[test]
    fn environment_enumerates_only_new_bindings_and_resumes_its_query() {
        fn edge(facts: &mut TribleSet, e: Id, a: Id, v: Id) {
            let v: Inline<GenId> = v.to_inline();
            facts.insert(&Trible::force(&e, &a, &v));
        }
        let [revision, clause, subject, object, input] = std::array::from_fn(|_| *genid());
        let mut facts = TribleSet::new();
        edge(
            &mut facts,
            revision,
            schema::operation.id(),
            schema::POSITIVE,
        );
        edge(&mut facts, revision, schema::matches.id(), clause);
        edge(&mut facts, clause, schema::subject.id(), subject);
        edge(&mut facts, clause, schema::predicate.id(), input);
        edge(&mut facts, clause, schema::object.id(), object);
        for _ in 0..100 {
            edge(&mut facts, *genid(), input, *genid());
        }
        let mut env = Environment::new();
        env.extend(&facts);
        env.select([revision]);
        assert_eq!(env.advance(101).unwrap().progress, Progress::Quiescent);
        assert_eq!(env.enumerated, 100);
        for _ in 0..3 {
            edge(&mut facts, *genid(), input, *genid());
        }
        env.extend(&facts);
        for count in 101..=103 {
            assert_eq!(env.advance(1).unwrap().firings.len(), 1);
            assert_eq!(
                env.enumerated, count,
                "no old rows and no repeated prefix on resume"
            );
            assert_eq!(
                env.executions
                    .iter()
                    .find(|(id, _)| *id == revision)
                    .unwrap()
                    .1
                    .frontier
                    .as_ref()
                    .unwrap()
                    .len(),
                105,
                "frontier cannot pass unconsumed bindings"
            );
        }
        assert_eq!(env.advance(1).unwrap().progress, Progress::Quiescent);
        assert_eq!(
            env.executions
                .iter()
                .find(|(id, _)| *id == revision)
                .unwrap()
                .1
                .frontier
                .as_ref()
                .unwrap(),
            &facts
        );
        env.extend(&facts);
        assert_eq!(env.advance(1).unwrap().progress, Progress::Quiescent);
        assert_eq!(
            env.enumerated, 103,
            "duplicate-only extension does no query work"
        );
    }

    fn test_edge(facts: &mut TribleSet, e: Id, a: Id, v: Id) {
        let v: Inline<GenId> = v.to_inline();
        facts.insert(&Trible::force(&e, &a, &v));
    }

    fn test_clause(facts: &mut TribleSet, rule: Id, rel: Id, s: Id, a: Id, o: Id) {
        let c = *genid();
        test_edge(facts, rule, rel, c);
        test_edge(facts, c, schema::subject.id(), s);
        test_edge(facts, c, schema::predicate.id(), a);
        test_edge(facts, c, schema::object.id(), o);
    }

    fn test_copy_rule(facts: &mut TribleSet, input: Id, output: Id) -> Id {
        let rev = *genid();
        test_edge(facts, rev, schema::operation.id(), schema::POSITIVE);
        let (x, y) = (*genid(), *genid());
        test_clause(facts, rev, schema::matches.id(), x, input, y);
        test_clause(facts, rev, schema::emits.id(), x, output, y);
        rev
    }

    #[test]
    fn unrelated_delta_skips_batch_build_and_rule_decode_in_constant_time() {
        let [a, b, c, d, e, f] = std::array::from_fn(|_| *genid());
        let mut facts = TribleSet::new();
        let r1 = test_copy_rule(&mut facts, a, b);
        let r2 = test_copy_rule(&mut facts, c, d);
        let r3 = test_copy_rule(&mut facts, e, f);

        let mut env = Environment::new();
        env.extend(&facts);
        env.select([r1, r2, r3]);
        assert_eq!(env.advance(20).unwrap().progress, Progress::Quiescent);
        assert_eq!(env.rules_decoded, 3);
        assert_eq!(env.batches_built, 3);

        let mut delta = TribleSet::new();
        for _ in 0..50 {
            test_edge(&mut delta, *genid(), a, *genid());
        }
        env.extend(&delta);
        let run = env.advance(200).unwrap();
        assert_eq!(run.progress, Progress::Quiescent);
        assert_eq!(run.firings.len(), 50);
        assert_eq!(
            env.rules_decoded, 3,
            "unrelated deltas must not re-decode unchanged rules"
        );
        assert_eq!(
            env.batches_built, 4,
            "only r1 should build a delta batch; r2 and r3 must skip in O(1)"
        );
    }

    #[test]
    fn active_delta_builds_only_matching_predicate_branches_and_reuses_decoded_rule() {
        let [a, b, c, d, out] = std::array::from_fn(|_| *genid());
        let [x, y, z, w, u] = std::array::from_fn(|_| *genid());
        let mut facts = TribleSet::new();
        let rev = *genid();
        test_edge(&mut facts, rev, schema::operation.id(), schema::POSITIVE);
        test_clause(&mut facts, rev, schema::matches.id(), x, a, y);
        test_clause(&mut facts, rev, schema::matches.id(), y, b, z);
        test_clause(&mut facts, rev, schema::matches.id(), z, c, w);
        test_clause(&mut facts, rev, schema::matches.id(), w, d, u);
        test_clause(&mut facts, rev, schema::emits.id(), x, out, u);

        let [x0, y0, z0, w0, u0, u1] = std::array::from_fn(|_| *genid());
        test_edge(&mut facts, x0, a, y0);
        test_edge(&mut facts, y0, b, z0);
        test_edge(&mut facts, z0, c, w0);
        test_edge(&mut facts, w0, d, u0);

        let mut env = Environment::new();
        env.extend(&facts);
        env.select([rev]);
        let seed = env.advance(10).unwrap();
        assert_eq!(seed.progress, Progress::Quiescent);
        assert_eq!(seed.firings.len(), 1);
        assert_eq!(env.rules_decoded, 1);

        let mut delta = TribleSet::new();
        test_edge(&mut delta, w0, d, u1);
        env.extend(&delta);
        let run = env.advance(10).unwrap();
        assert_eq!(run.progress, Progress::Quiescent);
        assert_eq!(run.firings.len(), 1);
        assert!(exists!(env.facts().pattern::<GenId>(
            x0.to_inline(),
            out.to_inline(),
            u1.to_inline()
        )));
        assert_eq!(
            env.rules_decoded, 1,
            "data-only delta must reuse the cached decoded rule"
        );
        assert_eq!(
            env.delta_branches_built, 1,
            "4-clause join with only predicate `d` in delta must build 1 branch, not 4"
        );
    }

    #[test]
    fn program_schema_delta_invalidates_cached_rule_and_preserves_dynamic_updates() {
        let [a, out1, out2, unrelated] = std::array::from_fn(|_| *genid());
        let [x, y] = std::array::from_fn(|_| *genid());
        let mut facts = TribleSet::new();
        let rev = *genid();
        test_edge(&mut facts, rev, schema::operation.id(), schema::POSITIVE);
        test_clause(&mut facts, rev, schema::matches.id(), x, a, y);
        test_clause(&mut facts, rev, schema::emits.id(), x, out1, y);

        let mut env = Environment::new();
        env.extend(&facts);
        env.select([rev]);
        assert_eq!(env.advance(10).unwrap().progress, Progress::Quiescent);
        assert_eq!(env.rules_decoded, 1);

        // Unrelated data does not invalidate the cached rule.
        let mut noise = TribleSet::new();
        test_edge(&mut noise, *genid(), unrelated, *genid());
        env.extend(&noise);
        assert_eq!(env.advance(10).unwrap().progress, Progress::Quiescent);
        assert_eq!(env.rules_decoded, 1);

        // Dynamically adding a second emits clause on `rev` + a new `a` fact
        // must invalidate the cache and emit both `out1` and `out2`.
        let mut dyn_update = TribleSet::new();
        test_clause(&mut dyn_update, rev, schema::emits.id(), x, out2, y);
        let [e1, v1] = std::array::from_fn(|_| *genid());
        test_edge(&mut dyn_update, e1, a, v1);
        env.extend(&dyn_update);
        let run = env.advance(10).unwrap();
        assert_eq!(run.progress, Progress::Quiescent);
        assert_eq!(run.firings.len(), 1);
        assert_eq!(env.rules_decoded, 2);
        assert!(exists!(env.facts().pattern::<GenId>(
            e1.to_inline(),
            out1.to_inline(),
            v1.to_inline()
        )));
        assert!(exists!(env.facts().pattern::<GenId>(
            e1.to_inline(),
            out2.to_inline(),
            v1.to_inline()
        )));
    }

    #[test]
    fn unstratified_multi_stratum_pipeline_matches_stratified_with_linear_decodes() {
        let preds: [Id; 6] = std::array::from_fn(|_| *genid());
        let mut program = TribleSet::new();
        let mut rules = Vec::new();
        for i in 0..5 {
            rules.push(test_copy_rule(&mut program, preds[i], preds[i + 1]));
        }
        let mut data = TribleSet::new();
        for _ in 0..200 {
            test_edge(&mut data, *genid(), preds[0], *genid());
        }

        // Unstratified round-robin across all 5 rules.
        let mut unstrat = Environment::new();
        unstrat.extend(&program);
        unstrat.extend(&data);
        unstrat.select(rules.iter().copied());
        let run = unstrat.advance(5_000).unwrap();
        assert_eq!(run.progress, Progress::Quiescent);
        assert_eq!(run.firings.len(), 1_000);
        assert_eq!(
            unstrat.rules_decoded, 5,
            "5-rule pipeline must decode each rule once, not once per firing"
        );
        assert_eq!(
            unstrat.full_diffs, 0,
            "in-environment firing emissions must route via pending_delta with zero full TribleSet::difference calls"
        );
        assert_eq!(
            unstrat.batches_built, 5,
            "weakly-acyclic 5-stage pipeline must open exactly one batch per stage instead of partial-delta thrashing"
        );

        // Compare byte-for-byte with stratified execution.
        let mut strat = Environment::new();
        strat.extend(&program);
        strat.extend(&data);
        for &r in &rules {
            strat.select([r]);
            assert_eq!(strat.advance(5_000).unwrap().progress, Progress::Quiescent);
        }
        assert_eq!(unstrat.facts(), strat.facts());
    }

    #[test]
    fn wave_scheduling_converges_cyclic_scc_before_downstream_and_handles_incremental_budget_pauses(
    ) {
        // Copy-only transitive closure (cyclic SCC in wave 0/1) feeding a downstream
        // terminal rule: downstream must see the converged closure in ONE batch.
        let [edge_a, reach_a, done_a] = std::array::from_fn(|_| *genid());
        let mut program = TribleSet::new();
        let r_base = test_copy_rule(&mut program, edge_a, reach_a);
        let r_step = *genid();
        {
            let [x, y, z] = std::array::from_fn(|_| *genid());
            test_edge(
                &mut program,
                r_step,
                schema::operation.id(),
                schema::POSITIVE,
            );
            test_clause(&mut program, r_step, schema::matches.id(), x, reach_a, y);
            test_clause(&mut program, r_step, schema::matches.id(), y, edge_a, z);
            test_clause(&mut program, r_step, schema::emits.id(), x, reach_a, z);
        }
        let r_done = test_copy_rule(&mut program, reach_a, done_a);

        // Chain of 8 nodes -> 7 edges -> 28 reachability pairs.
        let nodes: [Id; 8] = std::array::from_fn(|_| *genid());
        let mut data = TribleSet::new();
        for i in 0..7 {
            test_edge(&mut data, nodes[i], edge_a, nodes[i + 1]);
        }

        let mut env = Environment::new();
        env.extend(&program);
        env.extend(&data);
        env.select([r_done, r_step, r_base]);
        // Step with small budgets to prove mid-wave pauses resume cleanly.
        let mut total = 0usize;
        loop {
            let step = env.advance(3).unwrap();
            total += step.firings.len();
            if step.progress == Progress::Quiescent {
                break;
            }
        }
        assert_eq!(
            total,
            28 + 28,
            "28 reach firings + 28 downstream done firings"
        );
        assert!(exists!(env.facts().pattern::<GenId>(
            nodes[0].to_inline(),
            done_a.to_inline(),
            nodes[7].to_inline()
        )));
        let r_done_pos = env
            .executions
            .iter()
            .position(|(id, _)| *id == r_done)
            .unwrap();
        let batches_before_ext = env.batches_built;
        // Wave 0 = {r_base}, wave 1 = {r_step}, wave 2 = {r_done}.
        // r_done only opens after r_base and r_step have converged completely.
        // Expected batches: r_base(1) + r_step(<= 8 rounds) + r_done(1) <= 10.
        assert!(
            batches_before_ext <= 10,
            "cyclic SCC + downstream should converge in <= 10 batches, got {batches_before_ext}"
        );
        assert!(env.executions[r_done_pos].1.frontier.is_some());

        // Incremental wave-0 extension after quiescence must re-arm wave 0 -> 1 -> 2.
        let node8 = *genid();
        let mut ext = TribleSet::new();
        test_edge(&mut ext, nodes[7], edge_a, node8);
        env.extend(&ext);
        let inc = env.advance(100).unwrap();
        assert_eq!(inc.progress, Progress::Quiescent);
        assert!(exists!(env.facts().pattern::<GenId>(
            nodes[0].to_inline(),
            done_a.to_inline(),
            node8.to_inline()
        )));
    }

    #[test]
    fn divergent_program_falls_back_to_flat_round_robin_without_starving_siblings() {
        let [seed_a, step_a, tag_a, c_a, d_a] = std::array::from_fn(|_| *genid());
        let mut program = TribleSet::new();
        // Divergent core-constructing rule: (?x @step ?y) -> core(?z @tag ?x), (?z @step ?y)
        let r_div = *genid();
        {
            let [x, y, z] = std::array::from_fn(|_| *genid());
            test_edge(
                &mut program,
                r_div,
                schema::operation.id(),
                schema::POSITIVE,
            );
            test_clause(&mut program, r_div, schema::matches.id(), x, step_a, y);
            test_clause(&mut program, r_div, schema::core.id(), z, tag_a, x);
            test_clause(&mut program, r_div, schema::emits.id(), z, step_a, y);
        }
        // Downstream consumer of `step_a` AND independent rule `c_a -> d_a`.
        let r_downstream = test_copy_rule(&mut program, step_a, seed_a);
        let r_indep = test_copy_rule(&mut program, c_a, d_a);

        let [x0, y0, cx, cy] = std::array::from_fn(|_| *genid());
        let mut data = TribleSet::new();
        test_edge(&mut data, x0, step_a, y0);
        test_edge(&mut data, cx, c_a, cy);

        let mut env = Environment::new();
        env.extend(&program);
        env.extend(&data);
        env.select([r_div, r_downstream, r_indep]);
        let run = env.advance(6).unwrap();
        assert_eq!(run.progress, Progress::Pending);
        assert!(
            run.firings.iter().any(|f| f.revision == r_downstream),
            "divergent upstream rule must not starve downstream consumer under finite budget"
        );
        assert!(
            run.firings.iter().any(|f| f.revision == r_indep),
            "divergent rule must not starve independent sibling under finite budget"
        );
    }

    #[test]
    fn patch_fired_memo_distinguishes_revisions_and_select_retains_surviving_frontiers() {
        let [a, b, c, d, x, y] = std::array::from_fn(|_| *genid());
        let mut facts = TribleSet::new();
        // Share the exact same term IDs (x, y) across r1 and r2 so only
        // `revision` distinguishes their complete bindings in `self.fired`.
        let r1 = *genid();
        test_edge(&mut facts, r1, schema::operation.id(), schema::POSITIVE);
        test_clause(&mut facts, r1, schema::matches.id(), x, a, y);
        test_clause(&mut facts, r1, schema::emits.id(), x, b, y);
        let r2 = *genid();
        test_edge(&mut facts, r2, schema::operation.id(), schema::POSITIVE);
        test_clause(&mut facts, r2, schema::matches.id(), x, a, y);
        test_clause(&mut facts, r2, schema::emits.id(), x, c, y);
        let r3 = test_copy_rule(&mut facts, d, b);
        let [e0, v0] = std::array::from_fn(|_| *genid());
        test_edge(&mut facts, e0, a, v0);

        let mut env = Environment::new();
        env.extend(&facts);
        env.select([r1, r2, r3]);
        let first = env.advance(10).unwrap();
        assert_eq!(first.progress, Progress::Quiescent);
        assert_eq!(first.firings.len(), 2);
        assert_eq!(env.rules_decoded, 3);
        assert_eq!(env.fired.len(), 2);

        // Deselect r2, keep r1 and r3: r1 and r3 must retain their decoded rules and frontiers.
        env.select([r3, r1]);
        assert_eq!(env.advance(10).unwrap().progress, Progress::Quiescent);
        assert_eq!(
            env.rules_decoded, 3,
            "surviving rules must retain cached decode"
        );
        assert_eq!(
            env.batches_built, 3,
            "surviving rules must retain frontier without re-seeding"
        );

        // Reselect r2: seeds fresh, but PATCH fired memo suppresses re-firing (e0, v0).
        env.select([r1, r2, r3]);
        let rerun = env.advance(10).unwrap();
        assert_eq!(rerun.progress, Progress::Quiescent);
        assert_eq!(rerun.firings.len(), 0);
        assert_eq!(env.fired.len(), 2);
    }

    #[test]
    fn scalar_computes_comparisons_text_roundtrip_and_fkmp_certification() {
        let [rev_v2, rev_under, rev_over] = std::array::from_fn(|_| *genid());
        let [a_used, a_window, a_resets, a_now, a_elapsed_pct, a_pace_delta, a_flag] =
            std::array::from_fn(|_| *genid());
        let [tag_under, tag_over] = std::array::from_fn(|_| *genid());
        let clauses: [Id; 16] = std::array::from_fn(|_| *genid());
        let terms: [Id; 14] = std::array::from_fn(|_| *genid());

        let source = format!(
            r#"
alias rev_v2 = id"{rev_v2:x}";
alias rev_under = id"{rev_under:x}";
alias rev_over = id"{rev_over:x}";
alias a_used = id"{a_used:x}";
alias a_window = id"{a_window:x}";
alias a_resets = id"{a_resets:x}";
alias a_now = id"{a_now:x}";
alias a_elapsed_pct = id"{a_elapsed_pct:x}";
alias a_pace_delta = id"{a_pace_delta:x}";
alias a_flag = id"{a_flag:x}";
alias tag_under = id"{tag_under:x}";
alias tag_over = id"{tag_over:x}";
alias c0 = id"{c0:x}";
alias c1 = id"{c1:x}";
alias c2 = id"{c2:x}";
alias c3 = id"{c3:x}";
alias c4 = id"{c4:x}";
alias c5 = id"{c5:x}";
alias c6 = id"{c6:x}";
alias c7 = id"{c7:x}";
alias c8 = id"{c8:x}";
alias c9 = id"{c9:x}";
alias c10 = id"{c10:x}";
alias c11 = id"{c11:x}";
alias c12 = id"{c12:x}";
alias c13 = id"{c13:x}";
alias c14 = id"{c14:x}";
alias c15 = id"{c15:x}";
alias t_obs = id"{t0:x}";
alias t_used = id"{t1:x}";
alias t_win = id"{t2:x}";
alias t_resets = id"{t3:x}";
alias t_now = id"{t4:x}";
alias t_rem = id"{t5:x}";
alias t_elapsed = id"{t6:x}";
alias t_frac = id"{t7:x}";
alias t_hundred = id"{t8:x}";
alias t_elapsed_pct = id"{t9:x}";
alias t_delta = id"{t10:x}";
alias t_zero = id"{t11:x}";
alias t_tag_under = id"{t12:x}";
alias t_tag_over = id"{t13:x}";

rule @rev_v2 {{
  operation POSITIVE;
  matches @c0 (?t_obs @a_used ?t_used);
  matches @c1 (?t_obs @a_window ?t_win);
  matches @c2 (?t_obs @a_resets ?t_resets);
  matches @c3 (?t_obs @a_now ?t_now);
  literal ?t_hundred f64(100.0);
  compute @c4 NS_TAI_DIFF(?t_resets, ?t_now) -> ?t_rem;
  compute @c5 NS_DURATION_SUB(?t_win, ?t_rem) -> ?t_elapsed;
  compute @c6 NS_DURATION_RATIO_F64(?t_elapsed, ?t_win) -> ?t_frac;
  compute @c7 F64_MUL(?t_frac, ?t_hundred) -> ?t_elapsed_pct;
  compute @c8 F64_SUB(?t_used, ?t_elapsed_pct) -> ?t_delta;
  emits @c9 (?t_obs @a_elapsed_pct ?t_elapsed_pct);
  emits @c10 (?t_obs @a_pace_delta ?t_delta);
}}

rule @rev_under {{
  operation POSITIVE;
  matches @c11 (?t_obs @a_pace_delta ?t_delta);
  literal ?t_zero f64(0.0);
  literal ?t_tag_under genid(@tag_under);
  constraint @c12 F64_LE(?t_delta, ?t_zero);
  emits @c13 (?t_obs @a_flag ?t_tag_under);
}}

rule @rev_over {{
  operation POSITIVE;
  matches @c11 (?t_obs @a_pace_delta ?t_delta);
  literal ?t_zero f64(0.0);
  literal ?t_tag_over genid(@tag_over);
  constraint @c14 F64_LT(?t_zero, ?t_delta);
  emits @c15 (?t_obs @a_flag ?t_tag_over);
}}
"#,
            c0 = clauses[0],
            c1 = clauses[1],
            c2 = clauses[2],
            c3 = clauses[3],
            c4 = clauses[4],
            c5 = clauses[5],
            c6 = clauses[6],
            c7 = clauses[7],
            c8 = clauses[8],
            c9 = clauses[9],
            c10 = clauses[10],
            c11 = clauses[11],
            c12 = clauses[12],
            c13 = clauses[13],
            c14 = clauses[14],
            c15 = clauses[15],
            t0 = terms[0],
            t1 = terms[1],
            t2 = terms[2],
            t3 = terms[3],
            t4 = terms[4],
            t5 = terms[5],
            t6 = terms[6],
            t7 = terms[7],
            t8 = terms[8],
            t9 = terms[9],
            t10 = terms[10],
            t11 = terms[11],
            t12 = terms[12],
            t13 = terms[13],
        );

        let parsed = text::parse(anybytes::Bytes::from(source.into_bytes())).unwrap();
        let mut printed = String::new();
        text::write(parsed.facts(), &mut printed).unwrap();
        assert!(printed.contains("compute "), "{printed}");
        assert!(printed.contains("F64_LE"), "{printed}");
        assert!(printed.contains("F64_LT"), "{printed}");
        let reparsed = text::parse(anybytes::Bytes::from(printed.into_bytes())).unwrap();
        assert_eq!(parsed.facts(), reparsed.facts(), "lossless text roundtrip");

        let report = analysis::analyze(parsed.facts(), [rev_v2, rev_under, rev_over]).unwrap();
        assert!(
            matches!(
                report.termination,
                analysis::TerminationVerdict::WeaklyAcyclic {
                    max_construct_rank: 1,
                    cyclic_copy_sccs: 0
                }
            ),
            "expected WeaklyAcyclic rank 1, got {:?}",
            report.termination
        );

        // Two observations + one zero-window observation (must skip without error).
        let mut data = TribleSet::new();
        let tai_point = |ns: i128| -> Inline<NsTAIInterval> {
            let mut raw = [0u8; 32];
            let enc = NsDuration::encode(ns).raw;
            raw[0..16].copy_from_slice(&enc[0..16]);
            raw[16..32].copy_from_slice(&enc[0..16]);
            Inline::new(raw)
        };
        let win_ns: i128 = 100 * 1_000_000_000;
        let t0_ns: i128 = 1_000 * 1_000_000_000;
        let resets_ns = t0_ns + win_ns;

        let obs_over = *genid();
        data.insert(&Trible::force(&obs_over, &a_used, &F64::encode(41.0)));
        data.insert(&Trible::force(
            &obs_over,
            &a_window,
            &NsDuration::encode(win_ns),
        ));
        data.insert(&Trible::force(&obs_over, &a_resets, &tai_point(resets_ns)));
        data.insert(&Trible::force(
            &obs_over,
            &a_now,
            &tai_point(t0_ns + 33 * 1_000_000_000),
        ));

        let obs_under = *genid();
        data.insert(&Trible::force(&obs_under, &a_used, &F64::encode(20.0)));
        data.insert(&Trible::force(
            &obs_under,
            &a_window,
            &NsDuration::encode(win_ns),
        ));
        data.insert(&Trible::force(&obs_under, &a_resets, &tai_point(resets_ns)));
        data.insert(&Trible::force(
            &obs_under,
            &a_now,
            &tai_point(t0_ns + 50 * 1_000_000_000),
        ));

        let obs_zero = *genid();
        data.insert(&Trible::force(&obs_zero, &a_used, &F64::encode(10.0)));
        data.insert(&Trible::force(&obs_zero, &a_window, &NsDuration::encode(0)));
        data.insert(&Trible::force(&obs_zero, &a_resets, &tai_point(resets_ns)));
        data.insert(&Trible::force(&obs_zero, &a_now, &tai_point(t0_ns)));

        let mut env = Environment::new();
        env.extend(parsed.facts());
        env.extend(&data);
        env.select([rev_v2, rev_under, rev_over]);
        let adv = env.advance(32).unwrap();
        assert_eq!(adv.progress, Progress::Quiescent);

        let get_f64 = |entity: Id, attr: Id| -> Option<f64> {
            find!(
                v: f64,
                env.facts()
                    .pattern::<F64>(entity.to_inline(), attr.to_inline(), v)
            )
            .next()
        };
        let get_flag = |entity: Id| -> Vec<Id> {
            find!(
                v: Id,
                env.facts()
                    .pattern::<GenId>(entity.to_inline(), a_flag.to_inline(), v)
            )
            .collect()
        };

        assert!((get_f64(obs_over, a_elapsed_pct).unwrap() - 33.0).abs() < 1e-9);
        assert!((get_f64(obs_over, a_pace_delta).unwrap() - 8.0).abs() < 1e-9);
        assert_eq!(get_flag(obs_over), vec![tag_over]);

        assert!((get_f64(obs_under, a_elapsed_pct).unwrap() - 50.0).abs() < 1e-9);
        assert!((get_f64(obs_under, a_pace_delta).unwrap() - (-30.0)).abs() < 1e-9);
        assert_eq!(get_flag(obs_under), vec![tag_under]);

        assert_eq!(get_f64(obs_zero, a_elapsed_pct), None);
        assert!(get_flag(obs_zero).is_empty());
    }

    #[test]
    fn fkmp_rejects_cyclic_scalar_compute_as_potential_avalanche() {
        let [rev, a_count, c_in, c_add, c_out, t_x, t_n, t_one, t_next] =
            std::array::from_fn(|_| *genid());
        let src = format!(
            r#"
alias rev = id"{rev:x}";
alias a_count = id"{a_count:x}";
alias c_in = id"{c_in:x}";
alias c_add = id"{c_add:x}";
alias c_out = id"{c_out:x}";
alias t_x = id"{t_x:x}";
alias t_n = id"{t_n:x}";
alias t_one = id"{t_one:x}";
alias t_next = id"{t_next:x}";
rule @rev {{
  operation POSITIVE;
  matches @c_in (?t_x @a_count ?t_n);
  literal ?t_one f64(1.0);
  compute @c_add F64_ADD(?t_n, ?t_one) -> ?t_next;
  emits @c_out (?t_x @a_count ?t_next);
}}
"#
        );
        let parsed = text::parse(anybytes::Bytes::from(src.into_bytes())).unwrap();
        let report = analysis::analyze(parsed.facts(), [rev]).unwrap();
        assert!(
            matches!(
                report.termination,
                analysis::TerminationVerdict::PotentialAvalanche { .. }
            ),
            "cyclic x -> x + 1 must be classified as PotentialAvalanche, got {:?}",
            report.termination
        );
    }
}
