//! A synchronous collection boundary for the additive rule environment.
//!
//! Observations, immutable programs, readings and consequences share one root
//! fact collection. A reading explicitly names its selected revisions. Retirement
//! stops future applications; published consequences remain ordinary inputs.
//! This is not a daemon, a retracting view, or an exactly-once effect processor.

use std::error::Error as StdError;
use std::fmt;

use ed25519_dalek::SigningKey;

use crate::collection::{
    attached_to, Collection, CollectionCommit, CollectionSnapshotExt, CollectionStore,
    CollectionStoreExt, CoverAdvanceError, Support,
};
use crate::inline::encodings::{genid::GenId, hash::Handle};
use crate::metadata;
use crate::patch::{Entry, IdentitySchema, PATCH};
use crate::prelude::*;
use crate::query::register::{sole, ObservationOrder, Resolution};
use crate::repo::{BlobStorePut, SnapshotSource, StorageFlush, StoreRead};
use triblespace_core::blob::encodings::simplearchive::{CanonicalTribles, SimpleArchive};
use triblespace_core::blob::encodings::succinctarchive::{
    OrderedUniverse, Rank9AcceleratedSuccinctArchiveBlob, SuccinctArchive, UnionArchive,
};

use super::{Advance, Environment, ReadAdvanceError};

/// Immutable execution readings. Anchors minted with `trible genid` on 2026-11-06.
pub mod schema {
    use crate::prelude::*;
    attributes! {
        /// The environment whose execution reading this entity states.
        "AFE6B6ADD9F84B84AB755EADF5B629E6" as pub reading_of: inlineencodings::GenId;
        /// An exact rule revision selected by this reading; repeated means composition.
        "FA71748D012660724553D6D0AD5E3A60" as pub selects: inlineencodings::GenId;
    }
}

type Cause = Box<dyn StdError + Send + Sync>;

/// Failure to adopt one complete immutable observation. Held facts are retained.
#[derive(Debug)]
pub enum ObserveError {
    PublicationPending,
    Collection(Cause),
    View(Cause),
    ResetRequired(CoverAdvanceError),
}

/// Publication stages stay distinct, including uncertain commit/flush failures.
#[derive(Debug)]
pub enum PublishError {
    Snapshot(Cause),
    Admission(Cause),
    Unadmitted,
    /// A retry must use the signer with which this exact batch was first attempted.
    DifferentSigner,
    Commit(Cause),
    Flush(Cause),
}

macro_rules! storage_error {
    ($ty:ident, $($variant:ident),+) => {
        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{self:?}")
            }
        }
        impl StdError for $ty {
            fn source(&self) -> Option<&(dyn StdError + 'static)> {
                match self {
                    $(Self::$variant(source) => Some(source.as_ref()),)+
                    _ => None,
                }
            }
        }
    };
}
storage_error!(PublishError, Snapshot, Admission, Commit, Flush);

impl fmt::Display for ObserveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl StdError for ObserveError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Collection(source) | Self::View(source) => Some(source.as_ref()),
            Self::ResetRequired(source) => Some(source),
            Self::PublicationPending => None,
        }
    }
}

/// The caller must observe an explicit Sole reading and settle each output batch.
#[derive(Debug)]
pub enum AdvanceError<E> {
    PublicationPending,
    ObservationRequired,
    UnresolvedReading(Resolution),
    Evaluation(ReadAdvanceError<E>),
}

impl<E: fmt::Display> fmt::Display for AdvanceError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PublicationPending => f.write_str("publish the pending batch before advancing"),
            Self::ObservationRequired => f.write_str("a complete observation is required"),
            Self::UnresolvedReading(reading) => {
                write!(f, "unresolved execution reading: {reading:?}")
            }
            Self::Evaluation(source) => source.fmt(f),
        }
    }
}

impl<E: StdError + 'static> StdError for AdvanceError<E> {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Evaluation(source) => Some(source),
            _ => None,
        }
    }
}

pub use crate::collection::ownership::Author;

/// Publish through the host's admission and signing path. The environment
/// owns flushing and retry. A publisher must report any failure after
/// attempting insertion as Commit, even if insertion may have succeeded.
pub trait Publisher<S> {
    type Commit;
    fn author(&self) -> Author;
    fn publish_batch(
        &self,
        store: &mut S,
        root: Collection<blobencodings::SimpleArchive>,
        batch: Fragment,
    ) -> Result<Self::Commit, PublishError>;
}

impl<S> Publisher<S> for SigningKey
where
    S: SnapshotSource + BlobStorePut + CollectionStore,
    S::Snapshot: StoreRead,
{
    type Commit = CollectionCommit;

    fn author(&self) -> Author {
        Author::Legacy(self.verifying_key())
    }

    fn publish_batch(
        &self,
        store: &mut S,
        root: Collection<blobencodings::SimpleArchive>,
        batch: Fragment,
    ) -> Result<CollectionCommit, PublishError> {
        let snapshot = store
            .snapshot()
            .map_err(|e| PublishError::Snapshot(Box::new(e)))?;
        if !root
            .writer_is_admitted(&snapshot, self.verifying_key())
            .map_err(|e| PublishError::Admission(Box::new(e)))?
        {
            return Err(PublishError::Unadmitted);
        }
        store
            .commit(root, self, batch)
            .map_err(|e| PublishError::Commit(Box::new(e)))
    }
}

/// Stream the changed leaves without building a six-index set of the delta.
/// When an original has been reclaimed, replay its covering merge once.
/// Duplicate observations from the merge are harmless.
fn visit<R: StoreRead>(
    snapshot: &R,
    cover: &Support,
    members: &Support,
    mut take: impl FnMut(&Trible),
) -> Result<(), ObserveError> {
    let root = cover.collection().handle();
    let mut coverage = None;
    let mut replayed = std::collections::BTreeSet::new();
    for member in members.members() {
        let handle = if !cover.contains(member)
            && snapshot.metadata(member).map_err(view_error)?.is_none()
        {
            if coverage.is_none() {
                coverage = Some(snapshot.coverage(&[root].into()).map_err(view_error)?);
            }
            let index = coverage.as_ref().unwrap();
            let merged = cover
                .members()
                .map(Handle::<SimpleArchive>::to_hash)
                .find(|node| index.covers(root, *node, Handle::<SimpleArchive>::to_hash(member)))
                .ok_or_else(|| {
                    view_error(std::io::Error::other(
                        "missing cover for reclaimed foundation",
                    ))
                })?;
            if !replayed.insert(merged) {
                continue;
            }
            Handle::<SimpleArchive>::from_hash(merged)
        } else {
            member
        };
        let rows: View<CanonicalTribles> = snapshot.get(handle).map_err(view_error)?;
        for row in rows.as_tribles() {
            take(row);
        }
    }
    Ok(())
}

type Facts = UnionArchive<OrderedUniverse>;
type Ids = PATCH<16, IdentitySchema, ()>;

fn view_error(error: impl StdError + Send + Sync + 'static) -> ObserveError {
    ObserveError::View(Box::new(error))
}

/// Open persisted indexes only when a query needs history. Residual leaves
/// may have been collected under a resident merge, in which case use the
/// realized root cover for the missing leaves.
fn history<R: StoreRead>(snapshot: &R, cover: &Support) -> Result<Facts, ObserveError> {
    let root = cover.collection();
    let mut best = None;
    let mut residual = cover.clone();
    for attached in attached_to(snapshot, root.handle()).map_err(view_error)? {
        let Ok(index) =
            Collection::<Rank9AcceleratedSuccinctArchiveBlob>::open(snapshot, attached.handle)
        else {
            continue;
        };
        let Ok(index) = snapshot.attached_acquiring(index) else {
            continue;
        };
        if index.cover().is_empty() || (best.is_some() && index.residual().len() >= residual.len())
        {
            continue;
        }
        let Ok(facts) = index.view::<Facts>() else {
            continue;
        };
        residual = index.residual().clone();
        best = Some(facts);
        if residual.is_empty() {
            break;
        }
    }

    // Bound temporary PATCH storage even when the index is still catching
    // up. The union deduplicates overlaps between the physical shards.
    let mut tail = TribleSet::new();
    let mut shards = Vec::new();
    visit(snapshot, cover, &residual, |row| {
        tail.insert(row);
        if tail.len() >= 65_536 {
            shards.push(SuccinctArchive::from(&tail));
            tail = TribleSet::new();
        }
    })?;
    if !tail.is_empty() || (best.is_none() && shards.is_empty()) {
        shards.push(SuccinctArchive::from(&tail));
    }
    match best {
        Some(facts) => Ok(facts.with_segments(shards)),
        None => Ok(Facts::new(shards)),
    }
}

fn candidates(facts: &impl TriblePattern, anchor: Id) -> impl Iterator<Item = Id> + '_ {
    find!(reading: Id, pattern!(facts, [{ ?reading @ schema::reading_of: anchor }]))
}

fn resolve(facts: &impl TriblePattern, anchor: Id) -> Resolution {
    sole(
        &ObservationOrder::new(facts, metadata::supersedes.id()),
        candidates(facts, anchor),
    )
}

/// Only incoming edges can dominate a candidate. Their sources need not
/// themselves name this anchor. Keep the durable register separate from
/// evaluator output until publication and observation.
fn read_candidates(
    facts: &Facts,
    anchor: Id,
    ids: impl IntoIterator<Item = Id>,
    control: &mut TribleSet,
) {
    for id in ids {
        control.insert(&Trible::force::<GenId>(
            &id,
            &schema::reading_of.id(),
            &anchor.to_inline(),
        ));
        for newer in find!(newer: Id, pattern!(facts, [{ ?newer @ metadata::supersedes: id }])) {
            control.insert(&Trible::force::<GenId>(
                &newer,
                &metadata::supersedes.id(),
                &id.to_inline(),
            ));
        }
        for rev in find!(rev: Id, pattern!(facts, [{ id @ schema::selects: ?rev }])) {
            control.insert(&Trible::force::<GenId>(
                &id,
                &schema::selects.id(),
                &rev.to_inline(),
            ));
        }
    }
}

/// Exact columns and (entity, attribute) pairs seeded through the support
/// cursor. A graph expansion can point at a clause or literal older than
/// the edge that first made it reachable.
#[derive(Default)]
struct Scope {
    predicates: Ids,
    fields: PATCH<32, IdentitySchema, ()>,
}

fn field_key(entity: Id, attr: Id) -> [u8; 32] {
    let mut key = [0; 32];
    key[..16].copy_from_slice(&entity.raw());
    key[16..].copy_from_slice(&attr.raw());
    key
}

impl Scope {
    fn seed(&mut self, archive: &Facts, selected: &Ids, environment: &mut Environment) -> bool {
        use super::schema as r;
        let mut next = Scope::default();
        let mut facts = environment.facts().clone();
        let mut writing = false;
        // Follow only links the decoder follows. Keep even malformed rows
        // so the decoder, not observation, decides program errors.
        let mut field = |entity: Id, attr: Id| {
            let key = field_key(entity, attr);
            if next.fields.get(&key).is_none() {
                next.fields.insert(&Entry::new(&key));
                if self.fields.get(&key).is_none() {
                    for value in find!(v: Inline<UnknownInline>,
                        archive.pattern::<UnknownInline>(entity.to_inline(), attr.to_inline(), v))
                    {
                        facts.insert(&Trible::force(&entity, &attr, &value));
                    }
                }
            }
            find!(v: Id, facts.pattern::<GenId>(entity.to_inline(), attr.to_inline(), v))
                .collect::<Vec<_>>()
        };
        for raw in selected.iter_ordered() {
            let revision = Id::new(*raw).expect("selected id");
            field(revision, r::operation.id());
            field(revision, metadata::supersedes.id());
            for link in [r::matches.id(), r::emits.id(), r::core.id()] {
                for clause in field(revision, link) {
                    for predicate in field(clause, r::predicate.id()) {
                        next.predicates.insert(&Entry::new(&predicate.raw()));
                        writing |= link != r::matches.id()
                            && super::program_vocabulary_attributes().contains(&predicate);
                    }
                    for arg in [r::subject.id(), r::object.id()] {
                        for term in field(clause, arg) {
                            field(term, r::literal.id());
                        }
                    }
                }
            }
            for link in [r::constraints.id(), r::computes.id()] {
                for clause in field(revision, link) {
                    field(clause, r::operation.id());
                    for arg in [
                        r::container.id(),
                        r::needle.id(),
                        r::left.id(),
                        r::right.id(),
                        r::output.id(),
                    ] {
                        for term in field(clause, arg) {
                            field(term, r::literal.id());
                        }
                    }
                }
            }
        }
        for raw in next.predicates.difference(&self.predicates).iter_ordered() {
            let attr = Id::new(*raw).expect("predicate id");
            for (value, entity) in archive.iter_attribute_value_entities(&attr) {
                facts.insert(&Trible::force(
                    &entity,
                    &attr,
                    &Inline::<UnknownInline>::new(value),
                ));
            }
        }
        environment.extend(&facts.difference(environment.facts()));
        *self = next;
        writing
    }
}

/// Disposable continuation state over one durable root fact collection.
///
/// On restart construct a new adapter and observe the current complete frame.
/// Published consequences seed recomputation; firing memos and support cursors
/// are not receipts. Uncommitted work under an earlier reading is not replayed
/// after that reading has changed. No checkpoint certifies an extinct frame.
pub struct CollectionEnvironment {
    root: Collection<blobencodings::SimpleArchive>,
    anchor: Id,
    environment: Environment,
    control: TribleSet,
    scope: Scope,
    dynamic: Option<Facts>,
    support: Option<Support>,
    reading: Option<Resolution>,
    selected: PATCH<16, IdentitySchema, ()>,
    pending: Fragment,
    signer: Option<Author>,
}

impl CollectionEnvironment {
    pub fn new(root: Collection<blobencodings::SimpleArchive>, anchor: Id) -> Self {
        Self {
            root,
            anchor,
            environment: Environment::new(),
            control: TribleSet::new(),
            scope: Scope::default(),
            dynamic: None,
            support: None,
            reading: None,
            selected: PATCH::new(),
            pending: Fragment::empty(),
            signer: None,
        }
    }

    pub(super) fn observe_time(&mut self, now: i128) -> bool {
        self.environment.observe_time(now)
    }

    pub(super) fn next_deadline(&self) -> Option<i128> {
        self.environment.next_deadline()
    }

    /// Facts observed by this evaluator: its readings, selected programs,
    /// seeded predicates and consequences, including previously held facts.
    pub fn facts(&self) -> &TribleSet {
        self.environment.facts()
    }

    pub fn unpublished(&self) -> &Fragment {
        &self.pending
    }

    pub fn support(&self) -> Option<&Support> {
        self.support.as_ref()
    }

    pub fn reading(&self) -> Option<&Resolution> {
        self.reading.as_ref()
    }

    pub fn selected(&self) -> &PATCH<16, IdentitySchema, ()> {
        &self.selected
    }

    /// Adopt a complete view and resolve its reading with the existing DAG order.
    /// No unpublished fact chooses control state. Empty and Fork disable advance;
    /// Sole with no `selects` facts explicitly retires execution.
    ///
    /// Known but unavailable foundation bytes fail the view. Physical cover
    /// replacement is harmless; shrinking logical support requires deliberate
    /// reopening, without erasing any facts held by this adapter.
    pub fn observe<R: StoreRead>(&mut self, snapshot: &R) -> Result<Resolution, ObserveError> {
        if !self.pending.is_empty() {
            return Err(ObserveError::PublicationPending);
        }
        self.reading = None;
        let previous_selection = std::mem::take(&mut self.selected);
        let observed = snapshot
            .collection_acquiring(self.root)
            .map_err(|e| ObserveError::Collection(Box::new(e)))?;
        let support = observed
            .support()
            .map_err(|e| ObserveError::Collection(Box::new(e)))?;
        let additions = self
            .support
            .as_ref()
            .map(|previous| support.additions_since(previous))
            .transpose()
            .map_err(ObserveError::ResetRequired)?;
        let cover = observed.cover();
        // An acquiring cover includes unavailable leaves as well as resident
        // nodes. A cached projection or a stored index cannot excuse a hole.
        for member in cover.members() {
            if snapshot.metadata(member).map_err(view_error)?.is_none() {
                snapshot
                    .get::<View<CanonicalTribles>, _>(member)
                    .map_err(view_error)?;
            }
        }

        let mut delta = TribleSet::new();
        let mut control = self.control.clone();
        let mut new_candidates = std::collections::BTreeSet::new();
        let mut graph_changed = false;
        if let Some(added) = &additions {
            visit(snapshot, cover, added, |row| {
                let (e, a) = (*row.e(), *row.a());
                if a == schema::reading_of.id()
                    && row.v::<GenId>() == &self.anchor.to_inline()
                    && !self.control.contains(row)
                {
                    new_candidates.insert(e);
                }
                if a == schema::selects.id() || a == metadata::supersedes.id() {
                    let candidate = if a == schema::selects.id() {
                        Some(e)
                    } else {
                        row.v::<GenId>().try_from_inline::<Id>().ok()
                    };
                    if candidate.is_some_and(|id| {
                        exists!(pattern!(&self.control, [
                            { id @ schema::reading_of: self.anchor }
                        ]))
                    }) {
                        control.insert(row);
                    }
                }
                let program = self.scope.fields.get(&field_key(e, a)).is_some();
                graph_changed |= program;
                if program || self.scope.predicates.get(&a.raw()).is_some() {
                    delta.insert(row);
                }
            })?;
        }

        // A new candidate can already have been superseded or have selected
        // revisions before it first named this environment.
        let mut archive = None;
        let reading = if additions.is_none() {
            let facts = history(snapshot, cover)?;
            let reading = resolve(&facts, self.anchor);
            read_candidates(
                &facts,
                self.anchor,
                candidates(&facts, self.anchor),
                &mut control,
            );
            archive = Some(facts);
            reading
        } else {
            if !new_candidates.is_empty() {
                let facts = history(snapshot, cover)?;
                read_candidates(&facts, self.anchor, new_candidates, &mut control);
                archive = Some(facts);
            }
            resolve(&control, self.anchor)
        };
        let mut selected = Vec::new();
        if let Resolution::Sole(id) = &reading {
            selected.extend(find!(revision: Id, pattern!(&control, [
                { *id @ schema::selects: ?revision }
            ])));
        }
        let ids = Ids::from_keys(selected.iter().map(|id| id.raw()));
        let seed = !ids.is_empty()
            && (graph_changed || ids != previous_selection || self.dynamic.is_some());
        if seed && archive.is_none() {
            archive = if additions.as_ref().is_some_and(Support::is_empty) && self.dynamic.is_some()
            {
                self.dynamic.take()
            } else {
                Some(history(snapshot, cover)?)
            };
        }

        // Commit only after every fallible read, including any backfill.
        if ids.is_empty() {
            delta = TribleSet::new();
        }
        delta += control.difference(&self.control);
        self.control = control;
        self.environment.extend(&delta);
        self.dynamic = None;
        if ids.is_empty() {
            self.scope = Scope::default();
        } else if seed {
            let facts = archive.expect("history for new graph");
            if self.scope.seed(&facts, &ids, &mut self.environment) {
                self.dynamic = Some(facts);
            }
        }
        self.selected = ids;
        self.environment.select(selected);
        self.support = Some(support.clone());
        self.reading = Some(reading.clone());
        Ok(reading)
    }

    /// Advance pure rules with an explicit content reader. Even on error, earlier
    /// successful new facts enter `unpublished`; call `publish` after either
    /// outcome. The budget bounds firings only, not search time or termination.
    pub fn advance<R: BlobStoreGet>(
        &mut self,
        budget: usize,
        reader: &R,
    ) -> Result<
        Advance,
        AdvanceError<R::GetError<<View<str> as TryFromBlob<blobencodings::UTF8String>>::Error>>,
    > {
        if !self.pending.is_empty() {
            return Err(AdvanceError::PublicationPending);
        }
        match &self.reading {
            None => return Err(AdvanceError::ObservationRequired),
            Some(Resolution::Sole(_)) => {}
            Some(other) => return Err(AdvanceError::UnresolvedReading(other.clone())),
        }
        // Program-writing rules can introduce another predicate within the
        // same advance. Backfill between firings, keeping the added historical
        // facts out of the publication batch.
        if let Some(archive) = &self.dynamic {
            let mut firings = Vec::new();
            while firings.len() < budget {
                let before = self.environment.facts().clone();
                let step = self
                    .environment
                    .advance_with_reader(1, reader)
                    .map_err(AdvanceError::Evaluation)?;
                let added = self.environment.facts().difference(&before);
                if super::touches_program_vocabulary(&added) {
                    self.scope
                        .seed(archive, &self.selected, &mut self.environment);
                }
                self.pending += Fragment::from(added);
                firings.extend(step.firings);
                if step.progress == super::Progress::Quiescent {
                    return Ok(Advance {
                        progress: step.progress,
                        firings,
                    });
                }
            }
            return Ok(Advance {
                progress: super::Progress::Pending,
                firings,
            });
        }
        let before = self.environment.facts().clone();
        let result = self.environment.advance_with_reader(budget, reader);
        self.pending = self.environment.facts().difference(&before).into();
        result.map_err(AdvanceError::Evaluation)
    }

    /// Admit the writer, insert the exact batch, and explicitly flush. Keep the
    /// same fragment and signer after either commit or flush failure. Visibility
    /// in a later snapshot is not evidence that an uncertain flush succeeded.
    pub fn publish<S: StorageFlush, P: Publisher<S>>(
        &mut self,
        store: &mut S,
        signer: &P,
    ) -> Result<Option<P::Commit>, PublishError> {
        if self.pending.is_empty() {
            return Ok(None);
        }
        let subject = signer.author();
        if self.signer.is_some_and(|previous| previous != subject) {
            return Err(PublishError::DifferentSigner);
        }
        let result = signer.publish_batch(store, self.root, self.pending.clone());
        // A refusal before insertion leaves a fresh batch unbound. Never
        // clear a previous pin on a failed re-admission.
        if result.is_ok() || matches!(result, Err(PublishError::Commit(_))) {
            self.signer = Some(subject);
        }
        let commit = result?;
        store
            .flush()
            .map_err(|e| PublishError::Flush(Box::new(e)))?;
        self.pending = Fragment::empty();
        self.signer = None;
        Ok(Some(commit))
    }
}

#[cfg(test)]
mod tests {
    use super::super::schema as r;
    use super::*;
    use crate::collection::observed_store::ObservedStore;
    use crate::collection::succinctarchive_union::{raw_to_rank9, simple_to_succinct};
    use crate::collection::{AdmissionPolicy, CollectionPolicy};
    use futures::executor::block_on;

    fn setup() -> (MemoryRepo, SigningKey, Collection<SimpleArchive>) {
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        let mut store = MemoryRepo::for_host(key.verifying_key());
        let admission = AdmissionPolicy::direct(key.verifying_key());
        let root = store
            .collection("rules", CollectionPolicy::new(admission.clone(), admission))
            .unwrap();
        (store, key, root)
    }

    fn edge(e: Id, a: Id, v: Id) -> Trible {
        Trible::force::<GenId>(&e, &a, &v.to_inline())
    }

    fn triple(e: Id, a: Id, v: Id) -> Fragment {
        Fragment::from([edge(e, a, v)].into_iter().collect::<TribleSet>())
    }

    fn copy(input: Id, output: Id) -> Fragment {
        let (s, o) = (*genid(), *genid());
        let body = entity! { _ @ r::subject: s, r::predicate: input, r::object: o };
        let emit = entity! { _ @ r::subject: s, r::predicate: output, r::object: o };
        entity! { _ @ r::operation: r::POSITIVE, r::matches*: body, r::emits*: emit }
    }

    #[test]
    fn indexed_history_and_residual_follow_only_selected_predicates() {
        let (mut store, key, root) = setup();
        let [anchor, a, b, out, out2, other, x, y, z] = std::array::from_fn(|_| *genid());
        let index = store.attach(root, simple_to_succinct()).unwrap();
        let rank9 = store.attach(root, raw_to_rank9(index)).unwrap();
        let first = copy(a, out);
        let second = copy(b, out2);
        let (one, two) = (first.root().unwrap(), second.root().unwrap());
        store
            .commit(
                root,
                &key,
                first + second + triple(x, a, y) + triple(x, b, z) + triple(x, other, y),
            )
            .unwrap();
        block_on(store.ensure_attached(index, &key)).unwrap();
        block_on(store.ensure_attached(rank9, &key)).unwrap();
        store.commit(root, &key, triple(y, other, z)).unwrap();
        let snap = store.snapshot().unwrap();
        let attached = snap.attached(rank9).unwrap();
        assert_eq!(attached.residual().len(), 1);
        let shard = attached
            .cover()
            .members()
            .map(Handle::<Rank9AcceleratedSuccinctArchiveBlob>::to_hash)
            .next()
            .unwrap();
        let cover = snap.collection_acquiring(root).unwrap();
        assert_eq!(history(&snap, cover.cover()).unwrap().segment_count(), 2);
        let mut env = CollectionEnvironment::new(root, anchor);
        let read = ObservedStore::new(snap);
        assert_eq!(env.observe(&read).unwrap(), Resolution::Empty);
        assert!(read.dependencies().blobs.contains(&shard));
        assert!(env.facts().is_empty());

        let initial = entity! { _ @ schema::reading_of: anchor, schema::selects: one };
        let id = initial.root().unwrap();
        store.commit(root, &key, initial).unwrap();
        let snap = store.snapshot().unwrap();
        assert_eq!(env.observe(&snap).unwrap(), Resolution::Sole(id));
        assert!(!env.facts().contains_attribute(other));
        assert!(!env.facts().contains_attribute(b));
        assert!(!env
            .facts()
            .contains(&edge(two, r::operation.id(), r::POSITIVE)));
        env.advance(8, &snap).unwrap();
        assert_eq!(env.unpublished().facts(), triple(x, out, y).facts());
        env.publish(&mut store, &key).unwrap().unwrap();

        store
            .commit(root, &key, triple(z, a, x) + triple(z, other, x))
            .unwrap();
        let read = ObservedStore::new(store.snapshot().unwrap());
        env.observe(&read).unwrap();
        assert!(!read.dependencies().blobs.contains(&shard));
        env.advance(8, &read).unwrap();
        assert_eq!(env.unpublished().facts(), triple(z, out, x).facts());
        env.publish(&mut store, &key).unwrap().unwrap();
        let next = entity! { _ @
            schema::reading_of: anchor,
            metadata::supersedes: id,
            schema::selects*: [one, two]
        };
        store.commit(root, &key, next).unwrap();
        let snap = store.snapshot().unwrap();
        env.observe(&snap).unwrap();
        env.advance(8, &snap).unwrap();
        assert_eq!(env.unpublished().facts(), triple(x, out2, z).facts());
        assert!(!env.facts().contains_attribute(other));
    }

    #[test]
    fn program_writes_can_reach_older_facts_before_the_next_observation() {
        let (mut store, key, root) = setup();
        let [anchor, trigger, input, output, x, y] = std::array::from_fn(|_| *genid());
        let clause = genid();
        let s = *genid();
        let o = *genid();
        let emit = entity! { _ @ r::subject: s, r::predicate: output, r::object: o };
        let rule = entity! { _ @ r::operation: r::POSITIVE, r::matches: &clause, r::emits*: emit };
        let body = entity! { &clause @ r::subject: s, r::object: o };
        let writer = copy(trigger, r::predicate.id());
        let reading = entity! { _ @
            schema::reading_of: anchor,
            schema::selects*: [writer.root().unwrap(), rule.root().unwrap()]
        };
        // Add an alternate predicate to an existing (already valid) clause.
        let old = *genid();
        store
            .commit(
                root,
                &key,
                rule + body
                    + writer
                    + reading
                    + triple(*clause, r::predicate.id(), old)
                    + triple(*clause, trigger, input)
                    + triple(x, input, y)
                    + triple(x, old, y),
            )
            .unwrap();
        let mut env = CollectionEnvironment::new(root, anchor);
        let snap = store.snapshot().unwrap();
        env.observe(&snap).unwrap();
        assert!(!env.facts().contains_attribute(input));
        env.advance(8, &snap).unwrap();
        assert!(env.facts().contains(&edge(x, input, y)));
        assert_eq!(
            env.unpublished().facts(),
            (triple(*clause, r::predicate.id(), input) + triple(x, output, y)).facts()
        );
    }

    #[test]
    fn unavailable_indexed_foundation_still_blocks_observation() {
        let (mut store, key, root) = setup();
        let index = store.attach(root, simple_to_succinct()).unwrap();
        let rank9 = store.attach(root, raw_to_rank9(index)).unwrap();
        let commit = store
            .commit(root, &key, triple(*genid(), *genid(), *genid()))
            .unwrap();
        block_on(store.ensure_attached(index, &key)).unwrap();
        block_on(store.ensure_attached(rank9, &key)).unwrap();
        let mut env = CollectionEnvironment::new(root, *genid());
        env.observe(&store.snapshot().unwrap()).unwrap();
        let keep: Vec<_> = store
            .blobs
            .snapshot()
            .unwrap()
            .iter()
            .map(|(h, _)| h)
            .filter(|h| h.raw != commit.data().raw)
            .collect();
        store.blobs.keep(keep);
        let snap = store.snapshot().unwrap();
        assert!(matches!(env.observe(&snap), Err(ObserveError::View(_))));
        assert!(env.reading().is_none());
    }

    #[test]
    fn malformed_residual_fails_before_advancing_the_cursor() {
        use crate::collection::{empty_metadata_handle, CollectionRecord};
        use triblespace_core::blob::{encodings::UnknownBlob, Bytes};

        let (mut store, key, root) = setup();
        let mut env = CollectionEnvironment::new(root, *genid());
        env.observe(&store.snapshot().unwrap()).unwrap();
        let malformed = store
            .put::<UnknownBlob, _>(Bytes::from_source(vec![1u8; 63]))
            .unwrap();
        store
            .insert(CollectionRecord::Commit(CollectionCommit::sign(
                &key,
                root.handle(),
                Inline::new(malformed.raw),
                empty_metadata_handle(),
            )))
            .unwrap();
        let snap = store.snapshot().unwrap();
        assert!(matches!(env.observe(&snap), Err(ObserveError::View(_))));
        assert!(env.support().unwrap().is_empty());
        assert!(env.reading().is_none());
    }

    #[test]
    fn incomplete_clause_is_an_evaluation_error_and_can_be_completed_later() {
        let (mut store, key, root) = setup();
        let [anchor, input, output, s, o, x, y] = std::array::from_fn(|_| *genid());
        let clause = genid();
        let body = entity! { &clause @ r::subject: s, r::object: o };
        let emit = entity! { _ @ r::subject: s, r::predicate: output, r::object: o };
        let rule = entity! { _ @ r::operation: r::POSITIVE, r::matches: &clause, r::emits*: emit };
        let reading =
            entity! { _ @ schema::reading_of: anchor, schema::selects: rule.root().unwrap() };
        store
            .commit(root, &key, rule + body + reading + triple(x, input, y))
            .unwrap();
        let mut env = CollectionEnvironment::new(root, anchor);
        let snap = store.snapshot().unwrap();
        env.observe(&snap).unwrap();
        assert!(matches!(
            env.advance(4, &snap),
            Err(AdvanceError::Evaluation(ReadAdvanceError::Program(
                super::super::Error::IncompleteClause { .. }
            )))
        ));
        store
            .commit(root, &key, triple(*clause, r::predicate.id(), input))
            .unwrap();
        let snap = store.snapshot().unwrap();
        env.observe(&snap).unwrap();
        env.advance(4, &snap).unwrap();
        assert_eq!(env.unpublished().facts(), triple(x, output, y).facts());
    }

    #[test]
    fn superseding_edges_before_and_after_a_candidate_need_no_anchor() {
        let (mut store, key, root) = setup();
        let [anchor, early, late, rule] = std::array::from_fn(|_| *genid());
        let mut env = CollectionEnvironment::new(root, anchor);
        let prior = triple(*genid(), metadata::supersedes.id(), early)
            + triple(late, schema::selects.id(), rule);
        store.commit(root, &key, prior).unwrap();
        env.observe(&store.snapshot().unwrap()).unwrap();
        assert!(env.facts().is_empty());
        let readings = triple(early, schema::reading_of.id(), anchor)
            + triple(late, schema::reading_of.id(), anchor);
        store.commit(root, &key, readings).unwrap();
        assert_eq!(
            env.observe(&store.snapshot().unwrap()).unwrap(),
            Resolution::Sole(late)
        );
        assert!(env.selected().get(&rule.raw()).is_some());
        store
            .commit(
                root,
                &key,
                triple(*genid(), metadata::supersedes.id(), late),
            )
            .unwrap();
        assert_eq!(
            env.observe(&store.snapshot().unwrap()).unwrap(),
            Resolution::Empty
        );
        assert!(env.selected().is_empty());
    }
}
