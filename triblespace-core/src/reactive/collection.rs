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
    Collection, CollectionCommit, CollectionSnapshotExt, CollectionStore, CollectionStoreExt,
    CoverAdvanceError, Support,
};
use crate::id::RawId;
use crate::metadata;
use crate::patch::{Entry, IdentitySchema, PATCH};
use crate::prelude::*;
use crate::query::register::{sole, ObservationOrder, Resolution};
use crate::repo::{BlobStorePut, SnapshotSource, StorageFlush, StoreRead};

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
        self.selected = PATCH::new();
        let observed = snapshot
            .collection_acquiring(self.root)
            .map_err(|e| ObserveError::Collection(Box::new(e)))?;
        let support = observed
            .support()
            .map_err(|e| ObserveError::Collection(Box::new(e)))?;
        if let Some(previous) = &self.support {
            support
                .additions_since(previous)
                .map_err(ObserveError::ResetRequired)?;
        }
        let facts: TribleSet = observed
            .view()
            .map_err(|e| ObserveError::View(Box::new(e)))?;
        let candidates = find!(reading: Id, pattern!(&facts, [
            { ?reading @ schema::reading_of: self.anchor }
        ]));
        let reading = sole(
            &ObservationOrder::new(&facts, metadata::supersedes.id()),
            candidates,
        );
        let mut selected = Vec::new();
        if let Resolution::Sole(id) = &reading {
            for revision in find!(revision: Id, pattern!(&facts, [
                { *id @ schema::selects: ?revision }
            ])) {
                let raw: RawId = revision.into();
                self.selected.insert(&Entry::new(&raw));
                selected.push(revision);
            }
        }
        self.environment.extend(&facts);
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
