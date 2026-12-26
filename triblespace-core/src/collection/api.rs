//! Store-centric publication and immutable reads for canonical collections.
//!
//! A collection is its descriptor handle. Registering a descriptor through
//! [`CollectionStoreExt::register_collection`] stores its complete attachment
//! closure, while later operations take only that handle. The
//! descriptor's mandatory policy is therefore part of the collection's
//! identity rather than a caller-supplied policy which could disagree with it.
//!
//! Local publication is deliberately unconditional: a store may record any
//! structurally valid, strictly signed commit. Authority is enforced when a
//! an admitted cover or logical value is constructed. The descriptor policy
//! independently governs READ and WRITE admission.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::num::NonZeroUsize;
use std::sync::Arc;

use ed25519_dalek::{SigningKey, VerifyingKey};

use crate::blob::encodings::simplearchive::SimpleArchive;
use crate::blob::Blob;
use crate::budget::{Budget, Progress};
use crate::capability::{
    capability_quorum_authorized_subjects, capability_quorum_decide, CapabilityHandle,
    CapabilityProof, CapabilityRequest, CapabilityResource, QuorumOutcome,
};
use crate::id::Id;
use crate::inline::encodings::hash::Handle;
use crate::inline::{Inline, InlineEncoding};
use crate::patch::{IdentitySchema, PATCH};
use crate::repo::async_store::AsyncBlobStoreAcquire;
use crate::repo::{BlobStoreGet, BlobStorePut, CapabilityProofRead};
use crate::repo::{CapabilityProofStore, SnapshotSource, Store, StoreRead, StoreSnapshot};
use crate::trible::{Fragment, TribleSet};

use super::exact_derived::CollectionRealizationError;
use super::simplearchive_union::PreparedCollectionCommit;
use super::{
    descriptor, read_capability, write_capability, Collection, CollectionCommit, CollectionData,
    CollectionEncoding, CollectionHandle, CollectionSnapshot, CollectionStore, CollectionTypeError,
    DerivedSnapshot, RecordDecodeError, SourceLocator, TryFromCoverError,
};
use super::{
    AdmissionPolicy, AttachMapping, AttachedSnapshot, CanonicalAttachment, CanonicalDerivation,
    CollectionAttachment, CollectionDerivation, CollectionPolicy, DeriveMapping,
};

/// Failure to discover the resident capability evidence used for collection
/// admission.
///
/// Individual candidate proofs are untrusted evidence: an invalid signature,
/// wrong action, or unavailable definition merely grants nothing. This
/// error is reserved for failure of the proof-store observation itself, where
/// silently returning a smaller cover would confuse unavailable evidence with
/// negative authorization.
#[derive(Debug)]
pub enum CollectionEvidenceDiscoveryError<ProofsError> {
    /// The store could not enumerate its resident proof snapshot.
    Proofs(ProofsError),
}

impl<ProofsError> fmt::Display for CollectionEvidenceDiscoveryError<ProofsError>
where
    ProofsError: fmt::Display,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Proofs(source) => {
                write!(
                    formatter,
                    "failed to enumerate resident capability proofs: {source}"
                )
            }
        }
    }
}

impl<ProofsError> Error for CollectionEvidenceDiscoveryError<ProofsError>
where
    ProofsError: Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Proofs(source) => Some(source),
        }
    }
}

/// Failure while reading a collection descriptor and its local policy by
/// content identity.
#[derive(Debug)]
pub enum CollectionDescriptorError<GetError> {
    /// The descriptor blob could not be fetched.
    Get {
        /// Requested collection identity.
        collection: CollectionHandle,
        /// Backend fetch failure.
        source: GetError,
    },
    /// The archive could not be decoded or its singular policy could not be read.
    Invalid {
        /// Requested collection identity.
        collection: CollectionHandle,
        /// Exact structural failure.
        source: RecordDecodeError,
    },
}

impl<GetError> fmt::Display for CollectionDescriptorError<GetError>
where
    GetError: fmt::Display,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Get { collection, source } => write!(
                formatter,
                "failed to fetch collection descriptor {}: {source}",
                hex::encode_upper(collection.raw),
            ),
            Self::Invalid { collection, source } => write!(
                formatter,
                "collection descriptor {} is invalid: {source}",
                hex::encode_upper(collection.raw),
            ),
        }
    }
}

impl<GetError> Error for CollectionDescriptorError<GetError>
where
    GetError: Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Get { source, .. } => Some(source),
            Self::Invalid { source, .. } => Some(source),
        }
    }
}

/// Failure to open an existing collection as one concrete member encoding.
///
/// Opening is a read-only validation boundary. It neither registers the
/// descriptor nor writes any of its attachment closure into the store.
#[derive(Debug)]
pub enum CollectionOpenError<GetError> {
    /// The descriptor could not be fetched or decoded generically.
    Descriptor(CollectionDescriptorError<GetError>),
    /// The descriptor does not denote the requested member encoding.
    WrongType(CollectionTypeError),
}

impl<GetError> fmt::Display for CollectionOpenError<GetError>
where
    GetError: fmt::Display,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Descriptor(source) => source.fmt(formatter),
            Self::WrongType(source) => write!(formatter, "wrong collection type: {source}"),
        }
    }
}

impl<GetError> Error for CollectionOpenError<GetError>
where
    GetError: Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Descriptor(source) => Some(source),
            Self::WrongType(source) => Some(source),
        }
    }
}

/// Failure to persist one root-issued, unbounded collection grant.
///
/// The operation validates the descriptor and the exact action roots before
/// writing one self-contained native proof record.
#[derive(Debug)]
pub enum CollectionGrantError<SnapshotError, GetError, InsertError> {
    /// The store could not freeze the read boundary used to validate policy.
    Snapshot(SnapshotError),
    /// The collection descriptor was unavailable or malformed.
    Descriptor(CollectionDescriptorError<GetError>),
    /// The collection action is already open and therefore needs no proof.
    OpenPolicy {
        /// Exact action whose policy is open.
        capability: CapabilityHandle,
        /// Exact collection whose action policy is open.
        collection: CollectionHandle,
    },
    /// The supplied signing key is not one of this collection action's roots.
    RootNotAuthorized {
        /// Exact action whose policy rejected the signer.
        capability: CapabilityHandle,
        /// Exact collection whose policy rejected the signer.
        collection: CollectionHandle,
        /// Public half of the supplied root signing key.
        root: VerifyingKey,
    },
    /// The native proof record could not be inserted.
    ProofInsert(InsertError),
}

impl<SnapshotError, GetError, InsertError> fmt::Display
    for CollectionGrantError<SnapshotError, GetError, InsertError>
where
    SnapshotError: fmt::Display,
    GetError: fmt::Display,
    InsertError: fmt::Display,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Snapshot(source) => {
                write!(formatter, "failed to freeze store snapshot: {source}")
            }
            Self::Descriptor(source) => source.fmt(formatter),
            Self::OpenPolicy {
                capability,
                collection,
            } => write!(
                formatter,
                "collection {} has an open {} policy; no proof is required",
                hex::encode_upper(collection.raw),
                collection_capability_label(*capability),
            ),
            Self::RootNotAuthorized {
                capability,
                collection,
                root,
            } => write!(
                formatter,
                "key {} is not a {} root of collection {}",
                hex::encode_upper(root.to_bytes()),
                collection_capability_label(*capability),
                hex::encode_upper(collection.raw),
            ),
            Self::ProofInsert(source) => {
                write!(formatter, "failed to insert capability proof: {source}")
            }
        }
    }
}

impl<SnapshotError, GetError, InsertError> Error
    for CollectionGrantError<SnapshotError, GetError, InsertError>
where
    SnapshotError: Error + 'static,
    GetError: Error + 'static,
    InsertError: Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Snapshot(source) => Some(source),
            Self::Descriptor(source) => Some(source),
            Self::OpenPolicy { .. } | Self::RootNotAuthorized { .. } => None,
            Self::ProofInsert(source) => Some(source),
        }
    }
}

/// Error returned by [`grant_collection_read`].
pub type CollectionReadGrantError<SnapshotError, GetError, InsertError> =
    CollectionGrantError<SnapshotError, GetError, InsertError>;

/// Error returned by [`grant_collection_write`].
pub type CollectionWriteGrantError<SnapshotError, GetError, InsertError> =
    CollectionGrantError<SnapshotError, GetError, InsertError>;

fn collection_capability_label(capability: CapabilityHandle) -> String {
    if capability == read_capability() {
        "READ".to_owned()
    } else if capability == write_capability() {
        "WRITE".to_owned()
    } else {
        hex::encode_upper(capability.raw)
    }
}

/// Failure to decide whether one subject is currently admitted to a collection.
///
/// Descriptor failures mean that the collection's admission policy could not
/// be established. Evidence failures mean that the resident capability-proof
/// observation itself was unavailable; invalid or irrelevant individual
/// proofs merely fail to admit their subjects and are not errors.
#[derive(Debug)]
pub enum CollectionAdmissionError<ProofsError, GetError> {
    /// The collection descriptor was unavailable or malformed.
    Descriptor(CollectionDescriptorError<GetError>),
    /// The resident capability-proof observation could not be completed.
    Evidence(CollectionEvidenceDiscoveryError<ProofsError>),
    /// A definition read failed, rather than merely being unavailable.
    Definition(crate::repo::ReadFailure),
}

/// The Invoke audience derivable for one capability and proof snapshot.
///
/// The existing name remains the READ convenience surface; generic consumers
/// receive the same explicit finite-or-open result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CollectionReadAudience {
    /// Every principal is admitted; no finite principal list is complete.
    Open,
    /// Exact finite audience of the restricted policy in public-key order.
    Restricted(Vec<VerifyingKey>),
}

impl<ProofsError, GetError> fmt::Display for CollectionAdmissionError<ProofsError, GetError>
where
    ProofsError: fmt::Display,
    GetError: fmt::Display,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Descriptor(source) => source.fmt(formatter),
            Self::Evidence(source) => source.fmt(formatter),
            Self::Definition(source) => source.fmt(formatter),
        }
    }
}

impl<ProofsError, GetError> Error for CollectionAdmissionError<ProofsError, GetError>
where
    ProofsError: Error + 'static,
    GetError: Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Descriptor(source) => Some(source),
            Self::Evidence(source) => Some(source),
            Self::Definition(source) => Some(source),
        }
    }
}

/// Failure to register a self-contained collection descriptor.
#[derive(Debug)]
pub enum CollectionRegistrationError<PutError> {
    /// The descriptor names another encoding or invalid encoding context.
    WrongType(CollectionTypeError),
    /// One attachment or the canonical descriptor archive could not be stored.
    DependencyPut(PutError),
}

impl<PutError> fmt::Display for CollectionRegistrationError<PutError>
where
    PutError: fmt::Display,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongType(source) => write!(formatter, "wrong collection type: {source}"),
            Self::DependencyPut(source) => {
                write!(
                    formatter,
                    "failed to store collection descriptor closure: {source}"
                )
            }
        }
    }
}

impl<PutError> Error for CollectionRegistrationError<PutError>
where
    PutError: Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::WrongType(source) => Some(source),
            Self::DependencyPut(source) => Some(source),
        }
    }
}

/// One exact point in a collection lattice.
///
/// Members are content identities, not signatures. Several commits may attest
/// the same member with different authors or metadata without changing this
/// value. A caller may name an exact typed coordinate through
/// [`Collection::cover`]; admission, resolution, and materialization still
/// decide independently whether that coordinate is authorized, evidenced, and
/// resident in a particular immutable store snapshot.
pub struct Cover<L: CollectionEncoding> {
    collection: Collection<L>,
    members: PATCH<32, IdentitySchema>,
}

impl<L: CollectionEncoding> Cover<L> {
    pub(crate) fn from_members(
        collection: Collection<L>,
        members: impl IntoIterator<Item = Inline<Handle<L>>>,
    ) -> Self {
        Self {
            collection,
            members: PATCH::from_keys(members.into_iter().map(|member| member.raw)),
        }
    }

    pub(crate) fn from_data(
        collection: Collection<L>,
        members: impl IntoIterator<Item = CollectionData>,
    ) -> Self {
        Self {
            collection,
            members: PATCH::from_keys(members.into_iter().map(|member| member.raw)),
        }
    }

    pub(crate) fn from_patch(
        collection: Collection<L>,
        members: PATCH<32, IdentitySchema>,
    ) -> Self {
        Self {
            collection,
            members,
        }
    }

    /// Exact descriptor whose lattice contains these members.
    pub const fn collection(&self) -> Collection<L> {
        self.collection
    }

    /// Canonical member identities in ascending byte order.
    pub fn members(&self) -> impl ExactSizeIterator<Item = Inline<Handle<L>>> + '_ {
        self.members
            .iter_ordered()
            .map(|member| Inline::new(*member))
    }

    /// Whether this cover contains one exact member identity.
    pub fn contains(&self, member: Inline<Handle<L>>) -> bool {
        self.members.get(&member.raw).is_some()
    }

    pub(crate) fn data_members(&self) -> impl ExactSizeIterator<Item = CollectionData> + '_ {
        self.members
            .iter_ordered()
            .map(|member| Inline::new(*member))
    }

    /// Project these known members into their one-way locator coordinate.
    ///
    /// The returned locator cover retains this exact handle cover as a
    /// partial reverse association, so later locator algebra can recover the
    /// known handles that survive without treating a locator as a handle.
    pub fn locators(&self) -> LocatorCover {
        let mut locators = PATCH::new();
        let mut known = KnownLocatorMap::new();
        for member in self.members.iter_ordered() {
            let locator = SourceLocator::of(*member);
            locators.insert(&crate::patch::Entry::new(locator.as_bytes()));
            known.insert(&crate::patch::Entry::with_value(
                locator.as_bytes(),
                *member,
            ));
        }
        LocatorCover::from_parts(self.collection.handle(), locators, known)
    }

    /// Number of distinct collection members.
    pub fn len(&self) -> usize {
        self.members.len().min(usize::MAX as u64) as usize
    }

    /// Whether this is the lattice bottom.
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    fn ensure_same_collection(&self, other: &Self) -> Result<(), CoverAlgebraError> {
        if self.collection == other.collection {
            Ok(())
        } else {
            Err(CoverAlgebraError::DifferentCollection {
                left: self.collection.handle(),
                right: other.collection.handle(),
            })
        }
    }

    /// Return the set union of two points in the same collection lattice.
    pub fn union(&self, other: &Self) -> Result<Self, CoverAlgebraError> {
        self.ensure_same_collection(other)?;
        let mut members = self.members.clone();
        members.union(other.members.clone());
        Ok(Self::from_patch(self.collection, members))
    }

    /// Return the set intersection of two points in the same collection lattice.
    pub fn intersection(&self, other: &Self) -> Result<Self, CoverAlgebraError> {
        self.ensure_same_collection(other)?;
        Ok(Self::from_patch(
            self.collection,
            self.members.intersect(&other.members),
        ))
    }

    /// Return the members of `self` absent from `other`.
    pub fn difference(&self, other: &Self) -> Result<Self, CoverAlgebraError> {
        self.ensure_same_collection(other)?;
        Ok(Self::from_patch(
            self.collection,
            self.members.difference(&other.members),
        ))
    }

    /// Whether every member of `self` is present in `other`.
    pub fn is_subset(&self, other: &Self) -> Result<bool, CoverAlgebraError> {
        self.ensure_same_collection(other)?;
        Ok(self.members <= other.members)
    }

    /// Return the members added since an earlier observation.
    ///
    /// This is PATCH set difference over payload identities. A new signature
    /// or metadata archive for an existing member is provenance, not a data
    /// delta. Shrinking observations fail because additions-only maintenance
    /// would no longer be sound.
    pub fn additions_since(&self, previous: &Self) -> Result<Self, CoverAdvanceError> {
        if self.collection != previous.collection {
            return Err(CoverAdvanceError::DifferentCollection {
                previous: previous.collection.handle(),
                current: self.collection.handle(),
            });
        }
        let missing = previous.members.difference(&self.members);
        if let Some(member) = missing.iter_ordered().next() {
            return Err(CoverAdvanceError::ResetRequired {
                missing: Inline::new(*member),
            });
        }
        Ok(Self::from_patch(
            self.collection,
            self.members.difference(&previous.members),
        ))
    }
}

impl<L: CollectionEncoding> Clone for Cover<L> {
    fn clone(&self) -> Self {
        Self {
            collection: self.collection,
            members: self.members.clone(),
        }
    }
}

impl<L: CollectionEncoding> fmt::Debug for Cover<L> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Cover")
            .field("collection", &self.collection)
            .field("members", &self.data_members().collect::<Vec<_>>())
            .finish()
    }
}

impl<L: CollectionEncoding> PartialEq for Cover<L> {
    fn eq(&self, other: &Self) -> bool {
        self.collection == other.collection && self.members == other.members
    }
}

impl<L: CollectionEncoding> Eq for Cover<L> {}

/// Source foundations named in the one-way locator coordinate.
///
/// The source descriptor scopes the set: equal locator bytes under two
/// collections are different domains and cannot be combined. Membership and
/// set algebra depend only on `locators`. `known` is an adjacent, partial
/// locator-to-handle association retained when a locator was projected from a
/// known source cover or resolved in a particular snapshot. Unknown locators
/// remain members and never disappear merely because their bearer handles are
/// not locally known.
pub struct LocatorCover {
    source: CollectionHandle,
    locators: PATCH<32, IdentitySchema>,
    known: KnownLocatorMap,
}

type KnownLocatorMap = PATCH<32, IdentitySchema, [u8; 32]>;

impl LocatorCover {
    pub(crate) fn from_locators(
        source: CollectionHandle,
        locators: impl IntoIterator<Item = SourceLocator>,
    ) -> Self {
        Self {
            source,
            locators: PATCH::from_keys(locators.into_iter().map(SourceLocator::raw)),
            known: PATCH::new(),
        }
    }

    fn from_parts(
        source: CollectionHandle,
        locators: PATCH<32, IdentitySchema>,
        known: KnownLocatorMap,
    ) -> Self {
        Self {
            source,
            locators,
            known,
        }
    }

    pub(crate) fn with_known_handle(&mut self, handle: [u8; 32]) {
        let locator = SourceLocator::of(handle);
        if self.locators.get(locator.as_bytes()).is_some() {
            self.known
                .insert(&crate::patch::Entry::with_value(locator.as_bytes(), handle));
        }
    }

    pub(crate) fn has_known_handle(&self, locator: SourceLocator) -> bool {
        self.known.get(locator.as_bytes()).is_some()
    }

    /// Exact descriptor whose foundations these locators name.
    pub const fn source(&self) -> CollectionHandle {
        self.source
    }

    /// Locator identities in ascending byte order.
    pub fn locators(&self) -> impl ExactSizeIterator<Item = SourceLocator> + '_ {
        self.locators
            .iter_ordered()
            .map(|locator| SourceLocator::from_raw(*locator))
    }

    /// Whether the source-domain cover contains this locator.
    pub fn contains(&self, locator: SourceLocator) -> bool {
        self.locators.get(locator.as_bytes()).is_some()
    }

    /// Known bearer handles whose locators are members of this cover.
    ///
    /// This is intentionally partial: a smaller result does not make the
    /// unresolved locators absent. The typed collection must be the exact
    /// source descriptor carried by this locator cover.
    pub fn known_cover<L: CollectionEncoding>(
        &self,
        source: Collection<L>,
    ) -> Result<Cover<L>, CoverAlgebraError> {
        if source.handle() != self.source {
            return Err(CoverAlgebraError::DifferentCollection {
                left: self.source,
                right: source.handle(),
            });
        }
        Ok(Cover::from_data(
            source,
            self.known
                .iter_entries_ordered()
                .map(|(_, handle)| Inline::new(*handle)),
        ))
    }

    /// Number of distinct source locators, including unresolved ones.
    pub fn len(&self) -> usize {
        self.locators.len().min(usize::MAX as u64) as usize
    }

    /// Whether this is the empty source-domain cover.
    pub fn is_empty(&self) -> bool {
        self.locators.is_empty()
    }

    fn ensure_same_source(&self, other: &Self) -> Result<(), CoverAlgebraError> {
        if self.source == other.source {
            Ok(())
        } else {
            Err(CoverAlgebraError::DifferentCollection {
                left: self.source,
                right: other.source,
            })
        }
    }

    /// Return the locator union in one exact source domain.
    pub fn union(&self, other: &Self) -> Result<Self, CoverAlgebraError> {
        self.ensure_same_source(other)?;
        let mut locators = self.locators.clone();
        locators.union(other.locators.clone());
        let mut known = self.known.clone();
        known.union(other.known.clone());
        Ok(Self::from_parts(self.source, locators, known))
    }

    /// Return the locator intersection in one exact source domain.
    pub fn intersection(&self, other: &Self) -> Result<Self, CoverAlgebraError> {
        self.ensure_same_source(other)?;
        let locators = self.locators.intersect(&other.locators);
        let left_excluded = self.locators.difference(&other.locators);
        let right_excluded = other.locators.difference(&self.locators);
        let mut known = self.known.difference_keys(&left_excluded);
        known.union(other.known.difference_keys(&right_excluded));
        Ok(Self::from_parts(self.source, locators, known))
    }

    /// Return the locators of `self` absent from `other`.
    pub fn difference(&self, other: &Self) -> Result<Self, CoverAlgebraError> {
        self.ensure_same_source(other)?;
        Ok(Self::from_parts(
            self.source,
            self.locators.difference(&other.locators),
            self.known.difference_keys(&other.locators),
        ))
    }

    /// Whether every locator in `self` is present in `other`.
    pub fn is_subset(&self, other: &Self) -> Result<bool, CoverAlgebraError> {
        self.ensure_same_source(other)?;
        Ok(self.locators <= other.locators)
    }
}

impl Clone for LocatorCover {
    fn clone(&self) -> Self {
        Self {
            source: self.source,
            locators: self.locators.clone(),
            known: self.known.clone(),
        }
    }
}

impl fmt::Debug for LocatorCover {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LocatorCover")
            .field("source", &self.source)
            .field("locators", &self.locators().collect::<Vec<_>>())
            .field("known_handles", &self.known.len())
            .finish()
    }
}

impl PartialEq for LocatorCover {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source && self.locators == other.locators
    }
}

impl Eq for LocatorCover {}

/// What a collection stands on: a cover of its OWN foundations.
///
/// A root's foundations are its distinct admitted `COMMIT.data` payloads; a
/// derived collection's are the images its believed leaves (`DERIVE`s) name.
/// `MERGE` changes the physical cover, never this value, and several
/// authorized records attesting one payload are one member. Supports of two
/// collections are never compared. A [`DerivedSnapshot`] instead projects
/// its represented source locators, which can be subtracted from a source
/// support's [`LocatorCover`].
///
/// The parameter is the collection's own encoding; it defaults to a root's.
pub type Support<E = SimpleArchive> = Cover<E>;

/// Failure to combine covers from distinct collection lattices.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CoverAlgebraError {
    /// The operands carry different canonical collection descriptors.
    DifferentCollection {
        /// Descriptor carried by the left operand.
        left: CollectionHandle,
        /// Descriptor carried by the right operand.
        right: CollectionHandle,
    },
}

impl fmt::Display for CoverAlgebraError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DifferentCollection { left, right } => write!(
                formatter,
                "cover collection {} differs from {}",
                hex::encode_upper(left.raw),
                hex::encode_upper(right.raw),
            ),
        }
    }
}

impl Error for CoverAlgebraError {}

/// Failure to treat two covers as one additions-only continuation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CoverAdvanceError {
    /// The two covers belong to different collection lattices.
    DifferentCollection {
        /// Earlier collection descriptor.
        previous: CollectionHandle,
        /// Current collection descriptor.
        current: CollectionHandle,
    },
    /// A member of the earlier cover is absent from the current cover.
    ResetRequired {
        /// First missing member in canonical content order.
        missing: CollectionData,
    },
}

impl fmt::Display for CoverAdvanceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DifferentCollection { previous, current } => write!(
                formatter,
                "cover collection {} differs from {}",
                hex::encode_upper(current.raw),
                hex::encode_upper(previous.raw),
            ),
            Self::ResetRequired { missing } => write!(
                formatter,
                "previous cover member {} is absent from the current observation; additions-only processing requires a reset",
                hex::encode_upper(missing.raw),
            ),
        }
    }
}

impl Error for CoverAdvanceError {}

/// Failure to publish one collection element into local storage.
#[derive(Debug)]
pub enum CollectionCommitError<PutError, InsertError> {
    /// A described attachment, member, or metadata archive could not be stored.
    DependencyPut(PutError),
    /// The signed visibility record could not be inserted after its dependencies.
    RecordInsert(InsertError),
}

impl<PutError, InsertError> fmt::Display for CollectionCommitError<PutError, InsertError>
where
    PutError: fmt::Display,
    InsertError: fmt::Display,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DependencyPut(source) => {
                write!(formatter, "failed to store collection dependency: {source}")
            }
            Self::RecordInsert(source) => {
                write!(formatter, "failed to insert collection commit: {source}")
            }
        }
    }
}

impl<PutError, InsertError> Error for CollectionCommitError<PutError, InsertError>
where
    PutError: Error + 'static,
    InsertError: Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DependencyPut(source) => Some(source),
            Self::RecordInsert(source) => Some(source),
        }
    }
}

/// Failure to read one logical value through a snapshot.
#[derive(Debug)]
pub enum CollectionReadError<GetError, ViewError> {
    /// The snapshot could not attach the collection.
    Realization(CollectionRealizationError),
    /// The attached cover could not form the requested logical view.
    View(TryFromCoverError<GetError, ViewError>),
}

impl<GetError, ViewError> fmt::Display for CollectionReadError<GetError, ViewError>
where
    GetError: fmt::Display,
    ViewError: fmt::Display,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Realization(source) => source.fmt(formatter),
            Self::View(source) => source.fmt(formatter),
        }
    }
}

impl<GetError, ViewError> Error for CollectionReadError<GetError, ViewError>
where
    GetError: Error + 'static,
    ViewError: Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Realization(source) => Some(source),
            Self::View(source) => Some(source),
        }
    }
}

pub(crate) struct LoadedCollectionDescriptor {
    pub(crate) fragment: Fragment,
}

pub(crate) fn load_collection_descriptor<R>(
    snapshot: &R,
    collection: CollectionHandle,
) -> Result<LoadedCollectionDescriptor, CollectionDescriptorError<R::GetError<Infallible>>>
where
    R: BlobStoreGet,
{
    let descriptor_blob: Blob<SimpleArchive> = snapshot
        .get(collection)
        .map_err(|source| CollectionDescriptorError::Get { collection, source })?;
    let facts =
        <TribleSet as crate::blob::TryFromBlob<SimpleArchive>>::try_from_blob(descriptor_blob)
            .map_err(|source| CollectionDescriptorError::Invalid {
                collection,
                source: RecordDecodeError::from(source),
            })?;
    Ok(LoadedCollectionDescriptor {
        fragment: Fragment::from(facts),
    })
}

pub(crate) enum AdmissionEvidence {
    Open,
    Alternatives(Vec<AdmissionEvidence>),
    Quorum {
        roots: Vec<VerifyingKey>,
        invoke_threshold: NonZeroUsize,
        request: CapabilityRequest,
        proofs: Arc<[CapabilityProof]>,
    },
}

impl AdmissionEvidence {
    /// Decide one subject, and say which arrival could change the decision:
    /// a proof, or the capability definitions a proof for the subject named
    /// and this reader could not read. Outside the crate this outcome is
    /// reached through the `collection_*_is_admitted_by_*` functions.
    pub(crate) fn decide<R: BlobStoreGet>(
        &self,
        reader: &R,
        subject: VerifyingKey,
    ) -> QuorumOutcome {
        match self {
            Self::Open => QuorumOutcome::Met,
            Self::Alternatives(alternatives) => QuorumOutcome::any(
                alternatives
                    .iter()
                    .map(|evidence| evidence.decide(reader, subject)),
            ),
            Self::Quorum {
                roots,
                invoke_threshold,
                request,
                proofs,
            } => capability_quorum_decide(
                reader,
                proofs.iter(),
                roots.iter().copied(),
                subject,
                *request,
                *invoke_threshold,
            ),
        }
    }

    fn authorized_subjects<R: BlobStoreGet>(&self, reader: &R) -> CollectionReadAudience {
        match self {
            Self::Open => CollectionReadAudience::Open,
            Self::Alternatives(alternatives) => {
                let mut subjects = BTreeMap::new();
                for alternative in alternatives {
                    match alternative.authorized_subjects(reader) {
                        CollectionReadAudience::Open => return CollectionReadAudience::Open,
                        CollectionReadAudience::Restricted(audience) => {
                            subjects.extend(
                                audience
                                    .into_iter()
                                    .map(|subject| (subject.to_bytes(), subject)),
                            );
                        }
                    }
                }
                CollectionReadAudience::Restricted(subjects.into_values().collect())
            }
            Self::Quorum {
                roots,
                invoke_threshold,
                request,
                proofs,
            } => CollectionReadAudience::Restricted(capability_quorum_authorized_subjects(
                reader,
                proofs.iter(),
                roots.iter().copied(),
                *request,
                *invoke_threshold,
            )),
        }
    }
}

pub(crate) fn admission_evidence_from_proofs(
    policy: &AdmissionPolicy,
    action: Id,
    collection: CollectionHandle,
    proofs: Arc<[CapabilityProof]>,
) -> AdmissionEvidence {
    let AdmissionPolicy::Quorum(quorum) = policy else {
        return AdmissionEvidence::Open;
    };
    let request = CapabilityRequest::new(CapabilityResource::from(collection), action);
    AdmissionEvidence::Quorum {
        roots: quorum.roots().to_vec(),
        invoke_threshold: NonZeroUsize::new(quorum.invoke_threshold() as usize)
            .expect("validated collection policy has a nonzero invoke threshold"),
        request,
        proofs,
    }
}

pub(super) fn discover_admission_evidence<S>(
    snapshot: &S,
    policies: impl IntoIterator<Item = AdmissionPolicy>,
    action: Id,
    collection: CollectionHandle,
) -> Result<AdmissionEvidence, CollectionEvidenceDiscoveryError<S::ProofsError>>
where
    S: CapabilityProofRead,
{
    let policies: Vec<_> = policies.into_iter().collect();
    if policies
        .iter()
        .any(|policy| matches!(policy, AdmissionPolicy::Open))
    {
        return Ok(AdmissionEvidence::Open);
    }
    if policies.is_empty() {
        return Ok(AdmissionEvidence::Alternatives(Vec::new()));
    }
    let proofs = snapshot
        .proofs()
        .map_err(CollectionEvidenceDiscoveryError::Proofs)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(CollectionEvidenceDiscoveryError::Proofs)?;
    let proofs: Arc<[CapabilityProof]> = proofs.into();
    Ok(AdmissionEvidence::Alternatives(
        policies
            .iter()
            .map(|policy| {
                admission_evidence_from_proofs(policy, action, collection, Arc::clone(&proofs))
            })
            .collect(),
    ))
}

/// Persist one deterministic root-issued READ/Invoke proof for `recipient`.
///
/// This is deliberately representation-neutral: READ authority concerns the
/// exact descriptor handle, not the collection member encoding. The
/// descriptor policy is first read through one coherent
/// store snapshot. `root` must be named by its READ quorum; an open READ policy
/// needs no grant and is rejected as a redundant operation.
///
/// Repeating the same call with the same collection, root, and recipient
/// reproduces the same self-contained proof bytes and is idempotent on a
/// conforming store.
pub fn grant_collection_read<S>(
    store: &mut S,
    collection: CollectionHandle,
    root: &SigningKey,
    recipient: VerifyingKey,
) -> Result<
    CapabilityProof,
    CollectionReadGrantError<
        <S as SnapshotSource>::SnapshotError,
        <<S as SnapshotSource>::Snapshot as BlobStoreGet>::GetError<Infallible>,
        <S as CapabilityProofStore>::InsertError,
    >,
>
where
    S: SnapshotSource + CapabilityProofStore,
    <S as SnapshotSource>::Snapshot: BlobStoreGet,
{
    grant_collection_capability(store, collection, read_capability(), root, recipient)
}

/// Persist one deterministic root-issued WRITE/Invoke proof for `recipient`.
///
/// This is the WRITE counterpart of [`grant_collection_read`]. The descriptor
/// is validated from one coherent snapshot, `root` must be named by its WRITE
/// quorum. The resulting proof activates matching COMMITs by `recipient` when
/// a later collection snapshot performs WRITE admission; local publication
/// itself remains unconditional.
pub fn grant_collection_write<S>(
    store: &mut S,
    collection: CollectionHandle,
    root: &SigningKey,
    recipient: VerifyingKey,
) -> Result<
    CapabilityProof,
    CollectionWriteGrantError<
        <S as SnapshotSource>::SnapshotError,
        <<S as SnapshotSource>::Snapshot as BlobStoreGet>::GetError<Infallible>,
        <S as CapabilityProofStore>::InsertError,
    >,
>
where
    S: SnapshotSource + CapabilityProofStore,
    <S as SnapshotSource>::Snapshot: BlobStoreGet,
{
    grant_collection_capability(store, collection, write_capability(), root, recipient)
}

/// Persist a root-issued grant described by an already stored definition.
///
/// The definition may combine invocation and delegation actions. Authority is
/// still checked per requested action, against that action's configured roots;
/// a broad grant cannot borrow an unrelated action's roots. An open action may
/// accompany a grant for a restricted action; an entirely open grant is
/// redundant. One root contributes its share, not an entire multi-root quorum.
pub fn grant_collection_capability<S>(
    store: &mut S,
    collection: CollectionHandle,
    capability: CapabilityHandle,
    root: &SigningKey,
    recipient: VerifyingKey,
) -> Result<
    CapabilityProof,
    CollectionGrantError<
        <S as SnapshotSource>::SnapshotError,
        <<S as SnapshotSource>::Snapshot as BlobStoreGet>::GetError<Infallible>,
        <S as CapabilityProofStore>::InsertError,
    >,
>
where
    S: SnapshotSource + CapabilityProofStore,
    <S as SnapshotSource>::Snapshot: BlobStoreGet,
{
    let snapshot = store.snapshot().map_err(CollectionGrantError::Snapshot)?;
    let descriptor = load_collection_descriptor(&snapshot, collection)
        .map_err(CollectionGrantError::Descriptor)?;
    let definition = load_collection_descriptor(&snapshot, capability)
        .map_err(CollectionGrantError::Descriptor)?;
    let actions = crate::prelude::find!(
        action: Id,
        crate::prelude::temp!(
            (grant),
            crate::prelude::or!(
                crate::prelude::pattern!(definition.fragment.facts(), [{ ?grant @ crate::capability::capability_action: ?action }]),
                crate::prelude::pattern!(definition.fragment.facts(), [{ ?grant @ crate::capability::capability_delegate_action: ?action }]),
            )
        )
    );
    let root_key = root.verifying_key();
    let mut has_action = false;
    let mut needs_grant = false;
    for action in actions {
        has_action = true;
        let mut open = false;
        let mut root_is_authorized = false;
        for policy in
            descriptor::admission_policies(&snapshot, descriptor.fragment.facts(), action, None)
        {
            open |= matches!(policy, AdmissionPolicy::Open);
            root_is_authorized |= policy
                .roots()
                .is_some_and(|roots| roots.contains(&root_key));
        }
        if open {
            continue;
        }
        if !root_is_authorized {
            return Err(CollectionGrantError::RootNotAuthorized {
                capability,
                collection,
                root: root_key,
            });
        }
        needs_grant = true;
    }
    if !has_action {
        return Err(CollectionGrantError::RootNotAuthorized {
            capability,
            collection,
            root: root_key,
        });
    }
    if !needs_grant {
        return Err(CollectionGrantError::OpenPolicy {
            capability,
            collection,
        });
    }
    drop(snapshot);

    let proof = CapabilityProof::new(
        CapabilityResource::from(collection),
        root,
        capability,
        recipient,
    );
    store
        .insert_proof(proof.clone())
        .map_err(CollectionGrantError::ProofInsert)?;
    Ok(proof)
}

/// Decide READ admission for an untyped collection handle from explicitly
/// supplied portable proofs.
///
/// Network discovery starts from the descriptor handle carried on the wire,
/// before its member encoding is known. This boundary therefore queries the
/// descriptor's READ policy without manufacturing a typed
/// [`Collection`]. It neither enumerates nor persists ambient proof state.
/// [`QuorumOutcome::Undefined`] names the definitions the caller can fetch
/// before deciding again, as for [`collection_action_is_admitted_by_descriptor`].
pub fn collection_reader_is_admitted_by<S>(
    snapshot: &S,
    collection: CollectionHandle,
    subject: VerifyingKey,
    proofs: &[CapabilityProof],
) -> Result<QuorumOutcome, CollectionDescriptorError<S::GetError<Infallible>>>
where
    S: StoreSnapshot + BlobStoreGet,
{
    let loaded = load_collection_descriptor(snapshot, collection)?;
    Ok(collection_action_is_admitted_by_descriptor(
        snapshot,
        collection,
        loaded.fragment.facts(),
        None,
        super::ACTION_READ,
        subject,
        proofs,
    ))
}

/// Decide `action` admission against every policy the descriptor `facts`
/// bind, from an explicitly supplied portable proof set.
///
/// This is the seam for a caller which already holds the descriptor facts,
/// such as a network host's pinned repair evidence. One met policy admits.
/// Otherwise [`QuorumOutcome::Undefined`] names every definition whose arrival
/// could change the answer: a policy binding's definition this reader lacks,
/// which may be the policy that admits, and the capability definitions a
/// proof for `subject` stopped at.
pub fn collection_action_is_admitted_by_descriptor<R: BlobStoreGet>(
    reader: &R,
    collection: CollectionHandle,
    facts: &TribleSet,
    representation: Option<Id>,
    action: Id,
    subject: VerifyingKey,
    proofs: &[CapabilityProof],
) -> QuorumOutcome {
    let (policies, missing) =
        descriptor::admission_policies_with_missing(reader, facts, action, representation);
    let proofs: Arc<[CapabilityProof]> = proofs.into();
    let decided = policies.iter().map(|policy| {
        admission_evidence_from_proofs(policy, action, collection, Arc::clone(&proofs))
            .decide(reader, subject)
    });
    let unread = (!missing.is_empty()).then_some(QuorumOutcome::Undefined(missing));
    QuorumOutcome::any(decided.chain(unread))
}

/// Decide READ admission against one already validated collection policy.
///
/// This is the pure seam for a network host which pinned the descriptor policy
/// while constructing its immutable per-collection repair overlay. It
/// reads reusable capability definitions, with no proof discovery, persistence,
/// network acquisition, or clock sampling.
pub fn collection_reader_is_admitted_by_policy<R: BlobStoreGet>(
    reader: &R,
    collection: CollectionHandle,
    policy: &AdmissionPolicy,
    subject: VerifyingKey,
    proofs: &[CapabilityProof],
) -> QuorumOutcome {
    let evidence = admission_evidence_from_proofs(
        policy,
        super::ACTION_READ,
        collection,
        proofs.to_vec().into(),
    );
    evidence.decide(reader, subject)
}

/// Enumerate the READ audience from an already validated collection policy.
///
/// Restricted admission is evaluated over independent root paths in the
/// supplied self-contained proofs. Configured roots plus every independently
/// valid signed prefix participate, so a principal authorized by a proof prefix
/// is included even when that prefix is not separately stored. Invalid,
/// unrelated proofs are inert. Collection authority does not expire.
/// Open admission remains explicit because it cannot be finitely enumerated.
pub fn collection_read_audience_by_policy<R: BlobStoreGet>(
    reader: &R,
    collection: CollectionHandle,
    policy: &AdmissionPolicy,
    proofs: &[CapabilityProof],
) -> CollectionReadAudience {
    admission_evidence_from_proofs(
        policy,
        super::ACTION_READ,
        collection,
        proofs.to_vec().into(),
    )
    .authorized_subjects(reader)
}

/// Discover and enumerate the READ audience from one coherent store snapshot.
///
/// A failed proof-store observation is reported rather than confused with an
/// empty audience. Invalid or unrelated proofs simply grant nothing.
pub fn collection_read_audience<S>(
    snapshot: &S,
    collection: CollectionHandle,
) -> Result<CollectionReadAudience, CollectionAdmissionError<S::ProofsError, S::GetError<Infallible>>>
where
    S: StoreSnapshot + BlobStoreGet + CapabilityProofRead,
{
    collection_action_audience(snapshot, collection, super::ACTION_READ)
}

/// Discover the finite invocation audience for one action.
///
/// This generic collection-resource seam is also used by consumers such as
/// key delivery. It never substitutes READ or WRITE for an absent binding.
pub fn collection_action_audience<S>(
    snapshot: &S,
    collection: CollectionHandle,
    action: Id,
) -> Result<CollectionReadAudience, CollectionAdmissionError<S::ProofsError, S::GetError<Infallible>>>
where
    S: StoreSnapshot + BlobStoreGet + CapabilityProofRead,
{
    let loaded = load_collection_descriptor(snapshot, collection)
        .map_err(CollectionAdmissionError::Descriptor)?;
    let evidence = discover_admission_evidence(
        snapshot,
        descriptor::admission_policies(snapshot, loaded.fragment.facts(), action, None),
        action,
        collection,
    )
    .map_err(CollectionAdmissionError::Evidence)?;
    Ok(evidence.authorized_subjects(snapshot))
}

/// Decide WRITE admission against one already validated collection policy and
/// an explicitly supplied portable proof forest.
///
/// This pure seam lets a network repair client discard inert records before
/// they cross the local admission boundary. It performs no store access,
/// persistence, or clock sampling.
pub fn collection_writer_is_admitted_by_policy<R: BlobStoreGet>(
    reader: &R,
    collection: CollectionHandle,
    policy: &AdmissionPolicy,
    subject: VerifyingKey,
    proofs: &[CapabilityProof],
) -> QuorumOutcome {
    let evidence = admission_evidence_from_proofs(
        policy,
        super::ACTION_WRITE,
        collection,
        proofs.to_vec().into(),
    );
    evidence.decide(reader, subject)
}

impl<L: CollectionEncoding> Collection<L> {
    /// Name one exact typed coordinate in this collection lattice.
    ///
    /// This performs no store access and makes no claim that the members are
    /// admitted, related by stored equations, or physically resident. It is
    /// the construction boundary for durable exact-cover manifests; pass the
    /// result to snapshot resolution before reading it as a value.
    pub fn cover(self, members: impl IntoIterator<Item = Inline<Handle<L>>>) -> Cover<L> {
        Cover::from_members(self, members)
    }

    /// Name source foundations in their one-way locator coordinate.
    ///
    /// This performs no store access and does not disclose or require the
    /// bearer handles whose locators are supplied.
    pub fn locator_cover(self, locators: impl IntoIterator<Item = SourceLocator>) -> LocatorCover {
        LocatorCover::from_locators(self.handle(), locators)
    }

    /// Open an existing descriptor as a typed collection without mutating the
    /// backing store.
    ///
    /// `snapshot` should be the caller's coherent immutable read boundary. The
    /// descriptor is fetched by `handle`, its local policy is read, and the
    /// encoding facts needed by `L` are recognized before the cheap typed
    /// handle is returned.
    pub fn open<S>(
        snapshot: &S,
        handle: CollectionHandle,
    ) -> Result<Self, CollectionOpenError<S::GetError<Infallible>>>
    where
        S: BlobStoreGet,
    {
        let descriptor = load_collection_descriptor(snapshot, handle)
            .map_err(CollectionOpenError::Descriptor)?;
        super::encoding::validate_descriptor_type::<L>(&descriptor.fragment)
            .map_err(CollectionOpenError::WrongType)?;
        Ok(Self::from_handle(handle))
    }

    /// Read this collection's immutable admission policy from `snapshot`.
    ///
    /// The descriptor is fetched and queried for its local READ and WRITE
    /// policies. This does not enumerate capability
    /// proofs or make an admission decision.
    pub fn policy<S>(
        self,
        snapshot: &S,
    ) -> Result<CollectionPolicy, CollectionDescriptorError<S::GetError<Infallible>>>
    where
        S: BlobStoreGet,
    {
        let loaded = load_collection_descriptor(snapshot, self.handle())?;
        descriptor::policy(loaded.fragment.facts()).map_err(|source| {
            CollectionDescriptorError::Invalid {
                collection: self.handle(),
                source,
            }
        })
    }

    /// Copy the linked resource-policy facts for a derivation in this store.
    ///
    /// No scalar decoding or admission decision is involved. The definition
    /// and key blobs stay in this store. Grants still name the original
    /// resource and do not transfer to the derived collection.
    pub fn policy_bindings<S>(
        self,
        snapshot: &S,
    ) -> Result<Fragment, CollectionDescriptorError<S::GetError<Infallible>>>
    where
        S: BlobStoreGet,
    {
        let loaded = load_collection_descriptor(snapshot, self.handle())?;
        descriptor::policy_bindings(loaded.fragment.facts()).map_err(|source| {
            CollectionDescriptorError::Invalid {
                collection: self.handle(),
                source,
            }
        })
    }

    /// Decide whether `subject` is admitted as a writer in this snapshot.
    ///
    /// Open policy admits every subject. A quorum admits the subject only when
    /// independently rooted exact-action proofs carry support from enough
    /// distinct configured roots.
    pub fn writer_is_admitted<S>(
        self,
        snapshot: &S,
        subject: VerifyingKey,
    ) -> Result<bool, CollectionAdmissionError<S::ProofsError, S::GetError<Infallible>>>
    where
        S: StoreSnapshot + BlobStoreGet + CapabilityProofRead,
    {
        let loaded = load_collection_descriptor(snapshot, self.handle())
            .map_err(CollectionAdmissionError::Descriptor)?;
        let evidence = discover_admission_evidence(
            snapshot,
            descriptor::admission_policies(
                snapshot,
                loaded.fragment.facts(),
                super::ACTION_WRITE,
                Some(L::id()),
            ),
            super::ACTION_WRITE,
            self.handle(),
        )
        .map_err(CollectionAdmissionError::Evidence)?;
        Ok(matches!(
            evidence.decide(snapshot, subject),
            QuorumOutcome::Met
        ))
    }

    /// Command admission through an exact-byte reader. Frozen proof evidence
    /// is unchanged; unavailable definitions grant nothing, and actual backend
    /// failures cannot be swallowed as a denial by the open-world query.
    pub fn writer_is_admitted_acquiring<S>(
        self,
        snapshot: &S,
        subject: VerifyingKey,
    ) -> Result<bool, CollectionAdmissionError<S::ProofsError, S::GetError<Infallible>>>
    where
        S: StoreSnapshot + BlobStoreGet + CapabilityProofRead,
    {
        self.admitted_acquiring(snapshot, subject, super::ACTION_WRITE)
    }

    /// The READ counterpart of [`Self::writer_is_admitted_acquiring`].
    pub fn reader_is_admitted_acquiring<S>(
        self,
        snapshot: &S,
        subject: VerifyingKey,
    ) -> Result<bool, CollectionAdmissionError<S::ProofsError, S::GetError<Infallible>>>
    where
        S: StoreSnapshot + BlobStoreGet + CapabilityProofRead,
    {
        self.admitted_acquiring(snapshot, subject, super::ACTION_READ)
    }

    fn admitted_acquiring<S>(
        self,
        snapshot: &S,
        subject: VerifyingKey,
        action: Id,
    ) -> Result<bool, CollectionAdmissionError<S::ProofsError, S::GetError<Infallible>>>
    where
        S: StoreSnapshot + BlobStoreGet + CapabilityProofRead,
    {
        let loaded = load_collection_descriptor(snapshot, self.handle())
            .map_err(CollectionAdmissionError::Descriptor)?;
        let attempt = crate::repo::read_attempt::ReadAttempt::new(snapshot);
        let evidence = discover_admission_evidence(
            snapshot,
            descriptor::admission_policies(
                &attempt,
                loaded.fragment.facts(),
                action,
                Some(L::id()),
            ),
            action,
            self.handle(),
        )
        .map_err(CollectionAdmissionError::Evidence)?;
        let admitted = matches!(evidence.decide(&attempt, subject), QuorumOutcome::Met);
        attempt
            .finish()
            .map_err(CollectionAdmissionError::Definition)?;
        Ok(admitted)
    }

    /// Decide whether `subject` is admitted as a reader in this snapshot.
    ///
    /// This is the disclosure boundary corresponding to the descriptor's READ
    /// ceiling. Local materialization remains caller-controlled because a
    /// local store cannot infer which external principal will receive bytes.
    pub fn reader_is_admitted<S>(
        self,
        snapshot: &S,
        subject: VerifyingKey,
    ) -> Result<bool, CollectionAdmissionError<S::ProofsError, S::GetError<Infallible>>>
    where
        S: StoreSnapshot + BlobStoreGet + CapabilityProofRead,
    {
        let loaded = load_collection_descriptor(snapshot, self.handle())
            .map_err(CollectionAdmissionError::Descriptor)?;
        let evidence = discover_admission_evidence(
            snapshot,
            descriptor::admission_policies(
                snapshot,
                loaded.fragment.facts(),
                super::ACTION_READ,
                Some(L::id()),
            ),
            super::ACTION_READ,
            self.handle(),
        )
        .map_err(CollectionAdmissionError::Evidence)?;
        Ok(matches!(
            evidence.decide(snapshot, subject),
            QuorumOutcome::Met
        ))
    }

    /// Decide READ admission from one explicitly supplied portable proof set.
    ///
    /// This is the network-facing counterpart of [`Self::reader_is_admitted`].
    /// It loads only the immutable collection descriptor from `snapshot`; it
    /// neither enumerates nor persists ambient proof-store state. An open READ
    /// policy therefore succeeds with an empty proof slice, while a quorum is
    /// evaluated over the independently rooted supplied paths. An unmet
    /// decision names the definitions whose arrival could change it, as
    /// [`collection_action_is_admitted_by_descriptor`] does.
    pub fn reader_is_admitted_by<S>(
        self,
        snapshot: &S,
        subject: VerifyingKey,
        proofs: &[CapabilityProof],
    ) -> Result<QuorumOutcome, CollectionDescriptorError<S::GetError<Infallible>>>
    where
        S: StoreSnapshot + BlobStoreGet,
    {
        let loaded = load_collection_descriptor(snapshot, self.handle())?;
        Ok(collection_action_is_admitted_by_descriptor(
            snapshot,
            self.handle(),
            loaded.fragment.facts(),
            Some(L::id()),
            super::ACTION_READ,
            subject,
            proofs,
        ))
    }

    /// What this collection stands for in this snapshot, from the coverage
    /// index: its own foundations, resident or not.
    ///
    /// For a root these are its admitted COMMIT payloads. For a derived
    /// collection they are the images its believed leaves name. Nothing is
    /// enumerated: the index is settled for this one handle and its
    /// frontier's supports are unioned.
    pub fn admitted<S>(self, snapshot: &S) -> Result<Cover<L>, S::RecordsError>
    where
        S: StoreRead,
    {
        let coverage = snapshot.coverage(&BTreeSet::from([self.handle()]))?;
        let (support, _) = coverage.frontier_support(self.handle());
        Ok(Cover::from_patch(self, support))
    }
}

/// Immutable collection observations implemented by every complete store snapshot.
///
/// A snapshot is the temporal boundary. The returned [`CollectionSnapshot`]
/// therefore owns this exact store observation, the physical target cover
/// selected inside it, and the [`Support`] that cover stands on: a cover of
/// the collection's own foundations.
pub trait CollectionSnapshotExt: StoreRead + Sized {
    /// Observe what one collection contains in this immutable snapshot.
    ///
    /// Capability decisions use this snapshot's immutable proof and definition
    /// state, independently of its clock.
    /// Physical target realization is selected entirely from this immutable
    /// store snapshot. Accepted target endorsements do not depend on the
    /// residency of their historical source records or source payloads.
    fn collection<E>(
        &self,
        target: Collection<E>,
    ) -> Result<CollectionSnapshot<Self, E>, CollectionRealizationError>
    where
        E: CollectionEncoding,
        Handle<E>: InlineEncoding,
    {
        super::observation::attach(self, target)
    }

    /// Observe one derived collection while retaining its source domain.
    ///
    /// The source descriptor handle comes from `target`'s own descriptor.
    /// Its encoding, records and payloads need not be locally present, so a
    /// derived-only peer can still read the selected target value and ask
    /// exact locator-coverage questions.
    fn derived<E>(
        &self,
        target: Collection<E>,
    ) -> Result<DerivedSnapshot<Self, E>, CollectionRealizationError>
    where
        E: CollectionEncoding,
        Handle<E>: InlineEncoding,
    {
        DerivedSnapshot::from_collection(super::observation::attach(self, target)?)
    }

    /// Select the resident cover plus known foundations it does not represent.
    /// A fetching reader can then read that fixed cover's exact bytes through
    /// `view`. No new observation is taken during acquisition; a view which
    /// cannot read a chosen member returns an error, not a partial value.
    fn collection_acquiring<E>(
        &self,
        target: Collection<E>,
    ) -> Result<CollectionSnapshot<Self, E>, CollectionRealizationError>
    where
        E: CollectionEncoding,
        Handle<E>: InlineEncoding,
    {
        super::observation::attach_acquiring(self, target)
    }

    /// Observe what one attached collection holds for its parent in this
    /// immutable snapshot: the attached cover.
    ///
    /// For each node of the parent's frontier, widest first, its usable
    /// attachment is taken -- an ATTACH the host signed, whose bytes and
    /// representation dependencies are here -- and otherwise the
    /// attachments of the highest nodes beneath it that have one, found
    /// through the host's own merges. The parent foundations no taken
    /// attachment reaches are reported by [`AttachedSnapshot::residual`].
    /// Explicit writer upkeep can publish their attachments for a later
    /// observation. Supports and usability come from this one observation.
    fn attached<E>(
        &self,
        attached: Collection<E>,
    ) -> Result<AttachedSnapshot<Self, E>, CollectionRealizationError>
    where
        E: CollectionEncoding,
        Handle<E>: InlineEncoding,
    {
        super::observation::attach_attached(self, attached)
    }

    /// Select one fixed attached observation, reading its explicit target and
    /// parent descriptors even when frozen residency says absent. A fetching
    /// reader may acquire those exact bytes. Selection otherwise uses the same
    /// frozen records/proofs and resident attachment cover as `attached`;
    /// [`AttachedSnapshot::view`] reads that fixed stored cover.
    /// [`AttachedSnapshot::residual`] reports its unread parent foundations.
    fn attached_acquiring<E>(
        &self,
        attached: Collection<E>,
    ) -> Result<AttachedSnapshot<Self, E>, CollectionRealizationError>
    where
        E: CollectionEncoding,
        Handle<E>: InlineEncoding,
    {
        super::observation::attach_attached_acquiring(self, attached)
    }
}

impl<R> CollectionSnapshotExt for R where R: StoreRead {}

/// An encoding whose collection can be made resident and maintained by storage.
///
/// Root `SimpleArchive` collections acquire their signed support and carry
/// every node the store holds into the host's own merges. Encodings with a
/// canonical [`CollectionDerivation`] derive leaves for the source
/// foundations that have no usable leaf and carry their own leaf images the
/// same way. This operational capability is separate from
/// the pure encoding and mapping laws; no fictitious self-derivation is needed
/// for a root collection. The explicit key is the maintainer: it decides what
/// is owned, and signs only records published by realization; pure mapping and
/// snapshot observation need no signer. A root carry publishes MERGEs, which
/// the store folds only for its host, so the store must be opened as this
/// key (for example [`crate::repo::pile::Pile::open_as`]).
/// Use the four [`CollectionStoreExt`] methods at call sites. Explicit foreign
/// mappings remain available through their `*_with` counterparts.
pub trait CollectionRealization: CollectionEncoding {
    /// A root acquires its admitted commits, whoever wrote them; a derived
    /// collection gets a leaf for every source foundation the key owns that
    /// has no leaf yet.
    fn ensure<'a, S>(
        store: &'a mut S,
        target: Collection<Self>,
        signing_key: &'a SigningKey,
    ) -> impl Future<Output = Result<S::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        S: Store + AsyncBlobStoreAcquire + Send;

    /// A root carries every held node to its LSM fixed point in the host's
    /// merges; a derived collection gets a leaf for every source foundation
    /// without a usable one that this host can derive, whoever owns it, and
    /// carries its own leaf images the same way.
    fn maintain<'a, S>(
        store: &'a mut S,
        target: Collection<Self>,
        signing_key: &'a SigningKey,
    ) -> impl Future<Output = Result<S::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        S: Store + AsyncBlobStoreAcquire + Send;
}

impl<T: CollectionDerivation> CollectionRealization for T {
    async fn ensure<'a, S>(
        store: &'a mut S,
        target: Collection<Self>,
        signing_key: &'a SigningKey,
    ) -> Result<S::Snapshot, CollectionRealizationError>
    where
        S: Store + AsyncBlobStoreAcquire + Send,
    {
        store
            .ensure_with::<CanonicalDerivation<T>>(target, signing_key)
            .await
    }

    async fn maintain<'a, S>(
        store: &'a mut S,
        target: Collection<Self>,
        signing_key: &'a SigningKey,
    ) -> Result<S::Snapshot, CollectionRealizationError>
    where
        S: Store + AsyncBlobStoreAcquire + Send,
    {
        store
            .maintain_with::<CanonicalDerivation<T>>(target, signing_key)
            .await
    }
}

impl CollectionRealization for SimpleArchive {
    async fn ensure<'a, S>(
        store: &'a mut S,
        target: Collection<Self>,
        signing_key: &'a SigningKey,
    ) -> Result<S::Snapshot, CollectionRealizationError>
    where
        S: Store + AsyncBlobStoreAcquire + Send,
    {
        realize_root(store, target, signing_key, false).await
    }

    async fn maintain<'a, S>(
        store: &'a mut S,
        target: Collection<Self>,
        signing_key: &'a SigningKey,
    ) -> Result<S::Snapshot, CollectionRealizationError>
    where
        S: Store + AsyncBlobStoreAcquire + Send,
    {
        realize_root(store, target, signing_key, true).await
    }
}

async fn realize_root_keyed<S>(
    store: &mut S,
    target: Collection<SimpleArchive>,
    signer: &crate::signing::Signer,
) -> Result<S::Snapshot, CollectionRealizationError>
where
    S: Store + AsyncBlobStoreAcquire + crate::repo::KeyedMergeStore,
{
    super::maintenance::refuse_unbelieved_keyed_signer(store, signer)?;
    super::exact_derived::acquire_authority(store, target).await?;
    super::exact_derived::maintain_root_keyed_acquiring(store, target, signer).await?;
    store.snapshot().map_err(|error| {
        CollectionRealizationError::storage("freeze realized keyed root snapshot", error)
    })
}

async fn realize_root<S>(
    store: &mut S,
    target: Collection<SimpleArchive>,
    signing_key: &SigningKey,
    compact: bool,
) -> Result<S::Snapshot, CollectionRealizationError>
where
    S: Store + AsyncBlobStoreAcquire,
{
    super::exact_derived::acquire_authority(store, target).await?;
    if compact {
        // The carry merges every node the store holds, whoever signed the
        // foundations beneath it; no absent payload is waited for or fetched.
        super::exact_derived::maintain_root_acquiring(store, target, signing_key).await?;
    } else {
        super::exact_derived::ensure_root(store, target).await?;
    }
    store.snapshot().map_err(|error| {
        CollectionRealizationError::storage("freeze realized root snapshot", error)
    })
}

/// Ergonomic collection operations implemented directly by the backing store.
///
/// The trait carries no state and is blanket-implemented. Its purpose is only
/// method syntax: collections remain plain descriptor handles and stores
/// retain their native ownership, flushing, and closing APIs.
pub trait CollectionStoreExt: BlobStorePut + CollectionStore + Sized {
    /// Register a complete custom descriptor at the raw typed boundary.
    ///
    /// Normal root and derived construction should use [`collection`](Self::collection)
    /// and [`derive`](Self::derive), which make canonical descriptors by
    /// construction.
    ///
    /// Registration recognizes only the encoding facts needed by `L` and
    /// stores the complete fragment. Policy and lineage are queried when a
    /// consumer needs them; unrecognized policy never grants admission.
    fn register_collection<L>(
        &mut self,
        descriptor: Fragment,
    ) -> Result<Collection<L>, CollectionRegistrationError<<Self as BlobStorePut>::PutError>>
    where
        L: CollectionEncoding,
    {
        super::encoding::validate_descriptor_type::<L>(&descriptor)
            .map_err(CollectionRegistrationError::WrongType)?;
        let handle = descriptor::put_closure(self, &descriptor)
            .map_err(CollectionRegistrationError::DependencyPut)?;
        Ok(Collection::from_handle(handle))
    }

    /// Create and register one named root fact collection.
    fn collection(
        &mut self,
        name: &str,
        policy: CollectionPolicy,
    ) -> Result<
        Collection<SimpleArchive>,
        CollectionRegistrationError<<Self as BlobStorePut>::PutError>,
    > {
        let descriptor = descriptor::naming::<SimpleArchive>(name, policy);
        let handle = descriptor::put_closure(self, &descriptor)
            .map_err(CollectionRegistrationError::DependencyPut)?;
        Ok(Collection::from_handle(handle))
    }

    /// Create and register one canonical derived collection.
    ///
    /// The target encoding owns its canonical source relation; `argument`
    /// carries only the runtime values embedded in this concrete mapping.
    fn derive<T>(
        &mut self,
        source: Collection<T::Source>,
        argument: T::Argument,
        policy: impl Into<Fragment>,
    ) -> Result<Collection<T>, CollectionRegistrationError<<Self as BlobStorePut>::PutError>>
    where
        T: CollectionDerivation,
    {
        self.derive_with::<CanonicalDerivation<T>>(
            source,
            CanonicalDerivation::new(argument),
            policy,
        )
    }

    /// Create and register one collection through an explicit mapping value.
    ///
    /// This lower-level extension point remains available when Rust's orphan
    /// rule prevents either encoding crate from owning the canonical
    /// [`CollectionDerivation`] implementation.
    /// Pass a [`CollectionPolicy`] or inherit [`Collection::policy_bindings`]
    /// from a collection in this store.
    fn derive_with<M>(
        &mut self,
        source: Collection<M::Source>,
        mapping: M,
        policy: impl Into<Fragment>,
    ) -> Result<Collection<M::Target>, CollectionRegistrationError<<Self as BlobStorePut>::PutError>>
    where
        M: DeriveMapping,
    {
        let descriptor = descriptor::deriving_with(source.handle(), &mapping, policy.into());
        M::Target::validate_descriptor(&descriptor).map_err(|source| {
            CollectionRegistrationError::WrongType(CollectionTypeError::InvalidDescriptor(source))
        })?;
        let handle = descriptor::put_closure(self, &descriptor)
            .map_err(CollectionRegistrationError::DependencyPut)?;
        Ok(Collection::from_handle(handle))
    }

    /// Create and register an index of `parent`'s nodes through `mapping`.
    ///
    /// Pass a named recipe such as
    /// [`simple_to_succinct()`](super::succinctarchive_union::simple_to_succinct),
    /// or supply your own [`AttachMapping`].
    /// The descriptor names the parent and the mapping. Registering it
    /// stores the descriptor closure without publishing any ATTACH records.
    fn attach<M>(
        &mut self,
        parent: Collection<SimpleArchive>,
        mapping: M,
    ) -> Result<Collection<M::Target>, CollectionRegistrationError<<Self as BlobStorePut>::PutError>>
    where
        M: AttachMapping,
    {
        let descriptor = descriptor::attaching_with(parent.handle(), &mapping);
        M::Target::validate_descriptor(&descriptor).map_err(|source| {
            CollectionRegistrationError::WrongType(CollectionTypeError::InvalidDescriptor(source))
        })?;
        let handle = descriptor::put_closure(self, &descriptor)
            .map_err(CollectionRegistrationError::DependencyPut)?;
        Ok(Collection::from_handle(handle))
    }

    /// Give the parent's current frontier nodes their missing attachments:
    /// what a write calls after its commit, so the commit is readable
    /// through the attached collection. No merge is published.
    ///
    /// Every ATTACH is signed by `signing_key`, which must be the store's host
    /// ([`CollectionRealizationError::HostMismatch`] otherwise): only the
    /// host's ATTACHes are believed. A mapping reading a sibling attached
    /// collection finds that sibling's attachments here, so ensure the
    /// sibling first.
    fn ensure_attached<'a, T>(
        &'a mut self,
        attached: Collection<T>,
        signing_key: &'a SigningKey,
    ) -> impl Future<Output = Result<Self::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        T: CollectionAttachment,
        Self: Store + AsyncBlobStoreAcquire + Send,
        Handle<T>: InlineEncoding,
    {
        self.ensure_attached_with::<CanonicalAttachment<T>>(attached, signing_key)
    }

    /// [`Self::ensure_attached`] through one explicit mapping.
    fn ensure_attached_with<'a, M>(
        &'a mut self,
        attached: Collection<M::Target>,
        signing_key: &'a SigningKey,
    ) -> impl Future<Output = Result<Self::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        M: AttachMapping,
        Self: Store + AsyncBlobStoreAcquire + Send,
        Handle<M::Target>: InlineEncoding,
    {
        async move {
            let (snapshot, _) = self
                .ensure_attached_limited_with::<M>(attached, signing_key, Budget::Full)
                .await?;
            Ok(snapshot)
        }
    }

    /// Maintain one attached collection: carry its parent first, then give
    /// every node of the parent's frontier after that carry its missing
    /// attachment, so nothing is built for a node the carry is about to
    /// consume. A merged node's attachment is mapped from the merged node's
    /// own bytes.
    fn maintain_attached<'a, T>(
        &'a mut self,
        attached: Collection<T>,
        signing_key: &'a SigningKey,
    ) -> impl Future<Output = Result<Self::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        T: CollectionAttachment,
        Self: Store + AsyncBlobStoreAcquire + Send,
        Handle<T>: InlineEncoding,
    {
        self.maintain_attached_with::<CanonicalAttachment<T>>(attached, signing_key)
    }

    /// [`Self::maintain_attached`] through one explicit mapping.
    fn maintain_attached_with<'a, M>(
        &'a mut self,
        attached: Collection<M::Target>,
        signing_key: &'a SigningKey,
    ) -> impl Future<Output = Result<Self::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        M: AttachMapping,
        Self: Store + AsyncBlobStoreAcquire + Send,
        Handle<M::Target>: InlineEncoding,
    {
        async move {
            let (snapshot, _) = self
                .maintain_attached_limited_with::<M>(attached, signing_key, Budget::Full)
                .await?;
            Ok(snapshot)
        }
    }

    /// Maintain an attached collection with a fresh work budget.
    /// Oversized merge nodes are descended, while one oversized foundation
    /// can always progress. Earlier images are published before continuing.
    /// The budget applies to attachments; parent compaction uses ordinary upkeep.
    /// Returns `Partial` when the budget leaves useful attachment work for another call.
    fn maintain_attached_limited_with<'a, M>(
        &'a mut self,
        attached: Collection<M::Target>,
        signing_key: &'a SigningKey,
        limit: Budget,
    ) -> impl Future<Output = Result<(Self::Snapshot, Progress), CollectionRealizationError>> + Send + 'a
    where
        M: AttachMapping,
        Self: Store + AsyncBlobStoreAcquire + Send,
        Handle<M::Target>: InlineEncoding,
    {
        async move {
            super::exact_derived::acquire_attached_lineage(self, attached).await?;
            let snapshot = self.snapshot().map_err(|error| {
                CollectionRealizationError::storage("observe attached parent", error)
            })?;
            let (parent, _, _) = super::maintenance::attached_lineage(&snapshot, attached)?;
            drop(snapshot);
            realize_root(self, parent, signing_key, true).await?;
            let progress = super::exact_derived::attach_acquiring_with::<Self, M>(
                self,
                attached,
                signing_key,
                limit,
            )
            .await?;
            let snapshot = self.snapshot().map_err(|error| {
                CollectionRealizationError::storage("freeze post-attach snapshot", error)
            })?;
            Ok((snapshot, progress))
        }
    }

    /// [`Self::ensure_attached_keyed`] for a store opened as a typed key,
    /// carrying the parent root to its 8-way LSM fixed point with local
    /// [`KeyedMerge`](crate::collection::KeyedMerge) records before attaching
    /// the resulting frontier nodes. Refuses an unbelieved signer before
    /// reading, fetching, or writing anything.
    fn maintain_keyed<'a>(
        &'a mut self,
        target: Collection<SimpleArchive>,
        signer: &'a crate::signing::Signer,
    ) -> impl Future<Output = Result<Self::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        Self: Store + AsyncBlobStoreAcquire + crate::repo::KeyedMergeStore + Send,
    {
        realize_root_keyed(self, target, signer)
    }

    /// [`Self::maintain_attached`] for a store opened as a typed key: carries
    /// the parent root with local [`KeyedMerge`](crate::collection::KeyedMerge)
    /// records, then signs [`KeyedAttach`](crate::collection::KeyedAttach)
    /// records for the merged frontier nodes.
    fn maintain_attached_keyed<'a, T>(
        &'a mut self,
        attached: Collection<T>,
        signer: &'a crate::signing::Signer,
    ) -> impl Future<Output = Result<Self::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        T: CollectionAttachment,
        Self: Store
            + AsyncBlobStoreAcquire
            + crate::repo::KeyedAttachStore
            + crate::repo::KeyedMergeStore
            + Send,
        Handle<T>: InlineEncoding,
    {
        self.maintain_attached_keyed_with::<CanonicalAttachment<T>>(attached, signer)
    }

    /// [`Self::maintain_attached_keyed`] through one explicit mapping.
    fn maintain_attached_keyed_with<'a, M>(
        &'a mut self,
        attached: Collection<M::Target>,
        signer: &'a crate::signing::Signer,
    ) -> impl Future<Output = Result<Self::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        M: AttachMapping,
        Self: Store
            + AsyncBlobStoreAcquire
            + crate::repo::KeyedAttachStore
            + crate::repo::KeyedMergeStore
            + Send,
        Handle<M::Target>: InlineEncoding,
    {
        async move {
            let (snapshot, _) = self
                .maintain_attached_keyed_limited_with::<M>(attached, signer, Budget::Full)
                .await?;
            Ok(snapshot)
        }
    }

    /// Keyed maintenance with a per-pass attachment budget, carrying the
    /// parent root first via local [`KeyedMerge`](crate::collection::KeyedMerge)
    /// records and then attaching the merged frontier within `budget`.
    fn maintain_attached_keyed_limited_with<'a, M>(
        &'a mut self,
        attached: Collection<M::Target>,
        signer: &'a crate::signing::Signer,
        budget: Budget,
    ) -> impl Future<Output = Result<(Self::Snapshot, Progress), CollectionRealizationError>> + Send + 'a
    where
        M: AttachMapping,
        Self: Store
            + AsyncBlobStoreAcquire
            + crate::repo::KeyedAttachStore
            + crate::repo::KeyedMergeStore
            + Send,
        Handle<M::Target>: InlineEncoding,
    {
        async move {
            super::maintenance::refuse_unbelieved_keyed_signer(self, signer)?;
            super::exact_derived::acquire_attached_lineage(self, attached).await?;
            let snapshot = self.snapshot().map_err(|error| {
                CollectionRealizationError::storage("observe attached parent", error)
            })?;
            let (parent, _, _) = super::maintenance::attached_lineage(&snapshot, attached)?;
            drop(snapshot);
            realize_root_keyed(self, parent, signer).await?;
            let progress = super::exact_derived::attach_keyed_acquiring_with::<Self, M>(
                self, attached, signer, budget,
            )
            .await?;
            let snapshot = self.snapshot().map_err(|error| {
                CollectionRealizationError::storage("freeze post-attach snapshot", error)
            })?;
            Ok((snapshot, progress))
        }
    }

    /// [`Self::ensure_attached`] for a store opened as a typed key: every
    /// missing attachment of the parent's current frontier gets a keyed
    /// ATTACH signed by `signer`, with its key and signature blobs. The
    /// store must believe that key's keyed ATTACHes
    /// ([`CollectionRealizationError::KeyedHostMismatch`] otherwise). That
    /// check comes first: a refused pass has fetched, mapped and written
    /// nothing, also when there would have been nothing to attach. No MERGE
    /// is published and the parent is not carried: a keyed carry is not part
    /// of this operation.
    fn ensure_attached_keyed<'a, T>(
        &'a mut self,
        attached: Collection<T>,
        signer: &'a crate::signing::Signer,
    ) -> impl Future<Output = Result<Self::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        T: CollectionAttachment,
        Self: Store + AsyncBlobStoreAcquire + crate::repo::KeyedAttachStore + Send,
        Handle<T>: InlineEncoding,
    {
        self.ensure_attached_keyed_with::<CanonicalAttachment<T>>(attached, signer)
    }

    /// [`Self::ensure_attached_keyed`] through one explicit mapping.
    fn ensure_attached_keyed_with<'a, M>(
        &'a mut self,
        attached: Collection<M::Target>,
        signer: &'a crate::signing::Signer,
    ) -> impl Future<Output = Result<Self::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        M: AttachMapping,
        Self: Store + AsyncBlobStoreAcquire + crate::repo::KeyedAttachStore + Send,
        Handle<M::Target>: InlineEncoding,
    {
        async move {
            let (snapshot, _) = self
                .ensure_attached_keyed_limited_with::<M>(attached, signer, Budget::Full)
                .await?;
            Ok(snapshot)
        }
    }

    /// Keyed attachment with the same per-pass budget and acquisition retries
    /// as [`Self::ensure_attached_limited_with`]. Never carries the parent.
    fn ensure_attached_keyed_limited_with<'a, M>(
        &'a mut self,
        attached: Collection<M::Target>,
        signer: &'a crate::signing::Signer,
        budget: Budget,
    ) -> impl Future<Output = Result<(Self::Snapshot, Progress), CollectionRealizationError>> + Send + 'a
    where
        M: AttachMapping,
        Self: Store + AsyncBlobStoreAcquire + crate::repo::KeyedAttachStore + Send,
        Handle<M::Target>: InlineEncoding,
    {
        async move {
            super::maintenance::refuse_unbelieved_keyed_signer(self, signer)?;
            super::exact_derived::acquire_attached_lineage(self, attached).await?;
            let progress = super::exact_derived::attach_keyed_acquiring_with::<Self, M>(
                self, attached, signer, budget,
            )
            .await?;
            let snapshot = self.snapshot().map_err(|error| {
                CollectionRealizationError::storage("freeze post-attach snapshot", error)
            })?;
            Ok((snapshot, progress))
        }
    }

    /// [`Self::ensure_attached`] within a [`Budget`], one attachment image
    /// a unit. No new merge is published. Under a byte budget an oversized
    /// merged input descends to finer nodes, and the first leaf may exceed
    /// the budget, so a single large leaf is not starved. Missing work spends
    /// nothing. The same budget survives acquisition retries. The
    /// [`Progress`] says whether the budget left attachments for a later
    /// call; a merged node left for its finer nodes is not counted.
    fn ensure_attached_limited<'a, T>(
        &'a mut self,
        attached: Collection<T>,
        signing_key: &'a SigningKey,
        budget: Budget,
    ) -> impl Future<Output = Result<(Self::Snapshot, Progress), CollectionRealizationError>> + Send + 'a
    where
        T: CollectionAttachment,
        Self: Store + AsyncBlobStoreAcquire + Send,
        Handle<T>: InlineEncoding,
    {
        self.ensure_attached_limited_with::<CanonicalAttachment<T>>(attached, signing_key, budget)
    }

    /// [`Self::ensure_attached_limited`] through an explicit mapping.
    /// Mapping runs synchronously within each poll, as with unbounded upkeep;
    /// callers offloading that CPU work use the same producer through
    /// [`super::prepare_attached_with`], join it, then publish on their writer.
    fn ensure_attached_limited_with<'a, M>(
        &'a mut self,
        attached: Collection<M::Target>,
        signing_key: &'a SigningKey,
        budget: Budget,
    ) -> impl Future<Output = Result<(Self::Snapshot, Progress), CollectionRealizationError>> + Send + 'a
    where
        M: AttachMapping,
        Self: Store + AsyncBlobStoreAcquire + Send,
        Handle<M::Target>: InlineEncoding,
    {
        async move {
            super::exact_derived::acquire_attached_lineage(self, attached).await?;
            let progress = super::exact_derived::attach_acquiring_with::<Self, M>(
                self,
                attached,
                signing_key,
                budget,
            )
            .await?;
            let snapshot = self.snapshot().map_err(|error| {
                CollectionRealizationError::storage("freeze post-attach snapshot", error)
            })?;
            Ok((snapshot, progress))
        }
    }

    /// Ensure one collection for the key: "derive what you wrote".
    ///
    /// A root acquires its admitted commits, whoever wrote them. A derived
    /// collection gets a leaf, `DERIVE(target, L(F), f(F))`, for every
    /// foundation `F` of its immediate source the key owns whose locator it
    /// has no leaf for yet, whoever signed an existing one; empty images are
    /// published too. Other owners' foundations are left to `maintain`,
    /// which derives those left without a usable leaf. Each publishing
    /// operation runs
    /// against one frozen control snapshot; when it names a missing image or
    /// descriptor, acquisition ends the operation and the retry starts from a
    /// fresh snapshot that sees everything that arrived, records and proofs
    /// included. No acquisition emits a durable WANT. Newly published
    /// equations are signed by `signing_key`; a target with nothing owed does
    /// not require that key to hold WRITE authority. The returned store
    /// snapshot observes everything published by this work and by any
    /// concurrent writer before that final observation.
    fn ensure<'a, T>(
        &'a mut self,
        target: Collection<T>,
        signing_key: &'a SigningKey,
    ) -> impl Future<Output = Result<Self::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        T: CollectionRealization,
        Self: Store + AsyncBlobStoreAcquire + Send,
        Handle<T>: InlineEncoding,
    {
        T::ensure(self, target, signing_key)
    }

    /// Ensure one derived collection for the key through one explicit
    /// mapping.
    fn ensure_with<'a, M>(
        &'a mut self,
        target: Collection<M::Target>,
        signing_key: &'a SigningKey,
    ) -> impl Future<Output = Result<Self::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        M: DeriveMapping,
        Self: Store + AsyncBlobStoreAcquire + Send,
        Handle<M::Target>: InlineEncoding,
    {
        async move {
            super::exact_derived::acquire_authority(self, target).await?;
            super::exact_derived::ensure_acquiring_with::<Self, M>(self, target, signing_key)
                .await?;
            self.snapshot().map_err(|error| {
                CollectionRealizationError::storage("freeze post-ensure snapshot", error)
            })
        }
    }

    /// Publish missing DERIVE leaves for this keyed author's own foundations.
    /// Requires WRITE on the target for new leaves. Never publishes a MERGE.
    fn ensure_derived_keyed<'a, T>(
        &'a mut self,
        target: Collection<T>,
        signer: &'a crate::signing::Signer,
    ) -> impl Future<Output = Result<Self::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        T: CollectionDerivation,
        Self: Store + AsyncBlobStoreAcquire + crate::repo::KeyedCommitStore + Send,
        Self::Snapshot: crate::repo::KeyedProofRead,
        Handle<T>: InlineEncoding,
    {
        self.ensure_derived_keyed_with::<CanonicalDerivation<T>>(target, signer)
    }

    /// Keyed leaf publication through one explicit mapping.
    fn ensure_derived_keyed_with<'a, M>(
        &'a mut self,
        target: Collection<M::Target>,
        signer: &'a crate::signing::Signer,
    ) -> impl Future<Output = Result<Self::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        M: DeriveMapping,
        Self: Store + AsyncBlobStoreAcquire + crate::repo::KeyedCommitStore + Send,
        Self::Snapshot: crate::repo::KeyedProofRead,
        Handle<M::Target>: InlineEncoding,
    {
        async move {
            let _ = super::exact_derived::derive_keyed_acquiring_with::<Self, M>(
                self, target, signer, None,
            )
            .await?;
            self.snapshot().map_err(|error| {
                CollectionRealizationError::storage("freeze post-ensure snapshot", error)
            })
        }
    }

    /// Backfill missing keyed DERIVE leaves within a single call's budget.
    ///
    /// An admitted writer maps its own inputs first, then other authors'
    /// resident inputs. A writer without target WRITE does no work. Unlike
    /// [`Self::maintain_limited_with`], this publishes no local MERGE records.
    /// Progress describes the leaf budget only, across all acquisition retries.
    fn backfill_derived_keyed_with<'a, M>(
        &'a mut self,
        target: Collection<M::Target>,
        signer: &'a crate::signing::Signer,
        budget: Budget,
    ) -> impl Future<Output = Result<(Self::Snapshot, Progress), CollectionRealizationError>> + Send + 'a
    where
        M: DeriveMapping,
        Self: Store + AsyncBlobStoreAcquire + crate::repo::KeyedCommitStore + Send,
        Self::Snapshot: crate::repo::KeyedProofRead,
        Handle<M::Target>: InlineEncoding,
    {
        async move {
            let progress = super::exact_derived::derive_keyed_acquiring_with::<Self, M>(
                self,
                target,
                signer,
                Some(budget),
            )
            .await?;
            let snapshot = self.snapshot().map_err(|error| {
                CollectionRealizationError::storage("freeze post-backfill snapshot", error)
            })?;
            Ok((snapshot, progress))
        }
    }

    /// Maintain one collection for the key.
    ///
    /// A root carries every frontier node whose bytes are here and read,
    /// whoever signed the foundations beneath it: a node inside another held
    /// node's support is absorbed, and every tier (`floor(log_8 |support|)`)
    /// holding eight held nodes is joined by one n-ary `MERGE`, until none
    /// does. A frontier node whose bytes are not here, or do not read, sits
    /// out and is not fetched; one that does not read is reported by a read
    /// that takes it, not here. A
    /// root's merges need no WRITE authority, only a store opened as the key
    /// (its host); signing with another key is
    /// [`CollectionRealizationError::HostMismatch`].
    ///
    /// A derived collection gets a leaf for every source foundation this
    /// host can derive that has no usable leaf: any believed leaf whose
    /// output is here and reads, or can be fetched, suffices, whoever signed
    /// it, and a leaf whose output no holder hands over does not count.
    /// Outputs that are not here, or do not read, are asked for after the
    /// rest of the work, each once, and only through a store that can reach
    /// other holders; a store that answers from its own blobs alone leaves
    /// such a foundation waiting for its output rather than deriving it
    /// again. A fetch that fails outright is reported after the work and is
    /// no reason to derive in its place, whatever the blob is to the call. A
    /// storage error, the carry's included, ends the call at once and is the
    /// error reported, ahead of any fetch; a carry that fails otherwise is
    /// reported after the fetches the rest needs. One call lets a
    /// bounded number of such fetches fail and starts foundations in an
    /// order of its own, so no foundation waits on the same others call
    /// after call. The key's own payloads are fetched; another owner's are
    /// used only when they are here. Then the collection carries its own
    /// lattice exactly as a root does, its leaf images joined by the
    /// mapping's join; it never reads its source's merges, and a foundation
    /// the mapping refused holds back neither the carry nor the fetches the
    /// rest is waiting for: it is reported after them.
    /// Deriving needs target WRITE authority, and a mapping pinned to a class
    /// of host derives nothing on another host; carrying needs neither, so
    /// such a key or host carries and reports nothing more. A derived
    /// collection stored in a root's encoding carries only through its
    /// mapping (`maintain_with`); this method refuses it. There is no
    /// caller-visible budget or tuning knob; every useful result is
    /// published independently. The live store may acquire exact
    /// dependencies while doing so. The supplied key signs each newly
    /// published `MERGE` or `DERIVE`.
    fn maintain<'a, T>(
        &'a mut self,
        target: Collection<T>,
        signing_key: &'a SigningKey,
    ) -> impl Future<Output = Result<Self::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        T: CollectionRealization,
        Self: Store + AsyncBlobStoreAcquire + Send,
        Handle<T>: InlineEncoding,
    {
        T::maintain(self, target, signing_key)
    }

    /// Maintain one derived collection for the key through one explicit
    /// mapping.
    fn maintain_with<'a, M>(
        &'a mut self,
        target: Collection<M::Target>,
        signing_key: &'a SigningKey,
    ) -> impl Future<Output = Result<Self::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        M: DeriveMapping,
        Self: Store + AsyncBlobStoreAcquire + Send,
        Handle<M::Target>: InlineEncoding,
    {
        async move {
            let (snapshot, _) = self
                .maintain_limited_with::<M>(target, signing_key, Budget::Full)
                .await?;
            Ok(snapshot)
        }
    }

    /// [`Self::maintain_with`] within a [`Budget`], one derived leaf a unit;
    /// a leaf's source bytes are its foundation's payload. Leaves derived in
    /// this call are carried into the target before it returns, so readers
    /// see them and a caller can interleave latency-sensitive work (serving
    /// live queries) with a long backfill. The [`Progress`] says whether the
    /// budget left leaves for a later call.
    fn maintain_limited_with<'a, M>(
        &'a mut self,
        target: Collection<M::Target>,
        signing_key: &'a SigningKey,
        budget: Budget,
    ) -> impl Future<Output = Result<(Self::Snapshot, Progress), CollectionRealizationError>> + Send + 'a
    where
        M: DeriveMapping,
        Self: Store + AsyncBlobStoreAcquire + Send,
        Handle<M::Target>: InlineEncoding,
    {
        async move {
            super::exact_derived::acquire_authority(self, target).await?;
            let progress = super::exact_derived::maintain_acquiring_with::<Self, M>(
                self,
                target,
                signing_key,
                budget,
            )
            .await?;
            let snapshot = self.snapshot().map_err(|error| {
                CollectionRealizationError::storage("freeze post-maintenance snapshot", error)
            })?;
            Ok((snapshot, progress))
        }
    }

    /// Derive the named source foundations again through `T`'s canonical
    /// mapping; see [`Self::rederive_with`].
    fn rederive<'a, T>(
        &'a mut self,
        target: Collection<T>,
        foundations: &Cover<T::Source>,
        signing_key: &'a SigningKey,
    ) -> impl Future<Output = Result<Self::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        T: CollectionDerivation,
        Self: Store + AsyncBlobStoreAcquire + Send,
        Handle<T>: InlineEncoding,
    {
        self.rederive_with::<CanonicalDerivation<T>>(target, foundations, signing_key)
    }

    /// Derive the named source foundations again and publish each result
    /// that no believed leaf already names as another leaf: the explicit
    /// supplement to a leaf known to be bad.
    ///
    /// Maintenance never replaces a leaf, and never derives a foundation that
    /// already has a usable one, whoever signed it. A leaf whose output is
    /// wrong therefore stays; this adds a second leaf beside it, and the
    /// derived collection's join holds both. A foundation whose result equals
    /// an output its leaves already name adds nothing. `foundations` must be
    /// a cover of the target's immediate source naming believed foundations
    /// of it; each payload that is not here is fetched, whoever owns it,
    /// because re-deriving it was asked for. The key must be one the target
    /// admits ([`CollectionRealizationError::UnauthorizedProducer`]), the host
    /// one that can compute the mapping, and anything the mapping cannot do
    /// with a named foundation is an error.
    fn rederive_with<'a, M>(
        &'a mut self,
        target: Collection<M::Target>,
        foundations: &Cover<M::Source>,
        signing_key: &'a SigningKey,
    ) -> impl Future<Output = Result<Self::Snapshot, CollectionRealizationError>> + Send + 'a
    where
        M: DeriveMapping,
        Self: Store + AsyncBlobStoreAcquire + Send,
        Handle<M::Target>: InlineEncoding,
    {
        let source = foundations.collection().handle();
        let members: BTreeSet<CollectionData> = foundations.data_members().collect();
        async move {
            super::exact_derived::acquire_authority(self, target).await?;
            super::exact_derived::rederive_acquiring_with::<Self, M>(
                self,
                target,
                source,
                &members,
                signing_key,
            )
            .await?;
            self.snapshot().map_err(|error| {
                CollectionRealizationError::storage("freeze post-re-derivation snapshot", error)
            })
        }
    }

    /// Publish one signed fragment into an already registered collection.
    ///
    /// This performs no capability or descriptor check. Local storage is a
    /// grow-only claim ledger; authority and descriptor validity are applied
    /// at untrusted read and synchronization boundaries. Fragment attachments,
    /// data, and metadata are stored before the signed record is inserted,
    /// without an implicit durability flush.
    fn commit(
        &mut self,
        collection: Collection<SimpleArchive>,
        signing_key: &SigningKey,
        fragment: Fragment,
    ) -> Result<
        CollectionCommit,
        CollectionCommitError<
            <Self as BlobStorePut>::PutError,
            <Self as CollectionStore>::InsertError,
        >,
    > {
        PreparedCollectionCommit::from_fragment(fragment)
            .stage_for(self, collection, signing_key)?
            .finalize()
    }
}

impl<S> CollectionStoreExt for S where S: BlobStorePut + CollectionStore {}

/// Failure to sign and store one keyed COMMIT fragment in a generic store.
#[derive(Debug)]
pub enum KeyedCommitWriteError<PutErr, InsertErr> {
    /// Storing the fragment's blobs, author key, or signature failed.
    Blob(PutErr),
    /// Signing the keyed COMMIT failed.
    Sign(crate::signing::SigningFailed),
    /// Inserting the keyed COMMIT record into the store failed.
    Insert(InsertErr),
}

impl<PutErr: fmt::Display, InsertErr: fmt::Display> fmt::Display
    for KeyedCommitWriteError<PutErr, InsertErr>
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blob(source) => write!(formatter, "failed to store keyed commit blob: {source}"),
            Self::Sign(source) => write!(formatter, "failed to sign keyed commit: {source}"),
            Self::Insert(source) => {
                write!(formatter, "failed to insert keyed commit record: {source}")
            }
        }
    }
}

impl<PutErr, InsertErr> Error for KeyedCommitWriteError<PutErr, InsertErr>
where
    PutErr: Error + 'static,
    InsertErr: Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Blob(source) => Some(source),
            Self::Sign(source) => Some(source),
            Self::Insert(source) => Some(source),
        }
    }
}

/// Publish one fragment as a keyed COMMIT through any store that holds blobs
/// and keyed commits (`Pile`, `Custody`, `MemoryStore`, `Peer`).
///
/// The fragment's attachments, data, metadata, author public-key blob, and
/// signature blob are stored before the keyed COMMIT record is inserted,
/// without an implicit durability flush.
pub trait KeyedCommitStoreExt: BlobStorePut + crate::repo::KeyedCommitStore + Sized {
    fn commit_keyed_fragment(
        &mut self,
        collection: Collection<SimpleArchive>,
        signer: &crate::signing::Signer,
        fragment: Fragment,
    ) -> Result<
        crate::collection::KeyedCommit,
        KeyedCommitWriteError<
            <Self as BlobStorePut>::PutError,
            <Self as crate::repo::KeyedCommitStore>::KeyedCommitInsertError,
        >,
    > {
        PreparedCollectionCommit::from_fragment(fragment).commit_keyed(self, collection, signer)
    }
}

impl<S> KeyedCommitStoreExt for S where S: BlobStorePut + crate::repo::KeyedCommitStore {}

#[cfg(test)]
mod locator_cover_tests {
    use super::*;

    fn source(byte: u8) -> Collection<SimpleArchive> {
        Collection::from_handle(CollectionHandle::new([byte; 32]))
    }

    fn member(byte: u8) -> Inline<Handle<SimpleArchive>> {
        Inline::new([byte; 32])
    }

    #[test]
    fn locator_algebra_keeps_partial_handle_knowledge_and_exact_source_domain() {
        let a = source(1);
        let b = source(2);
        let a_known = a.cover([member(10), member(11)]).locators();
        let a_unknown = a.locator_cover([
            SourceLocator::of(member(11).raw),
            SourceLocator::of(member(12).raw),
        ]);

        let union = a_known.union(&a_unknown).unwrap();
        assert_eq!(union.len(), 3);
        assert!(union.contains(SourceLocator::of(member(12).raw)));
        assert_eq!(
            union.known_cover(a).unwrap().members().collect::<Vec<_>>(),
            vec![member(10), member(11)],
            "an unresolved member remains in locator membership only",
        );

        let removed = a.locator_cover([SourceLocator::of(member(10).raw)]);
        let difference = union.difference(&removed).unwrap();
        assert_eq!(difference.len(), 2);
        assert_eq!(
            difference
                .known_cover(a)
                .unwrap()
                .members()
                .collect::<Vec<_>>(),
            vec![member(11)],
        );

        let right_known = a.cover([member(11), member(12)]).locators();
        let intersection = union.intersection(&right_known).unwrap();
        assert_eq!(intersection.len(), 2);
        assert_eq!(
            intersection
                .known_cover(a)
                .unwrap()
                .members()
                .collect::<Vec<_>>(),
            vec![member(11), member(12)],
            "known handles from either operand survive",
        );

        let same_bytes_other_domain = b.locator_cover([SourceLocator::of(member(11).raw)]);
        assert!(matches!(
            union.difference(&same_bytes_other_domain),
            Err(CoverAlgebraError::DifferentCollection { .. })
        ));
    }
}

#[cfg(test)]
mod grant_tests {
    use super::*;
    use crate::blob::IntoBlob;
    use crate::capability::policy::resource_policy;
    use crate::capability::{capability_action, capability_delegate_action};
    use crate::collection::records::KIND_COLLECTION_DESCRIPTOR;
    use crate::collection::{ACTION_READ, ACTION_WRITE};
    use crate::metadata;
    use crate::prelude::entity;
    use crate::repo::memoryrepo::MemoryRepo;

    #[test]
    fn compound_grants_require_a_root_for_every_invocation_and_delegation_action() {
        let read_root = SigningKey::from_bytes(&[71; 32]);
        let write_root = SigningKey::from_bytes(&[72; 32]);
        let recipient = SigningKey::from_bytes(&[73; 32]).verifying_key();
        let mut store = MemoryRepo::default();
        let collection = store
            .collection(
                "split action roots",
                CollectionPolicy::new(
                    AdmissionPolicy::direct(read_root.verifying_key()),
                    AdmissionPolicy::direct(write_root.verifying_key()),
                ),
            )
            .unwrap();
        for definition in [
            entity! { capability_action*: [ACTION_READ, ACTION_WRITE] },
            entity! {
                capability_action: ACTION_READ,
                capability_delegate_action: ACTION_WRITE,
            },
            entity! { capability_delegate_action*: [ACTION_READ, ACTION_WRITE] },
        ] {
            let capability = store
                .put::<SimpleArchive, _>(definition.facts().clone())
                .unwrap();
            for root in [&read_root, &write_root] {
                assert!(matches!(
                    grant_collection_capability(
                        &mut store,
                        collection.handle(),
                        capability,
                        root,
                        recipient,
                    ),
                    Err(CollectionGrantError::RootNotAuthorized { .. })
                ));
            }
        }
        assert_eq!(store.snapshot().unwrap().proofs().unwrap().count(), 0);
    }

    #[test]
    fn an_unknown_action_or_empty_definition_cannot_borrow_a_known_action_root() {
        let root = SigningKey::from_bytes(&[74; 32]);
        let recipient = SigningKey::from_bytes(&[75; 32]).verifying_key();
        let mut store = MemoryRepo::default();
        let collection = store
            .collection(
                "unknown grant actions",
                CollectionPolicy::new(
                    AdmissionPolicy::direct(root.verifying_key()),
                    AdmissionPolicy::direct(root.verifying_key()),
                ),
            )
            .unwrap();
        let unknown = crate::id::genid().id;
        for definition in [
            entity! { capability_action*: [ACTION_READ, unknown] },
            entity! {
                capability_action: ACTION_READ,
                capability_delegate_action: unknown,
            },
            Fragment::empty(),
        ] {
            let capability = store
                .put::<SimpleArchive, _>(definition.facts().clone())
                .unwrap();
            assert!(matches!(
                grant_collection_capability(
                    &mut store,
                    collection.handle(),
                    capability,
                    &root,
                    recipient,
                ),
                Err(CollectionGrantError::RootNotAuthorized { .. })
            ));
        }
        assert_eq!(store.snapshot().unwrap().proofs().unwrap().count(), 0);
    }

    #[test]
    fn compound_grants_preserve_independent_quorum_shares() {
        let first = SigningKey::from_bytes(&[76; 32]);
        let second = SigningKey::from_bytes(&[77; 32]);
        let recipient = SigningKey::from_bytes(&[78; 32]).verifying_key();
        let mut store = MemoryRepo::default();
        let quorum =
            AdmissionPolicy::quorum([first.verifying_key(), second.verifying_key()], 2, None)
                .unwrap();
        let collection = store
            .collection(
                "compound quorum shares",
                CollectionPolicy::new(quorum.clone(), quorum),
            )
            .unwrap();
        let capability = store
            .put::<SimpleArchive, _>(
                entity! {
                    capability_action*: [ACTION_READ, ACTION_WRITE],
                    capability_delegate_action: ACTION_READ,
                }
                .facts()
                .clone(),
            )
            .unwrap();
        let first_proof = grant_collection_capability(
            &mut store,
            collection.handle(),
            capability,
            &first,
            recipient,
        )
        .unwrap();
        let one_share = store.snapshot().unwrap();
        assert!(!collection
            .reader_is_admitted(&one_share, recipient)
            .unwrap());
        assert!(!collection
            .writer_is_admitted(&one_share, recipient)
            .unwrap());
        grant_collection_capability(
            &mut store,
            collection.handle(),
            capability,
            &second,
            recipient,
        )
        .unwrap();
        let repeated = grant_collection_capability(
            &mut store,
            collection.handle(),
            capability,
            &first,
            recipient,
        )
        .unwrap();
        assert_eq!(repeated, first_proof);
        let both_shares = store.snapshot().unwrap();
        assert_eq!(both_shares.proofs().unwrap().count(), 2);
        assert!(collection
            .reader_is_admitted(&both_shares, recipient)
            .unwrap());
        assert!(collection
            .writer_is_admitted(&both_shares, recipient)
            .unwrap());
    }

    #[test]
    fn delegate_only_read_grant_can_confer_read_without_invoking_it() {
        let root = SigningKey::from_bytes(&[79; 32]);
        let delegate = SigningKey::from_bytes(&[80; 32]);
        let reader = SigningKey::from_bytes(&[81; 32]).verifying_key();
        let mut store = MemoryRepo::default();
        let collection = store
            .collection(
                "delegate without invocation",
                CollectionPolicy::new(
                    AdmissionPolicy::direct(root.verifying_key()),
                    AdmissionPolicy::direct(root.verifying_key()),
                ),
            )
            .unwrap();
        let capability = store
            .put::<SimpleArchive, _>(
                entity! { capability_delegate_action: ACTION_READ }
                    .facts()
                    .clone(),
            )
            .unwrap();
        let proof = grant_collection_capability(
            &mut store,
            collection.handle(),
            capability,
            &root,
            delegate.verifying_key(),
        )
        .unwrap();
        let child = proof
            .delegate(&delegate, read_capability(), reader)
            .unwrap();
        store.insert_proof(child).unwrap();
        let snapshot = store.snapshot().unwrap();
        assert!(!collection
            .reader_is_admitted(&snapshot, delegate.verifying_key())
            .unwrap());
        assert!(!collection
            .writer_is_admitted(&snapshot, delegate.verifying_key())
            .unwrap());
        assert!(collection.reader_is_admitted(&snapshot, reader).unwrap());
        assert!(!collection.writer_is_admitted(&snapshot, reader).unwrap());
    }

    #[test]
    fn a_grant_through_an_absent_definition_is_undefined_until_it_lands() {
        let root = SigningKey::from_bytes(&[85; 32]);
        let subject = SigningKey::from_bytes(&[86; 32]).verifying_key();
        let stranger = SigningKey::from_bytes(&[87; 32]).verifying_key();
        let collection = Inline::new([88; 32]);
        let policy = AdmissionPolicy::direct(root.verifying_key());
        let definition = entity! { capability_action*: [ACTION_READ, ACTION_WRITE] };
        let capability =
            IntoBlob::<SimpleArchive>::to_blob(definition.facts().clone()).get_handle();
        let proofs = [CapabilityProof::new(
            CapabilityResource::from(collection),
            &root,
            capability,
            subject,
        )];
        let mut store = MemoryRepo::default();
        let absent = store.snapshot().unwrap();
        store
            .put::<SimpleArchive, _>(definition.facts().clone())
            .unwrap();
        let landed = store.snapshot().unwrap();
        // A proof that never names the subject cannot admit it however much
        // of it becomes readable, so only its named subject is Undefined.
        for (reader, subject, expected) in [
            (&absent, subject, QuorumOutcome::Undefined(vec![capability])),
            (&absent, stranger, QuorumOutcome::Unmet),
            (&landed, subject, QuorumOutcome::Met),
        ] {
            assert_eq!(
                collection_reader_is_admitted_by_policy(
                    reader, collection, &policy, subject, &proofs,
                ),
                expected
            );
            assert_eq!(
                collection_writer_is_admitted_by_policy(
                    reader, collection, &policy, subject, &proofs,
                ),
                expected
            );
        }
    }

    #[test]
    fn an_absent_policy_definition_is_undefined_until_it_lands() {
        let root = SigningKey::from_bytes(&[89; 32]);
        let other = SigningKey::from_bytes(&[90; 32]).verifying_key();
        let subject = SigningKey::from_bytes(&[91; 32]).verifying_key();
        let stranger = SigningKey::from_bytes(&[92; 32]).verifying_key();
        let collection = Inline::new([93; 32]);
        let definition = entity! { capability_action*: [ACTION_READ, ACTION_WRITE] };
        let capability =
            IntoBlob::<SimpleArchive>::to_blob(definition.facts().clone()).get_handle();
        // Both alternatives and the proof name one absent definition, which
        // is named once.
        let descriptor = entity! {
            metadata::tag: KIND_COLLECTION_DESCRIPTOR,
            resource_policy*: AdmissionPolicy::direct(root.verifying_key()).binding(capability)
                + AdmissionPolicy::direct(other).binding(capability),
        };
        let proofs = [CapabilityProof::new(
            CapabilityResource::from(collection),
            &root,
            capability,
            subject,
        )];
        let mut store = MemoryRepo::default();
        let absent = store.snapshot().unwrap();
        store
            .put::<SimpleArchive, _>(definition.facts().clone())
            .unwrap();
        let landed = store.snapshot().unwrap();
        // Until the policy is readable, nobody's answer is final.
        for (reader, subject, expected) in [
            (&absent, subject, QuorumOutcome::Undefined(vec![capability])),
            (
                &absent,
                stranger,
                QuorumOutcome::Undefined(vec![capability]),
            ),
            (&landed, subject, QuorumOutcome::Met),
            (&landed, stranger, QuorumOutcome::Unmet),
        ] {
            for action in [ACTION_READ, ACTION_WRITE] {
                assert_eq!(
                    collection_action_is_admitted_by_descriptor(
                        reader,
                        collection,
                        descriptor.facts(),
                        None,
                        action,
                        subject,
                        &proofs,
                    ),
                    expected
                );
            }
        }
    }

    #[test]
    fn alternatives_stopped_at_one_definition_name_it_once() {
        let root = SigningKey::from_bytes(&[94; 32]);
        let other = SigningKey::from_bytes(&[95; 32]).verifying_key();
        let subject = SigningKey::from_bytes(&[96; 32]).verifying_key();
        let collection = Inline::new([97; 32]);
        let custom = Inline::new([98; 32]);
        let mut store = MemoryRepo::default();
        let read = store
            .put::<SimpleArchive, _>(entity! { capability_action: ACTION_READ }.facts().clone())
            .unwrap();
        assert_eq!(read, read_capability());
        // Two resident READ alternatives share a root, so the one proof walks
        // to the same absent definition under each of them.
        let descriptor = entity! {
            metadata::tag: KIND_COLLECTION_DESCRIPTOR,
            resource_policy*: AdmissionPolicy::direct(root.verifying_key()).binding(read)
                + AdmissionPolicy::quorum([root.verifying_key(), other], 1, None)
                    .unwrap()
                    .binding(read),
        };
        let proofs = [CapabilityProof::new(
            CapabilityResource::from(collection),
            &root,
            custom,
            subject,
        )];
        assert_eq!(
            collection_action_is_admitted_by_descriptor(
                &store.snapshot().unwrap(),
                collection,
                descriptor.facts(),
                None,
                ACTION_READ,
                subject,
                &proofs,
            ),
            QuorumOutcome::Undefined(vec![custom])
        );
    }

    #[test]
    fn open_actions_can_accompany_a_restricted_grant_but_cannot_authorize_it() {
        let root = SigningKey::from_bytes(&[82; 32]);
        let outsider = SigningKey::from_bytes(&[83; 32]);
        let recipient = SigningKey::from_bytes(&[84; 32]).verifying_key();
        let mut store = MemoryRepo::default();
        let collection = store
            .collection(
                "public reads private writes",
                CollectionPolicy::new(
                    AdmissionPolicy::Open,
                    AdmissionPolicy::direct(root.verifying_key()),
                ),
            )
            .unwrap();
        let capability = store
            .put::<SimpleArchive, _>(
                entity! {
                    capability_action*: [ACTION_READ, ACTION_WRITE],
                    capability_delegate_action: ACTION_READ,
                }
                .facts()
                .clone(),
            )
            .unwrap();
        assert!(matches!(
            grant_collection_capability(
                &mut store,
                collection.handle(),
                capability,
                &outsider,
                recipient,
            ),
            Err(CollectionGrantError::RootNotAuthorized { .. })
        ));
        grant_collection_capability(
            &mut store,
            collection.handle(),
            capability,
            &root,
            recipient,
        )
        .unwrap();
        let snapshot = store.snapshot().unwrap();
        assert!(collection.reader_is_admitted(&snapshot, recipient).unwrap());
        assert!(collection.writer_is_admitted(&snapshot, recipient).unwrap());
        assert!(matches!(
            grant_collection_read(&mut store, collection.handle(), &root, recipient),
            Err(CollectionGrantError::OpenPolicy { .. })
        ));
        let open = store
            .collection(
                "both actions open",
                CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open),
            )
            .unwrap();
        assert!(matches!(
            grant_collection_capability(&mut store, open.handle(), capability, &root, recipient),
            Err(CollectionGrantError::OpenPolicy { .. })
        ));
        assert_eq!(store.snapshot().unwrap().proofs().unwrap().count(), 1);
    }
}

pub(super) async fn maintain_attached_limited_with_memo<S, M>(
    store: &mut S,
    attached: Collection<M::Target>,
    signing_key: &SigningKey,
    limit: Budget,
    oversized: &super::maintenance::OversizedAttachments,
) -> Result<(S::Snapshot, Progress), CollectionRealizationError>
where
    S: Store + AsyncBlobStoreAcquire + Send,
    M: AttachMapping,
    Handle<M::Target>: InlineEncoding,
{
    super::exact_derived::acquire_attached_lineage(store, attached).await?;
    let snapshot = store
        .snapshot()
        .map_err(|error| CollectionRealizationError::storage("observe attached parent", error))?;
    let (parent, _, _) = super::maintenance::attached_lineage(&snapshot, attached)?;
    drop(snapshot);
    realize_root(store, parent, signing_key, true).await?;
    let progress = super::exact_derived::attach_acquiring_with_memo::<S, M>(
        store,
        attached,
        signing_key,
        limit,
        Some(oversized),
    )
    .await?;
    let snapshot = store
        .snapshot()
        .map_err(|error| CollectionRealizationError::storage("freeze post-attach snapshot", error))?;
    Ok((snapshot, progress))
}

pub(super) async fn maintain_attached_keyed_limited_with_memo<S, M>(
    store: &mut S,
    attached: Collection<M::Target>,
    signer: &crate::signing::Signer,
    budget: Budget,
    oversized: &super::maintenance::OversizedAttachments,
) -> Result<(S::Snapshot, Progress), CollectionRealizationError>
where
    S: Store
        + AsyncBlobStoreAcquire
        + crate::repo::KeyedAttachStore
        + crate::repo::KeyedMergeStore
        + Send,
    M: AttachMapping,
    Handle<M::Target>: InlineEncoding,
{
    super::maintenance::refuse_unbelieved_keyed_signer(store, signer)?;
    super::exact_derived::acquire_attached_lineage(store, attached).await?;
    let snapshot = store
        .snapshot()
        .map_err(|error| CollectionRealizationError::storage("observe attached parent", error))?;
    let (parent, _, _) = super::maintenance::attached_lineage(&snapshot, attached)?;
    drop(snapshot);
    realize_root_keyed(store, parent, signer).await?;
    let progress = super::exact_derived::attach_keyed_acquiring_with_memo::<S, M>(
        store,
        attached,
        signer,
        budget,
        Some(oversized),
    )
    .await?;
    let snapshot = store
        .snapshot()
        .map_err(|error| CollectionRealizationError::storage("freeze post-attach snapshot", error))?;
    Ok((snapshot, progress))
}
