//! Canonical TribleSet set union over
//! [`SimpleArchive`](crate::blob::encodings::simplearchive::SimpleArchive)
//! elements.
//!
//! This is the first concrete production collection encoding. A collection
//! pairs a UTF-8 name and immutable collection policy with the existing
//! `SimpleArchive` representation. Every element is an exact, canonical EAV-ordered stream of
//! 64-byte tribles. Its join is ordinary set union, so canonical output bytes
//! and their Blake3 identity are associative, commutative, and idempotent.
//!
//! Joins and publication operate directly on the canonical byte streams. They
//! deliberately do not construct [`crate::trible::TribleSet`] or PATCH indexes;
//! query-time decoding keeps its independently optimized path. The explicit
//! [`validate_merge`](crate::collection::simplearchive_union::validate_merge)
//! helper is for producer checks, network ingress, and offline audits. Warm
//! collection resolution trusts stored equations and never invokes it.

#[cfg(test)]
use super::policy::CollectionPolicy;
use super::records::RecordDecodeError;
use std::error::Error;
use std::fmt;
use std::io;

use anybytes::area::{ByteArea, Section};
use anybytes::Bytes;
use anybytes::View;
use ed25519_dalek::SigningKey;

use crate::blob::encodings::simplearchive::{CanonicalTribles, SimpleArchive, UnarchiveError};
use crate::blob::encodings::UnknownBlob;
use crate::blob::Blob;
use crate::id::Id;
#[cfg(test)]
use crate::id_hex;
use crate::inline::encodings::hash::Handle;
#[cfg(test)]
use crate::inline::encodings::hash::{Blake3, Hash};
use crate::inline::Inline;
use crate::metadata::MetaDescribe;
use crate::repo::{BlobStorePut, SnapshotSource};
use crate::trible::{Fragment, Trible, TRIBLE_LEN};

use super::descriptor as descriptor_facts;
use super::{
    Collection, CollectionCommit, CollectionCommitError, CollectionData, CollectionEncoding,
    CollectionHandle, CollectionMerge, CollectionOperationError, CollectionRecord, CollectionStore,
};

mod view;
pub use view::FactViewError;

impl CollectionEncoding for SimpleArchive {
    fn validate_member<R>(
        _descriptor: &Fragment,
        member: &Blob<Self>,
        _reader: &R,
    ) -> Result<(), CollectionOperationError>
    where
        R: crate::repo::BlobStoreGet + crate::repo::BlobStoreMeta,
    {
        validate_element(member)
            .map_err(|source| CollectionOperationError::Fatal(source.to_string()))
    }

    fn join_members<R>(
        _descriptor: &Fragment,
        low: &Blob<Self>,
        high: &Blob<Self>,
        _reader: &R,
    ) -> Result<Blob<Self>, CollectionOperationError>
    where
        R: crate::repo::BlobStoreGet + crate::repo::BlobStoreMeta,
    {
        join(low, high).map_err(|source| CollectionOperationError::Fatal(source.to_string()))
    }

    fn join_many<R>(
        _descriptor: &Fragment,
        members: &[Blob<Self>],
        _reader: &R,
    ) -> Result<Blob<Self>, CollectionOperationError>
    where
        R: crate::repo::BlobStoreGet + crate::repo::BlobStoreMeta,
    {
        join_all(members).map_err(|source| CollectionOperationError::Fatal(source.to_string()))
    }
}

/// Failure to compute a canonical `SimpleArchive` union.
#[derive(Debug)]
pub enum SimpleArchiveJoinError {
    /// An input is not a canonical archive.
    InvalidElement(UnarchiveError),
    /// Temporary output storage could not be allocated or frozen.
    Storage(io::Error),
}

impl fmt::Display for SimpleArchiveJoinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidElement(source) => write!(f, "invalid SimpleArchive input: {source}"),
            Self::Storage(source) => write!(f, "SimpleArchive union output storage: {source}"),
        }
    }
}

impl Error for SimpleArchiveJoinError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidElement(source) => Some(source),
            Self::Storage(source) => Some(source),
        }
    }
}

impl From<UnarchiveError> for SimpleArchiveJoinError {
    fn from(source: UnarchiveError) -> Self {
        Self::InvalidElement(source)
    }
}

impl From<io::Error> for SimpleArchiveJoinError {
    fn from(source: io::Error) -> Self {
        Self::Storage(source)
    }
}

/// The collection endpoint involved in a validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ElementRole {
    /// Data introduced by a signed commit.
    CommitData,
    /// Merge input at this zero-based index in the claim's canonical order.
    MergeInput(usize),
    /// Claimed merge output.
    MergeResult,
}

impl fmt::Display for ElementRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CommitData => write!(f, "commit data"),
            Self::MergeInput(index) => write!(f, "merge input {index}"),
            Self::MergeResult => write!(f, "merge result"),
        }
    }
}

/// Failure to validate a commit or merge against this concrete collection kind.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SimpleArchiveUnionValidationError {
    /// The descriptor does not carry a field this check needs.
    Malformed(RecordDecodeError),
    /// The descriptor names another blob representation.
    WrongRepresentation { expected: Id, actual: Id },
    /// The record belongs to another collection descriptor.
    WrongCollection {
        expected: CollectionHandle,
        actual: CollectionHandle,
    },
    /// The supplied blob's trusted cached identity differs from the record.
    EndpointMismatch {
        role: ElementRole,
        expected: CollectionData,
        actual: CollectionData,
    },
    /// An endpoint is not a canonical `SimpleArchive` element.
    InvalidElement {
        role: ElementRole,
        source: UnarchiveError,
    },
    /// The claimed result is not the exact canonical union of the eight inputs.
    WrongMergeResult,
}

impl fmt::Display for SimpleArchiveUnionValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(error) => write!(f, "malformed collection descriptor: {error}"),
            Self::WrongRepresentation { expected, actual } => write!(
                f,
                "collection representation {actual:X} does not match SimpleArchive {expected:X}"
            ),
            Self::WrongCollection { expected, actual } => write!(
                f,
                "record collection {} does not match descriptor {}",
                hex::encode_upper(actual.raw),
                hex::encode_upper(expected.raw),
            ),
            Self::EndpointMismatch {
                role,
                expected,
                actual,
            } => write!(
                f,
                "{role} handle {} does not match claimed {}",
                hex::encode_upper(actual.raw),
                hex::encode_upper(expected.raw),
            ),
            Self::InvalidElement { role, source } => {
                write!(f, "{role} is not a canonical SimpleArchive: {source}")
            }
            Self::WrongMergeResult => {
                write!(f, "merge result is not the exact canonical input union")
            }
        }
    }
}

impl Error for SimpleArchiveUnionValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidElement { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// A canonical `SimpleArchive` batch prepared for publication.
///
/// Preparation consumes one [`Fragment`] exactly once, retaining its canonical
/// data, metadata, and embedded blobs. It touches no store and needs no signing
/// key. Call [`Self::stage_for`] with an already typed collection to write every
/// dependency and sign the resulting commit over the handles the store itself
/// returned. For keyed publication, use [`Self::commit_keyed`] and retain the
/// batch across retries. Dropping a prepared value has no storage effect.
#[derive(Clone, Debug)]
#[must_use = "publish with commit_keyed or stage_for followed by finalize"]
pub struct PreparedCollectionCommit {
    embedded: Vec<Blob<UnknownBlob>>,
    data: Blob<SimpleArchive>,
    metadata: Blob<SimpleArchive>,
    signed: Option<Box<(super::KeyedCommit, Blob<crate::signing::SigningSignature>)>>,
}

impl PreparedCollectionCommit {
    /// Prepare one self-contained fact fragment entirely in memory.
    ///
    /// Facts become collection data and metafacts become commit metadata. The
    /// fragment's shared blob store may back handles in either set; those
    /// attachments are retained in canonical handle order for staging. Fragment
    /// exports are not serialized.
    pub fn from_fragment(fragment: Fragment) -> Self {
        let (_, facts, metafacts, mut blobs) = fragment.into_parts();

        let mut embedded: Vec<Blob<UnknownBlob>> = blobs
            .snapshot()
            .expect("MemoryBlobStore::snapshot is infallible")
            .into_iter()
            .map(|(_, blob)| blob)
            .collect();
        embedded.sort_unstable_by_key(|blob| blob.get_handle().raw);

        Self {
            embedded,
            signed: None,
            data: crate::blob::IntoBlob::to_blob(facts),
            metadata: crate::blob::IntoBlob::to_blob(metafacts),
        }
    }

    /// Stage every dependency against an already typed collection and sign the
    /// withheld commit.
    ///
    /// The exact store-call order is embedded fragment blobs (in handle order),
    /// data, and metadata. Every handle the signed commit names is returned by
    /// one of those writes, so its complete dependency closure is present before
    /// publication. The descriptor and its attachment closure must already be
    /// resident; this operation never registers or rewrites them.
    ///
    /// On success the returned value retains the same mutable store borrow, so
    /// a caller may append unsigned `MERGE` or `DERIVE` artifacts through
    /// [`StagedCollectionCommit::store_mut`] before consuming the value with
    /// [`StagedCollectionCommit::finalize`].
    pub fn stage_for<'store, S>(
        self,
        store: &'store mut S,
        collection: Collection<SimpleArchive>,
        signing_key: &SigningKey,
    ) -> Result<StagedCollectionCommit<'store, S>, CollectionCommitError<S::PutError, S::InsertError>>
    where
        S: BlobStorePut + CollectionStore,
    {
        let (data, metadata) = self
            .store_dependencies(store)
            .map_err(CollectionCommitError::DependencyPut)?;
        let commit = CollectionCommit::sign(signing_key, collection.handle(), data, metadata);
        Ok(StagedCollectionCommit { store, commit })
    }

    /// Publish this batch with a hedged signature. Retrying the same batch
    /// with the same signer and destination reuses the exact signed record,
    /// even if insertion succeeded but its acknowledgement was lost.
    pub fn commit_keyed<S: BlobStorePut + crate::repo::KeyedCommitStore>(
        &mut self,
        store: &mut S,
        collection: Collection<SimpleArchive>,
        signer: &crate::signing::Signer,
    ) -> Result<
        super::KeyedCommit,
        super::KeyedCommitWriteError<S::PutError, S::KeyedCommitInsertError>,
    > {
        use super::KeyedCommitWriteError as WriteError;
        use crate::signing::{SigningPublicKey, SigningSignature};

        let (data, metadata) = self.store_dependencies(store).map_err(WriteError::Blob)?;
        let key = signer.public_key();
        let same = self.signed.as_deref().is_some_and(|(claim, _)| {
            claim.collection() == collection.handle()
                && claim.public_key() == key.get_handle()
                && claim.data() == data
                && claim.metadata() == metadata
        });
        if !same {
            let (claim, _, signature) =
                super::KeyedCommit::sign(signer, collection.handle(), data, metadata)
                    .map_err(WriteError::Sign)?;
            self.signed = Some(Box::new((claim, signature)));
        }
        let (claim, signature) = self.signed.as_deref().expect("signed above");
        store
            .put::<SigningPublicKey, _>(key)
            .map_err(WriteError::Blob)?;
        store
            .put::<SigningSignature, _>(signature.clone())
            .map_err(WriteError::Blob)?;
        store
            .insert_keyed_commit(claim)
            .map_err(WriteError::Insert)?;
        Ok(*claim)
    }

    pub(crate) fn store_dependencies<S: BlobStorePut>(
        &self,
        store: &mut S,
    ) -> Result<(CollectionData, Inline<Handle<SimpleArchive>>), S::PutError> {
        for blob in &self.embedded {
            store.put::<UnknownBlob, _>(blob.clone())?;
        }
        let data_handle = store.put::<SimpleArchive, _>(self.data.clone())?;
        let metadata_handle = store.put::<SimpleArchive, _>(self.metadata.clone())?;
        Ok((
            Handle::<SimpleArchive>::to_hash(data_handle),
            metadata_handle,
        ))
    }
}

/// A canonical commit whose complete dependency set has been written first.
///
/// This type holds the exact store borrow used for staging, so reproducible
/// unsigned equations and their artifacts can be appended before the source
/// membership root becomes visible. Only consuming
/// [`finalize`](Self::finalize) appends the signed `COMMIT` record. Drop is
/// deliberately inert and never auto-finalizes.
#[must_use = "dropping a staged collection commit leaves its dependencies inert; call finalize to publish it"]
pub struct StagedCollectionCommit<'store, S>
where
    S: BlobStorePut + CollectionStore,
{
    store: &'store mut S,
    commit: CollectionCommit,
}

impl<'store, S> StagedCollectionCommit<'store, S>
where
    S: BlobStorePut + CollectionStore,
{
    /// Inspect the exact commit that remains withheld from the store.
    pub fn commit(&self) -> &CollectionCommit {
        &self.commit
    }

    /// Borrow the staged publication's destination for intervening artifacts.
    ///
    /// Writes performed here occur after the dependency writes and before the
    /// final commit append. The caller remains responsible for validity and
    /// dependency ordering.
    pub fn store_mut(&mut self) -> &mut S {
        self.store
    }

    /// Append the canonical signed commit last.
    ///
    /// This is the sole visibility boundary. If the insert fails,
    /// backend-specific recovery may be required before deterministic replay.
    /// Durability remains an explicit caller-selected store operation.
    pub fn finalize(
        self,
    ) -> Result<CollectionCommit, CollectionCommitError<S::PutError, S::InsertError>> {
        let Self { store, commit } = self;
        store
            .insert(CollectionRecord::Commit(commit))
            .map_err(CollectionCommitError::RecordInsert)?;
        Ok(commit)
    }
}

/// Describe this collection kind as a named root under one authority.
///
/// This is the one home for what a `SimpleArchive` set-union collection *is*:
/// the encoding description names both its canonical bytes and intra-encoding
/// join. Everything else about a particular collection -- which one it is --
/// is the name and authority passed in.
/// Authority is mandatory and participates directly in descriptor identity.
///
/// It returns the facts, not a handle. Getting a handle means putting the
/// blob, and `put` gives you the handle back, so a stored descriptor is a
/// side effect of naming one rather than a second thing to remember. Hashing
/// a descriptor you never stored would leave a phantom collection: records
/// that reference it, and nothing that can decode what they reference.
#[cfg(test)]
pub(crate) fn descriptor(name: &str, policy: CollectionPolicy) -> Fragment {
    super::descriptor::naming::<SimpleArchive>(name, policy)
}

/// Validate one canonical `SimpleArchive` collection element without decoding
/// it into query indexes.
pub fn validate_element(blob: &Blob<SimpleArchive>) -> Result<(), UnarchiveError> {
    canonical_rows(blob).map(|_| ())
}

/// Compute the exact canonical union of two `SimpleArchive` elements.
///
/// Both inputs are validated before an identity fast path or output allocation
/// is taken. Equal and empty inputs reuse their immutable bytes but recompute
/// the returned handle; every other case performs one lexicographic two-pointer
/// merge and emits shared rows once into temporary mmap-backed storage. The
/// result owns the frozen used prefix without copying it into a heap buffer.
pub fn join(
    left: &Blob<SimpleArchive>,
    right: &Blob<SimpleArchive>,
) -> Result<Blob<SimpleArchive>, SimpleArchiveJoinError> {
    let left_rows = canonical_rows(left)?;
    let right_rows = canonical_rows(right)?;
    join_canonical_rows(left, right, left_rows.as_tribles(), right_rows.as_tribles())
}

/// Compute the exact canonical union of one or more `SimpleArchive` elements:
/// the k-way join an n-ary MERGE states.
///
/// Every input is validated first. One lexicographic k-way merge then emits
/// each distinct row once, so the result is the same canonical archive a
/// fold of [`join`] would produce, without its intermediate archives. Output
/// rows are written into temporary mmap-backed storage, not a heap buffer.
pub fn join_all(
    members: &[Blob<SimpleArchive>],
) -> Result<Blob<SimpleArchive>, SimpleArchiveJoinError> {
    let canonical = members
        .iter()
        .map(canonical_rows)
        .collect::<Result<Vec<_>, _>>()?;
    let rows: Vec<&[Trible]> = canonical.iter().map(|rows| rows.as_tribles()).collect();
    let nonempty: Vec<usize> = (0..members.len())
        .filter(|&index| !rows[index].is_empty())
        .collect();
    match nonempty[..] {
        [] => {
            return Ok(members.first().map_or_else(
                || Blob::new(Bytes::from(Vec::<u8>::new())),
                |member| Blob::new(member.bytes.clone()),
            ))
        }
        [only] => return Ok(Blob::new(members[only].bytes.clone())),
        _ => {}
    }
    let mut cursors = vec![0usize; rows.len()];
    let total = union_row_capacity(rows.iter().map(|rows| rows.len()))?;
    let mut area = ByteArea::new()?;
    let mut sections = area.sections();
    let mut out = sections.reserve::<Trible>(total)?;
    let mut used = 0;
    loop {
        let mut least: Option<&Trible> = None;
        for (index, rows) in rows.iter().enumerate() {
            if let Some(row) = rows.get(cursors[index]) {
                if least.is_none_or(|least| row < least) {
                    least = Some(row);
                }
            }
        }
        let Some(least) = least.copied() else {
            break;
        };
        for (index, rows) in rows.iter().enumerate() {
            if rows.get(cursors[index]) == Some(&least) {
                cursors[index] += 1;
            }
        }
        out.write(used, &least);
        used += 1;
    }
    freeze_union_rows(out, used)
}

/// Validate a discovered commit as one canonical root of this collection.
///
/// This binds the concrete descriptor, record collection, endpoint identity,
/// and element bytes in one check. The record's strict self-signature and the
/// caller's authorization policy remain separate admission prerequisites.
pub fn validate_commit(
    descriptor: &Fragment,
    commit: &CollectionCommit,
    data_blob: &Blob<SimpleArchive>,
) -> Result<(), SimpleArchiveUnionValidationError> {
    validate_member(descriptor, commit.collection(), commit.data(), data_blob)
}

/// Validate one payload member against an exact collection descriptor.
///
/// A [`crate::collection::Cover`] deliberately erases which signed commit
/// admitted a payload. This is the corresponding data-lattice boundary: bind
/// the descriptor identity and payload hash directly, without inventing or
/// selecting a provenance claim merely to validate the bytes.
pub(crate) fn validate_member(
    descriptor: &Fragment,
    collection: CollectionHandle,
    member: CollectionData,
    data_blob: &Blob<SimpleArchive>,
) -> Result<(), SimpleArchiveUnionValidationError> {
    validate_descriptor(descriptor)?;
    let expected: CollectionHandle =
        crate::blob::IntoBlob::<SimpleArchive>::to_blob(descriptor.facts().clone()).get_handle();
    validate_collection(expected, collection)?;
    validate_endpoint(ElementRole::CommitData, member, data_blob)
}

/// Validate a claimed exact union without materializing another result blob.
///
/// The eight inputs must follow the strictly increasing hash order of
/// [`CollectionMerge::inputs`]. All endpoints are first bound to their record
/// hashes and validated as canonical archives. The expected eight-way union is
/// then compared row-for-row with `result`, using constant auxiliary space.
/// The record's strict self-signature and the caller's admission policy remain
/// separate prerequisites.
pub fn validate_merge(
    descriptor: &Fragment,
    claim: &CollectionMerge,
    inputs: [&Blob<SimpleArchive>; 8],
    result: &Blob<SimpleArchive>,
) -> Result<(), SimpleArchiveUnionValidationError> {
    validate_descriptor(descriptor)?;
    let collection: CollectionHandle =
        crate::blob::IntoBlob::<SimpleArchive>::to_blob(descriptor.facts().clone()).get_handle();
    validate_collection(collection, claim.collection())?;

    for (index, input) in inputs.iter().enumerate() {
        validate_handle(ElementRole::MergeInput(index), claim.inputs()[index], input)?;
    }
    validate_handle(ElementRole::MergeResult, claim.result(), result)?;

    let input_rows = inputs.map(canonical_rows);
    let mut streams: [&[Trible]; 8] = [&[]; 8];
    for (index, rows) in input_rows.iter().enumerate() {
        streams[index] = rows
            .as_ref()
            .map(|rows| rows.as_tribles())
            .map_err(
                |&source| SimpleArchiveUnionValidationError::InvalidElement {
                    role: ElementRole::MergeInput(index),
                    source,
                },
            )?;
    }
    let result_rows = canonical_rows(result).map_err(|source| {
        SimpleArchiveUnionValidationError::InvalidElement {
            role: ElementRole::MergeResult,
            source,
        }
    })?;

    let expected = std::iter::from_fn(|| {
        let least = streams
            .iter()
            .filter_map(|rows| rows.first())
            .min()
            .copied()?;
        for rows in &mut streams {
            if rows.first() == Some(&least) {
                *rows = &rows[1..];
            }
        }
        Some(least)
    });
    if !expected.eq(result_rows.as_tribles().iter().copied()) {
        return Err(SimpleArchiveUnionValidationError::WrongMergeResult);
    }
    Ok(())
}

fn validate_descriptor(descriptor: &Fragment) -> Result<(), SimpleArchiveUnionValidationError> {
    let expected_representation = <SimpleArchive as MetaDescribe>::id();
    let representation = descriptor_facts::representation(descriptor.facts())?;
    if representation != expected_representation {
        return Err(SimpleArchiveUnionValidationError::WrongRepresentation {
            expected: expected_representation,
            actual: representation,
        });
    }
    Ok(())
}

fn validate_collection(
    expected: CollectionHandle,
    actual: CollectionHandle,
) -> Result<(), SimpleArchiveUnionValidationError> {
    if actual != expected {
        return Err(SimpleArchiveUnionValidationError::WrongCollection { expected, actual });
    }
    Ok(())
}

fn validate_endpoint(
    role: ElementRole,
    expected: CollectionData,
    blob: &Blob<SimpleArchive>,
) -> Result<(), SimpleArchiveUnionValidationError> {
    validate_handle(role, expected, blob)?;
    validate_element(blob)
        .map_err(|source| SimpleArchiveUnionValidationError::InvalidElement { role, source })
}

fn validate_handle(
    role: ElementRole,
    expected: CollectionData,
    blob: &Blob<SimpleArchive>,
) -> Result<(), SimpleArchiveUnionValidationError> {
    let actual = Handle::<SimpleArchive>::to_hash(blob.get_handle());
    if actual != expected {
        return Err(SimpleArchiveUnionValidationError::EndpointMismatch {
            role,
            expected,
            actual,
        });
    }
    Ok(())
}

fn join_canonical_rows(
    left: &Blob<SimpleArchive>,
    right: &Blob<SimpleArchive>,
    left_rows: &[Trible],
    right_rows: &[Trible],
) -> Result<Blob<SimpleArchive>, SimpleArchiveJoinError> {
    if left.bytes == right.bytes || right_rows.is_empty() {
        return Ok(Blob::new(left.bytes.clone()));
    }
    if left_rows.is_empty() {
        return Ok(Blob::new(right.bytes.clone()));
    }

    let capacity = union_row_capacity([left_rows.len(), right_rows.len()].into_iter())?;
    let mut area = ByteArea::new()?;
    let mut sections = area.sections();
    let mut out = sections.reserve::<Trible>(capacity)?;
    let mut used = 0;
    for row in UnionRows::new(left_rows, right_rows) {
        out.write(used, row);
        used += 1;
    }
    freeze_union_rows(out, used)
}

fn union_row_capacity(mut lengths: impl Iterator<Item = usize>) -> io::Result<usize> {
    let capacity = lengths.try_fold(0usize, |total, length| {
        total.checked_add(length).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "union row capacity overflow")
        })
    })?;
    union_row_bytes(capacity)?;
    Ok(capacity)
}

fn union_row_bytes(rows: usize) -> io::Result<usize> {
    // ByteArea's reserve arithmetic is unchecked. This single section starts
    // at zero, where its 16-byte alignment needs no padding, so bounding its
    // byte length also bounds every mmap and slice length it constructs.
    rows.checked_mul(TRIBLE_LEN)
        .filter(|&bytes| bytes <= isize::MAX as usize)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "union byte capacity overflow"))
}

fn freeze_union_rows(
    rows: Section<'_, Trible>,
    used: usize,
) -> Result<Blob<SimpleArchive>, SimpleArchiveJoinError> {
    let len = union_row_bytes(used)?;
    // Freeze the original mapping once and expose only initialized union
    // rows. Bytes retains that mapping after the area unlinks its temp file;
    // neither freezing the entire area nor copying the prefix is necessary.
    Ok(Blob::new(rows.freeze()?.slice(..len)))
}

fn canonical_rows(blob: &Blob<SimpleArchive>) -> Result<View<CanonicalTribles>, UnarchiveError> {
    blob.clone().try_from_blob()
}

struct UnionRows<'a> {
    left: &'a [Trible],
    right: &'a [Trible],
    left_index: usize,
    right_index: usize,
}

impl<'a> UnionRows<'a> {
    fn new(left: &'a [Trible], right: &'a [Trible]) -> Self {
        Self {
            left,
            right,
            left_index: 0,
            right_index: 0,
        }
    }
}

impl<'a> Iterator for UnionRows<'a> {
    type Item = &'a Trible;

    fn next(&mut self) -> Option<Self::Item> {
        match (
            self.left.get(self.left_index),
            self.right.get(self.right_index),
        ) {
            (Some(left), Some(right)) => match left.cmp(right) {
                std::cmp::Ordering::Less => {
                    self.left_index += 1;
                    Some(left)
                }
                std::cmp::Ordering::Equal => {
                    self.left_index += 1;
                    self.right_index += 1;
                    Some(left)
                }
                std::cmp::Ordering::Greater => {
                    self.right_index += 1;
                    Some(right)
                }
            },
            (Some(left), None) => {
                self.left_index += 1;
                Some(left)
            }
            (None, Some(right)) => {
                self.right_index += 1;
                Some(right)
            }
            (None, None) => None,
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self.left.len() - self.left_index;
        let right = self.right.len() - self.right_index;
        (left.max(right), left.checked_add(right))
    }
}

impl std::iter::FusedIterator for UnionRows<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::{BTreeMap, BTreeSet};
    use std::convert::Infallible;

    use ed25519_dalek::SigningKey;
    use hex_literal::hex;

    use crate::blob::encodings::rawbytes::RawBytes;
    use crate::blob::encodings::utf8string::UTF8String;
    use crate::blob::{BlobEncoding, IntoBlob};
    use crate::collection::descriptor::identity_for_tests;
    use crate::collection::{
        empty_metadata_handle, CollectionDerive, CollectionRead, CollectionRecordSelector,
        CollectionStoreExt,
    };
    use crate::inline::InlineEncoding;
    use crate::macros::entity;
    use crate::repo::memoryrepo::MemoryRepo;
    use crate::repo::pile::Pile;
    use crate::repo::{BlobStoreGet, SnapshotSource};
    use crate::trible::TribleSet;
    use anybytes::View;

    /// The one team every collection in these tests belongs to.
    fn test_team() -> ed25519_dalek::VerifyingKey {
        SigningKey::from_bytes(&[1; 32]).verifying_key()
    }

    /// One named root of this collection kind.
    fn root(name: &str) -> Fragment {
        super::descriptor(
            name,
            CollectionPolicy::new(
                crate::collection::AdmissionPolicy::direct(test_team()),
                crate::collection::AdmissionPolicy::direct(test_team()),
            ),
        )
    }

    /// The same anchor as `root("first")`, but naming a different physical
    /// encoding: a collection this implementation does not accept.
    fn test_naming(representation: Id) -> Fragment {
        crate::collection::descriptor::named_for_tests("first", representation)
    }

    mod fragment_ns {
        use crate::prelude::*;

        attributes! {
            // Test-only sentinel attributes; these are not protocol ids.
            "DD00000000000000DD00000000000031" unsafe as pub text: inlineencodings::Handle<blobencodings::UTF8String>;
            "DD00000000000000DD00000000000032" unsafe as pub payload: inlineencodings::Handle<blobencodings::RawBytes>;
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct ProbeFailure(usize);

    impl fmt::Display for ProbeFailure {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "injected failure at operation {}", self.0)
        }
    }

    impl Error for ProbeFailure {}

    #[derive(Clone, Debug, Eq, PartialEq)]
    enum ProbeEvent {
        Put([u8; 32]),
        Insert(CollectionRecord),
    }

    #[derive(Default)]
    struct ProbeStore {
        events: Vec<ProbeEvent>,
        records: BTreeMap<CollectionRecord, CollectionRecord>,
        fail_at: Option<usize>,
        // The probe records the sequence of staged commit operations while a
        // real in-memory backend supplies coherent snapshots for assertions.
        repo: MemoryRepo,
    }

    impl ProbeStore {
        // This probe fails before an operation takes effect, so it exercises
        // publication ordering at trait-operation boundaries. BlobStorePut
        // does not promise that a real backend cannot leave torn physical I/O.
        fn attempt(&mut self, event: ProbeEvent) -> Result<(), ProbeFailure> {
            self.events.push(event);
            let operation = self.events.len();
            if self.fail_at == Some(operation) {
                return Err(ProbeFailure(operation));
            }
            Ok(())
        }
    }

    impl crate::repo::SnapshotSource for ProbeStore {
        type Snapshot = <MemoryRepo as crate::repo::SnapshotSource>::Snapshot;
        type SnapshotError = Infallible;

        fn snapshot(&mut self) -> Result<Self::Snapshot, Self::SnapshotError> {
            crate::repo::SnapshotSource::snapshot(&mut self.repo)
        }
    }

    impl BlobStorePut for ProbeStore {
        type PutError = ProbeFailure;

        fn put<S, T>(&mut self, item: T) -> Result<Inline<Handle<S>>, Self::PutError>
        where
            S: BlobEncoding + 'static,
            T: IntoBlob<S>,
            Handle<S>: InlineEncoding,
        {
            let blob: Blob<S> = item.to_blob();
            let handle = blob.get_handle();
            self.attempt(ProbeEvent::Put(handle.raw))?;
            self.repo.blobs.insert(blob.clone());
            Ok(handle)
        }
    }

    impl CollectionStore for ProbeStore {
        type InsertError = ProbeFailure;

        fn insert(&mut self, record: CollectionRecord) -> Result<(), Self::InsertError> {
            self.attempt(ProbeEvent::Insert(record))?;
            self.records.entry(record).or_insert(record);
            CollectionStore::insert(&mut self.repo, record)
                .expect("MemoryRepo insertion is infallible");
            Ok(())
        }
    }

    fn id(byte: u8) -> Id {
        Id::new([byte; 16]).unwrap()
    }

    fn row(entity: u8, attribute: u8, value: u8) -> [u8; TRIBLE_LEN] {
        let mut row = [value; TRIBLE_LEN];
        row[..16].fill(entity);
        row[16..32].fill(attribute);
        row
    }

    fn archive(rows: impl IntoIterator<Item = [u8; TRIBLE_LEN]>) -> Blob<SimpleArchive> {
        let mut facts = TribleSet::new();
        for row in rows {
            facts.insert(&Trible::force_raw(row).unwrap());
        }
        facts.to_blob()
    }

    fn raw_archive(rows: Vec<[u8; TRIBLE_LEN]>) -> Blob<SimpleArchive> {
        Blob::new(Bytes::from(rows))
    }

    fn data(blob: &Blob<SimpleArchive>) -> CollectionData {
        Inline::<Hash<Blake3>>::new(Blake3::digest(&blob.bytes))
    }

    fn eight_archives() -> [Blob<SimpleArchive>; 8] {
        std::array::from_fn(|index| {
            let value = index as u8 + 1;
            archive([row(value, 1, value), row(9, 1, 9)])
        })
    }

    fn ordered_inputs(inputs: &[Blob<SimpleArchive>; 8]) -> [&Blob<SimpleArchive>; 8] {
        let mut inputs = inputs.each_ref();
        inputs.sort_unstable_by_key(|input| data(input));
        assert!(inputs.windows(2).all(|pair| data(pair[0]) < data(pair[1])));
        inputs
    }

    fn invalid_archives() -> [(Blob<SimpleArchive>, UnarchiveError); 5] {
        [
            (
                Blob::new(vec![0_u8; TRIBLE_LEN - 1].into()),
                UnarchiveError::BadArchive,
            ),
            (raw_archive(vec![row(0, 1, 1)]), UnarchiveError::BadTrible),
            (raw_archive(vec![row(1, 0, 1)]), UnarchiveError::BadTrible),
            (
                raw_archive(vec![row(1, 1, 1), row(1, 1, 1)]),
                UnarchiveError::BadCanonicalizationRedundancy,
            ),
            (
                raw_archive(vec![row(2, 1, 2), row(1, 1, 1)]),
                UnarchiveError::BadCanonicalizationOrdering,
            ),
        ]
    }

    fn put_event<S>(blob: &Blob<S>) -> ProbeEvent
    where
        S: BlobEncoding,
        Handle<S>: InlineEncoding,
    {
        ProbeEvent::Put(blob.get_handle().raw)
    }

    fn insert_event(record: CollectionRecord) -> ProbeEvent {
        ProbeEvent::Insert(record)
    }

    fn fragment_fixture() -> (
        Fragment,
        Inline<Handle<UTF8String>>,
        Inline<Handle<RawBytes>>,
    ) {
        let text: Blob<UTF8String> = String::from("a self-contained content blob").to_blob();
        let text_handle = text.get_handle();
        let mut content = entity! { fragment_ns::text: text };

        let payload: Blob<RawBytes> = vec![0, 1, 2, 3, 0xFE, 0xFF].to_blob();
        let payload_handle = payload.get_handle();
        let metadata = entity! { fragment_ns::payload: payload };
        content.describe_with(metadata);

        (content, text_handle, payload_handle)
    }

    fn embedded_put_events(fragment: &Fragment) -> Vec<ProbeEvent> {
        let mut blobs = fragment.blobs().clone();
        let mut handles: Vec<_> = blobs
            .snapshot()
            .expect("memory store snapshot is infallible")
            .iter()
            .map(|(handle, _)| handle.raw)
            .collect();
        handles.sort_unstable();
        handles.into_iter().map(ProbeEvent::Put).collect()
    }

    fn register_collection<S>(store: &mut S, descriptor: &Fragment) -> Collection<SimpleArchive>
    where
        S: BlobStorePut + CollectionStore,
        S::PutError: fmt::Debug,
    {
        store
            .register_collection::<SimpleArchive>(descriptor.clone())
            .unwrap()
    }

    #[test]
    fn prepared_fragment_is_canonical_idempotent_and_commits_after_caller_artifacts() {
        let source_descriptor = root("first");
        let target = root("second");
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let (fragment, _text_handle, _payload_handle) = fragment_fixture();
        let embedded = embedded_put_events(&fragment);
        let content_archive: Blob<SimpleArchive> = fragment.facts().clone().to_blob();
        let metadata_archive: Blob<SimpleArchive> = fragment.metafacts().clone().to_blob();
        let expected = CollectionCommit::sign(
            &signing_key,
            identity_for_tests(&source_descriptor),
            data(&content_archive),
            metadata_archive.get_handle(),
        );

        let prepared = PreparedCollectionCommit::from_fragment(fragment.clone());
        let repeated = PreparedCollectionCommit::from_fragment(fragment);

        let derive = CollectionDerive::sign(
            &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
            identity_for_tests(&target),
            crate::collection::SourceLocator::of(expected.data().raw),
            Inline::new([0x42; 32]),
        );
        let derive_record = CollectionRecord::Derive(derive);
        let commit_record = CollectionRecord::Commit(expected);
        let mut sequence = [
            embedded,
            vec![put_event(&content_archive), put_event(&metadata_archive)],
        ]
        .concat();
        sequence.push(insert_event(derive_record));
        sequence.push(insert_event(commit_record));

        let mut store = ProbeStore::default();
        let source = register_collection(&mut store, &source_descriptor);
        store.events.clear();
        let mut signed = Vec::new();
        for prepared in [prepared, repeated] {
            let mut staged = prepared
                .stage_for(&mut store, source, &signing_key)
                .unwrap();
            assert_eq!(staged.commit(), &expected);
            signed.push(*staged.commit());
            staged.store_mut().insert(derive_record).unwrap();
            assert_eq!(staged.finalize().unwrap(), expected);
        }
        assert_eq!(signed[0], signed[1]);
        assert_eq!(signed[0].to_bytes(), signed[1].to_bytes());

        let mut expected_events = sequence.clone();
        expected_events.extend(sequence);
        assert_eq!(store.events, expected_events);
        assert!(store
            .records
            .contains_key(&CollectionRecord::Derive(derive)));
        assert!(store
            .records
            .contains_key(&CollectionRecord::Commit(expected)));
        validate_commit(&source_descriptor, &expected, &content_archive).unwrap();
    }

    #[test]
    fn staged_fragment_is_not_a_discoverable_commit_and_drop_is_inert() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("staged-only.pile");
        std::fs::File::create(&path).unwrap();

        let descriptor = root("first");
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let (fragment, text_handle, payload_handle) = fragment_fixture();
        let expected_content: Blob<SimpleArchive> = fragment.facts().clone().to_blob();
        let expected_metadata: Blob<SimpleArchive> = fragment.metafacts().clone().to_blob();
        let prepared = PreparedCollectionCommit::from_fragment(fragment);

        let mut pile = Pile::open(&path).unwrap();
        let collection = register_collection(&mut pile, &descriptor);
        let mut staged = prepared
            .stage_for(&mut pile, collection, &signing_key)
            .unwrap();
        let withheld = *staged.commit();
        {
            let reader = staged.store_mut().snapshot().unwrap();
            assert!(reader
                .select_records(&BTreeSet::from([CollectionRecordSelector::Collection(
                    collection.handle(),
                )]))
                .unwrap()
                .is_empty());
            let descriptor_blob: Blob<SimpleArchive> =
                reader.get(identity_for_tests(&descriptor)).unwrap();
            assert_eq!(
                <TribleSet as crate::blob::TryFromBlob<SimpleArchive>>::try_from_blob(
                    descriptor_blob
                )
                .unwrap(),
                *descriptor.facts()
            );

            let content: Blob<SimpleArchive> = reader
                .get::<Blob<SimpleArchive>, SimpleArchive>(withheld.data().transmute())
                .unwrap();
            let metadata: Blob<SimpleArchive> = reader.get(withheld.metadata()).unwrap();
            let text: View<str> = reader.get::<View<str>, UTF8String>(text_handle).unwrap();
            let payload: Bytes = reader.get::<Bytes, RawBytes>(payload_handle).unwrap();
            assert_eq!(content, expected_content);
            assert_eq!(metadata, expected_metadata);
            assert_eq!(&*text, "a self-contained content blob");
            assert_eq!(&*payload, &[0, 1, 2, 3, 0xFE, 0xFF]);
        }

        // Drop deliberately does not cross the visibility boundary. Explicit
        // close still succeeds and preserves only the staged dependencies.
        drop(staged);
        pile.close().unwrap();

        let mut reopened = Pile::open(&path).unwrap();
        let reader = reopened.snapshot().unwrap();
        let records = reader
            .select_records(&BTreeSet::from([CollectionRecordSelector::Collection(
                collection.handle(),
            )]))
            .unwrap();
        assert!(records.is_empty());
        assert!(!records.contains(&CollectionRecord::Commit(withheld)));
        let descriptor_blob: Blob<SimpleArchive> =
            reader.get(identity_for_tests(&descriptor)).unwrap();
        assert_eq!(
            <TribleSet as crate::blob::TryFromBlob<SimpleArchive>>::try_from_blob(descriptor_blob)
                .unwrap(),
            *descriptor.facts()
        );
        drop(reader);
        reopened.close().unwrap();
    }

    #[test]
    fn staging_for_registered_collection_does_not_rewrite_its_descriptor() {
        let descriptor = root("attached descriptor name");
        let name_handle = descriptor_facts::name(descriptor.facts())
            .unwrap()
            .expect("root descriptor name");
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let prepared = PreparedCollectionCommit::from_fragment(Fragment::empty());
        let mut store = MemoryRepo::default();
        let collection = register_collection(&mut store, &descriptor);

        let mut staged = prepared
            .stage_for(&mut store, collection, &signing_key)
            .unwrap();
        let commit = *staged.commit();
        {
            let reader = staged.store_mut().snapshot().unwrap();
            let name: View<str> = reader.get(name_handle).unwrap();
            assert_eq!(&*name, "attached descriptor name");
        }
        let selectors = BTreeSet::from([CollectionRecordSelector::Collection(collection.handle())]);
        let snapshot = staged.store_mut().snapshot().unwrap();
        assert!(snapshot.select_records(&selectors).unwrap().is_empty());
        drop(snapshot);
        staged.finalize().unwrap();

        let snapshot = store.snapshot().unwrap();
        assert_eq!(
            snapshot.select_records(&selectors).unwrap(),
            vec![CollectionRecord::Commit(commit)]
        );
    }

    #[test]
    fn fragment_without_metafacts_still_stages_the_canonical_empty_metadata_archive() {
        let descriptor = root("first");
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let empty_archive: Blob<SimpleArchive> = TribleSet::new().to_blob();

        let prepared = PreparedCollectionCommit::from_fragment(Fragment::empty());

        assert_eq!(prepared.metadata.get_handle(), empty_metadata_handle());
        assert_eq!(prepared.metadata, empty_archive);

        let mut store = ProbeStore::default();
        let collection = register_collection(&mut store, &descriptor);
        store.events.clear();
        let staged = prepared
            .stage_for(&mut store, collection, &signing_key)
            .unwrap();
        assert_eq!(staged.commit().metadata(), empty_metadata_handle());
        drop(staged);
        assert_eq!(
            store
                .events
                .iter()
                .filter(|event| **event == ProbeEvent::Put(empty_metadata_handle().raw))
                .count(),
            2,
            "empty data and empty metadata are both staged explicitly"
        );
    }

    #[test]
    fn staged_commit_withholds_the_record_until_finalize() {
        let descriptor = root("first");
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let (fragment, _, _) = fragment_fixture();
        let prepared = PreparedCollectionCommit::from_fragment(fragment);
        let mut store = MemoryRepo::default();
        let collection = register_collection(&mut store, &descriptor);

        let mut staged = prepared
            .stage_for(&mut store, collection, &signing_key)
            .unwrap();
        let commit = *staged.commit();
        let selectors = BTreeSet::from([CollectionRecordSelector::Collection(collection.handle())]);
        let snapshot = staged.store_mut().snapshot().unwrap();
        assert!(snapshot.select_records(&selectors).unwrap().is_empty());
        drop(snapshot);
        staged.finalize().unwrap();

        let snapshot = store.snapshot().unwrap();
        assert_eq!(
            snapshot.select_records(&selectors).unwrap(),
            vec![CollectionRecord::Commit(commit)]
        );
    }

    #[test]
    fn staged_finalize_insert_failure_withholds_commit() {
        let descriptor = root("first");
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let prepared = PreparedCollectionCommit::from_fragment(Fragment::empty());
        // Empty data, empty metadata, then COMMIT.
        let insert_at = 3;
        let mut store = ProbeStore::default();
        let collection = register_collection(&mut store, &descriptor);
        store.events.clear();
        store.fail_at = Some(insert_at);
        let staged = prepared
            .stage_for(&mut store, collection, &signing_key)
            .unwrap();
        let commit = *staged.commit();

        assert!(matches!(
            staged.finalize(),
            Err(CollectionCommitError::RecordInsert(ProbeFailure(at))) if at == insert_at
        ));
        assert!(!store
            .records
            .contains_key(&CollectionRecord::Commit(commit)));
    }

    #[test]
    fn descriptor_and_empty_element_are_golden() {
        let descriptor = root("first");
        assert_eq!(
            <SimpleArchive as MetaDescribe>::id(),
            id_hex!("8F4A27C8581DADCBA1ADA8BA228069B6")
        );
        assert_eq!(
            crate::collection::descriptor::policy(descriptor.facts()).unwrap(),
            CollectionPolicy::new(
                crate::collection::AdmissionPolicy::direct(test_team()),
                crate::collection::AdmissionPolicy::direct(test_team()),
            )
        );
        let name = crate::collection::descriptor::name(descriptor.facts())
            .unwrap()
            .unwrap();
        let mut blobs = descriptor.blobs().clone();
        let reader = blobs.snapshot().unwrap();
        let name: View<str> = reader.get(name).unwrap();
        assert_eq!(&*name, "first");
        assert_eq!(
            IntoBlob::<SimpleArchive>::to_blob(descriptor.facts().clone()).get_handle(),
            identity_for_tests(&descriptor)
        );

        let empty: Blob<SimpleArchive> = TribleSet::new().to_blob();
        validate_element(&empty).unwrap();
        assert!(empty.bytes.is_empty());
        assert_eq!(
            empty.get_handle().raw,
            hex!("AF1349B9F5F9A1A6A0404DEA36DCC9499BCB25C9ADC112B7CC9A93CAE41F3262")
        );
    }

    #[test]
    fn element_validation_matches_simplearchive_canonical_rules() {
        let first = row(1, 1, 1);
        let second = row(2, 1, 2);
        validate_element(&raw_archive(vec![first, second])).unwrap();
        assert_eq!(
            validate_element(&Blob::new(vec![0_u8; TRIBLE_LEN - 1].into())),
            Err(UnarchiveError::BadArchive)
        );

        let mut nil_entity = first;
        nil_entity[..16].fill(0);
        assert_eq!(
            validate_element(&raw_archive(vec![nil_entity])),
            Err(UnarchiveError::BadTrible)
        );
        assert_eq!(
            validate_element(&raw_archive(vec![first, first])),
            Err(UnarchiveError::BadCanonicalizationRedundancy)
        );
        assert_eq!(
            validate_element(&raw_archive(vec![second, first])),
            Err(UnarchiveError::BadCanonicalizationOrdering)
        );
    }

    #[test]
    fn join_obeys_empty_idempotent_commutative_and_associative_laws() {
        let empty = archive([]);
        let a = archive([row(1, 1, 1), row(3, 1, 3)]);
        let b = archive([row(2, 1, 2), row(3, 1, 3)]);
        let c = archive([row(1, 2, 4), row(4, 1, 5)]);

        assert_eq!(join(&empty, &a).unwrap(), a);
        assert_eq!(join(&a, &empty).unwrap(), a);
        assert_eq!(join(&a, &a).unwrap(), a);
        assert_eq!(join(&a, &b).unwrap(), join(&b, &a).unwrap());

        let left_associated = join(&join(&a, &b).unwrap(), &c).unwrap();
        let right_associated = join(&a, &join(&b, &c).unwrap()).unwrap();
        assert_eq!(left_associated, right_associated);
        assert_eq!(left_associated.bytes.len(), 5 * TRIBLE_LEN);
    }

    #[test]
    fn mmap_union_matches_exact_canonical_bytes_and_handle() {
        let left = archive([row(1, 1, 1), row(3, 1, 3), row(5, 1, 5)]);
        let right = archive([row(2, 1, 2), row(3, 1, 3), row(4, 1, 4)]);
        let expected = raw_archive((1..=5).map(|n| row(n, 1, n)).collect());

        let joined = join(&left, &right).unwrap();

        assert_eq!(joined.bytes, expected.bytes);
        assert_eq!(joined.get_handle(), expected.get_handle());
        assert_eq!(joined.bytes.len(), 5 * TRIBLE_LEN);
        validate_element(&joined).unwrap();
    }

    #[test]
    fn mmap_k_way_union_matches_exact_bytes_with_overlap_and_empty_members() {
        let empty = archive([]);
        let a = archive([row(1, 1, 1), row(3, 1, 3)]);
        let b = archive([row(2, 1, 2), row(3, 1, 3)]);
        let c = archive([row(1, 1, 1), row(4, 1, 4)]);
        let expected = raw_archive((1..=4).map(|n| row(n, 1, n)).collect());

        let joined = join_all(&[c, empty, a.clone(), b, a]).unwrap();

        assert_eq!(joined.bytes, expected.bytes);
        assert_eq!(joined.get_handle(), expected.get_handle());
        assert_eq!(joined.bytes.len(), 4 * TRIBLE_LEN);
        validate_element(&joined).unwrap();
    }

    #[test]
    fn union_identity_paths_reuse_bytes_and_k_way_identity_is_exact() {
        let empty = archive([]);
        let member = archive([row(1, 1, 1), row(2, 1, 2)]);
        for joined in [
            join(&empty, &member).unwrap(),
            join(&member, &empty).unwrap(),
            join(&member, &member).unwrap(),
            join_all(std::slice::from_ref(&member)).unwrap(),
            join_all(&[empty.clone(), member.clone(), empty.clone()]).unwrap(),
        ] {
            assert_eq!(joined.bytes.as_ptr(), member.bytes.as_ptr());
            assert_eq!(joined.get_handle(), member.get_handle());
        }
        assert_eq!(join_all(&[]).unwrap(), empty);
        assert_eq!(join_all(&[empty.clone(), empty.clone()]).unwrap(), empty);
        let idempotent = join_all(&[member.clone(), member.clone(), member.clone()]).unwrap();
        assert_eq!(idempotent.bytes, member.bytes);
        assert_eq!(idempotent.get_handle(), member.get_handle());
    }

    #[test]
    fn frozen_union_prefix_keeps_mapping_and_outlives_area_and_blob() {
        let expected = raw_archive(vec![row(1, 1, 1), row(2, 1, 2)]);
        let (joined, mapped_ptr) = {
            let mut area = ByteArea::new().unwrap();
            let mut sections = area.sections();
            let mut rows = sections.reserve::<Trible>(3).unwrap();
            rows.write(0, &Trible::force_raw(row(1, 1, 1)).unwrap());
            rows.write(1, &Trible::force_raw(row(2, 1, 2)).unwrap());
            let mapped_ptr = rows.as_mut_bytes().as_ptr();
            (freeze_union_rows(rows, 2).unwrap(), mapped_ptr)
        };
        assert_eq!(joined.bytes.as_ptr(), mapped_ptr, "freezing must not copy");
        assert_eq!(joined.bytes.len(), 2 * TRIBLE_LEN);
        assert_eq!(joined.get_handle(), expected.get_handle());
        let retained_rows = canonical_rows(&joined).unwrap();
        drop(joined);
        assert_eq!(retained_rows.as_rows(), &[row(1, 1, 1), row(2, 1, 2)]);
    }

    #[test]
    fn misaligned_elements_are_bad_archives_not_unions() {
        let valid = raw_archive(vec![row(1, 1, 1), row(2, 1, 2)]);
        let misaligned = Blob::<SimpleArchive>::new(
            crate::blob::encodings::simplearchive::misaligned_copy(&valid.bytes),
        );
        assert_eq!(misaligned.get_handle(), valid.get_handle());
        assert_eq!(
            validate_element(&misaligned),
            Err(UnarchiveError::BadArchive)
        );
        for error in [
            join(&misaligned, &valid).unwrap_err(),
            join(&valid, &misaligned).unwrap_err(),
            join_all(&[valid.clone(), misaligned.clone()]).unwrap_err(),
        ] {
            assert!(matches!(
                error,
                SimpleArchiveJoinError::InvalidElement(UnarchiveError::BadArchive)
            ));
        }
    }

    #[test]
    fn union_validates_inputs_before_identity_paths() {
        let empty = archive([]);
        let invalid = raw_archive(vec![row(1, 1, 1), row(1, 1, 1)]);
        for error in [
            join(&invalid, &invalid).unwrap_err(),
            join(&invalid, &empty).unwrap_err(),
            join(&empty, &invalid).unwrap_err(),
            join_all(&[empty, invalid]).unwrap_err(),
        ] {
            assert!(matches!(
                error,
                SimpleArchiveJoinError::InvalidElement(
                    UnarchiveError::BadCanonicalizationRedundancy
                )
            ));
        }
    }

    #[test]
    fn union_output_errors_preserve_storage_cause_and_check_size_bounds() {
        let error = SimpleArchiveJoinError::from(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "temporary output denied",
        ));
        assert!(error.to_string().contains("output storage"));
        assert_eq!(
            error
                .source()
                .unwrap()
                .downcast_ref::<io::Error>()
                .unwrap()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(matches!(error, SimpleArchiveJoinError::Storage(_)));

        for source in [
            union_row_capacity([usize::MAX, 1].into_iter()).unwrap_err(),
            union_row_bytes(usize::MAX / TRIBLE_LEN + 1).unwrap_err(),
            union_row_bytes(isize::MAX as usize / TRIBLE_LEN + 1).unwrap_err(),
        ] {
            let error = SimpleArchiveJoinError::from(source);
            assert!(matches!(
                error,
                SimpleArchiveJoinError::Storage(ref source)
                    if source.kind() == io::ErrorKind::InvalidInput
            ));
        }
        assert_eq!(union_row_bytes(0).unwrap(), 0);
        assert_eq!(union_row_bytes(3).unwrap(), 3 * TRIBLE_LEN);
    }

    #[test]
    fn commit_validation_binds_descriptor_collection_handle_and_structure() {
        let descriptor = root("first");
        let blob = archive([row(1, 1, 1)]);
        let commit = CollectionCommit::sign(
            &SigningKey::from_bytes(&[7; 32]),
            identity_for_tests(&descriptor),
            data(&blob),
            empty_metadata_handle(),
        );
        validate_commit(&descriptor, &commit, &blob).unwrap();

        let wrong_representation = test_naming(id(9));
        assert!(matches!(
            validate_commit(&wrong_representation, &commit, &blob),
            Err(SimpleArchiveUnionValidationError::WrongRepresentation { .. })
        ));

        let other_descriptor = root("second");
        assert_eq!(
            validate_commit(&other_descriptor, &commit, &blob),
            Err(SimpleArchiveUnionValidationError::WrongCollection {
                expected: identity_for_tests(&other_descriptor),
                actual: identity_for_tests(&descriptor),
            })
        );

        let other_blob = archive([row(2, 1, 2)]);
        assert!(matches!(
            validate_commit(&descriptor, &commit, &other_blob),
            Err(SimpleArchiveUnionValidationError::EndpointMismatch {
                role: ElementRole::CommitData,
                ..
            })
        ));

        let invalid = raw_archive(vec![row(2, 1, 2), row(1, 1, 1)]);
        let invalid_commit = CollectionCommit::sign(
            &SigningKey::from_bytes(&[7; 32]),
            identity_for_tests(&descriptor),
            data(&invalid),
            empty_metadata_handle(),
        );
        assert_eq!(
            validate_commit(&descriptor, &invalid_commit, &invalid),
            Err(SimpleArchiveUnionValidationError::InvalidElement {
                role: ElementRole::CommitData,
                source: UnarchiveError::BadCanonicalizationOrdering,
            })
        );
    }

    #[test]
    fn merge_validation_is_exact_and_binds_every_endpoint() {
        let descriptor = root("first");
        let members = eight_archives();
        let inputs = ordered_inputs(&members);
        let result = archive((1..=9).map(|value| row(value, 1, value)));
        let signer = SigningKey::from_bytes(&[7; 32]);
        let claim = CollectionMerge::sign(
            &signer,
            identity_for_tests(&descriptor),
            inputs.map(data),
            data(&result),
        )
        .unwrap();
        assert_eq!(claim.inputs(), inputs.map(data));
        validate_merge(&descriptor, &claim, inputs, &result).unwrap();

        assert!(matches!(
            validate_merge(&test_naming(id(9)), &claim, inputs, &result),
            Err(SimpleArchiveUnionValidationError::WrongRepresentation { .. })
        ));

        let wrong_collection = CollectionMerge::sign(
            &signer,
            identity_for_tests(&root("ninth")),
            inputs.map(data),
            data(&result),
        )
        .unwrap();
        assert!(matches!(
            validate_merge(&descriptor, &wrong_collection, inputs, &result),
            Err(SimpleArchiveUnionValidationError::WrongCollection { .. })
        ));

        let mut swapped = inputs;
        swapped.swap(0, 7);
        assert!(matches!(
            validate_merge(&descriptor, &claim, swapped, &result),
            Err(SimpleArchiveUnionValidationError::EndpointMismatch {
                role: ElementRole::MergeInput(0),
                ..
            })
        ));

        let other_result = archive([row(10, 1, 10)]);
        for index in 0..8 {
            let mut wrong_inputs = inputs;
            wrong_inputs[index] = &other_result;
            assert_eq!(
                validate_merge(&descriptor, &claim, wrong_inputs, &result),
                Err(SimpleArchiveUnionValidationError::EndpointMismatch {
                    role: ElementRole::MergeInput(index),
                    expected: claim.inputs()[index],
                    actual: data(&other_result),
                })
            );
        }
        assert_eq!(
            validate_merge(&descriptor, &claim, inputs, &other_result),
            Err(SimpleArchiveUnionValidationError::EndpointMismatch {
                role: ElementRole::MergeResult,
                expected: data(&result),
                actual: data(&other_result),
            })
        );

        // Missing the unique contribution of any input, or the shared row,
        // must fail even when the claimed result hash matches its bytes.
        let wrong_results = (1..=9)
            .map(|missing| {
                archive(
                    (1..=9)
                        .filter(|&value| value != missing)
                        .map(|value| row(value, 1, value)),
                )
            })
            .chain([
                archive([]),
                archive((1..=10).map(|value| row(value, 1, value))),
            ]);
        for wrong_result in wrong_results {
            let wrong_claim = CollectionMerge::sign(
                &signer,
                identity_for_tests(&descriptor),
                inputs.map(data),
                data(&wrong_result),
            )
            .unwrap();
            assert_eq!(
                validate_merge(&descriptor, &wrong_claim, inputs, &wrong_result),
                Err(SimpleArchiveUnionValidationError::WrongMergeResult)
            );
        }
    }

    #[test]
    fn merge_validation_accepts_empty_and_overlapping_distinct_inputs() {
        let descriptor = root("first");
        let mut members = eight_archives();
        members[0] = archive([]);
        let inputs = ordered_inputs(&members);
        let result = archive((2..=9).map(|value| row(value, 1, value)));
        let claim = CollectionMerge::sign(
            &SigningKey::from_bytes(&[7; 32]),
            identity_for_tests(&descriptor),
            inputs.map(data),
            data(&result),
        )
        .unwrap();
        validate_merge(&descriptor, &claim, inputs, &result).unwrap();
    }

    #[test]
    fn merge_validation_rejects_noncanonical_inputs_and_results() {
        let descriptor = root("first");
        let signer = SigningKey::from_bytes(&[7; 32]);
        let result = archive((1..=9).map(|value| row(value, 1, value)));
        for (invalid, source) in invalid_archives() {
            for replaced in 0..8 {
                let mut members = eight_archives();
                members[replaced] = invalid.clone();
                let inputs = ordered_inputs(&members);
                let index = inputs
                    .iter()
                    .position(|input| data(input) == data(&invalid))
                    .unwrap();
                let claim = CollectionMerge::sign(
                    &signer,
                    identity_for_tests(&descriptor),
                    inputs.map(data),
                    data(&result),
                )
                .unwrap();
                let error = validate_merge(&descriptor, &claim, inputs, &result).unwrap_err();
                assert_eq!(
                    error,
                    SimpleArchiveUnionValidationError::InvalidElement {
                        role: ElementRole::MergeInput(index),
                        source,
                    }
                );
                assert!(error.to_string().contains(&format!("merge input {index}")));
                assert_eq!(
                    error.source().unwrap().downcast_ref::<UnarchiveError>(),
                    Some(&source)
                );
            }

            let members = eight_archives();
            let inputs = ordered_inputs(&members);
            let claim = CollectionMerge::sign(
                &signer,
                identity_for_tests(&descriptor),
                inputs.map(data),
                data(&invalid),
            )
            .unwrap();
            assert_eq!(
                validate_merge(&descriptor, &claim, inputs, &invalid),
                Err(SimpleArchiveUnionValidationError::InvalidElement {
                    role: ElementRole::MergeResult,
                    source,
                })
            );
        }
    }

    #[cfg(feature = "proptest")]
    mod property_tests {
        use super::*;

        use proptest::collection::vec;
        use proptest::prelude::*;

        fn arb_trible() -> impl Strategy<Value = Trible> {
            (
                prop::array::uniform16(1_u8..=255),
                prop::array::uniform16(1_u8..=255),
                prop::array::uniform32(any::<u8>()),
            )
                .prop_map(|(entity, attribute, value)| {
                    let mut raw = [0; TRIBLE_LEN];
                    raw[..16].copy_from_slice(&entity);
                    raw[16..32].copy_from_slice(&attribute);
                    raw[32..].copy_from_slice(&value);
                    Trible::force_raw(raw).unwrap()
                })
        }

        fn arb_set(max: usize) -> impl Strategy<Value = TribleSet> {
            vec(arb_trible(), 0..max).prop_map(|tribles| {
                let mut set = TribleSet::new();
                for trible in &tribles {
                    set.insert(trible);
                }
                set
            })
        }

        proptest! {
            #[test]
            fn direct_union_matches_the_patch_oracle(
                left in arb_set(64),
                right in arb_set(64),
            ) {
                let expected: Blob<SimpleArchive> = (left.clone() + right.clone()).to_blob();
                let left: Blob<SimpleArchive> = left.to_blob();
                let right: Blob<SimpleArchive> = right.to_blob();
                let actual = join(&left, &right).unwrap();

                prop_assert_eq!(&actual, &expected);
                prop_assert_eq!(actual, join(&right, &left).unwrap());
            }

            #[test]
            fn eight_input_merge_validation_matches_the_patch_oracle(
                sets in prop::array::uniform8(arb_set(32)),
                shared in arb_set(16),
            ) {
                let mut expected = TribleSet::new();
                let members: [Blob<SimpleArchive>; 8] = std::array::from_fn(|index| {
                    let mut facts = sets[index].clone() + shared.clone();
                    // Each archive has a distinct fact outside arb_trible's
                    // all-nonzero entity domain, even after shrinking.
                    let mut unique = row(index as u8 + 1, 1, 1);
                    unique[1] = 0;
                    facts.insert(&Trible::force_raw(unique).unwrap());
                    let archive = (&facts).to_blob();
                    expected += facts;
                    archive
                });
                let expected: Blob<SimpleArchive> = expected.to_blob();
                let inputs = ordered_inputs(&members);
                let collection = root("first");
                let claim = CollectionMerge::sign(
                    &SigningKey::from_bytes(&[7; 32]),
                    identity_for_tests(&collection),
                    inputs.map(data),
                    data(&expected),
                )
                .unwrap();

                prop_assert!(validate_merge(&collection, &claim, inputs, &expected).is_ok());
                prop_assert_eq!(join_all(&members).unwrap(), expected);
            }

            #[test]
            fn direct_union_obeys_identity_and_aci(
                a in arb_set(32),
                b in arb_set(32),
                c in arb_set(32),
            ) {
                let empty: Blob<SimpleArchive> = TribleSet::new().to_blob();
                let a: Blob<SimpleArchive> = a.to_blob();
                let b: Blob<SimpleArchive> = b.to_blob();
                let c: Blob<SimpleArchive> = c.to_blob();

                prop_assert_eq!(join(&empty, &a).unwrap(), a.clone());
                prop_assert_eq!(join(&a, &empty).unwrap(), a.clone());
                prop_assert_eq!(join(&a, &a).unwrap(), a.clone());
                prop_assert_eq!(join(&a, &b).unwrap(), join(&b, &a).unwrap());

                let left_associated = join(&join(&a, &b).unwrap(), &c).unwrap();
                let right_associated = join(&a, &join(&b, &c).unwrap()).unwrap();
                prop_assert_eq!(left_associated, right_associated);
            }
        }
    }
}

impl From<RecordDecodeError> for SimpleArchiveUnionValidationError {
    fn from(error: RecordDecodeError) -> Self {
        Self::Malformed(error)
    }
}
