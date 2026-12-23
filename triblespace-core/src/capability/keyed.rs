//! Prefix-signed AUTH paths with the same principal as a keyed COMMIT.
//! A positive check supplies one policy root's share for one requested action.

use super::*;
use crate::blob::{Blob, TryFromBlob};
use crate::collection::{KeyedCommit, KeyedCommitVerificationError, ACTION_WRITE};
use crate::signing::{self, PublicKey, SignatureCheckError, SigningPublicKey, SigningSignature};

#[cfg(test)]
mod tests;

/// BLAKE3 handle of the canonical scheme-tagged key blob.
pub type Principal = Inline<Handle<SigningPublicKey>>;
type SignatureHandle = Inline<Handle<SigningSignature>>;
const FIELD: usize = 32;
const HEADER: usize = 3 * FIELD;
const EDGE: usize = 3 * FIELD;

/// The grammar description is its signing domain. Minted with `trible genid`
/// on 2026-12-04.
impl MetaDescribe for KeyedCapabilityProof {
    fn describe() -> Fragment {
        let id = id_hex!("A27544A709480C3D73DCC1EFEBEA14A5");
        entity! {
            ExclusiveId::force_ref(&id) @
                metadata::name: "pile-auth-proof-v6",
                metadata::description: "Three 32-byte header fields: grammar description handle, opaque resource, root SigningPublicKey handle. One to 255 edges of three 32-byte fields: SimpleArchive capability definition handle, delegate SigningPublicKey handle, SigningSignature handle. An all-zero edge is reserved for physical padding and cannot occur in a proof. Issuer signs every byte from the header through the delegate of its edge. Prior signature handles are included. Strong blob references are root key and every edge field. No padding in the signed proof value.",
                metadata::tag: crate::repo::pile::KIND_PILE_RECORD,
        }
    }
}

/// Pinned BLAKE3 handle of the v6 grammar description archive.
pub const KEYED_CAPABILITY_PROOF_MAGIC: [u8; FIELD] =
    hex_literal::hex!("3BEDF8AD583EF80A16EFA252D0C7304E0F670ABF6633C19665AFE3B432759D81");

/// Structural decoding confers no authority. All references are verified
/// against the caller's local blob reader before their evidence is used.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyedCapabilityProof(Bytes);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KeyedProofError {
    InvalidLength,
    InvalidMagic,
    ZeroEdge,
    WrongRoot,
    WrongIssuer,
    UnavailableKey(Principal),
    KeyHandleMismatch(Principal),
    MalformedKey(Principal),
    WrongScheme(Principal),
    InvalidDefinition(CapabilityHandle),
    UnavailableSignature(SignatureHandle),
    SignatureHandleMismatch(SignatureHandle),
    Signature {
        step: usize,
        cause: SignatureCheckError,
    },
    SigningFailed,
    Capability(CapabilityProofError),
    Commit(KeyedCommitVerificationError),
}

impl fmt::Display for KeyedProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => {
                f.write_str("keyed AUTH must contain a header and one to 255 complete edges")
            }
            Self::InvalidMagic => f.write_str("wrong keyed AUTH grammar"),
            Self::ZeroEdge => f.write_str("keyed AUTH contains an all-zero edge"),
            Self::WrongRoot => f.write_str("keyed AUTH root differs from selected policy root"),
            Self::WrongIssuer => f.write_str("keyed AUTH issuer differs from parent subject"),
            Self::UnavailableKey(k) => write!(f, "keyed AUTH key {k:?} unavailable"),
            Self::KeyHandleMismatch(k) => write!(f, "key blob does not match AUTH handle {k:?}"),
            Self::MalformedKey(k) => write!(f, "keyed AUTH key {k:?} malformed"),
            Self::WrongScheme(k) => write!(f, "keyed AUTH key {k:?} has the wrong policy scheme"),
            Self::InvalidDefinition(h) => write!(f, "keyed AUTH definition {h:?} is invalid"),
            Self::UnavailableSignature(h) => write!(f, "keyed AUTH signature {h:?} unavailable"),
            Self::SignatureHandleMismatch(h) => {
                write!(f, "signature blob does not match AUTH handle {h:?}")
            }
            Self::Signature { step, cause } => write!(f, "keyed AUTH step {step}: {cause}"),
            Self::SigningFailed => f.write_str("keyed AUTH signing failed"),
            Self::Capability(e) => e.fmt(f),
            Self::Commit(e) => e.fmt(f),
        }
    }
}
impl Error for KeyedProofError {}

fn field(bytes: &[u8], index: usize) -> [u8; FIELD] {
    bytes[index * FIELD..(index + 1) * FIELD]
        .try_into()
        .expect("checked proof layout")
}

pub(crate) fn key<R: BlobStoreGet>(
    blobs: &R,
    handle: Principal,
) -> Result<PublicKey, KeyedProofError> {
    let blob: Blob<SigningPublicKey> = blobs
        .get(handle)
        .map_err(|_| KeyedProofError::UnavailableKey(handle))?;
    if blob.get_handle() != handle {
        return Err(KeyedProofError::KeyHandleMismatch(handle));
    }
    PublicKey::try_from_blob(blob).map_err(|_| KeyedProofError::MalformedKey(handle))
}

/// Read a grant or descriptor-bound definition by its signed content address.
pub(crate) fn checked_definition<R: BlobStoreGet>(
    blobs: &R,
    handle: CapabilityHandle,
    step: usize,
) -> Result<TribleSet, KeyedProofError> {
    let blob: Blob<SimpleArchive> = blobs.get(handle).map_err(|_| {
        KeyedProofError::Capability(CapabilityProofError::UnavailableDefinition { step, handle })
    })?;
    if blob.get_handle() != handle {
        return Err(KeyedProofError::InvalidDefinition(handle));
    }
    TribleSet::try_from_blob(blob).map_err(|_| KeyedProofError::InvalidDefinition(handle))
}

fn checked_delegate<R: BlobStoreGet>(
    blobs: &R,
    delegate: Principal,
    required_scheme: Option<Id>,
    step: usize,
) -> Result<PublicKey, KeyedProofError> {
    let key = key(blobs, delegate)?;
    if required_scheme.is_some_and(|s| s.raw() != key.scheme()) {
        return Err(KeyedProofError::WrongScheme(delegate));
    }
    key.validate()
        .map_err(|cause| KeyedProofError::Signature { step, cause })?;
    Ok(key)
}

impl KeyedCapabilityProof {
    /// Decode the canonical proof from its zero-padded pile frame body.
    pub(crate) fn from_padded_bytes(bytes: &[u8]) -> Result<Self, KeyedProofError> {
        let edges = bytes.get(HEADER..).ok_or(KeyedProofError::InvalidLength)?;
        let steps = edges
            .chunks_exact(EDGE)
            .take(MAX_CAPABILITY_PROOF_STEPS + 1)
            .take_while(|edge| *edge != [0; EDGE])
            .count();
        let len = HEADER + steps * EDGE;
        if bytes[len..].iter().any(|byte| *byte != 0) {
            return Err(KeyedProofError::ZeroEdge);
        }
        Self::from_bytes(&bytes[..len])
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyedProofError> {
        if !(HEADER + EDGE..=HEADER + EDGE * MAX_CAPABILITY_PROOF_STEPS).contains(&bytes.len())
            || (bytes.len() - HEADER) % EDGE != 0
        {
            return Err(KeyedProofError::InvalidLength);
        }
        if bytes[..FIELD] != KEYED_CAPABILITY_PROOF_MAGIC {
            return Err(KeyedProofError::InvalidMagic);
        }
        if bytes[HEADER..]
            .chunks_exact(EDGE)
            .any(|edge| edge == [0; EDGE])
        {
            return Err(KeyedProofError::ZeroEdge);
        }
        Ok(Self(Bytes::from_source(bytes.to_vec())))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    pub fn resource(&self) -> CapabilityResource {
        CapabilityResource::new(field(&self.0, 1))
    }
    pub fn root(&self) -> Principal {
        Inline::new(field(&self.0, 2))
    }
    pub fn subject(&self) -> Principal {
        Inline::new(field(&self.0[self.0.len() - EDGE..], 1))
    }
    pub fn id(&self) -> CapabilityProofId {
        Inline::new(Blake3::digest(&self.0))
    }

    /// The single edge of a direct root grant, as its capability definition
    /// handle and delegate; `None` for a chain of more than one edge. Purely
    /// structural: nothing is verified.
    pub fn direct_edge(&self) -> Option<(CapabilityHandle, Principal)> {
        (self.0.len() == HEADER + EDGE).then(|| {
            let edge = &self.0[HEADER..];
            (Inline::new(field(edge, 0)), Inline::new(field(edge, 1)))
        })
    }

    /// Direct dependencies for retaining or transferring this proof value.
    /// Its opaque resource and grammar marker are not acquired as grant operands.
    pub fn blob_references(&self) -> impl Iterator<Item = Inline<Handle<UnknownBlob>>> + '_ {
        self.0[2 * FIELD..]
            .chunks_exact(FIELD)
            .map(|bytes| Inline::new(field(bytes, 0)))
    }

    /// Sign a root grant and return its detached signature for local storage.
    /// The caller retains the referenced key and definition blobs as well.
    pub fn new(
        resource: CapabilityResource,
        root: &signing::Signer,
        capability: CapabilityHandle,
        delegate: Principal,
    ) -> Result<(Self, Blob<SigningSignature>), KeyedProofError> {
        let mut bytes = Vec::with_capacity(HEADER + EDGE);
        bytes.extend_from_slice(&KEYED_CAPABILITY_PROOF_MAGIC);
        bytes.extend_from_slice(resource.as_bytes());
        bytes.extend_from_slice(&root.public_key().get_handle().raw);
        Self::append(bytes, root, capability, delegate)
    }

    /// Sign an extension after checking the issuer and preceding signatures.
    /// Use [`Self::delegate_checked`] to check delegation rights before signing.
    pub fn delegate<R: BlobStoreGet>(
        &self,
        blobs: &R,
        signer: &signing::Signer,
        capability: CapabilityHandle,
        delegate: Principal,
    ) -> Result<(Self, Blob<SigningSignature>), KeyedProofError> {
        self.check_issuer(signer)?;
        self.verify_signatures(blobs)?;
        Self::append(self.0.to_vec(), signer, capability, delegate)
    }

    /// Sign only after checking the full path and proposed child under one
    /// signature scheme. Even if the recipient already holds an earlier grant,
    /// the last issuer must be able to delegate every action in this child.
    /// The caller still selects a trusted root and enforces resource policy
    /// and application limits (such as delivery times).
    pub fn delegate_checked<R: BlobStoreGet>(
        &self,
        blobs: &R,
        signer: &signing::Signer,
        capability: CapabilityHandle,
        delegate: Principal,
        scheme: Id,
    ) -> Result<(Self, Blob<SigningSignature>), KeyedProofError> {
        self.check_issuer(signer)?;
        let next = (self.0.len() - HEADER) / EDGE;
        self.visit_grants(blobs, Some(scheme), |step, _, parent| {
            if step + 1 == next {
                let child = checked_definition(blobs, capability, next)?;
                check_child(parent, &child, next).map_err(KeyedProofError::Capability)?;
            }
            Ok(false)
        })?;
        checked_delegate(blobs, delegate, Some(scheme), next)?;
        Self::append(self.0.to_vec(), signer, capability, delegate)
    }

    fn check_issuer(&self, signer: &signing::Signer) -> Result<(), KeyedProofError> {
        if self.0.len() == HEADER + MAX_CAPABILITY_PROOF_STEPS * EDGE {
            return Err(KeyedProofError::InvalidLength);
        }
        if signer.public_key().get_handle() != self.subject() {
            return Err(KeyedProofError::WrongIssuer);
        }
        Ok(())
    }

    fn append(
        mut bytes: Vec<u8>,
        signer: &signing::Signer,
        capability: CapabilityHandle,
        delegate: Principal,
    ) -> Result<(Self, Blob<SigningSignature>), KeyedProofError> {
        bytes.extend_from_slice(&capability.raw);
        bytes.extend_from_slice(&delegate.raw);
        let signature = signer
            .sign(&bytes)
            .map_err(|_| KeyedProofError::SigningFailed)?;
        bytes.extend_from_slice(&signature.get_handle().raw);
        if bytes[bytes.len() - EDGE..] == [0; EDGE] {
            return Err(KeyedProofError::ZeroEdge);
        }
        Ok((Self(Bytes::from_source(bytes)), signature))
    }

    fn visit<R: BlobStoreGet>(
        &self,
        blobs: &R,
        required_scheme: Option<Id>,
        mut stop: impl FnMut(usize, CapabilityHandle, Principal) -> Result<bool, KeyedProofError>,
    ) -> Result<bool, KeyedProofError> {
        let mut issuer = key(blobs, self.root())?;
        if required_scheme.is_some_and(|s| s.raw() != issuer.scheme()) {
            return Err(KeyedProofError::WrongScheme(self.root()));
        }
        for (step, edge) in self.0[HEADER..].chunks_exact(EDGE).enumerate() {
            let delegate = Inline::new(field(edge, 1));
            let signature = Inline::new(field(edge, 2));
            let blob: Blob<SigningSignature> = blobs
                .get(signature)
                .map_err(|_| KeyedProofError::UnavailableSignature(signature))?;
            if blob.get_handle() != signature {
                return Err(KeyedProofError::SignatureHandleMismatch(signature));
            }
            let end = HEADER + step * EDGE + 2 * FIELD;
            signing::verify(&issuer, &self.0[..end], &blob.bytes)
                .map_err(|cause| KeyedProofError::Signature { step, cause })?;
            issuer = checked_delegate(blobs, delegate, required_scheme, step)?;
            if stop(step, Inline::new(field(edge, 0)), delegate)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Check every key and signature, independently of capability definitions.
    pub fn verify_signatures<R: BlobStoreGet>(&self, blobs: &R) -> Result<(), KeyedProofError> {
        self.visit(blobs, None, |_, _, _| Ok(false)).map(drop)
    }

    /// Check one root's supporting prefix. As in v5, a later broken suffix
    /// cannot revoke an already valid grant to the selected subject.
    pub fn verify<R: BlobStoreGet>(
        &self,
        blobs: &R,
        root: Principal,
        subject: Principal,
        request: CapabilityRequest,
    ) -> Result<(), KeyedProofError> {
        self.verify_prefix(blobs, root, subject, request, None, &|_| true)
    }

    /// The shortest prefix of this proof whose last step delegates to
    /// `subject`: the chain `subject` holds, without the steps it delegated
    /// on. `None` when no step names `subject`. Every signature covers only
    /// the bytes up to its own edge, so a prefix of a proof is a proof with
    /// the same signatures. Purely structural: nothing is verified.
    pub fn prefix_to(&self, subject: Principal) -> Option<Self> {
        let steps = self.0[HEADER..]
            .chunks_exact(EDGE)
            .position(|edge| field(edge, 1) == subject.raw)?;
        Some(Self(self.0.slice(..HEADER + (steps + 1) * EDGE)))
    }

    /// Structural candidates in path order, including repeated delegates.
    /// No signature, permission or application restriction is checked here.
    pub fn delegates(&self) -> impl Iterator<Item = Principal> + '_ {
        self.0[HEADER..]
            .chunks_exact(EDGE)
            .map(|edge| Inline::new(field(edge, 1)))
    }

    /// Capability definition handles in path order. Purely structural: nothing
    /// is verified.
    pub fn capabilities(&self) -> impl ExactSizeIterator<Item = CapabilityHandle> + '_ {
        self.0[HEADER..]
            .chunks_exact(EDGE)
            .map(|edge| Inline::new(field(edge, 0)))
    }

    /// Every non-empty prefix of this proof in path order, zero-copy.
    /// Every signature covers only the bytes up to its own edge, so each
    /// prefix is itself a structurally valid proof with the same signatures.
    /// Purely structural: nothing is verified.
    pub fn prefixes(&self) -> impl ExactSizeIterator<Item = Self> + '_ {
        let count = (self.0.len() - HEADER) / EDGE;
        (0..count).map(|step| Self(self.0.slice(..HEADER + (step + 1) * EDGE)))
    }

    pub(crate) fn verify_prefix<R: BlobStoreGet>(
        &self,
        blobs: &R,
        root: Principal,
        subject: Principal,
        request: CapabilityRequest,
        required_scheme: Option<Id>,
        accepts: &dyn Fn(&TribleSet) -> bool,
    ) -> Result<(), KeyedProofError> {
        self.verify_prefix_matching(
            blobs,
            root,
            subject,
            request,
            required_scheme,
            accepts,
            invokes,
        )
    }

    pub(crate) fn verify_delegation_prefix<R: BlobStoreGet>(
        &self,
        blobs: &R,
        root: Principal,
        subject: Principal,
        request: CapabilityRequest,
        required_scheme: Option<Id>,
        accepts: &dyn Fn(&TribleSet) -> bool,
    ) -> Result<(), KeyedProofError> {
        self.verify_prefix_matching(
            blobs,
            root,
            subject,
            request,
            required_scheme,
            accepts,
            delegates_action,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_prefix_matching<R: BlobStoreGet>(
        &self,
        blobs: &R,
        root: Principal,
        subject: Principal,
        request: CapabilityRequest,
        required_scheme: Option<Id>,
        accepts: &dyn Fn(&TribleSet) -> bool,
        matches_leaf: impl Fn(&TribleSet, Id) -> bool,
    ) -> Result<(), KeyedProofError> {
        if self.root() != root {
            return Err(KeyedProofError::WrongRoot);
        }
        if self.resource() != request.resource() {
            return Err(KeyedProofError::Capability(
                CapabilityProofError::WrongResource {
                    expected: request.resource(),
                    actual: self.resource(),
                },
            ));
        }
        if self.visit_grants(blobs, required_scheme, |_, delegate, child| {
            // A rejected ancestor rules out all longer prefixes of this path.
            if !accepts(child) {
                return Err(KeyedProofError::Capability(
                    CapabilityProofError::RequestMismatch { requested: request },
                ));
            }
            Ok(delegate == subject && matches_leaf(child, request.action()))
        })? {
            Ok(())
        } else {
            Err(KeyedProofError::Capability(
                CapabilityProofError::RequestMismatch { requested: request },
            ))
        }
    }

    fn visit_grants<R: BlobStoreGet>(
        &self,
        blobs: &R,
        required_scheme: Option<Id>,
        mut stop: impl FnMut(usize, Principal, &TribleSet) -> Result<bool, KeyedProofError>,
    ) -> Result<bool, KeyedProofError> {
        let mut parent = None;
        let mut definitions = BTreeMap::new(); // Only this prefix traversal.
        self.visit(blobs, required_scheme, |step, handle, delegate| {
            let child = match definitions.entry(handle) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(checked_definition(blobs, handle, step)?)
                }
            };
            if let Some(parent) = &parent {
                check_child(parent, child, step).map_err(KeyedProofError::Capability)?;
            }
            let done = stop(step, delegate, child)?;
            parent = Some(child.clone());
            Ok(done)
        })
    }

    /// Verify the actual COMMIT and check its author's WRITE share for its
    /// exact collection. The caller must independently select the root from
    /// that collection's WRITE policy and satisfy the policy's quorum.
    pub fn verify_commit_write_share<R: BlobStoreGet>(
        &self,
        blobs: &R,
        root: Principal,
        commit: &KeyedCommit,
    ) -> Result<(), KeyedProofError> {
        commit.verify(blobs).map_err(KeyedProofError::Commit)?;
        self.verify(
            blobs,
            root,
            commit.public_key(),
            CapabilityRequest::new(commit.collection().into(), ACTION_WRITE),
        )
    }
}
