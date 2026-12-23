//! WRITE admission on an immutable descriptor with ML-DSA-44 quorum bindings.
//! The caller supplies its local blob reader and a portable v6 proof forest.

use super::{
    descriptor, CollectionHandle, KeyedCommit, KeyedCommitVerificationError, KeyedFoundation,
    ACTION_WRITE,
};
use crate::blob::{encodings::simplearchive::SimpleArchive, Blob, IntoBlob, TryFromBlob};
use crate::capability::keyed::{
    checked_definition, KeyedCapabilityProof, KeyedProofError, Principal,
};
use crate::capability::policy::{
    admission_invoke_threshold, capability_handle, resource_policy, validate_threshold,
    AdmissionPolicyError, KIND_ADMISSION_POLICY_OPEN,
};
use crate::capability::{
    capability_action, CapabilityHandle, CapabilityProofError, CapabilityRequest, QuorumOutcome,
};
use crate::id::{id_hex, Id};
use crate::inline::{encodings::hash::Handle, Inline};
use crate::metadata;
use crate::prelude::{attributes, entity, exists, find, pattern};
use crate::repo::BlobStoreGet;
use crate::signing::{PublicKey, SigningPublicKey, SigningSignature, SCHEME_ML_DSA_44};
use crate::trible::{Fragment, TribleSet};
use std::collections::BTreeSet;

attributes! {
    /// One policy root identified by its canonical signing-key blob handle.
    /// Anchor minted with `trible genid` on 2026-12-04.
    "D36C5EC7E3905953583D9D1D3571B5B2" as pub admission_key_root: Handle<SigningPublicKey>;
}

/// Every counted issuer and delegate, and the COMMIT signer, must use ML-DSA-44.
/// Kind minted with `trible genid` on 2026-12-04.
pub const KIND_ML_DSA_44_QUORUM: Id = id_hex!("C8F85BB64CEDCD4AEF16B898AA127725");

/// Reason a proposed typed binding cannot be constructed.
#[derive(Debug)]
pub enum BindingError {
    InvalidRoot(Principal),
    Quorum(AdmissionPolicyError),
}

impl std::fmt::Display for BindingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRoot(h) => write!(f, "root {h:?} is not a valid ML-DSA-44 key"),
            Self::Quorum(err) => std::fmt::Display::fmt(err, f),
        }
    }
}
impl std::error::Error for BindingError {}

/// Construct one descriptor-local binding. It carries the verified root key
/// blobs and capability definition as attachments for registration.
pub fn quorum_binding(
    definition: Fragment,
    roots: impl IntoIterator<Item = Blob<SigningPublicKey>>,
    threshold: u32,
) -> Result<Fragment, BindingError> {
    let (_, facts, metafacts, mut blobs) = definition.into_parts();
    use crate::repo::BlobStorePut;
    let mut handles = BTreeSet::new(); // Only this binding construction.
    for blob in roots {
        let handle = blob.get_handle();
        let key = PublicKey::try_from_blob(blob.clone()).ok();
        if !key.is_some_and(|k| k.scheme() == SCHEME_ML_DSA_44.raw() && k.validate().is_ok()) {
            return Err(BindingError::InvalidRoot(handle));
        }
        handles.insert(handle);
        blobs
            .put::<SigningPublicKey, _>(blob)
            .expect("in-memory fragment store");
    }
    if handles.is_empty() {
        return Err(BindingError::Quorum(AdmissionPolicyError::EmptyRoots));
    }
    validate_threshold("invoke", threshold, handles.len()).map_err(BindingError::Quorum)?;
    let definition = IntoBlob::<SimpleArchive>::to_blob(facts);
    let mut binding = entity! {
        capability_handle: definition.get_handle(),
        metadata::tag: KIND_ML_DSA_44_QUORUM,
        admission_key_root*: handles,
        admission_invoke_threshold: threshold,
    };
    binding.put::<SimpleArchive, _>(definition);
    *binding.metafacts_mut() += metafacts;
    binding.blobs_mut().union(blobs);
    Ok(binding)
}

/// The keyed form of [`private_policy`](crate::collection::private_policy)
/// for the role `name`: a named root descriptor whose READ and WRITE are each
/// one ML-DSA-44 quorum binding with `key` as the only root at threshold 1.
///
/// Register this whole fragment: it carries the key blob and both capability
/// definitions, which admission reads. Refused unless `key` is a valid
/// ML-DSA-44 key, because no other scheme may be a successor root. The keyed
/// configuration ([`crate::collection::selection::keyed_config_descriptor`]) is
/// this descriptor under the configuration's name.
pub fn keyed_private_descriptor(
    name: &str,
    key: &Blob<SigningPublicKey>,
) -> Result<Fragment, BindingError> {
    let read = quorum_binding(super::policy::read_definition(), [key.clone()], 1)?;
    let write = quorum_binding(super::policy::write_definition(), [key.clone()], 1)?;
    Ok(descriptor::named_with_policies::<SimpleArchive>(
        name,
        read + write,
    ))
}

/// The handle of [`keyed_private_descriptor`] for `name` and `key`: a pure
/// function of the two, so a process holding the key derives it without
/// registering anything.
pub fn keyed_private_handle(
    name: &str,
    key: &Blob<SigningPublicKey>,
) -> Result<CollectionHandle, BindingError> {
    let descriptor = keyed_private_descriptor(name, key)?;
    Ok(IntoBlob::<SimpleArchive>::to_blob(descriptor.facts().clone()).get_handle())
}

/// Locally unreadable inputs that could change the decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AdmissionDependency {
    Descriptor(CollectionHandle),
    Definition(CapabilityHandle),
    Key(Principal),
    Signature(Inline<Handle<SigningSignature>>),
}

impl AdmissionDependency {
    /// The exact blob whose arrival can change this decision.
    pub(crate) fn blob_hash(&self) -> [u8; 32] {
        match self {
            Self::Descriptor(h) => h.raw,
            Self::Definition(h) => h.raw,
            Self::Key(h) => h.raw,
            Self::Signature(h) => h.raw,
        }
    }
}

type Decision = QuorumOutcome<AdmissionDependency>;

fn proof_decision(result: Result<(), KeyedProofError>) -> Decision {
    let missing = match result {
        Ok(()) => return Decision::Met,
        Err(KeyedProofError::UnavailableKey(k)) => AdmissionDependency::Key(k),
        Err(KeyedProofError::UnavailableSignature(s)) => AdmissionDependency::Signature(s),
        Err(KeyedProofError::Capability(CapabilityProofError::UnavailableDefinition {
            handle,
            ..
        })) => AdmissionDependency::Definition(handle),
        Err(_) => return Decision::Unmet,
    };
    Decision::Undefined(vec![missing])
}

/// Check the actual signed COMMIT against the descriptor of the expected
/// collection. Each binding is an alternative; shares never cross bindings.
/// Direct membership contributes exactly the verified writer root's own share.
pub fn decide_write<R: BlobStoreGet>(
    blobs: &R,
    collection: CollectionHandle,
    commit: &KeyedCommit,
    proofs: &[KeyedCapabilityProof],
) -> QuorumOutcome<AdmissionDependency> {
    let claim = KeyedFoundation::Commit(*commit);
    if claim.collection() != collection {
        return Decision::Unmet;
    }
    if let Err(decision) = write_signature(blobs, &claim) {
        return decision;
    }
    decide_signed_write(blobs, collection, &claim, proofs)
}

/// The signature half of [`decide_write`]: `Ok` when the claim's signature
/// verifies against its key blob and that key is ML-DSA-44, otherwise the
/// decision `decide_write` returns for it. A pass depends only on the claim's
/// bytes and the two content-addressed blobs it names, so it holds for as long
/// as those blobs stay readable.
pub(crate) fn write_signature<R: BlobStoreGet>(
    blobs: &R,
    claim: &KeyedFoundation,
) -> Result<(), Decision> {
    match claim.verified_scheme(blobs) {
        Ok(scheme) if scheme == SCHEME_ML_DSA_44.raw() => Ok(()),
        Err(KeyedCommitVerificationError::KeyUnavailable) => {
            Err(Decision::Undefined(vec![AdmissionDependency::Key(
                claim.public_key(),
            )]))
        }
        Err(KeyedCommitVerificationError::SignatureUnavailable) => {
            Err(Decision::Undefined(vec![AdmissionDependency::Signature(
                claim.signature(),
            )]))
        }
        _ => Err(Decision::Unmet),
    }
}

/// The authority half of [`decide_write`], for a claim whose signature
/// [`write_signature`] has passed: the collection check, then the WRITE
/// decision over the descriptor, its definitions and `proofs`, read afresh.
pub(crate) fn decide_signed_write<R: BlobStoreGet>(
    blobs: &R,
    collection: CollectionHandle,
    claim: &KeyedFoundation,
    proofs: &[KeyedCapabilityProof],
) -> Decision {
    if claim.collection() != collection {
        return Decision::Unmet;
    }
    decide_action(
        blobs,
        collection,
        claim.public_key(),
        ACTION_WRITE,
        proofs,
        AdmissionKind::KeyedFoundation,
    )
}

/// Decide one action for a peer whose identity the transport has already
/// authenticated as the exact key handle. The caller must pass the requested
/// collection and action (for sync, READ or WRITE). Authentication alone
/// supplies no delegation. A root self-share still needs a verified PQ key.
pub fn decide_authenticated_peer<R: BlobStoreGet>(
    blobs: &R,
    collection: CollectionHandle,
    subject: Principal,
    action: Id,
    proofs: &[KeyedCapabilityProof],
) -> QuorumOutcome<AdmissionDependency> {
    decide_subject(
        blobs,
        collection,
        subject,
        action,
        proofs,
        AdmissionKind::AuthenticatedPeer,
    )
}

/// Decide whether a known keyed signer may author keyed COMMITs on
/// `collection`, before it has signed one: exactly the authority
/// [`decide_write`] checks for an actual claim by this key, without a claim.
///
/// This is the pre-append check for a writer that signs only what it then
/// appends, such as an adoption. It is not [`decide_authenticated_peer`] for
/// WRITE: that is the transport's question, where an OPEN binding counts; an
/// OPEN binding never licenses a keyed claim, so it does not count here. The
/// key must be a valid ML-DSA-44 key; a key blob this store does not hold is
/// missing evidence, never a pass.
pub fn decide_keyed_writer<R: BlobStoreGet>(
    blobs: &R,
    collection: CollectionHandle,
    signer: Principal,
    proofs: &[KeyedCapabilityProof],
) -> QuorumOutcome<AdmissionDependency> {
    decide_subject(
        blobs,
        collection,
        signer,
        ACTION_WRITE,
        proofs,
        AdmissionKind::KeyedFoundation,
    )
}

/// Decide a quorum action on a non-collection descriptor. The caller identifies
/// the entity binding its resource (e.g. a vault) and supplies a pure restriction
/// on each verified definition. That entity must be the sole policy carrier.
/// Both the binding and every grant through the invoking subject must pass.
/// A failed path leaves other paths from the same root available. OPEN policies
/// never supply a share. Only `Met` authorizes the requested action.
pub fn decide_resource_action_if<R: BlobStoreGet>(
    blobs: &R,
    descriptor: CollectionHandle,
    carrier: Id,
    subject: Principal,
    action: Id,
    proofs: &[KeyedCapabilityProof],
    accepts: impl Fn(&TribleSet) -> bool,
) -> QuorumOutcome<AdmissionDependency> {
    decide_subject(
        blobs,
        descriptor,
        subject,
        action,
        proofs,
        AdmissionKind::Resource {
            carrier,
            accepts: &accepts,
        },
    )
}

fn decide_subject<R: BlobStoreGet>(
    blobs: &R,
    descriptor: CollectionHandle,
    subject: Principal,
    action: Id,
    proofs: &[KeyedCapabilityProof],
    kind: AdmissionKind<'_>,
) -> Decision {
    match crate::capability::keyed::key(blobs, subject) {
        Ok(key) if key.scheme() == SCHEME_ML_DSA_44.raw() && key.validate().is_ok() => {
            decide_action(blobs, descriptor, subject, action, proofs, kind)
        }
        Err(KeyedProofError::UnavailableKey(k)) => {
            Decision::Undefined(vec![AdmissionDependency::Key(k)])
        }
        _ => Decision::Unmet,
    }
}

#[derive(Clone, Copy)]
enum AdmissionKind<'a> {
    AuthenticatedPeer,
    KeyedFoundation,
    Resource {
        carrier: Id,
        accepts: &'a dyn Fn(&TribleSet) -> bool,
    },
}

fn binding_invokes<R: BlobStoreGet>(
    blobs: &R,
    definition: CapabilityHandle,
    action: Id,
    accepts: &dyn Fn(&TribleSet) -> bool,
) -> Decision {
    match checked_definition(blobs, definition, 0) {
        Ok(def) if accepts(&def) && exists!(pattern!(&def, [{ capability_action: action }])) => {
            Decision::Met
        }
        Ok(_) => Decision::Unmet,
        Err(error) => proof_decision(Err(error)),
    }
}

/// The ML-DSA-44 quorum bindings linked from `resource` by `resource_policy`,
/// each as its definition, threshold and roots. Roots are `None` when the
/// binding's threshold does not fit its distinct roots, which no reader may
/// count. The one interpretation both admission and discovery read.
fn quorum_alternatives<'a>(
    facts: &'a TribleSet,
    resource: Id,
) -> impl Iterator<Item = (CapabilityHandle, u32, Option<BTreeSet<Principal>>)> + 'a {
    find!(
        (binding: Id, definition: CapabilityHandle, threshold: u32),
        pattern!(facts, [
            { resource @ resource_policy: ?binding },
            { ?binding @ metadata::tag: KIND_ML_DSA_44_QUORUM,
                capability_handle: ?definition, admission_invoke_threshold: ?threshold },
        ])
    )
    .map(move |(binding, definition, threshold)| {
        // Only this interpretation of this binding.
        let roots: BTreeSet<_> =
            find!(root: Principal, pattern!(facts, [{ binding @ admission_key_root: ?root }]))
                .collect();
        let valid = validate_threshold("invoke", threshold, roots.len()).is_ok();
        (definition, threshold, valid.then_some(roots))
    })
}

/// The root key handles of every ML-DSA-44 quorum binding the descriptor's
/// collection links, whichever action each binding's definition grants.
///
/// Discovery only: a handle here conveys no authority. It names a key a peer
/// may dial; whether that peer may READ or WRITE is decided afterwards by
/// [`decide_authenticated_peer`] on the exact collection and action, and only
/// `Met` permits anything. One root of a 2-of-3 binding is not admitted by
/// being listed. Empty when the facts have no sole descriptor entity; unlinked
/// bindings, other kinds and bindings whose threshold does not fit their roots
/// contribute nothing. The key schemes are not checked here (that needs the
/// key blobs); admission checks them.
pub fn ml_dsa_44_quorum_roots(descriptor: &TribleSet) -> BTreeSet<Principal> {
    // Returned to the caller as a transient value; nothing is retained.
    let Some(resource) = descriptor::sole_descriptor_entity(descriptor) else {
        return BTreeSet::new();
    };
    quorum_alternatives(descriptor, resource)
        .filter_map(|(_, _, roots)| roots)
        .flatten()
        .collect()
}

/// Whether the descriptor's own collection links, by `resource_policy`, a
/// binding tagged [`KIND_ML_DSA_44_QUORUM`]: what makes it a keyed successor
/// rather than a legacy collection, whatever else the binding holds or lacks
/// (a threshold, a definition, roots). A malformed binding makes a successor
/// nobody is admitted to, never a legacy collection. A tagged entity the
/// descriptor does not link counts for nothing. `false` when the facts have
/// no sole descriptor entity.
///
/// Classification only: admission and discovery still read the well-formed
/// bindings alone ([`ml_dsa_44_bindings`], [`ml_dsa_44_quorum_roots`]). The
/// one predicate a switched node's fold, its legacy maintenance and its READ
/// decide by, so they agree.
pub fn links_ml_dsa_44_quorum(descriptor: &TribleSet) -> bool {
    let Some(resource) = descriptor::sole_descriptor_entity(descriptor) else {
        return false;
    };
    find!(
        binding: Id,
        pattern!(descriptor, [
            { resource @ resource_policy: ?binding },
            { ?binding @ metadata::tag: KIND_ML_DSA_44_QUORUM },
        ])
    )
    .next()
    .is_some()
}

/// One ML-DSA-44 quorum binding as admission reads it.
///
/// `roots` is `None` when the binding's threshold does not fit its distinct
/// roots: no reader may count such a binding, and a display must show it as
/// unresolved rather than as a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyedBinding {
    /// The exact capability definition the binding grants.
    pub definition: CapabilityHandle,
    /// How many distinct roots must agree.
    pub threshold: u32,
    /// The distinct root key handles, when the threshold fits them.
    pub roots: Option<BTreeSet<Principal>>,
}

/// Every ML-DSA-44 quorum binding the descriptor's collection links, read with
/// the same interpretation admission and discovery use. For inspection: a
/// listed binding conveys no authority, and its definition is named by handle
/// only (not fetched). Empty when the facts have no sole descriptor entity.
pub fn ml_dsa_44_bindings(descriptor: &TribleSet) -> Vec<KeyedBinding> {
    let Some(resource) = descriptor::sole_descriptor_entity(descriptor) else {
        return Vec::new();
    };
    quorum_alternatives(descriptor, resource)
        .map(|(definition, threshold, roots)| KeyedBinding {
            definition,
            threshold,
            roots,
        })
        .collect()
}

/// Every ML-DSA-44 quorum binding on a non-collection descriptor whose sole
/// policy carrier is `carrier`, read with the same interpretation
/// [`decide_resource_action_if`] uses. Empty if the descriptor is a collection
/// descriptor, has multiple policy carriers, or names a different carrier.
pub fn ml_dsa_44_resource_bindings(descriptor: &TribleSet, carrier: Id) -> Vec<KeyedBinding> {
    if is_collection(descriptor) || sole_policy_carrier(descriptor) != Some(carrier) {
        return Vec::new();
    }
    quorum_alternatives(descriptor, carrier)
        .map(|(definition, threshold, roots)| KeyedBinding {
            definition,
            threshold,
            roots,
        })
        .collect()
}

/// The root key handles a keyed grant over the resource `descriptor`
/// describes may start at, for any resource kind.
///
/// A descriptor with any collection descriptor entity is read exactly as
/// [`ml_dsa_44_quorum_roots`] reads it. Any other descriptor's own entity is
/// the sole entity carrying [`resource_policy`], and its linked ML-DSA-44
/// quorum bindings give the roots. Two carriers are ambiguous, even with
/// identical policies, and give none, so an unrelated sibling entity's root
/// never authorises the resource. Discovery only, as for
/// [`ml_dsa_44_quorum_roots`]: a listed root conveys no authority.
pub fn ml_dsa_44_grant_roots(descriptor: &TribleSet) -> BTreeSet<Principal> {
    // Returned to the caller as a transient value; nothing is retained.
    if is_collection(descriptor) {
        return ml_dsa_44_quorum_roots(descriptor);
    }
    let Some(resource) = sole_policy_carrier(descriptor) else {
        return BTreeSet::new();
    };
    quorum_alternatives(descriptor, resource)
        .filter_map(|(_, _, roots)| roots)
        .flatten()
        .collect()
}

fn is_collection(descriptor: &TribleSet) -> bool {
    exists!(pattern!(descriptor, [{ _?entity @ metadata::tag: super::KIND_COLLECTION_DESCRIPTOR }]))
}

fn sole_policy_carrier(descriptor: &TribleSet) -> Option<Id> {
    let mut carriers = find!(
        resource: Id,
        pattern!(descriptor, [{ ?resource @ resource_policy: _?binding }])
    );
    let resource = carriers.next()?;
    carriers.all(|other| other == resource).then_some(resource)
}

#[derive(Clone, Copy)]
enum GrantRight {
    Invoke,
    Delegate,
}

/// One proof's share for `subject` from the proof's own root, as admission
/// counts it: `None` when the proof does not name the exact resource and the
/// subject, otherwise its decision on an ML-DSA-44-only prefix.
fn proof_share<R: BlobStoreGet>(
    blobs: &R,
    proof: &KeyedCapabilityProof,
    subject: Principal,
    request: CapabilityRequest,
    accepts: &dyn Fn(&TribleSet) -> bool,
    right: GrantRight,
) -> Option<Decision> {
    if proof.resource() != request.resource() || !proof.delegates().any(|key| key == subject) {
        return None;
    }
    let verified = match right {
        GrantRight::Invoke => proof.verify_prefix(
            blobs,
            proof.root(),
            subject,
            request,
            Some(SCHEME_ML_DSA_44),
            accepts,
        ),
        GrantRight::Delegate => proof.verify_delegation_prefix(
            blobs,
            proof.root(),
            subject,
            request,
            Some(SCHEME_ML_DSA_44),
            accepts,
        ),
    };
    Some(proof_decision(verified))
}

/// One ML-DSA-44 quorum binding's delegation support for a single subject and
/// action.
///
/// `roots` is `None` when the binding's threshold does not fit its distinct
/// roots (unusable by admission). `contributing_roots` lists every distinct
/// binding root from which the subject holds a verified delegation share for
/// the action (including the subject itself when it is a verified root of this
/// binding). `outcome` is this binding's own verdict; shares never cross
/// bindings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyedBindingDelegation {
    pub definition: CapabilityHandle,
    pub threshold: u32,
    pub roots: Option<BTreeSet<Principal>>,
    pub contributing_roots: BTreeSet<Principal>,
    pub outcome: QuorumOutcome<AdmissionDependency>,
}

/// How one subject stands for delegating `action` under a collection's
/// ML-DSA-44 quorum bindings.
///
/// `outcome` is the aggregate quorum verdict across alternatives (`Met` when
/// `subject` alone meets at least one binding's threshold via root self-share
/// and/or verified ML-DSA-44 delegation chains whose leaf definition carries
/// `capability_delegate_action: action`, `Undefined` when missing blobs could
/// still satisfy a binding, and `Unmet` otherwise). OPEN bindings never supply
/// a keyed delegation share.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyedDelegationStanding {
    pub outcome: QuorumOutcome<AdmissionDependency>,
    pub alternatives: Vec<KeyedBindingDelegation>,
}

/// Evaluate how `subject` stands for delegating `action` on `collection` under
/// its resident ML-DSA-44 quorum bindings and the supplied keyed proofs.
pub fn keyed_delegation_standing<R: BlobStoreGet>(
    blobs: &R,
    collection: CollectionHandle,
    subject: Principal,
    action: Id,
    proofs: &[KeyedCapabilityProof],
) -> KeyedDelegationStanding {
    match crate::capability::keyed::key(blobs, subject) {
        Ok(key) if key.scheme() == SCHEME_ML_DSA_44.raw() && key.validate().is_ok() => {}
        Err(KeyedProofError::UnavailableKey(k)) => {
            return KeyedDelegationStanding {
                outcome: Decision::Undefined(vec![AdmissionDependency::Key(k)]),
                alternatives: Vec::new(),
            };
        }
        _ => {
            return KeyedDelegationStanding {
                outcome: Decision::Unmet,
                alternatives: Vec::new(),
            };
        }
    }
    let Ok(blob): Result<Blob<SimpleArchive>, _> = blobs.get(collection) else {
        return KeyedDelegationStanding {
            outcome: Decision::Undefined(vec![AdmissionDependency::Descriptor(collection)]),
            alternatives: Vec::new(),
        };
    };
    if blob.get_handle() != collection {
        return KeyedDelegationStanding {
            outcome: Decision::Unmet,
            alternatives: Vec::new(),
        };
    }
    let Ok(facts) = TribleSet::try_from_blob(blob) else {
        return KeyedDelegationStanding {
            outcome: Decision::Unmet,
            alternatives: Vec::new(),
        };
    };
    let Some(resource) = descriptor::sole_descriptor_entity(&facts) else {
        return KeyedDelegationStanding {
            outcome: Decision::Unmet,
            alternatives: Vec::new(),
        };
    };
    let request = CapabilityRequest::new(collection.into(), action);
    let mut alternatives = Vec::new();
    for (definition, threshold, roots) in quorum_alternatives(&facts, resource) {
        let Some(all_roots) = roots else {
            match binding_invokes(blobs, definition, action, &|_| true) {
                Decision::Met | Decision::Undefined(_) => {
                    alternatives.push(KeyedBindingDelegation {
                        definition,
                        threshold,
                        roots: None,
                        contributing_roots: BTreeSet::new(),
                        outcome: Decision::Unmet,
                    });
                }
                Decision::Unmet => {}
            }
            continue;
        };
        match binding_invokes(blobs, definition, action, &|_| true) {
            Decision::Met => {}
            Decision::Unmet => continue,
            other => {
                alternatives.push(KeyedBindingDelegation {
                    definition,
                    threshold,
                    roots: Some(all_roots),
                    contributing_roots: BTreeSet::new(),
                    outcome: other,
                });
                continue;
            }
        }
        let mut remaining = all_roots.clone();
        let mut contributing_roots = BTreeSet::new(); // Returned transient value.
        if remaining.remove(&subject) {
            contributing_roots.insert(subject);
        }
        let mut pending = Vec::new();
        for proof in proofs {
            let root = proof.root();
            if !remaining.contains(&root) {
                continue;
            }
            let Some(share) =
                proof_share(blobs, proof, subject, request, &|_| true, GrantRight::Delegate)
            else {
                continue;
            };
            match share {
                Decision::Met => {
                    remaining.remove(&root);
                    contributing_roots.insert(root);
                }
                Decision::Unmet => {}
                missing => pending.push((root, missing)),
            }
        }
        let outcome = if contributing_roots.len() as u32 >= threshold {
            Decision::Met
        } else {
            Decision::alternatives(
                pending
                    .into_iter()
                    .filter(|(root, _)| remaining.contains(root))
                    .map(|(_, outcome)| outcome),
            )
        };
        alternatives.push(KeyedBindingDelegation {
            definition,
            threshold,
            roots: Some(all_roots),
            contributing_roots,
            outcome,
        });
    }
    let outcome = Decision::alternatives(alternatives.iter().map(|alt| alt.outcome.clone()));
    KeyedDelegationStanding {
        outcome,
        alternatives,
    }
}

/// How one key stands as a root for one action on a descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RootStanding {
    /// A root of these linked ML-DSA-44 quorum bindings whose definitions
    /// grant the action, each given as `(threshold, distinct roots)`. Each is
    /// an alternative; the key supplies one share toward one of them.
    Root(Vec<(u32, usize)>),
    /// Not a root of any linked ML-DSA-44 binding granting the action. `open`
    /// says that an OPEN binding grants it; an OPEN binding has no roots and
    /// gives no keyed share.
    NotRoot { open: bool },
    /// Evidence this store does not hold could make the key a root.
    Undefined(Vec<AdmissionDependency>),
}

/// Whether `root` is a root of an ML-DSA-44 quorum binding that `collection`'s
/// descriptor links and whose definition grants `action`: the bindings
/// [`decide_write`] and [`decide_authenticated_peer`] count, read the same
/// way. A root of a binding for another action is not a root for this one.
/// The key's own scheme is not checked here; binding roots are ML-DSA-44 by
/// construction, and admission checks each key it counts.
///
/// A reader for the grant command, not a second decision: it reads exactly
/// the bindings `decide_action` reads, and admission stays with the `decide_*`
/// functions.
pub fn keyed_root_standing<R: BlobStoreGet>(
    blobs: &R,
    collection: CollectionHandle,
    root: Principal,
    action: Id,
) -> RootStanding {
    let Ok(blob): Result<Blob<SimpleArchive>, _> = blobs.get(collection) else {
        return RootStanding::Undefined(vec![AdmissionDependency::Descriptor(collection)]);
    };
    let facts = match (blob.get_handle() == collection)
        .then(|| TribleSet::try_from_blob(blob).ok())
        .flatten()
    {
        Some(facts) => facts,
        None => return RootStanding::NotRoot { open: false },
    };
    let Some(resource) = descriptor::sole_descriptor_entity(&facts) else {
        return RootStanding::NotRoot { open: false };
    };
    let open = find!(definition:CapabilityHandle, pattern!(&facts, [
        { resource @ resource_policy: _?binding },
        { _?binding @ metadata::tag:KIND_ADMISSION_POLICY_OPEN, capability_handle:?definition },
    ]))
    .any(|definition| binding_invokes(blobs, definition, action, &|_| true) == Decision::Met);
    let mut bindings = Vec::new();
    let mut missing = Vec::new();
    for (definition, threshold, roots) in quorum_alternatives(&facts, resource) {
        let Some(roots) = roots.filter(|roots| roots.contains(&root)) else {
            continue;
        };
        match binding_invokes(blobs, definition, action, &|_| true) {
            Decision::Met => bindings.push((threshold, roots.len())),
            Decision::Undefined(more) => missing.extend(more),
            _ => {}
        }
    }
    if !bindings.is_empty() {
        RootStanding::Root(bindings)
    } else if !missing.is_empty() {
        RootStanding::Undefined(missing)
    } else {
        RootStanding::NotRoot { open }
    }
}

/// The resident direct grant `root` already issued to `subject` for
/// `capability` on `collection`, if there is one: a proof of exactly one edge,
/// with this resource, this root, this capability definition and this
/// delegate. `Met` names one that verifies as admission's per-proof check for
/// `action` verifies it; `Undefined` one whose evidence this store does not
/// hold (a verified one takes precedence); `Unmet` that there is none. A
/// longer chain ending at `subject`, or a grant from another root, is not this
/// root's direct grant and is never returned.
///
/// A reader for the grant command, not a second decision: each candidate is
/// checked by the same `proof_share` `decide_action` uses, and admission stays
/// with the `decide_*` functions.
pub fn direct_root_grant<'p, R: BlobStoreGet>(
    blobs: &R,
    collection: CollectionHandle,
    root: Principal,
    subject: Principal,
    capability: CapabilityHandle,
    action: Id,
    proofs: &'p [KeyedCapabilityProof],
) -> (
    QuorumOutcome<AdmissionDependency>,
    Option<&'p KeyedCapabilityProof>,
) {
    let request = CapabilityRequest::new(collection.into(), action);
    let mut pending = None;
    for proof in proofs.iter().filter(|proof| {
        proof.root() == root
            && proof.resource() == request.resource()
            && proof.direct_edge() == Some((capability, subject))
    }) {
        match proof_share(blobs, proof, subject, request, &|_| true, GrantRight::Invoke) {
            Some(Decision::Met) => return (Decision::Met, Some(proof)),
            Some(undefined @ Decision::Undefined(_)) if pending.is_none() => {
                pending = Some((undefined, proof))
            }
            _ => {}
        }
    }
    match pending {
        Some((outcome, proof)) => (outcome, Some(proof)),
        None => (Decision::Unmet, None),
    }
}

fn decide_action<R: BlobStoreGet>(
    blobs: &R,
    collection: CollectionHandle,
    subject: Principal,
    action: Id,
    proofs: &[KeyedCapabilityProof],
    kind: AdmissionKind<'_>,
) -> Decision {
    let Ok(blob): Result<Blob<SimpleArchive>, _> = blobs.get(collection) else {
        return Decision::Undefined(vec![AdmissionDependency::Descriptor(collection)]);
    };
    if blob.get_handle() != collection {
        return Decision::Unmet;
    }
    let Ok(facts) = TribleSet::try_from_blob(blob) else {
        return Decision::Unmet;
    };
    let (resource, accepts): (Id, &dyn Fn(&TribleSet) -> bool) = match kind {
        AdmissionKind::Resource { carrier, accepts } => {
            if is_collection(&facts) || sole_policy_carrier(&facts) != Some(carrier) {
                return Decision::Unmet;
            }
            (carrier, accepts)
        }
        _ => {
            let Some(resource) = descriptor::sole_descriptor_entity(&facts) else {
                return Decision::Unmet;
            };
            (resource, &|_| true)
        }
    };
    let open = matches!(kind, AdmissionKind::AuthenticatedPeer).then(|| {
        find!(definition:CapabilityHandle, pattern!(&facts, [
            { resource @ resource_policy: _?binding },
            { _?binding @ metadata::tag:KIND_ADMISSION_POLICY_OPEN, capability_handle:?definition },
        ]))
        .map(|definition| binding_invokes(blobs, definition, action, accepts))
    });
    let quorums = quorum_alternatives(&facts, resource).map(|(definition, threshold, roots)| {
        let Some(mut roots) = roots else {
            return Decision::Unmet;
        };
        match binding_invokes(blobs, definition, action, accepts) {
            Decision::Met => {}
            other => return other,
        }
        let mut supported = u32::from(roots.remove(&subject));
        if supported == threshold {
            return Decision::Met;
        }
        let mut pending = Vec::new(); // Only this interpretation of this binding.
        let request = CapabilityRequest::new(collection.into(), action);
        for proof in proofs {
            let root = proof.root();
            if !roots.contains(&root) {
                continue;
            }
            let Some(share) =
                proof_share(blobs, proof, subject, request, accepts, GrantRight::Invoke)
            else {
                continue;
            };
            match share {
                Decision::Met => {
                    roots.remove(&root);
                    supported += 1;
                    if supported == threshold {
                        return Decision::Met;
                    }
                }
                Decision::Unmet => {}
                missing => pending.push((root, missing)),
            }
        }
        Decision::alternatives(
            pending
                .into_iter()
                .filter(|(root, _)| roots.contains(root))
                .map(|(_, outcome)| outcome),
        )
    });
    Decision::alternatives(open.into_iter().flatten().chain(quorums))
}

#[cfg(test)]
mod tests;
