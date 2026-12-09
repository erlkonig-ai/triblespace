//! Grants gossip by participation (design: grants gossip by participation).
//!
//! A grant over resource R is shown to every node that takes part in R: a
//! root of R, a key named on a delegation-valid grant over R, or a node
//! peered for R that this side sends R to (one that may write R but not read
//! it takes no part). One passive mechanism serves every kind of resource,
//! with no routing by kind and no dial on a grant's behalf.
//!
//! - [`GrantIndex`] holds every grant this host stores, over any resource,
//!   keyed R | proof id, with R's participants. It is the only AUTH tree
//!   that is walked, summarised, listed or reported for health. A
//!   collection's authorization evidence PATCH is admission input only:
//!   unchanged in membership, it is never walked, summarised into a frontier
//!   or compared.
//! - [`Grants`] lists on every connection, as `recon/1` GRANT_ROOTS, the
//!   root and count of R's grants for every R the peer takes part in: when
//!   it opens, whenever one changes, and all of them again every minute
//!   ([`MIN_REPEAT`]). It opens a grant walk over R ([`crate::walk`]) where
//!   the peer's listed root differs from this side's. An entry that still
//!   stands does nothing when it is heard again.
//! - A received grant goes through the walk's [`Gate`]: kept when it names
//!   this node, this node takes part in R, or the link is peered for R
//!   either way, and skipped otherwise, never failing the walk. A kept grant
//!   lands once R's descriptor is resident and it starts at one of R's
//!   roots; until the descriptor arrives it waits in bounded memory
//!   ([`Pending`]), and only that descriptor is fetched for it.
//! - What a stored grant waiting in the index needs (R's descriptor and
//!   name, its definitions) is fetched over `blob/1`, from the peers that
//!   listed R first, when the gate would keep it: it names this node, this
//!   node takes part in R, or a connection is peered for R. A connection
//!   newly peered for R asks that peer first. A peering refused for want of
//!   definitions fetches them the same way.
//! - Every grant walk's end reaches the exchange ([`GrantWalkEnd`]). One that
//!   failed, was refused or could not start, a running walk over R included,
//!   opens again on the same connection after a backoff of 1 s doubling to
//!   60 s, while the peer's listed root still differs; a confirmed walk or a
//!   root change resets it, except that a confirmed walk keeps a retry that
//!   is due or one whose pending grant may still be given up. A pending
//!   grant given up (evicted, or its descriptor found nowhere) opens its
//!   walk again the same way, and a definition found nowhere is asked for
//!   again on the same backoff, so recovery never waits for a listing that
//!   may not change, and never repeats faster than the backoff.
//! - Becoming a participant of R (a grant naming this node landed) walks R
//!   again with every peer whose listed root differs, so the grants skipped
//!   while this node took no part arrive.
//! - Before its first observation a node cannot tell what it takes part in,
//!   so every listed resource counts against the unknown budget. That
//!   observation gives back what was charged for resources the node does take
//!   part in, and what was skipped, or lost on the way, is heard at the
//!   peer's next repeat.
//! - What this side holds of R's grants, and each connected peer's standing
//!   listing of R, is published into health as grant agreement
//!   ([`crate::health::GrantHealth`]); a collection's pair reads its grant
//!   part from there, with no age.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use triblespace_core::blob::Blob;
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::capability::keyed::{KEYED_CAPABILITY_PROOF_MAGIC, KeyedCapabilityProof};
use triblespace_core::capability::{
    CapabilityProof, CapabilityProofId, capability_action, capability_delegate_action,
};
use triblespace_core::collection::successor::ml_dsa_44_grant_roots;
use triblespace_core::collection::{AdmissionPolicy, CollectionHandle};
use triblespace_core::collection::descriptor::{
    ProofEvidenceError, name, resource_grant_policies, validate_proof_for_policies,
};
use triblespace_core::inline::Inline;
use triblespace_core::inline::encodings::hash::Handle;
use triblespace_core::patch::{Blake3Merkle, Entry as PatchEntry, IdentitySchema, PATCH};
use triblespace_core::prelude::{exists, pattern};
use triblespace_core::repo::{BlobStoreGet, BlobStoreList, CapabilityProofRead, StoreChanges};
use triblespace_core::trible::TribleSet;

use triblespace_core::repo::KeyedProofRead;

use crate::channel::{NetEvent, NetEventBatch};
use crate::clock::Mono;
use crate::connection::{ConnectionTable, Link, ReconEvent, Service};
use crate::host::{ActiveCollections, METADATA_BLOB_BYTES, StoreSnapshot};
use crate::patch_repair::PatchSummary;
use crate::protocol::{RawHash, op_get_blob_with_limit};
use crate::recon::{Frame, grant_roots_frames};
use crate::transport::{PeerId, Transport};
use crate::walk::{WalkKind, WalksHandle};

/// Bound on fetching one definition from one key.
const FETCH_DEADLINE: Duration = Duration::from_secs(30);
/// Proofs waiting in memory for their descriptor that one sender keeps,
/// counting each proof against every sender it waits for.
const MAX_PENDING_PER_SENDER: usize = 256;
/// Proofs every sender together keeps waiting in memory.
const MAX_PENDING: usize = 1024;
/// The first wait before a failed grant walk opens again; it doubles with
/// each failure up to [`MAX_RETRY`].
const MIN_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(60);
/// The least time between two opportunities to list everything on one
/// connection, to which up to [`REPEAT_JITTER`] is added each time. One is
/// passed over while frames are queued. Listings are no use of their
/// connection, so they keep none open however often they repeat.
const MIN_REPEAT: Duration = Duration::from_secs(45);
const REPEAT_JITTER: Duration = Duration::from_secs(15);

/// Resources a connection may list that this side takes no part in (a
/// non-syncing grantee learns its grants this way). Reset per connection.
pub(crate) const MAX_UNKNOWN_RESOURCES_PER_LINK: usize = 256;

/// Grants over one resource R: the indexed proofs, keyed R | proof id, and
/// the keys that take part in R.
#[derive(Clone, Debug, Default)]
pub(crate) struct ResourceGrants {
    /// Exact stored proof bytes under R | proof id.
    pub(crate) proofs: GrantProofs,
    /// R's roots, and the root and every delegated key of each indexed
    /// proof, each as its key handle
    /// ([`ed25519_handle`](crate::peer_keys::ed25519_handle)): peers, never
    /// key bytes.
    pub(crate) participants: PATCH<32, IdentitySchema, ()>,
    /// Whether R's descriptor describes a collection, as
    /// [`read_descriptor`] read it once when the entry was made:
    /// descriptors are immutable, so no later reader decodes it again.
    pub(crate) collection: bool,
}

/// Indexed proofs of one resource, keyed R | proof id.
pub(crate) type GrantProofs = PATCH<64, IdentitySchema, Grant, Blake3Merkle>;

/// One grant as gossip carries it, in either proof grammar. The grammars
/// start with distinct 32-byte magics, so decoding dispatches on the bytes
/// alone. A v5 proof names Ed25519 keys, a participant by its key handle
/// ([`ed25519_handle`](crate::peer_keys::ed25519_handle)); a keyed (v6)
/// proof names its root and delegates by key handle already, and none of
/// those handles is ever read as a key. Decoding confers no authority:
/// admission verifies the exact resource and action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Grant {
    V5(CapabilityProof),
    Keyed(KeyedCapabilityProof),
}

/// Keyed proof layout: a header of three fields (magic, resource, root),
/// then one edge of three fields (definition, delegate, signature) per step.
const KEYED_FIELD: usize = 32;
const KEYED_HEADER: usize = 3 * KEYED_FIELD;
const KEYED_EDGE: usize = 3 * KEYED_FIELD;

impl Grant {
    /// The grant these bytes encode, in whichever grammar their magic names.
    pub(crate) fn decode(bytes: &[u8]) -> anyhow::Result<Self> {
        if bytes.get(..KEYED_FIELD) == Some(&KEYED_CAPABILITY_PROOF_MAGIC[..]) {
            return Ok(Self::Keyed(KeyedCapabilityProof::from_bytes(bytes)?));
        }
        Ok(Self::V5(CapabilityProof::from_bytes(bytes)?))
    }

    pub(crate) fn id(&self) -> CapabilityProofId {
        match self {
            Self::V5(proof) => proof.id(),
            Self::Keyed(proof) => proof.id(),
        }
    }

    pub(crate) fn resource(&self) -> CollectionHandle {
        CollectionHandle::new(match self {
            Self::V5(proof) => proof.resource().into_bytes(),
            Self::Keyed(proof) => proof.resource().into_bytes(),
        })
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        match self {
            Self::V5(proof) => proof.as_bytes(),
            Self::Keyed(proof) => proof.as_bytes(),
        }
    }

    /// Each step's edge of a keyed proof.
    fn keyed_edges(proof: &KeyedCapabilityProof) -> impl Iterator<Item = &[u8]> + '_ {
        proof.as_bytes()[KEYED_HEADER..].chunks_exact(KEYED_EDGE)
    }

    /// The root and every delegate, each as its key handle, in chain order.
    pub(crate) fn participants(&self) -> Vec<PeerId> {
        match self {
            Self::V5(proof) => std::iter::once(proof.root_key())
                .chain(proof.delegated_keys())
                .map(|key| crate::peer_keys::ed25519_handle(&key))
                .collect(),
            Self::Keyed(proof) => std::iter::once(proof.root().raw)
                .chain(Self::keyed_edges(proof).map(|edge| {
                    edge[KEYED_FIELD..2 * KEYED_FIELD].try_into().unwrap()
                }))
                .collect(),
        }
    }

    /// Whether a step delegates to the key handle `key`.
    pub(crate) fn names(&self, key: PeerId) -> bool {
        match self {
            Self::V5(proof) => proof
                .prefixes()
                .any(|prefix| crate::peer_keys::ed25519_handle(&prefix.subject()) == key),
            Self::Keyed(_) => self.participants()[1..].contains(&key),
        }
    }

    /// Each step's capability definition, in chain order.
    pub(crate) fn definitions(&self) -> Vec<RawHash> {
        match self {
            Self::V5(proof) => proof.capabilities().map(|handle| handle.raw).collect(),
            Self::Keyed(proof) => Self::keyed_edges(proof)
                .map(|edge| edge[..KEYED_FIELD].try_into().unwrap())
                .collect(),
        }
    }

    /// What must be resident before the grant can be checked at all besides
    /// R's descriptor: a keyed proof's root key and every step's key and
    /// signature, read by their place in the chain. Its definitions are
    /// named by [`Self::definitions`] and are not evidence: a grant lands
    /// without them, as a v5 one does, and the index fetches them. A v5
    /// proof carries its keys and signatures in its bytes.
    pub(crate) fn evidence(&self) -> Vec<RawHash> {
        match self {
            Self::V5(_) => Vec::new(),
            Self::Keyed(proof) => std::iter::once(proof.root().raw)
                .chain(Self::keyed_edges(proof).flat_map(|edge| {
                    [
                        edge[KEYED_FIELD..2 * KEYED_FIELD].try_into().unwrap(),
                        edge[2 * KEYED_FIELD..].try_into().unwrap(),
                    ]
                }))
                .collect(),
        }
    }
}

impl Grant {
    /// The landing event for this grant: the store keeps each grammar its
    /// own way.
    pub(crate) fn into_event(self) -> NetEvent {
        match self {
            Self::V5(proof) => NetEvent::CapabilityProof(proof),
            Self::Keyed(proof) => NetEvent::KeyedProof(proof),
        }
    }
}

impl PartialEq<CapabilityProof> for Grant {
    fn eq(&self, other: &CapabilityProof) -> bool {
        matches!(self, Self::V5(proof) if proof == other)
    }
}

impl From<CapabilityProof> for Grant {
    fn from(proof: CapabilityProof) -> Self {
        Self::V5(proof)
    }
}

impl From<KeyedCapabilityProof> for Grant {
    fn from(proof: KeyedCapabilityProof) -> Self {
        Self::Keyed(proof)
    }
}

/// Why a stored proof is not indexed. Final: proofs, descriptors and
/// definitions are immutable once resident.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Junk {
    /// It starts outside every root R's descriptor declares.
    Root,
    /// A signature in its chain is invalid.
    Signature,
    /// A step confers an action its parent's definition does not delegate.
    Delegation,
    /// A step's definition names no action, or a step extends a parent whose
    /// definition delegates nothing (participation hardening).
    NoActionStep,
}

/// The index's judgement of one stored proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Verdict {
    /// Offered for R, whose participants its keys join.
    Indexed(CollectionHandle),
    /// Never offered and names no participant.
    Junk(Junk),
    /// R's descriptor or a definition is not resident yet: every such
    /// handle, in order. Neither offered nor a source of participants.
    Waiting(Arc<[RawHash]>),
}

/// Every grant this host holds, over any resource R, with R's participants:
/// the one AUTH index for grants (design: grants gossip by participation).
///
/// It is the only AUTH tree that is walked, summarised, listed or reported.
/// A collection's authorization evidence PATCH stays what admission reads,
/// unchanged, and is never walked or summarised as a frontier.
///
/// Grow-only and built incrementally: each stored proof is judged once, and
/// a waiting proof again only when a handle it waits for becomes resident.
/// Indexed and junk verdicts are final; a resident blob that reads but does
/// not decode as an archive judges as one with no facts, while one whose
/// bytes do not read at all leaves the proof waiting on it. Residency is checked in the
/// store's index, so an unrelated arrival reads no blob. A resource's entry is shared, by
/// `Arc`, with the previous index unless one of its grants landed. Nothing is
/// filtered by local selection; participation decides what is offered.
/// Building it reads the store and writes nothing. All its state is
/// persistent PATCHes, so the next observation starts from a clone that
/// shares every node.
#[derive(Clone, Default)]
pub(crate) struct GrantIndex {
    resources: PATCH<32, IdentitySchema, Arc<ResourceGrants>>,
    /// Proof id to verdict.
    verdicts: PATCH<32, IdentitySchema, Verdict>,
    /// Waiting proofs by id.
    waiting_proofs: PATCH<32, IdentitySchema, Grant>,
    /// Missing handle | id of a waiting proof that needs it.
    waiting: PATCH<64, IdentitySchema, ()>,
    /// Proofs judged so far, over the whole incremental chain.
    evaluations: u64,
}

impl GrantIndex {
    /// The index of `snapshot`, from `previous` (the index of an earlier
    /// snapshot of the same store) when given; `changes` classifies what
    /// changed since then.
    ///
    /// Keyed (v6) proofs are read per resource, for every resource the store
    /// lists a keyed proof for, when the store's proofs changed. A resource
    /// needs no entry first: one only keyed grants name is found too.
    pub(crate) fn observe<R>(
        snapshot: &R,
        active: &ActiveCollections,
        previous: Option<&GrantIndex>,
        changes: StoreChanges,
    ) -> anyhow::Result<GrantIndex>
    where
        R: BlobStoreGet + BlobStoreList + CapabilityProofRead + KeyedProofRead,
    {
        let proofs_changed =
            previous.is_none() || changes.contains(StoreChanges::CAPABILITY_PROOFS);
        let blobs_changed = previous.is_none() || changes.contains(StoreChanges::BLOBS);
        let mut index = previous.cloned().unwrap_or_default();
        if blobs_changed {
            // Waiting proofs one of whose handles became resident are judged
            // again; one still missing another handle waits on that.
            // Scratch for this observation: each missing handle's residency
            // is checked once, in handle order.
            let mut ready: Vec<RawHash> = Vec::new();
            let mut checked: Option<(RawHash, bool)> = None;
            for key in index.waiting.iter_ordered() {
                let handle: RawHash = key[..32].try_into().unwrap();
                let arrived = match checked {
                    Some((last, arrived)) if last == handle => arrived,
                    _ => resident(snapshot, handle),
                };
                checked = Some((handle, arrived));
                if arrived {
                    ready.push(key[32..].try_into().unwrap());
                }
            }
            ready.sort_unstable();
            ready.dedup();
            for id in ready {
                let proof = index.unwait(id);
                index.evaluate(snapshot, proof);
            }
        }
        if proofs_changed {
            for proof in snapshot.proofs().map_err(anyhow::Error::new)? {
                let proof = proof.map_err(anyhow::Error::new)?;
                if index.verdicts.get(&proof.id().raw).is_none() {
                    index.evaluate(snapshot, Grant::V5(proof));
                }
            }
        }
        // An active collection takes part through its roots even with no
        // grant; its descriptor is immutable, so this is done once.
        for raw in active.iter_ordered() {
            if index.resources.get(raw).is_some() || !resident(snapshot, *raw) {
                continue;
            }
            // Indexed but unreadable: no entry yet, so the next observation
            // reads it again rather than caching what a failed read implied.
            let Some((descriptor, collection)) = read_descriptor(snapshot, *raw) else {
                continue;
            };
            index.resources.insert(&PatchEntry::with_value(
                raw,
                Arc::new(ResourceGrants::rooted(&descriptor, collection)),
            ));
        }
        // Keyed proofs name their resource, and the store lists the
        // resources they name: every keyed proof is read when the store's
        // proofs change, whatever else names its resource, each judged once.
        let resources = if proofs_changed {
            snapshot
                .keyed_proof_resources()
                .map_err(anyhow::Error::new)?
        } else {
            Vec::new()
        };
        for resource in resources {
            let proofs = snapshot
                .keyed_proofs(resource)
                .map_err(anyhow::Error::new)?;
            for proof in proofs {
                if index.verdicts.get(&proof.id().raw).is_none() {
                    index.evaluate(snapshot, Grant::Keyed(proof));
                }
            }
        }
        Ok(index)
    }

    /// Judge one proof that has no final verdict, and index it if it is
    /// usable (steps 1-5 of the design note).
    fn evaluate<R: BlobStoreGet + BlobStoreList>(&mut self, snapshot: &R, proof: Grant) {
        self.evaluations += 1;
        let id = proof.id().raw;
        let resource = proof.resource();
        let mut missing: Vec<RawHash> = std::iter::once(resource.raw)
            .chain(proof.definitions())
            .chain(proof.evidence())
            .filter(|handle| !resident(snapshot, *handle))
            .collect();
        missing.sort_unstable();
        missing.dedup();
        if !missing.is_empty() {
            self.wait(id, proof, missing);
            return;
        }
        // R's descriptor is indexed but its bytes did not read: that decides
        // nothing about R, so the proof waits on R, and the next observation
        // of the store's blobs (a readable copy arriving) judges it again.
        let Some((descriptor, collection)) = read_descriptor(snapshot, resource.raw) else {
            self.wait(id, proof, vec![resource.raw]);
            return;
        };
        // A definition, key or signature indexed here whose bytes did not
        // read decides nothing either: the proof waits on it alike.
        let mut definitions = Vec::new();
        let mut unread = Vec::new();
        for handle in proof.definitions() {
            match read_facts(snapshot, handle) {
                Some(facts) => definitions.push(facts),
                None => unread.push(handle),
            }
        }
        if !unread.is_empty() {
            unread.sort_unstable();
            unread.dedup();
            self.wait(id, proof, unread);
            return;
        }
        let verdict = match &proof {
            Grant::V5(v5) => judge(snapshot, resource, &descriptor, &definitions, v5),
            Grant::Keyed(keyed) => {
                match judge_keyed(snapshot, resource, &descriptor, &definitions, keyed) {
                    Ok(verdict) => verdict,
                    Err(unread) => {
                        self.wait(id, proof, vec![unread]);
                        return;
                    }
                }
            }
        };
        if verdict == Verdict::Indexed(resource) {
            let mut grants = match self.resources.get(&resource.raw) {
                Some(grants) => ResourceGrants::clone(grants),
                None => ResourceGrants::rooted(&descriptor, collection),
            };
            for key in proof.participants() {
                grants.participants.insert(&PatchEntry::new(&key));
            }
            grants
                .proofs
                .insert(&PatchEntry::with_value(&grant_key(resource, proof.id()), proof));
            self.resources
                .replace(&PatchEntry::with_value(&resource.raw, Arc::new(grants)));
        }
        self.verdicts.replace(&PatchEntry::with_value(&id, verdict));
    }

    /// Keep `proof` waiting for every handle in `missing`.
    fn wait(&mut self, id: RawHash, proof: Grant, missing: Vec<RawHash>) {
        for handle in &missing {
            self.waiting
                .insert(&PatchEntry::new(&waiting_key(*handle, id)));
        }
        self.waiting_proofs
            .replace(&PatchEntry::with_value(&id, proof));
        self.verdicts.replace(&PatchEntry::with_value(
            &id,
            Verdict::Waiting(missing.into()),
        ));
    }

    /// Take a waiting proof out of the waiting sets, for judging again.
    fn unwait(&mut self, id: RawHash) -> Grant {
        if let Some(Verdict::Waiting(missing)) = self.verdicts.get(&id).cloned() {
            for handle in missing.iter() {
                self.waiting.remove(&waiting_key(*handle, id));
            }
        }
        let proof = self
            .waiting_proofs
            .get(&id)
            .cloned()
            .expect("a waiting verdict keeps its proof");
        self.waiting_proofs.remove(&id);
        proof
    }

    /// Root and count of R's indexed grants.
    pub(crate) fn summary(&self, resource: CollectionHandle) -> PatchSummary {
        self.grants(resource)
            .and_then(|grants| {
                grants.proofs.merkle_node(&resource.raw).map(|node| {
                    PatchSummary::new(Some(node.digest()), node.leaf_count())
                        .expect("an indexed resource prefix is nonempty")
                })
            })
            .unwrap_or_else(|| PatchSummary::new(None, 0).expect("the empty summary is canonical"))
    }

    /// R's entry, if it has an indexed grant or is an active collection.
    pub(crate) fn grants(&self, resource: CollectionHandle) -> Option<Arc<ResourceGrants>> {
        self.resources.get(&resource.raw).cloned()
    }

    /// One indexed grant over R.
    pub(crate) fn get(
        &self,
        resource: CollectionHandle,
        id: CapabilityProofId,
    ) -> Option<&Grant> {
        self.resources
            .get(&resource.raw)?
            .proofs
            .get(&grant_key(resource, id))
    }

    /// Whether the peer `key` (a key handle) takes part in R.
    pub(crate) fn participates(&self, resource: CollectionHandle, key: PeerId) -> bool {
        self.resources
            .get(&resource.raw)
            .is_some_and(|grants| grants.participants.get(&key).is_some())
    }

    /// Whether this node takes part in R under either of its handles: its
    /// pile authority's, which v5 grants name, or its transport key's,
    /// which keyed grants name.
    pub(crate) fn participates_here(
        &self,
        resource: CollectionHandle,
        authority: PeerId,
        local: PeerId,
    ) -> bool {
        self.participates(resource, authority) || self.participates(resource, local)
    }

    /// Every resource with an entry, in handle order.
    pub(crate) fn resources(&self) -> impl Iterator<Item = CollectionHandle> + '_ {
        self.resources
            .iter_ordered()
            .map(|raw| CollectionHandle::new(*raw))
    }

    /// Every waiting proof with every handle it waits for, in id order.
    pub(crate) fn waiting(&self) -> impl Iterator<Item = (CapabilityProofId, &[RawHash])> + '_ {
        self.waiting_proofs
            .iter_ordered()
            .filter_map(|id| match self.verdicts.get(id) {
                Some(Verdict::Waiting(missing)) => {
                    Some((CapabilityProofId::new(*id), &missing[..]))
                }
                _ => None,
            })
    }

    /// Every waiting proof itself, with every handle it waits for, in id
    /// order.
    pub(crate) fn waiting_grants(&self) -> impl Iterator<Item = (&Grant, &[RawHash])> + '_ {
        self.waiting_proofs
            .iter_ordered()
            .filter_map(|id| match self.verdicts.get(id) {
                Some(Verdict::Waiting(missing)) => Some((
                    self.waiting_proofs
                        .get(id)
                        .expect("an ordered waiting id holds its proof"),
                    &missing[..],
                )),
                _ => None,
            })
    }

    /// The verdict on one stored proof, once judged.
    pub(crate) fn verdict(&self, id: CapabilityProofId) -> Option<&Verdict> {
        self.verdicts.get(&id.raw)
    }

    /// Proofs judged over the whole incremental chain of this index.
    pub(crate) fn evaluations(&self) -> u64 {
        self.evaluations
    }
}

impl ResourceGrants {
    /// An entry with R's v5 roots as its only participants: the Ed25519
    /// roots of every quorum binding of any entity of R's descriptor. Open
    /// bindings name no root.
    ///
    /// ML-DSA-44 quorum roots are not participants: naming a root in the
    /// descriptor does not make it take part, so it takes no reserved
    /// peering slot. Peering still dials such roots through the
    /// descriptor-root candidate tier (`peering::candidate_order`), and a
    /// root that a keyed grant names takes part through that grant.
    fn rooted(descriptor: &TribleSet, collection: bool) -> Self {
        let mut grants = Self {
            collection,
            ..Self::default()
        };
        for policy in resource_grant_policies(descriptor) {
            for root in policy.roots().unwrap_or_default() {
                grants.participants.insert(&PatchEntry::new(&crate::peer_keys::ed25519_handle(root)));
            }
        }
        grants
    }

    /// The indexed keyed proofs over R, in key order: admission's evidence
    /// for R, pinned with the observation that indexed them.
    pub(crate) fn keyed(&self) -> impl Iterator<Item = &KeyedCapabilityProof> + '_ {
        self.proofs.iter_ordered().filter_map(|key| match self.proofs.get(key) {
            Some(Grant::Keyed(proof)) => Some(proof),
            _ => None,
        })
    }
}

/// Whether the store's index holds `handle`; reads no blob.
fn resident<R: BlobStoreList>(snapshot: &R, handle: RawHash) -> bool {
    snapshot
        .contains_blob(Inline::<Handle<UnknownBlob>>::new(handle))
        .unwrap_or(false)
}

/// R's descriptor as an index entry reads it, decoded once: its facts (none
/// when it does not read as an archive), and whether it describes a
/// collection, an entity tagged as a collection descriptor. A descriptor
/// larger than [`METADATA_BLOB_BYTES`], the bound every reader of resident
/// descriptor metadata decodes under, is not decoded: it has no facts here,
/// so it names no root and describes no collection, as the gate's own read
/// of it ([`keyed_lands`]) decides. `None` when the store indexes R but its
/// bytes do not read (a copy that does not validate): that is no fact about
/// R, and its caller reads it again later.
fn read_descriptor<R: BlobStoreGet>(snapshot: &R, resource: RawHash) -> Option<(TribleSet, bool)> {
    use triblespace_core::collection::KIND_COLLECTION_DESCRIPTOR;
    use triblespace_core::metadata;
    let blob = snapshot
        .get::<Blob<SimpleArchive>, SimpleArchive>(Inline::new(resource))
        .ok()?;
    if blob.bytes.len() as u64 > METADATA_BLOB_BYTES {
        return Some((TribleSet::new(), false));
    }
    let facts: TribleSet = blob.try_from_blob().unwrap_or_default();
    let collection =
        exists!(pattern!(&facts, [{ _?entity @ metadata::tag: KIND_COLLECTION_DESCRIPTOR }]));
    Some((facts, collection))
}

/// The facts of one resident blob, none when its bytes read but do not
/// decode as an archive: that is final. `None` when the store indexes the
/// blob but its bytes do not read (a copy that does not validate): that is
/// no fact about the blob, and its caller reads it again later.
fn read_facts<R: BlobStoreGet>(snapshot: &R, handle: RawHash) -> Option<TribleSet> {
    let blob = snapshot
        .get::<Blob<SimpleArchive>, SimpleArchive>(Inline::new(handle))
        .ok()?;
    Some(blob.try_from_blob().unwrap_or_default())
}

/// The verdict on a proof whose descriptor and definitions are all resident.
/// An unreadable descriptor names no root, and core's delegation check
/// rejects an unreadable definition.
///
/// Admission's own predicate decides root and signatures, and core's
/// delegation check decides attenuation. Participation hardening is local:
/// every step's definition must name an action, and every step after the
/// first must extend a parent whose definition delegates one. Core accepts a
/// step naming no action (it has no action to compare), so without this a
/// grantee with no delegation right could name any key.
fn judge<R: BlobStoreGet>(
    snapshot: &R,
    resource: CollectionHandle,
    descriptor: &TribleSet,
    definitions: &[TribleSet],
    proof: &CapabilityProof,
) -> Verdict {
    match validate_proof_for_policies(resource, resource_grant_policies(descriptor), proof) {
        Ok(()) => {}
        Err(ProofEvidenceError::Invalid(_)) => return Verdict::Junk(Junk::Signature),
        Err(_) => return Verdict::Junk(Junk::Root),
    }
    if proof.validate_delegation(snapshot).is_err() {
        return Verdict::Junk(Junk::Delegation);
    }
    if !hardened(definitions) {
        return Verdict::Junk(Junk::NoActionStep);
    }
    Verdict::Indexed(resource)
}

/// The verdict on a keyed proof whose descriptor, definitions, keys and
/// signatures are all resident: its root must be a root of one of the
/// ML-DSA-44 quorum bindings of R's own entity (`ml_dsa_44_grant_roots`) and
/// every signature in its chain must verify, with the same participation
/// hardening as [`judge`]. Attenuation and the
/// exact action stay admission's (`decide_authenticated_peer`), which
/// verifies the supporting prefix of every proof it is given.
///
/// A key or signature that is resident but does not read decides nothing:
/// it is returned, for the proof to wait on, and read again when the store's
/// blobs next change. One that reads but does not verify or decode is final.
fn judge_keyed<R: BlobStoreGet>(
    snapshot: &R,
    resource: CollectionHandle,
    descriptor: &TribleSet,
    definitions: &[TribleSet],
    proof: &KeyedCapabilityProof,
) -> Result<Verdict, RawHash> {
    use triblespace_core::capability::keyed::KeyedProofError;
    if proof.resource().into_bytes() != resource.raw
        || !ml_dsa_44_grant_roots(descriptor).contains(&proof.root())
    {
        return Ok(Verdict::Junk(Junk::Root));
    }
    match proof.verify_signatures(snapshot) {
        Ok(()) => {}
        Err(KeyedProofError::UnavailableKey(key)) => return Err(key.raw),
        Err(KeyedProofError::UnavailableSignature(signature)) => return Err(signature.raw),
        Err(_) => return Ok(Verdict::Junk(Junk::Signature)),
    }
    if !hardened(definitions) {
        return Ok(Verdict::Junk(Junk::NoActionStep));
    }
    Ok(Verdict::Indexed(resource))
}

/// Participation hardening over a chain's definitions: every step names an
/// action, and every step after the first extends a parent that delegates
/// one.
fn hardened(definitions: &[TribleSet]) -> bool {
    let delegates =
        |definition: &TribleSet| exists!(pattern!(definition, [{ _?step @ capability_delegate_action: _?action }]));
    let names_action = |definition: &TribleSet| {
        delegates(definition)
            || exists!(pattern!(definition, [{ _?step @ capability_action: _?action }]))
    };
    definitions.iter().all(names_action) && definitions.windows(2).all(|steps| delegates(&steps[0]))
}

/// The receiving side of one grant walk over R: which received proofs it
/// keeps and whether a kept one lands now (design: grants gossip by
/// participation).
///
/// A proof is kept when a prefix names this node, this node takes part in R,
/// or the link is peered for R; a proof over another resource or with a bad
/// signature is not. A kept proof lands once R's descriptor is resident and
/// the proof starts at one of R's roots; delegation is the index's concern,
/// not landing's. One whose descriptor is not resident is pending. Whatever
/// is not kept is skipped: it neither fails the walk nor records anything.
pub(crate) struct Gate {
    resource: CollectionHandle,
    /// The walk's link is peered for R.
    peered: bool,
    /// R's grant policies, read once from its resident descriptor; empty
    /// when that blob is no readable descriptor.
    policies: Option<Vec<AdmissionPolicy>>,
}

/// What a grant walk does with a received proof.
#[derive(Debug)]
pub(crate) enum Gated {
    Land(Grant),
    Pending(Grant),
    Skip,
}

impl Gate {
    pub(crate) fn new(resource: CollectionHandle, peered: bool) -> Self {
        Self {
            resource,
            peered,
            policies: None,
        }
    }

    /// Judge one decoded proof against the latest serving observation. The
    /// cheap checks come first, and each kept proof's signatures are
    /// verified once: by admission's predicate where R's descriptor is
    /// resident, on their own where it is not.
    pub(crate) fn admit<R: BlobStoreGet>(
        &mut self,
        snapshot: &StoreSnapshot<R>,
        proof: impl Into<Grant>,
    ) -> Gated {
        let proof = match proof.into() {
            Grant::V5(proof) => proof,
            Grant::Keyed(proof) => return self.admit_keyed(snapshot, proof),
        };
        if proof.resource().into_bytes() != self.resource.raw {
            return Gated::Skip;
        }
        // This node's own participation is its pile authority's.
        let me = snapshot.authority_handle();
        let named = proof
            .prefixes()
            .any(|prefix| crate::peer_keys::ed25519_handle(&prefix.subject()) == me);
        if !named
            && !self.peered
            && !snapshot.grants().participates_here(self.resource, me, snapshot.local())
        {
            return Gated::Skip;
        }
        let resource = self.resource;
        let Some(policies) = self.policies(snapshot) else {
            return match proof.verify_signatures() {
                Ok(()) => Gated::Pending(Grant::V5(proof)),
                Err(_) => Gated::Skip,
            };
        };
        match validate_proof_for_policies(resource, policies.iter().cloned(), &proof) {
            Ok(()) => Gated::Land(Grant::V5(proof)),
            Err(_) => Gated::Skip,
        }
    }

    /// [`Self::admit`] for a keyed proof. It is kept on the same terms, with
    /// this node named by either of its handles: the transport key's, which
    /// keyed grants name, or its pile authority's. A kept proof whose
    /// descriptor, root key or any step's key or signature is not resident
    /// is pending, its signatures unchecked until they are. Once all are, it
    /// lands if it starts at a root of one of R's own ML-DSA-44 quorum bindings
    /// and every signature verifies; otherwise it is skipped. The exact
    /// action stays admission's.
    fn admit_keyed<R: BlobStoreGet>(
        &mut self,
        snapshot: &StoreSnapshot<R>,
        proof: KeyedCapabilityProof,
    ) -> Gated {
        if proof.resource().into_bytes() != self.resource.raw {
            return Gated::Skip;
        }
        let grant = Grant::Keyed(proof);
        let me = snapshot.authority_handle();
        let named = grant.names(snapshot.local()) || grant.names(me);
        let takes_part = snapshot
            .grants()
            .participates_here(self.resource, me, snapshot.local());
        if !named && !self.peered && !takes_part {
            return Gated::Skip;
        }
        match keyed_lands(snapshot, &grant) {
            None => Gated::Pending(grant),
            Some(true) => Gated::Land(grant),
            Some(false) => Gated::Skip,
        }
    }

    /// R's grant policies, once its descriptor is resident.
    fn policies<R: BlobStoreGet>(
        &mut self,
        snapshot: &StoreSnapshot<R>,
    ) -> Option<&[AdmissionPolicy]> {
        if self.policies.is_none() {
            let bytes = snapshot.get_blob(&self.resource.raw)?;
            self.policies = Some(descriptor_policies(bytes, self.resource));
        }
        self.policies.as_deref()
    }
}

/// The grant policies of a resident descriptor: none for a blob larger than
/// any descriptor this node fetches, or one that does not read as an
/// archive.
pub(crate) fn descriptor_policies(
    bytes: anybytes::Bytes,
    resource: CollectionHandle,
) -> Vec<AdmissionPolicy> {
    if bytes.len() as u64 > METADATA_BLOB_BYTES {
        return Vec::new();
    }
    Blob::<SimpleArchive>::with_handle(bytes, Inline::new(resource.raw))
        .try_from_blob::<TribleSet>()
        .map(|facts| resource_grant_policies(&facts).collect())
        .unwrap_or_default()
}

/// What a grant walk tells the grant exchange.
#[derive(Debug)]
pub(crate) enum GrantEvent {
    /// A walk with `peer` kept `proof`, but R's descriptor is not resident
    /// here: it waits in memory until it is.
    Pending { peer: PeerId, proof: Grant },
    /// A grant walk ended, or did not start.
    Ended(GrantWalkEnd),
}

/// How a grant walk with `peer` over R ended, or why it did not start: one
/// for every walk the walks task was asked to open or joined.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GrantWalkEnd {
    pub(crate) peer: PeerId,
    pub(crate) resource: CollectionHandle,
    pub(crate) outcome: GrantOutcome,
    /// Proofs the walk received here and skipped.
    pub(crate) skipped: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GrantOutcome {
    /// Both sides confirmed. `agreed` is what this side holds of what the
    /// walk carried: never a key it skipped or holds pending.
    Confirmed { agreed: PatchSummary },
    /// It ended any other way: failed, cut or timed out.
    Unconfirmed(Option<crate::exchange::Failure>),
    /// The peer refused it.
    Refused,
    /// Another walk with the peer over R took its place.
    Replaced,
    NotStarted(NotStarted),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NotStarted {
    /// No current connection to the peer.
    NoConnection,
    /// A walk with the peer over R is running.
    AlreadyRunning,
    /// This side would neither send nor receive, or no observation yet, or
    /// the queue of walks waiting for the peer is full.
    StartDeclined,
    /// It waits for one of the peer's running grant walks to end.
    Queued,
}

/// Bounds on the grants waiting in memory for their descriptor.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PendingLimits {
    pub(crate) per_sender: usize,
    pub(crate) total: usize,
    pub(crate) bytes: usize,
}

/// Proofs every sender together keeps waiting, in bytes.
const MAX_PENDING_BYTES: usize = 1 << 20;

impl Default for PendingLimits {
    fn default() -> Self {
        Self {
            per_sender: MAX_PENDING_PER_SENDER,
            total: MAX_PENDING,
            bytes: MAX_PENDING_BYTES,
        }
    }
}

/// Grants a walk kept whose resource descriptor is not resident here
/// (design: land only after validation). They wait in memory, never in the
/// pile, each charged to the sender that delivered it, until R's descriptor
/// arrives: then each lands if it starts at one of R's roots and is dropped
/// otherwise. At most [`PendingLimits`] wait, per sender, in all and in
/// bytes. A sender over its own share gives up its oldest; when all of them
/// together are over, the sender holding the most gives up its oldest, so
/// one that floods never evicts another's few. A waiting grant neither
/// admits anything nor names a participant, and a sender's leave with its
/// last connection.
#[derive(Default)]
pub(crate) struct Pending {
    limits: PendingLimits,
    /// Arrival sequence | sender | proof id: arrival order.
    proofs: PATCH<72, IdentitySchema, Grant>,
    bytes: usize,
    next: u64,
}

fn pending_key(seq: u64, sender: PeerId, id: CapabilityProofId) -> [u8; 72] {
    let mut key = [0; 72];
    key[..8].copy_from_slice(&seq.to_be_bytes());
    key[8..40].copy_from_slice(&sender);
    key[40..].copy_from_slice(&id.raw);
    key
}

fn pending_sender(key: &[u8; 72]) -> PeerId {
    key[8..40].try_into().unwrap()
}

impl Pending {
    #[cfg(test)]
    pub(crate) fn new(limits: PendingLimits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    /// Keep `proof` for `sender`. Returns the (sender, resource) of every
    /// grant evicted to make room, `proof` itself when it can never fit.
    pub(crate) fn insert(
        &mut self,
        sender: PeerId,
        proof: Grant,
    ) -> Vec<(PeerId, CollectionHandle)> {
        if self.contains(sender, &proof) {
            return Vec::new();
        }
        let size = proof.as_bytes().len();
        let resource = proof.resource();
        if size > self.limits.bytes || self.limits.per_sender == 0 || self.limits.total == 0 {
            return vec![(sender, resource)];
        }
        let mut evicted = Vec::new();
        while self.kept(sender) >= self.limits.per_sender {
            let Some(gone) = self.evict(|key| pending_sender(key) == sender) else {
                break;
            };
            evicted.push(gone);
        }
        while self.proofs.len() as usize >= self.limits.total
            || self.bytes + size > self.limits.bytes
        {
            let Some(largest) = self.largest(sender) else {
                break;
            };
            let Some(gone) = self.evict(|key| pending_sender(key) == largest) else {
                break;
            };
            evicted.push(gone);
        }
        let key = pending_key(self.next, sender, proof.id());
        self.next += 1;
        self.bytes += size;
        self.proofs.insert(&PatchEntry::with_value(&key, proof));
        evicted
    }

    /// The sender holding the most waiting grants, counting `newcomer`'s
    /// next one; of equals, the one whose oldest waited longest.
    fn largest(&self, newcomer: PeerId) -> Option<PeerId> {
        // Scratch for one insertion, in arrival order: (sender, count).
        let mut counts: Vec<(PeerId, usize)> = Vec::new();
        for key in self.proofs.iter_ordered() {
            let sender = pending_sender(key);
            match counts.iter_mut().find(|(other, _)| *other == sender) {
                Some((_, count)) => *count += 1,
                None => counts.push((sender, 1)),
            }
        }
        let weight = |(sender, count): &(PeerId, usize)| count + usize::from(*sender == newcomer);
        let most = counts.iter().map(weight).max()?;
        counts
            .iter()
            .find(|entry| weight(entry) == most)
            .map(|(sender, _)| *sender)
    }

    /// Drop the oldest grant `which` selects.
    fn evict(&mut self, which: impl Fn(&[u8; 72]) -> bool) -> Option<(PeerId, CollectionHandle)> {
        let key = *self.proofs.iter_ordered().find(|key| which(key))?;
        Some(self.remove(&key))
    }

    fn remove(&mut self, key: &[u8; 72]) -> (PeerId, CollectionHandle) {
        let proof = self.proofs.get(key).expect("a pending key holds its proof");
        let resource = proof.resource();
        self.bytes -= proof.as_bytes().len();
        self.proofs.remove(key);
        (pending_sender(key), resource)
    }

    /// Whether `sender`'s `proof` waits.
    pub(crate) fn contains(&self, sender: PeerId, proof: &Grant) -> bool {
        self.proofs
            .iter()
            .any(|key| pending_sender(key) == sender && key[40..] == proof.id().raw)
    }

    /// How many grants wait for `sender`.
    pub(crate) fn kept(&self, sender: PeerId) -> usize {
        self.proofs
            .iter()
            .filter(|key| pending_sender(key) == sender)
            .count()
    }

    /// How many grants wait, and their bytes.
    #[cfg(test)]
    pub(crate) fn size(&self) -> (usize, usize) {
        (self.proofs.len() as usize, self.bytes)
    }

    /// Drop every grant over `resource`; the senders that delivered them.
    pub(crate) fn give_up(&mut self, resource: CollectionHandle) -> Vec<PeerId> {
        let keys: Vec<[u8; 72]> = self
            .proofs
            .iter()
            .filter(|key| self.proofs.get(key).unwrap().resource() == resource)
            .copied()
            .collect();
        let mut senders: Vec<PeerId> = keys.iter().map(pending_sender).collect();
        for key in keys {
            self.remove(&key);
        }
        senders.sort_unstable();
        senders.dedup();
        senders
    }

    /// Drop every grant `sender` delivered.
    pub(crate) fn forget(&mut self, sender: PeerId) {
        let keys: Vec<[u8; 72]> = self
            .proofs
            .iter()
            .filter(|key| pending_sender(key) == sender)
            .copied()
            .collect();
        for key in keys {
            self.remove(&key);
        }
    }

    /// Every waiting grant with its sender, oldest first.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (PeerId, &Grant)> + '_ {
        self.proofs
            .iter_ordered()
            .map(|key| (pending_sender(key), self.proofs.get(key).unwrap()))
    }

    /// Settle every grant `judge` decides: `Some(true)` lands it,
    /// `Some(false)` drops it, `None` keeps it waiting. Returns those to
    /// land, each once, with every sender that delivered it.
    pub(crate) fn settle(
        &mut self,
        mut judge: impl FnMut(&Grant) -> Option<bool>,
    ) -> Vec<(Grant, Vec<PeerId>)> {
        let mut land: Vec<(Grant, Vec<PeerId>)> = Vec::new();
        let decided: Vec<([u8; 72], bool)> = self
            .proofs
            .iter_ordered()
            .filter_map(|key| judge(self.proofs.get(key).unwrap()).map(|lands| (*key, lands)))
            .collect();
        for (key, lands) in decided {
            if lands {
                let proof = self.proofs.get(&key).unwrap().clone();
                let sender = pending_sender(&key);
                match land.iter_mut().find(|(landing, _)| landing.id() == proof.id()) {
                    Some((_, senders)) => senders.push(sender),
                    None => land.push((proof, vec![sender])),
                }
            }
            self.remove(&key);
        }
        land
    }
}

/// Whether a waiting grant over R lands: `None` while R's descriptor is not
/// resident in `snapshot`, else whether it starts at one of R's roots.
/// `policies` caches each descriptor's policies for one observation.
fn settles<R: BlobStoreGet>(
    snapshot: &StoreSnapshot<R>,
    policies: &mut HashMap<RawHash, Vec<AdmissionPolicy>>,
    proof: &Grant,
) -> Option<bool> {
    let proof = match proof {
        Grant::V5(proof) => proof,
        Grant::Keyed(_) => return keyed_lands(snapshot, proof),
    };
    let resource = CollectionHandle::new(proof.resource().into_bytes());
    if !policies.contains_key(&resource.raw) {
        let bytes = snapshot.get_blob(&resource.raw)?;
        policies.insert(resource.raw, descriptor_policies(bytes, resource));
    }
    let policies = policies[&resource.raw].iter().cloned();
    Some(validate_proof_for_policies(resource, policies, proof).is_ok())
}

/// Whether a keyed grant over R lands: `None` while R's descriptor or any
/// key or signature its chain names is not resident, else whether it starts
/// at a root of one of R's own ML-DSA-44 quorum bindings and every signature
/// verifies. A v5 grant is not decided here.
fn keyed_lands<R: BlobStoreGet>(snapshot: &StoreSnapshot<R>, grant: &Grant) -> Option<bool> {
    let Grant::Keyed(proof) = grant else {
        return Some(false);
    };
    let resource = grant.resource();
    let descriptor = snapshot.get_blob(&resource.raw)?;
    if grant.evidence().iter().any(|handle| snapshot.get_blob(handle).is_none()) {
        return None;
    }
    if descriptor.len() as u64 > METADATA_BLOB_BYTES {
        return Some(false);
    }
    let facts = Blob::<SimpleArchive>::with_handle(descriptor, Inline::new(resource.raw))
        .try_from_blob::<TribleSet>()
        .unwrap_or_default();
    Some(
        ml_dsa_44_grant_roots(&facts).contains(&proof.root())
            && proof.verify_signatures(snapshot.store()).is_ok(),
    )
}

/// The name a resident descriptor gives its resource, if it reads as one.
fn descriptor_name(bytes: anybytes::Bytes, resource: CollectionHandle) -> Option<RawHash> {
    if bytes.len() as u64 > METADATA_BLOB_BYTES {
        return None;
    }
    let facts = Blob::<SimpleArchive>::with_handle(bytes, Inline::new(resource.raw))
        .try_from_blob::<TribleSet>()
        .ok()?;
    name(&facts).ok().flatten().map(|name| name.raw)
}

/// What a grant waiting in memory needs before it can settle: R's
/// descriptor, and a keyed grant's keys and signatures.
fn pending_needs(grant: &Grant) -> Vec<RawHash> {
    let mut needs = vec![grant.resource().raw];
    needs.extend(grant.evidence());
    needs
}

fn waiting_key(handle: RawHash, id: RawHash) -> [u8; 64] {
    let mut key = [0; 64];
    key[..32].copy_from_slice(&handle);
    key[32..].copy_from_slice(&id);
    key
}

fn grant_key(resource: CollectionHandle, id: CapabilityProofId) -> [u8; 64] {
    let mut key = [0; 64];
    key[..32].copy_from_slice(&resource.raw);
    key[32..].copy_from_slice(&id.raw);
    key
}

/// What the grant exchange asks of the host.
#[derive(Debug, Default)]
pub(crate) struct Effects {
    /// Proofs to land in the store.
    pub(crate) land: Vec<Grant>,
    pub(crate) fetch: Vec<Fetch>,
    /// Grant walks to open, by peer and resource.
    pub(crate) walks: Vec<(PeerId, CollectionHandle)>,
}

/// Metadata blobs to fetch, and the keys to ask, in order: what a grant
/// waiting here needs (its resource's descriptor and name, its definitions),
/// or a definition a refused peering waits for. Only keys this node is
/// connected to are asked.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Fetch {
    pub(crate) blobs: Vec<RawHash>,
    pub(crate) sources: Vec<PeerId>,
}

/// The peers to fetch the definitions `proofs` name from: `presenter`, then
/// the handle of each proof's root and delegated keys. v5 proofs name
/// Ed25519 keys, whose handles the ML-DSA-44 sync transport refuses.
pub(crate) fn sources(presenter: PeerId, proofs: &[CapabilityProof]) -> Vec<PeerId> {
    let grants: Vec<Grant> = proofs.iter().cloned().map(Grant::V5).collect();
    grant_sources(presenter, &grants)
}

/// [`sources`] over grants of either grammar: a keyed grant's root and
/// delegates are dialable key handles.
fn grant_sources(presenter: PeerId, grants: &[Grant]) -> Vec<PeerId> {
    let mut sources = vec![presenter];
    for grant in grants {
        for peer in grant.participants() {
            if !sources.contains(&peer) {
                sources.push(peer);
            }
        }
    }
    sources
}

/// One connection's listing state.
struct Listing {
    link: Link,
    /// When everything is listed again.
    repeat_at: Mono,
    /// The summary last listed to the peer, per R.
    sent: PATCH<32, IdentitySchema, PatchSummary>,
    /// The peer's last listed summary, per R: its standing statement of what
    /// it holds of R's grants, for the life of the connection.
    listed: PATCH<32, IdentitySchema, PatchSummary>,
    /// The peer summary a walk over R was last opened for.
    opened: PATCH<32, IdentitySchema, PatchSummary>,
    /// Listed resources this side took no part in when first heard, charged
    /// to the connection's budget before they are kept.
    unknown: PATCH<32, IdentitySchema, ()>,
    /// The resources the connection is peered for, whichever way they flow:
    /// a walk over one keeps all of its grants.
    peered: PATCH<32, IdentitySchema, (), Blake3Merkle>,
    /// The resources the connection is peered for with this side sending
    /// them: the peer takes part in those, is listed them and sent their
    /// grants. A peer that may write R but not read it is not.
    serves: PATCH<32, IdentitySchema, (), Blake3Merkle>,
    /// Walks over R to open again after a failure, with their backoff.
    retries: PATCH<32, IdentitySchema, Retry>,
    /// Resources a walk delivered a grant over that waits for its
    /// descriptor, until that walk's end: a confirmed end keeps the backoff
    /// while a give-up may still follow.
    held_back: PATCH<32, IdentitySchema, ()>,
    /// What this side held of R's grants when the last walk over R
    /// confirmed.
    agreed: PATCH<32, IdentitySchema, PatchSummary>,
    /// Grant health counters per R.
    counters: PATCH<32, IdentitySchema, Counters>,
}

/// Grant health counters for one connection and resource.
#[derive(Clone, Copy, Debug, Default)]
struct Counters {
    ends: crate::health::Ends,
    skipped: u64,
    pending: u64,
    retries: u64,
}

/// A backoff for one connection and resource.
#[derive(Clone, Copy, Debug)]
struct Retry {
    /// The wait before the next attempt, doubled by each failure.
    delay: Duration,
    /// When it falls due; none while the attempt it started runs.
    at: Option<Mono>,
    /// This side's root when it was scheduled: a change resets the backoff.
    local: PatchSummary,
    /// Scheduled because a blob a stored grant waits for was found nowhere:
    /// the backoff is kept between attempts, so the fetch is asked again on
    /// it, not every second.
    fetch: bool,
}

impl Listing {
    fn new(link: Link) -> Self {
        Self {
            link,
            repeat_at: next_repeat(crate::clock::mono_now()),
            sent: PATCH::new(),
            listed: PATCH::new(),
            opened: PATCH::new(),
            unknown: PATCH::new(),
            peered: PATCH::new(),
            serves: PATCH::new(),
            retries: PATCH::new(),
            held_back: PATCH::new(),
            agreed: PATCH::new(),
            counters: PATCH::new(),
        }
    }

    /// Change R's counters.
    fn count(&mut self, resource: CollectionHandle, change: impl FnOnce(&mut Counters)) {
        let mut counters = self.counters.get(&resource.raw).copied().unwrap_or_default();
        change(&mut counters);
        self.counters
            .replace(&PatchEntry::with_value(&resource.raw, counters));
    }

    /// Open the walk over R again after a backoff: 1 s after the first
    /// failure, doubling to 60 s. `fetch` marks a retry of a fetch.
    fn schedule(&mut self, resource: CollectionHandle, local: PatchSummary, fetch: bool, now: Mono) {
        let previous = self.retries.get(&resource.raw).copied();
        let delay = previous.map_or(MIN_RETRY, |retry| (retry.delay * 2).min(MAX_RETRY));
        let retry = Retry {
            delay,
            at: Some(now + delay),
            local,
            fetch: fetch || previous.is_some_and(|retry| retry.fetch),
        };
        self.retries
            .replace(&PatchEntry::with_value(&resource.raw, retry));
    }

    /// Open a walk over R if the peer's listed root differs from `local`
    /// and no walk was opened for that root yet.
    fn reopen(&mut self, resource: CollectionHandle, local: PatchSummary) -> bool {
        let Some(theirs) = self.listed.get(&resource.raw).copied() else {
            return false;
        };
        if theirs == local || self.opened.get(&resource.raw) == Some(&theirs) {
            return false;
        }
        self.opened
            .replace(&PatchEntry::with_value(&resource.raw, theirs));
        true
    }
}

/// When a connection listed on at `now` is listed everything again.
fn next_repeat(now: Mono) -> Mono {
    now + MIN_REPEAT + REPEAT_JITTER.mul_f64(rand::random())
}

/// The grant exchange of one node (design: grants gossip by participation):
/// on every connection each side lists, as GRANT_ROOTS, the root and count
/// of its grants over every resource R the other takes part in, sent on
/// opening, whenever one changes, and all of them again every minute
/// ([`MIN_REPEAT`]), so that an entry the other side skipped or lost is heard
/// on the same connection. Hearing one again that still stands does
/// nothing. Where the peer's listed root differs
/// from this side's, a grant walk over R opens, once per connection,
/// resource and listed root. Nobody dials on a grant's behalf.
///
/// The peer takes part in R when it is a root of R, a key named on a grant
/// over R the index holds, or peered for R on that connection with this side
/// sending R to it. A listing
/// for an R this side takes no part in is still heard (a non-syncing
/// grantee learns its grants this way), within
/// [`MAX_UNKNOWN_RESOURCES_PER_LINK`] such resources per connection, charged
/// before anything is kept.
///
/// Grants a walk kept but cannot validate wait in [`Pending`]. A stored
/// grant the index cannot judge yet, because R's descriptor or a definition
/// is not resident, and that a walk's gate would keep (it names this node,
/// this node takes part in R, or a connection is peered for R), has every
/// missing handle fetched at once, from the connected peers that listed R
/// first, and R's name with them once its descriptor is resident; the same
/// happens for a waiting grant whenever a peer lists its R or a connection
/// becomes peered for it.
pub(crate) struct Grants<R> {
    /// This node's transport id, never a source to fetch from. Which grants
    /// are this node's own follows its pile authority instead
    /// ([`StoreSnapshot::authority_handle`]).
    local: PeerId,
    snapshot: Option<StoreSnapshot<R>>,
    /// By connection id.
    listings: HashMap<u64, Listing>,
    /// Grants walks kept whose descriptor is not resident here.
    waiting: Pending,
    /// Stored grants waiting in the index whose missing handles were asked
    /// for, by proof id.
    asked: PATCH<32, IdentitySchema, ()>,
    /// Grant agreement changed since it was last published.
    changed: bool,
}

impl<R: BlobStoreGet + Clone> Grants<R> {
    pub(crate) fn new(local: PeerId) -> Self {
        Self {
            local,
            snapshot: None,
            listings: HashMap::new(),
            waiting: Pending::default(),
            asked: PATCH::new(),
            changed: false,
        }
    }

    /// The grants walks kept that wait for their descriptor.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> &Pending {
        &self.waiting
    }

    /// Publish grant agreement into `health`, if anything changed since the
    /// last call: for every active collection and every resource listed to or
    /// by a connected peer, the root and count of its grants in the index
    /// here and each such peer's standing listing of it, from the peer's
    /// newest connection. Returns whether it did.
    pub(crate) fn publish(&mut self, health: &crate::health::Health) -> bool {
        if !std::mem::take(&mut self.changed) {
            return false;
        }
        let grants = self.health();
        let named_unselected = self.named_unselected();
        health.update(|health| {
            health.grants = grants;
            health.named_unselected = named_unselected;
        });
        true
    }

    /// Collections an indexed grant names this node on that it has not
    /// selected, in handle order.
    fn named_unselected(&self) -> Vec<CollectionHandle> {
        let Some(snapshot) = &self.snapshot else {
            return Vec::new();
        };
        let index = snapshot.grants();
        let me = snapshot.authority_handle();
        index
            .resources()
            // The entry's fact about R's immutable descriptor, first: it costs
            // one lookup, and a node granted many non-collection resources
            // passes the per-resource queries below for none of them.
            .filter(|resource| {
                index
                    .grants(*resource)
                    .is_some_and(|grants| grants.collection)
            })
            .filter(|resource| {
                index.participates_here(*resource, me, snapshot.local())
                    && snapshot.selected(*resource).is_none()
            })
            .filter(|resource| {
                index.grants(*resource).is_some_and(|grants| {
                    grants.proofs.iter_ordered().any(|key| {
                        let grant = grants
                            .proofs
                            .get(key)
                            .expect("an ordered grant key holds its proof");
                        grant.names(me)
                            || (matches!(grant, Grant::Keyed(_)) && grant.names(self.local))
                    })
                })
            })
            .collect()
    }

    fn health(&self) -> Vec<crate::health::GrantHealth> {
        use crate::health::{GrantHealth, GrantPeerHealth};
        let Some(snapshot) = &self.snapshot else {
            return Vec::new();
        };
        let index = snapshot.grants();
        // Scratch for this publication only: each peer's newest connection
        // and the resources to report.
        let mut newest: BTreeMap<PeerId, &Listing> = BTreeMap::new();
        for listing in self.listings.values() {
            let peer = listing.link.peer();
            if newest
                .get(&peer)
                .is_none_or(|kept| kept.link.id() < listing.link.id())
            {
                newest.insert(peer, listing);
            }
        }
        let mut resources: BTreeSet<RawHash> = snapshot.active().map(|c| c.raw).collect();
        for listing in newest.values() {
            resources.extend(listing.listed.iter_ordered().copied());
            resources.extend(listing.sent.iter_ordered().copied());
            resources.extend(listing.counters.iter_ordered().copied());
        }
        resources
            .into_iter()
            .map(|raw| {
                let resource = CollectionHandle::new(raw);
                let peers = newest
                    .iter()
                    .filter(|(_, listing)| {
                        listing.listed.get(&raw).is_some()
                            || listing.sent.get(&raw).is_some()
                            || listing.counters.get(&raw).is_some()
                    })
                    .map(|(peer, listing)| {
                        let counters = listing.counters.get(&raw).copied().unwrap_or_default();
                        GrantPeerHealth {
                            peer: *peer,
                            listed: listing.listed.get(&raw).copied(),
                            agreed: listing.agreed.get(&raw).copied(),
                            ends: counters.ends,
                            skipped: counters.skipped,
                            pending: counters.pending,
                            retries: counters.retries,
                        }
                    })
                    .collect();
                GrantHealth {
                    resource,
                    local: index.summary(resource),
                    peers,
                }
            })
            .collect()
    }

    /// Hear one connection event: list on opening, forget on closing, and
    /// hear the peer's GRANT_ROOTS.
    ///
    /// A stored grant waiting here is fetched for once, when first
    /// observed, from whoever is connected then. A peer the grant names
    /// (its root or a delegate) that connects later is asked at once, first:
    /// nothing else asks it when no listing names the grant's resource.
    pub(crate) fn event(&mut self, event: &ReconEvent) -> Effects {
        match event {
            ReconEvent::Opened(link) => {
                self.changed = true;
                let mut effects = Effects::default();
                if !link.closed() {
                    self.listings.insert(link.id(), Listing::new(link.clone()));
                    self.list(link.id(), false);
                    effects.fetch = self.named(link.peer());
                }
                effects
            }
            // Keys are free, so a grant waits in memory only while its
            // sender stays connected.
            ReconEvent::Closed(link) => {
                self.changed = true;
                self.listings.remove(&link.id());
                let sender = link.peer();
                if !self
                    .listings
                    .values()
                    .any(|listing| listing.link.peer() == sender)
                {
                    self.waiting.forget(sender);
                }
                Effects::default()
            }
            ReconEvent::Frame(link, Frame::GrantRoots(roots)) => self.hear(link.id(), roots),
            ReconEvent::Frame(..) => Effects::default(),
        }
    }

    fn summary(&self, resource: CollectionHandle) -> PatchSummary {
        self.snapshot.as_ref().map_or_else(
            || PatchSummary::new(None, 0).expect("the empty summary is canonical"),
            |snapshot| snapshot.grants().summary(resource),
        )
    }

    fn takes_part(&self, resource: CollectionHandle) -> bool {
        self.snapshot.as_ref().is_some_and(|snapshot| {
            snapshot.grants().participates_here(
                resource,
                snapshot.authority_handle(),
                snapshot.local(),
            )
        })
    }

    /// This node's pile authority ([`StoreSnapshot::authority_handle`]), the
    /// identity a grant names this node by, once a snapshot is observed.
    fn authority(&self) -> Option<PeerId> {
        self.snapshot.as_ref().map(StoreSnapshot::authority_handle)
    }

    /// The peer's GRANT_ROOTS: keep each listed root, within the unknown
    /// budget, open a walk where it differs from this side's, and fetch what
    /// grants over a listed R waiting here need from this peer first.
    /// An entry that says what already stands says nothing: a walk that
    /// failed keeps its backoff, and nothing is fetched again before it.
    fn hear(&mut self, id: u64, roots: &[(CollectionHandle, PatchSummary)]) -> Effects {
        let mut effects = Effects::default();
        let mut heard = Vec::new();
        for (resource, theirs) in roots {
            let (resource, theirs) = (*resource, *theirs);
            let local = self.summary(resource);
            let takes_part = self.takes_part(resource);
            let Some(listing) = self.listings.get_mut(&id) else {
                return effects;
            };
            let standing = listing.listed.get(&resource.raw);
            if standing == Some(&theirs) {
                continue;
            }
            let known = takes_part
                || listing.peered.get(&resource.raw).is_some()
                || standing.is_some();
            if !known {
                // Before the first observation this counts resources this
                // side does take part in, and skips them past the budget.
                // That observation gives their slots back; what was skipped,
                // or is joined only later, is heard at the peer's next
                // repeat.
                if listing.unknown.len() as usize >= MAX_UNKNOWN_RESOURCES_PER_LINK {
                    continue;
                }
                listing.unknown.insert(&PatchEntry::new(&resource.raw));
            }
            // A root change resets the backoff.
            listing.retries.remove(&resource.raw);
            self.changed = true;
            listing
                .listed
                .replace(&PatchEntry::with_value(&resource.raw, theirs));
            if listing.reopen(resource, local) {
                effects.walks.push((listing.link.peer(), resource));
            }
            heard.push((listing.link.peer(), resource));
        }
        for (peer, resource) in heard {
            effects.fetch.extend(self.needed(resource, &[peer]));
        }
        effects
    }

    /// The connected peers that listed R.
    fn listers(&self, resource: CollectionHandle) -> Vec<PeerId> {
        let mut listers: Vec<PeerId> = self
            .listings
            .values()
            .filter(|listing| listing.listed.get(&resource.raw).is_some())
            .map(|listing| listing.link.peer())
            .collect();
        listers.sort_unstable();
        listers.dedup();
        listers
    }

    /// What every grant over R waiting here needs, asked of `first` and then
    /// of each grant's own keys: the index's missing handles, with R's name
    /// once its descriptor is resident, and a pending grant's descriptor.
    fn needed(&self, resource: CollectionHandle, first: &[PeerId]) -> Vec<Fetch> {
        let Some(snapshot) = &self.snapshot else {
            return Vec::new();
        };
        let mut fetches = Vec::new();
        for (proof, missing) in snapshot.grants().waiting_grants() {
            if proof.resource() == resource && self.wanted(proof) {
                fetches.extend(self.fetch(proof, missing.iter().copied(), true, first));
            }
        }
        for (_, proof) in self.waiting.iter() {
            if proof.resource() == resource {
                fetches.extend(self.fetch(proof, pending_needs(proof), false, first));
            }
        }
        fetches
    }

    /// What every stored grant waiting here that names `peer` needs, asked
    /// of `peer` first.
    fn named(&self, peer: PeerId) -> Vec<Fetch> {
        let Some(snapshot) = &self.snapshot else {
            return Vec::new();
        };
        let mut fetches = Vec::new();
        for (proof, missing) in snapshot.grants().waiting_grants() {
            if proof.participants().contains(&peer) && self.wanted(proof) {
                fetches.extend(self.fetch(proof, missing.iter().copied(), true, &[peer]));
            }
        }
        fetches
    }

    /// Whether this node wants a grant completed: one a walk's [`Gate`]
    /// would keep, so every grant that lands here through a walk is. It
    /// names this node, is over a resource this node takes part in, or over
    /// one a connection is peered for, whichever way it flows.
    fn wanted(&self, proof: &Grant) -> bool {
        let resource = proof.resource();
        let me = self.authority();
        me.is_some_and(|me| proof.names(me))
            || (matches!(proof, Grant::Keyed(_)) && proof.names(self.local))
            || self.takes_part(resource)
            || self
                .listings
                .values()
                .any(|listing| listing.peered.get(&resource.raw).is_some())
    }

    /// Fetch `missing` and whatever else of `proof`'s descriptor and, with
    /// `definitions`, its definitions is not resident, with R's name once
    /// the descriptor is, so R can be presented, from `first`, R's listers
    /// and the proof's keys. R's other definitions wait for its selection,
    /// like the rest of its metadata. A grant that waits for its descriptor
    /// has only that fetched: what its steps name is fetched once it
    /// started at one of R's roots and landed.
    fn fetch(
        &self,
        proof: &Grant,
        missing: impl IntoIterator<Item = RawHash>,
        definitions: bool,
        first: &[PeerId],
    ) -> Option<Fetch> {
        let snapshot = self.snapshot.as_ref()?;
        let resource = proof.resource();
        let resident = |handle: &RawHash| snapshot.get_blob(handle).is_some();
        let named = definitions.then(|| proof.definitions());
        let mut blobs: Vec<RawHash> = missing
            .into_iter()
            .chain(named.into_iter().flatten())
            .collect();
        if let Some(descriptor) = snapshot.get_blob(&resource.raw) {
            blobs.extend(descriptor_name(descriptor, resource));
        }
        blobs.retain(|handle| !resident(handle));
        blobs.sort_unstable();
        blobs.dedup();
        if blobs.is_empty() {
            return None;
        }
        let mut keys: Vec<PeerId> = first.to_vec();
        keys.extend(self.listers(resource));
        keys.extend(grant_sources(proof.participants()[0], std::slice::from_ref(proof)));
        let mut sources = Vec::new();
        for key in keys {
            if key != self.local && !sources.contains(&key) {
                sources.push(key);
            }
        }
        Some(Fetch { blobs, sources })
    }

    /// List to connection `id` the root of every R its peer takes part in
    /// that changed since it was last listed there, or of every one with
    /// `repeat`. Nothing is listed before the first observation.
    fn list(&mut self, id: u64, repeat: bool) {
        let Some(snapshot) = &self.snapshot else {
            return;
        };
        let index = snapshot.grants();
        let Some(listing) = self.listings.get_mut(&id) else {
            return;
        };
        let peer = listing.link.peer();
        let served = listing
            .serves
            .iter_ordered()
            .map(|raw| CollectionHandle::new(*raw))
            .filter(|resource| index.grants(*resource).is_none());
        let resources = index
            .resources()
            .filter(|resource| {
                index.participates(*resource, peer)
                    || listing.serves.get(&resource.raw).is_some()
            })
            .chain(served)
            .collect::<Vec<_>>();
        let mut roots = Vec::new();
        for resource in resources {
            let summary = index.summary(resource);
            if repeat || listing.sent.get(&resource.raw) != Some(&summary) {
                listing
                    .sent
                    .replace(&PatchEntry::with_value(&resource.raw, summary));
                roots.push((resource, summary));
            }
        }
        for frame in grant_roots_frames(&roots) {
            listing.link.send(frame);
        }
    }

    /// The resources each connection is peered for, by connection id. A
    /// connection newly peered for R lists R and walks R again where the
    /// peer's root still differs: grants it skipped before the peering
    /// existed are offered again. What grants over R stored here wait for,
    /// now wanted, is fetched from that peer first.
    pub(crate) fn peered(
        &mut self,
        peered: impl IntoIterator<Item = (u64, CollectionHandle, bool)>,
    ) -> Effects {
        self.changed = true;
        // Scratch for this call: per connection, every peered resource and
        // those this side sends.
        type Set = PATCH<32, IdentitySchema, (), Blake3Merkle>;
        let mut now: HashMap<u64, (Set, Set)> = HashMap::new();
        for (id, resource, sends) in peered {
            let (all, serves) = now.entry(id).or_default();
            all.insert(&PatchEntry::new(&resource.raw));
            if sends {
                serves.insert(&PatchEntry::new(&resource.raw));
            }
        }
        let mut effects = Effects::default();
        let ids: Vec<u64> = self.listings.keys().copied().collect();
        for id in ids {
            let (resources, serves) = now.remove(&id).unwrap_or_default();
            let fresh: Vec<CollectionHandle> = {
                let listing = &self.listings[&id];
                if resources.merkle_root() == listing.peered.merkle_root()
                    && serves.merkle_root() == listing.serves.merkle_root()
                {
                    continue;
                }
                resources
                    .iter_ordered()
                    .filter(|raw| listing.peered.get(raw).is_none())
                    .map(|raw| CollectionHandle::new(*raw))
                    .collect()
            };
            let locals: Vec<PatchSummary> =
                fresh.iter().map(|resource| self.summary(*resource)).collect();
            let listing = self.listings.get_mut(&id).unwrap();
            let peer = listing.link.peer();
            listing.peered = resources;
            listing.serves = serves;
            for (resource, local) in fresh.iter().copied().zip(locals) {
                listing.opened.remove(&resource.raw);
                if listing.reopen(resource, local) {
                    effects.walks.push((peer, resource));
                }
            }
            self.list(id, false);
            for resource in fresh {
                effects.fetch.extend(self.needed(resource, &[peer]));
            }
        }
        effects
    }

    /// When a connection is next listed everything again.
    pub(crate) fn repeat_deadline(&self) -> Option<Mono> {
        self.listings.values().map(|listing| listing.repeat_at).min()
    }

    /// List everything again on each connection whose time has come: what
    /// changed since it was listed was sent then, and what did not may never
    /// have been heard. A connection with frames still queued passes this
    /// time over: its peer reads slowly, and repeats would pile up behind
    /// what it has not read yet.
    pub(crate) fn repeat(&mut self, now: Mono) {
        let due: Vec<u64> = self
            .listings
            .iter()
            .filter(|(_, listing)| listing.repeat_at <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in due {
            let listing = self.listings.get_mut(&id).unwrap();
            listing.repeat_at = next_repeat(now);
            if listing.link.queued() == 0 {
                self.list(id, true);
            }
        }
    }

    /// When the next retry is due, if one is scheduled.
    pub(crate) fn deadline(&self) -> Option<Mono> {
        self.listings
            .values()
            .flat_map(|listing| {
                listing
                    .retries
                    .iter()
                    .filter_map(|key| listing.retries.get(key).unwrap().at)
            })
            .min()
    }

    /// Take the retries due at `now`: walk R again where the peer's listed
    /// root still differs, and fetch again what grants over R waiting here
    /// need, from that peer first.
    pub(crate) fn retry(&mut self, now: Mono) -> Effects {
        let mut effects = Effects::default();
        let ids: Vec<u64> = self.listings.keys().copied().collect();
        for id in ids {
            let due: Vec<CollectionHandle> = {
                let listing = &self.listings[&id];
                listing
                    .retries
                    .iter()
                    .filter(|key| {
                        listing
                            .retries
                            .get(key)
                            .unwrap()
                            .at
                            .is_some_and(|at| at <= now)
                    })
                    .map(|key| CollectionHandle::new(*key))
                    .collect()
            };
            for resource in due {
                let local = self.summary(resource);
                let listing = self.listings.get_mut(&id).unwrap();
                let peer = listing.link.peer();
                let mut retry = *listing.retries.get(&resource.raw).unwrap();
                retry.at = None;
                if listing.reopen(resource, local) {
                    listing
                        .retries
                        .replace(&PatchEntry::with_value(&resource.raw, retry));
                    listing.count(resource, |counters| counters.retries += 1);
                    self.changed = true;
                    effects.walks.push((peer, resource));
                } else if retry.fetch {
                    // The fetch below runs; its backoff is kept for the next
                    // time it finds nothing.
                    listing
                        .retries
                        .replace(&PatchEntry::with_value(&resource.raw, retry));
                } else {
                    listing.retries.remove(&resource.raw);
                }
                effects.fetch.extend(self.needed(resource, &[peer]));
            }
        }
        effects
    }

    /// A fetch of `handle` found it at no source. Pending grants over the
    /// resource it describes are given up, and their senders' walks over it
    /// open again after a backoff; stored grants waiting for it are fetched
    /// again from their listers then.
    pub(crate) fn fetch_failed(&mut self, handle: RawHash, now: Mono) -> Effects {
        let resource = CollectionHandle::new(handle);
        for sender in self.waiting.give_up(resource) {
            self.give_up(sender, resource, now);
        }
        let waiting: Vec<CollectionHandle> = self
            .snapshot
            .as_ref()
            .map(|snapshot| {
                snapshot
                    .grants()
                    .waiting_grants()
                    .filter(|(_, missing)| missing.contains(&handle))
                    .map(|(proof, _)| proof.resource())
                    .collect()
            })
            .unwrap_or_default();
        for resource in waiting {
            let local = self.summary(resource);
            for listing in self.listings.values_mut() {
                if listing.listed.get(&resource.raw).is_some() {
                    listing.schedule(resource, local, true, now);
                }
            }
        }
        Effects::default()
    }

    /// A grant walk ended: a confirmed one resets the backoff, unless a
    /// retry is already due or the walk delivered a grant that waits for its
    /// descriptor, whose give-up may still follow; one that failed, was
    /// refused or could not start opens again after it. So does one asked
    /// for while another with the peer over R ran, which may have walked an
    /// older listed root: never at once, which would race that walk's end.
    /// A replaced or queued one changes nothing.
    fn ended(&mut self, end: GrantWalkEnd, now: Mono) {
        let local = self.summary(end.resource);
        let raw = end.resource.raw;
        self.changed = true;
        for listing in self.listings.values_mut() {
            if listing.link.peer() != end.peer {
                continue;
            }
            listing.count(end.resource, |counters| {
                counters.skipped += end.skipped;
                match end.outcome {
                    GrantOutcome::Confirmed { .. } => counters.ends.ended(now, true),
                    GrantOutcome::Unconfirmed(_) | GrantOutcome::Refused => {
                        counters.ends.ended(now, false)
                    }
                    GrantOutcome::Replaced | GrantOutcome::NotStarted(_) => {}
                }
            });
            match end.outcome {
                GrantOutcome::Confirmed { agreed } => {
                    let held_back = listing.held_back.get(&raw).is_some();
                    listing.held_back.remove(&raw);
                    let due = listing
                        .retries
                        .get(&raw)
                        .is_some_and(|retry| retry.at.is_some());
                    if !due && !held_back {
                        listing.retries.remove(&raw);
                    }
                    listing
                        .agreed
                        .replace(&PatchEntry::with_value(&raw, agreed));
                }
                GrantOutcome::Unconfirmed(_) | GrantOutcome::Refused => {
                    listing.held_back.remove(&raw);
                    listing.opened.remove(&raw);
                    listing.schedule(end.resource, local, false, now);
                }
                GrantOutcome::NotStarted(
                    NotStarted::NoConnection | NotStarted::StartDeclined | NotStarted::AlreadyRunning,
                ) => {
                    listing.opened.remove(&raw);
                    listing.schedule(end.resource, local, false, now);
                }
                GrantOutcome::Replaced | GrantOutcome::NotStarted(NotStarted::Queued) => {}
            }
        }
    }

    /// A grant `sender` delivered over R was dropped unlanded: the walk
    /// over R opens again after a backoff, whatever its peer lists next.
    fn give_up(&mut self, sender: PeerId, resource: CollectionHandle, now: Mono) {
        let local = self.summary(resource);
        for listing in self.listings.values_mut() {
            if listing.link.peer() == sender {
                listing.opened.remove(&resource.raw);
                listing.schedule(resource, local, false, now);
            }
        }
    }

    /// Hear what a grant walk reports: a kept grant whose descriptor is not
    /// resident waits in memory, and that descriptor and its definitions
    /// are fetched from the sender first.
    pub(crate) fn walked(&mut self, event: GrantEvent, now: Mono) -> Effects {
        let mut effects = Effects::default();
        match event {
            GrantEvent::Ended(end) => self.ended(end, now),
            GrantEvent::Pending { peer, proof } => {
                // The descriptor may have landed since the walk judged it.
                if let Some(snapshot) = self.snapshot.clone() {
                    match settles(&snapshot, &mut HashMap::new(), &proof) {
                        Some(true) => {
                            effects.land.push(proof);
                            return effects;
                        }
                        Some(false) => return effects,
                        None => {}
                    }
                }
                let resource = proof.resource().raw;
                self.changed = true;
                for listing in self.listings.values_mut() {
                    if listing.link.peer() == peer {
                        listing.count(CollectionHandle::new(resource), |counters| {
                            counters.pending += 1
                        });
                        listing.held_back.insert(&PatchEntry::new(&resource));
                    }
                }
                // Only a grant that found room is fetched for.
                for (sender, resource) in self.waiting.insert(peer, proof.clone()) {
                    self.give_up(sender, resource, now);
                }
                if self.waiting.contains(peer, &proof) {
                    effects.fetch.extend(self.fetch(&proof, pending_needs(&proof), false, &[peer]));
                }
            }
        }
        effects
    }

    /// Give back the slots charged before the first observation for resources
    /// this side turns out to take part in. Once: a slot charged after it was
    /// charged by a side that could tell, and stays.
    fn discharge_early(&mut self, index: &GrantIndex) {
        let Some(me) = self.authority() else {
            return;
        };
        let local = self.local;
        for listing in self.listings.values_mut() {
            let known: Vec<RawHash> = listing
                .unknown
                .iter()
                .filter(|raw| index.participates_here(CollectionHandle::new(**raw), me, local))
                .copied()
                .collect();
            for raw in known {
                listing.unknown.remove(&raw);
            }
        }
    }

    /// Take a new store observation: the first one gives back what it came
    /// too late to leave uncharged. Land the waiting grants whose
    /// descriptor arrived and that start at one of its roots, dropping the
    /// rest of those, fetch what newly waiting stored grants need, and list
    /// changed roots on every connection.
    pub(crate) fn observe(&mut self, snapshot: StoreSnapshot<R>) -> Effects {
        let mut effects = Effects::default();
        let previous = self.snapshot.replace(snapshot.clone());
        self.changed = true;
        if previous.is_none() {
            self.discharge_early(snapshot.grants());
        }
        let mut policies = HashMap::new();
        for (proof, senders) in self
            .waiting
            .settle(|proof| settles(&snapshot, &mut policies, proof))
        {
            effects.fetch.extend(self.fetch(&proof, [], true, &senders));
            effects.land.push(proof);
        }

        let index = snapshot.grants();
        let mut asked = PATCH::<32, IdentitySchema, ()>::new();
        for (proof, missing) in index.waiting_grants() {
            let id = proof.id().raw;
            if self.asked.get(&id).is_some() {
                asked.insert(&PatchEntry::new(&id));
            } else if self.wanted(proof) {
                asked.insert(&PatchEntry::new(&id));
                effects
                    .fetch
                    .extend(self.fetch(proof, missing.iter().copied(), true, &[]));
            }
        }
        self.asked = asked;

        // A change of this side's root resets the backoff and walks at once
        // where the peer's root still differs.
        let ids: Vec<u64> = self.listings.keys().copied().collect();
        for id in &ids {
            let listing = self.listings.get_mut(id).unwrap();
            let changed: Vec<CollectionHandle> = listing
                .retries
                .iter()
                .filter(|key| {
                    let resource = CollectionHandle::new(**key);
                    listing.retries.get(key).unwrap().local != index.summary(resource)
                })
                .map(|key| CollectionHandle::new(*key))
                .collect();
            for resource in changed {
                listing.retries.remove(&resource.raw);
                if listing.reopen(resource, index.summary(resource)) {
                    effects.walks.push((listing.link.peer(), resource));
                }
            }
        }
        // Becoming a participant of R widens what a walk over R keeps: walk
        // it again with each peer whose listed root still differs, so the
        // grants skipped while this side took no part arrive.
        if let Some(previous) = previous {
            let before = previous.grants();
            let me = snapshot.authority_handle();
            let local = snapshot.local();
            for id in &ids {
                let listing = self.listings.get_mut(id).unwrap();
                let joined: Vec<CollectionHandle> = listing
                    .listed
                    .iter_ordered()
                    .map(|raw| CollectionHandle::new(*raw))
                    .filter(|resource| {
                        index.participates_here(*resource, me, local)
                            && !before.participates_here(*resource, me, local)
                    })
                    .collect();
                for resource in joined {
                    listing.opened.remove(&resource.raw);
                    if listing.reopen(resource, index.summary(resource)) {
                        effects.walks.push((listing.link.peer(), resource));
                    }
                }
            }
        }
        for id in ids {
            self.list(id, false);
        }
        effects
    }
}

/// Carries out [`Effects`] for the host: lands proofs and fetched blobs
/// through the store's admission channel, fetches each blob once at a time,
/// reports a blob no source had on `failed`, and opens grant walks.
pub(crate) struct Sink<T: Transport, S> {
    connections: ConnectionTable<T, S>,
    admissions: tokio::sync::mpsc::Sender<NetEventBatch>,
    walks: WalksHandle,
    failed: tokio::sync::mpsc::UnboundedSender<RawHash>,
    fetching: Arc<Mutex<HashSet<RawHash>>>,
}

impl<T: Transport, S: Service> Sink<T, S> {
    pub(crate) fn new(
        connections: ConnectionTable<T, S>,
        admissions: tokio::sync::mpsc::Sender<NetEventBatch>,
        walks: WalksHandle,
        failed: tokio::sync::mpsc::UnboundedSender<RawHash>,
    ) -> Self {
        Self {
            connections,
            admissions,
            walks,
            failed,
            fetching: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    pub(crate) fn apply(&self, effects: Effects) {
        if !effects.land.is_empty() {
            let admissions = self.admissions.clone();
            let proofs = effects.land.into_iter().map(Grant::into_event);
            tokio::spawn(async move { land(&admissions, proofs).await });
        }
        for (peer, resource) in effects.walks {
            self.walks.open(peer, resource, WalkKind::Authorization);
        }
        for fetch in effects.fetch {
            let blobs = {
                let mut fetching = self.fetching.lock().unwrap();
                fetch
                    .blobs
                    .into_iter()
                    .filter(|blob| fetching.insert(*blob))
                    .collect::<Vec<_>>()
            };
            if blobs.is_empty() {
                continue;
            }
            tokio::spawn(fetch_blobs(
                self.connections.clone(),
                self.admissions.clone(),
                self.fetching.clone(),
                self.failed.clone(),
                blobs,
                fetch.sources,
            ));
        }
    }
}

async fn land(
    admissions: &tokio::sync::mpsc::Sender<NetEventBatch>,
    events: impl Iterator<Item = NetEvent>,
) {
    let mut batch = NetEventBatch::default();
    for event in events {
        if let Err(event) = batch.try_push(event) {
            if admissions.send(std::mem::take(&mut batch)).await.is_err() {
                return;
            }
            batch
                .try_push(event)
                .expect("an empty admission batch accepts one event");
        }
    }
    if !batch.is_empty() {
        let _ = admissions.send(batch).await;
    }
}

/// Fetch each blob from the first connected source that has it, and report
/// one no source had. Definitions and descriptors are metadata, bounded
/// alike.
async fn fetch_blobs<T: Transport, S: Service>(
    connections: ConnectionTable<T, S>,
    admissions: tokio::sync::mpsc::Sender<NetEventBatch>,
    fetching: Arc<Mutex<HashSet<RawHash>>>,
    failed: tokio::sync::mpsc::UnboundedSender<RawHash>,
    blobs: Vec<RawHash>,
    sources: Vec<PeerId>,
) {
    let local = connections.transport().local_id();
    for handle in blobs {
        let mut found = false;
        for source in &sources {
            let Some(connection) = connections.current(*source) else {
                continue;
            };
            let fetch = op_get_blob_with_limit(&connection, local, &handle, METADATA_BLOB_BYTES);
            let fetched = tokio::time::timeout(FETCH_DEADLINE, fetch).await;
            if let Ok(Ok(Some(blob))) = fetched {
                land(&admissions, std::iter::once(NetEvent::Blob(blob))).await;
                found = true;
                break;
            }
        }
        fetching.lock().unwrap().remove(&handle);
        if !found {
            let _ = failed.send(handle);
        }
    }
}

#[cfg(test)]
#[path = "grant_listing_tests.rs"]
mod grant_listing_tests;

#[cfg(test)]
#[path = "keyed_grant_tests.rs"]
mod keyed_grant_tests;
