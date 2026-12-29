//! Keyed publication and indexed replay. The keyed records use the native
//! envelope. Explicit collection filters see keyed claims, while ordinary
//! copying preserves the conservative opaque-frame semantics.

use super::{
    envelope_blocks_for_prefixed_payload, mapped_frame, CollectionInsertError, InsertError,
    PileFile, PileFileSnapshot, ReadError, ENVELOPE_BLOCK_LEN, FRAME_BODY_OFFSET,
    FRAME_KIND_OFFSET, FRAME_MAGIC,
};
use crate::blob::encodings::simplearchive::SimpleArchive;
use crate::capability::keyed::{
    KeyedCapabilityProof, KeyedProofError, KEYED_CAPABILITY_PROOF_MAGIC,
};
use crate::capability::CapabilityResource;
use crate::collection::records::{
    KIND_COLLECTION_KEYED_ATTACH, KIND_COLLECTION_KEYED_COMMIT, KIND_COLLECTION_KEYED_DERIVE,
    KIND_COLLECTION_KEYED_MERGE,
};
use crate::collection::{
    Collection, CollectionData, CollectionHandle, KeyedAttach, KeyedCommit, KeyedDerive,
    KeyedFoundation, KeyedMerge, KeyedMergeSignError, PreparedCollectionCommit, MERGE_INPUTS,
};
use crate::inline::Inline;
use crate::patch::{Entry, PATCH};
use crate::repo::{BlobStorePut, KeyedProofRead, KeyedProofStore, SnapshotSource, StoreChanges};
use crate::signing::{Signer, SigningFailed, SigningPublicKey, SigningSignature};
use crate::trible::Fragment;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

crate::key_segmentation!(Segments, 65, [1, 32, 32]);

#[cfg(test)]
thread_local! {
    pub(super) static KEYED_BODY_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
crate::key_schema!(FrameSchema, Segments, 65, [0, 1, 2]);

/// Exact frame identity below the kind and resource. Values locate immutable
/// frame bytes in the same mapping as the opaque retention log.
pub(super) type KeyedFrameIndex = PATCH<65, FrameSchema, (usize, usize)>;

#[derive(Clone, Copy)]
pub(super) enum KeyedFrameKind {
    Commit,
    Derive,
    Proof,
    /// A keyed ATTACH, indexed by its attached collection.
    Attach,
    /// A local keyed MERGE, indexed by the collection it joins.
    Merge,
}

impl KeyedFrameKind {
    const ALL: [Self; 5] = [
        Self::Commit,
        Self::Derive,
        Self::Proof,
        Self::Attach,
        Self::Merge,
    ];

    fn prefix(self, resource: &[u8; 32]) -> [u8; 33] {
        let mut prefix = [0; 33];
        prefix[0] = self as u8;
        prefix[1..].copy_from_slice(resource);
        prefix
    }

    fn key(self, resource: &[u8; 32], digest: &[u8; 32]) -> [u8; 65] {
        let mut key = [0; 65];
        key[..33].copy_from_slice(&self.prefix(resource));
        key[33..].copy_from_slice(digest);
        key
    }
}

pub(super) fn index_keyed_frame(
    index: &mut KeyedFrameIndex,
    kind: super::OpaqueKind,
    digest: &blake3::Hash,
    frame: &[u8],
    offset: usize,
) {
    let kind = match kind {
        super::OpaqueKind::Described(KIND_COLLECTION_KEYED_COMMIT) => KeyedFrameKind::Commit,
        super::OpaqueKind::Described(KIND_COLLECTION_KEYED_DERIVE) => KeyedFrameKind::Derive,
        super::OpaqueKind::Described(KEYED_CAPABILITY_PROOF_MAGIC) => KeyedFrameKind::Proof,
        super::OpaqueKind::Described(KIND_COLLECTION_KEYED_ATTACH) => KeyedFrameKind::Attach,
        super::OpaqueKind::Described(KIND_COLLECTION_KEYED_MERGE) => KeyedFrameKind::Merge,
        _ => return,
    };
    let resource = frame[FRAME_BODY_OFFSET..FRAME_BODY_OFFSET + 32]
        .try_into()
        .expect("an envelope block holds the resource field");
    index.insert(&Entry::with_value(
        &kind.key(resource, digest.as_bytes()),
        (offset, frame.len()),
    ));
}

/// Failure to stage or append an explicitly keyed pile record.
#[derive(Debug)]
pub enum SuccessorWriteError {
    Blob(InsertError),
    Read(ReadError),
    Sign(SigningFailed),
    Proof(KeyedProofError),
    Frame(CollectionInsertError),
}

impl std::fmt::Display for SuccessorWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Blob(error) => write!(f, "store keyed record dependency: {error}"),
            Self::Read(error) => write!(f, "read keyed proof dependencies: {error}"),
            Self::Sign(error) => write!(f, "sign keyed record: {error}"),
            Self::Proof(error) => write!(f, "verify keyed AUTH: {error}"),
            Self::Frame(error) => write!(f, "append keyed record: {error}"),
        }
    }
}

impl std::error::Error for SuccessorWriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Blob(error) => Some(error),
            Self::Read(error) => Some(error),
            Self::Sign(error) => Some(error),
            Self::Proof(error) => Some(error),
            Self::Frame(error) => Some(error),
        }
    }
}

impl PileFile {
    /// Append a native keyed COMMIT for an already registered fact collection.
    ///
    /// The ordinary fragment dependencies, author key and signature precede
    /// the record. This stores a signed claim. Use
    /// [`crate::collection::successor::decide_write`] for admission and close
    /// or flush at the normal durability boundary.
    pub fn commit_keyed(
        &mut self,
        collection: Collection<SimpleArchive>,
        signer: &Signer,
        fragment: Fragment,
    ) -> Result<KeyedCommit, SuccessorWriteError> {
        let (data, metadata) = PreparedCollectionCommit::from_fragment(fragment)
            .store_dependencies(self)
            .map_err(SuccessorWriteError::Blob)?;
        self.commit_keyed_content(collection.handle(), signer, data, metadata)
    }

    /// Append a native keyed COMMIT asserting content already named by its
    /// handles, as a carry re-signs it: nothing is decoded or minted, and the
    /// data and metadata blobs need not be resident. The author key and
    /// signature precede the record, as in [`Self::commit_keyed`], which signs
    /// through this.
    ///
    /// ML-DSA-44 is hedged: signing the same content twice appends two
    /// distinct records. A caller that may repeat itself decides what to sign
    /// from what the signer already holds, as
    /// [`crate::collection::migration::MigrationSurvey::net_new`] does.
    pub fn commit_keyed_content(
        &mut self,
        collection: CollectionHandle,
        signer: &Signer,
        data: CollectionData,
        metadata: Inline<crate::inline::encodings::hash::Handle<SimpleArchive>>,
    ) -> Result<KeyedCommit, SuccessorWriteError> {
        let (commit, key, signature) = KeyedCommit::sign(signer, collection, data, metadata)
            .map_err(SuccessorWriteError::Sign)?;
        self.put::<SigningPublicKey, _>(key)
            .map_err(SuccessorWriteError::Blob)?;
        self.put::<SigningSignature, _>(signature)
            .map_err(SuccessorWriteError::Blob)?;
        self.append_successor_body(&commit.to_bytes())?;
        Ok(commit)
    }

    /// Append a complete keyed AUTH path after verifying its signatures against
    /// resident key and signature blobs. An exact repeated proof is a set no-op.
    /// The capability definitions and policy are interpreted by admission.
    pub fn insert_keyed_proof(
        &mut self,
        proof: &KeyedCapabilityProof,
    ) -> Result<(), SuccessorWriteError> {
        let snapshot = self.snapshot().map_err(SuccessorWriteError::Read)?;
        proof
            .verify_signatures(&snapshot)
            .map_err(SuccessorWriteError::Proof)?;
        self.append_successor_body(proof.as_bytes())
    }

    /// Retain a keyed COMMIT signed elsewhere, exactly as received. Its
    /// signature is not checked here; admission decides it. An exact repeated
    /// claim is a set no-op.
    pub fn insert_keyed_commit(&mut self, commit: &KeyedCommit) -> Result<(), SuccessorWriteError> {
        self.append_successor_body(&commit.to_bytes())
    }

    /// Retain the exact derived claim. As with COMMIT, admission happens on read.
    pub fn insert_keyed_derive(&mut self, derive: &KeyedDerive) -> Result<(), SuccessorWriteError> {
        self.append_successor_body(&derive.to_bytes())
    }

    /// Sign and append a keyed ATTACH: `signer`'s statement that
    /// `attachment` indexes `node` of `attached`'s parent. The key and
    /// signature blobs precede the record. The attachment's own bytes are the
    /// caller's to store first. ML-DSA-44 is hedged, so signing the same
    /// statement twice appends two records; maintenance attaches only nodes
    /// with no usable attachment.
    pub fn attach_keyed(
        &mut self,
        signer: &Signer,
        attached: CollectionHandle,
        node: CollectionData,
        attachment: CollectionData,
    ) -> Result<KeyedAttach, SuccessorWriteError> {
        let (record, key, signature) = KeyedAttach::sign(signer, attached, node, attachment)
            .map_err(SuccessorWriteError::Sign)?;
        // A host signs every ATTACH with one key: append its blob once.
        if !self.blobs.has_prefix(&key.get_handle().raw) {
            self.put::<SigningPublicKey, _>(key)
                .map_err(SuccessorWriteError::Blob)?;
        }
        self.put::<SigningSignature, _>(signature)
            .map_err(SuccessorWriteError::Blob)?;
        self.append_successor_body(&record.to_bytes())?;
        Ok(record)
    }

    /// Sign and append a local keyed MERGE: `signer`'s statement that `result`
    /// joins the exact eight distinct `inputs` inside `collection`. The key
    /// and signature blobs precede the record; `result` itself is stored first
    /// by the caller. Local only, never sent on the wire.
    pub fn merge_keyed(
        &mut self,
        signer: &Signer,
        collection: CollectionHandle,
        inputs: [CollectionData; MERGE_INPUTS],
        result: CollectionData,
    ) -> Result<KeyedMerge, SuccessorWriteError> {
        let (record, key, signature) = KeyedMerge::sign(signer, collection, inputs, result)
            .map_err(|error| match error {
                KeyedMergeSignError::Sign(sign) => SuccessorWriteError::Sign(sign),
                KeyedMergeSignError::Arity(arity) => {
                    SuccessorWriteError::Frame(CollectionInsertError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        arity.to_string(),
                    )))
                }
            })?;
        // A host signs every MERGE with one key: append its blob once.
        if !self.blobs.has_prefix(&key.get_handle().raw) {
            self.put::<SigningPublicKey, _>(key)
                .map_err(SuccessorWriteError::Blob)?;
        }
        self.put::<SigningSignature, _>(signature)
            .map_err(SuccessorWriteError::Blob)?;
        self.append_successor_body(&record.to_bytes())?;
        Ok(record)
    }

    /// Retain a keyed MERGE exactly as received. Its signature is not checked
    /// here; a reader opened as its host verifies it before believing it.
    pub fn insert_keyed_merge(&mut self, record: &KeyedMerge) -> Result<(), SuccessorWriteError> {
        self.append_successor_body(&record.to_bytes())
    }

    /// Retain a keyed ATTACH exactly as received. Its signature is not
    /// checked here; a reader opened as its host verifies it before believing
    /// it. An exact repeated record is a set no-op.
    pub fn insert_keyed_attach(&mut self, record: &KeyedAttach) -> Result<(), SuccessorWriteError> {
        self.append_successor_body(&record.to_bytes())
    }

    fn append_successor_body(&mut self, body: &[u8]) -> Result<(), SuccessorWriteError> {
        let blocks = envelope_blocks_for_prefixed_payload(FRAME_KIND_OFFSET, body.len())
            .expect("canonical keyed record length is bounded");
        let mut frame = Vec::with_capacity(blocks as usize * ENVELOPE_BLOCK_LEN);
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.extend_from_slice(&blocks.to_le_bytes());
        frame.extend_from_slice(body);
        frame.resize(blocks as usize * ENVELOPE_BLOCK_LEN, 0);
        self.preserve_exact_frame(&frame)
            .map_err(SuccessorWriteError::Frame)
    }
}

impl PileFileSnapshot {
    /// Read distinct keyed AUTH paths that name this exact resource, from
    /// this snapshot alone. Paths are returned in content-ID order. They are
    /// evidence to pass to admission, where signatures and authority are
    /// checked against the same snapshot.
    ///
    /// Replay indexes the frame locations by resource.
    pub fn keyed_proofs(
        &self,
        resource: CapabilityResource,
    ) -> Result<Vec<KeyedCapabilityProof>, ReadError> {
        self.keyed_proofs_in(&self.keyed_frames, resource)
    }

    fn keyed_proofs_in(
        &self,
        frames: &KeyedFrameIndex,
        resource: CapabilityResource,
    ) -> Result<Vec<KeyedCapabilityProof>, ReadError> {
        let mut proofs = BTreeMap::new(); // This read only, keyed by exact proof identity.
        self.visit_keyed_bodies_in(
            frames,
            KeyedFrameKind::Proof,
            resource.as_bytes(),
            |offset, body| {
                let corrupt = || ReadError::CorruptPile {
                    valid_length: offset,
                };
                let proof = KeyedCapabilityProof::from_padded_bytes(body).map_err(|_| corrupt())?;
                if !has_minimal_span(body, proof.as_bytes().len()) {
                    return Err(corrupt());
                }
                proofs.insert(proof.id().raw, proof);
                Ok(())
            },
        )?;
        Ok(proofs.into_values().collect())
    }

    /// Distinct collection handles named by resident keyed COMMIT frames.
    ///
    /// This walks the frozen replay index, not the blob inventory or an admitted
    /// view. It includes claims with absent descriptors or signing dependencies.
    /// AUTH resources alone do not introduce collections. Use [`Self::keyed_commits`]
    /// to decode the distinct claims for each handle; neither operation admits them.
    pub fn keyed_commit_collections(&self) -> Vec<CollectionHandle> {
        self.resources_of(KeyedFrameKind::Commit)
    }

    fn resources_of(&self, kind: KeyedFrameKind) -> Vec<CollectionHandle> {
        let mut collections = Vec::new();
        self.keyed_frames
            .infixes(&[kind as u8], |resource: &[u8; 32]| {
                collections.push(Inline::new(*resource));
            });
        collections
    }

    /// Every collection any record in this snapshot names, in handle order:
    /// the legacy record index, keyed ATTACH and MERGE frames and keyed foundations.
    ///
    /// This is the operator's question "which collections does this pile
    /// name?", for listing and lookup. Naming is not trust: no frame is read
    /// and nothing is verified.
    ///
    /// This is deliberately not
    /// [`CollectionRead::collections`](crate::collection::CollectionRead::collections),
    /// which answers what legacy record consumers (derivation, registration,
    /// migration, sync hydration) may discover and keeps keyed COMMIT
    /// collections out of that grammar (decided in 5df826c0, pinned by
    /// `keyed_publication_recovers_commit_and_exact_write_proofs_after_reopen`).
    /// The two answer different questions; do not unify them.
    pub fn named_collections(&self) -> Vec<CollectionHandle> {
        let mut collections = self.mapping_collections();
        collections.extend(self.keyed_commit_collections());
        collections.extend(self.resources_of(KeyedFrameKind::Merge));
        collections.into_iter().collect()
    }

    /// The legacy record index plus the targets named by keyed mapping
    /// records. A keyed root COMMIT or a proof alone names no mapping.
    pub(super) fn mapping_collections(&self) -> std::collections::BTreeSet<CollectionHandle> {
        let mut collections: std::collections::BTreeSet<CollectionHandle> =
            self.collection_records.collections().into_iter().collect();
        collections.extend(self.resources_of(KeyedFrameKind::Attach));
        collections.extend(self.resources_of(KeyedFrameKind::Derive));
        collections
    }

    /// Read distinct keyed COMMIT claims for this exact collection in
    /// fingerprint order. Membership still requires a positive WRITE decision.
    /// Replay indexes the frame locations by collection.
    pub fn keyed_commits(
        &self,
        collection: CollectionHandle,
    ) -> Result<Vec<KeyedCommit>, ReadError> {
        self.read_keyed_records(
            KeyedFrameKind::Commit,
            collection,
            KeyedCommit::from_bytes_trusted,
        )
    }

    /// Distinct keyed DERIVE claims for this target, before admission.
    pub fn keyed_derives(&self, target: CollectionHandle) -> Result<Vec<KeyedDerive>, ReadError> {
        self.read_keyed_records(
            KeyedFrameKind::Derive,
            target,
            KeyedDerive::from_bytes_trusted,
        )
    }

    fn read_keyed_records<const N: usize, T>(
        &self,
        kind: KeyedFrameKind,
        collection: CollectionHandle,
        decode: impl Fn(&[u8; N]) -> Result<T, crate::collection::RecordDecodeError>,
    ) -> Result<Vec<T>, ReadError> {
        self.read_keyed_records_in(&self.keyed_frames, kind, collection, decode)
    }

    fn read_keyed_records_in<const N: usize, T>(
        &self,
        frames: &KeyedFrameIndex,
        kind: KeyedFrameKind,
        collection: CollectionHandle,
        decode: impl Fn(&[u8; N]) -> Result<T, crate::collection::RecordDecodeError>,
    ) -> Result<Vec<T>, ReadError> {
        let mut records = BTreeMap::new();
        self.visit_keyed_bodies_in(frames, kind, &collection.raw, |offset, body| {
            let corrupt = || ReadError::CorruptPile {
                valid_length: offset,
            };
            let record = canonical_record(body).ok_or_else(corrupt)?;
            let value = decode(record).map_err(|_| corrupt())?;
            records.insert(
                crate::collection::collection_record_fingerprint(record).raw(),
                value,
            );
            Ok(())
        })?;
        Ok(records.into_values().collect())
    }

    /// Read distinct keyed ATTACH records for this exact attached collection
    /// in fingerprint order. Holding one attaches nothing: a reader opened as
    /// its host believes it after verifying it. Replay indexes the frame
    /// locations by attached collection.
    pub fn keyed_attaches(
        &self,
        attached: CollectionHandle,
    ) -> Result<Vec<KeyedAttach>, ReadError> {
        self.read_keyed_records(
            KeyedFrameKind::Attach,
            attached,
            KeyedAttach::from_bytes_trusted,
        )
    }

    /// Read distinct local keyed MERGE records for this exact collection in
    /// fingerprint order. Holding one joins nothing: a reader opened as its
    /// host verifies it before believing it.
    pub fn keyed_merges(&self, collection: CollectionHandle) -> Result<Vec<KeyedMerge>, ReadError> {
        self.read_keyed_records(
            KeyedFrameKind::Merge,
            collection,
            KeyedMerge::from_bytes_trusted,
        )
    }

    fn visit_keyed_bodies_in(
        &self,
        frames: &KeyedFrameIndex,
        kind: KeyedFrameKind,
        resource: &[u8; 32],
        mut visit: impl FnMut(usize, &[u8]) -> Result<(), ReadError>,
    ) -> Result<(), ReadError> {
        let prefix = kind.prefix(resource);
        let mut result = Ok(());
        frames.infixes(&prefix, |digest: &[u8; 32]| {
            if result.is_ok() {
                #[cfg(test)]
                KEYED_BODY_VISITS.with(|count| count.set(count.get() + 1));
                let &(offset, len) = frames
                    .get(&kind.key(resource, digest))
                    .expect("the index located this exact frame");
                result = visit(
                    offset,
                    &mapped_frame(self, offset, len)[FRAME_KIND_OFFSET..],
                );
            }
        });
        result
    }

    pub(super) fn keyed_kind_changed(&self, before: &Self, kind: KeyedFrameKind) -> bool {
        !self
            .keyed_frames
            .shares_prefix(&before.keyed_frames, &[kind as u8])
    }

    /// Whether either kind of foundation changed for this collection.
    pub(super) fn keyed_foundations_changed(
        &self,
        before: &Self,
        collection: CollectionHandle,
    ) -> bool {
        [KeyedFrameKind::Commit, KeyedFrameKind::Derive]
            .into_iter()
            .any(|kind| {
                !self
                    .keyed_frames
                    .shares_prefix(&before.keyed_frames, &kind.prefix(&collection.raw))
            })
    }

    pub(super) fn keyed_coverage_changes(
        &self,
        before: &Self,
        collection: CollectionHandle,
    ) -> StoreChanges {
        let mut changes = StoreChanges::NONE;
        if self.keyed_foundations_changed(before, collection) {
            changes = changes.union(StoreChanges::COLLECTION_RECORDS);
        }
        // A keyed ATTACH or MERGE is believed once its key and signature blobs
        // read, so its resource watches blob arrivals as a claim's does.
        let attach = KeyedFrameKind::Attach.prefix(&collection.raw);
        let merge = KeyedFrameKind::Merge.prefix(&collection.raw);
        if !self
            .keyed_frames
            .shares_prefix(&before.keyed_frames, &attach)
            || !self
                .keyed_frames
                .shares_prefix(&before.keyed_frames, &merge)
        {
            changes = changes.union(StoreChanges::COLLECTION_RECORDS);
        }
        let proof = KeyedFrameKind::Proof.prefix(&collection.raw);
        if self
            .keyed_frames
            .has_prefix(&KeyedFrameKind::Commit.prefix(&collection.raw))
            || self
                .keyed_frames
                .has_prefix(&KeyedFrameKind::Derive.prefix(&collection.raw))
            || self.keyed_frames.has_prefix(&proof)
            || self.keyed_frames.has_prefix(&attach)
            || self.keyed_frames.has_prefix(&merge)
        {
            if !self.blobs.shares_root(&before.blobs) {
                changes = changes.union(StoreChanges::BLOBS);
            }
            if !self
                .keyed_frames
                .shares_prefix(&before.keyed_frames, &proof)
            {
                changes = changes.union(StoreChanges::CAPABILITY_PROOFS);
            }
        }
        changes
    }
}

impl PileFileSnapshot {
    /// Resources whose keyed foundation, proof or ATTACH frames differ from
    /// `before`'s, blob residency aside. `None` across independent
    /// observations, whose frame indexes share no structure to compare.
    pub(super) fn keyed_record_collections(
        &self,
        before: &Self,
    ) -> Option<Vec<CollectionHandle>> {
        self.keyed_record_collections_for_kinds(before, &KeyedFrameKind::ALL)
    }

    pub(super) fn keyed_collection_records_changed(
        &self,
        before: &Self,
        collection: CollectionHandle,
    ) -> Option<bool> {
        if !Arc::ptr_eq(&self.record_origin, &before.record_origin) {
            return None;
        }
        if self.keyed_frames.shares_root(&before.keyed_frames) {
            return Some(false);
        }
        Some(KeyedFrameKind::ALL.iter().any(|&kind| {
            !self
                .keyed_frames
                .shares_prefix(&before.keyed_frames, &kind.prefix(&collection.raw))
        }))
    }

    /// Resources whose seed-bearing keyed frames (COMMIT, DERIVE, proof) differ
    /// from `before`'s, ignoring local ATTACH and MERGE maintenance frames and
    /// blob residency.
    pub(super) fn keyed_seed_record_collections(
        &self,
        before: &Self,
    ) -> Option<Vec<CollectionHandle>> {
        const SEED_KINDS: [KeyedFrameKind; 3] = [
            KeyedFrameKind::Commit,
            KeyedFrameKind::Derive,
            KeyedFrameKind::Proof,
        ];
        self.keyed_record_collections_for_kinds(before, &SEED_KINDS)
    }

    fn keyed_record_collections_for_kinds(
        &self,
        before: &Self,
        kinds: &[KeyedFrameKind],
    ) -> Option<Vec<CollectionHandle>> {
        if !Arc::ptr_eq(&self.record_origin, &before.record_origin) {
            return None;
        }
        let mut collections = Vec::new();
        if self.keyed_frames.shares_root(&before.keyed_frames) {
            return Some(collections);
        }
        // Scratch for this observation: a resource changed in either.
        let mut resources = BTreeSet::new();
        for frames in [&self.keyed_frames, &before.keyed_frames] {
            for &kind in kinds {
                frames.infixes(&[kind as u8], |resource: &[u8; 32]| {
                    resources.insert(*resource);
                });
            }
        }
        for resource in resources {
            let changed = kinds.iter().any(|&kind| {
                !self
                    .keyed_frames
                    .shares_prefix(&before.keyed_frames, &kind.prefix(&resource))
            });
            if changed {
                collections.push(Inline::new(resource));
            }
        }
        Some(collections)
    }

    pub(super) fn keyed_replay_collections(&self, before: Option<&Self>) -> Vec<CollectionHandle> {
        let mut collections = Vec::new();
        if before.is_some_and(|before| {
            self.keyed_frames.shares_root(&before.keyed_frames)
                && self.blobs.shares_root(&before.blobs)
        }) {
            return collections;
        }
        // Scratch for this observation: proofs may precede every COMMIT.
        let mut resources = BTreeSet::new();
        for kind in KeyedFrameKind::ALL {
            self.keyed_frames
                .infixes(&[kind as u8], |resource: &[u8; 32]| {
                    resources.insert(*resource);
                });
        }
        for resource in resources {
            let collection = Inline::new(resource);
            if before
                .is_none_or(|before| !self.keyed_coverage_changes(before, collection).is_empty())
            {
                collections.push(collection);
            }
        }
        collections
    }

    pub(super) fn keyed_replay_evidence(
        &self,
        collection: CollectionHandle,
    ) -> Result<crate::collection::covered::KeyedReplayEvidence, ReadError> {
        let claims = crate::repo::KeyedCommitRead::keyed_foundations(self, collection)?;
        let proofs = self.keyed_proofs(collection.into())?;
        let attaches = self.keyed_attaches(collection)?;
        let merges = self.keyed_merges(collection)?;
        Ok((claims, proofs, attaches, merges))
    }

    pub(super) fn keyed_seed_evidence(
        &self,
        collection: CollectionHandle,
    ) -> Result<crate::collection::covered::KeyedSeedEvidence, ReadError> {
        let claims = crate::repo::KeyedCommitRead::keyed_foundations(self, collection)?;
        let proofs = self.keyed_proofs(collection.into())?;
        Ok((claims, proofs))
    }

    pub(super) fn keyed_replay_delta(
        &self,
        before: &Self,
        collection: CollectionHandle,
    ) -> Option<Result<crate::collection::covered::KeyedReplayEvidence, ReadError>> {
        if !Arc::ptr_eq(&self.record_origin, &before.record_origin) {
            return None;
        }
        if self.keyed_frames.shares_root(&before.keyed_frames) {
            return Some(Ok(Default::default()));
        }
        let diff = self.keyed_frames.difference(&before.keyed_frames);
        Some((|| {
            let mut claims = Vec::new();
            for commit in self.read_keyed_records_in(
                &diff,
                KeyedFrameKind::Commit,
                collection,
                KeyedCommit::from_bytes_trusted,
            )? {
                claims.push(KeyedFoundation::Commit(commit));
            }
            for derive in self.read_keyed_records_in(
                &diff,
                KeyedFrameKind::Derive,
                collection,
                KeyedDerive::from_bytes_trusted,
            )? {
                claims.push(KeyedFoundation::Derive(derive));
            }
            let proofs = self.keyed_proofs_in(&diff, collection.into())?;
            let attaches = self.read_keyed_records_in(
                &diff,
                KeyedFrameKind::Attach,
                collection,
                KeyedAttach::from_bytes_trusted,
            )?;
            let merges = self.read_keyed_records_in(
                &diff,
                KeyedFrameKind::Merge,
                collection,
                KeyedMerge::from_bytes_trusted,
            )?;
            Ok((claims, proofs, attaches, merges))
        })())
    }

    pub(super) fn keyed_seed_delta(
        &self,
        before: &Self,
        collection: CollectionHandle,
    ) -> Option<Result<crate::collection::covered::KeyedSeedEvidence, ReadError>> {
        if !Arc::ptr_eq(&self.record_origin, &before.record_origin) {
            return None;
        }
        if self.keyed_frames.shares_root(&before.keyed_frames) {
            return Some(Ok(Default::default()));
        }
        let diff = self.keyed_frames.difference(&before.keyed_frames);
        Some((|| {
            let mut claims = Vec::new();
            for commit in self.read_keyed_records_in(
                &diff,
                KeyedFrameKind::Commit,
                collection,
                KeyedCommit::from_bytes_trusted,
            )? {
                claims.push(KeyedFoundation::Commit(commit));
            }
            for derive in self.read_keyed_records_in(
                &diff,
                KeyedFrameKind::Derive,
                collection,
                KeyedDerive::from_bytes_trusted,
            )? {
                claims.push(KeyedFoundation::Derive(derive));
            }
            let proofs = self.keyed_proofs_in(&diff, collection.into())?;
            Ok((claims, proofs))
        })())
    }

    pub(super) fn changed_blob_handles(&self, before: &Self) -> Option<Vec<[u8; 32]>> {
        if !Arc::ptr_eq(&self.record_origin, &before.record_origin) {
            return None;
        }
        if self.blobs.shares_root(&before.blobs) {
            return Some(Vec::new());
        }
        Some(self.blobs.difference(&before.blobs).into_prefixes().collect())
    }
}

/// The same envelope check for indexed reads and physical selection.
fn canonical_record<const N: usize>(body: &[u8]) -> Option<&[u8; N]> {
    if !has_minimal_span(body, N) || body.get(N..)?.iter().any(|byte| *byte != 0) {
        return None;
    }
    body[..N].try_into().ok()
}

impl super::CollectionFrame {
    /// Identify a structurally valid keyed collection envelope, without
    /// admitting its claim. Proofs and unfamiliar or malformed frames stay
    /// outside the collection filter.
    pub fn from_keyed_envelope(frame: &[u8]) -> Option<Self> {
        use super::CollectionFrameRole::*;
        let rest = frame.strip_prefix(&FRAME_MAGIC)?;
        let blocks = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?);
        if (blocks as usize).checked_mul(ENVELOPE_BLOCK_LEN)? != frame.len() {
            return None;
        }
        let body = frame.get(FRAME_KIND_OFFSET..)?;
        let kind: [u8; 32] = body.get(..32)?.try_into().ok()?;
        let (role, collection) = match kind {
            KIND_COLLECTION_KEYED_COMMIT => (
                Commit,
                KeyedCommit::from_bytes_trusted(canonical_record(body)?)
                    .ok()?
                    .collection(),
            ),
            KIND_COLLECTION_KEYED_DERIVE => (
                Derive,
                KeyedDerive::from_bytes_trusted(canonical_record(body)?)
                    .ok()?
                    .target(),
            ),
            KIND_COLLECTION_KEYED_ATTACH => (
                Attach,
                KeyedAttach::from_bytes_trusted(canonical_record(body)?)
                    .ok()?
                    .attached(),
            ),
            KIND_COLLECTION_KEYED_MERGE => (
                Merge,
                KeyedMerge::from_bytes_trusted(canonical_record(body)?)
                    .ok()?
                    .collection(),
            ),
            _ => return None,
        };
        Some(Self {
            generation: super::CollectionFrameGeneration::Keyed,
            role,
            collection: Some(collection),
        })
    }
}

fn has_minimal_span(body: &[u8], canonical_len: usize) -> bool {
    envelope_blocks_for_prefixed_payload(FRAME_KIND_OFFSET, canonical_len).is_some_and(|blocks| {
        blocks as usize * ENVELOPE_BLOCK_LEN == FRAME_KIND_OFFSET + body.len()
    })
}

impl KeyedProofStore for PileFile {
    type KeyedInsertError = SuccessorWriteError;

    fn insert_keyed_proof(
        &mut self,
        proof: &KeyedCapabilityProof,
    ) -> Result<(), Self::KeyedInsertError> {
        PileFile::insert_keyed_proof(self, proof)
    }
}

impl crate::repo::KeyedAttachStore for PileFile {
    type KeyedAttachError = SuccessorWriteError;

    fn attach_keyed(
        &mut self,
        signer: &Signer,
        attached: CollectionHandle,
        node: CollectionData,
        attachment: CollectionData,
    ) -> Result<KeyedAttach, Self::KeyedAttachError> {
        PileFile::attach_keyed(self, signer, attached, node, attachment)
    }
}

impl crate::repo::KeyedMergeStore for PileFile {
    type KeyedMergeError = SuccessorWriteError;

    fn merge_keyed(
        &mut self,
        signer: &Signer,
        collection: CollectionHandle,
        inputs: [CollectionData; MERGE_INPUTS],
        result: CollectionData,
    ) -> Result<KeyedMerge, Self::KeyedMergeError> {
        PileFile::merge_keyed(self, signer, collection, inputs, result)
    }
}

impl crate::repo::KeyedCommitStore for PileFile {
    type KeyedCommitInsertError = SuccessorWriteError;

    fn insert_keyed_foundation(
        &mut self,
        claim: &KeyedFoundation,
    ) -> Result<(), Self::KeyedCommitInsertError> {
        self.append_successor_body(&claim.to_bytes())
    }
}

impl crate::repo::KeyedCommitRead for PileFileSnapshot {
    type KeyedCommitsError = ReadError;

    fn keyed_foundations(
        &self,
        collection: CollectionHandle,
    ) -> Result<Vec<KeyedFoundation>, ReadError> {
        let mut claims: Vec<_> = self
            .keyed_commits(collection)?
            .into_iter()
            .map(KeyedFoundation::Commit)
            .chain(
                self.keyed_derives(collection)?
                    .into_iter()
                    .map(KeyedFoundation::Derive),
            )
            .collect();
        claims.sort_unstable_by_key(KeyedFoundation::fingerprint);
        Ok(claims)
    }

    fn keyed_foundation_changes(
        &self,
        previous: &Self,
        collection: CollectionHandle,
    ) -> Result<crate::repo::KeyedFoundationChanges, ReadError> {
        use crate::repo::KeyedFoundationChanges;
        if !Arc::ptr_eq(&self.record_origin, &previous.record_origin)
            || self.covered_len < previous.covered_len
        {
            return Ok(KeyedFoundationChanges::Rebuild);
        }
        if !self.keyed_foundations_changed(previous, collection) {
            return Ok(KeyedFoundationChanges::Append(Vec::new()));
        }
        let diff = self.keyed_frames.difference(&previous.keyed_frames);
        let mut claims: Vec<_> = self
            .read_keyed_records_in(
                &diff,
                KeyedFrameKind::Commit,
                collection,
                KeyedCommit::from_bytes_trusted,
            )?
            .into_iter()
            .map(KeyedFoundation::Commit)
            .chain(
                self.read_keyed_records_in(
                    &diff,
                    KeyedFrameKind::Derive,
                    collection,
                    KeyedDerive::from_bytes_trusted,
                )?
                .into_iter()
                .map(KeyedFoundation::Derive),
            )
            .collect();
        claims.sort_unstable_by_key(KeyedFoundation::fingerprint);
        Ok(KeyedFoundationChanges::Append(claims))
    }

    fn keyed_foundation_collections(&self) -> Result<Vec<CollectionHandle>, ReadError> {
        let mut collections: BTreeSet<CollectionHandle> = self
            .resources_of(KeyedFrameKind::Commit)
            .into_iter()
            .collect();
        collections.extend(self.resources_of(KeyedFrameKind::Derive));
        Ok(collections.into_iter().collect())
    }
}

impl KeyedProofRead for PileFileSnapshot {
    type KeyedProofsError = ReadError;

    fn keyed_proofs(
        &self,
        resource: CapabilityResource,
    ) -> Result<Vec<KeyedCapabilityProof>, Self::KeyedProofsError> {
        PileFileSnapshot::keyed_proofs(self, resource)
    }

    /// The resources the replay index holds AUTH frames for.
    fn keyed_proof_resources(&self) -> Result<Vec<CapabilityResource>, Self::KeyedProofsError> {
        let mut resources = Vec::new();
        self.keyed_frames
            .infixes(&[KeyedFrameKind::Proof as u8], |resource: &[u8; 32]| {
                resources.push(CapabilityResource::new(*resource));
            });
        Ok(resources)
    }
}

#[cfg(test)]
mod attach_tests;
#[cfg(test)]
mod merge_tests;
#[cfg(test)]
mod switched_tests;
#[cfg(test)]
mod tests;
