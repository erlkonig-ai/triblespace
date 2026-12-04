//! Explicit keyed publication and inspection while the ordinary lattice still
//! consumes the historical COMMIT and AUTH kinds. Both keyed kinds use the
//! native envelope and its conservative opaque-frame retention during this
//! transition.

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
use crate::collection::records::{KEYED_COMMIT_BYTES_LEN, KIND_COLLECTION_KEYED_COMMIT};
use crate::collection::{Collection, CollectionHandle, KeyedCommit, PreparedCollectionCommit};
use crate::repo::{BlobStorePut, KeyedProofRead, KeyedProofStore, SnapshotSource};
use crate::signing::{Signer, SigningFailed, SigningPublicKey, SigningSignature};
use crate::trible::Fragment;
use std::collections::BTreeMap;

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
            Self::Sign(error) => write!(f, "sign keyed COMMIT: {error}"),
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
        let (commit, key, signature) =
            KeyedCommit::sign(signer, collection.handle(), data, metadata)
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
    /// This scratch interface walks the snapshot's opaque frame offsets on
    /// each call, decoding bodies only for the requested resource.
    pub fn keyed_proofs(
        &self,
        resource: CapabilityResource,
    ) -> Result<Vec<KeyedCapabilityProof>, ReadError> {
        let mut proofs = BTreeMap::new(); // This read only, keyed by exact proof identity.
        for (offset, body) in
            self.successor_bodies(&KEYED_CAPABILITY_PROOF_MAGIC, resource.as_bytes())
        {
            let corrupt = || ReadError::CorruptPile {
                valid_length: offset,
            };
            let proof = KeyedCapabilityProof::from_padded_bytes(body).map_err(|_| corrupt())?;
            if !has_minimal_span(body, proof.as_bytes().len()) {
                return Err(corrupt());
            }
            proofs.insert(proof.id().raw, proof);
        }
        Ok(proofs.into_values().collect())
    }

    /// Read distinct keyed COMMIT claims for this exact collection in
    /// fingerprint order. Membership still requires a positive WRITE decision.
    /// Like [`Self::keyed_proofs`], this walks the opaque frame offsets.
    pub fn keyed_commits(
        &self,
        collection: CollectionHandle,
    ) -> Result<Vec<KeyedCommit>, ReadError> {
        let mut commits = BTreeMap::new(); // This read only, keyed by exact fingerprint.
        for (offset, body) in self.successor_bodies(&KIND_COLLECTION_KEYED_COMMIT, &collection.raw)
        {
            let corrupt = || ReadError::CorruptPile {
                valid_length: offset,
            };
            if !has_minimal_span(body, KEYED_COMMIT_BYTES_LEN) {
                return Err(corrupt());
            }
            let (record, padding) = body.split_at(KEYED_COMMIT_BYTES_LEN);
            if padding.iter().any(|byte| *byte != 0) {
                return Err(corrupt());
            }
            let commit = KeyedCommit::from_bytes_trusted(record.try_into().expect("fixed size"))
                .map_err(|_| corrupt())?;
            commits.insert(commit.fingerprint().raw(), commit);
        }
        Ok(commits.into_values().collect())
    }

    fn successor_bodies<'a>(
        &'a self,
        kind: &'a [u8; 32],
        resource: &'a [u8; 32],
    ) -> impl Iterator<Item = (usize, &'a [u8])> + 'a {
        self.opaque_frames.iter().filter_map(move |&(offset, len)| {
            let frame = mapped_frame(self, offset, len);
            if frame.starts_with(&FRAME_MAGIC)
                && frame.get(FRAME_KIND_OFFSET..FRAME_BODY_OFFSET) == Some(kind)
                && frame.get(FRAME_BODY_OFFSET..FRAME_BODY_OFFSET + resource.len())
                    == Some(resource)
            {
                return Some((offset, &frame[FRAME_KIND_OFFSET..]));
            }
            None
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

impl KeyedProofRead for PileFileSnapshot {
    type KeyedProofsError = ReadError;

    fn keyed_proofs(
        &self,
        resource: CapabilityResource,
    ) -> Result<Vec<KeyedCapabilityProof>, Self::KeyedProofsError> {
        PileFileSnapshot::keyed_proofs(self, resource)
    }
}

#[cfg(test)]
mod tests;
