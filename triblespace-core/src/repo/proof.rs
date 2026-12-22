//! Native storage for complete capability proofs.
//!
//! A proof store is a grow-only set of canonical [`CapabilityProof`] values.
//! Proof ids are content identities useful for indexing exact bytes; possession
//! of an id is not authorization and this interface does not discover proofs
//! from roots, subjects, actions, or resources.

use std::error::Error;
use std::fmt::Debug;

use crate::capability::keyed::KeyedCapabilityProof;
use crate::capability::{CapabilityProof, CapabilityProofId, CapabilityResource};

/// Immutable read surface for canonical, self-contained capability proofs.
///
/// Implementations enumerate one coherent store snapshot deterministically by
/// content identity. Verification remains an explicit caller responsibility:
/// storage contains canonical evidence, not authority.
pub trait CapabilityProofRead {
    /// Failure while enumerating stored proofs.
    type ProofsError: Error + Debug + Send + Sync + 'static;
    /// Borrowing iterator over one deterministic view of known proofs.
    type ProofIter<'a>: Iterator<Item = Result<CapabilityProof, Self::ProofsError>>
    where
        Self: 'a;

    /// Enumerate currently known proofs in deterministic content-id order.
    fn proofs<'a>(&'a self) -> Result<Self::ProofIter<'a>, Self::ProofsError>;

    /// Look up one proof by the BLAKE3 identity of its exact canonical bytes.
    ///
    /// This is physical selection for a caller that already holds an id. It
    /// does not discover credentials by their semantic fields and confers no
    /// authority.
    fn proof(&self, id: CapabilityProofId) -> Result<Option<CapabilityProof>, Self::ProofsError> {
        for proof in self.proofs()? {
            let proof = proof?;
            if proof.id() == id {
                return Ok(Some(proof));
            }
        }
        Ok(None)
    }
}

impl<R> CapabilityProofRead for &R
where
    R: CapabilityProofRead + ?Sized,
{
    type ProofsError = R::ProofsError;
    type ProofIter<'a>
        = R::ProofIter<'a>
    where
        Self: 'a;

    fn proofs<'a>(&'a self) -> Result<Self::ProofIter<'a>, Self::ProofsError> {
        (**self).proofs()
    }

    fn proof(&self, id: CapabilityProofId) -> Result<Option<CapabilityProof>, Self::ProofsError> {
        (**self).proof(id)
    }
}

/// Grow-only write surface for canonical capability proofs.
///
/// Re-inserting the same exact proof is an idempotent success. Read access is
/// deliberately obtained from the store's immutable snapshot instead.
pub trait CapabilityProofStore {
    /// Failure while admitting one canonical proof.
    type InsertError: Error + Debug + Send + Sync + 'static;

    /// Insert one canonical complete proof.
    fn insert_proof(&mut self, proof: CapabilityProof) -> Result<(), Self::InsertError>;
}

impl<S> CapabilityProofStore for &mut S
where
    S: CapabilityProofStore + ?Sized,
{
    type InsertError = S::InsertError;

    fn insert_proof(&mut self, proof: CapabilityProof) -> Result<(), Self::InsertError> {
        (**self).insert_proof(proof)
    }
}

/// Read v6 AUTH evidence for one exact resource from an immutable observation.
pub trait KeyedProofRead {
    type KeyedProofsError: Error + Send + Sync + 'static;

    /// Return distinct canonical proofs in content-ID order. An empty result
    /// means the observation has no matching evidence. Admission verifies it
    /// against the appropriate keys, definitions and policy.
    fn keyed_proofs(
        &self,
        resource: CapabilityResource,
    ) -> Result<Vec<KeyedCapabilityProof>, Self::KeyedProofsError>;

    /// Every resource at least one stored proof names, each once, in the
    /// store's own order: how a reader finds resources that only keyed
    /// grants mention. Naming is not trust; nothing is verified.
    fn keyed_proof_resources(&self) -> Result<Vec<CapabilityResource>, Self::KeyedProofsError>;
}

impl<R: KeyedProofRead + ?Sized> KeyedProofRead for &R {
    type KeyedProofsError = R::KeyedProofsError;

    fn keyed_proofs(
        &self,
        resource: CapabilityResource,
    ) -> Result<Vec<KeyedCapabilityProof>, Self::KeyedProofsError> {
        (**self).keyed_proofs(resource)
    }

    fn keyed_proof_resources(&self) -> Result<Vec<CapabilityResource>, Self::KeyedProofsError> {
        (**self).keyed_proof_resources()
    }
}

/// Insert complete v6 AUTH evidence without interpreting the resource policy.
pub trait KeyedProofStore {
    type KeyedInsertError: Error + Send + Sync + 'static;

    /// Verify against the stored key and signature blobs, then retain the
    /// proof. Re-inserting the same proof is a set no-op.
    fn insert_keyed_proof(
        &mut self,
        proof: &KeyedCapabilityProof,
    ) -> Result<(), Self::KeyedInsertError>;
}

impl<S: KeyedProofStore + ?Sized> KeyedProofStore for &mut S {
    type KeyedInsertError = S::KeyedInsertError;

    fn insert_keyed_proof(
        &mut self,
        proof: &KeyedCapabilityProof,
    ) -> Result<(), Self::KeyedInsertError> {
        (**self).insert_keyed_proof(proof)
    }
}

/// Change in one collection's stored keyed foundations between two snapshots.
///
/// Mirrors [`crate::collection::RecordViewChanges`]: an append-only store on
/// the same physical origin reports only newly appended claims; a store that
/// can lose claims reports an exact two-sided delta; incomparable origins or
/// unspecialized stores ask the caller to rebuild from [`KeyedCommitRead::keyed_foundations`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KeyedFoundationChanges {
    Append(Vec<crate::collection::KeyedFoundation>),
    Delta {
        added: Vec<crate::collection::KeyedFoundation>,
        removed: Vec<crate::collection::KeyedFoundation>,
    },
    Rebuild,
}

/// Read the keyed foundation claims an immutable observation holds for one exact
/// collection. Holding a claim is not admitting it: admission verifies the
/// signature and the WRITE quorum against resident evidence.
pub trait KeyedCommitRead {
    type KeyedCommitsError: Error + Send + Sync + 'static;

    /// Return distinct canonical claims in fingerprint order. An empty result
    /// means the observation holds none for `collection`.
    fn keyed_foundations(
        &self,
        collection: crate::collection::CollectionHandle,
    ) -> Result<Vec<crate::collection::KeyedFoundation>, Self::KeyedCommitsError>;

    /// Keyed foundation claims added or removed for `collection` since
    /// `previous`. Backends that cannot cheaply prove a delta return
    /// [`KeyedFoundationChanges::Rebuild`], so callers fall back to a full read.
    fn keyed_foundation_changes(
        &self,
        previous: &Self,
        collection: crate::collection::CollectionHandle,
    ) -> Result<KeyedFoundationChanges, Self::KeyedCommitsError> {
        let _ = (previous, collection);
        Ok(KeyedFoundationChanges::Rebuild)
    }

    /// Every collection at least one stored keyed foundation (COMMIT or DERIVE)
    /// names, each once, in ascending handle order. Naming is not trust;
    /// nothing is verified.
    fn keyed_foundation_collections(
        &self,
    ) -> Result<Vec<crate::collection::CollectionHandle>, Self::KeyedCommitsError>;

    /// Root claims only, excluding derived leaves.
    fn keyed_commits(
        &self,
        collection: crate::collection::CollectionHandle,
    ) -> Result<Vec<crate::collection::KeyedCommit>, Self::KeyedCommitsError> {
        Ok(self
            .keyed_foundations(collection)?
            .into_iter()
            .filter_map(|claim| match claim {
                crate::collection::KeyedFoundation::Commit(commit) => Some(commit),
                crate::collection::KeyedFoundation::Derive(_) => None,
            })
            .collect())
    }
}

impl<R: KeyedCommitRead + ?Sized> KeyedCommitRead for &R {
    type KeyedCommitsError = R::KeyedCommitsError;

    fn keyed_foundations(
        &self,
        collection: crate::collection::CollectionHandle,
    ) -> Result<Vec<crate::collection::KeyedFoundation>, Self::KeyedCommitsError> {
        (**self).keyed_foundations(collection)
    }

    fn keyed_foundation_changes(
        &self,
        previous: &Self,
        collection: crate::collection::CollectionHandle,
    ) -> Result<KeyedFoundationChanges, Self::KeyedCommitsError> {
        (**self).keyed_foundation_changes(*previous, collection)
    }

    fn keyed_foundation_collections(
        &self,
    ) -> Result<Vec<crate::collection::CollectionHandle>, Self::KeyedCommitsError> {
        (**self).keyed_foundation_collections()
    }
}

/// Retain a received keyed foundation exactly as signed. Nothing is verified
/// here: the claim's key and signature may arrive later, and admission
/// decides it against whatever evidence is resident. Re-inserting the same
/// claim is a set no-op.
pub trait KeyedCommitStore {
    type KeyedCommitInsertError: Error + Send + Sync + 'static;

    fn insert_keyed_foundation(
        &mut self,
        claim: &crate::collection::KeyedFoundation,
    ) -> Result<(), Self::KeyedCommitInsertError>;

    fn insert_keyed_commit(
        &mut self,
        claim: &crate::collection::KeyedCommit,
    ) -> Result<(), Self::KeyedCommitInsertError> {
        self.insert_keyed_foundation(&crate::collection::KeyedFoundation::Commit(*claim))
    }
}

/// A store that signs and retains its host's keyed ATTACH records.
///
/// The key and signature blobs precede the record. The record is local: no
/// sync path carries it, and only a reader opened as the signer's key handle
/// believes it, after verifying it.
pub trait KeyedAttachStore {
    type KeyedAttachError: Error + Send + Sync + 'static;

    fn attach_keyed(
        &mut self,
        signer: &crate::signing::Signer,
        attached: crate::collection::CollectionHandle,
        node: crate::collection::CollectionData,
        attachment: crate::collection::CollectionData,
    ) -> Result<crate::collection::KeyedAttach, Self::KeyedAttachError>;
}

impl<S: KeyedAttachStore + ?Sized> KeyedAttachStore for &mut S {
    type KeyedAttachError = S::KeyedAttachError;

    fn attach_keyed(
        &mut self,
        signer: &crate::signing::Signer,
        attached: crate::collection::CollectionHandle,
        node: crate::collection::CollectionData,
        attachment: crate::collection::CollectionData,
    ) -> Result<crate::collection::KeyedAttach, Self::KeyedAttachError> {
        (**self).attach_keyed(signer, attached, node, attachment)
    }
}

/// A store that signs and retains its host's keyed MERGE records.
///
/// The key and signature blobs precede the record. The record is local: no
/// sync path carries it, and only a reader opened as the signer's key handle
/// believes it, after verifying it.
pub trait KeyedMergeStore {
    type KeyedMergeError: Error + Send + Sync + 'static;

    fn merge_keyed(
        &mut self,
        signer: &crate::signing::Signer,
        collection: crate::collection::CollectionHandle,
        inputs: [crate::collection::CollectionData; crate::collection::MERGE_INPUTS],
        result: crate::collection::CollectionData,
    ) -> Result<crate::collection::KeyedMerge, Self::KeyedMergeError>;
}

impl<S: KeyedMergeStore + ?Sized> KeyedMergeStore for &mut S {
    type KeyedMergeError = S::KeyedMergeError;

    fn merge_keyed(
        &mut self,
        signer: &crate::signing::Signer,
        collection: crate::collection::CollectionHandle,
        inputs: [crate::collection::CollectionData; crate::collection::MERGE_INPUTS],
        result: crate::collection::CollectionData,
    ) -> Result<crate::collection::KeyedMerge, Self::KeyedMergeError> {
        (**self).merge_keyed(signer, collection, inputs, result)
    }
}

impl<S: KeyedCommitStore + ?Sized> KeyedCommitStore for &mut S {
    type KeyedCommitInsertError = S::KeyedCommitInsertError;

    fn insert_keyed_foundation(
        &mut self,
        claim: &crate::collection::KeyedFoundation,
    ) -> Result<(), Self::KeyedCommitInsertError> {
        (**self).insert_keyed_foundation(claim)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collection::observed_store::ObservedStore;
    use crate::collection::write_capability;
    use crate::inline::Inline;
    use crate::repo::memoryrepo::MemoryRepo;
    use crate::repo::pile::Pile;
    use crate::repo::{BlobStorePut, SnapshotSource, StoreChanges, StoreSnapshot};
    use crate::signing::{Signer, SigningPublicKey, SigningSignature};

    fn check_keyed_proof_changes<S>(store: &mut S)
    where
        S: KeyedProofStore + BlobStorePut + SnapshotSource,
        S::Snapshot: KeyedProofRead + StoreSnapshot,
    {
        let mut observed = ObservedStore::new(store);
        let resource = CapabilityResource::new([1; 32]);
        let root = Signer::ml_dsa_44_from_seed(&[1; 32]).unwrap();
        let leaf = Signer::ml_dsa_44_from_seed(&[2; 32]).unwrap();
        let (proof, signature) = KeyedCapabilityProof::new(
            resource,
            &root,
            write_capability(),
            leaf.public_key().get_handle(),
        )
        .unwrap();
        assert!(observed.insert_keyed_proof(&proof).is_err());
        observed
            .put::<SigningPublicKey, _>(root.public_key())
            .unwrap();
        observed
            .put::<SigningPublicKey, _>(leaf.public_key())
            .unwrap();
        observed.put::<SigningSignature, _>(signature).unwrap();
        let before = observed.snapshot().unwrap();
        assert!(KeyedProofRead::keyed_proofs(&&before, resource)
            .unwrap()
            .is_empty());
        let dependencies = before.dependencies();
        assert!(dependencies.capability_proofs);

        observed.insert_keyed_proof(&proof).unwrap();
        let after = observed.snapshot().unwrap();
        assert_eq!(
            after.changes_since(&before),
            StoreChanges::CAPABILITY_PROOFS
        );
        assert_eq!(
            after.changes_for(&before, &dependencies),
            StoreChanges::CAPABILITY_PROOFS
        );
        assert_eq!(after.keyed_proofs(resource).unwrap(), [proof.clone()]);
        assert!(before.keyed_proofs(resource).unwrap().is_empty());
        assert!(after
            .keyed_proofs(CapabilityResource::new([2; 32]))
            .unwrap()
            .is_empty());

        observed.insert_keyed_proof(&proof).unwrap();
        let repeated = observed.snapshot().unwrap();
        assert_eq!(repeated.changes_since(&after), StoreChanges::NONE);
        #[cfg(feature = "object-store")]
        {
            use crate::repo::async_store::AcquiringReader;
            let rt = std::sync::Arc::new(
                tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap(),
            );
            let old = AcquiringReader::new(before, rt.clone());
            let new = AcquiringReader::new(after, rt);
            assert!(old.keyed_proof_resources().unwrap().is_empty());
            assert!(old.keyed_proofs(resource).unwrap().is_empty());
            assert_eq!(new.keyed_proof_resources().unwrap(), [resource]);
            assert_eq!(new.keyed_proofs(resource).unwrap(), [proof.clone()]);
        }
        assert_eq!(repeated.keyed_proofs(resource).unwrap(), [proof]);
    }

    /// A received keyed claim is retained exactly once, wakes a reader of its
    /// collection's foundations, and is scoped replay evidence. `selective`
    /// backends also leave a reader of another collection asleep.
    fn check_keyed_commit_insert<S>(store: &mut S, selective: bool)
    where
        S: KeyedCommitStore + SnapshotSource,
        S::Snapshot: KeyedCommitRead + StoreSnapshot + crate::collection::covered::RecordDelta,
    {
        use crate::collection::covered::RecordDelta;
        use crate::collection::{CollectionHandle, KeyedCommit};

        let author = Signer::ml_dsa_44_from_seed(&[3; 32]).unwrap();
        let collection: CollectionHandle = Inline::new([7; 32]);
        let other: CollectionHandle = Inline::new([8; 32]);
        let claim = |collection| {
            KeyedCommit::sign(
                &author,
                collection,
                Inline::new([9; 32]),
                Inline::new([10; 32]),
            )
            .unwrap()
            .0
        };
        let (commit, elsewhere) = (claim(collection), claim(other));

        let mut observed = ObservedStore::new(&mut *store);
        let before = observed.snapshot().unwrap();
        assert!(KeyedCommitRead::keyed_commits(&before, collection)
            .unwrap()
            .is_empty());
        let dependencies = before.dependencies();

        observed.insert_keyed_commit(&commit).unwrap();
        let after = observed.snapshot().unwrap();
        assert_eq!(
            after.changes_since(&before),
            StoreChanges::COLLECTION_RECORDS
        );
        assert_eq!(
            after.changes_for(&before, &dependencies),
            StoreChanges::COLLECTION_RECORDS,
            "a keyed-only append wakes a reader of the collection's foundations"
        );
        assert_eq!(after.keyed_commits(collection).unwrap(), [commit]);
        assert!(after.keyed_commits(other).unwrap().is_empty());
        assert!(before.keyed_commits(collection).unwrap().is_empty());

        observed.insert_keyed_commit(&commit).unwrap();
        let repeated = observed.snapshot().unwrap();
        assert_eq!(repeated.changes_since(&after), StoreChanges::NONE);
        assert_eq!(repeated.keyed_commits(collection).unwrap(), [commit]);

        observed.insert_keyed_commit(&elsewhere).unwrap();
        let later = observed.snapshot().unwrap();
        if selective {
            assert_eq!(
                later.changes_for(&repeated, &dependencies),
                StoreChanges::NONE,
                "another collection's claim does not wake this reader"
            );
        }
        assert_eq!(later.keyed_commits(collection).unwrap(), [commit]);
        assert_eq!(later.keyed_commits(other).unwrap(), [elsewhere]);
        drop((before, after, repeated, later, observed));

        let snapshot = store.snapshot().unwrap();
        let (claims, proofs, attaches, merges) = snapshot.keyed_replay_evidence(collection).unwrap();
        assert_eq!(
            (claims, proofs.len(), attaches.len(), merges.len()),
            (
                vec![crate::collection::KeyedFoundation::Commit(commit)],
                0,
                0,
                0
            )
        );
        let mut changed = snapshot.keyed_replay_collections(None);
        changed.sort();
        changed.dedup();
        let mut expected = vec![collection, other];
        expected.sort();
        assert_eq!(changed, expected);
    }

    #[test]
    fn keyed_commit_insert_is_exact_idempotent_and_wakes_foundations_on_pile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyed-commit-insert.pile");
        std::fs::File::create(&path).unwrap();
        let mut pile = Pile::open(&path).unwrap();
        check_keyed_commit_insert(&mut pile, true);
        pile.close().unwrap();
        // The claims are frames: a reopened pile reads both back.
        let mut pile = Pile::open(&path).unwrap();
        let snapshot = pile.snapshot().unwrap();
        assert_eq!(
            snapshot.keyed_commits(Inline::new([7; 32])).unwrap().len(),
            1
        );
        assert_eq!(
            snapshot.keyed_commits(Inline::new([8; 32])).unwrap().len(),
            1
        );
        drop(snapshot);
        pile.close().unwrap();
    }

    #[test]
    fn keyed_commit_insert_is_exact_and_idempotent_on_memory_repo() {
        check_keyed_commit_insert(&mut MemoryRepo::default(), false);
    }

    #[test]
    fn keyed_proof_traits_observe_append_without_blob_changes_on_pile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyed-proof-changes.pile");
        std::fs::File::create(&path).unwrap();
        let mut pile = Pile::open(&path).unwrap();
        check_keyed_proof_changes(&mut pile);
        pile.close().unwrap();
    }

    #[test]
    fn keyed_proof_traits_freeze_memory_repo_observations() {
        check_keyed_proof_changes(&mut MemoryRepo::default());
    }
}
