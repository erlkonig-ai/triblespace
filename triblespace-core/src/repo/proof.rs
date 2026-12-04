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
}

impl<R: KeyedProofRead + ?Sized> KeyedProofRead for &R {
    type KeyedProofsError = R::KeyedProofsError;

    fn keyed_proofs(
        &self,
        resource: CapabilityResource,
    ) -> Result<Vec<KeyedCapabilityProof>, Self::KeyedProofsError> {
        (**self).keyed_proofs(resource)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collection::observed_store::ObservedStore;
    use crate::collection::write_capability;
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
        assert_eq!(repeated.keyed_proofs(resource).unwrap(), [proof]);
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
