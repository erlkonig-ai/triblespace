use super::*;
use crate::blob::MemoryBlobStore;
use crate::collection::{empty_metadata_handle, KeyedCommit, ACTION_READ, ACTION_WRITE};
use crate::repo::{BlobStorePut, SnapshotSource};

fn grant(store: &mut MemoryBlobStore, invoke: &[Id], delegate: &[Id]) -> CapabilityHandle {
    let fragment = entity! {
        capability_action*: invoke.iter().copied(),
        capability_delegate_action*: delegate.iter().copied(),
    };
    store
        .put::<SimpleArchive, _>(fragment.facts().clone())
        .unwrap()
}

fn keys() -> [signing::Signer; 3] {
    [
        signing::Signer::Ed25519(SigningKey::from_bytes(&[1; 32])),
        signing::Signer::ml_dsa_44_from_seed(&[2; 32]).unwrap(),
        signing::Signer::Ed25519(SigningKey::from_bytes(&[3; 32])),
    ]
}

#[test]
fn grammar_handle_matches_description_and_rejects_padding() {
    use crate::blob::IntoBlob;
    let description: Blob<SimpleArchive> = KeyedCapabilityProof::describe().facts().to_blob();
    assert_eq!(description.get_handle().raw, KEYED_CAPABILITY_PROOF_MAGIC);
    let mut padded = vec![0; HEADER + EDGE];
    padded[..FIELD].copy_from_slice(&KEYED_CAPABILITY_PROOF_MAGIC);
    assert_eq!(
        KeyedCapabilityProof::from_bytes(&padded),
        Err(KeyedProofError::ZeroEdge)
    );
}

#[test]
fn v6_ed25519_prefix_and_detached_signature_match_independent_fixture() {
    // Computed with Python cryptography Ed25519 and trible pile blob put
    // for the BLAKE3 hashes. Seed bytes, resource and grant below are synthetic.
    let [root, _, leaf] = keys();
    let (proof, signature) = KeyedCapabilityProof::new(
        CapabilityResource::new([9; 32]),
        &root,
        Inline::new([7; 32]),
        leaf.public_key().get_handle(),
    )
    .unwrap();
    assert_eq!(
        proof.as_bytes(),
        hex_literal::hex!(
            "3bedf8ad583ef80a16efa252d0c7304e0f670abf6633c19665afe3b432759d81
         0909090909090909090909090909090909090909090909090909090909090909
         d6d126744bc1808d661f239fff1dc207b9de035ae5a13777c2d472aab8faad17
         0707070707070707070707070707070707070707070707070707070707070707
         85130e5103d7c63d554658ce973888e0d71ddd091ef76195b6cf6f82aef972d9
         c0f42936b27b660e7b915224f2536854b5f1f760867aee2c46a6e279eeaaccb1"
        )
    );
    assert_eq!(
        signature.bytes.as_ref(),
        hex_literal::hex!(
            "b694ae3bcd5a3d5ac3f958c68e049a31f13c73907fa5fbc05ef91a2ceefffcf9
         35a4ecdc917ea175e2e15466cfc4263aa9410ab7b0fe4f1427be4348d247cf0b"
        )
    );
    assert_eq!(
        proof.id().raw,
        hex_literal::hex!("26b6a9d3bd2f250230ae27ea4c7df2db36a4779ef41df6e897f6a1e59b08664a")
    );
}

#[test]
fn ml_dsa_commit_needs_its_own_exact_write_share() {
    let [root, writer, other] = keys();
    let mut store = MemoryBlobStore::new();
    let r = store.put::<SigningPublicKey, _>(root.public_key()).unwrap();
    let w = store
        .put::<SigningPublicKey, _>(writer.public_key())
        .unwrap();
    store
        .put::<SigningPublicKey, _>(other.public_key())
        .unwrap();
    let write = grant(&mut store, &[ACTION_WRITE], &[]);
    let collection = Inline::new([8; 32]);
    let (proof, sig) = KeyedCapabilityProof::new(collection.into(), &root, write, w).unwrap();
    store.put::<SigningSignature, _>(sig).unwrap();
    for (author, target, qualifies) in [
        (&writer, collection, true),
        (&other, collection, false),
        (&writer, Inline::new([6; 32]), false),
    ] {
        let (record, _, sig) = KeyedCommit::sign(
            author,
            target,
            Inline::new([5; 32]),
            empty_metadata_handle(),
        )
        .unwrap();
        store.put::<SigningSignature, _>(sig).unwrap();
        let snapshot = store.snapshot().unwrap();
        record.verify(&snapshot).unwrap();
        assert_eq!(
            proof
                .verify_commit_write_share(&snapshot, r, &record)
                .is_ok(),
            qualifies
        );
    }
}

#[test]
fn returned_key_and_signature_must_match_their_named_handles() {
    // Deliberately violate BlobStoreGet's contract to check the same
    // wrong-blob boundary used by the detached COMMIT verifier.
    struct Substitute<R> {
        inner: R,
        from: [u8; 32],
        to: [u8; 32],
    }
    impl<R: BlobStoreGet> BlobStoreGet for Substitute<R> {
        type GetError<E: Error + Send + Sync + 'static> = R::GetError<E>;
        fn get<T, S>(
            &self,
            handle: Inline<Handle<S>>,
        ) -> Result<T, Self::GetError<<T as TryFromBlob<S>>::Error>>
        where
            S: crate::blob::BlobEncoding + 'static,
            T: TryFromBlob<S>,
            Handle<S>: InlineEncoding,
        {
            self.inner.get(if handle.raw == self.from {
                Inline::new(self.to)
            } else {
                handle
            })
        }
    }
    let [root, leaf, other] = keys();
    let mut store = MemoryBlobStore::new();
    let r = store.put::<SigningPublicKey, _>(root.public_key()).unwrap();
    let l = store.put::<SigningPublicKey, _>(leaf.public_key()).unwrap();
    let o = store
        .put::<SigningPublicKey, _>(other.public_key())
        .unwrap();
    let write = grant(&mut store, &[ACTION_WRITE], &[]);
    let (proof, signature) =
        KeyedCapabilityProof::new(CapabilityResource::new([2; 32]), &root, write, l).unwrap();
    let sig = store.put::<SigningSignature, _>(signature).unwrap();
    let replacement = store
        .put::<SigningSignature, _>(other.sign(b"unrelated").unwrap())
        .unwrap();
    let missing_key = Substitute {
        inner: store.snapshot().unwrap(),
        from: r.raw,
        to: o.raw,
    };
    assert_eq!(
        proof.verify_signatures(&missing_key),
        Err(KeyedProofError::KeyHandleMismatch(r))
    );
    let wrong_sig = Substitute {
        inner: store.snapshot().unwrap(),
        from: sig.raw,
        to: replacement.raw,
    };
    assert_eq!(
        proof.verify_signatures(&wrong_sig),
        Err(KeyedProofError::SignatureHandleMismatch(sig))
    );
}

#[test]
fn offline_mixed_path_matches_commit_author_resource_and_write() {
    let [root, middle, leaf] = keys();
    let mut store = MemoryBlobStore::new();
    let r = store.put::<SigningPublicKey, _>(root.public_key()).unwrap();
    let m = store
        .put::<SigningPublicKey, _>(middle.public_key())
        .unwrap();
    let l = store.put::<SigningPublicKey, _>(leaf.public_key()).unwrap();
    let write = grant(&mut store, &[ACTION_WRITE], &[]);
    let parent = grant(&mut store, &[ACTION_READ], &[ACTION_WRITE]);
    let (commit, _, signature) = KeyedCommit::sign(
        &leaf,
        Inline::new([1; 32]),
        Inline::new([2; 32]),
        empty_metadata_handle(),
    )
    .unwrap();
    store.put::<SigningSignature, _>(signature).unwrap();
    let resource = commit.collection().into();
    let (proof, signature) = KeyedCapabilityProof::new(resource, &root, parent, m).unwrap();
    store.put::<SigningSignature, _>(signature).unwrap();
    let (path, signature) = proof
        .delegate(&store.snapshot().unwrap(), &middle, write, l)
        .unwrap();
    store.put::<SigningSignature, _>(signature).unwrap();
    let path = KeyedCapabilityProof::from_bytes(path.as_bytes()).unwrap();
    assert_eq!(path.blob_references().count(), 7);
    let offline = store.snapshot().unwrap();
    commit.verify(&offline).unwrap();
    let request = CapabilityRequest::new(commit.collection().into(), ACTION_WRITE);
    path.verify(&offline, r, commit.public_key(), request)
        .unwrap();
    path.verify_commit_write_share(&offline, r, &commit)
        .unwrap();
    // Both the counterpart's signature and this exact writer/resource share
    // are necessary. A successful AUTH check cannot repair a forged COMMIT.
    let mut forged = commit.to_bytes();
    forged[2 * FIELD] ^= 1;
    let forged = KeyedCommit::from_bytes_trusted(&forged).unwrap();
    assert!(matches!(
        path.verify_commit_write_share(&offline, r, &forged),
        Err(KeyedProofError::Commit(_))
    ));
    assert!(path.verify(&offline, m, l, request).is_err());
    assert!(path.verify(&offline, r, m, request).is_err());
    assert!(path
        .verify(
            &offline,
            r,
            l,
            CapabilityRequest::new(resource, ACTION_READ)
        )
        .is_err());
    assert!(path
        .verify(
            &offline,
            r,
            l,
            CapabilityRequest::new(CapabilityResource::new([8; 32]), ACTION_WRITE)
        )
        .is_err());
    assert!(CapabilityProof::from_bytes(path.as_bytes()).is_err());
    let old = CapabilityProof::new(
        resource,
        &SigningKey::from_bytes(&[1; 32]),
        write,
        SigningKey::from_bytes(&[3; 32]).verifying_key(),
    );
    old.verify(&offline, old.root_key(), old.leaf_key(), request)
        .unwrap();
    assert!(KeyedCapabilityProof::from_bytes(old.as_bytes()).is_err());
    assert!(path
        .verify(&offline, Inline::new(old.root_key().to_bytes()), l, request)
        .is_err());
}

#[test]
fn signed_edges_do_not_bypass_attenuation_and_cannot_be_grafted() {
    let [root, middle, leaf] = keys();
    let mut store = MemoryBlobStore::new();
    let r = store.put::<SigningPublicKey, _>(root.public_key()).unwrap();
    let m = store
        .put::<SigningPublicKey, _>(middle.public_key())
        .unwrap();
    let l = store.put::<SigningPublicKey, _>(leaf.public_key()).unwrap();
    let read = grant(&mut store, &[ACTION_READ], &[]);
    let write = grant(&mut store, &[ACTION_WRITE], &[]);
    let resource = CapabilityResource::new([7; 32]);
    let request = CapabilityRequest::new(resource, ACTION_WRITE);
    let (parent, sig) = KeyedCapabilityProof::new(resource, &root, read, m).unwrap();
    store.put::<SigningSignature, _>(sig).unwrap();
    assert!(matches!(
        parent.delegate(&store.snapshot().unwrap(), &leaf, write, l),
        Err(KeyedProofError::WrongIssuer)
    ));
    let (path, sig) = parent
        .delegate(&store.snapshot().unwrap(), &middle, write, l)
        .unwrap();
    store.put::<SigningSignature, _>(sig).unwrap();
    let offline = store.snapshot().unwrap();
    path.verify_signatures(&offline).unwrap();
    assert!(matches!(
        path.verify(&offline, r, l, request),
        Err(KeyedProofError::Capability(
            CapabilityProofError::UndelegatedAction { .. }
        ))
    ));
    let mut bytes = path.as_bytes().to_vec();
    bytes[HEADER + EDGE + FIELD..HEADER + EDGE + 2 * FIELD].copy_from_slice(&r.raw);
    let bad_suffix = KeyedCapabilityProof::from_bytes(&bytes).unwrap();
    assert!(bad_suffix.verify_signatures(&offline).is_err());
    let mut swapped = path.as_bytes().to_vec();
    let first_sig = field(&swapped[HEADER..], 2);
    swapped[HEADER + EDGE + 2 * FIELD..].copy_from_slice(&first_sig);
    assert!(matches!(
        KeyedCapabilityProof::from_bytes(&swapped)
            .unwrap()
            .verify_signatures(&offline),
        Err(KeyedProofError::Signature { step: 1, .. })
    ));
    bad_suffix
        .verify(
            &offline,
            r,
            m,
            CapabilityRequest::new(resource, ACTION_READ),
        )
        .unwrap();
    bytes[FIELD] ^= 1;
    assert!(KeyedCapabilityProof::from_bytes(&bytes)
        .unwrap()
        .verify_signatures(&offline)
        .is_err());
    bytes[0] ^= 1;
    assert!(matches!(
        KeyedCapabilityProof::from_bytes(&bytes),
        Err(KeyedProofError::InvalidMagic)
    ));
    assert!(KeyedCapabilityProof::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    assert!(KeyedCapabilityProof::from_bytes(&vec![0; HEADER + 256 * EDGE]).is_err());
}

#[test]
fn missing_blobs_or_unsupported_leaf_never_supply_a_write_share() {
    let [root, leaf, _] = keys();
    let mut store = MemoryBlobStore::new();
    let mut definitions = MemoryBlobStore::new();
    let r = root.public_key().get_handle();
    let l = leaf.public_key().get_handle();
    let write = grant(&mut definitions, &[ACTION_WRITE], &[]);
    let resource = CapabilityResource::new([4; 32]);
    let request = CapabilityRequest::new(resource, ACTION_WRITE);
    let (proof, sig) = KeyedCapabilityProof::new(resource, &root, write, l).unwrap();
    assert!(
        matches!(proof.verify(&store.snapshot().unwrap(), r, l, request), Err(KeyedProofError::UnavailableKey(k)) if k==r)
    );
    store.put::<SigningPublicKey, _>(root.public_key()).unwrap();
    assert!(matches!(
        proof.verify(&store.snapshot().unwrap(), r, l, request),
        Err(KeyedProofError::UnavailableSignature(_))
    ));
    store.put::<SigningSignature, _>(sig).unwrap();
    assert!(
        matches!(proof.verify(&store.snapshot().unwrap(), r, l, request), Err(KeyedProofError::UnavailableKey(k)) if k==l)
    );
    store.put::<SigningPublicKey, _>(leaf.public_key()).unwrap();
    assert!(matches!(
        proof.verify(&store.snapshot().unwrap(), r, l, request),
        Err(KeyedProofError::Capability(
            CapabilityProofError::UnavailableDefinition { .. }
        ))
    ));
    grant(&mut store, &[ACTION_WRITE], &[]);
    proof
        .verify(&store.snapshot().unwrap(), r, l, request)
        .unwrap();
    let mut weak_bytes = signing::SCHEME_ED25519.raw().to_vec();
    weak_bytes.extend_from_slice(&[0; 32]);
    let weak_key: Blob<SigningPublicKey> = Blob::new(Bytes::from_source(weak_bytes));
    let weak = store.put::<SigningPublicKey, _>(weak_key).unwrap();
    let (to_weak, sig) = KeyedCapabilityProof::new(resource, &root, write, weak).unwrap();
    store.put::<SigningSignature, _>(sig).unwrap();
    assert!(matches!(
        to_weak.verify(&store.snapshot().unwrap(), r, weak, request),
        Err(KeyedProofError::Signature {
            cause: SignatureCheckError::InvalidPublicKey,
            ..
        })
    ));
    let unsupported: Blob<SigningPublicKey> = Blob::new(Bytes::from_source(
        signing::SCHEME_MAYO_TWO_ROUND3.raw().to_vec(),
    ));
    let u = store.put::<SigningPublicKey, _>(unsupported).unwrap();
    let (proof, sig) = KeyedCapabilityProof::new(resource, &root, write, u).unwrap();
    store.put::<SigningSignature, _>(sig).unwrap();
    assert!(matches!(
        proof.verify(&store.snapshot().unwrap(), r, u, request),
        Err(KeyedProofError::Signature {
            cause: SignatureCheckError::UnsupportedScheme(_),
            ..
        })
    ));
}

#[test]
fn a_prefix_ends_at_its_subject_and_keeps_its_signatures() {
    let [root, middle, leaf] = keys();
    let mut store = MemoryBlobStore::new();
    let r = store.put::<SigningPublicKey, _>(root.public_key()).unwrap();
    let m = store
        .put::<SigningPublicKey, _>(middle.public_key())
        .unwrap();
    let l = store.put::<SigningPublicKey, _>(leaf.public_key()).unwrap();
    let read = grant(&mut store, &[ACTION_READ], &[ACTION_READ]);
    let resource = CapabilityResource::new([9; 32]);
    let (parent, sig) = KeyedCapabilityProof::new(resource, &root, read, m).unwrap();
    store.put::<SigningSignature, _>(sig).unwrap();
    let (path, sig) = parent
        .delegate(&store.snapshot().unwrap(), &middle, read, l)
        .unwrap();
    store.put::<SigningSignature, _>(sig).unwrap();
    let offline = store.snapshot().unwrap();

    // Cut at the middle key: exactly the parent, its onward step gone.
    let held = path.prefix_to(m).unwrap();
    assert_eq!(held, parent);
    assert_eq!(held.subject(), m);
    held.verify(
        &offline,
        r,
        m,
        CapabilityRequest::new(resource, ACTION_READ),
    )
    .unwrap();
    // Cut at the leaf: the whole proof.
    assert_eq!(path.prefix_to(l).unwrap(), path);
    // The root delegates nothing to itself, and an unnamed key holds nothing.
    assert!(path.prefix_to(r).is_none());
    assert!(path.prefix_to(Inline::new([0x55; 32])).is_none());
}

#[test]
fn an_earlier_invocation_cannot_authorize_a_new_grant_back_to_the_same_subject() {
    let [root, subject, middle] =
        [1, 2, 3].map(|seed| signing::Signer::ml_dsa_44_from_seed(&[seed; 32]).unwrap());
    let mut store = MemoryBlobStore::new();
    let [r, s, m] = [&root, &subject, &middle]
        .map(|k| store.put::<SigningPublicKey, _>(k.public_key()).unwrap());
    let invoke = grant(&mut store, &[ACTION_READ], &[]);
    let onward = grant(&mut store, &[ACTION_READ], &[ACTION_READ]);
    let resource = CapabilityResource::new([9; 32]);
    let request = CapabilityRequest::new(resource, ACTION_READ);
    let (first, sig) = KeyedCapabilityProof::new(resource, &root, onward, s).unwrap();
    store.put::<SigningSignature, _>(sig).unwrap();
    for permission in [invoke, onward] {
        let (path, sig) = first
            .delegate(&store.snapshot().unwrap(), &subject, permission, m)
            .unwrap();
        store.put::<SigningSignature, _>(sig).unwrap();
        let reader = store.snapshot().unwrap();
        path.verify(&reader, r, s, request).unwrap();
        let issued = path.delegate_checked(&reader, &middle, invoke, s, signing::SCHEME_ML_DSA_44);
        if permission == invoke {
            assert!(matches!(
                issued,
                Err(KeyedProofError::Capability(
                    CapabilityProofError::UndelegatedAction {
                        step: 2,
                        action: ACTION_READ
                    }
                ))
            ));
        } else {
            let missing = Inline::new([0xab; 32]);
            assert!(matches!(
                path.delegate_checked(&reader, &middle, missing, s, signing::SCHEME_ML_DSA_44),
                Err(KeyedProofError::Capability(
                    CapabilityProofError::UnavailableDefinition { step: 2, .. }
                ))
            ));
            let (extended, sig) = issued.unwrap();
            store.put::<SigningSignature, _>(sig).unwrap();
            extended
                .verify_signatures(&store.snapshot().unwrap())
                .unwrap();
        }
    }
}

#[test]
fn checked_delegation_checks_ancestors_and_the_new_recipient() {
    let [root, middle, leaf] = keys();
    let mut store = MemoryBlobStore::new();
    let [r, m, l] =
        [&root, &middle, &leaf].map(|k| store.put::<SigningPublicKey, _>(k.public_key()).unwrap());
    let read = grant(&mut store, &[ACTION_READ], &[ACTION_READ]);
    let write = grant(&mut store, &[ACTION_WRITE], &[ACTION_WRITE]);
    let (parent, sig) =
        KeyedCapabilityProof::new(CapabilityResource::new([8; 32]), &root, read, l).unwrap();
    store.put::<SigningSignature, _>(sig).unwrap();
    let reader = store.snapshot().unwrap();
    assert!(
        matches!(parent.delegate_checked(&reader, &leaf, read, m, signing::SCHEME_ED25519),
        Err(KeyedProofError::WrongScheme(k)) if k == m)
    );
    let (bad, sig) = parent.delegate(&reader, &leaf, write, r).unwrap();
    store.put::<SigningSignature, _>(sig).unwrap();
    assert!(matches!(
        bad.delegate_checked(
            &store.snapshot().unwrap(),
            &root,
            write,
            l,
            signing::SCHEME_ED25519
        ),
        Err(KeyedProofError::Capability(
            CapabilityProofError::UndelegatedAction {
                step: 1,
                action: ACTION_WRITE
            }
        ))
    ));
}

#[test]
fn prefixes_yields_every_step_including_later_occurrence_of_a_repeated_delegate() {
    let root = signing::Signer::ml_dsa_44_from_seed(&[41; 32]).unwrap();
    let s = signing::Signer::ml_dsa_44_from_seed(&[42; 32]).unwrap();
    let m = signing::Signer::ml_dsa_44_from_seed(&[43; 32]).unwrap();
    let target = signing::Signer::ml_dsa_44_from_seed(&[44; 32]).unwrap();
    let mut store = MemoryBlobStore::default();
    for key in [&root, &s, &m, &target] {
        store.put::<SigningPublicKey, _>(key.public_key()).unwrap();
    }
    let sh = s.public_key().get_handle();
    let mh = m.public_key().get_handle();
    let th = target.public_key().get_handle();
    let invoke_and_delegate = grant(&mut store, &[ACTION_READ], &[ACTION_READ]);
    let delegate_only = grant(&mut store, &[], &[ACTION_READ]);
    let invoke_only = grant(&mut store, &[ACTION_READ], &[]);
    let res = CapabilityResource::new([9; 32]);
    // Step 0: root -> (delegate_only) s; Step 1: s -> (delegate_only) m; Step 2: m -> (invoke_and_delegate) s.
    let (p1, sig1) = KeyedCapabilityProof::new(res, &root, delegate_only, sh).unwrap();
    store.put::<SigningSignature, _>(sig1).unwrap();
    let (p2, sig2) = p1
        .delegate_checked(
            &store.snapshot().unwrap(),
            &s,
            delegate_only,
            mh,
            signing::SCHEME_ML_DSA_44,
        )
        .unwrap();
    store.put::<SigningSignature, _>(sig2).unwrap();
    let (p3, sig3) = p2
        .delegate_checked(
            &store.snapshot().unwrap(),
            &m,
            invoke_and_delegate,
            sh,
            signing::SCHEME_ML_DSA_44,
        )
        .unwrap();
    store.put::<SigningSignature, _>(sig3).unwrap();

    let prefixes: Vec<_> = p3.prefixes().collect();
    assert_eq!(prefixes.len(), 3);
    assert_eq!(prefixes[0].as_bytes(), p1.as_bytes());
    assert_eq!(prefixes[1].as_bytes(), p2.as_bytes());
    assert_eq!(prefixes[2].as_bytes(), p3.as_bytes());
    let s_prefixes: Vec<_> = p3.prefixes().filter(|p| p.subject() == sh).collect();
    assert_eq!(s_prefixes.len(), 2);
    // prefix_to only finds step 0; prefixes() reaches step 2 as well.
    assert_eq!(p3.prefix_to(sh).unwrap().as_bytes(), p1.as_bytes());
    let reader = store.snapshot().unwrap();
    let (p4, sig4) = s_prefixes[1]
        .delegate_checked(&reader, &s, invoke_only, th, signing::SCHEME_ML_DSA_44)
        .unwrap();
    store.put::<SigningSignature, _>(sig4).unwrap();
    p4.verify(
        &store.snapshot().unwrap(),
        root.public_key().get_handle(),
        th,
        CapabilityRequest::new(res, ACTION_READ),
    )
    .unwrap();
}
