//! Warm keyed verification: a store that has verified a keyed record checks
//! it again only when the evidence it was decided on can have changed. An
//! unrelated blob append changes none of it. A blob a pending record waits
//! for wakes that record alone, and a fresh opener or another host's opener
//! starts from nothing. Scratch piles and seeded throwaway keys only.

use super::*;
use crate::collection::records::{KEYED_ATTACH_SIGNATURE_CHECKS, KEYED_COMMIT_SIGNATURE_CHECKS};
use crate::collection::KeyedCommit;

fn attach_checks() -> u64 {
    KEYED_ATTACH_SIGNATURE_CHECKS.with(|checks| checks.get())
}

fn commit_checks() -> u64 {
    KEYED_COMMIT_SIGNATURE_CHECKS.with(|checks| checks.get())
}

fn row(n: u32, tag: u8) -> CollectionData {
    let mut raw = [tag; 32];
    raw[..4].copy_from_slice(&n.to_be_bytes());
    Inline::new(raw)
}

/// [`witness`] with `extra` synthetic keyed ATTACH rows by host A, naming
/// nodes the parent does not have, and the document itself left unattached.
fn witness_with_rows(extra: u32) -> Witness {
    let witness = witness();
    let a = host_a();
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    for n in 0..extra {
        pile.attach_keyed(&a, witness.attached.handle(), row(n, 1), row(n, 2))
            .unwrap();
    }
    pile.close().unwrap();
    witness
}

/// [`witness_with_rows`] with the document attached too, by maintenance.
fn attached_witness(extra: u32) -> Witness {
    let witness = witness_with_rows(extra);
    let a = host_a();
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    block_on(pile.ensure_attached_keyed(witness.attached, &a)).unwrap();
    pile.close().unwrap();
    witness
}

/// A blob no keyed record names.
fn unrelated(pile: &mut Pile, tag: u8) {
    pile.put::<UnknownBlob, _>(Bytes::from_source(vec![tag; 17]))
        .unwrap();
}

fn accepted_claims(pile: &mut Pile, collection: CollectionHandle) -> usize {
    pile.snapshot()
        .unwrap()
        .index(&BTreeSet::from([collection]))
        .unwrap()
        .accepted_keyed_commits_in(collection)
        .count()
}

#[test]
fn an_unrelated_blob_append_verifies_no_keyed_attach_again() {
    let witness = attached_witness(8);
    let a = host_a();
    let attached = witness.attached.handle();
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    let before = attach_checks();
    let first = read(&mut pile, witness.attached);
    assert_eq!(
        attach_checks() - before,
        9,
        "a first read verifies every row once"
    );
    assert_eq!(first.through_cover, BTreeSet::from([witness.fact]));

    unrelated(&mut pile, 1);
    let before = attach_checks();
    let after = read(&mut pile, witness.attached);
    assert_eq!(
        attach_checks() - before,
        0,
        "an unrelated blob append must not verify a keyed ATTACH again"
    );
    assert_eq!(after.cover, first.cover);
    assert_eq!(after.through_cover, BTreeSet::from([witness.fact]));

    // A new keyed record is still seen, and it alone is verified.
    pile.attach_keyed(&a, attached, row(100, 1), row(100, 2))
        .unwrap();
    let before = attach_checks();
    let coverage = pile
        .snapshot()
        .unwrap()
        .index(&BTreeSet::from([attached]))
        .unwrap()
        .published()
        .clone();
    assert_eq!(coverage.attachments(attached, row(100, 1)), [row(100, 2)]);
    assert_eq!(coverage.attachments(attached, witness.node).len(), 1);
    assert_eq!(attach_checks() - before, 1, "only the new row is verified");
    pile.close().unwrap();
}

#[test]
fn an_unrelated_blob_append_verifies_no_keyed_commit_again() {
    let witness = witness();
    let collection = witness.successor.handle();
    // Keyed COMMITs are decided for every reader, with or without a host.
    let mut pile = Pile::open(&witness.path).unwrap();
    let before = commit_checks();
    assert_eq!(accepted_claims(&mut pile, collection), 1);
    assert_eq!(commit_checks() - before, 1);

    unrelated(&mut pile, 2);
    let before = commit_checks();
    assert_eq!(accepted_claims(&mut pile, collection), 1);
    assert_eq!(
        commit_checks() - before,
        0,
        "an unrelated blob append must not verify a keyed COMMIT again"
    );
    pile.close().unwrap();
}

#[test]
fn a_late_key_wakes_a_pending_keyed_attach() {
    let witness = witness();
    let a = host_a();
    let image = image(&witness.path, witness.node);
    let attachment = Handle::<SuccinctArchiveBlob>::to_hash(image.get_handle());
    let (record, key, signature) =
        KeyedAttach::sign(&a, witness.attached.handle(), witness.node, attachment).unwrap();

    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    pile.put::<SuccinctArchiveBlob, _>(image).unwrap();
    pile.put::<SigningSignature, _>(signature).unwrap();
    pile.insert_keyed_attach(&record).unwrap();
    assert_unattached(
        &read(&mut pile, witness.attached),
        &witness,
        "host A without its key blob",
    );
    unrelated(&mut pile, 3);
    assert_unattached(
        &read(&mut pile, witness.attached),
        &witness,
        "host A, key still absent",
    );

    pile.put::<SigningPublicKey, _>(key).unwrap();
    let before = attach_checks();
    let after = read(&mut pile, witness.attached);
    assert_eq!(after.cover, BTreeSet::from([attachment]));
    assert!(after.residual.is_empty());
    assert_eq!(after.through_cover, BTreeSet::from([witness.fact]));
    assert_eq!(attach_checks() - before, 1);
    pile.close().unwrap();
}

#[test]
fn a_late_signature_wakes_its_record_and_verifies_no_other_again() {
    let witness = witness_with_rows(4);
    let a = host_a();
    let image = image(&witness.path, witness.node);
    let attachment = Handle::<SuccinctArchiveBlob>::to_hash(image.get_handle());
    let (record, _key, signature) =
        KeyedAttach::sign(&a, witness.attached.handle(), witness.node, attachment).unwrap();

    // The key is resident from the four rows; the signature is withheld.
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    pile.put::<SuccinctArchiveBlob, _>(image).unwrap();
    pile.insert_keyed_attach(&record).unwrap();
    let before = attach_checks();
    assert_unattached(
        &read(&mut pile, witness.attached),
        &witness,
        "host A, signature absent",
    );
    assert_eq!(attach_checks() - before, 4);
    unrelated(&mut pile, 4);
    let before = attach_checks();
    assert_unattached(
        &read(&mut pile, witness.attached),
        &witness,
        "host A, signature still absent",
    );
    assert_eq!(attach_checks() - before, 0);

    pile.put::<SigningSignature, _>(signature).unwrap();
    let before = attach_checks();
    let after = read(&mut pile, witness.attached);
    assert_eq!(after.through_cover, BTreeSet::from([witness.fact]));
    assert_eq!(
        attach_checks() - before,
        1,
        "the arrival wakes the pending record and verifies no other row again"
    );
    pile.close().unwrap();
}

#[test]
fn a_wrong_signature_arriving_late_stays_untrusted() {
    let witness = witness_with_rows(2);
    let a = host_a();
    let image = image(&witness.path, witness.node);
    let attachment = Handle::<SuccinctArchiveBlob>::to_hash(image.get_handle());
    // A's genuine signature over a decoy node, relabelled to claim the
    // witness node, with the signature blob withheld at first.
    let decoy: CollectionData = Inline::new([0xD5; 32]);
    let (signed, _key, signature) =
        KeyedAttach::sign(&a, witness.attached.handle(), decoy, attachment).unwrap();
    let mut bytes = signed.to_bytes();
    bytes[64..96].copy_from_slice(&witness.node.raw);
    let forged = KeyedAttach::from_bytes_trusted(&bytes).unwrap();

    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    pile.put::<SuccinctArchiveBlob, _>(image).unwrap();
    pile.insert_keyed_attach(&forged).unwrap();
    assert_unattached(
        &read(&mut pile, witness.attached),
        &witness,
        "forged, signature absent",
    );

    pile.put::<SigningSignature, _>(signature).unwrap();
    let before = attach_checks();
    assert_unattached(
        &read(&mut pile, witness.attached),
        &witness,
        "forged, signature present",
    );
    assert_eq!(
        attach_checks() - before,
        1,
        "the late signature is checked once"
    );

    // A later change to the collection redecides it: still untrusted.
    pile.attach_keyed(&a, witness.attached.handle(), row(50, 1), row(50, 2))
        .unwrap();
    assert_unattached(
        &read(&mut pile, witness.attached),
        &witness,
        "forged, after a new row",
    );
    pile.close().unwrap();

    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    assert_unattached(
        &read(&mut pile, witness.attached),
        &witness,
        "forged, fresh opener",
    );
    pile.close().unwrap();
}

#[test]
fn a_fresh_opener_verifies_from_scratch_and_another_host_trusts_nothing() {
    let witness = attached_witness(4);
    let a = host_a();
    let mut warm = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    let _ = read(&mut warm, witness.attached);
    unrelated(&mut warm, 5);
    let before = attach_checks();
    let _ = read(&mut warm, witness.attached);
    assert_eq!(attach_checks() - before, 0);
    warm.close().unwrap();

    // Nothing one opener verified is trusted by the next: it checks every
    // row again, in this process too.
    let before = attach_checks();
    let mut fresh = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    let read_fresh = read(&mut fresh, witness.attached);
    assert_eq!(read_fresh.through_cover, BTreeSet::from([witness.fact]));
    assert_eq!(
        attach_checks() - before,
        5,
        "a fresh opener verifies every row"
    );
    fresh.close().unwrap();

    let before = attach_checks();
    let mut foreign = Pile::open_as_keyed(&witness.path, handle(&host_b())).unwrap();
    assert_unattached(&read(&mut foreign, witness.attached), &witness, "host B");
    unrelated(&mut foreign, 6);
    assert_unattached(
        &read(&mut foreign, witness.attached),
        &witness,
        "host B after an append",
    );
    assert_eq!(
        attach_checks() - before,
        0,
        "host B verifies nobody else's rows"
    );
    foreign.close().unwrap();
}

#[test]
fn a_late_commit_signature_wakes_its_claim_and_verifies_no_other_again() {
    let witness = witness();
    let collection = witness.successor.handle();
    let (claim, _key, signature) =
        KeyedCommit::sign(&root(), collection, row(7, 3), Inline::new([9; 32])).unwrap();
    // The root's key is resident from the witness commit.
    let mut pile = Pile::open(&witness.path).unwrap();
    pile.insert_keyed_commit(&claim).unwrap();
    let before = commit_checks();
    assert_eq!(accepted_claims(&mut pile, collection), 1);
    assert_eq!(commit_checks() - before, 1);
    unrelated(&mut pile, 7);
    let before = commit_checks();
    assert_eq!(accepted_claims(&mut pile, collection), 1);
    assert_eq!(commit_checks() - before, 0);

    pile.put::<SigningSignature, _>(signature).unwrap();
    let before = commit_checks();
    assert_eq!(accepted_claims(&mut pile, collection), 2);
    assert_eq!(
        commit_checks() - before,
        1,
        "the arrival wakes the pending claim and verifies no other claim again"
    );
    pile.close().unwrap();

    let before = commit_checks();
    let mut fresh = Pile::open(&witness.path).unwrap();
    assert_eq!(accepted_claims(&mut fresh, collection), 2);
    assert_eq!(
        commit_checks() - before,
        2,
        "a fresh opener verifies every claim"
    );
    fresh.close().unwrap();
}

#[test]
fn a_readable_copy_of_an_unreadable_signature_wakes_its_record() {
    let witness = witness_with_rows(2);
    let a = host_a();
    let image = image(&witness.path, witness.node);
    let attachment = Handle::<SuccinctArchiveBlob>::to_hash(image.get_handle());
    let (record, _key, signature) =
        KeyedAttach::sign(&a, witness.attached.handle(), witness.node, attachment).unwrap();
    // Opened before the signature is stored, so its later put appends a
    // second occurrence of the same handle.
    let mut late = Pile::open(&witness.path).unwrap();

    let mut writer = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    writer.put::<SuccinctArchiveBlob, _>(image).unwrap();
    writer.flush().unwrap();
    let at = len(&witness.path);
    writer
        .put::<SigningSignature, _>(signature.clone())
        .unwrap();
    writer.insert_keyed_attach(&record).unwrap();
    writer.close().unwrap();
    {
        // Corrupt the signature blob's payload: the handle stays listed,
        // but no read of it succeeds.
        use std::io::{Seek, SeekFrom, Write};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&witness.path)
            .unwrap();
        file.seek(SeekFrom::Start(
            at + crate::repo::pile::ENVELOPE_HEADER_LEN as u64,
        ))
        .unwrap();
        file.write_all(&[0x5A; 8]).unwrap();
        file.sync_all().unwrap();
    }

    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    let unreadable = pile.snapshot().unwrap();
    assert!(unreadable.contains_blob(signature.get_handle()).unwrap());
    assert!(unreadable
        .get::<Blob<SigningSignature>, SigningSignature>(signature.get_handle())
        .is_err());
    drop(unreadable);
    assert_unattached(
        &read(&mut pile, witness.attached),
        &witness,
        "host A, signature unreadable",
    );
    unrelated(&mut pile, 9);
    assert_unattached(
        &read(&mut pile, witness.attached),
        &witness,
        "host A, still unreadable",
    );

    late.put::<SigningSignature, _>(signature).unwrap();
    late.close().unwrap();
    let before = attach_checks();
    let after = read(&mut pile, witness.attached);
    assert_eq!(after.through_cover, BTreeSet::from([witness.fact]));
    assert_eq!(attach_checks() - before, 1);
    pile.close().unwrap();
}

#[test]
fn a_late_proof_redecides_authority_without_verifying_a_signature_again() {
    use crate::capability::keyed::KeyedCapabilityProof;
    let witness = witness();
    let b = host_b();
    let collection = witness.successor.handle();
    let mut pile = Pile::open(&witness.path).unwrap();
    pile.commit_keyed(
        witness.successor,
        &b,
        entity! { metadata::name: "a claim by B" },
    )
    .unwrap();
    let before = commit_checks();
    assert_eq!(accepted_claims(&mut pile, collection), 1, "B is no root");
    assert_eq!(commit_checks() - before, 2);
    unrelated(&mut pile, 10);
    let before = commit_checks();
    assert_eq!(accepted_claims(&mut pile, collection), 1);
    assert_eq!(commit_checks() - before, 0);

    let (proof, signature) = KeyedCapabilityProof::new(
        collection.into(),
        &root(),
        crate::collection::write_capability(),
        handle(&b),
    )
    .unwrap();
    pile.put::<SigningSignature, _>(signature).unwrap();
    pile.insert_keyed_proof(&proof).unwrap();
    let before = commit_checks();
    assert_eq!(
        accepted_claims(&mut pile, collection),
        2,
        "the proof's arrival redecides B's claim"
    );
    assert_eq!(
        commit_checks() - before,
        0,
        "both claim signatures were verified already; only authority is new"
    );
    pile.close().unwrap();
}

#[test]
fn a_remembered_signature_admits_no_claim_under_a_key_that_is_not_ml_dsa_44() {
    use crate::capability::keyed::KeyedCapabilityProof;
    let witness = witness();
    let ed = Signer::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[104; 32]));
    let collection = witness.successor.handle();
    let mut pile = Pile::open(&witness.path).unwrap();
    // The root grants WRITE to the Ed25519 key before it claims anything.
    pile.put::<SigningPublicKey, _>(ed.public_key()).unwrap();
    let (proof, signature) = KeyedCapabilityProof::new(
        collection.into(),
        &root(),
        crate::collection::write_capability(),
        handle(&ed),
    )
    .unwrap();
    pile.put::<SigningSignature, _>(signature).unwrap();
    pile.insert_keyed_proof(&proof).unwrap();
    pile.commit_keyed(
        witness.successor,
        &ed,
        entity! { metadata::name: "a claim under an Ed25519 key" },
    )
    .unwrap();
    assert_eq!(accepted_claims(&mut pile, collection), 1, "only the root's");
    unrelated(&mut pile, 11);
    assert_eq!(accepted_claims(&mut pile, collection), 1, "after an append");
    pile.commit_keyed(
        witness.successor,
        &root(),
        entity! { metadata::name: "more" },
    )
    .unwrap();
    assert_eq!(accepted_claims(&mut pile, collection), 2, "redecided");
    pile.close().unwrap();
}

#[test]
fn a_late_signature_moves_a_retained_view_off_current_and_its_refresh_takes_it() {
    let witness = witness_with_rows(4);
    let a = host_a();
    let image = image(&witness.path, witness.node);
    let attachment = Handle::<SuccinctArchiveBlob>::to_hash(image.get_handle());
    let (record, _key, signature) =
        KeyedAttach::sign(&a, witness.attached.handle(), witness.node, attachment).unwrap();

    // A partial view retained while the signature is withheld.
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    pile.put::<SuccinctArchiveBlob, _>(image).unwrap();
    pile.insert_keyed_attach(&record).unwrap();
    let retained = pile.snapshot().unwrap().attached(witness.attached).unwrap();
    assert_eq!(retained.cover().members().count(), 0);
    assert_eq!(
        retained.residual().data_members().collect::<BTreeSet<_>>(),
        BTreeSet::from([witness.node])
    );

    pile.put::<SigningSignature, _>(signature).unwrap();
    let now = pile.snapshot().unwrap();
    assert!(
        !retained.is_current(&now),
        "the retained view sees the signature arrive"
    );
    let before = attach_checks();
    let refreshed = now.attached(witness.attached).unwrap();
    let cover: BTreeSet<CollectionData> = refreshed
        .cover()
        .members()
        .map(|member| Handle::<SuccinctArchiveBlob>::to_hash(member))
        .collect();
    assert_eq!(cover, BTreeSet::from([attachment]));
    assert_eq!(refreshed.residual().data_members().count(), 0);
    assert_eq!(
        attach_checks() - before,
        1,
        "the refresh verifies the woken record and no other row again"
    );
    drop((retained, refreshed, now));
    pile.close().unwrap();
}

#[test]
fn write_signature_refuses_a_valid_signature_under_a_key_that_is_not_ml_dsa_44() {
    use crate::capability::QuorumOutcome;
    use crate::collection::successor::write_signature;
    let witness = witness();
    let collection = witness.successor.handle();
    let ed = Signer::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[105; 32]));
    let metadata = Inline::new([9; 32]);
    let (ed_claim, ed_key, ed_signature) =
        KeyedCommit::sign(&ed, collection, row(1, 4), metadata).unwrap();
    let (ml_claim, ml_key, ml_signature) =
        KeyedCommit::sign(&root(), collection, row(2, 4), metadata).unwrap();
    let mut pile = Pile::open(&witness.path).unwrap();
    for key in [ed_key, ml_key] {
        pile.put::<SigningPublicKey, _>(key).unwrap();
    }
    for signature in [ed_signature, ml_signature] {
        pile.put::<SigningSignature, _>(signature).unwrap();
    }
    let snapshot = pile.snapshot().unwrap();
    let blobs = snapshot.inner();
    // Both signatures verify; only the key's scheme tells them apart. No
    // proof, descriptor or authority decision is involved here.
    assert_eq!(
        ed_claim.verified_scheme(blobs).unwrap(),
        crate::signing::SCHEME_ED25519.raw()
    );
    assert_eq!(
        write_signature(blobs, &crate::collection::KeyedFoundation::Commit(ml_claim)),
        Ok(())
    );
    assert_eq!(
        write_signature(blobs, &crate::collection::KeyedFoundation::Commit(ed_claim)),
        Err(QuorumOutcome::Unmet),
        "a valid Ed25519 signature is no write signature"
    );
    drop(snapshot);
    pile.close().unwrap();
}

#[test]
fn a_claim_under_a_key_that_is_not_ml_dsa_44_is_never_remembered() {
    let witness = witness();
    let ed = Signer::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[106; 32]));
    let collection = witness.successor.handle();
    let mut pile = Pile::open(&witness.path).unwrap();
    pile.put::<SigningPublicKey, _>(ed.public_key()).unwrap();
    pile.commit_keyed(
        witness.successor,
        &ed,
        entity! { metadata::name: "a claim under an Ed25519 key" },
    )
    .unwrap();
    let before = commit_checks();
    assert_eq!(accepted_claims(&mut pile, collection), 1, "only the root's");
    assert_eq!(commit_checks() - before, 2);

    // An incremental commit parks and checks only the new claim without
    // re-checking the already-settled collection.
    pile.commit_keyed(
        witness.successor,
        &root(),
        entity! { metadata::name: "more" },
    )
    .unwrap();
    let before = commit_checks();
    assert_eq!(accepted_claims(&mut pile, collection), 2);
    assert_eq!(
        commit_checks() - before,
        1,
        "incremental commit checks only the newly appended claim"
    );

    // A new proof forces redecision of non-accepted claims in the collection.
    // The root's accepted claims were remembered; the Ed25519 claim was not,
    // so its signature is checked again and still rejected.
    let other = Signer::ml_dsa_44_from_seed(&[107; 32]).unwrap();
    pile.put::<SigningPublicKey, _>(other.public_key()).unwrap();
    let (proof, proof_sig) = KeyedCapabilityProof::new(
        collection.into(),
        &root(),
        crate::collection::write_capability(),
        other.public_key().get_handle(),
    )
    .unwrap();
    pile.put::<SigningSignature, _>(proof_sig).unwrap();
    pile.insert_keyed_proof(&proof).unwrap();
    let before = commit_checks();
    assert_eq!(accepted_claims(&mut pile, collection), 2);
    assert_eq!(
        commit_checks() - before,
        1,
        "the Ed25519 claim's check is never remembered across redecision"
    );
    pile.close().unwrap();
}

#[test]
fn enumeration_preserves_coverage_signature_dependency() {
    use crate::collection::observed_store::ObservedStore;
    use crate::repo::StoreSnapshot;

    let witness = witness();
    let collection = witness.successor.handle();
    let (claim, _, signature) =
        KeyedCommit::sign(&root(), collection, row(7, 3), Inline::new([9; 32])).unwrap();
    let mut pile = Pile::open(&witness.path).unwrap();
    pile.insert_keyed_commit(&claim).unwrap();
    let before = pile.snapshot().unwrap();
    let observed = ObservedStore::new(before.clone());
    let scope = BTreeSet::from([collection]);
    let first = observed.index(&scope).unwrap();
    assert_eq!(first.accepted_keyed_commits_in(collection).count(), 1);
    let narrow = observed.dependencies();
    observed.collections().unwrap();
    let mixed = observed.dependencies();
    assert!(mixed.all_records && !narrow.all_records);
    let listing = ObservedStore::new(before.clone());
    listing.collections().unwrap();

    pile.put::<SigningSignature, _>(signature).unwrap();
    let after = pile.snapshot().unwrap();
    let second = after.index(&scope).unwrap();
    assert_eq!(second.accepted_keyed_commits_in(collection).count(), 2);
    pile.close().unwrap();

    assert!(after
        .changes_for(&before, &listing.dependencies())
        .is_empty());
    assert!(after
        .changes_for(&before, &narrow)
        .contains(StoreChanges::BLOBS));
    assert!(after
        .changes_for(&before, &mixed)
        .contains(StoreChanges::BLOBS));
}
