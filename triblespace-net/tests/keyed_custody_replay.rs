//! The custody snapshot (`RepairingSnapshot`, what `Covered<Repairing<_>>`
//! folds) offers the same keyed replay evidence as the snapshot of the store
//! it wraps. `RecordDelta`'s two keyed methods have defaults that return
//! nothing, so a wrapper that does not forward them hides every keyed claim
//! from coverage without any error: this checks the forwarding directly, for
//! a first observation and for one fed by difference.

use std::path::Path;

use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::capability::capability_action;
use triblespace_core::capability::keyed::KeyedCapabilityProof;
use triblespace_core::collection::covered::RecordDelta;
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::{
    ACTION_WRITE, CollectionHandle, CollectionStoreExt, KeyedFoundation, descriptor,
    write_capability,
};
use triblespace_core::metadata;
use triblespace_core::prelude::entity;
use triblespace_core::repo::pile::PileFile;
use triblespace_core::repo::{BlobStorePut, SnapshotSource};
use triblespace_core::signing::{Signer, SigningSignature};
use triblespace_net::peer::Repairing;

#[test]
fn repairing_snapshots_offer_the_backing_store_keyed_replay() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keyed-replay.pile");
    std::fs::File::create(&path).unwrap();
    let root = Signer::ml_dsa_44_from_seed(&[21; 32]).unwrap();
    let author = Signer::ml_dsa_44_from_seed(&[22; 32]).unwrap();

    // A collection whose WRITE quorum is `root`, with no keyed record yet.
    let mut pile = PileFile::open(Path::new(&path)).unwrap();
    let binding = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [root.public_key()],
        1,
    )
    .unwrap();
    let collection =
        pile.register_collection::<SimpleArchive>(
            descriptor::named_with_policies::<SimpleArchive>("keyed replay", binding),
        )
        .unwrap();
    let handle: CollectionHandle = collection.handle();

    let mut store = Repairing::new(pile);
    let before = store.snapshot().unwrap();
    let before_plain = store.snapshot().unwrap().into_inner();
    assert!(before_plain.keyed_replay_collections(None).is_empty());

    // The writer's claim and its WRITE proof, appended to the backing pile.
    let mut pile = store.into_inner();
    let claim = pile
        .commit_keyed(
            collection,
            &author,
            entity! { metadata::name: "keyed replay payload" },
        )
        .unwrap();
    let (proof, signature) = KeyedCapabilityProof::new(
        handle.into(),
        &root,
        write_capability(),
        author.public_key().get_handle(),
    )
    .unwrap();
    pile.put::<SigningSignature, _>(signature).unwrap();
    pile.insert_keyed_proof(&proof).unwrap();

    let mut store = Repairing::new(pile);
    let after = store.snapshot().unwrap();
    let after_plain = store.snapshot().unwrap().into_inner();

    // The backing store offers the claim: the comparison below is not
    // between two empty answers.
    let plain_all = after_plain.keyed_replay_collections(None);
    let plain_since = after_plain.keyed_replay_collections(Some(&before_plain));
    let plain_evidence = after_plain.keyed_replay_evidence(handle).unwrap();
    assert_eq!(plain_all, vec![handle]);
    assert_eq!(plain_since, vec![handle]);
    assert_eq!(
        plain_evidence,
        (
            vec![KeyedFoundation::Commit(claim)],
            vec![proof],
            vec![],
            vec![]
        )
    );

    assert_eq!(
        after.keyed_replay_collections(None),
        plain_all,
        "first observation"
    );
    assert_eq!(
        after.keyed_replay_collections(Some(&before)),
        plain_since,
        "observation fed by difference"
    );
    assert_eq!(
        after.keyed_replay_evidence(handle).unwrap(),
        plain_evidence,
        "scoped evidence"
    );
    assert_eq!(
        before.keyed_replay_evidence(handle).unwrap(),
        before_plain.keyed_replay_evidence(handle).unwrap(),
        "an earlier observation keeps its own (empty) evidence"
    );
}
