//! Keyed ATTACH through the store Faculties opens: a [`Leech`] over a pile
//! opened as a typed key handle. The keyed maintenance call must reach the
//! pile underneath, so the leech's own snapshot then reads the known document
//! through the new attachment, and a reopen as the same handle agrees.
//!
//! Scratch pile and seeded throwaway keys in a temporary directory only.

use std::collections::BTreeSet;
use std::path::Path;

use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::encodings::succinctarchive::{
    OrderedUniverse, SuccinctArchiveBlob, UnionArchive,
};
use triblespace_core::capability::capability_action;
use triblespace_core::collection::successor::quorum_binding;
use triblespace_core::collection::succinctarchive_union::simple_to_succinct;
use triblespace_core::collection::{
    ACTION_WRITE, Collection, CollectionSnapshotExt, CollectionStoreExt, descriptor,
};
use triblespace_core::id::Id;
use triblespace_core::inline::Inline;
use triblespace_core::inline::encodings::hash::Handle;
use triblespace_core::metadata;
use triblespace_core::prelude::blobencodings::UTF8String;
use triblespace_core::prelude::{entity, find, pattern, ufoid};
use triblespace_core::repo::pile::{Pile, PileFile, PileSnapshot};
use triblespace_core::repo::{SnapshotSource, StorageClose};
use triblespace_core::signing::{Signer, SigningPublicKey};
use triblespace_net::peer::Leech;

type NameFact = (Id, Inline<Handle<UTF8String>>);

fn host() -> Signer {
    Signer::ml_dsa_44_from_seed(&[122; 32]).unwrap()
}

fn host_handle() -> Inline<Handle<SigningPublicKey>> {
    host().public_key().get_handle()
}

/// A keyed successor with one document committed by its root, and an
/// attached Succinct collection nobody has maintained yet.
fn witness(path: &Path) -> (Collection<SuccinctArchiveBlob>, NameFact) {
    std::fs::File::create(path).unwrap();
    let root = Signer::ml_dsa_44_from_seed(&[121; 32]).unwrap();
    let mut pile = PileFile::open(path).unwrap();
    let binding = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [root.public_key()],
        1,
    )
    .unwrap();
    let successor =
        pile.register_collection::<SimpleArchive>(
            descriptor::named_with_policies::<SimpleArchive>("leech keyed attach", binding),
        )
        .unwrap();
    let attached = pile.attach(successor, simple_to_succinct()).unwrap();
    let doc = ufoid();
    let fragment = entity! { &doc @ metadata::name: "leech keyed attach document" };
    let name = find!(
        (e: Id, name: Inline<Handle<UTF8String>>),
        pattern!(fragment.facts(), [{ ?e @ metadata::name: ?name }])
    )
    .next()
    .unwrap();
    pile.commit_keyed(successor, &root, fragment).unwrap();
    pile.close().unwrap();
    (attached, name)
}

/// The name facts read through the attached cover, and the size of the
/// residual, as a reader of `snapshot` sees them.
fn through_cover(
    snapshot: &PileSnapshot,
    attached: Collection<SuccinctArchiveBlob>,
) -> (BTreeSet<NameFact>, usize) {
    let observed = snapshot.attached(attached).unwrap();
    let view: UnionArchive<OrderedUniverse> = observed.view().unwrap();
    let names = find!(
        (e: Id, name: Inline<Handle<UTF8String>>),
        pattern!(&view, [{ ?e @ metadata::name: ?name }])
    )
    .collect();
    (names, observed.residual().len())
}

#[test]
fn a_leech_forwards_keyed_attach_to_its_pile() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("leech-keyed-attach.pile");
    let (attached, name) = witness(&path);

    let pile = Pile::open_as_keyed(&path, host_handle()).unwrap();
    let mut leech = Leech::local(pile);
    let before = leech.snapshot().unwrap();
    assert_eq!(
        through_cover(&*before, attached),
        (BTreeSet::new(), 1),
        "nothing is attached before maintenance"
    );
    drop(before);
    let signer = host();
    futures::executor::block_on(leech.ensure_attached_keyed(attached, &signer)).unwrap();
    let after = leech.snapshot().unwrap();
    assert_eq!(
        through_cover(&*after, attached),
        (BTreeSet::from([name]), 0),
        "the leech's own snapshot reads the document through the new attachment"
    );
    drop(after);
    leech.close().unwrap();

    let mut reopened = Pile::open_as_keyed(&path, host_handle()).unwrap();
    let snapshot = reopened.snapshot().unwrap();
    assert_eq!(
        through_cover(&snapshot, attached),
        (BTreeSet::from([name]), 0)
    );
    let records = snapshot.inner().keyed_attaches(attached.handle()).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].public_key(), host_handle());
    drop(snapshot);
    reopened.close().unwrap();
}
