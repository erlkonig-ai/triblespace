//! A carried coverage memo across a change of record origin: one `Covered`
//! whose source first observes one pile and then another whose keyed records
//! no longer include a resource the first had settled. The store cannot state
//! that delta exactly, so every keyed decision the memo carried is made again:
//! the carried read answers as a fresh fold of the new source does, and a
//! snapshot taken before the change keeps its own answer. Scratch piles and
//! seeded throwaway keys only.

use super::*;
use crate::collection::covered::Covered;
use crate::repo::pile::PileFile;

/// A source that observes one pile file, then another: two observations
/// with different record origins, as a reopened or replaced file gives.
struct Switching {
    files: Vec<PileFile>,
    current: usize,
}

impl SnapshotSource for Switching {
    type Snapshot = <PileFile as SnapshotSource>::Snapshot;
    type SnapshotError = <PileFile as SnapshotSource>::SnapshotError;

    fn snapshot(&mut self) -> Result<Self::Snapshot, Self::SnapshotError> {
        self.files[self.current].snapshot()
    }
}

fn switching(first: &Path, second: &Path) -> Switching {
    Switching {
        files: vec![
            PileFile::open(first).unwrap(),
            PileFile::open(second).unwrap(),
        ],
        current: 0,
    }
}

fn close(source: Switching) {
    for file in source.files {
        file.close().unwrap();
    }
}

fn accepted(snapshot: &crate::repo::pile::PileSnapshot, collection: CollectionHandle) -> usize {
    snapshot
        .index(&BTreeSet::from([collection]))
        .unwrap()
        .accepted_keyed_commits_in(collection)
        .count()
}

/// The witness attached by host A, and a replacement path holding the same
/// pile before host A attached anything.
fn attach_scenario() -> (Witness, PathBuf) {
    let witness = witness();
    let a = host_a();
    // The replacement: the same pile before host A attached anything, so the
    // attached collection has no keyed frames there at all. It holds the
    // attachment image, so only the missing ATTACH can leave the node
    // residual there, not a missing blob.
    let bare = witness._dir.path().join("before-attach.pile");
    std::fs::copy(&witness.path, &bare).unwrap();
    let mut replacement = Pile::open(&bare).unwrap();
    replacement
        .put::<SuccinctArchiveBlob, _>(image(&witness.path, witness.node))
        .unwrap();
    replacement.close().unwrap();
    let mut pile = Pile::open_as_keyed(&witness.path, handle(&a)).unwrap();
    block_on(pile.ensure_attached_keyed(witness.attached, &a)).unwrap();
    pile.close().unwrap();
    (witness, bare)
}

#[test]
fn a_carried_read_drops_a_keyed_attachment_the_new_origin_does_not_hold() {
    let (witness, bare) = attach_scenario();
    let a = host_a();
    let mut carried = Covered::with_keyed_host(switching(&witness.path, &bare), handle(&a));
    let older = carried.snapshot().unwrap();
    let first = read_snapshot(&older, witness.attached);
    assert_eq!(
        first.through_cover,
        BTreeSet::from([witness.fact]),
        "control: host A reads the document through its attachment"
    );

    carried.current = 1;
    let newer = carried.snapshot().unwrap();
    let after = read_snapshot(&newer, witness.attached);

    let mut fresh = Pile::open_as_keyed(&bare, handle(&a)).unwrap();
    let fold = read(&mut fresh, witness.attached);
    fresh.close().unwrap();
    assert_unattached(&fold, &witness, "a fresh fold of the new origin");
    assert_unattached(&after, &witness, "the carried read of the new origin");
    let attached = witness.attached.handle();
    assert!(
        newer
            .index(&BTreeSet::from([attached]))
            .unwrap()
            .published()
            .attachments(attached, witness.node)
            .is_empty(),
        "the carried index publishes no row the new origin lacks"
    );

    // The older observation keeps the answer it was taken with.
    let again = read_snapshot(&older, witness.attached);
    assert_eq!(again.cover, first.cover);
    assert_eq!(again.through_cover, BTreeSet::from([witness.fact]));
    drop((older, newer));
    close(carried.into_inner());
}

/// A witness whose successor gained the root's claim, and a replacement path
/// holding the same pile before it.
fn claim_scenario() -> (Witness, PathBuf) {
    let (witness, _) = witness_with(Descriptor::Resident, false);
    // The replacement keeps the pile without the root's claim; the original
    // gains it, so the successor has no keyed frames in the replacement.
    let bare = witness._dir.path().join("before-claim.pile");
    std::fs::copy(&witness.path, &bare).unwrap();
    let mut pile = Pile::open(&witness.path).unwrap();
    pile.commit_keyed(
        witness.successor,
        &root(),
        entity! { metadata::name: "a claim the replacement lacks" },
    )
    .unwrap();
    pile.close().unwrap();
    (witness, bare)
}

#[test]
fn a_carried_read_drops_a_keyed_claim_the_new_origin_does_not_hold() {
    let (witness, bare) = claim_scenario();
    let collection = witness.successor.handle();
    let mut carried = Covered::new(switching(&witness.path, &bare));
    let older = carried.snapshot().unwrap();
    assert_eq!(accepted(&older, collection), 1, "control: the root's claim");

    carried.current = 1;
    let newer = carried.snapshot().unwrap();
    let mut fresh = Pile::open(&bare).unwrap();
    let fold = accepted(&fresh.snapshot().unwrap(), collection);
    fresh.close().unwrap();
    assert_eq!(fold, 0, "a fresh fold of the new origin accepts nothing");
    assert_eq!(
        accepted(&newer, collection),
        fold,
        "the carried read answers as the fresh fold"
    );
    assert_eq!(
        accepted(&older, collection),
        1,
        "the older observation keeps its answer"
    );
    drop((older, newer));
    close(carried.into_inner());
}

// The eager form: `coverage_index` is the first read of the replacement
// snapshot, so no scoped read settles anything in its memo first.

#[test]
fn a_carried_eager_index_drops_a_keyed_attachment_the_new_origin_does_not_hold() {
    let (witness, bare) = attach_scenario();
    let a = host_a();
    let attached = witness.attached.handle();
    let mut carried = Covered::with_keyed_host(switching(&witness.path, &bare), handle(&a));
    let older = carried.snapshot().unwrap();
    let first = read_snapshot(&older, witness.attached);
    assert_eq!(first.through_cover, BTreeSet::from([witness.fact]));

    carried.current = 1;
    let newer = carried.snapshot().unwrap();
    let eager = newer.coverage_index();

    let mut fresh = Pile::open_as_keyed(&bare, handle(&a)).unwrap();
    let fold = fresh.snapshot().unwrap().coverage_index();
    fresh.close().unwrap();
    assert!(
        fold.published()
            .attachments(attached, witness.node)
            .is_empty(),
        "a fresh eager fold of the new origin publishes no attachment"
    );
    assert_eq!(
        eager.published().attachments(attached, witness.node),
        fold.published().attachments(attached, witness.node),
        "the carried eager index answers as the fresh eager fold"
    );
    assert_eq!(eager.published(), fold.published());

    let control = older.coverage_index();
    assert_eq!(
        control
            .published()
            .attachments(attached, witness.node)
            .len(),
        1,
        "the older observation keeps its attachment"
    );
    drop((older, newer));
    close(carried.into_inner());
}

#[test]
fn a_carried_eager_index_drops_a_keyed_claim_the_new_origin_does_not_hold() {
    let (witness, bare) = claim_scenario();
    let collection = witness.successor.handle();
    let mut carried = Covered::new(switching(&witness.path, &bare));
    let older = carried.snapshot().unwrap();
    assert_eq!(accepted(&older, collection), 1, "control: the root's claim");

    carried.current = 1;
    let newer = carried.snapshot().unwrap();
    let eager = newer.coverage_index();

    let mut fresh = Pile::open(&bare).unwrap();
    let fold = fresh.snapshot().unwrap().coverage_index();
    fresh.close().unwrap();
    assert_eq!(fold.accepted_keyed_commits_in(collection).count(), 0);
    assert_eq!(
        eager.accepted_keyed_commits_in(collection).count(),
        0,
        "the carried eager index answers as the fresh eager fold"
    );
    assert_eq!(eager.published(), fold.published());
    assert_eq!(
        older
            .coverage_index()
            .accepted_keyed_commits_in(collection)
            .count(),
        1,
        "the older observation keeps its answer"
    );
    drop((older, newer));
    close(carried.into_inner());
}

#[test]
fn a_carried_eager_index_drops_a_claim_unsettled_by_an_unread_snapshot() {
    let (witness, bare) = claim_scenario();
    let collection = witness.successor.handle();
    let mut carried = Covered::new(switching(&witness.path, &bare));
    let older = carried.snapshot().unwrap();
    assert_eq!(accepted(&older, collection), 1, "control: the root's claim");

    // A new keyed frame for the same resource, observed by a snapshot nobody
    // reads: the exact path un-settles the resource and leaves its accepted
    // claim in the memo for a later read to redecide.
    let mut writer = Pile::open(&witness.path).unwrap();
    writer
        .commit_keyed(
            witness.successor,
            &root(),
            entity! { metadata::name: "a second claim" },
        )
        .unwrap();
    writer.close().unwrap();
    let unread = carried.snapshot().unwrap();

    carried.current = 1;
    let newer = carried.snapshot().unwrap();
    let eager = newer.coverage_index();

    let mut fresh = Pile::open(&bare).unwrap();
    let fold = fresh.snapshot().unwrap().coverage_index();
    fresh.close().unwrap();
    assert_eq!(fold.accepted_keyed_commits_in(collection).count(), 0);
    assert_eq!(
        eager.accepted_keyed_commits_in(collection).count(),
        0,
        "the carried eager index answers as the fresh eager fold"
    );
    assert_eq!(eager.published(), fold.published());
    assert_eq!(
        accepted(&unread, collection),
        2,
        "the unread snapshot keeps its own answer"
    );
    assert_eq!(
        accepted(&older, collection),
        1,
        "the older observation keeps its answer"
    );
    drop((older, unread, newer));
    close(carried.into_inner());
}

#[test]
fn a_carried_eager_index_drops_a_claim_after_two_origin_changes() {
    let (witness, bare) = claim_scenario();
    let collection = witness.successor.handle();
    // A separately opened copy holding the same claim: a change of origin
    // after which the resource still has its keyed records.
    let copy = witness._dir.path().join("copy-with-claim.pile");
    std::fs::copy(&witness.path, &copy).unwrap();
    let mut carried = Covered::new(Switching {
        files: vec![
            PileFile::open(&witness.path).unwrap(),
            PileFile::open(&copy).unwrap(),
            PileFile::open(&bare).unwrap(),
        ],
        current: 0,
    });
    let older = carried.snapshot().unwrap();
    assert_eq!(accepted(&older, collection), 1, "control: the root's claim");

    // The copy, observed by a snapshot nobody reads first.
    carried.current = 1;
    let copied = carried.snapshot().unwrap();

    // Then the pile without the claim, read eagerly first.
    carried.current = 2;
    let newer = carried.snapshot().unwrap();
    let eager = newer.coverage_index();

    let mut fresh = Pile::open(&bare).unwrap();
    let fold = fresh.snapshot().unwrap().coverage_index();
    fresh.close().unwrap();
    assert_eq!(fold.accepted_keyed_commits_in(collection).count(), 0);
    assert_eq!(
        eager.accepted_keyed_commits_in(collection).count(),
        0,
        "the carried eager index answers as the fresh eager fold"
    );
    assert_eq!(eager.published(), fold.published());
    assert_eq!(
        accepted(&copied, collection),
        1,
        "the copy's observation keeps its own answer"
    );
    assert_eq!(
        accepted(&older, collection),
        1,
        "the older observation keeps its answer"
    );
    drop((older, copied, newer));
    close(carried.into_inner());
}

#[test]
fn keyed_derive_carry_tracks_the_locator_even_when_the_output_and_owner_stay() {
    use crate::collection::{test_support::TestImage, KeyedDerive, SourceLocator};
    let dir = tempfile::tempdir().unwrap();
    let [bare, first, second] = ["bare", "first", "second"].map(|s| dir.path().join(s));
    std::fs::File::create(&bare).unwrap();
    let mut pile = Pile::open(&bare).unwrap();
    let source = pile
        .collection(
            "source",
            crate::collection::private_policy(SigningKey::from_bytes(&[9; 32]).verifying_key()),
        )
        .unwrap();
    let binding = quorum_binding(
        entity! { capability_action: ACTION_WRITE },
        [root().public_key()],
        1,
    )
    .unwrap();
    let target = pile
        .derive::<TestImage>(source, (), binding)
        .unwrap()
        .handle();
    pile.close().unwrap();
    let [a, b] = [1, 2].map(|i| SourceLocator::of([i; 32]));
    let output = Inline::new([42; 32]);
    for (path, locator) in [(&first, a), (&second, b)] {
        std::fs::copy(&bare, path).unwrap();
        let mut pile = Pile::open(path).unwrap();
        let (claim, key, signature) = KeyedDerive::sign(&root(), target, locator, output).unwrap();
        pile.put::<SigningPublicKey, _>(key).unwrap();
        pile.insert_keyed_derive(&claim).unwrap();
        let waiting = pile.snapshot().unwrap();
        assert_eq!(
            waiting.coverage_index().awaited_keyed_blobs_in(target),
            BTreeSet::from([claim.signature().transmute()])
        );
        pile.put::<SigningSignature, _>(signature).unwrap();
        let admitted = pile.snapshot().unwrap();
        assert!(admitted
            .coverage_index()
            .published()
            .has_leaf(target, locator));
        assert!(!waiting
            .coverage_index()
            .published()
            .has_leaf(target, locator));
        drop((waiting, admitted));
        pile.close().unwrap();
    }
    for (replacement, expect_b) in [(&second, true), (&bare, false)] {
        let mut carried = Covered::new(switching(&first, replacement));
        let older = carried.snapshot().unwrap();
        assert!(older.coverage_index().published().has_leaf(target, a));
        assert!(older.keyed_commits(target).unwrap().is_empty());
        assert!(older.keyed_commit_collections().is_empty());
        assert!(older.named_collections().contains(&target));
        carried.current = 1;
        let newer = carried.snapshot().unwrap();
        let index = newer.coverage_index();
        let mut fresh = Pile::open(replacement).unwrap();
        assert_eq!(
            index.published(),
            fresh.snapshot().unwrap().coverage_index().published()
        );
        fresh.close().unwrap();
        assert!(!index.published().has_leaf(target, a));
        assert_eq!(index.published().has_leaf(target, b), expect_b);
        assert_eq!(
            index
                .published()
                .owned_by_key(target, output, handle(&root())),
            expect_b
        );
        assert_eq!(index.accepted_keyed_commits_in(target).count(), 0);
        assert!(older.coverage_index().published().has_leaf(target, a));
        drop((older, newer));
        close(carried.into_inner());
    }
}
