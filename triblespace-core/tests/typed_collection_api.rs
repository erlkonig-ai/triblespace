mod common;

use common::{Image, ImageFacts, ImageTwo};
use ed25519_dalek::SigningKey;
use futures::executor::block_on;
use std::collections::BTreeSet;

use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::{Blob, IntoBlob};
use triblespace_core::capability::{CapabilityProof, CapabilityResource};
use triblespace_core::collection::{
    write_capability, AdmissionPolicy, CollectionCommit, CollectionDerive, CollectionMerge,
    CollectionPolicy, CollectionRead, CollectionRecord, CollectionSnapshotExt, CollectionStore,
    CollectionStoreExt, MERGE_FAN_IN,
};
use triblespace_core::inline::encodings::hash::Handle;
use triblespace_core::repo::memoryrepo::MemoryRepo;
use triblespace_core::repo::{
    BlobStoreGet, BlobStoreList, BlobStorePut, CapabilityProofRead, CapabilityProofStore,
    SnapshotSource, StoreChanges, StoreSnapshot, WantRead,
};
use triblespace_core::trible::{Fragment, Trible, TribleSet, TRIBLE_LEN};

/// The root commits a view stands for, following each root foundation up
/// the view's descriptor chain through the leaves of every hop. Lattice v2
/// supports are collection-local, so this is the only way a test can still
/// say "this view stands for these commits".
fn stood_for<R, E>(
    view: &triblespace_core::collection::CollectionSnapshot<R, E>,
) -> triblespace_core::collection::Support
where
    R: triblespace_core::repo::StoreRead,
    E: triblespace_core::collection::CollectionEncoding,
{
    use triblespace_core::collection::{descriptor, Collection, SourceLocator};
    let snapshot = view.snapshot();
    let mut chain = vec![view.cover().collection().handle()];
    loop {
        let facts: TribleSet = snapshot.get(*chain.last().unwrap()).unwrap();
        match descriptor::source(&facts).unwrap() {
            Some(source) => chain.push(source),
            None => break,
        }
    }
    let root: Collection<SimpleArchive> =
        Collection::open(snapshot, *chain.last().unwrap()).unwrap();
    let scope: BTreeSet<_> = chain.iter().copied().collect();
    let coverage = snapshot.coverage(&scope).unwrap();
    let top: BTreeSet<[u8; 32]> = view
        .support()
        .unwrap()
        .members()
        .map(|member| member.raw)
        .collect();
    let (foundations, _) = coverage.frontier_support(root.handle());
    root.cover(
        foundations
            .iter_ordered()
            .filter(|raw| {
                let mut images = BTreeSet::from([**raw]);
                for hop in chain.iter().rev().skip(1) {
                    images = images
                        .iter()
                        .flat_map(|image| coverage.leaf_outputs(*hop, SourceLocator::of(*image)))
                        .map(|output| output.raw)
                        .collect();
                }
                images.iter().any(|image| top.contains(image))
            })
            .map(|raw| {
                Handle::<SimpleArchive>::from_hash(triblespace_core::inline::Inline::new(*raw))
            })
            .collect::<Vec<_>>(),
    )
}

fn one_fact(seed: u8) -> TribleSet {
    let mut row = [seed; TRIBLE_LEN];
    row[16..32].fill(seed.wrapping_add(1));
    row[32..].fill(seed.wrapping_add(2));
    let mut facts = TribleSet::new();
    facts.insert(&Trible::force_raw(row).unwrap());
    facts
}

#[test]
fn simplearchive_collection_round_trips_typed_views() {
    let authority = SigningKey::from_bytes(&[41; 32]);
    let policy = CollectionPolicy::new(
        AdmissionPolicy::direct(authority.verifying_key()),
        AdmissionPolicy::direct(authority.verifying_key()),
    );
    let expected = one_fact(7);
    let expected_member = expected.clone().to_blob().get_handle();
    let mut store = MemoryRepo::default();

    let collection = store.collection("typed-api", policy).unwrap();

    let commit = store
        .commit(collection, &authority, Fragment::from(expected.clone()))
        .unwrap();
    assert_eq!(
        Handle::<SimpleArchive>::from_hash(commit.data()),
        expected_member
    );

    let snapshot = store.snapshot().unwrap();
    let cover = collection.admitted(&snapshot).unwrap();
    assert_eq!(cover.collection(), collection);
    assert_eq!(cover.members().collect::<Vec<_>>(), vec![expected_member]);

    let materialized: TribleSet = snapshot.collection(collection).unwrap().view().unwrap();
    assert_eq!(materialized, expected);
}

#[test]
fn a_derived_cover_materializes_as_a_typed_view() {
    let authority = SigningKey::from_bytes(&[42; 32]);
    let expected = one_fact(11);
    let source_blob: Blob<SimpleArchive> = expected.clone().to_blob();
    let raw = Image::image(&source_blob);
    let raw_handle = raw.get_handle();
    let mut store = MemoryRepo::default();

    let source_policy = CollectionPolicy::new(
        AdmissionPolicy::direct(authority.verifying_key()),
        AdmissionPolicy::direct(authority.verifying_key()),
    );
    let target_policy = source_policy.clone();
    let source = store.collection("typed-api-source", source_policy).unwrap();
    let target = store.derive::<Image>(source, (), target_policy).unwrap();

    store
        .commit(source, &authority, Fragment::from(expected.clone()))
        .unwrap();
    let snapshot = store.snapshot().unwrap();
    let source_cover = source.admitted(&snapshot).unwrap();
    let ensured = block_on(store.ensure(target, &authority)).unwrap();
    let collection = ensured.collection(target).unwrap();
    assert_eq!(stood_for(&collection), source_cover);
    let cover = collection.cover();
    assert_eq!(cover.collection(), target);
    assert_eq!(cover.members().collect::<Vec<_>>(), vec![raw_handle]);

    let materialized = collection.view::<ImageFacts>().unwrap();
    assert_eq!(collection.cover().len(), 1);
    assert_eq!(materialized.0, expected);

    // Ensure and maintenance share the same immutable snapshot result shape,
    // and a warm target is a fixed point of both.
    block_on(store.ensure(target, &authority)).unwrap();
    let maintained = block_on(store.maintain(target, &authority)).unwrap();
    let collection = maintained.collection(target).unwrap();
    assert_eq!(stood_for(&collection), source_cover);
    assert_eq!(
        collection.cover().members().collect::<Vec<_>>(),
        vec![raw_handle]
    );

    // Later source growth cannot silently change the support paired with a
    // completed target realization: the observation is immutable.
    store
        .commit(source, &authority, Fragment::from(one_fact(12)))
        .unwrap();
    assert_eq!(stood_for(&collection), source_cover);
    assert_eq!(
        collection.cover().members().collect::<Vec<_>>(),
        vec![raw_handle]
    );
}

#[test]
fn derived_apis_accept_a_derived_source_encoding() {
    let authority = SigningKey::from_bytes(&[43; 32]);
    let expected = one_fact(13);
    let policy = CollectionPolicy::new(
        AdmissionPolicy::direct(authority.verifying_key()),
        AdmissionPolicy::direct(authority.verifying_key()),
    );
    let mut store = MemoryRepo::default();

    let source = store
        .collection("typed-api-exact-source", policy.clone())
        .unwrap();
    let raw = store.derive::<Image>(source, (), policy.clone()).unwrap();
    let accelerated = store.derive::<ImageTwo>(raw, (), policy).unwrap();
    store
        .commit(source, &authority, Fragment::from(expected.clone()))
        .unwrap();

    let snapshot = store.snapshot().unwrap();
    let support = source.admitted(&snapshot).unwrap();
    // The accelerated target stands for what the raw frontier stands on. With
    // no raw member realized that is nothing: neither operation constructs
    // the missing raw input, and neither errors.
    for compact in [false, true] {
        let snapshot = if compact {
            block_on(store.maintain(accelerated, &authority))
        } else {
            block_on(store.ensure(accelerated, &authority))
        }
        .unwrap();
        let observed = snapshot.collection(accelerated).unwrap();
        assert!(observed.support().unwrap().is_empty());
        assert!(observed.cover().is_empty());
        assert!(snapshot.collection(raw).unwrap().cover().is_empty());
        assert!(!snapshot.records().unwrap().any(|record| matches!(
            record.unwrap(),
            CollectionRecord::Derive(derive) if derive.collection() == raw.handle()
        )));
    }
    block_on(store.ensure(raw, &authority)).unwrap();
    let ensured = block_on(store.ensure(accelerated, &authority)).unwrap();
    let observed = ensured.collection(accelerated).unwrap();
    assert_eq!(stood_for(&observed), support);
    assert_eq!(observed.cover().len(), 1);

    let maintained = block_on(store.maintain(accelerated, &authority)).unwrap();
    let materialized = maintained
        .collection(accelerated)
        .unwrap()
        .view::<ImageFacts>()
        .unwrap();
    assert_eq!(materialized.0, expected);
}

#[test]
fn a_source_union_changes_nothing_downstream() {
    let authority = SigningKey::from_bytes(&[61; 32]);
    let policy = CollectionPolicy::new(
        AdmissionPolicy::direct(authority.verifying_key()),
        AdmissionPolicy::direct(authority.verifying_key()),
    );
    // Fifteen disjoint nonempty foundations leave seven singleton supports
    // and one eight-foundation support after each collection's own carry.
    let foundations: Vec<TribleSet> = (211u8..226).map(one_fact).collect();
    assert_eq!(foundations.len(), 2 * MERGE_FAN_IN - 1);
    assert!(foundations.iter().all(|facts| facts.len() == 1));
    let expected = foundations
        .iter()
        .cloned()
        .fold(TribleSet::new(), |union, facts| union + facts);
    assert_eq!(expected.len(), 15, "the foundations must be disjoint");
    // The authority signs the source union below, so it is the store's host.
    let mut store = MemoryRepo::for_host(authority.verifying_key());
    let source = store
        .collection("source-guided-unequal-tiers", policy.clone())
        .unwrap();
    let raw = store.derive::<Image>(source, (), policy.clone()).unwrap();
    let accelerated = store.derive::<ImageTwo>(raw, (), policy).unwrap();
    for facts in foundations {
        store
            .commit(source, &authority, Fragment::from(facts))
            .unwrap();
    }
    block_on(store.ensure(raw, &authority)).unwrap();
    let children = block_on(store.ensure(accelerated, &authority)).unwrap();
    let support = source.admitted(&children).unwrap();
    assert_eq!(support.len(), 15);

    // The two collections carry independently. Their chosen groups need not
    // match: maintenance tiers count covered foundations, not payload bytes.
    let raw_carried = block_on(store.maintain(raw, &authority)).unwrap();
    let carried = block_on(store.maintain(accelerated, &authority)).unwrap();
    let raw_cover = carried.collection(raw).unwrap();
    let carried_target = carried.collection(accelerated).unwrap();
    assert_eq!(stood_for(&raw_cover), support);
    assert_eq!(stood_for(&carried_target), support);
    assert_eq!(raw_cover.view::<ImageFacts>().unwrap().0, expected);
    assert_eq!(carried_target.view::<ImageFacts>().unwrap().0, expected);
    let coverage = carried.coverage();
    for (collection, nodes) in [
        (
            raw.handle(),
            raw_cover
                .cover()
                .members()
                .map(Handle::<Image>::to_hash)
                .collect::<Vec<_>>(),
        ),
        (
            accelerated.handle(),
            carried_target
                .cover()
                .members()
                .map(Handle::<ImageTwo>::to_hash)
                .collect::<Vec<_>>(),
        ),
    ] {
        assert_eq!(nodes.len(), MERGE_FAN_IN);
        let mut support_sizes = nodes
            .iter()
            .map(|node| coverage.of(collection, *node).unwrap().len())
            .collect::<Vec<_>>();
        support_sizes.sort_unstable();
        assert_eq!(support_sizes, [1, 1, 1, 1, 1, 1, 1, 8]);
        let (foundations, missing) = coverage.union_over(collection, nodes);
        assert!(missing.is_empty());
        assert_eq!(foundations.len(), 15);
    }
    let inputs = raw_cover
        .cover()
        .members()
        .map(|handle| carried.get::<Blob<Image>, _>(handle).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(inputs.len(), MERGE_FAN_IN);
    let target_members = carried_target.cover().members().collect::<BTreeSet<_>>();

    // The host can truthfully join these eight current raw nodes even though
    // they span two maintenance tiers. Its full target image is not resident.
    let union = Image::join(&inputs);
    let expected_root = ImageTwo::image(&union).get_handle();
    assert!(!carried_target.cover().contains(expected_root));
    assert!(carried.blob_info(expected_root).unwrap().is_none());
    let mut raw_derives = 0;
    let mut raw_merges = 0;
    let input_records = inputs
        .iter()
        .map(|input| {
            let data = Handle::<Image>::to_hash(input.get_handle());
            let record = carried
                .records()
                .unwrap()
                .map(Result::unwrap)
                .find(|record| match record {
                    CollectionRecord::Derive(derive) => {
                        derive.collection() == raw.handle() && derive.output() == data
                    }
                    CollectionRecord::Merge(merge) => {
                        merge.collection() == raw.handle()
                            && merge.result() == data
                            && merge.public_key().raw == authority.verifying_key().to_bytes()
                    }
                    _ => false,
                })
                .expect("each raw input has its DERIVE or the host's MERGE");
            match record {
                CollectionRecord::Derive(_) => raw_derives += 1,
                CollectionRecord::Merge(_) => raw_merges += 1,
                _ => unreachable!(),
            }
            data
        })
        .collect::<Vec<_>>();
    assert_eq!((raw_derives, raw_merges), (MERGE_FAN_IN - 1, 1));
    let union_handle = store.put(union).unwrap();
    store
        .insert(CollectionRecord::Merge(
            CollectionMerge::sign(
                &authority,
                raw.handle(),
                input_records.iter().copied(),
                Handle::<Image>::to_hash(union_handle),
            )
            .unwrap(),
        ))
        .unwrap();
    let before = store.snapshot().unwrap();
    assert_eq!(before.collection(raw).unwrap().cover().len(), 1);
    assert_eq!(stood_for(&before.collection(raw).unwrap()), support);
    assert!(!before
        .collection(accelerated)
        .unwrap()
        .cover()
        .contains(expected_root));
    assert!(before.blob_info(expected_root).unwrap().is_none());
    // BlobStoreList::blobs_diff permits an over-eager full listing. Compare
    // resident identities here because this test requires exact additions.
    let blobs_before = before
        .blobs()
        .map(|info| info.unwrap().handle)
        .collect::<BTreeSet<_>>();

    let records_before = before
        .records()
        .unwrap()
        .collect::<Result<BTreeSet<_>, _>>()
        .unwrap();
    // The raw foundation union is unchanged and the target has no eight
    // nodes in either tier. Neither operation publishes a record or blob,
    // including the absent image of the raw union. This is not a CPU/read bound.
    for compact in [false, true] {
        let after = if compact {
            block_on(store.maintain(accelerated, &authority))
        } else {
            block_on(store.ensure(accelerated, &authority))
        }
        .unwrap();
        let observed = after.collection(accelerated).unwrap();
        assert_eq!(stood_for(&observed), support);
        assert_eq!(
            observed.cover().members().collect::<BTreeSet<_>>(),
            target_members
        );
        assert!(!observed.cover().contains(expected_root));
        assert!(after.blob_info(expected_root).unwrap().is_none());
        assert_eq!(observed.view::<ImageFacts>().unwrap().0, expected);
        assert_eq!(
            after
                .blobs()
                .map(|info| info.unwrap().handle)
                .collect::<BTreeSet<_>>(),
            blobs_before
        );
        assert_eq!(after.wants().unwrap().count(), 0);
        assert_eq!(
            after
                .records()
                .unwrap()
                .collect::<Result<BTreeSet<_>, _>>()
                .unwrap(),
            records_before
        );
    }
    assert_eq!(children.collection(raw).unwrap().cover().len(), 15);
    assert_eq!(children.collection(accelerated).unwrap().cover().len(), 15);
    assert_eq!(
        raw_carried.collection(raw).unwrap().cover().len(),
        MERGE_FAN_IN
    );
    assert_eq!(raw_carried.collection(accelerated).unwrap().cover().len(), 15);
    assert_eq!(carried.collection(raw).unwrap().cover().len(), MERGE_FAN_IN);
    assert_eq!(
        carried_target.cover().members().collect::<BTreeSet<_>>(),
        target_members
    );
    assert!(children.blob_info(expected_root).unwrap().is_none());
    assert!(carried.blob_info(expected_root).unwrap().is_none());
}

#[test]
fn ordinary_derived_operations_use_only_resident_immediate_source_support() {
    // Exercise ensure and maintain independently, with no pre-existing Rank9
    // realization that could hide a request for unsupported foundation data.
    for compact in [false, true] {
        let authority = SigningKey::from_bytes(&[50; 32]);
        let policy = CollectionPolicy::new(
            AdmissionPolicy::direct(authority.verifying_key()),
            AdmissionPolicy::direct(authority.verifying_key()),
        );
        let first = one_fact(21);
        let second = one_fact(22);
        let third = one_fact(23);
        let third_blob: Blob<SimpleArchive> = third.clone().to_blob();
        let raw_third = Image::image(&third_blob).get_handle();
        let expected_initial: TribleSet = first.iter().chain(second.iter()).copied().collect();
        let expected_final: TribleSet = expected_initial
            .iter()
            .chain(third.iter())
            .copied()
            .collect();
        let mut store = MemoryRepo::default();
        let source = store
            .collection("typed-api-immediate-source", policy.clone())
            .unwrap();
        let raw = store.derive::<Image>(source, (), policy.clone()).unwrap();
        let accelerated = store.derive::<ImageTwo>(raw, (), policy).unwrap();
        for facts in [first, second] {
            store
                .commit(source, &authority, Fragment::from(facts))
                .unwrap();
        }
        let warmed = block_on(store.maintain(raw, &authority)).unwrap();
        let initial_support = source.admitted(&warmed).unwrap();
        assert_eq!(initial_support.len(), 2);
        assert_eq!(stood_for(&warmed.collection(raw).unwrap()), initial_support);

        store
            .commit(source, &authority, Fragment::from(third))
            .unwrap();
        let before = store.snapshot().unwrap();
        let full_support = source.admitted(&before).unwrap();
        assert_eq!(full_support.len(), 3);
        assert_eq!(stood_for(&before.collection(raw).unwrap()), initial_support);
        assert!(!before.contains_blob(raw_third).unwrap());
        let records_before = before
            .records()
            .unwrap()
            .collect::<Result<BTreeSet<_>, _>>()
            .unwrap();

        let after = if compact {
            block_on(store.maintain(accelerated, &authority))
        } else {
            block_on(store.ensure(accelerated, &authority))
        }
        .expect("ordinary Rank9 work must stop at the resident raw-source frontier");
        let observed = after.collection(accelerated).unwrap();
        assert_eq!(stood_for(&observed), initial_support);
        assert_eq!(observed.view::<ImageFacts>().unwrap().0, expected_initial);
        assert_eq!(stood_for(&after.collection(raw).unwrap()), initial_support);
        assert!(!after.contains_blob(raw_third).unwrap());
        assert_eq!(after.wants().unwrap().count(), 0);
        let records_after = after
            .records()
            .unwrap()
            .collect::<Result<BTreeSet<_>, _>>()
            .unwrap();
        assert!(records_before.is_subset(&records_after));
        for record in records_after.difference(&records_before) {
            let collection = match record {
                CollectionRecord::Derive(record) => record.collection(),
                CollectionRecord::Merge(record) => record.collection(),
                CollectionRecord::Commit(_) => panic!("downstream work must not author roots"),
                CollectionRecord::Attach(_) => panic!("nothing here is attached"),
            };
            assert_eq!(
                collection,
                accelerated.handle(),
                "upstream equation published"
            );
        }

        let raw_after = block_on(store.maintain(raw, &authority)).unwrap();
        assert_eq!(stood_for(&raw_after.collection(raw).unwrap()), full_support);
        let caught_up = block_on(store.maintain(accelerated, &authority)).unwrap();
        let observed = caught_up.collection(accelerated).unwrap();
        assert_eq!(stood_for(&observed), full_support);
        assert_eq!(observed.view::<ImageFacts>().unwrap().0, expected_final);
        assert_eq!(stood_for(&warmed.collection(raw).unwrap()), initial_support);
    }
}

#[test]
fn ordinary_derived_operations_ignore_pending_immediate_source_output() {
    let authority = SigningKey::from_bytes(&[51; 32]);
    let policy = CollectionPolicy::new(
        AdmissionPolicy::direct(authority.verifying_key()),
        AdmissionPolicy::direct(authority.verifying_key()),
    );
    let first = one_fact(24);
    let later = one_fact(25);
    let later_blob: Blob<SimpleArchive> = later.clone().to_blob();
    let missing_raw = Image::image(&later_blob).get_handle();
    let mut store = MemoryRepo::default();
    let source = store
        .collection("typed-api-pending-immediate-source", policy.clone())
        .unwrap();
    let raw = store.derive::<Image>(source, (), policy.clone()).unwrap();
    let accelerated = store.derive::<ImageTwo>(raw, (), policy).unwrap();
    store
        .commit(source, &authority, Fragment::from(first.clone()))
        .unwrap();
    let warmed = block_on(store.maintain(raw, &authority)).unwrap();
    let initial_support = source.admitted(&warmed).unwrap();
    let later_commit = store
        .commit(source, &authority, Fragment::from(later))
        .unwrap();
    let pending = CollectionDerive::sign(
        &authority,
        raw.handle(),
        triblespace_core::collection::SourceLocator::of(later_commit.data().raw),
        Handle::<Image>::to_hash(missing_raw),
    );
    store.insert(CollectionRecord::Derive(pending)).unwrap();
    let before = store.snapshot().unwrap();
    assert_eq!(source.admitted(&before).unwrap().len(), 2);
    assert_eq!(stood_for(&before.collection(raw).unwrap()), initial_support);
    assert!(!before.contains_blob(missing_raw).unwrap());
    let records_before = before
        .records()
        .unwrap()
        .collect::<Result<BTreeSet<_>, _>>()
        .unwrap();
    assert!(records_before.contains(&CollectionRecord::Derive(pending)));

    for compact in [false, true] {
        let after = if compact {
            block_on(store.maintain(accelerated, &authority))
        } else {
            block_on(store.ensure(accelerated, &authority))
        }
        .expect("a dangling raw output is not a required Rank9 input");
        let observed = after.collection(accelerated).unwrap();
        assert_eq!(stood_for(&observed), initial_support);
        assert_eq!(observed.view::<ImageFacts>().unwrap().0, first);
        assert_eq!(stood_for(&after.collection(raw).unwrap()), initial_support);
        assert!(!after.contains_blob(missing_raw).unwrap());
        let records_after = after
            .records()
            .unwrap()
            .collect::<Result<BTreeSet<_>, _>>()
            .unwrap();
        assert!(records_before.is_subset(&records_after));
        for record in records_after.difference(&records_before) {
            let collection = match record {
                CollectionRecord::Derive(record) => record.collection(),
                CollectionRecord::Merge(record) => record.collection(),
                CollectionRecord::Commit(_) => panic!("downstream work must not author roots"),
                CollectionRecord::Attach(_) => panic!("nothing here is attached"),
            };
            assert_eq!(
                collection,
                accelerated.handle(),
                "pending source work was repaired"
            );
        }
        assert_eq!(after.wants().unwrap().count(), 0);
    }
}

#[test]
fn ordinary_derived_operations_exclude_unauthorized_immediate_source_equations() {
    let authority = SigningKey::from_bytes(&[52; 32]);
    let unauthorized = SigningKey::from_bytes(&[53; 32]);
    let policy = CollectionPolicy::new(
        AdmissionPolicy::direct(authority.verifying_key()),
        AdmissionPolicy::direct(authority.verifying_key()),
    );
    let admitted = one_fact(26);
    let denied = one_fact(27);
    let denied_blob: Blob<SimpleArchive> = denied.clone().to_blob();
    let denied_raw_blob = Image::image(&denied_blob);
    let denied_raw = denied_raw_blob.get_handle();
    let mut store = MemoryRepo::default();
    let source = store
        .collection("typed-api-unauthorized-immediate-source", policy.clone())
        .unwrap();
    let raw = store.derive::<Image>(source, (), policy.clone()).unwrap();
    let accelerated = store.derive::<ImageTwo>(raw, (), policy).unwrap();
    store
        .commit(source, &authority, Fragment::from(admitted.clone()))
        .unwrap();
    let warmed = block_on(store.maintain(raw, &authority)).unwrap();
    let admitted_support = source.admitted(&warmed).unwrap();

    // Reusable physical work does not confer WRITE on its producer. The
    // immediate source equation must itself have an authorized endorser.
    let denied_commit = store
        .commit(source, &unauthorized, Fragment::from(denied))
        .unwrap();
    store.put::<Image, _>(denied_raw_blob).unwrap();
    store
        .insert(CollectionRecord::Derive(CollectionDerive::sign(
            &unauthorized,
            raw.handle(),
            triblespace_core::collection::SourceLocator::of(denied_commit.data().raw),
            Handle::<Image>::to_hash(denied_raw),
        )))
        .unwrap();
    let before = store.snapshot().unwrap();
    assert!(before.contains_blob(denied_raw).unwrap());
    assert_eq!(source.admitted(&before).unwrap(), admitted_support);
    assert_eq!(
        stood_for(&before.collection(raw).unwrap()),
        admitted_support
    );

    for compact in [false, true] {
        let after = if compact {
            block_on(store.maintain(accelerated, &authority))
        } else {
            block_on(store.ensure(accelerated, &authority))
        }
        .unwrap();
        let observed = after.collection(accelerated).unwrap();
        assert_eq!(stood_for(&observed), admitted_support);
        assert_eq!(observed.view::<ImageFacts>().unwrap().0, admitted);
        assert!(!after.records().unwrap().any(|record| matches!(
            record.unwrap(),
            CollectionRecord::Derive(record)
                if record.collection() == accelerated.handle()
                    && record.input()
                        == triblespace_core::collection::SourceLocator::of(
                            Handle::<Image>::to_hash(denied_raw).raw
                        )
        )));
    }
}

#[test]
fn collection_write_admission_is_frozen_with_proof_evidence() {
    let authority = SigningKey::from_bytes(&[44; 32]);
    let writer = SigningKey::from_bytes(&[45; 32]);
    let policy = CollectionPolicy::new(
        AdmissionPolicy::direct(authority.verifying_key()),
        AdmissionPolicy::direct(authority.verifying_key()),
    );
    let expected = one_fact(14);
    let expected_member = expected.clone().to_blob().get_handle();
    let mut store = MemoryRepo::default();
    let collection = store.collection("typed-api-evidence", policy).unwrap();
    store
        .commit(collection, &writer, Fragment::from(expected))
        .unwrap();
    let before = store.snapshot().unwrap();

    store
        .insert_proof(CapabilityProof::new(
            CapabilityResource::from(collection.handle()),
            &authority,
            write_capability(),
            writer.verifying_key(),
        ))
        .unwrap();

    assert!(before
        .collection(collection)
        .unwrap()
        .support()
        .unwrap()
        .is_empty());

    let valid = store.snapshot().unwrap();
    let frozen = valid.clone();
    let admitted = valid.collection(collection).unwrap();
    assert_eq!(
        admitted.support().unwrap().members().collect::<Vec<_>>(),
        vec![expected_member]
    );
    assert_eq!(
        admitted.cover().members().collect::<Vec<_>>(),
        vec![expected_member]
    );

    let later = store.snapshot().unwrap();
    assert_eq!(
        later.collection(collection).unwrap().support().unwrap(),
        admitted.support().unwrap()
    );
    assert_eq!(
        valid.changes_since(&before),
        StoreChanges::CAPABILITY_PROOFS
    );
    assert_eq!(later.changes_since(&valid), StoreChanges::NONE);
    assert_eq!(
        frozen.collection(collection).unwrap().support().unwrap(),
        admitted.support().unwrap()
    );
    assert_eq!(
        valid.collection(collection).unwrap().support().unwrap(),
        admitted.support().unwrap()
    );
}

#[test]
fn collection_returns_the_maximal_resident_partial_realization() {
    let authority = SigningKey::from_bytes(&[46; 32]);
    let policy = CollectionPolicy::new(
        AdmissionPolicy::direct(authority.verifying_key()),
        AdmissionPolicy::direct(authority.verifying_key()),
    );
    let first = one_fact(15);
    let second = one_fact(16);
    let first_member = first.clone().to_blob().get_handle();
    let second_member = second.clone().to_blob().get_handle();
    let mut store = MemoryRepo::default();
    let source = store
        .collection("typed-api-partial-source", policy.clone())
        .unwrap();
    let target = store.derive::<Image>(source, (), policy).unwrap();

    store
        .commit(source, &authority, Fragment::from(first.clone()))
        .unwrap();
    let snapshot = store.snapshot().unwrap();
    let first_support = source.admitted(&snapshot).unwrap();
    block_on(store.ensure(target, &authority)).unwrap();
    store
        .commit(source, &authority, Fragment::from(second))
        .unwrap();

    let snapshot = store.snapshot().unwrap();
    let admitted_source = source.admitted(&snapshot).unwrap();
    assert_eq!(admitted_source.len(), 2);
    assert!(admitted_source.contains(first_member));
    assert!(admitted_source.contains(second_member));

    let observed = snapshot.collection(target).unwrap();
    assert_eq!(stood_for(&observed), first_support);
    assert_eq!(observed.cover().len(), 1);
    assert_eq!(observed.view::<ImageFacts>().unwrap().0, first);
}

#[test]
fn dangling_commit_is_admitted_before_its_payload_becomes_readable() {
    let authority = SigningKey::from_bytes(&[47; 32]);
    let policy = CollectionPolicy::new(AdmissionPolicy::Open, AdmissionPolicy::Open);
    let payload = one_fact(17).to_blob();
    let payload_handle = payload.get_handle();
    let mut store = MemoryRepo::default();
    let collection = store.collection("typed-api-dangling", policy).unwrap();
    let metadata = store
        .put::<SimpleArchive, _>(TribleSet::new().to_blob())
        .unwrap();
    let commit = CollectionCommit::sign(
        &authority,
        collection.handle(),
        Handle::<SimpleArchive>::to_hash(payload_handle),
        metadata,
    );
    store.insert(CollectionRecord::Commit(commit)).unwrap();

    let before = store.snapshot().unwrap();
    assert_eq!(
        before
            .records()
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap(),
        vec![CollectionRecord::Commit(commit)]
    );
    let admitted = collection.admitted(&before).unwrap();
    assert_eq!(admitted.members().collect::<Vec<_>>(), vec![payload_handle]);
    assert!(before.collection(collection).unwrap().cover().is_empty());

    store.put::<SimpleArchive, _>(payload).unwrap();
    let after = store.snapshot().unwrap();
    assert_eq!(
        collection
            .admitted(&after)
            .unwrap()
            .members()
            .collect::<Vec<_>>(),
        vec![payload_handle]
    );
    assert_eq!(collection.admitted(&after).unwrap(), admitted);
    assert_eq!(after.collection(collection).unwrap().cover().len(), 1);
    assert!(before.collection(collection).unwrap().cover().is_empty());
}

#[test]
fn proof_with_resident_definition_activates_commit_without_recursive_blob_closure() {
    let root = SigningKey::from_bytes(&[48; 32]);
    let writer = SigningKey::from_bytes(&[49; 32]);
    let policy = CollectionPolicy::new(
        AdmissionPolicy::Open,
        AdmissionPolicy::direct(root.verifying_key()),
    );
    let expected = one_fact(18);
    let expected_member = expected.clone().to_blob().get_handle();
    let mut store = MemoryRepo::default();
    let collection = store
        .collection("typed-api-dangling-proof", policy)
        .unwrap();
    store
        .commit(collection, &writer, Fragment::from(expected))
        .unwrap();

    let before = store.snapshot().unwrap();
    assert!(collection.admitted(&before).unwrap().is_empty());

    let proof = CapabilityProof::new(
        CapabilityResource::from(collection.handle()),
        &root,
        write_capability(),
        writer.verifying_key(),
    );
    store.insert_proof(proof.clone()).unwrap();

    let after = store.snapshot().unwrap();
    assert_eq!(
        after
            .proofs()
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap(),
        vec![proof]
    );
    assert_eq!(
        collection
            .admitted(&after)
            .unwrap()
            .members()
            .collect::<Vec<_>>(),
        vec![expected_member]
    );
    assert!(collection.admitted(&before).unwrap().is_empty());
}
