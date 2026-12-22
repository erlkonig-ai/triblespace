use super::*;

use crate::capability::keyed::Principal;
use crate::capability::policy::{admission_invoke_threshold, capability_handle, resource_policy};
use crate::capability::{CapabilityHandle, QuorumOutcome};
use crate::collection::descriptor;
use crate::collection::selection::{
    declines_maintenance, maintenance_selection, sync_selection, Selection,
};
use crate::collection::successor::{
    admission_key_root, decide_authenticated_peer, ml_dsa_44_quorum_roots, KIND_ML_DSA_44_QUORUM,
};
use crate::collection::{
    read_capability, write_capability, CollectionStoreExt, ACTION_READ, ACTION_WRITE,
};
use crate::id::ExclusiveId;
use crate::inline::Inline;
use crate::repo::pile::Pile;
use crate::repo::BlobStorePut;
use crate::signing::Signer;
use std::path::Path;

/// Throwaway ML-DSA-44 keys from fixed seeds; never a live key.
fn pq(seed: u8) -> Signer {
    Signer::ml_dsa_44_from_seed(&[seed; 32]).unwrap()
}

fn handle(byte: u8) -> CollectionHandle {
    Inline::new([byte; 32])
}

fn fresh_pile(dir: &Path, name: &str) -> (std::path::PathBuf, Pile) {
    let path = dir.join(name);
    std::fs::File::create(&path).unwrap();
    let pile = Pile::open(&path).unwrap();
    (path, pile)
}

fn register(pile: &mut Pile, key: &Signer) -> Collection<SimpleArchive> {
    pile.register_collection::<SimpleArchive>(keyed_config_descriptor(&key.public_key()).unwrap())
        .unwrap()
}

/// The keyed configuration as a cold reader derives and reads it.
fn read_back(pile: &mut Pile, key: &Signer) -> TribleSet {
    let config = keyed_config_handle(&key.public_key()).unwrap();
    keyed_config_facts(&pile.snapshot().unwrap(), config).unwrap()
}

/// The handle every host derives for one key, and the two definitions it
/// binds.
///
/// The name, both bindings and both definitions enter it, so a change to any
/// of them points every node at an empty keyed configuration. Never repin to
/// make this pass: a new value means a migration forward first.
#[test]
fn keyed_config_handle_is_pinned() {
    let key = pq(0x2A);
    let computed = [
        hex::encode_upper(read_capability().raw),
        hex::encode_upper(write_capability().raw),
        hex::encode_upper(keyed_config_handle(&key.public_key()).unwrap().raw),
    ];
    assert_eq!(
        computed,
        [
            "3AA3986E1221A1397AC6C9EE444F8F7351BB2DC987337EC6D62211D6EA916EBF",
            "358D2C2BFB3AA65028C0D2FF8D45C6646E6BB90CC4C57704DAF2B00A1AB71285",
            "32F5A7E22E587B462A59372D63FF7A621878C997225D6771789A66379B6D70ED",
        ],
        "[READ definition, WRITE definition, keyed config handle]: a moved value points every \
         node at an empty keyed configuration"
    );
}

/// A reader that derives the handle finds what a writer registered; one
/// node's configuration is not another's; and no Ed25519 key can root one.
#[test]
fn keyed_config_handle_is_the_registered_collection() {
    let dir = tempfile::tempdir().unwrap();
    let (_, mut pile) = fresh_pile(dir.path(), "registered.pile");
    let key = pq(1);
    assert_eq!(
        register(&mut pile, &key).handle(),
        keyed_config_handle(&key.public_key()).unwrap()
    );
    assert_ne!(
        keyed_config_handle(&pq(1).public_key()).unwrap(),
        keyed_config_handle(&pq(2).public_key()).unwrap(),
        "one node's configuration must not be another's"
    );
    let ed = Signer::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[1; 32]));
    assert!(matches!(
        keyed_config_handle(&ed.public_key()),
        Err(BindingError::InvalidRoot(_))
    ));
}

/// The descriptor binds exactly READ and WRITE, each to exactly the node's
/// own key at threshold 1, and nothing else.
#[test]
fn keyed_config_grants_exactly_read_and_write_to_its_own_key() {
    let key = pq(1);
    let own: Principal = key.public_key().get_handle();
    let facts = keyed_config_descriptor(&key.public_key())
        .unwrap()
        .facts()
        .clone();
    let resource = descriptor::sole_descriptor_entity(&facts).unwrap();
    assert_eq!(ml_dsa_44_quorum_roots(&facts), BTreeSet::from([own]));

    let every_binding: BTreeSet<Id> = find!(
        binding: Id,
        pattern!(&facts, [{ resource @ resource_policy: ?binding }])
    )
    .collect();
    let bindings: BTreeSet<(CapabilityHandle, u32, BTreeSet<Principal>)> = find!(
        (binding: Id, definition: CapabilityHandle, threshold: u32),
        pattern!(&facts, [
            { resource @ resource_policy: ?binding },
            { ?binding @ metadata::tag: KIND_ML_DSA_44_QUORUM,
                capability_handle: ?definition, admission_invoke_threshold: ?threshold },
        ])
    )
    .map(|(binding, definition, threshold)| {
        let roots = find!(
            root: Principal,
            pattern!(&facts, [{ binding @ admission_key_root: ?root }])
        )
        .collect();
        (definition, threshold, roots)
    })
    .collect();
    assert_eq!(every_binding.len(), 2, "only the READ and WRITE bindings");
    assert_eq!(
        bindings,
        BTreeSet::from([
            (read_capability(), 1, BTreeSet::from([own])),
            (write_capability(), 1, BTreeSet::from([own])),
        ])
    );
}

/// A node that was never configured reads an empty configuration, both
/// when the descriptor is absent and when it is registered but unwritten.
#[test]
fn a_fresh_keyed_config_reads_as_empty() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut pile) = fresh_pile(dir.path(), "fresh.pile");
    let key = pq(1);
    let facts = read_back(&mut pile, &key);
    assert!(facts.is_empty());
    assert_eq!(sync_selection(&facts, handle(1)), Selection::Unset);

    register(&mut pile, &key);
    pile.close().unwrap();
    let mut pile = Pile::open(&path).unwrap();
    let facts = read_back(&mut pile, &key);
    assert!(
        facts.is_empty(),
        "a registered, unwritten configuration is empty"
    );
    assert_eq!(sync_selection(&facts, handle(1)), Selection::Unset);
    assert!(keyed_sync_addresses(&facts, key.public_key().get_handle()).is_empty());
}

/// Selections and addresses written with the keyed writers read back the
/// same from a reopened pile, under the key-derived handle alone.
#[test]
fn keyed_selections_and_addresses_survive_a_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut pile) = fresh_pile(dir.path(), "written.pile");
    let key = pq(1);
    let endpoint: Principal = key.public_key().get_handle();
    let address = |text: &str| text.parse::<SocketAddr>().unwrap();
    let config = register(&mut pile, &key);

    write_keyed_sync_selection(&mut pile, config, &key, handle(1), true).unwrap();
    write_keyed_sync_selection(&mut pile, config, &key, handle(2), true).unwrap();
    write_keyed_sync_selection(&mut pile, config, &key, handle(1), false).unwrap();
    write_keyed_sync_addresses(
        &mut pile,
        config,
        &key,
        endpoint,
        [address("127.0.0.1:7001")],
    )
    .unwrap();
    let latest = [address("127.0.0.1:7002"), address("[::1]:7002")];
    write_keyed_sync_addresses(&mut pile, config, &key, endpoint, latest).unwrap();
    pile.close().unwrap();

    let mut pile = Pile::open(&path).unwrap();
    let facts = read_back(&mut pile, &key);
    assert_eq!(sync_selection(&facts, handle(1)), Selection::Unselected);
    assert_eq!(sync_selection(&facts, handle(2)), Selection::Selected);
    assert_eq!(sync_selection(&facts, handle(3)), Selection::Unset);
    assert_eq!(
        keyed_sync_addresses(&facts, endpoint),
        BTreeSet::from(latest)
    );
    assert!(
        keyed_sync_addresses(&facts, pq(2).public_key().get_handle()).is_empty(),
        "one endpoint's register is not another's"
    );
    assert_eq!(
        read_back(&mut pile, &pq(2)),
        TribleSet::new(),
        "another node's configuration is not this one's"
    );
}

/// Two heads that disagree read as a conflict after a reopen, with both
/// heads named, and a write to another register does not settle it.
#[test]
fn a_conflicted_keyed_selection_is_surfaced() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut pile) = fresh_pile(dir.path(), "conflicted.pile");
    let key = pq(1);
    let config = register(&mut pile, &key);
    let mut heads = BTreeSet::new();
    for selected in [true, false] {
        let id = genid();
        heads.insert(id.id);
        let state = entity! { ExclusiveId::force_ref(&id.id) @
            sync_collection: handle(1),
            sync_selected: selected,
        };
        pile.commit_keyed(config, &key, state).unwrap();
    }
    write_keyed_sync_selection(&mut pile, config, &key, handle(2), true).unwrap();
    pile.close().unwrap();

    let mut pile = Pile::open(&path).unwrap();
    let facts = read_back(&mut pile, &key);
    assert_eq!(
        sync_selection(&facts, handle(1)),
        Selection::Conflicted(heads)
    );
    assert_eq!(sync_selection(&facts, handle(2)), Selection::Selected);
}

/// The configuration is private on both actions. Its own key meets READ and
/// WRITE on the reopened descriptor; a second key meets neither, on this
/// node and on another node's pile holding the same descriptor. A state that
/// second key signs into the configuration is not read.
#[test]
fn keyed_config_read_and_write_refuse_another_key() {
    let dir = tempfile::tempdir().unwrap();
    let own = pq(1);
    let other = pq(2);
    let (own_handle, other_handle) = (
        own.public_key().get_handle(),
        other.public_key().get_handle(),
    );
    let decide = |pile: &mut Pile, subject: Principal, action: Id| {
        let config = keyed_config_handle(&own.public_key()).unwrap();
        decide_authenticated_peer(&pile.snapshot().unwrap(), config, subject, action, &[])
    };

    let (path, mut pile) = fresh_pile(dir.path(), "own.pile");
    let config = register(&mut pile, &own);
    pile.put::<SigningPublicKey, _>(other.public_key()).unwrap();
    write_keyed_sync_selection(&mut pile, config, &own, handle(1), true).unwrap();
    let foreign = entity! { &genid() @ sync_collection: handle(2), sync_selected: true };
    pile.commit_keyed(config, &other, foreign).unwrap();
    pile.close().unwrap();

    let mut pile = Pile::open(&path).unwrap();
    for action in [ACTION_READ, ACTION_WRITE] {
        assert_eq!(decide(&mut pile, own_handle, action), QuorumOutcome::Met);
        assert_eq!(
            decide(&mut pile, other_handle, action),
            QuorumOutcome::Unmet
        );
    }
    let facts = read_back(&mut pile, &own);
    assert_eq!(sync_selection(&facts, handle(1)), Selection::Selected);
    assert_eq!(
        sync_selection(&facts, handle(2)),
        Selection::Unset,
        "a state the other key signed is not admitted"
    );

    // The other node's pile, holding the same descriptor as sync would bring it.
    let (_, mut theirs) = fresh_pile(dir.path(), "other.pile");
    register(&mut theirs, &own);
    theirs
        .put::<SigningPublicKey, _>(other.public_key())
        .unwrap();
    for action in [ACTION_READ, ACTION_WRITE] {
        assert_eq!(
            decide(&mut theirs, other_handle, action),
            QuorumOutcome::Unmet
        );
        assert_eq!(decide(&mut theirs, own_handle, action), QuorumOutcome::Met);
    }
}

/// A maintenance decline is its own register: it reads back after a reopen,
/// a register nobody wrote declines nothing, re-selecting lifts it, and it
/// never answers for the same handle's sync selection or for another target.
#[test]
fn keyed_maintenance_selection_is_its_own_register() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut pile) = fresh_pile(dir.path(), "maintenance.pile");
    let key = pq(1);
    let config = register(&mut pile, &key);

    let facts = read_back(&mut pile, &key);
    assert_eq!(maintenance_selection(&facts, handle(1)), Selection::Unset);
    assert!(
        !declines_maintenance(&facts, handle(1)),
        "the default is to maintain"
    );

    write_keyed_sync_selection(&mut pile, config, &key, handle(1), true).unwrap();
    write_keyed_maintenance_selection(&mut pile, config, &key, handle(1), false).unwrap();
    write_keyed_maintenance_selection(&mut pile, config, &key, handle(2), false).unwrap();
    write_keyed_maintenance_selection(&mut pile, config, &key, handle(2), true).unwrap();
    pile.close().unwrap();

    let mut pile = Pile::open(&path).unwrap();
    let facts = read_back(&mut pile, &key);
    assert_eq!(
        maintenance_selection(&facts, handle(1)),
        Selection::Unselected
    );
    assert!(declines_maintenance(&facts, handle(1)));
    assert_eq!(
        sync_selection(&facts, handle(1)),
        Selection::Selected,
        "declining maintenance does not unselect sync"
    );
    assert_eq!(
        maintenance_selection(&facts, handle(2)),
        Selection::Selected
    );
    assert!(
        !declines_maintenance(&facts, handle(2)),
        "a later select lifts the decline"
    );
    assert!(
        !declines_maintenance(&facts, handle(3)),
        "one target's decline is not another's"
    );
}

/// Disagreeing maintenance heads read as a conflict, and a conflict declines:
/// it can only exist because someone wrote a decline.
#[test]
fn a_conflicted_maintenance_selection_declines() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut pile) = fresh_pile(dir.path(), "maintenance-conflict.pile");
    let key = pq(1);
    let config = register(&mut pile, &key);
    let mut heads = BTreeSet::new();
    for selected in [true, false] {
        let id = genid();
        heads.insert(id.id);
        let state = entity! { ExclusiveId::force_ref(&id.id) @
            maintain_collection: handle(1),
            maintain_selected: selected,
        };
        pile.commit_keyed(config, &key, state).unwrap();
    }
    pile.close().unwrap();

    let mut pile = Pile::open(&path).unwrap();
    let facts = read_back(&mut pile, &key);
    assert_eq!(
        maintenance_selection(&facts, handle(1)),
        Selection::Conflicted(heads)
    );
    assert!(declines_maintenance(&facts, handle(1)));
}
