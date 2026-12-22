//! The keyed successor of the pile's configuration collection.
//!
//! The legacy configuration ([`super::config_handle`]) is a collection under
//! [`private_policy`](crate::collection::private_policy): READ and WRITE each
//! admit one Ed25519 key directly. Its keyed successor names the same role,
//! [`CONFIG_COLLECTION_NAME`], with two ML-DSA-44 quorum bindings instead: one
//! whose capability definition invokes READ and one whose definition invokes
//! WRITE, each with the node's own key as the only root at threshold 1. That
//! is the keyed form of `private_policy`, and like it the handle is a pure
//! function of what a process holding the key already knows: the name, the
//! key and the two fixed definitions ([`read_capability`] and
//! [`write_capability`]).
//!
//! The registers are the legacy ones. A selection state is still
//! [`sync_collection`] plus [`sync_selected`], ordered by
//! [`metadata::supersedes`], and [`super::sync_selection`] reads it from the
//! keyed configuration's facts unchanged. Only the address register differs:
//! it is anchored by the endpoint's key handle ([`sync_endpoint_key`]),
//! because an ML-DSA-44 endpoint has no Ed25519 public key to name it by.
//!
//! Writes are keyed COMMITs signed by a typed [`Signer`] through
//! [`KeyedCommitStoreExt::commit_keyed_fragment`], so any store implementing
//! `BlobStorePut + KeyedCommitStore` (including [`Pile`](crate::repo::pile::Pile)
//! and `Covered<Repairing<PileFile>>`) can write them.
//!
//! [`read_capability`]: crate::collection::read_capability
//! [`write_capability`]: crate::collection::write_capability

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::error::Error;
use std::fmt;
use std::net::SocketAddr;

use crate::blob::encodings::simplearchive::SimpleArchive;
use crate::blob::{Blob, IntoBlob};
use crate::capability::keyed::Principal;
use crate::collection::simplearchive_union::FactViewError;
use crate::collection::successor::{keyed_private_descriptor, BindingError};
use crate::collection::{
    Collection, CollectionHandle, CollectionReadError, CollectionSnapshotExt, KeyedCommitStoreExt,
    KeyedCommitWriteError,
};
use crate::id::{genid, Id};
use crate::inline::encodings::hash::Handle;
use crate::macros::{attributes, entity};
use crate::metadata;
use crate::prelude::{and, find, pattern};
use crate::query::register::{maximal, ObservationOrder};
use crate::query::TriblePattern;
use crate::repo::{
    BlobStoreGet, BlobStoreList, BlobStorePut, KeyedCommitStore, SnapshotSource, StoreRead,
};
use crate::signing::{Signer, SigningPublicKey};
use crate::trible::{Fragment, TribleSet};

use super::{
    maintain_collection, maintain_selected, sync_address, sync_collection, sync_selected,
    ConfigReadError, CONFIG_COLLECTION_NAME,
};

attributes! {
    /// The endpoint whose addresses this state lists, by the handle of its
    /// canonical signing-key blob: the key the sync daemon runs as.
    ///
    /// The anchor of the keyed endpoint register, as [`super::sync_endpoint`]
    /// is of the legacy one. Anchor minted with `trible genid` on
    /// 2026-12-06: `BDC8FBE24CA0897D27AD4BE134D26FC2`.
    "BDC8FBE24CA0897D27AD4BE134D26FC2" as pub sync_endpoint_key: Handle<SigningPublicKey>;
}

/// The keyed configuration descriptor for the node whose key is `key`.
///
/// Register this whole fragment: it carries the key blob and both capability
/// definitions, which admission reads. Refused unless `key` is a valid
/// ML-DSA-44 key, because no other scheme may be a successor root.
pub fn keyed_config_descriptor(key: &Blob<SigningPublicKey>) -> Result<Fragment, BindingError> {
    keyed_private_descriptor(CONFIG_COLLECTION_NAME, key)
}

/// The keyed configuration collection of the node whose key is `key`.
///
/// Derived, never configured, as [`super::config_handle`] is. A reader may
/// open it without registering it; a writer registers
/// [`keyed_config_descriptor`] and receives the same handle.
pub fn keyed_config_handle(key: &Blob<SigningPublicKey>) -> Result<CollectionHandle, BindingError> {
    let descriptor = keyed_config_descriptor(key)?;
    Ok(IntoBlob::<SimpleArchive>::to_blob(descriptor.facts().clone()).get_handle())
}

/// The keyed configuration `snapshot` holds at `config`, the handle
/// [`keyed_config_handle`] derives.
///
/// As [`super::config_facts`]: a pile that holds no descriptor there reads
/// as an empty configuration rather than as an error, and whether the
/// descriptor is there is observed, never fetched. Only the keyed claims the
/// snapshot admits are read: those signed by the configuration's own root,
/// and those whose signer the root granted WRITE through a valid proof the
/// snapshot holds. A claim by a key with no such grant is not read.
pub fn keyed_config_facts<S>(
    snapshot: &S,
    config: CollectionHandle,
) -> Result<
    TribleSet,
    ConfigReadError<<S as BlobStoreList>::Err, <S as BlobStoreGet>::GetError<Infallible>>,
>
where
    S: StoreRead,
{
    if !snapshot
        .contains_blob(config)
        .map_err(ConfigReadError::Residency)?
    {
        return Ok(TribleSet::new());
    }
    snapshot
        .collection(Collection::<SimpleArchive>::from_handle(config))
        .map_err(|error| ConfigReadError::Read(CollectionReadError::Realization(error)))?
        .view()
        .map_err(|error| ConfigReadError::Read(CollectionReadError::View(error)))
}

/// The addresses the heads of `endpoint`'s keyed register in `facts` list.
///
/// As [`super::sync_addresses`], for an endpoint named by its key handle.
pub fn keyed_sync_addresses<P>(facts: &P, endpoint: Principal) -> BTreeSet<SocketAddr>
where
    P: TriblePattern + Sync,
{
    let order = ObservationOrder::new(facts, metadata::supersedes.id());
    find!(
        (state: Id, address: SocketAddr),
        and!(
            pattern!(facts, [{ ?state @
                sync_endpoint_key: endpoint,
                sync_address: ?address,
            }]),
            maximal(state, &order),
        )
    )
    .map(|(_, address)| address)
    .collect()
}

/// Select or unselect `collection` in the keyed `config`, superseding every
/// head.
///
/// As [`super::write_sync_selection`], with the state committed as a keyed
/// COMMIT signed by `signer`. Every head nothing supersedes is superseded,
/// whatever it says, so a deliberate write settles a conflict; a reader
/// still sees a conflict until someone writes.
///
/// `Ok` acknowledges that the signed claim was appended to the pile. Whether
/// a reader sees it is decided by admission when that reader settles its
/// coverage, and the append becomes durable at the pile's ordinary close or
/// flush.
pub fn write_keyed_sync_selection<S>(
    store: &mut S,
    config: Collection<SimpleArchive>,
    signer: &Signer,
    collection: CollectionHandle,
    selected: bool,
) -> Result<
    (),
    KeyedSelectionWriteError<
        <S as SnapshotSource>::SnapshotError,
        <<S as SnapshotSource>::Snapshot as BlobStoreGet>::GetError<Infallible>,
        <S as BlobStorePut>::PutError,
        <S as KeyedCommitStore>::KeyedCommitInsertError,
    >,
>
where
    S: SnapshotSource + BlobStorePut + KeyedCommitStore,
    <S as SnapshotSource>::Snapshot: StoreRead,
{
    let facts = read_config(store, config)?;
    let order = ObservationOrder::new(&facts, metadata::supersedes.id());
    let heads: BTreeSet<Id> = find!(
        state: Id,
        and!(
            pattern!(&facts, [{ ?state @ sync_collection: collection }]),
            maximal(state, &order),
        )
    )
    .collect();

    let state = entity! { &genid() @
        sync_collection: collection,
        sync_selected: selected,
        metadata::supersedes*: heads,
    };
    store
        .commit_keyed_fragment(config, signer, state)
        .map(|_| ())
        .map_err(KeyedSelectionWriteError::Commit)
}

/// Select or unselect the attached collection `target` for maintenance on
/// this node, in the keyed `config`, superseding every head.
///
/// The twin of [`write_keyed_sync_selection`] over
/// [`super::maintain_collection`]: a fresh id, every head nothing supersedes
/// superseded, committed as a keyed COMMIT signed by `signer`.
pub fn write_keyed_maintenance_selection<S>(
    store: &mut S,
    config: Collection<SimpleArchive>,
    signer: &Signer,
    target: CollectionHandle,
    selected: bool,
) -> Result<
    (),
    KeyedSelectionWriteError<
        <S as SnapshotSource>::SnapshotError,
        <<S as SnapshotSource>::Snapshot as BlobStoreGet>::GetError<Infallible>,
        <S as BlobStorePut>::PutError,
        <S as KeyedCommitStore>::KeyedCommitInsertError,
    >,
>
where
    S: SnapshotSource + BlobStorePut + KeyedCommitStore,
    <S as SnapshotSource>::Snapshot: StoreRead,
{
    let facts = read_config(store, config)?;
    let order = ObservationOrder::new(&facts, metadata::supersedes.id());
    let heads: BTreeSet<Id> = find!(
        state: Id,
        and!(
            pattern!(&facts, [{ ?state @ maintain_collection: target }]),
            maximal(state, &order),
        )
    )
    .collect();

    let state = entity! { &genid() @
        maintain_collection: target,
        maintain_selected: selected,
        metadata::supersedes*: heads,
    };
    store
        .commit_keyed_fragment(config, signer, state)
        .map(|_| ())
        .map_err(KeyedSelectionWriteError::Commit)
}

/// Record in the keyed `config` that `endpoint` is bound to `addresses`,
/// superseding every head of its register.
///
/// As [`super::write_sync_addresses`], with the register anchored by the
/// endpoint's key handle and the state committed as a keyed COMMIT signed by
/// `signer`.
///
/// `Ok` acknowledges that the signed claim was appended to the store. Whether
/// a reader sees it is decided by admission when that reader settles its
/// coverage, and the append becomes durable at the store's ordinary close or
/// flush.
pub fn write_keyed_sync_addresses<S>(
    store: &mut S,
    config: Collection<SimpleArchive>,
    signer: &Signer,
    endpoint: Principal,
    addresses: impl IntoIterator<Item = SocketAddr>,
) -> Result<
    (),
    KeyedSelectionWriteError<
        <S as SnapshotSource>::SnapshotError,
        <<S as SnapshotSource>::Snapshot as BlobStoreGet>::GetError<Infallible>,
        <S as BlobStorePut>::PutError,
        <S as KeyedCommitStore>::KeyedCommitInsertError,
    >,
>
where
    S: SnapshotSource + BlobStorePut + KeyedCommitStore,
    <S as SnapshotSource>::Snapshot: StoreRead,
{
    let facts = read_config(store, config)?;
    let order = ObservationOrder::new(&facts, metadata::supersedes.id());
    let heads: BTreeSet<Id> = find!(
        state: Id,
        and!(
            pattern!(&facts, [{ ?state @ sync_endpoint_key: endpoint }]),
            maximal(state, &order),
        )
    )
    .collect();

    let state = entity! { &genid() @
        sync_endpoint_key: endpoint,
        sync_address*: addresses,
        metadata::supersedes*: heads,
    };
    store
        .commit_keyed_fragment(config, signer, state)
        .map(|_| ())
        .map_err(KeyedSelectionWriteError::Commit)
}

/// The admitted facts of `config` in one fresh snapshot of `store`.
fn read_config<S>(
    store: &mut S,
    config: Collection<SimpleArchive>,
) -> Result<
    TribleSet,
    KeyedSelectionWriteError<
        <S as SnapshotSource>::SnapshotError,
        <<S as SnapshotSource>::Snapshot as BlobStoreGet>::GetError<Infallible>,
        <S as BlobStorePut>::PutError,
        <S as KeyedCommitStore>::KeyedCommitInsertError,
    >,
>
where
    S: SnapshotSource + BlobStorePut + KeyedCommitStore,
    <S as SnapshotSource>::Snapshot: StoreRead,
{
    let snapshot = store
        .snapshot()
        .map_err(KeyedSelectionWriteError::Snapshot)?;
    snapshot
        .collection(config)
        .map_err(|error| KeyedSelectionWriteError::Read(CollectionReadError::Realization(error)))?
        .view()
        .map_err(|error| KeyedSelectionWriteError::Read(CollectionReadError::View(error)))
}

/// Failure to write one register state of the keyed configuration.
#[derive(Debug)]
pub enum KeyedSelectionWriteError<SnapErr, GetErr, PutErr, InsertErr> {
    /// The store could not freeze the observation the heads are read from.
    Snapshot(SnapErr),
    /// The configuration collection could not be read.
    Read(CollectionReadError<GetErr, FactViewError>),
    /// The keyed COMMIT could not be signed or inserted.
    Commit(KeyedCommitWriteError<PutErr, InsertErr>),
}

impl<SnapErr, GetErr, PutErr, InsertErr> fmt::Display
    for KeyedSelectionWriteError<SnapErr, GetErr, PutErr, InsertErr>
where
    SnapErr: fmt::Display,
    GetErr: fmt::Display,
    PutErr: fmt::Display,
    InsertErr: fmt::Display,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Snapshot(source) => {
                write!(formatter, "failed to freeze store snapshot: {source}")
            }
            Self::Read(source) => {
                write!(
                    formatter,
                    "failed to read the keyed configuration: {source}"
                )
            }
            Self::Commit(source) => {
                write!(
                    formatter,
                    "failed to commit to the keyed configuration: {source}"
                )
            }
        }
    }
}

impl<SnapErr, GetErr, PutErr, InsertErr> Error
    for KeyedSelectionWriteError<SnapErr, GetErr, PutErr, InsertErr>
where
    SnapErr: Error + 'static,
    GetErr: Error + 'static,
    PutErr: Error + 'static,
    InsertErr: Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Snapshot(source) => Some(source),
            Self::Read(source) => Some(source),
            Self::Commit(source) => Some(source),
        }
    }
}

#[cfg(test)]
mod tests;
