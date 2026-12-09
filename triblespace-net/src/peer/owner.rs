//! The peer's two ends of owner-mediated acquisition ([`crate::owner`]).

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

use futures::future::BoxFuture;
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::inline::Inline;
use triblespace_core::inline::encodings::hash::Handle;
use triblespace_core::repo::{BlobStoreMeta, BlobStorePut, SnapshotSource};

use super::{HostState, Latest, SharedHost};
use crate::host::{ExactFetch, INTERACTIVE_FETCH_DEADLINE};
use crate::owner::{Acquirer, OwnerAnswer};
use crate::protocol::RawHash;

/// Reasons kept for [`explain_miss`](triblespace_core::repo::async_store::AsyncBlobStoreAcquire::explain_miss).
const REMEMBERED_MISSES: usize = 256;

/// Where a [`delegating`](super::Peer::delegating) peer asks, and what it
/// last heard about the blobs it could not read.
pub(crate) struct Delegation {
    pub(super) pile: PathBuf,
    pub(super) socket: PathBuf,
    misses: Mutex<VecDeque<(RawHash, String)>>,
}

impl Delegation {
    pub(super) fn new(pile: &Path, socket: &Path) -> Self {
        Self {
            pile: pile.to_owned(),
            socket: socket.to_owned(),
            misses: Mutex::new(VecDeque::new()),
        }
    }

    pub(super) fn remember(&self, hash: RawHash, reason: String) {
        let mut misses = self.misses.lock().expect("miss mutex");
        misses.retain(|(missed, _)| *missed != hash);
        if misses.len() == REMEMBERED_MISSES {
            misses.pop_front();
        }
        misses.push_back((hash, reason));
    }

    pub(super) fn forget(&self, hash: RawHash) {
        self.misses
            .lock()
            .expect("miss mutex")
            .retain(|(missed, _)| *missed != hash);
    }

    pub(super) fn reason(&self, hash: RawHash) -> Option<String> {
        self.misses
            .lock()
            .expect("miss mutex")
            .iter()
            .find(|(missed, _)| *missed == hash)
            .map(|(_, reason)| reason.clone())
    }
}

/// Exact acquisition into an owner's store, for other processes of its user
/// ([`Peer::exact_acquirer`](super::Peer::exact_acquirer)).
///
/// It reads residency, starts the owner's host if it is dormant, fetches one
/// exact handle and lands the verified bytes; it neither selects, lists,
/// serves, nor records a WANT.
pub struct ExactAcquirer<S: SnapshotSource> {
    pub(super) store: Arc<Mutex<Option<S>>>,
    pub(super) latest: Arc<Latest<S::Snapshot>>,
    pub(super) host: Weak<Mutex<SharedHost<S::Snapshot>>>,
}

impl<S: SnapshotSource> Clone for ExactAcquirer<S> {
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
            latest: self.latest.clone(),
            host: self.host.clone(),
        }
    }
}

impl<S> ExactAcquirer<S>
where
    S: SnapshotSource + BlobStorePut + Send + 'static,
    S::Snapshot: BlobStoreMeta + Send + Sync + 'static,
{
    /// Make `hash` resident in the owner's store, and say how that settled.
    pub fn acquire(&self, hash: RawHash) -> BoxFuture<'static, OwnerAnswer> {
        let this = self.clone();
        Box::pin(async move { this.settle(hash).await })
    }

    fn resident(&self, handle: Inline<Handle<UnknownBlob>>) -> Result<bool, String> {
        let mut guard = self.store.lock().expect("store mutex");
        let store = guard.as_mut().ok_or("the owner's peer is closed")?;
        let snapshot = self
            .latest
            .advance(store)
            .map_err(|error| format!("cannot observe the owner's store: {error}"))?;
        snapshot
            .metadata(handle)
            .map(|metadata| metadata.is_some())
            .map_err(|error| format!("cannot check blob residency: {error}"))
    }

    async fn settle(&self, hash: RawHash) -> OwnerAnswer {
        if true {
            let _ = hash;
            return OwnerAnswer::Failed("red stub: the owner does not acquire yet".into());
        }
        let handle = Inline::<Handle<UnknownBlob>>::new(hash);
        match self.resident(handle) {
            Ok(true) => return OwnerAnswer::Readable,
            Ok(false) => {}
            Err(why) => return OwnerAnswer::Failed(why),
        }
        let sender = {
            let Some(host) = self.host.upgrade() else {
                return OwnerAnswer::Failed("the owner's peer is closed".into());
            };
            let mut host = host.lock().expect("host mutex");
            match &host.state {
                HostState::LocalOnly => {
                    return OwnerAnswer::Failed(
                        "the owner's peer is resident-only and fetches nothing".into(),
                    );
                }
                HostState::Delegating(_) => {
                    return OwnerAnswer::Failed(
                        "the owner's peer itself delegates acquisition".into(),
                    );
                }
                _ => {}
            }
            if let Err(error) = host.start() {
                return OwnerAnswer::Failed(error.to_string());
            }
            host.sender.clone()
        };
        match sender
            .fetch_blob_settled(hash, INTERACTIVE_FETCH_DEADLINE)
            .await
        {
            ExactFetch::Fetched(verified) => {
                let mut guard = self.store.lock().expect("store mutex");
                let Some(store) = guard.as_mut() else {
                    return OwnerAnswer::Failed("the owner's peer closed while acquiring".into());
                };
                match self.latest.land(store, verified) {
                    Ok(_) => OwnerAnswer::Readable,
                    Err(error) => OwnerAnswer::Failed(error.to_string()),
                }
            }
            ExactFetch::NoProvider { contacted } => OwnerAnswer::NoProvider { contacted },
            ExactFetch::Failed(why) => OwnerAnswer::Failed(why),
        }
    }
}

impl<S> Acquirer for ExactAcquirer<S>
where
    S: SnapshotSource + BlobStorePut + Send + 'static,
    S::Snapshot: BlobStoreMeta + Send + Sync + 'static,
{
    fn acquire(&self, hash: RawHash) -> BoxFuture<'static, OwnerAnswer> {
        ExactAcquirer::acquire(self, hash)
    }
}
