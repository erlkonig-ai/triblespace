//! The public keys of authenticated peers, and the one admission decision.
//!
//! A [`PeerId`] is the BLAKE3 handle of a typed public-key blob, the same
//! handle triblespace-core gives that key (`Blob<SigningPublicKey>::get_handle`).
//! It is never read as a key. A transport authenticates the key itself
//! ([`Conn::remote_key`](crate::transport::Conn::remote_key)); the blob is kept
//! here by its handle, so a decision about the peer can read it.
//!
//! The cache is content-addressed: a blob is kept only under its own handle,
//! so it can hold only the one key a handle names, whoever supplied it.
//! A live connection pins the key it authenticated ([`pin`]), so the key
//! stays readable for as long as the connection does, however many other
//! keys arrive; the bound applies to the keys no connection pins.
//! Holding a public key confers nothing. What binds a connection to a handle
//! is the transport's authentication of `remote_id`, and what admits it is
//! the collection policy for the authenticated scheme, exact collection
//! and action.

use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::sync::{Mutex, OnceLock};

use anybytes::Bytes;
use triblespace_core::blob::{Blob, BlobEncoding, TryFromBlob};
use triblespace_core::capability::QuorumOutcome;
use triblespace_core::capability::keyed::KeyedCapabilityProof;
use triblespace_core::collection::successor::{AdmissionDependency, decide_authenticated_peer};
use triblespace_core::collection::{ACTION_READ, ACTION_WRITE};
use triblespace_core::inline::encodings::hash::Handle;
use triblespace_core::inline::{Inline, InlineEncoding};
use triblespace_core::repo::BlobStoreGet;
use triblespace_core::signing::{SCHEME_ED25519, SigningPublicKey};

use crate::protocol::RawHash;
use crate::transport::PeerId;

/// Keys kept at most before a new key drops every key no connection pins.
/// Pinned keys are never dropped, so the cache holds at most this many keys
/// or one more than the pinned ones, which the connection table bounds.
const CAPACITY: usize = 16 * 1024;

/// A kept key, and how many live connections pin it.
struct Kept {
    blob: Blob<SigningPublicKey>,
    pins: usize,
}

fn keys() -> &'static Mutex<HashMap<PeerId, Kept>> {
    static KEYS: OnceLock<Mutex<HashMap<PeerId, Kept>>> = OnceLock::new();
    KEYS.get_or_init(Default::default)
}

/// The key of `peer` stays readable while this is held: a live connection
/// holds one for the key it authenticated. Dropping it leaves the key kept
/// but no longer pinned by this holder.
pub(crate) struct KeyPin(PeerId);

impl Drop for KeyPin {
    fn drop(&mut self) {
        let mut keys = keys().lock().expect("peer key cache");
        if let Some(kept) = keys.get_mut(&self.0) {
            kept.pins -= 1;
        }
    }
}

/// Keep `blob` as the key of `peer` if it is (its handle must be `peer`),
/// pinned once more when `pinned`. Answers whether it was.
fn keep(peer: PeerId, blob: &[u8], pinned: bool) -> bool {
    let blob = Blob::<SigningPublicKey>::new(Bytes::from_source(blob.to_vec()));
    if blob.get_handle().raw != peer {
        return false;
    }
    let mut keys = keys().lock().expect("peer key cache");
    if keys.len() >= CAPACITY && !keys.contains_key(&peer) {
        keys.retain(|_, kept| kept.pins > 0);
    }
    let kept = keys.entry(peer).or_insert(Kept { blob, pins: 0 });
    if pinned {
        kept.pins += 1;
    }
    true
}

/// Keep `blob` as the key of `peer` if it is (its handle must be `peer`),
/// with no connection pinning it: a full cache may drop it. Answers whether
/// it was kept. Only tests note a key nobody pins.
#[cfg(test)]
pub(crate) fn note(peer: PeerId, blob: &[u8]) -> bool {
    keep(peer, blob, false)
}

/// Keep `blob` as the key of `peer` if it is (its handle must be `peer`),
/// and pin it until the answer is dropped. `None` if it is not that key.
pub(crate) fn pin(peer: PeerId, blob: &[u8]) -> Option<KeyPin> {
    keep(peer, blob, true).then_some(KeyPin(peer))
}

/// The key `peer` names, if a transport authenticated it here.
pub(crate) fn key(peer: &PeerId) -> Option<Blob<SigningPublicKey>> {
    keys()
        .lock()
        .expect("peer key cache")
        .get(peer)
        .map(|kept| kept.blob.clone())
}

/// The peer id of a v5 Ed25519 record author or grant subject: core's handle
/// of its typed key blob. The 32 key bytes themselves are never a peer id.
pub(crate) fn ed25519_handle(key: &ed25519_dalek::VerifyingKey) -> PeerId {
    let mut bytes = SCHEME_ED25519.raw().to_vec();
    bytes.extend_from_slice(key.as_bytes());
    Blob::<SigningPublicKey>::new(Bytes::from_source(bytes))
        .get_handle()
        .raw
}

/// Whether the authenticated peer may READ or WRITE this collection.
/// Core evaluates only the policy for the requested action, with the
/// peer's authenticated key read beside `reader`. Only `Met` admits.
///
/// `keyed` is every keyed proof the caller counts: the ones its observation
/// pinned, and on a peering the ones the peer presented for C
/// ([`crate::peering::admits`]). Core filters them by exact resource and
/// subject. Ed25519 peers use the v5 proofs held in the collection’s
/// own authorization evidence. The two policy paths never share votes.
/// An undecided outcome names the blobs whose
/// arrival could change it, as raw handles: the descriptor, capability
/// definitions, keys and signatures a proof needs.
pub(crate) fn admits<R: BlobStoreGet>(
    reader: &R,
    evidence: &crate::collection_activation::CollectionAuthorizationEvidencePatch,
    peer: PeerId,
    write: bool,
    keyed: &[KeyedCapabilityProof],
) -> QuorumOutcome<RawHash> {
    // A v5 grant names a public key. Only the authenticated typed blob can
    // supply that key. No handle is ever parsed as an Ed25519 public key.
    let key = key(&peer);
    if let Some(blob) = &key {
        let Ok(parsed) = triblespace_core::signing::PublicKey::try_from_blob(blob.clone()) else {
            return QuorumOutcome::Unmet;
        };
        if parsed.scheme() == SCHEME_ED25519.raw() {
            if parsed.validate().is_err() {
                return QuorumOutcome::Unmet;
            }
            let Ok(subject) = ed25519_dalek::VerifyingKey::try_from(parsed.key_bytes()) else {
                return QuorumOutcome::Unmet;
            };
            let proofs = evidence.proofs().cloned().collect::<Vec<_>>();
            let decision = if write {
                evidence.writer_is_admitted_by(reader, subject, &proofs)
            } else {
                evidence.reader_is_admitted_by(reader, subject, &proofs)
            };
            return match decision {
                QuorumOutcome::Met => QuorumOutcome::Met,
                QuorumOutcome::Unmet => QuorumOutcome::Unmet,
                QuorumOutcome::Undefined(missing) => QuorumOutcome::Undefined(
                    missing.into_iter().map(|definition| definition.raw).collect(),
                ),
            };
        }
    }
    let collection = evidence.collection();
    let action = if write { ACTION_WRITE } else { ACTION_READ };
    let reader = WithKey { reader, key };
    match decide_authenticated_peer(&reader, collection, Inline::new(peer), action, keyed) {
        QuorumOutcome::Met => QuorumOutcome::Met,
        QuorumOutcome::Unmet => QuorumOutcome::Unmet,
        QuorumOutcome::Undefined(missing) => QuorumOutcome::Undefined(
            missing
                .into_iter()
                .map(|dependency| match dependency {
                    AdmissionDependency::Descriptor(handle) => handle.raw,
                    AdmissionDependency::Definition(handle) => handle.raw,
                    AdmissionDependency::Key(handle) => handle.raw,
                    AdmissionDependency::Signature(handle) => handle.raw,
                })
                .collect(),
        ),
    }
}

/// `reader`, with one more blob: the subject's authenticated key.
struct WithKey<'a, R> {
    reader: &'a R,
    key: Option<Blob<SigningPublicKey>>,
}

/// A read through [`WithKey`] failed in its reader, or its key blob did not
/// decode as the type asked for.
#[derive(Debug)]
enum WithKeyError<Read, Decode> {
    Read(Read),
    Decode(Decode),
}

impl<Read: fmt::Display, Decode: fmt::Display> fmt::Display for WithKeyError<Read, Decode> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(error) => error.fmt(f),
            Self::Decode(error) => write!(f, "authenticated key blob: {error}"),
        }
    }
}

impl<Read: Error, Decode: Error> Error for WithKeyError<Read, Decode> {}

impl<R: BlobStoreGet> BlobStoreGet for WithKey<'_, R> {
    type GetError<E: Error + Send + Sync + 'static> = WithKeyError<R::GetError<E>, E>;

    fn get<T, S>(
        &self,
        handle: Inline<Handle<S>>,
    ) -> Result<T, Self::GetError<<T as TryFromBlob<S>>::Error>>
    where
        S: BlobEncoding + 'static,
        T: TryFromBlob<S>,
        Handle<S>: InlineEncoding,
    {
        if let Some(key) = &self.key
            && key.get_handle().raw == handle.raw
        {
            return T::try_from_blob(Blob::<S>::new(key.bytes.clone()))
                .map_err(WithKeyError::Decode);
        }
        self.reader.get(handle).map_err(WithKeyError::Read)
    }
}

/// Note one more than [`CAPACITY`] fresh keys that no connection presented,
/// so the cache passes its capacity after whatever it held before. Test-only.
#[cfg(test)]
pub(crate) fn flood() {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for _ in 0..=CAPACITY {
        let index = NEXT.fetch_add(1, Ordering::Relaxed);
        let mut bytes = b"flooded key ".to_vec();
        bytes.extend_from_slice(&index.to_be_bytes());
        let blob = Blob::<SigningPublicKey>::new(Bytes::from_source(bytes));
        assert!(note(blob.get_handle().raw, &blob.bytes));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use triblespace_core::signing::Signer;

    #[test]
    fn a_key_is_kept_only_under_its_own_handle() {
        let blob = Signer::ml_dsa_44_from_seed(&[0x5A; 32]).unwrap().public_key();
        let handle = blob.get_handle().raw;
        let mut other = handle;
        other[0] ^= 1;
        assert!(pin(other, &blob.bytes).is_none());
        assert!(key(&other).is_none());
        // Pinned, so a concurrent test filling the cache cannot drop it.
        let _pin = pin(handle, &blob.bytes).unwrap();
        assert_eq!(key(&handle).unwrap().bytes, blob.bytes);
    }

    #[test]
    fn an_ed25519_author_is_named_by_its_key_handle() {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[0x5B; 32]);
        let expected = Signer::Ed25519(signing.clone()).public_key().get_handle().raw;
        assert_eq!(ed25519_handle(&signing.verifying_key()), expected);
        assert_ne!(expected, signing.verifying_key().to_bytes());
    }
}
