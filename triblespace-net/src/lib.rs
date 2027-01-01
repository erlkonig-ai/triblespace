//! Collection-scoped anti-entropy for triblespace.
//!
//! [`Peer<S>`](peer::Peer) wraps one store. Authorized pushes of PATCH trees
//! converge one explicitly active collection's records. Neighbours that peer
//! for a selected collection on the one `recon/1` stream of their connection
//! each push it the part of their trees it has not confirmed, on `walk/1`
//! streams of their own. The grants over any resource reach the nodes that
//! take part in it by grant gossip (the crate's `grants` module), whatever
//! connection two such nodes share. A collection's participants and ordinary
//! descriptor-blob providers supply candidate contacts, never authority;
//! every useful collection byte remains capability-gated.
//! Exact content reads are independent: every served resident blob may publish
//! a full-width opaque locator derived from its bearer handle H. The selected
//! endpoint proves H before the requester proves H, both proofs bind their
//! authenticated endpoint identities, and returned bytes must hash to H.
//!
//! Semantic snapshots and local writes remain synchronous. Explicit exact-blob
//! reads through [`PeerSnapshot`](peer::PeerSnapshot) await acquisition while
//! keeping the captured collection and authorization observation unchanged.
//! [`Leech<S>`](peer::Leech) provides the same local store and exact-acquisition
//! operations without constructing or advertising a serving inventory.

pub(crate) mod bearer;
mod channel;
pub mod clock;
pub mod collection_activation;
pub mod collection_delta;
pub(crate) mod collection_wire;
pub mod connection;
pub mod dashboard;
pub(crate) mod exchange;
pub(crate) mod grants;
#[cfg(test)]
mod grants_index_tests;
pub mod health;
pub mod health_record;
pub mod host;
pub mod identity;
#[cfg(unix)]
pub mod owner;
pub(crate) mod landing;
pub mod patch_repair;
pub mod peer;
pub(crate) mod peer_keys;
pub(crate) mod peering;
pub mod protocol;
pub mod provider;
pub mod recon;
pub mod reconcile;
pub(crate) mod riblt_cache;
#[cfg(test)]
mod riblt_cache_bench;
#[cfg(test)]
mod riblt_cache_tests;
pub(crate) mod riblt_decode;
#[cfg(test)]
mod riblt_decode_tests;
pub(crate) mod riblt_proof;
pub(crate) mod riblt_resume;
pub(crate) mod riblt_store;
pub(crate) mod routing;
pub(crate) mod schedule;
pub mod telemetry;
pub mod transport;
mod wake_schedule;
pub mod walk;
pub mod walk_stream;
#[cfg(test)]
mod native_index_probe;

/// Take a snapshot of `store`, then run its held-set driver until it has done
/// what that snapshot queued, as a peer's held-set thread would: store
/// snapshots read no blob for the held sets, so a test fixture that owns a
/// store without that thread calls this before the snapshot that should carry
/// them. It drains what can run; it does not prove a set complete.
#[cfg(test)]
pub(crate) fn drive_held_to_idle<S>(store: &mut S)
where
    S: triblespace_core::repo::SnapshotSource + triblespace_core::collection::HeldStore,
{
    store.snapshot().unwrap();
    let mut work = store
        .drive_held()
        .expect("nobody else drives the fixture's store");
    assert!(work.run_until_idle());
}
