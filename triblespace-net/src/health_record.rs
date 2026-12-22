//! Local, append-only observations of a network host, not another sync protocol.
//!
//! A reporter publishes into a deliberately unreplicated collection. A reader
//! selects the latest report per observer, applies its own maximum sample age,
//! then queries the conditions it names. Thus broken replication cannot hide
//! its own warning.
//! Reports are observations, not promises about an entire unknown swarm or the
//! residency of every blob. All IDs below were minted with `trible genid` on
//! 2026-09-09; attributes use encoding-derived, not literal-pinned identities.

use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use hifitime::Epoch;
use triblespace_core::blob::{Blob, BlobEncoding, IntoBlob, TryFromBlob};
use triblespace_core::capability::QuorumOutcome;
use triblespace_core::capability::capability_action;
use triblespace_core::capability::keyed::Principal;
use triblespace_core::collection::successor::{BindingError, decide_keyed_writer, quorum_binding};
use triblespace_core::collection::{ACTION_READ, ACTION_WRITE, CollectionHandle, descriptor};
use triblespace_core::inline::encodings::hash::Handle;
use triblespace_core::inline::{Inline, InlineEncoding};
use triblespace_core::macros::{attributes, entity, id_hex};
use triblespace_core::metadata;
use triblespace_core::patch::{Entry, IdentitySchema, PATCH};
use triblespace_core::prelude::*;
use triblespace_core::repo::{BlobStoreGet, KeyedProofRead};
use triblespace_core::signing::{Signer, SigningPublicKey};

use crate::transport::PeerId;

/// Identity on a swarm health observation. A typed signing key handle and
/// a legacy endpoint remain distinct even if their 32 bytes coincide.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum HealthEndpoint {
    Legacy(Inline<inlineencodings::ED25519PublicKey>),
    Keyed(Principal),
}

impl From<VerifyingKey> for HealthEndpoint {
    fn from(key: VerifyingKey) -> Self {
        Self::Legacy(Inline::new(key.to_bytes()))
    }
}

impl HealthEndpoint {
    /// Preserve the endpoint kind while showing only the first six bytes.
    pub fn short_label(self) -> String {
        match self {
            Self::Legacy(key) => hex::encode(&key.raw[..6]),
            Self::Keyed(handle) => format!("keyed:{}", hex::encode(&handle.raw[..6])),
        }
    }
}

impl std::fmt::Display for HealthEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Legacy(key) => f.write_str(&hex::encode(key.raw)),
            Self::Keyed(handle) => write!(f, "keyed:{}", hex::encode(handle.raw)),
        }
    }
}

impl std::str::FromStr for HealthEndpoint {
    type Err = anyhow::Error;
    fn from_str(text: &str) -> anyhow::Result<Self> {
        let text = text.trim();
        let keyed = text.strip_prefix("keyed:");
        let mut bytes = [0; 32];
        hex::decode_to_slice(keyed.unwrap_or(text), &mut bytes).map_err(|_| {
            anyhow::anyhow!("expected 64 hex digits, prefixed with keyed: for a signing key handle")
        })?;
        Ok(if keyed.is_some() {
            Self::Keyed(Inline::new(bytes))
        } else {
            Self::Legacy(Inline::new(bytes))
        })
    }
}

#[test]
fn health_endpoint_kind_survives_text_round_trip() {
    let raw = "ab".repeat(32);
    let handle = format!("keyed:{raw}");
    let a: HealthEndpoint = raw.parse().unwrap();
    let b: HealthEndpoint = handle.parse().unwrap();
    assert_ne!(a, b);
    assert_eq!(a.short_label(), &raw[..12]);
    assert_eq!(b.short_label(), &handle[..18]);
    assert_eq!(a.to_string(), raw);
    assert_eq!(b.to_string(), handle);
    for bad in ["keyed:", "keyed:aa", "unknown:", "abcd"] {
        assert!(bad.parse::<HealthEndpoint>().is_err());
    }
}

pub const COLLECTION_NAME: &str = "swarm-health";
pub const DEFAULT_SCOPE_ID: Id = id_hex!("CF3A399CA5EB9BAAD5EF283002F5A4D3");
pub const KIND_REPORT: Id = id_hex!("D470B317FA1790BDB89C3D47921A4EEC");
pub const KIND_CONDITION: Id = id_hex!("6B8ECE083B6F850837A71FFE3ED155DA");
pub const KIND_ALERT: Id = id_hex!("50A83054AEDA2C4696137E4B61BC0701");
pub const KIND_RECOVERED: Id = id_hex!("83A44BA6C6BE2B782521A19418C0C9ED");
pub const HOST: Id = id_hex!("2F1E16D4B71DA46FB54F6A77E40E7BCA");
pub const STORE: Id = id_hex!("166B05676A0FE4BC203378C4E71B60EE");
pub const COLLECTION: Id = id_hex!("2FB954F7D9CC495DF420C9842E042409");
pub const DHT: Id = id_hex!("5E9E10B93F3D2C8A44AE94269B3E5EB8");
pub const CURRENT: Id = id_hex!("7550149E20D8658EB657FA51808D6797");
pub const PROGRESSING: Id = id_hex!("439306D0EA812CC42BA0113545FBBF4B");
pub const UNKNOWN: Id = id_hex!("1627047B72FDB5B071ABBC51C664909E");
pub const STALLED: Id = id_hex!("1DE9C9CA3F8A012F4EF2BDBA468BB9A5");

pub mod attrs {
    use super::*;

    attributes! {
        /// Observer anchor; its endpoint key is a separate queryable fact.
        "7021AD1FB8034F9ADB2A817B06B65498" as node: inlineencodings::GenId;
        "B96FB346494598B4EC8ADAF66DE8BE33" as endpoint: inlineencodings::ED25519PublicKey;
        /// Observer endpoint by the handle of its canonical signing-key blob
        /// (ML-DSA-44 / keyed successor of `endpoint`).
        /// Minted with `trible genid` on 2026-12-08: `50FAB97C42A634623A306AD05436066D`.
        "50FAB97C42A634623A306AD05436066D" as endpoint_key: Handle<SigningPublicKey>;
        /// One reporter process lifetime, not a replicated mutable generation.
        "54C94AC6FE045AA34AEF42BD522DBFA6" as session: inlineencodings::GenId;
        "FC4308E9B8914E09E38455F49FA0EA69" as collection: inlineencodings::Handle<blobencodings::SimpleArchive>;
        /// The remote peer's endpoint handle: the handle of its typed public-key
        /// blob, as gen-38 transports authenticate it. Minted 2026-12-04 with
        /// `trible genid`; it replaces the v5 `peer` (898F9988…), whose value was
        /// an Ed25519 transport key. The reporter's `endpoint` stays its
        /// Ed25519 pile authority, so a peer handle and a node key are not
        /// comparable values.
        "A0B3F0636DC1E112D06AD7D38DE1CED9" as peer: Handle<SigningPublicKey>;
        /// Report -> current condition episode (repeated).
        "1564F6960F06D906CD895A9D3C8522F4" as condition: inlineencodings::GenId;
        "FA15D65DEA8480F799AD9210D516DF16" as state: inlineencodings::GenId;
        /// Exact local blob count in the observer's frozen store snapshot.
        "8593367EF64B9466AA37ABAD8CEE1BD0" as resident_blobs: inlineencodings::U256BE;
        /// Locally observed collection-record leaves.
        "1B8BAA2BC79AF3981143A3B505C11080" as local_records: inlineencodings::U256BE;
        /// Grants over the collection in the local grant index.
        "E30053A332B8DE94643A05F9F6FC5455" as local_authorizations: inlineencodings::U256BE;
        /// Collection-record leaves of the peer's tree, as its last push that
        /// landed whole here carried them.
        "EBB986FACE961CB32B1276CCAF39A74D" as remote_records: inlineencodings::U256BE;
        /// Grants over the collection in the peer's standing listing.
        "CA19BB7964D2F6DD562416CC39CA13AA" as remote_authorizations: inlineencodings::U256BE;
        /// Opaque provider keys considered resident by the publication worker.
        "7ECCF364F3C49A7F14341786D9D4C601" as publication_keys: inlineencodings::U256BE;
        "C5FB5EBD91865A4FE7BA0AA9601CE165" as publication_startup_pending: inlineencodings::U256BE;
        "99D3AC84E6C66D7948323A5FBD23E36B" as publication_incremental_pending: inlineencodings::U256BE;
        "2EE8D9BB92F63B7E4DD85DE5DB28ED0F" as publication_renewal_remaining: inlineencodings::U256BE;
        "B261CB11C1221C0C730BA3261A7C8F7B" as publication_in_flight: inlineencodings::U256BE;
        "EB66C8D9ED7BE171C14B4F89527F7722" as publication_attempts: inlineencodings::U256BE;
        "519C3B9557ABCDBA9E998954DFA1D86B" as publication_acknowledged: inlineencodings::U256BE;
        "53FEF77F051518368F95D2D820B24BB0" as publication_rejected: inlineencodings::U256BE;
        "148A0E8E56CB3193316960D7B40F013C" as publication_unavailable: inlineencodings::U256BE;
    }
}

/// One component of a local observation; no global health bit is inferred.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Component {
    Host,
    Store,
    Collection,
    Dht,
}

impl Component {
    pub fn tag(self) -> Id {
        match self {
            Self::Host => HOST,
            Self::Store => STORE,
            Self::Collection => COLLECTION,
            Self::Dht => DHT,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Current,
    Progressing,
    Unknown,
    Stalled,
}

impl State {
    pub fn tag(self) -> Id {
        match self {
            Self::Current => CURRENT,
            Self::Progressing => PROGRESSING,
            Self::Unknown => UNKNOWN,
            Self::Stalled => STALLED,
        }
    }
}

/// One fresh measurement supplied by the network observer, not loaded state.
#[derive(Clone, Debug)]
pub struct Condition {
    pub component: Component,
    pub collection: Option<CollectionHandle>,
    /// The peer's endpoint handle; never read as a key.
    pub peer: Option<PeerId>,
    pub state: State,
    /// An actionable condition, after any startup/recovery grace period.
    pub alert: bool,
}

/// Optional quantitative evidence attached to one condition episode.
///
/// Absence remains distinct from zero: older reporters and components which
/// cannot observe a quantity must not be rendered as empty or complete.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Evidence {
    pub resident_blobs: Option<u64>,
    pub local_records: Option<u64>,
    pub local_authorizations: Option<u64>,
    pub remote_records: Option<u64>,
    pub remote_authorizations: Option<u64>,
    pub publication_keys: Option<u64>,
    pub publication_startup_pending: Option<u64>,
    pub publication_incremental_pending: Option<u64>,
    pub publication_renewal_remaining: Option<u64>,
    pub publication_in_flight: Option<u64>,
    pub publication_attempts: Option<u64>,
    pub publication_acknowledged: Option<u64>,
    pub publication_rejected: Option<u64>,
    pub publication_unavailable: Option<u64>,
}

/// A condition and the exact counters observed alongside it.
#[derive(Clone, Debug)]
pub struct Measurement {
    pub condition: Condition,
    pub evidence: Evidence,
}

/// Conservative reporting policy for a continuously running replica. These
/// durations are observer policy, not part of the collection or wire algebra.
pub const REPORT_EVERY: Duration = Duration::from_secs(60);
/// Default reader/comparison policy, not a lifetime asserted by the reporter.
pub const DEFAULT_MAX_AGE: Duration = Duration::from_secs(180);
pub const HOST_MAX_AGE: Duration = Duration::from_secs(30);
/// Two complete repair deadlines allow a cold/startup repair to finish.
pub const PROGRESS_GRACE: Duration = Duration::from_secs(600);

/// Interpret bounded runtime evidence, without causing any network work.
///
/// Pairs are per recently observed participant, never an assertion that
/// every node in a globally enumerable swarm has the same data. A confirmed
/// push is not a durability receipt. Unrelated local writes cannot postpone
/// a stalled-peer warning: a direction that ends well keeps its pair
/// progressing, one that does not for a whole grace stalls it.
pub fn conditions(
    health: &crate::health::HealthSnapshot,
    now: crate::clock::Mono,
) -> Vec<Condition> {
    use crate::health::PairState;

    let within = |at: Option<crate::clock::Mono>, duration| {
        at.is_some_and(|at| at <= now && now.duration_since(at) <= duration)
    };
    let starting = within(health.started_at, PROGRESS_GRACE);
    let host_fresh = health.is_fresh(now, HOST_MAX_AGE);
    let mut conditions = vec![Condition {
        component: Component::Host,
        collection: None,
        peer: None,
        state: if host_fresh {
            State::Current
        } else {
            State::Unknown
        },
        alert: !host_fresh
            && health.started_at.is_some()
            && !within(health.started_at, HOST_MAX_AGE),
    }];
    let store_current = health.store.serving_snapshot
        && within(health.store.last_snapshot_observed_at, HOST_MAX_AGE)
        && health.store.last_failure_at <= health.store.last_snapshot_observed_at;
    conditions.push(Condition {
        component: Component::Store,
        collection: None,
        peer: None,
        state: if store_current {
            State::Current
        } else {
            State::Unknown
        },
        alert: !store_current && !starting,
    });

    for collection in &health.collections {
        if collection.peers.is_empty() {
            conditions.push(Condition {
                component: Component::Collection,
                collection: Some(collection.collection),
                peer: None,
                state: State::Unknown,
                alert: !starting,
            });
        }
        for peer in &collection.peers {
            let state = match health.pair(collection.collection, peer.peer, now, DEFAULT_MAX_AGE) {
                PairState::Current => State::Current,
                PairState::Unknown => State::Unknown,
                PairState::Behind { pushes, receives } => {
                    // A direction stalls once nothing in it ended well for a
                    // whole grace, which the pair's first end starts.
                    let stalled = (pushes && !within(peer.pushes.last_ok_at, PROGRESS_GRACE))
                        || (receives && !within(peer.receives.last_ok_at, PROGRESS_GRACE));
                    if stalled && !within(peer.first_at, PROGRESS_GRACE) {
                        State::Stalled
                    } else {
                        State::Progressing
                    }
                }
            };
            conditions.push(Condition {
                component: Component::Collection,
                collection: Some(collection.collection),
                peer: Some(peer.peer),
                state,
                alert: state == State::Stalled,
            });
        }
    }

    let publication = &health.publication;
    let acknowledged = within(publication.last_acknowledged_at, PROGRESS_GRACE);
    let pending = publication.startup_pending + publication.incremental_pending;
    let expected = publication.resident > 0 && !publication.budget_exhausted;
    // Renewal is paced over hours. Silence while idle is not a failed probe;
    // only a continuous observed failure episode earns a stall warning.
    let outstanding = pending > 0 || publication.in_flight > 0;
    let no_progress_since = publication.unacknowledged_since.or_else(|| {
        outstanding
            .then_some(
                publication
                    .last_started_at
                    .max(publication.last_acknowledged_at)
                    .or(health.started_at),
            )
            .flatten()
    });
    let failed =
        no_progress_since.is_some_and(|at| at <= now && now.duration_since(at) > PROGRESS_GRACE);
    conditions.push(Condition {
        component: Component::Dht,
        collection: None,
        peer: None,
        state: if !expected {
            State::Unknown
        } else if acknowledged && !outstanding {
            State::Current
        } else if acknowledged || (outstanding && !failed) {
            State::Progressing
        } else if failed {
            State::Stalled
        } else {
            State::Unknown
        },
        alert: expected && failed,
    });
    conditions
}

/// Interpret qualitative conditions and retain their independently observed
/// counters. This does not turn pairwise roots into blob availability claims.
/// Of grant agreement only a collection's grant counts are recorded; the
/// per-resource agreement in [`crate::health::HealthSnapshot::grants`] and
/// its walk counters are runtime evidence, not persisted.
pub fn measurements(
    health: &crate::health::HealthSnapshot,
    now: crate::clock::Mono,
) -> Vec<Measurement> {
    conditions(health, now)
        .into_iter()
        .map(|condition| {
            let evidence = match condition.component {
                Component::Host => Evidence::default(),
                Component::Store => Evidence {
                    resident_blobs: Some(health.store.resident_blobs),
                    ..Evidence::default()
                },
                Component::Collection => {
                    let collection = condition.collection.and_then(|handle| {
                        health
                            .collections
                            .iter()
                            .find(|collection| collection.collection == handle)
                    });
                    let local = collection.and_then(|collection| collection.local_frontier);
                    // What the peer pushed that landed whole: the roots of
                    // its trees as the last landed push of each carried them.
                    let remote = condition.peer.as_ref().and_then(|peer| {
                        let entry = collection?.peers.iter().find(|entry| entry.peer == *peer)?;
                        Some(entry.received)
                    });
                    // Grant counts are the grant index's here and the peer's
                    // standing listing of C's grants.
                    let grants = condition.collection.and_then(|handle| {
                        health.grants.iter().find(|grants| grants.resource == handle)
                    });
                    let listed = condition.peer.as_ref().and_then(|peer| {
                        grants?.peers.iter().find(|listing| listing.peer == *peer)?.listed
                    });
                    Evidence {
                        local_records: local.map(|frontier| {
                            frontier.commits.leaf_count()
                                + frontier.derives.leaf_count()
                                + frontier.keyed.leaf_count()
                        }),
                        local_authorizations: grants.map(|grants| grants.local.leaf_count()),
                        remote_records: remote.and_then(|roots| {
                            Some(
                                roots.commits?.leaf_count()
                                    + roots.derives?.leaf_count()
                                    + roots.keyed?.leaf_count(),
                            )
                        }),
                        remote_authorizations: listed.map(|listed| listed.leaf_count()),
                        ..Evidence::default()
                    }
                }
                Component::Dht => {
                    let publication = &health.publication;
                    Evidence {
                        publication_keys: Some(publication.resident),
                        publication_startup_pending: Some(publication.startup_pending),
                        publication_incremental_pending: Some(publication.incremental_pending),
                        publication_renewal_remaining: Some(publication.renewal_remaining),
                        publication_in_flight: Some(
                            u64::try_from(publication.in_flight).unwrap_or(u64::MAX),
                        ),
                        publication_attempts: Some(publication.attempts),
                        publication_acknowledged: Some(publication.acknowledged),
                        publication_rejected: Some(publication.rejected),
                        publication_unavailable: Some(publication.unavailable),
                        ..Evidence::default()
                    }
                }
            };
            Measurement {
                condition,
                evidence,
            }
        })
        .collect()
}

const SUBJECT_KEY_LEN: usize = 1 + 1 + 32 + 1 + 32;
type SubjectKey = [u8; SUBJECT_KEY_LEN];

fn subject_key(
    component: Component,
    collection: Option<CollectionHandle>,
    peer: Option<PeerId>,
) -> SubjectKey {
    let mut key = [0u8; SUBJECT_KEY_LEN];
    key[0] = match component {
        Component::Host => 0,
        Component::Store => 1,
        Component::Collection => 2,
        Component::Dht => 3,
    };
    if let Some(handle) = collection {
        key[1] = 1;
        key[2..34].copy_from_slice(&handle.raw);
    }
    if let Some(peer) = peer {
        key[34] = 1;
        key[35..67].copy_from_slice(&peer);
    }
    key
}

#[derive(Clone)]
struct Episode {
    id: Id,
    state: State,
    alert: bool,
    recovered: bool,
    started_at: Inline<inlineencodings::NsTAIInterval>,
    evidence: Evidence,
    /// Full episode facts until the caller confirms publication via
    /// [`Recorder::confirm_published`]; `None` once durably committed so
    /// subsequent unchanged heartbeats emit only the 64-byte `condition` link.
    facts: Option<Fragment>,
}

/// Turns a process's own observations into facts. Only unchanged condition
/// episodes are retained in memory, so periodic heartbeats do not generate a
/// new Orient alert each time. Nothing is reconstructed into a shadow catalog.
pub struct Recorder {
    node_id: Id,
    node: Fragment,
    session: Id,
    episodes: PATCH<SUBJECT_KEY_LEN, IdentitySchema, Episode>,
}

/// The keyed `swarm-health` collection descriptor for the node whose key is
/// `key` (ML-DSA-44 READ and WRITE quorum bindings, threshold 1).
pub fn keyed_collection_descriptor(key: &Blob<SigningPublicKey>) -> Result<Fragment, BindingError> {
    let read = quorum_binding(entity! { capability_action: ACTION_READ }, [key.clone()], 1)?;
    let write = quorum_binding(entity! { capability_action: ACTION_WRITE }, [key.clone()], 1)?;
    Ok(descriptor::named_with_policies::<blobencodings::SimpleArchive>(
        COLLECTION_NAME,
        read + write,
    ))
}

/// The derived handle of the node's keyed `swarm-health` collection.
pub fn keyed_collection_handle(
    key: &Blob<SigningPublicKey>,
) -> Result<CollectionHandle, BindingError> {
    let descriptor = keyed_collection_descriptor(key)?;
    Ok(IntoBlob::<blobencodings::SimpleArchive>::to_blob(descriptor.facts().clone()).get_handle())
}

/// Whether `signer` is admitted to author keyed foundations on `collection` in
/// `snapshot` (via [`decide_keyed_writer`], refusing OPEN bindings).
pub fn keyed_writer_is_admitted<S: BlobStoreGet + KeyedProofRead>(
    snapshot: &S,
    collection: CollectionHandle,
    signer: &Signer,
) -> anyhow::Result<bool> {
    struct WithKey<'a, R> {
        reader: &'a R,
        key: Blob<SigningPublicKey>,
    }
    #[derive(Debug)]
    enum WithKeyError<Read, Decode> {
        Read(Read),
        Decode(Decode),
    }
    impl<Read: std::fmt::Display, Decode: std::fmt::Display> std::fmt::Display
        for WithKeyError<Read, Decode>
    {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Read(e) => e.fmt(f),
                Self::Decode(e) => write!(f, "signer key blob: {e}"),
            }
        }
    }
    impl<Read: std::error::Error, Decode: std::error::Error> std::error::Error
        for WithKeyError<Read, Decode>
    {
    }
    impl<R: BlobStoreGet> BlobStoreGet for WithKey<'_, R> {
        type GetError<E: std::error::Error + Send + Sync + 'static> =
            WithKeyError<R::GetError<E>, E>;

        fn get<T, Enc>(
            &self,
            handle: Inline<Handle<Enc>>,
        ) -> Result<T, Self::GetError<<T as TryFromBlob<Enc>>::Error>>
        where
            Enc: BlobEncoding + 'static,
            T: TryFromBlob<Enc>,
            Handle<Enc>: InlineEncoding,
        {
            if self.key.get_handle().raw == handle.raw {
                return T::try_from_blob(Blob::<Enc>::new(self.key.bytes.clone()))
                    .map_err(WithKeyError::Decode);
            }
            self.reader.get(handle).map_err(WithKeyError::Read)
        }
    }

    let proofs = snapshot
        .keyed_proofs(collection.into())
        .map_err(|e| anyhow::anyhow!("read keyed proofs for health collection: {e}"))?;
    let key = signer.public_key();
    let principal = key.get_handle();
    let reader = WithKey {
        reader: snapshot,
        key,
    };
    Ok(decide_keyed_writer(&reader, collection, principal, &proofs) == QuorumOutcome::Met)
}

impl Recorder {
    pub fn new(endpoint: VerifyingKey) -> Self {
        let node = entity! { attrs::endpoint: endpoint };
        let node_id = node.root().expect("node entity has one root");
        Self {
            node_id,
            node,
            session: genid().forget(),
            episodes: PATCH::new(),
        }
    }

    /// A recorder whose observer node is identified by its keyed signing-key
    /// handle ([`attrs::endpoint_key`]).
    pub fn new_keyed(endpoint: Principal) -> Self {
        let node = entity! { attrs::endpoint_key: endpoint };
        let node_id = node.root().expect("node entity has one root");
        Self {
            node_id,
            node,
            session: genid().forget(),
            episodes: PATCH::new(),
        }
    }

    /// Record that the most recently constructed heartbeat fragment was durably
    /// committed to the destination collection. Already-committed unchanged
    /// episodes are then referenced by ID alone on later heartbeats instead of
    /// re-emitting all of their attributes every minute. The single-trible
    /// observer node entity (`self.node`) stays inline on every heartbeat so a
    /// peer that receives a later report before an earlier one can still
    /// identify the observer's endpoint without waiting for older commits.
    ///
    /// Call this only after the commit succeeds; if a commit fails, leave it
    /// uncalled so the next heartbeat re-emits the unpublished facts.
    pub fn confirm_published(&mut self) {
        let unpublished: Vec<(SubjectKey, Episode)> = self
            .episodes
            .iter_entries_ordered()
            .filter(|(_, episode)| episode.facts.is_some())
            .map(|(key, episode)| {
                let mut settled = episode.clone();
                settled.facts = None;
                (*key, settled)
            })
            .collect();
        for (key, settled) in unpublished {
            self.episodes.replace(&Entry::with_value(&key, settled));
        }
    }

    /// Construct one heartbeat and its current conditions. Callers publish
    /// this whole fragment with their explicit local reporting signer.
    ///
    /// The report records only its creation time. Readers decide when its age
    /// makes it a stale-report attention event; producer expiry annotations do
    /// not control that policy. A fresh report uses its ALERT/RECOVERED IDs.
    /// Readers never need to invent an event identity or hash one for lookup.
    pub fn record(
        &mut self,
        at: Epoch,
        conditions: impl IntoIterator<Item = Condition>,
    ) -> anyhow::Result<Fragment> {
        self.record_measurements(
            at,
            conditions.into_iter().map(|condition| Measurement {
                condition,
                evidence: Evidence::default(),
            }),
        )
    }

    /// Construct one heartbeat with quantitative evidence. A counter change
    /// creates a fresh condition entity so the latest report never keeps stale
    /// measurements alive, while `started_at` continues to identify the same
    /// qualitative episode until state or alert status changes.
    pub fn record_measurements(
        &mut self,
        at: Epoch,
        measurements: impl IntoIterator<Item = Measurement>,
    ) -> anyhow::Result<Fragment> {
        let created = point(at)?;
        let mut next: PATCH<SUBJECT_KEY_LEN, IdentitySchema, Episode> = PATCH::new();
        for measurement in measurements {
            let condition = measurement.condition;
            let evidence = measurement.evidence;
            let subject = subject_key(condition.component, condition.collection, condition.peer);
            let previous = self.episodes.get(&subject);
            let same_episode = previous.is_some_and(|previous| {
                previous.state == condition.state && previous.alert == condition.alert
            });
            let episode = match previous {
                Some(previous) if same_episode && previous.evidence == evidence => previous.clone(),
                _ => {
                    // Recovery is evidence of a previously reported failure,
                    // not an alert on an ordinary healthy startup. Preserve it
                    // across counter-only condition replacements in this same
                    // episode, just as we preserve the episode start.
                    let recovered = if same_episode {
                        previous.is_some_and(|episode| episode.recovered)
                    } else {
                        previous.is_some_and(|episode| episode.alert)
                            && !condition.alert
                            && condition.state == State::Current
                    };
                    let started_at = if same_episode {
                        previous
                            .map(|episode| episode.started_at)
                            .expect("same episode has a previous observation")
                    } else {
                        created
                    };
                    let tags = [
                        Some(KIND_CONDITION),
                        Some(condition.component.tag()),
                        condition.alert.then_some(KIND_ALERT),
                        recovered.then_some(KIND_RECOVERED),
                    ];
                    let facts = entity! {
                        metadata::tag*: tags.into_iter().flatten(),
                        attrs::node: self.node_id,
                        attrs::session: &self.session,
                        attrs::collection?: condition.collection,
                        attrs::peer?: condition.peer.map(Principal::new),
                        attrs::state: &condition.state.tag(),
                        attrs::resident_blobs?: evidence.resident_blobs,
                        attrs::local_records?: evidence.local_records,
                        attrs::local_authorizations?: evidence.local_authorizations,
                        attrs::remote_records?: evidence.remote_records,
                        attrs::remote_authorizations?: evidence.remote_authorizations,
                        attrs::publication_keys?: evidence.publication_keys,
                        attrs::publication_startup_pending?: evidence.publication_startup_pending,
                        attrs::publication_incremental_pending?: evidence.publication_incremental_pending,
                        attrs::publication_renewal_remaining?: evidence.publication_renewal_remaining,
                        attrs::publication_in_flight?: evidence.publication_in_flight,
                        attrs::publication_attempts?: evidence.publication_attempts,
                        attrs::publication_acknowledged?: evidence.publication_acknowledged,
                        attrs::publication_rejected?: evidence.publication_rejected,
                        attrs::publication_unavailable?: evidence.publication_unavailable,
                        metadata::started_at: started_at,
                    };
                    let id = facts.root().expect("condition entity has one root");
                    Episode {
                        id,
                        state: condition.state,
                        alert: condition.alert,
                        recovered,
                        started_at,
                        evidence: evidence.clone(),
                        facts: Some(facts),
                    }
                }
            };
            next.replace(&Entry::with_value(&subject, episode));
        }
        self.episodes = next;
        let mut current = Fragment::empty();
        for (_, episode) in self.episodes.iter_entries_ordered() {
            match &episode.facts {
                Some(facts) => current += facts.clone(),
                None => {
                    current += Fragment::new(
                        [episode.id],
                        triblespace_core::trible::TribleSet::new(),
                    );
                }
            }
        }
        Ok(entity! {
            metadata::tag: &KIND_REPORT,
            attrs::node*: self.node.clone(),
            attrs::session: &self.session,
            metadata::created_at: created,
            attrs::condition*: current,
        })
    }
}

fn point(epoch: Epoch) -> anyhow::Result<Inline<inlineencodings::NsTAIInterval>> {
    (epoch, epoch)
        .try_to_inline()
        .map_err(|error| anyhow::anyhow!("encode health observation time: {error:?}"))
}

/// Queryable names for health tags, published alongside the first report.
pub fn vocabulary() -> Fragment {
    let mut facts = Fragment::empty();
    for (id, name) in [
        (KIND_REPORT, "swarm health report"),
        (KIND_CONDITION, "swarm health condition"),
        (KIND_ALERT, "needs attention"),
        (KIND_RECOVERED, "recovered"),
        (HOST, "network event loop"),
        (STORE, "local serving snapshot"),
        (COLLECTION, "collection record/proof repair"),
        (DHT, "DHT provider publication"),
        (CURRENT, "current"),
        (PROGRESSING, "catching up"),
        (UNKNOWN, "unknown"),
        (STALLED, "stalled"),
    ] {
        facts += entity! { ExclusiveId::force_ref(&id) @ metadata::name: name };
    }
    facts
}

#[cfg(test)]
mod tests {
    use super::*;
    use triblespace_core::macros::{find, pattern};

    fn observed(at: crate::clock::Mono) -> crate::health::HealthSnapshot {
        crate::health::HealthSnapshot {
            node: iroh_base::SecretKey::from_bytes(&[5; 32]).endpoint_id(),
            started_at: Some(at),
            observed_at: Some(at),
            store: crate::health::StoreHealth {
                last_snapshot_observed_at: Some(at),
                serving_snapshot: true,
                ..Default::default()
            },
            collections: Vec::new(),
            publication: crate::health::PublicationHealth::default(),
            blob_serving: crate::health::BlobServeHealth::default(),
            peerings: Vec::new(),
            grants: Vec::new(),
            named_unselected: Vec::new(),
        }
    }

    #[test]
    fn fresh_reporting_cannot_disguise_an_unpolled_host() {
        let at = crate::clock::mono_now();
        let mut health = observed(at);
        health.observed_at = None;
        let startup = super::conditions(&health, at + Duration::from_secs(1));
        let host = startup
            .iter()
            .find(|c| c.component == Component::Host)
            .unwrap();
        assert_eq!(host.state, State::Unknown);
        assert!(
            !host.alert,
            "give the loop time to publish its first observation"
        );
        let conditions = super::conditions(&health, at + Duration::from_secs(31));
        let host = conditions
            .iter()
            .find(|c| c.component == Component::Host)
            .unwrap();
        assert_eq!(host.state, State::Unknown);
        assert!(host.alert);
    }

    /// A pair of `health` sending and receiving C with `remote_key`, whose
    /// records tree is `frontier`, observed and serving at `now`.
    fn pair(
        at: crate::clock::Mono,
        now: crate::clock::Mono,
    ) -> (
        crate::health::Health,
        CollectionHandle,
        crate::transport::PeerId,
        crate::health::RepairFrontier,
    ) {
        use crate::health::{CollectionHealth, Health, PeeringHealth, RepairFrontier};
        use crate::patch_repair::PatchSummary;

        let mut sample = observed(at);
        sample.observed_at = Some(now);
        sample.store.last_snapshot_observed_at = Some(now);
        let collection = Inline::new([3; 32]);
        let remote_key = ed25519_dalek::SigningKey::from_bytes(&[7; 32])
            .verifying_key()
            .to_bytes();
        let frontier = RepairFrontier {
            wake_root: [5; 32],
            commits: PatchSummary::new(Some([5; 32]), 10).unwrap(),
            derives: PatchSummary::new(None, 0).unwrap(),
            keyed: PatchSummary::new(None, 0).unwrap(),
        };
        sample.collections.push(CollectionHealth {
            collection,
            local_frontier: Some(frontier),
            last_local_change_at: Some(at),
            peers: Vec::new(),
        });
        sample.peerings.push(PeeringHealth {
            collection,
            peer: remote_key,
            connection: 0,
            presented: Default::default(),
            asked: true,
            peered: true,
            sends: true,
            receives: true,
            solicited: true,
            refused_by_me: false,
            refused_by_them: false,
        });
        // Both sides hold the same two grants over C.
        let agreed = PatchSummary::new(Some([6; 32]), 2).unwrap();
        sample.grants.push(crate::health::GrantHealth {
            resource: collection,
            local: agreed,
            peers: vec![crate::health::GrantPeerHealth {
                peer: remote_key,
                listed: Some(agreed),
                ..Default::default()
            }],
        });
        let health = Health::new(sample.node);
        health.update(|value| *value = sample);
        (health, collection, remote_key, frontier)
    }

    /// Confirm both record trees of `frontier` and land receives at `at`.
    fn settle(
        health: &crate::health::Health,
        collection: CollectionHandle,
        peer: crate::transport::PeerId,
        frontier: crate::health::RepairFrontier,
        at: crate::clock::Mono,
    ) {
        use crate::walk::WalkKind;

        health.with_peer(collection, peer, |pair| {
            pair.pushed(at, WalkKind::Commit, frontier.commits, true);
            pair.pushed(at, WalkKind::Derive, frontier.derives, true);
            pair.received(at, WalkKind::Commit, Some(frontier.commits), true);
            pair.received(at, WalkKind::Derive, Some(frontier.derives), true);
            pair.received(at, WalkKind::KeyedFoundation, Some(frontier.keyed), true);
        });
    }

    fn collection_condition(health: &crate::health::Health, now: crate::clock::Mono) -> Condition {
        super::conditions(&health.snapshot(), now)
            .into_iter()
            .find(|condition| condition.component == Component::Collection)
            .unwrap()
    }

    /// Pushes that the peer never confirms, beside fresh local writes, stall
    /// the pair once the grace from its first end is over, and alert.
    #[test]
    fn fresh_local_writes_cannot_hide_a_stalled_pair() {
        use crate::walk::WalkKind;

        let at = crate::clock::mono_now();
        let now = at + PROGRESS_GRACE + Duration::from_secs(1);
        let (health, collection, remote_key, frontier) = pair(at, now);
        health.with_peer(collection, remote_key, |pair| {
            pair.pushed(at, WalkKind::Commit, frontier.commits, false);
            pair.received(at, WalkKind::Commit, None, true);
            pair.pushed(now, WalkKind::Commit, frontier.commits, false);
        });
        health.update(|health| health.collections[0].last_local_change_at = Some(now));
        let condition = collection_condition(&health, now);
        assert_eq!(condition.state, State::Stalled);
        assert!(condition.alert);
        // The remote roots are evidence only once a push landed whole.
        let measured = super::measurements(&health.snapshot(), now);
        let evidence = &measured
            .iter()
            .find(|measurement| measurement.condition.component == Component::Collection)
            .unwrap()
            .evidence;
        assert_eq!(evidence.local_records, Some(10));
        assert_eq!(evidence.remote_records, None);
    }

    #[test]
    fn an_aged_settled_pair_is_unknown_but_not_actionable() {
        let at = crate::clock::mono_now();
        let now = at + PROGRESS_GRACE + Duration::from_secs(1);
        let (health, collection, remote_key, frontier) = pair(at, now);
        settle(&health, collection, remote_key, frontier, at);
        let condition = collection_condition(&health, now);
        assert_eq!(condition.state, State::Unknown);
        assert!(!condition.alert);
    }

    /// A pair whose pushes keep confirming one write behind the frontier is
    /// catching up, however long that goes on; one confirmed at the frontier
    /// is current, and its remote roots are evidence.
    #[test]
    fn continuing_good_ends_keep_a_pair_progressing_and_the_frontier_makes_it_current() {
        use crate::health::RepairFrontier;
        use crate::patch_repair::PatchSummary;
        use crate::walk::WalkKind;

        let at = crate::clock::mono_now();
        let (health, collection, remote_key, frontier) = pair(at, at);
        settle(&health, collection, remote_key, frontier, at);
        for multiplier in 1..=3 {
            let now = at + PROGRESS_GRACE * multiplier + Duration::from_secs(1);
            let written = RepairFrontier {
                commits: PatchSummary::new(
                    Some([multiplier as u8; 32]),
                    10 + u64::from(multiplier),
                )
                .unwrap(),
                ..frontier
            };
            health.update(|sample| {
                sample.observed_at = Some(now);
                sample.store.last_snapshot_observed_at = Some(now);
                sample.collections[0].local_frontier = Some(written);
                sample.collections[0].last_local_change_at = Some(now);
            });
            // The push that ends now pinned the tree before this write.
            health.with_peer(collection, remote_key, |pair| {
                pair.pushed(now, WalkKind::Commit, frontier.commits, true);
                pair.received(now, WalkKind::Commit, Some(frontier.commits), true);
                pair.received(now, WalkKind::Derive, Some(frontier.derives), true);
                pair.received(now, WalkKind::KeyedFoundation, Some(frontier.keyed), true);
            });
            let condition = collection_condition(&health, now);
            assert_eq!(condition.state, State::Progressing);
            assert!(!condition.alert);

            health.with_peer(collection, remote_key, |pair| {
                pair.pushed(now, WalkKind::Commit, written.commits, true);
                pair.received(now, WalkKind::Commit, Some(written.commits), true);
            });
            let condition = collection_condition(&health, now);
            assert_eq!(condition.state, State::Current);
            assert!(!condition.alert);
            let measured = super::measurements(&health.snapshot(), now);
            let evidence = &measured
                .iter()
                .find(|measurement| measurement.condition.component == Component::Collection)
                .unwrap()
                .evidence;
            assert_eq!(evidence.remote_records, Some(10 + u64::from(multiplier)));
            assert_eq!(evidence.remote_authorizations, Some(2));
        }
    }

    /// A receive that fails for a whole grace stalls the pair while its
    /// pushes confirm; a later landed receive recovers it.
    #[test]
    fn a_failing_direction_stalls_until_a_later_good_end() {
        use crate::walk::WalkKind;

        let at = crate::clock::mono_now();
        let failed_at = at + PROGRESS_GRACE + Duration::from_secs(1);
        let (health, collection, remote_key, frontier) = pair(at, failed_at);
        health.with_peer(collection, remote_key, |pair| {
            pair.pushed(at, WalkKind::Commit, frontier.commits, true);
            pair.pushed(at, WalkKind::Derive, frontier.derives, true);
            pair.received(at, WalkKind::Commit, None, false);
            pair.pushed(failed_at, WalkKind::Commit, frontier.commits, true);
            pair.received(failed_at, WalkKind::Commit, None, false);
            pair.received(at, WalkKind::Derive, Some(frontier.derives), true);
            pair.received(at, WalkKind::KeyedFoundation, Some(frontier.keyed), true);
        });
        let condition = collection_condition(&health, failed_at);
        assert_eq!(condition.state, State::Stalled);
        assert!(condition.alert);

        let recovered_at = failed_at + Duration::from_secs(1);
        health.update(|health| {
            health.observed_at = Some(recovered_at);
            health.store.last_snapshot_observed_at = Some(recovered_at);
        });
        health.with_peer(collection, remote_key, |pair| {
            pair.received(
                recovered_at,
                WalkKind::Commit,
                Some(frontier.commits),
                true,
            );
            pair.received(recovered_at, WalkKind::Derive, Some(frontier.derives), true);
            pair.received(
                recovered_at,
                WalkKind::KeyedFoundation,
                Some(frontier.keyed),
                true,
            );
        });
        let condition = collection_condition(&health, recovered_at);
        assert_eq!(condition.state, State::Current);
        assert!(!condition.alert);
    }

    /// Authorization counts are the grant index's and the peer's listing
    /// for C. A pair agreeing on C's grants stays current past the default
    /// age with only its record trees exchanged since.
    #[test]
    fn authorization_counts_come_from_grant_agreement_which_needs_no_fresh_walk() {
        use crate::health::{GrantHealth, GrantPeerHealth};
        use crate::patch_repair::PatchSummary;
        use crate::walk::WalkKind;

        let at = crate::clock::mono_now();
        let later = at + Duration::from_secs(600);
        let (health, collection, remote_key, frontier) = pair(at, at);
        let local = PatchSummary::new(Some([6; 32]), 3).unwrap();
        let listed = PatchSummary::new(Some([6; 32]), 3).unwrap();
        health.update(|sample| {
            sample.grants = vec![GrantHealth {
                resource: collection,
                local,
                peers: vec![GrantPeerHealth {
                    peer: remote_key,
                    listed: Some(listed),
                    ..Default::default()
                }],
            }];
        });
        for when in [at, later] {
            health.update(|sample| {
                sample.observed_at = Some(when);
                sample.store.last_snapshot_observed_at = Some(when);
            });
            health.with_peer(collection, remote_key, |pair| {
                pair.pushed(when, WalkKind::Commit, frontier.commits, true);
                pair.pushed(when, WalkKind::Derive, frontier.derives, true);
                pair.received(when, WalkKind::Commit, Some(frontier.commits), true);
                pair.received(when, WalkKind::Derive, Some(frontier.derives), true);
                pair.received(when, WalkKind::KeyedFoundation, Some(frontier.keyed), true);
            });
            let condition = collection_condition(&health, when);
            assert_eq!(condition.state, State::Current, "{when:?}");
            let measured = super::measurements(&health.snapshot(), when);
            let evidence = &measured
                .iter()
                .find(|measurement| measurement.condition.component == Component::Collection)
                .unwrap()
                .evidence;
            assert_eq!(evidence.local_authorizations, Some(3));
            assert_eq!(evidence.remote_authorizations, Some(3));
        }
    }

    /// Both published record counts are of every record tree, keyed claims
    /// included: here and as the peer's landed pushes carried them.
    #[test]
    fn record_counts_include_keyed_claims() {
        use crate::health::RepairFrontier;
        use crate::patch_repair::PatchSummary;

        let at = crate::clock::mono_now();
        let (health, collection, remote_key, frontier) = pair(at, at);
        let keyed = RepairFrontier {
            derives: PatchSummary::new(Some([8; 32]), 2).unwrap(),
            keyed: PatchSummary::new(Some([9; 32]), 4).unwrap(),
            ..frontier
        };
        health.update(|sample| sample.collections[0].local_frontier = Some(keyed));
        settle(&health, collection, remote_key, keyed, at);
        let measured = super::measurements(&health.snapshot(), at);
        let evidence = &measured
            .iter()
            .find(|measurement| measurement.condition.component == Component::Collection)
            .unwrap()
            .evidence;
        assert_eq!(evidence.local_records, Some(10 + 2 + 4));
        assert_eq!(evidence.remote_records, Some(10 + 2 + 4));
    }

    #[test]
    fn idle_dht_renewal_is_unknown_not_a_failed_probe() {
        let at = crate::clock::mono_now();
        let now = at + Duration::from_secs(3600);
        let mut health = observed(at);
        health.observed_at = Some(now);
        health.store.last_snapshot_observed_at = Some(now);
        health.publication.resident = 1;
        health.publication.last_acknowledged_at = Some(at);
        health.publication.renewal_remaining = 1;
        let conditions = super::conditions(&health, now);
        let dht = conditions
            .iter()
            .find(|c| c.component == Component::Dht)
            .unwrap();
        assert_eq!(dht.state, State::Unknown);
        assert!(!dht.alert);
    }

    #[test]
    fn continuous_publication_failure_expires_its_grace_then_ack_recovers() {
        let at = crate::clock::mono_now();
        let mut health = observed(at);
        health.publication.resident = 1;
        health.publication.startup_pending = 1;
        health.publication.unacknowledged_since = Some(at);
        let soon = super::conditions(&health, at + Duration::from_secs(10));
        assert!(
            !soon
                .iter()
                .find(|c| c.component == Component::Dht)
                .unwrap()
                .alert
        );
        let now = at + PROGRESS_GRACE + Duration::from_secs(1);
        let late = super::conditions(&health, now);
        let dht = late.iter().find(|c| c.component == Component::Dht).unwrap();
        assert_eq!(dht.state, State::Stalled);
        assert!(dht.alert);
        health.publication.last_acknowledged_at = Some(now);
        health.publication.unacknowledged_since = None;
        health.publication.startup_pending = 0;
        let recovered = super::conditions(&health, now);
        let dht = recovered
            .iter()
            .find(|c| c.component == Component::Dht)
            .unwrap();
        assert_eq!(dht.state, State::Current);
        assert!(!dht.alert);
    }

    #[test]
    fn a_publication_that_never_completes_cannot_stay_progressing_forever() {
        let at = crate::clock::mono_now();
        let mut health = observed(at);
        health.publication.resident = 1;
        health.publication.in_flight = 1;
        health.publication.last_started_at = Some(at);
        let now = at + PROGRESS_GRACE + Duration::from_secs(1);
        let conditions = super::conditions(&health, now);
        let dht = conditions
            .iter()
            .find(|c| c.component == Component::Dht)
            .unwrap();
        assert_eq!(dht.state, State::Stalled);
        assert!(dht.alert);
    }

    fn condition(state: State, alert: bool) -> Condition {
        Condition {
            component: Component::Host,
            collection: None,
            peer: None,
            state,
            alert,
        }
    }

    fn conditions(facts: &Fragment, tag: Id) -> Vec<Id> {
        find!(id: Id, pattern!(facts.facts(), [{
            ?id @ metadata::tag: &KIND_CONDITION, metadata::tag: &tag,
        }]))
        .collect()
    }

    #[test]
    fn healthy_heartbeats_only_record_creation_time_and_remain_quiet() {
        let endpoint = ed25519_dalek::SigningKey::from_bytes(&[4; 32]).verifying_key();
        let mut recorder = Recorder::new(endpoint);
        let at = Epoch::from_unix_seconds(1_700_000_000.0);
        let first = recorder
            .record(at, [condition(State::Current, false)])
            .unwrap();
        let next = recorder
            .record(at + 60.0, [condition(State::Current, false)])
            .unwrap();
        assert_ne!(first.root(), next.root());
        assert_eq!(
            conditions(&first, KIND_CONDITION),
            conditions(&next, KIND_CONDITION)
        );
        assert_eq!(conditions(&first, KIND_CONDITION).len(), 1);
        for (facts, created) in [(&first, at), (&next, at + 60.0)] {
            let report = facts.root().expect("one report root");
            let created = created.to_tai_duration().total_nanoseconds();
            assert_eq!(
                find!(at: (i128, i128), pattern!(facts.facts(), [{
                    report @ metadata::created_at: ?at,
                }]))
                .collect::<Vec<_>>(),
                vec![(created, created)]
            );
            assert!(
                find!(expiry: (i128, i128), pattern!(facts.facts(), [{
                    report @ metadata::expires_at: ?expiry,
                }]))
                .next()
                .is_none()
            );
            assert!(conditions(facts, KIND_ALERT).is_empty());
            assert!(conditions(facts, KIND_RECOVERED).is_empty());
        }
    }

    #[test]
    fn heartbeat_changes_report_but_not_alert_episode() {
        let endpoint = ed25519_dalek::SigningKey::from_bytes(&[4; 32]).verifying_key();
        let mut recorder = Recorder::new(endpoint);
        let at = Epoch::from_unix_seconds(1_700_000_000.0);
        let first = recorder
            .record(at, [condition(State::Stalled, true)])
            .unwrap();
        let next = recorder
            .record(at + 60.0, [condition(State::Stalled, true)])
            .unwrap();
        assert_ne!(first.root(), next.root());
        assert_eq!(
            conditions(&first, KIND_ALERT),
            conditions(&next, KIND_ALERT)
        );
        assert_eq!(conditions(&first, KIND_ALERT).len(), 1);
    }

    #[test]
    fn changed_measurement_replaces_condition_inside_the_same_episode() {
        let endpoint = ed25519_dalek::SigningKey::from_bytes(&[4; 32]).verifying_key();
        let mut recorder = Recorder::new(endpoint);
        let at = Epoch::from_unix_seconds(1_700_000_000.0);
        let measurement = |resident_blobs| Measurement {
            condition: Condition {
                component: Component::Store,
                collection: None,
                peer: None,
                state: State::Current,
                alert: false,
            },
            evidence: Evidence {
                resident_blobs: Some(resident_blobs),
                ..Evidence::default()
            },
        };

        let first = recorder.record_measurements(at, [measurement(17)]).unwrap();
        let same = recorder
            .record_measurements(at + 60.0, [measurement(17)])
            .unwrap();
        let changed = recorder
            .record_measurements(at + 120.0, [measurement(18)])
            .unwrap();

        assert_eq!(
            conditions(&first, KIND_CONDITION),
            conditions(&same, KIND_CONDITION)
        );
        assert_ne!(
            conditions(&same, KIND_CONDITION),
            conditions(&changed, KIND_CONDITION)
        );
        let started = |facts: &Fragment| {
            let condition = conditions(facts, KIND_CONDITION)[0];
            find!(started: (i128, i128), pattern!(facts.facts(), [{
                condition @ metadata::started_at: ?started,
            }]))
            .collect::<Vec<_>>()
        };
        assert_eq!(started(&first), started(&same));
        assert_eq!(started(&same), started(&changed));
        let changed_condition = conditions(&changed, KIND_CONDITION)[0];
        assert_eq!(
            find!(count: u128, pattern!(changed.facts(), [{
                changed_condition @ attrs::resident_blobs: ?count,
            }]))
            .collect::<Vec<_>>(),
            vec![18]
        );
    }

    #[test]
    fn recovery_is_once_per_episode_and_restart_is_not_recovery() {
        let endpoint = ed25519_dalek::SigningKey::from_bytes(&[4; 32]).verifying_key();
        let mut recorder = Recorder::new(endpoint);
        let at = Epoch::from_unix_seconds(1_700_000_000.0);
        let initial = recorder
            .record(at, [condition(State::Current, false)])
            .unwrap();
        assert!(conditions(&initial, KIND_RECOVERED).is_empty());
        recorder
            .record(at + 1.0, [condition(State::Stalled, true)])
            .unwrap();
        let recovery = recorder
            .record(at + 2.0, [condition(State::Current, false)])
            .unwrap();
        let heartbeat = recorder
            .record(at + 3.0, [condition(State::Current, false)])
            .unwrap();
        assert_eq!(conditions(&recovery, KIND_RECOVERED).len(), 1);
        assert_eq!(
            conditions(&recovery, KIND_RECOVERED),
            conditions(&heartbeat, KIND_RECOVERED)
        );
        let failure = recorder
            .record(at + 4.0, [condition(State::Stalled, true)])
            .unwrap();
        assert_ne!(
            conditions(&failure, KIND_ALERT),
            conditions(&recovery, KIND_RECOVERED)
        );
        let unknown = recorder
            .record(at + 5.0, [condition(State::Unknown, false)])
            .unwrap();
        assert!(conditions(&unknown, KIND_RECOVERED).is_empty());
    }

    #[test]
    fn recovery_and_episode_start_survive_counter_changes() {
        let endpoint = ed25519_dalek::SigningKey::from_bytes(&[4; 32]).verifying_key();
        let mut recorder = Recorder::new(endpoint);
        let at = Epoch::from_unix_seconds(1_700_000_000.0);
        let measurement = |state, alert, resident_blobs| Measurement {
            condition: Condition {
                component: Component::Store,
                collection: None,
                peer: None,
                state,
                alert,
            },
            evidence: Evidence {
                resident_blobs: Some(resident_blobs),
                ..Evidence::default()
            },
        };
        recorder
            .record_measurements(at, [measurement(State::Stalled, true, 17)])
            .unwrap();
        let recovered = recorder
            .record_measurements(at + 1.0, [measurement(State::Current, false, 18)])
            .unwrap();
        let changed = recorder
            .record_measurements(at + 2.0, [measurement(State::Current, false, 19)])
            .unwrap();

        let recovered_id = conditions(&recovered, KIND_RECOVERED)[0];
        let changed_id = conditions(&changed, KIND_RECOVERED)[0];
        assert_ne!(recovered_id, changed_id);
        let started = |facts: &Fragment, condition| {
            find!(started: (i128, i128), pattern!(facts.facts(), [{
                condition @ metadata::started_at: ?started,
            }]))
            .collect::<Vec<_>>()
        };
        assert_eq!(
            started(&recovered, recovered_id),
            started(&changed, changed_id)
        );
    }

    #[test]
    fn confirm_published_omits_unchanged_episode_facts_with_identical_union_and_report_id() {
        let endpoint = ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key();
        let at = Epoch::from_unix_seconds(1_700_000_000.0);
        let measurements_at = |changed_count: u64| {
            (0..20u8)
                .map(|i| {
                    let mut raw = [0u8; 32];
                    raw[0] = i + 1;
                    Measurement {
                        condition: Condition {
                            component: Component::Collection,
                            collection: Some(CollectionHandle::new(raw)),
                            peer: Some([i + 100; 32]),
                            state: State::Current,
                            alert: false,
                        },
                        evidence: Evidence {
                            local_records: Some(if i == 0 { changed_count } else { 42 }),
                            local_authorizations: Some(3),
                            remote_records: Some(42),
                            remote_authorizations: Some(3),
                            ..Evidence::default()
                        },
                    }
                })
                .collect::<Vec<_>>()
        };

        // Reference recorder (never confirms publication -> re-emits full facts every tick).
        let mut full_rec = Recorder::new(endpoint);
        let mut delta_rec = Recorder::new(endpoint);
        // Align sessions so report IDs and unions are directly comparable.
        delta_rec.session = full_rec.session;

        let f1 = full_rec.record_measurements(at, measurements_at(1)).unwrap();
        let d1 = delta_rec.record_measurements(at, measurements_at(1)).unwrap();
        assert_eq!(d1.facts(), f1.facts());
        assert_eq!(d1.root(), f1.root());

        // Without confirm_published (simulating a failed commit), the next tick
        // still emits full facts so nothing can dangle.
        let f_retry = full_rec
            .record_measurements(at + 30.0, measurements_at(1))
            .unwrap();
        let d_retry = delta_rec
            .record_measurements(at + 30.0, measurements_at(1))
            .unwrap();
        assert_eq!(d_retry.facts(), f_retry.facts());

        // After confirming publication, an unchanged tick emits only the report
        // metadata + one `condition` link per episode (no redundant episode facts).
        delta_rec.confirm_published();
        let f2 = full_rec
            .record_measurements(at + 60.0, measurements_at(1))
            .unwrap();
        let d2 = delta_rec
            .record_measurements(at + 60.0, measurements_at(1))
            .unwrap();
        assert_eq!(d2.root(), f2.root());
        assert!(
            d2.facts().len() * 5 < f2.facts().len(),
            "expected >5x fewer tribles on unchanged heartbeat: delta={} full={}",
            d2.facts().len(),
            f2.facts().len()
        );
        // Reading ONLY the later delta heartbeat (before union with d1) must
        // still resolve the observer node's endpoint so partial-sync consumers
        // never drop the observer.
        let d2_endpoints: Vec<VerifyingKey> = find!(
            ep: VerifyingKey,
            pattern!(d2.facts(), [
                { _?report @ metadata::tag: &KIND_REPORT, attrs::node: _?node },
                { _?node @ attrs::endpoint: ?ep },
            ])
        )
        .collect();
        assert_eq!(d2_endpoints, vec![endpoint]);

        // Verify the same later-only endpoint visibility for keyed recorders.
        let keyed_principal = Principal::new([0xA5; 32]);
        let mut keyed_rec = Recorder::new_keyed(keyed_principal);
        let _k1 = keyed_rec
            .record_measurements(at, measurements_at(1))
            .unwrap();
        keyed_rec.confirm_published();
        let k2 = keyed_rec
            .record_measurements(at + 60.0, measurements_at(1))
            .unwrap();
        let k2_principals: Vec<Principal> = find!(
            key: Principal,
            pattern!(k2.facts(), [
                { _?report @ metadata::tag: &KIND_REPORT, attrs::node: _?node },
                { _?node @ attrs::endpoint_key: ?key },
            ])
        )
        .collect();
        assert_eq!(k2_principals, vec![keyed_principal]);

        let mut full_union = f1.facts().clone();
        full_union += f2.facts().clone();
        let mut delta_union = d1.facts().clone();
        delta_union += d2.facts().clone();
        assert_eq!(delta_union, full_union);

        // When 1 of 20 episodes changes, only that 1 episode's facts are emitted
        // alongside ID references for the 19 unchanged episodes, and the union
        // stays trible-for-trible identical.
        delta_rec.confirm_published();
        let f3 = full_rec
            .record_measurements(at + 120.0, measurements_at(2))
            .unwrap();
        let d3 = delta_rec
            .record_measurements(at + 120.0, measurements_at(2))
            .unwrap();
        assert_eq!(d3.root(), f3.root());
        assert!(
            d3.facts().len() * 4 < f3.facts().len(),
            "expected >4x fewer tribles with 1/20 changed: delta={} full={}",
            d3.facts().len(),
            f3.facts().len()
        );
        full_union += f3.facts().clone();
        delta_union += d3.facts().clone();
        assert_eq!(delta_union, full_union);
    }
}
