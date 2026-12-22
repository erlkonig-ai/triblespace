//! Peer-layer mesh discovery and zero-forwarding NAT rendezvous (`iroh-mesh`),
//! mounted beside OS DNS-SD and configured relays on the sync endpoint.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use iroh::protocol::RouterBuilder;
use iroh_base::{EndpointAddr, EndpointId, TransportAddr};
use iroh_mesh::rendezvous::Status as RendezvousStatus;
use iroh_mesh::{
    Contact, Invite, MESH_ALPN, Mesh, MeshConfig, MeshError, MeshLookup, NoContacts,
    RENDEZVOUS_ALPN, Rendezvous, RendezvousConfig, node::direct_addr,
};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::host::MeshPeerConfig;

/// Minimum wait before renewing an accepted mesh introduction.
const MIN_INTRODUCE_RENEW: Duration = Duration::from_secs(15);
/// Maximum wait before renewing an accepted mesh introduction.
const MAX_INTRODUCE_RENEW: Duration = Duration::from_secs(240);
/// Backoff when a seed refuses an introduction because it could not dial back
/// (ordinary when this node sits behind a NAT).
const DIAL_BACK_FAILED_RETRY: Duration = Duration::from_secs(60);
/// Wait when a seed explicitly does not offer introductions or rendezvous.
const NOT_OFFERED_RETRY: Duration = Duration::from_secs(300);
/// Backoff ladder for transient seed dial / stream errors.
const RETRY_BACKOFF: [Duration; 5] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(30),
];

fn seed_addr(invite: &Invite) -> EndpointAddr {
    EndpointAddr::from_parts(
        invite.id,
        invite.addrs.iter().copied().map(TransportAddr::Ip),
    )
}

/// Live `iroh-mesh` + `Rendezvous` runtime attached to an [`IrohTransport`].
pub(super) struct MeshState {
    mesh: Mesh,
    rendezvous: Rendezvous,
    seeds: Vec<Invite>,
    scope: iroh_mesh::Scope,
    keepers: Mutex<Vec<JoinHandle<()>>>,
}

impl MeshState {
    /// Pin configured seeds in a [`MeshLookup`], attach it to `ep`, mount
    /// `MESH_ALPN` and `RENDEZVOUS_ALPN` on `router`, and start background
    /// introduction + rendezvous registration keepers for remote seeds.
    pub(super) fn attach(
        ep: &iroh::Endpoint,
        router: RouterBuilder,
        cfg: &MeshPeerConfig,
    ) -> (Arc<Self>, RouterBuilder) {
        let local = ep.id();
        let lookup = MeshLookup::default();
        let mut remote_seeds = Vec::new();
        for seed in &cfg.seeds {
            if seed.id == local || seed.addrs.is_empty() {
                continue;
            }
            lookup.pin(seed.id, seed.addrs.iter().copied());
            remote_seeds.push(seed.clone());
        }
        if let Ok(services) = ep.address_lookup() {
            services.add(lookup.clone());
        }
        let mesh = Mesh::new(
            ep.clone(),
            lookup,
            Arc::new(NoContacts),
            MeshConfig {
                scope: cfg.scope,
                accept_introductions: cfg.accept_introductions,
                ..MeshConfig::default()
            },
        );
        let rendezvous = Rendezvous::new(
            ep.clone(),
            RendezvousConfig {
                scope: cfg.scope,
                accept_registrations: cfg.accept_registrations,
                ..RendezvousConfig::default()
            },
        );
        let router = router
            .accept(MESH_ALPN, mesh.clone())
            .accept(RENDEZVOUS_ALPN, rendezvous.clone());

        let mut keepers = Vec::with_capacity(remote_seeds.len() * 2);
        for seed in &remote_seeds {
            keepers.push(spawn_introduce_keeper(mesh.clone(), seed.clone()));
            keepers.push(spawn_rendezvous_keeper(rendezvous.clone(), seed.clone()));
        }

        let state = Arc::new(Self {
            mesh,
            rendezvous,
            seeds: remote_seeds,
            scope: cfg.scope,
            keepers: Mutex::new(keepers),
        });
        (state, router)
    }

    /// Abort all background seed keepers so held rendezvous connections close
    /// before router shutdown.
    pub(super) fn stop(&self) {
        let handles = std::mem::take(&mut *self.keepers.lock().expect("mesh keepers lock"));
        for handle in handles {
            handle.abort();
        }
    }

    /// Discover `target` through the mesh (`FIND_PEERS`) and, if no direct
    /// verified route connects, ask configured seeds for a zero-forwarding
    /// `Rendezvous` NAT punch.
    ///
    /// Dials discovered addresses explicitly in `EndpointAddr` rather than
    /// relying on a fresh `AddressLookup::resolve` pass, because a concurrent
    /// `OsDnsSd` browse holds iroh's lookup stream open for `LOOKUP_DURATION`
    /// (10 s) and suppresses re-polling `MeshLookup` on the same target.
    pub(super) async fn dial_fallback(
        &self,
        target: EndpointId,
        alpn: &[u8],
    ) -> Result<iroh::endpoint::Connection, MeshError> {
        let local = self.mesh.endpoint().id();
        let mut last_err = MeshError::Unreachable;

        let cached = self
            .mesh
            .lookup()
            .addrs(target, Instant::now(), SystemTime::now());
        if !cached.is_empty() {
            let to = EndpointAddr::from_parts(target, cached.into_iter().map(TransportAddr::Ip));
            match self.mesh.dial(to, alpn).await {
                Ok(conn) => return Ok(conn),
                Err(err) => last_err = err,
            }
        }

        // Bounded iterative FIND_PEERS starting from pinned seeds and verified
        // peers. Each hit for `target` dials its admitted addresses directly.
        let mut asked: HashSet<EndpointId> = HashSet::from([local, target]);
        let mut queue: Vec<EndpointAddr> = self
            .seeds
            .iter()
            .filter(|s| s.id != local && s.id != target)
            .map(seed_addr)
            .collect();
        let mut hops = 0usize;
        while let Some(peer) = queue.pop() {
            if !asked.insert(peer.id) {
                continue;
            }
            hops += 1;
            if hops > 16 {
                break;
            }
            match self.mesh.find_peers(peer, target).await {
                Ok(entries) => {
                    let mut target_addrs: Vec<SocketAddr> = Vec::new();
                    for entry in entries {
                        let id = EndpointId::from_raw(entry.id);
                        if id == target {
                            for a in entry.addrs {
                                if !target_addrs.contains(&a) {
                                    target_addrs.push(a);
                                }
                            }
                        } else if !asked.contains(&id) && !entry.addrs.is_empty() {
                            queue.push(EndpointAddr::from_parts(
                                id,
                                entry.addrs.into_iter().map(TransportAddr::Ip),
                            ));
                        }
                    }
                    if !target_addrs.is_empty() {
                        let to = EndpointAddr::from_parts(
                            target,
                            target_addrs.into_iter().map(TransportAddr::Ip),
                        );
                        match self.mesh.dial(to, alpn).await {
                            Ok(conn) => return Ok(conn),
                            Err(err) => last_err = err,
                        }
                    }
                }
                Err(err) => last_err = err,
            }
        }
        for seed in &self.seeds {
            if seed.id == local || seed.id == target {
                continue;
            }
            match self
                .rendezvous
                .connect_via(seed_addr(seed), target, alpn)
                .await
            {
                Ok(conn) => {
                    if let Some(addr) = direct_addr(&conn).and_then(|a| self.scope.admit(a)) {
                        self.mesh.lookup().note_reached(Contact {
                            id: conn.remote_id(),
                            addr,
                            observed: SystemTime::now(),
                        });
                    }
                    return Ok(conn);
                }
                Err(err) => {
                    debug!(
                        target: "triblespace_net::handoff",
                        peer = %target.fmt_short(),
                        seed = %seed.id.fmt_short(),
                        %err,
                        "mesh rendezvous connect_via failed"
                    );
                    last_err = err;
                }
            }
        }
        Err(last_err)
    }

    #[cfg(test)]
    pub(super) fn verified_len(&self) -> usize {
        self.mesh.verified_len()
    }

    #[cfg(test)]
    pub(super) fn registered_len(&self) -> usize {
        self.rendezvous.registered_len()
    }
}

impl Drop for MeshState {
    fn drop(&mut self) {
        self.stop();
    }
}

fn spawn_introduce_keeper(mesh: Mesh, seed: Invite) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut attempt: usize = 0;
        loop {
            let wait = match mesh.introduce(seed_addr(&seed)).await {
                Ok(intro) => {
                    attempt = 0;
                    debug!(
                        target: "triblespace_net::handoff",
                        seed = %seed.id.fmt_short(),
                        observed = %intro.observed,
                        remaining_secs = intro.remaining.as_secs(),
                        "mesh introduction accepted"
                    );
                    (intro.remaining / 2).clamp(MIN_INTRODUCE_RENEW, MAX_INTRODUCE_RENEW)
                }
                Err(MeshError::Refused(iroh_mesh::wire::Status::NotOffered)) => {
                    attempt = 0;
                    NOT_OFFERED_RETRY
                }
                Err(MeshError::Refused(iroh_mesh::wire::Status::DialBackFailed)) => {
                    attempt = 0;
                    debug!(
                        target: "triblespace_net::handoff",
                        seed = %seed.id.fmt_short(),
                        "mesh seed dial-back failed; relying on rendezvous registration"
                    );
                    DIAL_BACK_FAILED_RETRY
                }
                Err(err) => {
                    let delay = RETRY_BACKOFF[attempt.min(RETRY_BACKOFF.len() - 1)];
                    attempt = attempt.saturating_add(1);
                    debug!(
                        target: "triblespace_net::handoff",
                        seed = %seed.id.fmt_short(),
                        %err,
                        retry_secs = delay.as_secs(),
                        "mesh introduction retry scheduled"
                    );
                    delay
                }
            };
            tokio::time::sleep(wait).await;
        }
    })
}

fn spawn_rendezvous_keeper(rendezvous: Rendezvous, seed: Invite) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut attempt: usize = 0;
        loop {
            let wait = match rendezvous.register(seed_addr(&seed)).await {
                Ok(reg) => {
                    attempt = 0;
                    debug!(
                        target: "triblespace_net::handoff",
                        seed = %seed.id.fmt_short(),
                        observed = %reg.observed,
                        "mesh rendezvous registration active"
                    );
                    reg.closed().await;
                    RETRY_BACKOFF[0]
                }
                Err(MeshError::RendezvousRefused(RendezvousStatus::NotOffered)) => {
                    attempt = 0;
                    NOT_OFFERED_RETRY
                }
                Err(err) => {
                    let delay = RETRY_BACKOFF[attempt.min(RETRY_BACKOFF.len() - 1)];
                    attempt = attempt.saturating_add(1);
                    debug!(
                        target: "triblespace_net::handoff",
                        seed = %seed.id.fmt_short(),
                        %err,
                        retry_secs = delay.as_secs(),
                        "mesh rendezvous registration retry scheduled"
                    );
                    delay
                }
            };
            tokio::time::sleep(wait).await;
        }
    })
}
