//! Production [`Transport`] adapter over iroh QUIC.
//!
//! Everything iroh-specific that used to live inline in the host
//! loop's startup — endpoint building (typed identity, relay map, CA
//! roots, OS DNS-SD address lookup) and protocol-handler registration — happens in
//! [`bind`], which returns the transport-agnostic [`Harness`] the host loop
//! runs against. Both directions verify the authenticated typed key before forwarding.

use std::sync::Arc;

use futures::StreamExt;
use iroh_base::{EndpointAddr, EndpointId, IdentityScheme};
use tokio::sync::mpsc;
use tracing::{Instrument as _, debug, warn};

mod dnssd;
mod mesh;

use super::{Alpn, Conn, Harness, Incoming, PeerId, Transport};
use crate::host::{MeshPeerConfig, PeerConfig, ServedProtocol};

/// Capacity for the inbound-connection channel. Inbound connection forwarding
/// fails closed when this queue is full so
/// router handler tasks cannot accumulate behind an awaited send.
const CHANNEL_CAP: usize = 64;

/// The protocol ALPN forwarded into the host loop.
const FORWARDED_ALPNS: [Alpn; 1] = [crate::protocol::PILE_SYNC_ALPN];

/// Only forward identities whose authenticated key and endpoint handle
/// agree with core. The protocol is fixed before we choose a verifier.
/// Collection admission checks the authenticated principal separately.
const UNSUPPORTED_IDENTITY: u32 = 0x39;

fn supported_peer(conn: &iroh::endpoint::Connection) -> bool {
    use triblespace_core::blob::{Blob, TryFromBlob};
    use triblespace_core::signing::{PublicKey, SigningPublicKey, SCHEME_ED25519, SCHEME_ML_DSA_44};
    let scheme = match conn.remote_scheme() {
        IdentityScheme::Ed25519 => SCHEME_ED25519,
        IdentityScheme::MlDsa44 => SCHEME_ML_DSA_44,
        _ => return false,
    };
    let blob = Blob::<SigningPublicKey>::new(anybytes::Bytes::from_source(
        conn.remote_public_key_blob().to_vec(),
    ));
    blob.get_handle().raw == *conn.remote_id().as_bytes()
        && PublicKey::try_from_blob(blob)
            .is_ok_and(|key| key.scheme() == scheme.raw() && key.validate().is_ok())
}

#[derive(Clone)]
pub struct IrohTransport {
    ep: iroh::Endpoint,
    /// Keeps the router (and through it the registered protocol handlers)
    /// alive for the transport's lifetime. The host loop never touches these;
    /// they exist below the seam.
    _alive: Arc<Anchors>,
}

impl IrohTransport {
    /// The endpoint the transport runs on.
    pub fn endpoint(&self) -> &iroh::Endpoint {
        &self.ep
    }

    /// Tell the endpoint where `address`'s endpoint listens, beside what
    /// discovery finds. A host learns its pile's sync daemon this way, and a
    /// test can give a loopback peer's address the same way.
    pub fn learn(&self, address: EndpointAddr) {
        use iroh::address_lookup::{EndpointInfo, MemoryLookup};
        match self.ep.address_lookup() {
            Ok(services) => services.add(MemoryLookup::from_endpoint_info([EndpointInfo::from(
                address,
            )])),
            Err(error) => warn!(%error, "endpoint closed; address not learned"),
        }
    }
}

/// Owner of everything that must not drop while the node runs.
/// Head-start given to ordinary direct/LAN/shared-relay `Endpoint::connect`
/// before launching parallel `iroh-mesh` `FIND_PEERS` / `Rendezvous` fallback.
/// Fast local and shared-relay dials complete well inside this window with
/// zero mesh packets sent; mismatched-relay or no-mDNS cold dials do not wait
/// for a full QUIC idle timeout.
const MESH_FALLBACK_HEAD_START: std::time::Duration = std::time::Duration::from_millis(150);

struct Anchors {
    _router: iroh::protocol::Router,
    /// Runtime that owns the endpoint and router. Outbound handshakes are
    /// spawned here so cancelling a caller does not drop iroh's `Connecting`
    /// future before endpoint shutdown has observed and closed it.
    _runtime: tokio::runtime::Handle,
    /// Optional peer-layer mesh (`iroh-mesh` + `Rendezvous`) mounted beside
    /// OS DNS-SD and configured relays.
    mesh: Option<Arc<mesh::MeshState>>,
}

#[derive(Clone)]
pub struct IrohConn(pub iroh::endpoint::Connection);

impl super::SendStream for iroh::endpoint::SendStream {
    fn reset(&mut self, code: u32) {
        // An already finished or reset stream has nothing left to abandon.
        let _ = iroh::endpoint::SendStream::reset(self, code.into());
    }

    /// The owned buffer goes to the stream as it is. `write_many_chunks`
    /// takes a fully written chunk out of the slice (leaving `bytes` empty)
    /// and splits a partly written one in place (leaving the unwritten
    /// suffix), and is cancel safe. noq may copy and coalesce small chunks
    /// into its send buffer and can retain a larger owned chunk as it is,
    /// holding its owner until the bytes are acknowledged or abandoned.
    fn write_owned<'a>(&'a mut self, bytes: &'a mut bytes::Bytes) -> super::WriteOwned<'a> {
        Box::pin(async move {
            if bytes.is_empty() {
                return Ok(0);
            }
            let mut chunks: &mut [bytes::Bytes] = std::slice::from_mut(bytes);
            self.write_many_chunks(&mut chunks)
                .await
                .map_err(std::io::Error::from)
        })
    }
}

impl super::RecvStream for iroh::endpoint::RecvStream {
    fn stop(&mut self, code: u32) {
        let _ = iroh::endpoint::RecvStream::stop(self, code.into());
    }
}

impl Conn for IrohConn {
    type SendHalf = iroh::endpoint::SendStream;
    type RecvHalf = iroh::endpoint::RecvStream;

    fn remote_id(&self) -> PeerId {
        *self.0.remote_id().as_bytes()
    }

    fn remote_key(&self) -> Option<Arc<[u8]>> {
        supported_peer(&self.0).then(|| Arc::from(self.0.remote_public_key_blob()))
    }

    async fn open_bi(&self) -> anyhow::Result<(Self::SendHalf, Self::RecvHalf)> {
        self.0
            .open_bi()
            .await
            .map_err(|e| anyhow::anyhow!("open_bi: {e}"))
    }

    async fn accept_bi(&self) -> Option<(Self::SendHalf, Self::RecvHalf)> {
        self.0.accept_bi().await.ok()
    }

    fn close(&self, code: u32, reason: &[u8]) {
        self.0.close(code.into(), reason);
    }
}

impl Transport for IrohTransport {
    type Conn = IrohConn;

    fn local_id(&self) -> PeerId {
        *self.ep.id().as_bytes()
    }

    async fn dial(&self, peer: PeerId, alpn: Alpn) -> anyhow::Result<Self::Conn> {
        anyhow::ensure!(alpn == crate::protocol::PILE_SYNC_ALPN, "unsupported sync protocol");
        // A peer id is a key handle, dialled as one: never read as a key.
        let id = EndpointId::from_raw(peer);
        let conn = if let Some(mesh) = self._alive.mesh.clone() {
            let (direct_tx, mut direct_rx) = tokio::sync::oneshot::channel();
            let ep = self.ep.clone();
            self._alive._runtime.spawn(async move {
                debug!(target: "triblespace_net::handoff", peer = %id, "iroh outbound connection started");
                let result = ep.connect(id, alpn).await;
                match &result {
                    Ok(connection) => debug!(
                        target: "triblespace_net::handoff",
                        peer = %id,
                        connection = connection.stable_id(),
                        "iroh outbound connection registered"
                    ),
                    Err(error) => debug!(target: "triblespace_net::handoff", peer = %id, %error, "iroh outbound connection failed"),
                }
                if let Err(Ok(superseded)) = direct_tx.send(result) {
                    superseded.close(0u32.into(), b"superseded");
                }
            });

            // Give direct/LAN/shared-relay a short head-start so local dials
            // send zero mesh packets.
            let direct_err = match tokio::time::timeout(MESH_FALLBACK_HEAD_START, &mut direct_rx).await {
                Ok(Ok(Ok(conn))) => Some(Ok(conn)),
                Ok(Ok(Err(err))) => Some(Err(anyhow::anyhow!("connect: {err}"))),
                Ok(Err(_)) => Some(Err(anyhow::anyhow!("connect task closed"))),
                Err(_) => None,
            };

            match direct_err {
                Some(Ok(conn)) => conn,
                direct_early => {
                    let (mesh_tx, mesh_rx) = tokio::sync::oneshot::channel();
                    self._alive._runtime.spawn(async move {
                        let result = mesh.dial_fallback(id, alpn).await;
                        if let Err(Ok(superseded)) = mesh_tx.send(result) {
                            superseded.close(0u32.into(), b"superseded");
                        }
                    });
                    if let Some(Err(d_err)) = direct_early {
                        match mesh_rx.await {
                            Ok(Ok(conn)) => conn,
                            Ok(Err(m_err)) => anyhow::bail!("{d_err}; mesh fallback: {m_err}"),
                            Err(_) => anyhow::bail!("{d_err}; mesh fallback task closed"),
                        }
                    } else {
                        tokio::pin!(mesh_rx);
                        let mut direct_done: Option<anyhow::Error> = None;
                        let mut mesh_done: Option<String> = None;
                        loop {
                            tokio::select! {
                                res = &mut direct_rx, if direct_done.is_none() => match res {
                                    Ok(Ok(conn)) => break conn,
                                    Ok(Err(err)) => {
                                        direct_done = Some(anyhow::anyhow!("connect: {err}"));
                                        if let Some(m_err) = mesh_done.take() {
                                            anyhow::bail!("{}; mesh fallback: {m_err}", direct_done.unwrap());
                                        }
                                    }
                                    Err(_) => {
                                        direct_done = Some(anyhow::anyhow!("connect task closed"));
                                        if let Some(m_err) = mesh_done.take() {
                                            anyhow::bail!("{}; mesh fallback: {m_err}", direct_done.unwrap());
                                        }
                                    }
                                },
                                res = &mut mesh_rx, if mesh_done.is_none() => match res {
                                    Ok(Ok(conn)) => break conn,
                                    Ok(Err(err)) => {
                                        mesh_done = Some(err.to_string());
                                        if let Some(d_err) = direct_done.take() {
                                            anyhow::bail!("{d_err}; mesh fallback: {}", mesh_done.unwrap());
                                        }
                                    }
                                    Err(_) => {
                                        mesh_done = Some("task closed".to_string());
                                        if let Some(d_err) = direct_done.take() {
                                            anyhow::bail!("{d_err}; mesh fallback: {}", mesh_done.unwrap());
                                        }
                                    }
                                },
                            }
                        }
                    }
                }
            }
        } else {
            let ep = self.ep.clone();
            let connect = self._alive._runtime.spawn(async move {
                debug!(target: "triblespace_net::handoff", peer = %id, "iroh outbound connection started");
                let result = ep.connect(id, alpn).await;
                match &result {
                    Ok(connection) => debug!(
                        target: "triblespace_net::handoff",
                        peer = %id,
                        connection = connection.stable_id(),
                        "iroh outbound connection registered"
                    ),
                    Err(error) => debug!(target: "triblespace_net::handoff", peer = %id, %error, "iroh outbound connection failed"),
                }
                result
            });
            connect
                .await
                .map_err(|e| anyhow::anyhow!("connect task: {e}"))?
                .map_err(|e| anyhow::anyhow!("connect: {e}"))?
        };
        if !supported_peer(&conn) {
            conn.close(UNSUPPORTED_IDENTITY.into(), b"unsupported sync identity");
            anyhow::bail!(
                "peer {id} authenticated with {:?}; unsupported sync identity",
                conn.remote_scheme()
            );
        }
        // Subscribe before taking the snapshot so a selection change between
        // the two operations is observed rather than silently lost.
        let mut path_events = conn.path_events();
        let paths = conn.paths();
        if let Some(path) = paths.iter().find(|path| path.is_selected()) {
            tracing::info!(
                peer = %conn.remote_id(),
                remote = ?path.remote_addr(),
                direct = path.is_ip(),
                "iroh connection selected path"
            );
        }
        let remote_id = conn.remote_id();
        tokio::spawn(async move {
            while let Some(event) = path_events.next().await {
                match event {
                    iroh::endpoint::PathEvent::Selected {
                        id,
                        remote_addr,
                        local_addr,
                        ..
                    } => tracing::info!(
                        peer = %remote_id,
                        ?id,
                        remote = ?remote_addr,
                        local = ?local_addr,
                        direct = remote_addr.is_ip(),
                        "iroh connection selected path changed"
                    ),
                    iroh::endpoint::PathEvent::Lagged { missed, .. } => tracing::warn!(
                        peer = %remote_id,
                        missed,
                        "iroh connection path observer lagged"
                    ),
                    _ => {}
                }
            }
        });
        Ok(IrohConn(conn))
    }

    async fn shutdown(&self) {
        if let Some(mesh) = &self._alive.mesh {
            mesh.stop();
        }
        // The router owns the endpoint accept loop and performs the required
        // ordering: stop protocol handlers, cancel accepts, then await
        // Endpoint::close. Closing the endpoint directly while the router is
        // still accepting can deadlock shutdown.
        if let Err(error) = self._alive._router.shutdown().await {
            warn!(%error, "iroh router shutdown failed");
        }
    }
}

/// Thin `ProtocolHandler` that forwards accepted connections (tagged
/// with their ALPN) into the harness channel. The host loop owns the
/// conversation from there.
///
/// The handler returns as soon as the connection is forwarded; the
/// `Connection` is internally reference-counted, so the clone living
/// in the channel (and later in the host's per-connection task) keeps
/// it alive after the router's accept task completes.
#[derive(Clone)]
struct ForwardHandler {
    alpn: Alpn,
    tx: mpsc::Sender<Incoming<IrohConn>>,
}

impl std::fmt::Debug for ForwardHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardHandler").finish()
    }
}

impl iroh::protocol::ProtocolHandler for ForwardHandler {
    async fn on_accepting(
        &self,
        accepting: iroh::endpoint::Accepting,
    ) -> Result<iroh::endpoint::Connection, iroh::protocol::AcceptError> {
        // ALPN selection precedes this hook, but a successful QUIC handshake
        // does not yet mean iroh has registered the connection with its socket
        // actor. Keep that handoff visible without changing its cancellation
        // or acceptance semantics.
        let span = tracing::debug_span!(
            target: "triblespace_net::handoff",
            "iroh_accept",
            alpn = %String::from_utf8_lossy(self.alpn),
            remote = ?accepting.remote_addr(),
        )
        .or_current();
        async move {
            debug!(target: "triblespace_net::handoff", "awaiting iroh connection completion");
            let connection = accepting.await?;
            debug!(
                target: "triblespace_net::handoff",
                peer = %connection.remote_id(),
                connection = connection.stable_id(),
                "iroh connection registered; protocol handler ready"
            );
            Ok(connection)
        }
        .instrument(span)
        .await
    }

    async fn accept(
        &self,
        connection: iroh::endpoint::Connection,
    ) -> Result<(), iroh::protocol::AcceptError> {
        let peer = connection.remote_id();
        let connection_id = connection.stable_id();
        if !supported_peer(&connection) {
            // Refused before the host sees it: no stream is accepted.
            warn!(%peer, scheme = ?connection.remote_scheme(), "refusing an unsupported sync identity");
            connection.close(UNSUPPORTED_IDENTITY.into(), b"unsupported sync identity");
            return Ok(());
        }
        let incoming = Incoming {
            alpn: self.alpn,
            conn: IrohConn(connection),
        };
        match self.tx.try_send(incoming) {
            Ok(()) => debug!(
                target: "triblespace_net::handoff",
                %peer,
                connection = connection_id,
                "iroh connection forwarded to host"
            ),
            Err(tokio::sync::mpsc::error::TrySendError::Full(incoming)) => {
                warn!(%peer, connection = connection_id, "inbound connection queue full; rejecting connection");
                incoming
                    .conn
                    .close(1, b"inbound connection queue capacity exceeded");
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(incoming)) => {
                debug!(target: "triblespace_net::handoff", %peer, "inbound host queue closed");
                incoming
                    .conn
                    .close(1, b"inbound connection handler stopped");
            }
        }
        Ok(())
    }
}

/// Build one ordinary internet-capable iroh endpoint.
///
/// Binding is deliberately not gated on [`iroh::Endpoint::online`]. A relay
/// outage must not prevent a node with a usable direct route from starting;
/// relay selection and address publication continue in iroh's background
/// tasks after this function returns.
///
/// Provenance label for addresses suggested by [`ConfiguredRelayLookup`].
const CONFIGURED_RELAY_PROVENANCE: &str = "configured-relay";

/// Fallback address lookup that tries this node's configured relays for any
/// remote endpoint handle, alongside OS DNS-SD and learned direct addresses.
///
/// When two peers share a configured relay (for example
/// `https://bootstrap.erlkonig.ai`) and have no usable local route — no OS
/// DNS-SD daemon, different networks, or client-isolated Wi-Fi — iroh can
/// still dial by bare handle through the shared relay and upgrade to a direct
/// path whenever one becomes reachable.
#[derive(Clone, Debug)]
struct ConfiguredRelayLookup {
    local: EndpointId,
    relays: Vec<iroh::RelayUrl>,
}

impl ConfiguredRelayLookup {
    fn new(local: EndpointId, relays: &[iroh::RelayUrl]) -> Self {
        let mut deduped = Vec::with_capacity(relays.len());
        for url in relays {
            if !deduped.contains(url) {
                deduped.push(url.clone());
            }
        }
        Self {
            local,
            relays: deduped,
        }
    }
}

impl iroh::address_lookup::AddressLookup for ConfiguredRelayLookup {
    fn publish(&self, _data: &iroh::address_lookup::EndpointData) {}

    fn resolve(
        &self,
        id: EndpointId,
    ) -> Option<
        futures::stream::BoxStream<
            'static,
            Result<iroh::address_lookup::Item, iroh::address_lookup::Error>,
        >,
    > {
        if id == self.local || self.relays.is_empty() {
            return None;
        }
        let addr = EndpointAddr::from_parts(
            id,
            self.relays
                .iter()
                .cloned()
                .map(iroh_base::TransportAddr::Relay),
        );
        let item = iroh::address_lookup::Item::new(
            iroh::address_lookup::EndpointInfo::from(addr),
            CONFIGURED_RELAY_PROVENANCE,
            None,
        );
        Some(Box::pin(futures::stream::once(async move { Ok(item) })))
    }
}

/// Peers on local networks find this endpoint through the OS DNS-SD daemon
/// ([`dnssd`]) when it listens on every interface, and peers sharing any
/// configured relay can dial each other by handle through
/// [`ConfiguredRelayLookup`] even when no local route exists.
async fn bind_n0_endpoint(
    builder: iroh::endpoint::Builder,
    relays: &[iroh::RelayUrl],
) -> anyhow::Result<iroh::Endpoint> {
    let ep = builder
        .bind()
        .await
        .map_err(|error| anyhow::anyhow!("iroh endpoint bind: {error}"))?;

    if let Ok(lookups) = ep.address_lookup() {
        lookups.add(dnssd::OsDnsSd::start(ep.id(), &ep.bound_sockets()));
        if !relays.is_empty() {
            lookups.add(ConfiguredRelayLookup::new(ep.id(), relays));
        }
    }
    Ok(ep)
}

/// The ALPNs the node itself speaks, which a [`ServedProtocol`] may not claim:
/// pile sync, and the mesh and rendezvous handlers a mesh attaches.
fn reserved_alpns() -> [&'static [u8]; 3] {
    [
        crate::protocol::PILE_SYNC_ALPN,
        iroh_mesh::MESH_ALPN,
        iroh_mesh::RENDEZVOUS_ALPN,
    ]
}

/// Refuse a protocol list the router would silently rewrite: an empty ALPN,
/// one the node speaks itself, or the same ALPN twice (a later registration
/// replaces an earlier one).
pub fn check_served_protocols(protocols: &[ServedProtocol]) -> anyhow::Result<()> {
    let mut seen = std::collections::HashSet::new();
    for protocol in protocols {
        let alpn = protocol.alpn.as_slice();
        anyhow::ensure!(!alpn.is_empty(), "a served protocol needs an ALPN");
        anyhow::ensure!(
            !reserved_alpns().contains(&alpn),
            "ALPN {:?} is the node's own",
            String::from_utf8_lossy(alpn)
        );
        anyhow::ensure!(
            seen.insert(alpn),
            "ALPN {:?} is served twice",
            String::from_utf8_lossy(alpn)
        );
    }
    Ok(())
}

/// Hands an established connection on a [`ServedProtocol`]'s ALPN to its
/// owner, after the same identity check sync connections get.
#[derive(Clone)]
struct ServedHandler(ServedProtocol);

impl std::fmt::Debug for ServedHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl iroh::protocol::ProtocolHandler for ServedHandler {
    async fn accept(
        &self,
        connection: iroh::endpoint::Connection,
    ) -> Result<(), iroh::protocol::AcceptError> {
        if !supported_peer(&connection) {
            warn!(
                peer = %connection.remote_id(),
                alpn = %String::from_utf8_lossy(&self.0.alpn),
                "refusing an unsupported identity"
            );
            connection.close(UNSUPPORTED_IDENTITY.into(), b"unsupported identity");
            return Ok(());
        }
        (self.0.accept)(connection);
        Ok(())
    }
}

/// The rustls provider for every TLS session the sync endpoint makes: its
/// QUIC connections and its relay HTTPS.
///
/// aws-lc-rs, with the hybrid post-quantum key exchange X25519MLKEM768 offered
/// first and plain X25519 second. A peer that also offers the hybrid group
/// agrees on it, so traffic recorded today cannot be decrypted later by
/// breaking X25519 alone. A peer that only knows X25519, such as one built on
/// iroh's ring preset, still completes a handshake, on X25519. Authentication
/// uses the configured typed identity.
pub fn transport_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519],
        ..default_provider()
    })
}

/// The relay mode for the configured relays: exactly those, or none at all.
///
/// Stock n0 relays refuse the fork's handle protocol, so n0's map is never a
/// fallback: with no relay configured, relays are off. The relays carry no QUIC
/// address discovery: our relay doesn't serve it (its UDP port stays closed),
/// and a bare URL would otherwise ask for it.
pub(crate) fn relay_mode(relays: &[iroh::RelayUrl]) -> iroh::RelayMode {
    if relays.is_empty() {
        iroh::RelayMode::Disabled
    } else {
        iroh::RelayMode::Custom(
            relays
                .iter()
                .map(|url| iroh::RelayConfig::new(url.clone(), None))
                .collect(),
        )
    }
}

/// Use a typed identity,
/// the hybrid key-exchange provider, the configured relays, and no pkarr.
///
/// The fork refuses pkarr publishing (pkarr names an endpoint by raw Ed25519
/// key, and ids here are key handles), so this starts from iroh's minimal
/// preset rather than N0. LAN peers are found through the OS DNS-SD daemon
/// ([`bind_n0_endpoint`]). Relay certificates are checked against the system
/// roots.
///
/// Authorization and inventory-reconciliation semantics are layered above this builder;
/// neither a direct address nor relay reachability grants an operation.
fn n0_endpoint_builder(
    identity: impl Into<iroh::Identity>,
    relays: &[iroh::RelayUrl],
) -> iroh::endpoint::Builder {
    iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .crypto_provider(transport_crypto_provider())
        .identity(identity)
        .ca_tls_config(iroh::tls::CaTlsConfig::system())
        .relay_mode(relay_mode(relays))
}

/// Build the production transport: bind the ordinary iroh endpoint, register
/// the protocol-forwarding handler, and spawn the router.
///
/// Binding failure is returned to the caller so constructing a production
/// peer can never appear to succeed with an already-dead network thread.
pub async fn bind(
    identity: impl Into<iroh::Identity>,
    config: &PeerConfig,
) -> anyhow::Result<Harness<IrohTransport>> {
    bind_serving(identity, config, &[]).await
}

/// [`bind`], with the endpoint also serving `protocols` beside pile sync.
pub async fn bind_serving(
    identity: impl Into<iroh::Identity>,
    config: &PeerConfig,
    protocols: &[ServedProtocol],
) -> anyhow::Result<Harness<IrohTransport>> {
    check_served_protocols(protocols)?;
    let mut builder = n0_endpoint_builder(identity, &config.relays);
    if let Some(addr) = config.bind {
        // Exactly this socket: the default wildcard sockets are dropped.
        builder = builder
            .clear_ip_transports()
            .bind_addr(addr)
            .map_err(|error| anyhow::anyhow!("iroh bind address {addr}: {error}"))?;
    }
    let ep = bind_n0_endpoint(builder, &config.relays).await?;
    Ok(bind_with_endpoint_mesh_and_protocols(ep, config.mesh.as_ref(), protocols).await)
}

/// Wire the protocol forwarder and router over an already-bound endpoint, then
/// return the [`Harness`] the host loop runs against.
///
/// Factored out of [`bind`] so a caller can supply its own endpoint —
/// notably an `iroh::test_utils` `TestNetwork` endpoint for integration
/// tests that wire two real `Peer`s over a virtual transport (no relays,
/// no DNS), the way the real-transport integration tests do.
pub async fn bind_with_endpoint(ep: iroh::Endpoint) -> Harness<IrohTransport> {
    bind_with_endpoint_and_mesh(ep, None).await
}

/// Like [`bind_with_endpoint`], optionally attaching `iroh-mesh` (`Mesh` +
/// `Rendezvous` + `MeshLookup`) to the endpoint and its router.
pub async fn bind_with_endpoint_and_mesh(
    ep: iroh::Endpoint,
    mesh_cfg: Option<&MeshPeerConfig>,
) -> Harness<IrohTransport> {
    bind_with_endpoint_mesh_and_protocols(ep, mesh_cfg, &[]).await
}

/// Like [`bind_with_endpoint_and_mesh`], also serving `protocols`. Private:
/// its only production caller is [`bind_serving`], which has already run
/// [`check_served_protocols`]. Registering them first keeps pile sync's
/// handler in place, but with the mesh off nothing else occupies the mesh
/// and rendezvous names, so the check is what keeps those reserved.
async fn bind_with_endpoint_mesh_and_protocols(
    ep: iroh::Endpoint,
    mesh_cfg: Option<&MeshPeerConfig>,
    protocols: &[ServedProtocol],
) -> Harness<IrohTransport> {
    use iroh::protocol::Router;

    let mut router_builder = Router::builder(ep.clone());
    for protocol in protocols {
        router_builder = router_builder.accept(&protocol.alpn, ServedHandler(protocol.clone()));
    }

    // Protocol ALPNs forward into the harness channel; the host loop
    // dispatches them to the protocol handlers above the seam.
    let (inc_tx, inc_rx) = mpsc::channel::<Incoming<IrohConn>>(CHANNEL_CAP);
    for alpn in FORWARDED_ALPNS {
        router_builder = router_builder.accept(
            alpn,
            ForwardHandler {
                alpn,
                tx: inc_tx.clone(),
            },
        );
    }

    let mesh = if let Some(cfg) = mesh_cfg {
        let (state, rb) = mesh::MeshState::attach(&ep, router_builder, cfg);
        router_builder = rb;
        Some(state)
    } else {
        None
    };

    let router = router_builder.spawn();

    let transport = IrohTransport {
        ep,
        _alive: Arc::new(Anchors {
            _router: router,
            _runtime: tokio::runtime::Handle::current(),
            mesh,
        }),
    };

    Harness {
        transport,
        incoming: inc_rx,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use iroh_base::{SecretKey, TransportAddr};
    use iroh::MlDsa44SecretKey;

    use super::*;
    use crate::protocol::PILE_SYNC_ALPN;

    fn ml(byte: u8) -> MlDsa44SecretKey {
        MlDsa44SecretKey::from_seed(&[byte; 32]).unwrap()
    }

    /// An ML-DSA-44 endpoint on one loopback socket that finds no address by
    /// itself: no relay and no address lookup.
    async fn loopback(byte: u8) -> iroh::Endpoint {
        iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .crypto_provider(transport_crypto_provider())
            .identity(ml(byte))
            .relay_mode(iroh::RelayMode::Disabled)
            .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
            .clear_address_lookup()
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
            .unwrap()
            .bind()
            .await
            .unwrap()
    }

    type Accepted = mpsc::UnboundedReceiver<iroh::endpoint::Connection>;

    /// A [`ServedProtocol`] whose accepted connections arrive on a channel.
    fn served(alpn: &[u8]) -> (ServedProtocol, Accepted) {
        let (tx, rx) = mpsc::unbounded_channel();
        let protocol = ServedProtocol {
            alpn: alpn.to_vec(),
            accept: Arc::new(move |connection| {
                let _ = tx.send(connection);
            }),
        };
        (protocol, rx)
    }

    #[test]
    fn served_protocols_may_not_claim_the_nodes_own_alpns_or_repeat() {
        let ok = [served(b"organ-live/1").0, served(b"other/1").0];
        assert!(check_served_protocols(&ok).is_ok());
        for alpn in reserved_alpns() {
            assert!(check_served_protocols(&[served(alpn).0]).is_err());
        }
        assert!(check_served_protocols(&[served(b"").0]).is_err());
        let twice = [served(b"organ-live/1").0, served(b"organ-live/1").0];
        assert!(check_served_protocols(&twice).is_err());
    }

    /// The node's one endpoint serves another protocol beside sync: a
    /// connection on that ALPN reaches its owner authenticated as the dialler,
    /// while a sync connection on the same endpoint still reaches the host.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_served_protocol_shares_the_sync_endpoint() {
        const ALPN: &[u8] = b"/triblespace/served-test/0";
        let (protocol, mut accepted) = served(ALPN);
        let mut listener =
            bind_with_endpoint_mesh_and_protocols(loopback(0x71).await, None, &[protocol]).await;
        let dialler = loopback(0x72).await;
        let addr = EndpointAddr::from_parts(
            listener.transport.endpoint().id(),
            listener
                .transport
                .endpoint()
                .bound_sockets()
                .into_iter()
                .map(TransportAddr::Ip),
        );
        let deadline = Duration::from_secs(10);

        let served_conn = tokio::time::timeout(deadline, dialler.connect(addr.clone(), ALPN))
            .await
            .expect("dial within the deadline")
            .expect("the served ALPN is offered");
        let owned = tokio::time::timeout(deadline, accepted.recv())
            .await
            .expect("handed over within the deadline")
            .expect("the owner received the connection");
        assert_eq!(owned.remote_id(), dialler.id());
        assert_eq!(owned.alpn(), ALPN);

        let sync_conn = tokio::time::timeout(deadline, dialler.connect(addr, PILE_SYNC_ALPN))
            .await
            .expect("dial within the deadline")
            .expect("sync is still offered");
        let incoming = tokio::time::timeout(deadline, listener.incoming.recv())
            .await
            .expect("forwarded within the deadline")
            .expect("the host received the sync connection");
        assert_eq!(incoming.alpn, PILE_SYNC_ALPN);
        assert_eq!(incoming.conn.0.remote_id(), dialler.id());
        assert!(
            accepted.try_recv().is_err(),
            "sync never reaches the served owner"
        );

        served_conn.close(0u32.into(), b"done");
        sync_conn.close(0u32.into(), b"done");
        owned.close(0u32.into(), b"done");
        incoming.conn.close(0, b"done");
        dialler.close().await;
        listener.transport.shutdown().await;
    }

    /// No relay given: relays are off, not n0's.
    #[test]
    fn no_relay_given_means_relays_disabled() {
        assert!(matches!(relay_mode(&[]), iroh::RelayMode::Disabled));
    }

    /// Relays given: exactly those, nothing of n0's map.
    #[test]
    fn the_given_relays_and_only_those() {
        let ours: Vec<iroh::RelayUrl> = ["https://relay-a.example.org", "https://relay-b.example.org"]
            .iter()
            .map(|u| u.parse().unwrap())
            .collect();
        let iroh::RelayMode::Custom(map) = relay_mode(&ours) else {
            panic!("given relays are a custom map");
        };
        let mut urls = map.urls::<Vec<_>>();
        urls.sort();
        assert_eq!(urls, ours);
    }

    /// Given relays do not ask for QUIC address discovery: our relay serves no QAD
    /// endpoint, and its UDP port stays closed.
    #[test]
    fn given_relays_ask_for_no_quic_address_discovery() {
        let ours: Vec<iroh::RelayUrl> = ["https://relay-a.example.org", "https://relay-b.example.org"]
            .iter()
            .map(|u| u.parse().unwrap())
            .collect();
        let iroh::RelayMode::Custom(map) = relay_mode(&ours) else {
            panic!("given relays are a custom map");
        };
        for url in &ours {
            let relay = map.get(url).expect("each given relay is in the map");
            assert!(relay.quic.is_none(), "{url} asks for QAD: {:?}", relay.quic);
        }
    }

    /// A dial by key goes where the transport learned the key listens: the
    /// addresses a daemon recorded in its pile, or a test's loopback socket.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dial_by_key_goes_to_the_learned_address() {
        let listener = bind_with_endpoint(loopback(1).await).await;
        let dialler = bind_with_endpoint(loopback(2).await).await;
        let id = listener.transport.local_id();
        let deadline = Duration::from_secs(5);
        let unknown =
            tokio::time::timeout(deadline, dialler.transport.dial(id, PILE_SYNC_ALPN)).await;
        assert!(
            !matches!(unknown, Ok(Ok(_))),
            "nothing told the dialler where the listener is"
        );
        dialler.transport.learn(EndpointAddr::from_parts(
            EndpointId::from_raw(id),
            listener
                .transport
                .endpoint()
                .bound_sockets()
                .into_iter()
                .map(TransportAddr::Ip),
        ));
        let conn = tokio::time::timeout(deadline, dialler.transport.dial(id, PILE_SYNC_ALPN))
            .await
            .expect("the learned address answers")
            .unwrap();
        assert_eq!(conn.remote_id(), id);
        dialler.transport.shutdown().await;
        listener.transport.shutdown().await;
    }

    /// The QUIC override of `write_owned`: a buffer larger than the stream
    /// accepts at once is written in order across several calls, a fully
    /// written buffer is left empty (or the caller would write it again), and
    /// FIN after the owned writes ends the stream where the bytes end.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn owned_writes_reach_the_peer_in_order_and_empty_the_buffer() {
        use tokio::io::AsyncWriteExt as _;

        use crate::transport::SendStream as _;

        let mut listener = bind_with_endpoint(loopback(3).await).await;
        let dialler = bind_with_endpoint(loopback(4).await).await;
        let id = listener.transport.local_id();
        dialler.transport.learn(EndpointAddr::from_parts(
            EndpointId::from_raw(id),
            listener
                .transport
                .endpoint()
                .bound_sockets()
                .into_iter()
                .map(TransportAddr::Ip),
        ));
        let deadline = Duration::from_secs(10);
        let conn = tokio::time::timeout(deadline, dialler.transport.dial(id, PILE_SYNC_ALPN))
            .await
            .unwrap()
            .unwrap();
        let payload: Vec<u8> = (0..8 << 20).map(|i: u32| (i % 251) as u8).collect();
        let expected = payload.clone();
        let reader = tokio::spawn(async move {
            let incoming = listener.incoming.recv().await.unwrap();
            let (_send, mut recv) = incoming.conn.accept_bi().await.unwrap();
            let mut got = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut recv, &mut got).await.unwrap();
            (got, listener)
        });
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        let mut owned = bytes::Bytes::from(payload);
        let mut calls = 0;
        while !owned.is_empty() {
            let before = owned.len();
            let written = tokio::time::timeout(deadline, send.write_owned(&mut owned))
                .await
                .unwrap()
                .unwrap();
            assert!(written > 0);
            assert_eq!(owned.len(), before - written, "advanced by exactly what was written");
            calls += 1;
        }
        assert_eq!(send.write_owned(&mut owned).await.unwrap(), 0);
        send.shutdown().await.unwrap();
        let (got, listener) = tokio::time::timeout(deadline, reader).await.unwrap().unwrap();
        assert_eq!(got.len(), expected.len());
        assert!(got == expected, "bytes arrive in order, once");
        assert!(calls > 1, "8 MiB exceeds one write's stream credit");
        dialler.transport.shutdown().await;
        listener.transport.shutdown().await;
    }

    /// The ALPN the key-exchange tests below speak; nothing reads its streams.
    const KX_TEST_ALPN: &[u8] = b"/triblespace/kx-test/0";

    /// Bind `builder` to one loopback socket, with no relay and no address
    /// lookup, accepting [`KX_TEST_ALPN`]. Only reachability is overridden:
    /// the crypto provider is whatever `builder` already carries.
    async fn kx_loopback(builder: iroh::endpoint::Builder) -> iroh::Endpoint {
        builder
            .relay_mode(iroh::RelayMode::Disabled)
            .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
            .clear_address_lookup()
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
            .unwrap()
            .alpns(vec![KX_TEST_ALPN.to_vec()])
            .bind()
            .await
            .unwrap()
    }

    /// The production builder, as `bind` starts from it.
    async fn kx_production(byte: u8) -> iroh::Endpoint {
        kx_loopback(n0_endpoint_builder(ml(byte), &[])).await
    }

    /// Model the original ring-only peer explicitly. Iroh 1.7's N0 preset
    /// enables hybrid key exchange by default, even with the ring backend.
    async fn kx_ring_preset(byte: u8) -> iroh::Endpoint {
        kx_loopback(
            iroh::Endpoint::builder(iroh::endpoint::presets::N0)
                .crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .secret_key(SecretKey::from_bytes(&[byte; 32])),
        )
        .await
    }

    /// The key-exchange group rustls negotiated for `conn`, read from the
    /// handshake data noq records once the TLS handshake has completed.
    fn negotiated_group(conn: &iroh::endpoint::Connection) -> Option<rustls::NamedGroup> {
        conn.handshake_data()
            .expect("an established connection has handshake data")
            .downcast::<noq_proto::crypto::rustls::HandshakeData>()
            .expect("iroh connections use noq's rustls session")
            .negotiated_key_exchange_group
    }

    /// Dial `listener` from `dialler` over loopback QUIC and return the group
    /// each side negotiated: (dialler's view, listener's view).
    async fn kx_handshake(
        dialler: &iroh::Endpoint,
        listener: &iroh::Endpoint,
    ) -> (Option<rustls::NamedGroup>, Option<rustls::NamedGroup>) {
        let (dialled, accepted, _) = kx_handshake_schemes(dialler, listener).await;
        (dialled, accepted)
    }

    /// [`kx_handshake`], also returning the identity scheme each side
    /// authenticated the other with: (dialler's view, listener's view).
    async fn kx_handshake_schemes(
        dialler: &iroh::Endpoint,
        listener: &iroh::Endpoint,
    ) -> (
        Option<rustls::NamedGroup>,
        Option<rustls::NamedGroup>,
        (IdentityScheme, IdentityScheme),
    ) {
        let deadline = Duration::from_secs(10);
        let accepting = listener.clone();
        let accepted = tokio::spawn(async move {
            let incoming = accepting.accept().await.expect("endpoint open");
            let conn = incoming.await.expect("handshake completes on the listener");
            let group = negotiated_group(&conn);
            (conn, group)
        });
        let addr = EndpointAddr::from_parts(
            listener.id(),
            listener.bound_sockets().into_iter().map(TransportAddr::Ip),
        );
        let conn = tokio::time::timeout(deadline, dialler.connect(addr, KX_TEST_ALPN))
            .await
            .expect("dial within the deadline")
            .expect("handshake completes on the dialler");
        let dialled = negotiated_group(&conn);
        let (accepted_conn, accepted_group) = tokio::time::timeout(deadline, accepted)
            .await
            .expect("accept within the deadline")
            .unwrap();
        assert_eq!(conn.remote_id(), listener.id());
        assert_eq!(accepted_conn.remote_id(), dialler.id());
        let schemes = (conn.remote_scheme(), accepted_conn.remote_scheme());
        conn.close(0u32.into(), b"done");
        accepted_conn.close(0u32.into(), b"done");
        (dialled, accepted_group, schemes)
    }

    /// The provider offers the hybrid group first and plain X25519 second,
    /// and carries the suite QUIC's initial packets need.
    #[test]
    fn transport_provider_offers_hybrid_then_x25519() {
        let provider = transport_crypto_provider();
        let groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups,
            [
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::X25519
            ]
        );
        assert!(
            provider
                .cipher_suites
                .iter()
                .any(|suite| suite.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
        );
    }

    /// Two peers built by the production builder agree on the hybrid
    /// post-quantum group, X25519MLKEM768, as both sides report it, and each
    /// authenticates the other's ML-DSA-44 identity.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn production_peers_negotiate_x25519mlkem768() {
        let a = kx_production(11).await;
        let b = kx_production(12).await;
        let (dialler, listener, schemes) = kx_handshake_schemes(&a, &b).await;
        assert_eq!(dialler, Some(rustls::NamedGroup::X25519MLKEM768));
        assert_eq!(listener, Some(rustls::NamedGroup::X25519MLKEM768));
        assert_eq!(schemes, (IdentityScheme::MlDsa44, IdentityScheme::MlDsa44));
        assert_eq!(a.id(), ml(11).endpoint_id());
        a.close().await;
        b.close().await;
    }

    /// A mixed fleet keeps connecting while peers move over: a production
    /// peer and a peer on the old ring preset meet on plain X25519, in
    /// both dial directions.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn production_and_ring_preset_peers_meet_on_x25519() {
        let new = kx_production(13).await;
        let old = kx_ring_preset(14).await;
        assert_eq!(
            kx_handshake(&new, &old).await,
            (
                Some(rustls::NamedGroup::X25519),
                Some(rustls::NamedGroup::X25519)
            ),
            "new peer dials an old one"
        );
        assert_eq!(
            kx_handshake(&old, &new).await,
            (
                Some(rustls::NamedGroup::X25519),
                Some(rustls::NamedGroup::X25519)
            ),
            "old peer dials a new one"
        );
        new.close().await;
        old.close().await;
    }

    const DNSSD_PROBE_ALPN: &[u8] = b"/triblespace/dnssd-probe/0";
    const DNSSD_PROBE_SERVICE: &str = "_erlkonigprobe._udp";
    const DNSSD_PROBE_LISTENER_SEED: u8 = 41;
    const DNSSD_PROBE_DIALLER_SEED: u8 = 42;

    /// An ML-DSA-44 endpoint on `0.0.0.0:0` with relays disabled, no `lan.rs`,
    /// and ONLY `OsDnsSd` on [`DNSSD_PROBE_SERVICE`] as its address lookup.
    async fn dnssd_only_endpoint(byte: u8, alpns: Vec<Vec<u8>>) -> iroh::Endpoint {
        let mut builder = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .crypto_provider(transport_crypto_provider())
            .identity(ml(byte))
            .relay_mode(iroh::RelayMode::Disabled)
            .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
            .clear_address_lookup()
            .clear_ip_transports()
            .bind_addr("0.0.0.0:0".parse::<std::net::SocketAddr>().unwrap())
            .unwrap();
        if !alpns.is_empty() {
            builder = builder.alpns(alpns);
        }
        let ep = builder.bind().await.unwrap();
        ep.address_lookup()
            .expect("address lookup available on bound endpoint")
            .add(dnssd::OsDnsSd::with_service(
                ep.id(),
                &ep.bound_sockets(),
                DNSSD_PROBE_SERVICE,
            ));
        ep
    }

    fn print_and_assert_direct_path(role: &str, conn: &iroh::endpoint::Connection) {
        let paths = conn.paths();
        let mut selected_direct = false;
        for path in &paths {
            let selected = path.is_selected();
            let remote_addr = path.remote_addr();
            let is_ip = path.is_ip();
            eprintln!(
                "{role}: path is_selected={selected} remote_addr={remote_addr:?} is_ip={is_ip}"
            );
            if selected && is_ip {
                selected_direct = true;
            }
        }
        eprintln!(
            "{role}: remote_id={} scheme={:?} kx={:?}",
            conn.remote_id().to_z32(),
            conn.remote_scheme(),
            negotiated_group(conn)
        );
        assert!(
            selected_direct,
            "{role}: expected a selected direct IP path, got {paths:?}"
        );
    }

    /// Manual cross-host probe (listener half): advertises only through
    /// `OsDnsSd` (`_erlkonigprobe._udp`), accepts one [`DNSSD_PROBE_ALPN`]
    /// connection, exchanges a ping/pong, and prints the selected path.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "manual two-host OsDnsSd probe"]
    async fn dnssd_probe_listen() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter("triblespace_net::transport::iroh::dnssd=debug")
            .try_init();
        let ep =
            dnssd_only_endpoint(DNSSD_PROBE_LISTENER_SEED, vec![DNSSD_PROBE_ALPN.to_vec()]).await;
        let expected_dialler = ml(DNSSD_PROBE_DIALLER_SEED).endpoint_id();
        eprintln!(
            "dnssd_probe_listen: ready id={} sockets={:?} service={}",
            ep.id().to_z32(),
            ep.bound_sockets(),
            DNSSD_PROBE_SERVICE
        );
        let deadline = Duration::from_secs(90);
        let incoming = tokio::time::timeout(deadline, ep.accept())
            .await
            .expect("dialler connects within 90 s")
            .expect("endpoint open");
        let conn = tokio::time::timeout(deadline, incoming)
            .await
            .expect("handshake completes within 90 s")
            .expect("accepted connection");
        assert_eq!(conn.remote_id(), expected_dialler);
        print_and_assert_direct_path("dnssd_probe_listen", &conn);

        let (mut send, mut recv) = conn.accept_bi().await.expect("accept probe stream");
        let mut buf = [0u8; 4];
        recv.read_exact(&mut buf).await.expect("read ping");
        assert_eq!(&buf, b"ping");
        send.write_all(b"pong").await.expect("write pong");
        send.finish().expect("finish pong");
        let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
        ep.close().await;
    }

    /// Manual cross-host probe (dialler half): discovers the listener's id
    /// through `OsDnsSd` alone (relays disabled, no `lan.rs`), connects on
    /// [`DNSSD_PROBE_ALPN`], exchanges a ping/pong, and prints the selected path.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "manual two-host OsDnsSd probe"]
    async fn dnssd_probe_dial() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter("triblespace_net::transport::iroh::dnssd=debug")
            .try_init();
        let started = std::time::Instant::now();
        let ep = dnssd_only_endpoint(DNSSD_PROBE_DIALLER_SEED, vec![]).await;
        let target = ml(DNSSD_PROBE_LISTENER_SEED).endpoint_id();
        eprintln!(
            "dnssd_probe_dial: dialler={} target={} sockets={:?} service={}",
            ep.id().to_z32(),
            target.to_z32(),
            ep.bound_sockets(),
            DNSSD_PROBE_SERVICE
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let mut attempt = 0u32;
        let conn = loop {
            attempt += 1;
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(!remaining.is_zero(), "timed out connecting via OsDnsSd");
            let addr = EndpointAddr::from(target);
            match tokio::time::timeout(remaining, ep.connect(addr, DNSSD_PROBE_ALPN)).await {
                Ok(Ok(conn)) => {
                    eprintln!(
                        "dnssd_probe_dial: connected on attempt {attempt} in {:.2?}",
                        started.elapsed()
                    );
                    break conn;
                }
                Ok(Err(error)) => {
                    eprintln!(
                        "dnssd_probe_dial: attempt {attempt} failed after {:.2?}: {error}",
                        started.elapsed()
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                Err(_) => panic!("timed out connecting via OsDnsSd after 60 s"),
            }
        };
        assert_eq!(conn.remote_id(), target);
        print_and_assert_direct_path("dnssd_probe_dial", &conn);

        let (mut send, mut recv) = conn.open_bi().await.expect("open probe stream");
        send.write_all(b"ping").await.expect("write ping");
        send.finish().expect("finish ping");
        let mut buf = [0u8; 4];
        recv.read_exact(&mut buf).await.expect("read pong");
        assert_eq!(&buf, b"pong");

        // Also observe every address OsDnsSd yields for the peer across
        // interfaces while the listener stays registered.
        let mut discovered = std::collections::BTreeSet::new();
        let mut stream = ep
            .address_lookup()
            .expect("address lookup")
            .resolve(target);
        let settle = tokio::time::Instant::now() + Duration::from_secs(3);
        while let Ok(Some(item)) = tokio::time::timeout_at(settle, stream.next()).await {
            if let Ok(Ok(item)) = item {
                let prov = item.provenance();
                for addr in item.endpoint_info().data.ip_addrs() {
                    if discovered.insert(*addr) {
                        eprintln!("dnssd_probe_dial: resolved provenance={prov} addr={addr}");
                    }
                }
            }
        }
        eprintln!("dnssd_probe_dial: all resolved addrs={discovered:?}");

        conn.close(0u32.into(), b"probe ok");
        ep.close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn configured_relay_lookup_skips_self_and_empty_and_deduplicates() {
        use iroh::address_lookup::AddressLookup as _;

        let local = EndpointId::from_raw([0x11; 32]);
        let remote = EndpointId::from_raw([0x22; 32]);
        let a: iroh::RelayUrl = "https://relay-a.example.org".parse().unwrap();
        let b: iroh::RelayUrl = "https://relay-b.example.org".parse().unwrap();

        let empty = ConfiguredRelayLookup::new(local, &[]);
        assert!(empty.resolve(remote).is_none());

        let lookup = ConfiguredRelayLookup::new(local, &[a.clone(), b.clone(), a.clone()]);
        assert!(lookup.resolve(local).is_none());

        let mut stream = lookup.resolve(remote).expect("remote resolves");
        let item = stream
            .next()
            .await
            .expect("one item")
            .expect("no lookup error");
        assert_eq!(item.provenance(), CONFIGURED_RELAY_PROVENANCE);
        assert_eq!(item.endpoint_id(), remote);
        let urls: Vec<iroh::RelayUrl> = item.relay_urls().cloned().collect();
        assert_eq!(urls.len(), 2);
        assert!(urls.contains(&a));
        assert!(urls.contains(&b));
        assert!(stream.next().await.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cold_dial_by_bare_handle_reaches_peer_through_configured_relay_without_learn() {
        let (_map, url, _relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let relays = vec![url.clone()];
        let make = |byte: u8| {
            let relays = relays.clone();
            async move {
                let builder = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
                    .crypto_provider(transport_crypto_provider())
                    .identity(ml(byte))
                    .relay_mode(relay_mode(&relays))
                    .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
                    .clear_address_lookup()
                    .clear_ip_transports();
                bind_with_endpoint(bind_n0_endpoint(builder, &relays).await.unwrap()).await
            }
        };

        let mut listener = make(0x61).await;
        let dialler = make(0x62).await;
        // Wait until both endpoints have homed on the local test relay.
        tokio::time::timeout(Duration::from_secs(10), listener.transport.endpoint().online())
            .await
            .expect("listener online on local relay");
        tokio::time::timeout(Duration::from_secs(10), dialler.transport.endpoint().online())
            .await
            .expect("dialler online on local relay");

        // Zero `learn()` calls, zero IP transports: bare handle dial resolves via
        // `ConfiguredRelayLookup` attached by `bind_n0_endpoint`.
        let conn = tokio::time::timeout(
            Duration::from_secs(15),
            dialler
                .transport
                .dial(listener.transport.local_id(), PILE_SYNC_ALPN),
        )
        .await
        .expect("cold relay dial within deadline")
        .expect("cold relay dial succeeds without learn()");
        assert_eq!(conn.remote_id(), listener.transport.local_id());
        assert_eq!(conn.0.remote_scheme(), IdentityScheme::MlDsa44);
        let paths = conn.0.paths();
        assert!(paths.iter().any(|p| p.is_relay()), "{paths:?}");
        assert!(paths.iter().all(|p| p.is_relay()), "{paths:?}");

        let accepted = tokio::time::timeout(Duration::from_secs(10), listener.incoming.recv())
            .await
            .expect("accepted within deadline")
            .expect("listener forwards inbound relay connection");
        assert_eq!(accepted.conn.remote_id(), dialler.transport.local_id());

        dialler.transport.shutdown().await;
        listener.transport.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn empty_relays_attaches_no_relay_lookup() {
        let make = |byte: u8| async move {
            let builder = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
                .crypto_provider(transport_crypto_provider())
                .identity(ml(byte))
                .relay_mode(relay_mode(&[]))
                .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
                .clear_address_lookup()
                .clear_ip_transports()
                .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
                .unwrap();
            bind_with_endpoint(bind_n0_endpoint(builder, &[]).await.unwrap()).await
        };

        let listener = make(0x63).await;
        let dialler = make(0x64).await;
        let target = EndpointId::from_raw(listener.transport.local_id());
        let mut stream = dialler
            .transport
            .endpoint()
            .address_lookup()
            .expect("address lookup")
            .resolve(target);
        let settle = tokio::time::Instant::now() + Duration::from_millis(250);
        while let Ok(Some(item)) = tokio::time::timeout_at(settle, stream.next()).await {
            if let Ok(Ok(item)) = item {
                assert_ne!(
                    item.provenance(),
                    CONFIGURED_RELAY_PROVENANCE,
                    "empty relays must not attach ConfiguredRelayLookup: {item:?}"
                );
            }
        }
        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            dialler
                .transport
                .dial(listener.transport.local_id(), PILE_SYNC_ALPN),
        )
        .await;
        assert!(
            !matches!(outcome, Ok(Ok(_))),
            "empty relays must not reach an unlearned peer"
        );
        dialler.transport.shutdown().await;
        listener.transport.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn configured_relay_coexists_with_direct_loopback_path() {
        let (_map, url, _relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let relays = vec![url.clone()];
        let make = |byte: u8| {
            let relays = relays.clone();
            async move {
                let builder = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
                    .crypto_provider(transport_crypto_provider())
                    .identity(ml(byte))
                    .relay_mode(relay_mode(&relays))
                    .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
                    .clear_address_lookup()
                    .clear_ip_transports()
                    .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
                    .unwrap();
                bind_with_endpoint(bind_n0_endpoint(builder, &relays).await.unwrap()).await
            }
        };

        let mut listener = make(0x65).await;
        let dialler = make(0x66).await;
        tokio::time::timeout(Duration::from_secs(10), listener.transport.endpoint().online())
            .await
            .expect("listener online");
        tokio::time::timeout(Duration::from_secs(10), dialler.transport.endpoint().online())
            .await
            .expect("dialler online");

        dialler.transport.learn(EndpointAddr::from_parts(
            EndpointId::from_raw(listener.transport.local_id()),
            listener
                .transport
                .endpoint()
                .bound_sockets()
                .into_iter()
                .map(TransportAddr::Ip),
        ));

        let conn = tokio::time::timeout(
            Duration::from_secs(15),
            dialler
                .transport
                .dial(listener.transport.local_id(), PILE_SYNC_ALPN),
        )
        .await
        .expect("dial within deadline")
        .expect("dial succeeds with both direct loopback and configured relay");
        assert_eq!(conn.remote_id(), listener.transport.local_id());
        let accepted = tokio::time::timeout(Duration::from_secs(10), listener.incoming.recv())
            .await
            .expect("accepted within deadline")
            .expect("listener accepts");
        assert_eq!(accepted.conn.remote_id(), dialler.transport.local_id());

        // Direct IP path is present beside the relay.
        let paths = conn.0.paths();
        assert!(
            paths.iter().any(|p| p.is_ip()),
            "expected direct IP path beside configured relay, got {paths:?}"
        );

        dialler.transport.shutdown().await;
        listener.transport.shutdown().await;
    }

    async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while !cond() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {what}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    fn invite_of(t: &IrohTransport) -> iroh_mesh::Invite {
        iroh_mesh::Invite {
            id: t.endpoint().id(),
            addrs: t.endpoint().bound_sockets(),
        }
    }

    async fn loopback_with_relays_and_mesh(
        byte: u8,
        relays: &[iroh::RelayUrl],
        mesh_cfg: Option<&MeshPeerConfig>,
    ) -> Harness<IrohTransport> {
        let builder = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .crypto_provider(transport_crypto_provider())
            .identity(ml(byte))
            .relay_mode(relay_mode(relays))
            .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
            .clear_address_lookup()
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
            .unwrap();
        let ep = bind_n0_endpoint(builder, relays).await.unwrap();
        bind_with_endpoint_and_mesh(ep, mesh_cfg).await
    }

    /// Two fresh ML-DSA-44 peers with zero relays, zero OS DNS-SD (loopback
    /// bind), and zero `learn()` calls discover each other via a shared
    /// `iroh-mesh` seed (`INTRODUCE` + `FIND_PEERS`) and establish a direct
    /// `PILE_SYNC_ALPN` connection.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mesh_find_peers_connects_two_peers_without_relays_or_learn() {
        let seed_cfg = MeshPeerConfig {
            seeds: Vec::new(),
            scope: iroh_mesh::Scope::Loopback,
            accept_introductions: true,
            accept_registrations: false,
        };
        let seed = loopback_with_relays_and_mesh(0x71, &[], Some(&seed_cfg)).await;
        let client_cfg = MeshPeerConfig {
            seeds: vec![invite_of(&seed.transport)],
            scope: iroh_mesh::Scope::Loopback,
            accept_introductions: false,
            accept_registrations: false,
        };
        let mut listener = loopback_with_relays_and_mesh(0x72, &[], Some(&client_cfg)).await;
        let dialler = loopback_with_relays_and_mesh(0x73, &[], Some(&client_cfg)).await;

        wait_until("seed verifies both peers via INTRODUCE", || {
            seed.transport
                ._alive
                .mesh
                .as_ref()
                .unwrap()
                .verified_len()
                >= 2
        })
        .await;

        let conn = tokio::time::timeout(
            Duration::from_secs(10),
            dialler
                .transport
                .dial(listener.transport.local_id(), PILE_SYNC_ALPN),
        )
        .await
        .expect("mesh FIND_PEERS dial within deadline")
        .expect("mesh FIND_PEERS dial succeeds without relays or learn");
        assert_eq!(conn.remote_id(), listener.transport.local_id());
        assert_eq!(conn.0.remote_scheme(), IdentityScheme::MlDsa44);
        assert_eq!(
            negotiated_group(&conn.0),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        let paths = conn.0.paths();
        assert!(paths.iter().any(|p| p.is_ip()), "{paths:?}");
        assert!(paths.iter().all(|p| p.is_ip()), "{paths:?}");

        let accepted = tokio::time::timeout(Duration::from_secs(10), listener.incoming.recv())
            .await
            .expect("accepted within deadline")
            .expect("listener receives inbound connection");
        assert_eq!(accepted.conn.remote_id(), dialler.transport.local_id());

        dialler.transport.shutdown().await;
        listener.transport.shutdown().await;
        seed.transport.shutdown().await;
    }

    /// When `INTRODUCE` is unavailable (modeling a NATted peer that cannot be
    /// dialled back cold), `IrohTransport::dial` falls through `FIND_PEERS` to
    /// zero-forwarding `Rendezvous::connect_via` and opens a direct
    /// `PILE_SYNC_ALPN` connection with zero relays.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mesh_rendezvous_connects_two_peers_without_mesh_table_or_relays() {
        let seed_cfg = MeshPeerConfig {
            seeds: Vec::new(),
            scope: iroh_mesh::Scope::Loopback,
            accept_introductions: false,
            accept_registrations: true,
        };
        let seed = loopback_with_relays_and_mesh(0x74, &[], Some(&seed_cfg)).await;
        let client_cfg = MeshPeerConfig {
            seeds: vec![invite_of(&seed.transport)],
            scope: iroh_mesh::Scope::Loopback,
            accept_introductions: false,
            accept_registrations: false,
        };
        let mut listener = loopback_with_relays_and_mesh(0x75, &[], Some(&client_cfg)).await;
        let dialler = loopback_with_relays_and_mesh(0x76, &[], Some(&client_cfg)).await;

        wait_until("seed holds both rendezvous registrations", || {
            seed.transport
                ._alive
                .mesh
                .as_ref()
                .unwrap()
                .registered_len()
                >= 2
        })
        .await;
        assert_eq!(
            seed.transport._alive.mesh.as_ref().unwrap().verified_len(),
            0,
            "FIND_PEERS table must stay empty so Rendezvous carries the introduction"
        );

        let conn = tokio::time::timeout(
            Duration::from_secs(10),
            dialler
                .transport
                .dial(listener.transport.local_id(), PILE_SYNC_ALPN),
        )
        .await
        .expect("mesh rendezvous dial within deadline")
        .expect("mesh rendezvous dial succeeds without relays or FIND_PEERS entries");
        assert_eq!(conn.remote_id(), listener.transport.local_id());
        assert_eq!(conn.0.remote_scheme(), IdentityScheme::MlDsa44);
        assert_eq!(
            negotiated_group(&conn.0),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        let paths = conn.0.paths();
        assert!(paths.iter().any(|p| p.is_ip()), "{paths:?}");
        assert!(paths.iter().all(|p| p.is_ip()), "{paths:?}");

        let accepted = tokio::time::timeout(Duration::from_secs(10), listener.incoming.recv())
            .await
            .expect("accepted within deadline")
            .expect("listener receives inbound connection");
        assert_eq!(accepted.conn.remote_id(), dialler.transport.local_id());

        dialler.transport.shutdown().await;
        listener.transport.shutdown().await;
        seed.transport.shutdown().await;
    }

    /// Astra's cold cross-relay case (9d1db0cc note 4e287ed0): dialler knows
    /// only relay A, listener is homed only on relay B, local OS DNS-SD is off
    /// (loopback bind), and zero `learn()` calls are made. A negative control
    /// without the mesh cannot reach the listener; with a shared mesh seed, the
    /// mesh supplies the direct route promptly without waiting for relay A to
    /// time out.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mesh_bridges_mismatched_home_relays_when_local_discovery_is_off() {
        let (_map_a, relay_a, _srv_a) = iroh::test_utils::run_relay_server().await.unwrap();
        let (_map_b, relay_b, _srv_b) = iroh::test_utils::run_relay_server().await.unwrap();

        let seed_cfg = MeshPeerConfig {
            seeds: Vec::new(),
            scope: iroh_mesh::Scope::Loopback,
            accept_introductions: true,
            accept_registrations: false,
        };
        let seed = loopback_with_relays_and_mesh(0x77, &[], Some(&seed_cfg)).await;
        let client_cfg = MeshPeerConfig {
            seeds: vec![invite_of(&seed.transport)],
            scope: iroh_mesh::Scope::Loopback,
            accept_introductions: false,
            accept_registrations: false,
        };

        // Listener homed ONLY on relay B, plus mesh seed.
        let mut listener =
            loopback_with_relays_and_mesh(0x78, &[relay_b.clone()], Some(&client_cfg)).await;
        // Negative control: dialler configured ONLY with relay A and NO mesh.
        let nomesh_dialler = loopback_with_relays_and_mesh(0x79, &[relay_a.clone()], None).await;
        // Mesh-enabled dialler: configured ONLY with relay A, plus mesh seed.
        let mesh_dialler =
            loopback_with_relays_and_mesh(0x7a, &[relay_a.clone()], Some(&client_cfg)).await;

        tokio::time::timeout(Duration::from_secs(10), listener.transport.endpoint().online())
            .await
            .expect("listener online on relay B");
        tokio::time::timeout(
            Duration::from_secs(10),
            nomesh_dialler.transport.endpoint().online(),
        )
        .await
        .expect("nomesh dialler online on relay A");
        tokio::time::timeout(
            Duration::from_secs(10),
            mesh_dialler.transport.endpoint().online(),
        )
        .await
        .expect("mesh dialler online on relay A");

        wait_until("seed verifies listener", || {
            seed.transport
                ._alive
                .mesh
                .as_ref()
                .unwrap()
                .verified_len()
                >= 2
        })
        .await;

        // Negative control: without the mesh, relay A cannot reach a peer homed
        // only on relay B.
        let control = tokio::time::timeout(
            Duration::from_secs(2),
            nomesh_dialler
                .transport
                .dial(listener.transport.local_id(), PILE_SYNC_ALPN),
        )
        .await;
        assert!(
            !matches!(control, Ok(Ok(_))),
            "without mesh, relay A must not reach listener homed only on relay B"
        );

        // Positive arm: with the shared mesh seed, the dialler on relay A
        // reaches the listener homed on relay B over a direct IP path.
        let conn = tokio::time::timeout(
            Duration::from_secs(10),
            mesh_dialler
                .transport
                .dial(listener.transport.local_id(), PILE_SYNC_ALPN),
        )
        .await
        .expect("mesh-bridged cross-relay dial within deadline")
        .expect("mesh bridges mismatched relays");
        assert_eq!(conn.remote_id(), listener.transport.local_id());
        assert_eq!(conn.0.remote_scheme(), IdentityScheme::MlDsa44);
        assert_eq!(
            negotiated_group(&conn.0),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        let paths = conn.0.paths();
        assert!(
            paths.iter().any(|p| p.is_ip()),
            "expected direct IP path supplied by mesh, got {paths:?}"
        );

        let accepted = tokio::time::timeout(Duration::from_secs(10), listener.incoming.recv())
            .await
            .expect("accepted within deadline")
            .expect("listener accepts mesh-bridged connection");
        assert_eq!(accepted.conn.remote_id(), mesh_dialler.transport.local_id());

        nomesh_dialler.transport.shutdown().await;
        mesh_dialler.transport.shutdown().await;
        listener.transport.shutdown().await;
        seed.transport.shutdown().await;
    }

    /// Naming this node's own invite in `seeds` is ignored cleanly without
    /// self-dialling or hanging shutdown.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mesh_seed_self_invite_is_ignored_and_shutdown_is_clean() {
        let ep = loopback(0x7b).await;
        let self_invite = iroh_mesh::Invite {
            id: ep.id(),
            addrs: ep.bound_sockets(),
        };
        let cfg = MeshPeerConfig {
            seeds: vec![self_invite],
            scope: iroh_mesh::Scope::Loopback,
            accept_introductions: true,
            accept_registrations: true,
        };
        let harness = bind_with_endpoint_and_mesh(ep, Some(&cfg)).await;
        assert_eq!(
            harness.transport._alive.mesh.as_ref().unwrap().verified_len(),
            0
        );
        assert_eq!(
            harness
                .transport
                ._alive
                .mesh
                .as_ref()
                .unwrap()
                .registered_len(),
            0
        );
        tokio::time::timeout(Duration::from_secs(5), harness.transport.shutdown())
            .await
            .expect("clean shutdown with self-invite");
    }
}
