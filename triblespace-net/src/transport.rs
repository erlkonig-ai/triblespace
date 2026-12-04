//! The transport seam — everything the sync protocol needs from a
//! network, as traits.
//!
//! This module exists so the *entire* protocol stack above it — the
//! host loop, collection-authorized repair, and bearer DHT/provider operations
//! — can run
//! unmodified against either:
//!
//! - [`crate::transport::iroh`]: the production iroh QUIC adapter, or
//! - a deterministic in-memory simulator (discrete-event router with
//!   seeded delays, partitions, and crashes) for
//!   FoundationDB/TigerBeetle-style simulation testing.
//!
//! Design rule: the seam carries network capabilities, not protocol. Anything
//! that decides what bytes mean (ALPN dispatch targets, frame layouts,
//! request admission) lives above; anything that decides how
//! bytes move (QUIC, relays, and NAT traversal) lives below.
//! The week-of-2026-06-04 bug hunt found every
//! protocol bug *above* this line (snapshot ordering and authentication
//! subject binding), which is why the
//! host loop must run inside the simulator rather than being mocked
//! out at the latest serving-observation / authenticated evidence boundary.
//!
//! Stream IO is plain `tokio::io::{AsyncRead, AsyncWrite}` — iroh's
//! QUIC streams already implement both, and an in-memory duplex pipe
//! trivially does. `SendStream::finish()` maps to
//! `AsyncWriteExt::shutdown()`. Abandoning a stream is not a finish, so the
//! halves also carry [`SendStream::reset`] and [`RecvStream::stop`].

use std::future::Future;
use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

/// A 32-byte node identity — the ed25519 pubkey bytes that double as
/// the iroh endpoint id in production and as the node address in the
/// simulator.
pub type PeerId = [u8; 32];

/// Application-layer protocol identifier for a connection. The protocol's
/// ALPN is a `'static` const ([`crate::protocol::PILE_SYNC_ALPN`]), so a
/// borrowed static slice suffices and keeps dispatch alloc-free.
pub type Alpn = &'static [u8];

/// One [`SendStream::write_owned`] in flight.
pub type WriteOwned<'a> = Pin<Box<dyn Future<Output = std::io::Result<usize>> + Send + 'a>>;

/// The sending half of a bidirectional stream.
pub trait SendStream: AsyncWrite + Unpin + Send + 'static {
    /// Abandon the stream: buffered bytes are dropped and the peer's reads
    /// fail with `code`. Shutting down instead finishes the stream, which the
    /// peer reads as a complete response.
    fn reset(&mut self, code: u32);

    /// Write a prefix of an OWNED buffer: wait until the stream accepts at
    /// least one byte, take as many as it accepts without waiting again,
    /// advance `bytes` past them and return their count. The same stream and
    /// order as `poll_write`: [`SendStream::reset`] and shutdown (FIN) mean
    /// what they mean after any other write, and an error is the stream's
    /// error. Cancel safe: dropping the future before it resolves writes
    /// nothing and leaves `bytes` as it was. A deadline is the caller's,
    /// around each call.
    ///
    /// The default copies through `poll_write`. The QUIC adapter hands the
    /// buffer itself to the stream, so a cached cell run reaches the
    /// transport without our own copy. noq may copy and coalesce small
    /// chunks and can retain larger owned chunks; either way QUIC encrypts
    /// each packet in user space, so this is not kernel zero-copy.
    fn write_owned<'a>(&'a mut self, bytes: &'a mut bytes::Bytes) -> WriteOwned<'a> {
        Box::pin(async move {
            if bytes.is_empty() {
                return Ok(0);
            }
            let written =
                std::future::poll_fn(|cx| Pin::new(&mut *self).poll_write(cx, &bytes[..])).await?;
            bytes::Buf::advance(bytes, written);
            Ok(written)
        })
    }
}

/// The receiving half of a bidirectional stream.
pub trait RecvStream: AsyncRead + Unpin + Send + 'static {
    /// Stop reading: unread bytes are dropped and the peer's writes fail with
    /// `code`.
    fn stop(&mut self, code: u32);
}

/// A bidirectional connection to one remote peer on one ALPN.
///
/// Mirrors the slice of iroh's `Connection` the protocol actually
/// uses: open/accept bidirectional byte streams, learn the remote's
/// TLS-verified identity, close with a code. Clone is shallow
/// (`Arc`-like) — the connection table and concurrent stream users share
/// one connection.
pub trait Conn: Clone + Send + Sync + 'static {
    type SendHalf: SendStream;
    type RecvHalf: RecvStream;

    /// The remote peer's verified identity: the handle of the typed public
    /// key it authenticated with ([`Self::remote_key`]). In production this
    /// is iroh's TLS-level `remote_id`, the subject of local admission. It is
    /// a handle, never a key: nothing reads these bytes as an Ed25519 point.
    /// The simulator forges nothing: it returns the actual id of the
    /// node that dialed, so identity-dependent protocol logic is
    /// exercised honestly.
    fn remote_id(&self) -> PeerId;

    /// The typed public-key blob (scheme id, then the canonical key) the
    /// remote proved possession of, whose BLAKE3 handle is
    /// [`Self::remote_id`]. Admission reads the subject's key from it. A
    /// transport that authenticated no such key answers `None`, and its peer
    /// is admitted to nothing.
    fn remote_key(&self) -> Option<std::sync::Arc<[u8]>>;

    /// Open an outgoing bidirectional stream.
    fn open_bi(
        &self,
    ) -> impl std::future::Future<Output = anyhow::Result<(Self::SendHalf, Self::RecvHalf)>> + Send;

    /// Accept the next incoming bidirectional stream on this
    /// connection, or `None` when the connection is closed.
    fn accept_bi(
        &self,
    ) -> impl std::future::Future<Output = Option<(Self::SendHalf, Self::RecvHalf)>> + Send;

    /// Close the connection (best-effort, fire-and-forget).
    fn close(&self, code: u32, reason: &[u8]);
}

/// The network capabilities the protocol consumes. One instance per
/// node; `Clone` is shallow.
///
/// Deliberately *not* part of the trait: endpoint construction,
/// relay/discovery configuration, and protocol (ALPN) registration. Those are
/// adapter-construction concerns —
/// see [`Harness`] for the bundle a constructor hands to the host
/// loop.
pub trait Transport: Clone + Send + Sync + 'static {
    type Conn: Conn;

    /// Our own identity (= the pubkey of the signing key the node
    /// runs as).
    fn local_id(&self) -> PeerId;

    /// Dial `peer` on `alpn`. Address resolution is the transport's
    /// problem (iroh: relay + pkarr + mDNS; sim: direct
    /// table lookup, subject to simulated partitions).
    fn dial(
        &self,
        peer: PeerId,
        alpn: Alpn,
    ) -> impl std::future::Future<Output = anyhow::Result<Self::Conn>> + Send;

    /// Gracefully stop the underlying endpoint after the host command loop
    /// loses every owner. Production QUIC needs an awaited close so peers do
    /// not mistake a clean daemon stop for a failed connection.
    fn shutdown(&self) -> impl std::future::Future<Output = ()> + Send;
}

/// An accepted inbound connection, tagged with the ALPN it arrived on.
pub struct Incoming<C> {
    pub alpn: Alpn,
    pub conn: C,
}

/// Everything a transport constructor hands the host loop: the
/// dial/discovery capabilities and inbound-connection stream.
///
/// Both halves of every channel are owned here rather than living in
/// trait methods so that adapter construction — which for iroh has to
/// register ALPN handlers before the router spawns — happens in one place, and
/// the host loop receives a ready-to-run bundle.
pub struct Harness<T: Transport> {
    pub transport: T,
    pub incoming: mpsc::Receiver<Incoming<T::Conn>>,
}

pub mod iroh;

#[cfg(feature = "sim")]
pub mod sim;

/// A stream the peer reset or stopped, as the error of a read or write
/// carries it.
#[derive(Debug)]
pub struct Reset(pub u32);

impl std::fmt::Display for Reset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "stream reset by the peer with code {}", self.0)
    }
}

impl std::error::Error for Reset {}

/// The code the peer reset the stream with, when `error` is that reset: from
/// the simulated transport's [`Reset`], or iroh's read error.
pub fn reset_code(error: &std::io::Error) -> Option<u32> {
    let inner = error.get_ref()?;
    if let Some(Reset(code)) = inner.downcast_ref::<Reset>() {
        return Some(*code);
    }
    match inner.downcast_ref::<::iroh::endpoint::ReadError>()? {
        ::iroh::endpoint::ReadError::Reset(code) => u32::try_from(code.into_inner()).ok(),
        _ => None,
    }
}
