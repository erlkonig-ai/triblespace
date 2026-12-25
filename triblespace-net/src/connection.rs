//! One connection per peer pair, carrying typed streams.
//!
//! A [`ConnectionTable`] holds the connections of both directions, keyed by
//! the remote's TLS-authenticated [`PeerId`]. Every connection, dialled or
//! accepted, runs one accept loop. The first byte of each stream is its type
//! tag ([`TAG_RECON`], [`TAG_DHT`], [`TAG_BLOB`] or [`TAG_WALK`]). The loop
//! reads the tag before it takes any permit: `recon/1` and `walk/1` take
//! none, a request stream takes one of its connection's (or is reset when
//! none is left) and waits for one of the table's, within its connection's
//! share and, on a connection that is no neighbour's, within the share
//! strangers have, and an unknown tag resets only its own stream.
//!
//! The dialler opens `recon/1` as it connects, and its first frame carries
//! the dialler's sequence number. When a pair holds two connections, both
//! sides keep the same one: of crossed dials, the one dialled by the lower
//! key; of two dials by one side, the higher sequence number. The loser
//! drains: nothing new is opened on it, and it closes once no request stream
//! is in flight on it and it has not been used for [`DRAIN_GRACE`] since it
//! was retired, or like any other connection when it goes idle.
//!
//! A connection carries exactly one `recon/1` stream, the dialler's; a second
//! one, or one the acceptor opens, is a protocol violation. Its frames go
//! both ways at once: the peer's frames reach the service as [`ReconEvent`]s,
//! and the frames queued on the connection's [`Link`] are written in order.
//! When the stream ends, for any reason, the connection closes: the peer
//! ended it, it failed, or a writer waited [`RECON_CREDIT_DEADLINE`] for
//! stream credit because the peer stopped reading. The service hears
//! [`ReconEvent::Closed`], and nothing is reopened on the connection: what
//! replaces it is a later dial, which the peering layer's candidate order
//! governs.
//!
//! A `walk/1` stream carries one push of a collection's tree, in the frames
//! of `walk_stream`. Its opener sends the tag and an Open frame naming the
//! collection and kind, and the accept loop hands the stream to the walks
//! task, which serves it from there. One that sends no Open within
//! [`TAG_DEADLINE`], or arrives while no walks task runs, is reset. A walk
//! stream, opened or accepted, counts as in use on its connection like a
//! request stream: a draining connection waits for it.
//!
//! A connection closes after [`CONNECTION_IDLE_DEADLINE`] without use: bytes,
//! sent or received, on any stream but its `recon/1`, which is the
//! connection's own bookkeeping and lists grants on it for as long as it
//! stands. Above [`MAX_CONNECTIONS`] in one direction, the least recently used
//! connection is evicted. A neighbour connection is never evicted.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::Instant;
use tracing::{Instrument as _, debug, debug_span, info, info_span, warn};

use triblespace_core::collection::CollectionHandle;

use crate::protocol::{PILE_SYNC_ALPN, TAG_BLOB, TAG_DHT, TAG_RECON, TAG_WALK, recv_u8, send_u8};
pub(crate) use crate::recon::{FRAME_OPEN, MAX_RECON_FRAME_BYTES};
use crate::recon::{Frame, Malformed};
use crate::transport::{Conn, PeerId, RecvStream, SendStream, Transport};
use crate::walk::{WalkKind, WalksHandle};
use crate::walk_stream;

/// Bound on a dial, including its opening `recon/1` frame.
const DIAL_DEADLINE: Duration = Duration::from_secs(10);
/// A connection closes after this long without a byte on any stream but its
/// `recon/1`.
pub(crate) const CONNECTION_IDLE_DEADLINE: Duration = Duration::from_secs(120);
/// A `recon/1` writer that waited this long for stream credit resets the
/// stream: the peer stopped reading it.
pub(crate) const RECON_CREDIT_DEADLINE: Duration = Duration::from_secs(60);
/// Frames a connection may hold queued, at most a 64 KiB frame each, before
/// its `recon/1` is read no further: a peer that asks faster than it reads is
/// answered once it reads, and every frame it asked by is.
pub(crate) const MAX_QUEUED_REPLIES: usize = 1024;
/// A retired connection closes this long after it was retired or last used,
/// once no request stream is in flight on it. The peer keeps using it, and
/// writing on its `recon/1`, only until it has seen the winner too.
pub(crate) const DRAIN_GRACE: Duration = Duration::from_secs(2);
/// Bound on opening a stream, which waits for the peer to allow one more: a
/// request stream once its permit is taken, and a walk stream with its tag and
/// Open frame.
const OPEN_DEADLINE: Duration = Duration::from_secs(60);
/// Bound on serving one request stream (total for `dht/1` and strangers).
pub(crate) const REQUEST_DEADLINE: Duration = Duration::from_secs(300);
/// Bound on serving one neighbour `blob/1` request without byte progress in
/// either direction, so a blob of any size lands at a steady rate while a
/// stalled peer still frees its slot.
pub(crate) const BLOB_IDLE_DEADLINE: Duration = Duration::from_secs(60);
/// A stream delivers its tag within this bound or is dropped.
const TAG_DEADLINE: Duration = Duration::from_secs(10);
/// Connections per direction, neighbours not counted. Above it the least
/// recently used one is evicted.
pub(crate) const MAX_CONNECTIONS: usize = 64;
/// Request streams each side opens on one connection. Matched to
/// [`MAX_SERVED_PER_CONNECTION`] so an honest opener waits in its own
/// progress-watched line rather than sitting untimed in the server's
/// per-connection queue.
pub(crate) const MAX_REQUESTS_PER_CONNECTION: usize = MAX_SERVED_PER_CONNECTION;
/// Request streams the accepting side holds on one connection, waiting for a
/// permit or being served; one more is reset at once. An opener's own cap
/// lapses when it abandons a stream the acceptor still holds, so this bound
/// is what limits the streams one connection makes this side hold. It is
/// twice the opener's cap, so an opener within its cap never meets it.
pub(crate) const MAX_HELD_REQUESTS_PER_CONNECTION: usize = 2 * MAX_REQUESTS_PER_CONNECTION;
/// Request streams served at once across every connection.
pub(crate) const MAX_REQUESTS_GLOBAL: usize = 16;
/// Request streams served at once on one connection: half the table's, so a
/// neighbour that holds its requests open until their deadline leaves the
/// other half to the rest. Neighbour connections take nothing from the
/// strangers' share, so only this bounds what one of them holds.
pub(crate) const MAX_SERVED_PER_CONNECTION: usize = MAX_REQUESTS_GLOBAL / 2;
/// Request streams served at once on connections that are not neighbour
/// connections: half the table's. Keys cost nothing, so a stranger (a DHT
/// caller, a first contact) can hold requests open until their deadline on
/// as many connections as it makes keys, and a share per key or per
/// connection would bound nothing. The other half is kept for the peers
/// this node syncs a collection with, which together can use every permit.
/// Half rather than less, because the DHT this node serves strangers is how
/// they find a collection's providers at all.
pub(crate) const MAX_STRANGER_REQUESTS: usize = MAX_REQUESTS_GLOBAL / 2;

// Connection close codes.
const CLOSE_NORMAL: u32 = 0;
const CLOSE_VIOLATION: u32 = 1;
/// Stream reset code: the stream's tag, or its `dht/1` operation, is unknown.
pub const RESET_UNKNOWN: u32 = 1;
/// Stream reset code: the connection already holds
/// [`MAX_HELD_REQUESTS_PER_CONNECTION`] request streams.
pub const RESET_BUSY: u32 = 3;
/// Stream reset code: the `walk/1` opener is not sent the collection.
pub const RESET_WALK_REFUSED: u32 = 4;
/// Stream reset code: the `walk/1` stream could not be served: it did not
/// open with an Open frame, no walk task runs, or the walk failed.
pub const RESET_WALK_FAILED: u32 = 5;
/// Stream reset code: the peer opened a `walk/1` stream for the same exchange
/// within a round trip, and the stream the smaller peer id opened survives.
pub const RESET_WALK_DUPLICATE: u32 = 6;

/// What streams mean. The table decides which request streams reach the
/// service and holds their permits; the service answers them, and hears what
/// happens on each connection's `recon/1`.
pub trait Service: Clone + Send + Sync + 'static {
    /// Serve one `dht/1` or `blob/1` stream after its tag.
    fn serve<W, R>(
        &self,
        peer: PeerId,
        tag: u8,
        send: &mut W,
        recv: &mut R,
    ) -> impl Future<Output = anyhow::Result<()>> + Send
    where
        W: SendStream,
        R: RecvStream;

    /// Hear one connection event. The `recon/1` reader waits for this, so a
    /// slow service holds back that connection's later frames.
    fn recon(&self, event: ReconEvent) -> impl Future<Output = ()> + Send {
        drop(event);
        async {}
    }
}

/// What happens on one connection: `Opened` comes before its frames, and
/// `Closed` after them, though it can overtake `Opened` when the connection
/// closes at once. [`Link::closed`] says which.
#[derive(Debug)]
pub enum ReconEvent {
    /// A connection can carry frames: this node dialled it, or the peer's
    /// opening frame arrived on it.
    Opened(Link),
    /// A frame arrived on the connection's `recon/1`.
    Frame(Link, Frame),
    /// The connection closed, as it does when its `recon/1` ends; frames
    /// queued on it go nowhere.
    Closed(Link),
}

/// One connection's `recon/1`, as a service sees it. Frames sent through it
/// are written in order on the connection's one `recon/1` stream. When that
/// stream ends, the connection closes, and what it wrote that the peer had
/// not read is lost with it.
#[derive(Clone)]
pub struct Link {
    state: Arc<State>,
}

impl Link {
    /// The connection's local id, unique within its table.
    pub fn id(&self) -> u64 {
        self.state.id
    }

    pub fn peer(&self) -> PeerId {
        self.state.peer
    }

    /// Whether this node dialled the connection.
    pub(crate) fn dialled(&self) -> bool {
        self.state.dialled
    }

    /// Queue one frame. It is dropped once the connection's `recon/1` has
    /// ended.
    pub fn send(&self, frame: Frame) {
        let _ = self.state.outbox.try_send(frame);
    }

    /// Mark or unmark this as a neighbour connection, which eviction spares.
    /// Becoming one is use: the peering's first push has a few seconds' wait.
    pub fn set_neighbour(&self, neighbour: bool) {
        if !self.state.neighbour.swap(neighbour, Ordering::SeqCst) && neighbour {
            self.state.touch();
        }
    }

    /// Frames queued and not yet taken by a `recon/1` writer.
    pub(crate) fn queued(&self) -> usize {
        self.state.outbox.max_capacity() - self.state.outbox.capacity()
    }

    /// Whether the tie-break retired the connection: it drains and closes.
    pub fn retired(&self) -> bool {
        self.state.retired.load(Ordering::SeqCst)
    }

    /// Whether the connection has closed.
    pub fn closed(&self) -> bool {
        self.state.closed.load(Ordering::SeqCst)
    }

    /// A link to no connection, whose queued frames the test reads back.
    #[cfg(test)]
    pub(crate) fn detached(id: u64, peer: PeerId) -> (Self, mpsc::Receiver<Frame>) {
        let state = State::new(id, peer, [0; 32], true);
        let (outbox, frames) = outbox();
        let state = Arc::new(State {
            outbox,
            ..Arc::into_inner(state).unwrap()
        });
        (Self { state }, frames)
    }
}

impl std::fmt::Debug for Link {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Link")
            .field("id", &self.state.id)
            .field("peer", &hex::encode(&self.state.peer[..4]))
            .finish()
    }
}

/// The connections of one node, of both directions, keyed by peer.
pub struct ConnectionTable<T: Transport, S> {
    shared: Arc<Shared<T, S>>,
}

impl<T: Transport, S> Clone for ConnectionTable<T, S> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
        }
    }
}

struct Shared<T: Transport, S> {
    transport: T,
    service: S,
    requests: Arc<Semaphore>,
    /// The share of `requests` that connections other than neighbour
    /// connections may hold.
    strangers: Arc<Semaphore>,
    /// This node's dial counter. It starts at the wall clock in nanoseconds,
    /// so a restarted node's dials outrank the ones it made before.
    sequence: AtomicU64,
    next_id: AtomicU64,
    table: Mutex<Table<T::Conn>>,
    /// The walks task, once it runs: it takes the `walk/1` streams peers
    /// open.
    walks: OnceLock<WalksHandle>,
}

struct Table<C> {
    /// Every live connection, by local id.
    connections: HashMap<u64, Entry<C>>,
    /// The connection each peer's streams are opened on.
    current: HashMap<PeerId, u64>,
    /// Dials in progress, shared by every caller waiting for one peer.
    dials: HashMap<PeerId, Arc<Dial<C>>>,
}

#[derive(Clone)]
struct Entry<C> {
    conn: C,
    state: Arc<State>,
    /// The key the transport authenticated, readable while the entry is held.
    key: Option<Arc<crate::peer_keys::KeyPin>>,
}

struct Dial<C> {
    result: tokio::sync::OnceCell<Result<Connection<C>, Arc<anyhow::Error>>>,
}

/// One connection's shared state, held by its handles and stream halves.
struct State {
    id: u64,
    peer: PeerId,
    /// Whether this node dialled the connection.
    dialled: bool,
    /// The key that dialled it.
    dialler: PeerId,
    /// The dialler's sequence number: known at once for this node's dials,
    /// and from the opening `recon/1` frame for accepted ones.
    sequence: OnceLock<u64>,
    epoch: Instant,
    /// Nanoseconds after `epoch` of the last use: a byte sent or received on
    /// any stream but `recon/1`, becoming a neighbour's, or the retirement.
    last_use: AtomicU64,
    /// Request and walk streams open on the connection, in either
    /// direction.
    in_flight: AtomicUsize,
    /// Callers holding a [`Connection`] handle to it.
    handles: AtomicUsize,
    retired: AtomicBool,
    neighbour: AtomicBool,
    /// The peer opened this accepted connection's `recon/1`.
    recon: AtomicBool,
    /// Woken on retirement and on the last in-flight stream.
    changed: Notify,
    opened: Arc<Semaphore>,
    /// Moves when a request stream this side opened receives a byte.
    line: AtomicU64,
    held: Arc<Semaphore>,
    /// Request streams served at once on the connection.
    served: Semaphore,
    /// Frames waiting for the connection's `recon/1` writer, which takes the
    /// receiver and drops it when the stream ends.
    outbox: mpsc::Sender<Frame>,
    /// Notified with every frame the writer took.
    taken: Notify,
    outbox_frames: Mutex<Option<mpsc::Receiver<Frame>>>,
    /// The service heard `ReconEvent::Opened` for this connection.
    announced: AtomicBool,
    /// The accept loop ended.
    closed: AtomicBool,
}

impl State {
    fn new(id: u64, peer: PeerId, local: PeerId, dialled: bool) -> Arc<Self> {
        let (outbox, outbox_frames) = outbox();
        Arc::new(Self {
            id,
            peer,
            dialled,
            dialler: if dialled { local } else { peer },
            sequence: OnceLock::new(),
            epoch: Instant::now(),
            last_use: AtomicU64::new(0),
            in_flight: AtomicUsize::new(0),
            handles: AtomicUsize::new(0),
            retired: AtomicBool::new(false),
            neighbour: AtomicBool::new(false),
            recon: AtomicBool::new(false),
            changed: Notify::new(),
            opened: Arc::new(Semaphore::new(MAX_REQUESTS_PER_CONNECTION)),
            line: AtomicU64::new(0),
            held: Arc::new(Semaphore::new(MAX_HELD_REQUESTS_PER_CONNECTION)),
            served: Semaphore::new(MAX_SERVED_PER_CONNECTION),
            outbox,
            taken: Notify::new(),
            outbox_frames: Mutex::new(Some(outbox_frames)),
            announced: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        })
    }

    fn touch(&self) {
        let elapsed = self.epoch.elapsed().as_nanos() as u64;
        self.last_use.fetch_max(elapsed, Ordering::Relaxed);
    }

    fn last_use(&self) -> Instant {
        self.epoch + Duration::from_nanos(self.last_use.load(Ordering::Relaxed))
    }

    /// When the connection closes unless it is used first. A retired
    /// connection waits only [`DRAIN_GRACE`] once no request stream is in
    /// flight on it.
    fn deadline(&self) -> Instant {
        let drained =
            self.retired.load(Ordering::SeqCst) && self.in_flight.load(Ordering::SeqCst) == 0;
        self.last_use()
            + if drained {
                DRAIN_GRACE
            } else {
                CONNECTION_IDLE_DEADLINE
            }
    }

    /// Whether a request stream or a caller's handle uses the connection.
    fn in_use(&self) -> bool {
        self.in_flight.load(Ordering::SeqCst) > 0 || self.handles.load(Ordering::SeqCst) > 0
    }

    /// Called under the table's lock. The drain's grace runs from here however
    /// long the connection went unused, since the peer may still be writing on
    /// its `recon/1`: so the touch comes first, and the accept loop never sees
    /// a retired connection without it.
    fn retire(&self) {
        if !self.retired.load(Ordering::SeqCst) {
            self.touch();
            self.retired.store(true, Ordering::SeqCst);
            self.changed.notify_waiters();
        }
    }

    /// Whether this connection is kept over `other` by both sides.
    fn outranks(&self, other: &State) -> bool {
        let (Some(mine), Some(theirs)) = (self.sequence.get(), other.sequence.get()) else {
            return false;
        };
        self.dialler < other.dialler || (self.dialler == other.dialler && mine > theirs)
    }
}

/// A connection's frame queue. It refuses no frame: its capacity is the
/// most a channel counts, so that what it holds can be read off it.
fn outbox() -> (mpsc::Sender<Frame>, mpsc::Receiver<Frame>) {
    mpsc::channel(Semaphore::MAX_PERMITS)
}

/// Counts one request or walk stream as in flight until dropped.
struct InFlight {
    state: Arc<State>,
    _permit: Option<OwnedSemaphorePermit>,
    /// The handle an outgoing request was opened through.
    handle: Option<Arc<Handle>>,
}

impl InFlight {
    fn new(
        state: &Arc<State>,
        permit: Option<OwnedSemaphorePermit>,
        handle: Option<Arc<Handle>>,
    ) -> Self {
        state.in_flight.fetch_add(1, Ordering::SeqCst);
        Self {
            state: state.clone(),
            _permit: permit,
            handle,
        }
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        if self.state.in_flight.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.state.changed.notify_waiters();
        }
    }
}

/// One caller's hold on a connection, shared by the clones of its
/// [`Connection`].
struct Handle {
    state: Arc<State>,
    /// A stream opened through this handle failed in the transport: the peer
    /// reset or stopped it, or the connection was lost.
    aborted: AtomicBool,
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.state.handles.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A connection handed out by a [`ConnectionTable`].
///
/// Streams opened through it are request streams: each holds one of the
/// connection's opener permits until both its halves drop. While a handle
/// lives, eviction prefers other connections. The table's accept loop is
/// the only acceptor, so [`Conn::accept_bi`] on a handle yields nothing.
pub struct Connection<C> {
    conn: C,
    handle: Arc<Handle>,
}

impl<C: Clone> Clone for Connection<C> {
    fn clone(&self) -> Self {
        Self {
            conn: self.conn.clone(),
            handle: self.handle.clone(),
        }
    }
}

/// Two handles are equal when they name the same connection.
impl<C> PartialEq for Connection<C> {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.handle.state, &other.handle.state)
    }
}

impl<C> Eq for Connection<C> {}

impl<C> Connection<C> {
    fn new(conn: C, state: Arc<State>) -> Self {
        state.handles.fetch_add(1, Ordering::SeqCst);
        Self {
            conn,
            handle: Arc::new(Handle {
                state,
                aborted: AtomicBool::new(false),
            }),
        }
    }

    fn state(&self) -> &Arc<State> {
        &self.handle.state
    }

    /// The key that dialled this connection.
    pub fn dialler(&self) -> PeerId {
        self.state().dialler
    }

    /// The dialler's sequence number, once known.
    pub fn sequence(&self) -> Option<u64> {
        self.state().sequence.get().copied()
    }

    /// Mark or unmark this as a neighbour connection, which eviction spares.
    pub fn set_neighbour(&self, neighbour: bool) {
        self.link().set_neighbour(neighbour);
    }

    /// Moves with the line of this side's requests: one that waits for a permit
    /// waits for those ahead, which move it as they receive bytes.
    pub(crate) fn line(&self) -> u64 {
        self.state().line.load(Ordering::Relaxed)
    }

    /// The connection's `recon/1`, as its service sees it.
    pub fn link(&self) -> Link {
        Link {
            state: self.state().clone(),
        }
    }
}

impl<C: Conn> Conn for Connection<C> {
    type SendHalf = Tracked<C::SendHalf>;
    type RecvHalf = Tracked<C::RecvHalf>;

    fn remote_id(&self) -> PeerId {
        self.conn.remote_id()
    }

    fn remote_key(&self) -> Option<std::sync::Arc<[u8]>> {
        self.conn.remote_key()
    }

    async fn open_bi(&self) -> anyhow::Result<(Self::SendHalf, Self::RecvHalf)> {
        let state = self.state();
        let permit = state
            .opened
            .clone()
            .acquire_owned()
            .await
            .expect("connection opener permits are never closed");
        let (send, recv) = tokio::time::timeout(OPEN_DEADLINE, self.conn.open_bi()).await??;
        let request = Arc::new(InFlight::new(
            state,
            Some(permit),
            Some(self.handle.clone()),
        ));
        Ok((
            Tracked::new(send, state, Some(request.clone())),
            Tracked::new(recv, state, Some(request)),
        ))
    }

    async fn accept_bi(&self) -> Option<(Self::SendHalf, Self::RecvHalf)> {
        None
    }

    fn close(&self, code: u32, reason: &[u8]) {
        self.conn.close(code, reason);
    }
}

/// Byte-progress clock shared by the two halves of a served neighbour `blob/1`
/// stream so serving ends on stall instead of a fixed total duration.
struct StreamProgress {
    epoch: Instant,
    last: AtomicU64,
}

impl StreamProgress {
    fn now() -> Arc<Self> {
        Arc::new(Self {
            epoch: Instant::now(),
            last: AtomicU64::new(0),
        })
    }

    fn touch(&self) {
        let elapsed = self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.last.fetch_max(elapsed, Ordering::Relaxed);
    }

    fn deadline(&self, idle: Duration) -> Instant {
        self.epoch + Duration::from_nanos(self.last.load(Ordering::Relaxed)) + idle
    }
}

/// Run `fut` until it completes or `progress` sees no byte moved for `idle`.
async fn serve_until_idle<F, T>(idle: Duration, progress: &StreamProgress, fut: F) -> Option<T>
where
    F: std::future::Future<Output = T>,
{
    tokio::pin!(fut);
    loop {
        let deadline = progress.deadline(idle);
        tokio::select! {
            result = &mut fut => return Some(result),
            () = tokio::time::sleep_until(deadline) => {
                if Instant::now() >= progress.deadline(idle) {
                    return None;
                }
            }
        }
    }
}

/// A stream half whose bytes use its connection: every stream's but `recon/1`'s.
pub struct Tracked<S> {
    inner: S,
    state: Arc<State>,
    request: Option<Arc<InFlight>>,
    progress: Option<Arc<StreamProgress>>,
}

impl<S> Tracked<S> {
    fn new(inner: S, state: &Arc<State>, request: Option<Arc<InFlight>>) -> Self {
        Self {
            inner,
            state: state.clone(),
            request,
            progress: None,
        }
    }

    /// Note one poll of the inner half: progress keeps the connection from
    /// going idle, and an error marks the handle the request was opened
    /// through.
    fn note<T>(&self, polled: Poll<io::Result<T>>, progressed: bool) -> Poll<io::Result<T>> {
        match polled {
            Poll::Ready(Ok(_)) if progressed => {
                self.state.touch();
                if let Some(progress) = &self.progress {
                    progress.touch();
                }
            }
            Poll::Ready(Err(_)) => {
                let handle = self
                    .request
                    .as_ref()
                    .and_then(|request| request.handle.as_ref());
                if let Some(handle) = handle {
                    handle.aborted.store(true, Ordering::SeqCst);
                }
            }
            _ => {}
        }
        polled
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Tracked<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        let progressed = buf.filled().len() > before;
        if progressed && self.request.as_ref().is_some_and(|request| request.handle.is_some()) {
            self.state.line.fetch_add(1, Ordering::Relaxed);
        }
        self.note(polled, progressed)
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Tracked<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        let progressed = matches!(polled, Poll::Ready(Ok(written)) if written > 0);
        self.note(polled, progressed)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        let progressed = matches!(polled, Poll::Ready(Ok(written)) if written > 0);
        self.note(polled, progressed)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.inner).poll_flush(cx);
        self.note(polled, false)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.note(polled, false)
    }
}

impl<W: SendStream> SendStream for Tracked<W> {
    fn reset(&mut self, code: u32) {
        self.inner.reset(code);
    }
}

impl<R: RecvStream> RecvStream for Tracked<R> {
    fn stop(&mut self, code: u32) {
        self.inner.stop(code);
    }
}

impl<T: Transport, S: Service> ConnectionTable<T, S> {
    pub fn new(transport: T, service: S) -> Self {
        let now = crate::clock::epoch_now().to_duration_since_j1900();
        Self {
            shared: Arc::new(Shared {
                transport,
                service,
                requests: Arc::new(Semaphore::new(MAX_REQUESTS_GLOBAL)),
                strangers: Arc::new(Semaphore::new(MAX_STRANGER_REQUESTS)),
                sequence: AtomicU64::new(now.total_nanoseconds() as u64),
                next_id: AtomicU64::new(0),
                table: Mutex::new(Table {
                    connections: HashMap::new(),
                    current: HashMap::new(),
                    dials: HashMap::new(),
                }),
                walks: OnceLock::new(),
            }),
        }
    }

    pub fn transport(&self) -> &T {
        &self.shared.transport
    }

    /// Hand the `walk/1` streams peers open to `walks`. Until a walks task
    /// is named, such a stream is reset.
    pub(crate) fn walks(&self, walks: WalksHandle) {
        let _ = self.shared.walks.set(walks);
    }

    /// The connection streams to `peer` are opened on, if there is one.
    pub fn current(&self, peer: PeerId) -> Option<Connection<T::Conn>> {
        self.shared.table.lock().unwrap().current(peer)
    }

    /// Whether `peer` has a connection streams can be opened on.
    pub(crate) fn is_connected(&self, peer: PeerId) -> bool {
        let table = self.shared.table.lock().unwrap();
        table
            .current
            .get(&peer)
            .is_some_and(|id| table.connections.contains_key(id))
    }

    /// Live connections, including undecided and draining ones.
    pub fn len(&self) -> usize {
        self.shared.table.lock().unwrap().connections.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[cfg(test)]
    pub(crate) fn service(&self) -> &S {
        &self.shared.service
    }

    /// Request streams that could start serving now, across the table.
    #[cfg(test)]
    pub(crate) fn available_requests(&self) -> usize {
        self.shared.requests.available_permits()
    }

    /// Peers with a dial in progress or a live connection.
    #[cfg(test)]
    pub(crate) fn peers(&self) -> std::collections::BTreeSet<PeerId> {
        let table = self.shared.table.lock().unwrap();
        let connected = table.connections.values().map(|entry| entry.state.peer);
        table.dials.keys().copied().chain(connected).collect()
    }

    /// The current connection to `peer`, dialling one if there is none.
    /// Concurrent callers for one peer share a single dial.
    pub async fn connect(&self, peer: PeerId) -> anyhow::Result<Connection<T::Conn>> {
        if let Some(connection) = self.current(peer) {
            return Ok(connection);
        }
        let mut waiter = DialWaiter {
            shared: &self.shared,
            peer,
            dial: Some(self.shared.table.lock().unwrap().dial(peer)),
        };
        let dial = waiter.dial.as_ref().unwrap();
        let result = dial
            .result
            .get_or_init(|| self.shared.dial(peer))
            .await
            .clone();
        // The connection now lives in the table; later callers find it there.
        let dial = waiter.dial.take().unwrap();
        let finished = self.shared.table.lock().unwrap().finish(peer, &dial);
        drop((dial, finished));
        // Each caller holds its own handle, not the one the dial produced.
        result
            .map(|connection| {
                let state = connection.state().clone();
                Connection::new(connection.conn, state)
            })
            .map_err(|error| anyhow::anyhow!(error.to_string()))
    }

    /// Take an inbound connection. It serves at once; it can be chosen for
    /// opening streams once its opening `recon/1` frame arrives.
    pub fn accept(&self, conn: T::Conn) -> tokio::task::JoinHandle<()> {
        let peer = conn.remote_id();
        let state = self.shared.state(peer, false);
        self.shared.register(conn, state)
    }

    /// Close `connection` after a request on it failed, unless the table has
    /// already let go of it or the failure stayed on the request's stream: a
    /// stream opened through this handle was reset or stopped by the peer, or
    /// lost with the connection. Other requests and the peer's own streams
    /// share the connection, so it closes only for a peer that broke a
    /// request's protocol. Callers do not invalidate after a deadline.
    pub fn invalidate(&self, connection: &Connection<T::Conn>) {
        if connection.handle.aborted.load(Ordering::SeqCst) {
            return;
        }
        let removed = self.shared.table.lock().unwrap().remove(connection.state());
        if removed {
            connection
                .conn
                .close(CLOSE_NORMAL, b"connection invalidated");
        }
    }
}

/// Owns one caller's share of a dial until it hands off the result. The last
/// cancelled waiter removes a dial nobody completed; the others keep its
/// cell and can take over its cancelled initializer.
struct DialWaiter<'a, T: Transport, S> {
    shared: &'a Shared<T, S>,
    peer: PeerId,
    dial: Option<Arc<Dial<T::Conn>>>,
}

impl<T: Transport, S> Drop for DialWaiter<'_, T, S> {
    fn drop(&mut self) {
        if let Some(dial) = self.dial.take() {
            let released = self.shared.table.lock().unwrap().release(self.peer, dial);
            drop(released);
        }
    }
}

impl<C: Conn> Table<C> {
    fn current(&self, peer: PeerId) -> Option<Connection<C>> {
        let entry = self.connections.get(self.current.get(&peer)?)?;
        Some(Connection::new(entry.conn.clone(), entry.state.clone()))
    }

    fn dial(&mut self, peer: PeerId) -> Arc<Dial<C>> {
        self.dials
            .entry(peer)
            .or_insert_with(|| {
                Arc::new(Dial {
                    result: tokio::sync::OnceCell::new(),
                })
            })
            .clone()
    }

    /// Retire a completed dial. Returns it so its last reference drops
    /// outside the lock.
    fn finish(&mut self, peer: PeerId, dial: &Arc<Dial<C>>) -> Option<Arc<Dial<C>>> {
        if self
            .dials
            .get(&peer)
            .is_some_and(|current| Arc::ptr_eq(current, dial))
        {
            self.dials.remove(&peer)
        } else {
            None
        }
    }

    fn release(&mut self, peer: PeerId, dial: Arc<Dial<C>>) -> Option<Arc<Dial<C>>> {
        if !self
            .dials
            .get(&peer)
            .is_some_and(|current| Arc::ptr_eq(current, &dial))
        {
            return Some(dial);
        }
        // The map still owns this dial, so dropping the waiter's reference
        // destroys nothing. Drop it before deciding: concurrent cancellations
        // must not each see the other's departing reference.
        drop(dial);
        let current = self.dials.get(&peer).unwrap();
        if current.result.get().is_none() && Arc::strong_count(current) == 1 {
            self.dials.remove(&peer)
        } else {
            None
        }
    }

    /// Decide between `state`'s connection and its peer's current one, now
    /// that its sequence number is known. The loser is retired.
    fn rank(&mut self, state: &Arc<State>) {
        if state.retired.load(Ordering::SeqCst) || !self.connections.contains_key(&state.id) {
            return;
        }
        let present = self
            .current
            .get(&state.peer)
            .and_then(|id| self.connections.get(id));
        match present {
            Some(present) if present.state.id == state.id => {}
            Some(present) if !state.outranks(&present.state) => state.retire(),
            present => {
                if let Some(present) = present {
                    present.state.retire();
                }
                self.current.insert(state.peer, state.id);
            }
        }
    }

    /// Forget a connection. Returns whether it was still held.
    fn remove(&mut self, state: &State) -> bool {
        if self.current.get(&state.peer) == Some(&state.id) {
            self.current.remove(&state.peer);
        }
        self.connections.remove(&state.id).is_some()
    }

    /// Above the cap in `state`'s direction, pick the connection to close:
    /// least recently used, preferring draining ones and ones nobody uses,
    /// never a neighbour and never the newcomer itself.
    fn evict(&mut self, state: &State) -> Option<C> {
        let candidates = || {
            self.connections.values().filter(|entry| {
                entry.state.dialled == state.dialled
                    && !entry.state.neighbour.load(Ordering::SeqCst)
            })
        };
        if candidates().count() <= MAX_CONNECTIONS {
            return None;
        }
        let victim = candidates()
            .filter(|entry| entry.state.id != state.id)
            .min_by_key(|entry| {
                (
                    !entry.state.retired.load(Ordering::SeqCst),
                    entry.state.in_use(),
                    entry.state.last_use(),
                    entry.state.id,
                )
            })?
            .clone();
        self.remove(&victim.state);
        Some(victim.conn)
    }
}

impl<T: Transport, S: Service> Shared<T, S> {
    fn state(&self, peer: PeerId, dialled: bool) -> Arc<State> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        State::new(id, peer, self.transport.local_id(), dialled)
    }

    async fn dial(
        self: &Arc<Self>,
        peer: PeerId,
    ) -> Result<Connection<T::Conn>, Arc<anyhow::Error>> {
        let opened = tokio::time::timeout(DIAL_DEADLINE, async {
            let conn = self.transport.dial(peer, PILE_SYNC_ALPN).await?;
            if conn.remote_id() != peer {
                anyhow::bail!("dialed endpoint identity does not match requested peer");
            }
            let state = self.state(peer, true);
            let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
            state.sequence.set(sequence).unwrap();
            let (send, recv) = open_recon(&conn, &state).await?;
            Ok((conn, state, send, recv))
        })
        .await
        .map_err(|_| anyhow::anyhow!("connection setup deadline exceeded"))
        .and_then(|opened| opened)
        .map_err(Arc::new)?;
        let (conn, state, send, recv) = opened;
        // The service hears of the connection before its accept loop can
        // close it and before any of its frames.
        state.announced.store(true, Ordering::SeqCst);
        let link = Link {
            state: state.clone(),
        };
        self.service.recon(ReconEvent::Opened(link)).await;
        tokio::spawn(recon(
            Arc::downgrade(self),
            conn.clone(),
            state.clone(),
            send,
            recv,
        ));
        self.register(conn.clone(), state.clone());
        // Another connection may already outrank this one.
        Ok(self
            .table
            .lock()
            .unwrap()
            .current(peer)
            .unwrap_or_else(|| Connection::new(conn, state)))
    }

    /// Hold a connection and start its accept loop. The key the transport
    /// authenticated is kept by its handle for admission decisions, pinned
    /// for as long as the table holds the connection.
    fn register(self: &Arc<Self>, conn: T::Conn, state: Arc<State>) -> tokio::task::JoinHandle<()> {
        let key = conn.remote_key().and_then(|key| {
            let pin = crate::peer_keys::pin(conn.remote_id(), &key);
            if pin.is_none() {
                tracing::warn!("transport key is not the handle it authenticated; ignored");
            }
            pin.map(Arc::new)
        });
        let evicted = {
            let mut table = self.table.lock().unwrap();
            table.connections.insert(
                state.id,
                Entry {
                    conn: conn.clone(),
                    state: state.clone(),
                    key,
                },
            );
            if state.sequence.get().is_some() {
                table.rank(&state);
            }
            table.evict(&state)
        };
        if let Some(evicted) = evicted {
            debug!(target: "triblespace_net::handoff", "connection limit reached; evicting the least recently used");
            evicted.close(CLOSE_NORMAL, b"connection evicted");
        }
        let span = info_span!("connection", peer = %hex::encode(&state.peer[..4]));
        tokio::spawn(accept_loop(Arc::downgrade(self), conn, state).instrument(span))
    }
}

impl<T: Transport, S> Drop for Shared<T, S> {
    fn drop(&mut self) {
        let table = self
            .table
            .get_mut()
            .unwrap_or_else(|error| error.into_inner());
        for entry in table.connections.values() {
            entry.conn.close(CLOSE_NORMAL, b"connection table dropped");
        }
    }
}

/// One connection's accept loop and idle check, for either direction.
async fn accept_loop<T: Transport, S: Service>(
    shared: Weak<Shared<T, S>>,
    conn: T::Conn,
    state: Arc<State>,
) {
    debug!(target: "triblespace_net::handoff", dialled = state.dialled, "connection accept loop started");
    let closing = loop {
        let changed = state.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let deadline = state.deadline();
        tokio::select! {
            accepted = conn.accept_bi() => {
                let Some((send, recv)) = accepted else {
                    debug!(target: "triblespace_net::handoff", "connection accept ended");
                    break None;
                };
                let Some(table) = shared.upgrade() else {
                    break None;
                };
                let service = table.service.clone();
                let permits = (table.requests.clone(), table.strangers.clone());
                drop(table);
                let accepted = Accepted {
                    send: Tracked::new(send, &state, None),
                    recv: Tracked::new(recv, &state, None),
                };
                tokio::spawn(
                    stream(shared.clone(), conn.clone(), state.clone(), service, permits, accepted)
                        .instrument(debug_span!("stream", tag = tracing::field::Empty).or_current()),
                );
            }
            () = tokio::time::sleep_until(deadline) => {
                if Instant::now() >= state.deadline() {
                    break Some(if state.retired.load(Ordering::SeqCst) {
                        "connection drained"
                    } else {
                        "connection idle timeout"
                    });
                }
            }
            () = &mut changed => {}
        }
    };
    if let Some(reason) = closing {
        debug!(target: "triblespace_net::handoff", reason, "closing connection");
        conn.close(CLOSE_NORMAL, reason.as_bytes());
    }
    state.closed.store(true, Ordering::SeqCst);
    if let Some(table) = shared.upgrade() {
        table.table.lock().unwrap().remove(&state);
        if state.announced.load(Ordering::SeqCst) {
            // The walks cancel this connection's exchanges, leaving a
            // replacement's walks and peer state intact.
            if let Some(walks) = table.walks.get() {
                walks.closed(Link {
                    state: state.clone(),
                });
            }
            let service = table.service.clone();
            drop(table);
            service.recon(ReconEvent::Closed(Link { state })).await;
        }
    }
}

/// A stream the peer opened.
struct Accepted<C: Conn> {
    send: Tracked<C::SendHalf>,
    recv: Tracked<C::RecvHalf>,
}

/// Dispatch one accepted stream on its tag.
async fn stream<T: Transport, S: Service>(
    shared: Weak<Shared<T, S>>,
    conn: T::Conn,
    state: Arc<State>,
    service: S,
    (requests, strangers): (Arc<Semaphore>, Arc<Semaphore>),
    accepted: Accepted<T::Conn>,
) {
    let Accepted { mut send, mut recv } = accepted;
    let tag = match tokio::time::timeout(TAG_DEADLINE, recv_u8(&mut recv)).await {
        Ok(Ok(tag)) => tag,
        Ok(Err(error)) => return debug!(%error, "stream ended before its tag"),
        Err(_) => return debug!("stream tag deadline exceeded"),
    };
    tracing::Span::current().record("tag", tag_name(tag));
    match tag {
        // The dialler opens the one `recon/1` as it connects.
        TAG_RECON => {
            if state.dialled {
                violation(&conn, "recon/1 opened by the side that did not dial");
            } else if state.recon.swap(true, Ordering::SeqCst) {
                violation(&conn, "a second recon/1 stream");
            } else {
                // Its tag was use; what follows is bookkeeping.
                recon(shared, conn, state, send.inner, recv.inner).await;
            }
        }
        TAG_DHT | TAG_BLOB => {
            // A held stream keeps the opener's stream credit even after the
            // opener gave up on it, so the connection holds a bounded number
            // and resets the rest. Within the bound, a burst waits for its
            // permit instead: other streams may be serving independent
            // requests on the connection.
            let Ok(_held) = state.held.clone().try_acquire_owned() else {
                debug!("resetting a request stream beyond the connection's bound");
                send.reset(RESET_BUSY);
                recv.stop(RESET_BUSY);
                return;
            };
            let _request = InFlight::new(&state, None, None);
            let Ok(_share) = state.served.acquire().await else {
                return;
            };
            let _stranger = if state.neighbour.load(Ordering::SeqCst) {
                None
            } else {
                let Ok(stranger) = strangers.acquire_owned().await else {
                    return;
                };
                Some(stranger)
            };
            let Ok(_global) = requests.acquire_owned().await else {
                return;
            };
            let served = if tag == TAG_BLOB && _stranger.is_none() {
                let progress = StreamProgress::now();
                send.progress = Some(progress.clone());
                recv.progress = Some(progress.clone());
                serve_until_idle(
                    BLOB_IDLE_DEADLINE,
                    &progress,
                    service.serve(state.peer, tag, &mut send, &mut recv),
                )
                .await
            } else {
                tokio::time::timeout(
                    REQUEST_DEADLINE,
                    service.serve(state.peer, tag, &mut send, &mut recv),
                )
                .await
                .ok()
            };
            match served {
                Some(Ok(())) => {}
                Some(Err(error)) => debug!(%error, "request stream failed"),
                None => warn!("request stream deadline exceeded"),
            }
            let _ = send.shutdown().await;
        }
        // A walk/1 opens with the collection and kind it pushes, and the
        // walks task serves it from there. It takes no permit: its own
        // windows bound it, and stream credit holds a sender whose receiver
        // stops reading. It counts as in flight while either half lives.
        TAG_WALK => {
            let walk = Arc::new(InFlight::new(&state, None, None));
            send.request = Some(walk.clone());
            recv.request = Some(walk);
            let open = match tokio::time::timeout(TAG_DEADLINE, read_frame(&mut recv)).await {
                Ok(Ok(Some((kind, payload)))) => walk_stream::Frame::decode(kind, &payload),
                _ => Ok(None),
            };
            let walks = shared
                .upgrade()
                .and_then(|table| table.walks.get().cloned());
            match (open, walks) {
                (
                    Ok(Some(walk_stream::Frame::Open {
                        collection,
                        kind,
                        algorithm,
                        offer,
                    })),
                    Some(walks),
                ) => {
                    walks.incoming(
                        Link {
                            state: state.clone(),
                        },
                        collection,
                        kind,
                        algorithm,
                        offer,
                        Box::new(send),
                        Box::new(recv),
                    );
                }
                (open, walks) => {
                    debug!(
                        opened = matches!(open, Ok(Some(_))),
                        served = walks.is_some(),
                        "resetting a walk/1 stream"
                    );
                    send.reset(RESET_WALK_FAILED);
                    recv.stop(RESET_WALK_FAILED);
                }
            }
        }
        unknown => {
            debug!(tag = unknown, "resetting a stream with an unknown tag");
            send.reset(RESET_UNKNOWN);
            recv.stop(RESET_UNKNOWN);
        }
    }
}

fn tag_name(tag: u8) -> &'static str {
    match tag {
        TAG_RECON => "recon/1",
        TAG_DHT => "dht/1",
        TAG_BLOB => "blob/1",
        TAG_WALK => "walk/1",
        _ => "unknown",
    }
}

/// Open a `recon/1` stream on a connection this node dialled, with the
/// opening frame that carries its sequence number. Its bytes are no use of
/// the connection, so its halves are not [`Tracked`].
async fn open_recon<C: Conn>(
    conn: &C,
    state: &State,
) -> anyhow::Result<(C::SendHalf, C::RecvHalf)> {
    let sequence = *state
        .sequence
        .get()
        .expect("a dialled connection knows its sequence");
    let (mut send, recv) = conn.open_bi().await?;
    send_u8(&mut send, TAG_RECON).await?;
    write_frame(&mut send, FRAME_OPEN, &sequence.to_be_bytes()).await?;
    Ok((send, recv))
}

/// Open a `walk/1` stream on `connection` for a push of C's tree of `kind`:
/// the tag, then the Open frame, within [`OPEN_DEADLINE`]. It takes no request
/// permit; its frames keep the connection from going idle, and it counts as in
/// flight while either half lives.
pub(crate) async fn open_walk<C: Conn>(
    connection: &Connection<C>,
    collection: CollectionHandle,
    kind: WalkKind,
    algorithm: walk_stream::Algorithm,
    offer: Option<walk_stream::OfferRole>,
) -> anyhow::Result<(Tracked<C::SendHalf>, Tracked<C::RecvHalf>)> {
    let state = connection.state();
    let opened = async {
        let (send, recv) = connection.conn.open_bi().await?;
        let walk = Arc::new(InFlight::new(state, None, None));
        let mut send = Tracked::new(send, state, Some(walk.clone()));
        send_u8(&mut send, TAG_WALK).await?;
        let (frame, payload) = walk_stream::Frame::Open {
            collection,
            kind,
            algorithm,
            offer,
        }
        .encode();
        write_frame(&mut send, frame, &payload).await?;
        Ok((send, Tracked::new(recv, state, Some(walk))))
    };
    tokio::time::timeout(OPEN_DEADLINE, opened).await?
}

/// Close the connection for a peer that broke the `recon/1` protocol.
fn violation<C: Conn>(conn: &C, violation: &'static str) {
    warn!(
        violation,
        "recon/1 protocol violation; closing the connection"
    );
    conn.close(CLOSE_VIOLATION, violation.as_bytes());
}

/// Run the connection's one `recon/1` stream after its tag, and close the
/// connection when it ends. On the accepting side the first frame names the
/// dialler's sequence number, which decides between this connection and any
/// other to the same peer.
///
/// Both directions run at once: each frame read goes to the service as it
/// arrives, and the connection's queued frames are written as they come. A
/// frame that waits [`RECON_CREDIT_DEADLINE`] for credit ends the stream.
async fn recon<T: Transport, S: Service>(
    shared: Weak<Shared<T, S>>,
    conn: T::Conn,
    state: Arc<State>,
    mut send: <T::Conn as Conn>::SendHalf,
    mut recv: <T::Conn as Conn>::RecvHalf,
) {
    let Some(service) = shared.upgrade().map(|table| table.service.clone()) else {
        return;
    };
    let link = Link {
        state: state.clone(),
    };
    let mut outbox = state
        .outbox_frames
        .lock()
        .unwrap()
        .take()
        .expect("a connection runs one recon/1");
    let frames = async {
        if !state.dialled {
            let sequence = match read_frame(&mut recv).await? {
                Some((FRAME_OPEN, payload)) => u64::from_be_bytes(
                    payload
                        .try_into()
                        .map_err(|_| FrameError::Violation("malformed opening frame"))?,
                ),
                Some(_) => return Err(FrameError::Violation("recon/1 must open first")),
                None => return Ok(()),
            };
            // Nothing else sets an accepted connection's sequence.
            let _ = state.sequence.set(sequence);
            if let Some(table) = shared.upgrade() {
                table.table.lock().unwrap().rank(&state);
            }
            state.announced.store(true, Ordering::SeqCst);
            service.recon(ReconEvent::Opened(link.clone())).await;
        }
        loop {
            while link.queued() >= MAX_QUEUED_REPLIES {
                state.taken.notified().await;
            }
            let Some((kind, payload)) = read_frame(&mut recv).await? else {
                return Ok(());
            };
            if kind == FRAME_OPEN {
                return Err(FrameError::Violation("recon/1 opened twice"));
            }
            match Frame::decode(kind, &payload) {
                Ok(Some(frame)) => service.recon(ReconEvent::Frame(link.clone(), frame)).await,
                Ok(None) => {}
                Err(Malformed(violation)) => return Err(FrameError::Violation(violation)),
            }
        }
    };
    let writer = async {
        // The connection's state holds the sender, so this ends only when a
        // write fails.
        while let Some(frame) = outbox.recv().await {
            state.taken.notify_one();
            let (kind, payload) = frame.encode();
            let written = write_frame(&mut send, kind, &payload);
            match tokio::time::timeout(RECON_CREDIT_DEADLINE, written).await {
                Ok(written) => {
                    written.map_err(|error| FrameError::Transport(io::Error::other(error)))?
                }
                Err(_) => return Err(FrameError::Stalled),
            }
        }
        Ok(())
    };
    let outcome = tokio::select! {
        outcome = frames => outcome,
        written = writer => written,
    };
    let reason = match outcome {
        Ok(()) => "recon/1 ended",
        Err(FrameError::Violation(broken)) => return violation(&conn, broken),
        Err(FrameError::Transport(error)) => {
            // At info, with the connection's age and disuse: on 2026-10-27
            // every walk on a connection ended at once under this reason,
            // and the error saying why was only visible at debug. Debug
            // form, because the Display of a lost stream is only "connection
            // lost": the cause (timed out, reset, closed by the peer and its
            // reason) is the inner error.
            info!(
                ?error,
                peer = %hex::encode(&state.peer[..8]),
                dialled = state.dialled,
                age = ?state.epoch.elapsed(),
                unused = ?state.last_use().elapsed(),
                "recon/1 stream failed"
            );
            "recon/1 failed"
        }
        Err(FrameError::Stalled) => "recon/1 got no credit",
    };
    debug!(target: "triblespace_net::handoff", reason, "closing connection");
    conn.close(CLOSE_NORMAL, reason.as_bytes());
}

/// A framing failure on `recon/1` or `walk/1`.
#[derive(Debug)]
pub(crate) enum FrameError {
    /// The peer broke the framing; the connection closes.
    Violation(&'static str),
    /// The stream or its connection ended under the reader.
    Transport(io::Error),
    /// The peer granted no credit for [`RECON_CREDIT_DEADLINE`].
    Stalled,
}

impl From<io::Error> for FrameError {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            FrameError::Violation("truncated frame")
        } else {
            FrameError::Transport(error)
        }
    }
}

/// Read one frame, or `None` when the stream ends between frames.
pub(crate) async fn read_frame<R: AsyncRead + Unpin>(
    recv: &mut R,
) -> Result<Option<(u8, Vec<u8>)>, FrameError> {
    let mut kind = [0; 1];
    if recv.read(&mut kind).await? == 0 {
        return Ok(None);
    }
    let length = recv.read_u32().await?;
    if length > MAX_RECON_FRAME_BYTES {
        return Err(FrameError::Violation("oversized frame"));
    }
    let mut payload = vec![0; length as usize];
    recv.read_exact(&mut payload).await?;
    Ok(Some((kind[0], payload)))
}

/// Write one frame.
pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(
    send: &mut W,
    kind: u8,
    payload: &[u8],
) -> anyhow::Result<()> {
    let length = u32::try_from(payload.len())
        .ok()
        .filter(|length| *length <= MAX_RECON_FRAME_BYTES)
        .ok_or_else(|| anyhow::anyhow!("recon/1 frame payload too large"))?;
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(kind);
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(payload);
    send.write_all(&frame)
        .await
        .map_err(|error| anyhow::anyhow!("send recon/1 frame: {error}"))
}

#[cfg(all(test, feature = "sim"))]
mod tests {
    use super::*;
    use crate::recon::Flags;
    use crate::transport::sim::{SimConn, SimConfig, SimNet, SimTransport};
    use ed25519_dalek::SigningKey;

    /// A node whose `recon/1` events go through a bounded channel to one task,
    /// as a host's do, which refuses every peering request; on each connection
    /// that opens it first asks `asks` times itself. It counts the answers.
    #[derive(Clone)]
    struct Refuses(mpsc::Sender<ReconEvent>);

    impl Service for Refuses {
        async fn serve<W, R>(
            &self,
            _: PeerId,
            _: u8,
            _: &mut W,
            _: &mut R,
        ) -> anyhow::Result<()>
        where
            W: SendStream,
            R: RecvStream,
        {
            anyhow::bail!("no request streams here")
        }

        async fn recon(&self, event: ReconEvent) {
            let _ = self.0.send(event).await;
        }
    }

    struct Refusing {
        table: ConnectionTable<SimTransport, Refuses>,
        id: PeerId,
        /// Every connection opened, in order.
        links: Arc<Mutex<Vec<Link>>>,
        answered: Arc<AtomicUsize>,
        closed: Arc<AtomicUsize>,
    }

    fn refusing(net: &SimNet, byte: u8, asks: u32) -> Refusing {
        let mut harness = net.join(&SigningKey::from_bytes(&[byte; 32]));
        let id = harness.transport.local_id();
        let (events, mut heard) = mpsc::channel(256);
        let table = ConnectionTable::new(harness.transport, Refuses(events));
        let accepting = table.clone();
        tokio::spawn(async move {
            while let Some(incoming) = harness.incoming.recv().await {
                accepting.accept(incoming.conn);
            }
        });
        let links = Arc::new(Mutex::new(Vec::new()));
        let (answered, closed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let node = Refusing {
            table,
            id,
            links: links.clone(),
            answered: answered.clone(),
            closed: closed.clone(),
        };
        tokio::spawn(async move {
            while let Some(event) = heard.recv().await {
                match event {
                    ReconEvent::Opened(link) => {
                        for index in 0..asks {
                            link.send(request(index));
                        }
                        links.lock().unwrap().push(link);
                    }
                    ReconEvent::Frame(link, Frame::PeerRequest { collection, .. }) => {
                        link.send(Frame::PeerRefuse { collection });
                    }
                    ReconEvent::Frame(_, Frame::PeerRefuse { .. }) => {
                        answered.fetch_add(1, Ordering::SeqCst);
                    }
                    ReconEvent::Closed(_) => {
                        closed.fetch_add(1, Ordering::SeqCst);
                    }
                    ReconEvent::Frame(..) => {}
                }
            }
        });
        node
    }

    fn numbered(index: u32) -> CollectionHandle {
        let mut raw = [0; 32];
        raw[..4].copy_from_slice(&index.to_be_bytes());
        CollectionHandle::new(raw)
    }

    fn request(index: u32) -> Frame {
        Frame::PeerRequest {
            collection: numbered(index),
            flags: Flags { send: false, full: false, receive: true },
            invitation: false,
            credentials: Vec::new(),
        }
    }

    /// Dial `to` as a peer of its own, with the connection's `recon/1`.
    async fn raw(
        net: &SimNet,
        byte: u8,
        to: PeerId,
    ) -> (
        SimConn,
        <SimConn as Conn>::SendHalf,
        <SimConn as Conn>::RecvHalf,
    ) {
        let harness = net.join(&SigningKey::from_bytes(&[byte; 32]));
        let conn = harness.transport.dial(to, PILE_SYNC_ALPN).await.unwrap();
        let (mut send, recv) = conn.open_bi().await.unwrap();
        send_u8(&mut send, TAG_RECON).await.unwrap();
        write_frame(&mut send, FRAME_OPEN, &1_u64.to_be_bytes())
            .await
            .unwrap();
        (conn, send, recv)
    }

    async fn ask<W: AsyncWrite + Unpin>(send: &mut W, index: u32) {
        let (kind, payload) = request(index).encode();
        write_frame(send, kind, &payload).await.unwrap();
    }

    /// A peer that asks without reading is read no further while
    /// [`MAX_QUEUED_REPLIES`] frames wait for it, others are answered
    /// meanwhile, and once it reads, every request is answered in order, those
    /// that waited unread too.
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_asks_without_reading_is_answered_once_it_reads() {
        const ASKS: u32 = 50_000;
        let net = SimNet::new(0xC0A1, SimConfig::default());
        let server = refusing(&net, 1, 0);
        let (_conn, mut send, mut recv) = raw(&net, 2, server.id).await;
        let asking = tokio::spawn(async move {
            for index in 0..ASKS {
                ask(&mut send, index).await;
            }
            send
        });
        tokio::time::sleep(Duration::from_secs(20)).await;
        let link = server.links.lock().unwrap()[0].clone();
        let queued = link.queued();
        assert!(
            (MAX_QUEUED_REPLIES..=MAX_QUEUED_REPLIES + 258).contains(&queued),
            "{queued}"
        );
        let (_other, mut to_server, mut from_server) = raw(&net, 3, server.id).await;
        ask(&mut to_server, 7).await;
        let answer = tokio::time::timeout(Duration::from_secs(1), read_frame(&mut from_server));
        let (kind, payload) = answer.await.expect("answered meanwhile").unwrap().unwrap();
        assert_eq!((kind, payload), Frame::PeerRefuse { collection: numbered(7) }.encode());
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(link.queued(), queued, "no growth");
        for index in 0..ASKS {
            let (kind, payload) = read_frame(&mut recv).await.unwrap().unwrap();
            let expected = Frame::PeerRefuse { collection: numbered(index) };
            assert_eq!((kind, payload), expected.encode(), "{index}");
        }
        let _send = asking.await.unwrap();
        assert!(!link.closed());
    }

    /// Two nodes that each queue far more than [`MAX_QUEUED_REPLIES`] requests
    /// for the other at once answer them all while those fit the stream's
    /// window. Past it both stop reading and neither writer moves: that is the
    /// end of the connection once one waited [`RECON_CREDIT_DEADLINE`] for
    /// credit, and no later.
    #[tokio::test(start_paused = true)]
    async fn two_nodes_that_stop_reading_at_once_do_not_hold_each_other() {
        for (asks, answered) in [(25_000, true), (60_000, false)] {
            let net = SimNet::new(0xC0A2, SimConfig::default());
            let (left, right) = (refusing(&net, 4, asks), refusing(&net, 5, asks));
            let started = Instant::now();
            left.table.connect(right.id).await.unwrap();
            let all = || {
                [&left, &right]
                    .iter()
                    .all(|node| node.answered.load(Ordering::SeqCst) == asks as usize)
            };
            let closed = || {
                [&left, &right]
                    .iter()
                    .all(|node| node.closed.load(Ordering::SeqCst) == 1)
            };
            while !all() && !closed() {
                tokio::time::sleep(Duration::from_secs(1)).await;
                assert!(started.elapsed() < 2 * RECON_CREDIT_DEADLINE, "held");
            }
            assert_eq!((all(), closed()), (answered, !answered));
            if !answered {
                assert!(started.elapsed() >= RECON_CREDIT_DEADLINE);
            }
        }
    }

    /// While a connection is live, the key it authenticated stays readable
    /// however full the key cache gets, so its peer is still admitted as the
    /// ML-DSA-44 root of C's READ quorum. Once no connection holds the key,
    /// a full cache may drop it again.
    #[tokio::test(start_paused = true)]
    async fn a_live_connections_key_outlasts_a_full_key_cache() {
        use crate::peer_keys::{admits, flood, key};
        use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
        use triblespace_core::capability::{QuorumOutcome, capability_action};
        use triblespace_core::collection::{ACTION_READ, CollectionStoreExt};
        use triblespace_core::collection::{descriptor, successor::quorum_binding};
        use triblespace_core::prelude::entity;
        use triblespace_core::repo::memoryrepo::MemoryRepo;
        use triblespace_core::repo::{BlobStorePut, SnapshotSource};

        let net = SimNet::new(0xC0A3, SimConfig::default());
        let (left, right) = (refusing(&net, 0xD6, 0), refusing(&net, 0xD7, 0));
        let presented = crate::transport::sim::peer_key(&SigningKey::from_bytes(&[0xD7; 32]));
        assert_eq!(presented.get_handle().raw, right.id);
        let read = entity! { capability_action: ACTION_READ };
        let definition = read.facts().clone();
        let binding = quorum_binding(read, [presented], 1).unwrap();
        // The store holds the descriptor and the READ definition, not the
        // root's key: only an authenticated connection supplies it.
        let exports = binding.exports().collect::<Vec<_>>();
        let binding = triblespace_core::trible::Fragment::new(exports, binding.facts().clone());
        let mut store = MemoryRepo::default();
        let collection = store
            .register_collection::<SimpleArchive>(descriptor::named_with_policies::<SimpleArchive>(
                "a live connection's key",
                binding,
            ))
            .unwrap()
            .handle();
        store.put::<SimpleArchive, _>(definition).unwrap();
        let admitted = |store: &mut MemoryRepo| {
            let snapshot = store.snapshot().unwrap();
            let evidence = crate::collection_activation::collection_authorization_evidence(&snapshot, collection).unwrap();
            matches!(
                admits(&snapshot, &evidence, right.id, false, &[]),
                QuorumOutcome::Met
            )
        };

        assert!(!admitted(&mut store), "admitted with no key to read");
        let connection = left.table.connect(right.id).await.unwrap();
        assert!(
            admitted(&mut store),
            "admitted once its connection authenticated it"
        );
        flood();
        assert!(
            key(&right.id).is_some(),
            "the live connection's key was dropped"
        );
        assert!(
            admitted(&mut store),
            "a live, authenticated peer is no longer admitted"
        );

        // The connection ends on both sides; nothing holds the key any more.
        left.table.invalidate(&connection);
        drop(connection);
        while !(left.table.is_empty() && right.table.is_empty()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        flood();
        assert!(
            key(&right.id).is_none(),
            "a key no connection holds stays past capacity"
        );
        assert!(!admitted(&mut store));
    }

    #[test]
    fn a_cancelled_old_waiter_cannot_remove_a_replacement_dial() {
        let mut table = Table::<SimConn> {
            connections: HashMap::new(),
            current: HashMap::new(),
            dials: HashMap::new(),
        };
        let peer = [1; 32];
        let old = table.dial(peer);
        // The old dial finished and left; a new one took its place.
        drop(table.finish(peer, &old));
        let replacement = table.dial(peer);
        assert!(!Arc::ptr_eq(&old, &replacement));
        assert!(table.release(peer, old).is_some());
        assert!(
            table
                .dials
                .get(&peer)
                .is_some_and(|current| Arc::ptr_eq(current, &replacement))
        );
        // The replacement's last cancelled waiter removes it.
        assert!(table.release(peer, replacement).is_some());
        assert!(table.dials.is_empty());
    }
}
