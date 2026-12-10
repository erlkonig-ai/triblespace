//! Owner-mediated exact acquisition: one local request, scoped to this user
//! and one pile.
//!
//! The process that holds a node's network identity -- its owner -- runs the
//! node's [`Peer`](crate::peer::Peer). Another process of the same user that
//! reads the same pile (a CLI, a faculty) holds no identity and mints no
//! endpoint. When a blob it needs is not resident, it asks the owner, over a
//! Unix socket named for that pile, to acquire that one exact handle into the
//! pile.
//!
//! The request carries the pile's scope and one handle, nothing else. The
//! handle is the read capability: the request confers no collection right,
//! lists nothing, and selects nothing. The owner answers how the acquisition
//! settled, never with bytes: fetched bytes land in the shared pile, verified
//! against the handle on the wire, and the asker reads them there as its own
//! resident blob.
//!
//! What the asker learns is one of four things ([`OwnerAcquired`]): the blob
//! is now readable; the owner's lookup completed and no holder it contacted
//! had the blob, naming them; the owner tried and failed; or no owner could
//! be reached at all. The last two are never a completed lookup.
//!
//! The socket lives in a directory only this user can enter
//! (`$XDG_RUNTIME_DIR`-style `/run/user/<uid>/triblespace` when that exists
//! and is the user's, `/tmp/triblespace-<uid>` otherwise); both ends also
//! check that the other end of the connection runs as this user.

use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures::future::BoxFuture;

use crate::protocol::RawHash;
use crate::transport::PeerId;

/// How long an asker waits for the owner's answer: the owner's own exact
/// fetch deadline plus room to land the bytes.
pub const OWNER_REQUEST_DEADLINE: Duration = Duration::from_secs(15);

/// How long the owner gives one acquisition before answering that it failed.
const OWNER_ACQUIRE_DEADLINE: Duration = Duration::from_secs(12);

/// How long either end waits for the other to send a complete message.
const MESSAGE_DEADLINE: Duration = Duration::from_secs(5);

/// Acquisitions one owner runs at once; a request beyond that is answered
/// as failed at once rather than queued.
const CONCURRENT_ACQUISITIONS: usize = 16;

const MAGIC: &[u8; 4] = b"TSAQ";
const VERSION: u8 = 1;
const SCOPE_BYTES: usize = 16;
const REQUEST_BYTES: usize = MAGIC.len() + 1 + SCOPE_BYTES + 32;

const ANSWER_READABLE: u8 = 0;
const ANSWER_NO_PROVIDER: u8 = 1;
const ANSWER_FAILED: u8 = 2;

/// Longest failure text sent; longer text is cut at a character boundary.
const MAX_FAILURE_BYTES: usize = 1024;
/// Most contacted peers named in one answer.
const MAX_CONTACTED: usize = 256;

/// How the owner settled one acquisition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnerAnswer {
    /// The blob is resident in the pile: it was, or it was fetched, verified
    /// and landed.
    Readable,
    /// The owner's lookup completed and none of `contacted` supplied the
    /// blob.
    NoProvider { contacted: Vec<PeerId> },
    /// The owner could not establish availability.
    Failed(String),
}

/// What an asker learns from one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnerAcquired {
    /// The blob is resident in the pile; read it there.
    Readable,
    /// The owner's lookup completed and none of `contacted` supplied it.
    NoProvider { contacted: Vec<PeerId> },
    /// The owner was reached and could not establish availability.
    Failed(String),
    /// No owner answered for this pile: none is serving, or it could not be
    /// reached. Nothing was looked up.
    Unavailable(String),
}

impl OwnerAcquired {
    /// How a reader reports this answer for a blob it did not get: `no
    /// provider ...` naming the peers contacted, `owner unavailable: ...`
    /// (nothing was looked up) or `acquisition failed: the owner reported:
    /// ...`.
    pub fn describe(&self) -> String {
        match self {
            Self::Readable => "readable".into(),
            Self::NoProvider { contacted } => describe_no_provider(contacted),
            Self::Failed(why) => format!("acquisition failed: the owner reported: {why}"),
            Self::Unavailable(why) => format!("owner unavailable: {why}"),
        }
    }
}

/// The owner side of a request: acquire one exact handle into the pile.
pub trait Acquirer: Send + Sync + 'static {
    fn acquire(&self, hash: RawHash) -> BoxFuture<'static, OwnerAnswer>;
}

impl<F> Acquirer for F
where
    F: Fn(RawHash) -> BoxFuture<'static, OwnerAnswer> + Send + Sync + 'static,
{
    fn acquire(&self, hash: RawHash) -> BoxFuture<'static, OwnerAnswer> {
        self(hash)
    }
}

/// The pile's scope: the first bytes of the BLAKE3 hash of its canonical
/// path. Both ends compute it; an owner answers only for its own pile.
pub fn pile_scope(pile: &Path) -> io::Result<[u8; SCOPE_BYTES]> {
    let canonical = std::fs::canonicalize(pile)?;
    let digest = blake3::hash(canonical.as_os_str().as_encoded_bytes());
    let mut scope = [0; SCOPE_BYTES];
    scope.copy_from_slice(&digest.as_bytes()[..SCOPE_BYTES]);
    Ok(scope)
}

fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// The directory this user's owner sockets live in. Nothing is created.
///
/// Without `/run/user/<uid>` (macOS) it is `/tmp/triblespace-<uid>`, not
/// `$TMPDIR`: launchd gives a GUI app a per-session `/var/folders/.../T/`
/// while an ssh shell or `env -i` gets `/tmp`, so the two would look in
/// different places and a running owner would read as unavailable.
/// [`check_private_dir`] still refuses a directory that isn't this user's,
/// private, and real.
pub fn socket_dir() -> PathBuf {
    let uid = euid();
    let run = PathBuf::from(format!("/run/user/{uid}"));
    match std::fs::symlink_metadata(&run) {
        Ok(meta) if meta.is_dir() && meta.uid() == uid => run.join("triblespace"),
        _ => PathBuf::from("/tmp").join(format!("triblespace-{uid}")),
    }
}

/// The socket an owner of `pile` listens on, in [`socket_dir`].
pub fn socket_path(pile: &Path) -> io::Result<PathBuf> {
    let scope = pile_scope(pile)?;
    Ok(socket_dir().join(format!("acquire-{}.sock", hex::encode(&scope[..8]))))
}

/// Refuse a socket directory another user could enter or replace.
fn check_private_dir(dir: &Path) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a directory", dir.display()),
        ));
    }
    if meta.uid() != euid() || meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is not private to this user (owner uid {}, mode {:o})",
                dir.display(),
                meta.uid(),
                meta.mode() & 0o777
            ),
        ));
    }
    Ok(())
}

fn prepare_private_dir(dir: &Path) -> io::Result<()> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    check_private_dir(dir)
}

/// The uid of the process at the other end of a connected Unix socket.
fn peer_uid(socket: &impl AsRawFd) -> io::Result<u32> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: cred and len describe a valid, writable ucred buffer.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(cred.uid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let mut uid = 0;
        let mut gid = 0;
        // SAFETY: uid and gid are valid, writable out-parameters.
        if unsafe { libc::getpeereid(socket.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid)
    }
}

fn encode_request(scope: &[u8; SCOPE_BYTES], hash: &RawHash) -> [u8; REQUEST_BYTES] {
    let mut request = [0; REQUEST_BYTES];
    request[..4].copy_from_slice(MAGIC);
    request[4] = VERSION;
    request[5..5 + SCOPE_BYTES].copy_from_slice(scope);
    request[5 + SCOPE_BYTES..].copy_from_slice(hash);
    request
}

fn decode_request(request: &[u8; REQUEST_BYTES]) -> Result<([u8; SCOPE_BYTES], RawHash), String> {
    if &request[..4] != MAGIC {
        return Err("not an acquisition request".into());
    }
    if request[4] != VERSION {
        return Err(format!(
            "acquisition request version {} is not {VERSION}",
            request[4]
        ));
    }
    let mut scope = [0; SCOPE_BYTES];
    scope.copy_from_slice(&request[5..5 + SCOPE_BYTES]);
    let mut hash = [0; 32];
    hash.copy_from_slice(&request[5 + SCOPE_BYTES..]);
    Ok((scope, hash))
}

fn encode_answer(answer: &OwnerAnswer) -> Vec<u8> {
    match answer {
        OwnerAnswer::Readable => vec![ANSWER_READABLE],
        OwnerAnswer::NoProvider { contacted } => {
            let contacted = &contacted[..contacted.len().min(MAX_CONTACTED)];
            let mut out = Vec::with_capacity(3 + 32 * contacted.len());
            out.push(ANSWER_NO_PROVIDER);
            out.extend_from_slice(&(contacted.len() as u16).to_be_bytes());
            for peer in contacted {
                out.extend_from_slice(peer);
            }
            out
        }
        OwnerAnswer::Failed(cause) => {
            let mut end = cause.len().min(MAX_FAILURE_BYTES);
            while !cause.is_char_boundary(end) {
                end -= 1;
            }
            let mut out = Vec::with_capacity(3 + end);
            out.push(ANSWER_FAILED);
            out.extend_from_slice(&(end as u16).to_be_bytes());
            out.extend_from_slice(&cause.as_bytes()[..end]);
            out
        }
    }
}

fn read_answer(stream: &mut impl Read) -> io::Result<OwnerAnswer> {
    let invalid = |what: String| io::Error::new(io::ErrorKind::InvalidData, what);
    let mut tag = [0; 1];
    stream.read_exact(&mut tag)?;
    if tag[0] == ANSWER_READABLE {
        return Ok(OwnerAnswer::Readable);
    }
    let mut count = [0; 2];
    stream.read_exact(&mut count)?;
    let count = u16::from_be_bytes(count) as usize;
    match tag[0] {
        ANSWER_NO_PROVIDER if count <= MAX_CONTACTED => {
            let mut contacted = Vec::with_capacity(count);
            for _ in 0..count {
                let mut peer = [0; 32];
                stream.read_exact(&mut peer)?;
                contacted.push(peer);
            }
            Ok(OwnerAnswer::NoProvider { contacted })
        }
        ANSWER_FAILED if count <= MAX_FAILURE_BYTES => {
            let mut cause = vec![0; count];
            stream.read_exact(&mut cause)?;
            String::from_utf8(cause)
                .map(OwnerAnswer::Failed)
                .map_err(|_| invalid("the owner's failure text is not UTF-8".into()))
        }
        tag => Err(invalid(format!(
            "malformed owner answer (tag {tag}, length {count})"
        ))),
    }
}

/// Ask the owner of `pile`, at its [`socket_path`], to acquire `hash` into
/// the pile.
pub async fn request(pile: &Path, hash: RawHash) -> OwnerAcquired {
    match socket_path(pile) {
        Ok(socket) => request_at(pile, &socket, hash, OWNER_REQUEST_DEADLINE).await,
        Err(error) => OwnerAcquired::Unavailable(format!(
            "cannot name the owner socket of {}: {error}",
            pile.display()
        )),
    }
}

/// Ask the owner listening at `socket` to acquire `hash` into `pile`.
///
/// The exchange runs on its own thread with blocking I/O, so the returned
/// future needs no particular async runtime.
pub fn request_at(
    pile: &Path,
    socket: &Path,
    hash: RawHash,
    deadline: Duration,
) -> impl std::future::Future<Output = OwnerAcquired> + Send + 'static {
    let (pile, socket) = (pile.to_owned(), socket.to_owned());
    let (tx, rx) = futures::channel::oneshot::channel();
    let spawned = std::thread::Builder::new()
        .name("owner-acquire".into())
        .spawn(move || {
            let _ = tx.send(request_blocking(&pile, &socket, hash, deadline));
        });
    async move {
        if let Err(error) = spawned {
            return OwnerAcquired::Failed(format!("cannot start the owner request: {error}"));
        }
        rx.await.unwrap_or_else(|_| {
            OwnerAcquired::Failed("the owner request ended without an answer".into())
        })
    }
}

/// [`request_at`], blocking the calling thread.
pub fn request_blocking(
    pile: &Path,
    socket: &Path,
    hash: RawHash,
    deadline: Duration,
) -> OwnerAcquired {
    let scope = match pile_scope(pile) {
        Ok(scope) => scope,
        Err(error) => {
            return OwnerAcquired::Failed(format!(
                "cannot scope the request to {}: {error}",
                pile.display()
            ));
        }
    };
    if let Some(dir) = socket.parent()
        && let Err(error) = check_private_dir(dir)
    {
        return match error.kind() {
            io::ErrorKind::NotFound => OwnerAcquired::Unavailable(format!(
                "no owner is serving acquisition for {} (no socket directory {})",
                pile.display(),
                dir.display()
            )),
            _ => OwnerAcquired::Unavailable(format!("refusing the owner socket: {error}")),
        };
    }
    let mut stream = match UnixStream::connect(socket) {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            return OwnerAcquired::Unavailable(format!(
                "no owner is serving acquisition for {} (nothing listens at {})",
                pile.display(),
                socket.display()
            ));
        }
        Err(error) => {
            return OwnerAcquired::Unavailable(format!(
                "cannot reach the owner at {}: {error}",
                socket.display()
            ));
        }
    };
    match peer_uid(&stream) {
        Ok(uid) if uid == euid() => {}
        Ok(uid) => {
            return OwnerAcquired::Unavailable(format!(
                "the process at {} runs as uid {uid}, not as this user",
                socket.display()
            ));
        }
        Err(error) => {
            return OwnerAcquired::Unavailable(format!(
                "cannot identify the process at {}: {error}",
                socket.display()
            ));
        }
    }
    let exchange = (|| {
        stream.set_write_timeout(Some(MESSAGE_DEADLINE))?;
        stream.write_all(&encode_request(&scope, &hash))?;
        stream.set_read_timeout(Some(deadline))?;
        read_answer(&mut stream)
    })();
    match exchange {
        Ok(OwnerAnswer::Readable) => OwnerAcquired::Readable,
        Ok(OwnerAnswer::NoProvider { contacted }) => OwnerAcquired::NoProvider { contacted },
        Ok(OwnerAnswer::Failed(cause)) => OwnerAcquired::Failed(cause),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            OwnerAcquired::Failed(format!("the owner did not answer within {deadline:?}"))
        }
        Err(error) => OwnerAcquired::Failed(format!("the owner's answer was lost: {error}")),
    }
}

/// A running owner acquisition socket. Dropping it stops the server and
/// removes its socket; [`stop_and_join`](Self::stop_and_join) also waits.
pub struct OwnerAcquisition {
    socket: PathBuf,
    /// The socket file this server bound, so it never removes another's.
    bound: (u64, u64),
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl OwnerAcquisition {
    /// Serve acquisition for `pile` at its [`socket_path`].
    pub fn serve(pile: &Path, acquirer: impl Acquirer) -> io::Result<Self> {
        let socket = socket_path(pile)?;
        Self::serve_at(pile, &socket, acquirer)
    }

    /// Serve acquisition for `pile` at `socket`, whose directory is created
    /// private to this user if absent and refused if it is not private.
    ///
    /// A socket left by an owner that is gone is replaced; one that still
    /// answers is not, and serving is refused.
    pub fn serve_at(pile: &Path, socket: &Path, acquirer: impl Acquirer) -> io::Result<Self> {
        let scope = pile_scope(pile)?;
        let dir = socket.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the socket path has no directory",
            )
        })?;
        prepare_private_dir(dir)?;
        let listener = match UnixListener::bind(socket) {
            Ok(listener) => listener,
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                match UnixStream::connect(socket) {
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            format!(
                                "an owner already serves acquisition for {} at {}",
                                pile.display(),
                                socket.display()
                            ),
                        ));
                    }
                    Err(probe) if probe.kind() == io::ErrorKind::ConnectionRefused => {
                        std::fs::remove_file(socket)?;
                        UnixListener::bind(socket)?
                    }
                    Err(probe) => return Err(probe),
                }
            }
            Err(error) => return Err(error),
        };
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
        let meta = std::fs::symlink_metadata(socket)?;
        let bound = (meta.dev(), meta.ino());
        listener.set_nonblocking(true)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let acquirer: Arc<dyn Acquirer> = Arc::new(acquirer);
        let thread = std::thread::Builder::new()
            .name("owner-acquisition".into())
            .spawn(move || runtime.block_on(accept_loop(listener, scope, acquirer, stopped)))?;
        Ok(Self {
            socket: socket.to_owned(),
            bound,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Stop accepting, abandon acquisitions in flight, remove the socket and
    /// wait for the server thread.
    pub fn stop_and_join(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        if let Ok(meta) = std::fs::symlink_metadata(&self.socket)
            && (meta.dev(), meta.ino()) == self.bound
        {
            let _ = std::fs::remove_file(&self.socket);
        }
    }
}

impl Drop for OwnerAcquisition {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

async fn accept_loop(
    listener: UnixListener,
    scope: [u8; SCOPE_BYTES],
    acquirer: Arc<dyn Acquirer>,
    mut stopped: tokio::sync::oneshot::Receiver<()>,
) {
    let listener = match tokio::net::UnixListener::from_std(listener) {
        Ok(listener) => listener,
        Err(error) => {
            tracing::warn!(%error, "owner acquisition socket could not be served");
            return;
        }
    };
    let permits = Arc::new(tokio::sync::Semaphore::new(CONCURRENT_ACQUISITIONS));
    let mut requests = tokio::task::JoinSet::new();
    loop {
        let accepted = tokio::select! {
            _ = &mut stopped => break,
            accepted = listener.accept() => accepted,
            Some(_) = requests.join_next(), if !requests.is_empty() => continue,
        };
        let stream = match accepted {
            Ok((stream, _)) => stream,
            Err(error) => {
                tracing::debug!(%error, "owner acquisition accept failed");
                continue;
            }
        };
        match peer_uid(&stream) {
            Ok(uid) if uid == euid() => {}
            Ok(uid) => {
                tracing::warn!(uid, "refused an acquisition request from another user");
                continue;
            }
            Err(error) => {
                tracing::debug!(%error, "cannot identify an acquisition requester");
                continue;
            }
        }
        let permit = permits.clone().try_acquire_owned().ok();
        let acquirer = acquirer.clone();
        requests.spawn(async move {
            if let Err(error) = answer(stream, scope, acquirer, permit).await {
                tracing::debug!(%error, "owner acquisition request ended early");
            }
        });
    }
    requests.abort_all();
}

async fn answer(
    mut stream: tokio::net::UnixStream,
    scope: [u8; SCOPE_BYTES],
    acquirer: Arc<dyn Acquirer>,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut request = [0; REQUEST_BYTES];
    tokio::time::timeout(MESSAGE_DEADLINE, stream.read_exact(&mut request))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "incomplete request"))??;
    let answer = match decode_request(&request) {
        Err(why) => OwnerAnswer::Failed(why),
        Ok((asked, _)) if asked != scope => {
            OwnerAnswer::Failed("this owner serves a different pile".into())
        }
        Ok(_) if permit.is_none() => OwnerAnswer::Failed(format!(
            "the owner is already running {CONCURRENT_ACQUISITIONS} acquisitions"
        )),
        Ok((_, hash)) => {
            match tokio::time::timeout(OWNER_ACQUIRE_DEADLINE, acquirer.acquire(hash)).await {
                Ok(answer) => answer,
                Err(_) => OwnerAnswer::Failed(format!(
                    "the owner's acquisition exceeded {OWNER_ACQUIRE_DEADLINE:?}"
                )),
            }
        }
    };
    drop(permit);
    tokio::time::timeout(MESSAGE_DEADLINE, stream.write_all(&encode_answer(&answer)))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "answer not taken"))??;
    stream.shutdown().await
}

/// One line naming a completed lookup's contacted peers.
pub fn describe_no_provider(contacted: &[PeerId]) -> String {
    if contacted.is_empty() {
        return "no provider: the owner's lookup completed without reaching another holder".into();
    }
    let names = contacted
        .iter()
        .map(hex::encode)
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "no provider among the {} peer{} the owner contacted: {names}",
        contacted.len(),
        if contacted.len() == 1 { "" } else { "s" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answering(answer: OwnerAnswer) -> impl Acquirer {
        move |_hash: RawHash| -> BoxFuture<'static, OwnerAnswer> {
            let answer = answer.clone();
            Box::pin(async move { answer })
        }
    }

    fn scratch() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let pile = dir.path().join("scratch.pile");
        std::fs::File::create(&pile).unwrap();
        let socket = dir.path().join("sockets").join("acquire.sock");
        (dir, pile, socket)
    }

    #[test]
    fn answers_round_trip_on_the_wire() {
        for answer in [
            OwnerAnswer::Readable,
            OwnerAnswer::NoProvider {
                contacted: vec![[1; 32], [2; 32]],
            },
            OwnerAnswer::NoProvider { contacted: vec![] },
            OwnerAnswer::Failed("lookup incomplete: ü".into()),
        ] {
            let bytes = encode_answer(&answer);
            assert_eq!(read_answer(&mut &bytes[..]).unwrap(), answer);
        }
        let request = encode_request(&[7; SCOPE_BYTES], &[9; 32]);
        assert_eq!(
            decode_request(&request).unwrap(),
            ([7; SCOPE_BYTES], [9; 32])
        );
        let mut foreign = request;
        foreign[0] = b'X';
        assert!(decode_request(&foreign).is_err());
    }

    #[test]
    fn a_missing_owner_is_unavailable_not_a_lookup() {
        let (_dir, pile, socket) = scratch();
        let answer = request_blocking(&pile, &socket, [3; 32], Duration::from_secs(2));
        let OwnerAcquired::Unavailable(why) = answer else {
            panic!("{answer:?}");
        };
        assert!(why.contains("no owner is serving"), "{why}");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(socket.parent().unwrap())
            .unwrap();
        let answer = request_blocking(&pile, &socket, [3; 32], Duration::from_secs(2));
        assert!(
            matches!(&answer, OwnerAcquired::Unavailable(why) if why.contains("nothing listens")),
            "{answer:?}"
        );
    }

    #[test]
    fn each_answer_reaches_the_asker_as_sent() {
        let (_dir, pile, socket) = scratch();
        for (sent, received) in [
            (OwnerAnswer::Readable, OwnerAcquired::Readable),
            (
                OwnerAnswer::NoProvider {
                    contacted: vec![[5; 32]],
                },
                OwnerAcquired::NoProvider {
                    contacted: vec![[5; 32]],
                },
            ),
            (
                OwnerAnswer::Failed("routing window closed".into()),
                OwnerAcquired::Failed("routing window closed".into()),
            ),
        ] {
            let server = OwnerAcquisition::serve_at(&pile, &socket, answering(sent)).unwrap();
            let mode = std::fs::metadata(socket.parent().unwrap()).unwrap().mode();
            assert_eq!(mode & 0o777, 0o700);
            assert_eq!(
                request_blocking(&pile, &socket, [4; 32], Duration::from_secs(5)),
                received
            );
            server.stop_and_join();
            assert!(!socket.exists(), "a stopped owner removes its socket");
        }
    }

    #[test]
    fn an_owner_answers_only_for_its_own_pile() {
        let (dir, pile, socket) = scratch();
        let other = dir.path().join("other.pile");
        std::fs::File::create(&other).unwrap();
        let _server =
            OwnerAcquisition::serve_at(&pile, &socket, answering(OwnerAnswer::Readable)).unwrap();
        let answer = request_blocking(&other, &socket, [4; 32], Duration::from_secs(5));
        assert!(
            matches!(&answer, OwnerAcquired::Failed(why) if why.contains("different pile")),
            "{answer:?}"
        );
    }

    #[test]
    fn a_live_owner_is_not_displaced_and_a_dead_one_is() {
        let (_dir, pile, socket) = scratch();
        let first =
            OwnerAcquisition::serve_at(&pile, &socket, answering(OwnerAnswer::Readable)).unwrap();
        let refused = OwnerAcquisition::serve_at(&pile, &socket, answering(OwnerAnswer::Readable));
        assert_eq!(refused.err().unwrap().kind(), io::ErrorKind::AddrInUse);
        // A crashed owner leaves its socket file behind.
        std::mem::forget(first.stop_for_test());
        assert!(socket.exists());
        let second =
            OwnerAcquisition::serve_at(&pile, &socket, answering(OwnerAnswer::Readable)).unwrap();
        assert_eq!(
            request_blocking(&pile, &socket, [4; 32], Duration::from_secs(5)),
            OwnerAcquired::Readable
        );
        drop(second);
    }

    #[test]
    fn a_shared_socket_directory_is_refused() {
        let (_dir, pile, socket) = scratch();
        let shared = socket.parent().unwrap();
        std::fs::DirBuilder::new()
            .mode(0o777)
            .create(shared)
            .unwrap();
        std::fs::set_permissions(shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        let refused = OwnerAcquisition::serve_at(&pile, &socket, answering(OwnerAnswer::Readable));
        assert_eq!(
            refused.err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        let answer = request_blocking(&pile, &socket, [4; 32], Duration::from_secs(2));
        assert!(
            matches!(&answer, OwnerAcquired::Unavailable(why) if why.contains("not private")),
            "{answer:?}"
        );
    }

    impl OwnerAcquisition {
        /// Stop the server thread but leave the socket file, as a crash would.
        fn stop_for_test(mut self) -> Self {
            if let Some(stop) = self.stop.take() {
                let _ = stop.send(());
            }
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
            self.bound = (0, 0);
            self
        }
    }
}
