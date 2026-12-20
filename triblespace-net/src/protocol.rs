//! Binary wire protocol primitives.
//!
//! One QUIC stream carries one operation behind its type tag. Establishing the
//! TLS connection grants no collection authority: a `recon/1` walk is served
//! only to a peer the collection may be sent to. Exact blob reads use only
//! bearer-handle key confirmation. Collection identity and collection
//! authority do not participate in exact discovery or transfer.

use anybytes::Bytes;
use anyhow::{Result, anyhow};
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use triblespace_core::blob::Blob;
use triblespace_core::blob::encodings::UnknownBlob;

use crate::bearer::{blob_locator, proof_matches, provider_proof, requester_proof};
use crate::transport::Conn;
use crate::transport::PeerId;

/// Shared bearer/DHT transport generation.
///
/// Generation 27 replaced the string-context locator, directory token and
/// exact-GET proofs with one-block constructions; a generation-26 peer derives
/// different DHT keys and proofs, so it must not connect at all.
/// Generation 28 exports foundations only: collection repair carries COMMIT,
/// DERIVE, capability and authorization records and never a MERGE, and the
/// blob component is the held set. A generation-27 peer would serve MERGEs
/// and an inventory with another meaning, so it is refused at the handshake.
/// Generation 29 replaced the gossip wake plane and the `repair/0` session
/// with one connection per peer and its typed streams: `recon/1` carried
/// peerings, the grant exchange and every collection's announcements and
/// pull walks, and `dht/1` answers `FIND_VALUE`. A generation-28 peer speaks
/// none of them, so it is refused at the handshake too.
/// Generation 30 moves collection sync off `recon/1`: each side pushes its
/// collection trees on `walk/1` streams of its own, and `recon/1` carries
/// peerings and the grant exchange only. A generation-29 peer announces on
/// `recon/1` and opens no `walk/1` stream, so it is refused at the handshake.
/// Generation 31 added the explicit walk algorithm and cached RIBLT profile.
/// Generation 32 adds offer-bound HAVE receipts and bounded eager values for
/// one-way Prefix. Older receivers reject those unsolicited values, so these
/// semantics require a handshake boundary even when a walk selects Prefix.
/// Generation 33 separates COMMIT and DERIVE trees, summaries and exchanges.
/// Generation 32's combined Records root has different meaning and is refused.
/// This unreleased generation also removes the redundant cached ROOT key and
/// uses gated FIN completion for cached RIBLT only; Prefix keeps DONE/LANDED.
/// It replaces the grant digest exchange with grant gossip by participation:
/// `recon/1` GRANT_ROOTS lists, for every resource R the peer takes part in,
/// the root and count of the sender's grants over R, and a grant walk over
/// any R (the Authorization kind, Prefix only) reconciles them where the
/// roots differ. A receiver skips the grants it cannot use, never failing the
/// walk, and lands a kept grant only once R's descriptor is resident and
/// validates it. The digest kinds `0x02` to `0x05` are skipped as unknown,
/// and grants are no longer part of a collection's pushes or its root.
/// Generation 35 is generation 33 minus the two-way Prefix walk of data: the
/// directions alone decide a data walk (cached RIBLT both ways, Prefix one
/// way), and an OPEN asking for two-way Prefix on COMMIT, DERIVE or
/// References is refused. A generation-33 peer may still open such a walk, so
/// the narrowed acceptance needs a handshake boundary. Generation 34 is a
/// different, deployed and rejected profile (a carried agreed tree and
/// asymmetric RIBLT roles), so this skips it rather than reusing its number.
/// Generation 36 lets a cut-off cached RIBLT exchange resume: RIBLT_ROOT
/// gains a resume flag (41 payload bytes) and RIBLT_RESUME (`0x0c`) says
/// which prefix of the peer's cell stream the receiver already holds for
/// the peer's announced root, so the cells resume there. Both are new wire
/// bytes a generation-35 peer would reject as malformed, so they need a
/// handshake boundary.
/// Generation 38 names every peer by the handle of its typed public key and
/// authenticates it with ML-DSA-44 in both directions; the 32 bytes are never
/// read as an Ed25519 key. A generation-36 peer names peers by raw Ed25519
/// key, so the two refuse each other at the handshake: no alias, no fallback.
/// Generation 37 was the superseded application-proof experiment. The ALPN
/// grants nothing; each collection action is still decided by its policy.
/// Generation 39 authenticates both Ed25519 and ML-DSA-44 by typed key
/// handle. The key scheme selects its own collection evidence. Generation
/// 38 stays separate, with no protocol fallback.
pub const PILE_SYNC_ALPN: &[u8] = b"/triblespace/pile-sync/39";

// Stream type tags — first byte on each stream, read before any admission
// permit is taken. An unknown tag resets only its own stream.
// 0x01 was branch-list; 0x03 was blob-children; 0x04 was branch-head;
// 0x05 was connection AUTH; 0x0D was record/AUTH-only collection repair;
// 0x0E was `repair/0`, the collection repair session that pushes on `walk/1`
// replaced; 0x06, 0x07 and 0x0C were the DHT operations, now under `dht/1`.
// None are accepted. Incompatible stream layouts require a fresh byte, so the
// two whose layout is unchanged keep theirs.
/// `recon/1`: the long-lived stream the dialler opens on each connection.
pub const TAG_RECON: u8 = 0x10;
/// `dht/1`: one DHT operation byte follows.
pub const TAG_DHT: u8 = 0x11;
/// `blob/1`: one bearer exact-GET exchange.
pub const TAG_BLOB: u8 = 0x02;
/// `walk/1`: one push of a collection's tree, opened by its sender.
pub const TAG_WALK: u8 = 0x12;

// `dht/1` operations — the byte after the tag. 0x07 was PROVIDER_GET and
// 0x0C was FIND_NODE; FIND_VALUE answers both in one reply.
pub const OP_PROVIDER_PUT: u8 = 0x06;
/// One DHT lookup step: at most K verified routes nearest a key, then the
/// token-bearing provider hints this node holds for it.
pub const OP_FIND_VALUE: u8 = 0x0F;

pub const PROVIDER_PUT_OK: u8 = 0x00;
pub const PROVIDER_PUT_FULL: u8 = 0x01;

const BLOB_UNAVAILABLE: u8 = 0x00;
const BLOB_PROVIDER_PROOF: u8 = 0x01;

pub type RawHash = [u8; 32];
/// File-backed exact-transfer ceiling. An idle body holds one admission slot,
/// never the shared scratch buffer needed by another body's ready local work.
pub(crate) const MAX_EXACT_BLOB_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const EXACT_BLOB_CHUNK_BYTES: usize = 1 << 20;
const EXACT_BLOB_POLLS_PER_CHUNK: usize = 128;
const MAX_EXACT_BLOB_STORAGE_UNITS: usize =
    (MAX_EXACT_BLOB_BYTES / EXACT_BLOB_CHUNK_BYTES as u64) as usize;
// Bound live body futures and open receive files separately from byte storage.
// Like the host's inbound request limit, sixteen is an admission policy, not a
// throughput guarantee. Exhaustion is a local error, not an awaited FIFO queue.
const MAX_EXACT_BLOB_RECEIVERS: usize = 16;
static EXACT_BLOB_RECEIVES: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(MAX_EXACT_BLOB_RECEIVERS);
static EXACT_BLOB_STORAGE_UNITS: AtomicUsize = AtomicUsize::new(0);
static EXACT_BLOB_SCRATCH: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// Local saturation says nothing about the provider or its connection. Callers
/// can distinguish it through anyhow::Error::is/downcast_ref without parsing text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExactBlobReceiveResourceError {
    BodySlotsExhausted,
    TemporaryStorageExhausted,
}

impl std::fmt::Display for ExactBlobReceiveResourceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::BodySlotsExhausted => "local exact-blob receive capacity exhausted",
            Self::TemporaryStorageExhausted => {
                "local exact-blob temporary storage capacity exhausted"
            }
        })
    }
}

impl std::error::Error for ExactBlobReceiveResourceError {}

/// A caller's narrower prefetch policy says nothing about provider health.
#[derive(Debug)]
pub(crate) struct ExactBlobReceivePolicyError;

impl std::fmt::Display for ExactBlobReceivePolicyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("blob response exceeds the local acquisition byte bound")
    }
}

impl std::error::Error for ExactBlobReceivePolicyError {}

/// Charge actual file growth, rounded up to a MiB per nonempty backing. An idle
/// announcement reserves no disk; tiny completed mappings still cost one unit.
/// The aggregate covers partial files AND returned mappings until their last
/// owner drops. It bounds rounded logical lengths, not filesystem metadata,
/// transport buffers, page-cache residency, or the caller's other allocations.
/// A caller retaining returned Bytes (including cache-owned clones/slices) keeps
/// its charge. Such retention can exhaust the budget until the owner is dropped;
/// copying to an independent destination and dropping the receive releases it.
#[derive(Default)]
struct ExactBlobStorage {
    units: usize,
}

impl ExactBlobStorage {
    fn grow(&mut self, bytes: usize) -> Result<()> {
        let units = bytes.div_ceil(EXACT_BLOB_CHUNK_BYTES);
        let additional = units - self.units;
        if additional == 0 {
            return Ok(());
        }
        EXACT_BLOB_STORAGE_UNITS
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(additional)
                    .filter(|&next| next <= MAX_EXACT_BLOB_STORAGE_UNITS)
            })
            .map_err(|_| ExactBlobReceiveResourceError::TemporaryStorageExhausted)?;
        self.units = units;
        Ok(())
    }
}

impl Drop for ExactBlobStorage {
    fn drop(&mut self) {
        EXACT_BLOB_STORAGE_UNITS.fetch_sub(self.units, Ordering::Relaxed);
    }
}

struct ReceivedExactBlob {
    // Declaration order matters: unmap the backing before returning its credit.
    bytes: Bytes,
    _storage: ExactBlobStorage,
}

// SAFETY: moving this owner only moves the immutable Bytes handle, never its
// backing allocation. That handle and its storage charge remain owned together
// through every clone/slice of the outer Bytes, until the final owner is dropped.
unsafe impl anybytes::ByteSource for ReceivedExactBlob {
    type Owner = Self;

    fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn get_owner(self) -> Self {
        self
    }
}

pub async fn send_u8<W: AsyncWrite + Unpin>(send: &mut W, value: u8) -> Result<()> {
    send.write_all(&[value])
        .await
        .map_err(|error| anyhow!("send: {error}"))
}

pub async fn send_hash<W: AsyncWrite + Unpin>(send: &mut W, hash: &RawHash) -> Result<()> {
    send.write_all(hash)
        .await
        .map_err(|error| anyhow!("send: {error}"))
}

pub async fn send_u32_be<W: AsyncWrite + Unpin>(send: &mut W, value: u32) -> Result<()> {
    send.write_all(&value.to_be_bytes())
        .await
        .map_err(|error| anyhow!("send: {error}"))
}

pub async fn send_u64_be<W: AsyncWrite + Unpin>(send: &mut W, value: u64) -> Result<()> {
    send.write_all(&value.to_be_bytes())
        .await
        .map_err(|error| anyhow!("send: {error}"))
}

pub async fn recv_u8<R: AsyncRead + Unpin>(recv: &mut R) -> Result<u8> {
    let mut bytes = [0; 1];
    recv.read_exact(&mut bytes)
        .await
        .map_err(|error| anyhow!("recv: {error}"))?;
    Ok(bytes[0])
}

pub async fn recv_hash<R: AsyncRead + Unpin>(recv: &mut R) -> Result<RawHash> {
    let mut bytes = [0; 32];
    recv.read_exact(&mut bytes)
        .await
        .map_err(|error| anyhow!("recv: {error}"))?;
    Ok(bytes)
}

pub async fn recv_u32_be<R: AsyncRead + Unpin>(recv: &mut R) -> Result<u32> {
    let mut bytes = [0; 4];
    recv.read_exact(&mut bytes)
        .await
        .map_err(|error| anyhow!("recv: {error}"))?;
    Ok(u32::from_be_bytes(bytes))
}

pub async fn recv_u64_be<R: AsyncRead + Unpin>(recv: &mut R) -> Result<u64> {
    let mut bytes = [0; 8];
    recv.read_exact(&mut bytes)
        .await
        .map_err(|error| anyhow!("recv: {error}"))?;
    Ok(u64::from_be_bytes(bytes))
}

/// Bearer exact GET without revealing the content handle.
///
/// The directory or caller has already selected a candidate. This stream
/// discloses only `KDF(H)`. The candidate proves knowledge of `H` before the
/// requester sends its own endpoint-bound proof.
pub async fn op_get_blob<C: Conn>(
    conn: &C,
    requester: PeerId,
    hash: &RawHash,
) -> Result<Option<Blob<UnknownBlob>>> {
    op_get_blob_with_limit(conn, requester, hash, MAX_EXACT_BLOB_BYTES).await
}

/// A local acquisition-policy limit, checked before receiving the body. It
/// changes neither the wire protocol nor the ordinary exact-read allowance.
pub(crate) async fn op_get_blob_with_limit<C: Conn>(
    conn: &C,
    requester: PeerId,
    hash: &RawHash,
    max_bytes: u64,
) -> Result<Option<Blob<UnknownBlob>>> {
    let provider = conn.remote_id();
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|error| anyhow!("open_bi: {error}"))?;
    send_u8(&mut send, TAG_BLOB).await?;
    fetch_get_blob_stream_with_limit(&mut send, &mut recv, requester, provider, hash, max_bytes)
        .await
}

#[cfg(test)]
async fn fetch_get_blob_stream<W, R>(
    send: &mut W,
    recv: &mut R,
    requester: PeerId,
    provider: PeerId,
    hash: &RawHash,
) -> Result<Option<Blob<UnknownBlob>>>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    fetch_get_blob_stream_with_limit(send, recv, requester, provider, hash, MAX_EXACT_BLOB_BYTES)
        .await
}

pub(crate) async fn fetch_get_blob_stream_with_limit<W, R>(
    send: &mut W,
    recv: &mut R,
    requester: PeerId,
    provider: PeerId,
    hash: &RawHash,
    max_bytes: u64,
) -> Result<Option<Blob<UnknownBlob>>>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    if requester == provider {
        return Err(anyhow!("refusing a bearer exchange with our own endpoint"));
    }
    send_hash(send, &blob_locator(*hash)).await?;
    let proof = match recv_u8(recv).await? {
        BLOB_UNAVAILABLE => {
            send.shutdown()
                .await
                .map_err(|error| anyhow!("finish: {error}"))?;
            require_response_eof(recv).await?;
            return Ok(None);
        }
        BLOB_PROVIDER_PROOF => recv_hash(recv).await?,
        other => return Err(anyhow!("unknown exact-blob response: {other:#x}")),
    };
    let expected = provider_proof(*hash, requester, provider);
    if !proof_matches(&proof, &expected) {
        return Err(anyhow!("candidate failed bearer provider proof"));
    }
    send_hash(send, &requester_proof(*hash, requester, provider)).await?;
    send.shutdown()
        .await
        .map_err(|error| anyhow!("finish: {error}"))?;
    let Some(bytes) = recv_blob_response_with_limit(recv, max_bytes).await? else {
        return Ok(None);
    };
    // Hash once at ingress, then carry Blob's cached handle through local
    // landing. The requested handle is not trusted as the payload's identity.
    let blob = Blob::<UnknownBlob>::new(bytes);
    if blob.get_handle().raw != *hash {
        return Err(anyhow!("exact blob bytes do not match bearer handle"));
    }
    Ok(Some(blob))
}

/// Serve one provider-first bearer key-confirmation exchange.
pub(crate) async fn serve_get_blob<R, W>(
    recv: &mut R,
    send: &mut W,
    requester: PeerId,
    provider: PeerId,
    resolve: impl FnOnce(RawHash) -> Option<RawHash>,
    get: impl FnOnce(RawHash) -> Option<Bytes>,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if requester == provider {
        return Err(anyhow!("refusing a bearer exchange with our own endpoint"));
    }
    let locator = recv_hash(recv).await?;
    let Some(handle) = resolve(locator) else {
        send_u8(send, BLOB_UNAVAILABLE).await?;
        send.shutdown()
            .await
            .map_err(|error| anyhow!("finish: {error}"))?;
        return Ok(());
    };
    send_u8(send, BLOB_PROVIDER_PROOF).await?;
    send_hash(send, &provider_proof(handle, requester, provider)).await?;
    let supplied = recv_hash(recv).await?;
    require_request_eof(recv).await?;
    let expected = requester_proof(handle, requester, provider);
    if !proof_matches(&supplied, &expected) {
        return Err(anyhow!("requester failed bearer proof"));
    }
    let bytes = get(handle);
    send_blob_response(send, bytes.as_deref()).await?;
    send.shutdown()
        .await
        .map_err(|error| anyhow!("finish: {error}"))?;
    Ok(())
}

async fn send_blob_response<W: AsyncWrite + Unpin>(
    send: &mut W,
    bytes: Option<&[u8]>,
) -> Result<()> {
    match bytes {
        Some(bytes) => {
            send_u64_be(
                send,
                u64::try_from(bytes.len()).expect("an addressable blob length fits u64"),
            )
            .await?;
            send.write_all(bytes)
                .await
                .map_err(|error| anyhow!("send exact blob: {error}"))?;
        }
        None => send_u64_be(send, u64::MAX).await?,
    }
    Ok(())
}

/// Install or renew one opaque provider key for the TLS-authenticated caller.
pub(crate) async fn op_provider_put<C: Conn>(
    conn: &C,
    key: &RawHash,
    token: &RawHash,
) -> Result<bool> {
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|error| anyhow!("open_bi: {error}"))?;
    send_u8(&mut send, TAG_DHT).await?;
    send_u8(&mut send, OP_PROVIDER_PUT).await?;
    send_hash(&mut send, key).await?;
    send_hash(&mut send, token).await?;
    send.shutdown()
        .await
        .map_err(|error| anyhow!("finish: {error}"))?;
    let stored = match recv_u8(&mut recv).await? {
        PROVIDER_PUT_OK => true,
        PROVIDER_PUT_FULL => false,
        other => return Err(anyhow!("unknown provider-put response: {other:#x}")),
    };
    require_response_eof(&mut recv).await?;
    Ok(stored)
}

/// One `FIND_VALUE(key)`: the peer's verified routes nearest the key and its
/// provider hints for it. The hints' tokens are unchecked; only a requester
/// that knows the key's identity can check them.
pub async fn op_find_value<C: Conn>(
    conn: &C,
    key: &RawHash,
) -> Result<(Vec<PeerId>, Vec<(RawHash, RawHash)>)> {
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|error| anyhow!("open_bi: {error}"))?;
    send_u8(&mut send, TAG_DHT).await?;
    send_u8(&mut send, OP_FIND_VALUE).await?;
    send_hash(&mut send, key).await?;
    send.shutdown()
        .await
        .map_err(|error| anyhow!("finish: {error}"))?;
    recv_find_value_response(&mut recv).await
}

async fn recv_provider_hints<R: AsyncRead + Unpin>(
    recv: &mut R,
) -> Result<Vec<(RawHash, RawHash)>> {
    let count = recv_u8(recv).await? as usize;
    if count > crate::provider::MAX_PROVIDERS_PER_REPLY {
        return Err(anyhow!(
            "response has {count} provider hints; limit is {}",
            crate::provider::MAX_PROVIDERS_PER_REPLY
        ));
    }
    let mut providers = Vec::with_capacity(count);
    for _ in 0..count {
        providers.push((recv_hash(recv).await?, recv_hash(recv).await?));
    }
    Ok(providers)
}

async fn recv_routes<R: AsyncRead + Unpin>(recv: &mut R) -> Result<Vec<crate::transport::PeerId>> {
    let count = recv_u8(recv).await? as usize;
    if count > crate::routing::K {
        return Err(anyhow!(
            "response has {count} routes; limit is {}",
            crate::routing::K
        ));
    }
    let mut peers = Vec::with_capacity(count);
    for _ in 0..count {
        peers.push(recv_hash(recv).await?);
    }
    Ok(peers)
}

/// Serve one `FIND_VALUE(key)`: at most K verified routes nearest the key,
/// then at most one reply of token-bearing provider hints for it.
pub(crate) async fn serve_find_value<R, W>(
    recv: &mut R,
    send: &mut W,
    closest: impl FnOnce(RawHash) -> Vec<PeerId>,
    hints: impl FnOnce(RawHash) -> Vec<(PeerId, RawHash)>,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let key = recv_hash(recv).await?;
    require_request_eof(recv).await?;
    let routes = closest(key);
    let hints = hints(key);
    debug_assert!(routes.len() <= crate::routing::K);
    debug_assert!(hints.len() <= crate::provider::MAX_PROVIDERS_PER_REPLY);
    send_u8(send, routes.len() as u8).await?;
    for route in &routes {
        send_hash(send, route).await?;
    }
    send_u8(send, hints.len() as u8).await?;
    for (provider, token) in &hints {
        send_hash(send, provider).await?;
        send_hash(send, token).await?;
    }
    Ok(())
}

pub(crate) async fn recv_find_value_response<R: AsyncRead + Unpin>(
    recv: &mut R,
) -> Result<(Vec<PeerId>, Vec<(RawHash, RawHash)>)> {
    let routes = recv_routes(recv).await?;
    let hints = recv_provider_hints(recv).await?;
    require_response_eof(recv).await?;
    Ok((routes, hints))
}

async fn require_response_eof<R: AsyncRead + Unpin>(recv: &mut R) -> Result<()> {
    let mut trailing = [0; 1];
    if recv.read(&mut trailing).await? != 0 {
        return Err(anyhow!("response contains trailing bytes"));
    }
    Ok(())
}

async fn require_request_eof<R: AsyncRead + Unpin>(recv: &mut R) -> Result<()> {
    let mut trailing = [0; 1];
    if recv.read(&mut trailing).await? != 0 {
        return Err(anyhow!("request contains trailing bytes"));
    }
    Ok(())
}

#[cfg(test)]
async fn recv_blob_response<R: AsyncRead + Unpin>(recv: &mut R) -> Result<Option<Bytes>> {
    recv_blob_response_with_limit(recv, MAX_EXACT_BLOB_BYTES).await
}

async fn recv_blob_response_with_limit<R: AsyncRead + Unpin>(
    recv: &mut R,
    max_bytes: u64,
) -> Result<Option<Bytes>> {
    let len = recv_u64_be(recv).await?;
    if len == u64::MAX {
        return Ok(None);
    }
    if len > MAX_EXACT_BLOB_BYTES {
        return Err(anyhow!("blob response exceeds the transport byte bound"));
    }
    if len > max_bytes {
        return Err(ExactBlobReceivePolicyError.into());
    }
    let len = usize::try_from(len)
        .map_err(|_| anyhow!("blob response length does not fit this address space"))?;
    let data = recv_exact_blob_body(recv, len).await?;
    require_response_eof(recv).await?;
    Ok(Some(data))
}

pub(crate) async fn recv_exact_blob_body<R: AsyncRead + Unpin>(
    recv: &mut R,
    len: usize,
) -> Result<Bytes> {
    if len as u64 > MAX_EXACT_BLOB_BYTES {
        return Err(anyhow!(
            "blob response exceeds the {MAX_EXACT_BLOB_BYTES}-byte transport bound"
        ));
    }
    if len == 0 {
        return Ok(Bytes::default());
    }
    let _receiver = EXACT_BLOB_RECEIVES
        .try_acquire()
        .map_err(|_| ExactBlobReceiveResourceError::BodySlotsExhausted)?;
    // On cancellation/error, reverse local drop order closes the file BEFORE
    // its storage charge is returned. Success transfers the charge to Bytes.
    let mut storage = ExactBlobStorage::default();
    let mut file =
        tempfile::tempfile().map_err(|error| anyhow!("create blob receive file: {error}"))?;
    let mut remaining = len;
    while remaining != 0 {
        let take = poll_fn(|cx| {
            // The mutex protects one process-wide scratch allocation only for
            // a bounded batch of immediately-ready polls and one local write.
            // AsyncRead::Pending consumes no bytes and registers its own wake;
            // first stage any earlier Ready bytes, then release scratch. Do not
            // replace this with read_exact, which retains partial bytes while
            // waiting for more input.
            let mut scratch = EXACT_BLOB_SCRATCH
                .lock()
                // Unwinding cannot invalidate the Vec or leave semantic state
                // in scratch. Every poll starts with a fresh empty ReadBuf.
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            scratch.resize(EXACT_BLOB_CHUNK_BYTES, 0);
            let take = remaining.min(scratch.len());
            let mut buffer = tokio::io::ReadBuf::new(&mut scratch[..take]);
            for _ in 0..EXACT_BLOB_POLLS_PER_CHUNK {
                let before = buffer.filled().len();
                match Pin::new(&mut *recv).poll_read(cx, &mut buffer) {
                    Poll::Pending => {
                        if buffer.filled().len() != before {
                            return Poll::Ready(Err(anyhow!(
                                "blob reader returned Pending after consuming bytes"
                            )));
                        }
                        if before == 0 {
                            return Poll::Pending;
                        }
                        break;
                    }
                    Poll::Ready(result) => {
                        result.map_err(|error| anyhow!("recv blob body: {error}"))?;
                        if buffer.filled().len() == before {
                            return Poll::Ready(Err(anyhow!(
                                "recv blob body: unexpected end of file"
                            )));
                        }
                        if buffer.remaining() == 0 {
                            break;
                        }
                    }
                }
            }
            let chunk = buffer.filled();
            // Charge before extending the file. Refuse saturation rather than
            // waiting while partial receives hold all the remaining capacity.
            storage.grow(len - remaining + chunk.len())?;
            // A ready read can be much smaller than a MiB. Append it without
            // remapping the entire growing tail for every transport fragment.
            std::io::Write::write_all(&mut file, chunk)
                .map_err(|error| anyhow!("write file-backed blob response: {error}"))?;
            Poll::Ready(Ok(chunk.len()))
        })
        .await?;
        remaining -= take;
        if remaining != 0 {
            // Bound each ready-reader turn to one chunk and give cancellation
            // and unrelated readers a scheduling point. Synchronous file I/O
            // remains cooperative work, not a hard wall-clock timeout bound.
            tokio::task::yield_now().await;
        }
    }
    // SAFETY: this fresh anonymous file has no other writer or mutable mapping,
    // and this function never writes it again. The immutable map outlives the
    // file descriptor and is owned with the corresponding storage charge.
    let bytes = unsafe { Bytes::map_file(&file) }
        .map_err(|error| anyhow!("map completed blob response: {error}"))?;
    Ok(Bytes::from_source(ReceivedExactBlob {
        bytes,
        _storage: storage,
    }))
}

/// Independent test runtimes must not exhaust each other's process-wide receive
/// budgets. Hold this before exercising a body receive in a unit test; contention
/// within that test's own runtime still uses the production budgets.
#[cfg(test)]
pub(crate) fn exact_blob_receive_test_guard() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Receive-budget units held right now, by partial files and returned bytes.
/// Read it holding [`exact_blob_receive_test_guard`].
#[cfg(test)]
pub(crate) fn exact_blob_storage_units() -> usize {
    EXACT_BLOB_STORAGE_UNITS.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Context;
    use tokio::io::{AsyncReadExt, duplex, split};

    struct Fragmented<'a> {
        bytes: &'a [u8],
        fragment: usize,
        stall: bool,
        pause: bool,
    }

    impl AsyncRead for Fragmented<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.bytes.is_empty() && self.stall {
                return Poll::Pending;
            }
            if self.pause {
                self.pause = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let take = self.bytes.len().min(buffer.remaining()).min(self.fragment);
            buffer.put_slice(&self.bytes[..take]);
            self.bytes = &self.bytes[take..];
            self.pause = true;
            Poll::Ready(Ok(()))
        }
    }

    fn storage_units() -> usize {
        exact_blob_storage_units()
    }

    #[tokio::test]
    async fn premature_eof_after_a_ready_prefix_is_not_polled_again() {
        struct PrefixThenEof<'a>(&'a AtomicUsize);

        impl AsyncRead for PrefixThenEof<'_> {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buffer: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                match self.0.fetch_add(1, Ordering::Relaxed) {
                    0 => buffer.put_slice(b"ab"),
                    1 => {}
                    _ => panic!("body reader was polled after premature EOF"),
                }
                Poll::Ready(Ok(()))
            }
        }

        let _guard = exact_blob_receive_test_guard();
        let polls = AtomicUsize::new(0);
        let error = recv_exact_blob_body(&mut PrefixThenEof(&polls), 4)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("unexpected end of file"));
        assert_eq!(polls.load(Ordering::Relaxed), 2);
        assert_eq!(storage_units(), 0);
        assert_eq!(
            EXACT_BLOB_RECEIVES.available_permits(),
            MAX_EXACT_BLOB_RECEIVERS
        );
    }

    #[tokio::test]
    async fn immediately_ready_fragments_yield_at_the_poll_budget() {
        struct ReadyBytes<'a>(&'a AtomicUsize);

        impl AsyncRead for ReadyBytes<'_> {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buffer: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.0.fetch_add(1, Ordering::Relaxed);
                buffer.put_slice(b"x");
                Poll::Ready(Ok(()))
            }
        }

        let _guard = exact_blob_receive_test_guard();
        let polls = AtomicUsize::new(0);
        let mut reader = ReadyBytes(&polls);
        let len = 2 * EXACT_BLOB_POLLS_PER_CHUNK + 1;
        let mut body = Box::pin(recv_exact_blob_body(&mut reader, len));
        assert!(futures::poll!(&mut body).is_pending());
        assert_eq!(polls.load(Ordering::Relaxed), EXACT_BLOB_POLLS_PER_CHUNK);
        assert!(futures::poll!(&mut body).is_pending());
        assert_eq!(
            polls.load(Ordering::Relaxed),
            2 * EXACT_BLOB_POLLS_PER_CHUNK
        );
        let bytes = match futures::poll!(&mut body) {
            Poll::Ready(Ok(bytes)) => bytes,
            other => panic!("final byte must complete the receive: {other:?}"),
        };
        assert_eq!(bytes.as_ref(), vec![b'x'; len]);
        assert_eq!(polls.load(Ordering::Relaxed), len);
        drop(body);
        drop(bytes);
        assert_eq!(storage_units(), 0);
    }

    #[tokio::test]
    async fn storage_saturation_releases_an_already_staged_prefix() {
        let _guard = exact_blob_receive_test_guard();
        // Reserve accounting only, leaving room for precisely one real chunk.
        let mut occupied = ExactBlobStorage::default();
        occupied
            .grow((MAX_EXACT_BLOB_STORAGE_UNITS - 1) * EXACT_BLOB_CHUNK_BYTES)
            .unwrap();
        let input = vec![b'x'; EXACT_BLOB_CHUNK_BYTES + 1];
        let mut reader = input.as_slice();
        let mut body = Box::pin(recv_exact_blob_body(&mut reader, input.len()));
        assert!(futures::poll!(&mut body).is_pending());
        assert_eq!(storage_units(), MAX_EXACT_BLOB_STORAGE_UNITS);
        let error = match futures::poll!(&mut body) {
            Poll::Ready(Err(error)) => error,
            other => panic!("growth must fail without waiting for credit: {other:?}"),
        };
        assert_eq!(
            error.downcast_ref::<ExactBlobReceiveResourceError>(),
            Some(&ExactBlobReceiveResourceError::TemporaryStorageExhausted)
        );
        drop(body);
        assert_eq!(storage_units(), MAX_EXACT_BLOB_STORAGE_UNITS - 1);
        drop(occupied);
        assert_eq!(storage_units(), 0);
        assert_eq!(
            EXACT_BLOB_RECEIVES.available_permits(),
            MAX_EXACT_BLOB_RECEIVERS
        );
    }

    #[tokio::test]
    async fn panicking_reader_releases_budgets_and_does_not_disable_scratch() {
        use futures::FutureExt as _;

        struct PanickingReader;
        impl AsyncRead for PanickingReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buffer: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                panic!("injected local reader panic");
            }
        }

        let _guard = exact_blob_receive_test_guard();
        assert!(
            std::panic::AssertUnwindSafe(recv_exact_blob_body(&mut PanickingReader, 1))
                .catch_unwind()
                .await
                .is_err()
        );
        assert_eq!(storage_units(), 0);
        let bytes = recv_exact_blob_body(&mut b"ok".as_slice(), 2)
            .await
            .unwrap();
        assert_eq!(bytes.as_ref(), b"ok");
        drop(bytes);
        assert_eq!(storage_units(), 0);
        assert_eq!(
            EXACT_BLOB_RECEIVES.available_permits(),
            MAX_EXACT_BLOB_RECEIVERS
        );
    }

    #[tokio::test]
    async fn invalid_pending_reader_is_rejected_without_losing_resource_credit() {
        struct InvalidPendingReader;
        impl AsyncRead for InvalidPendingReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buffer: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                buffer.put_slice(b"x");
                Poll::Pending
            }
        }

        let _guard = exact_blob_receive_test_guard();
        let error = recv_exact_blob_body(&mut InvalidPendingReader, 1)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Pending after consuming bytes"));
        assert_eq!(storage_units(), 0);
        assert_eq!(
            EXACT_BLOB_RECEIVES.available_permits(),
            MAX_EXACT_BLOB_RECEIVERS
        );
    }

    #[tokio::test]
    async fn idle_and_partial_bodies_do_not_block_a_ready_body() {
        let _guard = exact_blob_receive_test_guard();
        assert_eq!(storage_units(), 0);
        for prefix in [b"".as_slice(), b"partial".as_slice()] {
            let mut reader = Fragmented {
                bytes: prefix,
                fragment: EXACT_BLOB_CHUNK_BYTES,
                stall: true,
                pause: false,
            };
            let mut slow = Box::pin(recv_exact_blob_body(&mut reader, 1 << 30));
            // The second poll passes any yield after the partial write and
            // reaches network Pending. No timer controls this interleaving.
            assert!(futures::poll!(&mut slow).is_pending());
            assert!(futures::poll!(&mut slow).is_pending());
            assert_eq!(storage_units(), usize::from(!prefix.is_empty()));
            let ready = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                recv_exact_blob_body(&mut b"ready".as_slice(), 5),
            )
            .await
            .expect("an idle network body must not own the shared scratch")
            .unwrap();
            assert_eq!(ready.as_ref(), b"ready");
            drop(ready);
            drop(slow);
            assert_eq!(
                storage_units(),
                0,
                "cancellation returns partial-file credit"
            );
            assert_eq!(
                EXACT_BLOB_RECEIVES.available_permits(),
                MAX_EXACT_BLOB_RECEIVERS
            );
        }
    }

    #[tokio::test]
    async fn fragmented_body_preserves_partial_reads_across_pending() {
        let _guard = exact_blob_receive_test_guard();
        for (len, fragment) in [(4099, 7), (EXACT_BLOB_CHUNK_BYTES + 17, 16384)] {
            let input: Vec<_> = (0..len).map(|index| (index % 251) as u8).collect();
            let mut reader = Fragmented {
                bytes: &input,
                fragment,
                stall: false,
                pause: false,
            };
            let bytes = recv_exact_blob_body(&mut reader, len).await.unwrap();
            assert_eq!(bytes.as_ref(), input);
            assert_eq!(storage_units(), len.div_ceil(EXACT_BLOB_CHUNK_BYTES));
            drop(bytes);
            assert_eq!(storage_units(), 0);
        }
    }

    #[tokio::test]
    async fn retained_slices_keep_storage_credit_and_saturation_fails_without_waiting() {
        let _guard = exact_blob_receive_test_guard();
        assert_eq!(storage_units(), 0);
        // Reserve accounting units only: this test never allocates a huge file.
        let mut occupied = ExactBlobStorage::default();
        occupied
            .grow((MAX_EXACT_BLOB_STORAGE_UNITS - 1) * EXACT_BLOB_CHUNK_BYTES)
            .unwrap();
        let bytes = recv_exact_blob_body(&mut b"ready".as_slice(), 5)
            .await
            .unwrap();
        let retained = bytes.slice(1..3);
        drop(bytes);
        assert_eq!(storage_units(), MAX_EXACT_BLOB_STORAGE_UNITS);
        let result = recv_exact_blob_body(&mut b"x".as_slice(), 1).await;
        assert_eq!(
            result
                .unwrap_err()
                .downcast_ref::<ExactBlobReceiveResourceError>(),
            Some(&ExactBlobReceiveResourceError::TemporaryStorageExhausted)
        );
        assert_eq!(retained.as_ref(), b"ea");
        drop(retained);
        assert_eq!(storage_units(), MAX_EXACT_BLOB_STORAGE_UNITS - 1);
        drop(occupied);
        assert_eq!(storage_units(), 0);
        assert_eq!(
            EXACT_BLOB_RECEIVES.available_permits(),
            MAX_EXACT_BLOB_RECEIVERS
        );
    }

    #[tokio::test]
    async fn idle_body_admission_is_bounded_and_cancellation_reopens_it() {
        let _guard = exact_blob_receive_test_guard();
        let mut readers: Vec<_> = (0..MAX_EXACT_BLOB_RECEIVERS)
            .map(|_| Fragmented {
                bytes: b"",
                fragment: 1,
                stall: true,
                pause: false,
            })
            .collect();
        let mut bodies: Vec<_> = readers
            .iter_mut()
            .map(|reader| Box::pin(recv_exact_blob_body(reader, 1)))
            .collect();
        for body in &mut bodies {
            assert!(futures::poll!(body).is_pending());
        }
        assert_eq!(storage_units(), 0, "an announcement alone reserves no disk");
        assert_eq!(EXACT_BLOB_RECEIVES.available_permits(), 0);
        let result = recv_exact_blob_body(&mut b"x".as_slice(), 1).await;
        assert_eq!(
            result
                .unwrap_err()
                .downcast_ref::<ExactBlobReceiveResourceError>(),
            Some(&ExactBlobReceiveResourceError::BodySlotsExhausted)
        );
        drop(bodies);
        let bytes = recv_exact_blob_body(&mut b"x".as_slice(), 1).await.unwrap();
        assert_eq!(bytes.as_ref(), b"x");
        drop(bytes);
        assert_eq!(storage_units(), 0);
        assert_eq!(
            EXACT_BLOB_RECEIVES.available_permits(),
            MAX_EXACT_BLOB_RECEIVERS
        );
    }

    #[tokio::test]
    async fn failed_body_and_trailing_response_release_storage() {
        let _guard = exact_blob_receive_test_guard();
        assert!(
            recv_exact_blob_body(&mut b"short".as_slice(), 9)
                .await
                .is_err()
        );
        assert_eq!(storage_units(), 0);
        let mut response = 5_u64.to_be_bytes().to_vec();
        response.extend_from_slice(b"short!");
        assert!(recv_blob_response(&mut response.as_slice()).await.is_err());
        assert_eq!(storage_units(), 0);
        assert_eq!(
            EXACT_BLOB_RECEIVES.available_permits(),
            MAX_EXACT_BLOB_RECEIVERS
        );
        assert_eq!(
            recv_exact_blob_body(&mut b"".as_slice(), 0)
                .await
                .unwrap()
                .len(),
            0
        );
        assert_eq!(storage_units(), 0);
    }

    #[cfg(feature = "sim")]
    #[tokio::test(start_paused = true)]
    async fn stalled_body_still_obeys_the_callers_deadline() {
        let _guard = exact_blob_receive_test_guard();
        let mut reader = Fragmented {
            bytes: b"partial",
            fragment: 7,
            stall: true,
            pause: false,
        };
        let budget = std::time::Duration::from_secs(10);
        let started = tokio::time::Instant::now();
        assert!(
            tokio::time::timeout(budget, recv_exact_blob_body(&mut reader, 100))
                .await
                .is_err()
        );
        assert_eq!(started.elapsed(), budget);
        assert_eq!(storage_units(), 0);
        assert_eq!(
            EXACT_BLOB_RECEIVES.available_permits(),
            MAX_EXACT_BLOB_RECEIVERS
        );
    }

    fn handle(bytes: &[u8]) -> RawHash {
        *blake3::hash(bytes).as_bytes()
    }

    #[tokio::test]
    async fn pile_put_releases_receive_credit_without_losing_stored_bytes() {
        use triblespace_core::blob::encodings::UnknownBlob;
        use triblespace_core::repo::pile::Pile;
        use triblespace_core::repo::{BlobStoreGet, BlobStorePut, SnapshotSource};

        let _guard = exact_blob_receive_test_guard();
        let path = tempfile::NamedTempFile::new().unwrap();
        let mut pile = Pile::open(path.path()).unwrap();
        let content = b"independent pile backing";
        let bytes = recv_exact_blob_body(&mut content.as_slice(), content.len())
            .await
            .unwrap();
        assert_eq!(storage_units(), 1);
        // This is the pile half of PeerSnapshot::acquire_reader's boundary: it
        // moves the network Blob, with its cached handle and receive owner,
        // into the independent pile, then answers from a pile snapshot, never
        // from the moved bytes. The whole read is covered by
        // peer::tests::a_fetched_read_keeps_no_receive_credit.
        let blob = Blob::<UnknownBlob>::new(bytes);
        let expected = blob.get_handle();
        assert_eq!(expected.raw, handle(content));
        assert_eq!(storage_units(), 1);
        let stored = pile.put::<UnknownBlob, _>(blob).unwrap();
        assert_eq!(stored, expected);
        assert_eq!(storage_units(), 0);
        let snapshot = pile.snapshot().unwrap();
        let reread: Bytes = snapshot.get(stored).unwrap();
        assert_eq!(reread.as_ref(), content);
        assert_eq!(storage_units(), 0);

        // An independent caller-held clone still owns receive credit even
        // when Pile's duplicate-blob path has already consumed its argument.
        let bytes = recv_exact_blob_body(&mut content.as_slice(), content.len())
            .await
            .unwrap();
        let blob = Blob::<UnknownBlob>::new(bytes);
        let retained = blob.clone();
        assert_eq!(pile.put::<UnknownBlob, _>(blob).unwrap(), stored);
        assert_eq!(storage_units(), 1);
        drop(retained);
        assert_eq!(storage_units(), 0);
        pile.close().unwrap();
        assert_eq!(reread.as_ref(), content);
    }

    #[tokio::test]
    async fn exact_get_refuses_an_exchange_with_our_own_endpoint() {
        // An exchange with our own endpoint authenticates nothing, so it is
        // refused before either side writes a byte. (The two proofs do not
        // coincide here: keyed(me; H || me) differs from keyed(me; me || H)
        // unless H equals our own endpoint id.)
        let me = [9; 32];
        let content_handle = handle(b"self-addressed");
        let (client, server) = duplex(4096);
        let (mut client_recv, mut client_send) = split(client);
        let (mut server_recv, mut server_send) = split(server);
        assert!(
            fetch_get_blob_stream(&mut client_send, &mut client_recv, me, me, &content_handle)
                .await
                .is_err()
        );
        assert!(
            serve_get_blob(
                &mut server_recv,
                &mut server_send,
                me,
                me,
                |_| Some(content_handle),
                |_| Some(Bytes::from_source(b"self-addressed".to_vec())),
            )
            .await
            .is_err()
        );
        // A split duplex end closes only when both of its halves are gone, so
        // signal end-of-stream explicitly before reading to it.
        client_send.shutdown().await.unwrap();
        server_send.shutdown().await.unwrap();
        let mut written = Vec::new();
        client_recv.read_to_end(&mut written).await.unwrap();
        server_recv.read_to_end(&mut written).await.unwrap();
        assert!(written.is_empty());
    }

    #[tokio::test]
    async fn exact_get_mutual_proof_succeeds_without_a_collection() {
        let _guard = exact_blob_receive_test_guard();
        let requester = [7; 32];
        let provider = [8; 32];
        let content = b"bearer capability";
        let content_handle = handle(content);
        let (client, server) = duplex(4096);
        let (mut client_recv, mut client_send) = split(client);
        let (mut server_recv, mut server_send) = split(server);

        let serving = tokio::spawn(async move {
            serve_get_blob(
                &mut server_recv,
                &mut server_send,
                requester,
                provider,
                |locator| (locator == blob_locator(content_handle)).then_some(content_handle),
                |hash| (hash == content_handle).then(|| Bytes::from_source(content.to_vec())),
            )
            .await
        });
        let received = fetch_get_blob_stream(
            &mut client_send,
            &mut client_recv,
            requester,
            provider,
            &content_handle,
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(received.get_handle().raw, content_handle);
        assert_eq!(&*received.bytes, content);
        serving.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn metadata_limit_rejects_before_body_and_does_not_poison_ordinary_exact_receive() {
        let _guard = exact_blob_receive_test_guard();
        let content = vec![42; crate::host::METADATA_BLOB_BYTES as usize + 1];
        let mut response = (content.len() as u64).to_be_bytes().to_vec();
        response.extend_from_slice(&content);
        let mut limited = response.as_slice();
        let mut ordinary = response.as_slice();
        let (rejected, exact) = tokio::join!(
            recv_blob_response_with_limit(&mut limited, crate::host::METADATA_BLOB_BYTES),
            recv_blob_response(&mut ordinary),
        );
        assert!(rejected.is_err());
        assert_eq!(
            limited.len(),
            content.len(),
            "warmup reads no oversized body byte"
        );
        assert_eq!(&*exact.unwrap().unwrap(), content.as_slice());
        assert!(ordinary.is_empty());
    }

    #[tokio::test]
    async fn fake_locator_advertiser_learns_no_handle_or_requester_proof() {
        let requester = [11; 32];
        let provider = [12; 32];
        let content_handle = handle(b"secret bytes");
        let expected_locator = blob_locator(content_handle);
        let (client, server) = duplex(4096);
        let (mut client_recv, mut client_send) = split(client);
        let (mut server_recv, mut server_send) = split(server);

        let fake = tokio::spawn(async move {
            let observed = recv_hash(&mut server_recv).await.unwrap();
            send_u8(&mut server_send, BLOB_PROVIDER_PROOF)
                .await
                .unwrap();
            send_hash(&mut server_send, &[0; 32]).await.unwrap();
            server_send.shutdown().await.unwrap();
            let mut disclosed = Vec::new();
            server_recv.read_to_end(&mut disclosed).await.unwrap();
            (observed, disclosed)
        });
        let result = fetch_get_blob_stream(
            &mut client_send,
            &mut client_recv,
            requester,
            provider,
            &content_handle,
        )
        .await;
        drop(client_send);
        drop(client_recv);
        let (observed, disclosed) = fake.await.unwrap();

        assert!(result.is_err());
        assert_eq!(observed, expected_locator);
        assert_ne!(observed, content_handle);
        assert!(disclosed.is_empty());
    }

    #[tokio::test]
    async fn bad_requester_proof_reveals_no_blob_bytes() {
        let requester = [17; 32];
        let provider = [18; 32];
        let content_handle = handle(b"provider-held secret");
        let (client, server) = duplex(4096);
        let (mut client_recv, mut client_send) = split(client);
        let (mut server_recv, mut server_send) = split(server);

        let serving = tokio::spawn(async move {
            serve_get_blob(
                &mut server_recv,
                &mut server_send,
                requester,
                provider,
                |locator| (locator == blob_locator(content_handle)).then_some(content_handle),
                |_| panic!("blob storage must not be read before requester key confirmation"),
            )
            .await
        });

        send_hash(&mut client_send, &blob_locator(content_handle))
            .await
            .unwrap();
        assert_eq!(
            recv_u8(&mut client_recv).await.unwrap(),
            BLOB_PROVIDER_PROOF
        );
        assert!(proof_matches(
            &recv_hash(&mut client_recv).await.unwrap(),
            &provider_proof(content_handle, requester, provider)
        ));
        send_hash(&mut client_send, &[0; 32]).await.unwrap();
        client_send.shutdown().await.unwrap();

        assert!(serving.await.unwrap().is_err());
        let mut disclosed = Vec::new();
        client_recv.read_to_end(&mut disclosed).await.unwrap();
        assert!(disclosed.is_empty());
    }

    #[tokio::test]
    async fn exact_get_with_wrong_handle_is_unavailable() {
        let requester = [13; 32];
        let provider = [14; 32];
        let actual = handle(b"resident");
        let requested = handle(b"not resident");
        let (client, server) = duplex(4096);
        let (mut client_recv, mut client_send) = split(client);
        let (mut server_recv, mut server_send) = split(server);

        let serving = tokio::spawn(async move {
            serve_get_blob(
                &mut server_recv,
                &mut server_send,
                requester,
                provider,
                |locator| (locator == blob_locator(actual)).then_some(actual),
                |_| unreachable!("an unresolved locator cannot reach blob storage"),
            )
            .await
        });
        let received = fetch_get_blob_stream(
            &mut client_send,
            &mut client_recv,
            requester,
            provider,
            &requested,
        )
        .await
        .unwrap();

        assert!(received.is_none());
        serving.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn exact_get_rejects_bytes_that_do_not_hash_to_the_handle() {
        let _guard = exact_blob_receive_test_guard();
        let requester = [15; 32];
        let provider = [16; 32];
        let expected = handle(b"expected");
        let (client, server) = duplex(4096);
        let (mut client_recv, mut client_send) = split(client);
        let (mut server_recv, mut server_send) = split(server);

        let serving = tokio::spawn(async move {
            serve_get_blob(
                &mut server_recv,
                &mut server_send,
                requester,
                provider,
                |locator| (locator == blob_locator(expected)).then_some(expected),
                |_| Some(Bytes::from_source(b"wrong bytes".to_vec())),
            )
            .await
        });
        let result = fetch_get_blob_stream(
            &mut client_send,
            &mut client_recv,
            requester,
            provider,
            &expected,
        )
        .await;

        assert!(result.is_err());
        serving.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn find_value_carries_routes_then_hints_within_both_bounds() {
        let key = [0xAB; 32];
        let routes = (0..crate::routing::K as u8)
            .map(|byte| [byte; 32])
            .collect::<Vec<_>>();
        let hints = (0..crate::provider::MAX_PROVIDERS_PER_REPLY as u8)
            .map(|byte| ([byte; 32], [!byte; 32]))
            .collect::<Vec<_>>();
        let (client, server) = duplex(64 * 1024);
        let (mut client_recv, mut client_send) = split(client);
        let (mut server_recv, mut server_send) = split(server);
        let (served_routes, served_hints) = (routes.clone(), hints.clone());
        let serving = tokio::spawn(async move {
            serve_find_value(
                &mut server_recv,
                &mut server_send,
                |asked| {
                    assert_eq!(asked, key);
                    served_routes
                },
                |asked| {
                    assert_eq!(asked, key);
                    served_hints
                },
            )
            .await?;
            server_send
                .shutdown()
                .await
                .map_err(|error| anyhow!("finish: {error}"))
        });
        send_hash(&mut client_send, &key).await.unwrap();
        client_send.shutdown().await.unwrap();
        assert_eq!(
            recv_find_value_response(&mut client_recv).await.unwrap(),
            (routes, hints)
        );
        serving.await.unwrap().unwrap();

        let too_many_routes = [crate::routing::K as u8 + 1];
        let too_many_hints = [0, crate::provider::MAX_PROVIDERS_PER_REPLY as u8 + 1];
        let malformed: [&[u8]; 4] = [&too_many_routes, &too_many_hints, &[0], &[0, 0, 0]];
        for mut reply in malformed {
            assert!(recv_find_value_response(&mut reply).await.is_err());
        }
        assert_eq!(
            recv_find_value_response(&mut [0, 0].as_slice())
                .await
                .unwrap(),
            (Vec::new(), Vec::new())
        );

        // Bytes after the key are a malformed request, refused before any
        // lookup and without a reply.
        let request = [0xAB; 33];
        let mut reply = Vec::new();
        let refused = serve_find_value(
            &mut request.as_slice(),
            &mut reply,
            |_| unreachable!("a malformed request reaches no route lookup"),
            |_| unreachable!("a malformed request reaches no directory"),
        )
        .await
        .unwrap_err();
        assert_eq!(refused.to_string(), "request contains trailing bytes");
        assert!(reply.is_empty());
    }

    #[tokio::test]
    async fn exact_get_accepts_empty_content_and_rejects_trailing_bytes() {
        let _guard = exact_blob_receive_test_guard();
        assert_eq!(
            recv_blob_response(&mut [0; 8].as_slice()).await.unwrap(),
            Some(Bytes::from_source(Vec::<u8>::new()))
        );
        let mut trailing = [0; 9];
        trailing[8] = 1;
        assert!(recv_blob_response(&mut trailing.as_slice()).await.is_err());
    }
}
