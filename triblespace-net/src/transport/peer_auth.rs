//! TribleSpace application-peer authentication over stock iroh.
//!
//! iroh 1.0.3 authenticates every connection with an Ed25519 raw public key in
//! TLS, and that key is the connection's [`EndpointId`]. Nothing in stock iroh
//! lets a post-quantum key take its place. This module authenticates the
//! TribleSpace *principal* of each side above that: the BLAKE3 handle of the
//! peer's canonical [`SigningPublicKey`] blob, the same handle a key-handle
//! signed record names its author by.
//!
//! Right after the TLS handshake, on the connection's first bidirectional
//! stream, each side sends one identity frame: its key blob and a signature,
//! under that key, over a transcript that contains the connection's TLS
//! exporter (RFC 5705), the negotiated ALPN and the side's role. The exporter
//! is a function of this TLS session alone, so a frame cannot be replayed on
//! another connection, and a party who impersonates the Ed25519 routing key
//! ends up in a different session from the one its victim signed for.
//!
//! What this is not: native endpoint identity. The [`EndpointId`] stays an
//! Ed25519 key that iroh's TLS, relay registration and discovery authenticate;
//! it is kept beside the principal as the *locator*. Someone who could forge
//! Ed25519 could still redirect or deny dials (relay registration and pkarr
//! records are Ed25519-signed), but could not authenticate as a principal
//! whose key is post-quantum, and the key exchange is already hybrid. Whether
//! the routing key may be a separate key at all, or native identity needs an
//! iroh fork, is a decision outside this module.
//!
//! A peer that speaks only the legacy ALPN is authenticated by its TLS key
//! alone; its principal is the handle of the Ed25519 key blob of that raw key,
//! derived for lookup, with [`Evidence::LegacyTls`] recording how it was
//! authenticated. A dial that names an expected principal never accepts a
//! legacy peer for a principal that is not that peer's own Ed25519 key, so a
//! post-quantum principal cannot be satisfied by the fallback.

use std::fmt;
use std::time::Duration;

use anybytes::Bytes;
use iroh_base::EndpointId;
use tokio::io::AsyncReadExt as _;
use triblespace_core::blob::{Blob, TryFromBlob as _};
use triblespace_core::id::Id;
use triblespace_core::id_hex;
use triblespace_core::inline::Inline;
use triblespace_core::inline::encodings::hash::Handle;
use triblespace_core::signing::{
    self, MalformedPublicKey, PublicKey, SCHEME_ED25519, SignatureCheckError, Signer,
    SigningPublicKey,
};

/// Format id of the identity frame, version 1. It opens every frame and the
/// signed transcript; a different frame layout or transcript gets a new id.
///
/// Minted with `trible genid` on 2026-12-04.
pub const IDENTITY_FRAME_V1: Id = id_hex!("931802DB965299FDAD44F6695495BE46");

/// Domain label that follows the format id in the signed transcript. The same
/// author key signs records; their transcripts open with their own kind ids,
/// so no record transcript begins with this frame's prefix.
pub const IDENTITY_FRAME_DOMAIN: &[u8] = b"triblespace application peer identity frame v1";

/// RFC 5705 exporter label. The exporter context is [`IDENTITY_FRAME_V1`].
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-triblespace-application-peer-identity";

/// Bytes of exporter output bound into the transcript.
pub const EXPORTER_LEN: usize = 32;

/// Largest key blob a frame may carry: an ML-DSA-87 key (2592 bytes) plus its
/// scheme id fits, with room for one larger scheme.
pub const MAX_KEY_LEN: usize = 4096;

/// Largest signature a frame may carry: an ML-DSA-87 signature is 4627 bytes.
pub const MAX_SIGNATURE_LEN: usize = 8192;

/// Largest whole frame: id, role, ALPN, and both length-prefixed fields.
pub const MAX_FRAME_LEN: usize = 16 + 1 + 1 + 255 + 4 + MAX_KEY_LEN + 4 + MAX_SIGNATURE_LEN;

/// How long the frame exchange may take once TLS has completed.
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

/// QUIC close code for a connection whose peer failed authentication.
pub const CLOSE_UNAUTHENTICATED: u32 = 0x5441; // "TA"

/// A principal: the BLAKE3 handle of a canonical [`SigningPublicKey`] blob.
pub type Principal = Inline<Handle<SigningPublicKey>>;

/// Which side of the connection signed a frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Role {
    /// The side that dialled.
    Dialer = 0,
    /// The side that accepted.
    Listener = 1,
}

impl Role {
    fn other(self) -> Self {
        match self {
            Self::Dialer => Self::Listener,
            Self::Listener => Self::Dialer,
        }
    }
}

/// A local principal: the signer and its canonical key blob.
pub struct LocalPrincipal {
    signer: Signer,
    key: Blob<SigningPublicKey>,
}

impl LocalPrincipal {
    /// Wrap a signer of any supported scheme.
    pub fn new(signer: Signer) -> Self {
        let key = signer.public_key();
        Self { signer, key }
    }

    /// The canonical key blob.
    pub fn key(&self) -> &Blob<SigningPublicKey> {
        &self.key
    }

    /// The principal handle.
    pub fn principal(&self) -> Principal {
        self.key.get_handle()
    }
}

/// How a remote principal was authenticated.
#[derive(Clone, Debug)]
pub enum Evidence {
    /// An identity frame bound to this TLS session, verified under `key`.
    Frame {
        /// The key blob the frame carried; its handle is the principal.
        key: Blob<SigningPublicKey>,
    },
    /// The legacy ALPN: TLS authenticated this raw Ed25519 key and nothing
    /// else. The principal is derived from it for lookup only.
    LegacyTls {
        /// The raw Ed25519 key iroh's TLS verified.
        raw: [u8; 32],
    },
}

/// The authenticated remote side of a connection.
#[derive(Clone, Debug)]
pub struct Authenticated {
    /// The remote principal: the handle of its key blob.
    pub principal: Principal,
    /// The remote's iroh routing identity, as TLS authenticated it.
    pub locator: EndpointId,
    /// The ALPN the connection negotiated.
    pub alpn: Vec<u8>,
    /// How the principal was authenticated.
    pub evidence: Evidence,
}

/// Why a peer was not authenticated.
#[derive(Debug)]
pub enum PeerAuthError {
    /// The connection's TLS exporter was unavailable.
    Exporter,
    /// The frame exchange failed on the stream.
    Io(String),
    /// The exchange did not finish within [`EXCHANGE_TIMEOUT`].
    Timeout,
    /// The frame is not a well-formed version-1 frame.
    Malformed(&'static str),
    /// The frame names a format this build does not speak.
    UnknownFormat,
    /// The frame was signed for the other role.
    WrongRole,
    /// The frame was signed for a different ALPN.
    WrongAlpn,
    /// The frame's key blob is malformed.
    Key(MalformedPublicKey),
    /// The signature does not verify for this session, or its scheme is not
    /// supported here.
    Signature(SignatureCheckError),
    /// The peer authenticated as a principal other than the one expected.
    UnexpectedPrincipal {
        /// The principal the caller required.
        expected: Principal,
        /// The principal the peer authenticated as.
        authenticated: Principal,
    },
    /// The connection negotiated an ALPN this module was not given.
    UnknownAlpn,
    /// Our own signer refused to sign.
    Signing,
}

impl fmt::Display for PeerAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exporter => write!(f, "TLS exporter unavailable"),
            Self::Io(e) => write!(f, "identity frame exchange: {e}"),
            Self::Timeout => write!(f, "identity frame exchange timed out"),
            Self::Malformed(what) => write!(f, "malformed identity frame: {what}"),
            Self::UnknownFormat => write!(f, "unknown identity frame format"),
            Self::WrongRole => write!(f, "identity frame signed for the other role"),
            Self::WrongAlpn => write!(f, "identity frame signed for another ALPN"),
            Self::Key(e) => write!(f, "identity frame key: {e}"),
            Self::Signature(e) => write!(f, "identity frame signature: {e}"),
            Self::UnexpectedPrincipal {
                expected,
                authenticated,
            } => write!(
                f,
                "peer authenticated as {} but {} was expected",
                hex::encode(authenticated.raw),
                hex::encode(expected.raw)
            ),
            Self::UnknownAlpn => write!(f, "connection negotiated an unknown ALPN"),
            Self::Signing => write!(f, "local signer refused"),
        }
    }
}

impl std::error::Error for PeerAuthError {}

/// The ALPNs a node speaks: the one that carries identity frames, and
/// optionally the legacy one authenticated by TLS alone.
#[derive(Clone, Copy, Debug)]
pub struct Alpns<'a> {
    /// ALPN whose connections open with an identity frame exchange.
    pub framed: &'a [u8],
    /// ALPN of peers that predate identity frames, if they are still met.
    pub legacy: Option<&'a [u8]>,
}

/// The principal of a raw Ed25519 key: the handle of its canonical key blob.
pub fn ed25519_principal(raw: &[u8; 32]) -> Principal {
    let mut bytes = SCHEME_ED25519.raw().to_vec();
    bytes.extend_from_slice(raw);
    Blob::<SigningPublicKey>::new(Bytes::from_source(bytes)).get_handle()
}

/// The bytes a frame's signature covers.
pub fn transcript(
    role: Role,
    alpn: &[u8],
    exporter: &[u8; EXPORTER_LEN],
    key: &Principal,
) -> Result<Vec<u8>, PeerAuthError> {
    let alpn_len = u8::try_from(alpn.len()).map_err(|_| PeerAuthError::Malformed("alpn"))?;
    let mut out = Vec::with_capacity(16 + IDENTITY_FRAME_DOMAIN.len() + 2 + alpn.len() + 64);
    out.extend_from_slice(&IDENTITY_FRAME_V1.raw());
    out.extend_from_slice(IDENTITY_FRAME_DOMAIN);
    out.push(role as u8);
    out.push(alpn_len);
    out.extend_from_slice(alpn);
    out.extend_from_slice(exporter);
    out.extend_from_slice(&key.raw);
    Ok(out)
}

/// Encode `local`'s frame for `role` on a session with `exporter`.
pub fn encode_frame(
    local: &LocalPrincipal,
    role: Role,
    alpn: &[u8],
    exporter: &[u8; EXPORTER_LEN],
) -> Result<Vec<u8>, PeerAuthError> {
    let message = transcript(role, alpn, exporter, &local.principal())?;
    let signature = local.signer.sign(&message).map_err(|_| PeerAuthError::Signing)?;
    let key = local.key.bytes.as_ref();
    let sig = signature.bytes.as_ref();
    let mut out = Vec::with_capacity(16 + 2 + alpn.len() + 8 + key.len() + sig.len());
    out.extend_from_slice(&IDENTITY_FRAME_V1.raw());
    out.push(role as u8);
    out.push(alpn.len() as u8);
    out.extend_from_slice(alpn);
    out.extend_from_slice(&(key.len() as u32).to_be_bytes());
    out.extend_from_slice(key);
    out.extend_from_slice(&(sig.len() as u32).to_be_bytes());
    out.extend_from_slice(sig);
    Ok(out)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize, what: &'static str) -> Result<&'a [u8], PeerAuthError> {
        if self.0.len() < n {
            return Err(PeerAuthError::Malformed(what));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn len32(&mut self, max: usize, what: &'static str) -> Result<usize, PeerAuthError> {
        let bytes: [u8; 4] = self.take(4, what)?.try_into().unwrap();
        let len = u32::from_be_bytes(bytes) as usize;
        if len > max {
            return Err(PeerAuthError::Malformed(what));
        }
        Ok(len)
    }
}

/// Check a frame received from the side with role `from` on a session with
/// `exporter` and negotiated `alpn`. Returns the verified key blob.
pub fn verify_frame(
    frame: &[u8],
    from: Role,
    alpn: &[u8],
    exporter: &[u8; EXPORTER_LEN],
) -> Result<Blob<SigningPublicKey>, PeerAuthError> {
    let mut r = Reader(frame);
    if r.take(16, "format id")? != IDENTITY_FRAME_V1.raw() {
        return Err(PeerAuthError::UnknownFormat);
    }
    if r.take(1, "role")?[0] != from as u8 {
        return Err(PeerAuthError::WrongRole);
    }
    let alpn_len = r.take(1, "alpn length")?[0] as usize;
    if r.take(alpn_len, "alpn")? != alpn {
        return Err(PeerAuthError::WrongAlpn);
    }
    let key_len = r.len32(MAX_KEY_LEN, "key length")?;
    let key_bytes = r.take(key_len, "key")?;
    let sig_len = r.len32(MAX_SIGNATURE_LEN, "signature length")?;
    let signature = r.take(sig_len, "signature")?;
    if !r.0.is_empty() {
        return Err(PeerAuthError::Malformed("trailing bytes"));
    }
    let blob = Blob::<SigningPublicKey>::new(Bytes::from_source(key_bytes.to_vec()));
    let key = PublicKey::try_from_blob(blob.clone()).map_err(PeerAuthError::Key)?;
    let message = transcript(from, alpn, exporter, &blob.get_handle())?;
    signing::verify(&key, &message, signature).map_err(PeerAuthError::Signature)?;
    Ok(blob)
}

/// This connection's exporter value for identity frames.
pub fn exporter(conn: &iroh::endpoint::Connection) -> Result<[u8; EXPORTER_LEN], PeerAuthError> {
    let mut out = [0u8; EXPORTER_LEN];
    conn.export_keying_material(&mut out, EXPORTER_LABEL, &IDENTITY_FRAME_V1.raw())
        .map_err(|_| PeerAuthError::Exporter)?;
    Ok(out)
}

fn io(e: impl fmt::Display) -> PeerAuthError {
    PeerAuthError::Io(e.to_string())
}

async fn read_frame(recv: &mut iroh::endpoint::RecvStream) -> Result<Vec<u8>, PeerAuthError> {
    let mut frame = Vec::new();
    let mut limited = recv.take(MAX_FRAME_LEN as u64 + 1);
    limited.read_to_end(&mut frame).await.map_err(io)?;
    if frame.len() > MAX_FRAME_LEN {
        return Err(PeerAuthError::Malformed("frame too long"));
    }
    Ok(frame)
}

fn check_expected(
    expected: Option<Principal>,
    authenticated: Principal,
) -> Result<(), PeerAuthError> {
    match expected {
        Some(expected) if expected != authenticated => Err(PeerAuthError::UnexpectedPrincipal {
            expected,
            authenticated,
        }),
        _ => Ok(()),
    }
}

/// Authenticate the remote side of an established connection, as `role`.
///
/// On the framed ALPN the dialer writes its frame first; the listener
/// verifies it before answering, and the dialer verifies the answer. Neither
/// side returns before the remote frame has verified, so no sync data flows
/// on an unauthenticated connection. On the legacy ALPN the principal is the
/// TLS-verified Ed25519 key's. `expected`, when given, is the principal the
/// caller independently requires; any other is refused, including a legacy
/// peer standing in for a post-quantum principal. On refusal the connection is
/// closed with [`CLOSE_UNAUTHENTICATED`].
pub async fn authenticate(
    conn: &iroh::endpoint::Connection,
    local: &LocalPrincipal,
    role: Role,
    alpns: Alpns<'_>,
    expected: Option<Principal>,
) -> Result<Authenticated, PeerAuthError> {
    let result = tokio::time::timeout(
        EXCHANGE_TIMEOUT,
        authenticate_inner(conn, local, role, alpns, expected),
    )
    .await
    .unwrap_or(Err(PeerAuthError::Timeout));
    if let Err(error) = &result {
        conn.close(CLOSE_UNAUTHENTICATED.into(), error.to_string().as_bytes());
    }
    result
}

async fn authenticate_inner(
    conn: &iroh::endpoint::Connection,
    local: &LocalPrincipal,
    role: Role,
    alpns: Alpns<'_>,
    expected: Option<Principal>,
) -> Result<Authenticated, PeerAuthError> {
    let alpn = conn.alpn().to_vec();
    let locator = conn.remote_id();
    if Some(alpn.as_slice()) == alpns.legacy && alpn != alpns.framed {
        let raw = *locator.as_bytes();
        let principal = ed25519_principal(&raw);
        check_expected(expected, principal)?;
        return Ok(Authenticated {
            principal,
            locator,
            alpn,
            evidence: Evidence::LegacyTls { raw },
        });
    }
    if alpn != alpns.framed {
        return Err(PeerAuthError::UnknownAlpn);
    }
    let exporter = exporter(conn)?;
    let mine = encode_frame(local, role, &alpn, &exporter)?;
    let key = match role {
        Role::Dialer => {
            let (mut send, mut recv) = conn.open_bi().await.map_err(io)?;
            send.write_all(&mine).await.map_err(io)?;
            send.finish().map_err(io)?;
            let theirs = read_frame(&mut recv).await?;
            verify_frame(&theirs, role.other(), &alpn, &exporter)?
        }
        Role::Listener => {
            let (mut send, mut recv) = conn.accept_bi().await.map_err(io)?;
            let theirs = read_frame(&mut recv).await?;
            let key = verify_frame(&theirs, role.other(), &alpn, &exporter)?;
            send.write_all(&mine).await.map_err(io)?;
            send.finish().map_err(io)?;
            key
        }
    };
    let principal = key.get_handle();
    check_expected(expected, principal)?;
    Ok(Authenticated {
        principal,
        locator,
        alpn,
        evidence: Evidence::Frame { key },
    })
}

/// Dial `addr`, offering the framed ALPN first and the legacy one second
/// when given, and authenticate the listener. `expected` is the principal the
/// caller requires the listener to be.
pub async fn dial(
    endpoint: &iroh::Endpoint,
    addr: impl Into<iroh_base::EndpointAddr>,
    local: &LocalPrincipal,
    alpns: Alpns<'_>,
    expected: Option<Principal>,
) -> anyhow::Result<(iroh::endpoint::Connection, Authenticated)> {
    let options = iroh::endpoint::ConnectOptions::new()
        .with_additional_alpns(alpns.legacy.map(|a| vec![a.to_vec()]).unwrap_or_default());
    let conn = endpoint
        .connect_with_opts(addr, alpns.framed, options)
        .await
        .map_err(|e| anyhow::anyhow!("connect: {e}"))?
        .await
        .map_err(|e| anyhow::anyhow!("handshake: {e}"))?;
    let authenticated = authenticate(&conn, local, Role::Dialer, alpns, expected).await?;
    Ok((conn, authenticated))
}

#[cfg(test)]
mod tests;
