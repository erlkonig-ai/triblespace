//! The frames of `recon/1`, the one long-lived stream on each connection.
//!
//! A frame is its kind (one byte), a big-endian `u32` payload length and the
//! payload, at most [`MAX_RECON_FRAME_BYTES`]; [`crate::connection`] reads and
//! writes that framing. Every frame about a collection starts with the
//! collection's 32-byte handle, so the frames of every collection share the
//! stream. A reader skips a kind it does not know. A known kind whose payload
//! does not parse is a protocol violation and closes the connection.
//!
//! | kind | frame          | payload                                      | from |
//! |------|----------------|----------------------------------------------|------|
//! | 0x01 | OPEN           | dialler sequence number, `u64`               | M6   |
//! | 0x06 | GRANT_ROOTS    | resource, root, count; repeated              | /33  |
//! | 0x10 | PEER_REQUEST   | collection, flags, credentials               | M7   |
//! | 0x11 | PEER_ACCEPT    | collection, flags                            | M7   |
//! | 0x12 | PEER_REFUSE    | collection                                   | M7   |
//! | 0x13 | PEER_FLAGS     | collection, flags                            | M7   |
//! | 0x14 | CREDENTIAL     | collection, credentials                      | M7   |
//! | 0x15 | UNPEER         | collection                                   | M7   |
//!
//! Flags are one byte: bit 0 is the send flag, bit 1 the full flag, bit 3 the
//! receive flag, and in a PEER_REQUEST bit 2 marks an invitation. Other bits
//! are ignored. `/38` has no peer without the receive bit, so a clear bit
//! means the side does not receive, never that it predates the bit. The
//! stream carries peerings and credentials only: a collection's trees travel
//! on `walk/1` streams ([`crate::walk_stream`]), and the kinds 0x20 and
//! 0x30 to 0x32 that once carried announcements and pull walks are skipped
//! like any other unknown kind.
//!
//! GRANT_ROOTS lists, for each resource R the receiver takes part in, the
//! root and count of the sender's grants over R ([`crate::grants`]): R's
//! handle, the Merkle root (zeros for the empty set) and the big-endian
//! `u64` count, [`GRANT_ROOT_BYTES`] per entry and at most
//! [`MAX_GRANT_ROOTS_PER_FRAME`] per frame. An entry with no root and a
//! nonzero count, a root with a zero count, or a payload that is not whole
//! entries is malformed. The kinds 0x02 to 0x05 of the retired digest
//! exchange are skipped like any other unknown kind.
//!
//! Credentials are a big-endian `u16`
//! count followed by that many keyed (v6) proofs, each a big-endian `u16`
//! length and the proof's bytes, ending exactly at the end of the payload.
//! A proof whose bytes do not decode as a keyed proof is skipped, as
//! anything a reader cannot model is, v5 proofs included; a list that
//! overruns the payload is malformed.
//! Credentials that do not fit one PEER_REQUEST go first, in CREDENTIAL
//! frames ([`request_frames`]).

use triblespace_core::capability::keyed::KeyedCapabilityProof;
use triblespace_core::collection::CollectionHandle;

use crate::patch_repair::PatchSummary;

/// Largest `recon/1` frame payload.
pub const MAX_RECON_FRAME_BYTES: u32 = 64 * 1024;

/// The dialler's first frame: its sequence number as a big-endian `u64`.
pub const FRAME_OPEN: u8 = 0x01;
/// The sender's grant roots for the resources the receiver takes part in.
pub const FRAME_GRANT_ROOTS: u8 = 0x06;
/// Bytes of one GRANT_ROOTS entry: resource, root and count.
pub const GRANT_ROOT_BYTES: usize = 32 + 32 + 8;
/// GRANT_ROOTS entries one frame carries.
pub const MAX_GRANT_ROOTS_PER_FRAME: usize = MAX_RECON_FRAME_BYTES as usize / GRANT_ROOT_BYTES;
/// Ask to peer for a collection, or invite a key whose request was refused.
pub const FRAME_PEER_REQUEST: u8 = 0x10;
/// Accept a peering request, with the acceptor's flags.
pub const FRAME_PEER_ACCEPT: u8 = 0x11;
/// Refuse a peering request. `recon/1` stays open.
pub const FRAME_PEER_REFUSE: u8 = 0x12;
/// A side's flags on an existing peering changed.
pub const FRAME_PEER_FLAGS: u8 = 0x13;
/// More of the sender's credentials for a collection.
pub const FRAME_CREDENTIAL: u8 = 0x14;
/// End the peering for a collection.
pub const FRAME_UNPEER: u8 = 0x15;

const FLAG_SEND: u8 = 0x01;
const FLAG_FULL: u8 = 0x02;
const FLAG_INVITATION: u8 = 0x04;
const FLAG_RECEIVE: u8 = 0x08;

/// Collection handle, flags byte and credential count.
const REQUEST_HEADER_BYTES: usize = 32 + 1 + 2;

/// One side's flags on a peering.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Flags {
    /// The side admits its peer: the collection flows from it to the peer.
    pub send: bool,
    /// The side replicates the collection in full.
    pub full: bool,
    /// The side accepts the collection from its peer: its selector chose
    /// that peer as a source of it (asked, invited, or upgraded the peer's
    /// peering), or the peer may WRITE it there. It is the receiver's
    /// statement about its own acceptance, which only the receiver can
    /// evaluate, and it grants nothing: a side sends only where its own send
    /// flag (its peer's READ) and its peer's receive flag are both set. The
    /// receiver enforces its acceptance on its own data path as well; the
    /// flag only tells the sender not to try.
    pub receive: bool,
}

/// One decoded `recon/1` frame after the opening one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Frame {
    /// The asker's flags and its credentials for the collection: its keyed
    /// proofs naming itself, each cut where it names the asker. An invitation comes from a side that
    /// refused the receiver's request and now admits it.
    PeerRequest {
        collection: CollectionHandle,
        flags: Flags,
        invitation: bool,
        credentials: Vec<KeyedCapabilityProof>,
    },
    PeerAccept {
        collection: CollectionHandle,
        flags: Flags,
    },
    PeerRefuse {
        collection: CollectionHandle,
    },
    PeerFlags {
        collection: CollectionHandle,
        flags: Flags,
    },
    Credential {
        collection: CollectionHandle,
        credentials: Vec<KeyedCapabilityProof>,
    },
    Unpeer {
        collection: CollectionHandle,
    },
    /// The root and count of the sender's grants over each resource listed.
    GrantRoots(Vec<(CollectionHandle, PatchSummary)>),
}

/// A frame of a known kind whose payload does not parse.
#[derive(Debug, Eq, PartialEq)]
pub struct Malformed(pub &'static str);

impl Frame {
    /// The collection the frame is about, if it is about one.
    pub fn collection(&self) -> Option<CollectionHandle> {
        match self {
            Self::PeerRequest { collection, .. }
            | Self::PeerAccept { collection, .. }
            | Self::PeerRefuse { collection }
            | Self::PeerFlags { collection, .. }
            | Self::Credential { collection, .. }
            | Self::Unpeer { collection } => Some(*collection),
            Self::GrantRoots(_) => None,
        }
    }

    /// The frame's kind and payload.
    pub fn encode(&self) -> (u8, Vec<u8>) {
        let mut payload = self
            .collection()
            .map_or_else(Vec::new, |collection| collection.raw.to_vec());
        let kind = match self {
            Self::PeerRequest {
                flags,
                invitation,
                credentials,
                ..
            } => {
                let invitation = if *invitation { FLAG_INVITATION } else { 0 };
                payload.push(flag_byte(*flags) | invitation);
                push_credentials(&mut payload, credentials);
                FRAME_PEER_REQUEST
            }
            Self::PeerAccept { flags, .. } => {
                payload.push(flag_byte(*flags));
                FRAME_PEER_ACCEPT
            }
            Self::PeerRefuse { .. } => FRAME_PEER_REFUSE,
            Self::PeerFlags { flags, .. } => {
                payload.push(flag_byte(*flags));
                FRAME_PEER_FLAGS
            }
            Self::Credential { credentials, .. } => {
                push_credentials(&mut payload, credentials);
                FRAME_CREDENTIAL
            }
            Self::Unpeer { .. } => FRAME_UNPEER,
            Self::GrantRoots(roots) => {
                for (resource, summary) in roots {
                    payload.extend_from_slice(&resource.raw);
                    payload.extend_from_slice(&summary.root().unwrap_or_default());
                    payload.extend_from_slice(&summary.leaf_count().to_be_bytes());
                }
                FRAME_GRANT_ROOTS
            }
        };
        (kind, payload)
    }

    /// Decode one frame. `None` is a kind this reader does not know.
    pub fn decode(kind: u8, payload: &[u8]) -> Result<Option<Self>, Malformed> {
        let fixed = |length: usize| {
            if payload.len() == length {
                Ok(CollectionHandle::new(payload[..32].try_into().unwrap()))
            } else {
                Err(Malformed("recon/1 frame has the wrong length"))
            }
        };
        Ok(Some(match kind {
            FRAME_PEER_REQUEST => {
                let (collection, rest) = collection(payload)?;
                let (&flags, rest) = rest
                    .split_first()
                    .ok_or(Malformed("peer request without flags"))?;
                Self::PeerRequest {
                    collection,
                    flags: flags_of(flags),
                    invitation: flags & FLAG_INVITATION != 0,
                    credentials: credentials(rest)?,
                }
            }
            FRAME_PEER_ACCEPT => Self::PeerAccept {
                collection: fixed(33)?,
                flags: flags_of(payload[32]),
            },
            FRAME_PEER_REFUSE => Self::PeerRefuse {
                collection: fixed(32)?,
            },
            FRAME_PEER_FLAGS => Self::PeerFlags {
                collection: fixed(33)?,
                flags: flags_of(payload[32]),
            },
            FRAME_CREDENTIAL => {
                let (collection, rest) = collection(payload)?;
                Self::Credential {
                    collection,
                    credentials: credentials(rest)?,
                }
            }
            FRAME_UNPEER => Self::Unpeer {
                collection: fixed(32)?,
            },
            FRAME_GRANT_ROOTS => Self::GrantRoots(grant_roots(payload)?),
            _ => return Ok(None),
        }))
    }
}

/// A peering request carrying `credentials`. Those that do not fit the
/// request go first, in CREDENTIAL frames, so the receiver holds them all
/// when it decides.
pub fn request_frames(
    collection: CollectionHandle,
    flags: Flags,
    invitation: bool,
    credentials: &[KeyedCapabilityProof],
) -> Vec<Frame> {
    let mut chunks = chunks(credentials);
    let last = chunks.pop().unwrap_or_default();
    let mut frames = chunks
        .into_iter()
        .map(|credentials| Frame::Credential {
            collection,
            credentials,
        })
        .collect::<Vec<_>>();
    frames.push(Frame::PeerRequest {
        collection,
        flags,
        invitation,
        credentials: last,
    });
    frames
}

/// `credentials` in as few CREDENTIAL frames as hold them.
pub fn credential_frames(
    collection: CollectionHandle,
    credentials: &[KeyedCapabilityProof],
) -> Vec<Frame> {
    chunks(credentials)
        .into_iter()
        .map(|credentials| Frame::Credential {
            collection,
            credentials,
        })
        .collect()
}

/// `roots` in as few GRANT_ROOTS frames as hold them; none for none.
pub fn grant_roots_frames(roots: &[(CollectionHandle, PatchSummary)]) -> Vec<Frame> {
    roots
        .chunks(MAX_GRANT_ROOTS_PER_FRAME)
        .map(|chunk| Frame::GrantRoots(chunk.to_vec()))
        .collect()
}

/// Split credentials into lists that each fit one frame beside the largest
/// header, a PEER_REQUEST's. At least one list, possibly empty.
fn chunks(credentials: &[KeyedCapabilityProof]) -> Vec<Vec<KeyedCapabilityProof>> {
    let budget = MAX_RECON_FRAME_BYTES as usize - REQUEST_HEADER_BYTES;
    let mut chunks = vec![Vec::new()];
    let mut used = 0;
    for proof in credentials {
        let cost = 2 + proof.as_bytes().len();
        let full = used + cost > budget || chunks.last().unwrap().len() == usize::from(u16::MAX);
        if full {
            chunks.push(Vec::new());
            used = 0;
        }
        chunks.last_mut().unwrap().push(proof.clone());
        used += cost;
    }
    chunks
}

fn flag_byte(flags: Flags) -> u8 {
    (if flags.send { FLAG_SEND } else { 0 })
        | (if flags.full { FLAG_FULL } else { 0 })
        | (if flags.receive { FLAG_RECEIVE } else { 0 })
}

fn flags_of(byte: u8) -> Flags {
    Flags {
        send: byte & FLAG_SEND != 0,
        full: byte & FLAG_FULL != 0,
        receive: byte & FLAG_RECEIVE != 0,
    }
}

fn collection(payload: &[u8]) -> Result<(CollectionHandle, &[u8]), Malformed> {
    if payload.len() < 32 {
        return Err(Malformed("recon/1 frame shorter than its collection"));
    }
    let (handle, rest) = payload.split_at(32);
    Ok((CollectionHandle::new(handle.try_into().unwrap()), rest))
}

fn grant_roots(payload: &[u8]) -> Result<Vec<(CollectionHandle, PatchSummary)>, Malformed> {
    if payload.len() % GRANT_ROOT_BYTES != 0 {
        return Err(Malformed("grant roots are not whole entries"));
    }
    payload
        .chunks_exact(GRANT_ROOT_BYTES)
        .map(|entry| {
            let resource = CollectionHandle::new(entry[..32].try_into().unwrap());
            let root: [u8; 32] = entry[32..64].try_into().unwrap();
            let count = u64::from_be_bytes(entry[64..].try_into().unwrap());
            let root = (root != [0; 32]).then_some(root);
            PatchSummary::new(root, count)
                .map(|summary| (resource, summary))
                .map_err(|_| Malformed("grant root and count disagree"))
        })
        .collect()
}

fn push_credentials(payload: &mut Vec<u8>, credentials: &[KeyedCapabilityProof]) {
    let count = u16::try_from(credentials.len()).expect("credentials are chunked per frame");
    payload.extend_from_slice(&count.to_be_bytes());
    for proof in credentials {
        let bytes = proof.as_bytes();
        let length = u16::try_from(bytes.len()).expect("a proof is shorter than 64 KiB");
        payload.extend_from_slice(&length.to_be_bytes());
        payload.extend_from_slice(bytes);
    }
}

fn credentials(mut rest: &[u8]) -> Result<Vec<KeyedCapabilityProof>, Malformed> {
    let mut take = |length: usize| {
        if rest.len() < length {
            return Err(Malformed("credentials overrun their frame"));
        }
        let (taken, remaining) = rest.split_at(length);
        rest = remaining;
        Ok(taken)
    };
    let count = u16::from_be_bytes(take(2)?.try_into().unwrap());
    let mut proofs = Vec::new();
    for _ in 0..count {
        let length = u16::from_be_bytes(take(2)?.try_into().unwrap());
        if let Ok(proof) = KeyedCapabilityProof::from_bytes(take(usize::from(length))?) {
            proofs.push(proof);
        }
    }
    if !rest.is_empty() {
        return Err(Malformed("trailing bytes after credentials"));
    }
    Ok(proofs)
}

#[cfg(test)]
mod tests {
    use super::*;

    use ed25519_dalek::SigningKey;
    use triblespace_core::capability::keyed::KEYED_CAPABILITY_PROOF_MAGIC;
    use triblespace_core::capability::{CapabilityProof, CapabilityResource};
    use triblespace_core::collection::read_capability;

    fn handle(byte: u8) -> CollectionHandle {
        CollectionHandle::new([byte; 32])
    }

    /// A keyed proof as the wire carries it: well formed, never signed.
    /// Framing decodes structure only.
    fn proof(byte: u8) -> KeyedCapabilityProof {
        let mut bytes = KEYED_CAPABILITY_PROOF_MAGIC.to_vec();
        bytes.extend_from_slice(&handle(1).raw);
        bytes.extend_from_slice(&[byte; 32]);
        bytes.extend_from_slice(&[byte.wrapping_add(1); 96]);
        bytes[96] = 0xFF;
        KeyedCapabilityProof::from_bytes(&bytes).unwrap()
    }

    /// A retired v5 proof, which no `/38` reader decodes as a credential.
    fn v5_proof(byte: u8) -> CapabilityProof {
        CapabilityProof::new(
            CapabilityResource::from(handle(1)),
            &SigningKey::from_bytes(&[byte; 32]),
            read_capability(),
            SigningKey::from_bytes(&[byte.wrapping_add(1); 32]).verifying_key(),
        )
    }

    fn roundtrip(frame: Frame) {
        let (kind, payload) = frame.encode();
        assert_eq!(Frame::decode(kind, &payload), Ok(Some(frame)));
    }

    /// The receive flag is bit 3 of the flags byte, beside send and full, and
    /// apart from a request's invitation bit.
    #[test]
    fn the_receive_flag_is_bit_three() {
        let receive_only = Flags {
            send: false,
            full: false,
            receive: true,
        };
        let (_, payload) = Frame::PeerAccept {
            collection: handle(1),
            flags: receive_only,
        }
        .encode();
        assert_eq!(payload[32], 0x08);
        let (_, payload) = Frame::PeerRequest {
            collection: handle(1),
            flags: receive_only,
            invitation: true,
            credentials: Vec::new(),
        }
        .encode();
        assert_eq!(payload[32], 0x0C);
        let decoded = Frame::decode(FRAME_PEER_FLAGS, &[[1; 32].as_slice(), &[0x09]].concat());
        assert_eq!(
            decoded,
            Ok(Some(Frame::PeerFlags {
                collection: handle(1),
                flags: Flags {
                    send: true,
                    full: false,
                    receive: true,
                },
            }))
        );
    }

    #[test]
    fn every_frame_round_trips() {
        let flags = Flags {
            send: true,
            full: false,
            receive: true,
        };
        roundtrip(Frame::PeerRequest {
            collection: handle(1),
            flags,
            invitation: true,
            credentials: vec![proof(2), proof(3)],
        });
        roundtrip(Frame::PeerRequest {
            collection: handle(1),
            flags: Flags::default(),
            invitation: false,
            credentials: Vec::new(),
        });
        roundtrip(Frame::PeerAccept {
            collection: handle(2),
            flags: Flags {
                send: false,
                full: true,
                receive: false,
            },
        });
        roundtrip(Frame::PeerRefuse {
            collection: handle(3),
        });
        roundtrip(Frame::PeerFlags {
            collection: handle(4),
            flags,
        });
        roundtrip(Frame::Credential {
            collection: handle(5),
            credentials: vec![proof(6)],
        });
        roundtrip(Frame::Unpeer {
            collection: handle(6),
        });
    }

    /// A nonempty summary: its root is never all zeros, which stands for
    /// the empty set.
    fn summary(byte: u8) -> PatchSummary {
        let mut root = [byte; 32];
        root[0] = 1;
        PatchSummary::new(Some(root), u64::from(byte) + 1).unwrap()
    }

    #[test]
    fn grant_roots_round_trip_and_split_at_the_frame_bound() {
        assert_eq!(MAX_GRANT_ROOTS_PER_FRAME, 910);
        roundtrip(Frame::GrantRoots(vec![
            (handle(1), summary(1)),
            (handle(2), PatchSummary::new(None, 0).unwrap()),
        ]));
        let entries = (0..=MAX_GRANT_ROOTS_PER_FRAME)
            .map(|index| {
                let mut raw = [0; 32];
                raw[..8].copy_from_slice(&(index as u64).to_be_bytes());
                (CollectionHandle::new(raw), summary(index as u8))
            })
            .collect::<Vec<_>>();
        let frames = grant_roots_frames(&entries);
        assert_eq!(frames.len(), 2);
        let mut carried = Vec::new();
        for (frame, expected) in frames.iter().zip([MAX_GRANT_ROOTS_PER_FRAME, 1]) {
            let (kind, payload) = frame.encode();
            assert_eq!(kind, FRAME_GRANT_ROOTS);
            assert!(payload.len() <= MAX_RECON_FRAME_BYTES as usize);
            assert_eq!(payload.len(), expected * GRANT_ROOT_BYTES);
            let Ok(Some(Frame::GrantRoots(roots))) = Frame::decode(kind, &payload) else {
                panic!("a GRANT_ROOTS frame");
            };
            assert_eq!(frame.collection(), None);
            carried.extend(roots);
        }
        assert_eq!(carried, entries);
        assert!(grant_roots_frames(&[]).is_empty());
    }

    #[test]
    fn retired_digest_kinds_are_skipped_and_grant_roots_decode() {
        for kind in [0x02, 0x03, 0x04, 0x05] {
            assert_eq!(Frame::decode(kind, &[1; 41]), Ok(None), "{kind:#x}");
        }
        // Positive control: the next frame of the same stream decodes.
        let frame = Frame::GrantRoots(vec![(handle(3), summary(3))]);
        let (kind, payload) = frame.encode();
        assert_eq!(Frame::decode(kind, &payload), Ok(Some(frame)));
    }

    #[test]
    fn a_grant_root_with_a_count_but_no_root_is_malformed() {
        let entry = |root: [u8; 32], count: u64| {
            let mut payload = handle(4).raw.to_vec();
            payload.extend_from_slice(&root);
            payload.extend_from_slice(&count.to_be_bytes());
            payload
        };
        assert!(Frame::decode(FRAME_GRANT_ROOTS, &entry([0; 32], 3)).is_err());
        assert!(Frame::decode(FRAME_GRANT_ROOTS, &entry([7; 32], 0)).is_err());
        assert!(Frame::decode(FRAME_GRANT_ROOTS, &entry([7; 32], 3)[..71]).is_err());
        assert_eq!(
            Frame::decode(FRAME_GRANT_ROOTS, &entry([0; 32], 0)),
            Ok(Some(Frame::GrantRoots(vec![(
                handle(4),
                PatchSummary::new(None, 0).unwrap()
            )]))),
            "an empty root with no count is a listed empty set"
        );
    }

    #[test]
    fn credentials_beyond_one_request_go_first_in_credential_frames() {
        let one = proof(2);
        let per_frame =
            (MAX_RECON_FRAME_BYTES as usize - REQUEST_HEADER_BYTES) / (2 + one.as_bytes().len());
        let credentials = (0..per_frame * 2 + 1)
            .map(|index| proof(index as u8))
            .collect::<Vec<_>>();
        let frames = request_frames(handle(1), Flags::default(), false, &credentials);
        assert_eq!(frames.len(), 3);
        let mut carried = Vec::new();
        for (index, frame) in frames.iter().enumerate() {
            let (kind, payload) = frame.encode();
            assert!(payload.len() <= MAX_RECON_FRAME_BYTES as usize);
            let expected = if index == 2 {
                FRAME_PEER_REQUEST
            } else {
                FRAME_CREDENTIAL
            };
            assert_eq!(kind, expected);
            match Frame::decode(kind, &payload).unwrap().unwrap() {
                Frame::Credential { credentials, .. } | Frame::PeerRequest { credentials, .. } => {
                    carried.extend(credentials)
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(carried, credentials);
        assert_eq!(credential_frames(handle(1), &[]).len(), 1);
    }

    #[test]
    fn malformed_payloads_are_violations_and_unknown_kinds_are_skipped() {
        let (_, request) = Frame::PeerRequest {
            collection: handle(1),
            flags: Flags::default(),
            invitation: false,
            credentials: vec![proof(2)],
        }
        .encode();
        for (kind, payload) in [
            (FRAME_PEER_REQUEST, &request[..31]),
            (FRAME_PEER_REQUEST, &request[..32]),
            (FRAME_PEER_REQUEST, &request[..34]),
            (FRAME_PEER_REQUEST, &request[..request.len() - 1]),
            (FRAME_PEER_ACCEPT, &request[..32]),
            (FRAME_PEER_REFUSE, &request[..33]),
            (FRAME_PEER_FLAGS, &request[..34]),
            (FRAME_UNPEER, &request[..31]),
        ] {
            assert!(
                Frame::decode(kind, payload).is_err(),
                "{kind:#x} {}",
                payload.len()
            );
        }
        let trailing = [&request[..], &[0]].concat();
        assert!(Frame::decode(FRAME_PEER_REQUEST, &trailing).is_err());
        // The kinds announcements and pull walks had are unknown now.
        for kind in [0x20, 0x30, 0x31, 0x32, 0x7F] {
            assert_eq!(Frame::decode(kind, b"anything"), Ok(None));
        }

        // A proof this reader cannot decode is skipped, not a violation.
        let mut undecodable = handle(1).raw.to_vec();
        undecodable.push(0);
        undecodable.extend_from_slice(&1_u16.to_be_bytes());
        undecodable.extend_from_slice(&3_u16.to_be_bytes());
        undecodable.extend_from_slice(&[1, 2, 3]);
        assert_eq!(
            Frame::decode(FRAME_PEER_REQUEST, &undecodable),
            Ok(Some(Frame::PeerRequest {
                collection: handle(1),
                flags: Flags::default(),
                invitation: false,
                credentials: Vec::new(),
            }))
        );
        // Nor is a retired v5 proof: its grammar is not a keyed one.
        let v5 = v5_proof(4);
        let mut retired = handle(1).raw.to_vec();
        retired.push(0);
        retired.extend_from_slice(&2_u16.to_be_bytes());
        for bytes in [v5.as_bytes(), proof(5).as_bytes()] {
            retired.extend_from_slice(&u16::try_from(bytes.len()).unwrap().to_be_bytes());
            retired.extend_from_slice(bytes);
        }
        assert_eq!(
            Frame::decode(FRAME_PEER_REQUEST, &retired),
            Ok(Some(Frame::PeerRequest {
                collection: handle(1),
                flags: Flags::default(),
                invitation: false,
                credentials: vec![proof(5)],
            }))
        );
    }
}
