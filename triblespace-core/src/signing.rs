//! Signature schemes for records that name their signer by key handle.
//!
//! A signer's public key is stored once, as a [`SigningPublicKey`] blob: a
//! 16-byte scheme id followed by the scheme's canonical public-key bytes.
//! Records refer to it by its 32-byte BLAKE3 handle. The scheme id lives only
//! here, on the key; a [`SigningSignature`] blob is the scheme's raw signature
//! bytes with no tag, checked against the scheme of the key it is verified
//! under.
//!
//! A scheme id names one exact parameter set. A different parameter set, or a
//! later revision of a standard that changes any byte, gets a new id; an id is
//! never re-pointed.
//!
//! [`verify`] is the seam: it dispatches on the key's scheme id. An id this
//! build does not implement is [`SignatureCheckError::UnsupportedScheme`],
//! which is "cannot say", never "invalid".

use std::error::Error;
use std::fmt;

use anybytes::Bytes;
use aws_lc_rs::signature::{
    KeyPair as _, PqdsaKeyPair, VerificationAlgorithm as _, ML_DSA_44, ML_DSA_44_SIGNING,
};
use ed25519::signature::Signer as _;
use ed25519_dalek::{SigningKey, VerifyingKey};

use crate::blob::{Blob, BlobEncoding, TryFromBlob};
use crate::id::{ExclusiveId, Id, RawId};
use crate::id_hex;
use crate::macros::entity;
use crate::metadata;
use crate::metadata::MetaDescribe;
use crate::trible::Fragment;

/// Scheme id of Ed25519 (RFC 8032), strictly verified, over a canonical
/// non-weak 32-byte public key and a 64-byte `R || S` signature.
///
/// Minted with `trible genid` on 2026-12-04.
pub const SCHEME_ED25519: Id = id_hex!("256722573DE22BDD66058A08559F39FD");

/// Scheme id of ML-DSA-44 as specified by FIPS 204 (August 2024): the pure
/// (not pre-hash) signing interface with an empty context string, a
/// 1312-byte public key and a 2420-byte signature.
///
/// Minted with `trible genid` on 2026-12-04.
pub const SCHEME_ML_DSA_44: Id = id_hex!("4F17CEBE3E215C5FF276FBA80CD2EAC2");

/// Scheme id reserved for MAYO_two with the NIST round-3 parameters
/// (2928-byte public key, 239-byte signature). No verifier is implemented: a
/// key under this id verifies as [`SignatureCheckError::UnsupportedScheme`].
///
/// Minted with `trible genid` on 2026-12-04.
pub const SCHEME_MAYO_TWO_ROUND3: Id = id_hex!("34D204C05CEB16C48F0F45D30A25BA3B");

/// Width of the scheme id that opens a [`SigningPublicKey`] blob.
pub const SCHEME_ID_LEN: usize = 16;

/// Blob encoding of a signer's public key: a 16-byte scheme id, then the
/// scheme's canonical public-key bytes, with nothing after them.
pub struct SigningPublicKey;

impl BlobEncoding for SigningPublicKey {}

impl MetaDescribe for SigningPublicKey {
    fn describe() -> Fragment {
        let id: Id = id_hex!("A3EE06E2AEABC63D91D69867F8AB8884");
        entity! {
            ExclusiveId::force_ref(&id) @
                metadata::name: "signing_public_key",
                metadata::description: "A signer's public key: a 16-byte signature-scheme id, then that scheme's canonical public-key bytes and nothing else. The scheme id names one exact parameter set; the key's length is fixed by it. Records name a signer by this blob's handle.",
                metadata::tag: metadata::KIND_BLOB_ENCODING,
        }
    }
}

/// Blob encoding of one signature: the scheme's raw canonical signature bytes,
/// untagged. The scheme is the one named by the public key it is checked
/// under.
pub struct SigningSignature;

impl BlobEncoding for SigningSignature {}

impl MetaDescribe for SigningSignature {
    fn describe() -> Fragment {
        let id: Id = id_hex!("8EB937ECD764637A4C26DAA66E56C021");
        entity! {
            ExclusiveId::force_ref(&id) @
                metadata::name: "signing_signature",
                metadata::description: "One signature: raw canonical signature bytes with no scheme tag. Its scheme is the one named by the signing_public_key blob it is verified under, and its length must be that scheme's signature length.",
                metadata::tag: metadata::KIND_BLOB_ENCODING,
        }
    }
}

/// A parsed [`SigningPublicKey`] blob. Parsing checks only that the scheme id
/// is present; whether the key bytes are a valid key is the scheme's verdict.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicKey {
    scheme: RawId,
    key: Bytes,
}

impl PublicKey {
    /// Scheme id named by the key blob.
    pub fn scheme(&self) -> RawId {
        self.scheme
    }

    /// The scheme's public-key bytes, after the scheme id.
    pub fn key_bytes(&self) -> &[u8] {
        self.key.as_ref()
    }

    /// Validate a principal even when it is a grant recipient and has not
    /// signed an edge yet. Every packed ML-DSA-44 public key of the prescribed
    /// length encodes a rho seed and ten-bit coefficients (FIPS 204 pkDecode).
    pub fn validate(&self) -> Result<(), SignatureCheckError> {
        if self.scheme == SCHEME_ED25519.raw() {
            ed25519_key(self.key_bytes()).map(drop)
        } else if self.scheme == SCHEME_ML_DSA_44.raw() {
            if self.key.len() == ML_DSA_44_SIGNING.public_key_len() {
                Ok(())
            } else {
                Err(SignatureCheckError::InvalidPublicKey)
            }
        } else {
            Err(SignatureCheckError::UnsupportedScheme(self.scheme))
        }
    }
}

/// A [`SigningPublicKey`] blob too short to hold a scheme id.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MalformedPublicKey {
    /// Length of the offending blob.
    pub len: usize,
}

impl fmt::Display for MalformedPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "public-key blob is {} bytes, shorter than its {SCHEME_ID_LEN}-byte scheme id",
            self.len
        )
    }
}

impl Error for MalformedPublicKey {}

impl TryFromBlob<SigningPublicKey> for PublicKey {
    type Error = MalformedPublicKey;

    fn try_from_blob(blob: Blob<SigningPublicKey>) -> Result<Self, Self::Error> {
        let len = blob.bytes.len();
        let scheme: RawId = blob
            .bytes
            .get(..SCHEME_ID_LEN)
            .and_then(|prefix| prefix.try_into().ok())
            .ok_or(MalformedPublicKey { len })?;
        Ok(Self {
            scheme,
            key: blob.bytes.slice(SCHEME_ID_LEN..),
        })
    }
}

impl TryFromBlob<SigningSignature> for Bytes {
    type Error = std::convert::Infallible;

    fn try_from_blob(blob: Blob<SigningSignature>) -> Result<Self, Self::Error> {
        Ok(blob.bytes)
    }
}

/// Why a signature did not verify.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureCheckError {
    /// The key names a scheme this build does not implement. This is not a
    /// verdict on the signature.
    UnsupportedScheme(RawId),
    /// The key bytes are not a valid public key of the named scheme.
    InvalidPublicKey,
    /// The signature is not a valid signature of the message under the key,
    /// including when its length is wrong for the scheme.
    InvalidSignature,
}

impl fmt::Display for SignatureCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedScheme(scheme) => {
                write!(
                    f,
                    "signature scheme {} is not supported",
                    hex::encode_upper(scheme)
                )
            }
            Self::InvalidPublicKey => write!(f, "public key is invalid for its scheme"),
            Self::InvalidSignature => write!(f, "signature is invalid"),
        }
    }
}

impl Error for SignatureCheckError {}

/// Verify `signature` over `message` under `key`, dispatching on the key's
/// scheme id.
pub fn verify(
    key: &PublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), SignatureCheckError> {
    if key.scheme == SCHEME_ED25519.raw() {
        verify_ed25519(key.key_bytes(), message, signature)
    } else if key.scheme == SCHEME_ML_DSA_44.raw() {
        verify_ml_dsa_44(key.key_bytes(), message, signature)
    } else {
        Err(SignatureCheckError::UnsupportedScheme(key.scheme))
    }
}

fn ed25519_key(key: &[u8]) -> Result<VerifyingKey, SignatureCheckError> {
    let key: [u8; 32] = key
        .try_into()
        .map_err(|_| SignatureCheckError::InvalidPublicKey)?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_| SignatureCheckError::InvalidPublicKey)?;
    if !crate::capability::is_valid_capability_principal(&key) {
        return Err(SignatureCheckError::InvalidPublicKey);
    }
    Ok(key)
}

fn verify_ed25519(key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), SignatureCheckError> {
    let key = ed25519_key(key)?;
    let signature = ed25519::Signature::from_slice(signature)
        .map_err(|_| SignatureCheckError::InvalidSignature)?;
    key.verify_strict(message, &signature)
        .map_err(|_| SignatureCheckError::InvalidSignature)
}

/// ML-DSA-44, pure interface, empty context: aws-lc-rs 1.19 signs and
/// verifies `M' = 0x00 || 0x00 || message` and exposes no context string.
fn verify_ml_dsa_44(
    key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SignatureCheckError> {
    if key.len() != ML_DSA_44_SIGNING.public_key_len() {
        return Err(SignatureCheckError::InvalidPublicKey);
    }
    if signature.len() != ML_DSA_44_SIGNING.signature_len() {
        return Err(SignatureCheckError::InvalidSignature);
    }
    ML_DSA_44
        .verify_sig(key, message, signature)
        .map_err(|_| SignatureCheckError::InvalidSignature)
}

/// A signing key of one supported scheme.
pub enum Signer {
    /// Ed25519.
    Ed25519(SigningKey),
    /// ML-DSA-44 (FIPS 204), hedged signing.
    MlDsa44(PqdsaKeyPair),
}

/// The underlying signer refused to produce a signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SigningFailed;

impl fmt::Display for SigningFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "signing failed")
    }
}

impl Error for SigningFailed {}

impl Signer {
    /// Derive an ML-DSA-44 key pair from its 32-byte FIPS 204 seed `ξ`.
    pub fn ml_dsa_44_from_seed(seed: &[u8; 32]) -> Result<Self, SigningFailed> {
        PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, seed)
            .map(Self::MlDsa44)
            .map_err(|_| SigningFailed)
    }

    /// Scheme id this signer signs under.
    pub fn scheme(&self) -> Id {
        match self {
            Self::Ed25519(_) => SCHEME_ED25519,
            Self::MlDsa44(_) => SCHEME_ML_DSA_44,
        }
    }

    /// The canonical [`SigningPublicKey`] blob of this signer.
    pub fn public_key(&self) -> Blob<SigningPublicKey> {
        let mut bytes = self.scheme().raw().to_vec();
        match self {
            Self::Ed25519(key) => bytes.extend_from_slice(key.verifying_key().as_bytes()),
            Self::MlDsa44(pair) => bytes.extend_from_slice(pair.public_key().as_ref()),
        }
        Blob::new(Bytes::from_source(bytes))
    }

    /// Sign `message`. Ed25519 is deterministic; ML-DSA-44 is hedged, so two
    /// signatures over the same message differ.
    pub fn sign(&self, message: &[u8]) -> Result<Blob<SigningSignature>, SigningFailed> {
        let bytes = match self {
            Self::Ed25519(key) => key.sign(message).to_bytes().to_vec(),
            Self::MlDsa44(pair) => {
                let mut signature = vec![0; pair.algorithm().signature_len()];
                let len = pair
                    .sign(message, &mut signature)
                    .map_err(|_| SigningFailed)?;
                signature.truncate(len);
                signature
            }
        };
        Ok(Blob::new(Bytes::from_source(bytes)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use aws_lc_rs::encoding::AsRawBytes as _;

    const ACVP: &str = include_str!("signing/ml_dsa_44_acvp.txt");

    fn unhex(field: &str) -> Vec<u8> {
        if field == "-" {
            Vec::new()
        } else {
            hex::decode(field).expect("fixture hex")
        }
    }

    fn key_blob(scheme: Id, key: &[u8]) -> Blob<SigningPublicKey> {
        let mut bytes = scheme.raw().to_vec();
        bytes.extend_from_slice(key);
        Blob::new(Bytes::from_source(bytes))
    }

    fn parse(blob: Blob<SigningPublicKey>) -> PublicKey {
        PublicKey::try_from_blob(blob).unwrap()
    }

    #[test]
    fn acvp_ml_dsa_44_keygen_through_key_blob() {
        let mut cases = 0;
        for line in ACVP.lines().filter(|line| line.starts_with("keygen ")) {
            let fields: Vec<&str> = line.split(' ').collect();
            let seed: [u8; 32] = unhex(fields[2]).try_into().unwrap();
            let signer = Signer::ml_dsa_44_from_seed(&seed).unwrap();
            let Signer::MlDsa44(pair) = &signer else {
                unreachable!()
            };
            assert_eq!(
                pair.private_key().as_raw_bytes().unwrap().as_ref(),
                unhex(fields[4]),
                "sk tcId {}",
                fields[1]
            );
            assert_eq!(
                signer.public_key().bytes.as_ref(),
                key_blob(SCHEME_ML_DSA_44, &unhex(fields[3])).bytes.as_ref(),
                "pk tcId {}",
                fields[1]
            );
            cases += 1;
        }
        assert_eq!(cases, 25);
    }

    #[test]
    fn acvp_ml_dsa_44_verify_through_seam() {
        let mut cases = 0;
        for line in ACVP.lines().filter(|line| line.starts_with("verify ")) {
            let fields: Vec<&str> = line.split(' ').collect();
            let key = parse(key_blob(SCHEME_ML_DSA_44, &unhex(fields[3])));
            let result = verify(&key, &unhex(fields[4]), &unhex(fields[5]));
            match fields[2] {
                "accept" => assert_eq!(result, Ok(()), "{}", fields[1]),
                "reject" => assert_eq!(
                    result,
                    Err(SignatureCheckError::InvalidSignature),
                    "{}",
                    fields[1]
                ),
                other => panic!("unknown verdict {other}"),
            }
            cases += 1;
        }
        assert_eq!(cases, 4);
    }

    fn signers() -> [Signer; 2] {
        [
            Signer::Ed25519(SigningKey::from_bytes(&[7; 32])),
            Signer::ml_dsa_44_from_seed(&[9; 32]).unwrap(),
        ]
    }

    #[test]
    fn every_scheme_signs_then_verifies_and_rejects_tampering() {
        for signer in signers() {
            let key = parse(signer.public_key());
            let message = b"signed statement".to_vec();
            let signature = signer.sign(&message).unwrap().bytes.to_vec();
            assert_eq!(verify(&key, &message, &signature), Ok(()));

            let mut tampered = message.clone();
            tampered[0] ^= 1;
            assert_eq!(
                verify(&key, &tampered, &signature),
                Err(SignatureCheckError::InvalidSignature)
            );

            let mut bad = signature.clone();
            bad[3] ^= 1;
            assert_eq!(
                verify(&key, &message, &bad),
                Err(SignatureCheckError::InvalidSignature)
            );
            assert_eq!(
                verify(&key, &message, &signature[1..]),
                Err(SignatureCheckError::InvalidSignature)
            );

            let other = match signer {
                Signer::Ed25519(_) => Signer::Ed25519(SigningKey::from_bytes(&[8; 32])),
                Signer::MlDsa44(_) => Signer::ml_dsa_44_from_seed(&[10; 32]).unwrap(),
            };
            let other_key = parse(other.public_key());
            assert_eq!(
                verify(&other_key, &message, &signature),
                Err(SignatureCheckError::InvalidSignature)
            );
        }
    }

    #[test]
    fn a_key_cannot_be_reread_under_another_scheme() {
        let [ed, ml] = signers();
        let ed_key = parse(ed.public_key());
        let ml_key = parse(ml.public_key());
        let ed_sig = ed.sign(b"m").unwrap().bytes.to_vec();
        let ml_sig = ml.sign(b"m").unwrap().bytes.to_vec();
        let ed_as_ml = parse(key_blob(SCHEME_ML_DSA_44, ed_key.key_bytes()));
        let ml_as_ed = parse(key_blob(SCHEME_ED25519, ml_key.key_bytes()));
        assert_eq!(
            verify(&ed_as_ml, b"m", &ed_sig),
            Err(SignatureCheckError::InvalidPublicKey)
        );
        assert_eq!(
            verify(&ml_as_ed, b"m", &ml_sig),
            Err(SignatureCheckError::InvalidPublicKey)
        );
        assert_eq!(
            verify(&ml_key, b"m", &ed_sig),
            Err(SignatureCheckError::InvalidSignature)
        );
        assert_eq!(
            verify(&ed_key, b"m", &ml_sig),
            Err(SignatureCheckError::InvalidSignature)
        );
    }

    #[test]
    fn unknown_and_placeholder_schemes_are_unsupported_not_invalid() {
        let mayo = parse(key_blob(SCHEME_MAYO_TWO_ROUND3, &[0; 2928]));
        assert_eq!(
            verify(&mayo, b"m", &[0; 239]),
            Err(SignatureCheckError::UnsupportedScheme(
                SCHEME_MAYO_TWO_ROUND3.raw()
            ))
        );
        let unknown = parse(key_blob(Id::new([0xAB; 16]).unwrap(), &[1; 32]));
        assert!(matches!(
            verify(&unknown, b"m", &[0; 64]),
            Err(SignatureCheckError::UnsupportedScheme(_))
        ));
    }

    #[test]
    fn key_blob_shorter_than_its_scheme_id_is_malformed() {
        let blob: Blob<SigningPublicKey> = Blob::new(Bytes::from_source(vec![0u8; 15]));
        assert_eq!(
            PublicKey::try_from_blob(blob),
            Err(MalformedPublicKey { len: 15 })
        );
    }

    #[test]
    fn ed25519_key_blob_bytes_are_pinned() {
        let blob = Signer::Ed25519(SigningKey::from_bytes(&[7; 32])).public_key();
        let mut expected = SCHEME_ED25519.raw().to_vec();
        expected.extend_from_slice(SigningKey::from_bytes(&[7; 32]).verifying_key().as_bytes());
        assert_eq!(blob.bytes.as_ref(), expected.as_slice());
        assert_eq!(blob.bytes.len(), 48);
    }
}
