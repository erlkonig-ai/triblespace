//! The keyed form of `grant-read` and `grant-write`.
//!
//! A typed ML-DSA-44 root key file selects it, and the positional recipient is
//! then a key handle. It stores one direct, action-specific root grant to the
//! exact collection: a keyed AUTH proof with one edge, signed by the root, with
//! its detached signature, the root's key blob and the capability definition
//! beside it, so a reader with only this pile can decide it. The recipient's key
//! blob must already be resident. The receipt keeps "proof stored" apart from
//! "recipient admitted", which the ordinary admission decides afterwards.
//!
//! ML-DSA-44 signatures are hedged: signing the same grant twice gives two
//! different proofs. So a rerun first looks for this root's resident direct
//! grant to this recipient, and reuses a verified one instead of signing.

use std::path::PathBuf;

use anyhow::{anyhow, bail, Result};
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::{Blob, IntoBlob, TryFromBlob};
use triblespace_core::capability::keyed::{KeyedCapabilityProof, Principal};
use triblespace_core::capability::{capability_action, CapabilityResource, QuorumOutcome};
use triblespace_core::collection::records::CollectionHandle;
use triblespace_core::collection::successor::{
    decide_authenticated_peer, decide_keyed_writer, direct_root_grant, keyed_root_standing,
    AdmissionDependency, RootStanding,
};
use triblespace_core::collection::{ACTION_READ, ACTION_WRITE};
use triblespace_core::inline::Inline;
use triblespace_core::macros::entity;
use triblespace_core::repo::pile::{Pile, PileSnapshot};
use triblespace_core::repo::{BlobStoreGet, BlobStorePut, SnapshotSource};
use triblespace_core::signing::{
    PublicKey, Signer, SigningPublicKey, SigningSignature, SCHEME_ML_DSA_44,
};

use super::super::open_refreshed;
use super::{enumerate, handle_hex, resolve, GrantAction};

impl GrantAction {
    fn action(self) -> triblespace_core::id::Id {
        match self {
            Self::Read => ACTION_READ,
            Self::Write => ACTION_WRITE,
        }
    }
}

/// A key handle as `blake3:HEX` or 64 bare hex characters.
fn parse_key_handle(value: &str) -> Result<Principal> {
    let value = value.trim();
    let hex_text = value.strip_prefix("blake3:").unwrap_or(value);
    let mut raw = [0u8; 32];
    hex::decode_to_slice(hex_text, &mut raw).map_err(|_| {
        anyhow!(
            "invalid recipient {value:?}: with a typed root key the recipient is a key handle, \
             blake3:HEX or 64 hex characters (`trible pile signing-key show` prints it)"
        )
    })?;
    Ok(Inline::new(raw))
}

fn key_handle_text(handle: Principal) -> String {
    format!("blake3:{}", hex::encode(handle.raw))
}

fn missing_text(missing: &[AdmissionDependency]) -> String {
    missing
        .iter()
        .map(|dependency| match dependency {
            AdmissionDependency::Descriptor(h) => {
                format!("descriptor blake3:{}", hex::encode(h.raw))
            }
            AdmissionDependency::Definition(h) => {
                format!("capability definition blake3:{}", hex::encode(h.raw))
            }
            AdmissionDependency::Key(h) => format!("key {}", key_handle_text(*h)),
            AdmissionDependency::Signature(h) => {
                format!("signature blake3:{}", hex::encode(h.raw))
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The recipient's resident key blob, which must be a valid ML-DSA-44 key:
/// storing the proof checks its signatures against resident keys, and a
/// binding counts only ML-DSA-44 delegates.
fn check_recipient(snapshot: &PileSnapshot, recipient: Principal) -> Result<()> {
    let blob: Blob<SigningPublicKey> = snapshot.get(recipient).map_err(|_| {
        anyhow!(
            "the recipient's public key blob {} is not resident in this pile. Storing a keyed \
             grant checks it, and a cold reader needs it to decide the grant. Put that exact key \
             blob into the target pile first: `trible pile signing-key show` only displays a \
             key's handle, no trible command imports a bare public key yet, and the cutover's \
             C6.1 provisions the new key blobs. Nothing was signed.",
            key_handle_text(recipient)
        )
    })?;
    let key = PublicKey::try_from_blob(blob)
        .map_err(|_| anyhow!("the recipient's key blob is malformed; nothing was signed"))?;
    if key.scheme() != SCHEME_ML_DSA_44.raw() || key.validate().is_err() {
        bail!(
            "the recipient {} is not a valid ML-DSA-44 key. A keyed binding counts ML-DSA-44 \
             delegates only, so this grant would never admit it. Nothing was signed.",
            key_handle_text(recipient)
        );
    }
    Ok(())
}

/// The keyed grant: refuse before signing unless the key is a root of a
/// linked ML-DSA-44 binding for this exact action, reuse this root's verified
/// direct grant if one is resident, otherwise sign and store one. Then decide
/// the recipient with the ordinary admission and report both.
pub(super) fn run(
    path: PathBuf,
    reference: String,
    recipient: String,
    key_path: &std::path::Path,
    root: Signer,
    action: GrantAction,
) -> Result<()> {
    let label = action.label();
    if root.scheme() != SCHEME_ML_DSA_44 {
        bail!(
            "{} is a typed key of scheme {}. Keyed grants are issued by ML-DSA-44 roots only, the \
             one scheme a keyed binding counts. Nothing was signed.",
            key_path.display(),
            hex::encode_upper(root.scheme().raw())
        );
    }
    let recipient = parse_key_handle(&recipient)?;
    let root_handle = root.public_key().get_handle();
    // The standard definition of this action, the one the legacy grant
    // commands sign as well; it is persisted with the proof.
    let definition = entity! { capability_action: action.action() }
        .facts()
        .clone();
    let capability = IntoBlob::<SimpleArchive>::to_blob(definition.clone()).get_handle();

    let mut pile = open_refreshed(&path)?;
    let res = (|| -> Result<Vec<String>> {
        let snapshot = pile
            .snapshot()
            .map_err(|error| anyhow!("pile snapshot: {error:?}"))?;
        let rows = enumerate(&snapshot)?;
        let collection = resolve(&rows, &reference)?;

        let shares = match keyed_root_standing(&snapshot, collection, root_handle, action.action())
        {
            RootStanding::Root(shares) => shares,
            RootStanding::NotRoot { open } => {
                let open_note = if open {
                    format!(
                        " An OPEN binding grants {label} here; it has no roots and takes no \
                         keyed grant."
                    )
                } else {
                    String::new()
                };
                bail!(
                    "key {} is not a root of any ML-DSA-44 binding of collection blake3:{} \
                     that grants {label}. A root for another action does not count.{open_note} \
                     Nothing was signed.",
                    key_handle_text(root_handle),
                    handle_hex(collection)
                );
            }
            RootStanding::Undefined(missing) => bail!(
                "cannot decide whether key {} is a {label} root of blake3:{}: this pile does not \
                 hold {}. Nothing was signed.",
                key_handle_text(root_handle),
                handle_hex(collection),
                missing_text(&missing)
            ),
        };
        check_recipient(&snapshot, recipient)?;

        let proofs = snapshot
            .keyed_proofs(CapabilityResource::from(collection))
            .map_err(|error| anyhow!("read keyed proofs: {error:?}"))?;
        let (existing, existing_proof) = direct_root_grant(
            &snapshot,
            collection,
            root_handle,
            recipient,
            capability,
            action.action(),
            &proofs,
        );
        let proof_line = match (existing, existing_proof) {
            (QuorumOutcome::Met, Some(proof)) => format!(
                "blake3:{} (reused: this root's verified direct grant was already resident; \
                 nothing signed)",
                hex::encode(proof.id().raw)
            ),
            (QuorumOutcome::Undefined(missing), Some(proof)) => bail!(
                "this root's direct {label} grant to {} is already resident as proof blake3:{}, \
                 and this pile does not hold its {}. Signing again would store a second, \
                 different proof of the same grant. Retry after that evidence arrives. Nothing \
                 was signed.",
                key_handle_text(recipient),
                hex::encode(proof.id().raw),
                missing_text(&missing)
            ),
            _ => {
                drop(snapshot);
                let proof = store(&mut pile, collection, &root, definition, recipient)?;
                format!("blake3:{} (stored)", hex::encode(proof.id().raw))
            }
        };

        let snapshot = pile
            .snapshot()
            .map_err(|error| anyhow!("pile snapshot: {error:?}"))?;
        let proofs = snapshot
            .keyed_proofs(CapabilityResource::from(collection))
            .map_err(|error| anyhow!("read keyed proofs: {error:?}"))?;
        let admitted = match action {
            GrantAction::Write => decide_keyed_writer(&snapshot, collection, recipient, &proofs),
            GrantAction::Read => {
                decide_authenticated_peer(&snapshot, collection, recipient, ACTION_READ, &proofs)
            }
        };

        let mut receipt = vec![
            format!("collection: blake3:{}", handle_hex(collection)),
            format!("root:       {} (ML-DSA-44)", key_handle_text(root_handle)),
            format!("recipient:  {}", key_handle_text(recipient)),
            format!("action:     {label}"),
            format!("proof:      {proof_line}"),
        ];
        for (threshold, roots) in &shares {
            receipt.push(format!(
                "root share: one share toward a binding of threshold {threshold} with {roots} \
                 distinct root(s)"
            ));
        }
        receipt.push(match admitted {
            QuorumOutcome::Met => format!("recipient admitted for {label}: yes"),
            QuorumOutcome::Undefined(missing) => format!(
                "recipient admitted for {label}: unknown (this pile does not hold {})",
                missing_text(&missing)
            ),
            _ => format!(
                "recipient admitted for {label}: NO (a binding needs shares from as many \
                 distinct roots as its threshold; this grant is one share)"
            ),
        });
        Ok(receipt)
    })();
    let close_res = pile
        .close()
        .map_err(|error| anyhow!("pile close: {error:?}"));
    // The receipt says "stored" and "admitted": print it only once the pile
    // has closed, so a failed close never reads as success.
    let receipt = res?;
    close_res?;
    for line in receipt {
        println!("{line}");
    }
    Ok(())
}

/// Sign the direct grant and store it with its detached signature, the root's
/// key blob and the capability definition, then the proof itself, which
/// checks its signatures against those resident blobs.
fn store(
    pile: &mut Pile,
    collection: CollectionHandle,
    root: &Signer,
    definition: triblespace_core::trible::TribleSet,
    recipient: Principal,
) -> Result<KeyedCapabilityProof> {
    let capability = pile
        .put::<SimpleArchive, _>(definition)
        .map_err(|error| anyhow!("put capability definition: {error:?}"))?;
    pile.put::<SigningPublicKey, _>(root.public_key())
        .map_err(|error| anyhow!("put root key blob: {error:?}"))?;
    let (proof, signature) =
        KeyedCapabilityProof::new(collection.into(), root, capability, recipient)
            .map_err(|error| anyhow!("sign keyed grant: {error}"))?;
    pile.put::<SigningSignature, _>(signature)
        .map_err(|error| anyhow!("put grant signature: {error:?}"))?;
    pile.insert_keyed_proof(&proof)
        .map_err(|error| anyhow!("store keyed grant: {error:?}"))?;
    Ok(proof)
}
