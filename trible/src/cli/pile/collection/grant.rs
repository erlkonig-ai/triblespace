//! The keyed form of `grant-read` and `grant-write`, and `grant-plan`.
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

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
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
use triblespace_core::signing_key_file;
use triblespace_core::trible::TribleSet;

use super::super::open_refreshed;
use super::{enumerate, handle_hex, parse_collection_handle, resolve, GrantAction};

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

/// One grant to issue: an action on an exact collection for one recipient.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Grant {
    action: GrantAction,
    collection: CollectionHandle,
    recipient: Principal,
}

/// What one grant needs, decided before anything is signed.
struct Decided {
    grant: Grant,
    /// `(threshold, distinct roots)` of each binding this root's share counts in.
    shares: Vec<(u32, usize)>,
    /// This root's verified direct grant, when it is already resident.
    existing: Option<KeyedCapabilityProof>,
}

/// The standard definition of an action, the one the legacy grant commands
/// sign as well; it is persisted with the proof.
fn definition(action: GrantAction) -> TribleSet {
    entity! { capability_action: action.action() }
        .facts()
        .clone()
}

/// Refuse unless the key is a root of a linked ML-DSA-44 binding for this exact
/// action and the recipient can be admitted at all, and find this root's
/// verified direct grant if one is resident.
fn decide(snapshot: &PileSnapshot, grant: Grant, root: Principal) -> Result<Decided> {
    let Grant {
        action,
        collection,
        recipient,
    } = grant;
    let label = action.label();
    let shares = match keyed_root_standing(snapshot, collection, root, action.action()) {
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
                key_handle_text(root),
                handle_hex(collection)
            );
        }
        RootStanding::Undefined(missing) => bail!(
            "cannot decide whether key {} is a {label} root of blake3:{}: this pile does not \
             hold {}. Nothing was signed.",
            key_handle_text(root),
            handle_hex(collection),
            missing_text(&missing)
        ),
    };
    check_recipient(snapshot, recipient)?;

    let capability = IntoBlob::<SimpleArchive>::to_blob(definition(action)).get_handle();
    let proofs = snapshot
        .keyed_proofs(CapabilityResource::from(collection))
        .map_err(|error| anyhow!("read keyed proofs: {error:?}"))?;
    let existing = match direct_root_grant(
        snapshot,
        collection,
        root,
        recipient,
        capability,
        action.action(),
        &proofs,
    ) {
        (QuorumOutcome::Met, Some(proof)) => Some(proof.clone()),
        (QuorumOutcome::Undefined(missing), Some(proof)) => bail!(
            "this root's direct {label} grant to {} is already resident as proof blake3:{}, \
             and this pile does not hold its {}. Signing again would store a second, \
             different proof of the same grant. Retry after that evidence arrives. Nothing \
             was signed.",
            key_handle_text(recipient),
            hex::encode(proof.id().raw),
            missing_text(&missing)
        ),
        _ => None,
    };
    Ok(Decided {
        grant,
        shares,
        existing,
    })
}

/// What is said about one grant, and whether its recipient is now admitted.
struct Receipt {
    lines: Vec<String>,
    admitted: bool,
}

/// Issue every grant in one open of the pile.
///
/// All of them are decided against one snapshot first, so a refusal leaves
/// nothing signed. A repeated grant is issued once: the snapshot the decisions
/// read cannot show a proof signed after it. Then the ordinary admission
/// decides each recipient against one fresh snapshot.
fn issue(
    pile: &mut Pile,
    root: &Signer,
    resolve_grants: impl FnOnce(&PileSnapshot) -> Result<Vec<Grant>>,
) -> Result<Vec<Receipt>> {
    let root_handle = root.public_key().get_handle();
    let snapshot = pile
        .snapshot()
        .map_err(|error| anyhow!("pile snapshot: {error:?}"))?;
    let mut seen = BTreeSet::new();
    let decided = resolve_grants(&snapshot)?
        .into_iter()
        .filter(|grant| seen.insert(*grant))
        .map(|grant| decide(&snapshot, grant, root_handle))
        .collect::<Result<Vec<_>>>()?;
    drop(snapshot);

    let mut proofs = Vec::with_capacity(decided.len());
    for Decided {
        grant, existing, ..
    } in &decided
    {
        proofs.push(match existing {
            Some(proof) => format!(
                "blake3:{} (reused: this root's verified direct grant was already resident; \
                 nothing signed)",
                hex::encode(proof.id().raw)
            ),
            None => {
                let definition = definition(grant.action);
                let proof = store(pile, grant.collection, root, definition, grant.recipient)?;
                format!("blake3:{} (stored)", hex::encode(proof.id().raw))
            }
        });
    }

    let snapshot = pile
        .snapshot()
        .map_err(|error| anyhow!("pile snapshot: {error:?}"))?;
    decided
        .iter()
        .zip(proofs)
        .map(|(decided, proof)| receipt(&snapshot, decided, root_handle, &proof))
        .collect()
}

fn receipt(
    snapshot: &PileSnapshot,
    decided: &Decided,
    root: Principal,
    proof: &str,
) -> Result<Receipt> {
    let Grant {
        action,
        collection,
        recipient,
    } = decided.grant;
    let label = action.label();
    let proofs = snapshot
        .keyed_proofs(CapabilityResource::from(collection))
        .map_err(|error| anyhow!("read keyed proofs: {error:?}"))?;
    let outcome = match action {
        GrantAction::Write => decide_keyed_writer(snapshot, collection, recipient, &proofs),
        GrantAction::Read => {
            decide_authenticated_peer(snapshot, collection, recipient, ACTION_READ, &proofs)
        }
    };

    let mut lines = vec![
        format!("collection: blake3:{}", handle_hex(collection)),
        format!("root:       {} (ML-DSA-44)", key_handle_text(root)),
        format!("recipient:  {}", key_handle_text(recipient)),
        format!("action:     {label}"),
        format!("proof:      {proof}"),
    ];
    for (threshold, roots) in &decided.shares {
        lines.push(format!(
            "root share: one share toward a binding of threshold {threshold} with {roots} \
             distinct root(s)"
        ));
    }
    let admitted = matches!(outcome, QuorumOutcome::Met);
    lines.push(match outcome {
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
    Ok(Receipt { lines, admitted })
}

fn check_root(key_path: &Path, root: &Signer) -> Result<()> {
    if root.scheme() != SCHEME_ML_DSA_44 {
        bail!(
            "{} is a typed key of scheme {}. Keyed grants are issued by ML-DSA-44 roots only, the \
             one scheme a keyed binding counts. Nothing was signed.",
            key_path.display(),
            hex::encode_upper(root.scheme().raw())
        );
    }
    Ok(())
}

/// Open the pile, issue the grants, and print the receipts only once it has
/// closed: they say "stored" and "admitted", so a failed close must never read
/// as success.
fn run_grants(
    path: &Path,
    root: &Signer,
    resolve_grants: impl FnOnce(&PileSnapshot) -> Result<Vec<Grant>>,
) -> Result<Vec<Receipt>> {
    let mut pile = open_refreshed(path)?;
    let res = issue(&mut pile, root, resolve_grants);
    let close_res = pile
        .close()
        .map_err(|error| anyhow!("pile close: {error:?}"));
    let receipts = res?;
    close_res?;
    for (index, receipt) in receipts.iter().enumerate() {
        if index > 0 {
            println!();
        }
        for line in &receipt.lines {
            println!("{line}");
        }
    }
    Ok(receipts)
}

/// `grant-read` and `grant-write` with a typed root key.
pub(super) fn run(
    path: PathBuf,
    reference: String,
    recipient: String,
    key_path: &Path,
    root: Signer,
    action: GrantAction,
) -> Result<()> {
    check_root(key_path, &root)?;
    let recipient = parse_key_handle(&recipient)?;
    run_grants(&path, &root, |snapshot| {
        Ok(vec![Grant {
            action,
            collection: resolve(&enumerate(snapshot)?, &reference)?,
            recipient,
        }])
    })?;
    Ok(())
}

/// Parse a grant plan: `read|write <collection handle> <recipient handle>` a
/// line, `#` starts a comment, blank lines ignored. Handles only: a plan is
/// written ahead of the run, and a name could resolve to another collection by
/// then.
fn parse_plan(text: &str) -> Result<Vec<Grant>> {
    let mut grants = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let grant = || -> Result<Grant> {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [action, collection, recipient] = fields[..] else {
                bail!("expected `read|write <collection> <recipient>`, found {line:?}");
            };
            let action = match action {
                "read" => GrantAction::Read,
                "write" => GrantAction::Write,
                _ => bail!("expected `read` or `write`, found {action:?}"),
            };
            Ok(Grant {
                action,
                collection: parse_collection_handle(collection)?,
                recipient: parse_key_handle(recipient)?,
            })
        };
        grants.push(grant().with_context(|| format!("grant plan line {}", number + 1))?);
    }
    if grants.is_empty() {
        bail!("the plan names no grants");
    }
    Ok(grants)
}

/// Issue every grant of a plan file, and fail unless every recipient is
/// admitted afterwards.
pub(super) fn run_plan(path: PathBuf, plan: PathBuf, key: Option<PathBuf>) -> Result<()> {
    let key_path = signing_key_file::resolve_path(key.as_deref(), &path);
    let root = signing_key_file::load_typed(&key_path).map_err(|error| {
        anyhow!(
            "load typed root key {}: {error}. A grant plan issues keyed grants only. Nothing was \
             signed.",
            key_path.display()
        )
    })?;
    check_root(&key_path, &root)?;
    let text =
        std::fs::read_to_string(&plan).with_context(|| format!("read {}", plan.display()))?;
    let grants = parse_plan(&text)?;
    let receipts = run_grants(&path, &root, |_| Ok(grants))?;
    let refused = receipts.iter().filter(|receipt| !receipt.admitted).count();
    println!();
    println!(
        "plan total: {} grant(s), {} recipient(s) admitted, {refused} not",
        receipts.len(),
        receipts.len() - refused
    );
    if refused > 0 {
        bail!("{refused} grant(s) are resident and do not admit their recipient");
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
    definition: TribleSet,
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
