//! `trible pile collection init-plan`: register many keyed roots in one open of
//! the pile.
//!
//! Plan grammar (one directive per line, `#` starts a comment, blank lines are
//! ignored):
//!
//! - `key <alias> <ml_dsa_44_public_key_blob_hex>`
//! - `config <key_ref> [-> <expected_handle>]`
//! - `like <old_handle> <threshold> <key_ref>... [-> <expected_handle>]`
//!
//! Each `<key_ref>` names an earlier `key` alias or gives a complete ML-DSA-44
//! public key blob in hex (scheme and key, not a handle). Every directive, key
//! blob, source descriptor and optional expected handle is validated before
//! anything is written. Nothing is appended without `--apply`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::{Blob, IntoBlob, TryFromBlob};
use triblespace_core::collection::records::CollectionHandle;
use triblespace_core::collection::selection::keyed_config_descriptor;
use triblespace_core::collection::CollectionStoreExt;
use triblespace_core::repo::{BlobStoreList, SnapshotSource};
use triblespace_core::signing::{PublicKey, SigningPublicKey, SCHEME_ML_DSA_44};
use triblespace_core::trible::Fragment;

use super::super::open_refreshed;
use super::{handle_hex, keyed_bindings, parse_collection_handle, root_like};

enum Entry {
    Config {
        line: usize,
        key: Blob<SigningPublicKey>,
        expected: Option<CollectionHandle>,
    },
    Like {
        line: usize,
        source: CollectionHandle,
        bindings: Fragment,
        expected: Option<CollectionHandle>,
    },
}

struct Prepared {
    line: usize,
    label: String,
    handle: CollectionHandle,
    fragment: Fragment,
    already_resident: bool,
}

fn parse_key_blob(text: &str) -> Result<Blob<SigningPublicKey>> {
    let bytes = hex::decode(text).map_err(|_| anyhow!("invalid ML-DSA-44 public key hex"))?;
    let blob: Blob<SigningPublicKey> = Blob::new(bytes.into());
    let key = PublicKey::try_from_blob(blob.clone())
        .map_err(|_| anyhow!("malformed public key blob (a key handle alone is insufficient)"))?;
    if key.scheme() != SCHEME_ML_DSA_44.raw() || key.validate().is_err() {
        bail!("key blob is not a valid ML-DSA-44 public key");
    }
    Ok(blob)
}

fn resolve_key(
    token: &str,
    aliases: &BTreeMap<String, Blob<SigningPublicKey>>,
) -> Result<Blob<SigningPublicKey>> {
    if let Some(blob) = aliases.get(token) {
        return Ok(blob.clone());
    }
    parse_key_blob(token).with_context(|| {
        format!("unknown key alias {token:?} and not a valid ML-DSA-44 public key blob")
    })
}

fn split_expected<'a>(tokens: &'a [&'a str]) -> Result<(&'a [&'a str], Option<CollectionHandle>)> {
    if let Some(pos) = tokens.iter().position(|t| *t == "->") {
        let rest = &tokens[pos + 1..];
        if rest.len() != 1 {
            bail!("expected exactly one handle after `->`");
        }
        let expected = parse_collection_handle(rest[0])?;
        Ok((&tokens[..pos], Some(expected)))
    } else {
        Ok((tokens, None))
    }
}

fn parse_plan(path: &Path) -> Result<Vec<Entry>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read init plan {}", path.display()))?;
    let mut aliases: BTreeMap<String, Blob<SigningPublicKey>> = BTreeMap::new();
    let mut entries = Vec::new();

    for (index, raw_line) in text.lines().enumerate() {
        let line = index + 1;
        let stripped = raw_line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = stripped.split_whitespace().collect();
        match tokens[0] {
            "key" => {
                if tokens.len() != 3 {
                    bail!(
                        "{}:{}: expected `key <alias> <ml_dsa_44_public_key_hex>`",
                        path.display(),
                        line
                    );
                }
                let alias = tokens[1];
                if matches!(alias, "key" | "config" | "like" | "->") {
                    bail!(
                        "{}:{}: {:?} is a reserved keyword, not a key alias",
                        path.display(),
                        line,
                        alias
                    );
                }
                if aliases.contains_key(alias) {
                    bail!(
                        "{}:{}: duplicate key alias {:?}",
                        path.display(),
                        line,
                        alias
                    );
                }
                let blob = parse_key_blob(tokens[2])
                    .with_context(|| format!("{}:{}: key {:?}", path.display(), line, alias))?;
                aliases.insert(alias.to_owned(), blob);
            }
            "config" => {
                let (body, expected) = split_expected(&tokens[1..])
                    .with_context(|| format!("{}:{}: config entry", path.display(), line))?;
                if body.len() != 1 {
                    bail!(
                        "{}:{}: expected `config <key_ref> [-> <expected_handle>]`",
                        path.display(),
                        line
                    );
                }
                let key = resolve_key(body[0], &aliases)
                    .with_context(|| format!("{}:{}: config key", path.display(), line))?;
                entries.push(Entry::Config {
                    line,
                    key,
                    expected,
                });
            }
            "like" => {
                let (body, expected) = split_expected(&tokens[1..])
                    .with_context(|| format!("{}:{}: like entry", path.display(), line))?;
                if body.len() < 3 {
                    bail!(
                        "{}:{}: expected `like <old_handle> <threshold> <key_ref>... [-> <expected_handle>]`",
                        path.display(),
                        line
                    );
                }
                let source = parse_collection_handle(body[0])
                    .with_context(|| format!("{}:{}: source handle", path.display(), line))?;
                let threshold: u32 = body[1].parse().with_context(|| {
                    format!("{}:{}: invalid threshold {:?}", path.display(), line, body[1])
                })?;
                let keys = body[2..]
                    .iter()
                    .map(|tok| resolve_key(tok, &aliases))
                    .collect::<Result<Vec<_>>>()
                    .with_context(|| format!("{}:{}: keyed roots", path.display(), line))?;
                let bindings = keyed_bindings(&keys, threshold)
                    .with_context(|| format!("{}:{}: keyed quorum binding", path.display(), line))?;
                entries.push(Entry::Like {
                    line,
                    source,
                    bindings,
                    expected,
                });
            }
            other => {
                bail!(
                    "{}:{}: unknown directive {:?} (expected `key`, `config`, or `like`)",
                    path.display(),
                    line,
                    other
                );
            }
        }
    }

    if entries.is_empty() {
        bail!("{}: plan contains no config or like entries", path.display());
    }
    Ok(entries)
}

fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

pub(super) fn run_plan(pile_path: PathBuf, plan_path: PathBuf, apply: bool) -> Result<()> {
    let entries = parse_plan(&plan_path)?;

    let mut pile = open_refreshed(&pile_path)?;
    let res = (|| -> Result<(Vec<String>, u64)> {
        let snapshot = pile
            .snapshot()
            .map_err(|error| anyhow!("pile snapshot: {error:?}"))?;

        let mut prepared = Vec::with_capacity(entries.len());
        let mut mismatches = Vec::new();
        for entry in entries {
            match entry {
                Entry::Config {
                    line,
                    key,
                    expected,
                } => {
                    let fragment = keyed_config_descriptor(&key)
                        .with_context(|| format!("{}:{}: keyed config", plan_path.display(), line))?;
                    let handle =
                        IntoBlob::<SimpleArchive>::to_blob(fragment.facts().clone()).get_handle();
                    if let Some(exp) = expected {
                        if handle != exp {
                            mismatches.push(format!(
                                "{}:{}: config computed blake3:{}, expected blake3:{}",
                                plan_path.display(),
                                line,
                                handle_hex(handle),
                                handle_hex(exp)
                            ));
                        }
                    }
                    let already_resident = snapshot
                        .contains_blob(handle)
                        .map_err(|error| anyhow!("check blob residency: {error:?}"))?;
                    prepared.push(Prepared {
                        line,
                        label: "config".to_owned(),
                        handle,
                        fragment,
                        already_resident,
                    });
                }
                Entry::Like {
                    line,
                    source,
                    bindings,
                    expected,
                } => {
                    let fragment = root_like(&snapshot, source, bindings).with_context(|| {
                        format!(
                            "{}:{}: like blake3:{}",
                            plan_path.display(),
                            line,
                            handle_hex(source)
                        )
                    })?;
                    let handle =
                        IntoBlob::<SimpleArchive>::to_blob(fragment.facts().clone()).get_handle();
                    if let Some(exp) = expected {
                        if handle != exp {
                            mismatches.push(format!(
                                "{}:{}: like blake3:{} computed blake3:{}, expected blake3:{}",
                                plan_path.display(),
                                line,
                                handle_hex(source),
                                handle_hex(handle),
                                handle_hex(exp)
                            ));
                        }
                    }
                    let already_resident = snapshot
                        .contains_blob(handle)
                        .map_err(|error| anyhow!("check blob residency: {error:?}"))?;
                    prepared.push(Prepared {
                        line,
                        label: format!("blake3:{}", handle_hex(source)),
                        handle,
                        fragment,
                        already_resident,
                    });
                }
            }
        }

        if !mismatches.is_empty() {
            bail!(
                "{} expected-handle mismatch(es); nothing was written:\n{}",
                mismatches.len(),
                mismatches.join("\n")
            );
        }

        let mut distinct_new = BTreeSet::new();
        let mut distinct_resident = BTreeSet::new();
        let mut lines = Vec::with_capacity(prepared.len() + 1);
        for item in &prepared {
            let status = if item.already_resident {
                distinct_resident.insert(item.handle);
                "resident"
            } else {
                distinct_new.insert(item.handle);
                "new"
            };
            lines.push(format!(
                "{} -> blake3:{} ({status})",
                item.label,
                handle_hex(item.handle)
            ));
        }

        if !apply {
            lines.push(format!(
                "dry run: {} entry/entries checked ({} distinct new, {} already resident); \
                 nothing appended. Re-run with --apply to write.",
                prepared.len(),
                distinct_new.len(),
                distinct_resident.len()
            ));
            return Ok((lines, 0));
        }

        drop(snapshot);
        let before = file_len(&pile_path);
        let mut seen = BTreeSet::new();
        for item in prepared {
            if !seen.insert(item.handle) {
                continue;
            }
            let registered = pile
                .register_collection::<SimpleArchive>(item.fragment)
                .with_context(|| {
                    format!(
                        "{}:{}: register blake3:{}",
                        plan_path.display(),
                        item.line,
                        handle_hex(item.handle)
                    )
                })?
                .handle();
            if registered != item.handle {
                bail!(
                    "{}:{}: registered handle blake3:{} differed from computed blake3:{}",
                    plan_path.display(),
                    item.line,
                    handle_hex(registered),
                    handle_hex(item.handle)
                );
            }
        }
        pile.flush()
            .map_err(|error| anyhow!("flush registered descriptors: {error:?}"))?;
        let after = file_len(&pile_path);
        let grew = after.saturating_sub(before);

        let verify = pile
            .snapshot()
            .map_err(|error| anyhow!("post-flush pile snapshot: {error:?}"))?;
        for handle in &seen {
            if !verify
                .contains_blob(*handle)
                .map_err(|error| anyhow!("verify descriptor residency: {error:?}"))?
            {
                bail!(
                    "descriptor blake3:{} is absent from the post-flush snapshot",
                    handle_hex(*handle)
                );
            }
        }
        lines.push(format!(
            "applied: {} distinct descriptor(s) verified ({} new, {} already resident); \
             pile grew by {} byte(s).",
            seen.len(),
            distinct_new.len(),
            distinct_resident.len(),
            grew
        ));
        Ok((lines, grew))
    })();

    let close_res = pile
        .close()
        .map_err(|error| anyhow!("pile close: {error:?}"));
    let (lines, _grew) = res?;
    close_res?;
    for line in lines {
        println!("{line}");
    }
    Ok(())
}
