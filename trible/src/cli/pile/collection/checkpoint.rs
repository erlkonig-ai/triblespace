//! `trible pile collection checkpoint`: what one host holds of a collection,
//! in a form another host's copy can be compared with.
//!
//! Before a migration signs anything, two questions need an answer. Do the
//! intended holders of a shared collection hold the same content? And does the
//! host that will carry it hold the bytes behind the claims? Record counts
//! answer neither: two piles can hold equally many records of different
//! content, and a claim can be resident while what it names is not. `adopt`
//! signs such a claim all the same, so this is the place to find out.
//!
//! The content question goes through [`migration::survey`], the decision
//! `adopt` itself makes, so a checkpoint cannot admit a pair the carry would
//! leave out. Each collection gets one line, ordered by handle, and with
//! `--out` the sorted lists behind it. Comparing hosts is comparing lines, and
//! where two lines differ, `comm` on the lists says by what.
//!
//! `resident` and `missing` are about blobs the content *names*, and only the
//! first is a fact. A missing one is a candidate: absent from this snapshot,
//! under an attribute that elsewhere does carry handles. It may be a lost
//! blob, one another holder has, or a hash written down as a hash. So the
//! question to settle between holders is whether the one that will carry the
//! collection has every blob any of them reports resident.
//!
//! The pile is opened read-only and no key is taken. The figures describe one
//! snapshot, so this can run beside a live owner; only with the owners stopped
//! do equal lines say that the hosts *stay* equal.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};

use triblespace_core::blob::encodings::simplearchive::CanonicalTribles;
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::blob::Bytes;
use triblespace_core::collection::migration::{self, CommitPair, Scope, SourceSurvey};
use triblespace_core::collection::records::CollectionHandle;
use triblespace_core::inline::encodings::hash::Handle;
use triblespace_core::inline::Inline;
use triblespace_core::repo::pile::{Pile, PileFile, PileSnapshot};
use triblespace_core::repo::{BlobStoreGet, BlobStoreList, SnapshotSource};
use triblespace_core::trible::TRIBLE_LEN;

use super::{handle_hex, parse_collection_handle};

type Raw = [u8; 32];
type Attribute = [u8; 16];

/// One archive, read the way the carry's reader will meet it: `None` when its
/// bytes are absent, do not match their hash, or are not canonical tribles.
fn read_archive(snapshot: &PileSnapshot, archive: Raw) -> Option<Bytes> {
    let handle: Inline<Handle<UnknownBlob>> = Inline::new(archive);
    let bytes: Bytes = snapshot.get::<Bytes, UnknownBlob>(handle).ok()?;
    CanonicalTribles::validate(bytes.clone()).ok()?;
    Some(bytes)
}

fn columns(archive: &Bytes) -> impl Iterator<Item = (Attribute, Raw)> + '_ {
    archive.chunks_exact(TRIBLE_LEN).map(|trible| {
        (
            trible[16..32].try_into().expect("an attribute is 16 bytes"),
            trible[32..].try_into().expect("a value is 32 bytes"),
        )
    })
}

/// Presence, not validation: hashing every named payload would read the whole
/// pile, and the carry never reads them.
fn resident(snapshot: &PileSnapshot, value: Raw) -> Result<bool> {
    let handle: Inline<Handle<UnknownBlob>> = Inline::new(value);
    snapshot
        .contains_blob(handle)
        .map_err(|error| anyhow!("look up blob {}: {error:?}", hex::encode(value)))
}

/// Both archives of every admitted pair, each once.
fn archives(source: &SourceSurvey) -> BTreeSet<Raw> {
    source
        .admitted()
        .iter()
        .flat_map(|(data, metadata)| [data.raw, metadata.raw])
        .collect()
}

/// The attributes this pile shows to carry handles: those with at least one
/// value that is the hash of a resident blob.
///
/// A 32-byte value that names nothing here is either a lost blob or never was a
/// handle, and the value alone cannot say which. Its attribute can. No value
/// that is not a hash equals the hash of a resident blob, so one hit proves
/// the attribute. An attribute that never resolves in any of the collections
/// asked about stays unknown, and only another holder's copy can tell.
fn handle_attributes(
    snapshot: &PileSnapshot,
    sources: &[SourceSurvey],
) -> Result<BTreeSet<Attribute>> {
    let mut attributes = BTreeSet::new();
    for archive in sources.iter().flat_map(archives) {
        let Some(bytes) = read_archive(snapshot, archive) else {
            continue;
        };
        for (attribute, value) in columns(&bytes) {
            if !attributes.contains(&attribute) && resident(snapshot, value)? {
                attributes.insert(attribute);
            }
        }
    }
    Ok(attributes)
}

/// What one attribute's values come to in one collection.
#[derive(Default)]
struct Column {
    resident: usize,
    absent: usize,
}

/// The blobs behind one collection's admitted pairs, as this pile holds them.
#[derive(Default)]
struct Blobs {
    /// Committed data and metadata archives that cannot be read.
    unreadable: BTreeSet<Raw>,
    /// Named by a readable archive, and resident.
    resident: BTreeSet<Raw>,
    /// Named under a handle attribute by a readable archive, and absent, with
    /// the first place that names it.
    missing: BTreeMap<Raw, (Attribute, Raw)>,
    /// Every attribute, undecided ones included, so that a column which never
    /// resolves is seen rather than passed over.
    columns: BTreeMap<Attribute, Column>,
}

impl Blobs {
    fn of(
        snapshot: &PileSnapshot,
        source: &SourceSurvey,
        handles: &BTreeSet<Attribute>,
    ) -> Result<Self> {
        let mut blobs = Self::default();
        for archive in archives(source) {
            let Some(bytes) = read_archive(snapshot, archive) else {
                blobs.unreadable.insert(archive);
                continue;
            };
            for (attribute, value) in columns(&bytes) {
                let column = blobs.columns.entry(attribute).or_default();
                // An undecided attribute has already been looked up, value by
                // value, and found absent each time.
                let decided = handles.contains(&attribute);
                if decided && resident(snapshot, value)? {
                    column.resident += 1;
                    blobs.resident.insert(value);
                } else {
                    column.absent += 1;
                    if decided {
                        let witness = (attribute, archive);
                        blobs.missing.entry(value).or_insert(witness);
                    }
                }
            }
        }
        Ok(blobs)
    }
}

fn digest<'a>(items: impl IntoIterator<Item = &'a Raw>) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    for item in items {
        hasher.update(item);
    }
    hasher.finalize()
}

fn pairs_digest<'a>(pairs: impl IntoIterator<Item = &'a CommitPair>) -> blake3::Hash {
    digest(
        pairs
            .into_iter()
            .flat_map(|(data, metadata)| [&data.raw, &metadata.raw]),
    )
}

/// A fresh file of sorted lines; an existing one is another run's evidence.
fn write_lines(path: &Path, lines: impl Iterator<Item = String>) -> Result<()> {
    let file =
        std::fs::File::create_new(path).with_context(|| format!("create {}", path.display()))?;
    let mut file = BufWriter::new(file);
    for line in lines {
        writeln!(file, "{line}")?;
    }
    file.flush()?;
    Ok(())
}

fn write_lists(out: &Path, source: &SourceSurvey, blobs: &Blobs) -> Result<()> {
    let file = |kind: &str| out.join(format!("{}.{kind}", handle_hex(source.handle())));
    let pair = |(data, metadata): &CommitPair| {
        format!("{}\t{}", hex::encode(data.raw), hex::encode(metadata.raw))
    };
    write_lines(&file("pairs"), source.admitted().iter().map(pair))?;
    write_lines(&file("unadmitted"), source.unadmitted().iter().map(pair))?;
    write_lines(&file("resident"), blobs.resident.iter().map(hex::encode))?;
    write_lines(
        &file("unreadable"),
        blobs.unreadable.iter().map(hex::encode),
    )?;
    write_lines(
        &file("missing"),
        blobs.missing.iter().map(|(value, (attribute, archive))| {
            format!(
                "{}\t{}\t{}",
                hex::encode(value),
                hex::encode(attribute),
                hex::encode(archive)
            )
        }),
    )?;
    write_lines(
        &file("attributes"),
        blobs.columns.iter().map(|(attribute, column)| {
            format!(
                "{}\t{}\t{}",
                hex::encode(attribute),
                column.resident,
                column.absent
            )
        }),
    )
}

/// Print one checkpoint line per collection.
pub fn run_checkpoint(path: PathBuf, references: Vec<String>, out: Option<PathBuf>) -> Result<()> {
    let wanted: BTreeSet<CollectionHandle> = references
        .iter()
        .map(|reference| parse_collection_handle(reference))
        .collect::<Result<_>>()?;
    // A carry has a target and this has none. The all-zero handle names no
    // descriptor, so as a target it holds nothing; it cannot also be asked about.
    let no_target: CollectionHandle = Inline::new([0; 32]);
    if wanted.contains(&no_target) {
        bail!("the all-zero handle names no collection");
    }
    if let Some(out) = &out {
        std::fs::create_dir_all(out).with_context(|| format!("create {}", out.display()))?;
    }

    let mut pile = Pile::with_host(
        PileFile::open_read_only(&path).map_err(|error| anyhow!("open pile: {error:?}"))?,
        None,
    );
    let snapshot = pile
        .snapshot()
        .map_err(|error| anyhow!("pile snapshot: {error:?}"))?;
    pile.close()
        .map_err(|error| anyhow!("close pile: {error:?}"))?;

    let sources: Vec<CollectionHandle> = wanted.into_iter().collect();
    let survey = migration::survey(&snapshot, &sources, no_target, None)
        .map_err(|error| anyhow!("survey collection records: {error:?}"))?;
    let handles = handle_attributes(&snapshot, survey.sources())?;

    println!(
        "collection\tpolicy\tadmitted\tadmitted_digest\tall\tall_digest\tinvalid\
         \tresident\tresident_digest\tmissing\tunreadable"
    );
    let mut blocked = 0usize;
    for source in survey.sources() {
        let blobs = Blobs::of(&snapshot, source, &handles)?;
        if let Some(out) = &out {
            write_lists(out, source, &blobs)?;
        }
        let all: BTreeSet<&CommitPair> = source.content(Scope::All).collect();
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            handle_hex(source.handle()),
            if source.policy_readable() {
                "readable"
            } else {
                "UNREADABLE"
            },
            source.admitted().len(),
            pairs_digest(source.admitted()),
            all.len(),
            pairs_digest(all),
            source.invalid_signatures(),
            blobs.resident.len(),
            digest(&blobs.resident),
            blobs.missing.len(),
            blobs.unreadable.len(),
        );
        blocked += usize::from(!source.policy_readable() || !blobs.unreadable.is_empty());
    }
    if blocked > 0 {
        bail!(
            "{blocked} of {} collection(s) cannot be carried from this pile as it stands: a \
             policy, or an archive an admitted COMMIT names, is not readable here",
            survey.sources().len()
        );
    }
    Ok(())
}
