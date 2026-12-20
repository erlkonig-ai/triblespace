//! `trible pile collection checkpoint` through the command line.
//!
//! Two scratch piles stand for two hosts. What has to hold: equal content
//! gives equal lines whatever the order it was written in, different content
//! of equal size does not, and a claim whose bytes are absent is named rather
//! than counted as held.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use ed25519_dalek::SigningKey;
use tempfile::TempDir;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::encodings::utf8string::UTF8String;
use triblespace_core::blob::encodings::UnknownBlob;
use triblespace_core::blob::{Blob, IntoBlob};
use triblespace_core::collection::migration::CommitPair;
use triblespace_core::collection::records::{CollectionCommit, CollectionRecord};
use triblespace_core::collection::{
    private_policy, CollectionHandle, CollectionStore, CollectionStoreExt,
};
use triblespace_core::id::Id;
use triblespace_core::inline::encodings::hash::Handle;
use triblespace_core::inline::Inline;
use triblespace_core::macros::{attributes, entity};
use triblespace_core::metadata;
use triblespace_core::repo::pile::Pile;
use triblespace_core::repo::BlobStorePut;
use triblespace_core::trible::Fragment;

const OWNER: [u8; 32] = [9; 32];
const STRANGER: [u8; 32] = [7; 32];

struct Host {
    _dir: TempDir,
    path: PathBuf,
}

impl Host {
    fn new(write: impl FnOnce(&mut Pile)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host.pile");
        std::fs::File::create(&path).unwrap();
        let mut pile = Pile::open(&path).unwrap();
        write(&mut pile);
        pile.close().unwrap();
        Self { _dir: dir, path }
    }

    fn checkpoint(&self, collections: &[CollectionHandle], extra: &[&str]) -> Output {
        checkpoint(&self.path, collections, extra)
    }

    /// The fields of the one line printed for `collection`.
    fn line(&self, collection: CollectionHandle) -> Vec<String> {
        let output = self.checkpoint(&[collection], &[]);
        let stdout = String::from_utf8(output.stdout).unwrap();
        stdout
            .lines()
            .find(|line| line.starts_with(&hex::encode(collection.raw)))
            .unwrap_or_else(|| panic!("no line for the collection in:\n{stdout}"))
            .split('\t')
            .map(str::to_owned)
            .collect()
    }
}

fn checkpoint(path: &Path, collections: &[CollectionHandle], extra: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_trible"));
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if name == "PILE" || name == "PERSONA" || name.starts_with("TRIBLESPACE_") {
            command.env_remove(key);
        }
    }
    command
        .args(["pile", "collection", "checkpoint"])
        .arg(path)
        .args(collections.iter().map(|handle| hex::encode(handle.raw)))
        .args(extra)
        .output()
        .unwrap()
}

// Fields of a checkpoint line.
const POLICY: usize = 1;
const ADMITTED: usize = 2;
const ADMITTED_DIGEST: usize = 3;
const ALL: usize = 4;
const ALL_DIGEST: usize = 5;
const RESIDENT: usize = 7;
const RESIDENT_DIGEST: usize = 8;
const MISSING: usize = 9;
const UNREADABLE: usize = 10;

fn owner() -> SigningKey {
    SigningKey::from_bytes(&OWNER)
}

fn row(tag: u8) -> Fragment {
    entity! { metadata::tag: Id::new([tag; 16]).unwrap() }
}

fn notes(pile: &mut Pile) -> triblespace_core::collection::Collection<SimpleArchive> {
    pile.collection("notes", private_policy(owner().verifying_key()))
        .unwrap()
}

fn notes_with(rows: &[u8]) -> (Host, CollectionHandle) {
    let mut handle = None;
    let host = Host::new(|pile| {
        let collection = notes(pile);
        for tag in rows {
            pile.commit(collection, &owner(), row(*tag)).unwrap();
        }
        handle = Some(collection.handle());
    });
    (host, handle.unwrap())
}

#[test]
fn equal_content_gives_equal_lines_in_any_order() {
    let (sky, collection) = notes_with(&[1, 2, 3]);
    let (stars, same) = notes_with(&[3, 1, 2]);
    assert_eq!(collection, same);

    assert_ne!(
        std::fs::read(&sky.path).unwrap(),
        std::fs::read(&stars.path).unwrap(),
        "the two piles must really be written in a different order"
    );
    let line = sky.line(collection);
    assert_eq!(line, stars.line(collection));
    assert_eq!(line[ADMITTED], "3");
    assert!(sky.checkpoint(&[collection], &[]).status.success());
}

/// Counts are what the cutover had before this command, and they cannot tell
/// these two apart.
#[test]
fn equally_many_different_pairs_do_not_agree() {
    let (sky, collection) = notes_with(&[1, 2, 3]);
    let (stars, _) = notes_with(&[1, 2, 4]);
    let (sky, stars) = (sky.line(collection), stars.line(collection));
    assert_eq!(sky[ADMITTED], stars[ADMITTED]);
    assert_ne!(sky[ADMITTED_DIGEST], stars[ADMITTED_DIGEST]);
}

/// A COMMIT by an author the collection excludes is content no reader sees and
/// no carry takes, so it must not make two holders look different.
#[test]
fn an_unadmitted_commit_is_counted_apart_from_the_content() {
    let (clean, collection) = notes_with(&[1, 2]);
    let host = Host::new(|pile| {
        let collection = notes(pile);
        for tag in [1, 2] {
            pile.commit(collection, &owner(), row(tag)).unwrap();
        }
        pile.commit(collection, &SigningKey::from_bytes(&STRANGER), row(3))
            .unwrap();
    });
    let (clean, host) = (clean.line(collection), host.line(collection));
    assert_eq!(host[ADMITTED], "2");
    assert_eq!(host[ALL], "3");
    assert_eq!(clean[ADMITTED_DIGEST], host[ADMITTED_DIGEST]);
    assert_ne!(clean[ALL_DIGEST], host[ALL_DIGEST]);
}

fn pair_of(fragment: &Fragment) -> CommitPair {
    let data: Blob<SimpleArchive> = fragment.facts().clone().to_blob();
    let metadata: Blob<SimpleArchive> = fragment.metafacts().clone().to_blob();
    (Inline::new(data.get_handle().raw), metadata.get_handle())
}

/// Records travel before their blobs. The claim then agrees with the other
/// holder's, and only the archive's absence says this host cannot carry it.
#[test]
fn a_claim_whose_archive_is_absent_blocks_the_host_that_lacks_it() {
    let (whole, collection) = notes_with(&[1]);
    let host = Host::new(|pile| {
        let collection = notes(pile);
        let (data, metadata) = pair_of(&row(1));
        pile.insert(CollectionRecord::Commit(CollectionCommit::sign(
            &owner(),
            collection.handle(),
            data,
            metadata,
        )))
        .unwrap();
    });
    let (complete, bare) = (whole.line(collection), host.line(collection));
    assert_eq!(complete[ADMITTED_DIGEST], bare[ADMITTED_DIGEST]);
    assert_eq!(complete[UNREADABLE], "0");
    assert_eq!(bare[UNREADABLE], "2", "its data and its metadata archive");

    let output = host.checkpoint(&[collection], &[]);
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("1 of 1 collection(s)"), "{stderr}");
}

attributes! {
    /// A page a note points at. Nothing but these fixtures uses it: a COMMIT's
    /// own metadata already resolves values of `metadata::name`, so that one
    /// would be known to carry handles however the fixture is built.
    checkpoint_test_page: Handle<UTF8String>;
}

fn page(text: &str) -> (Blob<UTF8String>, Fragment) {
    let text: Blob<UTF8String> = text.to_owned().to_blob();
    let named = text.get_handle();
    (text, entity! { checkpoint_test_page: named })
}

/// Two notes, each naming a page. `resident` pages travelled with them.
fn pages(resident: &[&str]) -> Host {
    Host::new(|pile| {
        let notes = notes(pile);
        for text in ["first page", "second page"] {
            let (blob, note) = page(text);
            if resident.contains(&text) {
                pile.put::<UTF8String, _>(blob).unwrap();
            }
            pile.commit(notes, &owner(), note).unwrap();
        }
    })
}

fn read_list(out: &Path, collection: CollectionHandle, kind: &str) -> Vec<String> {
    let path = out.join(format!("{}.{kind}", hex::encode(collection.raw)));
    let text = std::fs::read_to_string(path).unwrap();
    text.lines().map(str::to_owned).collect()
}

/// `adopt` signs a claim whether or not the page it names is here. The pairs
/// agree, so the missing page has to be said, and said by name.
#[test]
fn a_missing_named_blob_is_listed_even_without_another_holder() {
    let (_, collection) = notes_with(&[]);
    let whole = pages(&["first page", "second page"]);
    let lacking = pages(&["first page"]);
    let out = tempfile::tempdir().unwrap();
    let output = lacking.checkpoint(&[collection], &["--out", out.path().to_str().unwrap()]);
    assert!(output.status.success(), "reported, not refused");

    let (whole, line) = (whole.line(collection), lacking.line(collection));
    assert_eq!(whole[ADMITTED_DIGEST], line[ADMITTED_DIGEST]);
    assert_eq!(whole[MISSING], "0");
    assert_eq!(line[MISSING], "1");
    assert_ne!(whole[RESIDENT_DIGEST], line[RESIDENT_DIGEST]);

    // The first page is what shows that the attribute carries handles.
    let second = hex::encode(page("second page").0.get_handle().raw);
    let witness = format!(
        "{second}\t{}\t{}",
        hex::encode(<[u8; 16]>::from(checkpoint_test_page.id())),
        hex::encode(pair_of(&page("second page").1).0.raw)
    );
    assert_eq!(read_list(out.path(), collection, "missing"), [witness]);
}

/// The limit of the rule above, on purpose: where an attribute never resolves,
/// nothing here says it names blobs. The other holder's line does.
#[test]
fn an_attribute_that_never_resolves_shows_only_against_another_holder() {
    let (_, collection) = notes_with(&[]);
    let whole = pages(&["first page", "second page"]).line(collection);
    let bare = pages(&[]);
    let none = bare.line(collection);
    assert_eq!(none[MISSING], "0");
    assert_ne!(whole[RESIDENT], none[RESIDENT]);

    // Undecided, and shown as such: two values, neither of them resident.
    let out = tempfile::tempdir().unwrap();
    bare.checkpoint(&[collection], &["--out", out.path().to_str().unwrap()]);
    let attribute = hex::encode(<[u8; 16]>::from(checkpoint_test_page.id()));
    let columns = read_list(out.path(), collection, "attributes");
    assert!(
        columns.contains(&format!("{attribute}\t0\t2")),
        "{columns:?}"
    );
}

/// Whole tribles are not enough. A repeated row has the right length and the
/// right hash, and the carry's reader still refuses it.
#[test]
fn an_archive_that_is_not_canonical_is_unreadable() {
    let (_, collection) = notes_with(&[]);
    let host = Host::new(|pile| {
        let notes = notes(pile);
        let (_, metadata) = pair_of(&row(1));
        let once: Blob<SimpleArchive> = row(1).facts().clone().to_blob();
        let twice = [&once.bytes[..], &once.bytes[..]].concat();
        let twice: Blob<UnknownBlob> = Blob::new(twice.into());
        let data = Inline::new(pile.put::<UnknownBlob, _>(twice).unwrap().raw);
        pile.commit(notes, &owner(), row(1)).unwrap();
        pile.insert(CollectionRecord::Commit(CollectionCommit::sign(
            &owner(),
            notes.handle(),
            data,
            metadata,
        )))
        .unwrap();
    });
    assert_eq!(host.line(collection)[UNREADABLE], "1");
    assert!(!host.checkpoint(&[collection], &[]).status.success());
}

#[test]
fn the_all_zero_handle_is_refused_rather_than_skipped() {
    let (host, collection) = notes_with(&[1]);
    let zero: CollectionHandle = Inline::new([0; 32]);
    let output = host.checkpoint(&[collection, zero], &[]);
    assert!(!output.status.success());
}

/// A collection this pile has never heard of has no readable policy. It is
/// reported and refused, not passed over.
#[test]
fn an_unknown_collection_is_refused_by_name() {
    let (host, _) = notes_with(&[1]);
    let unknown: CollectionHandle = Inline::new([0xAB; 32]);
    let line = host.line(unknown);
    assert_eq!(line[POLICY], "UNREADABLE");
    assert_eq!(line[ADMITTED], "0");
    assert!(!host.checkpoint(&[unknown], &[]).status.success());
}

#[test]
fn lists_are_sorted_and_kept_and_the_pile_is_not_written() {
    let (host, collection) = notes_with(&[1, 2]);
    let before = std::fs::read(&host.path).unwrap();
    let mut permissions = std::fs::metadata(&host.path).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&host.path, permissions).unwrap();

    let out = tempfile::tempdir().unwrap();
    let extra = ["--out", out.path().to_str().unwrap()];
    assert!(host.checkpoint(&[collection], &extra).status.success());
    let mut expected: Vec<String> = [1, 2]
        .into_iter()
        .map(|tag| {
            let (data, metadata) = pair_of(&row(tag));
            format!("{}\t{}", hex::encode(data.raw), hex::encode(metadata.raw))
        })
        .collect();
    expected.sort();
    assert_eq!(read_list(out.path(), collection, "pairs"), expected);

    let again = host.checkpoint(&[collection], &extra);
    assert!(!again.status.success(), "a second run must not overwrite");
    assert_eq!(before, std::fs::read(&host.path).unwrap());
}
