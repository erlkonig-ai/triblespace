//! The cutover's key switch: the retired Ed25519 key moves from `self.key`
//! to `self.ed25519.key`, and the prepared ML-DSA-44 key moves from
//! `self.key.next` to `self.key`.
//!
//! Three names in one directory take part: **K** = [`KEY_NAME`],
//! **E** = [`RETIRED_NAME`] and **N** = [`NEXT_NAME`]. Each present name is
//! classed by what it holds, never by its name: **old** is an untyped Ed25519
//! key whose public key is the manifest's old public key, **new** is a typed
//! ML-DSA-44 key whose handle is the manifest's new handle, and anything else
//! is **other**. Five states are recognised:
//!
//! | # | K | E | N | forward | rollback |
//! |---|---|---|---|---|---|
//! | 1 | old | absent | new | link K to E | (done) |
//! | 2 | old, E's inode | old | new | unlink K | unlink E |
//! | 3 | absent | old | new | link N to K | link E to K |
//! | 4 | new, N's inode | old | new | unlink N | unlink K |
//! | 5 | new | old | absent | (done) | link K to N |
//!
//! Every step is a no-replace `linkat`, or an `unlinkat` of a name whose
//! inode another name, classed as the same key, still holds. Nothing is
//! written over a name, no key is created, and no name other than K, E and N
//! is touched. Anything outside the table stops the switch with every file as
//! found.
//!
//! State 3 is reached in both directions, so the direction is never read from
//! the files. It is the last intent in the cutover journal
//! ([`JOURNAL_NAME`], beside K). The journal is created like a key file and
//! every record is appended and synced before the switch acts on it. Every
//! record carries the digest M of the frozen manifest. A journal that cannot
//! be read, has a partial last line, a line that does not parse, or a record
//! under another M reads as unknown, and unknown blocks every action. A
//! missing journal means nothing has started; only [`init`] creates one.
//!
//! After a `forward-only` record (the decision D), [`intend`] refuses a
//! rollback. The absence of D never authorises a rollback: a rollback intent
//! names who authorised it, and deciding that is not this module's job.
//!
//! Every action holds the parent directory's exclusive `flock` (the one key
//! conversions take) across its journal reads, appends, syncs and file
//! steps, and re-reads the journal and re-classes the three names before
//! every step, including the first one after a restart.
//!
//! Unix only. A process that changes these names without the lock is not
//! covered beyond what the identity checks right before each step catch.

use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::{self, Write};
use std::ops::ControlFlow;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

use super::{
    parse_typed, read_private_bytes, signer_handle, write_new_file, Error, ParentDirectory,
    ENCODED_SEED_LEN,
};
use crate::signing::SCHEME_ML_DSA_44;

/// K: the active key name.
pub const KEY_NAME: &str = "self.key";
/// E: the name the retired Ed25519 key keeps, byte for byte.
pub const RETIRED_NAME: &str = "self.ed25519.key";
/// N: the name of the prepared new key.
pub const NEXT_NAME: &str = "self.key.next";
/// The cutover journal beside K.
pub const JOURNAL_NAME: &str = "self.key.cutover";
/// The first line of a manifest.
pub const MANIFEST_VERSION_LINE: &str = "triblespace-key-cutover-manifest-v1";

const MAX_MANIFEST_LEN: u64 = 1 << 20;
const MAX_JOURNAL_LEN: u64 = 1 << 20;
const MAX_TOKEN_LEN: usize = 128;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why the switch did not act.
#[derive(Debug)]
pub enum SwitchError {
    /// A key-file level failure (opening the directory, the lock, a sync).
    Key(Error),
    /// The manifest could not be read, or lacks what the switch needs.
    Manifest { reason: String },
    /// The directory given is not the one the manifest names for this host.
    DirectoryMismatch { given: PathBuf, manifest: PathBuf },
    /// No journal exists: nothing has started. Only [`init`] creates one.
    NoJournal,
    /// [`init`] found a journal already there.
    JournalExists,
    /// The journal reads as unknown. Nothing was changed.
    JournalUnknown { reason: String },
    /// The journal holds no intent yet.
    NoIntent,
    /// The three names are not in a state of the table.
    Unrecognised(Observation),
    /// The journal holds `forward-only`: a rollback is refused.
    ForwardOnly,
    /// `forward-only` needs a forward intent and the files at state 5.
    NotSwitched(Observation),
    /// A name's inode changed between classing and the step.
    Changed { name: &'static str },
    /// An appended journal record could not be written or synced.
    Journal {
        operation: &'static str,
        source: io::Error,
    },
    /// A name for a record is empty, too long or has other characters than
    /// `A-Z a-z 0-9 . _ - @`.
    InvalidToken { token: String },
    /// The system clock is before 1970.
    Clock,
    /// Not built yet.
    Unimplemented,
}

impl fmt::Display for SwitchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key(error) => write!(f, "{error}"),
            Self::Manifest { reason } => write!(f, "manifest: {reason}"),
            Self::DirectoryMismatch { given, manifest } => write!(
                f,
                "directory {} is not the manifest's {}",
                given.display(),
                manifest.display()
            ),
            Self::NoJournal => write!(
                f,
                "no cutover journal: nothing has started; `init` creates one at state 1"
            ),
            Self::JournalExists => write!(f, "a cutover journal already exists"),
            Self::JournalUnknown { reason } => write!(
                f,
                "the cutover journal reads as unknown ({reason}); nothing was changed"
            ),
            Self::NoIntent => write!(f, "the cutover journal holds no intent yet"),
            Self::Unrecognised(observation) => write!(
                f,
                "the key names are in no state of the switch ({observation}); nothing was changed"
            ),
            Self::ForwardOnly => write!(
                f,
                "the cutover journal holds forward-only: a rollback is refused"
            ),
            Self::NotSwitched(observation) => write!(
                f,
                "forward-only needs a forward intent and the files at state 5 ({observation})"
            ),
            Self::Changed { name } => write!(
                f,
                "{name} changed between classing and the step; nothing more was changed"
            ),
            Self::Journal { operation, source } => {
                write!(f, "failed to {operation} the cutover journal: {source}")
            }
            Self::InvalidToken { token } => write!(f, "invalid name for a record: {token:?}"),
            Self::Clock => write!(f, "the system clock is before 1970"),
            Self::Unimplemented => write!(f, "not implemented"),
        }
    }
}

impl std::error::Error for SwitchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Key(error) => Some(error),
            Self::Journal { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<Error> for SwitchError {
    fn from(error: Error) -> Self {
        Self::Key(error)
    }
}

// ---------------------------------------------------------------------------
// The manifest
// ---------------------------------------------------------------------------

/// The part of a frozen cutover manifest one host's switch reads.
///
/// This is a rehearsal format: the cutover's real manifest also carries the
/// hold list, the root map and each shared collection's holders and adopter,
/// and its shape is not settled. A manifest whose first line is not exactly
/// [`MANIFEST_VERSION_LINE`] is refused, so a later format is never misread.
///
/// A rehearsal manifest is UTF-8 text, one item per line, each line ending in `\n`:
///
/// ```text
/// triblespace-key-cutover-manifest-v1
/// coordinator NAME
/// host NAME dir ABSOLUTE-PATH old-ed25519 HEX64 new-handle HEX64
/// ```
///
/// with one `host` row per host. Other lines are covered by the digest and
/// otherwise ignored. M is the BLAKE3 digest of the whole file, so any change
/// to it is another manifest.
#[derive(Clone, Debug)]
pub struct Manifest {
    digest: [u8; 32],
    coordinator: String,
    host: String,
    dir: PathBuf,
    old_public: [u8; 32],
    new_handle: [u8; 32],
}

impl Manifest {
    /// Read a manifest file and select `host`'s row.
    pub fn load(path: &Path, host: &str) -> Result<Self, SwitchError> {
        let _ = (path, host, MAX_MANIFEST_LEN);
        Err(SwitchError::Unimplemented)
    }

    /// Parse manifest bytes and select `host`'s row.
    pub fn parse(bytes: &[u8], host: &str) -> Result<Self, SwitchError> {
        let _ = (bytes, host);
        Err(SwitchError::Unimplemented)
    }

    /// M: the BLAKE3 digest of the whole manifest.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    pub fn coordinator(&self) -> &str {
        &self.coordinator
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    /// The directory holding K, E, N and the journal.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The old key's Ed25519 public key.
    pub fn old_public(&self) -> [u8; 32] {
        self.old_public
    }

    /// The new key's handle.
    pub fn new_handle(&self) -> [u8; 32] {
        self.new_handle
    }
}

// ---------------------------------------------------------------------------
// Observation of the three names
// ---------------------------------------------------------------------------

/// A file's device and inode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inode {
    pub dev: u64,
    pub ino: u64,
}

/// What one of K, E and N holds, against the manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Class {
    Absent,
    /// The manifest's old Ed25519 key, untyped.
    Old(Inode),
    /// The manifest's new ML-DSA-44 key, typed.
    New(Inode),
    /// Anything else; the reason names the class of the finding, never key
    /// bytes.
    Other(String),
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => f.write_str("absent"),
            Self::Old(inode) => write!(f, "old (inode {})", inode.ino),
            Self::New(inode) => write!(f, "new (inode {})", inode.ino),
            Self::Other(reason) => write!(f, "other: {reason}"),
        }
    }
}

/// K, E and N as classed at one moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    pub key: Class,
    pub retired: Class,
    pub next: Class,
}

impl fmt::Display for Observation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{KEY_NAME} {}, {RETIRED_NAME} {}, {NEXT_NAME} {}",
            self.key, self.retired, self.next
        )
    }
}

/// A state of the switch table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    One = 1,
    Two = 2,
    Three = 3,
    Four = 4,
    Five = 5,
}

impl State {
    pub fn number(self) -> u8 {
        self as u8
    }

    fn from_number(number: u8) -> Option<Self> {
        match number {
            1 => Some(Self::One),
            2 => Some(Self::Two),
            3 => Some(Self::Three),
            4 => Some(Self::Four),
            5 => Some(Self::Five),
            _ => None,
        }
    }
}

impl Observation {
    /// The table state these names are in, if any.
    pub fn state(&self) -> Option<State> {
        None
    }
}

// ---------------------------------------------------------------------------
// The journal
// ---------------------------------------------------------------------------

/// The direction of an intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Forward,
    Rollback,
}

/// One journal record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    /// The journal was created, with the files at state 1.
    Init,
    /// Walk forward to state 5.
    IntentForward,
    /// Walk back to state 1, authorised by the named party.
    IntentRollback { authorised_by: String },
    /// About to take the step from one state to the next. An audit record:
    /// the state is always read from the files.
    Step { from: State, to: State },
    /// The decision D: from now on only forward.
    ForwardOnly,
}

/// A readable journal's records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Journal {
    pub records: Vec<Record>,
}

impl Journal {
    /// The direction of the last intent.
    pub fn direction(&self) -> Option<Direction> {
        self.records.iter().rev().find_map(|record| match record {
            Record::IntentForward => Some(Direction::Forward),
            Record::IntentRollback { .. } => Some(Direction::Rollback),
            _ => None,
        })
    }

    /// Whether the journal holds the decision D.
    pub fn forward_only(&self) -> bool {
        self.records
            .iter()
            .any(|record| matches!(record, Record::ForwardOnly))
    }
}

/// What reading the journal gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalReading {
    Absent,
    Unknown { reason: String },
    Known(Journal),
}

/// The journal and the names, read under the lock, nothing changed.
#[derive(Clone, Debug)]
pub struct Status {
    pub journal: JournalReading,
    pub observation: Observation,
}

/// An intent to append.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Intent {
    Forward,
    /// The coordinator's decision, naming who authorised it.
    Rollback {
        authorised_by: String,
    },
}

/// A point where a test hook runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Point {
    /// A journal record has been written and is about to be synced. A
    /// `Break` stands for a failed sync.
    JournalSync,
    /// The step record is synced; the step has not been taken. A `Break`
    /// stops the walk here.
    Recorded { from: State, to: State },
    /// The step has been taken and the directory synced. A `Break` stops the
    /// walk here.
    Stepped { from: State, to: State },
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

/// Read the journal and class the names, under the lock, changing nothing.
pub fn status(dir: &Path, manifest: &Manifest) -> Result<Status, SwitchError> {
    let _ = (dir, manifest);
    Err(SwitchError::Unimplemented)
}

/// Create the journal with its `init` record. The files must be at state 1
/// and no journal may exist.
pub fn init(dir: &Path, manifest: &Manifest) -> Result<(), SwitchError> {
    let _ = (dir, manifest);
    Err(SwitchError::Unimplemented)
}

/// Append an intent. The journal must be known and the files in a state of
/// the table. A rollback is refused once the journal holds `forward-only`.
pub fn intend(dir: &Path, manifest: &Manifest, intent: &Intent) -> Result<(), SwitchError> {
    intend_with_hook(dir, manifest, intent, |_| ControlFlow::Continue(()))
}

pub(crate) fn intend_with_hook<F>(
    dir: &Path,
    manifest: &Manifest,
    intent: &Intent,
    hook: F,
) -> Result<(), SwitchError>
where
    F: FnMut(Point) -> ControlFlow<()>,
{
    let _ = (dir, manifest, intent, hook);
    Err(SwitchError::Unimplemented)
}

/// Walk to the state the journal's last intent asks for: 5 forward, 1 back.
/// Returns the state reached.
pub fn run(dir: &Path, manifest: &Manifest) -> Result<State, SwitchError> {
    match run_with_hook(dir, manifest, |_| ControlFlow::Continue(()))? {
        Some(state) => Ok(state),
        None => unreachable!("an uninterrupted walk always finishes or fails"),
    }
}

/// [`run`], with a hook; `Ok(None)` when the hook stopped the walk.
pub(crate) fn run_with_hook<F>(
    dir: &Path,
    manifest: &Manifest,
    hook: F,
) -> Result<Option<State>, SwitchError>
where
    F: FnMut(Point) -> ControlFlow<()>,
{
    let _ = (dir, manifest, hook);
    Err(SwitchError::Unimplemented)
}

/// Append the decision D (`forward-only`). Needs a forward intent and the
/// files at state 5. Returns `false` when the journal already held it.
pub fn decide_forward_only(dir: &Path, manifest: &Manifest) -> Result<bool, SwitchError> {
    let _ = (dir, manifest);
    Err(SwitchError::Unimplemented)
}

// Items the implementation uses; referenced so the stub builds cleanly.
#[allow(dead_code)]
fn unused() {
    let _ = (
        parse_typed as fn(&[u8], &Path) -> Result<crate::signing::Signer, Error>,
        read_private_bytes as fn(File, &Path) -> Result<Zeroizing<Vec<u8>>, Error>,
        signer_handle as fn(&crate::signing::Signer) -> [u8; 32],
        ENCODED_SEED_LEN,
        SCHEME_ML_DSA_44,
        MAX_JOURNAL_LEN,
        MAX_TOKEN_LEN,
        State::from_number,
    );
    let _ = |_: &ParentDirectory, _: &SigningKey| ();
    let _ = SystemTime::now().duration_since(UNIX_EPOCH);
    let _ = |file: &File| file.metadata().map(|m| m.ino());
    let _ = |out: &mut Vec<u8>| out.write_all(b"");
    let _ = OsStr::new("");
    let _ = write_new_file::<fn(&OsStr)>;
}

#[cfg(test)]
mod tests;
