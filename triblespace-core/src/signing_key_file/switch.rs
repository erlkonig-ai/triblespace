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
//! A journal line or a key name that is visible is not necessarily durable:
//! an earlier invocation may have written it and then failed to sync it.
//! So [`run`] and [`decide_forward_only`], the two actions whose success
//! acknowledges something, first sync the journal they read and the parent
//! directory, and act on nothing they read before both syncs succeed. A
//! failed journal sync there reads as unknown. [`status`] only observes and
//! syncs nothing. An append that would grow the journal past the 1 MiB its
//! reader accepts is refused before anything is written.
//!
//! Unix only. A process that changes these names without the lock is not
//! covered beyond what the identity checks right before each step catch.

use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::ops::ControlFlow;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

use super::{
    check_private_file, parse_typed, read_private_bytes, signer_handle, write_new_file, Error,
    Operation, ParentDirectory, ENCODED_SEED_LEN,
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
/// The longest journal the switch reads; an append never passes it.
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
    /// The three names are not in a state of the table, or not as the
    /// previous step of the same walk left them.
    Unrecognised(Observation),
    /// The journal holds `forward-only`: a rollback is refused.
    ForwardOnly,
    /// `forward-only` needs a forward intent and the files at state 5.
    NotSwitched(Observation),
    /// A name's inode changed between classing and the step.
    Changed { name: &'static str },
    /// Appending a record would grow the journal past the length its reader
    /// accepts. Nothing was written.
    JournalFull { length: u64 },
    /// An appended journal record could not be written or synced.
    Journal {
        operation: &'static str,
        source: io::Error,
    },
    /// A name for a record is empty, too long or has other characters than
    /// `A-Z a-z 0-9 . _ - @`.
    InvalidToken { token: String },
    /// A link or unlink of a key name failed.
    Step {
        operation: &'static str,
        name: &'static str,
        source: io::Error,
    },
    /// The system clock is before 1970.
    Clock,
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
                "the key names are in no state of the switch, or not as the last step left them ({observation}); nothing was changed"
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
            Self::JournalFull { length } => write!(
                f,
                "the cutover journal holds {length} bytes and one more record would pass {MAX_JOURNAL_LEN}; nothing was written"
            ),
            Self::Journal { operation, source } => {
                write!(f, "failed to {operation} the cutover journal: {source}")
            }
            Self::InvalidToken { token } => write!(f, "invalid name for a record: {token:?}"),
            Self::Step {
                operation,
                name,
                source,
            } => write!(f, "failed to {operation} {name}: {source}"),
            Self::Clock => write!(f, "the system clock is before 1970"),
        }
    }
}

impl std::error::Error for SwitchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Key(error) => Some(error),
            Self::Journal { source, .. } | Self::Step { source, .. } => Some(source),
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
        let failed = |error: io::Error| SwitchError::Manifest {
            reason: format!("failed to read {}: {error}", path.display()),
        };
        let file = File::open(path).map_err(failed)?;
        let mut bytes = Vec::new();
        file.take(MAX_MANIFEST_LEN + 1)
            .read_to_end(&mut bytes)
            .map_err(failed)?;
        Self::parse(&bytes, host)
    }

    /// Parse manifest bytes and select `host`'s row.
    pub fn parse(bytes: &[u8], host: &str) -> Result<Self, SwitchError> {
        let refuse = |reason: &str| SwitchError::Manifest {
            reason: reason.to_owned(),
        };
        if bytes.len() as u64 > MAX_MANIFEST_LEN {
            return Err(refuse("longer than 1 MiB"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| refuse("not UTF-8"))?;
        let Some(body) = text.strip_suffix('\n') else {
            return Err(refuse("the last line does not end in a newline"));
        };
        let mut lines = body.split('\n');
        if lines.next() != Some(MANIFEST_VERSION_LINE) {
            return Err(refuse(&format!(
                "the first line is not exactly {MANIFEST_VERSION_LINE}"
            )));
        }
        let mut coordinator = None;
        let mut row = None;
        for line in lines {
            let fields: Vec<&str> = line.split(' ').collect();
            match fields.as_slice() {
                ["coordinator", name] => {
                    if !is_token(name) {
                        return Err(refuse("a coordinator name with other characters"));
                    }
                    if coordinator.replace(name.to_string()).is_some() {
                        return Err(refuse("more than one coordinator line"));
                    }
                }
                ["coordinator", ..] => {
                    return Err(refuse("a coordinator line that does not parse"));
                }
                ["host", name, "dir", dir, "old-ed25519", old, "new-handle", new] => {
                    if !is_token(name) {
                        return Err(refuse("a host name with other characters"));
                    }
                    let dir = Path::new(dir);
                    if !dir.is_absolute() {
                        return Err(refuse("a host directory that is not absolute"));
                    }
                    let old = decode_hex32(old)
                        .ok_or_else(|| refuse("an old-ed25519 that is not 64 hex digits"))?;
                    let new = decode_hex32(new)
                        .ok_or_else(|| refuse("a new-handle that is not 64 hex digits"))?;
                    if *name == host && row.replace((dir.to_owned(), old, new)).is_some() {
                        return Err(refuse("more than one row for this host"));
                    }
                }
                ["host", ..] => return Err(refuse("a host line that does not parse")),
                _ => {}
            }
        }
        let coordinator = coordinator.ok_or_else(|| refuse("no coordinator line"))?;
        let (dir, old_public, new_handle) =
            row.ok_or_else(|| refuse(&format!("no row for host {host:?}")))?;
        Ok(Self {
            digest: *blake3::hash(bytes).as_bytes(),
            coordinator,
            host: host.to_owned(),
            dir,
            old_public,
            new_handle,
        })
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
        use Class::{Absent, New, Old};
        match (&self.key, &self.retired, &self.next) {
            (Old(_), Absent, New(_)) => Some(State::One),
            (Old(key), Old(retired), New(_)) if key == retired => Some(State::Two),
            (Absent, Old(_), New(_)) => Some(State::Three),
            (New(key), Old(_), New(next)) if key == next => Some(State::Four),
            (New(_), Old(_), Absent) => Some(State::Five),
            _ => None,
        }
    }

    fn class(&self, name: Name) -> &Class {
        match name {
            Name::Key => &self.key,
            Name::Retired => &self.retired,
            Name::Next => &self.next,
        }
    }

    fn class_mut(&mut self, name: Name) -> &mut Class {
        match name {
            Name::Key => &mut self.key,
            Name::Retired => &mut self.retired,
            Name::Next => &mut self.next,
        }
    }
}

impl Class {
    fn inode(&self) -> Option<Inode> {
        match self {
            Self::Old(inode) | Self::New(inode) => Some(*inode),
            Self::Absent | Self::Other(_) => None,
        }
    }
}

/// One of K, E and N.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Name {
    Key,
    Retired,
    Next,
}

impl Name {
    fn as_str(self) -> &'static str {
        match self {
            Self::Key => KEY_NAME,
            Self::Retired => RETIRED_NAME,
            Self::Next => NEXT_NAME,
        }
    }
}

/// The file the names of the table may be. Reads the inode from the opened
/// file, then its bytes with the key loaders' private-file checks.
fn decode_key(file: File, path: &Path) -> Result<(Inode, Zeroizing<Vec<u8>>), Error> {
    let metadata = file
        .metadata()
        .map_err(|source| Error::io(Operation::Inspect, path, source))?;
    let inode = Inode {
        dev: metadata.dev(),
        ino: metadata.ino(),
    };
    Ok((inode, read_private_bytes(file, path)?))
}

/// Class one name by what it holds, against the manifest.
fn class_of(parent: &ParentDirectory, dir: &Path, name: Name, manifest: &Manifest) -> Class {
    let path = dir.join(name.as_str());
    let (inode, bytes) = match parent.load_with(OsStr::new(name.as_str()), &path, decode_key) {
        Ok(found) => found,
        Err(error) if error.is_not_found() => return Class::Absent,
        Err(error) => return Class::Other(error.to_string()),
    };
    match parse_typed(&bytes, &path) {
        Ok(signer) => {
            if signer.scheme() == SCHEME_ML_DSA_44 && signer_handle(&signer) == manifest.new_handle
            {
                Class::New(inode)
            } else {
                Class::Other("a typed key that is not the manifest's new key".to_owned())
            }
        }
        Err(Error::LegacyUntyped { .. }) => {
            let mut seed = Zeroizing::new([0u8; 32]);
            if bytes.len() != ENCODED_SEED_LEN
                || hex::decode_to_slice(&bytes[..], &mut seed[..]).is_err()
            {
                return Class::Other("not a key file".to_owned());
            }
            let key = SigningKey::from_bytes(&seed);
            if key.verifying_key().to_bytes() == manifest.old_public {
                Class::Old(inode)
            } else {
                Class::Other("an Ed25519 key that is not the manifest's old key".to_owned())
            }
        }
        Err(_) => Class::Other("not a key file".to_owned()),
    }
}

fn observe(parent: &ParentDirectory, dir: &Path, manifest: &Manifest) -> Observation {
    Observation {
        key: class_of(parent, dir, Name::Key, manifest),
        retired: class_of(parent, dir, Name::Retired, manifest),
        next: class_of(parent, dir, Name::Next, manifest),
    }
}

/// One step of the table.
#[derive(Clone, Copy, Debug)]
enum Action {
    /// A no-replace link of `from`'s file to the absent `to`.
    Link { from: Name, to: Name },
    /// An unlink of `name`, whose file `alias` also names.
    Unlink { name: Name, alias: Name },
}

/// The step from `state` in `direction`, and the state it leads to.
fn step(state: State, direction: Direction) -> Option<(Action, State)> {
    use Action::{Link, Unlink};
    use Name::{Key, Next, Retired};
    match (direction, state) {
        (Direction::Forward, State::One) => Some((
            Link {
                from: Key,
                to: Retired,
            },
            State::Two,
        )),
        (Direction::Forward, State::Two) => Some((
            Unlink {
                name: Key,
                alias: Retired,
            },
            State::Three,
        )),
        (Direction::Forward, State::Three) => Some((
            Link {
                from: Next,
                to: Key,
            },
            State::Four,
        )),
        (Direction::Forward, State::Four) => Some((
            Unlink {
                name: Next,
                alias: Key,
            },
            State::Five,
        )),
        (Direction::Forward, State::Five) => None,
        (Direction::Rollback, State::Five) => Some((
            Link {
                from: Key,
                to: Next,
            },
            State::Four,
        )),
        (Direction::Rollback, State::Four) => Some((
            Unlink {
                name: Key,
                alias: Next,
            },
            State::Three,
        )),
        (Direction::Rollback, State::Three) => Some((
            Link {
                from: Retired,
                to: Key,
            },
            State::Two,
        )),
        (Direction::Rollback, State::Two) => Some((
            Unlink {
                name: Retired,
                alias: Key,
            },
            State::One,
        )),
        (Direction::Rollback, State::One) => None,
    }
}

impl Action {
    /// What the names hold after this step, from what they held before.
    fn predict(self, before: &Observation) -> Observation {
        let mut after = before.clone();
        match self {
            Self::Link { from, to } => *after.class_mut(to) = before.class(from).clone(),
            Self::Unlink { name, .. } => *after.class_mut(name) = Class::Absent,
        }
        after
    }

    /// Take the step, after checking right before it that every name it
    /// relies on still is the inode `observed` classed.
    fn take(self, parent: &ParentDirectory, observed: &Observation) -> Result<(), SwitchError> {
        let identity = |name: Name| -> Result<Option<Inode>, SwitchError> {
            parent
                .file_identity(OsStr::new(name.as_str()))
                .map(|found| found.map(|(dev, ino)| Inode { dev, ino }))
                .map_err(|source| SwitchError::Step {
                    operation: "inspect",
                    name: name.as_str(),
                    source,
                })
        };
        let expect = |name: Name, inode: Option<Inode>| -> Result<(), SwitchError> {
            if inode.is_none() || identity(name)? != inode {
                return Err(SwitchError::Changed {
                    name: name.as_str(),
                });
            }
            Ok(())
        };
        match self {
            Self::Link { from, to } => {
                expect(from, observed.class(from).inode())?;
                if identity(to)?.is_some() {
                    return Err(SwitchError::Changed { name: to.as_str() });
                }
                match parent.install(OsStr::new(from.as_str()), OsStr::new(to.as_str())) {
                    Ok(()) => Ok(()),
                    Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
                        Err(SwitchError::Changed { name: to.as_str() })
                    }
                    Err(source) => Err(SwitchError::Step {
                        operation: "link",
                        name: to.as_str(),
                        source,
                    }),
                }
            }
            Self::Unlink { name, alias } => {
                let inode = observed.class(name).inode();
                if observed.class(alias).inode() != inode {
                    return Err(SwitchError::Unrecognised(observed.clone()));
                }
                expect(name, inode)?;
                expect(alias, inode)?;
                parent
                    .remove(OsStr::new(name.as_str()))
                    .map_err(|source| SwitchError::Step {
                        operation: "unlink",
                        name: name.as_str(),
                        source,
                    })
            }
        }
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
    /// C3: this host's checkpoint of `collection`, by its digest.
    Checkpoint {
        collection: String,
        digest: [u8; 32],
    },
    /// C3: this host is the designated adopter of `collection` and holds
    /// every adoption input.
    AdopterReady { collection: String },
}

/// Evidence a host records before the decision D (C3). The switch itself
/// never reads it; the coordinator's preflight does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Evidence {
    Checkpoint {
        collection: String,
        digest: [u8; 32],
    },
    AdopterReady {
        collection: String,
    },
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
    /// A journal that was read is about to be synced before the switch relies
    /// on it. A `Break` stands for a failed sync.
    ReadSync,
    /// The parent directory is about to be synced. A `Break` stands for a
    /// failed sync.
    DirectorySync,
}

impl fmt::Display for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Init => f.write_str("init v1"),
            Self::IntentForward => f.write_str("intent forward"),
            Self::IntentRollback { authorised_by } => {
                write!(f, "intent rollback {authorised_by}")
            }
            Self::Step { from, to } => write!(f, "step {} {}", from.number(), to.number()),
            Self::ForwardOnly => f.write_str("forward-only"),
            Self::Checkpoint { collection, digest } => {
                write!(f, "checkpoint {collection} {}", hex::encode_upper(digest))
            }
            Self::AdopterReady { collection } => write!(f, "adopter-ready {collection}"),
        }
    }
}

/// A name for a record or a manifest row: 1 to 128 of `A-Z a-z 0-9 . _ - @`.
fn is_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_TOKEN_LEN
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-@".contains(&byte))
}

fn decode_hex32(text: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    (text.len() == 64 && hex::decode_to_slice(text, &mut out).is_ok()).then_some(out)
}

/// 64 upper-case hex digits, as the journal writes them.
fn decode_hex_upper32(text: &str) -> Option<[u8; 32]> {
    if text.bytes().any(|byte| byte.is_ascii_lowercase()) {
        return None;
    }
    decode_hex32(text)
}

/// The journal file: the key loaders' private-file checks, mode exactly
/// 0600, at most [`MAX_JOURNAL_LEN`] bytes.
fn decode_journal(file: File, path: &Path) -> Result<(Inode, Vec<u8>), Error> {
    let length = check_private_file(&file, path)?;
    let metadata = file
        .metadata()
        .map_err(|source| Error::io(Operation::Inspect, path, source))?;
    let mode = metadata.mode() & 0o777;
    if mode != 0o600 {
        return Err(Error::InsecurePermissions {
            path: path.to_owned(),
            mode,
        });
    }
    if length > MAX_JOURNAL_LEN {
        return Err(Error::InvalidFormat {
            path: path.to_owned(),
        });
    }
    let mut bytes = Vec::with_capacity(length as usize);
    file.take(MAX_JOURNAL_LEN + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| Error::io(Operation::Read, path, source))?;
    if bytes.len() as u64 > MAX_JOURNAL_LEN {
        return Err(Error::InvalidFormat {
            path: path.to_owned(),
        });
    }
    let inode = Inode {
        dev: metadata.dev(),
        ino: metadata.ino(),
    };
    Ok((inode, bytes))
}

/// Parse journal bytes strictly; any failure is the reason it reads unknown.
fn parse_journal(bytes: &[u8], manifest: &Manifest) -> Result<Journal, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "not UTF-8".to_owned())?;
    if text.is_empty() {
        return Err("empty".to_owned());
    }
    let Some(body) = text.strip_suffix('\n') else {
        return Err("a partial last line".to_owned());
    };
    let digest = hex::encode_upper(manifest.digest);
    let mut records = Vec::new();
    for (index, line) in body.split('\n').enumerate() {
        let number = index + 1;
        let fields: Vec<&str> = line.split(' ').collect();
        let [time, m, coordinator, record @ ..] = fields.as_slice() else {
            return Err(format!("line {number} does not parse"));
        };
        if time.is_empty() || !time.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(format!("line {number} does not parse"));
        }
        if *m != digest {
            return Err(format!("line {number} is a record under another manifest"));
        }
        if *coordinator != manifest.coordinator {
            return Err(format!("line {number} names another coordinator"));
        }
        let record = match record {
            ["init", "v1"] => Record::Init,
            ["intent", "forward"] => Record::IntentForward,
            ["intent", "rollback", who] if is_token(who) => Record::IntentRollback {
                authorised_by: (*who).to_owned(),
            },
            ["step", from, to] => {
                let state = |text: &str| -> Option<State> {
                    let [digit] = text.as_bytes() else {
                        return None;
                    };
                    State::from_number(digit.wrapping_sub(b'0'))
                };
                match (state(from), state(to)) {
                    (Some(from), Some(to)) if from.number().abs_diff(to.number()) == 1 => {
                        Record::Step { from, to }
                    }
                    _ => return Err(format!("line {number} does not parse")),
                }
            }
            ["forward-only"] => Record::ForwardOnly,
            ["checkpoint", collection, digest] if is_token(collection) => {
                match decode_hex_upper32(digest) {
                    Some(digest) => Record::Checkpoint {
                        collection: (*collection).to_owned(),
                        digest,
                    },
                    None => return Err(format!("line {number} does not parse")),
                }
            }
            ["adopter-ready", collection] if is_token(collection) => Record::AdopterReady {
                collection: (*collection).to_owned(),
            },
            _ => return Err(format!("line {number} does not parse")),
        };
        match (&record, records.is_empty()) {
            (Record::Init, true) => {}
            (Record::Init, false) => return Err(format!("line {number} is a second init")),
            (_, true) => return Err("the first record is not init".to_owned()),
            (Record::IntentRollback { .. }, false) if records.contains(&Record::ForwardOnly) => {
                return Err(format!("line {number} is a rollback after forward-only"));
            }
            _ => {}
        }
        records.push(record);
    }
    Ok(Journal { records })
}

/// The journal as read, and the inode it was read from.
struct JournalRead {
    reading: JournalReading,
    inode: Option<Inode>,
}

impl JournalRead {
    /// The journal, if it reads as known.
    fn known(self) -> Result<(Journal, Inode), SwitchError> {
        match (self.reading, self.inode) {
            (JournalReading::Known(journal), Some(inode)) => Ok((journal, inode)),
            (JournalReading::Absent, _) => Err(SwitchError::NoJournal),
            (JournalReading::Unknown { reason }, _) => Err(SwitchError::JournalUnknown { reason }),
            (JournalReading::Known(_), None) => unreachable!("a known journal has an inode"),
        }
    }
}

fn read_journal(parent: &ParentDirectory, dir: &Path, manifest: &Manifest) -> JournalRead {
    let path = dir.join(JOURNAL_NAME);
    match parent.load_with(OsStr::new(JOURNAL_NAME), &path, decode_journal) {
        Err(error) if error.is_not_found() => JournalRead {
            reading: JournalReading::Absent,
            inode: None,
        },
        Err(error) => JournalRead {
            reading: JournalReading::Unknown {
                reason: error.to_string(),
            },
            inode: None,
        },
        Ok((inode, bytes)) => match parse_journal(&bytes, manifest) {
            Ok(journal) => JournalRead {
                reading: JournalReading::Known(journal),
                inode: Some(inode),
            },
            Err(reason) => JournalRead {
                reading: JournalReading::Unknown { reason },
                inode: None,
            },
        },
    }
}

fn record_line(manifest: &Manifest, record: &dyn fmt::Display) -> Result<String, SwitchError> {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| SwitchError::Clock)?
        .as_secs();
    Ok(format!(
        "{time} {} {} {record}\n",
        hex::encode_upper(manifest.digest),
        manifest.coordinator
    ))
}

fn injected() -> io::Error {
    io::Error::other("injected sync failure")
}

/// Sync the parent directory, so the names it holds now are durable.
fn sync_parent<F>(parent: &ParentDirectory, dir: &Path, hook: &mut F) -> Result<(), SwitchError>
where
    F: FnMut(Point) -> ControlFlow<()>,
{
    let failed = |source| {
        SwitchError::from(Error::io(
            Operation::SyncParent,
            &dir.join(KEY_NAME),
            source,
        ))
    };
    if hook(Point::DirectorySync).is_break() {
        return Err(failed(injected()));
    }
    parent.sync().map_err(failed)
}

/// Append one record to the journal read at `inode` and sync it.
fn append<F>(
    parent: &ParentDirectory,
    manifest: &Manifest,
    inode: Inode,
    record: &Record,
    hook: &mut F,
) -> Result<(), SwitchError>
where
    F: FnMut(Point) -> ControlFlow<()>,
{
    append_to(parent, JOURNAL_NAME, manifest, inode, record, hook)
}

/// Append one line to the journal file `name` read at `inode`, and sync it.
fn append_to<F>(
    parent: &ParentDirectory,
    name: &'static str,
    manifest: &Manifest,
    inode: Inode,
    record: &dyn fmt::Display,
    hook: &mut F,
) -> Result<(), SwitchError>
where
    F: FnMut(Point) -> ControlFlow<()>,
{
    let failed = |operation| move |source| SwitchError::Journal { operation, source };
    let line = record_line(manifest, record)?;
    let mut file = parent
        .open_append(OsStr::new(name))
        .map_err(failed("open"))?;
    let metadata = file.metadata().map_err(failed("inspect"))?;
    if (Inode {
        dev: metadata.dev(),
        ino: metadata.ino(),
    }) != inode
    {
        return Err(SwitchError::Changed { name });
    }
    if metadata.len().saturating_add(line.len() as u64) > MAX_JOURNAL_LEN {
        return Err(SwitchError::JournalFull {
            length: metadata.len(),
        });
    }
    file.write_all(line.as_bytes())
        .map_err(failed("append to"))?;
    if hook(Point::JournalSync).is_break() {
        return Err(SwitchError::Journal {
            operation: "sync",
            source: injected(),
        });
    }
    file.sync_all().map_err(failed("sync"))
}

/// Make durable what an acknowledging action is about to rely on: the
/// journal read at `inode`, then the names in the parent directory. Either
/// may be visible only because an earlier invocation wrote it and then
/// failed its sync. A failed journal sync reads as unknown.
fn settle<F>(
    parent: &ParentDirectory,
    dir: &Path,
    inode: Inode,
    hook: &mut F,
) -> Result<(), SwitchError>
where
    F: FnMut(Point) -> ControlFlow<()>,
{
    settle_file(parent, JOURNAL_NAME, dir, inode, hook)
}

/// [`settle`] for the journal file `name`.
fn settle_file<F>(
    parent: &ParentDirectory,
    name: &'static str,
    dir: &Path,
    inode: Inode,
    hook: &mut F,
) -> Result<(), SwitchError>
where
    F: FnMut(Point) -> ControlFlow<()>,
{
    let unknown = |error: io::Error| SwitchError::JournalUnknown {
        reason: format!("failed to sync it before relying on it: {error}"),
    };
    let file = parent.open_append(OsStr::new(name)).map_err(unknown)?;
    let metadata = file.metadata().map_err(unknown)?;
    if (Inode {
        dev: metadata.dev(),
        ino: metadata.ino(),
    }) != inode
    {
        return Err(SwitchError::Changed { name });
    }
    if hook(Point::ReadSync).is_break() {
        return Err(unknown(injected()));
    }
    file.sync_all().map_err(unknown)?;
    sync_parent(parent, dir, hook)
}

/// Open `dir` and take its exclusive lock, after checking it is the
/// manifest's. The lock is held until the returned handle is dropped.
fn lock(dir: &Path, manifest: &Manifest) -> Result<ParentDirectory, SwitchError> {
    if dir != manifest.dir {
        return Err(SwitchError::DirectoryMismatch {
            given: dir.to_owned(),
            manifest: manifest.dir.clone(),
        });
    }
    let key_path = dir.join(KEY_NAME);
    let parent = ParentDirectory::open(dir, &key_path)?;
    parent
        .lock_exclusive()
        .map_err(|source| Error::io(Operation::Lock, &key_path, source))?;
    Ok(parent)
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

/// Read the journal and class the names, under the lock, changing nothing.
pub fn status(dir: &Path, manifest: &Manifest) -> Result<Status, SwitchError> {
    let parent = lock(dir, manifest)?;
    let journal = read_journal(&parent, dir, manifest).reading;
    let observation = observe(&parent, dir, manifest);
    Ok(Status {
        journal,
        observation,
    })
}

/// Create the journal with its `init` record. The files must be at state 1
/// and no journal may exist.
pub fn init(dir: &Path, manifest: &Manifest) -> Result<(), SwitchError> {
    let parent = lock(dir, manifest)?;
    match read_journal(&parent, dir, manifest).reading {
        JournalReading::Absent => {}
        JournalReading::Unknown { reason } => return Err(SwitchError::JournalUnknown { reason }),
        JournalReading::Known(_) => return Err(SwitchError::JournalExists),
    }
    let observation = observe(&parent, dir, manifest);
    if observation.state() != Some(State::One) {
        return Err(SwitchError::Unrecognised(observation));
    }
    let line = record_line(manifest, &Record::Init)?;
    let path = dir.join(JOURNAL_NAME);
    write_new_file(
        &path,
        &parent,
        OsStr::new(JOURNAL_NAME),
        line.as_bytes(),
        |_| {},
    )?;
    // A journal another process created in between is left as it is.
    match parent.load_with(OsStr::new(JOURNAL_NAME), &path, decode_journal) {
        Ok((_, bytes)) if bytes == line.as_bytes() => Ok(()),
        _ => Err(SwitchError::JournalExists),
    }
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
    mut hook: F,
) -> Result<(), SwitchError>
where
    F: FnMut(Point) -> ControlFlow<()>,
{
    let parent = lock(dir, manifest)?;
    let (journal, inode) = read_journal(&parent, dir, manifest).known()?;
    let record = match intent {
        Intent::Forward => Record::IntentForward,
        Intent::Rollback { authorised_by } => {
            if !is_token(authorised_by) {
                return Err(SwitchError::InvalidToken {
                    token: authorised_by.clone(),
                });
            }
            if journal.forward_only() {
                return Err(SwitchError::ForwardOnly);
            }
            Record::IntentRollback {
                authorised_by: authorised_by.clone(),
            }
        }
    };
    let observation = observe(&parent, dir, manifest);
    if observation.state().is_none() {
        return Err(SwitchError::Unrecognised(observation));
    }
    append(&parent, manifest, inode, &record, &mut hook)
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
///
/// Before every step the journal is read again and the names classed again.
/// Within one walk the names must also be exactly as the previous step left
/// them, inode for inode. Before the first observation, the journal as read
/// and the parent directory are synced, so a terminal state is reported and
/// a step taken only on what is durable.
pub(crate) fn run_with_hook<F>(
    dir: &Path,
    manifest: &Manifest,
    mut hook: F,
) -> Result<Option<State>, SwitchError>
where
    F: FnMut(Point) -> ControlFlow<()>,
{
    let parent = lock(dir, manifest)?;
    let mut expected: Option<Observation> = None;
    loop {
        let (journal, inode) = read_journal(&parent, dir, manifest).known()?;
        let direction = journal.direction().ok_or(SwitchError::NoIntent)?;
        if direction == Direction::Rollback && journal.forward_only() {
            return Err(SwitchError::ForwardOnly);
        }
        if expected.is_none() {
            settle(&parent, dir, inode, &mut hook)?;
        }
        let observation = observe(&parent, dir, manifest);
        if expected
            .as_ref()
            .is_some_and(|expected| *expected != observation)
        {
            return Err(SwitchError::Unrecognised(observation));
        }
        let Some(state) = observation.state() else {
            return Err(SwitchError::Unrecognised(observation));
        };
        let Some((action, to)) = step(state, direction) else {
            return Ok(Some(state));
        };
        append(
            &parent,
            manifest,
            inode,
            &Record::Step { from: state, to },
            &mut hook,
        )?;
        if hook(Point::Recorded { from: state, to }).is_break() {
            return Ok(None);
        }
        action.take(&parent, &observation)?;
        sync_parent(&parent, dir, &mut hook)?;
        if hook(Point::Stepped { from: state, to }).is_break() {
            return Ok(None);
        }
        expected = Some(action.predict(&observation));
    }
}

/// Append the decision D (`forward-only`). Needs a forward intent and the
/// files at state 5, both read after syncing the journal and the parent
/// directory. Returns `false` when the journal already held D; that answer
/// too is given only after those syncs and with the files at state 5.
pub fn decide_forward_only(dir: &Path, manifest: &Manifest) -> Result<bool, SwitchError> {
    decide_forward_only_with_hook(dir, manifest, |_| ControlFlow::Continue(()))
}

pub(crate) fn decide_forward_only_with_hook<F>(
    dir: &Path,
    manifest: &Manifest,
    mut hook: F,
) -> Result<bool, SwitchError>
where
    F: FnMut(Point) -> ControlFlow<()>,
{
    let parent = lock(dir, manifest)?;
    let (journal, inode) = read_journal(&parent, dir, manifest).known()?;
    settle(&parent, dir, inode, &mut hook)?;
    let observation = observe(&parent, dir, manifest);
    if journal.direction() != Some(Direction::Forward) || observation.state() != Some(State::Five) {
        return Err(SwitchError::NotSwitched(observation));
    }
    if journal.forward_only() {
        return Ok(false);
    }
    append(&parent, manifest, inode, &Record::ForwardOnly, &mut hook)?;
    Ok(true)
}

/// Append evidence of C3 (a checkpoint, an adopter's readiness) to a known
/// journal. Nothing here checks that the evidence is true; producing it is
/// the cutover's C3, not this module's.
pub fn record_evidence(
    dir: &Path,
    manifest: &Manifest,
    evidence: &Evidence,
) -> Result<(), SwitchError> {
    let record = match evidence {
        Evidence::Checkpoint { collection, digest } => {
            check_token(collection)?;
            Record::Checkpoint {
                collection: collection.clone(),
                digest: *digest,
            }
        }
        Evidence::AdopterReady { collection } => {
            check_token(collection)?;
            Record::AdopterReady {
                collection: collection.clone(),
            }
        }
    };
    let parent = lock(dir, manifest)?;
    let (_, inode) = read_journal(&parent, dir, manifest).known()?;
    append(&parent, manifest, inode, &record, &mut |_| {
        ControlFlow::Continue(())
    })
}

fn check_token(token: &str) -> Result<(), SwitchError> {
    if is_token(token) {
        Ok(())
    } else {
        Err(SwitchError::InvalidToken {
            token: token.to_owned(),
        })
    }
}

/// Read a host's journal and class its names under its lock, relying only
/// on what is durable: the journal as read and the parent directory are
/// synced first, as [`run`] and [`decide_forward_only`] do. Any failure,
/// including a missing journal, means the host is not known.
pub(crate) fn read_back(
    dir: &Path,
    manifest: &Manifest,
) -> Result<(Journal, Observation), SwitchError> {
    let parent = lock(dir, manifest)?;
    let (journal, inode) = read_journal(&parent, dir, manifest).known()?;
    settle(&parent, dir, inode, &mut |_| ControlFlow::Continue(()))?;
    let observation = observe(&parent, dir, manifest);
    Ok((journal, observation))
}

pub mod coordinator;

#[cfg(test)]
mod tests;
