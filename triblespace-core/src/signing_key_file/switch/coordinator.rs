//! The one coordinator of the cutover (DESIGN r3.4 §3.1, §3.4 C5, §3.5,
//! §3.6): it reads every host's journal under one frozen manifest M, decides
//! rollback or the decision D for the whole colony, acknowledges D only from
//! a durable read-back of each host's own journal, and says when C6 may start.
//!
//! The hosts are directories named by the manifest's `host` rows. A host
//! whose directory cannot be opened or locked, whose journal is missing,
//! unreadable, partial, malformed or under another M, or whose journal cannot
//! be synced before it is relied on, is **unknown**. Unknown is never read as
//! "no D". It blocks rollback, D and C6, and nothing is written while any host
//! is unknown: before the first D that is C5.1's stop, after it the recovery
//! rule's wait.
//!
//! The coordinator keeps its own journal, [`COORDINATOR_JOURNAL_NAME`], in
//! the directory of the host the manifest's `coordinator-host` line names. The
//! coordinator NAME is an actor; its placement is that one host row. Every
//! coordinator action takes an exclusive `flock` on that journal file from its
//! first read to its last append or read-back, so two coordinator invocations
//! never interleave opposing decisions. The host directories' own locks are
//! taken one host at a time inside it, by the switch's functions.
//!
//! What this guarantee does not cover: a direct per-host call of the switch
//! (`intend`, `run`, `decide_forward_only`, `record_evidence`, or the
//! `trible pile signing-key switch` CLI) is a primitive outside the
//! coordinator's lock. Such a call refuses a rollback after its own host's D,
//! and no more. Hold markers (the sync hold of C3) are files outside this
//! module: the coordinator never creates, reads or removes one. C6 itself is
//! not code here; [`may_start_c6`] is its gate. The writer hold of C2 is not
//! a precondition here (JP, 7 Dec 2026, #general 22:12: likely replaced by
//! watching the old collections after the switch).
//!
//! The coordinator's own journal is consulted before any host's (Astra's
//! review 267f6f82). A recorded `rollback` stops D, even when no host has
//! its `intent rollback` yet; [`rollback`] again continues it. Any
//! `D-acknowledged` means forward only, whatever the hosts' journals show
//! now, so a host that returns with a stale but valid journal from before D
//! cannot turn the colony back. A failed read-back after D was written is
//! reported as a possible write, and recovery from it is forward.
//!
//! Where that stops (Astra, 91e96619): ordinary process interruption with
//! intact durable journals is covered. If the first host's synced D is lost
//! because an older valid journal was restored there before any coordinator
//! acknowledgement, the surviving records are identical to the pre-D case,
//! and the API can then permit rollback. A failed read-back alone does not
//! erase D: if the host returns with its intact journal, recovery stays
//! forward only. After a recorded rollback, a fresh attempt needs a new
//! manifest identity and a new coordinator journal; under this M the
//! coordinator never writes D again.
//!
//! Additional manifest lines the coordinator reads (the switch ignores them):
//!
//! ```text
//! coordinator-host HOST
//! shared COLLECTION holders HOST[,HOST...] adopter HOST
//! private COLLECTION host HOST
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::ops::ControlFlow;
use std::os::fd::AsRawFd;
use std::path::Path;

use super::{
    append_to, decide_forward_only, decode_journal, intend, is_token, lock, read_back, record_line,
    settle_file, Direction, Intent, Journal, Manifest, Point, Record, State, SwitchError,
    MAX_MANIFEST_LEN,
};
use crate::signing_key_file::write_new_file;

/// The coordinator's journal, beside the coordinator host's key names.
pub const COORDINATOR_JOURNAL_NAME: &str = "self.key.coordinator";

// ---------------------------------------------------------------------------
// The colony manifest
// ---------------------------------------------------------------------------

/// A shared collection: its intended holders and its one designated adopter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shared {
    pub collection: String,
    pub holders: Vec<String>,
    pub adopter: String,
}

/// A private collection: checkpointed and adopted by its own host alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Private {
    pub collection: String,
    pub host: String,
}

/// The whole frozen manifest, as the coordinator reads it: every host's row,
/// the coordinator's placement, and the expected checkpoints and adopters.
/// What is expected comes from M, never from which records happen to exist.
#[derive(Clone, Debug)]
pub struct Colony {
    hosts: Vec<Manifest>,
    coordinator_host: String,
    shared: Vec<Shared>,
    private: Vec<Private>,
}

impl Colony {
    pub fn load(path: &Path) -> Result<Self, SwitchError> {
        let failed = |error: io::Error| SwitchError::Manifest {
            reason: format!("failed to read {}: {error}", path.display()),
        };
        let file = File::open(path).map_err(failed)?;
        let mut bytes = Vec::new();
        file.take(MAX_MANIFEST_LEN + 1)
            .read_to_end(&mut bytes)
            .map_err(failed)?;
        Self::parse(&bytes)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, SwitchError> {
        let refuse = |reason: String| SwitchError::Manifest { reason };
        // The switch's own parse checks the version, the coordinator line and
        // every host row; it needs some host to select, so take the first.
        let text = std::str::from_utf8(bytes).map_err(|_| refuse("not UTF-8".into()))?;
        let mut names = Vec::new();
        let mut coordinator_host = None;
        let mut shared = Vec::new();
        let mut private = Vec::new();
        for line in text.lines() {
            let fields: Vec<&str> = line.split(' ').collect();
            match fields.as_slice() {
                ["host", name, ..] => {
                    if names.iter().any(|known| known == name) {
                        return Err(refuse(format!("more than one row for host {name}")));
                    }
                    names.push((*name).to_owned());
                }
                ["coordinator-host", host] => {
                    if coordinator_host.replace((*host).to_owned()).is_some() {
                        return Err(refuse("more than one coordinator-host line".into()));
                    }
                }
                ["coordinator-host", ..] => {
                    return Err(refuse("a coordinator-host line that does not parse".into()))
                }
                ["shared", collection, "holders", holders, "adopter", adopter] => {
                    let holders: Vec<String> = holders.split(',').map(str::to_owned).collect();
                    shared.push(Shared {
                        collection: (*collection).to_owned(),
                        holders,
                        adopter: (*adopter).to_owned(),
                    });
                }
                ["shared", ..] => return Err(refuse("a shared line that does not parse".into())),
                ["private", collection, "host", host] => private.push(Private {
                    collection: (*collection).to_owned(),
                    host: (*host).to_owned(),
                }),
                ["private", ..] => return Err(refuse("a private line that does not parse".into())),
                _ => {}
            }
        }
        if names.is_empty() {
            return Err(refuse("no host rows".into()));
        }
        let hosts = names
            .iter()
            .map(|name| Manifest::parse(bytes, name))
            .collect::<Result<Vec<_>, _>>()?;
        let coordinator_host =
            coordinator_host.ok_or_else(|| refuse("no coordinator-host line".into()))?;
        let is_host = |name: &str| names.iter().any(|known| known == name);
        if !is_host(&coordinator_host) {
            return Err(refuse(format!(
                "coordinator-host {coordinator_host} has no host row"
            )));
        }
        let mut collections = BTreeSet::new();
        for item in &shared {
            if !is_token(&item.collection) || !collections.insert(item.collection.clone()) {
                return Err(refuse(format!(
                    "collection {:?} is not a name, or named twice",
                    item.collection
                )));
            }
            let distinct: BTreeSet<&String> = item.holders.iter().collect();
            if item.holders.is_empty()
                || distinct.len() != item.holders.len()
                || !item.holders.iter().all(|holder| is_host(holder))
            {
                return Err(refuse(format!(
                    "collection {}: holders must be distinct hosts",
                    item.collection
                )));
            }
            if !item.holders.contains(&item.adopter) {
                return Err(refuse(format!(
                    "collection {}: the adopter is not one of its holders",
                    item.collection
                )));
            }
        }
        for item in &private {
            if !is_token(&item.collection) || !collections.insert(item.collection.clone()) {
                return Err(refuse(format!(
                    "collection {:?} is not a name, or named twice",
                    item.collection
                )));
            }
            if !is_host(&item.host) {
                return Err(refuse(format!(
                    "private collection {}: {} has no host row",
                    item.collection, item.host
                )));
            }
        }
        Ok(Self {
            hosts,
            coordinator_host,
            shared,
            private,
        })
    }

    /// Every host's manifest view, in manifest order.
    pub fn hosts(&self) -> &[Manifest] {
        &self.hosts
    }

    /// M.
    pub fn digest(&self) -> [u8; 32] {
        self.hosts[0].digest()
    }

    fn coordinator_manifest(&self) -> &Manifest {
        self.hosts
            .iter()
            .find(|host| host.host() == self.coordinator_host)
            .expect("checked in parse")
    }
}

// ---------------------------------------------------------------------------
// Errors and outcomes
// ---------------------------------------------------------------------------

/// Why a host is not known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unknown {
    pub host: String,
    pub reason: String,
}

/// Why the coordinator did not act. In every case nothing was written by
/// this invocation, except where a variant says otherwise.
#[derive(Debug)]
pub enum CoordinatorError {
    /// The coordinator's own journal is missing, unreadable, or unknown.
    Journal(SwitchError),
    /// One or more hosts are unknown.
    Unknown(Vec<Unknown>),
    /// A host's journal holds `forward-only`: a rollback is refused.
    ForwardOnly { host: String },
    /// C5.1's preflight failed on a host.
    Preflight { host: String, reason: String },
    /// Writing to a host failed. Earlier hosts may already hold what this
    /// invocation wrote; a retry rereads them all.
    Host { host: String, error: SwitchError },
    /// C6 may not start yet.
    NotDecided { reason: String },
    /// The coordinator's journal records a rollback: D is refused under
    /// this M. A rollback that has not reached every host is continued by
    /// [`rollback`].
    RolledBack { authorised_by: String },
    /// The coordinator's journal acknowledges D on `host`: rollback is
    /// refused, whatever any host's journal shows now.
    Acknowledged { host: String },
    /// `host`'s journal did not read back holding `forward-only` after D was
    /// written there or found there. NOT "nothing written": this invocation
    /// may have written D on `host` and on earlier hosts, and recovery is
    /// forward only.
    ReadBack { host: String, reason: String },
}

impl fmt::Display for CoordinatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Journal(error) => write!(f, "coordinator journal: {error}"),
            Self::Unknown(hosts) => {
                f.write_str("unknown hosts, nothing written:")?;
                for host in hosts {
                    write!(f, " {} ({})", host.host, host.reason)?;
                }
                Ok(())
            }
            Self::ForwardOnly { host } => {
                write!(
                    f,
                    "{host} holds forward-only: rollback refused, nothing written"
                )
            }
            Self::Preflight { host, reason } => {
                write!(f, "preflight failed on {host}: {reason}; nothing written")
            }
            Self::Host { host, error } => write!(f, "{host}: {error}"),
            Self::NotDecided { reason } => write!(f, "C6 may not start: {reason}"),
            Self::RolledBack { authorised_by } => write!(
                f,
                "the coordinator journal records a rollback by {authorised_by}: D refused, \
                 nothing written; run rollback again to continue it"
            ),
            Self::Acknowledged { host } => write!(
                f,
                "the coordinator journal acknowledges D on {host}: rollback refused, \
                 nothing written; the colony only goes forward"
            ),
            Self::ReadBack { host, reason } => write!(
                f,
                "{host}: forward-only did not read back ({reason}); D may be written on \
                 {host} and on earlier hosts, so the colony only goes forward: run advance \
                 again once {host} reads back"
            ),
        }
    }
}

impl std::error::Error for CoordinatorError {}

/// What [`advance`] reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Every host holds D, read back durably, and acknowledged.
    Decided,
    /// The hook stopped the invocation (an interrupted coordinator).
    Interrupted,
}

/// Where a coordinator test hook runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// `forward-only` was appended and synced on `host`; not yet read back.
    Written { host: String },
    /// `D-acknowledged host` was appended and synced.
    Acknowledged { host: String },
}

// ---------------------------------------------------------------------------
// The coordinator's journal
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Entry {
    Init,
    Rollback { authorised_by: String },
    Acknowledged { host: String },
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Init => f.write_str("init v1"),
            Self::Rollback { authorised_by } => write!(f, "rollback {authorised_by}"),
            Self::Acknowledged { host } => write!(f, "D-acknowledged {host}"),
        }
    }
}

fn parse_entries(bytes: &[u8], colony: &Colony) -> Result<Vec<Entry>, String> {
    let manifest = colony.coordinator_manifest();
    let text = std::str::from_utf8(bytes).map_err(|_| "not UTF-8".to_owned())?;
    let Some(body) = text.strip_suffix('\n') else {
        return Err(if text.is_empty() {
            "empty".to_owned()
        } else {
            "a partial last line".to_owned()
        });
    };
    let digest = hex::encode_upper(manifest.digest());
    let mut entries = Vec::new();
    for (index, line) in body.split('\n').enumerate() {
        let number = index + 1;
        let fields: Vec<&str> = line.split(' ').collect();
        let [time, m, coordinator, entry @ ..] = fields.as_slice() else {
            return Err(format!("line {number} does not parse"));
        };
        if time.is_empty() || !time.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(format!("line {number} does not parse"));
        }
        if *m != digest {
            return Err(format!("line {number} is a record under another manifest"));
        }
        if *coordinator != manifest.coordinator() {
            return Err(format!("line {number} names another coordinator"));
        }
        let entry = match entry {
            ["init", "v1"] => Entry::Init,
            ["rollback", who] if is_token(who) => Entry::Rollback {
                authorised_by: (*who).to_owned(),
            },
            ["D-acknowledged", host] if colony.hosts.iter().any(|h| h.host() == *host) => {
                Entry::Acknowledged {
                    host: (*host).to_owned(),
                }
            }
            _ => return Err(format!("line {number} does not parse")),
        };
        match (&entry, entries.is_empty()) {
            (Entry::Init, true) => {}
            (Entry::Init, false) => return Err(format!("line {number} is a second init")),
            (_, true) => return Err("the first record is not init".to_owned()),
            _ => {}
        }
        entries.push(entry);
    }
    Ok(entries)
}

/// The coordinator's journal, held under its exclusive lock for the life of
/// this value.
struct Held {
    parent: crate::signing_key_file::ParentDirectory,
    _lock: File,
    inode: super::Inode,
    entries: Vec<Entry>,
}

impl Held {
    /// Who authorised the first rollback the journal records, if any.
    fn rolled_back(&self) -> Option<&str> {
        self.entries.iter().find_map(|entry| match entry {
            Entry::Rollback { authorised_by } => Some(authorised_by.as_str()),
            _ => None,
        })
    }

    /// The first host whose D the journal acknowledges, if any.
    fn first_acknowledged(&self) -> Option<&str> {
        self.entries.iter().find_map(|entry| match entry {
            Entry::Acknowledged { host } => Some(host.as_str()),
            _ => None,
        })
    }

    fn acknowledged(&self, host: &str) -> bool {
        self.entries
            .iter()
            .any(|entry| matches!(entry, Entry::Acknowledged { host: h } if h == host))
    }
}

fn flock_exclusive(file: &File) -> io::Result<()> {
    loop {
        // SAFETY: `file` owns a live descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Take the coordinator lock and read its journal durably.
fn hold(colony: &Colony) -> Result<Held, CoordinatorError> {
    let manifest = colony.coordinator_manifest();
    let dir = manifest.dir();
    let journal = |error| CoordinatorError::Journal(error);
    let unknown =
        |reason: String| CoordinatorError::Journal(SwitchError::JournalUnknown { reason });
    let parent =
        crate::signing_key_file::ParentDirectory::open(dir, &dir.join(COORDINATOR_JOURNAL_NAME))
            .map_err(|error| journal(error.into()))?;
    let name = OsStr::new(COORDINATOR_JOURNAL_NAME);
    let lock = match parent.open_append(name) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(journal(SwitchError::NoJournal))
        }
        Err(error) => return Err(unknown(error.to_string())),
    };
    flock_exclusive(&lock).map_err(|error| unknown(error.to_string()))?;
    let path = dir.join(COORDINATOR_JOURNAL_NAME);
    let (inode, bytes) = parent
        .load_with(name, &path, decode_journal)
        .map_err(|error| unknown(error.to_string()))?;
    let entries = parse_entries(&bytes, colony).map_err(unknown)?;
    settle_file(
        &parent,
        COORDINATOR_JOURNAL_NAME,
        dir,
        inode,
        &mut |_: Point| ControlFlow::Continue(()),
    )
    .map_err(journal)?;
    Ok(Held {
        parent,
        _lock: lock,
        inode,
        entries,
    })
}

fn acknowledge(held: &mut Held, colony: &Colony, host: &str) -> Result<(), CoordinatorError> {
    let entry = Entry::Acknowledged {
        host: host.to_owned(),
    };
    let manifest = colony.coordinator_manifest();
    append_to(
        &held.parent,
        COORDINATOR_JOURNAL_NAME,
        manifest,
        held.inode,
        &entry,
        &mut |_: Point| ControlFlow::Continue(()),
    )
    .map_err(CoordinatorError::Journal)?;
    held.entries.push(entry);
    Ok(())
}

/// Create the coordinator's journal in the coordinator host's directory.
pub fn init(colony: &Colony) -> Result<(), SwitchError> {
    let manifest = colony.coordinator_manifest();
    let dir = manifest.dir();
    let parent = lock(dir, manifest)?;
    let line = record_line(manifest, &Entry::Init)?;
    let path = dir.join(COORDINATOR_JOURNAL_NAME);
    let name = OsStr::new(COORDINATOR_JOURNAL_NAME);
    match parent.load_with(name, &path, decode_journal) {
        Err(error) if error.is_not_found() => {}
        _ => return Err(SwitchError::JournalExists),
    }
    write_new_file(&path, &parent, name, line.as_bytes(), |_| {})?;
    match parent.load_with(name, &path, decode_journal) {
        Ok((_, bytes)) if bytes == line.as_bytes() => Ok(()),
        _ => Err(SwitchError::JournalExists),
    }
}

// ---------------------------------------------------------------------------
// Reading the colony
// ---------------------------------------------------------------------------

/// One host, read back durably.
pub struct Known {
    pub host: String,
    pub journal: Journal,
    pub state: Option<State>,
}

/// Read every host durably. All known, or the list of the unknown ones.
fn read_all(colony: &Colony) -> Result<Vec<Known>, Vec<Unknown>> {
    let mut known = Vec::new();
    let mut unknown = Vec::new();
    for manifest in &colony.hosts {
        match read_back(manifest.dir(), manifest) {
            Ok((journal, observation)) => known.push(Known {
                host: manifest.host().to_owned(),
                journal,
                state: observation.state(),
            }),
            Err(error) => unknown.push(Unknown {
                host: manifest.host().to_owned(),
                reason: error.to_string(),
            }),
        }
    }
    if unknown.is_empty() {
        Ok(known)
    } else {
        Err(unknown)
    }
}

/// C5.1 on every host: a forward intent at state 5, every
/// checkpoint M expects (shared digests compared among intended holders
/// only), and `adopter-ready` from every designated adopter.
fn preflight(colony: &Colony, hosts: &[Known]) -> Result<(), CoordinatorError> {
    let fail = |host: &str, reason: String| CoordinatorError::Preflight {
        host: host.to_owned(),
        reason,
    };
    let checkpoints = |known: &Known, collection: &str| -> BTreeSet<[u8; 32]> {
        known
            .journal
            .records
            .iter()
            .filter_map(|record| match record {
                Record::Checkpoint {
                    collection: c,
                    digest,
                } if c == collection => Some(*digest),
                _ => None,
            })
            .collect()
    };
    let ready = |known: &Known, collection: &str| {
        known.journal.records.iter().any(
            |record| matches!(record, Record::AdopterReady { collection: c } if c == collection),
        )
    };
    let by_name: BTreeMap<&str, &Known> = hosts.iter().map(|k| (k.host.as_str(), k)).collect();
    for known in hosts {
        let host = known.host.as_str();
        if known.journal.direction() != Some(Direction::Forward) {
            return Err(fail(host, "no forward intent is the last intent".into()));
        }
        if known.state != Some(State::Five) {
            return Err(fail(
                host,
                format!("the files are at {:?}, not state 5", known.state),
            ));
        }
    }
    for item in &colony.shared {
        let mut digest = None;
        for holder in &item.holders {
            let known = by_name[holder.as_str()];
            let found = checkpoints(known, &item.collection);
            let [only] = found.iter().collect::<Vec<_>>()[..] else {
                return Err(fail(
                    holder,
                    format!(
                        "{} checkpoints of {} (one expected)",
                        found.len(),
                        item.collection
                    ),
                ));
            };
            match digest {
                None => digest = Some(*only),
                Some(first) if first != *only => {
                    return Err(fail(
                        holder,
                        format!(
                            "checkpoint of {} differs from another holder's",
                            item.collection
                        ),
                    ))
                }
                Some(_) => {}
            }
        }
        if !ready(by_name[item.adopter.as_str()], &item.collection) {
            return Err(fail(
                &item.adopter,
                format!("no adopter-ready for {}", item.collection),
            ));
        }
    }
    for item in &colony.private {
        let known = by_name[item.host.as_str()];
        if checkpoints(known, &item.collection).len() != 1 {
            return Err(fail(
                &item.host,
                format!("not exactly one checkpoint of {}", item.collection),
            ));
        }
        if !ready(known, &item.collection) {
            return Err(fail(
                &item.host,
                format!("no adopter-ready for {}", item.collection),
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

/// §3.5: roll the colony back. Allowed only when the coordinator's journal
/// acknowledges no D, every host is known, and no host's journal holds
/// `forward-only`. Records the decision in the
/// coordinator's journal, then appends `intent rollback <who>` on every host.
/// The walk back is each host's own [`super::run`].
pub fn rollback(colony: &Colony, authorised_by: &str) -> Result<(), CoordinatorError> {
    if !is_token(authorised_by) {
        return Err(CoordinatorError::Journal(SwitchError::InvalidToken {
            token: authorised_by.to_owned(),
        }));
    }
    let mut held = hold(colony)?;
    // An acknowledgement is the coordinator's own durable read-back of a D:
    // forward only, even if that host now shows a stale journal from before.
    if let Some(host) = held.first_acknowledged() {
        return Err(CoordinatorError::Acknowledged {
            host: host.to_owned(),
        });
    }
    let hosts = read_all(colony).map_err(CoordinatorError::Unknown)?;
    if let Some(known) = hosts.iter().find(|known| known.journal.forward_only()) {
        return Err(CoordinatorError::ForwardOnly {
            host: known.host.clone(),
        });
    }
    let entry = Entry::Rollback {
        authorised_by: authorised_by.to_owned(),
    };
    append_to(
        &held.parent,
        COORDINATOR_JOURNAL_NAME,
        colony.coordinator_manifest(),
        held.inode,
        &entry,
        &mut |_: Point| ControlFlow::Continue(()),
    )
    .map_err(CoordinatorError::Journal)?;
    held.entries.push(entry);
    // The decision is recorded; every host is told, and a host that fails is
    // reported (the first failure) after the others were told. A retry
    // rereads every host first.
    let intent = Intent::Rollback {
        authorised_by: authorised_by.to_owned(),
    };
    let mut failed = None;
    for manifest in &colony.hosts {
        if let Err(error) = intend(manifest.dir(), manifest, &intent) {
            failed.get_or_insert(CoordinatorError::Host {
                host: manifest.host().to_owned(),
                error,
            });
        }
    }
    failed.map_or(Ok(()), Err)
}

/// C5, and its recovery: refused when the coordinator's journal records a
/// rollback, even one no host has heard of yet. Read every host; if any is unknown, write nothing
/// and wait. Run C5.1 on every host. Then, host by host in manifest order,
/// write `forward-only` where it is missing, read the host's journal back
/// durably, and acknowledge D in the coordinator's journal only when that
/// read-back holds it. A retry rereads everything and completes what is
/// missing; existing acknowledgements are not written again.
pub fn advance(colony: &Colony) -> Result<Outcome, CoordinatorError> {
    advance_with_hook(colony, |_| ControlFlow::Continue(()))
}

pub(crate) fn advance_with_hook<F>(
    colony: &Colony,
    mut hook: F,
) -> Result<Outcome, CoordinatorError>
where
    F: FnMut(&Step) -> ControlFlow<()>,
{
    let mut held = hold(colony)?;
    if let Some(who) = held.rolled_back() {
        return Err(CoordinatorError::RolledBack {
            authorised_by: who.to_owned(),
        });
    }
    let hosts = read_all(colony).map_err(CoordinatorError::Unknown)?;
    preflight(colony, &hosts)?;
    for (manifest, known) in colony.hosts.iter().zip(&hosts) {
        let host = manifest.host();
        let to_host = |error| CoordinatorError::Host {
            host: host.to_owned(),
            error,
        };
        if !known.journal.forward_only() {
            decide_forward_only(manifest.dir(), manifest).map_err(to_host)?;
            if hook(&Step::Written {
                host: host.to_owned(),
            })
            .is_break()
            {
                return Ok(Outcome::Interrupted);
            }
        }
        let (journal, _) =
            read_back(manifest.dir(), manifest).map_err(|error| CoordinatorError::ReadBack {
                host: host.to_owned(),
                reason: error.to_string(),
            })?;
        if !journal.forward_only() {
            return Err(CoordinatorError::ReadBack {
                host: host.to_owned(),
                reason: "the journal reads without forward-only".into(),
            });
        }
        if !held.acknowledged(host) {
            acknowledge(&mut held, colony, host)?;
            if hook(&Step::Acknowledged {
                host: host.to_owned(),
            })
            .is_break()
            {
                return Ok(Outcome::Interrupted);
            }
        }
    }
    Ok(Outcome::Decided)
}

/// C5.4: C6 may start only when every host is known now, every host's own
/// journal reads back `forward-only` under M now, and the coordinator's
/// journal acknowledges D for every host. Earlier acknowledgements alone do
/// not release C6.
pub fn may_start_c6(colony: &Colony) -> Result<(), CoordinatorError> {
    let held = hold(colony)?;
    let hosts = read_all(colony).map_err(CoordinatorError::Unknown)?;
    for known in &hosts {
        if !known.journal.forward_only() {
            return Err(CoordinatorError::NotDecided {
                reason: format!("{} does not hold forward-only", known.host),
            });
        }
        if !held.acknowledged(&known.host) {
            return Err(CoordinatorError::NotDecided {
                reason: format!("D on {} is not acknowledged from its read-back", known.host),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
