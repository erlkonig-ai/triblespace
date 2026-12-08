//! W10 (DESIGN r3.4 §6): the decision is final, and one coordinator
//! recovers. Three scratch hosts A, B and C are directories with throwaway
//! keys, one frozen manifest M. Each host also has a scratch marker
//! directory holding a file standing for its C3 sync hold; the coordinator
//! never touches it. (The C2 writer hold is no longer a precondition.)

use super::*;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use crate::signing::SCHEME_ML_DSA_44;
use crate::signing_key_file::switch::{
    init as init_host, record_evidence, run, status, Evidence, JournalReading, JOURNAL_NAME,
    MANIFEST_VERSION_LINE,
};
use crate::signing_key_file::{init as init_legacy, init_typed, signer_handle};

const COORDINATOR: &str = "coord";
const HOSTS: [&str; 3] = ["a", "b", "c"];
const SHARED_DIGEST: [u8; 32] = [7; 32];

struct Colonies {
    root: tempfile::TempDir,
    manifest_path: PathBuf,
}

impl Colonies {
    /// Three hosts at state 1 with prepared keys, and a manifest with one
    /// shared collection held by A and B (adopter A) and a private config
    /// for each host. The coordinator journal lives on C.
    fn new() -> Self {
        Self::with_extra("")
    }

    fn with_extra(extra: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        let mut text = format!("{MANIFEST_VERSION_LINE}\ncoordinator {COORDINATOR}\n");
        for host in HOSTS {
            let dir = root.path().join(host);
            fs::create_dir(&dir).unwrap();
            fs::create_dir(root.path().join(format!("{host}-markers"))).unwrap();
            let old = init_legacy(&dir.join(super::super::KEY_NAME)).unwrap();
            let new = init_typed(&dir.join(super::super::NEXT_NAME), SCHEME_ML_DSA_44).unwrap();
            text.push_str(&format!(
                "host {host} dir {} old-ed25519 {} new-handle {}\n",
                dir.display(),
                hex::encode_upper(old.verifying_key().to_bytes()),
                hex::encode_upper(signer_handle(&new)),
            ));
        }
        text.push_str("coordinator-host c\n");
        text.push_str("shared notes holders a,b adopter a\n");
        for host in HOSTS {
            text.push_str(&format!("private config-{host} host {host}\n"));
        }
        text.push_str(extra);
        let manifest_path = root.path().join("manifest");
        fs::write(&manifest_path, text).unwrap();
        let colonies = Self {
            root,
            manifest_path,
        };
        init(&colonies.colony()).unwrap();
        colonies
    }

    fn colony(&self) -> Colony {
        Colony::load(&self.manifest_path).unwrap()
    }

    fn manifest(&self, host: &str) -> Manifest {
        Manifest::load(&self.manifest_path, host).unwrap()
    }

    fn dir(&self, host: &str) -> PathBuf {
        self.root.path().join(host)
    }

    fn markers(&self, host: &str) -> PathBuf {
        self.root.path().join(format!("{host}-markers"))
    }

    /// C3 as the fixture supplies it: the sync-hold marker created, the
    /// expected checkpoints and adopter-ready recorded.
    fn evidence(&self, host: &str) {
        let manifest = self.manifest(host);
        let dir = self.dir(host);
        fs::write(self.markers(host).join("sync-hold"), host.as_bytes()).unwrap();
        let record = |evidence| record_evidence(&dir, &manifest, &evidence).unwrap();
        if host == "a" || host == "b" {
            record(Evidence::Checkpoint {
                collection: "notes".into(),
                digest: SHARED_DIGEST,
            });
        }
        if host == "a" {
            record(Evidence::AdopterReady {
                collection: "notes".into(),
            });
        }
        record(Evidence::Checkpoint {
            collection: format!("config-{host}"),
            digest: [host.as_bytes()[0]; 32],
        });
        record(Evidence::AdopterReady {
            collection: format!("config-{host}"),
        });
    }

    /// C3 and C4 on one host: journal, evidence, forward to state 5.
    fn switched(&self, host: &str) {
        let manifest = self.manifest(host);
        let dir = self.dir(host);
        init_host(&dir, &manifest).unwrap();
        self.evidence(host);
        intend(&dir, &manifest, &Intent::Forward).unwrap();
        assert_eq!(run(&dir, &manifest).unwrap(), State::Five);
    }

    fn all_switched(&self) {
        for host in HOSTS {
            self.switched(host);
        }
    }

    fn journal(&self, host: &str) -> Vec<u8> {
        fs::read(self.dir(host).join(JOURNAL_NAME)).unwrap()
    }

    fn coordinator_journal(&self) -> Vec<u8> {
        fs::read(self.dir("c").join(COORDINATOR_JOURNAL_NAME)).unwrap()
    }

    /// Every journal byte, the coordinator's included, for hosts that are
    /// reachable.
    fn journals(&self) -> Vec<(String, Vec<u8>)> {
        let mut out: Vec<_> = HOSTS
            .iter()
            .filter(|host| self.dir(host).exists())
            .map(|host| (host.to_string(), self.journal(host)))
            .collect();
        out.push(("coordinator".into(), self.coordinator_journal()));
        out
    }

    fn known(&self, host: &str) -> Journal {
        match status(&self.dir(host), &self.manifest(host))
            .unwrap()
            .journal
        {
            JournalReading::Known(journal) => journal,
            other => panic!("{host}: {other:?}"),
        }
    }

    fn has_rollback_intent(&self, host: &str) -> bool {
        self.known(host)
            .records
            .iter()
            .any(|record| matches!(record, Record::IntentRollback { .. }))
    }

    fn state(&self, host: &str) -> Option<State> {
        status(&self.dir(host), &self.manifest(host))
            .unwrap()
            .observation
            .state()
    }

    /// The sync-hold marker is there, as the fixture wrote it.
    fn marker_untouched(&self, host: &str) -> bool {
        fs::read(self.markers(host).join("sync-hold"))
            .ok()
            .as_deref()
            == Some(host.as_bytes())
    }

    /// Make a host unreachable: its directory is moved away.
    fn take_away(&self, host: &str) {
        fs::rename(
            self.dir(host),
            self.root.path().join(format!("{host}-away")),
        )
        .unwrap();
    }

    fn bring_back(&self, host: &str) {
        fs::rename(
            self.root.path().join(format!("{host}-away")),
            self.dir(host),
        )
        .unwrap();
    }

    fn acknowledged(&self) -> Vec<String> {
        String::from_utf8(self.coordinator_journal())
            .unwrap()
            .lines()
            .filter_map(|line| {
                line.split(' ')
                    .nth(4)
                    .filter(|_| line.contains(" D-acknowledged "))
            })
            .map(str::to_owned)
            .collect()
    }
}

fn interrupt_after_writing(on: &'static str) -> impl FnMut(&Step) -> ControlFlow<()> {
    move |step| {
        if *step == (Step::Written { host: on.into() }) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }
}

// ---------------------------------------------------------------------------
// Bullet 1: forward-only on a host refuses rollback
// ---------------------------------------------------------------------------

/// With `forward-only` in one host's journal, `intent rollback` is refused
/// there, and the coordinator refuses a rollback of the colony.
#[test]
fn forward_only_on_one_host_refuses_rollback_there_and_for_the_colony() {
    let fixture = Colonies::new();
    fixture.all_switched();
    let manifest = fixture.manifest("b");
    assert!(decide_forward_only(&fixture.dir("b"), &manifest).unwrap());
    let before = fixture.journals();
    let result = intend(
        &fixture.dir("b"),
        &manifest,
        &Intent::Rollback {
            authorised_by: COORDINATOR.into(),
        },
    );
    assert!(
        matches!(result, Err(SwitchError::ForwardOnly)),
        "{result:?}"
    );
    let result = rollback(&fixture.colony(), COORDINATOR);
    assert!(
        matches!(&result, Err(CoordinatorError::ForwardOnly { host }) if host == "b"),
        "{result:?}"
    );
    assert_eq!(fixture.journals(), before);
}

/// Before any D, with every host known, an authorised rollback tells every
/// host, and each walks back to state 1.
#[test]
fn an_authorised_rollback_before_d_walks_every_host_back() {
    let fixture = Colonies::new();
    fixture.all_switched();
    rollback(&fixture.colony(), COORDINATOR).unwrap();
    for host in HOSTS {
        assert!(fixture.has_rollback_intent(host), "{host}");
        assert_eq!(
            run(&fixture.dir(host), &fixture.manifest(host)).unwrap(),
            State::One
        );
    }
    let journal = String::from_utf8(fixture.coordinator_journal()).unwrap();
    assert!(
        journal
            .lines()
            .any(|line| line.ends_with(" rollback coord")),
        "{journal}"
    );
}

// ---------------------------------------------------------------------------
// C5.1: the preflight
// ---------------------------------------------------------------------------

/// A missing prerequisite on the last host leaves every D absent; so does a
/// checkpoint that differs between intended holders. A checkpoint from a
/// host that is not an intended holder is not compared.
#[test]
fn a_failed_preflight_on_any_host_writes_no_d_anywhere() {
    // C lacks adopter-ready for its private config.
    let fixture = Colonies::new();
    for host in ["a", "b"] {
        fixture.switched(host);
    }
    let manifest = fixture.manifest("c");
    let dir = fixture.dir("c");
    init_host(&dir, &manifest).unwrap();
    record_evidence(
        &dir,
        &manifest,
        &Evidence::Checkpoint {
            collection: "config-c".into(),
            digest: [1; 32],
        },
    )
    .unwrap();
    intend(&dir, &manifest, &Intent::Forward).unwrap();
    run(&dir, &manifest).unwrap();
    let before = fixture.journals();
    let result = advance(&fixture.colony());
    assert!(
        matches!(&result, Err(CoordinatorError::Preflight { host, .. }) if host == "c"),
        "{result:?}"
    );
    assert_eq!(fixture.journals(), before);
    assert!(may_start_c6(&fixture.colony()).is_err());

    // B's checkpoint of the shared collection differs from A's.
    let fixture = Colonies::new();
    fixture.all_switched();
    record_evidence(
        &fixture.dir("b"),
        &fixture.manifest("b"),
        &Evidence::Checkpoint {
            collection: "notes".into(),
            digest: [8; 32],
        },
    )
    .unwrap();
    let before = fixture.journals();
    let result = advance(&fixture.colony());
    assert!(
        matches!(&result, Err(CoordinatorError::Preflight { host, .. }) if host == "b"),
        "{result:?}"
    );
    assert_eq!(fixture.journals(), before);

    // C, not a holder of notes, checkpoints it with another digest: ignored.
    let fixture = Colonies::new();
    fixture.all_switched();
    record_evidence(
        &fixture.dir("c"),
        &fixture.manifest("c"),
        &Evidence::Checkpoint {
            collection: "notes".into(),
            digest: [9; 32],
        },
    )
    .unwrap();
    assert_eq!(advance(&fixture.colony()).unwrap(), Outcome::Decided);

    // A host not at state 5.
    let fixture = Colonies::new();
    for host in ["a", "b"] {
        fixture.switched(host);
    }
    init_host(&fixture.dir("c"), &fixture.manifest("c")).unwrap();
    fixture.evidence("c");
    let before = fixture.journals();
    let result = advance(&fixture.colony());
    assert!(
        matches!(&result, Err(CoordinatorError::Preflight { host, .. }) if host == "c"),
        "{result:?}"
    );
    assert_eq!(fixture.journals(), before);
}

/// An uninterrupted decision writes D on every host, acknowledges each from
/// its read-back, and then C6 may start. A second run writes nothing.
#[test]
fn a_decision_acknowledges_every_host_and_releases_c6() {
    let fixture = Colonies::new();
    fixture.all_switched();
    assert!(may_start_c6(&fixture.colony()).is_err());
    assert_eq!(advance(&fixture.colony()).unwrap(), Outcome::Decided);
    for host in HOSTS {
        assert!(fixture.known(host).forward_only(), "{host}");
    }
    assert_eq!(fixture.acknowledged(), ["a", "b", "c"]);
    may_start_c6(&fixture.colony()).unwrap();
    let before = fixture.journals();
    assert_eq!(advance(&fixture.colony()).unwrap(), Outcome::Decided);
    assert_eq!(fixture.journals(), before);
}

// ---------------------------------------------------------------------------
// Bullet 2: the interrupted coordinator, and recovery
// ---------------------------------------------------------------------------

/// D synced on A, absent on B, the coordinator interrupted, A unreachable.
/// On recovery nothing moves: B stays as it was (its sync-hold marker
/// untouched, state 5, no rollback intent, no backward step), no write on
/// any reachable host, no rollback and no C6. When A returns, the coordinator
/// writes D on B and C, reads them back, and only then may C6 start.
#[test]
fn an_interrupted_coordinator_recovers_only_forward() {
    let fixture = Colonies::new();
    fixture.all_switched();
    assert_eq!(
        advance_with_hook(&fixture.colony(), interrupt_after_writing("a")).unwrap(),
        Outcome::Interrupted
    );
    assert!(fixture.known("a").forward_only());
    assert!(!fixture.known("b").forward_only());
    assert!(fixture.acknowledged().is_empty());

    fixture.take_away("a");
    // A fresh coordinator reads only files.
    let colony = Colony::load(&fixture.manifest_path).unwrap();
    let before = fixture.journals();
    let result = rollback(&colony, COORDINATOR);
    assert!(
        matches!(&result, Err(CoordinatorError::Unknown(hosts)) if hosts.len() == 1 && hosts[0].host == "a"),
        "{result:?}"
    );
    let result = advance(&colony);
    assert!(
        matches!(result, Err(CoordinatorError::Unknown(_))),
        "{result:?}"
    );
    let result = may_start_c6(&colony);
    assert!(
        matches!(result, Err(CoordinatorError::Unknown(_))),
        "{result:?}"
    );
    assert_eq!(fixture.journals(), before);
    for host in ["b", "c"] {
        assert!(fixture.marker_untouched(host), "{host}");
        assert_eq!(fixture.state(host), Some(State::Five), "{host}");
        assert!(!fixture.has_rollback_intent(host), "{host}");
        assert!(!fixture.known(host).forward_only(), "{host}");
    }
    assert!(fixture.marker_untouched("a"));

    fixture.bring_back("a");
    assert_eq!(advance(&colony).unwrap(), Outcome::Decided);
    for host in HOSTS {
        let journal = fixture.known(host);
        assert!(journal.forward_only(), "{host}");
        assert!(!fixture.has_rollback_intent(host), "{host}");
        assert_eq!(fixture.state(host), Some(State::Five), "{host}");
        assert!(fixture.marker_untouched(host), "{host}");
    }
    assert_eq!(fixture.acknowledged(), ["a", "b", "c"]);
    may_start_c6(&colony).unwrap();
}

/// D written on the last host and the coordinator interrupted before that
/// host's read-back: C6 may not start, although every host's journal now
/// holds D. The next coordinator reads it back, and then C6 may start.
#[test]
fn c6_waits_for_the_read_back_of_every_host() {
    let fixture = Colonies::new();
    fixture.all_switched();
    assert_eq!(
        advance_with_hook(&fixture.colony(), interrupt_after_writing("c")).unwrap(),
        Outcome::Interrupted
    );
    for host in HOSTS {
        assert!(fixture.known(host).forward_only(), "{host}");
    }
    assert_eq!(fixture.acknowledged(), ["a", "b"]);
    let result = may_start_c6(&fixture.colony());
    assert!(
        matches!(result, Err(CoordinatorError::NotDecided { .. })),
        "{result:?}"
    );
    assert_eq!(advance(&fixture.colony()).unwrap(), Outcome::Decided);
    assert_eq!(fixture.acknowledged(), ["a", "b", "c"]);
    may_start_c6(&fixture.colony()).unwrap();
}

/// Earlier acknowledgements alone do not release C6: a host that becomes
/// unknown after every acknowledgement blocks it again.
#[test]
fn earlier_acknowledgements_alone_do_not_release_c6() {
    let fixture = Colonies::new();
    fixture.all_switched();
    assert_eq!(advance(&fixture.colony()).unwrap(), Outcome::Decided);
    may_start_c6(&fixture.colony()).unwrap();
    fixture.take_away("b");
    assert!(may_start_c6(&fixture.colony()).is_err());
    fixture.bring_back("b");
    may_start_c6(&fixture.colony()).unwrap();
    let path = fixture.dir("a").join(JOURNAL_NAME);
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(b"1 torn");
    fs::write(&path, bytes).unwrap();
    assert!(may_start_c6(&fixture.colony()).is_err());
}

// ---------------------------------------------------------------------------
// Bullet 3: a journal that reads as unknown
// ---------------------------------------------------------------------------

/// How A's journal becomes unknown, planted after A holds D's predecessor
/// state (switched, no D) or a torn D.
fn unknowns() -> Vec<(&'static str, fn(&Colonies))> {
    vec![
        ("a torn forward-only", |fixture| {
            let path = fixture.dir("a").join(JOURNAL_NAME);
            let mut bytes = fs::read(&path).unwrap();
            let digest = hex::encode_upper(fixture.colony().digest());
            bytes.extend_from_slice(format!("1 {digest} {COORDINATOR} forward-o").as_bytes());
            fs::write(&path, bytes).unwrap();
        }),
        ("a line under another M", |fixture| {
            let path = fixture.dir("a").join(JOURNAL_NAME);
            let mut bytes = fs::read(&path).unwrap();
            let other = "AB".repeat(32);
            bytes.extend_from_slice(format!("1 {other} {COORDINATOR} forward-only\n").as_bytes());
            fs::write(&path, bytes).unwrap();
        }),
        ("an unreadable journal", |fixture| {
            fs::set_permissions(
                fixture.dir("a").join(JOURNAL_NAME),
                fs::Permissions::from_mode(0o000),
            )
            .unwrap();
        }),
        ("a journal with the wrong mode", |fixture| {
            fs::set_permissions(
                fixture.dir("a").join(JOURNAL_NAME),
                fs::Permissions::from_mode(0o644),
            )
            .unwrap();
        }),
    ]
}

/// Each way A's journal reads as unknown blocks rollback, D and C6, and
/// nothing is written anywhere.
#[test]
fn an_unknown_journal_blocks_rollback_d_and_c6() {
    for (label, plant) in unknowns() {
        let fixture = Colonies::new();
        fixture.all_switched();
        plant(&fixture);
        let colony = fixture.colony();
        let snapshot = || -> Vec<(String, Vec<u8>)> {
            ["b", "c"]
                .iter()
                .map(|host| (host.to_string(), fixture.journal(host)))
                .chain([("coordinator".into(), fixture.coordinator_journal())])
                .collect()
        };
        let before = snapshot();
        let result = rollback(&colony, COORDINATOR);
        assert!(
            matches!(&result, Err(CoordinatorError::Unknown(hosts)) if hosts[0].host == "a"),
            "{label}: {result:?}"
        );
        let result = advance(&colony);
        assert!(
            matches!(&result, Err(CoordinatorError::Unknown(_))),
            "{label}: {result:?}"
        );
        let result = may_start_c6(&colony);
        assert!(result.is_err(), "{label}: {result:?}");
        assert_eq!(snapshot(), before, "{label}");
        for host in ["b", "c"] {
            assert!(!fixture.has_rollback_intent(host), "{label}: {host}");
            assert!(!fixture.known(host).forward_only(), "{label}: {host}");
        }
    }
}

/// The coordinator's own journal reading unknown blocks every action.
#[test]
fn an_unknown_coordinator_journal_blocks_everything() {
    let fixture = Colonies::new();
    fixture.all_switched();
    let path = fixture.dir("c").join(COORDINATOR_JOURNAL_NAME);
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(b"1 partial");
    fs::write(&path, bytes).unwrap();
    let colony = fixture.colony();
    let before = fixture.journals();
    assert!(matches!(
        rollback(&colony, COORDINATOR),
        Err(CoordinatorError::Journal(_))
    ));
    assert!(matches!(
        advance(&colony),
        Err(CoordinatorError::Journal(_))
    ));
    assert!(matches!(
        may_start_c6(&colony),
        Err(CoordinatorError::Journal(_))
    ));
    assert_eq!(fixture.journals(), before);
}

// ---------------------------------------------------------------------------
// The manifest and the evidence records
// ---------------------------------------------------------------------------

/// A slice-3 manifest (no coordinator-host line) still selects a host row
/// for the switch, and the coordinator refuses it for lack of placement.
#[test]
fn the_coordinator_needs_its_placement_and_the_switch_does_not() {
    let fixture = Colonies::new();
    let text = fs::read_to_string(&fixture.manifest_path).unwrap();
    let old: String = text
        .lines()
        .filter(|line| !line.starts_with("coordinator-host"))
        .map(|line| format!("{line}\n"))
        .collect();
    assert!(Manifest::parse(old.as_bytes(), "a").is_ok());
    assert!(matches!(
        Colony::parse(old.as_bytes()),
        Err(SwitchError::Manifest { .. })
    ));
    let unknown_host = text.replace("adopter a", "adopter z");
    assert!(Colony::parse(unknown_host.as_bytes()).is_err());
    let not_holder = text.replace("adopter a", "adopter c");
    assert!(Colony::parse(not_holder.as_bytes()).is_err());
}

/// Checkpoint and adopter-ready records leave a journal known and the
/// switch working.
#[test]
fn evidence_records_keep_the_journal_known() {
    let fixture = Colonies::new();
    fixture.switched("a");
    let journal = fixture.known("a");
    assert!(journal.records.iter().any(|record| matches!(
        record,
        Record::AdopterReady { collection } if collection == "notes"
    )));
    assert!(journal.records.iter().any(|record| matches!(
        record,
        Record::Checkpoint { collection, digest } if collection == "notes" && *digest == SHARED_DIGEST
    )));
    assert_eq!(journal.direction(), Some(Direction::Forward));
    let result = record_evidence(
        &fixture.dir("a"),
        &fixture.manifest("a"),
        &Evidence::AdopterReady {
            collection: "a/b".into(),
        },
    );
    assert!(
        matches!(result, Err(SwitchError::InvalidToken { .. })),
        "{result:?}"
    );
}

// ---------------------------------------------------------------------------
// Astra's review (267f6f82): the decisions consult the coordinator journal
// ---------------------------------------------------------------------------

/// Stand-in for a rollback interrupted between its durable decision and the
/// first host's `intent rollback`: exactly what [`rollback`] writes before
/// it tells any host.
fn rollback_recorded_only(fixture: &Colonies) {
    let colony = fixture.colony();
    let held = hold(&colony).unwrap();
    append_to(
        &held.parent,
        COORDINATOR_JOURNAL_NAME,
        colony.coordinator_manifest(),
        held.inode,
        &Entry::Rollback {
            authorised_by: COORDINATOR.into(),
        },
        &mut |_: Point| ControlFlow::Continue(()),
    )
    .unwrap();
}

/// A recorded rollback stops D, even when no host has heard of it yet:
/// every host still reads forward at state 5, and advance writes nothing.
/// Recovery continues the rollback.
#[test]
fn a_recorded_rollback_stops_d_before_any_host_heard_of_it() {
    let fixture = Colonies::new();
    fixture.all_switched();
    rollback_recorded_only(&fixture);
    for host in HOSTS {
        assert!(!fixture.has_rollback_intent(host), "{host}");
        assert_eq!(fixture.state(host), Some(State::Five), "{host}");
    }
    let colony = fixture.colony();
    let before = fixture.journals();
    let result = advance(&colony);
    assert!(result.is_err(), "{result:?}");
    assert_eq!(fixture.journals(), before);
    for host in HOSTS {
        assert!(!fixture.known(host).forward_only(), "{host}");
    }
    assert!(fixture.acknowledged().is_empty());
    assert!(may_start_c6(&colony).is_err());

    rollback(&colony, COORDINATOR).unwrap();
    for host in HOSTS {
        assert!(fixture.has_rollback_intent(host), "{host}");
        assert_eq!(
            run(&fixture.dir(host), &fixture.manifest(host)).unwrap(),
            State::One
        );
    }
    assert!(advance(&colony).is_err());
}

/// D acknowledged for A, then the coordinator interrupted before B. A
/// returns with a valid journal under M from just before D (a stale copy),
/// and B and C hold no D. The coordinator's own acknowledgement means
/// forward only: rollback is refused and writes nothing; advance writes D
/// on A again and goes on.
#[test]
fn an_acknowledged_d_refuses_rollback_whatever_the_hosts_show_now() {
    let fixture = Colonies::new();
    fixture.all_switched();
    let stale = fixture.journal("a");
    let interrupt = |step: &Step| {
        if *step == (Step::Acknowledged { host: "a".into() }) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    assert_eq!(
        advance_with_hook(&fixture.colony(), interrupt).unwrap(),
        Outcome::Interrupted
    );
    assert_eq!(fixture.acknowledged(), ["a"]);
    fs::write(fixture.dir("a").join(JOURNAL_NAME), &stale).unwrap();
    for host in HOSTS {
        assert!(!fixture.known(host).forward_only(), "{host}");
    }
    let colony = fixture.colony();
    let before = fixture.journals();
    let result = rollback(&colony, COORDINATOR);
    assert!(result.is_err(), "{result:?}");
    assert_eq!(fixture.journals(), before);
    for host in HOSTS {
        assert!(!fixture.has_rollback_intent(host), "{host}");
    }
    assert_eq!(advance(&colony).unwrap(), Outcome::Decided);
    for host in HOSTS {
        assert!(fixture.known(host).forward_only(), "{host}");
    }
    assert_eq!(fixture.acknowledged(), ["a", "b", "c"]);
    may_start_c6(&colony).unwrap();
}

/// D synced on B (A already acknowledged), then B's read-back fails. The
/// error must not say that nothing was written; once B reads back, recovery
/// is forward: rollback refused, advance completes.
#[test]
fn a_failed_read_back_after_d_is_reported_as_a_possible_write() {
    let fixture = Colonies::new();
    fixture.all_switched();
    let journal_b = fixture.dir("b").join(JOURNAL_NAME);
    let unreadable = |step: &Step| {
        if *step == (Step::Written { host: "b".into() }) {
            fs::set_permissions(&journal_b, fs::Permissions::from_mode(0o000)).unwrap();
        }
        ControlFlow::Continue(())
    };
    let result = advance_with_hook(&fixture.colony(), unreadable);
    let error = result.expect_err("the read-back of B failed");
    let text = error.to_string();
    assert!(!text.contains("nothing written"), "{text}");
    assert!(text.contains("may"), "{text}");
    assert!(text.contains("forward"), "{text}");
    assert_eq!(fixture.acknowledged(), ["a"]);

    fs::set_permissions(&journal_b, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(fixture.known("b").forward_only());
    let colony = fixture.colony();
    let before = fixture.journals();
    assert!(rollback(&colony, COORDINATOR).is_err());
    assert_eq!(fixture.journals(), before);
    assert_eq!(advance(&colony).unwrap(), Outcome::Decided);
    assert_eq!(fixture.acknowledged(), ["a", "b", "c"]);
    may_start_c6(&colony).unwrap();
}
