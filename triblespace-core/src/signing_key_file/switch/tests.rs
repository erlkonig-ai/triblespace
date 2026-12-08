//! W7 and the single-host half of W10 (DESIGN r3.3 §6), with throwaway keys
//! in temporary directories only.

use super::*;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::signing_key_file::{init as init_legacy, init_typed, load_existing};

const HOST: &str = "h1";
const COORDINATOR: &str = "coord";

/// A key directory with an old key at K and a prepared new key at N, and a
/// manifest for them in a separate directory.
struct Fixture {
    keys: tempfile::TempDir,
    _manifests: tempfile::TempDir,
    manifest_path: PathBuf,
    old_public: [u8; 32],
    new_handle: [u8; 32],
    old_bytes: Vec<u8>,
    old_inode: u64,
    new_inode: u64,
}

fn manifest_text(dir: &Path, old_public: &[u8; 32], new_handle: &[u8; 32]) -> String {
    format!(
        "{MANIFEST_VERSION_LINE}\ncoordinator {COORDINATOR}\nhost other dir /nonexistent/other old-ed25519 {} new-handle {}\nhost {HOST} dir {} old-ed25519 {} new-handle {}\n",
        "00".repeat(32),
        "00".repeat(32),
        dir.display(),
        hex::encode_upper(old_public),
        hex::encode_upper(new_handle),
    )
}

fn ino(path: &Path) -> u64 {
    fs::symlink_metadata(path).unwrap().ino()
}

impl Fixture {
    fn new() -> Self {
        let keys = tempfile::tempdir().unwrap();
        let manifests = tempfile::tempdir().unwrap();
        let old = init_legacy(&keys.path().join(KEY_NAME)).unwrap();
        let new = init_typed(&keys.path().join(NEXT_NAME), SCHEME_ML_DSA_44).unwrap();
        let old_public = old.verifying_key().to_bytes();
        let new_handle = signer_handle(&new);
        let manifest_path = manifests.path().join("manifest");
        fs::write(
            &manifest_path,
            manifest_text(keys.path(), &old_public, &new_handle),
        )
        .unwrap();
        let old_bytes = fs::read(keys.path().join(KEY_NAME)).unwrap();
        let old_inode = ino(&keys.path().join(KEY_NAME));
        let new_inode = ino(&keys.path().join(NEXT_NAME));
        Self {
            keys,
            _manifests: manifests,
            manifest_path,
            old_public,
            new_handle,
            old_bytes,
            old_inode,
            new_inode,
        }
    }

    fn dir(&self) -> &Path {
        self.keys.path()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir().join(name)
    }

    fn manifest(&self) -> Manifest {
        Manifest::load(&self.manifest_path, HOST).unwrap()
    }

    fn rollback() -> Intent {
        Intent::Rollback {
            authorised_by: COORDINATOR.to_owned(),
        }
    }

    /// Every name in the directory with its inode and bytes.
    fn snapshot(&self) -> Vec<(String, u64, Vec<u8>)> {
        let mut entries: Vec<_> = fs::read_dir(self.dir())
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let path = entry.path();
                let bytes = if path.is_symlink() {
                    fs::read_link(&path)
                        .unwrap()
                        .into_os_string()
                        .into_encoded_bytes()
                } else {
                    fs::read(&path).unwrap_or_default()
                };
                (entry.file_name().into_string().unwrap(), ino(&path), bytes)
            })
            .collect();
        entries.sort();
        entries
    }

    fn journal_bytes(&self) -> Vec<u8> {
        fs::read(self.path(JOURNAL_NAME)).unwrap()
    }

    /// The state of the names, read without the switch's code.
    fn state(&self) -> u8 {
        let key = self.holds(KEY_NAME);
        let retired = self.holds(RETIRED_NAME);
        let next = self.holds(NEXT_NAME);
        let same = |a: &str, b: &str| ino(&self.path(a)) == ino(&self.path(b));
        match (key, retired, next) {
            (Some('o'), None, Some('n')) => 1,
            (Some('o'), Some('o'), Some('n')) if same(KEY_NAME, RETIRED_NAME) => 2,
            (None, Some('o'), Some('n')) => 3,
            (Some('n'), Some('o'), Some('n')) if same(KEY_NAME, NEXT_NAME) => 4,
            (Some('n'), Some('o'), None) => 5,
            other => panic!("not a table state: {other:?}"),
        }
    }

    /// 'o' for the old key, 'n' for the new one, `None` when absent.
    fn holds(&self, name: &str) -> Option<char> {
        let path = self.path(name);
        if fs::symlink_metadata(&path).is_err() {
            return None;
        }
        if let Ok(key) = load_existing(&path) {
            assert_eq!(key.verifying_key().to_bytes(), self.old_public, "{name}");
            return Some('o');
        }
        let signer = crate::signing_key_file::load_typed(&path).unwrap();
        assert_eq!(signer_handle(&signer), self.new_handle, "{name}");
        Some('n')
    }

    /// Both keys keep at least one name in the directory, and the old key's
    /// file is still the original inode with the original bytes.
    fn assert_both_keys_named(&self) {
        let mut old = false;
        let mut new = false;
        for entry in fs::read_dir(self.dir()).unwrap() {
            let path = entry.unwrap().path();
            if path.is_symlink() || !path.is_file() {
                continue;
            }
            if let Ok(key) = load_existing(&path) {
                if key.verifying_key().to_bytes() == self.old_public && ino(&path) == self.old_inode
                {
                    assert_eq!(fs::read(&path).unwrap(), self.old_bytes);
                    old = true;
                }
            } else if let Ok(signer) = crate::signing_key_file::load_typed(&path) {
                if signer_handle(&signer) == self.new_handle && ino(&path) == self.new_inode {
                    new = true;
                }
            }
        }
        assert!(old, "the old key lost its last name");
        assert!(new, "the new key lost its last name");
    }

    /// Init, a forward intent, and a walk to state 5.
    fn switched(&self) {
        let manifest = self.manifest();
        init(self.dir(), &manifest).unwrap();
        intend(self.dir(), &manifest, &Intent::Forward).unwrap();
        assert_eq!(run(self.dir(), &manifest).unwrap(), State::Five);
    }
}

fn private_write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// Run with a hook that stops the walk at the first point `stop` accepts.
fn run_stopping_at(
    fixture: &Fixture,
    stop: impl Fn(Point) -> bool,
) -> Result<Option<State>, SwitchError> {
    run_with_hook(fixture.dir(), &fixture.manifest(), |point| {
        if stop(point) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })
}

#[test]
fn forward_then_rollback_walk_the_table_and_keep_the_files() {
    let fixture = Fixture::new();
    fixture.switched();
    assert_eq!(fixture.state(), 5);
    assert_eq!(
        fs::read(fixture.path(RETIRED_NAME)).unwrap(),
        fixture.old_bytes
    );
    assert_eq!(ino(&fixture.path(RETIRED_NAME)), fixture.old_inode);
    assert_eq!(ino(&fixture.path(KEY_NAME)), fixture.new_inode);
    let journal = fs::metadata(fixture.path(JOURNAL_NAME)).unwrap();
    assert_eq!(journal.permissions().mode() & 0o777, 0o600);

    let manifest = fixture.manifest();
    intend(fixture.dir(), &manifest, &Fixture::rollback()).unwrap();
    assert_eq!(run(fixture.dir(), &manifest).unwrap(), State::One);
    assert_eq!(fixture.state(), 1);
    assert_eq!(fs::read(fixture.path(KEY_NAME)).unwrap(), fixture.old_bytes);
    assert_eq!(ino(&fixture.path(KEY_NAME)), fixture.old_inode);
    assert_eq!(ino(&fixture.path(NEXT_NAME)), fixture.new_inode);

    // Every record carries M and the coordinator, one line each.
    let text = String::from_utf8(fixture.journal_bytes()).unwrap();
    let digest = hex::encode_upper(manifest.digest());
    assert!(text.ends_with('\n'));
    for line in text.lines() {
        let fields: Vec<_> = line.split(' ').collect();
        assert_eq!(fields[1], digest, "{line}");
        assert_eq!(fields[2], COORDINATOR, "{line}");
    }
    let records: Vec<_> = text
        .lines()
        .map(|line| line.splitn(4, ' ').nth(3).unwrap())
        .collect();
    assert_eq!(
        records,
        vec![
            "init v1",
            "intent forward",
            "step 1 2",
            "step 2 3",
            "step 3 4",
            "step 4 5",
            "intent rollback coord",
            "step 5 4",
            "step 4 3",
            "step 3 2",
            "step 2 1",
        ]
    );
}

/// W7: stop after every step, both ways, at both points of a step, and
/// restart. Each run ends at the state its journal asks for.
#[test]
fn the_switch_resumes_after_every_step_both_ways() {
    let forward = [(1, 2), (2, 3), (3, 4), (4, 5)];
    let backward = [(5, 4), (4, 3), (3, 2), (2, 1)];
    for (direction, steps) in [
        (Direction::Forward, forward),
        (Direction::Rollback, backward),
    ] {
        for (from, to) in steps {
            for after_step in [false, true] {
                let fixture = Fixture::new();
                let manifest = fixture.manifest();
                if direction == Direction::Rollback {
                    fixture.switched();
                    intend(fixture.dir(), &manifest, &Fixture::rollback()).unwrap();
                } else {
                    init(fixture.dir(), &manifest).unwrap();
                    intend(fixture.dir(), &manifest, &Intent::Forward).unwrap();
                }
                let label = format!("{direction:?} {from}->{to} after_step={after_step}");
                let from_state = State::from_number(from).unwrap();
                let to_state = State::from_number(to).unwrap();
                let stopped = run_stopping_at(&fixture, |point| {
                    point
                        == if after_step {
                            Point::Stepped {
                                from: from_state,
                                to: to_state,
                            }
                        } else {
                            Point::Recorded {
                                from: from_state,
                                to: to_state,
                            }
                        }
                })
                .unwrap();
                assert_eq!(stopped, None, "{label}");
                assert_eq!(
                    fixture.state(),
                    if after_step { to } else { from },
                    "{label}"
                );
                fixture.assert_both_keys_named();

                let target = if direction == Direction::Forward {
                    State::Five
                } else {
                    State::One
                };
                assert_eq!(run(fixture.dir(), &manifest).unwrap(), target, "{label}");
                assert_eq!(fixture.state(), target.number(), "{label}");
                fixture.assert_both_keys_named();
            }
        }
    }
}

/// W7: a walk stopped after every single step needs one restart per step.
#[test]
fn a_walk_stopped_after_each_step_restarts_through_every_state() {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    init(fixture.dir(), &manifest).unwrap();
    intend(fixture.dir(), &manifest, &Intent::Forward).unwrap();
    let mut seen = vec![fixture.state()];
    loop {
        match run_stopping_at(&fixture, |point| matches!(point, Point::Stepped { .. })).unwrap() {
            None => seen.push(fixture.state()),
            Some(state) => {
                assert_eq!(state, State::Five);
                break;
            }
        }
        fixture.assert_both_keys_named();
    }
    assert_eq!(seen, vec![1, 2, 3, 4, 5]);

    intend(fixture.dir(), &manifest, &Fixture::rollback()).unwrap();
    let mut seen = vec![fixture.state()];
    while run_stopping_at(&fixture, |point| matches!(point, Point::Stepped { .. }))
        .unwrap()
        .is_none()
    {
        seen.push(fixture.state());
        fixture.assert_both_keys_named();
    }
    assert_eq!(seen, vec![5, 4, 3, 2, 1]);
}

/// W7: a restart in state 3 goes the way the journal's last intent says,
/// whichever way the walk reached it.
#[test]
fn a_restart_in_state_3_follows_the_journal_both_ways() {
    // Forward into 3, restart forward.
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    init(fixture.dir(), &manifest).unwrap();
    intend(fixture.dir(), &manifest, &Intent::Forward).unwrap();
    let stop = |point| {
        point
            == Point::Stepped {
                from: State::Two,
                to: State::Three,
            }
    };
    assert_eq!(run_stopping_at(&fixture, stop).unwrap(), None);
    assert_eq!(fixture.state(), 3);
    assert_eq!(run(fixture.dir(), &manifest).unwrap(), State::Five);

    // Backward into 3, restart backward.
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    fixture.switched();
    intend(fixture.dir(), &manifest, &Fixture::rollback()).unwrap();
    let stop = |point| {
        point
            == Point::Stepped {
                from: State::Four,
                to: State::Three,
            }
    };
    assert_eq!(run_stopping_at(&fixture, stop).unwrap(), None);
    assert_eq!(fixture.state(), 3);
    assert_eq!(run(fixture.dir(), &manifest).unwrap(), State::One);
    assert_eq!(fs::read(fixture.path(KEY_NAME)).unwrap(), fixture.old_bytes);

    // Forward into 3, then the coordinator turns back before D.
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    init(fixture.dir(), &manifest).unwrap();
    intend(fixture.dir(), &manifest, &Intent::Forward).unwrap();
    let stop = |point| {
        point
            == Point::Stepped {
                from: State::Two,
                to: State::Three,
            }
    };
    assert_eq!(run_stopping_at(&fixture, stop).unwrap(), None);
    intend(fixture.dir(), &manifest, &Fixture::rollback()).unwrap();
    assert_eq!(run(fixture.dir(), &manifest).unwrap(), State::One);
    fixture.assert_both_keys_named();
}

/// W7: a failed journal sync stops the walk before its step: no key name
/// changes, in either direction, at any state.
#[test]
fn a_journal_sync_error_changes_no_key_name() {
    for direction in [Direction::Forward, Direction::Rollback] {
        for skip in 0..4 {
            let fixture = Fixture::new();
            let manifest = fixture.manifest();
            if direction == Direction::Rollback {
                fixture.switched();
                intend(fixture.dir(), &manifest, &Fixture::rollback()).unwrap();
            } else {
                init(fixture.dir(), &manifest).unwrap();
                intend(fixture.dir(), &manifest, &Intent::Forward).unwrap();
            }
            // Walk `skip` steps, then fail the next step record's sync.
            for _ in 0..skip {
                assert_eq!(
                    run_stopping_at(&fixture, |point| matches!(point, Point::Stepped { .. }))
                        .unwrap(),
                    None
                );
            }
            let state = fixture.state();
            let names: Vec<_> = fixture
                .snapshot()
                .into_iter()
                .filter(|(name, _, _)| name != JOURNAL_NAME)
                .collect();
            let result = run_stopping_at(&fixture, |point| point == Point::JournalSync);
            assert!(
                matches!(result, Err(SwitchError::Journal { .. })),
                "{direction:?} skip {skip}: {result:?}"
            );
            let after: Vec<_> = fixture
                .snapshot()
                .into_iter()
                .filter(|(name, _, _)| name != JOURNAL_NAME)
                .collect();
            assert_eq!(after, names, "{direction:?} skip {skip}");
            assert_eq!(fixture.state(), state);
            fixture.assert_both_keys_named();
        }
    }

    // An intent whose sync fails reports the failure.
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    init(fixture.dir(), &manifest).unwrap();
    let result = intend_with_hook(fixture.dir(), &manifest, &Intent::Forward, |point| {
        if point == Point::JournalSync {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    assert!(
        matches!(result, Err(SwitchError::Journal { .. })),
        "{result:?}"
    );
    assert_eq!(fixture.state(), 1);
}

/// Planted break (a): a different file at E before step 1, including a copy
/// of the old key on its own inode and a symlink to K.
#[test]
fn a_different_file_at_e_before_step_1_stops_the_switch() {
    let other = SigningKey::from_bytes(&[7; 32]);
    let plants: [(&str, Box<dyn Fn(&Fixture)>); 4] = [
        (
            "another legacy key",
            Box::new(move |fixture: &Fixture| {
                private_write(
                    &fixture.path(RETIRED_NAME),
                    hex::encode(other.to_bytes()).as_bytes(),
                )
            }),
        ),
        (
            "a copy of the old key on another inode",
            Box::new(|fixture: &Fixture| {
                private_write(&fixture.path(RETIRED_NAME), &fixture.old_bytes)
            }),
        ),
        (
            "a symlink to K",
            Box::new(|fixture: &Fixture| {
                std::os::unix::fs::symlink(KEY_NAME, fixture.path(RETIRED_NAME)).unwrap()
            }),
        ),
        (
            "the new key, typed",
            Box::new(|fixture: &Fixture| {
                fs::hard_link(fixture.path(NEXT_NAME), fixture.path(RETIRED_NAME)).unwrap()
            }),
        ),
    ];
    for (label, plant) in plants.iter() {
        let fixture = Fixture::new();
        let manifest = fixture.manifest();
        init(fixture.dir(), &manifest).unwrap();
        intend(fixture.dir(), &manifest, &Intent::Forward).unwrap();
        plant(&fixture);
        let before = fixture.snapshot();
        let result = run(fixture.dir(), &manifest);
        assert!(
            matches!(result, Err(SwitchError::Unrecognised(_))),
            "{label}: {result:?}"
        );
        let after = fixture.snapshot();
        let without_journal = |entries: Vec<(String, u64, Vec<u8>)>| -> Vec<_> {
            entries
                .into_iter()
                .filter(|(name, _, _)| name != JOURNAL_NAME)
                .collect()
        };
        assert_eq!(without_journal(after), without_journal(before), "{label}");
        fixture.assert_both_keys_named();
    }
}

/// Planted break (b): N replaced between steps with another typed key, or
/// with a copy of the new key on its own inode. The original new key is
/// kept under another name by the test, which the switch never touches.
#[test]
fn n_replaced_between_steps_stops_the_switch() {
    for (from, to) in [(1, 2), (2, 3), (3, 4)] {
        for copy in [false, true] {
            let fixture = Fixture::new();
            let manifest = fixture.manifest();
            init(fixture.dir(), &manifest).unwrap();
            intend(fixture.dir(), &manifest, &Intent::Forward).unwrap();
            let from_state = State::from_number(from).unwrap();
            let to_state = State::from_number(to).unwrap();
            let label = format!("after {from}->{to} copy={copy}");
            let mut planted = None;
            let result = run_with_hook(fixture.dir(), &manifest, |point| {
                if point
                    == (Point::Stepped {
                        from: from_state,
                        to: to_state,
                    })
                {
                    let next = fixture.path(NEXT_NAME);
                    fs::hard_link(&next, fixture.path("kept.next")).unwrap();
                    fs::remove_file(&next).unwrap();
                    if copy {
                        private_write(&next, &fs::read(fixture.path("kept.next")).unwrap());
                    } else {
                        init_typed(&next, SCHEME_ML_DSA_44).unwrap();
                    }
                    planted = Some(fixture.snapshot());
                }
                ControlFlow::Continue(())
            });
            assert!(
                matches!(result, Err(SwitchError::Unrecognised(_))),
                "{label}: {result:?}"
            );
            let planted = planted.expect("the hook ran");
            let without_journal = |entries: Vec<(String, u64, Vec<u8>)>| -> Vec<_> {
                entries
                    .into_iter()
                    .filter(|(name, _, _)| name != JOURNAL_NAME)
                    .collect()
            };
            assert_eq!(
                without_journal(fixture.snapshot()),
                without_journal(planted),
                "{label}"
            );
            fixture.assert_both_keys_named();
        }
    }
}

/// Planted break (c): P_old changed in the manifest after state 2. The
/// journal's records carry the old M, so it reads as unknown, and the names
/// class as other under the changed manifest.
#[test]
fn a_changed_old_key_in_the_manifest_after_state_2_stops_the_switch() {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    init(fixture.dir(), &manifest).unwrap();
    intend(fixture.dir(), &manifest, &Intent::Forward).unwrap();
    let stop = |point| {
        point
            == Point::Stepped {
                from: State::One,
                to: State::Two,
            }
    };
    assert_eq!(run_stopping_at(&fixture, stop).unwrap(), None);
    assert_eq!(fixture.state(), 2);

    let changed = SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
    fs::write(
        &fixture.manifest_path,
        manifest_text(fixture.dir(), &changed, &fixture.new_handle),
    )
    .unwrap();
    let changed_manifest = fixture.manifest();
    assert_ne!(changed_manifest.digest(), manifest.digest());

    let before = fixture.snapshot();
    for action in 0..4 {
        let result = match action {
            0 => run(fixture.dir(), &changed_manifest).map(|_| ()),
            1 => intend(fixture.dir(), &changed_manifest, &Intent::Forward),
            2 => intend(fixture.dir(), &changed_manifest, &Fixture::rollback()),
            _ => decide_forward_only(fixture.dir(), &changed_manifest).map(|_| ()),
        };
        assert!(
            matches!(result, Err(SwitchError::JournalUnknown { .. })),
            "action {action}: {result:?}"
        );
        assert_eq!(fixture.snapshot(), before, "action {action}");
    }
    let status = status(fixture.dir(), &changed_manifest).unwrap();
    assert!(matches!(status.journal, JournalReading::Unknown { .. }));
    assert!(matches!(status.observation.key, Class::Other(_)));
    assert!(matches!(status.observation.retired, Class::Other(_)));
    assert_eq!(status.observation.state(), None);
    fixture.assert_both_keys_named();
}

/// A same-key copy where state 2 or 4 needs a second name of one inode: the
/// switch must not unlink a name whose key has no alias.
#[test]
fn a_same_key_copy_is_not_an_alias() {
    // State 2 with E a copy of K on its own inode.
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    init(fixture.dir(), &manifest).unwrap();
    intend(fixture.dir(), &manifest, &Intent::Forward).unwrap();
    let mut planted = None;
    let result = run_with_hook(fixture.dir(), &manifest, |point| {
        if point
            == (Point::Stepped {
                from: State::One,
                to: State::Two,
            })
        {
            let retired = fixture.path(RETIRED_NAME);
            fs::hard_link(&retired, fixture.path("kept.old")).unwrap();
            fs::remove_file(&retired).unwrap();
            private_write(&retired, &fixture.old_bytes);
            planted = Some(fixture.snapshot());
        }
        ControlFlow::Continue(())
    });
    assert!(
        matches!(result, Err(SwitchError::Unrecognised(_))),
        "{result:?}"
    );
    let planted: Vec<_> = planted
        .unwrap()
        .into_iter()
        .filter(|(name, _, _)| name != JOURNAL_NAME)
        .collect();
    let after: Vec<_> = fixture
        .snapshot()
        .into_iter()
        .filter(|(name, _, _)| name != JOURNAL_NAME)
        .collect();
    assert_eq!(after, planted);

    // State 4 going back with K a copy of N on its own inode.
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    fixture.switched();
    intend(fixture.dir(), &manifest, &Fixture::rollback()).unwrap();
    let mut planted = None;
    let result = run_with_hook(fixture.dir(), &manifest, |point| {
        if point
            == (Point::Stepped {
                from: State::Five,
                to: State::Four,
            })
        {
            let key = fixture.path(KEY_NAME);
            let bytes = fs::read(&key).unwrap();
            fs::remove_file(&key).unwrap();
            private_write(&key, &bytes);
            planted = Some(fixture.snapshot());
        }
        ControlFlow::Continue(())
    });
    assert!(
        matches!(result, Err(SwitchError::Unrecognised(_))),
        "{result:?}"
    );
    let planted: Vec<_> = planted
        .unwrap()
        .into_iter()
        .filter(|(name, _, _)| name != JOURNAL_NAME)
        .collect();
    let after: Vec<_> = fixture
        .snapshot()
        .into_iter()
        .filter(|(name, _, _)| name != JOURNAL_NAME)
        .collect();
    assert_eq!(after, planted);
    fixture.assert_both_keys_named();
}

/// W10, one host: after forward-only, a rollback intent is refused and the
/// journal is unchanged.
#[test]
fn forward_only_refuses_a_rollback_intent() {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    fixture.switched();
    assert!(decide_forward_only(fixture.dir(), &manifest).unwrap());
    assert!(!decide_forward_only(fixture.dir(), &manifest).unwrap());
    let journal = fixture.journal_bytes();
    let result = intend(fixture.dir(), &manifest, &Fixture::rollback());
    assert!(
        matches!(result, Err(SwitchError::ForwardOnly)),
        "{result:?}"
    );
    assert_eq!(fixture.journal_bytes(), journal);
    assert_eq!(run(fixture.dir(), &manifest).unwrap(), State::Five);
    assert_eq!(fixture.state(), 5);
    let status = status(fixture.dir(), &manifest).unwrap();
    match status.journal {
        JournalReading::Known(journal) => {
            assert!(journal.forward_only());
            assert_eq!(journal.direction(), Some(Direction::Forward));
        }
        other => panic!("{other:?}"),
    }
}

/// D needs a forward intent and the files at state 5.
#[test]
fn forward_only_needs_a_finished_forward_switch() {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    init(fixture.dir(), &manifest).unwrap();
    let result = decide_forward_only(fixture.dir(), &manifest);
    assert!(
        matches!(result, Err(SwitchError::NotSwitched(_))),
        "{result:?}"
    );
    intend(fixture.dir(), &manifest, &Intent::Forward).unwrap();
    let stop = |point| {
        point
            == Point::Stepped {
                from: State::Two,
                to: State::Three,
            }
    };
    assert_eq!(run_stopping_at(&fixture, stop).unwrap(), None);
    let result = decide_forward_only(fixture.dir(), &manifest);
    assert!(
        matches!(result, Err(SwitchError::NotSwitched(_))),
        "{result:?}"
    );
    assert_eq!(run(fixture.dir(), &manifest).unwrap(), State::Five);
    intend(fixture.dir(), &manifest, &Fixture::rollback()).unwrap();
    let result = decide_forward_only(fixture.dir(), &manifest);
    assert!(
        matches!(result, Err(SwitchError::NotSwitched(_))),
        "{result:?}"
    );
}

/// The ways a journal reads as unknown, each planted at state 3 with a
/// forward intent behind it.
fn unknown_journals() -> Vec<(&'static str, Box<dyn Fn(&Fixture, &Manifest)>)> {
    vec![
        (
            "a partial last line",
            Box::new(|fixture: &Fixture, manifest: &Manifest| {
                let mut file = fs::OpenOptions::new()
                    .append(true)
                    .open(fixture.path(JOURNAL_NAME))
                    .unwrap();
                write!(
                    file,
                    "1 {} {COORDINATOR} intent rollback {COORDINATOR}",
                    hex::encode_upper(manifest.digest())
                )
                .unwrap();
            }),
        ),
        (
            "a record under another M",
            Box::new(|fixture: &Fixture, _: &Manifest| {
                let mut file = fs::OpenOptions::new()
                    .append(true)
                    .open(fixture.path(JOURNAL_NAME))
                    .unwrap();
                writeln!(
                    file,
                    "1 {} {COORDINATOR} intent rollback {COORDINATOR}",
                    "AB".repeat(32)
                )
                .unwrap();
            }),
        ),
        (
            "a line that does not parse",
            Box::new(|fixture: &Fixture, manifest: &Manifest| {
                let mut file = fs::OpenOptions::new()
                    .append(true)
                    .open(fixture.path(JOURNAL_NAME))
                    .unwrap();
                writeln!(
                    file,
                    "1 {} {COORDINATOR} intent sideways",
                    hex::encode_upper(manifest.digest())
                )
                .unwrap();
            }),
        ),
        (
            "an unreadable file",
            Box::new(|fixture: &Fixture, _: &Manifest| {
                fs::set_permissions(
                    fixture.path(JOURNAL_NAME),
                    fs::Permissions::from_mode(0o000),
                )
                .unwrap();
            }),
        ),
        (
            "group permissions",
            Box::new(|fixture: &Fixture, _: &Manifest| {
                fs::set_permissions(
                    fixture.path(JOURNAL_NAME),
                    fs::Permissions::from_mode(0o640),
                )
                .unwrap();
            }),
        ),
        (
            "a symlink",
            Box::new(|fixture: &Fixture, _: &Manifest| {
                let journal = fixture.path(JOURNAL_NAME);
                fs::rename(&journal, fixture.path("kept.cutover")).unwrap();
                std::os::unix::fs::symlink("kept.cutover", &journal).unwrap();
            }),
        ),
    ]
}

/// W10, one host: a partial, foreign-M or unreadable journal reads as
/// unknown and blocks both directions and D. Nothing changes.
#[test]
fn an_unknown_journal_blocks_both_directions() {
    for (label, plant) in unknown_journals() {
        let fixture = Fixture::new();
        let manifest = fixture.manifest();
        init(fixture.dir(), &manifest).unwrap();
        intend(fixture.dir(), &manifest, &Intent::Forward).unwrap();
        let stop = |point| {
            point
                == Point::Stepped {
                    from: State::Two,
                    to: State::Three,
                }
        };
        assert_eq!(run_stopping_at(&fixture, stop).unwrap(), None, "{label}");
        plant(&fixture, &manifest);
        let before = fixture.snapshot_metadata();
        for action in 0..5 {
            let result = match action {
                0 => run(fixture.dir(), &manifest).map(|_| ()),
                1 => intend(fixture.dir(), &manifest, &Intent::Forward),
                2 => intend(fixture.dir(), &manifest, &Fixture::rollback()),
                3 => decide_forward_only(fixture.dir(), &manifest).map(|_| ()),
                _ => init(fixture.dir(), &manifest),
            };
            assert!(
                matches!(result, Err(SwitchError::JournalUnknown { .. })),
                "{label}, action {action}: {result:?}"
            );
            assert_eq!(
                fixture.snapshot_metadata(),
                before,
                "{label}, action {action}"
            );
        }
        let status = status(fixture.dir(), &manifest).unwrap();
        assert!(
            matches!(status.journal, JournalReading::Unknown { .. }),
            "{label}: {:?}",
            status.journal
        );
        assert_eq!(status.observation.state(), Some(State::Three), "{label}");
        assert_eq!(fixture.state(), 3);
        fs::set_permissions(
            fixture.path(JOURNAL_NAME),
            fs::Permissions::from_mode(0o600),
        )
        .ok();
    }
}

impl Fixture {
    /// Names, inodes, modes and sizes, readable whatever a file's mode is.
    fn snapshot_metadata(&self) -> Vec<(String, u64, u32, u64)> {
        let mut entries: Vec<_> = fs::read_dir(self.dir())
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let metadata = fs::symlink_metadata(entry.path()).unwrap();
                (
                    entry.file_name().into_string().unwrap(),
                    metadata.ino(),
                    metadata.permissions().mode(),
                    metadata.len(),
                )
            })
            .collect();
        entries.sort();
        entries
    }
}

/// Planted break for W10: a crash in the middle of appending D leaves a
/// partial `forward-only` line. A reader that drops a partial last line
/// would read "no D" and allow a rollback; it must read unknown.
#[test]
fn a_partial_forward_only_is_not_read_as_no_decision() {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    fixture.switched();
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(fixture.path(JOURNAL_NAME))
        .unwrap();
    write!(
        file,
        "1 {} {COORDINATOR} forward-only",
        hex::encode_upper(manifest.digest())
    )
    .unwrap();
    drop(file);
    let journal = fixture.journal_bytes();
    let result = intend(fixture.dir(), &manifest, &Fixture::rollback());
    assert!(
        matches!(result, Err(SwitchError::JournalUnknown { .. })),
        "{result:?}"
    );
    let result = run(fixture.dir(), &manifest);
    assert!(
        matches!(result, Err(SwitchError::JournalUnknown { .. })),
        "{result:?}"
    );
    assert_eq!(fixture.journal_bytes(), journal);
    assert_eq!(fixture.state(), 5);
}

/// A missing journal is not an initialization: nothing acts without one,
/// and only init creates it, at state 1, once.
#[test]
fn a_missing_journal_is_distinct_from_init() {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    let before = fixture.snapshot();
    for action in 0..4 {
        let result = match action {
            0 => run(fixture.dir(), &manifest).map(|_| ()),
            1 => intend(fixture.dir(), &manifest, &Intent::Forward),
            2 => intend(fixture.dir(), &manifest, &Fixture::rollback()),
            _ => decide_forward_only(fixture.dir(), &manifest).map(|_| ()),
        };
        assert!(
            matches!(result, Err(SwitchError::NoJournal)),
            "action {action}: {result:?}"
        );
        assert_eq!(fixture.snapshot(), before, "action {action}");
    }
    assert_eq!(
        status(fixture.dir(), &manifest).unwrap().journal,
        JournalReading::Absent
    );

    init(fixture.dir(), &manifest).unwrap();
    let journal = fixture.journal_bytes();
    assert!(matches!(
        init(fixture.dir(), &manifest),
        Err(SwitchError::JournalExists)
    ));
    assert_eq!(fixture.journal_bytes(), journal);
    let result = run(fixture.dir(), &manifest);
    assert!(matches!(result, Err(SwitchError::NoIntent)), "{result:?}");
    assert_eq!(fixture.state(), 1);
}

#[test]
fn init_needs_the_files_at_state_1() {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    fs::hard_link(fixture.path(KEY_NAME), fixture.path(RETIRED_NAME)).unwrap();
    let result = init(fixture.dir(), &manifest);
    assert!(
        matches!(result, Err(SwitchError::Unrecognised(_))),
        "{result:?}"
    );
    assert!(fs::symlink_metadata(fixture.path(JOURNAL_NAME)).is_err());
}

#[test]
fn the_directory_must_be_the_manifests() {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    let other = tempfile::tempdir().unwrap();
    let result = init(other.path(), &manifest);
    assert!(
        matches!(result, Err(SwitchError::DirectoryMismatch { .. })),
        "{result:?}"
    );
    assert_eq!(fs::read_dir(other.path()).unwrap().count(), 0);
}

#[test]
fn the_manifest_is_strict_about_what_the_switch_reads() {
    let dir = Path::new("/k");
    let line = |host: &str| {
        format!(
            "host {host} dir /k old-ed25519 {} new-handle {}\n",
            "11".repeat(32),
            "22".repeat(32)
        )
    };
    let good = format!(
        "{MANIFEST_VERSION_LINE}\ncoordinator c\nhold something else\n{}",
        line(HOST)
    );
    let manifest = Manifest::parse(good.as_bytes(), HOST).unwrap();
    assert_eq!(manifest.digest(), *blake3::hash(good.as_bytes()).as_bytes());
    assert_eq!(manifest.dir(), dir);
    assert_eq!(manifest.coordinator(), "c");
    assert_eq!(manifest.old_public(), [0x11; 32]);
    assert_eq!(manifest.new_handle(), [0x22; 32]);

    let bad = [
        format!("triblespace-key-cutover-manifest-v2\ncoordinator c\n{}", line(HOST)),
        format!("coordinator c\n{}", line(HOST)),
        format!("{MANIFEST_VERSION_LINE}\n{}", line(HOST)),
        format!("{MANIFEST_VERSION_LINE}\ncoordinator c\ncoordinator d\n{}", line(HOST)),
        format!("{MANIFEST_VERSION_LINE}\ncoordinator c\n{}", line("other")),
        format!("{MANIFEST_VERSION_LINE}\ncoordinator c\n{}{}", line(HOST), line(HOST)),
        format!(
            "{MANIFEST_VERSION_LINE}\ncoordinator c\nhost {HOST} dir relative old-ed25519 {} new-handle {}\n",
            "11".repeat(32),
            "22".repeat(32)
        ),
        format!(
            "{MANIFEST_VERSION_LINE}\ncoordinator c\nhost {HOST} dir /k old-ed25519 11 new-handle {}\n",
            "22".repeat(32)
        ),
        format!("{MANIFEST_VERSION_LINE}\ncoordinator c\n{}", line(HOST).trim_end()),
    ];
    for (index, text) in bad.iter().enumerate() {
        let result = Manifest::parse(text.as_bytes(), HOST);
        assert!(
            matches!(result, Err(SwitchError::Manifest { .. })),
            "case {index}: {result:?}"
        );
    }
}

/// One directory lock across each read, append, sync and step: a second
/// invocation waits for the first, then acts on what the first left.
#[test]
fn a_second_invocation_waits_for_the_first() {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    init(fixture.dir(), &manifest).unwrap();
    intend(fixture.dir(), &manifest, &Intent::Forward).unwrap();
    let mut other = None;
    let reached = run_with_hook(fixture.dir(), &manifest, |point| {
        if point
            == (Point::Stepped {
                from: State::One,
                to: State::Two,
            })
        {
            let dir = fixture.dir().to_owned();
            let manifest = manifest.clone();
            let (done, finished) = mpsc::channel();
            other = Some(thread::spawn(move || {
                let result = intend(&dir, &manifest, &Fixture::rollback());
                let _ = done.send(());
                result
            }));
            assert!(
                finished.recv_timeout(Duration::from_millis(500)).is_err(),
                "a second invocation acted inside the first"
            );
        }
        ControlFlow::Continue(())
    })
    .unwrap();
    assert_eq!(reached, Some(State::Five));
    other.unwrap().join().unwrap().unwrap();
    let text = String::from_utf8(fixture.journal_bytes()).unwrap();
    let last: Vec<_> = text
        .lines()
        .rev()
        .take(2)
        .map(|line| line.splitn(4, ' ').nth(3).unwrap().to_owned())
        .collect();
    assert_eq!(last, vec!["intent rollback coord", "step 4 5"]);
    assert_eq!(run(fixture.dir(), &manifest).unwrap(), State::One);
}

#[test]
fn signer_classes_are_by_identity_not_name() {
    // The new key under E and the old key under N: each is classed by what
    // it holds, and the names are in no state of the table.
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    let key = fixture.path(KEY_NAME);
    let next = fixture.path(NEXT_NAME);
    fs::rename(&next, fixture.path(RETIRED_NAME)).unwrap();
    fs::rename(&key, &next).unwrap();
    let status = status(fixture.dir(), &manifest).unwrap();
    assert_eq!(status.observation.key, Class::Absent);
    assert!(matches!(status.observation.retired, Class::New(_)));
    assert!(matches!(status.observation.next, Class::Old(_)));
    assert_eq!(status.observation.state(), None);
    let result = init(fixture.dir(), &manifest);
    assert!(
        matches!(result, Err(SwitchError::Unrecognised(_))),
        "{result:?}"
    );
}

// ---------------------------------------------------------------------------
// Failed syncs and retries (Astra's review 499ff0b2). A visible line or name
// is not a synced one: a retry must make what it relies on durable first.
// ---------------------------------------------------------------------------

/// A hook that breaks at every point `fail` accepts, and records every point.
fn failing<'a>(
    fail: impl Fn(Point) -> bool + 'a,
    seen: &'a mut Vec<Point>,
) -> impl FnMut(Point) -> ControlFlow<()> + 'a {
    move |point| {
        seen.push(point);
        if fail(point) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }
}

/// Walk until the step `from -> to` has been taken, then fail the parent
/// directory sync after it. The step's name change is visible, not durable.
fn fail_directory_sync_after(fixture: &Fixture, from: u8, to: u8) {
    let (from, to) = (
        State::from_number(from).unwrap(),
        State::from_number(to).unwrap(),
    );
    let mut stepped = false;
    let result = run_with_hook(fixture.dir(), &fixture.manifest(), |point| {
        if point == (Point::Recorded { from, to }) {
            stepped = true;
        }
        if stepped && point == Point::DirectorySync {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    assert!(
        matches!(result, Err(SwitchError::Key(_))),
        "{from:?}->{to:?}: {result:?}"
    );
    assert_eq!(fixture.state(), to.number());
}

fn names_without_journal(fixture: &Fixture) -> Vec<(String, u64, Vec<u8>)> {
    fixture
        .snapshot()
        .into_iter()
        .filter(|(name, _, _)| name != JOURNAL_NAME)
        .collect()
}

/// A fixture walking `direction`, with its intent recorded.
fn walking(direction: Direction) -> Fixture {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    if direction == Direction::Rollback {
        fixture.switched();
        intend(fixture.dir(), &manifest, &Fixture::rollback()).unwrap();
    } else {
        init(fixture.dir(), &manifest).unwrap();
        intend(fixture.dir(), &manifest, &Intent::Forward).unwrap();
    }
    fixture
}

/// A link whose directory sync failed is visible but not durable. The retry
/// that would unlink its alias's other name must sync the directory first;
/// when that sync fails, no name changes.
#[test]
fn a_retry_syncs_the_directory_before_unlinking_across_a_failed_link_sync() {
    let links = [
        (Direction::Forward, 1, 2),
        (Direction::Forward, 3, 4),
        (Direction::Rollback, 5, 4),
        (Direction::Rollback, 3, 2),
    ];
    for (direction, from, to) in links {
        let label = format!("{direction:?} link {from}->{to}");
        let fixture = walking(direction);
        let manifest = fixture.manifest();
        fail_directory_sync_after(&fixture, from, to);

        let names = names_without_journal(&fixture);
        let mut seen = Vec::new();
        let result = run_with_hook(
            fixture.dir(),
            &manifest,
            failing(|point| point == Point::DirectorySync, &mut seen),
        );
        assert!(
            matches!(result, Err(SwitchError::Key(_))),
            "{label}: {result:?}"
        );
        assert_eq!(names_without_journal(&fixture), names, "{label}");
        assert_eq!(fixture.state(), to, "{label}");
        assert!(
            !seen
                .iter()
                .any(|point| matches!(point, Point::Recorded { .. })),
            "{label}: a step was recorded before the directory was synced: {seen:?}"
        );
        fixture.assert_both_keys_named();

        let target = if direction == Direction::Forward {
            State::Five
        } else {
            State::One
        };
        assert_eq!(run(fixture.dir(), &manifest).unwrap(), target, "{label}");
        fixture.assert_both_keys_named();
    }
}

/// The last unlink of a walk succeeded and its directory sync failed. A retry
/// sees the terminal state, and must not report it reached until the
/// directory is synced.
#[test]
fn a_terminal_state_after_a_failed_directory_sync_is_not_reported_reached() {
    for (direction, from, to) in [(Direction::Forward, 4, 5), (Direction::Rollback, 2, 1)] {
        let label = format!("{direction:?} {from}->{to}");
        let fixture = walking(direction);
        let manifest = fixture.manifest();
        fail_directory_sync_after(&fixture, from, to);

        let mut seen = Vec::new();
        let result = run_with_hook(
            fixture.dir(),
            &manifest,
            failing(|point| point == Point::DirectorySync, &mut seen),
        );
        assert!(
            matches!(result, Err(SwitchError::Key(_))),
            "{label}: {result:?}"
        );
        assert_eq!(fixture.state(), to, "{label}");

        let mut seen = Vec::new();
        let reached = run_with_hook(fixture.dir(), &manifest, failing(|_| false, &mut seen));
        assert_eq!(
            reached.unwrap(),
            Some(State::from_number(to).unwrap()),
            "{label}"
        );
        assert!(seen.contains(&Point::DirectorySync), "{label}: {seen:?}");
        fixture.assert_both_keys_named();
    }
}

/// The decision D is not taken on a state 5 whose last unlink was never
/// made durable: the directory sync that fails stops it, and the journal
/// gains no line.
#[test]
fn forward_only_is_not_decided_on_an_unsynced_switch() {
    let fixture = walking(Direction::Forward);
    let manifest = fixture.manifest();
    fail_directory_sync_after(&fixture, 4, 5);
    let journal = fixture.journal_bytes();
    let mut seen = Vec::new();
    let result = decide_forward_only_with_hook(
        fixture.dir(),
        &manifest,
        failing(|point| point == Point::DirectorySync, &mut seen),
    );
    assert!(matches!(result, Err(SwitchError::Key(_))), "{result:?}");
    assert_eq!(fixture.journal_bytes(), journal);

    assert!(decide_forward_only(fixture.dir(), &manifest).unwrap());
}

/// A complete `forward-only` line whose sync failed is visible. A retry
/// acknowledges D only after syncing that journal and checking state 5
/// again.
#[test]
fn a_visible_forward_only_whose_sync_failed_is_not_acknowledged_unsynced() {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    fixture.switched();
    let result = decide_forward_only_with_hook(fixture.dir(), &manifest, |point| {
        if point == Point::JournalSync {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    assert!(
        matches!(result, Err(SwitchError::Journal { .. })),
        "{result:?}"
    );
    let text = String::from_utf8(fixture.journal_bytes()).unwrap();
    assert!(text.ends_with(" forward-only\n"), "{text}");

    // The retry's own sync of the journal fails: D is not acknowledged.
    let mut seen = Vec::new();
    let result = decide_forward_only_with_hook(
        fixture.dir(),
        &manifest,
        failing(|point| point == Point::ReadSync, &mut seen),
    );
    assert!(result.is_err(), "acknowledged an unsynced D: {result:?}");

    // It succeeds: D is acknowledged as already held, after the sync.
    let mut seen = Vec::new();
    let result =
        decide_forward_only_with_hook(fixture.dir(), &manifest, failing(|_| false, &mut seen));
    assert!(!result.unwrap());
    assert!(seen.contains(&Point::ReadSync), "{seen:?}");

    // A held D is acknowledged only with the files at state 5.
    fs::hard_link(fixture.path(KEY_NAME), fixture.path(NEXT_NAME)).unwrap();
    assert_eq!(fixture.state(), 4);
    let result = decide_forward_only(fixture.dir(), &manifest);
    assert!(
        matches!(result, Err(SwitchError::NotSwitched(_))),
        "{result:?}"
    );
}

/// An intent whose sync failed is visible. A run that would report the walk
/// finished without appending a step must sync the journal first.
#[test]
fn a_visible_intent_whose_sync_failed_is_synced_before_a_run_reports_reached() {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    fixture.switched();
    intend(fixture.dir(), &manifest, &Fixture::rollback()).unwrap();
    let result = intend_with_hook(fixture.dir(), &manifest, &Intent::Forward, |point| {
        if point == Point::JournalSync {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    assert!(
        matches!(result, Err(SwitchError::Journal { .. })),
        "{result:?}"
    );
    let names = names_without_journal(&fixture);

    let mut seen = Vec::new();
    let result = run_with_hook(
        fixture.dir(),
        &manifest,
        failing(|point| point == Point::ReadSync, &mut seen),
    );
    assert!(
        result.is_err(),
        "reported a walk under an unsynced intent: {result:?}"
    );
    assert_eq!(names_without_journal(&fixture), names);

    let mut seen = Vec::new();
    let reached = run_with_hook(fixture.dir(), &manifest, failing(|_| false, &mut seen));
    assert_eq!(reached.unwrap(), Some(State::Five));
    assert!(seen.contains(&Point::ReadSync), "{seen:?}");
}

/// Pad the journal with `intent forward` records to exactly `length` bytes.
fn pad_journal(fixture: &Fixture, manifest: &Manifest, length: u64) {
    let tail = format!(
        " {} {COORDINATOR} intent forward\n",
        hex::encode_upper(manifest.digest())
    );
    let mut remaining = length - fixture.journal_bytes().len() as u64;
    let line = tail.len() as u64 + 1;
    let lines = remaining / line;
    assert!(lines >= 1);
    let extra = remaining % line;
    let mut bytes = Vec::with_capacity(remaining as usize);
    bytes.extend_from_slice("1".repeat(1 + extra as usize).as_bytes());
    bytes.extend_from_slice(tail.as_bytes());
    for _ in 1..lines {
        bytes.extend_from_slice(b"1");
        bytes.extend_from_slice(tail.as_bytes());
    }
    remaining -= bytes.len() as u64;
    assert_eq!(remaining, 0);
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(fixture.path(JOURNAL_NAME))
        .unwrap();
    file.write_all(&bytes).unwrap();
    assert_eq!(fixture.journal_bytes().len() as u64, length);
}

/// The length of the record line `record` would get now.
fn line_length(manifest: &Manifest, record: &Record) -> u64 {
    record_line(manifest, record).unwrap().len() as u64
}

/// An append never grows the journal past the length its reader accepts: it
/// refuses and leaves the last readable journal as it was. A record that
/// fits exactly is still appended and read.
#[test]
fn the_journal_never_grows_past_what_it_can_read() {
    let fixture = walking(Direction::Forward);
    let manifest = fixture.manifest();
    // Room for one byte less than the shortest record either action appends.
    let line = line_length(&manifest, &Record::IntentForward);
    let step = line_length(
        &manifest,
        &Record::Step {
            from: State::One,
            to: State::Two,
        },
    );
    pad_journal(&fixture, &manifest, MAX_JOURNAL_LEN - line.min(step) + 1);
    let journal = fixture.journal_bytes();
    let names = names_without_journal(&fixture);

    let result = intend(fixture.dir(), &manifest, &Intent::Forward);
    assert!(
        matches!(result, Err(SwitchError::JournalFull { .. })),
        "{result:?}"
    );
    let result = run(fixture.dir(), &manifest);
    assert!(
        matches!(result, Err(SwitchError::JournalFull { .. })),
        "{result:?}"
    );
    assert!(fixture.journal_bytes() == journal, "the journal changed");
    assert_eq!(names_without_journal(&fixture), names);
    let reading = status(fixture.dir(), &manifest).unwrap();
    assert!(
        matches!(reading.journal, JournalReading::Known(_)),
        "{:?}",
        reading.journal
    );

    // Exactly at the limit: appended, and still read.
    let fixture = walking(Direction::Forward);
    let manifest = fixture.manifest();
    pad_journal(&fixture, &manifest, MAX_JOURNAL_LEN - line);
    intend(fixture.dir(), &manifest, &Intent::Forward).unwrap();
    assert_eq!(fixture.journal_bytes().len() as u64, MAX_JOURNAL_LEN);
    let reading = status(fixture.dir(), &manifest).unwrap();
    assert!(
        matches!(reading.journal, JournalReading::Known(_)),
        "{:?}",
        reading.journal
    );
}
