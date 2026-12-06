//! `trible pile signing-key` with typed key files: init, show and convert.
//! Every key here is a throwaway in a temporary directory.

use assert_cmd::Command;
use std::path::Path;

fn trible(args: &[&str], paths: &[&Path]) -> std::process::Output {
    let mut command = Command::cargo_bin("trible").unwrap();
    command.args(["pile", "signing-key"]).args(args);
    for path in paths {
        command.arg(path);
    }
    command.output().unwrap()
}

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn field<'a>(text: &'a str, name: &str) -> &'a str {
    text.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
        .unwrap_or_else(|| panic!("no {name:?} line in:\n{text}"))
}

fn secret_hex(file: &str) -> &str {
    file.split(':').nth(2).unwrap()
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn typed_init_prints_scheme_and_handle_and_show_agrees_without_the_secret() {
    let directory = tempfile::tempdir().unwrap();
    let pile = directory.path().join("data.pile");
    let key = directory.path().join("self.key");

    let first = trible(&["init", "--scheme", "ml-dsa-44"], &[&pile]);
    assert!(first.status.success(), "{first:?}");
    let first_text = stdout(&first);
    let file = std::fs::read_to_string(&key).unwrap();
    assert_eq!(file.len(), 189);
    assert!(file.starts_with("triblespace-signing-key-v1:4F17CEBE3E215C5FF276FBA80CD2EAC2:"));
    #[cfg(unix)]
    assert_eq!(mode(&key), 0o600);
    assert_eq!(field(&first_text, "format"), "typed v1");
    assert_eq!(
        field(&first_text, "scheme"),
        "ml-dsa-44 4F17CEBE3E215C5FF276FBA80CD2EAC2"
    );
    let handle = field(&first_text, "handle").to_owned();
    assert_eq!(handle, file.rsplit(':').next().unwrap());
    assert!(!first_text.contains(secret_hex(&file)));
    assert!(!pile.exists(), "key provisioning must not create the pile");

    let second = trible(&["init", "--scheme", "ml-dsa-44"], &[&pile]);
    assert!(second.status.success());
    assert_eq!(second.stdout, first.stdout);
    assert_eq!(std::fs::read_to_string(&key).unwrap(), file);

    let show = trible(&["show"], &[&key]);
    assert!(show.status.success(), "{show:?}");
    let show_text = stdout(&show);
    assert_eq!(field(&show_text, "handle"), handle);
    assert!(!show_text.contains(secret_hex(&file)));
    assert!(!String::from_utf8_lossy(&show.stderr).contains(secret_hex(&file)));

    let other = trible(&["init", "--scheme", "ed25519"], &[&pile]);
    assert!(
        !other.status.success(),
        "another scheme's file was accepted"
    );
    assert_eq!(std::fs::read_to_string(&key).unwrap(), file);
}

#[test]
fn untyped_init_says_so_and_typed_commands_leave_it_intact() {
    let directory = tempfile::tempdir().unwrap();
    let pile = directory.path().join("data.pile");
    let key = directory.path().join("self.key");

    let init = trible(&["init"], &[&pile]);
    assert!(init.status.success());
    let text = stdout(&init);
    // Without --scheme the output is main's two lines, unchanged.
    assert_eq!(
        text,
        format!(
            "path: {}\npublic-key: {}\n",
            key.display(),
            field(&text, "public-key")
        )
    );
    let original = std::fs::read(&key).unwrap();
    assert_eq!(original.len(), 64);

    for scheme in ["ed25519", "ml-dsa-44"] {
        let typed = trible(&["init", "--scheme", scheme], &[&pile]);
        assert!(!typed.status.success(), "typed init accepted a legacy file");
        assert!(String::from_utf8_lossy(&typed.stderr).contains("untyped"));
        assert_eq!(std::fs::read(&key).unwrap(), original);
    }

    let show = trible(&["show"], &[&key]);
    assert!(!show.status.success(), "typed show accepted a legacy file");
    assert!(String::from_utf8_lossy(&show.stderr).contains("convert --scheme ed25519"));

    let legacy = trible(&["show", "--legacy-ed25519"], &[&key]);
    assert!(legacy.status.success(), "{legacy:?}");
    let legacy_text = stdout(&legacy);
    assert_eq!(
        field(&legacy_text, "public-key"),
        field(&text, "public-key")
    );
    assert!(!legacy_text.contains(std::str::from_utf8(&original).unwrap()));
    assert_eq!(std::fs::read(&key).unwrap(), original);
}

#[test]
fn show_expect_refuses_another_handle() {
    let directory = tempfile::tempdir().unwrap();
    let key = directory.path().join("a.key");
    let other = directory.path().join("b.key");
    let pile = directory.path().join("unused.pile");
    for path in [&key, &other] {
        let init = trible(&["init", "--scheme", "ed25519", "--key"], &[path, &pile]);
        assert!(init.status.success(), "{init:?}");
    }
    let handle = field(&stdout(&trible(&["show"], &[&key])), "handle").to_owned();
    let other_handle = field(&stdout(&trible(&["show"], &[&other])), "handle").to_owned();
    assert_ne!(handle, other_handle);

    let same = trible(&["show", "--expect", &handle], &[&key]);
    assert!(same.status.success(), "{same:?}");
    let wrong = trible(&["show", "--expect", &other_handle], &[&key]);
    assert!(!wrong.status.success(), "a mismatched handle was accepted");
    assert!(String::from_utf8_lossy(&wrong.stderr).contains(&handle));
    let malformed = trible(&["show", "--expect", "ABC"], &[&key]);
    assert!(!malformed.status.success());
}

#[test]
fn convert_keeps_the_identity_and_the_legacy_bytes() {
    let directory = tempfile::tempdir().unwrap();
    let pile = directory.path().join("data.pile");
    let key = directory.path().join("self.key");
    let kept = directory.path().join("self.key.legacy");
    let staged = directory.path().join("self.key.typed");

    assert!(trible(&["init"], &[&pile]).status.success());
    let original = std::fs::read(&key).unwrap();
    let legacy = stdout(&trible(&["show", "--legacy-ed25519"], &[&key]));
    let expected = field(&legacy, "typed-handle").to_owned();

    let refused = trible(&["convert", "--scheme", "ml-dsa-44"], &[&key]);
    assert!(!refused.status.success(), "convert accepted ml-dsa-44");
    assert_eq!(std::fs::read(&key).unwrap(), original);

    let convert = trible(&["convert", "--scheme", "ed25519"], &[&key]);
    assert!(convert.status.success(), "{convert:?}");
    let text = stdout(&convert);
    assert_eq!(field(&text, "handle"), expected);
    assert_eq!(field(&text, "conversion"), "converted");
    assert_eq!(field(&text, "kept"), kept.display().to_string());
    assert!(!text.contains(std::str::from_utf8(&original).unwrap()));
    assert_eq!(std::fs::read(&kept).unwrap(), original);
    assert!(!staged.exists());
    #[cfg(unix)]
    assert_eq!(mode(&key), 0o600);

    let file = std::fs::read_to_string(&key).unwrap();
    assert!(file.starts_with("triblespace-signing-key-v1:256722573DE22BDD66058A08559F39FD:"));
    assert_eq!(
        secret_hex(&file),
        std::str::from_utf8(&original).unwrap().to_ascii_lowercase()
    );
    let show = trible(&["show", "--expect", &expected], &[&key]);
    assert!(show.status.success(), "{show:?}");

    let again = trible(&["convert", "--scheme", "ed25519"], &[&key]);
    assert!(again.status.success(), "{again:?}");
    let again_text = stdout(&again);
    assert_eq!(field(&again_text, "handle"), expected);
    assert_eq!(
        field(&again_text, "conversion"),
        "already typed, nothing changed"
    );
    assert_eq!(
        field(&again_text, "legacy"),
        format!("{} (a matching legacy key)", kept.display())
    );
    assert!(!again_text.lines().any(|line| line.starts_with("kept:")));
    assert_eq!(std::fs::read_to_string(&key).unwrap(), file);
    assert_eq!(std::fs::read(&kept).unwrap(), original);
}

#[test]
fn convert_of_a_typed_key_changes_nothing_and_claims_no_backup() {
    let directory = tempfile::tempdir().unwrap();
    let pile = directory.path().join("data.pile");
    let key = directory.path().join("self.key");
    let init = trible(&["init", "--scheme", "ed25519"], &[&pile]);
    assert!(init.status.success(), "{init:?}");
    let file = std::fs::read(&key).unwrap();

    let convert = trible(&["convert", "--scheme", "ed25519"], &[&key]);
    assert!(convert.status.success(), "{convert:?}");
    let text = stdout(&convert);
    assert_eq!(field(&text, "conversion"), "already typed, nothing changed");
    assert_eq!(field(&text, "legacy"), "none");
    assert!(!text.lines().any(|line| line.starts_with("kept:")));
    assert_eq!(field(&text, "handle"), field(&stdout(&init), "handle"));
    assert_eq!(std::fs::read(&key).unwrap(), file);
    assert!(!directory.path().join("self.key.legacy").exists());
    assert!(!directory.path().join("self.key.typed").exists());
}
