use anyhow::{bail, Result};
use clap::{Parser, ValueEnum};
use ed25519_dalek::SigningKey;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use triblespace_core::id::Id;
use triblespace_core::signing::{Signer, SCHEME_ED25519, SCHEME_ML_DSA_44};
use triblespace_core::signing_key_file::{self, Conversion, LegacyBackup};

/// A signature scheme a typed key file can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Scheme {
    /// Ed25519 (RFC 8032).
    #[value(name = "ed25519")]
    Ed25519,
    /// ML-DSA-44 (FIPS 204), stored as its 32-byte seed.
    #[value(name = "ml-dsa-44")]
    MlDsa44,
}

impl Scheme {
    fn id(self) -> Id {
        match self {
            Scheme::Ed25519 => SCHEME_ED25519,
            Scheme::MlDsa44 => SCHEME_ML_DSA_44,
        }
    }
}

/// The schemes `convert` accepts: only Ed25519 has an untyped legacy form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ConvertScheme {
    /// Ed25519 (RFC 8032).
    #[value(name = "ed25519")]
    Ed25519,
}

#[derive(Parser)]
pub enum Command {
    /// Explicitly initialize the durable signing identity used beside a pile.
    ///
    /// Without --scheme this writes an untyped legacy Ed25519 key, as it always
    /// has. With --scheme it writes a typed key file naming its scheme and
    /// handle; an existing file of another scheme, or an untyped one, is left
    /// intact and reported.
    Init {
        /// Pile whose lexical parent supplies the default self.key path.
        pile: PathBuf,
        /// Explicit key path instead of TRIBLESPACE_KEY or self.key beside the pile.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Write a typed key file of this scheme.
        #[arg(long, value_enum)]
        scheme: Option<Scheme>,
    },
    /// Print the scheme and handle of a typed key file. Never prints the secret.
    Show {
        /// Key file to inspect.
        path: PathBuf,
        /// Fail unless the file's handle is this one (64 hex characters).
        #[arg(long, value_name = "HANDLE", conflicts_with = "legacy_ed25519")]
        expect: Option<String>,
        /// Read an untyped legacy file, which the operator names as Ed25519,
        /// and print its public key and the handle it has once typed.
        #[arg(long)]
        legacy_ed25519: bool,
    },
    /// Convert an untyped Ed25519 key file to the typed format in place.
    ///
    /// Keeps the original file as PATH.legacy and replaces PATH atomically, so
    /// PATH holds the key throughout. Conversions in one directory run one at
    /// a time; running it again resumes an interrupted one, and on a file that
    /// is already typed it changes nothing and says so. Run it only with a
    /// build that reads typed files: older builds cannot load PATH after.
    Convert {
        /// Scheme of the key being converted; only ed25519 has an untyped form.
        #[arg(long, value_enum)]
        scheme: ConvertScheme,
        /// Key file to convert.
        path: PathBuf,
    },
    /// The cutover's key switch, driven by a frozen manifest and the cutover
    /// journal beside the key.
    ///
    /// Moves the retired Ed25519 key from self.key to self.ed25519.key and the
    /// prepared key from self.key.next to self.key, by no-replace links and
    /// unlinks of names whose file another name still holds. The direction is
    /// the journal's last intent. Every argument is explicit; there is no
    /// default directory or manifest. Unix only.
    #[cfg(unix)]
    Switch {
        /// The directory holding self.key, self.ed25519.key, self.key.next and
        /// the journal; it must be the one the manifest names for HOST.
        #[arg(long)]
        dir: PathBuf,
        /// The frozen manifest. M, the digest every journal record carries, is
        /// the BLAKE3 digest of this file.
        #[arg(long)]
        manifest: PathBuf,
        /// This host's row in the manifest.
        #[arg(long)]
        host: String,
        #[command(subcommand)]
        action: SwitchAction,
    },
}

/// What `switch` does.
#[cfg(unix)]
#[derive(Parser)]
pub enum SwitchAction {
    /// Print the journal reading and the state of the names. Changes nothing.
    Status,
    /// Create the journal. The names must be at state 1 and no journal may
    /// exist.
    Init,
    /// Append an intent.
    Intent {
        #[command(subcommand)]
        direction: IntentDirection,
    },
    /// Walk to the state the last intent asks for: 5 forward, 1 back.
    Run,
    /// Append the decision D. Needs a forward intent and state 5. After it a
    /// rollback intent is refused.
    ForwardOnly,
}

#[cfg(unix)]
#[derive(Parser)]
pub enum IntentDirection {
    /// Walk forward to state 5.
    Forward,
    /// Walk back to state 1.
    Rollback {
        /// Who authorised the rollback (the coordinator's decision).
        #[arg(long)]
        authorised_by: String,
    },
}

pub(crate) fn scheme_name(scheme: Id) -> &'static str {
    if scheme == SCHEME_ED25519 {
        "ed25519"
    } else if scheme == SCHEME_ML_DSA_44 {
        "ml-dsa-44"
    } else {
        "unknown"
    }
}

fn print_typed(path: &Path, signer: &Signer) {
    let scheme = signer.scheme();
    println!("path: {}", path.display());
    println!("format: typed v1");
    println!(
        "scheme: {} {}",
        scheme_name(scheme),
        hex::encode_upper(scheme.raw())
    );
    println!(
        "handle: {}",
        hex::encode_upper(signing_key_file::signer_handle(signer))
    );
}

fn parse_handle(text: &str) -> Result<[u8; 32]> {
    let mut handle = [0u8; 32];
    if text.len() != 64 || hex::decode_to_slice(text, &mut handle).is_err() {
        bail!("--expect takes a handle of 64 hex characters");
    }
    Ok(handle)
}

pub fn run(command: Command) -> Result<()> {
    match command {
        Command::Init {
            pile,
            key,
            scheme: None,
        } => {
            let path = signing_key_file::resolve_path(key.as_deref(), &pile);
            let signer = signing_key_file::init(&path)?;
            println!("path: {}", path.display());
            println!(
                "public-key: {}",
                hex::encode_upper(signer.verifying_key().to_bytes())
            );
            Ok(())
        }
        Command::Init {
            pile,
            key,
            scheme: Some(scheme),
        } => {
            let path = signing_key_file::resolve_path(key.as_deref(), &pile);
            let signer = signing_key_file::init_typed(&path, scheme.id())?;
            print_typed(&path, &signer);
            Ok(())
        }
        Command::Show {
            path,
            expect: _,
            legacy_ed25519: true,
        } => {
            let key = signing_key_file::load_existing(&path)?;
            let public_key = key.verifying_key().to_bytes();
            let signer = Signer::Ed25519(key);
            println!("path: {}", path.display());
            println!("format: untyped legacy Ed25519 (no scheme tag)");
            println!("public-key: {}", hex::encode_upper(public_key));
            println!(
                "typed-handle: {}",
                hex::encode_upper(signing_key_file::signer_handle(&signer))
            );
            Ok(())
        }
        Command::Show {
            path,
            expect,
            legacy_ed25519: false,
        } => {
            let signer = match expect {
                Some(text) => signing_key_file::load_typed_expecting(&path, &parse_handle(&text)?)?,
                None => signing_key_file::load_typed(&path)?,
            };
            print_typed(&path, &signer);
            Ok(())
        }
        Command::Convert {
            scheme: ConvertScheme::Ed25519,
            path,
        } => {
            let conversion = signing_key_file::convert_ed25519_in_place(&path)?;
            print_typed(&path, conversion.signer());
            let mut legacy = path.clone().into_os_string();
            legacy.push(signing_key_file::CONVERT_LEGACY_SUFFIX);
            let legacy = PathBuf::from(legacy);
            match conversion {
                Conversion::Converted(_) => {
                    println!("conversion: converted");
                    println!("kept: {}", legacy.display());
                }
                Conversion::AlreadyTyped { legacy: found, .. } => {
                    println!("conversion: already typed, nothing changed");
                    match found {
                        LegacyBackup::Absent => println!("legacy: none"),
                        LegacyBackup::MatchingLegacyKey => {
                            println!("legacy: {} (a matching legacy key)", legacy.display())
                        }
                        LegacyBackup::Other => println!(
                            "legacy: {} (not a legacy key of this identity)",
                            legacy.display()
                        ),
                    }
                }
            }
            Ok(())
        }
        #[cfg(unix)]
        Command::Switch {
            dir,
            manifest,
            host,
            action,
        } => run_switch(&dir, &manifest, &host, action),
    }
}

#[cfg(unix)]
fn run_switch(dir: &Path, manifest: &Path, host: &str, action: SwitchAction) -> Result<()> {
    use signing_key_file::switch::{self, Intent, JournalReading};

    let manifest = switch::Manifest::load(manifest, host)?;
    match action {
        SwitchAction::Status => {
            let status = switch::status(dir, &manifest)?;
            println!("manifest: {}", hex::encode_upper(manifest.digest()));
            match &status.journal {
                JournalReading::Absent => println!("journal: absent"),
                JournalReading::Unknown { reason } => println!("journal: unknown ({reason})"),
                JournalReading::Known(journal) => {
                    println!("journal: known, {} records", journal.records.len());
                    let intent = match journal.direction() {
                        Some(switch::Direction::Forward) => "forward",
                        Some(switch::Direction::Rollback) => "rollback",
                        None => "none",
                    };
                    println!("intent: {intent}");
                    let decided = if journal.forward_only() { "yes" } else { "no" };
                    println!("forward-only: {decided}");
                }
            }
            match status.observation.state() {
                Some(state) => println!("state: {}", state.number()),
                None => println!("state: none"),
            }
            println!("{}: {}", switch::KEY_NAME, status.observation.key);
            println!("{}: {}", switch::RETIRED_NAME, status.observation.retired);
            println!("{}: {}", switch::NEXT_NAME, status.observation.next);
        }
        SwitchAction::Init => {
            switch::init(dir, &manifest)?;
            println!("journal: created at state 1");
        }
        SwitchAction::Intent { direction } => {
            let intent = match direction {
                IntentDirection::Forward => Intent::Forward,
                IntentDirection::Rollback { authorised_by } => Intent::Rollback { authorised_by },
            };
            switch::intend(dir, &manifest, &intent)?;
            println!("intent: recorded");
        }
        SwitchAction::Run => {
            let state = switch::run(dir, &manifest)?;
            println!("state: {}", state.number());
        }
        SwitchAction::ForwardOnly => {
            if switch::decide_forward_only(dir, &manifest)? {
                println!("forward-only: recorded");
            } else {
                println!("forward-only: already recorded");
            }
        }
    }
    Ok(())
}

/// Load a signing key from an explicit path, the TRIBLES_SIGNING_KEY env var,
/// or generate an ephemeral key.  Used by commands that don't have a pile
/// (e.g. genid) or where persistence doesn't matter.
pub(super) fn load_signing_key(path_opt: &Option<PathBuf>) -> Result<SigningKey, anyhow::Error> {
    let key_path_opt: Option<PathBuf> = if let Some(p) = path_opt {
        Some(p.clone())
    } else if let Ok(s) = env::var("TRIBLES_SIGNING_KEY") {
        Some(PathBuf::from(s))
    } else {
        None
    };

    if let Some(p) = key_path_opt {
        return load_key_from_file(&p);
    }

    generate_ephemeral_key()
}

fn load_key_from_file(p: &Path) -> Result<SigningKey, anyhow::Error> {
    let content = fs::read_to_string(p)
        .map_err(|e| anyhow::anyhow!("failed to read signing key {}: {e}", p.display()))?;
    let hexstr = content.trim();
    if hexstr.len() != 64 || !hexstr.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!(
            "signing key file {} does not contain valid 64-char hex",
            p.display()
        );
    }
    let bytes =
        hex::decode(hexstr).map_err(|e| anyhow::anyhow!("invalid hex in signing key file: {e}"))?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&arr))
}

fn generate_ephemeral_key() -> Result<SigningKey, anyhow::Error> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|e| anyhow::anyhow!("failed to generate signing key: {e}"))?;
    Ok(SigningKey::from_bytes(&seed))
}
