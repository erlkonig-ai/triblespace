//! CLI commands for collection-scoped pile repair.

mod dashboard;
mod telemetry;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use clap::{Parser, ValueEnum};
use ed25519_dalek::SigningKey;
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::collection::covered::Covered;
use triblespace_core::collection::selection::{
    keyed_config_descriptor, sync_collection, sync_selection, write_keyed_sync_addresses,
    write_keyed_sync_selection, Selection,
};
use triblespace_core::collection::CollectionHandle;
use triblespace_core::collection::{
    AdmissionPolicy, Collection, CollectionPolicy, CollectionStore, CollectionStoreExt,
    KeyedCommitStoreExt,
};
use triblespace_core::repo::pile::{Pile, PileFile};
use triblespace_core::repo::SnapshotSource;
use triblespace_core::signing::{Signer, SCHEME_ML_DSA_44};
use triblespace_core::signing_key_file::{self, LoadedKey};
use triblespace_net::health_record::{self, Recorder, DEFAULT_MAX_AGE, REPORT_EVERY};
use triblespace_net::host::SyncAuthority;
use triblespace_net::patch_repair::PatchSummary;
use triblespace_net::peer::{Peer, PeerConfig, Repairing};
use triblespace_net::reconcile::ReplicationMode;

/// Shared node signer for sync configuration, addresses, health, and telemetry.
pub(super) enum NodeSigner {
    Legacy(SigningKey),
    Keyed(Arc<Signer>),
}

impl NodeSigner {
    fn from_loaded(path: &Path, key: LoadedKey) -> Result<(Self, SyncAuthority)> {
        match key {
            LoadedKey::Legacy(key) => {
                let authority = SyncAuthority::legacy(key.verifying_key());
                Ok((Self::Legacy(key), authority))
            }
            LoadedKey::Typed(signer) if signer.scheme() == SCHEME_ML_DSA_44 => {
                let authority = SyncAuthority::keyed(&signer.public_key())
                    .map_err(|error| anyhow!("signing-key file {}: {error}", path.display()))?;
                Ok((Self::Keyed(Arc::new(signer)), authority))
            }
            LoadedKey::Typed(signer) => Err(anyhow!(
                "signing-key file {}: scheme {} is not ML-DSA-44; sync requires an ML-DSA-44 \
                 typed key or an untyped legacy Ed25519 key",
                path.display(),
                hex::encode_upper(signer.scheme().raw()),
            )),
        }
    }
}

/// Open the pile, as `host` when the command publishes or reads MERGEs or ATTACHes
/// and with no host otherwise (the rule is on
/// [`crate::cli::pile::open_refreshed`]).
fn open_pile(path: &PathBuf, host: Option<ed25519_dalek::VerifyingKey>) -> Result<Pile> {
    crate::cli::pile::open_refreshed_with(path, host)
}

/// Custody's store, the one `sync` runs over: the pile read through
/// [`Repairing`]. In Shallow and Full the peer's held-set thread then repairs
/// a blob it reads whose bytes fail validation: it fetches a verified copy,
/// lands it beside the corrupt one and reads it back, so the blob and what
/// is above it join the held set. Every other read, and every read in
/// Demand, where no held-set thread runs, is exactly a [`Pile`]'s. A store
/// snapshot reads no blob for the held sets, so every held-set read is that
/// thread's.
type Custody = Covered<Repairing<PileFile>>;
/// One observation of [`Custody`].
type CustodySnapshot = <Custody as SnapshotSource>::Snapshot;

/// Open custody's store at `path` with no host, without replaying it: sync
/// never publishes or reads a MERGE, and replays by refresh or by a climb.
fn open_custody(path: &Path) -> Result<Custody> {
    PileFile::open(path)
        .map(|file| Covered::new(Repairing::new(file)))
        .map_err(|e| anyhow!("open pile {}: {e:?}", path.display()))
}

fn parse_collection(value: &str) -> Result<CollectionHandle> {
    let trimmed = value.trim();
    let prefixed;
    let value = if trimmed.contains(':') {
        trimmed
    } else {
        prefixed = format!("blake3:{trimmed}");
        &prefixed
    };
    let handle = crate::cli::util::parse_blob_handle(value)?;
    Ok(CollectionHandle::new(handle.raw))
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum ReplicationArg {
    /// Repair records and fulfill explicit WANTs only (default).
    Demand,
    /// Also fetch the direct blob references of selected collection records.
    Shallow,
    /// Also fetch positive recursive-residency hints from authorized peers.
    Full,
}

impl From<ReplicationArg> for ReplicationMode {
    fn from(mode: ReplicationArg) -> Self {
        match mode {
            ReplicationArg::Demand => Self::Demand,
            ReplicationArg::Shallow => Self::Shallow,
            ReplicationArg::Full => Self::Full,
        }
    }
}

#[derive(Parser)]
pub enum Command {
    /// Show this node's network identity and which key file it comes from.
    ///
    /// Loads the existing key file once and never creates one. A typed
    /// ML-DSA-44 file is the endpoint's own key, so `node:` is the file's
    /// handle as `trible pile signing-key show` prints it. An untyped legacy
    /// Ed25519 file, or a typed Ed25519 one, names no endpoint: the command
    /// refuses it, names the command that provisions an ML-DSA-44 key and the
    /// explicit migration, and leaves the file as it was.
    Identity {
        /// Path to the node's signing key.
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Show locally recorded swarm health; never performs a network probe.
    ///
    /// These are time-bounded observations of known participants, not a claim
    /// about every possible replica or the availability of every blob.
    Health {
        pile: PathBuf,
        /// Path to the node's durable signing key.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Read this existing health collection (descriptor handle) instead of
        /// the key's own `swarm-health` generation.
        #[arg(long, value_name = "HANDLE")]
        collection: Option<String>,
        /// Maximum report age accepted by this reader; producer expiry is ignored.
        #[arg(
            long,
            value_name = "SECONDS",
            env = "TRIBLESPACE_HEALTH_MAX_AGE_SECS",
            default_value_t = DEFAULT_MAX_AGE.as_secs()
        )]
        max_age: u64,
    },
    /// Select collections for sync.
    ///
    /// The sync daemon peers for a collection only while this pile's own
    /// configuration selects it. Each handle gets one new register state that
    /// supersedes every head, so a conflict between earlier writers is settled
    /// here. A running daemon picks the change up from the pile.
    Select {
        pile: PathBuf,
        /// Path to the pile's signing key; the configuration is private to it.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Collection descriptor handles. Repeat as needed.
        #[arg(value_name = "HANDLE", required = true)]
        collections: Vec<String>,
    },
    /// Stop syncing collections.
    ///
    /// Writes an unselect state rather than removing anything, so the
    /// register's history stays readable and a later select supersedes it.
    Unselect {
        pile: PathBuf,
        /// Path to the pile's signing key; the configuration is private to it.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Collection descriptor handles. Repeat as needed.
        #[arg(value_name = "HANDLE", required = true)]
        collections: Vec<String>,
    },
    /// List every collection this pile's configuration has a selection for.
    ///
    /// Reads the configuration only; it never writes or probes the network.
    Selection {
        pile: PathBuf,
        /// Path to the pile's signing key; the configuration is private to it.
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Inspect current colony work from resident telemetry and local health.
    ///
    /// The terminal view is the default. `--gui` embeds a GORBIE notebook.
    /// Neither view probes the network, maintains collections or scans blobs.
    Dashboard {
        pile: PathBuf,
        /// Reporting author used to identify this pile's health collection.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Maximum report age accepted by this reader.
        #[arg(
            long,
            value_name = "SECONDS",
            env = "TRIBLESPACE_HEALTH_MAX_AGE_SECS",
            default_value_t = DEFAULT_MAX_AGE.as_secs()
        )]
        max_age: u64,
        /// Existing telemetry source collection, already resident locally.
        /// Repeat for separate node-authorized collections. No selection,
        /// grant or collection is created by this read.
        #[arg(long = "telemetry-collection", value_name = "HANDLE")]
        telemetry: Vec<String>,
        /// Seconds between observations (one bounded sampler, no probe).
        #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u64).range(1..))]
        interval: u64,
        /// Print one terminal observation. Redirected stdout also prints once.
        #[arg(long, conflicts_with = "gui")]
        once: bool,
        /// Explicitly select the default terminal renderer.
        #[arg(long, conflicts_with = "gui")]
        tui: bool,
        /// Run the embedded GORBIE notebook on the native main thread.
        #[arg(long, conflicts_with = "tui")]
        gui: bool,
        /// Also project the collection lattice: which collections exist, which
        /// derives from which, and how much of each one's endorsed work is
        /// actually resident here.
        ///
        /// Off by default because it walks every stored record and every
        /// resident blob once per observation, which is seconds to minutes on
        /// a large pile, while the rest of the dashboard is cheap.
        #[arg(long)]
        lattice: bool,
        /// Open with this collection selected, so its member lattice and the
        /// attached collections over it are drawn. Without it a member
        /// lattice appears only after a click in the GUI.
        #[arg(long, value_name = "HANDLE", requires = "lattice")]
        focus: Option<String>,
        /// Take one observation, write each GUI card as a PNG plus the
        /// terminal render into this existing directory, and exit. No window
        /// is opened; wgpu still renders, on whatever adapter it is given.
        #[arg(long, value_name = "DIR", conflicts_with_all = ["gui", "tui", "once"])]
        capture: Option<PathBuf>,
        /// Read health from this existing collection (descriptor handle), as
        /// `net sync --health-collection` writes it, instead of the key's own
        /// `swarm-health` generation.
        #[arg(long, value_name = "HANDLE")]
        health_collection: Option<String>,
    },
    /// Read one exact blob, asking the pile's owner to acquire it if it is
    /// not here.
    ///
    /// This process holds no network identity and binds nothing. A blob that
    /// is not resident is asked of the process that owns the pile's network
    /// identity, over its local socket for this pile; the owner lands the
    /// verified bytes in the pile. Prints how the request settled:
    /// `readable` (exit 0), `no-provider` with the peers the owner's
    /// completed lookup contacted (exit 3), `owner-unavailable` when no owner
    /// answers -- nothing was looked up (exit 4) -- or `failed` (exit 1).
    /// The snapshot taken before the request is never advanced by it.
    #[cfg(unix)]
    Acquire {
        /// Path to the pile file.
        pile: PathBuf,
        /// Handle of the blob (`blake3:HEX`).
        handle: String,
        /// The owner's socket, instead of the pile's own owner socket.
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Write the blob's bytes to this file.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Sync the collections this pile selects with peers.
    ///
    /// The selection is the register in the pile's own configuration
    /// collection, under the key; the daemon follows changes to it while
    /// it runs. Peers come from the pile too: the keys that signed records
    /// and grants of a selected collection, then the providers the DHT those
    /// peers seed finds.
    Sync {
        pile: PathBuf,
        /// Existing durable key for the endpoint, health and telemetry signatures.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Local blob acquisition for exactly the selected collections.
        /// READ grants alone never subscribe this process to hydration.
        /// Full mode also acquires positive resident-blob handles learned through
        /// READ-authorized collection repair; it never probes arbitrary payload words.
        #[arg(long, value_enum, default_value = "demand")]
        replication: ReplicationArg,
        /// Maximum DHT provider-announcement attempts for this process.
        ///
        /// Zero disables announcements without disabling exact-blob serving.
        /// Retries and renewals consume the same budget as first publication.
        #[arg(long, value_name = "ATTEMPTS")]
        provider_publication_budget: Option<u64>,
        /// Publish local, timestamped swarm-health observations using the node key.
        /// The health collection is not automatically activated for sync.
        #[arg(long)]
        health: bool,
        /// Record swarm health into this existing collection (descriptor
        /// handle) instead of the reporting key's own `swarm-health`
        /// generation; the node key must be admitted there. Enables reporting.
        #[arg(long, value_name = "HANDLE")]
        health_collection: Option<String>,
        #[command(flatten)]
        telemetry: telemetry::Options,
        /// Stop after at most N seconds.
        #[arg(long, value_name = "SECS")]
        duration: Option<u64>,
        /// Stop after N seconds with no admitted repair or fulfilled WANT.
        #[arg(long, value_name = "SECS")]
        quiescent_for: Option<u64>,
        /// Bind the endpoint to exactly this local socket (for example
        /// `127.0.0.1:7001`) instead of iroh's default sockets. Printed at
        /// startup as `bound: <ip:port>`.
        #[arg(long, value_name = "IP:PORT")]
        bind: Option<std::net::SocketAddr>,
        /// A relay to home on and be reached through (repeatable). It must be
        /// a forked relay that speaks the key-handle protocol. Without any,
        /// relays are off and the node is reached on direct paths only.
        #[arg(long = "relay", value_name = "URL")]
        relay: Vec<iroh_base::RelayUrl>,
    },
}

pub fn run(command: Command) -> Result<()> {
    match command {
        Command::Identity { key } => run_identity(key),
        #[cfg(unix)]
        Command::Acquire {
            pile,
            handle,
            socket,
            output,
        } => run_acquire(pile, handle, socket, output),
        Command::Health {
            pile,
            key,
            collection,
            max_age,
        } => run_health(pile, key, collection, max_age),
        Command::Select {
            pile,
            key,
            collections,
        } => run_select(pile, key, collections, true),
        Command::Unselect {
            pile,
            key,
            collections,
        } => run_select(pile, key, collections, false),
        Command::Selection { pile, key } => run_selection(pile, key),
        Command::Dashboard {
            pile,
            key,
            max_age,
            telemetry,
            interval,
            once,
            tui: _,
            gui,
            lattice,
            focus,
            capture,
            health_collection,
        } => dashboard::run(dashboard::Options {
            pile,
            key,
            telemetry: telemetry
                .iter()
                .map(|value| parse_collection(value))
                .collect::<Result<_>>()?,
            max_age: std::time::Duration::from_secs(max_age),
            interval: std::time::Duration::from_secs(interval),
            once,
            gui,
            lattice,
            focus: focus
                .map(|value| parse_collection(&value).map(|handle| handle.raw))
                .transpose()?,
            capture,
            health_collection: health_collection
                .map(|value| parse_collection(&value))
                .transpose()?,
        }),
        Command::Sync {
            pile,
            key,
            replication,
            provider_publication_budget,
            health,
            health_collection,
            telemetry,
            duration,
            quiescent_for,
            bind,
            relay,
        } => run_sync(
            pile,
            key,
            replication.into(),
            health,
            health_collection,
            telemetry,
            duration,
            quiescent_for,
            sync_peer_config(bind, provider_publication_budget, relay),
        ),
    }
}

/// The name a resident descriptor gives `collection`, if the snapshot holds it.
///
/// A selection may name a collection whose descriptor has not arrived yet,
/// so an absent name is reported, never an error.
fn resident_collection_name<S>(snapshot: &S, collection: CollectionHandle) -> Option<String>
where
    S: triblespace_core::repo::BlobStoreGet,
{
    use triblespace_core::blob::encodings::utf8string::UTF8String;
    use triblespace_core::blob::Blob;
    use triblespace_core::collection::descriptor;
    use triblespace_core::trible::TribleSet;

    let facts: TribleSet = snapshot.get(collection).ok()?;
    let named = descriptor::name(&facts).ok().flatten()?;
    let blob: Blob<UTF8String> = snapshot.get(named).ok()?;
    std::str::from_utf8(&blob.bytes).ok().map(str::to_owned)
}

/// Write one sync selection state for each collection into this pile's own
/// configuration; `selected == false` unselects.
fn run_select(
    pile_path: PathBuf,
    key_path: Option<PathBuf>,
    collections: Vec<String>,
    selected: bool,
) -> Result<()> {
    use triblespace_core::collection::private_policy;
    use triblespace_core::collection::selection::{write_sync_selection, CONFIG_COLLECTION_NAME};

    let collections = collections
        .iter()
        .map(|value| parse_collection(value))
        .collect::<Result<Vec<_>>>()?;
    let resolved_key = signing_key_file::resolve_path(key_path.as_deref(), &pile_path);
    let (signer, _) = NodeSigner::from_loaded(
        &resolved_key,
        load_node_key(&resolved_key, MissingKey::SuggestInit)?,
    )?;
    let host = match &signer {
        NodeSigner::Legacy(key) => Some(key.verifying_key()),
        NodeSigner::Keyed(_) => None,
    };
    let mut pile = open_pile(&pile_path, host)?;
    let result = (|| -> Result<()> {
        let verb = if selected { "selected" } else { "unselected" };
        match &signer {
            NodeSigner::Legacy(key) => {
                let authority = key.verifying_key();
                let config = pile.collection(CONFIG_COLLECTION_NAME, private_policy(authority))?;
                for collection in collections {
                    write_sync_selection(&mut pile, config, key, collection, selected)?;
                    let snapshot = pile.snapshot()?;
                    match resident_collection_name(&snapshot, collection) {
                        Some(name) => println!("{verb} {} ({name})", hex::encode(collection.raw)),
                        None => println!(
                            "{verb} {} (no descriptor resident here yet; the selection stands and applies once it arrives)",
                            hex::encode(collection.raw)
                        ),
                    }
                }
            }
            NodeSigner::Keyed(signer) => {
                let config = pile.register_collection::<SimpleArchive>(
                    keyed_config_descriptor(&signer.public_key())?,
                )?;
                for collection in collections {
                    write_keyed_sync_selection(&mut pile, config, signer, collection, selected)?;
                    let snapshot = pile.snapshot()?;
                    match resident_collection_name(&snapshot, collection) {
                        Some(name) => println!("{verb} {} ({name})", hex::encode(collection.raw)),
                        None => println!(
                            "{verb} {} (no descriptor resident here yet; the selection stands and applies once it arrives)",
                            hex::encode(collection.raw)
                        ),
                    }
                }
            }
        }
        Ok(())
    })();
    let close = pile.close().map_err(anyhow::Error::from);
    result.and(close)
}

/// Print the register value of every collection the configuration names.
fn run_selection(pile_path: PathBuf, key_path: Option<PathBuf>) -> Result<()> {
    use triblespace_core::id::Id;
    use triblespace_core::macros::{find, pattern};

    let resolved_key = signing_key_file::resolve_path(key_path.as_deref(), &pile_path);
    let (signer, authority) = NodeSigner::from_loaded(
        &resolved_key,
        load_node_key(&resolved_key, MissingKey::SuggestInit)?,
    )?;
    let host = match &signer {
        NodeSigner::Legacy(key) => Some(key.verifying_key()),
        NodeSigner::Keyed(_) => None,
    };
    let mut pile = open_pile(&pile_path, host)?;
    let result = (|| -> Result<()> {
        let snapshot = pile.snapshot()?;
        let facts = authority.config_facts(&snapshot)?;
        let mut collections: Vec<CollectionHandle> = find!(
            (state: Id, collection: CollectionHandle),
            pattern!(&facts, [{ ?state @ sync_collection: ?collection }])
        )
        .map(|(_, collection)| collection)
        .collect();
        collections.sort_by_key(|collection| collection.raw);
        collections.dedup();
        let (mut on, mut off) = (0usize, 0usize);
        for collection in &collections {
            let value = match sync_selection(&facts, *collection) {
                // A collection named only by heads this reader cannot decode.
                Selection::Unset => "unset".to_owned(),
                Selection::Selected => {
                    on += 1;
                    "selected".to_owned()
                }
                Selection::Unselected => {
                    off += 1;
                    "unselected".to_owned()
                }
                Selection::Conflicted(heads) => format!(
                    "conflicted between {} heads (select or unselect once to settle)",
                    heads.len()
                ),
            };
            let name = resident_collection_name(&snapshot, *collection)
                .unwrap_or_else(|| "no descriptor resident".to_owned());
            println!("{} {value:<10} {name}", hex::encode(collection.raw));
        }
        println!(
            "{} collection(s) named in this pile's configuration: {on} selected, {off} unselected.",
            collections.len()
        );
        Ok(())
    })();
    let close = pile.close().map_err(anyhow::Error::from);
    result.and(close)
}

/// What to tell the operator when the node key file is missing.
enum MissingKey {
    /// `net identity`, `select`, `selection` and `health` may name the
    /// command that makes a typed key.
    SuggestInit,
    /// A command that runs as an existing identity (`net sync`): a missing
    /// one is reported, never answered with advice to generate a replacement.
    ReportOnly,
}

/// Load the key file a node runs as, once, through core's validated loader:
/// a typed file of any scheme, or an untyped legacy file recognised by its
/// exact shape. Nothing is created, and no scheme is inferred from a length.
fn load_node_key(path: &Path, missing: MissingKey) -> Result<LoadedKey> {
    use triblespace_core::signing_key_file::Error;
    signing_key_file::load_any(path).map_err(|error| match error {
        Error::Io { ref source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
            match missing {
                MissingKey::SuggestInit => anyhow!(
                    "{error}; no key is created here. Create a typed node key with \
                     `trible pile signing-key init --scheme ml-dsa-44 --key {} <PILE>`",
                    path.display()
                ),
                MissingKey::ReportOnly => anyhow!(
                    "{error}; nothing was created. This command runs as an existing node \
                     key and does not replace a missing one"
                ),
            }
        }
        error => error.into(),
    })
}

/// The endpoint identity of the node whose key file at `path` loaded as
/// `key`: a typed ML-DSA-44 key is the endpoint's own key pair, so the
/// endpoint id is the handle core computes for the file. Any other key, an
/// untyped legacy Ed25519 file included, is no endpoint and is refused with
/// the migration diagnostic of
/// [`triblespace_net::identity::refuse_non_endpoint_key`].
fn node_endpoint(path: &Path, key: LoadedKey) -> Result<iroh_base::MlDsa44SecretKey> {
    triblespace_net::identity::endpoint_identity_of_loaded(path, key)
}

/// One line naming what the node key file is and how its endpoint follows.
fn describe_node_key(path: &Path, key: &LoadedKey) -> String {
    match key {
        LoadedKey::Typed(signer) if signer.scheme() == SCHEME_ML_DSA_44 => {
            format!(
                "typed ML-DSA-44 {} (the endpoint is its own key)",
                path.display()
            )
        }
        LoadedKey::Typed(signer) => format!(
            "typed scheme {} {}",
            hex::encode_upper(signer.scheme().raw()),
            path.display()
        ),
        LoadedKey::Legacy(_) => format!("untyped legacy Ed25519 {}", path.display()),
    }
}

/// `trible pile net acquire`; see [`Command::Acquire`].
#[cfg(unix)]
fn run_acquire(
    pile_path: PathBuf,
    handle: String,
    socket: Option<PathBuf>,
    output: Option<PathBuf>,
) -> Result<()> {
    use triblespace_core::blob::encodings::UnknownBlob;
    use triblespace_core::blob::Bytes;
    use triblespace_core::collection::CollectionRead;
    use triblespace_core::inline::encodings::hash::Handle;
    use triblespace_core::inline::Inline;
    use triblespace_core::repo::async_store::AsyncBlobStoreAcquire;
    use triblespace_core::repo::{BlobStoreList, StorageClose};
    use triblespace_net::peer::{Leech, PeerGetError};

    let hash = crate::cli::util::parse_blob_handle(&handle)?;
    let handle: Inline<Handle<UnknownBlob>> = hash.into();
    let socket = match socket {
        Some(socket) => socket,
        None => triblespace_net::owner::socket_path(&pile_path)?,
    };
    let mut store = Leech::delegating_at(Pile::open(&pile_path)?, &pile_path, &socket);
    let before = store
        .snapshot()
        .map_err(|error| anyhow!("pile snapshot: {error}"))?;
    let resident_before = before.contains_blob(handle)?;
    let records_before = before.records()?.count();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let read = runtime.block_on(before.get::<Bytes, UnknownBlob>(handle));
    println!("handle: blake3:{}", hex::encode_upper(handle.raw));
    println!("owner-socket: {}", socket.display());
    let yes = |held: bool| if held { "yes" } else { "no" };
    println!("resident-before: {}", yes(resident_before));
    let code = match read {
        Ok(bytes) => {
            let verified = *blake3::hash(bytes.as_ref()).as_bytes() == handle.raw;
            let after = store
                .snapshot()
                .map_err(|error| anyhow!("pile snapshot: {error}"))?;
            let prior_holds = (*before).contains_blob(handle)?;
            let records_after = before.records()?.count();
            println!("outcome: readable");
            println!("bytes: {}", bytes.len());
            println!("verified: {}", yes(verified));
            println!("prior-snapshot-holds-after: {}", yes(prior_holds));
            println!(
                "current-snapshot-holds: {}",
                yes(after.contains_blob(handle)?)
            );
            println!(
                "records-unchanged: {}",
                yes(records_before == records_after)
            );
            if let Some(output) = &output {
                std::fs::write(output, bytes.as_ref())?;
            }
            i32::from(!verified)
        }
        Err(PeerGetError::Missing(_)) => {
            use triblespace_net::owner::OwnerAcquired;
            let reason = store
                .explain_miss(handle)
                .unwrap_or_else(|| "no provider".to_owned());
            let (outcome, code) = match store.owner_answer(handle) {
                Some(OwnerAcquired::Unavailable(_)) => ("owner-unavailable", 4),
                Some(OwnerAcquired::Failed(_)) => ("failed", 1),
                Some(OwnerAcquired::NoProvider { .. } | OwnerAcquired::Readable) | None => {
                    ("no-provider", 3)
                }
            };
            println!("outcome: {outcome}");
            println!("reason: {reason}");
            code
        }
        Err(error) => {
            println!("outcome: failed");
            println!("reason: acquisition failed: {error}");
            1
        }
    };
    drop(before);
    store
        .close()
        .map_err(|error| anyhow!("close pile: {error:?}"))?;
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

fn run_identity(key: Option<PathBuf>) -> Result<()> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let default_anchor = cwd.join("identity.pile");
    let path = signing_key_file::resolve_path(key.as_deref(), &default_anchor);
    let key = load_node_key(&path, MissingKey::SuggestInit)?;
    let description = describe_node_key(&path, &key);
    let endpoint = node_endpoint(&path, key)?.endpoint_id();
    println!("node: {endpoint}");
    println!("key: {description}");
    Ok(())
}

/// The startup line naming the sockets the endpoint bound:
/// `bound: <ip:port>[ <ip:port>...]`.
fn bound_line(sockets: &[std::net::SocketAddr]) -> String {
    let sockets: Vec<String> = sockets.iter().map(ToString::to_string).collect();
    format!("bound: {}", sockets.join(" "))
}

/// Where a process on this machine reaches an endpoint bound to `bound`. A
/// socket bound on every interface (0.0.0.0, ::) is reached at loopback.
fn local_addresses(bound: &[std::net::SocketAddr]) -> BTreeSet<std::net::SocketAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    bound
        .iter()
        .map(|socket| {
            let ip = match socket.ip() {
                IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
                ip => ip,
            };
            SocketAddr::new(ip, socket.port())
        })
        .collect()
}

/// Record in the configuration of the pile `signer` signs for that its sync
/// daemon listens on `addresses`, unless it already says exactly that.
/// Returns whether it wrote. A process that opens the pile with the key reads
/// them to reach the daemon first (`PeerConfig::daemon`).
fn record_addresses(
    pile: &mut Custody,
    signer: &NodeSigner,
    authority: SyncAuthority,
    addresses: &BTreeSet<std::net::SocketAddr>,
) -> Result<bool> {
    use triblespace_core::collection::private_policy;
    use triblespace_core::collection::selection::{write_sync_addresses, CONFIG_COLLECTION_NAME};

    let facts = authority.config_facts(&pile.snapshot()?)?;
    if authority.sync_addresses(&facts) == *addresses {
        return Ok(false);
    }
    match signer {
        NodeSigner::Legacy(key) => {
            let endpoint = key.verifying_key();
            let config = pile.collection(CONFIG_COLLECTION_NAME, private_policy(endpoint))?;
            write_sync_addresses(pile, config, key, endpoint, addresses.iter().copied())?;
        }
        NodeSigner::Keyed(signer) => {
            let key_blob = signer.public_key();
            let endpoint = key_blob.get_handle();
            let config = pile.register_collection::<SimpleArchive>(
                keyed_config_descriptor(&key_blob)?,
            )?;
            write_keyed_sync_addresses(pile, config, signer, endpoint, addresses.iter().copied())?;
        }
    }
    Ok(true)
}

/// The collections the configuration of the pile `authority` signs for
/// selects for sync.
fn selected_collections(
    pile: &mut Custody,
    authority: SyncAuthority,
) -> Result<BTreeSet<CollectionHandle>> {
    selected_in(&pile.snapshot()?, authority)
}

/// [`selected_collections`] as of one snapshot.
fn selected_in(
    snapshot: &CustodySnapshot,
    authority: SyncAuthority,
) -> Result<BTreeSet<CollectionHandle>> {
    use triblespace_core::macros::{find, pattern};

    let facts = authority.config_facts(snapshot)?;
    Ok(find!(
        collection: CollectionHandle,
        pattern!(&facts, [{ _?state @ sync_collection: ?collection }])
    )
    .filter(|collection| sync_selection(&facts, *collection) == Selection::Selected)
    .collect())
}

/// The sync daemon's network configuration: the relays it is given, none by
/// default. Peers are found through the pile's records, mDNS and the DHT.
fn sync_peer_config(
    bind: Option<std::net::SocketAddr>,
    provider_publication_budget: Option<u64>,
    relays: Vec<iroh_base::RelayUrl>,
) -> PeerConfig {
    PeerConfig {
        // This is the daemon others contact first.
        daemon: None,
        provider_publication_budget,
        bind,
        relays,
    }
}

fn run_sync(
    pile_path: PathBuf,
    key_path: Option<PathBuf>,
    replication: ReplicationMode,
    health: bool,
    health_collection_value: Option<String>,
    telemetry_options: telemetry::Options,
    duration: Option<u64>,
    quiescent_for: Option<u64>,
    config: PeerConfig,
) -> Result<()> {
    let provider_publication_budget = config.provider_publication_budget;
    let key_path = signing_key_file::resolve_path(key_path.as_deref(), &pile_path);
    let loaded = load_node_key(&key_path, MissingKey::ReportOnly)?;
    // A /38 endpoint runs only as the node's typed ML-DSA-44 key: any other
    // key is refused here, before anything binds or the pile is opened.
    triblespace_net::identity::refuse_non_endpoint_key(&key_path, &loaded)?;
    let (signer, authority) = NodeSigner::from_loaded(&key_path, loaded)?;
    let endpoint = match &signer {
        NodeSigner::Legacy(key) => node_endpoint(&key_path, LoadedKey::Legacy(key.clone()))?,
        NodeSigner::Keyed(key) => {
            let expected = signing_key_file::signer_handle(key);
            let pair = signing_key_file::load_typed_expecting(&key_path, &expected)?;
            node_endpoint(&key_path, LoadedKey::Typed(pair))?
        }
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| anyhow!("reconcile runtime: {error}"))?;
    let mut stop = {
        let _entered = runtime.enter();
        Box::pin(crate::cli::util::shutdown_signal()?)
    };
    // Sync writes and serves records and never publishes or reads a MERGE,
    // so it opens with no host, whichever key signs its telemetry.
    //
    // With hydration on, the replay is a climb: the pile is replayed in
    // bounded steps and the hydration answer advanced through each prefix,
    // so the first pass reads the roots step by step and a stop is answered
    // between and within steps.
    let (mut pile, climbed) = if replication == ReplicationMode::Demand {
        let mut pile = open_custody(&pile_path)?;
        if let Err(error) = pile.refresh() {
            let _ = pile.close();
            return Err(crate::cli::pile::pile_read_error(&pile_path, error));
        }
        (pile, None)
    } else {
        let mut pile = open_custody(&pile_path)?;
        let climbed = runtime.block_on(async {
            tokio::select! {
                biased;
                stopped = &mut stop => stopped.map(|()| None).map_err(anyhow::Error::from),
                climbed = triblespace_net::reconcile::climb(
                    &mut pile,
                    triblespace_net::reconcile::CLIMB_STEP_BYTES,
                    |snapshot| {
                        selected_in(snapshot, authority)
                            .map(|selected| selected.into_iter().collect())
                    },
                    |_, _| {},
                ) => climbed.map(Some),
            }
        });
        match climbed {
            Ok(Some(hydration)) => {
                let counts = hydration.counts();
                eprintln!(
                    "climbed: {} steps, {} direct roots, {} missing; {} arrived during the climb, {} resets",
                    counts.advances,
                    hydration.roots().len(),
                    hydration.missing().len(),
                    counts.arrived,
                    counts.resets,
                );
                (pile, Some(hydration))
            }
            Ok(None) => {
                eprintln!("sync stopped during startup; closing pile");
                pile.close()
                    .map_err(|error| anyhow!("close pile: {error}"))?;
                return Ok(());
            }
            Err(error) => {
                let _ = pile.close();
                return Err(
                    match error.downcast::<triblespace_core::repo::pile::ReadError>() {
                        Ok(error) => crate::cli::pile::pile_read_error(&pile_path, error),
                        Err(error) => error,
                    },
                );
            }
        }
    };
    let mut selected = selected_collections(&mut pile, authority)?;
    let mut telemetry = telemetry::open(&mut pile, &signer, telemetry_options)?;
    let mut recorder = match &signer {
        NodeSigner::Legacy(key) => Recorder::new(key.verifying_key()),
        NodeSigner::Keyed(key) => Recorder::new_keyed(key.public_key().get_handle()),
    };
    let health_collection = if health || health_collection_value.is_some() {
        let collection =
            open_health_collection(&mut pile, &signer, health_collection_value.as_deref())?;
        // Local appends are deliberately permissive. This producer must not
        // silently publish reports that its selected destination cannot read.
        let admission = (|| -> Result<()> {
            use triblespace_core::collection::descriptor;
            use triblespace_core::repo::BlobStoreGet;
            let snapshot = pile.snapshot()?;
            let facts: triblespace_core::trible::TribleSet = snapshot.get(collection.handle())?;
            if descriptor::source(&facts)?.is_some() {
                return Err(anyhow!("health destination must be a source collection"));
            }
            let admitted = match &signer {
                NodeSigner::Legacy(key) => {
                    collection.writer_is_admitted(&snapshot, key.verifying_key())?
                }
                NodeSigner::Keyed(key) => {
                    health_record::keyed_writer_is_admitted(&snapshot, collection.handle(), key)?
                }
            };
            if !admitted {
                return Err(anyhow!(
                    "node key is not admitted by the health destination"
                ));
            }
            Ok(())
        })();
        if let Err(error) = admission {
            pile.close()?;
            return Err(error);
        }
        // Publish before endpoint startup: failure to start must not look like
        // a monitor that was never configured at all.
        let mut fragment = recorder.record(
            triblespace_core::clock::epoch_now(),
            [health_record::Condition {
                component: health_record::Component::Host,
                collection: None,
                peer: None,
                state: health_record::State::Unknown,
                alert: false,
            }],
        )?;
        fragment += health_record::vocabulary();
        match &signer {
            NodeSigner::Legacy(key) => {
                pile.commit(collection, key, fragment)?;
            }
            NodeSigner::Keyed(key) => {
                pile.commit_keyed_fragment(collection, key, fragment)?;
            }
        }
        Some(collection)
    } else {
        None
    };
    let mut peer = Peer::new(pile, endpoint, authority, config.clone())?;
    peer.activate_collections(selected.iter().copied());

    eprintln!("node: {}", peer.id());
    eprintln!("{}", bound_line(&peer.bound_sockets()));
    eprintln!("selected collections: {}", selected.len());
    eprintln!("local replication: {replication:?}");
    if config.relays.is_empty() {
        eprintln!("relays: none (direct paths only)");
    } else {
        let relays: Vec<String> = config.relays.iter().map(|u| u.to_string()).collect();
        eprintln!("relays: {}", relays.join(" "));
    }
    if health_collection.is_some() {
        eprintln!("local swarm health: every 60s; freshness is reader policy");
    } else {
        eprintln!("local swarm health: not recording (set --health or --health-collection)");
    }
    match provider_publication_budget {
        None => eprintln!("provider publication budget: unlimited"),
        Some(0) => eprintln!(
            "provider publication budget: 0 (DHT announcements disabled; exact serving enabled)"
        ),
        Some(attempts) => eprintln!("provider publication budget: {attempts} attempts"),
    }
    if let Some(seconds) = duration {
        eprintln!("stop after: {seconds}s");
    }
    if let Some(seconds) = quiescent_for {
        eprintln!("quiescent stop: {seconds}s without events");
    }
    eprintln!("live collection repair active. (Ctrl-C to stop; also SIGTERM on Unix)\n");
    let node = *peer.id().as_bytes();
    let mut rounds_seen = RoundsSeen::new();
    let mut grants_seen = GrantsSeen::new();
    let mut recorded = None;

    let started = std::time::Instant::now();
    let duration_limit = duration.map(std::time::Duration::from_secs);
    let quiescent_limit = quiescent_for.map(std::time::Duration::from_secs);
    peer.set_replication(replication, selected.iter().copied());
    if let Some(hydration) = climbed {
        peer.adopt_hydration(hydration);
    }
    let reconcile_every = std::time::Duration::from_secs(1);
    let mut next_reconcile = std::time::Instant::now();
    let mut next_health = std::time::Instant::now();
    let mut next_telemetry = std::time::Instant::now();
    let mut wants_fulfilled_total = 0_u64;
    let mut wants_pending = 0_usize;
    let mut last_pending_logged = None;
    let mut last_want_progress = std::time::Instant::now();
    let work = async {
        loop {
            if duration_limit.is_some_and(|limit| started.elapsed() >= limit) {
                break;
            }
            if quiescent_limit.is_some_and(|limit| {
                peer.last_event_at().elapsed() >= limit && last_want_progress.elapsed() >= limit
            }) {
                break;
            }

            peer.refresh();
            if let Some(telemetry) = telemetry.as_ref() {
                if std::time::Instant::now() >= next_telemetry {
                    // Sampling is passive and publication uses only the
                    // explicitly selected destination. A failed observation
                    // never becomes an empty or healthy replacement sample.
                    if telemetry
                        .publish(&mut *peer.store(), &peer.health())
                        .is_err()
                    {
                        eprintln!("sync telemetry publication failed; previous samples will age");
                    }
                    next_telemetry = std::time::Instant::now() + REPORT_EVERY;
                }
            }
            if let Some(collection) = health_collection {
                if std::time::Instant::now() >= next_health {
                    let health = peer.health();
                    let fragment = recorder.record_measurements(
                        triblespace_core::clock::epoch_now(),
                        health_record::measurements(&health, triblespace_core::clock::mono_now()),
                    )?;
                    match &signer {
                        NodeSigner::Legacy(key) => {
                            peer.store().commit(collection, key, fragment)?;
                        }
                        NodeSigner::Keyed(key) => {
                            peer.store().commit_keyed_fragment(collection, key, fragment)?;
                        }
                    }
                    next_health = std::time::Instant::now() + REPORT_EVERY;
                }
            }
            if next_reconcile <= std::time::Instant::now() {
                // Where this daemon listens, for a process that opens the
                // pile with its key: recorded at start and whenever the
                // endpoint is bound elsewhere.
                let listening = local_addresses(&peer.bound_sockets());
                if recorded.as_ref() != Some(&listening) {
                    if recorded.is_some() {
                        eprintln!("{}", bound_line(&peer.bound_sockets()));
                    }
                    record_addresses(&mut *peer.store(), &signer, authority, &listening)?;
                    recorded = Some(listening);
                }
                // A selection written while the daemon runs takes effect
                // here. An unselected collection stays active and is no
                // longer peered.
                let now_selected = selected_collections(&mut *peer.store(), authority)?;
                if now_selected != selected {
                    selected = now_selected;
                    peer.activate_collections(selected.iter().copied());
                    peer.set_replication(replication, selected.iter().copied());
                    eprintln!("selected collections: {}", selected.len());
                }
                let measured = telemetry.as_ref().map(|_| std::time::Instant::now());
                let stats = peer.reconcile().await;
                if let (Some(telemetry), Some(measured)) = (telemetry.as_mut(), measured) {
                    telemetry.reconciled(&stats, measured.elapsed());
                }
                next_reconcile = std::time::Instant::now() + reconcile_every;
                wants_fulfilled_total += stats.fulfilled as u64;
                wants_pending = stats.pending;
                if stats.fulfilled > 0 || stats.replication.acquired > 0 {
                    last_want_progress = std::time::Instant::now();
                }
                if stats.replication.acquired > 0 {
                    eprintln!(
                        "  hydration: {} direct roots, {} pending; {} acquired",
                        stats.replication.roots,
                        stats.replication.pending,
                        stats.replication.acquired,
                    );
                }
                if stats.fulfilled > 0 || last_pending_logged != Some(stats.pending) {
                    eprintln!(
                        "  wants: {} seen, {} fulfilled this pass ({} total), {} pending",
                        stats.wants, stats.fulfilled, wants_fulfilled_total, stats.pending,
                    );
                    last_pending_logged = Some(stats.pending);
                }
            }
            let health = peer.health();
            let rounds = health.collections.iter().flat_map(|collection| {
                collection
                    .peers
                    .iter()
                    .filter(|pair| pair.peer != node)
                    .map(|pair| {
                        // A round is the later of the pair's last push and
                        // last receive; it completed when that end was a
                        // push the peer confirmed or a receive that landed
                        // whole.
                        let ends = [pair.pushes, pair.receives];
                        let at = ends.iter().filter_map(|ends| ends.last_at).max();
                        let ok = ends.iter().any(|ends| ends.last_at == at && ends.last_ok);
                        let failed_at = if ok { None } else { at };
                        (pair.peer, collection.collection.raw, at, failed_at)
                    })
            });
            for (remote, count) in completed_rounds(rounds, &mut rounds_seen) {
                eprintln!("{}", reconciled_line(&remote, count));
            }
            for line in grant_changes(&health, &mut grants_seen) {
                eprintln!("{line}");
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        Ok::<(), anyhow::Error>(())
    };
    let result = runtime.block_on(async {
        tokio::select! {
            biased;
            stopped = &mut stop => {
                stopped?;
                eprintln!("sync stopped; closing pile");
                Ok(())
            }
            result = work => result,
        }
    });
    eprintln!("wants: {wants_fulfilled_total} fulfilled this run; {wants_pending} still pending");
    let close = peer
        .into_store()
        .close()
        .map_err(|error| anyhow!("close pile: {error}"));
    result.and(close)
}

/// The line printed, on stderr and without colour, for each peer with which
/// at least one collection's last push was confirmed or last receive landed
/// whole since the previous check: `reconciled with peer <endpoint id hex>:
/// <n> collections`.
/// The prefix and shape are stable for scripts.
fn reconciled_line(peer: &[u8; 32], collections: usize) -> String {
    format!(
        "reconciled with peer {}: {collections} collections",
        hex::encode(peer)
    )
}

/// Grant agreement per `peer || resource` that was last printed disagreeing,
/// kept across the daemon's passes: what this side holds, what the peer
/// listed and what the last confirmed walk agreed.
type GrantsSeen = triblespace_core::patch::PATCH<
    64,
    triblespace_core::patch::IdentitySchema,
    (
        PatchSummary,
        Option<PatchSummary>,
        Option<PatchSummary>,
    ),
>;

/// One line per peer and resource whose grant agreement changed while the
/// peer's listing differs from this side's grant index, and one when it
/// agrees again: `grants <resource hex> with peer <endpoint id hex>: local
/// <n>, listed <n|->, agreed <n|->`, counts of grants. A pair that agrees
/// from the start prints nothing, so a daemon holding many resources stays
/// quiet. The prefix and shape are stable for scripts.
fn grant_changes(
    health: &triblespace_net::health::HealthSnapshot,
    seen: &mut GrantsSeen,
) -> Vec<String> {
    use triblespace_core::patch::Entry;
    let count = |summary: Option<PatchSummary>| {
        summary.map_or_else(|| "-".to_owned(), |summary| summary.leaf_count().to_string())
    };
    let mut lines = Vec::new();
    for entry in &health.grants {
        for listing in &entry.peers {
            let Some(listed) = listing.listed else {
                continue;
            };
            let mut key = [0; 64];
            key[..32].copy_from_slice(&listing.peer);
            key[32..].copy_from_slice(&entry.resource.raw);
            let state = (entry.local, Some(listed), listing.agreed);
            let disagrees = listed != entry.local;
            let printed = seen.get(&key).copied();
            if (disagrees && printed != Some(state)) || (!disagrees && printed.is_some()) {
                lines.push(format!(
                    "grants {} with peer {}: local {}, listed {}, agreed {}",
                    hex::encode(entry.resource.raw),
                    hex::encode(listing.peer),
                    entry.local.leaf_count(),
                    count(Some(listed)),
                    count(listing.agreed),
                ));
                if disagrees {
                    seen.replace(&Entry::with_value(&key, state));
                } else {
                    seen.remove(&key);
                }
            }
        }
    }
    lines
}

/// The last completed repair round per `peer || collection`, kept across the
/// daemon's passes.
type RoundsSeen<T> = triblespace_core::patch::PATCH<64, triblespace_core::patch::IdentitySchema, T>;

/// Collection repair rounds with a peer that completed without failure since
/// the last call, counted per peer. Each round is `(peer, collection,
/// completed at, failed at)`; a round that failed has both times equal.
/// `seen` keeps the last completion per peer and collection.
fn completed_rounds<T: Copy + Ord>(
    rounds: impl IntoIterator<Item = ([u8; 32], [u8; 32], Option<T>, Option<T>)>,
    seen: &mut RoundsSeen<T>,
) -> std::collections::BTreeMap<[u8; 32], usize> {
    // Scratch for this call: the count per peer.
    let mut completed = std::collections::BTreeMap::new();
    for (peer, collection, completed_at, failed_at) in rounds {
        let Some(at) = completed_at else {
            continue;
        };
        let mut key = [0u8; 64];
        key[..32].copy_from_slice(&peer);
        key[32..].copy_from_slice(&collection);
        if seen.get(&key).is_some_and(|previous| *previous >= at) {
            continue;
        }
        seen.replace(&triblespace_core::patch::Entry::with_value(&key, at));
        if failed_at != Some(at) {
            *completed.entry(peer).or_default() += 1;
        }
    }
    completed
}

/// The health collection reports go into: an explicit existing generation by
/// handle, or the reporting key's own `swarm-health` generation (direct policy
/// for legacy Ed25519; ML-DSA-44 quorum descriptor for typed keys).
fn open_health_collection<S>(
    pile: &mut S,
    signer: &NodeSigner,
    value: Option<&str>,
) -> Result<Collection<SimpleArchive>>
where
    S: SnapshotSource + triblespace_core::repo::BlobStorePut + CollectionStore,
    S::Snapshot: triblespace_core::repo::BlobStoreGet,
{
    match value {
        Some(value) => {
            let handle = parse_collection(value)?;
            let snapshot = pile.snapshot()?;
            Collection::<SimpleArchive>::open(&snapshot, handle)
                .map_err(|error| anyhow!("open health collection {value}: {error}"))
        }
        None => match signer {
            NodeSigner::Legacy(key) => {
                let authority = key.verifying_key();
                Ok(pile.collection(
                    health_record::COLLECTION_NAME,
                    CollectionPolicy::new(
                        AdmissionPolicy::direct(authority),
                        AdmissionPolicy::direct(authority),
                    ),
                )?)
            }
            NodeSigner::Keyed(key) => Ok(pile.register_collection::<SimpleArchive>(
                health_record::keyed_collection_descriptor(&key.public_key())?,
            )?),
        },
    }
}

fn print_health_report_conditions<P>(
    facts: &P,
    report: triblespace_core::id::Id,
    node: triblespace_core::id::Id,
    session: triblespace_core::id::Id,
) where
    P: triblespace_core::query::TriblePattern + Sync,
{
    use health_record::attrs;
    use triblespace_core::id::Id;
    use triblespace_core::macros::{find, pattern};
    use triblespace_core::metadata;

    for (condition, component, state) in find!(
        (condition: Id, component: Id, state: Id),
        pattern!(facts, [
            { report @ attrs::condition: ?condition },
            { ?condition @ metadata::tag: &health_record::KIND_CONDITION,
              metadata::tag: ?component, attrs::node: &node,
              attrs::session: &session, attrs::state: ?state },
        ])
    ) {
        let label = match component {
            health_record::HOST => "host",
            health_record::STORE => "store",
            health_record::COLLECTION => "collection",
            health_record::DHT => "DHT publication",
            _ => continue,
        };
        let state = match state {
            health_record::CURRENT => "current",
            health_record::PROGRESSING => "catching up",
            health_record::UNKNOWN => "unknown",
            health_record::STALLED => "stalled",
            _ => continue,
        };
        let collection = find!(
            c: CollectionHandle,
            pattern!(facts, [{ condition @ attrs::collection: ?c }])
        )
        .next();
        let remote = find!(
            peer: triblespace_core::capability::keyed::Principal,
            pattern!(facts, [{ condition @ attrs::peer: ?peer }])
        )
        .next();
        let collection = collection
            .map(|c| format!(" {}", &hex::encode(c.raw)[..12]))
            .unwrap_or_default();
        let remote = remote
            .map(|peer| format!(" ↔ {}", &hex::encode(peer.raw)[..12]))
            .unwrap_or_default();
        println!("  {label}{collection}{remote}: {state}");
    }
}

fn run_health(
    pile_path: PathBuf,
    key_path: Option<PathBuf>,
    collection_value: Option<String>,
    max_age: u64,
) -> Result<()> {
    use health_record::{attrs, KIND_REPORT};
    use std::collections::BTreeMap;
    use triblespace_core::blob::encodings::succinctarchive::{OrderedUniverse, UnionArchive};
    use triblespace_core::collection::lww_register::{register_coordinates, LwwIndex};
    use triblespace_core::collection::succinctarchive_union::simple_to_succinct;
    use triblespace_core::macros::{find, pattern};
    use triblespace_core::metadata;
    use triblespace_core::prelude::*;

    let resolved_key = signing_key_file::resolve_path(key_path.as_deref(), &pile_path);
    let (node_signer, _) = NodeSigner::from_loaded(
        &resolved_key,
        load_node_key(&resolved_key, MissingKey::SuggestInit)?,
    )?;
    match node_signer {
        NodeSigner::Legacy(signer) => {
            let authority = signer.verifying_key();
            // This command maintains the health views and reads through their
            // merges and attachments: the MERGEs and ATTACHes their upkeep publishes are
            // signed with `signer`, and only a store opened as that key believes them.
            let mut pile = open_pile(&pile_path, Some(authority))?;
            let result = (|| -> Result<()> {
                let source = open_health_collection(
                    &mut pile,
                    &NodeSigner::Legacy(signer.clone()),
                    collection_value.as_deref(),
                )?;
                // Attached indexes name the source and their mapping and nothing
                // else, so every reader of the same source attaches the same ones.
                let facts = pile.attach(source, simple_to_succinct())?;
                let latest = pile.attach(
                    source,
                    register_coordinates(attrs::node.id(), metadata::created_at.id()),
                )?;
                // Pile is local-only: missing report bytes cannot start acquisition.
                let runtime = tokio::runtime::Builder::new_current_thread().build()?;
                runtime.block_on(async {
                    drop(pile.maintain_attached(facts, &signer).await?);
                    drop(pile.maintain_attached(latest, &signer).await?);
                    Ok::<_, anyhow::Error>(())
                })?;
                let now = triblespace_core::clock::epoch_now()
                    .to_tai_duration()
                    .total_nanoseconds();
                let snapshot = pile.snapshot()?;
                let facts = snapshot
                    .attached(facts)?
                    .view::<UnionArchive<OrderedUniverse>>()?;
                let latest = snapshot.attached(latest)?.view::<LwwIndex>()?.query()?;
                let mut count = 0;
                let mut print_report = |report: Id, node: Id, session: Id, endpoint: [u8; 32], created_end: i128| {
                    count += 1;
                    let age = now.saturating_sub(created_end).max(0) / 1_000_000_000;
                    let stale_at = created_end
                        .saturating_add(i128::from(max_age) * 1_000_000_000);
                    let fresh = created_end <= now && now < stale_at;
                    println!(
                        "node {}: {} (report {age}s ago)",
                        hex::encode(endpoint),
                        if now < created_end {
                            "UNKNOWN — report is in the future"
                        } else if fresh {
                            "fresh observation"
                        } else {
                            "STALE — current health unknown"
                        }
                    );
                    if fresh {
                        print_health_report_conditions(&facts, report, node, session);
                    }
                };
                for (report, node, session, endpoint, created) in find!(
                    (report: Id, node: Id, session: Id, endpoint: ed25519_dalek::VerifyingKey,
                     created: (i128, i128)),
                    and!(
                        pattern!(&facts, [
                            { ?report @ metadata::tag: &KIND_REPORT, attrs::node: ?node,
                              attrs::session: ?session,
                              metadata::created_at: ?created },
                            { ?node @ attrs::endpoint: ?endpoint },
                        ]),
                        latest.has(report),
                    )
                ) {
                    print_report(report, node, session, endpoint.to_bytes(), created.1);
                }
                for (report, node, session, endpoint, created) in find!(
                    (report: Id, node: Id, session: Id, endpoint: triblespace_core::capability::keyed::Principal,
                     created: (i128, i128)),
                    and!(
                        pattern!(&facts, [
                            { ?report @ metadata::tag: &KIND_REPORT, attrs::node: ?node,
                              attrs::session: ?session,
                              metadata::created_at: ?created },
                            { ?node @ attrs::endpoint_key: ?endpoint },
                        ]),
                        latest.has(report),
                    )
                ) {
                    print_report(report, node, session, endpoint.raw, created.1);
                }
                if count == 0 {
                    println!("Swarm health: not observed. Enable sync --health with this node key.");
                }
                println!(
                    "Scope: recent known-participant record/proof comparisons; no all-swarm or all-blob availability claim."
                );
                Ok(())
            })();
            let close = pile.close().map_err(anyhow::Error::from);
            result.and(close)
        }
        NodeSigner::Keyed(signer) => {
            // Direct view without keyed maintain_attached (DESIGN 4.4); reads both
            // keyed `endpoint_key` and legacy `endpoint` observer reports.
            let mut pile = open_pile(&pile_path, None)?;
            let result = (|| -> Result<()> {
                let snapshot = pile.snapshot()?;
                let handle = match collection_value.as_deref() {
                    Some(value) => parse_collection(value)?,
                    None => health_record::keyed_collection_handle(&signer.public_key())?,
                };
                if !snapshot.contains_blob(handle)? {
                    println!("Swarm health: not observed. Enable sync --health with this node key.");
                    println!(
                        "Scope: recent known-participant record/proof comparisons; no all-swarm or all-blob availability claim."
                    );
                    return Ok(());
                }
                let source = Collection::<SimpleArchive>::open(&snapshot, handle)
                    .map_err(|error| anyhow!("open health collection {}: {error}", hex::encode(handle.raw)))?;
                let facts: TribleSet = snapshot.collection(source)?.view()?;
                let now = triblespace_core::clock::epoch_now()
                    .to_tai_duration()
                    .total_nanoseconds();
                let mut latest_by_node: BTreeMap<Id, (i128, Id, Id, [u8; 32])> = BTreeMap::new();
                for (report, node, session, endpoint, created) in find!(
                    (report: Id, node: Id, session: Id, endpoint: triblespace_core::capability::keyed::Principal,
                     created: (i128, i128)),
                    pattern!(&facts, [
                        { ?report @ metadata::tag: &KIND_REPORT, attrs::node: ?node,
                          attrs::session: ?session,
                          metadata::created_at: ?created },
                        { ?node @ attrs::endpoint_key: ?endpoint },
                    ])
                ) {
                    let entry = (created.1, report, session, endpoint.raw);
                    latest_by_node
                        .entry(node)
                        .and_modify(|cur| {
                            if (entry.0, entry.1) > (cur.0, cur.1) {
                                *cur = entry;
                            }
                        })
                        .or_insert(entry);
                }
                for (report, node, session, endpoint, created) in find!(
                    (report: Id, node: Id, session: Id, endpoint: ed25519_dalek::VerifyingKey,
                     created: (i128, i128)),
                    pattern!(&facts, [
                        { ?report @ metadata::tag: &KIND_REPORT, attrs::node: ?node,
                          attrs::session: ?session,
                          metadata::created_at: ?created },
                        { ?node @ attrs::endpoint: ?endpoint },
                    ])
                ) {
                    let entry = (created.1, report, session, endpoint.to_bytes());
                    latest_by_node
                        .entry(node)
                        .and_modify(|cur| {
                            if (entry.0, entry.1) > (cur.0, cur.1) {
                                *cur = entry;
                            }
                        })
                        .or_insert(entry);
                }
                let mut count = 0;
                for (node, (created_end, report, session, endpoint)) in latest_by_node {
                    count += 1;
                    let age = now.saturating_sub(created_end).max(0) / 1_000_000_000;
                    let stale_at = created_end
                        .saturating_add(i128::from(max_age) * 1_000_000_000);
                    let fresh = created_end <= now && now < stale_at;
                    println!(
                        "node {}: {} (report {age}s ago)",
                        hex::encode(endpoint),
                        if now < created_end {
                            "UNKNOWN — report is in the future"
                        } else if fresh {
                            "fresh observation"
                        } else {
                            "STALE — current health unknown"
                        }
                    );
                    if !fresh {
                        continue;
                    }
                    print_health_report_conditions(&facts, report, node, session);
                }
                if count == 0 {
                    println!("Swarm health: not observed. Enable sync --health with this node key.");
                }
                println!(
                    "Scope: recent known-participant record/proof comparisons; no all-swarm or all-blob availability claim."
                );
                Ok(())
            })();
            let close = pile.close().map_err(anyhow::Error::from);
            result.and(close)
        }
    }
}

#[cfg(test)]
mod tests {
    /// A fixture node's endpoint: the typed ML-DSA-44 key with the seed of
    /// its Ed25519 pile key, through the typed entry production uses.
    fn fixture_endpoint(key: &ed25519_dalek::SigningKey) -> iroh_base::MlDsa44SecretKey {
        triblespace_net::identity::endpoint_identity_of(
            triblespace_core::signing::Signer::ml_dsa_44_from_seed(&key.to_bytes()).unwrap(),
        )
        .unwrap()
    }

    /// A pair whose listing differs prints a line, again only when its state
    /// changes, and once more when it agrees; a pair agreeing from the start
    /// prints nothing.
    #[test]
    fn grant_lines_follow_disagreement_and_its_end() {
        use triblespace_core::collection::CollectionHandle;
        use triblespace_net::health::{GrantHealth, GrantPeerHealth};
        use triblespace_net::patch_repair::PatchSummary;

        let summary = |byte: u8, count| PatchSummary::new(Some([byte; 32]), count).unwrap();
        let mut health = triblespace_net::health::HealthSnapshot {
            node: iroh_base::EndpointId::from_raw([5; 32]),
            started_at: None,
            observed_at: None,
            store: Default::default(),
            collections: Vec::new(),
            publication: Default::default(),
            blob_serving: Default::default(),
            peerings: Vec::new(),
            grants: Vec::new(),
            named_unselected: Vec::new(),
        };
        let resource = CollectionHandle::new([1; 32]);
        let quiet = CollectionHandle::new([2; 32]);
        let listing = |listed, agreed| GrantPeerHealth {
            peer: [7; 32],
            listed,
            agreed,
            ..Default::default()
        };
        let mut seen = super::GrantsSeen::new();
        health.grants = vec![
            GrantHealth { resource, local: summary(3, 3), peers: vec![listing(Some(summary(2, 2)), None)] },
            GrantHealth { resource: quiet, local: summary(4, 1), peers: vec![listing(Some(summary(4, 1)), None)] },
        ];
        let lines = super::grant_changes(&health, &mut seen);
        assert_eq!(
            lines,
            [format!(
                "grants {} with peer {}: local 3, listed 2, agreed -",
                hex::encode([1; 32]),
                hex::encode([7; 32])
            )]
        );
        assert!(super::grant_changes(&health, &mut seen).is_empty(), "unchanged");
        health.grants[0].peers[0] = listing(Some(summary(3, 3)), Some(summary(3, 3)));
        let lines = super::grant_changes(&health, &mut seen);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].ends_with("local 3, listed 3, agreed 3"), "{lines:?}");
        assert!(super::grant_changes(&health, &mut seen).is_empty(), "agreement is quiet");
    }

    #[test]
    fn the_bound_line_names_every_bound_socket() {
        let addr: std::net::SocketAddr = "127.0.0.1:7001".parse().unwrap();
        assert_eq!(super::bound_line(&[addr]), "bound: 127.0.0.1:7001");
        let v6: std::net::SocketAddr = "[::1]:7002".parse().unwrap();
        assert_eq!(
            super::bound_line(&[addr, v6]),
            "bound: 127.0.0.1:7001 [::1]:7002"
        );
    }

    #[test]
    fn a_socket_bound_on_every_interface_is_reached_at_loopback() {
        let parse = |text: &str| text.parse::<std::net::SocketAddr>().unwrap();
        assert_eq!(
            super::local_addresses(&[
                parse("0.0.0.0:7001"),
                parse("[::]:7002"),
                parse("192.0.2.7:7003")
            ]),
            std::collections::BTreeSet::from([
                parse("127.0.0.1:7001"),
                parse("[::1]:7002"),
                parse("192.0.2.7:7003")
            ])
        );
    }

    /// The first contact of JP's content bootstrap. A daemon records where
    /// it listens in its pile's configuration. Another process opens a copy
    /// of that pile with the pile's key, under a transport key of its own
    /// and with no peer configured, and fetches through the daemon a blob
    /// its copy lacks. Where discovery finds the daemon by key, as it can on
    /// one machine, the recorded addresses are not what makes this pass:
    /// `peer::tests` and `transport::iroh::tests` check those halves.
    #[test]
    fn a_process_with_the_pile_key_reaches_the_daemon_its_pile_records() {
        use anybytes::Bytes;
        use ed25519_dalek::SigningKey;
        use triblespace_core::blob::encodings::UnknownBlob;
        use triblespace_core::repo::BlobStorePut;
        use triblespace_net::peer::{Leech, Peer, PeerConfig};

        let directory = tempfile::tempdir().unwrap();
        let daemon_path = directory.path().join("daemon.pile");
        let reader_path = directory.path().join("reader.pile");
        std::fs::File::create(&daemon_path).unwrap();
        let key = SigningKey::from_bytes(&[0x51; 32]);
        let mut daemon = Peer::new(
            super::open_custody(&daemon_path).unwrap(),
            fixture_endpoint(&key),
            key.verifying_key(),
            PeerConfig {
                daemon: None,
                provider_publication_budget: Some(0),
                // One loopback socket on a port the system picks.
                bind: Some("127.0.0.1:0".parse().unwrap()),
                relays: Vec::new(),
            },
        )
        .unwrap();
        let listening = super::local_addresses(&daemon.bound_sockets());
        let daemon_signer = super::NodeSigner::Legacy(key.clone());
        let daemon_authority = triblespace_net::host::SyncAuthority::legacy(key.verifying_key());
        assert!(super::record_addresses(
            &mut *daemon.store(),
            &daemon_signer,
            daemon_authority,
            &listening
        )
        .unwrap());
        assert!(
            !super::record_addresses(
                &mut *daemon.store(),
                &daemon_signer,
                daemon_authority,
                &listening
            )
            .unwrap(),
            "addresses the register already holds are not written again"
        );
        // The other process's pile: the daemon's as it is now.
        std::fs::copy(&daemon_path, &reader_path).unwrap();
        let payload = Bytes::from_source(b"only the daemon holds this".to_vec());
        let handle = daemon
            .store()
            .put::<UnknownBlob, _>(payload.clone())
            .unwrap();
        daemon.refresh();

        let reader_key = SigningKey::from_bytes(&[0x52; 32]);
        let mut reader = Leech::lazy(
            super::open_pile(&reader_path, None).unwrap(),
            fixture_endpoint(&reader_key),
            reader_key.verifying_key(),
            PeerConfig {
                daemon: Some(triblespace_net::host::SyncDaemon::with_authority(
                    fixture_endpoint(&key).endpoint_id(),
                    key.verifying_key(),
                )),
                provider_publication_budget: Some(0),
                bind: None,
                relays: Vec::new(),
            },
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let fetched = runtime.block_on(reader.acquire(handle)).unwrap();
        assert_eq!(fetched, Some(payload));
        reader.into_store().close().unwrap();
        daemon.into_store().close().unwrap();
    }

    /// Sync's Shallow store repairs on the held-set thread. A pile whose
    /// seed fails validation is opened and climbed as `run_sync` opens and
    /// climbs it (`open_custody`, then `climb`), and the peer over it, as
    /// `run_sync` assembles it, selects the seed's collection in Shallow. A
    /// neighbour holds the valid bytes. The held-set thread fetches them,
    /// lands them beside the corrupt copy, and the seed joins the held set
    /// with the rest of its closure.
    ///
    /// The one difference from `run_sync`: sync names no daemon, so its
    /// sources come from discovery, which this test cannot rely on; here the
    /// peer names the neighbour as its daemon, through the addresses the
    /// neighbour recorded in the pile.
    #[test]
    fn the_custody_store_repairs_a_corrupt_seed_on_the_held_thread() {
        use std::io::{Seek, SeekFrom, Write};
        use std::time::{Duration, Instant};

        use anybytes::Bytes;
        use ed25519_dalek::SigningKey;
        use triblespace_core::blob::encodings::UnknownBlob;
        use triblespace_core::blob::Blob;
        use triblespace_core::collection::{CollectionCommit, CollectionRecord, HeldRead};
        use triblespace_core::inline::Inline;
        use triblespace_core::repo::pile::{PileRecordContent, PileRecords};
        use triblespace_core::repo::{BlobStoreGet, BlobStorePut, StorageFlush};
        use triblespace_net::peer::{Peer, PeerConfig};
        use triblespace_net::reconcile::{climb, ReplicationMode, CLIMB_STEP_BYTES};

        let blob = |bytes: Vec<u8>| Blob::<UnknownBlob>::new(Bytes::from_source(bytes));
        // More than a snapshot reads of a building collection itself
        // (16 MiB), so the held-set thread reads the seed.
        let seed = blob(
            b"custody seed "
                .iter()
                .copied()
                .cycle()
                .take((16 << 20) + 4096)
                .collect(),
        );
        let metadata = blob(b"custody metadata".to_vec());
        let descriptor = blob(b"custody descriptor".to_vec());
        let collection = Inline::new(descriptor.get_handle().raw);
        let copies = |path: &std::path::Path| {
            PileRecords::open(path)
                .unwrap()
                .filter_map(|record| match record.unwrap().content {
                    PileRecordContent::Blob {
                        hash, data_offset, ..
                    } if hash.raw == seed.get_handle().raw => Some(data_offset),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let loopback = || PeerConfig {
            daemon: None,
            provider_publication_budget: Some(0),
            bind: Some("127.0.0.1:0".parse().unwrap()),
            relays: Vec::new(),
        };

        // The neighbour: the valid bytes, a commit naming them, and where it
        // listens, recorded in its pile.
        let directory = tempfile::tempdir().unwrap();
        let neighbour_path = directory.path().join("neighbour.pile");
        let custody_path = directory.path().join("custody.pile");
        std::fs::File::create(&neighbour_path).unwrap();
        let neighbour_key = SigningKey::from_bytes(&[0x61; 32]);
        let mut neighbour = Peer::new(
            super::open_custody(&neighbour_path).unwrap(),
            fixture_endpoint(&neighbour_key),
            neighbour_key.verifying_key(),
            loopback(),
        )
        .unwrap();
        {
            let mut store = neighbour.store();
            for blob in [&descriptor, &seed, &metadata] {
                store.put::<UnknownBlob, _>(blob.clone()).unwrap();
            }
            store
                .insert(CollectionRecord::Commit(CollectionCommit::sign(
                    &neighbour_key,
                    collection,
                    Inline::new(seed.get_handle().raw),
                    Inline::new(metadata.get_handle().raw),
                )))
                .unwrap();
            let listening = super::local_addresses(&neighbour.bound_sockets());
            assert!(super::record_addresses(
                &mut *store,
                &super::NodeSigner::Legacy(neighbour_key.clone()),
                triblespace_net::host::SyncAuthority::legacy(neighbour_key.verifying_key()),
                &listening
            )
            .unwrap());
            store.flush().unwrap();
        }
        neighbour.refresh();

        // Custody's pile: the neighbour's, with the seed changed in place
        // after it was indexed, so it is listed and fails validation.
        std::fs::copy(&neighbour_path, &custody_path).unwrap();
        let [offset] = copies(&custody_path)[..] else {
            panic!("one copy of the seed")
        };
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .open(&custody_path)
            .unwrap();
        writer.seek(SeekFrom::Start(offset as u64 + 40)).unwrap();
        writer.write_all(&[0xa5]).unwrap();
        drop(writer);

        let mut custody = super::open_custody(&custody_path).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let climbed = runtime
            .block_on(climb(
                &mut custody,
                CLIMB_STEP_BYTES,
                |_| Ok::<_, std::convert::Infallible>(vec![collection]),
                |_, _| {},
            ))
            .unwrap();
        let custody_key = SigningKey::from_bytes(&[0x62; 32]);
        let mut peer = Peer::new(
            custody,
            fixture_endpoint(&custody_key),
            custody_key.verifying_key(),
            PeerConfig {
                daemon: Some(triblespace_net::host::SyncDaemon::with_authority(
                    fixture_endpoint(&neighbour_key).endpoint_id(),
                    neighbour_key.verifying_key(),
                )),
                ..loopback()
            },
        )
        .unwrap();
        let before = peer.snapshot().unwrap();
        assert!(
            BlobStoreGet::get::<Bytes, UnknownBlob>(&*before, seed.get_handle()).is_err(),
            "the damaged seed fails validation"
        );
        drop(before);

        peer.set_replication(ReplicationMode::Shallow, [collection]);
        peer.adopt_hydration(climbed);
        let deadline = Instant::now() + Duration::from_secs(60);
        let snapshot = loop {
            let snapshot = peer.snapshot().unwrap();
            if snapshot.held(collection).is_some() {
                break snapshot;
            }
            assert!(Instant::now() < deadline, "held set not built in a minute");
            std::thread::sleep(Duration::from_millis(20));
        };
        let held = snapshot.held(collection).unwrap();
        for blob in [&descriptor, &metadata, &seed] {
            assert!(
                held.has_prefix(&blob.get_handle().raw),
                "the repaired seed's closure joins the held set"
            );
        }
        let read: Bytes =
            BlobStoreGet::get::<Bytes, UnknownBlob>(&*snapshot, seed.get_handle()).unwrap();
        assert_eq!(read, seed.bytes);
        assert_eq!(copies(&custody_path).len(), 2, "landed beside the corrupt copy");

        drop(snapshot);
        peer.into_store().close().unwrap();
        neighbour.into_store().close().unwrap();
    }

    #[test]
    fn sync_takes_a_bind_address() {
        let super::Command::Sync { bind, .. } =
            super::Command::try_parse_from(["net", "sync", "pile", "--bind", "127.0.0.1:7001"])
                .unwrap()
        else {
            panic!("sync");
        };
        assert_eq!(bind, Some("127.0.0.1:7001".parse().unwrap()));
    }

    #[test]
    fn sync_takes_relays() {
        let super::Command::Sync { relay, .. } = super::Command::try_parse_from([
            "net",
            "sync",
            "pile",
            "--relay",
            "https://relay-a.example.org",
            "--relay",
            "https://relay-b.example.org",
        ])
        .unwrap()
        else {
            panic!("sync");
        };
        let relay: Vec<String> = relay.iter().map(|u| u.to_string()).collect();
        assert_eq!(
            relay,
            ["https://relay-a.example.org/", "https://relay-b.example.org/"]
        );
    }

    #[test]
    fn sync_without_flags_has_no_relays() {
        let super::Command::Sync { relay, .. } =
            super::Command::try_parse_from(["net", "sync", "pile"]).unwrap()
        else {
            panic!("sync");
        };
        let config = super::sync_peer_config(None, None, relay);
        assert!(config.relays.is_empty(), "no relay unless one is given");
    }

    #[test]
    fn sync_takes_its_collections_from_the_selection_alone() {
        assert!(
            super::Command::try_parse_from(["net", "sync", "pile", "--collection", "00"]).is_err()
        );
    }

    #[test]
    fn a_reconciled_line_per_peer_for_new_successful_rounds_only() {
        let mut seen = super::RoundsSeen::new();
        let (first, second) = ([1; 32], [2; 32]);
        let (a, b) = ([10; 32], [11; 32]);
        let rounds = [
            (first, a, Some(5_u64), None),
            (first, b, Some(6), Some(3)),
            (second, a, Some(7), Some(7)),
            (second, b, None, None),
        ];
        let completed = super::completed_rounds(rounds, &mut seen);
        assert_eq!(
            completed,
            std::collections::BTreeMap::from([(first, 2)]),
            "a failed round and a round never completed print nothing"
        );
        assert!(
            super::completed_rounds(rounds, &mut seen).is_empty(),
            "a round is reported once"
        );
        let later = [(first, a, Some(9_u64), None), (second, a, Some(8), Some(7))];
        assert_eq!(
            super::completed_rounds(later, &mut seen),
            std::collections::BTreeMap::from([(first, 1), (second, 1)])
        );
        assert_eq!(
            super::reconciled_line(&first, 2),
            format!("reconciled with peer {}: 2 collections", "01".repeat(32))
        );
    }

    use super::*;

    #[test]
    fn collection_handles_are_explicit_exact_hashes() {
        let raw = [0xAB; 32];
        assert_eq!(parse_collection(&hex::encode(raw)).unwrap().raw, raw);
        assert!(parse_collection("not-a-handle").is_err());
    }

    #[test]
    fn replication_is_explicit_and_defaults_to_demand() {
        let parse = |mode: Option<&str>| {
            let mut args = vec!["net", "sync", "test.pile"];
            if let Some(mode) = mode {
                args.extend(["--replication", mode]);
            }
            let Command::Sync { replication, .. } = Command::try_parse_from(args).unwrap() else {
                panic!("sync expected")
            };
            ReplicationMode::from(replication)
        };
        assert_eq!(parse(None), ReplicationMode::Demand);
        assert_eq!(parse(Some("demand")), ReplicationMode::Demand);
        assert_eq!(parse(Some("shallow")), ReplicationMode::Shallow);
        assert_eq!(parse(Some("full")), ReplicationMode::Full);
        assert!(Command::try_parse_from([
            "net",
            "sync",
            "test.pile",
            "--replication",
            "everything"
        ])
        .is_err());
    }

    #[test]
    fn health_reporting_is_opt_in_without_a_second_key() {
        let Command::Sync { health, .. } =
            Command::try_parse_from(["net", "sync", "test.pile"]).unwrap()
        else {
            panic!("sync expected")
        };
        assert!(!health);
        let Command::Sync { health, .. } =
            Command::try_parse_from(["net", "sync", "test.pile", "--health"]).unwrap()
        else {
            panic!("sync expected")
        };
        assert!(health);
        assert!(Command::try_parse_from([
            "net",
            "sync",
            "test.pile",
            "--health-key",
            "observer.key",
        ])
        .is_err());
        assert!(matches!(
            Command::try_parse_from(["net", "health", "test.pile"]).unwrap(),
            Command::Health { .. }
        ));
    }

    #[test]
    fn an_explicit_health_collection_enables_reporting_with_the_node_key() {
        let handle = hex::encode([0xCD; 32]);
        let Command::Sync {
            health_collection, ..
        } = Command::try_parse_from(["net", "sync", "test.pile", "--health-collection", &handle])
            .unwrap()
        else {
            panic!("sync expected")
        };
        assert_eq!(health_collection.as_deref(), Some(handle.as_str()));
        let Command::Health { collection, .. } =
            Command::try_parse_from(["net", "health", "test.pile", "--collection", &handle])
                .unwrap()
        else {
            panic!("health expected")
        };
        assert_eq!(collection.as_deref(), Some(handle.as_str()));
    }

    #[test]
    fn health_max_age_accepts_nonnegative_seconds_only() {
        for seconds in ["0", "60", "180", "18446744073709551615"] {
            let Command::Health { max_age, .. } =
                Command::try_parse_from(["net", "health", "test.pile", "--max-age", seconds])
                    .unwrap()
            else {
                panic!("health expected")
            };
            assert_eq!(max_age, seconds.parse::<u64>().unwrap());
        }
        for invalid in ["-1", "1.5", "forever", "18446744073709551616"] {
            assert!(
                Command::try_parse_from(["net", "health", "test.pile", "--max-age", invalid])
                    .is_err()
            );
        }
    }

    #[test]
    fn dashboard_reads_a_named_health_collection() {
        // A colony writes health under a shared quorum policy, whose
        // descriptor the reading key alone cannot derive. Naming it is the
        // only way to read it, as `net health --collection` already allows.
        let handle = "2dad132a452ef0632718500f1b0945fc3f10a6a8fa9b21a57931d6a12e89a7d8";
        let Command::Dashboard {
            health_collection, ..
        } = Command::try_parse_from(["net", "dashboard", "test.pile", "--health-collection", handle])
            .unwrap()
        else {
            panic!("dashboard expected")
        };
        assert_eq!(health_collection.as_deref(), Some(handle));
        assert!(matches!(
            Command::try_parse_from(["net", "dashboard", "test.pile"]).unwrap(),
            Command::Dashboard { health_collection: None, .. }
        ));
    }

    #[test]
    fn dashboard_defaults_to_terminal_and_modes_are_exclusive() {
        let Command::Dashboard {
            max_age,
            telemetry,
            interval,
            once,
            tui,
            gui,
            ..
        } = Command::try_parse_from(["net", "dashboard", "test.pile"]).unwrap()
        else {
            panic!("dashboard expected")
        };
        assert_eq!(max_age, DEFAULT_MAX_AGE.as_secs());
        assert!(telemetry.is_empty());
        assert_eq!(interval, 2);
        assert!(!once);
        assert!(!tui);
        assert!(!gui);

        assert!(matches!(
            Command::try_parse_from(["net", "dashboard", "test.pile", "--gui"]).unwrap(),
            Command::Dashboard { gui: true, .. }
        ));
        assert!(
            Command::try_parse_from(["net", "dashboard", "test.pile", "--tui", "--gui",]).is_err()
        );
        assert!(
            Command::try_parse_from(["net", "dashboard", "test.pile", "--interval", "0"]).is_err()
        );
        assert!(
            Command::try_parse_from(["net", "dashboard", "test.pile", "--gui", "--once"]).is_err()
        );
        assert!(matches!(
            Command::try_parse_from(["net", "dashboard", "test.pile", "--capture", "out"])
                .unwrap(),
            Command::Dashboard {
                capture: Some(_),
                gui: false,
                ..
            }
        ));
        assert!(Command::try_parse_from([
            "net",
            "dashboard",
            "test.pile",
            "--capture",
            "out",
            "--gui"
        ])
        .is_err());
        // A focus draws a member lattice, which only the lattice reader projects.
        assert!(
            Command::try_parse_from(["net", "dashboard", "test.pile", "--focus", "ab"]).is_err()
        );
        // No arbitrary local-blob samples and no external renderer switch.
        assert!(
            Command::try_parse_from(["net", "dashboard", "test.pile", "--sample", "10"]).is_err()
        );
    }

    #[test]
    fn provider_publication_budget_defaults_unlimited_and_accepts_zero_or_n() {
        let parse = |budget: Option<&str>| {
            let mut args = vec!["net", "sync", "test.pile"];
            if let Some(budget) = budget {
                args.extend(["--provider-publication-budget", budget]);
            }
            let Command::Sync {
                provider_publication_budget,
                ..
            } = Command::try_parse_from(args).unwrap()
            else {
                panic!("parsed sync command")
            };
            provider_publication_budget
        };

        assert_eq!(parse(None), None);
        assert_eq!(parse(Some("0")), Some(0));
        assert_eq!(parse(Some("256")), Some(256));
    }

    #[test]
    fn sync_has_no_walk_algorithm_option() {
        assert!(Command::try_parse_from(["net", "sync", "test.pile"]).is_ok());
        for algorithm in ["prefix", "cached-riblt"] {
            assert!(Command::try_parse_from([
                "net",
                "sync",
                "test.pile",
                "--walk-algorithm",
                algorithm
            ])
            .is_err());
        }
    }
}
