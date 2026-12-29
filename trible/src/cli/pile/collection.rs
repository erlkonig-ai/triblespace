//! `trible pile collection …` — a collection-aware view of a pile.
//!
//! A collection is identified by the blake3 handle of its *descriptor blob*,
//! not by the entity id inside that blob. The descriptor is an ordinary
//! canonical `SimpleArchive` whose distinguished intrinsic entity carries the
//! `KIND_COLLECTION_DESCRIPTOR` tag, an anchor — `name` for a root, `source`
//! for a derivation — plus independent READ and WRITE admission policies, the
//! blob `representation`, and — for a derivation — its content-derived
//! `mapping`. Policy, encoding, mapping algorithm, and concrete mapping
//! parameters are embedded as ordinary associated entities.
//!
//! Without this module the only way to look at one was
//! `pile blob inspect <PILE> blake3:<HEX>`, which reports "256 bytes, Binary"
//! and nothing else. Here the facts are read with the same
//! [`descriptor`](triblespace_core::collection::descriptor) queries resolution
//! and retention use, so the CLI view can never drift from the semantics.
//!
//! Names are what the listing leads with. A root carries the name it is known
//! by, while its complete policy remains part of its immutable identity. That
//! name — not the 64 hex characters of its descriptor handle — is what an
//! operator came to read. Every subcommand that takes a collection therefore
//! accepts either spelling. `blake3:` and `name:` prefixes disambiguate the
//! unusual case where an arbitrary UTF-8 name itself looks like a bare handle.

use anyhow::{anyhow, bail, Result};
use clap::Parser;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use triblespace_core::blob::encodings::entity_id_set::{
    EntityIdSetBlob, GENID_ATTRIBUTE_VALUES_MAPPING_V1,
};
use triblespace_core::blob::encodings::simplearchive::SimpleArchive;
use triblespace_core::blob::encodings::succinctarchive::{
    OrderedUniverse, Rank9AcceleratedSuccinctArchiveBlob, SuccinctArchiveBlob, UnionArchive,
};
use triblespace_core::blob::encodings::utf8string::UTF8String;
use triblespace_core::blob::Blob;
use triblespace_core::blob::TryFromBlob;
use triblespace_core::capability::policy::{capability_handle, resource_policy};
use triblespace_core::collection::records::{
    CollectionHandle, CollectionRecord, KIND_COLLECTION_DESCRIPTOR,
};
use triblespace_core::collection::{
    descriptor, grant_collection_read, grant_collection_write, succinctarchive_union,
    AdmissionPolicy, Collection, CollectionEncoding, CollectionPolicy, CollectionRecordSelector,
    CollectionSnapshotExt, CollectionStoreExt, TryFromCover,
};
use triblespace_core::collection::{CollectionRead, HeldRead, HeldStore};
use triblespace_core::collection::{read_capability, write_capability};
use triblespace_core::collection::migration::{self, CommitPair};
use triblespace_core::collection::KeyedCommitVerificationError;
use triblespace_core::signing::{PublicKey, SigningPublicKey};
use triblespace_core::id::Id;
use triblespace_core::inline::encodings::genid::GenId;
use triblespace_core::inline::encodings::hash::{Blake3, Handle, Hash};
use triblespace_core::inline::{Inline, InlineEncoding};
use triblespace_core::metadata::{self, MetaDescribe};
use triblespace_core::prelude::{exists, find, pattern, TriblePattern};
use triblespace_core::repo::async_store::AsyncBlobStoreAcquire;
use triblespace_core::repo::pile::{Pile, PileSnapshot};
use triblespace_core::repo::{BlobStoreGet, BlobStoreList, BlobStoreMeta, SnapshotSource, Store};
use triblespace_core::trible::Fragment;
use triblespace_core::trible::TribleSet;

use super::{open_refreshed, open_refreshed_as};

mod adopt;
mod checkpoint;
mod grant;
mod init_plan;
use crate::maintenance::{telemetry as maintenance_telemetry, SuccinctBackend};
pub(crate) mod v3_mappings;

/// Hex characters shown for a handle or key when the full value is not asked
/// for. Sixteen is far past the point where two collections in one pile
/// collide, and short enough that a row stays one terminal line.
const ABBREV: usize = 16;

#[derive(Parser)]
pub enum Command {
    /// Register a named SimpleArchive root. Repeating it stores no new commit.
    /// The existing key selects legacy Ed25519 or typed ML-DSA-44. Explicit
    /// public roots need no signing key and apply to both READ and WRITE.
    Init {
        /// Path to the pile file to update.
        pile: PathBuf,
        /// Name for a new root, or use --like to retain a root's name and annotations.
        #[arg(required_unless_present = "like", conflicts_with = "like")]
        name: Option<String>,
        /// Exact local root handle. Preserve its root fields except policy links.
        /// No records, grants or attached collections are copied.
        #[arg(long)]
        like: Option<String>,
        /// Existing signing key. Defaults to TRIBLESPACE_KEY or self.key beside the pile.
        /// Ignored with --root.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Ed25519 public key (hex or z-base-32). Repeat for several roots.
        #[arg(long = "root")]
        roots: Vec<String>,
        /// Complete ML-DSA-44 public key blob in hex, including its scheme.
        /// Repeat for several roots. A key handle alone is insufficient.
        #[arg(long = "keyed-root", conflicts_with_all = ["roots", "key"])]
        keyed_roots: Vec<String>,
        /// Required distinct roots. Defaults to one.
        #[arg(long)]
        threshold: Option<u32>,
    },
    /// Register many keyed SimpleArchive roots from a plan file in one open
    /// of the pile.
    ///
    /// Directives (one per line, `#` for comments):
    /// `key <alias> <ml_dsa_44_pk_hex>`,
    /// `config <key_ref> [-> <expected_handle>]`, and
    /// `like <old_handle> <threshold> <key_ref>... [-> <expected_handle>]`.
    /// Validates every key, source descriptor and optional expected handle
    /// before writing anything. Nothing is appended without `--apply`.
    InitPlan {
        /// Path to the pile file to update.
        pile: PathBuf,
        /// Plan file of keyed roots to register.
        plan: PathBuf,
        /// Append the descriptors. Without it nothing is written.
        #[arg(long)]
        apply: bool,
    },
    /// List every collection the pile references, named ones first.
    ///
    /// A collection is "referenced" when some commit (legacy or keyed), merge,
    /// derive, or attach record in the pile names it. Roots are listed by the
    /// name they carry, then derivations by their source, then any collection
    /// whose descriptor claims no anchor or is not in the pile at all — those are never
    /// silently dropped, because a pile that has forgotten what a collection
    /// is called still has its records.
    List {
        /// Path to the pile file to inspect.
        path: PathBuf,
        /// Only list named roots, hiding derivations and anchorless
        /// collections.
        #[arg(long)]
        named: bool,
        /// Also show the descriptor blob's size and storage timestamp.
        #[arg(long)]
        metadata: bool,
        /// Print handles and policy roots in full.
        #[arg(long)]
        long: bool,
        /// Sum locally held payload bytes once per collection. Shared blobs
        /// count in each collection that holds them. Reads local reachable
        /// payloads to build native held inventories; never fetches or writes.
        /// Excludes pile framing, local MERGE and ATTACH index results.
        #[arg(long)]
        bytes: bool,
        /// Limit --bytes to this exact handle or unambiguous collection name.
        /// Repeat to inspect several collections in one frozen pile prefix.
        #[arg(long = "collection", requires = "bytes")]
        collections: Vec<String>,
    },
    /// Prove a collection holds everything its earlier generations do.
    ///
    /// A collection is the handle of its descriptor, so changing what a
    /// descriptor says re-mints it under the same name and leaves the previous
    /// generation's records resident but unreachable by that name. Nothing at
    /// the call site notices: the caller asks for the name, gets the new
    /// generation, and finds it empty.
    ///
    /// This is the completeness check a carry needs and that carrying the
    /// records does not provide on its own: a carry reports how many records it
    /// wrote, not how many the target was missing, so a partial migration looks
    /// exactly like a finished one. Name a collection and this compares source
    /// against target by content and exits non-zero while anything a source
    /// admits is absent; name none and it sweeps the whole pile for names
    /// claimed by more than one collection. It takes no key and writes nothing,
    /// so a migration somebody else ran months ago can be checked today.
    Adopted {
        /// Path to the pile file to inspect.
        pile: PathBuf,
        /// The collection that must hold everything: name, or `blake3:`
        /// descriptor handle.
        ///
        /// Naming it asks the exact question, source by source, against the
        /// generation *you* resolve. Without it, every name claimed by more
        /// than one collection is swept, comparing against whichever
        /// generation holds the most records — a heuristic that reads a
        /// half-finished migration as finished, because mid-drain the retired
        /// generation is still the largest.
        collection: Option<String>,
        /// Compare against these collections instead of the target's
        /// same-named siblings. Repeat for several.
        #[arg(long)]
        from: Vec<String>,
        /// Check every `<source> -> <target>` edge of a file, the one `adopt
        /// --plan` reads, in one open of the pile. Exits non-zero unless every
        /// target holds everything its sources admit.
        #[arg(long, conflicts_with_all = ["collection", "from"])]
        plan: Option<PathBuf>,
        /// Print the content handles that are missing, not just how many.
        #[arg(long)]
        list: bool,
    },
    /// Digest what this pile holds of each collection, to compare across hosts.
    ///
    /// Prints one tab-separated line per collection, ordered by handle. Two
    /// hosts hold the same content when `admitted_digest` agrees. When it does
    /// not and `all_digest` does, they hold the same verified content pairs and
    /// differ in which of them they can show to be admitted. `resident` and `missing` count the
    /// blobs that content names, by whether this pile has them.
    ///
    /// Opens the pile read-only and takes no key. Exits non-zero while any
    /// collection asked about has a policy or a committed archive that cannot
    /// be read here. Missing named blobs are candidates, reported without failing
    /// the run, so exit 0 alone does not clear this host to carry anything.
    Checkpoint {
        /// Path to the pile file to read.
        pile: PathBuf,
        /// Collections to checkpoint, by descriptor handle.
        #[arg(required = true)]
        collections: Vec<String>,
        /// Write each collection's sorted pairs, its resident, missing and
        /// unreadable blobs, and a count per attribute into this directory.
        /// Existing files are never overwritten.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Fully decode one collection descriptor.
    ///
    /// Prints the descriptor handle (the collection identity), the intrinsic
    /// entity id inside the archive, the decoded anchor / representation /
    /// mapping, every trible in the archive, and how many records in this pile
    /// reference the collection.
    Show {
        /// Path to the pile file to read.
        pile: PathBuf,
        /// Collection name, or descriptor handle. Use `name:` or `blake3:`
        /// to disambiguate a name that itself looks like a handle.
        collection: String,
    },
    /// List the commit, merge, derive and attach records that name one
    /// collection, then its keyed commits and keyed attaches.
    ///
    /// This is the record stream itself, in the store's deterministic
    /// fingerprint order — not a commit chain, because a collection has no
    /// head to walk back from. Signatures are verified as they are printed;
    /// a failure is printed as `signature=INVALID (...)`, never skipped. A
    /// keyed line names its signer by key handle and its `scheme=`. A keyed
    /// commit whose exact content pair a verified legacy COMMIT of another
    /// collection asserts prints `sources=` (those commits) and `authors=`
    /// (their signers), paired by position. These are resolved from the
    /// pile, not recorded: adoption signs only the act of adoption.
    Log {
        /// Path to the pile file to read.
        pile: PathBuf,
        /// Collection name, or descriptor handle. Use `name:` or `blake3:`
        /// to disambiguate a name that itself looks like a handle.
        collection: String,
        /// Maximum records to print; `0` prints all of them.
        #[arg(long, default_value_t = 25)]
        limit: usize,
        /// Print handles and keys in full instead of abbreviated.
        #[arg(long)]
        long: bool,
    },
    /// Carry committed content from one or more collections into another.
    ///
    /// Concatenation is the merge: after `cat other.pile >> pile`, the other
    /// pile's collections are here physically, but under their own authority,
    /// so nothing reading this pile's collections sees them. The same silence
    /// follows every descriptor change, which re-mints a collection under its
    /// own name. This carries the content forward, re-signing each `(data,
    /// metadata)` assertion as a COMMIT of the target. No data is rewritten,
    /// no id is minted, and a second run appends nothing.
    ///
    /// Nothing is written without `--apply`; the dry run is the default, and
    /// its net-new figure is exactly what `--apply` appends.
    Adopt(adopt::AdoptArgs),
    /// Register one derived collection over a source and print its exact handle.
    ///
    /// Only a mapping not every reader can compute is derived: its leaves
    /// replicate. The descriptor carries the source, the mapping and its
    /// arguments, which is everything `maintain` and every reader need. As
    /// for `init`, the existing signing key becomes the direct READ and WRITE
    /// root. An index every reader can compute is attached instead (`attach`).
    Derive {
        /// Path to the pile file to update
        pile: PathBuf,
        /// Source collection: name, or descriptor handle
        source: String,
        /// What to derive. nvfp4 takes --attribute and --dimension.
        #[arg(value_enum)]
        kind: DeriveKind,
        /// nvfp4: the attribute carrying f32 embedding blobs
        #[arg(long)]
        attribute: Option<String>,
        /// nvfp4: the embedding dimension
        #[arg(long)]
        dimension: Option<usize>,
        /// Existing READ/WRITE-root signing key (default: beside the pile)
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Register one attached collection over a root and print its exact handle.
    ///
    /// An attached collection is an index of the root's nodes that every host
    /// holding a node computes for itself: its descriptor is the parent's
    /// handle and the mapping, with no policy, and its records are ATTACHes this
    /// host signs and nobody else believes. Registering it needs no key; it
    /// publishes the descriptor only. rank9 also registers the Succinct
    /// attachment it reads, and names it.
    Attach {
        /// Path to the pile file to update
        pile: PathBuf,
        /// Parent root collection: name, or descriptor handle
        parent: String,
        /// What to attach. succinct and rank9 take no arguments; entity-id-set
        /// takes --attribute; latest takes --observes; lww takes --identity and
        /// --orders; bm25 takes --text and --tokenizer; path takes --expr.
        #[arg(value_enum)]
        kind: AttachKind,
        /// latest: the attribute whose GenId values name the state observed
        #[arg(long)]
        observes: Option<String>,
        /// lww: the attribute carrying the register identity
        #[arg(long)]
        identity: Option<String>,
        /// lww: the attribute carrying the register order coordinate
        #[arg(long)]
        orders: Option<String>,
        /// entity-id-set: the attribute carrying GenId values
        #[arg(long)]
        attribute: Option<String>,
        /// bm25: the attribute carrying UTF8String text blobs
        #[arg(long)]
        text: Option<String>,
        /// bm25: how to cut the texts: word, bigram, code or trigram
        #[arg(long, default_value = "word")]
        tokenizer: String,
        /// path: the regular path expression over attribute ids. Juxtaposition
        /// is sequence, | alternation, * + ? repetition, ^ reverse, ( ) group:
        /// `A (^B | C)+ D?` with A..D as 32-hex-digit attribute ids.
        #[arg(long)]
        expr: Option<String>,
    },
    /// Search a maintained BM25 collection from the command line.
    ///
    /// Reads the attached cover the key believes, cuts the query with the
    /// tokenizer the descriptor names, and ranks the texts it indexes. Each
    /// text is joined to the entities of the source collection that hold it
    /// under the attribute the descriptor names, and the best entities are
    /// printed, each once, at its best text's BM25 score. With --snippet,
    /// also prints the start of that text. When
    /// the read uses no attachment at all, it says why (no key loads, or no
    /// usable attachment here for it: none signed by it, or their bytes are
    /// not here).
    Search {
        /// Path to the pile file to read
        pile: PathBuf,
        /// BM25 collection: name, or descriptor handle
        collection: String,
        /// The query text
        query: String,
        /// How many hits to print
        #[arg(long, default_value_t = 10)]
        top: usize,
        /// Print the first characters of each hit's text
        #[arg(long)]
        snippet: bool,
        /// Signing key whose merges and attachments the read believes
        /// (default: TRIBLESPACE_KEY or self.key beside the pile, when it
        /// loads). Without a key the read believes no ATTACH, so every
        /// foundation is unattached: nothing is searched.
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Maintain selected collections, without maintaining their dependencies.
    ///
    /// Root collections roll up every admitted commit held here, whoever
    /// signed it; derived collections derive every available source member
    /// with no usable image yet and roll up their own images, never their
    /// source's merges. An image is usable when it is here and reads; one
    /// whose leaf is here but whose bytes are not, or do not read, is waited
    /// for, because the pile cannot fetch it. A held member whose bytes do
    /// not read is left out of the roll-up and not reported here; a read
    /// that takes it names it, and 'pile diagnose check' finds it. Readers
    /// opened as the same key
    /// can then use those merged members. Deterministic and idempotent: run
    /// again, it publishes nothing new. New equations are signed by the
    /// supplied durable key, and the pile is opened as that key so its fold
    /// believes them: a MERGE needs no WRITE and is believed only by a store
    /// opened as its signer, a DERIVE is admitted under target WRITE.
    /// Each target uses the immediate-source members already available. Use
    /// maintain-all to advance its source dependencies first. --watch keeps
    /// one pile open and retries after content or authorization changes.
    /// Target priority is stable for the author's public key, spreading first
    /// attempts across independent authors without changing the merge plan.
    Maintain {
        /// Path to the pile file to modify
        pile: PathBuf,
        /// Explicit target names or descriptor handles; at least one is required
        #[arg(required = true, num_args = 1..)]
        collections: Vec<String>,
        /// Existing durable signing-key file (default: beside the pile)
        #[arg(long)]
        key: Option<PathBuf>,
        /// Keep the pile open and maintain when its observed state changes
        #[arg(long)]
        watch: bool,
        /// Poll interval in milliseconds (positive; only used with --watch)
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(1..))]
        interval_ms: u64,
        /// Raw Succinct execution backend; this does not reserve the device
        #[arg(long, value_enum, default_value_t = SuccinctBackend::Cpu)]
        succinct_backend: SuccinctBackend,
        #[command(flatten)]
        telemetry: maintenance_telemetry::Options,
    },
    /// Maintain selected targets and their source dependencies, upstream first.
    ///
    /// Shared dependencies run once per pass. Every root reached runs the
    /// carry, which merges every held node into the key's own merges,
    /// whoever signed the foundations beneath it; every derived collection
    /// reached, after its source, gets a leaf for every foundation that has
    /// no usable one, whoever owns it (a reader must not wait on an absent
    /// owner), and carries its own leaves the same way. A leaf whose image
    /// is here and reads suffices, whoever derived it. This command opens
    /// the pile itself, which cannot fetch from other holders, so a leaf
    /// whose image is not here, or does not read, is waited for rather than
    /// derived again;
    /// 'collection rederive' supplements a leaf known to be bad. Another
    /// key's merges are never believed. This is scheduling over
    /// ordinary one-edge operations; mappings and joins do not acquire
    /// recursive construction side effects. Only the requested targets and
    /// their descriptor source chains are selected, not historical indexes.
    /// The author's public key biases which selected chain runs first; each
    /// chain still runs upstream first, independently of argument order.
    MaintainAll {
        /// Path to the pile file to modify
        pile: PathBuf,
        /// Explicit target names or descriptor handles; at least one is required
        #[arg(required = true, num_args = 1..)]
        collections: Vec<String>,
        /// Existing durable signing-key file (default: beside the pile)
        #[arg(long)]
        key: Option<PathBuf>,
        /// Keep the pile open and maintain when its observed state changes
        #[arg(long)]
        watch: bool,
        /// Poll interval in milliseconds (positive; only used with --watch)
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(1..))]
        interval_ms: u64,
        /// Raw Succinct execution backend; this does not reserve the device
        #[arg(long, value_enum, default_value_t = SuccinctBackend::Cpu)]
        succinct_backend: SuccinctBackend,
        #[command(flatten)]
        telemetry: maintenance_telemetry::Options,
    },
    /// Derive named source members of a derived collection again, beside
    /// the leaves they have: the supplement to a leaf known to be bad.
    ///
    /// Maintenance derives a source member only when none of its leaves has
    /// an image that is here or can be fetched, whoever derived that leaf,
    /// and it never replaces one. This maps each named member of the
    /// collection's immediate source again and publishes the result as
    /// another leaf unless a leaf already names those bytes; the collection
    /// joins both. The key must be one the collection's WRITE admits, on a
    /// host that can compute the mapping; the pile is opened as it. Nothing
    /// is carried: maintenance joins the new leaves.
    Rederive {
        /// Path to the pile file to modify
        pile: PathBuf,
        /// Derived collection: name, or descriptor handle
        collection: String,
        /// Members of the collection's immediate source to derive again,
        /// as `blake3:HEX` or bare hex content handles
        #[arg(required = true, num_args = 1..)]
        members: Vec<String>,
        /// Existing durable signing-key file (default: beside the pile)
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Grant one endpoint unbounded READ access to an existing collection.
    ///
    /// The signing key must be one of the collection descriptor's READ roots.
    /// One self-contained native proof record is stored, and repeating the
    /// exact command is idempotent.
    ///
    /// With a typed ML-DSA-44 key file the grant is keyed: the key must be a
    /// root of an ML-DSA-44 binding granting READ, the recipient is a key
    /// handle whose key blob is resident, one direct keyed grant is stored
    /// (or this root's verified one reused), and the receipt says separately
    /// whether the recipient is now admitted.
    GrantRead {
        /// Path to the pile file to update.
        pile: PathBuf,
        /// Collection name, or descriptor handle. Use `name:` or `blake3:`
        /// to disambiguate a name that itself looks like a handle.
        collection: String,
        /// Recipient's Ed25519 public key (hex or z-base-32); with a typed
        /// key file, the recipient's key handle (blake3:HEX or 64 hex).
        recipient: String,
        /// READ-root signing key. Defaults to TRIBLESPACE_KEY or self.key
        /// beside the pile.
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Grant one author unbounded WRITE access to an existing collection.
    ///
    /// The signing key must be one of the collection descriptor's WRITE roots.
    /// One self-contained native proof record is stored, and repeating the
    /// exact command is idempotent.
    ///
    /// With a typed ML-DSA-44 key file the grant is keyed: the key must be a
    /// root of an ML-DSA-44 binding granting WRITE (an OPEN binding takes no
    /// grant), the recipient is a key handle whose key blob is resident, one
    /// direct keyed grant is stored (or this root's verified one reused), and
    /// the receipt says separately whether the recipient is now admitted.
    GrantWrite {
        /// Path to the pile file to update.
        pile: PathBuf,
        /// Collection name, or descriptor handle. Use `name:` or `blake3:`
        /// to disambiguate a name that itself looks like a handle.
        collection: String,
        /// Recipient author's Ed25519 public key (hex or z-base-32); with a
        /// typed key file, the recipient's key handle (blake3:HEX or 64 hex).
        recipient: String,
        /// WRITE-root signing key. Defaults to TRIBLESPACE_KEY or self.key
        /// beside the pile.
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Issue every keyed grant of a plan file in one open of the pile.
    ///
    /// One `read|write <collection handle> <recipient key handle>` a line, `#`
    /// for comments. Each is the grant `grant-read` or `grant-write` makes with
    /// a typed ML-DSA-44 root key. All of them are checked before any is signed,
    /// a repeated line is one grant, and a grant this root already issued is
    /// reused, so an interrupted plan is run again as it is. Exits non-zero
    /// unless every recipient is admitted afterwards.
    GrantPlan {
        /// Path to the pile file to update.
        pile: PathBuf,
        /// File of grants.
        plan: PathBuf,
        /// Typed ML-DSA-44 root key file. Defaults to TRIBLESPACE_KEY or
        /// self.key beside the pile.
        #[arg(long)]
        key: Option<PathBuf>,
    },
}

/// The derivations this binary can register from the command line.
#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum DeriveKind {
    /// NvFp4CosineSet over f32 embeddings in a SimpleArchive source
    Nvfp4,
}

/// The attachments this binary can register from the command line.
#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum AttachKind {
    /// SuccinctArchiveBlob of each node of a SimpleArchive root
    Succinct,
    /// Rank9AcceleratedSuccinctArchiveBlob of each node, from its Succinct
    /// attachment
    Rank9,
    /// EntityIdSetBlob over one attribute's GenId values in each node
    EntityIdSet,
    /// LatestBlob of each node
    Latest,
    /// LwwRegisterBlob of each node
    Lww,
    /// PortableBM25Blob over UTF8String texts in each node
    Bm25,
    /// PathSummaryBlob of each node, for the regular path expression given
    /// as --expr
    Path,
}

pub fn run(cmd: Command) -> Result<()> {
    match cmd {
        Command::Init {
            pile,
            name,
            key,
            roots,
            threshold,
            like,
            keyed_roots,
        } => run_init(pile, name, like, key, roots, keyed_roots, threshold),
        Command::InitPlan { pile, plan, apply } => init_plan::run_plan(pile, plan, apply),
        Command::List {
            path,
            named,
            metadata,
            long,
            bytes,
            collections,
        } => run_list(path, named, metadata, long, bytes, collections),
        Command::Adopted {
            pile,
            collection,
            from,
            plan,
            list,
        } => run_adopted(pile, collection, from, plan, list),
        Command::Checkpoint {
            pile,
            collections,
            out,
        } => checkpoint::run_checkpoint(pile, collections, out),
        Command::Show { pile, collection } => run_show(pile, collection),
        Command::Log {
            pile,
            collection,
            limit,
            long,
        } => run_log(pile, collection, limit, long),
        Command::Adopt(args) => adopt::run_adopt(args),
        Command::Derive {
            pile,
            source,
            kind,
            attribute,
            dimension,
            key,
        } => run_derive(pile, source, kind, attribute, dimension, key),
        Command::Attach {
            pile,
            parent,
            kind,
            observes,
            identity,
            orders,
            attribute,
            text,
            tokenizer,
            expr,
        } => run_attach(
            pile,
            parent,
            kind,
            AttachArguments {
                observes,
                identity,
                orders,
                attribute,
                text,
                tokenizer,
                expr,
            },
        ),
        Command::Search {
            pile,
            collection,
            query,
            top,
            snippet,
            key,
        } => run_search(pile, collection, query, top, snippet, key),
        Command::Maintain {
            pile,
            collections,
            key,
            watch,
            interval_ms,
            succinct_backend,
            telemetry,
        } => run_maintain(
            pile,
            collections,
            key,
            false,
            watch,
            interval_ms,
            succinct_backend,
            telemetry,
        ),
        Command::MaintainAll {
            pile,
            collections,
            key,
            watch,
            interval_ms,
            succinct_backend,
            telemetry,
        } => run_maintain(
            pile,
            collections,
            key,
            true,
            watch,
            interval_ms,
            succinct_backend,
            telemetry,
        ),
        Command::Rederive {
            pile,
            collection,
            members,
            key,
        } => run_rederive(pile, collection, members, key),
        Command::GrantRead {
            pile,
            collection,
            recipient,
            key,
        } => run_grant_read(pile, collection, recipient, key),
        Command::GrantWrite {
            pile,
            collection,
            recipient,
            key,
        } => run_grant_write(pile, collection, recipient, key),
        Command::GrantPlan { pile, plan, key } => grant::run_plan(pile, plan, key),
    }
}

fn run_init(
    path: PathBuf,
    name: Option<String>,
    like: Option<String>,
    key: Option<PathBuf>,
    roots: Vec<String>,
    keyed_roots: Vec<String>,
    threshold: Option<u32>,
) -> Result<()> {
    use triblespace_core::signing_key_file::{self, LoadedKey};
    let bindings = if !keyed_roots.is_empty() {
        let keys = keyed_roots
            .iter()
            .map(|text| {
                let bytes = hex::decode(text).map_err(|_| anyhow!("invalid --keyed-root hex"))?;
                Ok(Blob::new(bytes.into()))
            })
            .collect::<Result<Vec<_>>>()?;
        keyed_bindings(&keys, threshold.unwrap_or(1))?
    } else if !roots.is_empty() {
        let roots = roots
            .iter()
            .map(|root| parse_recipient_key(root))
            .collect::<Result<Vec<_>>>()?;
        let policy = AdmissionPolicy::quorum(roots, threshold.unwrap_or(1), None)
            .map_err(|error| anyhow!("invalid root quorum: {error}"))?;
        CollectionPolicy::new(policy.clone(), policy).fragment()
    } else {
        if threshold.is_some() {
            bail!("--threshold needs at least one --root or --keyed-root");
        }
        let key_path = signing_key_file::resolve_path(key.as_deref(), &path);
        match signing_key_file::load_any(&key_path).map_err(|error| {
            anyhow!(
                "load collection-root signing key {}: {error}",
                key_path.display()
            )
        })? {
            LoadedKey::Legacy(key) => {
                triblespace_core::collection::private_policy(key.verifying_key()).fragment()
            }
            LoadedKey::Typed(key) => keyed_bindings(&[key.public_key()], 1)?,
        }
    };
    let mut pile = open_refreshed(&path)?;
    let result = (|| -> Result<_> {
        let fragment = match like {
            Some(handle) => root_like(
                &pile.snapshot()?,
                parse_collection_handle(&handle)?,
                bindings,
            )?,
            None => descriptor::named_with_policies::<SimpleArchive>(
                &name.expect("required by clap"),
                bindings,
            ),
        };
        Ok(pile
            .register_collection::<SimpleArchive>(fragment)
            .map_err(|error| anyhow!("register collection descriptor: {error}"))?
            .handle())
    })();
    let closed = pile
        .close()
        .map_err(|error| anyhow!("pile close: {error:?}"));
    let handle = result?;
    closed?;
    println!("blake3:{}", handle_hex(handle));
    Ok(())
}

pub(super) fn keyed_bindings(keys: &[Blob<SigningPublicKey>], threshold: u32) -> Result<Fragment> {
    use triblespace_core::capability::capability_action;
    use triblespace_core::collection::{successor::quorum_binding, ACTION_READ, ACTION_WRITE};
    use triblespace_core::macros::entity;
    let bind = |action: Id| {
        quorum_binding(
            entity! { capability_action: action },
            keys.iter().cloned(),
            threshold,
        )
    };
    Ok(bind(ACTION_READ)? + bind(ACTION_WRITE)?)
}

/// Build the ordinary root with fresh policy definitions, then include the
/// template's application-specific fields in its intrinsic identity. Never
/// bring over any subgraph of the old policies.
pub(super) fn root_like(
    snapshot: &PileSnapshot,
    handle: CollectionHandle,
    bindings: Fragment,
) -> Result<Fragment> {
    use triblespace_core::trible::{build_intrinsic_entity, IntrinsicEntityRow};
    let old: TribleSet = snapshot.get(handle)?;
    let source = descriptor::entity(&old)?;
    if descriptor::source(&old)?.is_some()
        || !descriptor::parents(&old)?.is_empty()
        || descriptor::representation(&old)?
            != SimpleArchive::describe()
                .root()
                .expect("representation root")
    {
        bail!("--like requires a SimpleArchive root");
    }
    let name: anybytes::View<str> = snapshot
        .get(descriptor::name(&old)?.ok_or_else(|| anyhow!("--like requires a named root"))?)?;
    let fresh = descriptor::named_with_policies::<SimpleArchive>(&name, bindings);
    let root = fresh.root().expect("named root");
    let (_, facts, meta, blobs) = fresh.into_parts();
    let rows = old
        .iter()
        .filter(|t| *t.e() == source && *t.a() != resource_policy.id())
        .chain(facts.iter().filter(|t| *t.e() == root))
        .map(|t| {
            IntrinsicEntityRow::new(
                *t.a(),
                t.v::<triblespace_core::inline::encodings::UnknownInline>()
                    .raw,
            )
        })
        .collect();
    let (id, mut descriptor) = build_intrinsic_entity(rows);
    for fact in facts.iter().filter(|t| *t.e() != root) {
        descriptor.insert(fact);
    }
    Ok(Fragment::rooted_from_parts(id, descriptor, meta, blobs))
}

/// Parse a collection handle, accepting both `blake3:HEX` and a bare `HEX`.
///
/// `pile blob inspect` rejects the bare form with `BadProtocol`. Collection
/// handles get copied out of record dumps and log lines in both shapes, so
/// this entry point normalizes rather than nitpicks.
pub(super) fn parse_collection_handle(handle: &str) -> Result<CollectionHandle> {
    use triblespace::prelude::TryToInline;

    let trimmed = handle.trim();
    let owned;
    let normalized = if trimmed.contains(':') {
        trimmed
    } else {
        owned = format!("blake3:{trimmed}");
        owned.as_str()
    };
    let hash: Inline<Hash<Blake3>> = normalized.try_to_inline().map_err(|e| {
        anyhow!(
            "parse collection handle {handle:?}: {e:?} (expected `blake3:<64 hex>` or bare hex)"
        )
    })?;
    Ok(hash.into())
}

fn parse_recipient_key(value: &str) -> Result<VerifyingKey> {
    let value = value.trim();
    if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(value, &mut bytes).map_err(|_| {
            anyhow!(
                "invalid recipient {value:?}: expected an Ed25519 public key in hex or z-base-32"
            )
        })?;
        return VerifyingKey::from_bytes(&bytes).map_err(|_| {
            anyhow!(
                "invalid recipient {value:?}: expected an Ed25519 public key in hex or z-base-32"
            )
        });
    }
    let endpoint = value.parse::<iroh_base::PublicKey>().map_err(|_| {
        anyhow!("invalid recipient {value:?}: expected an Ed25519 public key in hex or z-base-32")
    })?;
    Ok(VerifyingKey::from_bytes(endpoint.as_bytes())
        .expect("iroh public keys are validated Ed25519 points"))
}

pub(crate) fn handle_hex(handle: CollectionHandle) -> String {
    hex::encode(handle.raw)
}

fn abbrev(text: &str, long: bool) -> String {
    if long || text.len() <= ABBREV {
        text.to_owned()
    } else {
        format!("{}…", &text[..ABBREV])
    }
}

/// Resolve the blob-representation id against the schemas that actually
/// implement a collection kind. There is no id-keyed registry to consult, so
/// this asks each known `MetaDescribe` schema for its own id rather than
/// inventing a table of literals.
fn representation_name(id: Id) -> Option<&'static str> {
    if id == <SimpleArchive as MetaDescribe>::id() {
        Some("SimpleArchive")
    } else if id == <SuccinctArchiveBlob as MetaDescribe>::id() {
        Some("SuccinctArchiveBlob")
    } else if id == <Rank9AcceleratedSuccinctArchiveBlob as MetaDescribe>::id() {
        Some("Rank9AcceleratedSuccinctArchiveBlob")
    } else if id == <EntityIdSetBlob as MetaDescribe>::id() {
        Some("EntityIdSetBlob")
    } else if id == <triblespace_core::collection::latest::LatestBlob as MetaDescribe>::id() {
        Some("LatestBlob")
    } else if id
        == <triblespace_core::collection::lww_register::LwwRegisterBlob as MetaDescribe>::id()
    {
        Some("LwwRegisterBlob")
    } else if id == <triblespace_paths::PathSummaryBlob as MetaDescribe>::id() {
        Some("PathSummaryBlob")
    } else if nvfp4_embedding_set_id().is_some_and(|nvfp4| id == nvfp4) {
        Some("NvFp4CosineSet<Embedding>")
    } else if bm25_carrier_id().is_some_and(|bm25| id == bm25) {
        Some("PortableBM25Blob")
    } else {
        None
    }
}

/// The representation id of the portable BM25 carrier. BM25 is plain CPU
/// code every build carries, so this is always known.
fn bm25_carrier_id() -> Option<Id> {
    Some(<triblespace_search::portable_bm25::PortableBM25Blob as MetaDescribe>::id())
}

/// The text-attribute-to-BM25 mapping id.
fn bm25_mapping_id() -> Option<Id> {
    Some(triblespace_search::text_bm25::TEXT_ATTRIBUTE_TO_BM25)
}

/// The representation id of the NVFP4 vector set over f32 embeddings, when
/// this binary was built with the `search` feature; `None` otherwise, so the
/// listing prints the bare id instead of a name it cannot stand behind.
fn nvfp4_embedding_set_id() -> Option<Id> {
    #[cfg(feature = "search")]
    {
        Some(<triblespace_search::nvfp4::NvFp4CosineSet<
            triblespace_search::schemas::Embedding,
        > as MetaDescribe>::id())
    }
    #[cfg(not(feature = "search"))]
    {
        None
    }
}

/// The NVFP4 mapping-algorithm id, under the same feature.
fn nvfp4_mapping_id() -> Option<Id> {
    #[cfg(feature = "search")]
    {
        Some(triblespace_search::nvfp4::EMBEDDING_ATTRIBUTE_TO_NVFP4)
    }
    #[cfg(not(feature = "search"))]
    {
        None
    }
}

/// Every mapping algorithm this binary implements, with the name the listing
/// gives it. [`mapping_algorithm_name`] answers from this list, and the
/// lattice v3 classification ([`v3_mappings`]) is tested against it.
fn known_mapping_algorithms() -> Vec<(Id, &'static str)> {
    use triblespace_core::collection::latest::LATEST_STATES_MAPPING_V1;
    use triblespace_core::collection::lww_register::REGISTER_COORDINATES_MAPPING_V1;
    use triblespace_core::collection::succinctarchive_union::{
        RAW_TO_RANK9_ACCELERATED_MAPPING_V1_32_BE, RAW_TO_RANK9_ACCELERATED_MAPPING_V1_32_LE,
        RAW_TO_RANK9_ACCELERATED_MAPPING_V1_64_BE, RAW_TO_RANK9_ACCELERATED_MAPPING_V1_64_LE,
        SIMPLE_TO_SUCCINCT_MAPPING_V1,
    };

    let mut known = vec![
        (
            SIMPLE_TO_SUCCINCT_MAPPING_V1,
            "SIMPLE_TO_SUCCINCT_MAPPING_V1",
        ),
        (
            RAW_TO_RANK9_ACCELERATED_MAPPING_V1_32_LE,
            "RAW_TO_RANK9_ACCELERATED_MAPPING_V1_32_LE",
        ),
        (
            RAW_TO_RANK9_ACCELERATED_MAPPING_V1_32_BE,
            "RAW_TO_RANK9_ACCELERATED_MAPPING_V1_32_BE",
        ),
        (
            RAW_TO_RANK9_ACCELERATED_MAPPING_V1_64_LE,
            "RAW_TO_RANK9_ACCELERATED_MAPPING_V1_64_LE",
        ),
        (
            RAW_TO_RANK9_ACCELERATED_MAPPING_V1_64_BE,
            "RAW_TO_RANK9_ACCELERATED_MAPPING_V1_64_BE",
        ),
        (
            GENID_ATTRIBUTE_VALUES_MAPPING_V1,
            "GENID_ATTRIBUTE_VALUES_MAPPING_V1",
        ),
        (LATEST_STATES_MAPPING_V1, "LATEST_STATES_MAPPING_V1"),
        (
            REGISTER_COORDINATES_MAPPING_V1,
            "REGISTER_COORDINATES_MAPPING_V1",
        ),
        (
            triblespace_paths::REGULAR_PATH_MAPPING_V1,
            "REGULAR_PATH_MAPPING_V1",
        ),
    ];
    known.extend(nvfp4_mapping_id().map(|id| (id, "EMBEDDING_ATTRIBUTE_TO_NVFP4")));
    known.extend(semantic_mapping_id().map(|id| (id, "NOMIC_ATTRIBUTES_TO_NVFP4")));
    known.extend(bm25_mapping_id().map(|id| (id, "TEXT_ATTRIBUTE_TO_BM25")));
    known
}

/// Resolve a mapping-algorithm id against the algorithms this binary
/// implements.
fn mapping_algorithm_name(id: Id) -> Option<&'static str> {
    known_mapping_algorithms()
        .into_iter()
        .find(|(known, _)| *known == id)
        .map(|(_, name)| name)
}

fn semantic_mapping_id() -> Option<Id> {
    #[cfg(feature = "search")]
    {
        Some(triblespace_search::semantic::NOMIC_ATTRIBUTES_TO_NVFP4)
    }
    #[cfg(not(feature = "search"))]
    {
        None
    }
}

fn named_id(id: Id, name: Option<&'static str>) -> String {
    match name {
        Some(name) => format!("{id:X} ({name})"),
        None => format!("{id:X}"),
    }
}

/// The short column form: the schema's name if this binary implements it, and
/// the bare id if it does not. An unknown id is not an error — a descriptor
/// may name an encoding or mapping algorithm some other reader owns.
fn short_named_id(
    id: Result<Id, impl std::fmt::Debug>,
    name: fn(Id) -> Option<&'static str>,
) -> String {
    match id {
        Ok(id) => name(id)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{id:X}")),
        Err(_) => "<unreadable>".to_owned(),
    }
}

/// The short column form for an optional id. Root collections have no mapping,
/// while malformed descriptors remain visibly different from that valid
/// absence.
fn short_optional_id(id: Result<Option<Id>, impl std::fmt::Debug>, long: bool) -> String {
    match id {
        Ok(Some(id)) => abbrev(&format!("{id:X}"), long),
        Ok(None) => "-".to_owned(),
        Err(_) => "<unreadable>".to_owned(),
    }
}

/// The short column form for an optional id whose known values have names.
fn short_optional_named_id(
    id: Result<Option<Id>, impl std::fmt::Debug>,
    name: fn(Id) -> Option<&'static str>,
) -> String {
    match id {
        Ok(Some(id)) => name(id)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{id:X}")),
        Ok(None) => "-".to_owned(),
        Err(_) => "<unreadable>".to_owned(),
    }
}

/// Compact rendering of one action's immutable admission law.
fn policy_text(policy: &AdmissionPolicy, long: bool) -> String {
    match policy {
        AdmissionPolicy::Open => "open".to_owned(),
        AdmissionPolicy::Quorum(quorum) => {
            let roots = quorum
                .roots()
                .iter()
                .map(|root| abbrev(&hex::encode_upper(root.to_bytes()), long))
                .collect::<Vec<_>>()
                .join(",");
            let delegate = quorum
                .delegate_threshold()
                .map(|threshold| format!(" legacy-delegate={threshold}(ignored)"))
                .unwrap_or_default();
            format!(
                "{}/{} [{}]{delegate}",
                quorum.invoke_threshold(),
                quorum.roots().len(),
                roots,
            )
        }
    }
}

/// The READ and WRITE policy texts of one descriptor.
///
/// A descriptor with ML-DSA-44 quorum bindings is read with the keyed reader
/// admission uses: each action shows its keyed alternatives, and a binding no
/// reader may count stays `<invalid ...>`. A descriptor without keyed bindings
/// is read with the scalar legacy reader. Neither falls back to a default.
fn descriptor_policy_columns(facts: &TribleSet, long: bool) -> [String; 2] {
    let keyed = triblespace_core::collection::successor::ml_dsa_44_bindings(facts);
    if keyed.is_empty() {
        return match descriptor::policy(facts) {
            Ok(policy) => [
                policy_text(policy.read(), long),
                policy_text(policy.write(), long),
            ],
            Err(error) => {
                let invalid = format!("<invalid: {error}>");
                [invalid.clone(), invalid]
            }
        };
    }
    [
        keyed_policy_text(facts, &keyed, read_capability(), "READ", long),
        keyed_policy_text(facts, &keyed, write_capability(), "WRITE", long),
    ]
}

/// One action's keyed alternatives, joined by " | ". Bindings for this action
/// that are not ML-DSA-44 quorum bindings are counted, never interpreted.
fn keyed_policy_text(
    facts: &TribleSet,
    keyed: &[triblespace_core::collection::successor::KeyedBinding],
    capability: triblespace_core::capability::CapabilityHandle,
    action: &str,
    long: bool,
) -> String {
    let mut texts: Vec<String> = keyed
        .iter()
        .filter(|binding| binding.definition == capability)
        .map(|binding| match &binding.roots {
            Some(roots) => format!(
                "ml-dsa-44 {}/{} [{}]",
                binding.threshold,
                roots.len(),
                roots
                    .iter()
                    .map(|root| abbrev(&hex::encode_upper(root.raw), long))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            None => format!(
                "<invalid: ml-dsa-44 {action} binding threshold {} does not fit its roots>",
                binding.threshold
            ),
        })
        .collect();
    let keyed_count = texts.len();
    // Every binding the descriptor links for this exact definition.
    let all = descriptor::entity(facts)
        .map(|resource| {
            find!(
                binding: Id,
                pattern!(facts, [
                    { resource @ resource_policy: ?binding },
                    { ?binding @ capability_handle: capability },
                ])
            )
            .count()
        })
        .unwrap_or(0);
    if all > keyed_count {
        texts.push(format!("<{} other {action} binding(s)>", all - keyed_count));
    }
    if texts.is_empty() {
        texts.push(format!("<invalid: no {action} binding>"));
    }
    texts.join(" | ")
}

/// How many records of each kind name one collection.
#[derive(Default, Clone, Copy)]
struct Refs {
    commits: usize,
    merges: usize,
    /// Derives naming this collection as their source.
    derives_from: usize,
    /// Derives naming this collection as their target.
    derives_into: usize,
    /// Maps attaching into this collection.
    attaches: usize,
    keyed_commits: usize,
    keyed_merges: usize,
    keyed_derives_into: usize,
    keyed_attaches: usize,
}

impl Refs {
    fn total(&self) -> usize {
        self.commits
            + self.merges
            + self.derives_from
            + self.derives_into
            + self.attaches
            + self.keyed_commits
            + self.keyed_merges
            + self.keyed_derives_into
            + self.keyed_attaches
    }
}

/// Walk every collection record in the pile and tally which collections they
/// name. Merges and derives are included: a collection that only ever appears
/// as a derive target is still a collection this pile references.
fn referenced_collections(snapshot: &PileSnapshot) -> Result<BTreeMap<CollectionHandle, Refs>> {
    let mut refs: BTreeMap<CollectionHandle, Refs> = BTreeMap::new();
    let records = snapshot
        .records()
        .map_err(|e| anyhow!("enumerate collection records: {e:?}"))?;
    for record in records {
        let record = record.map_err(|e| anyhow!("decode collection record: {e:?}"))?;
        match record {
            CollectionRecord::Commit(commit) => {
                refs.entry(commit.collection()).or_default().commits += 1;
            }
            CollectionRecord::Merge(merge) => {
                refs.entry(merge.collection()).or_default().merges += 1;
            }
            CollectionRecord::Derive(derive) => {
                refs.entry(derive.collection()).or_default().derives_into += 1;
            }
            CollectionRecord::Attach(map) => {
                refs.entry(map.collection()).or_default().attaches += 1;
            }
        }
    }
    Ok(refs)
}

/// The descriptor facts, or why they could not be read.
enum Fields {
    Decoded {
        facts: TribleSet,
        name: Result<Option<String>, String>,
    },
    Missing,
    Undecodable(String),
}

impl Fields {
    fn load<R: BlobStoreGet>(reader: &R, handle: CollectionHandle) -> Self {
        let blob: Blob<SimpleArchive> = match reader.get(handle) {
            Ok(blob) => blob,
            Err(_) => return Fields::Missing,
        };
        match <TribleSet as TryFromBlob<SimpleArchive>>::try_from_blob(blob) {
            Ok(facts) => {
                let name = match descriptor::name(&facts) {
                    Ok(Some(handle)) => reader
                        .get::<Blob<UTF8String>, UTF8String>(handle)
                        .map_err(|error| format!("read collection name attachment: {error}"))
                        .and_then(|name| {
                            std::str::from_utf8(&name.bytes)
                                .map(|name| Some(name.to_owned()))
                                .map_err(|error| {
                                    format!("decode collection name attachment: {error}")
                                })
                        }),
                    Ok(None) => Ok(None),
                    Err(error) => Err(error.to_string()),
                };
                Fields::Decoded { facts, name }
            }
            Err(e) => Fields::Undecodable(format!("{e:?}")),
        }
    }

    fn facts(&self) -> Option<&TribleSet> {
        match self {
            Fields::Decoded { facts, .. } => Some(facts),
            _ => None,
        }
    }
}

/// One collection the pile references: its identity, what its descriptor says,
/// and how many records name it.
///
/// The descriptor stays a bare `TribleSet` and is read with the same
/// `descriptor::*` queries the library uses. Nothing here caches a decoded
/// field beside it.
struct Enumerated {
    handle: CollectionHandle,
    refs: Refs,
    fields: Fields,
}

/// What a descriptor is anchored to. A root is named directly, a derivation
/// is anchored by the collection it derives from, and an attached collection
/// by the collection whose nodes it indexes.
enum Anchor {
    Root(Result<String, String>),
    Derived(CollectionHandle),
    Attached(CollectionHandle),
    Unreadable(String),
}

fn anchor(fields: &Fields) -> Anchor {
    let (facts, loaded_name) = match fields {
        Fields::Decoded { facts, name } => (facts, name),
        Fields::Missing => return Anchor::Unreadable("descriptor blob not in pile".to_owned()),
        Fields::Undecodable(e) => {
            return Anchor::Unreadable(format!("descriptor undecodable: {e}"));
        }
    };
    match descriptor::parents(facts) {
        Ok(parents) => {
            if let Some(parent) = parents.first() {
                return Anchor::Attached(*parent);
            }
        }
        Err(error) => return Anchor::Unreadable(error.to_string()),
    }
    match descriptor::source(facts) {
        Ok(Some(source)) => {
            if matches!(descriptor::name(facts), Ok(Some(_))) {
                return Anchor::Unreadable(
                    "descriptor carries both collection_name and collection_source".to_owned(),
                );
            }
            return Anchor::Derived(source);
        }
        Ok(None) => {}
        Err(error) => return Anchor::Unreadable(error.to_string()),
    }
    match loaded_name {
        Ok(Some(name)) => Anchor::Root(Ok(name.clone())),
        Ok(None) => Anchor::Unreadable(
            "descriptor carries neither collection_name nor collection_source".to_owned(),
        ),
        Err(error) => Anchor::Root(Err(error.clone())),
    }
}

/// Sort order for the listing: named roots by name, then derivations by
/// source, then everything with nothing to be called. Ties break on the
/// handle so a listing is stable across runs.
fn sort_key(row: &Enumerated) -> (u8, String, [u8; 32]) {
    match anchor(&row.fields) {
        Anchor::Root(Ok(name)) => (0, name, row.handle.raw),
        Anchor::Root(Err(_)) => (1, String::new(), row.handle.raw),
        Anchor::Derived(source) | Anchor::Attached(source) => {
            (2, handle_hex(source), row.handle.raw)
        }
        Anchor::Unreadable(_) => (3, String::new(), row.handle.raw),
    }
}

/// Legacy collection references for callers using the legacy record grammar,
/// with descriptors decoded and rows in listing order.
fn enumerate(snapshot: &PileSnapshot) -> Result<Vec<Enumerated>> {
    Ok(enumerate_references(
        snapshot,
        referenced_collections(snapshot)?,
    ))
}

/// Legacy and keyed collection references over core's named set for operator
/// inspection (`list`, `show`). Counts raw record claims regardless of WRITE
/// admission.
fn enumerate_named(snapshot: &PileSnapshot) -> Result<Vec<Enumerated>> {
    let mut refs = referenced_collections(snapshot)?;
    for collection in snapshot.named_collections() {
        let commits = snapshot
            .keyed_commits(collection)
            .map_err(|e| anyhow!("decode keyed collection claims: {e:?}"))?;
        let merges = snapshot
            .keyed_merges(collection)
            .map_err(|e| anyhow!("decode keyed merges: {e:?}"))?;
        let derives = snapshot
            .keyed_derives(collection)
            .map_err(|e| anyhow!("decode keyed derives: {e:?}"))?;
        let attaches = snapshot
            .keyed_attaches(collection)
            .map_err(|e| anyhow!("decode keyed attaches: {e:?}"))?;
        let row = refs.entry(collection).or_default();
        row.keyed_commits += commits.len();
        row.keyed_merges += merges.len();
        row.keyed_derives_into += derives.len();
        row.keyed_attaches += attaches.len();
    }
    Ok(enumerate_references(snapshot, refs))
}

fn enumerate_references(
    snapshot: &PileSnapshot,
    refs: BTreeMap<CollectionHandle, Refs>,
) -> Vec<Enumerated> {
    let mut rows: Vec<Enumerated> = refs
        .into_iter()
        .map(|(handle, refs)| Enumerated {
            handle,
            refs,
            fields: Fields::load(snapshot, handle),
        })
        .collect();
    rows.sort_by_key(sort_key);
    rows
}

/// Resolve what an operator typed to a collection in this pile.
///
/// Explicit prefixes are authoritative. For an unprefixed reference, an exact
/// name wins unless it also parses as a different handle, in which case the
/// operator must disambiguate.
fn resolve(rows: &[Enumerated], reference: &str) -> Result<CollectionHandle> {
    let reference = reference.trim();
    if reference.starts_with("blake3:") {
        return parse_collection_handle(reference);
    }
    let (name, explicit_name) = match reference.strip_prefix("name:") {
        Some(name) => (name, true),
        None => (reference, false),
    };

    let matches: Vec<CollectionHandle> = rows
        .iter()
        .filter(|row| matches!(anchor(&row.fields), Anchor::Root(Ok(found)) if found == name))
        .map(|row| row.handle)
        .collect();

    if !explicit_name {
        if let Ok(handle) = parse_collection_handle(reference) {
            match matches.as_slice() {
                [] => return Ok(handle),
                [named] if *named == handle => return Ok(handle),
                _ => {
                    return Err(anyhow!(
                        "{reference:?} is both a collection name and a bare handle; use \
                         `name:{reference}` or `blake3:{reference}`"
                    ));
                }
            }
        }
    }

    match matches.as_slice() {
        [only] => Ok(*only),
        [] => {
            let known: Vec<String> = rows
                .iter()
                .filter_map(|row| match anchor(&row.fields) {
                    Anchor::Root(Ok(name)) => Some(name),
                    _ => None,
                })
                .collect();
            if known.is_empty() {
                Err(anyhow!(
                    "no collection named {name:?} in this pile; it references no named collections \
                     at all. `pile collection list` shows what it does reference"
                ))
            } else {
                Err(anyhow!(
                    "no collection named {name:?} in this pile; it has: {}",
                    known.join(", ")
                ))
            }
        }
        many => Err(anyhow!(
            "{} collections in this pile are named {name:?} under different policies. Pass one \
             of the handles instead:\n{}",
            many.len(),
            many.iter()
                .map(|handle| format!("  {}", handle_hex(*handle)))
                .collect::<Vec<_>>()
                .join("\n")
        )),
    }
}

/// Explicit exclusions and every resident descriptor dependency downstream.
/// Unknown/nonresident descriptors stay conservative: no ancestry is invented.
pub(super) fn resolve_exclusions(
    snapshot: &PileSnapshot,
    references: &[String],
) -> Result<BTreeSet<CollectionHandle>> {
    // Only identities and descriptor edges matter here. Walk the replay
    // index once, without decoding every claim to calculate unused counts.
    let rows = enumerate_references(
        snapshot,
        snapshot
            .named_collections()
            .into_iter()
            .map(|handle| (handle, Refs::default()))
            .collect(),
    );
    let mut excluded = references
        .iter()
        .map(|reference| {
            // Full handles are exact identities, even if a root happened to
            // use the same 64 hexadecimal characters as its descriptive name.
            if !reference.starts_with("name:") {
                if let Ok(handle) = parse_collection_handle(reference) {
                    let fields = Fields::load(snapshot, handle);
                    if rows.iter().any(|row| row.handle == handle)
                        || fields.facts().is_some_and(|facts| {
                            exists!(pattern!(facts, [{
                                metadata::tag: KIND_COLLECTION_DESCRIPTOR
                            }]))
                        })
                    {
                        return Ok(handle);
                    }
                    bail!("collection handle {} is neither referenced by a collection record nor a resident descriptor in this pile", handle_hex(handle));
                }
            }
            resolve(&rows, reference)
        })
        .collect::<Result<BTreeSet<_>>>()?;
    let mut dependencies = Vec::new();
    let mut visited = BTreeSet::new();
    let mut pending: Vec<_> = rows
        .into_iter()
        .map(|row| (row.handle, row.fields))
        .collect();
    while let Some((handle, fields)) = pending.pop() {
        if !visited.insert(handle) {
            continue;
        }
        let Some(facts) = fields.facts() else {
            continue;
        };
        let mut upstream = descriptor::parents(facts)?;
        upstream.extend(descriptor::source(facts)?);
        upstream.extend(descriptor::reads_attached(facts)?);
        // A sparse pile may retain a downstream record and its descriptor
        // chain without any record naming an intermediate collection. Follow
        // only those native references, never the ambient blob inventory.
        for parent in &upstream {
            if !visited.contains(parent) {
                pending.push((*parent, Fields::load(snapshot, *parent)));
            }
        }
        dependencies.push((handle, upstream));
    }
    loop {
        let before = excluded.len();
        for (handle, upstream) in &dependencies {
            if upstream.iter().any(|parent| excluded.contains(parent)) {
                excluded.insert(*handle);
            }
        }
        if before == excluded.len() {
            return Ok(excluded);
        }
    }
}

enum Align {
    Left,
    Right,
}

/// Print a table whose columns are exactly as wide as their widest cell.
fn print_table(headers: &[&str], aligns: &[Align], rows: &[Vec<String>], indent: &str) {
    if rows.is_empty() {
        return;
    }
    let mut widths: Vec<usize> = headers
        .iter()
        .map(|header| header.chars().count())
        .collect();
    for row in rows {
        for (column, cell) in row.iter().enumerate() {
            widths[column] = widths[column].max(cell.chars().count());
        }
    }
    let render = |cells: &[String]| {
        let mut line = String::from(indent);
        for (column, cell) in cells.iter().enumerate() {
            let last = column + 1 == cells.len();
            let pad = widths[column].saturating_sub(cell.chars().count());
            match aligns[column] {
                Align::Left => {
                    line.push_str(cell);
                    if !last {
                        line.push_str(&" ".repeat(pad));
                    }
                }
                Align::Right => {
                    line.push_str(&" ".repeat(pad));
                    line.push_str(cell);
                }
            }
            if !last {
                line.push_str("  ");
            }
        }
        line
    };
    let header_cells: Vec<String> = headers.iter().map(|header| header.to_string()).collect();
    println!("{}", render(&header_cells));
    for row in rows {
        println!("{}", render(row));
    }
}

fn format_timestamp(millis: u64) -> String {
    use chrono::{DateTime, Utc};
    use std::time::{Duration, UNIX_EPOCH};

    let dt = UNIX_EPOCH + Duration::from_millis(millis);
    DateTime::<Utc>::from(dt).to_rfc3339()
}

/// A disposable sum over one frozen native held inventory, not another
/// membership catalogue. Unknown inventory is never reported as zero.
fn held_byte_columns(snapshot: &PileSnapshot, root: CollectionHandle) -> Result<Vec<String>> {
    let (bytes, blobs) = match snapshot.held(root) {
        None => ("unknown".to_owned(), "unknown".to_owned()),
        Some(held) => {
            let count = held.len();
            let mut bytes = 0u64;
            for raw in held.into_iter_ordered() {
                let handle =
                    Inline::<Handle<triblespace_core::blob::encodings::UnknownBlob>>::new(raw);
                let info = snapshot
                    .blob_info(handle)
                    .map_err(|e| anyhow!("held blob length: {e:?}"))?
                    .ok_or_else(|| {
                        anyhow!("held blob absent from frozen index: {}", hex::encode(raw))
                    })?;
                bytes = bytes
                    .checked_add(info.length)
                    .ok_or_else(|| anyhow!("held byte total overflow"))?;
            }
            (bytes.to_string(), count.to_string())
        }
    };
    // Ephemeral deduplication of direct references only. Absent children cannot
    // be discovered by the conservative resident-word traversal, so this is
    // deliberately not a count of all missing transitive content.
    let selectors = BTreeSet::from([CollectionRecordSelector::Foundations(root)]);
    let mut direct = BTreeSet::from([root.raw]);
    for record in snapshot
        .select_records(&selectors)
        .map_err(|e| anyhow!("direct foundation references: {e:?}"))?
    {
        direct.extend(record.blob_references().into_iter().map(|h| h.raw));
    }
    for commit in snapshot
        .keyed_commits(root)
        .map_err(|e| anyhow!("direct keyed foundation references: {e:?}"))?
    {
        direct.extend(commit.blob_references().into_iter().map(|h| h.raw));
    }
    let mut absent = 0usize;
    for raw in direct {
        let handle = Inline::<Handle<triblespace_core::blob::encodings::UnknownBlob>>::new(raw);
        if snapshot
            .blob_info(handle)
            .map_err(|e| anyhow!("direct blob length: {e:?}"))?
            .is_none()
        {
            absent += 1;
        }
    }
    Ok(vec![bytes, blobs, absent.to_string()])
}

fn run_list(
    path: PathBuf,
    named_only: bool,
    metadata: bool,
    long: bool,
    bytes: bool,
    collections: Vec<String>,
) -> Result<()> {
    // Ordinary listing retains its existing open and cost. Byte accounting is
    // opt-in and cannot append even accidentally. Take the same shared file
    // lock as native replay just long enough to capture an append boundary;
    // release it before replay/traversal. An incomplete external write is
    // still refused by open_prefix, never silently truncated.
    let prefix = if bytes {
        let file = std::fs::File::open(&path)?;
        file.lock_shared()?;
        let length = file.metadata()?.len();
        file.unlock()?;
        Some(length)
    } else {
        None
    };
    let mut pile = if let Some(prefix) = prefix {
        Pile::open_prefix(&path, prefix).map_err(|e| anyhow!("read-only pile prefix: {e:?}"))?
    } else {
        open_refreshed(&path)?
    };
    let res = (|| -> Result<()> {
        let mut snapshot = pile
            .snapshot()
            .map_err(|e| anyhow!("pile snapshot: {e:?}"))?;
        // Listing counts raw references, regardless of WRITE admission, over
        // core's named set. Legacy record consumers (including migrations)
        // keep CollectionRead's narrower set; they do not gain support for
        // another grammar merely because we can list it.
        let mut rows = enumerate_named(&snapshot)?;
        if !collections.is_empty() {
            let selected = collections
                .iter()
                .map(|reference| resolve(&rows, reference))
                .collect::<Result<BTreeSet<_>>>()?;
            rows.retain(|row| selected.contains(&row.handle));
            for handle in selected {
                if !rows.iter().any(|row| row.handle == handle) {
                    rows.push(Enumerated {
                        handle,
                        refs: Refs::default(),
                        fields: Fields::load(&snapshot, handle),
                    });
                }
            }
            rows.sort_by_key(sort_key);
        }
        if bytes {
            // One displayed set owns both traversal and summation. Hidden
            // derivations must not cause work for --named --bytes either.
            if named_only {
                rows.retain(|row| matches!(anchor(&row.fields), Anchor::Root(_)));
            }
            pile.track_held(rows.iter().map(|row| row.handle));
            // Same immutable file prefix; these observations only publish the
            // in-memory inventory built by the existing native driver.
            pile.snapshot()
                .map_err(|e| anyhow!("held observation: {e:?}"))?;
            let mut work = pile
                .drive_held()
                .ok_or_else(|| anyhow!("held driver unavailable"))?;
            if !work.run_until_idle() {
                bail!("held inventory owner disappeared");
            }
            drop(work);
            snapshot = pile.snapshot().map_err(|e| anyhow!("held result: {e:?}"))?;
            println!("byte accounting at pile prefix {}: locally held payload bytes; shared blobs count once in each row", prefix.unwrap());
            println!("excludes framing, local MERGE and ATTACH index results; DIRECT_ABSENT counts absent descriptor/foundation references, not all transitive missing content; known inventory is not completeness");
        }
        let byte_columns = if bytes {
            rows.iter()
                .map(|row| Ok((row.handle, held_byte_columns(&snapshot, row.handle)?)))
                .collect::<Result<BTreeMap<_, _>>>()?
        } else {
            BTreeMap::new()
        };
        if rows.is_empty() {
            println!("(no collections referenced by pile {})", path.display());
            return Ok(());
        }
        // A row's trailing columns are the same question for every section, so
        // they are built once here. An attached descriptor has no policy by
        // design (an ATTACH is believed only under the host's own key), so its
        // policy columns are absent, not invalid.
        let tail = |row: &Enumerated, attached: bool| -> Vec<String> {
            let policies = match row.fields.facts() {
                Some(facts) if !attached => descriptor_policy_columns(facts, long),
                _ => ["-".to_owned(), "-".to_owned()],
            };
            let mut cells = vec![
                row.refs.total().to_string(),
                abbrev(&handle_hex(row.handle), long),
                policies[0].clone(),
                policies[1].clone(),
                match row.fields.facts() {
                    Some(facts) => {
                        short_named_id(descriptor::representation(facts), representation_name)
                    }
                    None => "-".to_owned(),
                },
                match row.fields.facts() {
                    Some(facts) => short_optional_id(descriptor::mapping(facts), long),
                    None => "-".to_owned(),
                },
                match row.fields.facts() {
                    Some(facts) => short_optional_named_id(
                        descriptor::mapping_algorithm(facts),
                        mapping_algorithm_name,
                    ),
                    None => "-".to_owned(),
                },
            ];
            if metadata {
                match snapshot.metadata(row.handle) {
                    Ok(Some(meta)) => {
                        cells.push(meta.length.to_string());
                        cells.push(format_timestamp(meta.timestamp));
                    }
                    Ok(None) => {
                        cells.push("-".to_owned());
                        cells.push("absent".to_owned());
                    }
                    Err(e) => {
                        cells.push("-".to_owned());
                        cells.push(format!("metadata error ({e:?})"));
                    }
                }
            }
            if bytes {
                cells.extend(byte_columns[&row.handle].clone());
            }
            cells
        };

        let mut named: Vec<Vec<String>> = Vec::new();
        let mut derived: Vec<Vec<String>> = Vec::new();
        let mut attached: Vec<Vec<String>> = Vec::new();
        let mut anchorless: Vec<(String, Vec<String>)> = Vec::new();
        for row in &rows {
            match anchor(&row.fields) {
                Anchor::Root(name) => {
                    let mut cells = vec![match &name {
                        Ok(name) => name.clone(),
                        Err(e) => format!("<invalid: {e}>"),
                    }];
                    cells.extend(tail(row, false));
                    named.push(cells);
                }
                Anchor::Derived(source) => {
                    let mut cells = vec![abbrev(&handle_hex(source), long)];
                    cells.extend(tail(row, false));
                    derived.push(cells);
                }
                Anchor::Attached(parent) => {
                    let mut cells = vec![abbrev(&handle_hex(parent), long)];
                    cells.extend(tail(row, true));
                    attached.push(cells);
                }
                Anchor::Unreadable(why) => {
                    anchorless.push((why, tail(row, false)));
                }
            }
        }

        // Name only the categories this pile actually has. "0 derived" is
        // noise in a summary whose job is to say what is here.
        let summary: Vec<String> = [
            (named.len(), "named"),
            (derived.len(), "derived"),
            (attached.len(), "attached"),
            (anchorless.len(), "without a readable anchor"),
        ]
        .into_iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, what)| format!("{count} {what}"))
        .collect();
        println!(
            "collections in {}: {} ({})",
            path.display(),
            rows.len(),
            summary.join(", ")
        );

        let mut tail_headers: Vec<&str> = vec![
            "RECORDS",
            "COLLECTION",
            "READ",
            "WRITE",
            "REPRESENTATION",
            "MAPPING",
            "ALGORITHM",
        ];
        let mut tail_aligns = vec![
            Align::Right,
            Align::Left,
            Align::Left,
            Align::Left,
            Align::Left,
            Align::Left,
            Align::Left,
        ];
        if metadata {
            tail_headers.extend(["BYTES", "STORED"]);
            tail_aligns.extend([Align::Right, Align::Left]);
        }
        if bytes {
            tail_headers.extend(["HELD_BYTES", "HELD_BLOBS", "DIRECT_ABSENT"]);
            tail_aligns.extend([Align::Right, Align::Right, Align::Right]);
        }

        if !named.is_empty() {
            println!();
            let mut headers = vec!["NAME"];
            headers.extend(tail_headers.iter().copied());
            let mut aligns = vec![Align::Left];
            aligns.extend(tail_aligns.iter().map(|align| match align {
                Align::Left => Align::Left,
                Align::Right => Align::Right,
            }));
            print_table(&headers, &aligns, &named, "  ");
        }

        if named_only {
            let hidden: Vec<String> = [
                (derived.len(), "derived"),
                (attached.len(), "attached"),
                (anchorless.len(), "unnamed"),
            ]
            .into_iter()
            .filter(|(count, _)| *count > 0)
            .map(|(count, what)| format!("{count} {what}"))
            .collect();
            if !hidden.is_empty() {
                println!();
                println!("  ({} hidden by --named)", hidden.join(", "));
            }
            return Ok(());
        }

        if !derived.is_empty() {
            println!();
            println!("derived from another collection:");
            let mut headers = vec!["SOURCE"];
            headers.extend(tail_headers.iter().copied());
            let mut aligns = vec![Align::Left];
            aligns.extend(tail_aligns.iter().map(|align| match align {
                Align::Left => Align::Left,
                Align::Right => Align::Right,
            }));
            print_table(&headers, &aligns, &derived, "  ");
        }

        if !attached.is_empty() {
            println!();
            println!("attached to another collection:");
            let mut headers = vec!["PARENT"];
            headers.extend(tail_headers.iter().copied());
            let mut aligns = vec![Align::Left];
            aligns.extend(tail_aligns.iter().map(|align| match align {
                Align::Left => Align::Left,
                Align::Right => Align::Right,
            }));
            print_table(&headers, &aligns, &attached, "  ");
        }

        if !anchorless.is_empty() {
            println!();
            println!("without a name:");
            // The note column earns its width only if some row has a note;
            // otherwise every cell would repeat the heading.
            let noted = anchorless.iter().any(|(note, _)| !note.is_empty());
            let mut headers: Vec<&str> = Vec::new();
            let mut aligns: Vec<Align> = Vec::new();
            if noted {
                headers.push("NOTE");
                aligns.push(Align::Left);
            }
            headers.extend(tail_headers.iter().copied());
            aligns.extend(tail_aligns.iter().map(|align| match align {
                Align::Left => Align::Left,
                Align::Right => Align::Right,
            }));
            let rows: Vec<Vec<String>> = anchorless
                .into_iter()
                .map(|(note, cells)| {
                    if noted {
                        std::iter::once(note).chain(cells).collect()
                    } else {
                        cells
                    }
                })
                .collect();
            print_table(&headers, &aligns, &rows, "  ");
        }

        Ok(())
    })();
    let close_res = pile.close().map_err(|e| anyhow!("pile close: {e:?}"));
    res.and(close_res)
}

fn run_grant_read(
    path: PathBuf,
    reference: String,
    recipient: String,
    key: Option<PathBuf>,
) -> Result<()> {
    run_grant(path, reference, recipient, key, GrantAction::Read)
}

fn run_grant_write(
    path: PathBuf,
    reference: String,
    recipient: String,
    key: Option<PathBuf>,
) -> Result<()> {
    run_grant(path, reference, recipient, key, GrantAction::Write)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum GrantAction {
    Read,
    Write,
}

impl GrantAction {
    const fn label(self) -> &'static str {
        match self {
            Self::Read => "READ",
            Self::Write => "WRITE",
        }
    }
}

fn run_grant(
    path: PathBuf,
    reference: String,
    recipient: String,
    key: Option<PathBuf>,
    action: GrantAction,
) -> Result<()> {
    let key_path = triblespace_core::signing_key_file::resolve_path(key.as_deref(), &path);
    // A typed key file selects the keyed form; anything else keeps the legacy
    // path and its behaviour, errors included.
    if let Ok(signer) = triblespace_core::signing_key_file::load_typed(&key_path) {
        return grant::run(path, reference, recipient, &key_path, signer, action);
    }
    let recipient = parse_recipient_key(&recipient)?;
    let root = triblespace_core::signing_key_file::load_existing(&key_path).map_err(|error| {
        anyhow!(
            "load {}-root signing key {}: {error}",
            action.label(),
            key_path.display()
        )
    })?;

    let mut pile = open_refreshed(&path)?;
    let res = (|| -> Result<()> {
        let snapshot = pile
            .snapshot()
            .map_err(|error| anyhow!("pile snapshot: {error:?}"))?;
        let rows = enumerate(&snapshot)?;
        let collection = resolve(&rows, &reference)?;
        drop(snapshot);

        let proof = match action {
            GrantAction::Read => grant_collection_read(&mut pile, collection, &root, recipient),
            GrantAction::Write => grant_collection_write(&mut pile, collection, &root, recipient),
        }
        .map_err(|error| anyhow!("grant collection {}: {error}", action.label()))?;
        println!("collection: blake3:{}", handle_hex(collection));
        println!(
            "root:       {}",
            hex::encode_upper(root.verifying_key().to_bytes())
        );
        println!("recipient:  {}", hex::encode(recipient.to_bytes()));
        println!("proof:      blake3:{}", hex::encode(proof.id().raw));
        Ok(())
    })();
    let close_res = pile
        .close()
        .map_err(|error| anyhow!("pile close: {error:?}"));
    res.and(close_res)
}

/// Prove a collection holds everything its same-named generations do.
///
/// Two shapes, and the difference matters. With a collection named, this is the
/// exact question: source by source, by content, against the generation the
/// caller resolved — which is the one their build actually uses. Without one it
/// is the pile-wide sweep, which groups by name and compares against whichever
/// member holds the most records. That heuristic is honest about being one, and
/// it is blind in the state a migration passes through: mid-drain the retired
/// generation is still the largest, its content is a superset, and the sweep
/// reports nothing outstanding while half the records are unreachable.
fn run_adopted(
    path: PathBuf,
    reference: Option<String>,
    from: Vec<String>,
    plan: Option<PathBuf>,
    list: bool,
) -> Result<()> {
    let mut pile = open_refreshed(&path)?;
    let res = (|| -> Result<()> {
        if let Some(plan) = plan {
            return adopt::run_adopted_plan(&mut pile, &plan, list);
        }
        if let Some(reference) = reference {
            return adopt::run_adopted_exact(&mut pile, &reference, &from, list);
        }
        if !from.is_empty() {
            bail!("--from needs a collection to compare against; name the target as well");
        }
        let snapshot = pile
            .snapshot()
            .map_err(|e| anyhow!("pile snapshot: {e:?}"))?;

        let reports = triblespace_core::collection::generation::all_named_generations(&snapshot)
            .map_err(|e| anyhow!("compare same-named generations: {e:?}"))?;

        // What the sweep cannot see, said out loud. It groups by name, so a
        // collection whose descriptor carries no name this build can read is
        // not in any group and is never mentioned — and that is exactly where
        // the largest arrears have been found.
        let rows = enumerate(&snapshot)?;
        let unnamed = adopt::unnamed_with_commits(&rows);

        if reports.is_empty() {
            println!("no name in this pile is claimed by more than one collection");
        }

        let mut stranded = 0usize;
        for report in &reports {
            println!("{report}\n");
            stranded += report.stranded_records();
        }
        if unnamed > 0 {
            println!(
                "{unnamed} collection(s) in this pile hold commits under no name this build can \
                 read. They are in no name group, so nothing above accounts for them; ask about \
                 one directly with `trible pile collection adopted <pile> blake3:<handle>`."
            );
        }
        if stranded > 0 {
            bail!(
                "{stranded} record(s) across {} name(s) are held only by a retired generation and \
                 cannot be reached under their name; carry them forward with `trible pile \
                 collection adopt --into <current> --siblings`, then re-run this check",
                reports.iter().filter(|r| r.strands_records()).count(),
            );
        }
        Ok(())
    })();
    let close_res = pile
        .close()
        .map_err(|error| anyhow!("pile close: {error:?}"));
    res.and(close_res)
}

fn run_show(path: PathBuf, reference: String) -> Result<()> {
    let mut pile = open_refreshed(&path)?;
    let res = (|| -> Result<()> {
        let snapshot = pile
            .snapshot()
            .map_err(|e| anyhow!("pile snapshot: {e:?}"))?;
        let rows = enumerate_named(&snapshot)?;
        let handle = resolve(&rows, &reference)?;
        let blob: Blob<SimpleArchive> = snapshot
            .get(handle)
            .map_err(|e| anyhow!("read descriptor blob {}: {e:?}", handle_hex(handle)))?;

        println!("collection: blake3:{}", handle_hex(handle));
        if let Ok(Some(meta)) = snapshot.metadata(handle) {
            println!(
                "descriptor blob: {} bytes, stored {}",
                meta.length,
                format_timestamp(meta.timestamp)
            );
        } else {
            println!("descriptor blob: {} bytes", blob.bytes.len());
        }

        let descriptor = <TribleSet as TryFromBlob<SimpleArchive>>::try_from_blob(blob.clone())
            .map_err(|e| anyhow!("decode collection descriptor: {e:?}"))?;
        println!("entity id:      {:X}", descriptor::entity(&descriptor)?);
        let fields = Fields::load(&snapshot, handle);
        match anchor(&fields) {
            Anchor::Root(Ok(name)) => println!("name:           {name}"),
            Anchor::Root(Err(e)) => println!("name:           <invalid: {e}>"),
            Anchor::Derived(source) => {
                println!("source:         {}", handle_hex(source));
            }
            Anchor::Attached(parent) => {
                println!("parent:         {}", handle_hex(parent));
            }
            Anchor::Unreadable(why) => println!("anchor:         <{why}>"),
        }
        let [read_policy, write_policy] = descriptor_policy_columns(&descriptor, true);
        println!("read policy:    {read_policy}");
        println!("write policy:   {write_policy}");
        println!(
            "representation: {}",
            named_id(
                descriptor::representation(&descriptor)?,
                representation_name(descriptor::representation(&descriptor)?)
            )
        );
        match descriptor::mapping(&descriptor)? {
            Some(mapping) => println!("mapping:        {mapping:X}"),
            None => println!("mapping:        <none>"),
        }
        match descriptor::mapping_algorithm(&descriptor)? {
            Some(algorithm) => println!(
                "mapping algo:   {}",
                named_id(algorithm, mapping_algorithm_name(algorithm))
            ),
            None => println!("mapping algo:   <none>"),
        }

        let facts: TribleSet = snapshot
            .get::<TribleSet, SimpleArchive>(handle)
            .map_err(|e| anyhow!("unarchive descriptor: {e:?}"))?;
        println!("tribles:        {}", facts.len());
        for trible in facts.iter() {
            println!(
                "  {:X} {:X} {}",
                trible.e(),
                trible.a(),
                hex::encode_upper(&trible.as_raw()[32..64])
            );
        }

        let counts = rows
            .iter()
            .find(|row| row.handle == handle)
            .map(|row| row.refs)
            .unwrap_or_default();
        println!(
            "records:        {} (commits={} merges={} derives-from={} derives-into={} attaches={} \
             keyed-commits={} keyed-merges={} keyed-derives={} keyed-attaches={})",
            counts.total(),
            counts.commits,
            counts.merges,
            counts.derives_from,
            counts.derives_into,
            counts.attaches,
            counts.keyed_commits,
            counts.keyed_merges,
            counts.keyed_derives_into,
            counts.keyed_attaches,
        );
        Ok(())
    })();
    let close_res = pile.close().map_err(|e| anyhow!("pile close: {e:?}"));
    res.and(close_res)
}

/// Does this record name that collection?
///
/// A commit and a merge name the collection they are of; a derive names the
/// collection it produces. This is the same question `referenced_collections`
/// tallies, asked one record at a time.
fn names_collection(record: &CollectionRecord, collection: CollectionHandle) -> bool {
    record.collection() == collection
}

fn run_log(path: PathBuf, reference: String, limit: usize, long: bool) -> Result<()> {
    let mut pile = open_refreshed(&path)?;
    let res = (|| -> Result<()> {
        let snapshot = pile
            .snapshot()
            .map_err(|e| anyhow!("pile snapshot: {e:?}"))?;
        // A collection may be named by no legacy record at all (only keyed
        // commits or keyed attaches). Core's named set covers every grammar;
        // each collection gets a row so it resolves like any other.
        let mut refs = referenced_collections(&snapshot)?;
        for collection in snapshot.named_collections() {
            refs.entry(collection).or_default();
        }
        let rows = enumerate_references(&snapshot, refs);
        let handle = resolve(&rows, &reference)?;
        let keyed_commits = snapshot
            .keyed_commits(handle)
            .map_err(|e| anyhow!("decode keyed commits: {e:?}"))?;
        let keyed_derives = snapshot
            .keyed_derives(handle)
            .map_err(|e| anyhow!("decode keyed derives: {e:?}"))?;
        let keyed_attaches = snapshot
            .keyed_attaches(handle)
            .map_err(|e| anyhow!("decode keyed attaches: {e:?}"))?;
        let keyed_merges = snapshot
            .keyed_merges(handle)
            .map_err(|e| anyhow!("decode keyed merges: {e:?}"))?;
        let row = rows
            .iter()
            .find(|row| row.handle == handle)
            .ok_or_else(|| {
                anyhow!(
                    "no record in this pile names collection {}",
                    handle_hex(handle)
                )
            })?;

        print!("collection: blake3:{}", handle_hex(handle));
        match anchor(&row.fields) {
            Anchor::Root(Ok(name)) => print!("  ({name})"),
            Anchor::Derived(source) => print!("  (derived from {})", handle_hex(source)),
            Anchor::Attached(parent) => print!("  (attached to {})", handle_hex(parent)),
            _ => {}
        }
        println!();
        println!(
            "records: {} (commits={} merges={} derives-from={} derives-into={} attaches={} \
             keyed-commits={} keyed-derives={} keyed-attaches={} keyed-merges={})",
            row.refs.total()
                + keyed_commits.len()
                + keyed_derives.len()
                + keyed_attaches.len()
                + keyed_merges.len(),
            row.refs.commits,
            row.refs.merges,
            row.refs.derives_from,
            row.refs.derives_into,
            row.refs.attaches,
            keyed_commits.len(),
            keyed_derives.len(),
            keyed_attaches.len(),
            keyed_merges.len(),
        );
        println!();

        let short = |bytes: [u8; 32]| abbrev(&hex::encode(bytes), long);
        let mut printed = 0usize;
        let mut skipped = 0usize;
        let records = snapshot
            .records()
            .map_err(|e| anyhow!("enumerate collection records: {e:?}"))?;
        for record in records {
            let record = record.map_err(|e| anyhow!("decode collection record: {e:?}"))?;
            if !names_collection(&record, handle) {
                continue;
            }
            if limit != 0 && printed == limit {
                skipped += 1;
                continue;
            }
            printed += 1;
            let fingerprint = record.fingerprint();
            let signature = match record.verify_strict() {
                Ok(()) => "ok".to_owned(),
                Err(error) => format!("INVALID ({error})"),
            };
            let signer = abbrev(&hex::encode_upper(record.public_key().raw), long);
            match record {
                CollectionRecord::Commit(commit) => {
                    println!(
                        "commit  {:X}  data={}  meta={}  signer={signer}  signature={signature}",
                        fingerprint,
                        short(commit.data().raw),
                        short(commit.metadata().raw),
                    );
                }
                CollectionRecord::Merge(merge) => {
                    let inputs: Vec<String> = merge
                        .inputs()
                        .iter()
                        .map(|input| short(input.raw))
                        .collect();
                    println!(
                        "merge   {:X}  inputs=[{}]  result={}  signer={signer}  signature={signature}",
                        fingerprint,
                        inputs.join(","),
                        short(merge.result().raw),
                    );
                }
                CollectionRecord::Derive(derive) => {
                    println!(
                        "derive  {:X}  locator={}  output={}  signer={signer}  signature={signature}",
                        fingerprint,
                        short(derive.input().raw()),
                        short(derive.output().raw),
                    );
                }
                CollectionRecord::Attach(map) => {
                    println!(
                        "attach  {:X}  node={}  attachment={}  signer={signer}  signature={signature}",
                        fingerprint,
                        short(map.node().raw),
                        short(map.attachment().raw),
                    );
                }
            }
        }
        // Keyed records, in fingerprint order. Each is verified by core
        // against its resident key and signature blobs; a failure is printed
        // as a failure. Keyed carried content has its sources and original
        // authors resolved (not recorded) through the migration module's one
        // definition of carried.
        // Only the keyed commits the limit lets through are resolved.
        let shown = if limit == 0 {
            keyed_commits.len()
        } else {
            limit.saturating_sub(printed).min(keyed_commits.len())
        };
        let pairs: BTreeSet<CommitPair> = keyed_commits[..shown]
            .iter()
            .map(|commit| (commit.data(), commit.metadata()))
            .collect();
        let sources = migration::resolve_sources(&snapshot, handle, &pairs)
            .map_err(|e| anyhow!("resolve carried sources: {e:?}"))?;
        let scheme = |key: Inline<Handle<SigningPublicKey>>| -> &'static str {
            match snapshot.get::<Blob<SigningPublicKey>, SigningPublicKey>(key) {
                Err(_) => "unavailable",
                Ok(blob) => match PublicKey::try_from_blob(blob) {
                    Err(_) => "malformed",
                    Ok(key) => Id::new(key.scheme())
                        .map(super::signing::scheme_name)
                        .unwrap_or("unknown"),
                },
            }
        };
        let keyed_signature = |result: Result<(), KeyedCommitVerificationError>| match result {
            Ok(()) => "ok".to_owned(),
            Err(error) => format!("INVALID ({error})"),
        };
        for commit in &keyed_commits {
            if limit != 0 && printed == limit {
                skipped += 1;
                continue;
            }
            printed += 1;
            let mut provenance = String::new();
            if let Some(resolved) = sources.get(&(commit.data(), commit.metadata())) {
                let ids: Vec<String> = resolved
                    .iter()
                    .map(|source| abbrev(&format!("{:X}", source.commit), long))
                    .collect();
                let authors: Vec<String> = resolved
                    .iter()
                    .map(|source| abbrev(&hex::encode_upper(source.author), long))
                    .collect();
                provenance = format!(
                    "  sources={}  authors={}",
                    ids.join(","),
                    authors.join(",")
                );
            }
            println!(
                "keyed-commit  {:X}  data={}  meta={}  signer={}  scheme={}  signature={}{provenance}",
                commit.fingerprint(),
                short(commit.data().raw),
                short(commit.metadata().raw),
                abbrev(&hex::encode_upper(commit.public_key().raw), long),
                scheme(commit.public_key()),
                keyed_signature(commit.verify(&snapshot)),
            );
        }
        for merge in &keyed_merges {
            if limit != 0 && printed == limit {
                skipped += 1;
                continue;
            }
            printed += 1;
            let inputs: Vec<String> = merge
                .inputs()
                .iter()
                .map(|input| short(input.raw))
                .collect();
            println!(
                "keyed-merge   {:X}  inputs=[{}]  result={}  signer={}  scheme={}  signature={}",
                merge.fingerprint(),
                inputs.join(","),
                short(merge.result().raw),
                abbrev(&hex::encode_upper(merge.public_key().raw), long),
                scheme(merge.public_key()),
                keyed_signature(merge.verify(&snapshot)),
            );
        }
        for derive in &keyed_derives {
            if limit != 0 && printed == limit {
                skipped += 1;
                continue;
            }
            printed += 1;
            println!(
                "keyed-derive  {:X}  locator={}  output={}  signer={}  scheme={}  signature={}",
                derive.fingerprint(),
                short(derive.input().raw()),
                short(derive.output().raw),
                abbrev(&hex::encode_upper(derive.public_key().raw), long),
                scheme(derive.public_key()),
                keyed_signature(derive.verify(&snapshot)),
            );
        }
        for attach in &keyed_attaches {
            if limit != 0 && printed == limit {
                skipped += 1;
                continue;
            }
            printed += 1;
            println!(
                "keyed-attach  {:X}  node={}  attachment={}  signer={}  scheme={}  signature={}",
                attach.fingerprint(),
                short(attach.node().raw),
                short(attach.attachment().raw),
                abbrev(&hex::encode_upper(attach.public_key().raw), long),
                scheme(attach.public_key()),
                keyed_signature(attach.verify(&snapshot)),
            );
        }
        if skipped > 0 {
            println!();
            println!("… {skipped} more (pass --limit 0 for all of them)");
        }
        Ok(())
    })();
    let close_res = pile.close().map_err(|e| anyhow!("pile close: {e:?}"));
    res.and(close_res)
}

/// Every collection a set of records names, without the descriptor lookups.
/// Exposed for tests that want the enumeration independent of blob presence.
#[cfg(test)]
fn referenced_ids(records: &[CollectionRecord]) -> std::collections::BTreeSet<CollectionHandle> {
    let mut out = std::collections::BTreeSet::new();
    for record in records {
        out.insert(record.collection());
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn maintenance_cli_rejects_independent_telemetry_identities() {
        let handle = "33".repeat(32);
        for command in ["maintain", "maintain-all"] {
            let args = [
                "collection",
                command,
                "test.pile",
                "target",
                "--telemetry-collection",
                handle.as_str(),
                "--telemetry-worker",
                "test-maintainer",
            ];
            assert!(Command::try_parse_from(args).is_ok());
            for option in ["--telemetry-key", "--telemetry-node"] {
                let error = Command::try_parse_from(
                    args.into_iter().chain([option, "independent-identity"]),
                )
                .err()
                .expect("independent telemetry identity must be rejected");
                assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
            }
        }
    }
    use ed25519_dalek::SigningKey;
    use std::collections::BTreeSet;
    use triblespace_core::blob::IntoBlob;
    use triblespace_core::collection::succinctarchive_union::SIMPLE_TO_SUCCINCT_MAPPING_V1;
    use triblespace_core::collection::{CollectionPolicy, CollectionStoreExt};
    use triblespace_core::repo::memoryrepo::MemoryRepo;

    fn eight_input_merge(
        collection: CollectionHandle,
    ) -> triblespace_core::collection::CollectionMerge {
        let members: Vec<Blob<SimpleArchive>> = ["a", "b", "c", "d", "e", "f", "g", "h"]
            .into_iter()
            .map(|name| {
                triblespace_core::prelude::entity! { metadata::name: name }
                    .facts()
                    .clone()
                    .to_blob()
            })
            .collect();
        let joined = triblespace_core::collection::simplearchive_union::join_all(&members).unwrap();
        triblespace_core::collection::CollectionMerge::sign(
            &SigningKey::from_bytes(&[1; 32]),
            collection,
            members
                .iter()
                .map(|blob| Handle::<SimpleArchive>::to_hash(blob.get_handle())),
            Handle::<SimpleArchive>::to_hash(joined.get_handle()),
        )
        .unwrap()
    }

    fn direct_policy(root: ed25519_dalek::VerifyingKey) -> CollectionPolicy {
        CollectionPolicy::new(AdmissionPolicy::direct(root), AdmissionPolicy::direct(root))
    }

    /// A descriptor built in-process must round-trip through exactly the path
    /// `show` uses: store the blob, address it by its own handle, read it back
    /// as a `Blob<SimpleArchive>`, and decode. This pins the identity rule the
    /// whole subcommand rests on — the collection id is the hash of the
    /// descriptor blob, never the entity id inside it.
    #[test]
    fn show_decodes_a_descriptor_addressed_by_its_blob_handle() {
        let authority = SigningKey::from_bytes(&[8; 32]).verifying_key();
        let representation = <SimpleArchive as MetaDescribe>::id();
        let policy = direct_policy(authority);
        let mut store = MemoryRepo::default();
        let collection = store
            .collection("inspected", policy.clone())
            .expect("register collection");
        let handle = collection.handle();
        let snapshot = store.snapshot().expect("snapshot");
        let blob: Blob<SimpleArchive> = snapshot.get(handle).expect("read descriptor blob");
        let decoded = <TribleSet as TryFromBlob<SimpleArchive>>::try_from_blob(blob.clone())
            .expect("decode descriptor");
        let entity_id = descriptor::entity(&decoded).expect("descriptor entity");
        assert_ne!(
            handle.raw[..16],
            <[u8; 16]>::from(entity_id)[..],
            "identity is the blob hash, not the intrinsic entity id"
        );

        let expected_name: Inline<triblespace_core::inline::encodings::hash::Handle<UTF8String>> =
            "inspected".to_owned().to_blob().get_handle();
        assert_eq!(descriptor::name(&decoded).unwrap().unwrap(), expected_name);
        assert_eq!(descriptor::policy(&decoded).unwrap(), policy);
        assert_eq!(
            descriptor::representation(&decoded).unwrap(),
            representation
        );
        assert_eq!(descriptor::mapping(&decoded).unwrap(), None);
        assert_eq!(descriptor::mapping_algorithm(&decoded).unwrap(), None);
        assert_eq!(descriptor::entity(&decoded).unwrap(), entity_id);

        // The trible dump `show` prints comes from the same bytes.
        let facts: TribleSet = snapshot
            .get::<TribleSet, SimpleArchive>(handle)
            .expect("unarchive descriptor");
        assert_eq!(blob.bytes.len(), facts.len() * 64);
        let entities: BTreeSet<Id> = facts.iter().map(|t| *t.e()).collect();
        assert!(
            entities.contains(&entity_id),
            "descriptor entity remains directly queryable among embedded policy descriptions"
        );
        assert!(entities.len() > 1, "policy entities are self-contained");

        assert!(matches!(
            anchor(&Fields::load(&snapshot, handle)),
            Anchor::Root(Ok(name)) if name == "inspected"
        ));
    }

    /// `show` must accept the handle in both shapes; `blob inspect` rejects
    /// the bare form with `BadProtocol`.
    #[test]
    fn handles_parse_with_and_without_the_blake3_prefix() {
        let hex = "1c1362fbde47aacdfe3ec872a61b5ff270ef57c30f97ef36511adb1e3536edd2";
        let prefixed = parse_collection_handle(&format!("blake3:{hex}")).expect("prefixed");
        let bare = parse_collection_handle(hex).expect("bare");
        let padded = parse_collection_handle(&format!("  {hex}\n")).expect("padded");
        assert_eq!(prefixed, bare);
        assert_eq!(prefixed, padded);
        assert_eq!(handle_hex(prefixed), hex);

        assert!(parse_collection_handle("sha256:00").is_err());
        assert!(parse_collection_handle("not-hex").is_err());
    }

    #[test]
    fn recipient_key_accepts_iroh_and_signing_key_init_spellings() {
        let expected = SigningKey::from_bytes(&[9; 32]).verifying_key();
        let endpoint = iroh_base::PublicKey::from_bytes(&expected.to_bytes()).unwrap();

        assert_eq!(
            parse_recipient_key(&endpoint.to_string()).unwrap(),
            expected
        );
        assert_eq!(
            parse_recipient_key(&hex::encode_upper(expected.to_bytes())).unwrap(),
            expected
        );
        assert!(parse_recipient_key("not-an-endpoint").is_err());
    }

    /// Enumeration must see collections named by merges and by *both* sides
    /// of a derive, not just commit targets.
    #[test]
    fn enumeration_covers_merges_and_derive_targets() {
        use triblespace_core::collection::records::CollectionDerive;

        fn collection(byte: u8) -> CollectionHandle {
            Inline::new([byte; 32])
        }
        fn data(byte: u8) -> Inline<Hash<Blake3>> {
            Inline::new([byte; 32])
        }

        let records = vec![
            CollectionRecord::Merge(eight_input_merge(collection(1))),
            CollectionRecord::Derive(CollectionDerive::sign(
                &SigningKey::from_bytes(&[1; 32]),
                collection(3),
                triblespace_core::collection::SourceLocator::of(data(20).raw),
                data(21),
            )),
        ];

        assert_eq!(
            referenced_ids(&records),
            // A derive names only its target now: the source is what the
            // target's descriptor says, so enumeration no longer learns a
            // collection from the derive that points into it.
            BTreeSet::from([collection(1), collection(3)])
        );
    }

    #[test]
    fn known_mapping_algorithm_and_representation_ids_resolve_to_names() {
        assert_eq!(
            mapping_algorithm_name(SIMPLE_TO_SUCCINCT_MAPPING_V1),
            Some("SIMPLE_TO_SUCCINCT_MAPPING_V1")
        );
        assert_eq!(
            representation_name(<SimpleArchive as MetaDescribe>::id()),
            Some("SimpleArchive")
        );
        let unknown = Id::new([0xFF; 16]).unwrap();
        assert_eq!(mapping_algorithm_name(unknown), None);
        assert!(named_id(
            SIMPLE_TO_SUCCINCT_MAPPING_V1,
            mapping_algorithm_name(SIMPLE_TO_SUCCINCT_MAPPING_V1)
        )
        .contains("9C8CFEB097B0A336E09D506E8DD361C2"));
    }

    /// Build one descriptor's decoded fields the way `list` sees them.
    fn root(name: &str, authority_seed: u8) -> Fields {
        let authority = SigningKey::from_bytes(&[authority_seed; 32]).verifying_key();
        let mut store = MemoryRepo::default();
        let collection = store
            .collection(name, direct_policy(authority))
            .expect("register fixture collection");
        let snapshot = store.snapshot().expect("snapshot fixture store");
        Fields::load(&snapshot, collection.handle())
    }

    fn anchorless(facts: TribleSet) -> Fields {
        Fields::Decoded {
            facts,
            name: Ok(None),
        }
    }

    fn row(handle_byte: u8, fields: Fields) -> Enumerated {
        Enumerated {
            handle: Inline::new([handle_byte; 32]),
            refs: Refs::default(),
            fields,
        }
    }

    /// The listing leads with names, so the order has to be the name order —
    /// not the handle order the tally happens to accumulate in. Anything
    /// without a name sorts after everything with one.
    #[test]
    fn named_roots_sort_by_name_ahead_of_everything_unnamed() {
        let mut rows = vec![
            row(9, Fields::Missing),
            row(3, root("wiki", 7)),
            row(4, anchorless(TribleSet::new())),
            row(1, root("compass", 7)),
        ];
        rows.sort_by_key(sort_key);
        let order: Vec<u8> = rows.iter().map(|row| row.handle.raw[0]).collect();
        assert_eq!(order, vec![1, 3, 4, 9], "compass, wiki, malformed, missing");
    }

    /// UTF-8 names can look exactly like handles. Explicit prefixes resolve
    /// that real ambiguity without restricting what a collection may be named.
    #[test]
    fn explicit_prefixes_disambiguate_a_hex_shaped_name() {
        let hex = "1c1362fbde47aacdfe3ec872a61b5ff270ef57c30f97ef36511adb1e3536edd2";
        let rows = vec![row(3, root(hex, 7)), row(4, root("wiki", 7))];
        assert!(resolve(&rows, hex).is_err(), "bare spelling is ambiguous");
        assert_eq!(
            resolve(&rows, &format!("blake3:{hex}")).expect("explicit handle"),
            parse_collection_handle(hex).expect("parses as a handle")
        );
        assert_eq!(
            resolve(&rows, &format!("name:{hex}")).expect("explicit name"),
            rows[0].handle
        );
        assert_eq!(resolve(&rows, "wiki").unwrap(), rows[1].handle);
    }

    /// Policy participates in descriptor identity, so two collections may
    /// both have a `wiki`. Lookup must not paper that over with a first match.
    #[test]
    fn a_name_shared_by_two_policies_refuses_to_resolve() {
        let rows = vec![row(3, root("wiki", 7)), row(5, root("wiki", 9))];
        let err = resolve(&rows, "wiki").expect_err("ambiguous");
        let text = err.to_string();
        assert!(text.contains("2 collections"), "{text}");
        assert!(text.contains(&handle_hex(rows[0].handle)), "{text}");
        assert!(text.contains(&handle_hex(rows[1].handle)), "{text}");
    }

    /// An unknown name must name what the pile does have, because the whole
    /// reason to type a name is not knowing the handle.
    #[test]
    fn an_unknown_name_reports_the_names_that_exist() {
        let rows = vec![row(3, root("wiki", 7)), row(1, root("compass", 7))];
        let text = resolve(&rows, "memory").expect_err("absent").to_string();
        assert!(text.contains("wiki"), "{text}");
        assert!(text.contains("compass"), "{text}");
    }

    /// Current descriptors require exactly one root name or derived source.
    /// Historical shapes remain visible as malformed, not silently promoted
    /// through a compatibility interpretation.
    #[test]
    fn a_descriptor_without_a_current_anchor_is_reported_as_malformed() {
        use triblespace_core::metadata;
        use triblespace_core::prelude::entity;

        let bare = entity! {
            metadata::tag: triblespace_core::collection::records::KIND_COLLECTION_DESCRIPTOR,
        }
        .into_facts();
        assert!(matches!(
            anchor(&anchorless(bare)),
            Anchor::Unreadable(message) if message.contains("neither collection_name nor collection_source")
        ));
    }

    /// A derive names only its target, and `log` filters records by the same
    /// question the tally counts, so the two can never disagree about which
    /// records belong to a collection.
    #[test]
    fn log_filters_records_by_the_same_question_the_tally_counts() {
        use triblespace_core::collection::records::CollectionDerive;

        fn collection(byte: u8) -> CollectionHandle {
            Inline::new([byte; 32])
        }
        fn data(byte: u8) -> Inline<Hash<Blake3>> {
            Inline::new([byte; 32])
        }

        let records = vec![
            CollectionRecord::Merge(eight_input_merge(collection(1))),
            CollectionRecord::Derive(CollectionDerive::sign(
                &SigningKey::from_bytes(&[1; 32]),
                collection(3),
                triblespace_core::collection::SourceLocator::of(data(20).raw),
                data(21),
            )),
        ];

        for handle in referenced_ids(&records) {
            let named: Vec<&CollectionRecord> = records
                .iter()
                .filter(|record| names_collection(record, handle))
                .collect();
            assert_eq!(
                named.len(),
                1,
                "each fixture record names exactly one collection"
            );
        }
        assert!(!names_collection(&records[0], collection(3)));
        assert!(!names_collection(&records[1], collection(1)));
    }
}

fn print_maintenance_event(event: crate::maintenance::Event) {
    use crate::maintenance::Event;
    match event {
        Event::HopFinished {
            collection,
            elapsed,
            census: Some((before, after)),
            error: None,
            ..
        } => {
            println!(
                "maintained blake3:{} in {:.1} s: commits {} -> {}, merges {} -> {}, derives {} -> {}, attaches {} -> {}",
                handle_hex(collection), elapsed.as_secs_f64(),
                before.commits, after.commits, before.merges, after.merges,
                before.derives, after.derives, before.attaches, after.attaches,
            );
        }
        Event::HopFinished {
            collection,
            elapsed,
            census: None,
            publications,
            error: None,
        } => {
            println!(
                "maintained blake3:{} in {:.1} s: published merges={}, derives={}, attaches={}",
                handle_hex(collection),
                elapsed.as_secs_f64(),
                publications.merges,
                publications.derives,
                publications.attaches,
            );
        }
        Event::HopFinished {
            collection,
            error: Some(error),
            ..
        } => {
            eprintln!("maintenance blake3:{}: {error}", handle_hex(collection));
        }
        Event::Failure { reference, error } => {
            eprintln!("maintenance target {reference:?}: {error}");
        }
        Event::PassFinished {
            sequence,
            elapsed,
            pass,
        } => {
            println!(
                "maintenance pass {sequence} done in {:.1} s: targets {}, maintained {}, published {}, failed {}",
                elapsed.as_secs_f64(), pass.targets, pass.maintained, pass.published, pass.failures,
            );
        }
        _ => {}
    }
}

enum MaintainKey {
    Legacy(SigningKey),
    Keyed(triblespace_core::signing::Signer),
}

impl MaintainKey {
    fn load(path: &std::path::Path) -> Result<Self> {
        match triblespace_core::signing_key_file::load_typed(path) {
            Ok(signer) if signer.scheme() == triblespace_core::signing::SCHEME_ML_DSA_44 => {
                Ok(Self::Keyed(signer))
            }
            Ok(signer) => Err(anyhow!(
                "{} is a typed key of scheme {}. Keyed maintenance signs with ML-DSA-44 only",
                path.display(),
                hex::encode_upper(signer.scheme().raw())
            )),
            Err(triblespace_core::signing_key_file::Error::LegacyUntyped { .. }) => {
                triblespace_core::signing_key_file::load_existing(path)
                    .map(Self::Legacy)
                    .map_err(|error| anyhow!("load signing key {}: {error}", path.display()))
            }
            Err(error) => Err(anyhow!("load signing key {}: {error}", path.display())),
        }
    }
}

async fn maintenance_loop(
    pile: &mut Pile,
    signer: &MaintainKey,
    driver: &mut crate::maintenance::Driver<PileSnapshot>,
    watch: bool,
    interval: Duration,
) -> Result<()> {
    loop {
        let tick = match signer {
            MaintainKey::Legacy(key) => {
                driver.tick(pile, key, &mut print_maintenance_event).await?
            }
            MaintainKey::Keyed(key) => {
                driver
                    .tick_keyed(pile, key, &mut print_maintenance_event)
                    .await?
            }
        };
        if let Some(pass) = tick {
            if !watch {
                return if pass.failures == 0 {
                    Ok(())
                } else {
                    Err(anyhow!("{} maintenance selection(s) failed", pass.failures))
                };
            }
            if pass.failures != 0 {
                eprintln!(
                    "{} maintenance selection(s) failed; waiting for relevant changes",
                    pass.failures
                );
            }
        }
        tokio::time::sleep(interval).await;
    }
}

fn run_maintain(
    path: PathBuf,
    references: Vec<String>,
    key: Option<PathBuf>,
    dependencies: bool,
    watch: bool,
    interval_ms: u64,
    succinct_backend: SuccinctBackend,
    telemetry_options: maintenance_telemetry::Options,
) -> Result<()> {
    let telemetry_config = telemetry_options.config()?;
    // Reject an unavailable implementation before opening/mutating the pile.
    succinct_backend.check_available()?;
    let key_path = triblespace_core::signing_key_file::resolve_path(key.as_deref(), &path);
    let signer = MaintainKey::load(&key_path)?;
    if matches!(signer, MaintainKey::Keyed(_)) && telemetry_config.is_some() {
        return Err(anyhow!(
            "--telemetry-collection is not supported with a typed ML-DSA-44 key; omit it for keyed CLI maintenance"
        ));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let stop = {
        let _entered = runtime.enter();
        crate::cli::util::shutdown_signal()?
    };
    // The fold believes the MERGEs and ATTACHes of the key this pass signs with,
    // and no other key's.
    let mut pile = match &signer {
        MaintainKey::Legacy(key) => open_refreshed_as(&path, key.verifying_key())?,
        MaintainKey::Keyed(key) => {
            super::open_refreshed_as_keyed(&path, key.public_key().get_handle())?
        }
    };
    let mut telemetry = match (telemetry_config, &signer) {
        (Some(config), MaintainKey::Legacy(key)) => {
            match maintenance_telemetry::Telemetry::open(&mut pile, config, key) {
                Ok(telemetry) => Some(telemetry),
                Err(error) => {
                    let close = pile.close();
                    if close.is_err() {
                        eprintln!("maintenance telemetry setup: cannot close pile");
                    }
                    return Err(error.into());
                }
            }
        }
        _ => None,
    };
    let mut driver =
        crate::maintenance::Driver::from_references(references, dependencies, succinct_backend)?;
    if !watch {
        // One-shot CLI maintenance runs the full attachment backlog rather than
        // stopping after the cooperative daemon's 8 MiB per-tick slice.
        driver = driver.with_attachment_limit(triblespace_core::budget::Budget::Full);
    }
    if let Some(telemetry) = telemetry.take() {
        driver = driver.with_telemetry(telemetry);
    }
    let res = runtime.block_on(async {
        tokio::select! {
            biased;
            stopped = stop => {
                stopped?;
                eprintln!("maintenance stopped; closing pile");
                Ok(())
            }
            result = maintenance_loop(
                &mut pile,
                &signer,
                &mut driver,
                watch,
                Duration::from_millis(interval_ms),
            ) => result,
        }
    });
    driver.finish(&mut pile);
    drop(driver);
    let close_res = pile
        .close()
        .map_err(|error| anyhow!("pile close: {error:?}"));
    res.and(close_res)
}

fn run_rederive(
    path: PathBuf,
    collection: String,
    members: Vec<String>,
    key: Option<PathBuf>,
) -> Result<()> {
    let key_path = triblespace_core::signing_key_file::resolve_path(key.as_deref(), &path);
    let signer = triblespace_core::signing_key_file::load_existing(&key_path)
        .map_err(|error| anyhow!("load signing key {}: {error}", key_path.display()))?;
    let members = members
        .iter()
        .map(|member| parse_collection_handle(member))
        .collect::<Result<Vec<_>>>()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| anyhow!("start the runtime: {error}"))?;
    let mut pile = open_refreshed_as(&path, signer.verifying_key())?;
    let res = (|| -> Result<(CollectionHandle, usize)> {
        let snapshot = pile
            .snapshot()
            .map_err(|error| anyhow!("pile snapshot: {error:?}"))?;
        let rows = enumerate(&snapshot)?;
        let handle = resolve(&rows, &collection)?;
        let facts: TribleSet = snapshot
            .get(handle)
            .map_err(|error| anyhow!("read collection descriptor: {error}"))?;
        let representation = descriptor::representation(&facts)?;
        let algorithm = descriptor::mapping_algorithm(&facts)?;
        let source = descriptor::source(&facts)?.ok_or_else(|| {
            anyhow!(
                "blake3:{} is not a derived collection: its descriptor names no source",
                handle_hex(handle)
            )
        })?;
        let source: Collection<SimpleArchive> = Collection::open(&snapshot, source)
            .map_err(|error| anyhow!("open the source descriptor: {error}"))?;
        let named = source.cover(members);
        let leaves = |snapshot: &PileSnapshot| -> Result<usize> {
            Ok(snapshot
                .select_records(&BTreeSet::from([CollectionRecordSelector::DeriveTarget(
                    handle,
                )]))
                .map_err(|error| anyhow!("select the collection's leaves: {error:?}"))?
                .len())
        };
        let before = leaves(&snapshot)?;
        if !nvfp4_embedding_set_id().is_some_and(|nvfp4| representation == nvfp4) {
            bail!(
                "representation {representation:X} has no derivation this binary implements; \
                 nothing here can derive it again"
            );
        }
        let after = runtime.block_on(rederive_nvfp4_embedding_set(
            &mut pile, &snapshot, handle, algorithm, &named, &signer,
        ))?;
        Ok((handle, leaves(&after)? - before))
    })();
    let close_res = pile
        .close()
        .map_err(|error| anyhow!("pile close: {error:?}"));
    let (handle, added) = res.and_then(|done| close_res.map(|()| done))?;
    println!(
        "rederived blake3:{}: {added} new leaf(s)",
        handle_hex(handle)
    );
    Ok(())
}

#[cfg(feature = "search")]
async fn rederive_nvfp4_embedding_set<S: Store + AsyncBlobStoreAcquire + Send>(
    pile: &mut S,
    snapshot: &S::Snapshot,
    handle: CollectionHandle,
    algorithm: Option<Id>,
    named: &triblespace_core::collection::Cover<SimpleArchive>,
    signer: &SigningKey,
) -> Result<S::Snapshot> {
    use triblespace_search::nvfp4::EMBEDDING_ATTRIBUTE_TO_NVFP4;
    use triblespace_search::schemas::Embedding;
    use triblespace_search::semantic::{SemanticIndex, NOMIC_ATTRIBUTES_TO_NVFP4};
    let collection: Collection<
        triblespace_search::nvfp4::NvFp4CosineSet<triblespace_search::schemas::Embedding>,
    > = Collection::open(snapshot, handle)
        .map_err(|error| anyhow!("open collection descriptor: {error}"))?;
    if algorithm == Some(EMBEDDING_ATTRIBUTE_TO_NVFP4) {
        pile.rederive(collection, named, signer)
            .await
            .map_err(|error| anyhow!("derive NVFP4 embedding members again: {error}"))
    } else if algorithm == Some(NOMIC_ATTRIBUTES_TO_NVFP4) {
        pile.rederive_with::<SemanticIndex<Embedding>>(collection, named, signer)
            .await
            .map_err(|error| anyhow!("derive semantic index members again: {error}"))
    } else {
        Err(anyhow!(
            "NVFP4 mapping algorithm {} is not implemented by this binary; \
             historical or unknown mappings are not rebound to another algorithm",
            algorithm
                .map(|id| format!("{id:X}"))
                .unwrap_or_else(|| "<absent>".to_owned())
        ))
    }
}

#[cfg(not(feature = "search"))]
async fn rederive_nvfp4_embedding_set<S: Store + AsyncBlobStoreAcquire + Send>(
    _pile: &mut S,
    _snapshot: &S::Snapshot,
    _handle: CollectionHandle,
    _algorithm: Option<Id>,
    _named: &triblespace_core::collection::Cover<SimpleArchive>,
    _signer: &SigningKey,
) -> Result<S::Snapshot> {
    unreachable!("the NVFP4 representation is only recognised with the search feature")
}

/// The optional per-kind arguments of `attach`, validated by the kind.
struct AttachArguments {
    observes: Option<String>,
    identity: Option<String>,
    orders: Option<String>,
    attribute: Option<String>,
    text: Option<String>,
    tokenizer: String,
    expr: Option<String>,
}

fn parse_attribute_id(flag: &str, value: Option<&str>) -> Result<Id> {
    let text = value.ok_or_else(|| anyhow!("{flag} is required for this kind"))?;
    Id::from_hex(text.trim()).ok_or_else(|| anyhow!("{flag}: {text:?} is not a 32-hex-digit id"))
}

/// Resolve and open one collection of this pile by name or handle.
pub(crate) fn open_resolved<E>(pile: &mut Pile, reference: &str) -> Result<Collection<E>>
where
    E: triblespace_core::collection::CollectionEncoding,
{
    let snapshot = pile
        .snapshot()
        .map_err(|error| anyhow!("pile snapshot: {error:?}"))?;
    let rows = enumerate(&snapshot)?;
    let handle = resolve(&rows, reference)?;
    Collection::open(&snapshot, handle)
        .map_err(|error| anyhow!("open collection descriptor: {error}"))
}

fn run_derive(
    path: PathBuf,
    source: String,
    kind: DeriveKind,
    attribute: Option<String>,
    dimension: Option<usize>,
    key: Option<PathBuf>,
) -> Result<()> {
    let key_path = triblespace_core::signing_key_file::resolve_path(key.as_deref(), &path);
    let root = triblespace_core::signing_key_file::load_existing(&key_path).map_err(|error| {
        anyhow!(
            "load collection-root signing key {}: {error}",
            key_path.display()
        )
    })?;
    let policy = CollectionPolicy::new(
        AdmissionPolicy::direct(root.verifying_key()),
        AdmissionPolicy::direct(root.verifying_key()),
    );

    let mut pile = open_refreshed(&path)?;
    let res = (|| -> Result<CollectionHandle> {
        let source: Collection<SimpleArchive> = open_resolved(&mut pile, &source)?;
        match kind {
            DeriveKind::Nvfp4 => derive_nvfp4(&mut pile, source, attribute, dimension, policy),
        }
    })();
    let close_res = pile
        .close()
        .map_err(|error| anyhow!("pile close: {error:?}"));
    let handle = res.and_then(|handle| close_res.map(|()| handle))?;
    println!("blake3:{}", handle_hex(handle));
    Ok(())
}

fn run_attach(
    path: PathBuf,
    parent: String,
    kind: AttachKind,
    arguments: AttachArguments,
) -> Result<()> {
    use triblespace_core::blob::encodings::entity_id_set::genid_attribute_values;
    use triblespace_core::collection::latest::latest_states;
    use triblespace_core::collection::lww_register::register_coordinates;
    use triblespace_core::collection::succinctarchive_union::{raw_to_rank9, simple_to_succinct};
    use triblespace_search::text_bm25::{Bm25Tokenizer, TextAttributeToBm25};

    let mut pile = open_refreshed(&path)?;
    let res = (|| -> Result<CollectionHandle> {
        let parent: Collection<SimpleArchive> = open_resolved(&mut pile, &parent)?;
        let registered = |error| anyhow!("register attached collection: {error:?}");
        let handle = match kind {
            AttachKind::Succinct => pile
                .attach(parent, simple_to_succinct())
                .map_err(registered)?
                .handle(),
            AttachKind::Rank9 => {
                let succinct = pile
                    .attach(parent, simple_to_succinct())
                    .map_err(registered)?;
                eprintln!(
                    "reads the Succinct attachment blake3:{}",
                    handle_hex(succinct.handle())
                );
                pile.attach(parent, raw_to_rank9(succinct))
                    .map_err(registered)?
                    .handle()
            }
            AttachKind::EntityIdSet => {
                let attribute = parse_attribute_id("--attribute", arguments.attribute.as_deref())?;
                pile.attach(parent, genid_attribute_values(attribute))
                    .map_err(registered)?
                    .handle()
            }
            AttachKind::Latest => {
                let observes = parse_attribute_id("--observes", arguments.observes.as_deref())?;
                pile.attach(parent, latest_states(observes))
                    .map_err(registered)?
                    .handle()
            }
            AttachKind::Lww => {
                let identity = parse_attribute_id("--identity", arguments.identity.as_deref())?;
                let orders = parse_attribute_id("--orders", arguments.orders.as_deref())?;
                pile.attach(parent, register_coordinates(identity, orders))
                    .map_err(registered)?
                    .handle()
            }
            AttachKind::Bm25 => {
                let attribute = parse_attribute_id("--text", arguments.text.as_deref())?;
                let tokenizer =
                    Bm25Tokenizer::from_name(&arguments.tokenizer).ok_or_else(|| {
                        anyhow!(
                            "--tokenizer {:?} is not one of word, bigram, code, trigram",
                            arguments.tokenizer
                        )
                    })?;
                pile.attach(
                    parent,
                    TextAttributeToBm25 {
                        attribute,
                        tokenizer,
                    },
                )
                .map_err(registered)?
                .handle()
            }
            AttachKind::Path => {
                let text = arguments
                    .expr
                    .as_deref()
                    .ok_or_else(|| anyhow!("--expr is required for path"))?;
                let automaton = super::path_text::parse(text)
                    .map_err(|error| anyhow!("--expr: {error}"))?
                    .compile();
                pile.attach(parent, triblespace_paths::regular_path(automaton))
                    .map_err(registered)?
                    .handle()
            }
        };
        Ok(handle)
    })();
    let close_res = pile
        .close()
        .map_err(|error| anyhow!("pile close: {error:?}"));
    let handle = res.and_then(|handle| close_res.map(|()| handle))?;
    println!("blake3:{}", handle_hex(handle));
    Ok(())
}

#[cfg(feature = "search")]
fn derive_nvfp4(
    pile: &mut Pile,
    source: Collection<SimpleArchive>,
    attribute: Option<String>,
    dimension: Option<usize>,
    policy: CollectionPolicy,
) -> Result<CollectionHandle> {
    let attribute = parse_attribute_id("--attribute", attribute.as_deref())?;
    let dimension = dimension.ok_or_else(|| anyhow!("--dimension is required for nvfp4"))?;
    let argument = triblespace_search::nvfp4::NvFp4EmbeddingAttribute::new(attribute, dimension)
        .map_err(|error| anyhow!("nvfp4 argument: {error}"))?;
    Ok(pile
        .derive::<triblespace_search::nvfp4::NvFp4CosineSet<triblespace_search::schemas::Embedding>>(
            source, argument, policy,
        )
        .map_err(|error| anyhow!("register derived collection: {error:?}"))?
        .handle())
}

#[cfg(not(feature = "search"))]
fn derive_nvfp4(
    _pile: &mut Pile,
    _source: Collection<SimpleArchive>,
    _attribute: Option<String>,
    _dimension: Option<usize>,
    _policy: CollectionPolicy,
) -> Result<CollectionHandle> {
    Err(anyhow!(
        "this binary was built without the search feature and cannot register NVFP4 vector sets"
    ))
}

/// Why a search read no attachment at all, and what would give it one.
///
/// Only the host's ATTACHes are believed, so an empty cover over a parent that
/// has foundations says as much about the key the read opened as about
/// maintenance: with no key nothing is ever attached, and a key that did not
/// maintain this pile sees none of the maintaining key's attachments. With a
/// key, the cover is also empty when that key's ATTACHes are here but none of
/// their attachments' bytes is, so the message names both causes;
/// maintaining with the key repairs either.
fn unsearched(host: Option<VerifyingKey>, residual: usize) -> String {
    match (host, residual) {
        (_, 0) => "the parent collection holds no foundations yet; nothing to search".to_owned(),
        (None, _) => format!(
            "nothing searched: no signing key loads (--key, TRIBLESPACE_KEY, or self.key \
             beside the pile), and a read without a key believes no attachment, so none of \
             the parent's {residual} foundation(s) is searched; pass --key naming the key \
             that maintains this pile"
        ),
        (Some(host), _) => format!(
            "nothing searched: no usable attachment here for key {} (none is signed by it, \
             or their bytes are not here), so none of the parent's {residual} foundation(s) \
             is searched; pass --key naming the key that maintains this pile, or run \
             'collection maintain' with this key",
            hex::encode_upper(host.to_bytes())
        ),
    }
}

/// The facts the source collection holds here, read through its attached
/// fact index: a Rank9 attachment, else a raw Succinct one, that is
/// attached to the source alone and whose cover reaches at least one
/// foundation for the key the read believes. The cover's archives are read
/// in place from the pile's mapping; a partial fact cover is refused with a
/// maintenance hint rather than silently omitting facts or building an index.
/// `None`, saying why on stderr, when the source has no such index
/// here: the caller then reads the source's facts whole.
fn attached_source_facts(
    snapshot: &PileSnapshot,
    rows: &[Enumerated],
    source: CollectionHandle,
) -> Result<Option<UnionArchive<OrderedUniverse>>> {
    fn read<E>(
        snapshot: &PileSnapshot,
        handle: CollectionHandle,
    ) -> Result<Option<UnionArchive<OrderedUniverse>>>
    where
        E: CollectionEncoding,
        Handle<E>: InlineEncoding,
        UnionArchive<OrderedUniverse>: TryFromCover<E>,
        <UnionArchive<OrderedUniverse> as TryFromCover<E>>::Error: std::fmt::Display,
    {
        let Ok(index) = Collection::<E>::open(snapshot, handle) else {
            return Ok(None);
        };
        let view = snapshot
            .attached(index)
            .map_err(|error| anyhow!("attach source fact index: {error:?}"))?;
        if view.cover().is_empty() {
            return Ok(None);
        }
        let residual = view.residual().len();
        if residual > 0 {
            anyhow::bail!(
                "{residual} source foundation(s) have no stored fact attachment; run \
                 'collection maintain' on {} before this indexed read",
                handle_hex(handle)
            );
        }
        let facts = succinctarchive_union::read_attached(&view)
            .map_err(|error| anyhow!("read source fact index: {error}"))?;
        if !facts.unread().is_empty() {
            anyhow::bail!(
                "stored fact index leaves {} source foundation(s) unread",
                facts.unread().len()
            );
        }
        Ok(Some(facts.into_value()))
    }

    let attached_here = |representation: Id| {
        rows.iter()
            .filter(move |row| {
                row.fields.facts().is_some_and(|facts| {
                    descriptor::parents(facts).is_ok_and(|parents| parents == [source])
                        && descriptor::representation(facts).is_ok_and(|id| id == representation)
                })
            })
            .map(|row| row.handle)
    };
    let rank9 = attached_here(<Rank9AcceleratedSuccinctArchiveBlob as MetaDescribe>::id());
    let succinct = attached_here(<SuccinctArchiveBlob as MetaDescribe>::id());
    let mut indexes = 0usize;
    for handle in rank9.clone() {
        indexes += 1;
        if let Some(facts) = read::<Rank9AcceleratedSuccinctArchiveBlob>(snapshot, handle)? {
            return Ok(Some(facts));
        }
    }
    for handle in succinct.clone() {
        indexes += 1;
        if let Some(facts) = read::<SuccinctArchiveBlob>(snapshot, handle)? {
            return Ok(Some(facts));
        }
    }
    if indexes == 0 {
        eprintln!(
            "source collection {} has no attached fact index, so its facts are read whole into \
             memory to name the hits; attach one ('collection attach <pile> <source> rank9') and \
             maintain it",
            handle_hex(source)
        );
    } else {
        eprintln!(
            "the attached fact index of source collection {} has no usable attachment here for \
             this key, so the source's facts are read whole into memory to name the hits; run \
             'collection maintain' on it",
            handle_hex(source)
        );
    }
    Ok(None)
}

/// Walk the texts best first and name the entities holding each under the
/// descriptor's attribute: each entity once, at its best text's score,
/// until `top` are named. Also counts the texts no fact here names.
fn join_texts<F: TriblePattern>(
    facts: &F,
    attribute: Inline<GenId>,
    hits: &[(Inline<Handle<UTF8String>>, f32)],
    top: usize,
) -> (Vec<(Inline<GenId>, Inline<Handle<UTF8String>>, f32)>, usize) {
    let mut shown: BTreeSet<Inline<GenId>> = BTreeSet::new();
    let mut entities = Vec::new();
    let mut unnamed = 0usize;
    for (text, score) in hits {
        if entities.len() == top {
            break;
        }
        let holders: BTreeSet<Inline<GenId>> = find!(
            entity: Inline<GenId>,
            facts.pattern(entity, attribute, *text)
        )
        .collect();
        if holders.is_empty() {
            unnamed += 1;
        }
        for entity in holders {
            if entities.len() < top && shown.insert(entity) {
                entities.push((entity, *text, *score));
            }
        }
    }
    (entities, unnamed)
}

fn run_search(
    path: PathBuf,
    reference: String,
    query: String,
    top: usize,
    snippet: bool,
    key: Option<PathBuf>,
) -> Result<()> {
    use anybytes::View;
    use triblespace_core::collection::CollectionAttachment;
    use triblespace_core::inline::IntoInline;
    use triblespace_search::portable_bm25::{PortableBM25Blob, PortableBM25View};
    use triblespace_search::text_bm25::Bm25Tokenizer;
    use triblespace_search::tokens::{
        bigram_tokens, code_tokens, hash_tokens, ngram_tokens, BigramHash, NgramHash, WordHash,
    };

    // Only the host's ATTACHes are believed: opened as the key it would sign
    // with, the read takes that key's attachments.
    use super::{open_refreshed_with, reading_host};
    let host = reading_host(key.as_deref(), &path)?;
    let mut pile = open_refreshed_with(&path, host)?;
    let res = (|| -> Result<()> {
        let snapshot = pile
            .snapshot()
            .map_err(|error| anyhow!("pile snapshot: {error:?}"))?;
        let rows = enumerate(&snapshot)?;
        let handle = resolve(&rows, &reference)?;
        let collection: Collection<PortableBM25Blob> = Collection::open(&snapshot, handle)
            .map_err(|error| anyhow!("open collection descriptor: {error}"))?;
        // The descriptor says how the texts were cut and where they came from.
        let descriptor: Blob<SimpleArchive> = snapshot
            .get(handle)
            .map_err(|error| anyhow!("read descriptor: {error}"))?;
        let descriptor = Fragment::from(
            <TribleSet as TryFromBlob<SimpleArchive>>::try_from_blob(descriptor)
                .map_err(|error| anyhow!("decode descriptor: {error:?}"))?,
        );
        let argument = PortableBM25Blob::bind(&Fragment::empty(), &descriptor)
            .map_err(|error| anyhow!("bind BM25 mapping: {error}"))?;
        // Read the attached cover. New parent nodes may have no attachment
        // yet; they are the residual, and do not make the index unreadable.
        let view = snapshot
            .attached(collection)
            .map_err(|error| anyhow!("attach cover: {error:?}"))?;
        let source = view.support().collection().handle();
        let members: Vec<_> = view.cover().members().collect();
        let residual = view.residual().len();
        if members.is_empty() {
            println!("{}", unsearched(host, residual));
            return Ok(());
        }
        if residual > 0 {
            eprintln!(
                "{residual} parent foundation(s) have no attachment yet and are not searched; \
                 run 'collection maintain'"
            );
        }
        // Score under the tokenizer the descriptor names; the carrier bytes are
        // the same grammar whichever term space they hold. Interpreting a cover
        // does not rebuild a physical carrier, even when it has several shards.
        // The documents are texts, keyed by their handles.
        let hits: Vec<(Inline<Handle<UTF8String>>, f32)> = match argument.tokenizer {
            Bm25Tokenizer::Bigram => {
                let index: PortableBM25View<Handle<UTF8String>, BigramHash> = view
                    .view()
                    .map_err(|error| anyhow!("read carriers: {error}"))?;
                index
                    .query()
                    .map_err(|error| anyhow!("prepare BM25 scoring: {error}"))?
                    .query_multi(&bigram_tokens(&query))
                    .map_err(|error| anyhow!("BM25 scoring: {error}"))?
            }
            Bm25Tokenizer::Trigram => {
                let index: PortableBM25View<Handle<UTF8String>, NgramHash> = view
                    .view()
                    .map_err(|error| anyhow!("read carriers: {error}"))?;
                index
                    .query()
                    .map_err(|error| anyhow!("prepare BM25 scoring: {error}"))?
                    .query_multi(&ngram_tokens(&query, 3))
                    .map_err(|error| anyhow!("BM25 scoring: {error}"))?
            }
            Bm25Tokenizer::Word | Bm25Tokenizer::Code => {
                let index: PortableBM25View<Handle<UTF8String>, WordHash> = view
                    .view()
                    .map_err(|error| anyhow!("read carriers: {error}"))?;
                let terms = if argument.tokenizer == Bm25Tokenizer::Code {
                    code_tokens(&query)
                } else {
                    hash_tokens(&query)
                };
                index
                    .query()
                    .map_err(|error| anyhow!("prepare BM25 scoring: {error}"))?
                    .query_multi(&terms)
                    .map_err(|error| anyhow!("BM25 scoring: {error}"))?
            }
        };

        // The texts are joined to the entities holding them by a query over
        // the source, at the point of use; nothing is serialized again and no
        // shadow map is built. The source is read from the same snapshot as
        // the index, and only when some entity is wanted: through its
        // attached fact index when it has one, whose cover is mapped where it
        // lies and only whose residual foundations are built here.
        let text_attribute: Inline<GenId> = argument.attribute.to_inline();
        let (entities, unnamed) = if top > 0 && !hits.is_empty() {
            match attached_source_facts(&snapshot, &rows, source)? {
                Some(facts) => join_texts(&facts, text_attribute, &hits, top),
                None => {
                    let source_collection: Collection<SimpleArchive> =
                        Collection::open(&snapshot, source)
                            .map_err(|error| anyhow!("open source descriptor: {error}"))?;
                    let facts: TribleSet = snapshot
                        .collection(source_collection)
                        .map_err(|error| anyhow!("attach source: {error:?}"))?
                        .view::<TribleSet>()
                        .map_err(|error| anyhow!("view source: {error:?}"))?;
                    join_texts(&facts, text_attribute, &hits, top)
                }
            }
        } else {
            (Vec::new(), 0)
        };
        if unnamed > 0 {
            eprintln!(
                "{unnamed} matching text(s) are named by no fact this pile holds of the source \
                 collection, so no entity is shown for them"
            );
        }

        println!(
            "{} hit(s) for {:?} over {} carrier(s), tokenizer {}",
            entities.len(),
            query,
            members.len(),
            argument.tokenizer.name()
        );
        for (document, text, score) in entities {
            let entity: &Id = document
                .try_from_inline()
                .map_err(|error| anyhow!("source entity is not an id: {error:?}"))?;
            let line = format!("{score:>8.3}  {entity:X}");
            if snippet {
                let blob: Option<Blob<UTF8String>> = snapshot.get(text).ok();
                let snippet = blob
                    .and_then(|blob| View::<str>::try_from_blob(blob).ok())
                    .map(|text| {
                        // Only consume enough characters to display this snippet.
                        let mut chars =
                            text.split_whitespace()
                                .enumerate()
                                .flat_map(|(index, word)| {
                                    (index != 0).then_some(' ').into_iter().chain(word.chars())
                                });
                        let mut snippet: String = chars.by_ref().take(110).collect();
                        if chars.next().is_some() {
                            snippet.push('…');
                        }
                        snippet
                    })
                    .unwrap_or_default();
                println!("{line}  {snippet}");
            } else {
                println!("{line}");
            }
        }
        Ok(())
    })();
    let close_res = pile
        .close()
        .map_err(|error| anyhow!("pile close: {error:?}"));
    res.and(close_res)
}
