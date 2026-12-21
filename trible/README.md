# Trible CLI

Trible CLI is a friendly companion for exploring and managing
[Tribles](https://github.com/triblespace/tribles-rust) and TribleSpace piles
from the command line.

This crate tracks `triblespace` releases (major/minor), and may ship independent patch releases.

## Installation

```bash
cargo install trible
```

Or, for local development:

```bash
cargo install --path .
```

## Quick Start

1. Create a new pile to hold your data:

   ```bash
   trible pile create demo.pile
   ```

2. Add a file as a blob. This command prints a handle for the stored blob:

   ```bash
   echo "hello" > greeting.txt
   trible pile blob put demo.pile greeting.txt
   ```

3. List the blobs in the pile to confirm the handle:

   ```bash
   trible pile blob list demo.pile
   ```

4. Retrieve the blob using its handle:

   ```bash
   trible pile blob get demo.pile <HANDLE> copy.txt
   ```

The file `copy.txt` now contains the original contents of `greeting.txt`.

## Usage

Run `trible <COMMAND>` to invoke a subcommand.

### Generate identifiers

- `genid` — generate a random identifier.

### Generate shell completions

- `completion <SHELL>` — output a completion script for `bash`, `zsh`, or `fish`.

### Work with piles

- `pile create <PATH>` — initialize an empty pile, creating parent directories as needed.
- `pile diagnose check <PILE>` — verify pile integrity.
- `pile diagnose locate-hash <PILE> <HANDLE>` — scan raw pile bytes and report where a handle appears (blob header vs payload references).
- `pile diagnose record-at <PILE> <OFFSET>` — decode the record at one exact byte offset.
- `pile diagnose census <PILE>` — count records by kind with the bytes each kind occupies.
- `pile diagnose conflicts <PILE>` — list MERGE and DERIVE equations that name two results for one input set, with the keys that signed each side; exits non-zero when any exist.
- `pile compact <SOURCE> --into <DESTINATION>` — conservatively repack into a
  fresh pile. Every distinct valid blob and every distinct native collection,
  and proof record remains; active WANTs and legacy pins are projected once.
  Blob records receive fresh timestamps, corrupt physical occurrences
  disappear when another occurrence validates, and known semantically inert
  records—including retired PEER and STORE_SCOPE state—are dropped. Opaque
  frames are carried exactly. Quiesce writers for an exact whole-file result because a
  late append may remain outside the valid observed prefix. On Unix the
  destination starts no broader than mode 0600, then receives the source
  permissions through its open handle after rewriting. On post-create failure
  the command attempts to remove the destination and reports cleanup failure.
- `pile compact <SOURCE> --into <DESTINATION> --drop-collection <NAME_OR_FULL_HANDLE>`
  — explicitly exclude the selected collection records and derived/attached
  descendants whose resident descriptors name them, including sibling-index
  dependencies. Repeat the option for several collections; a full handle is
  exact and must be referenced by a collection record or name a resident tagged
  descriptor. Absent handles and missing or ambiguous names refuse before
  destination creation; a descriptor needs no name or admitted member.
  `name:` disambiguates a name which itself looks like a handle. This opts into
  **reachability garbage collection**, unlike conservative default compact:
  raw unrooted blobs are not promised retention. Carried native records and
  their typed payload/metadata closures, shared blobs, capability proofs,
  WANTs, pins and conservative opaque-frame references still retain bytes.
  Missing/unreadable descriptors are not assigned invented ancestry. Corrupt
  reached bytes refuse. The source stays unchanged; this is physical exclusion
  in a fresh copy, not authority revocation or semantic retraction. Sync may
  restore excluded records. Existing `--drop-drained RETIRED=CURRENT` may be
  combined and retains its drain-validation rules.
- `pile repair <SOURCE> --into <DESTINATION>` — copy every valid record of a
  damaged pile into a fresh one, stepping over each torn or invalid region and
  printing it as `skipped start=<BYTE> end=<BYTE> bytes=<N> defect=<KIND>`.
  The source is never modified. Exits 0 when nothing was skipped and 3 when
  the destination was written with ranges skipped. Unlike
  `pile amputate <PILE> --truncate-to <BYTE_OFFSET>`, which truncates in place
  at the first malformed record, it keeps the records after the damage.
Migration lives in a separate binary, `trible-migrate`, built from this package
alongside `trible`:

Native owners can use `trible::migration::inspect` and `prepare` without
constructing CLI arguments or parsing output. Preparation requires a frozen
source and fresh destination, retains the source, and returns typed current,
converted, choice-required or unsupported outcomes; it never activates storage.
`Current` describes physical framing, not adoption of retained legacy branches
or understanding of every application schema. The returned legacy pins remain
explicit. The CLI's existing decisions-file and resume behavior is unchanged.
Unknown bounded kinds in current valid framing remain ordinary readable storage;
they block only a required rewrite, not the `Current` outcome.

`prepare_canonical` (or `prepare_canonical_with_progress`) reuses the offline
`/32` assertion converter with the owner's existing in-memory signer. It computes
and checks the frozen source's complete digest, audits the candidate, and returns
either `Converted` or `ForeignRefreshRequired` with the original author keys.
Exact refresh piles can be supplied; the library never substitutes an identity.
Rebuildable foreign/non-eight caches remain in the retained original, with their
count returned. The original is always required; conversion is not permission to
delete it. Copied raw frames are unchanged, so inspect the candidate for further
physical framing or branch-adoption work, and validate actual application paths
before activating it. Progress/cancellation includes a checkpoint before atomic
publication; failure may retain an unpublished `.partial`, never a resumable
completion marker. `/34` changes the network protocol, not this disk format.

- `trible-migrate <PILE> list` — list known migrations and whether they are needed for this pile.
- `trible-migrate <PILE> run <MIGRATION>` — run one explicitly named migration.
  Pass `--dry-run` to preview changes. In particular, `monotone-wants` is a
  deliberate one-time projection of retired demand history and is never part
  of an implicit run-all operation.

#### Offline canonical assertion rewrite (source candidate)

The one-time `/32` rewrite is separate from `clean`, `lattice-v3`, and
`reframe`. Work only on an operator-frozen, retained source after quiescing
its writers, and keep every input frozen for the entire command. It does not
operate on live piles or switch a daemon. Canonical migration and refresh do not
enumerate host-wide process descriptors: another process holding an unchanged
input open, read-only or read-write, is not itself evidence of a change.
Retained-descriptor and path identity, length, modification time and full BLAKE3
checks detect accidental input changes, including refresh inputs, before
publication. These checks do not enforce immutability or make concurrent writes
safe; operator-frozen custody remains a precondition. The separate historical
`lattice-v3` opener observers are unchanged. See the
[custody contract](../book/src/pile-format.md#offline-canonical-migration-custody).

```bash
trible-migrate SOURCE canonical-refresh --into OWN_REFRESH \
  --key EXISTING_KEY --source-hash SOURCE_BLAKE3 --report NEW_EXPORT_REPORT
trible-migrate SOURCE canonical --into DESTINATION \
  --key EXISTING_KEY --source-hash SOURCE_BLAKE3 \
  --refresh OTHER_AUTHOR_REFRESH --report NEW_REWRITE_REPORT
```

`SOURCE_BLAKE3` is the 64-hex-character BLAKE3 digest of the complete source
file. Exactly one existing key is supplied; no key is created or discovered.
`canonical-refresh` exports only that author's strictly verified COMMIT/DERIVE
foundations as an ordinary canonical native pile. It is **not** full migration
completion. Classifiable unsupported frames and other authors' evidence remain
in the source and are reported outside that export's scope. Framing errors or
historical forms sharing a current parser variant can still refuse export;
arbitrary historical source support is unproved. Normally exchange these refresh
piles offline without collecting other authors' private keys. An exception
requires explicit operator authorization for temporary custody of the original
author's key for this offline migration, with an agreed restricted location and
custody end. This is not permission to substitute another author or retain keys
as migration evidence. Keep key contents out of reports, synced Files,
repositories and command arguments; `--key` names an existing local file.
These instructions themselves authorize no key transfer.

`canonical` verifies old signatures before resealing under the same author.
Every foreign COMMIT/DERIVE needs a strict-valid refresh matching its original
author and every semantic field. Payload equality alone is insufficient.
Only matching assertions are imported: refresh AUTH, BLOBs and unrelated
assertions are not copied. Signed but currently unadmitted foundations are
retained too; conversion itself grants no authority. Current canonical
assertions are verified and copied unchanged.

All valid source BLOB and current AUTH frames are copied exactly, as are the
exact current Want, Branch and BranchTombstone kinds. Already-native retired
signed v8 MERGE and v9 DERIVE equations are strictly signature-verified and
copied byte-for-byte, preserving order and physical duplicates as **inert
evidence**. They are never resealed, promoted into current membership, or
exported by `canonical-refresh`. Audit requires each entire retired frame
inside the digest-bound copied prefix; no extra retired tail is allowed.
Reports count their retained inert occurrences/bytes separately. This does not
replace the retained source, authorize reclamation, or prove old computations.
The original handle-bearing evidence remains disclosed wherever the output is
distributed. Unknown, retired WANT, other historical collection/proof forms,
invalid signatures or missing foreign refreshes refuse full-rewrite publication.
This initial tool does not support
every historical format or repair missing source dependencies.

Owned ATTACH and exact-eight MERGE caches reseal field-for-field; signatures do
not certify the cache's mathematical correctness. Other valid caches refuse
by default. `--retain-unconverted-caches` explicitly accounts for each such
frame as **original-only evidence in the retained source**, not migrated or
rebuilt active state. Non-eight merges are never padded. Keep the original
hash-bound source and its report: the output is not a substitute for that
evidence, and later cache rebuilding is separate work.

Destination, `DESTINATION.partial`, and report must be fresh non-aliasing
paths. Failure leaves an explicitly incomplete partial, never a resumable
destination; retry into another fresh path. After close/reopen validation,
publication uses a no-replace hard link. Publication/report I/O errors remain
errors even if a destination link has already become visible; inspect the
reported paths before retrying. This is not a general power-loss recovery or
atomic multi-file transaction protocol. `--dry-run` writes no files and emits
accounting only to stdout; it conflicts with `--report`.

Legacy piles can also be migrated directly into native collections:

```bash
trible-migrate <PILE> branch-to-collection \
  --branch <LEGACY_BRANCH> \
  --collection-name <NAME> \
  [--authority <TRUST_ROOT>] \
  --signing-key <KEY_PATH>
```

This is an explicit compatibility operation over an immutable legacy pin
snapshot. `--authority` selects the direct trust root for both the target's
READ and WRITE policies and defaults to the migration signer. Choosing another
root does not block local publication, but the resulting commits remain
inadmissible until the pile contains an exact WRITE proof for their signer.
The command validates the full frozen legacy closure before registering the
target, preserves every existing fact and metadata entity id, and does not
create, advance, merge, or delete branches.

#### Blobs

- `pile blob list [--metadata] <PILE>` — list stored blob handles. Pass `--metadata` to include timestamps and sizes.
- `pile blob put <PILE> <FILE>` — store a file as a blob and print its handle.
- `pile blob get <PILE> <HANDLE> <OUTPUT>` — extract a blob by handle.
- `pile blob inspect <PILE> <HANDLE>` — display metadata for a stored blob.

#### Collections

A collection is identified by the blake3 handle of its canonical descriptor
blob — a `SimpleArchive` naming its root or derived source, independent READ
and WRITE admission policies, representation, and concrete mapping, together
with the encoding and mapping-algorithm descriptions.
`pile blob inspect` sees only the encoded blob; these subcommands decode it.

- `pile collection init <PILE> <NAME> [--key PATH]` registers a named
  `SimpleArchive` root and prints its exact handle. An existing untyped
  Ed25519 or typed ML-DSA-44 key supplies both READ and WRITE. For example,
  `init <PILE> config --key PATH` registers the typed node's private Config
  when PATH names its typed ML-DSA-44 key.
- To use public keys alone, repeat `--root` for legacy Ed25519 keys or
  `--keyed-root` for complete ML-DSA-44 public blobs in hex (scheme and key,
  not handles). Use one family per collection. `--threshold N` defaults to
  one distinct root.
- Replace the name with `--like <HANDLE>` to retain an existing local
  SimpleArchive root's name and root attributes, including workspace tags
  and role IDs. This replaces **all** old policy links with the specified
  READ and WRITE bindings. It does not recursively copy annotation subgraphs.
  Check the resulting handle against the intended policy before adoption.
  Initialization copies no commits or grants and changes no workspace or
  sync selections. Repeating the same initialization is idempotent.
- `pile collection init-plan <PILE> <PLAN> [--apply]` registers many keyed
  roots (`config` and `like` directives, with optional `key <alias> <hex>`
  bindings and `-> <expected_handle>` assertions) in one open of the pile.
  Dry-run by default; validates every directive, key, source descriptor and
  expected handle before writing anything.
- `pile collection list [--metadata] <PILE>` — one row per distinct collection the pile's commit / merge / derive records reference, with the decoded name/source anchor, READ and WRITE policies, representation, and mapping algorithm (known representation and algorithm ids are named). Pass `--metadata` for per-collection record counts and the descriptor blob's size and storage timestamp.
- `pile collection show <PILE> <HANDLE>` — decode one descriptor, its anchor,
  READ and WRITE policies, representation, mapping, and referencing record
  counts. The handle is accepted with or without the `blake3:` prefix.
- `pile collection grant-read <PILE> <COLLECTION> <RECIPIENT> [--key PATH]` —
  issue one deterministic invoke-only READ grant from a configured READ
  root to an Ed25519 public key and insert that one self-contained proof;
  replaying the exact command is idempotent and writes no companion blobs.
- `pile collection grant-write <PILE> <COLLECTION> <RECIPIENT> [--key PATH]` —
  issue the symmetric deterministic invoke-only WRITE grant from a configured WRITE
  root to an author key.

#### Background maintenance

`maintain` works on just the selected collections. `maintain-all` also follows
their descriptor source links, preparing upstream collections first:

```sh
trible pile collection maintain self.pile blake3:<TARGET> --key self.key
trible pile collection maintain-all self.pile blake3:<RANK9> blake3:<SEARCH> --key self.key
trible pile collection maintain-all self.pile blake3:<RANK9> blake3:<SEARCH> --key self.key --watch
```

The final command stays in the foreground for a terminal, tmux, or a service
manager to supervise. `--interval-ms` sets the refresh interval (default 1000).
One pile stays open; unchanged snapshots do not rerun maintenance. A pass that
overlaps content changes schedules a catch-up pass at the next interval, so a
concurrent append cannot disappear behind the post-work snapshot. At rest, an
idempotent pass publishes nothing and clears that pending work.
Generic collection authority has no wall-clock expiry; arriving proof or
capability-definition evidence is a content change, not a separate timer.
Ctrl-C, or SIGTERM on Unix, cancels the awaited pass or idle wait and closes the
pile normally. Unix signal handlers are installed before opening the writable
pile. Shutdown is cooperative: synchronous CPU work, store operations and close
are not preempted. Independent targets continue when one fails; watch mode
reports that failure and retries when its observed inputs change.

Targets are explicit, not every historical index in a pile. Use an exact
descriptor handle for a newly registered target with no equations yet. A
Rank9 target leads to Succinct maintenance and source ensure; it does not
force merges in the foundational SimpleArchive unless that root was also
explicitly selected. This is scheduling around the normal operations, not a
mapping that secretly emits upstream artifacts.

Self-description supplies parameters, not executable code. The binary must
include the selected encoding and mapping implementation. The default build
includes the current Nomic semantic mapping; execution still obeys its compute
class and target WRITE policy. Application-specific mappings need their own
linked implementation. The local pile must have the required blobs; a separate
sync/custody process may bring them in, after which a watched pass can retry.

Readers can independently attach the resident rollup through
`snapshot.collection(target)?.view()`. They see the support already realized
in that snapshot, not a promise that a background pass has caught up.
The BM25 `collection search` command follows that same rule: new unindexed
source commits do not hide existing search results, and snippets come from
the index's realized support.

### Distributed pile sync

Built on `triblespace-net` (authenticated iroh QUIC, collection-scoped PATCH
anti-entropy, per-collection peering and tree pushes, and DHT provider
lookup). Opening a
transport connection grants no collection authority. Each repair request names
one exact collection and may carry bounded native READ(C) proofs for cold
bootstrap. The server admits only from collection-scoped proof evidence in its
pinned local snapshot before disclosing a manifest or PATCH leaf. A new
self-contained proof lands inertly and can authorize a later retry; it never
changes admission for the immutable current session or creates blob WANTs.

- `pile net identity [--key PATH]` — print this node's endpoint id and which key file it comes from; never creates a key.
- `pile net health <PILE> [--key REPORTING_KEY] [--max-age SECONDS]` — read local
  timestamped health observations without network probes. The reader accepts
  a maximum age of 180 seconds by default; set `--max-age` or
  `TRIBLESPACE_HEALTH_MAX_AGE_SECS` to change it. Future reports stay unknown,
  and any producer expiry annotations are ignored. Add
  `--health` to `pile net sync` to publish once a minute with the same existing
  durable key as the transport endpoint. `--health-collection HANDLE` also
  enables reporting, into that existing admitted source collection instead of
  the node's private generation. The health collection is not activated for
  replication automatically. Reports distinguish a live host, serving
  snapshot, per-peer collection comparison, and DHT publication; matching
  records do not establish that every referenced blob is available.
- `pile net dashboard <PILE> [--key REPORTING_KEY] [--max-age SECONDS]
  [--telemetry-collection HANDLE ...] [--interval SECONDS] [--once] [--tui|--gui]`
  — show the work actually reported by colony workers: observed backlog,
  active work versus configured parallelism, completed work and payload rates,
  maintenance stages/backends, process CPU effort and observed links. The
  terminal refreshes every two seconds; `--once` or redirected output produces
  one frame. `--gui` embeds GORBIE directly (the default `dashboard-gui` build
  feature), using the same observations. There is no external renderer command.
  Each explicit telemetry collection must already be locally readable; this
  command never creates it, grants authority, changes sync selection or fetches
  a missing blob. It retains scoped collection observations and never performs
  a blob/native-record inventory census to refresh the view. The private local
  health collection remains a separate fallback when telemetry delivery fails.
  Missing, stale and future observations are not idle/zero; two fresh samples
  from the same worker session are needed for a rate. Observed payload
  throughput is not link capacity, and known work is not a complete denominator
  for an unknown colony. Producer instrumentation and explicit telemetry
  publication must be configured separately; the dashboard invents no values.
  Maintenance can opt in with an existing `--telemetry-collection` and stable
  `--telemetry-worker`. Its existing maintenance key signs samples and its
  public key identifies their local endpoint. Samples distinguish
  process CPU, outer-hop work, successful equation-publication calls and
  successful passes with no such calls. Neither record census nor a skipped
  poll is counted as performed work. No telemetry source or grant is created.
- `pile net sync <PILE> [--key PATH]` — sync the collections the pile selects. The selection is one register per collection in the pile's own configuration collection under the key (`selection::config_handle`), written with `selection::write_sync_selection`; sync activates every selected collection at start and follows the register while it runs, and peers for a collection only with nodes that select it too. Its peers come from the pile: the keys that signed a selected collection's records and its grant-chain keys, then the providers the DHT those peers seed finds. At start and whenever its endpoint is bound elsewhere it records the addresses it listens on in the same configuration collection (`selection::write_sync_addresses`; a socket bound on every interface is recorded as loopback), so a process that opens the pile with the key reaches it first. A collection flows to a neighbour exactly when this side admits it to read, and ordinary exact-blob WANTs are serviced too. `--duration SECS` and `--quiescent-for SECS` provide optional process-lifecycle bounds.

  The one existing key resolves from `--key`, `TRIBLESPACE_KEY`, or `self.key`
  beside the pile's lexical path. It identifies the endpoint and signs local
  health and telemetry; there is no second reporting-key setting. Sync telemetry
  opts in with `--telemetry-collection HANDLE` and optionally
  `--telemetry-worker NAME`; the existing destination must admit that same key.

  Ctrl-C, or SIGTERM on Unix, cancels awaited reconciliation or the idle wait,
  withdraws the serving observation and explicitly closes the pile. Unix
  handlers are registered before the writable pile is opened or the peer starts.
  This is a cooperative stop boundary, not preemption of synchronous work or a
  guarantee that close finishes within a service manager's timeout.

The exact repair state is the product of the collection's native-record and
collection-scoped authorization-evidence PATCHes.
Authorization repair carries complete self-contained READ(C)/WRITE(C) proof
records only, with no companion blob acquisition. The record PATCH contains
every valid signed COMMIT(C), while each receiver derives WRITE admission
locally; a later WRITE proof can therefore activate an older commit without
inventing a second synchronization protocol or requiring the publisher to
possess its grant.
Peers that both select a collection peer for it on their one connection and
announce its root to each other; a different root starts a pull of what the
receiver lacks, and the next announcement is the only retry.

DHT routing, provider lookup, and direct GET by a known immutable handle are
collection-independent bearer mechanisms. In every repair direction, each
resident blob may publish an opaque KDF(H) lease with an H-bound endpoint
token. Direct GET sends
only that locator: the provider proves H first, the requester second, both
proofs bind the authenticated endpoints, and returned bytes must hash to H.
Collection READ(C) gates only collection anti-entropy, never exact GET. The
network host neither uses nor writes durable team/PEER routing state.

### Work with remote stores

#### Blobs

- `store blob list <URL>` — list objects at a remote store.
- `store blob put <URL> <FILE>` — upload a file to a remote store and print its handle.
- `store blob get <URL> <HANDLE> <OUTPUT>` — download a blob from a remote store.
- `store blob forget <URL> <HANDLE>` — remove an object from a remote store.
- `store blob inspect <URL> <HANDLE>` — display metadata for a remote blob.

See `INVENTORY.md` for notes on possible cleanup and future functionality.

## Development

Command implementations live in `src/cli/`, with pile, collection, migration,
network, and remote-blob modules. Contributions are always welcome!
