# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- `pile collection log` prints keyed records: `keyed-commit` and
  `keyed-attach` lines with `signer=` (the key handle), `scheme=`
  (`ml-dsa-44`, `ed25519`, or `unavailable` when the key blob is not
  resident) and `signature=ok` or `signature=INVALID (...)` from Core's
  verification. A keyed commit carrying content that verified legacy COMMITs
  of other collections assert prints `sources=` and `authors=`, resolved
  through Core's `migration::resolve_sources`, not recorded. The header
  counts `keyed-commits=` and `keyed-attaches=`, and a collection holding
  only keyed commits is found.

- `pile net sync` with a missing node key file names the path, says nothing
  was created and gives no advice to generate a key; only `net identity`
  names `signing-key init`.

- `pile net identity` and `pile net sync` load the node key file once with
  Core's `load_any`. For a typed ML-DSA-44 file, `identity` prints the file's
  own handle as `node:`, the id Net's `endpoint_identity_of` gives the same
  key. An untyped legacy Ed25519 file keeps the placeholder endpoint and
  says so on a new `key:` line. `identity` no longer creates a key when the
  file is missing; the error names the typed `signing-key init` to run. A
  typed key of any other scheme is refused as an endpoint. `net sync`
  refuses a typed key with a message naming the file, its scheme and the
  Ed25519 configuration authority sync still needs on this line.

- `pile signing-key switch --dir DIR --manifest FILE --host NAME` with
  `status`, `init`, `intent forward`, `intent rollback --authorised-by WHO`,
  `run` and `forward-only` drives Core's key switch rehearsal (Unix only).
  Every argument is explicit; there is no default directory or manifest.
  `status` prints the journal reading, the last intent, whether
  `forward-only` is recorded, the state and what each name holds, and
  changes nothing.

- `pile signing-key init --scheme ed25519|ml-dsa-44` writes a typed key
  file and prints its scheme and handle. Without `--scheme`, init still
  writes an untyped Ed25519 key and prints the same two lines as before.
  `pile signing-key show` prints a typed file's scheme and handle, never its
  secret, and `--expect HANDLE` refuses any other handle;
  `--legacy-ed25519` reads an untyped file. `pile signing-key convert
  --scheme ed25519` converts an untyped Ed25519 key in place, keeping the
  original file as `PATH.legacy`, and says `already typed, nothing changed`
  for a key that is already typed.

- `pile collection list` discovers keyed-only COMMIT collections from Core's
  native replay index. Raw keyed and legacy references share one row, even
  before WRITE admission. `--bytes` counts absent keyed COMMIT operands while
  retaining the native held-inventory accounting and explicit selection.

### Changed

- The MAP record is called ATTACH in output. `pile verify` prints `ATTACH=`
  instead of `MAP=`; `pile collection log` prints `attaches=` in its record
  counts and `attach` for each record; `pile collection maintain` and
  `maintain-all` print `attaches a -> b` instead of `maps a -> b`; `pile
  diagnose` classifies the record as `collection-attach`; the lattice-v3
  filter and `pile subtract` name the role `ATTACH`; the dashboard prints `N
  attach stored`. Stored bytes are unchanged.

- Indexed search and dashboard health report missing persisted attachments
  instead of constructing transient residual fact indexes during reads.

- `pile net sync` telemetry uses `triblespace_net::telemetry::sync::Publisher`;
  its flags, records, errors and cadence are unchanged.
  `process::process_cpu_ns` now re-exports `triblespace_net::telemetry::process_cpu_ns`.

### Added

- `pile capture SOURCE --into DESTINATION` copies one record-complete native
  snapshot byte-for-byte into a fresh private Unix file while later appends may
  continue. It syncs the file and no-clobber publication directory, then emits a
  JSON receipt with captured length/BLAKE3 and local source device/inode. Exit 0
  accepts the capture; failures leave any published output explicitly unaccepted.
  This checks framing, not payload hashes, signatures or reference completeness.

- `pile net sync` speaks `/triblespace/pile-sync/36`, which resumes a cut-off
  two-way data walk from the cells the receiver already holds.

- `pile net sync` drops `--walk-algorithm`: the directions decide each data
  walk (cached RIBLT both ways, Prefix one way), and the daemon speaks
  `/triblespace/pile-sync/35`, which refuses a two-way Prefix walk of data.
  A command line that still passes `--walk-algorithm` fails to parse.

### Changed

- Native applications can inspect and prepare a fresh pile through
  `trible::migration`, sharing the CLI's converters without argv or stdout
  parsing. Sources remain retained; branch and authorship choices are explicit,
  and prepared storage is never activated by the library. Unknown bounded kinds
  in current framing remain readable; unsupported rewriting does not block an
  ordinary current-storage open.
- Native `/32` preparation shares the canonical converter, original-author
  signatures, frozen-input checks and output audit. Missing exact foreign
  refreshes are typed outcomes; unconverted caches remain in retained sources.
  Cancellation checkpoints precede destination publication. CLI behavior and
  report format remain unchanged.
- `trible-migrate clean` and `trible-migrate lattice-v3` refuse a source that
  holds frames of the deployed /32 collection kinds (COMMIT, MERGE, DERIVE,
  MAP), before writing anything and whatever `--drop-unknown` or `--dry-run`
  say. Both predate /33, which made those kinds opaque: `lattice-v3` would
  carry /32 MERGEs and MAPs, and `clean --drop-unknown` would drop every /32
  COMMIT. The refusal names `canonical` as the /32 path. Generic unknown
  frames keep `clean`'s own refusal and `--drop-unknown` behaviour.
- `trible-migrate <SOURCE> upgrade --into <DEST> [--decisions <FILE>]` runs
  migration to a fixpoint. It runs every step that needs no choice, stops at
  the first that does and prints what to record, and on a rerun reads what is
  left from the piles themselves, never from a record of earlier runs. A pile
  with no opaque frames is reframed, given its record-kind descriptions, and
  each live legacy branch becomes a collection once the decisions file names
  it (or skips it); a rerun with the same answers leaves the pile
  byte-identical. A deployed /32 pile is sent to `canonical` with what it
  needs; any other opaque frame stops with the kinds that have no path. The
  source is only read. Exit status 0 nothing left, 2 a choice is needed, 3 no
  path.
- Migration moved out of `trible` into its own binary, `trible-migrate`,
  built from the same package. `trible pile migrate <PILE> <SUBCOMMAND>` is
  now `trible-migrate <PILE> <SUBCOMMAND>`, with the same subcommands and
  arguments. The command implementations now live in the library, and each
  binary references only its own commands, so `trible` no longer carries the
  migration code (about 1 MB smaller in a default release build).
- `trible-migrate <PILE> list` also counts records of each retired or legacy
  kind, unknown kinds (which `reframe` refuses), and legacy branch heads.
  `branch-to-collection` leaves a branch's head in place, so that count does
  not fall after migrating.
- Canonical migration and refresh no longer require a host-wide opener check.
  Keep inputs operator-frozen for the whole run; retained identity/full-BLAKE3
  checks detect accidental changes but do not enforce immutability. Unchanged
  read-only and read-write hardlink openers are accepted. Preserve original
  authors, output audits, no-replace publication and source retention. Historical
  `lattice-v3` opener behavior is unchanged.

- `pile migrate canonical` strictly verifies already-native retired v8 MERGE
  and v9 DERIVE signatures and copies their exact frames as inert evidence,
  with physical occurrence/byte reporting and a full copied-prefix audit bound.
  No resealing, current membership promotion, refresh export, or permission to
  discard the original source follows from this preservation.

- Source-only ALPN31 candidate offers `pile net sync --walk-algorithm
  prefix|cached-riblt` (default `cached-riblt`, with explicit `prefix` retained).
  Cached symmetric discovery is refused
  for one-way-authorized incoming streams; outgoing one-way exchanges explicitly
  use prefix. No running daemon or saved selection is changed by this option.

- `pile net sync` speaks transport generation `/triblespace/pile-sync/30`
  and cannot sync with a 0.47 daemon, which speaks generation 28; upgrade
  every daemon of a cohort together. Its `reconciled with peer` line counts
  a collection when its last push was confirmed or its last receive landed
  whole since the previous pass, and the telemetry `repair` subject reports
  no active count, since host health records the ends of pushes and
  receives rather than the ones in flight.

- Telemetry worker labels have no 32-byte limit; the maintenance worker label
  refuses control characters like the network one. The legacy branch-name
  reader in `pile migrate branch-to-collection` decodes the retired 32-byte
  layout from raw bytes instead of through `ShortString`.

- Selected collection compaction consumes its exact preflight selection without
  repeating the filter or blob walk. Report scan, selection and copy phases,
  plus retained blob payload bytes (not total framed output size).

### Added

- Source-only offline `pile migrate canonical` and `canonical-refresh`: strict
  deployed `/32` verification, exact-author foundation resealing/refresh,
  unchanged source BLOB/AUTH frames, explicit original-only cache accounting,
  fresh no-replace publication and stdout-only dry runs. Historical codecs are
  CLI-private, not runtime replay compatibility. No live cutover is performed.

- `pile net sync` records where it listens in the pile's own configuration
  collection, under its key (`selection::write_sync_addresses`), at start
  and whenever its endpoint is bound elsewhere; a socket bound on every
  interface is recorded as loopback. A process that opens the pile with the
  key, such as a foreground reader, reads it (`PeerConfig::daemon`) and
  reaches the daemon with no peer configured.

### Removed

- `pile net sync --peers`. The daemon's peers come from the pile: the keys
  that signed a selected collection's records and its grant-chain keys, then
  the providers the DHT those peers seed finds.
- `pile net identity --bind`. The ticket it printed was for `--peers`, which
  no longer exists; `identity` prints the node id.
- `pile net sync --collection`. Sync reads the sync selection register from
  the pile's own configuration collection under its key, activates every
  selected collection at start, and activates newly selected ones while it
  runs; it prints `selected collections: N` at start and when the set
  changes.
- `pile net sync --direction`. A collection flows to a neighbour exactly when
  this side admits it to read; a pile that should not sync a collection does
  not select it.
- `pile net sync --held-walk-interval` and `--held-walk-threads`, with the
  held-set walker they configured.

### Added

- `pile migrate <PILE> shortstring-to-utf8 <COLLECTION> [--pinned HEX]...
  [--anchored HEX]... [--key KEY] [--dry-run]` appends the
  `Handle<UTF8String>` twin of every old `ShortString` fact in a collection's
  current view, in one commit its WRITE policy must admit. Old ids come from
  the declaration hex (pinned: the hex itself; anchored: derived with the
  ShortString encoding id, kept as a constant), new ids from the hex and
  `Handle<UTF8String>`. Nothing is deleted or rewritten, a re-run writes
  nothing, and undecodable values are counted and listed.

- Expose `maintenance::Driver`, native target selection and operation-boundary
  events for caller-owned stores. The CLI uses the same driver; dropping a tick
  cancels its work without leaving a detached worker. Process CPU observations
  are available through `process::process_cpu_ns`.

- `pile compact --drop-collection NAME_OR_FULL_HANDLE` leaves selected collections
  and their resident descriptor descendants behind in a fresh destination. This
  explicitly enables reachability GC, including raw orphan removal, while keeping
  proofs, WANTs, pins, shared payloads and conservative opaque-frame references.
  Absent handles and missing or ambiguous names fail before creating output.
  This local copy policy does not revoke grants or prevent future synchronization.

## [0.47.0] - 2026-10-01

### Changed

- `pile collection attach <pile> <parent> <kind>` registers an attached
  collection (`succinct`, `rank9`, `entity-id-set`, `latest`, `lww`, `bm25`,
  `path`); `derive` keeps only `nvfp4`. `maintain` and `maintain-all` open the
  pile as the signing key, carry an attached collection's parent and attach
  what the carry leaves; the maintenance order follows a parent and a named
  sibling as it follows a source. `search` reads the attached cover as the
  `--key` it is given and reports the source foundations it does not reach.
  The listing, `show` and `log` name attached collections and their MAPs, and
  `pile verify` and `pile diagnose` count MAP records.

### Added

- `pile collection rederive <pile> <collection> <member>... [--key]` derives
  named source members of a derived collection again and publishes each
  result no leaf already names as another leaf, replacing none: the explicit
  supplement to a leaf known to be bad. It prints how many leaves it added.
  `maintain` and `maintain-all` never do this on their own: a member with a
  leaf whose image is here and reads, or can be fetched, is not derived
  again, whoever derived it, and a derived collection carries its own leaves
  instead of mirroring its source's merges. They open a plain pile, which
  cannot fetch, so a member whose leaf's image has not arrived, or whose
  bytes here do not read, waits for it rather than being derived again, and
  a key the derived collection does not admit carries it and does not count
  as a failed selection. A carry, a root's too, leaves out a held node whose
  bytes do not read and reports nothing about it; a read that takes that
  node fails naming it, and `pile diagnose check` finds it.
- `pile collection search --key <path>` names the key whose merges and
  attachments the read believes; a named key that does not load is an error.
  Without it the default key (`TRIBLESPACE_KEY`, else `self.key` beside the
  pile) is used when it loads. With no key the read believes no attachment
  and searches nothing, and says so; with a key that has no usable
  attachment here -- none is signed by it, or their bytes are not here -- it
  says that, naming both causes, and asks for `--key` naming the maintaining
  key or for maintenance with this one.
- `pile migrate SRC lattice-v3 --into DST [--dry-run] [--allow-absent]
  [--attached-mapping ID]`: the lattice v3 cutover filter. It keeps every
  COMMIT of every generation, proofs, WANTs, pins and unknown frames; leaves
  behind every MERGE and the DERIVEs of mappings that become attached
  (Succinct, Rank9, EntityIdSet, latest, LWW register, both BM25 mappings,
  PathSummary) or are deleted (ReferenceSummary, by its literal ids); keeps
  DERIVEs of the semantic and stored-vector NVFP4 indexes, of unrecognised
  mappings and of collections without a resident descriptor; and keeps only
  the blobs the kept state reaches by the conservative walk. It refuses a
  source another process holds open, reads it read-only, and checks the
  result through the fold without a host key: a believed foundation whose
  payload is not resident is listed and refused unless `--allow-absent`.
  `--dry-run` prints the same report without writing. `--root HANDLE` and
  `--roots-from FILE` (a handle list or a collection environment file) keep
  blobs something outside the pile opens, such as the descriptor of a
  collection no kept record names; the report lists the roots not resident
  in the source and every resident descriptor of a collection some frame
  names that is left behind. Counts are of records: one held in several
  frames counts once. A descriptor naming a mapping without a tagged
  algorithm keeps its DERIVEs, as an unrecognised algorithm does. Retired
  capability proofs are carried and counted (`capability proofs carried:`).
  A blob the walk reaches of which no occurrence matches its hash, whether
  a kept record, a root or another blob names it, makes both runs refuse
  (the real run writes nothing) unless `--allow-corrupt`, which sets it
  aside: not copied, named under `corrupt blobs:`, and counted apart in the
  blobs, roots and readability lines. A valid blob named only by a damaged
  word of it cannot be reached and is left behind, which is why refusing is
  the default; `--allow-absent` does not accept corruption.
- `pile net sync --bind <ip:port>` binds the endpoint to exactly that socket
  and prints `bound: <ip:port>[ <ip:port>...]` on stderr at startup;
  `pile net identity --bind <ip:port>` also prints `ticket: <ticket>` for a
  daemon bound there, so two daemons can be given each other's tickets before
  either starts; it refuses port 0 and the unspecified addresses, which name
  no socket the daemon will have. After each pass `pile net sync` prints one plain stderr line
  per peer it completed collection repair with: `reconciled with peer
  <endpoint id hex>: <n> collections`.
- `pile net sync --health-collection <handle>` (with `--health-key`) and
  `pile net health --collection <handle>` report into and read from an
  explicit existing health generation instead of the reporting key's own
  `swarm-health` generation, whose identity is a function of that key. The
  health views are attached to the generation (a Succinct archive and an LWW
  register) and have no policy of their own, so every reader of a shared
  generation attaches the same handles.
- `pile collection init --root <key> --root <key> --threshold N` mints a root
  collection whose READ and WRITE policy is a quorum over the listed public
  keys; no signing key is needed, because a descriptor is content, and root
  order does not change the handle. Without `--root` the command still makes
  the signing key the single direct root.
- `pile collection maintain` and `maintain-all` end every completed pass, a
  quiet one included, with one plain stdout line after that pass's
  `maintained` lines: `maintenance pass <n> done in <secs> s: targets <t>,
  maintained <m>, published <p>, failed <f>`. `<n>` counts passes since the
  command started, `<t>` the selected targets, `<m>` the hops that
  maintained (one `maintained` line each), `<p>` the hops that published a
  MERGE, DERIVE or MAP, and `<f>` the failed selections. A pass that errors
  prints no line, and under `--watch` a poll that sees no relevant change
  runs no pass.

### Changed

- A command opens the pile as a host, the key it signs with, exactly when
  what it does depends on which MERGEs the fold believes: `pile collection
  maintain` and `maintain-all` (with or without `--watch`) and `pile net
  health` publish merges, and `pile collection search` and `pile net
  dashboard` read through them. A store believes only its host's MERGEs. A
  root carry on a store opened as no key, or as another key, fails with
  `HostMismatch` instead of publishing merges nothing would believe, and so
  does a derived collection's carry. Every other command
  opens with no host: those that sign records (`init`, `derive`, the grants,
  `adopt`, `pile net sync`), because a COMMIT, DERIVE, grant or descriptor is
  admitted by WRITE and never by the host, and those that only scan or copy
  them (`list`, `show`, `log`, `adopted`, `compact`, `migrate`, `diagnose`,
  `verify`).

- `pile net dashboard` opens as the key `--key` names, else as the default key
  when it loads, else as no key, which it names in a warning; a named key that
  does not load is refused. It draws the host's driven joins as solid edges
  and its joins still waiting for an input's support as dashed ones; another
  key's MERGE draws no edge and no member. The resident arc and the
  "resident" counts cover the COMMITs and DERIVEs naming a collection: MERGEs
  are still counted, but they never replicate, so an absent merge result is
  nothing missing.

- `pile diagnose conflicts` fails only when one key names two results for one
  MERGE input set: a host believes only its own MERGEs, so that is its own
  computation disagreeing with itself. Different keys naming different
  results for one join are two private lattices, and a DERIVE locator with
  several outputs is several leaves; both are counted and neither fails.

- `pile net sync` uses Peer-owned hydration and latest-snapshot network
  publication. Ready payload downloads no longer trigger an intermediate
  serving rebuild each; replication selection and its default are unchanged.

- Use the command's existing durable key for sync transport, health and
  telemetry, and for maintenance work and its local telemetry endpoint.
  Remove `--health-key`, `--telemetry-key` and maintenance `--telemetry-node`.
  `sync --health` enables private reporting; `--health-collection HANDLE`
  enables reporting into an existing destination admitting the same key.
  Telemetry remains opt-in by destination, with unchanged worker/session
  scopes and no automatic grant or key creation.

- `pile collection migrate` is now `pile collection adopt`, and
  `pile collection reconcile` is now `pile collection adopted`. The old names
  both borrowed a word that already meant something else here: `migrate` is the
  format migration under `pile migrate`, an irreversible semantic boundary with
  its own identity, and `reconcile` belonged to the branching model collections
  replaced. The pair now says what it does -- `adopt` carries committed content
  into a collection, `adopted` answers whether everything has been -- and the
  two stay separate because a carry reports what it wrote, not what the target
  was missing, so a partial carry looks exactly like a finished one.

- `pile compact --drop-drained RETIRED=CURRENT` (repeatable) leaves a drained
  generation behind, with every collection derived from it, after checking
  that every commit of RETIRED is present in CURRENT; it refuses otherwise
  and names the gap. The report says how many frames stayed behind.
- `pile compact` leaves behind a retired equation frame whose current signed
  twin is present, in every retired framing, and says how many it left; the
  endorsement migration writes the twins, compaction sheds the originals.
- `pile migrate <PILE> endorse-unsigned-equations` also reads the retired
  witness-bound MERGE/DERIVE frames, verifying the old signature over the old
  transcript before restating the equation under the migrator's key.

- Replace `pile collection adopt` with `pile collection adopt`, which carries
  many sources into one target — `--from` repeated, `--siblings` for every
  same-named generation, or a `--plan` file of `source -> target` edges — and
  whose dry run is the default. The dry run reports NET NEW, the records the
  signing key would actually append, where adopt printed its source count: a
  figure identical on a first run, a second run, and under the wrong key. It
  also reports how many of those writes would add no content the target lacks,
  which is what the wrong key looks like before it is used. Nothing is chosen
  silently: a signer the target does not admit as a writer, a source that does
  not share the target's name, and source content the source's own policy never
  admitted each stop the run until the operator says which they mean. After
  `--apply` the pile is re-read and every carried pair asserted present, and
  the merge-then-compact discipline is stated rather than assumed.

- Prove containment in `pile collection adopted <pile> <collection>` source by
  source against the generation the caller resolved, rather than grouping by
  name and comparing against whichever member holds the most records — a basis
  that reads a half-finished migration as finished, because mid-drain the
  retired generation is still the largest and the new one's content is a subset
  of it. `--from` names the sources explicitly and `--list` prints the content
  handles that are absent. The pile-wide sweep additionally reports how many
  collections hold commits under no name it can read; those are in no name
  group, so nothing else in its output accounts for them.

- Reuse a dashboard's final projection after unchanged scoped-input checks,
  avoiding repeated historical-header queries without a report catalogue.
  Age the original result independently; time reversal, future-sample arrival,
  changed evidence and unavailable inputs force fresh queries. Generated
  controls compare full query results across clock boundaries and count work.

- Scope watched collection maintenance to each hop's actual stored dependencies.
  Unchanged independent chains skip upkeep and census work; descriptor misses,
  new receipt support, proof-component changes and in-flight arrivals still
  trigger the affected work. Dependency order and canonical maintenance are
  unchanged; retained state contains raw observations, read interests and attempt
  scheduling, not interpreted collection answers.
  Failed attempts retain their existing retry opportunity on any selected-input
  wake; this does not add a retry clock for provider or runtime state changes.

- Retain the CLI's serial Core feature selection conservatively, pending a
  matched-input comparison of `triblespace-core/parallel` enablement. The
  feature-off runs had a 70.15-second median, but their pile copy differed from
  the feature-on input by 111,616 bytes; this comparison does not isolate the
  feature's effect. With the same feature-on binary and pile copy, three rotated
  unchanged-maintenance passes had median wall times of 77.31 seconds with
  `RAYON_NUM_THREADS=1` and 102.21 seconds with the default pool. The latter's
  actual thread count was not recorded. All nine passes published zero bytes;
  they neither measure useful catch-up work nor identify a responsible phase.
  Faster large-Pile first-touch validation likewise did not establish a
  whole-pass improvement. Runtime CPU quotas remain a separate deployment
  choice. This corrects the earlier controlled-comparison and twenty-thread
  descriptions without changing code, features, binaries, or worker settings.

- Add `union_matches_insertion_reference`, run with and without Core's parallel
  feature, to compare one heap-backed interleaved-key union with direct insertion.

### Added

- Add opt-in `pile net sync --telemetry-collection --telemetry-key`
  aggregate reporting to an existing admitted source collection. Successful
  reconciler landings, inbound GET serving, actual repair/publication activity
  and one process-CPU scope remain separate; failed observations stay unknown.
  No implicit replication selection, authority, upkeep or flush is added.

- Add opt-in maintenance telemetry in an existing authorized collection:
  process CPU, outer-hop/pass activity and elapsed work, successful local
  MERGE/DERIVE insertion calls, and successful passes with no such calls.
  Keep record census, physical appends and skipped polls distinct. Reports
  have an explicit endpoint/worker, fresh session and bounded boundary cadence;
  no descriptor, grant, sync selection or scheduler change is implicit.

- Add test-only counted maintenance diagnostics for two independent chains:
  idle/unrelated change gating, unchanged-chain revisits after selected-source
  or proof changes, and receipt support growth without projected membership growth.
  Production scheduling and publication behavior are unchanged.

- Embed a live GORBIE colony-work dashboard behind the default `dashboard-gui`
  feature. Terminal and notebook query the same explicitly selected resident
  telemetry collections; no external renderer process or inventory scan.
  Keep overview details collapsed, show CPU only for process scopes and render
  measured directional links separately. A generated resident-pile fixture
  exercises the actual reader and headless renderer without opening live data.

- `pile collection derive PILE SOURCE entity-id-set --attribute ID` registers
  the canonical projection of an attribute's GenId values. Ordinary `maintain`
  and `maintain-all` dispatch it without changing the source's SimpleArchive
  COMMITs; timestamps and receipt assertion IDs are not projected values.

- Cover current descriptor-based AUTH in the physical compaction CLI tests:
  duplicate frames collapse without changing a delegated proof, its capability
  blobs, or the permissions observed after reopening the destination.

- Add the optional `succinct-cuda` feature and explicit
  `--succinct-backend cpu|cuda` selection for collection maintenance. CUDA uses
  the same descriptor and raw bytes for DERIVE and target MERGE, with canonical
  CPU retry on returned backend failures. CPU remains the default. Device and
  shared-memory reservation are caller obligations; this does not catch OOM.

- `pile collection maintain-all` schedules explicitly selected targets and
  their source dependencies in upstream order. Shared dependencies run once;
  foundational sources are ensured without an unnecessary base-archive merge.
  Both maintenance commands accept multiple targets and `--watch`, retaining
  one pile and reacting to snapshot changes, including proofs and definition
  residency. Generic AUTH has no expiry timer.
  Fresh descriptor handles work before their first equation is published.

### Changed

- Focus `pile net dashboard` on reported worker backlog, activity, stage/backend,
  payload throughput and resource effort. Remove arbitrary blob samples and
  `TRIBLESPACE_DASHBOARD_GUI`. Missing/stale measurements remain unknown;
  session-compatible counters produce rates without inferring link capacity.

- Gate maintenance watch passes on the preceding pass's raw store interests,
  including descriptor/capability-definition misses, per-collection census,
  source records and exact blob acquisitions. Exact target selections ignore
  unrelated pile writes; name lookup remains a whole record-index interest.
  Relevant before/after changes retain one bounded catch-up pass, so concurrent
  input is not hidden by the post-work baseline. No WANTs or semantic result
  cache are introduced; proof changes remain conservatively component-wide.

- BM25 search queries the stored shard cover directly. It no longer serializes
  a temporary index union, rebuilds singleton indexes, or loads every document
  into a snippet catalog; snippet lookups run only for selected results.

- `pile collection maintain` and `maintain-all` order independent selected
  targets deterministically from the actual signing author's public key.
  Shared dependencies still run once, upstream first. Input order and repeated
  target arguments do not change the schedule; the collection merge plan and
  signed record format are unchanged.

- Use `/triblespace/pile-sync/26` for the combined AUTH-v5 and witness-bound
  equation epoch. MERGE/DERIVE dense tags 6/7 carry 288/224-byte bodies and
  signatures bind exact input-record fingerprints. Retired unsigned and
  payload-only signed tags are not accepted as current endorsements;
  COMMIT bytes and signatures are unchanged.

- Extend the existing `endorse-unsigned-equations` command to both retired
  payload-only epochs. Plan small covers of actual admitted input records;
  preserve total support without enumerating every exact-subset alternative
  or recomputing payloads. Require resident outputs, not historical input
  payloads or metadata. Report new endorsement records, already-covered
  equations, missing/cyclic witnesses, missing outputs, unauthorized producers,
  and malformed/invalid old signed frames independently. Preflight the full
  planned overlay, including newly closed already-stored authorized records;
  direct functional and ordinary commuting-square conflicts abort before any
  append, and newly closed support feeds back into the same worklist. Preserve
  collection/entity/payload IDs and historical frames; retries append only newly
  covered support. Other resolvable work may be appended while missing
  dependencies still produce a nonzero exit.

- Issue AUTH-v5 proofs for invoke-only, non-expiring `grant-read` and
  `grant-write` requests; remove generic TTL/mode flags. Existing resource policy
  identities remain unchanged. This is not an automatic reissue of older
  bounded or application-specific grants.

- Maintenance dispatch recognizes the concrete semantic-index mapping, not
  just its NVFP4 representation. The default search-enabled CLI includes that
  mapping; unsupported algorithms are reported without guessing their meaning.

- `pile compact` no longer refuses a pile that holds frames of a kind this
  binary does not know. They are carried exactly, by their own length, and the
  report counts them and their bytes; migrating or dropping old records stays
  an explicit, separate operation (JP, 2026-09-13).

### Fixed

- Keep dashboard reader failures in payload-free categories. Backend error text
  and source chains can contain bearer blob handles and must not reach warning
  frames, terminal/notebook renderers, or sampler shutdown errors.

- `pile net sync` and collection maintenance handle Unix SIGINT and SIGTERM
  before opening their writable pile. Stop cancels the in-flight async work or
  idle wait and closes normally, including `maintain[-all] --watch` under a
  service manager. Non-Unix keeps Ctrl-C handling. Synchronous CPU/store work
  cannot be preempted, and no flush loop or shutdown grace timeout is added.

- BM25 search reads the index support already realized in its snapshot, even
  when new source commits await maintenance. Snippets use that same support.

- Accept uppercase hexadecimal recipient keys in collection READ/WRITE grants,
  matching the exact public-key spelling emitted by `pile signing-key init`.

### Added

- Add `pile net dashboard <PILE>` with a default terminal renderer and a
  `--gui` handoff to `gorbie-cluster-health`. Both consume the same immutable
  report and expose exact local blob/equation/WANT evidence alongside bounded
  observer counters without initiating repair or writing the pile.

- Add explicit `pile migrate <PILE> endorse-unsigned-equations` with an exact
  `--collection`, an existing `--signing-key`, and optional `--dry-run`. Require
  target WRITE in one frozen snapshot, skip unresolved output/witness routes,
  and append deterministic witness-bound equations without rewriting old bytes or
  claiming to recover their original producer. Identical retries append
  nothing and no equation is recomputed.

- Add read-only `pile verify <PILE>` to recheck every physical native
  COMMIT/MERGE/DERIVE signature and AUTH proof's signatures without resident
  dependencies, a signing key, or collection-policy admission. Definition-based
  action attenuation and application restrictions are outside this byte-only
  audit. Report unsigned legacy equations and opaque
  records as unchecked; blob hashes and legacy chains remain the separate
  `pile diagnose check` audit.

- Add local `pile net health` and opt-in `pile net sync --health-key` reporting
  as timestamped facts in a private collection. Distinguish missing, stale,
  and future reports from fresh observations without initiating any network
  probe.

- Add explicit `pile net sync --collection HANDLE` activation for
  collection-scoped repair. Repeat `--collection` to activate more than one
  exact descriptor.

### Changed

- Pass the explicitly loaded signing key through collection and local health
  maintenance so newly materialized MERGE/DERIVE equations carry its signature.
- Show MERGE/DERIVE authors in raw record inspection and verify their signatures
  alongside COMMITs in explicit `pile collection log` output.

- Let health readers select `--max-age SECONDS` (default 180, or
  `TRIBLESPACE_HEALTH_MAX_AGE_SECS`). Reports carry only `created_at`;
  legacy producer expiry annotations do not affect freshness.

- Name the new `LATEST_STATES_MAPPING_V1` algorithm in collection inspection,
  replacing the retired unshipped observed-only mapping name.
- Let each repair request carry bounded native READ(C) proofs only as cold
  bootstrap input. Same-session admission uses self-contained
  collection-scoped proof evidence pinned locally; newly supplied proofs land
  inertly and can authorize only a later retry, without companion blob WANTs.
  Direction now governs only collection repair, so all modes continue to
  publish, serve, and acquire exact H-addressed blobs. Signed COMMITs repair
  independently of WRITE admission; receivers derive activation locally and
  publishers need not hold their own grant.

### Removed

- Remove the unshipped `pile net inventory`, `pile net status`, team capability
  command family, team-scoped sync arguments, and blob mirror mode.

### Superseded during development

- Add `pile net inventory <PILE>`, a read-only probe that prints the bound team,
  canonical `/14` inventory generation, and count/root pair for PEER evidence,
  collection records, capability proofs, and blobs. Sampling fails closed if
  any sync-visible component or the team scope changes while the manifest is
  built.

- Add `pile migrate <PILE> seed-artifact-offers [--dry-run]`, an explicit,
  idempotent migration which recovers local OFFER intent from one frozen native
  collection-record and blob observation. It follows resident recursive
  closure only for strictly signed COMMIT dependencies, offers only direct
  MERGE descriptor/result and DERIVE target/output artifacts, skips and counts
  missing references without WANTs, and fails before writing on corrupt
  candidates.

#### Changed

- Keep team bootstrap one-step while separating transport from synchronization
  authority. `team create` now issues distinct CONNECT and SYNC_TEAM founder
  proofs; `team invite` delegates from two explicitly named parents and writes
  one strictly bounded, versioned artifact containing both bundles in fixed
  order; and `team join` verifies both completely before its first append-only
  store write. The artifact marker was minted with `trible genid` as
  `888807EA9891D3187A83408578CDD21B`.
- Port legacy branch migration and collection inspection to immutable,
  independent READ and WRITE policies. `--authority` is the direct root of
  both policies (defaulting to the signer); migration validates before target
  registration and preserves the exact legacy data, metadata, and entity ids.
- Use direct proof IDs throughout `team create`, `invite`, `join`, and `show`.
  Keyless claims hold semantic restrictions, native `K0 (S C K)+` proofs hold
  principal delegation, and invites carry the complete bounded proof bundle.
  Accepted claims and proofs are stored directly and remain exactly selectable
  without an auxiliary retention collection. Team roots live in private,
  durable key files instead of depending on secret material printed once to a
  terminal. `team join` takes the expected team root separately from the
  bundle, so an invitation can never nominate its own trust root.
- `pile net status` and `pile net sync` now require explicit
  `--connect-proof` and `--sync-proof` IDs under one `--team-root`, load both
  exact claim closures, and verify them for the local endpoint before
  networking. `sync` exposes only semantic
  policy—`--direction bidirectional|read-only|write-only` and `--blobs
  demand|mirror`—plus bootstrap routes and lifecycle bounds. Pairwise PATCH
  reconciliation is the epidemic exchange; there is no broadcast wake plane.
- Remove the separate `pile net custody` and `team replica` command families.
  The single team inventory now reconciles PEER evidence, collection records,
  capability proofs, and optionally blobs; durable operation WANTs observe the
  local record union and Demand blob WANTs remain exact authenticated fetches.

## [0.41.4] - 2026-05-17

### Fixed
- **`parse_peers` and `pile net pull <REMOTE>` now normalise
  inbound `EndpointAddr`s** via
  `triblespace_net::dot_stripped_endpoint_addr`. Tickets
  minted by older / unpatched peers can carry the dotted
  FQDN form embedded in their relay URL; we'd otherwise
  hand that dotted URL back to iroh's connect path and
  trip the receiving-side WAF. Pre-strip at the CLI
  boundary so the rest of the stack only ever sees
  HTTP-canonical URLs.

### Notes
- The matching outbound fix (so tickets we *mint* are
  dot-free) and the connection-reuse fix that resolves
  the "connect-loop" perf issue in pulls live in
  `triblespace-net 0.41.4`. See
  `triblespace-net/CHANGELOG.md`.

## [0.41.3] - 2026-05-17

### Fixed
- **Inherits trailing-dot fix from triblespace-net 0.41.3.**
  iroh's default relay hostnames were getting WAF-rejected
  because the trailing FQDN dot propagated into reqwest's
  `Host` header. Sandboxed `pile net sync` / `pile net pull`
  invocations now talk to iroh's default relay infrastructure
  without tripping WAF deny rules. See
  `triblespace-net/CHANGELOG.md` for the full story.

## [0.41.2] - 2026-05-17

### Fixed
- **`pile net sync --peers <EndpointTicket>` now actually
  bypasses discovery** for the supplied tickets. Previously
  (0.41.1) the sync command parsed tickets and threaded
  their `EndpointAddr` through to `PeerConfig.peers`, but
  the gossip / DHT bootstrap path inside `triblespace-net`
  used only the bare `EndpointId` for connect, falling back
  to iroh's discovery to find the addresses. As of 0.41.2,
  the ticket addresses are seeded into iroh's address
  lookup via `triblespace-net`'s new
  `StaticAddressLookup`, so the bootstrap connect resolves
  locally — no pkarr publish or DNS roundtrip needed.

### Notes
- This closes the "tickets work for pull but not sync"
  asymmetry from 0.41.1. Both commands now behave the same
  way w.r.t. ticket addresses.

## [0.41.1] - 2026-05-17

### Added
- **`pile net identity` prints an `EndpointTicket`** in
  addition to the bare pubkey. Carries only the id at
  identity-time (no relay/direct addrs); use the richer
  ticket printed by `pile net sync` at startup for
  direct-dial scenarios.
- **`pile net sync --peers <STR>`** accepts `EndpointTicket`s
  (the rich form, `endpoint…`) in addition to bare hex
  pubkeys. The address info is decoded but only the id is
  threaded into gossip bootstrap for now — address-cache
  seeding for sync's gossip path is a follow-up.
- **`pile net pull <REMOTE>`** accepts an `EndpointTicket` as
  the `<REMOTE>` argument. End-to-end discovery-free: the
  address info is threaded down to iroh's
  `Endpoint::connect`, so the pull works in
  sandbox / corporate-proxy environments where iroh
  discovery is blocked.
- **`pile net sync` prints a rich `EndpointTicket`** to
  stderr once the iroh endpoint is online (from
  triblespace-net's host loop) — id + relay URL + direct
  addresses. This is the form to share with a remote peer
  for direct dial.

### Notes
- `iroh-tickets 0.5` added as a dependency for ticket
  parsing.

## [0.41.0] - 2026-05-16

### Changed
- **Iroh family bumped 0.97 → 0.98** via `triblespace-net`
  0.41.0. Replaces the 0.40.3 Cargo.lock-shipping workaround
  with a real upstream resolution: `iroh-base 0.98` no longer
  pins to the broken `ed25519-dalek 3.0.0-pre.1`. See
  `triblespace-net/CHANGELOG.md` for details.

No surface CLI changes; same commands, same env vars, same
output.

## [0.40.3] - 2026-05-16

### Fixed
- **Ship `Cargo.lock` in the published crate** so
  `cargo install trible --locked` resolves a known-good
  transitive dependency tree. The 0.40.2 publish accidentally
  omitted the lockfile (workspace gitignores it; the publish
  clone had none); fresh resolution then picked
  `ed25519 v3.0.0` (released 2026-05-03) against
  `ed25519-dalek 3.0.0-pre.1` (hard-pinned by
  `iroh-base 0.97` via `=3.0.0-pre.1`), and the pair don't
  compile together — `ed25519::pkcs8::Error::KeyMalformed`
  became a tuple variant in `ed25519 3.0.0` but
  `ed25519-dalek 3.0.0-pre.1` still uses it as a unit
  variant. The shipped lockfile pins a working combination.
- `trible 0.40.2` is yanked from crates.io.

No source changes from 0.40.2 — same TLS-platform-verifier
fix carries through. The iroh upstream pin will eventually be
fixed by a `triblespace-net` bump to `iroh 0.98` or later
(both `iroh-base 0.98` and `1.0.0-rc.0` pin pre.6/pre.7,
which compile against `ed25519 3.0.0`). Deferred since the
lockfile fix is the minimum-disruption resolution.

## [0.40.2] - 2026-05-16

### Added
- **`tracing-subscriber` initialised at `main()` entry**, gated
  on the standard `RUST_LOG` env var via `EnvFilter`. Default
  filter is `warn`, so the CLI is quiet without configuration;
  `RUST_LOG=triblespace_net=info trible pile net sync …` lights
  up the auth handshake + per-op events introduced in
  `triblespace-net` Unreleased. Output goes to stderr so it
  doesn't interleave with command output on stdout. The
  `tracing-subscriber` dep was already declared in
  `Cargo.toml`; this commit wires it through.

## [0.38.0] - 2026-05-07

### Removed (breaking)
- **`pile net sync --topic` flag.** The gossip mesh is now
  identified by `TRIBLE_TEAM_ROOT` directly — every team has
  exactly one gossip mesh, derived from its identity. Users no
  longer pick + coordinate a separate topic string with
  invitees. Migration: drop the `--topic` flag from any sync
  invocation; the mesh topic is now always the team root
  pubkey. Falls back to single-user team-of-one (the node's
  own pubkey) when `TRIBLE_TEAM_ROOT` isn't set.

## [0.37.0] - 2026-05-06

### Added
- `team show <CAP_HEX>` — chain-walk diagnostic for a single
  capability. Prints each level (subject, issuer, scope,
  expiry, sig blob handle, cap blob handle) plus a
  signer-matches-issuer check at every step. Bounded by
  `MAX_DEPTH = 32`; embedded parent sigs at depth `N>0`
  render with `(embedded in level above)` rather than a
  separate handle. Complements `team list`'s summary view —
  use `show` when `list` reports a cap is present but a
  connection still fails.
- `team show --verify <PUBKEY_HEX>` runs `verify_chain`
  against the given team root and prints `✓ VERIFIED` or
  `✗ FAILED — <VerifyError>`. Same code path the relay's
  `OP_AUTH` uses; the result is the local-side rehearsal of
  what a real connection attempt would produce. Reads
  `TRIBLE_TEAM_ROOT` env var by default;
  `--expected-subject` overrides the default leaf-subject
  check for subject-substitution detection.
- `--version` / `-V` flag — basic CLI hygiene; prints the
  binary's `CARGO_PKG_VERSION` and exits.

### Changed
- `team list` now sorts capabilities by expiry
  soonest-first, surfaces `(revoker, target)` pairs for each
  verifiable revocation, and includes branch-scope details
  when a cap was issued with `--branch`.
- `team {create, invite}` echo the cap's expiry timestamp
  in the printed output so the operator sees rotation
  deadlines without an extra `team list` call.
- `pile net {sync, pull}` now read `TRIBLE_TEAM_ROOT` and
  `TRIBLE_TEAM_CAP` env vars consistently; missing-env
  diagnosis goes through `pile net status`.

### Documentation
- `README` documents `pile net` and `team` subcommand groups
  alongside the existing `pile branch` / `pile blob` /
  `store` sections.

## [0.36.0] - 2026-04-28
### Added
- `team` subcommand group for capability-based team management:
  - `team create` mints a fresh team root keypair, signs the founder's
    self-cap with admin scope, prints the team root pubkey + SECRET (to
    archive offline) + cap handles + the cap's expiry timestamp.
  - `team invite` issues a sub-cap to a teammate, delegating from the
    running node's own cap. Optional `--branch <BRANCH_HEX>` (repeatable)
    restricts the cap to specific branches.
  - `team revoke` issues a team-root-signed revocation against a pubkey,
    cascading transitively through any chain involving the revoked key.
  - `team list` audits the pile: per-cap details (issuer → subject,
    PERM_*/branches/expiry — sorted soonest-expiry-first) plus the
    `(revoker, target)` pairs for each verifiable revocation.
  - `team show --cap HEX` walks one chain end-to-end and prints
    each level (subject, issuer, scope, expiry, sig blob handle,
    cap blob handle, signer-matches-issuer check). Bounded by
    `MAX_DEPTH = 32`; embedded parent sigs at depth N>0 render
    with the `(embedded in level above)` label rather than a
    separate handle. The diagnostic deep-dive for "why is this
    cap rejected" — complements `team list`'s summary view.
  - `team show --verify <PUBKEY_HEX>` runs `verify_chain` against
    the given team root and prints `✓ VERIFIED` or `✗ FAILED —
    <VerifyError>`. The same code path the relay's `OP_AUTH`
    uses, so the result mirrors what a real connection attempt
    would see. Reads `TRIBLE_TEAM_ROOT` env var by default;
    `--expected-subject` overrides the default check (leaf cap's
    own subject) for subject-substitution-attack detection.
- `pile net sync` / `pile net pull` now read `TRIBLE_TEAM_ROOT` and
  `TRIBLE_TEAM_CAP` env vars for multi-user team operation; without them,
  fall back to single-user team-of-one (`team_root = signing_key.verifying_key()`).
- `pile net status` diagnostic subcommand: prints the node id, team
  root, and self_cap that the running peer would present on
  `OP_AUTH`, annotated with their source ("from TRIBLE_TEAM_ROOT"
  vs "single-user fallback" vs "NOT SET — remote will reject"). For
  debugging stuck-auth scenarios in one shot.
### Changed
- Pile-sync wire protocol bumped to v4 (`/triblespace/pile-sync/4`):
  every connection's first stream must be `OP_AUTH` presenting the
  caller's cap-sig handle; the server walks the chain back to the
  configured team root and either accepts (subsequent streams gated by
  the verified cap's scope) or rejects. Branch- and blob-level scope
  gates: `OP_LIST` / `OP_HEAD` filter by `granted_branches`, while
  `OP_GET_BLOB` / `OP_CHILDREN` reject blobs outside the reachable set
  from allowed heads (closes the raw-hash bypass).
- `team list`'s revocations section surfaces full `(revoker, target)`
  pairs, not just a count.

## [0.35.0] - 2026-04-18
### Added
- `pile branch reflog` command to list historical branch head updates (including tombstones) stored in a pile file.
- `pile branch journal` command to scan a pile for all branch update/tombstone records and report the latest state per branch id.
- `pile branch set` command to CAS-update a branch head to a specific branch-metadata handle (useful for recovery).
- `pile diagnose locate-hash` to scan raw pile bytes and report where a blob handle appears (header vs payload references).
- `pile net {identity, sync, pull}` subcommands for distributed pile sync over iroh (gossip + DHT + QUIC), built on `triblespace-net`.
### Changed
- `pile diagnose` is now a subcommand group (`check`, `locate-hash`) instead of a single command.
- `pile branch stats` now defaults to a fast path that reports accumulated content bytes and accumulated triple count from blob metadata (`length / 64`) without materializing commit payload tribles.
- `pile branch stats --full` retains the previous deep scan behavior for unique triples/entities/attributes.
- `trible` now lives in the `triblespace-rs` workspace as a first-class member, sharing the `Cargo.lock` with `triblespace-core` / `triblespace-net` / the facade. Dev experience: a single `cargo test --workspace` run exercises CLI, library, and protocol tests together.
### Fixed
- `pile create` now explicitly touches the target path before `Pile::open`. `Pile::open` stopped auto-creating files at triblespace-core 0.32.1 but the CLI hadn't been updated to match; `pile create` on a fresh path returned `No such file or directory`.
- `branch pull` does the same touch-before-open when the local pile is a fresh path.

## [0.12.0] - 2026-02-09
### Changed
- Updated CLI dependencies and replaced `rand` with `getrandom` for generating random ids and ephemeral signing keys.
- `pile branch create` now mints branch ids with `genid` (high-entropy random ids) instead of `ufoid` (time-prefixed ids).

## [0.11.1] - 2026-02-08
### Changed
- `pile branch list` now prints `id head name` for easier column alignment.

## [0.11.0] - 2026-02-08
### Added
- Initial changelog with Let's Changelog format.
- `pile merge` command to merge source branch heads into a target branch.
- Integration tests for `genid` and `pile list-branches` commands.
- `pile create` command to initialize new pile files.
- Note that `touch` on Unix can also create an empty pile file.
- `pile put` command for ingesting a file into a pile.
- `pile put` now memory maps the input for efficient ingestion.
- `pile get` command to extract blobs from a pile by handle.
- `pile blob inspect` command to show blob metadata like timestamp and size.
- `pile list-blobs` command to enumerate blob handles in a pile.
- `pile list-blobs` output now uses built-in `Hash` formatting.
- `pile diagnose` command to check pile integrity.
- `pile diagnose` now verifies that all blob hashes match.
- `pile diagnose` now exits with a nonzero code when corruption is detected.
- `pile migrate` command to apply idempotent pile metadata migrations.
- `pile migrate ... branch-metadata-name` migration to upgrade legacy branch-name metadata to `metadata::name` (LongString handle).
- `store blob list` command to enumerate object store contents.
- `store blob put` command to upload files to object stores.
- `store blob forget` command to remove objects from object stores.
- `store blob inspect` command to display metadata for remote blobs.
- `store blob get` command to download blobs from object stores.
- `store branch list` command to list branches in an object store.
- `pile branch create` command to create a new branch.
- `pile branch delete` command to delete a branch via a tombstone record.
- `branch push` and `branch pull` commands to sync branches with remote stores.
- Tests for branch creation and branch push/pull using a file object store.
- Logged an inventory task to provide a structured command overview in the README.
- Structured command overview in the README.
- Logged inventory tasks for inspection utilities, shell completions, progress reporting, and migrating to the published `tribles` crate.
- Renamed the future `store delete` command to `store forget` in the inventory.
- Step-by-step quick-start example in the README.
- `completion` command to generate shell scripts for bash, zsh, and fish.
- Test ensuring `pile blob list` outputs the exact handle for ingested blobs.
- Optional metadata output for `pile blob list`.
### Changed
- Versioning is now aligned with `triblespace` releases.
- Updated consolidate E2E test commits to pass optional metadata explicitly.
- Renamed `id-gen` command to `genid` to align with the GenID schema.
- Expanded `AGENTS.md` with sections from the Tribles project and a dedicated
  inventory subsection.
- Expanded crate metadata with additional keywords and categories.
- Removed explanatory comment about crate metadata from `Cargo.toml`.
- Increased default maximum pile size to 16 TiB.
- Fixed `pile put` compilation issues when using memmap.
- Renamed `pile pull` to `pile get` to avoid confusion with repository commands.
- Reworded inventory note about import/export commands to clarify blob
  transfers to piles and object stores via dedicated subcommands.
- Simplified `Pile::open` error handling now that `OpenError` implements
  `std::error::Error` upstream.
- `pile list-blobs` output uses lowercase hex instead of uppercase.
- `pile branch list` output now includes name and head commit in addition to the branch id.
- Pile commands reorganized under `branch` and `blob` subcommands.
- Store commands reorganized under `branch` and `blob` subcommands.
- Simplified file ingestion using `anybytes::Bytes::map_file` and removed
  the `memmap2` dependency.
- Split CLI command groups into modules under `src/cli`.
- Organized pile and store command implementations into submodules matching the CLI hierarchy.
- Consolidated pile-only branch commands under the `pile branch` subcommand.
- Rewrote README with a friendlier tone and clarified command list.
- Corrected pile file extension in README quick-start example.
- Deduplicated blob handle parsing across CLI modules.
- `pile blob put` and `store blob put` now print the blob handle after
  ingestion.
- Split CLI integration tests into smaller modules for readability.
- `pile create` now creates parent directories if they do not exist.
- Updated to latest `tribles` crate and imported required store traits.
### Removed
- Completed work entries have been trimmed from `INVENTORY.md` now that they are
  tracked here.
- Removed completed inventory item for crate metadata expansion.
- Removed inventory note for shell completions now that the feature exists.
- Removed note from README suggesting `touch` can create empty piles.
- Removed inventory entry for the old `diagnose` command now that the feature is
  implemented.
- Removed inventory item for the `pile list-blobs` command now that the feature
  exists.
- Removed inventory note for the `store blob forget` command now that the feature
  exists.
- Removed inventory notes for `store blob get` and `store blob inspect` now that those commands are implemented.
- Removed inventory note about `anybytes` helper integration.
- Removed stray `.orig` backup files from `src` and `tests` directories.
- Removed inventory note for a README quick-start example now that the section exists.
- Removed inventory note about offering an option for the `completion` command to write scripts directly to a file.
- Removed inventory entry for enhancing `pile blob list` with optional filtering.
