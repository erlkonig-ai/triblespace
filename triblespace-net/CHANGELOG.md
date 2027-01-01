# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- A cached RIBLT cell prefix follows the latest snapshot instead of being
  copied for each one. Publishing a changed component scatters its difference
  into the whole prepared prefix of its predecessor. When no exchange leases
  that predecessor, its cells move on and are updated in place: no chunk is
  copied and nothing past the old 65,536-cell inheritance cap is dropped and
  prepared again. While an exchange does read it, the new generation shares
  its chunks and copies only the ones the difference writes into (and one a
  transport view still holds). Chunks are shared by reference count instead
  of being frozen read-only, so a view no longer costs an `mprotect`. A
  generation whose cells moved on prepares them again from its own source if
  it is read later. The latest generation now keeps every cell it has
  prepared, bounded by the largest exchange the process has run for that
  component. `INHERITED_CELLS` is gone.

- `Peer::subscribe_snapshots()` exposes the peer's latest frozen backing-store
  snapshot. Subscribers can retain earlier snapshots while refresh and
  incoming landing publish newer ones. Shutdown ends the stream.

- `Repairing` and its snapshots forward keyed COMMIT and AUTH inserts, keyed
  reads and `RecordDelta`'s keyed replay methods, so `Covered<Repairing<_>>`
  admits the keyed claims a plain `Covered<PileFile>` admits. Before, the
  replay methods' empty defaults hid every keyed claim from coverage through
  the custody store. The sync wire is unchanged: nothing here sends or
  receives keyed records over the network.

- Shallow hydration fetches a record's blobs only once the store's coverage
  believes that exact record. Before, every signature-valid COMMIT and DERIVE
  in a selected collection named its references, so a source could make a
  reader keep up to 64 GiB per reference for records no WRITE grant admits. A
  held-back record names its descriptor, and the policy definitions admission
  waits on are roots too; a later proof or a landed definition admits it from
  the store, also after a reopen. A collection joining the selection asks for
  its awaited definitions even on an unchanged snapshot, and a descriptor or
  definition leaving the blob view withdraws the payloads it admitted.
  `ReplicationStats::pending` counts the roots one tick named: payloads can be
  named a tick after admission reads what it waited on.

- A walk whose driver panicked ends unconfirmed instead of running on in the
  books, where it kept its collection's next walk with that peer from starting.

- A peering request is never dropped: while 1,024 frames wait for a peer, its
  `recon/1` is read no further, instead of leaving the requests on it unanswered.
  The asker waited for such an answer, and asked nothing else for that
  collection, as long as the connection stood.

- Opening a stream ends after 60 s: a walk stream with its tag and Open frame, a
  request stream once its permit is taken, and the request a walk's blob fetch
  writes. A peer that allows no more streams held them, and the walk of its
  collection, as long as the connection stood.

- A walk in which nothing moves ends after about a minute (60 to 80 s), whatever
  it waits for: the peer's LANDED or FIN, this side's own landing, a blob.
  Before, it waited for the peer's end as long as the connection stood. A landing
  or a blob fetch that takes longer keeps its walk by moving: a side whose own
  moved on says so every 20 s in the new empty `walk/1` frame PROGRESS (`0x0d`),
  which settles nothing. A frame kind that is not understood was always skipped,
  so the ALPN stays; but a peer without it that lands for over a minute in
  silence has its walk ended here, and starts what it was fetching over. A walk's
  blob fetches end with it.

- A peer that refused a peering request is asked again on the same connection,
  two minutes later at the earliest, when a place is free or a swap draws it.
  Before, it was passed over as long as the connection stood, so a refuser that
  did not hold the collection, and so kept no note of the request, was never
  reached on it.

- A peering request or invitation nobody answered no longer holds its place
  while the connection stands. When a collection's swap comes due (every ten
  minutes) it is taken back with an UNPEER, be it one of the five asked-for
  places, the reserved one or an invited inbound place. The answer is still
  owed, so nothing else for the collection is sent to that peer on the
  connection before it.

- `telemetry::sync::Publisher` is the sync producer custody used privately:
  open it on an existing source collection with a signer and worker label,
  account reconcile ticks with `reconciled`, and append one sample per subject
  with `publish` at the caller's cadence. Records and errors are unchanged.
  `telemetry::process_cpu_ns` moved here from the trible crate with it.

- A delayed connection close cancels only walks on that connection. Walks,
  queued grant requests and peer accounting on a replacement survive. Prefix
  agreement is reused only on the connection that confirmed it, so a restarted
  peer never inherits an old base; the wire and ALPN are unchanged.

- `/triblespace/pile-sync/36`: a cut-off cached RIBLT exchange resumes where
  it stopped. Each host keeps the raw peer cells it received, verbatim as
  RIBLT_CELL frames, keyed by profile and the peer's announced root (never by
  peer identity), within a 64 MiB budget, oldest evicted first. RIBLT_ROOT
  gains a resume flag (41 payload bytes); a flagged ROOT promises one
  RIBLT_RESUME (`0x0c`: held:u32, root hash32, count:u64) once the peer's ROOT
  is heard, and the peer sends no cell before it. The sender starts its cells
  at `held` exactly when the root is its own and `held` is below the cell
  bound, otherwise at 0; the receiver applies the same rule and rebuilds its
  residual from the cached cells against its own current cells. Cells are kept
  only from an exchange that was cut off before decoding, and dropped after
  success or a failure of the exchange's own. Generation 35 is refused at the
  handshake.

- Cached RIBLT sender cells are stored as their canonical RIBLT_CELL wire
  frames (57 bytes, framing included, instead of 48 native bytes; an inherited
  65,536-cell prefix grows from 3 MiB to about 3.56 MiB) and leave the cache in
  runs of up to 64 cells as one immutable `anybytes::Bytes` view of the mapped
  chunk. A full chunk is frozen read-only before it is viewed; a viewed partial
  chunk is copied before its next write. `SendStream` gains `write_owned`, an
  owned-buffer, cancel-safe partial write: the default copies through
  `poll_write`, and the iroh adapter hands the buffer to noq's
  `write_many_chunks`. Per-cell re-encoding and copies on our side are gone;
  noq may copy and coalesce small chunks and can retain larger owned chunks
  (holding the mapped chunk until it releases them); QUIC encrypts in user
  space, so this is not kernel zero-copy. The wire is byte-for-byte unchanged and the ALPN stays
  `/triblespace/pile-sync/35`.

- One-way typed Prefix offers (COMMIT/DERIVE and grant walks, offer profiles
  2/3) now get coarse HAVE receipts in a cold exchange: the receiver
  acknowledges a whole offered subtree with one HAVE when its original typed
  pin (record bodies; for grants, the proofs its grant index judged and
  indexed) or retained G holds exactly that subtree, and the writer prunes the
  whole branch instead of collecting one HAVE per leaf and resending the
  bodies. The peer delta proof (grafts, unlanded values, grant stand-ins) is
  never custody evidence, the latest snapshot still decides single leaves
  only, and References still never send or accept HAVE. A HAVE beneath an
  already acknowledged prefix is not repeated. The privacy contract changes
  from noninterference to protecting contents: equality may reveal that the
  receiver holds exactly the offered set under a prefix, never data the writer
  did not send. No ALPN change: a writer already accepted HAVE at any exactly
  offered prefix and pruned on the commitment alone, with or without an
  agreement.

- `/triblespace/pile-sync/35`: one walk per direction for data, with nothing
  to configure. A data tree (COMMIT, DERIVE, References) walked both ways is
  cached RIBLT, one walked one way is Prefix (the offer profiles 2/3, or
  profile 0 for References). `PeerConfig::walk_algorithm` is removed, and an
  incoming OPEN asking for a two-way Prefix walk of data is refused with a
  logged warning instead of being accepted. Grant walks are unchanged: they
  stay Prefix as the one deliberate exception. The ALPN changes because the
  accepted wire semantics narrow: 35 is 33 minus two-way data Prefix. It skips
  34, which is a different, deployed and rejected profile (carried agreed
  tree, asymmetric RIBLT roles). No live deployment.

- Grant gossip by participation, in the unreleased ALPN33 candidate: one
  passive mechanism for the grants over every resource R, with no routing by
  resource kind. A grant over R is shown to every node that takes part in R
  (R's roots, the keys named on its delegation-valid grants, and the nodes
  peered for R) and to no other; nobody dials on a grant's behalf.
  - One incremental grant index per host, keyed R | proof id, holds the grants
    whose descriptor and definitions are resident, that start at one of R's
    roots, whose delegation is valid, and each of whose steps names an
    action. It is the only grant tree walked, listed or reported; a
    collection's authorization evidence stays as admission input only.
  - `recon/1` GRANT_ROOTS (`0x06`; 72-byte entries, at most 910 a frame)
    lists the root and count of R's grants for every R the peer takes part
    in, on open and on change, and replaces the digest exchange, whose kinds
    `0x02` to `0x05` are now skipped as unknown. A side takes listings of at
    most 256 resources it takes no part in per connection.
  - A grant walk is the Authorization kind of `walk/1` over any R, Prefix
    only; cached RIBLT is refused for it. The receiver skips a grant it cannot
    use, never failing the walk, and lands a kept one only once R's
    descriptor is resident and validates it, holding it meanwhile in bounded
    memory (256 per sender, 1,024 and 1 MiB in all) while one fetch brings
    every missing descriptor and definition. Skipped and pending grants never
    enter the agreement. At most 8 grant walks run per peer; every end is
    reported, and a failed walk opens again after a backoff of 1 s doubling to
    60 s on the same connection.
  - Collections no longer push grants: the schedule walks COMMIT and DERIVE
    (and references between Full neighbours), and the record root (version 6)
    no longer hashes the authorization evidence, so a new grant moves no
    record walk.
  - Health: `pair()` reads its grant part from the peer's standing listing,
    with no age. `HealthSnapshot::grants` reports per-resource agreement,
    walk ends and skipped, pending and retried grants, and
    `HealthSnapshot::named_unselected` (what this node was granted and does
    not sync) replaces `available`. `local_authorizations` and
    `remote_authorizations` are now grant-index counts, under the same
    attribute ids.
  - Discovery takes a collection's candidates from its participants, with one
    reserved neighbour place per collection for participants no connection
    reaches. Credentials are computed when sent; the subject index is gone.
  - The deterministic simulation's tap reads the resource each walk OPEN
    names and the entries of every GRANT_ROOTS frame, and can silence the walk
    streams of one kind while the connection stays up.
  - Disclosure widens: a participant of R, a WRITE grantee among them, sees
    every grant over R. A non-participant still sees nothing about R, and a
    peering counts only where this side sends R: a peer that may write C but
    not read it is listed and sent none of C's grants.
  - Bounds on what a peer can make a node do: at most 16 grant walks a peer
    opened run at once, and those over resources this side takes no part in
    are charged to the same 256-resource budget per connection as listings.
    A walk keeps a skipped or pending grant as a leaf without its bytes. A
    pending grant has only its descriptor fetched, its signatures checked
    once, after the cheap relevance checks; when all senders together fill
    the pending bounds the one holding the most loses its oldest.
  - Recovery: a confirmed walk keeps a retry already due and the backoff of a
    walk whose pending grant may still be given up; a definition found
    nowhere is asked for again on the backoff, not every second; a walk asked
    for while one over R runs opens again after the backoff; becoming a
    participant of R walks R again with every peer whose root differs. The
    grant index keeps its waiting state in PATCHes.
  No live activation; pre-redesign ALPN33 builds are a different candidate
  and are never mixed with this one.

- In the isolated occurrence-view candidate, advance each shared collection
  peer set from repeated append evidence, exact semantic deltas, or a full
  rebuild after physical-source replacement. Retain full-body collision checks
  and reuse each update's computed fingerprint for batch insertion. Duplicate
  physical copies do not become distinct peer items or semantic removals.

- Simplify the private ALPN33 cached-RIBLT wire: derive its SipHash key from
  OPEN without repeating it in ROOT, and replace cached DONE/LANDED with gated
  write-half FIN. Actual ROOT/body writes, exact proof and insertion/fetch debt
  remain mandatory; each side may half-close without waiting for peer FIN.
  Keep reset ownership until retirement and recheck late-body landing debt.
  All Prefix modes retain DONE/LANDED; ordinary pull Prefix still accepts
  post-DONE requests. No live rollout,
  backward-wire fallback, hydration or durability acknowledgement is implied.

- Isolated ALPN33 candidate: keep COMMIT and DERIVE in separate typed-view
  fingerprint roots and walks, with kind-specific source caches and agreement.
  MAP/MERGE remain local-only. Receive-side Current requires fresh successful
  COMMIT, DERIVE and AUTH completion; last-landed roots remain diagnostics.
  COMMIT/DERIVE eager bodies are the same full canonical kind32-prefixed
  bytes used by typed views and persistence, without a dense u8 wrapper;
  signatures cover the literal prefix and fingerprints cover the whole record. ALPN33
  remains the unreleased boundary from deployed32. No live activation.

- Source-only ALPN32: explicit one-way Records/AUTH Prefix offer roles in OPEN,
  exact offer-bound HAVE receipts and a 64-leaf speculative body window. Receipts
  use explicit leaf possession or immutable shared G, never private-prefix
  equality. New bodies return credit only after ordinary canonical landing;
  final root proof, LANDED, actual writes/finish and Task retirement still gate
  agreement. Two-way pull Prefix, CachedRiblt default/core and References are
  unchanged. No live activation or generic cold-subtree containment claim.

- Batch native collection-record PATCH updates at the serving-publication
  boundary. Validate removals and additions, including attached-value overlaps,
  before applying structural difference/union; no wire or admission change.

- Make `Algorithm::default()` and the walk scheduler prefer CachedRiblt for
  mutually authorized peers. Explicit Prefix opening and incoming selection
  remain supported; one-way authorization still uses Prefix. Source default
  only, with no ALPN change or live deployment.

- Add explicit Prefix/CachedRiblt ALPN31 OPEN selection. Cached mode requires
  mutual collection authorization and shares independently scoped flat
  Records/AUTH/References source generations, using actual PATCH updates and
  exact grow-only prefixes. Pin unchanged upstream RIBLT d0737aee with an explicit
  raw32 SipHash/mapping profile. Eager bodies, sparse pre-body native root proof,
  complete-write stop frontier and original landing/finish/retirement guards are
  independent. A local residual decoder bounds work inside cascades and validates
  arithmetic, mapping incidence and unique support; full COW source cardinality
  does not consume its difference budget. Prepared generations cap at 1,048,576
  cells; failures never mean success or a silent algorithm fallback. Candidate
  only; no deployment.

- Replace W8 child-array NODE exchange with uniform 73-byte SUBTREE payloads
  (depth, zero-padded prefix32, hash32, leaf-count:u64). Roots/leaves use that
  same format. Native PATCH differences omit prior agreed keys; independently
  held matching prefixes each announce once and prune remaining recursion.
  Separate peer-only reconstruction validates root and every commitment before
  typed landing completion and LANDED. The grow-on-demand proof limit is a real
  1,048,576-leaf delta ceiling, including matched roots; non-root held subtree
  inclusion enumerates keys. Connection-scoped sound agreement survives only
  successful actual writes/finish, with asymmetric-failure bookkeeping qualified.
  Generation 30 is unchanged; no deployed cohort or live scale claim.

- W8: one bidirectional `walk/1` exchange per collection/tree, with continuous
  FIFO deltas, authenticated subtree announcements, key-based value pulls,
  and a shared pinned-tree union only after both LANDEDs. Failure forgets
  agreement without retracting landed values. Retained exchange/agreement
  indexes use PATCH, including explicit attached-tree replacement. Locator
  state grows on demand to 1,048,576 entries; withheld-value demand retains
  its separate 32,768-entry bound. Trees beyond the locator budget fail
  explicitly; this is not unbounded synchronization. Generation 30 remains
  a source candidate, with no live rollout.

- Transport generation `/triblespace/pile-sync/30` (sync redesign, walk
  streams): each side pushes its collection trees, records, authorization
  evidence and, between two Full neighbours, the held set, on `walk/1`
  streams of its own, pruned by the receiver's HELD bitmaps; the receiver
  asks for the values it lacks, and its LANDED confirms the pushed root, so
  an unchanged tree is ROOT then DONE. A per-collection timer paces the
  pushes, two seconds after a local append and doubling to sixty, and a
  push that fails forgets its confirmed root. `recon/1` carries peerings and
  the grant exchange only; announcements, pull walks, walk numbers, End
  frames and the held digest are gone. Generation 29 (M13), which put one
  connection per peer with `recon/1` and `FIND_VALUE` on `dht/1` in place of
  the gossip wake plane and the `repair/0` session, announced and pulled on
  `recon/1`; it and generation 28 are refused at the handshake. Deploy a
  cohort together.

- Close a connection when its `recon/1` ends (JP's design question,
  2026-10-06). A connection carries exactly one `recon/1`, the dialler's,
  and a second one is a protocol violation. When it ends, because the peer
  ended it, it failed, or a writer waited 60 s for credit, the connection
  closes and its peerings and walks end with it. The candidate order picks
  the next neighbour, the same peer included, through a fresh dial no sooner
  than the order's next draw, so a peer that ends every stream costs one dial
  per draw instead of a loop of streams. The reopen machinery goes:
  `ConnectionTable::reopen_recon`, `ReconEvent::Ended`, `RESET_REPLACED`,
  `RESET_STALLED`, the per-stream order, and the peering frames resent when
  a stream ended.

- Serve at most `MAX_SERVED_PER_CONNECTION` (8, half the host's 16) request
  streams at once on one connection, as before af5f28e5, and keep the
  strangers' reservation that commit added. Neighbour connections take
  nothing from the strangers' share, so without a share of its own one
  neighbour holding its requests open until their deadline took every
  permit, and another neighbour's FIND_VALUE timed out.

- Keep a proof waiting for its descriptor while any key that delivered it
  stays connected. ff5c0e8f recorded only its first sender, so the proof
  was dropped when that sender left although a second sender of it was
  still connected, and nothing asked for it again. A waiting proof now
  records every sender and counts against each one's share of 256, so the
  per-sender bound still holds once the others leave; the bound of 1,024
  counts proofs.

- Delete configured peers (JP's content bootstrap, 2026-10-06).
  `PeerConfig::peers`, the routing table's configured seed
  (`RoutingTable::new` takes only the local key), `IrohTransport`'s route map
  and its memory lookup go. A host's peers come from its pile: the keys that
  signed a selected collection's records and its grant-chain keys, then the
  DHT those peers seed. `PeerConfig::daemon` names the key of the pile's sync
  daemon, a process's first contact when its pile names no peer: it is a
  candidate route, dialled at the addresses the daemon recorded in the
  pile's configuration (`selection::sync_addresses`, read by `Peer::new` and
  at a lazy peer's start) or through discovery by key.
  `IrohTransport::learn` gives the endpoint an address, `bind_with_endpoint`
  takes no configuration, `host::spawn` takes the daemon's addresses, and
  `HostStarted::bound` and `Peer::bound_sockets` read the sockets the
  endpoint is bound to now.

- Seed the DHT from the peers a pile's content names (JP's content
  bootstrap, phase 2). Every `recon/1` connection this node dialled, whose
  peer TLS authenticated as the key dialled, makes that peer a verified
  route, so the provider lookup of a collection's next candidate draw has a
  contact: a host whose only route is the signer of a record it holds finds
  the collection's other providers through that signer. An accepted
  connection makes no route, nor do the requests that arrive on it: any
  process can dial with a fresh key.

- Delete `ReconcileQos` and `ReconcileDirection` with the `inventory` module
  (sync redesign M13). `PeerConfig::qos`, the `qos` argument of
  `Peer::with_wiring`, `Peer::qos`, `HealthSnapshot::direction` and
  `ComparisonState::NotApplicable` go. Every host pulls what its neighbours
  announce, serves what its peerings admit and warms its active collections'
  descriptors; a pile that should not sync a collection does not select it,
  which is what read-only used to approximate.

- Delete the remaining retry machinery (sync redesign M13, design D7). The
  routing table keeps no configured set: configured peers start as ordinary
  candidate routes and are retained, evicted and failed like any other. The
  provider publisher keeps no retry set: a publication a remote rejected
  waits for its key's renewal, and `PublicationHealth::retry_pending`, the
  health record's `publication_retry_pending` and its dashboard metric go
  with it. The shared `RETRY_BACKOFF_*` constants go; the reconciler's WANT
  backoff and the publisher's topology backoff keep their one-to-sixty-second
  values as their own constants, and a failed route still cools down for 60 s.

- Delete the gossip wake plane (sync redesign M13, design D3, D7). The
  vendored `iroh-gossip` crate, the `wake` module and its relay,
  `Transport::WakePlane` and `collection_wake_plane`, the simulator's
  `SimWakePlane`, `HostStarted::wake_plane`, `Peer::wake_plane` and
  `examples/collection_wake_probe.rs` go, and with them the repair queue the
  wake path fed: signed-origin participants and their leases, per-target
  failures and their backoff, the periodic re-enqueue of failed targets, and
  the descriptor-holder rediscovery schedule. Announcements on `recon/1` are
  the only trigger of a pull, so a host syncs a collection only while its pile
  selects it. Drawing a collection's candidate order looks up its DHT
  providers, at most `ALPHA` lookups at a time, and an answer that changed
  them is drawn into the order once it is exhausted.

- Announce each selected collection's root on `recon/1` (sync redesign M8).
  ANNOUNCE goes to the collection's neighbours this side sends to, on one
  timer per collection that waits two to sixty seconds: a local append
  resets it, a pull landing does not, and a completed pull resets it once.
  An equal announcement spares its sender that interval. A different one
  starts a record pull from its sender and gets one immediate reply, which
  is never answered; the root of the last completed pull from a neighbour
  ends a comparison like an equal one. A record pull is the records and
  authorization walk, and an announcement carries the record root such a
  pull walks, which leaves held blobs out. Announcements keep a peered
  connection from going idle.
- Pull walks on `recon/1` replace the `repair/0` session (sync redesign M9).
  Each side pulls what it lacks in its own walk of one collection's records,
  authorization evidence or held references: the responder pins a snapshot
  at the walk's open, the puller descends where digests differ, leaves carry
  key and digest, and the puller fetches only the values its live store
  lacks. Values land through one landing task per host, which publishes the
  serving snapshot and acknowledges each walk; a walk completes when its
  count proof closes, all its values landed and no proof stayed deferred,
  and a deferred proof fetches its resource's descriptor inside the walk. A
  walk is numbered per peer, collection and kind, and frames or
  acknowledgements of an ended walk are dropped. A walk ends after 60 s
  without progress; a `recon/1` writer that gets no credit for 60 s ends
  the stream, which closes its connection. The landing
  task also reobserves the store every 2 s. The repair session's pass caps,
  inventory cursor, buffered delta and in-session READ bootstrap go with it.
- Exchange grants on `recon/1` (sync redesign M10). On every connection, and
  whenever it changes, each side sends the digest of the proofs it holds
  naming the other. A side whose own proofs naming itself differ asks, and
  the sender answers with the proofs naming the connection's authenticated
  peer, at most `MAX_PROOFS_PER_EXCHANGE`, once per digest and connection.
  Received proofs, peers' credentials among them, are kept only if they name
  the receiver or the sender: they land when their held descriptor validates
  them, wait in memory while it is not held (`HealthSnapshot::available`
  lists their collections), and are dropped otherwise. The definitions they
  name are fetched over `blob/1` from the sender, then from their root and
  delegated keys among connected peers, and so are those a refused peering
  waits for. A proof waits in memory only if its signatures hold. The host
  dials the subject of every grant its key signed.
- Full neighbours compare held sets (sync redesign M11, design 2.9).
  `Peer::set_replication` in Full mode keeps held sets for its collections
  (activation no longer does) and sets the full flag of their peerings; a
  changed mode goes out as PEER_FLAGS. Between two neighbours that both set
  it, an announcement also carries the sender's held digest, the Merkle root
  of the blobs it holds in the collection, and equality includes it. A
  different digest starts a reference pull, and the reply to it the reverse
  one; the digest a completed reference pull walked ends a comparison as an
  equal one does. Demand and Shallow neighbours get no digest. The
  collection root (`wake_root`, version 4) leaves held blobs out, and so
  does the health manifest.
- A reference pull fetches what it walks (sync redesign M11). A blob the
  peer holds in the collection and this side's held set lacks joins that
  set: one already resident is noted held as it is, another is first fetched
  by hash from that peer over `blob/1`. A failed fetch leaves the pull
  incomplete. The reconciler's hint windows go, and with them
  `ReplicationStats::inventory` and `inventory_pending`; in Full mode the
  reconciler fetches direct roots as in Shallow mode. The wake path no longer
  starts reference pulls.
- A proof whose insert fails no longer aborts the drain of network evidence.
- `collection_read_bootstrap_proofs` and its `CollectionReadBootstrapError`
  are removed with the in-session READ bootstrap. A reader's proofs reach a
  server as the credentials of its peering request, which the server keeps
  when they validate.
- Peer per collection on `recon/1` (sync redesign M7). A host asks up to five
  candidates for each collection its pile selects and accepts a request only
  for a collection it selects, from a key that passes READ or that sends and
  passes WRITE. Refused requests are remembered per connection and invited
  once a credential, a definition, a proof or the selection admits them.
  Candidates are grant-chain keys and owners, READ-passing ones first, then
  DHT providers, in an order shuffled by a fresh salt at each pass. Peerings
  appear in `HealthSnapshot::peerings`. Wake and repair still move the data.
- `CollectionAuthorizationEvidencePatch::reader_is_admitted_by` returns the
  `QuorumOutcome` and is public, beside a new `writer_is_admitted_by`. Both
  name a bound policy definition this reader lacks as `Undefined`, as well as
  the definitions the supplied proofs stopped at. Serving and the READ
  bootstrap still admit only on `Met`.
- DHT lookups send `FIND_VALUE`: one request per hop returns the responder's
  closest verified routes and its provider hints, so no `PROVIDER_GET` round
  to the final replicas follows `FIND_NODE` routing. Neither operation is sent
  or served any more; `protocol::op_find_value` replaces `op_find_node` and
  `op_provider_get`. Requesters still check every hint's token. A lookup
  that finds no verified hint while some request failed or was still
  unanswered when its window closed reports itself incomplete.
- Requesters rank candidate providers by `keyed(salt; key || provider)` under
  a salt each draws once and never sends, instead of by the provider's public
  XOR distance from the key, which a provider could grind an identity for.

- Telemetry labels (`worker`, `role`, `backend`, `stage`, `path`,
  `compiled_backend`) are `Handle<UTF8String>` with ids derived anew from the
  same anchors; old samples stay under the old ids. `telemetry::observe` takes
  a blob reader and skips labels whose text is not resident.

- Add explicit `shutdown_and_join` for `Peer`, `Leech` and the started host.
  Withdraw serving, close future host activation, revoke retained acquisition
  capabilities, stop the transport and join its runtime thread. The caller
  still cancels outstanding acquisitions and closes its own storage separately.

## [0.47.1] - 2026-10-03

- Warm recognized names and resource-policy definition blobs for explicitly
  pull-selected collections, including empty collections, with bounded host
  ownership, typed extraction and pre-body byte limits. Passive snapshots,
  ordinary exact reads and resident-only stores retain their semantics.
- Require core 0.47.1 with the mapped archive buffer repair.

## [0.47.0] - 2026-10-01

- Raise the reconciler's shared exact-fetch request window from four to eight.
  Keep the original round deadline, cancellation ownership, service-class
  rotation, serial landing and retry rules. Eight leaves nominal headroom below
  the sixteen process-wide exact-body receive slots, not reserved capacity or a
  throughput/memory guarantee. The separate 64 GiB aggregate temporary backing
  budget and 1 MiB shared scratch are unchanged. Extend the existing deadline
  and cancellation fixtures beyond two windows of work.

- Acquisition (`Peer::acquire`, `Leech::acquire`, `PeerSnapshot::get`)
  treats a local copy whose bytes do not read -- a pile lists it, its bytes
  fail validation -- as absent: it asks other holders, and the verified bytes
  land beside the damaged ones and are read from then on. It used to answer
  from the damaged copy and fail reading it. The acquiring half of
  `PeerSnapshot` now needs `BlobStoreMeta` on the store's snapshot.

- `Peer` and `Leech` answer `AsyncBlobStoreAcquire::acquires_remotely` with
  `true`: they ask the network for what is not here, so derive scheduling
  may take a failed fetch of a leaf's output as current unavailability.

- `PeerConfig::bind`: bind the production endpoint to exactly one local
  socket (`None` keeps iroh's default sockets). The host thread hands back
  `HostStarted { wake_plane, bound }` and `Peer::bound_sockets` reports the
  sockets bound. The reconciler's selected collections are a PATCH set.

- Transport generation `/triblespace/pile-sync/28` and wake version 5: sync
  exports foundations only. The record PATCH, its summary, served nodes,
  incremental updates and hydration roots carry COMMIT and DERIVE records
  (with capability and authorization records as before), never a MERGE; a
  client refuses any leaf that is not a COMMIT or DERIVE. The blob component
  of repair is the store's
  held set, replacing the budgeted in-publication scan
  (`collection_blob_inventory` is gone): no scan budget, no revisit of a
  whole closure on blob arrival. A blob a peer reports in C's held set is
  recorded when the hint arrives, before the acquisition window filters it, so
  it is held in every replication mode. Generation-27 peers and version-4
  wakes are refused. Collection AUTH evidence is judged by core's
  `descriptor::validate_proof_evidence`, the predicate the held set's proof
  seeds use too.

- Extend collection repair to records, scoped AUTH and a positive resident-blob
  PATCH through new opcode `0x0E` on ALPN `/triblespace/pile-sync/26`;
  retired repair opcode `0x0D` is rejected, while unchanged bearer/DHT clients
  remain compatible. All summaries contribute to the
  opaque root. A bounded passive local scan constructs partial readable closure.
  Separate 128-node inventory passes retain progress across successful RPCs;
  changed roots restart validation above the last visited key, then wrap.
  Bounded hint windows preserve unattempted work and advance serviced cohorts
  past unavailable prefixes, wrapping only after a completed inventory pass.
  Progress is independent of payload acquisition. Full hydration now
  fetches positive known handles in the bounded parallel exact-H window; remove
  speculative recursive DHT probes and reference-summary filtering. This does
  not certify complete residency, semantic references or decryption authority.
  Semantic health compares record/AUTH evidence independently of inventory
  changes, preserving real stall grace without treating cache differences as
  divergence.

- Replace collection-participant DHT advertisements with authority-key and
  ordinary descriptor-provider gossip bootstrap. Contacts do not imply READ
  authority or participation. Randomized periodic latest-root offers suppress
  redundant local emissions. Version-isolated neighbor messages let the host
  defer relaying for repair, then offer its actual serving root or forward the
  original signed contact within a bounded fallback. Latest per-origin state
  coalesces by root; equal direct-neighbor evidence suppresses replay only when
  every known neighbor matches. Equivalent signed origins share repair load.
  Retry healthy-subset discovery fairly with bounded owned work,
  cancel discovery on deactivation, and retain confirmation after failed repair.

- Retry transiently failed collection participants under their original lease
  and bounded backoff, even while another replica remains reachable. Failure
  never renews that lease, and no healthy candidate still triggers discovery.

- Preserve shared connections after valid collection READ refusals or
  unavailable replies. Malformed replies still invalidate the connection;
  refusal cannot cancel another collection's in-flight stream.

### Added

- Expose bounded inbound GET activity/completion/byte counters in host health,
  and successful verified landing bytes plus optional observed exact backlog
  in `ReconcileStats`. Shared WANT/root landings count once; failed puts and
  local hits add no received bytes. Protocol, scheduling and durability remain
  unchanged; these are operation counts, not unique availability coverage.

- Add `peer::Leech<S>` for locally writable foreground stores which acquire
  exact blobs without constructing or advertising the pile's serving inventory.
  Reuse the existing store traits, PeerSnapshot and bearer path; ordinary Peer
  publication/serving semantics and backend durability remain unchanged.

- Add opt-in demand, shallow, and full acquisition policy to the external
  `Reconciler`. Shallow hydrates selected structural collection-record roots;
  full streams their aligned recursive references with bounded speculative
  work and fair rescan passes. Explicit WANTs have their own service turn;
  implicit dependencies create no WANT records, and all bytes use the unchanged
  H-only bearer path.
  Proof possession alone never selects a collection or grants semantic admission.

- Add opt-in `triblespace_net::handoff` tracing across Iroh acceptance,
  socket registration, forwarding, and host dispatch. Stream/opcode events
  require trace level and never include request payloads or blob capabilities.

- Add collection-scoped anti-entropy over one direct stream. Each request
  may carry native READ(C) bootstrap proofs and, once admitted from pinned
  local proof evidence, pins the exact product of the native record and
  collection-scoped authorization-evidence PATCHes. Authorization repair
  carries complete self-contained proof bytes only and collection repair never
  transfers blob bytes. The record PATCH contains signature-valid exact-C
  COMMITs independent of WRITE admission.
- Add stock `iroh-gossip` wake subscriptions keyed by a domain-separated image
  of the collection handle. A 145-byte nonce-v4 signed origin wake carries one
  opaque repair root and accelerates the same bounded participant repair path;
  sampled periodic anti-entropy remains authoritative.
- Service durable `Blob(H)` requests through collection-independent exact
  provider lookup. Discovery uses the full-width domain-separated locator
  KDF(H), while H-bound endpoint tokens reject forged directory entries before
  dialing.

### Changed

- Replace the store-to-host observation FIFO with one coherent latest snapshot.
  The host derives provider and collection changes from its last processed
  PATCH-backed observation; outgoing root announcements coalesce as well.
  Keep authenticated incoming evidence on its bounded admission bridge.
  Peer now owns optional hydration, landing ready bodies before one final
  serving refresh instead of rebuilding the inventory after each blob.

- Remove ordinary per-blob and repair-drain disk flushes and the reconciler's
  retained durable-answer mirror. Local put/refresh visibility precedes the
  explicit close persistence boundary; manual flush and close still propagate
  their errors. Keep selected-input readable membership and corrupt-primary /
  valid-duplicate semantics, without changing bearer verification or concurrency.
  Failed snapshot refresh now returns its existing typed error and withdraws
  the serving view; remove obsolete pending-flush health state.

- Preserve the existing `Blob<UnknownBlob>` and its cached handle through
  interactive, descriptor and bulk landing, avoiding reconstruction and a
  second content hash. Bind capability responses to the requested handle;
  wire validation and Pile first-read validation remain unchanged.

- Experiment with authenticated FIND_NODE progress feeding exact-H directory
  and body discovery in a shared ALPHA window. Reserve routing capacity and a
  final-replica directory sweep; bound and deduplicate speculative requests.
  Expiry cancels only routing, while caller cancellation owns all work. No
  wire, cache, authority, receive-limit or live-throughput claim changes.

- Bound exact WANT/direct-root fetching to an experimental four-wide window
  within the current service class and shared deadline. Land each completed
  body through serial local insertion; deadline expiry
  cancels unfinished requests without consuming the unstarted tail. Peer fetch
  futures own network handles and remain inert until polled. Recursive scans
  retain their serial path and sixteen-attempt allowance; no throughput gain
  is claimed before measurement.

- Make `ReconcileDirection` govern collection repair only. Native `Blob(H)`
  discovery, provider publication, exact serving, and durable WANT service are
  orthogonal bearer operations available in every direction.
- Replace team-scoped connection authorization and global inventory with
  immutable per-collection repair overlays. Collection repair discovery
  uses one endpoint-bound KDF(C) lease per active served collection. Exact
  content has a separate global KDF(H) directory populated from resident
  blobs; exact GET consults neither collection identity nor READ(C).
- Move the incompatible direct protocol, including descriptor-defined AUTH
  paths and witness-bound signed equations, to ALPN `/triblespace/pile-sync/26`. Anti-entropy is
  receiver-authorized by READ(C).
  Exact bearer GET instead uses a provider-first, requester-second mutual
  proof of H bound to both authenticated endpoint identities; raw H never
  crosses TLS, and returned bytes must hash to H. Unsigned remote derived
  artifacts are not mirrored.

### Fixed

- Apply bounded backpressure when inbound RPC request slots are occupied,
  instead of closing the shared connection and cancelling unrelated repair
  streams. The existing connection and active-request limits are unchanged.

- Reuse selected collections' fixed repair components and READ bootstrap
  witnesses when their observed raw inputs are unchanged. Missing descriptors
  and definitions remain dependencies; record-only changes preserve authority
  work, and bootstrap shares the existing evidence construction. Every fresh
  host observation still advances its unobserved blob reader for later peer
  requests. Signature, policy, and quorum checks remain unchanged.

- Retain a started full-scan source's finite startup window across new positive
  arrivals and request/deadline yields. Its second word no longer falls behind
  a newer source on every turn. Ordinary rounds and collection rotation remain
  independent; EOF, unavailability or the existing 128-word allowance releases
  the startup position. Partial local-word quanta respect the remaining startup
  allowance. No request quota, deadline or concurrency is increased.

- Let an idle exact-blob body yield the shared scratch buffer to unrelated
  receives. Sixteen admitted body futures share one bounded 1 MiB scratch
  buffer; temporary backing is accounted separately through the final returned
  `Bytes` owner. Configured receive-limit exhaustion fails promptly without
  invalidating the authenticated provider connection. Cancellation and truncation
  release their resources; wire, bearer proof, hash and caller-deadline rules remain.

- Do not hold an already verified blob provider behind a stalled sibling
  `PROVIDER_GET`. Exact-H discovery progressively schedules bounded provider
  attempts as hints arrive, sharing three slots with directory queries and
  retaining a 64-provider total attempt cap. Pending hints are XOR-ranked, but
  the transient attempted subset can depend on reply order; canonical
  collection discovery is unchanged. Three stalled in-flight operations may
  still exhaust the caller deadline. No token, hash, memory or wire rule changes.

- Reserve whole fetch-budget turns for eligible WANTs, newly observed missing
  direct roots, ordinary direct-root rounds, and recursive scans. An existing
  root backlog cannot consume every recursive-scan turn; new roots get one
  first-attempt priority without postponing frozen ordinary rounds indefinitely.
  Re-observation does not renew priority, and all-backed-off classes are skipped.
  The unchanged request deadline means several 30-second quanta may still pass
  before a fresh root or nested body gets service; this is not a latency bound.

- Keep missing subordinate-resource descriptors from hot-looping AUTH repair
  or starving independent collection records. AUTH retains an explicit
  incomplete result and a bounded share of each stream; immediate continuation
  requires actual ingested evidence, otherwise the ordinary periodic repair
  cadence retries. No blob acquisition or WANT is added to repair.

- Reopen a collection's stock-gossip topic through its configured and learned
  bootstrap routes when every repair participant is lost. Recovery shares the
  existing discovery backoff and does not promote generic configured routes to
  collection participants.
- Treat absence of an authenticated remote DHT replica as one topology outage,
  not as an independent failure of every resident provider key. The publisher
  preserves the complete pending set behind one exponentially backed-off probe
  and resumes immediately when a compatible peer appears; authenticated remote
  `PROVIDER_PUT_FULL` rejections retain their bounded per-key retry semantics,
  while a responder disappearing after `FIND_NODE` remains a topology outage.

### Removed

- Remove CONNECT/SYNC_TEAM exchanges, `StoreScope`, durable PEER routing,
  broad blob mirroring, the collection-scoped Full/disclosure forest, inline
  collection-repair blob transfer, and the global PEER/record/proof/blob
  inventory wire protocol from the network host.

### Superseded during development

- Add policy-independent collection-record delta mechanics for the forthcoming
  READ-authorized overlay: strict sparse-record framing and COMMIT signatures,
  collection matching, valued-PATCH intrinsic-id deduplication, and bounded
  monotone PATCH difference. Large gaps return a repair decision instead of
  a full-set flood; MERGE/DERIVE content validation and READ/WRITE decisions
  deliberately remain outside this evidence codec.

- Make both connection authorization phases mutual without another handshake:
  successful CONNECT and SYNC_TEAM responses carry the server's bounded proof,
  verified against the configured team, exact action/resource, current time,
  and expected TLS endpoint before the connection or inventory session is used.
  Startup now rejects local outbound proofs for another endpoint or atom, and
  pooled remote authority is discarded when its effective validity expires.

- Add one SYNC_TEAM-authorized, four-component inventory for a dedicated team
  store. Canonical BLAKE3 PATCH roots cover `PEER(team, peer)` evidence,
  collection records, capability proofs, and resident blobs. Root-pinned node
  requests and bounded blob ranges fail closed when an immutable snapshot is
  unavailable. Record and proof PATCHes authenticate their key sets while
  retaining key-validated canonical bodies as immutable leaf values.
- Add semantic reconciliation QoS. PEER, collection-record, and proof
  inventories always participate in pulls; `BlobReconcileMode::Demand` leaves
  broad blobs out while durable WANTs use authenticated DHT provider lookup
  followed by exact reads, and `Mirror` also traverses and fetches the complete
  blob inventory.

#### Fixed

- Renew the complete provider-key publication set on an eight-hour sweep under
  a 24-hour lease, interleaving additions and retries so neither can starve old
  keys. Local directory acceptance no longer masks failed remote publication.
- Bound exact provider directories to 64 endpoints per key and a provisional
  aggregate soft cap while allowing one endpoint to publish more than 1024
  distinct keys. Exact-key expiry cleanup cannot be blocked by unrelated stale
  memberships.
- Route provider PUT and GET through the full 256-bit derived key instead of
  one of 256 fixed global prefix targets. Provider publication now uses bounded
  exact soft leases and a fair exact-key scheduler over resident handles.
  Replace the prefix
  PROBE/BODY exchange with one exact `PROVIDER_PUT` and move the incompatible
  pile-sync wire protocol forward.

- Keep bearer blob handles out of provider-directory queries. `PROVIDER_GET`
  carries an opaque global locator derived only from the handle; its DHT target
  is global as well. The final provider-facing `GET_BLOB` also sends only that
  locator and exchanges endpoint-bound mutual proofs, never the raw handle.

- Report checked-refresh scope conflicts to nonempty exact-derived attachment
  before ticket discovery or mutation, while preserving the same serving-view
  cleanup as ordinary refresh. All speculative cover-member fetches now share
  one absolute interactive deadline instead of renewing it per member.

- Fail closed when freezing a peer snapshot after a physical store-scope
  conflict, and revalidate the scope before an older snapshot records a WANT
  or lands fetched bytes. An externally concatenated conflicting scope can no
  longer be hidden by the scheduler's lossy refresh surface.

- Reobserve externally appended pile bytes before enumerating any inventory
  component, and expose a replacement serving snapshot only after one batched
  admission flush succeeds. A bounded event queue applies backpressure between
  network walks and the synchronous store.
- Accept normal `InvokeAndDelegate` SYNC_TEAM proofs wherever Invoke is
  requested, while still rejecting delegate-only authority. Exact blob reads
  now require the same connection-local SYNC_TEAM session as inventory reads;
  CONNECT alone discloses nothing.
- Start one direct sweep period immediately on the first installed snapshot,
  then admit at most `K = 20` peers per 30-second period through a stable
  identity cursor with at most eight live walks. Isolate failures per peer,
  respect bounded backoff at period boundaries, bound dial and operation
  deadlines, and evict failed pooled sessions without retaining or repeatedly
  scanning an all-peer pending queue.
- Enforce direction policy at the data boundary: read-only peers neither
  serve local inventory nor blobs; write-only peers never pull, demand-fetch,
  or admit inbound readers as durable PEER evidence.

#### Changed

- Bound the shared outbound connection pool to 64 fully reciprocal
  CONNECT+SYNC_TEAM-authorized sessions. Successful sessions use deterministic
  LRU residency; capacity retirement preserves in-flight shallow connection
  leases, while failure and expiry evict only the exact observed generation.
  CONNECT and SYNC_TEAM now initialize one terminal singleflight session, so a
  canceled second exchange cannot remain cached as a live half-authorized
  connection.

- Build replacement serving snapshots from
  `StoreSnapshot::changes_since`: changed components alone are enumerated,
  unchanged immutable inventory PATCHes are retained before construction, and
  every installed snapshot still carries fresh Blob access. A missing prior
  snapshot forces a conservative full build.

- Make provider-cover directory admission purely aggregate and work-conserving.
  Receivers now bound only live shard count and total live memberships; one
  provider may use all otherwise-free capacity. Replacement admits the exact
  `(directory - old shard + candidate)` weight, including at either boundary.

- Replace collection-evidence gossip, exact receipt RPCs, and the separate
  custody replica protocol with one periodic inventory anti-entropy path.
  Authenticated pairwise PATCH reconciliation is the epidemic exchange; the
  publisherless inventory-generation wake and iroh-gossip side plane are gone.
  Operation WANTs observe matching receipts through the local indexed
  collection-record union after refresh.
- Replace the split peer configuration with `PeerConfig { peers, team,
  connect_proof, sync_proof, qos }`. CONNECT admits the transport, then exactly
  one SYNC_TEAM exchange selects disclosure authority for that connection.
- Move pile sync to ALPN `/triblespace/pile-sync/14` for the incompatible
  reciprocal authorization and provider-cover protocol. Retain exact
  `GET_BLOB`, bounded inventory authorization/manifest/node/blob-range
  operations, and bounded `PROVIDER_PROBE`, `PROVIDER_BODY`, `PROVIDER_GET`,
  and `FIND_NODE`.
- Use configured endpoint addresses only as bootstrap routes. Authorized
  sessions and synchronized monotone PEER evidence add routing candidates but
  never authority, liveness, residency, or retention claims. DHT referrals are
  not periodic anti-entropy targets and become verified routes only after a
  direct authenticated response.
- Replace one soft lease per offered artifact with a canonical team-scoped
  provider cover. Active `OFFER ∩ resident ∩ serving` keys form at most
  256 first-byte PATCH shards; changed roots transfer one strictly validated
  full-key body, while equal roots renew in O(1). Prefix leases replace one
  immutable shard atomically, retain the prior valid shard after rejected
  replacements, and expire when omitted. A bounded rotating prefix scan checks
  exact membership without duplicating every key in an inverse index. Exact
  Demand reads route through the bounded XOR DHT by team and prefix and
  content-check the authenticated transfer. Cover reconstruction now follows
  only OFFER or Blob-component changes, and clearing the serving snapshot
  immediately stops renewal; unrelated inventory churn no longer rehashes the
  full offer set.
- Pipeline up to eight independently authenticated PATCH node reads on the
  existing inventory protocol and admit their out-of-order responses through
  bounded item/byte batches. Empty replicas now overlap each fixed frontier
  window rather than paying one network round trip per node, while one
  synchronous store drain retains one durability barrier and strict
  pinned-root/count checks.
- Cache pinned inventory roots as independent component snapshots and reuse
  unchanged non-blob component `Arc`s plus the Blob component's BLAKE tree.
  Its access-bearing wrapper is refreshed even when the root is unchanged, so
  compacted mmap/Yard generations can retire immediately on snapshot install,
  without waiting for another manifest request. Partial churn no longer retains
  up to 32 whole store snapshots or duplicate Blob access snapshots. History
  is bounded
  independently to eight roots per component, so one hot inventory cannot
  consume nearly the entire cache. Immutable reads no longer cross a global
  snapshot mutex; exact blob service returns `Bytes`, cloning a
  generic non-`Sync` snapshot only under a narrow component-local lock before
  payload lookup and validation. Superseded trees and backend leases are also
  carried outside pointer/cache locks before their potentially recursive drop.

## [0.41.4] - 2026-05-17

### Added
- **`pub fn dot_stripped_endpoint_addr(EndpointAddr) -> EndpointAddr`**
  re-exported at crate root. Strips trailing FQDN dots from
  any `TransportAddr::Relay` entries; pass-through for
  IP/custom entries. Idempotent. Apply at every channel
  boundary that emits or consumes an `EndpointAddr`.

### Fixed
- **Trailing-dot leak in outbound tickets.** 0.41.3
  stripped dots from the RelayMap iroh uses for its own
  connect path, but `ep.addr()` could still return an
  EndpointAddr whose `TransportAddr::Relay` had a dotted
  URL (the relay server reports its canonical URL back
  with the dot, and iroh stores that for self-address
  reporting). The ticket printed by `pile net sync`
  startup now normalises the addr first.

- **`fetch_reachable` opens one connection for the whole
  BFS** instead of one connection per CHILDREN / GET_BLOB
  call. Each `connect_authed` was ~600ms (TLS + QUIC +
  OP_AUTH + verify_chain), so a 30-blob walk hit the
  `pull_branch` 30s deadline before completing. With reuse,
  one auth covers the entire walk. iroh QUIC multiplexes
  streams; our `SnapshotHandler` already accepts multiple
  sequential bi-streams per connection (auth state is
  per-connection). DHT-fallback path in the per-blob
  `fetch_blob` helper is no longer on this hot path — it
  remains available for the single-blob `NetCommand::Fetch`
  RPC.

## [0.41.3] - 2026-05-17

### Fixed
- **Strip trailing dot from default relay hostnames.** iroh's
  `iroh::defaults::prod::default_relay_map()` ships URLs in
  FQDN-absolute form (`"euc1-1.relay.n0.iroh-canary.iroh.link."`)
  which propagates into reqwest's HTTP `Host` header on
  every relay probe. Strict WAFs (Anthropic's web-sandbox
  egress proxy, and likely others) 503 those requests,
  jamming `net_report`. `host.rs` now wraps the default map
  with `dot_stripped_default_relay_map()` and passes via
  `RelayMode::Custom(...)` instead of the preset's
  `RelayMode::Default`. Same upstream relays, HTTP-canonical
  request shape on the wire.

### Added
- `url = "2"` dep (for the host-rewrite transform).

## [0.41.2] - 2026-05-17

### Added
- **`address_lookup::StaticAddressLookup`** — an
  `iroh::address_lookup::AddressLookup` impl backed by a
  fixed `HashMap<EndpointId, EndpointAddr>`. Plugged into
  the endpoint builder via `address_lookup(static_lookup)`
  so iroh's connect path (gossip + DHT bootstrap +
  arbitrary `connect(id, ALPN)` calls) resolves bootstrap
  peers locally — no pkarr publish, no DNS roundtrip — when
  the caller supplied a full `EndpointAddr` (typically via
  an `EndpointTicket`). Layered on top of the N0 preset's
  pkarr+DNS providers, which still cover unknown peers.

### Changed (breaking — public API)
- **`PeerConfig.peers`** is now `Vec<EndpointAddr>` (was
  `Vec<EndpointId>`). Source-compatible for existing
  callers via `EndpointId: Into<EndpointAddr>`. Lets ticket
  addresses flow through to the static address-lookup
  provider above.

### Fixed
- The "sync needs discovery even when `--peers
  <EndpointTicket>`" gap from 0.41.1. Both `pile net pull`
  and `pile net sync` now bypass discovery for known
  ticket peers; unknown peers still fall through to the
  standard pkarr+DNS path.

## [0.41.1] - 2026-05-17

### Changed (breaking — public API)
- **`Peer::{track, pull_branch, list_remote_branches, fetch,
  head_of_remote}` and `resolve_branch_name`** now take
  `impl Into<EndpointAddr>` instead of bare `EndpointId`.
  Source-compatible for `EndpointId` callers via the standard
  `Into<EndpointAddr>` impl; new callers can pass a full
  `EndpointAddr` (with relay URL + direct addresses) to
  bypass iroh's discovery layer in environments where pkarr
  publish / relay probes are blocked.

- **`NetCommand::{Track, ListBranches, HeadOfRemote, Fetch}`**
  carry `EndpointAddr` instead of `EndpointId` on the wire.

- **`connect_authed`** + the private `fetch_blob`,
  `fetch_reachable`, `track_known_head` helpers in `host.rs`
  take `EndpointAddr`, threading address info down to iroh's
  `Endpoint::connect` so it can dial directly without
  resolving via discovery.

### Added
- **Rich `EndpointTicket` print at sync startup.**
  `host_loop` calls `ep.addr()` after `ep.online()` returns
  and writes a `ticket: …` line to stderr containing the
  full `EndpointAddr` (id + relay URL + direct addresses) as
  a standard iroh `EndpointTicket`. This is the form to paste
  into another peer's `--peers` flag for direct dial.

- `iroh-tickets 0.5` dependency for the ticket
  serialization.

## [0.41.0] - 2026-05-16

### Changed (breaking — transitive)
- **Iroh family bumped 0.97 → 0.98** (`iroh`, `iroh-base`,
  `iroh-gossip`) plus `iroh-blobs` 0.99 → 0.100, `irpc` 0.13
  → 0.14, `irpc-iroh` 0.13 → 0.14.

  Replaces the 0.40.3 Cargo.lock-shipping workaround with a
  real fix: `iroh-base 0.97`'s `=3.0.0-pre.1` pin on
  `ed25519-dalek` no longer compiles against
  `ed25519 v3.0.0` (released 2026-05-03 — `KeyMalformed`
  changed from unit to tuple variant). `iroh-base 0.98`
  re-pins to `=3.0.0-pre.6`, which is API-compatible.

  No surface API changes for consumers — `PeerConfig`, the
  `Peer` type, and the protocol handler stay the same.
  Iroh's `Endpoint::builder`, `presets::N0`,
  `CaRootsConfig::system()`, and `ProtocolHandler` all kept
  their shape across the iroh minor bump.

  Verified: 17 lib + 2 + 3 integration tests + the e2e auth
  handshake suite over `TestNetwork` all pass; `cargo install
  trible --locked` from the 0.41.0 workspace succeeds without
  the lockfile workaround.

## [0.40.2] - 2026-05-16

### Fixed
- **TLS roots now come from the OS trust store** via
  `rustls-platform-verifier`, instead of the compiled-in Mozilla
  `webpki-roots` bundle. The `platform-verifier` feature on the
  iroh dep is enabled, and `host.rs` calls
  `Endpoint::builder(...).ca_roots_config(CaRootsConfig::system())`.

  Why: corporate-proxy / sandbox environments (e.g. Anthropic
  web-sandbox egress) present a custom CA at TLS interception.
  webpki-roots is a frozen Mozilla snapshot and ignores the OS
  store, so iroh's relay HTTPS probes and pkarr publish/lookup
  fail with `invalid peer certificate: UnknownIssuer`, discovery
  dies silently, and the QUIC peer handshake never starts.
  Reading the OS store at runtime lets admin-installed roots
  (and the sandbox CA) participate. macOS uses the Security
  framework, Linux reads `/etc/ssl/certs`, Windows reads the
  certificate store. Standard Mozilla roots remain trusted on
  all three since they're already in the OS store.

  Reported and diagnosed by another Claude instance running in
  the Anthropic web sandbox after seeing the
  `WARN [...] UnknownIssuer` lines from the new tracing
  surface — exactly the kind of failure the previous
  Unreleased tracing-instrumentation work was supposed to
  surface, and did.

### Added
- **Tracing instrumentation across the auth handshake and op
  surface.** `SnapshotHandler::accept` opens an `info`-level
  `connection` span (`peer`, `alpn`); each `serve_stream` call
  enters a `debug`-level `stream` span carrying the op name
  (`AUTH`/`LIST`/`HEAD`/`GET_BLOB`/`CHILDREN`). Auth events fire
  at `info` (auth ok, granted-branch count, unrestricted flag)
  or `warn` (auth rejected with the inner `VerifyError` reason,
  peer-pubkey-parse failure). Per-op events log at `debug` for
  normal traffic and `warn` on scope-deny so out-of-scope
  branch / blob requests surface immediately.
- **Stream span duration = op latency** by construction —
  subscribers that record span timings (`tracing-subscriber`'s
  `FmtSpan::CLOSE`, `tracing-flame`, `tracing-opentelemetry`,
  Tokio Console) get per-op latency observability without
  further instrumentation.
- **Client-side `connect_authed` is now a `info`-level span**
  with `peer` field; emits structured `warn` events on
  connect failure and auth-handshake failure with the inner
  error preserved.

### Changed
- The 12 `eprintln!("[net] …")` ad-hoc log calls in
  `host.rs` (gossip neighbor up/down, hash-mismatch warnings,
  fetch errors, the catastrophic bind/connect failures, the
  stream handler error) are converted to `tracing` events at
  appropriate levels (`info` for normal lifecycle,
  `warn` for protocol-level anomalies, `error` for
  thread-fatal failures). The `[net]` prefix is dropped — the
  subscriber handles formatting.
- The two remaining stray `eprintln!`s in `identity.rs` (the
  one-time "generated new node key" notice on first startup)
  and `tracking.rs` (the stale-tracking-update skip
  diagnostic) are also converted to `tracing` events
  (`info` and `debug` respectively). `triblespace-net`'s
  `src/` tree no longer contains any `eprintln!`s — every
  diagnostic surface now flows through the subscriber.

## [0.38.0] - 2026-05-07

### Changed (breaking)
- **`PeerConfig.gossip_topic: Option<String>` →
  `PeerConfig.gossip: bool`.** The gossip topic is now derived
  from `team_root` directly (an ed25519 pubkey is already 32
  uniform bytes — perfect as a `TopicId`, no hashing needed),
  so users no longer pick + coordinate a separate topic
  string. One identifier per team handles both auth (cap
  chain) and rendezvous (gossip mesh) — no way to join the
  right team on the wrong gossip channel and silently see no
  HEAD updates.
  Migration: `gossip_topic: Some(_)` → `gossip: true`,
  `gossip_topic: None` → `gossip: false`.

## [0.37.0] - 2026-05-06

The auth-arc tests-and-polish release. No protocol changes —
pile-sync stays at v4 with the auth model from 0.36.0 — but
the testing surface and the runtime ergonomics matured
substantially.

### Added
- **End-to-end iroh auth tests un-ignored.** Three tests
  (smoke handshake + AUTH_OK + AUTH_REJECTED) pass green over
  real `TestNetwork` endpoints using the
  `/triblespace/pile-sync/4` ALPN. Catches QUIC-stream-level
  regressions that the lib-only tests miss. The lesson saved
  for future test authors: helpers must return `(router,
  endpoint, connection)` — dropping an iroh `Endpoint` tears
  down all its owned `Connection`s silently, so a helper
  returning only the `Connection` produces tests that fail
  for non-obvious reasons.
- **Runnable `Peer` doctest** showing the canonical
  construction shape (`PeerConfig { team_root, self_cap,
  peers, gossip_topic, revoked }`).

### Changed
- **Live revocation pickup** every `Peer::refresh` (auto-called
  on every read or write through the Peer). The update path
  rescans the snapshot for `(rev, sig)` blob pairs signed by
  the configured team root and unions them into the live
  revoked set. A revocation gossiped into the pile is
  therefore picked up on the next snapshot refresh — no
  relay restart.
- **Reachability BFS amortised across `OP_CHILDREN` responses.**
  The blob-level scope gate's reachability scan was previously
  recomputed per request; it's now cached across responses
  within one connection so a peer fetching many children pays
  the BFS once.
- **`PeerConfig` doc surface** points at `Peer::new` and
  records the deliberate "no `Default` impl" rationale (every
  construction site must specify a team root because auth is
  mandatory).

## [0.36.0] - 2026-04-28

The 0.36 line is the **chain-of-trust capability auth** release. Wire
protocol bumps to v4 with mandatory authentication on every connection;
the relay now enforces branch- and blob-level scope gates derived from
the verified cap. See `triblespace-rs/book/src/capability-auth.md` for
the user-facing chapter and the
[`triblespace_core::repo::capability`](https://github.com/triblespace/triblespace-rs/blob/main/triblespace-core/src/repo/capability.rs)
module for the auth-lib design rationale.

### Breaking
- **Pile-sync ALPN bumped to `/triblespace/pile-sync/4`.** Connections
  on `/3` are no longer accepted. v4 requires `OP_AUTH` as the first
  stream of every connection (presenting the caller's cap-sig handle)
  before any other op is served. Pre-v4 peers must upgrade.
- **`PeerConfig` no longer implements `Default`.** Every construction
  site must specify `team_root: VerifyingKey`, `revoked: HashSet<…>`,
  and `self_cap: RawHash`. The CLI's single-user fallback sets
  `team_root = signing_key.verifying_key()` and `self_cap = [0u8; 32]`,
  but library callers must opt in explicitly.

### Added
- **Server-side auth handler** (`SnapshotHandler`): on every incoming
  connection, the first stream is verified via
  `triblespace_core::repo::capability::verify_chain` against the
  configured `team_root`. Subsequent streams inherit the verified
  cap for the connection's lifetime; un-authed streams are silently
  closed.
- **Client-side `connect_authed`**: every outgoing op uses a single
  helper that does `ep.connect(...)` + `op_auth(self_cap)` so the
  auth round-trip is automatic on `Track`, `ListBranches`,
  `HeadOfRemote`, and `Fetch`.
- **Two-tier scope gate** in the protocol handler:
  - **Branch level** (`OP_LIST`, `OP_HEAD`): filtered by the verified
    cap's `granted_branches` set; out-of-scope branches are dropped
    from `OP_LIST` and surface as `NIL_HASH` on `OP_HEAD`.
  - **Blob level** (`OP_GET_BLOB`, `OP_CHILDREN`): a per-op
    reachability set (`reachable_set_for`) is computed once from the
    allowed branch heads via 32-byte-chunk BFS, and each candidate
    hash is checked for `O(1)` HashSet membership. Closes the
    raw-hash bypass that the branch-level gate alone left open.
- **Live revocation propagation**: `NetSender::update_snapshot`
  rescans every new snapshot for `(rev, sig)` blob pairs signed by
  the configured team root and unions them into the live
  `revoked: Arc<RwLock<HashSet<VerifyingKey>>>` shared with the
  handler. A revocation gossiped into the pile takes effect on the
  next snapshot refresh — no restart.
- **17 lib tests** in `host.rs::tests`:
  - Snapshot → verify_chain glue (3 tests)
  - Branch-level scope gating (3 tests, plus 1 admit-nothing edge case)
  - Blob-level reachability gate (3 tests)
  - Runtime revocation pickup (2 tests)
  - **End-to-end QUIC handshake** over iroh's `TestNetwork` custom
    transport (3 tests + 1 smoke echo): valid cap → AUTH_OK; zero
    cap → AUTH_REJECTED; foreign-root cap → AUTH_REJECTED.

### Changed
- `PeerConfig` gains `team_root: VerifyingKey`, `revoked: HashSet<…>`,
  `self_cap: RawHash` fields.
- `NetSender` carries the `team_root` and a shared `Arc<std::sync::RwLock<…>>`
  for the revoked set so `update_snapshot` can extend it from sync code
  while the async handler reads via brief read-clone-drop.
- `AnySnapshot` trait gains `all_simple_archive_blobs()` for the
  revocation rescan path.
- Lock primitive on `revoked` switched from `tokio::sync::RwLock` to
  `std::sync::RwLock` — sync-and-async accesses both safe (the async
  reads are read-clone-drop with no guard held across `.await`).

### Internal
- `dev-dependencies`: added `iroh = { features = ["test-utils",
  "unstable-custom-transports"] }` so the e2e auth handshake tests
  can run two endpoints on iroh's in-memory `TestNetwork` transport
  (no DNS, no relays, no IP). Plus `hifitime` for cap-expiry test
  helpers.
