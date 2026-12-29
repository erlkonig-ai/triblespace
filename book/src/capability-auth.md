# Resource Capability Proofs

TribleSpace authorization uses prefix-signed paths. A proof names one opaque
resource and carries one trust root's authority through one or more delegates:

```text
magic | resource | root | (capability handle | delegate | signature)+
```

The 32-byte magic is the handle of this grammar's SimpleArchive description.
It is also the native Pile record kind: there is one format identity, not an
outer kind wrapping a separately tagged proof. An incompatible grammar gets a
new description and magic rather than a version byte inside the decoder.
`resource` is an uninterpreted 32-byte identity. Collections use their descriptor
handle, but the capability kernel does not require the resource to be a
collection or even a blob. The root and delegates are canonical, non-weak
Ed25519 public keys; alternate encodings of one principal cannot count as
different quorum roots.

Every signature covers the complete preceding proof prefix through its own
delegate, including the magic, resource, root, capability handles, and earlier
signatures. Edges cannot be reordered, grafted onto another path, or moved to
another resource without invalidating a signature. The signature authenticates
the definition handle; interpreting its actions requires the definition blob.

Every exact prefix ending after a signature is itself a complete proof. An
intermediate subject's authority depends only on that prefix: a later invalid
signature, unavailable definition, or invalid attenuation cannot revoke an
earlier valid grant. This does not make malformed framing acceptable, and a
store's signature-checking ingress can reject an invalid whole proof before
retaining any of it. Publishing the exact shorter prefix remains possible.

## Canonical wire value

The proof header is 96 bytes:

| bytes | field |
|---:|---|
| 32 | grammar magic, also the Pile record kind |
| 32 | opaque resource identity |
| 32 | root public key |

Every edge is 128 bytes:

| bytes | field |
|---:|---|
| 32 | `Handle<SimpleArchive>` capability definition |
| 32 | delegate public key |
| 64 | Ed25519 signature over the complete preceding prefix |

There is no count, mode, flag, validity interval, parent pointer, or alternate
field order in the proof body. Its exact length determines the nonzero edge
count, bounded at 255. Decoding checks the magic, length, and canonical keys;
signature verification is a separate strict check. The proof ID is BLAKE3 over
the exact unpadded body.

The current grammar is `pile-auth-proof-v5`, with descriptor handle
`9E00F6EB8D63E5EB1A3ECFA284118F157B2F08CBDC95ECCEB8C2392AD794069D`.
Its anchor `C7116B04EE6DA4BADFDE77D79692AEFF` was minted with `trible genid` on
2026-09-14. The grammar change does not change existing collection descriptors
or their canonical READ/WRITE capability definitions. Old proof signatures
cannot be converted to the new wire value without signing the new bytes.

## Offline key-handle proofs

The offline `capability::keyed::KeyedCapabilityProof` verifier also understands
a separate v6 grammar. Its header holds the grammar handle
`3BEDF8AD583EF80A16EFA252D0C7304E0F670ABF6633C19665AFE3B432759D81`,
the same opaque resource, and a `Handle<SigningPublicKey>` root. Each 96-byte
edge holds a capability definition handle, a delegate key handle and a
signature handle. The issuer signs the whole preceding prefix through the
delegate, including earlier signature handles. Each key blob supplies the
scheme. The root and each visited delegate must be locally resolvable and
valid. Every visited issuer signature must resolve and verify. An all-zero
edge is reserved for framing padding. The proof ID hashes the unpadded bytes.

`verify_commit_write_share` checks the keyed COMMIT signature and the
supporting AUTH prefix for that COMMIT's exact collection, author and WRITE
action. The caller supplies one root independently selected by the collection's
WRITE policy. Threshold and alternative policy decisions still belong to the
collection admission layer. Existing descriptors, v5 stores, network repair
and ordinary pile writers continue to use their existing formats. A raw v5
Ed25519 principal and the v6 handle of its key blob are distinct spellings.
An older proof has to be retained and verified as signed.

For a new v6 delegation, `delegate_checked` verifies every existing signature
and checks that each parent permits all actions its child invokes or delegates.
It checks the proposed child and recipient before signing. Supply the scheme
required by the policy and make the recipient key and child definition
available to the reader. The caller still selects the trusted root and applies
resource-specific restrictions.

An earlier grant to the same recipient can satisfy an invocation even if the
final issuer cannot grant that action again. For this reason, verifying an
invocation alone cannot authorize an extension. The low-level `delegate`
method checks the preceding signatures and issuer but leaves permissions
to the caller.

### Keyed resource admission

For a non-collection resource, identify the entity that binds the requested
object in its descriptor. Pass its ID and the descriptor handle to
`collection::successor::decide_resource_action_if`. The ID must be the sole
entity carrying `resource_policy`. This prevents a second entity in the same
descriptor from supplying a policy for the requested object.

The predicate sees the verified definition of each candidate binding and
each grant along a supporting path. For example, a caller can check every
delivery time limit against one fixed instant. A rejected ancestor rules out
that path. A later edge cannot invalidate an earlier successful invocation.
Other paths from the same root can still qualify, but that root contributes
at most once per binding. Only a satisfied ML-DSA-44 quorum grants the action.
Missing evidence can leave a decision unresolved.

Use `ml_dsa_44_grant_roots` and `KeyedCapabilityProof::delegates` to discover
candidates. Neither lookup verifies their authority.

### Successor collection WRITE admission

`collection::successor::quorum_binding` creates a capability binding with
typed root handles and an invocation threshold. Its kind requires ML-DSA-44
throughout each counted prefix. Root key blobs and the capability definition
travel with the binding. Assemble the desired bindings in the fragment passed
to `collection::descriptor::named_with_policies` and register the descriptor
through the existing collection registration API. Changing these policy facts
changes the collection handle.

`collection::successor::decide_write` takes the expected collection, an
actual keyed COMMIT, a local blob reader and a supplied v6 proof forest. It
checks the COMMIT once, addresses its original descriptor, and considers
only bindings whose definition invokes WRITE. Each distinct configured root
supplies at most one share per binding; a verified writer that is a root has
its own share. A single satisfied binding admits. An Ed25519 issuer or
delegate anywhere in a supporting prefix disqualifies that share. The
algorithm returns the typed missing blob handles when evidence is incomplete.
Acquiring, retaining and indexing the proof forest and enabling any writer are
separate storage and deployment operations. Legacy v5 descriptors and their
signed histories keep their original interpretation.

For peer admission, the transport supplies the handle of its authenticated
peer to `collection::successor::decide_authenticated_peer`, alongside the
requested collection, action and proof forest. This checks the subject's
local key blob and applies the same descriptor and quorum walk used for a
verified COMMIT. READ and WRITE are decided independently. A verified TLS
identity alone confers neither action.

An authenticated ML-DSA-44 peer may also use an explicitly Open binding on
the requested collection. Its bound definition must be locally readable and
invoke the requested action. Thus Open READ can coexist with quorum WRITE.
An absent binding, an unknown policy kind or an unreadable definition never
implies Open. Successor keyed COMMIT admission requires a typed WRITE quorum.

## Invocation and delegation are independent action sets

A capability definition is an immutable SimpleArchive. Its ordinary facts
describe two finite sets of opaque action IDs:

```text
I(P) = actions named by capability_action
D(P) = actions named by capability_delegate_action
```

`I` permits invocation. `D` permits granting invocation or onward delegation.
There is no implicit rule that being allowed to invoke an action permits
delegating it. A child definition `Q` may follow `P` exactly when:

```text
I(Q) ∪ D(Q) ⊆ D(P)
```

The handles need not be equal. For example, `I(P) = {READ, WRITE}` and
`D(P) = {READ}` lets the subject read and write, but delegate only READ. A
delegate-only grant, `I(P) = {}` and `D(P) = {READ}`, can confer READ without
allowing its own subject to read. A child with `I(Q) = {READ}` and `D(Q) = {}`
can read but cannot pass that grant onward. This is not an intersection of
invocation bits along the path.

The existing `capability_action` attribute and standard one-action READ/WRITE
blobs keep their exact identities. The new `capability_delegate_action` anchor
is `628AB41154C8BAE6F985591B58487374`, minted with `trible genid` on 2026-09-14.
Unknown annotations are ignored by the generic action interpreter. They may
be meaningful to the consumer of a particular action.

The construction and interpretation boundaries are deliberately separate:

```rust,ignore
let proof = CapabilityProof::new(resource, &root, grant_handle, intermediary);
let proof = proof.delegate(&intermediary_key, narrower_handle, recipient)?;
proof.verify_signatures()?; // bytes only; no definition acquisition
proof.verify(
    &snapshot,
    root.verifying_key(),
    recipient,
    CapabilityRequest::new(resource, ACTION_READ),
)?;
```

`new` signs a root grant. `delegate` checks the signing key is the current leaf
and signs an extension; it does not fetch definitions or promise that the child
is authorized. `verify` interprets the prefix to the requested subject through
the supplied reader. `validate_delegation` checks the complete path when that
is the operation required. Definition reads are shared by handle within one
quorum operation, rather than loading a catalog of the store.

## Policies select roots per action

A request is `(resource, action)`, not `(resource, grant handle)`. Resource
descriptors still use their existing `resource_policy` links and exact
`capability_handle` bindings. A consumer reads the bound definition's invocation
actions to select the applicable policy. A compound bound definition can apply
the same policy to several actions; different grants implementing an action do
not need entries of their own in the resource descriptor.

Consequently, changing a grant's descriptor does not change the resource's
identity. A root configured only for READ cannot grant effective WRITE by
signing a definition that mentions both actions: a WRITE request uses the
WRITE policy's roots, not the grant's choice of root.

For roots `{r1, r2, ...}` and threshold `t`, a subject needs valid prefixes from
at least `t` distinct configured roots for the requested action. Two paths from
one root count once. A configured root supplies its own share, not an exemption
from a multi-root threshold. Supported alternative policies are evaluated
independently; shares from different alternatives cannot be pooled.

Sibling paths cannot lend delegation support to each other. To delegate a
quorum's authority onward, a subject extends the independently rooted paths
whose definitions allow that delegation. No second delegation threshold or
fixed-point authority forest is needed. Arrival order and wall-clock time do
not affect generic authority over the same proof and definition set.

## Storage and interpretation

`CapabilityProofStore` is a grow-only set of canonical proof values, with
insertion, deterministic enumeration, and exact lookup by proof ID. Presence
is evidence, not authority. The caller supplies policy roots, subject, request,
and a reader for the referenced capability definitions.

Native Pile and MemoryRepo insertion verify proof signatures. Trusted native
replay and `CapabilityProof::from_bytes` check structure without repeating
cryptography. The generic authorization kernel still verifies the signatures
of the prefixes it consumes; structural decoding alone is not its trust
boundary. Proofs retain an owning `View<EncodedCapabilityProof>` over the
unchanged 96-byte header and trailing slice of 128-byte encoded edges. The
alignment-one, padding-free layout derives its slice metadata from the exact
unpadded body; it does not validate keys or signatures by itself. Owned-byte
construction and prefix views share their original owner without copying the
body, while the borrowed-byte convenience constructor still copies. Pile
indexes retain these same typed views over their immutable mappings.

The generic Pile framing magic and block span precede the canonical proof.
Framing and zero padding are outside its signatures and hash. A zero padding
edge cannot be a valid edge because its delegate key would be weak. Minimal
framing is required; a one-edge proof plus framing occupies one 256-byte block.
The network sends the exact unpadded proof.

Conservative collection retains resident capability-definition blobs and the
record-kind description. It does not interpret the opaque resource as a blob
reference or fetch missing definitions. A proof can therefore be retained and
transported before its definitions are resident. It confers no interpreted
action through an unavailable definition.

## Collections consume authority

Collections interpret the standard action IDs as:

```text
READ(C)  = request(resource C, ACTION_READ)
WRITE(C) = request(resource C, ACTION_WRITE)
```

WRITE admission decides which signed COMMITs and DERIVEs contribute
membership. A DERIVE needs WRITE on its target; source WRITE alone is
insufficient. A MERGE needs no WRITE: a store believes only the MERGEs its own
host key signed, and any other key's MERGE folds into nothing, whatever that
key may write. A MERGE signs the payload handles of its inputs and result, a
DERIVE the locator of its source foundation and its output; neither names an
input record. Readers admit foundation producers, then follow the host's own
merges without repeating ancestor authorization or loading ancestral data,
metadata, or proof definitions. Descriptor lineage and the producing records
are still required to establish `Support`; selected output blobs and their
encoding dependencies are required to read the value.

The signature identifies a producer, not a mathematical proof. An authorized
incorrect producer can still endorse a false computation, and a bug in the
host's own merge is believed as signed. Readers do not replay that
computation. Because a store folds only its host's merges, another key cannot
inflate what a node stands for by signing an alternative decomposition of it.
Current collection-record signatures are checked at foreign ingress or explicit
audit, not again by ordinary trusted-local attachment, so that holds for
records whose signatures were checked when they entered the store.

Local publication can retain an inactive record before a suitable proof
arrives. Later proof or definition residency can activate it. Generic WRITE
membership does not expire as the clock advances. READ separately controls
which authenticated peers may receive a collection's records and proofs; it is
not a precondition for interpreting local data. Exact blob retrieval remains
orthogonal: knowledge of a blob handle is the read capability for those bytes.

`grant_collection_read` and `grant_collection_write` issue the unchanged
invoke-only standard definitions. `grant_collection_capability` accepts an
already stored definition, which may combine invocation and delegation. The
helpers inspect the resource policy and insert one root's proof; open policies
need no proof, and each root contributes independently to a quorum.
`collection_read_audience` enumerates the finite authorized audience, including
valid intermediate subjects, or returns `Open` when no finite list suffices.

## Keyed successor collections in scratch piles

A successor collection can bind WRITE to an ML-DSA-44 quorum. Register its
typed descriptor with `register_collection`, then use `Pile::commit_keyed`
to append an author's claim. No ordinary producer (no `trible` command or
sync path) emits keyed records yet; a received claim is retained through
`insert_keyed_commit` on the Pile, `MemoryRepo` and the Core and custody
store wrappers. Store detached proof keys and signatures with
ordinary blob writes before calling `Pile::insert_keyed_proof`. The Pile
validates proof signatures before appending the AUTH frame. The descriptor
supplies the policy and the definition it binds to WRITE.

After close and reopen, one Pile snapshot supplies
`keyed_commits(collection)` and `keyed_proofs(collection.into())` to
`collection::successor::decide_write`. Sufficient independently rooted
proofs must name the exact collection and authorize its exact author.
Replay indexes these frames by kind, resource and frame digest. The narrow
`keyed_commit_collections()` snapshot method discovers the distinct handles
named by keyed COMMITs, even when their descriptors or signing dependencies
are absent. AUTH resources alone do not introduce collection references.

`CoverageRead::index` exposes that snapshot's decisions through
`accepted_keyed_commits_in(collection)`, in signed-claim fingerprint order.
Use each accepted claim's own `data()` and `metadata()` as acquisition roots.
An admitted data node does not authorize another claim with a different signer
or metadata on the same node.

For a derived collection, `Pile::insert_keyed_derive` retains a signed
`KeyedDerive` frame. A snapshot lists these raw claims with
`keyed_derives(target)`. The coverage index admits a DERIVE only when the
target descriptor names a source and the signer has WRITE on the target.
A root accepts COMMIT instead. An attached index accepts neither.
`accepted_keyed_foundations_in(collection)` exposes both kinds of admitted
claim. The COMMIT-only readers retain their narrower meaning.

A DERIVE signs the source locator and the output hash. Its locator identifies
which input the writer processed. Two such claims can have distinct locators
and the same output. Replay preserves both. The locator does not request
the source bytes. The target descriptor, output, key and signature are the
four direct blob references. This describes local Pile replay only.

For an unadmitted claim, `awaited_keyed_blobs_in(collection)` names only the
currently missing authority or verification operands. A cold collection first
needs its descriptor. Once it is known to be a root, the operands come directly
from `decide_write`: descriptors, capability definitions, key blobs or detached
signatures. Neither unadmitted data nor metadata is requested through this
surface. `unadmitted_keyed_in(collection)` counts held-back claims, including
those awaiting proof evidence with no named missing blob. New proof or blob
observations redecide the claims on a new snapshot; lost operands also replace
the keyed observation. An older snapshot and its index keep their own results.
Legacy backlog and lineage accessors retain their existing meaning. These Core
observations supply acquisition inputs; they do not themselves fetch bytes.

`trible pile collection list` joins these raw claims with legacy references.
Both grammars naming one collection produce one row, with both record counts.
Discovery is not WRITE admission: an unsupported claim remains visible while
its facts stay out of the admitted view. `--bytes` uses the ordinary held
inventory and includes keyed COMMIT operands in `DIRECT_ABSENT`; that column
still does not claim to count all missing transitive content. Exact-handle
selection remains available even without a record or descriptor.

Listing and explicit compaction exclusions use this discovery, as does the collection lattice of
`trible pile net dashboard --lattice`. The lattice counts each collection's
keyed claims as foundations, their resident data in its resident count and
their unadmitted claims in its backlog; a claim naming a collection whose
descriptor is elsewhere still adds a row. Legacy `CollectionRead` record APIs
and their migration behavior keep their existing grammar.
The list's scalar policy renderer does not yet describe successor quorum
policies and retains its explicit diagnostic. Yard reclamation still treats
keyed frames as opaque.

## Application restrictions and resource discovery

Generic proofs and collection admission have no clock. An action such as
Secrets key delivery may interpret additional facts in a capability definition,
including a deadline. The quorum APIs ending in `_if` expose each validated
subject prefix to a predicate **before** counting that root's share. The
consumer must inspect restrictions in every ancestor definition on that prefix;
changing the child handle cannot erase an ancestor's restriction. A rejected
later prefix does not cancel a previously acceptable earlier prefix.

Key-delivery expiry can stop future delivery, not revoke possession of a key
already delivered. It does not expire COMMIT membership or collection READ.
Secrets-specific delivery grants need not be listed in collection descriptors:
a separate immutable resource may have its own delivery policy.

Ordinary collection facts can reference such a resource with `resource_handle`,
whose anchor, minted with `trible genid` on 2026-09-14, is
`5059416BAF824B364FF52F56A0D1CF9F`. The resource's own policy roots decide its
actions, and its grants travel like any resource's, to the nodes that take part
in it (*Repair and discovery* below), whatever collection references it.
`resource_collection` (anchor `62E951EC3ABB7F9B7F123BB7DE2F9F99`, minted the
same day) once named a collection whose READ peers would exchange the
resource's proofs. It is retired and its anchor is never to be reused:
descriptors that carry it keep it, and nothing reads it.

## Repair and discovery

A collection's authorization evidence holds the proofs over exact resource C
that start at one of C's declared policy roots. It no longer filters by
grant-handle equality: different definitions can delegate the same action.
This byte-local relevance check does not interpret the definitions or confer
READ. Peering admission and push admission separately interpret the requested
READ action using resident definitions, the evidence and the credentials a
peer presented, before any record is sent. The evidence is admission input
only; it is never walked or compared.

Grants travel by one passive mechanism for every resource R. A host's grant
index holds each grant over R whose descriptor and definitions are resident,
that starts at one of R's roots (every `resource_policy` binding in R's
descriptor, with no test of R's kind), and whose delegation is valid with an
action at every step. R's roots and the keys on its indexed grants take part in
R, and so does a node peered for R that is sent R (a peer that may only write
R is not). Each connection lists the root of R's
grants for every R the peer takes part in, and the two walk R's grants where
the roots differ: every node that takes part in R sees every grant over R, and
a node that takes no part in R sees nothing about it. A receiver skips what it
cannot use, never failing the walk, and lands a grant only once R's descriptor
is resident and the grant starts at one of R's roots. Nobody dials on a
grant's behalf.

Walks transfer records and proofs, not capability-definition blobs, payload
closure, or WANT bookkeeping. Definition bytes travel by hash over the bearer
blob protocol: for a grant waiting on its descriptor or definitions, or a
peer's credential, a node fetches what it names from its sender or the peers
that listed R, then from the proof's root and delegated keys.

## Explicit protocol cutover

AUTH v5 and witness-bound equations use `/triblespace/pile-sync/26`; older
protocol peers are not a compatibility bridge. Before switching a replica,
provision the selected descriptor and capability-definition blobs together with
the required fresh proofs through an explicitly authorized handoff. Otherwise
both endpoints may need READ evidence which record repair cannot yet disclose.

Reissuing a grant is a new signature, not translating an old proof. Preserve
the intended resources, roots, recipients, actions, delegation rights, and
quorums. Generic `grant-read`/`grant-write` issue invoke-only, non-expiring
collection grants; they are not a migration for bounded Secrets delivery or
other application restrictions. Audit old prefixes, including expired ones,
before deciding what the appropriate owners may reissue. Neither a descriptor
being selected for sync nor a blob being resident authorizes a broader grant.

The boundaries remain independent: proof presence is not authority; routing,
pushes, and DHT presence are not authority; WANT records durable local
demand; and blob residency is not semantic validity.
