# Specification: Dacar (Decentralized Access Control for Reticulum)
**Version:** 1.0
**License:** EUPL-1.2
**Dependencies:** Reticulum Network Stack (RNS), LWW-Element-Set CRDT, MessagePack
## 1. Introduction
In traditional applications, access control is implemented using static lists of allowed identities provided via configuration files or central servers. This approach fails to scale across distributed mesh networks, lacking support for granular permissions, asynchronous delegation, and secure revocation when devices are offline.
Dacar defines a decentralized, offline-first authorization policy plane natively designed for delay-tolerant, low-bandwidth, and constrained hardware networks. By decoupling authorization state from transport using Conflict-free Replicated Data Types (CRDTs), Dacar allows edge nodes to evaluate permissions locally without real-time connectivity.
### 1.1 Design Goals
 * **Decentralized & Offline-Capable:** Nodes enforce permissions locally while completely isolated from the wider mesh.
 * **Zero-Overhead Client:** Routine application traffic requires no token injection or wire overhead.
 * **Permacomputing Frugality:** Employs strict cryptographic bounding and tombstone pruning to guarantee long-term viability on fixed-storage microcontrollers.
 * **Namespace Label Privacy:** Protects infrastructure labels from passive observers using salted namespace hashing.
 * **Delegated Trust:** Supports recursive permission delegation and multi-signature threshold governance.
 * **Transport Agnostic:** Deltas can be routed via RFed, LXMF, direct links, or physical optical transfers (QR codes).
## 2. Terminology
 * **Operation (Delta):** A cryptographically signed instruction to Add (Grant) or Remove (Revoke) a permission.
 * **Tuple:** The fundamental unit of permission: (Object, Relation, Grantee, Issuer).
 * **State Vector:** The serialized LWW-Element-Set CRDT containing all active and revoked Tuples.
 * **Root Trust Anchor:** The hardcoded identity or multi-sig group designated as the ultimate authority.
 * **Evaluation Engine:** The local runtime process that resolves requests against the CRDT.
## 3. Core Concepts
### 3.1 The Authorization Tuple
Permissions are defined by Tuples asserting that a Grantee holds a Relation over an Object, authorized by an Issuer.
Because the Issuer is incorporated into the tuple identity, two different administrators granting identical permissions to the same grantee produce two distinct Tuples. Revoking one only revokes that specific Tuple.
### 3.2 Reserved Relations & Cascade Scope
The relation string admin is reserved. Granting a user admin on an Object confers the authority to issue valid Grants and Revocations for that exact Object. Authority does *not* cascade to child namespaces by default unless a wildcard is explicitly authorized.
### 3.3 Namespace Label Privacy & Matching
*(Design Goal Clarification: This scheme provides **Namespace Label Privacy**. It prevents passive observers from reading the specific vocabulary of your infrastructure. It does **not** hide namespace topology; observers can still infer tree depth and branching structures by tracking repeated segment hashes).*
To prevent label disclosure over public transports, Dacar never transmits or stores Object or Relation strings in plaintext.
 * **The Privacy Salt:** Nodes MUST be configured out-of-band with a shared Privacy Salt (a 32-byte secure random string).
   > **WARNING:** If unused, this defaults to 32 null bytes (0x00). Using the default salt is **fail-open on privacy**, providing zero confidentiality and leaving the hashes fully vulnerable to trivial dictionary attacks.
   >
 * **Hashing Primitive:** All string hashing utilizes HMAC-SHA256, keyed with the Privacy Salt, strictly truncated to the first 16 bytes.
 * **Relation Hashing:** The Relation string is hashed in its entirety. Explicit denies include the hyphen prefix (e.g., Truncated_HMAC(Salt, "-calibrate")).
 * **Object Segmenting:** Objects are split by colons (:). Each segment is hashed individually. (e.g., sensor:wind becomes [ Truncated_HMAC(Salt, "sensor"), Truncated_HMAC(Salt, "wind") ]).
 * **Suffix Wildcards:** The terminal wildcard (*) is stripped prior to hashing and represented by a boolean flag on the tuple.
 * **Matching Algorithm:** To evaluate a plaintext request against a hashed tuple, the node hashes the request's segments using the local Privacy Salt and sequentially compares the byte arrays. A match succeeds if all tuple hashes match and the wildcard flag is true, or if the arrays are identical.
## 4. Bootstrapping & Trust Anchors
### 4.1 Configuration
Every Dacar-enabled service node MUST be configured out-of-band with one or more **Root Trust Anchors**. A recommended on-disk encoding for this configuration is specified in §13.2.
 1. **Single Identity:** A standard 16-byte `RNS.Identity` hash. RNS computes this hash as `SHA-256(P)[:16]`, where `P` is the identity's 64-byte public key — the 32-byte X25519 encryption public key concatenated with the 32-byte Ed25519 signing public key (`X25519_pub ‖ Ed25519_pub`).
 2. **Threshold Group (N-of-M):** A composite authority requiring consensus, defined by a set of M specific RNS.Identity hashes and an integer N (`1 ≤ N ≤ M`; `N == M` is the unanimous-consent case). The **Group ID** is the SHA-256 hash of the following packed binary pre-image, **strictly truncated to the first 16 bytes**: the M member hashes (16 bytes each) sorted ascending by raw byte value (equivalent to hex-alphabetical order), followed by the threshold N encoded as an 8-byte big-endian unsigned integer. The Group ID is itself a 16-byte value usable wherever an Issuer hash is expected.
   > **Note on Scope:** In v1.0, Threshold Groups MAY ONLY act as Issuers. A Grantee MUST be a single Identity. Granting permissions to a Threshold Group is not currently supported.
   >
   > **Identity Hash Requirement (verify-on-ingest):** An Operation's Issuer Hash and Grantee Hash MUST carry these canonical RNS identity hashes. Verify-on-ingest (§11.2.4) resolves a single-identity Issuer to its Ed25519 public key by recalling the `RNS.Identity` behind this hash from the network's announce store; an Issuer Hash that is not a recallable RNS identity hash (for example, a hash of the Ed25519 signing key alone) cannot be authenticated and MUST be dropped. Threshold Group IDs are exempt — being composite, they are resolved via explicit keyset registration rather than recall.
   >
#### 4.1.1 PQ Commitment (optional, out-of-band)

A Root Trust Anchor MAY additionally be configured with a **PQ commitment**: the **full SHA-256 hash (32 bytes)** of the anchor's ML-DSA-65 public key (FIPS 204), delivered out-of-band with the anchor configuration — never over Dacar's own transports. Commitments deliberately use the full 32-byte SHA-256 rather than the truncated 16-byte identity-hash convention: PQ keys are large and are only ever referenced by this hash, so the reference must be collision-resistant in full.

**Pinning takes effect at configuration, not at fetch.** A node that has a configured PQ commitment for an anchor and **implements the pinned suite's verification** (the suite is registered per §5.4 and its suite byte recognized) treats that anchor as **hybrid-pinned from the moment the commitment is configured**: v1-only Deltas purporting to come from that anchor MUST be rejected by that node, whether or not the PQ public key has been fetched. Deltas under the pinned suite verify only after the key has been fetched and `SHA-256(pk) == commitment` holds; until then verification fails — fail-closed in both directions.

A node that holds a PQ commitment for an anchor whose pinned suite it does not implement cannot enforce the floor. Such a node MUST surface a visible warning (e.g. `pin configured but not enforced`) in its CLI output or logs, so an operator never mistakes an inert pin for protection. A v1-only node without a configured commitment behaves exactly as before.

**Soft transition.** The per-anchor **soft-transition flag** (§13.2) suspends the pin's v1 rejection for that anchor: while set, a suite-capable node accepts v1-only Deltas from the anchor for a planned migration window. Nodes MUST surface the flag as an active warning whenever it is set, and it MUST be cleared once the migration completes (e.g., after active grants have been re-issued under the pinned suite).

**Scope.** In this version, PQ commitments apply only to **single-identity anchors**. A commitment configured for an anchor that is a Threshold Group (per §4.1's keyset registration) MUST be rejected at configuration load (fail-closed); commitment semantics for groups arrive with Group ID v2.

### 4.2 Genesis Operations
For each configured Root Trust Anchor X (single or threshold), the node assumes an implicit Genesis Tuple: (*, admin, X, X). This ensures anchors independently possess terminal delegation authority.
The Genesis Tuple is never serialized, hashed, or transmitted — it exists solely to justify the direct identity-match termination rule in §7.2
## 5. Cryptography & Data Serialization
### 5.1 Hybrid Logical Clocks (HLC)
Dacar relies on HLCs packed into a 64-bit unsigned integer (Big-Endian):
 * **High 48 bits:** Physical Time (Unix epoch in milliseconds).
 * **Low 16 bits:** Logical Counter.
### 5.2 The Signature Pre-image
Operations MUST be signed using Ed25519. For Threshold Groups, the operation MUST carry exactly N valid signatures from the M members. The verifier MUST confirm the N signatures correspond to N distinct members of the M-set; duplicate signatures from the same member, or signatures that verify against the same public key more than once, MUST be rejected as invalid. Signatures are calculated over an unpadded binary Pre-image:
| Offset | Length | Field | Encoding |
|---|---|---|---|
| 0 | 16 bytes | **Issuer Hash** | 16-byte RNS.Identity hash, or truncated Threshold Group ID. |
| 16 | 16 bytes | **Grantee Hash** | 16-byte RNS.Identity hash. |
| 32 | 1 byte | **Action** | 0x01 for Grant (Add), 0x00 for Revoke (Remove). |
| 33 | 8 bytes | **Timestamp** | 64-bit unsigned integer (HLC), Big-Endian. |
| 41 | 16 bytes | **Relation Hash** | 16-byte HMAC-SHA256 hash of the relation string. |
| 57 | 1 byte | **Wildcard Flag** | 0x01 if object ends in :* or is *, else 0x00. |
| 58 | 1 byte | **Segment Count** | Unsigned 8-bit integer (S) representing object segments. |
| 59 | S × 16 bytes | **Object Hashes** | Contiguous 16-byte segment hashes. |
### 5.3 The Transport Payload
The Operation is serialized for transport as a MessagePack Array:
[ <16-byte issuer>, <16-byte grantee>, <action_int>, <hlc_int>, <16-byte relation_hash>, <array_of_16-byte_segment_hashes>, <wildcard_bool>, [<64-byte_sig_1>, ..., <64-byte_sig_N>] ]
### 5.4 Signature Suites

Every Dacar Operation belongs to a **signature suite**, identified by a 1-byte value. Suite agility lets verifiers require a stronger authentication level for an issuer without touching v1 semantics:

| Suite | Status | Construction |
|---|---|---|
| `0x01` | **Active (v1)** | Ed25519 only, over the §5.2 pre-image, exactly as specified there. The suite byte does **not** appear in the §5.2 pre-image; v1 signatures remain byte-compatible with all existing implementations. |
| `0x02` | Reserved | Reserved for a hybrid suite (Ed25519 plus an additional FIPS 204 signature). Its pre-image, body layout, and verification rules are registered with the suite when it is activated; until then, `0x02` payloads MUST be rejected. |
| `0x00` | Invalid | MUST be rejected. |

Implementations MUST reject unknown suite values fail-closed.

**Versioned pre-image rule (suites ≥ 0x02).** The signed pre-image for every suite except `0x01` begins with the suite byte, followed by that suite's own field layout. All pre-image fields MUST be fixed-width or carry an explicit length, so two distinct field-boundary choices can never produce the same pre-image bytes. (The §5.2 fields already satisfy this: all are fixed-width, and the only variable part — the segment array — has its length given by the preceding Segment Count byte.) Every future signature is thereby domain-separated from v1 and from every other suite by construction. Any suite that serializes pre-image or body fields with MessagePack MUST use **deterministic, canonical MessagePack** — shortest-form integer, string, and bin headers, and sorted keys if maps are ever used — so two implementations cannot produce different valid encodings of the same logical fields.

**Tuple Hash invariance.** The Tuple Hash (§6.1) MUST remain independent of the signature suite: it is computed identically for v1 and every future suite, so Grants and Revocations issued under different suites resolve against each other in one LWW-Element-Set. Suite agility lives only in the signature layer (§5.2/§5.4) and the transport envelope (§5.5), never in the state layer (§6).

### 5.5 The Versioned Transport Envelope

A §5.3 v1 payload is a MessagePack array whose element [0] is 16 bytes. Future-suite payloads travel as a MessagePack **2-element array**:

```
[ <suite_byte>, <body> ]
```

where `suite_byte` is an unsigned integer ≥ `0x02` (the reserved suites of §5.4) and `<body>` is the registered suite's own MessagePack structure.

**Dispatch.** A v1 receiver that encounters such a payload MUST drop it as malformed — element [0] is not a 16-byte identity hash, so the §5.3 decoder rejects it before any field access — which is fail-closed and requires no change to v1 receivers. A suite-aware receiver MUST dispatch on the suite byte and MUST NOT interpret a suite-`0x01` payload as anything but a v1 payload. A deployment MAY carry v1 and future-suite payloads on the same transport; each is verified under its own suite.

**Verdict reservation (§8).** A future version of the §8.5 Verdict Receipt that carries additional signature suites MUST reuse this same `[ <suite_byte>, <body> ]` envelope convention, so one dispatch rule covers all signed Dacar payloads.

## 6. The Authorization State (CRDT)
The global state is an LWW-Element-Set that maps a unique **Tuple Hash** to an HLC timestamp.
### 6.1 The Tuple Hash Calculation
To guarantee that Add (0x01) and Remove (0x00) Operations for the same logical permission resolve against each other, the Tuple Hash MUST uniquely identify the *permission itself*, not the operation.
The Tuple Hash is calculated as the SHA-256 hash over a packed binary array comprising ONLY:
[16-byte Issuer Hash] + [16-byte Grantee Hash] + [16-byte Relation Hash] + [1-byte Wildcard Flag] + [1-byte Segment Count] + [Array of Object Hashes].
**The Action byte and HLC timestamp are explicitly excluded from this hash.** This ensures that when a revocation is issued, its Tuple Hash perfectly matches the original grant, allowing the Evaluation Engine to compare the Add timestamp and Remove timestamp to determine the active state.
**Single-Delta Update Rule:** When receiving an Operation, the node updates the Add Set (A) or Remove Set (R) based on the Action byte, taking the maximum of the incoming HLC timestamp and the existing HLC timestamp.
> **Tie-Breaking:** If timestamps match exactly, the Tuple is considered revoked (Remove wins).
>
> **Suite Invariance (§5.4):** The Tuple Hash does not vary with the signature suite — a v1 Grant and a future-suite Grant for the same logical permission produce the same Tuple Hash and resolve against each other.
>

## 7. Evaluation Engine
### 7.1 Hypothesis Generation
When evaluating a request for Object O, Relation r, and Grantee U:
 1. **Deny Hypothesis:** Hash Grantee U, relation -r, and segment O. Generate all wildcard truncations.
 2. **Allow Hypothesis:** Hash Grantee U, relation r, and segment O. Generate all wildcard truncations.
### 7.2 Recursive Delegation & Termination
The engine verifies the Issuer's authority recursively. If the Issuer matches a Root Trust Anchor, recursion terminates successfully. Otherwise, the engine verifies if the Issuer holds the admin relation on O by generating a new request and processing it.
 * **Cycle Detection:** Circular delegations MUST be terminated immediately.
 * **Total Work Bound:** Implementations MUST enforce a maximum recursion depth of 10 hops.
### 7.3 Resolution Logic
 1. If ANY valid, active Tuple exists in the Deny Hypothesis, the request is **DENIED**.
 2. Else, if ANY valid, active Tuple exists in the Allow Hypothesis, the request is **ALLOWED**.
 3. Else, the request is **DENIED**.
### 7.4 Parsing Limits & Verification Budget

**Pre-parse length limits.** Receivers MUST enforce byte-length limits **before** parsing — a malformed or hostile payload must never reach a decoder loop, and future-suite signatures are kilobytes: a transport-payload candidate longer than 64 KB MUST be dropped unread; a §5.3 v1 payload must decode to exactly 8 elements; a §5.5 envelope to exactly 2. Within a decoded Delta: Segment Count S ≤ 8, signature member count N ≤ 8 (M ≤ 8 for Threshold Groups), batch length ≤ 32 Deltas per LXMF batch message. Any violation drops the payload before any hashing or signature work.

**Cost-weighted per-message verification budget.** Alongside the §7.2 work bounds (max 10 recursion hops, max 50 visited nodes per request), receivers MUST enforce a per-message budget of **64 verification units**, weighted by each suite's registered verification weight **w**. The suite-`0x01` weight is fixed at **1**. Weights for suites ≥ `0x02` are registered when the suite is activated and MUST be derived from **measured** verification times on the weakest supported hardware class (ESP32-class), not from desktop reference timings. The budget bounds the worst-case verification stall per received message.

**Node-level rolling budget.** Per-message caps do not bound a flood of individually compliant messages. Receivers MUST additionally enforce a node-level rolling budget (default: 4096 units per 60 seconds — **provisional**, to be re-derived from measured ESP32-class verification times rather than treated as a calibrated figure; configurable) that throttles sustained verification load. **On budget exhaustion, a receiver MUST defer** — retaining unprocessed payloads for a later pass (store-and-forward transports already retain the data) — and MUST NOT silently drop them; silent drops lose legitimate grants.

**Never all-or-nothing.** The verification budget does not override §11.2's batch semantics: receivers MUST process batch elements **in order until the budget is exhausted**, applying each verified element, and MUST drop the remainder individually — never rejecting the whole batch. Senders needing larger batches split them across messages; this is a protocol-coordination note, not a receiver relaxation.

**Cheap checks first.** Per element, receivers MUST order verification work: structure and length validation → HLC window (§12) → §9 intake horizon → issuer known → Ed25519 verification → heavier-suite verification last. A Delta that fails any cheap check never reaches the expensive ones, so forged, stale, or replayed traffic costs an attacker nothing but the receiver's parse.

## 8. Strict Consistency Challenge (Escape Hatch)
For destructive operations (e.g., wiping storage), eventual consistency is overridden via an **RNS Link** to guarantee synchronous evaluation. To maintain Namespace Label Privacy (§3.3), the local node MUST NOT transmit plaintext strings during the Challenge.
 1. **Local Pre-Check:** The node evaluates locally; if denied, the request fails.
 2. **Challenge Link:** The node establishes an RNS.Link to the Authoritative Anchor (App Name: dacar, Aspects: auth, v1). If unreachable, the operation defaults to **DENY**.
 3. **Challenge Payload:** The local node calculates hypothesized hashes across its Primary Salt and all configured Legacy Salts (§10) and transmits them over the Link as a MessagePack array:
   [ <nonce_32_bytes>, [ <entry>, ... ] ]
   Each entry is a self-contained, fully-hashed hypothesis for exactly one salt — a 5-element array:
   `[ <salt_id_tag(16)>, <grantee_hash(16)>, <allow_relation_hash(16)>, <deny_relation_hash(16)>, <[object_segment_hashes]> ]`.
   * **salt_id_tag** = `Truncated_HMAC(salt, "dacar.salt.id")`; the Authority uses it to bind each entry to its matching configured salt (required to derive the `admin` relation hash for delegation recursion, §7.2) without ever exchanging the salt itself.
   * **grantee_hash** = the 16-byte identity hash of the request Grantee U.
   * **allow_relation_hash** = `Truncated_HMAC(salt, r)`.
   * **deny_relation_hash** = `Truncated_HMAC(salt, "-" + r)`. Both relation hashes are carried because the Authority must apply the deny-beats-allow rule (§7.3) and cannot derive the deny hash from the allow hash without plaintext, which §8.4 forbids.
   * **object_segment_hashes** = the per-segment `Truncated_HMAC` hashes of the request Object O, exact (the §3.3 wildcard flag is unset for a concrete request); the array length conveys the segment count.
 4. **Authoritative Evaluation:** The Authority evaluates this hashed request directly against its own absolute-latest CRDT state, never falling back to plaintext.
 5. **The Verdict Receipt:** The Authority responds with a MessagePack array:
   [ <1-byte verdict_status>, <8-byte server_hlc>, <32-byte nonce>, <64-byte ed25519_sig> ].
   * verdict_status: 0x01 for ALLOW, 0x00 for DENY.
   * The ed25519_sig MUST be computed over the unpadded binary concatenation of the preceding three fields (verdict_status + server_hlc + nonce).
    > **Envelope reservation:** A future version of the Verdict Receipt that carries additional signature suites MUST reuse the `[ <suite_byte>, <body> ]` envelope convention defined in §5.5, so one dispatch rule covers all signed Dacar payloads. The v1 verdict above is unchanged.
   >
6. **Enforcement:** An invalid signature, mismatched nonce, or DENY verdict fails the operation. An ALLOW verdict proceeds.
## 9. Garbage Collection & Storage Bounds
To guarantee bounded state growth, Dacar utilizes **Time-Horizon Tombstone Pruning**. However, Garbage Collection must never alter the resolved access state or destroy active re-grants.
 * **The Deletion Horizon:** Nodes enforce a hard horizon of H days (default: 180 days).
 * **Pairwise Pruning Condition:** Periodically, the node scans its state vector and identifies Tombstones (Remove Operations) that satisfy **ALL** of the following criteria:
   1. The tuple currently resolves to inactive (t_R(h) > t_A(h)).
   2. Both the Add timestamp and Remove timestamp are older than the deletion horizon (t_A(h) < Current Time - H and t_R(h) < Current Time - H).
 * **Pairwise Deletion:** For each qualifying tuple, the node MUST silently delete **BOTH** the Tombstone from the Remove Set AND its corresponding Operation from the Add Set.
   * *Constraint Note:* Time-Horizon Pruning bounds the history of revocations and historical denials. However, it does **not** cap the total count of currently-active, never-revoked grants. Deployments with many permanent grants and zero revocations maintain those active grants indefinitely.
 * **Intake Rejection:** Any incoming Delta (Add or Remove) older than Current Time - H MUST be immediately discarded to prevent highly delayed operations from bypassing pruned revocations.
   > **Note on Delay Tolerance:** Deployments relying heavily on high-latency optical/sneakernet transports (§11.3) SHOULD configure a significantly larger H (e.g., 365 days) to ensure valid, physically-delayed operations do not fall victim to Intake Rejection upon arrival.
   >
## 10. Privacy Salt Rotation & Grace Periods
To rotate a compromised Privacy Salt without global disruption:
### 10.1 Multi-Salt Configuration
Nodes support a Primary Salt (for new operations) and an ordered list of Legacy Salts.
### 10.2 Multi-Salt Evaluation Bounds
During the Hypothesis Generation phase (§7.1), the Evaluation Engine generates duplicate hypotheses for the Primary Salt and each configured Legacy Salt.
 * **Legacy Cap:** To prevent unbounded compute requirements, nodes MUST NOT configure more than 2 Legacy Salts concurrently.
 * **Shared Work Bound:** The total evaluation cap (maximum 50 visited nodes, §7.2) applies **per-request**, not per-salt. The engine MUST track visited nodes across all salt hypothesis tracks simultaneously. If the total shared cap is reached, the request fails.
### 10.3 Revocations and Sunsetting
 * **Overrides:** To revoke a legacy Tuple, an admin either copies the exact legacy byte hashes to issue a Remove (0x00), or issues an Explicit Deny (-relation) using the Primary Salt, which globally overrides the allowance.
 * **Sunsetting:** After H days, old Tuples naturally prune out, allowing the community to safely delete the Legacy Salt from configurations.
## 11. Synchronization & Transport Plane
Dacar delegates transport responsibilities to established Reticulum protocols. The transport family is: §11.1 RFed broadcast (many-to-many convergence via an RFed v3 node), §11.2 targeted LXMF store-and-forward, §11.3 optical Paper Messages (air-gapped/QR), and §11.4 the RRCP spool (store-and-forward over any RRCP convergence layer, including sneakernet mounts). Every transport carries the same §5.3 transport payload and funnels received bytes through the same verify-on-ingest seam (§11.2.4) — carrier choice never changes authorization semantics; only reachability and latency differ.
### 11.1 Eventual Consistency via RFed (Many-to-Many)
Global convergence of the CRDT State Vector is handled via **RFed** (the Reticulum Federation standard). The RFed carrier is a **version 3** node (the standard of the new-version node, implemented by the Python and JavaScript nodes; version 1 wire surfaces are retired): a v3 node announces **one** `rfed.link` destination per node — its `app_data` is `[name, stamp_cost, protocol version 3, backup]` — and serves every device request (hello, subscribe, publish, pull) over one hello-gated RNS Link session (RFed §3); Dacar nodes act as RFed devices (clients). The default topic is `dacar.policy.v1`, but it is **configurable per deployment**: because RFed is a broadcast (many-to-many) medium, nodes that must isolate their policy feed from other Dacar deployments sharing an RNS network SHOULD set a deployment-specific topic. (By contrast, §11.2 LXMF delivery and the §8 Challenge destination are addressed point-to-point to a specific Identity, so they derive isolation from RNS addressing rather than from a configurable name.) Nodes rely on RFed's native store-and-forward (posts queued per device, §3.5/§4.4) to asynchronously retrieve new Operations and merge them into the local LWW-Element-Set, each one authenticated via verify-on-ingest (§11.2) before it may mutate the CRDT.

#### 11.1.1 Inner Format — Compact Dacar Envelope
A Dacar Delta is **not** wrapped in an LXMF message inside the RFed post. A §5.3 Delta is already self-describing — self-addressed (Issuer Hash, field [0]), self-timed (HLC, field [3]), and self-signed (Ed25519, field [7]) — so an LXMF envelope would only duplicate the destination hash (RFed's `channel_hash` already routes it), the source hash (field [0]), the signature (field [7]), and the timestamp (field [3]), while adding ~111 bytes that push a typical 170-byte Delta past the single-packet budget (the v3 `/channel/publish` request (RFed §4.2) rides the device's held link; its payload beyond one packet travels as an `RNS.Resource` over that link, paying transfer latency — the compact format avoids the extra Resource hop for the common small Delta).

Instead, the channel post for a Dacar Delta reuses the RFed RTID source-identity prelude but carries the raw Delta in place of the LXMF tail:

```
plaintext    = "RTID"(4) ‖ sender_identity_pub(64) ‖ delta
inner_blob   = EC_encrypt(channel_identity.X25519_pub, plaintext)   # the post — opaque to the node
publish      = [channel_hash(16), inner_blob, stamp?]               # the /channel/publish request (RFed §4.2)
```

* `sender_identity_pub` is the publishing node's 64-byte RNS Identity public-key bundle (32-byte X25519 ‖ 32-byte Ed25519); it identifies the transport sender only.
* `delta` is the raw §5.3 transport payload (already signed by the Issuer).
* `stamp` is the standard RFed v3 channel proof-of-work stamp (RFed §4.2: LXMF's own stamper over `channel_hash ‖ post`), appended when the node advertises a non-zero `stamp_cost` (a v3 node's default is 0 — no stamp asked until the operator sets one; §10 item 15).

RFed treats the post **opaquely** — the node knows a channel as a 16-byte hash and nothing more (RFed §4.2): it never decrypts, parses, or modifies it, only validates the stamp, stores it, and fans it out to subscribers — so this is a private agreement between Dacar publishers and subscribers, invisible to the Python or JavaScript RFed nodes and to other RFed channel applications (which are keyed by `channel_hash` and may still use full LXMF posts of their own).

On receipt, the subscriber EC-decrypts `inner_blob` with the derived channel identity, verifies the `"RTID"` magic, recovers `sender_identity_pub`, and feeds the remaining `delta` bytes through the **same** verify-on-ingest seam as every other transport (§11.2): the Delta's own Ed25519 signature is the sole authenticity check, so a forged or stale Delta is dropped before it can mutate the CRDT, exactly as for LXMF or optical delivery. No envelope signature is added — and none is needed, since reaching the EC-decrypt step already required the channel private key (i.e. an authorised subscriber).

This compact format keeps a typical 170-byte Delta within the 500-byte RNS MTU (multi-hop, with stamp): ~499 bytes on the wire (467 without a stamp).

**One Delta per message.** A node MUST publish each §5.3 Operation as its own post (one envelope per Delta), never a batch of Deltas in a single post. The v3 `/channel/publish` does accept oversized payloads — anything beyond one packet travels as an `RNS.Resource` transfer over the held link (RFed §4.2) — but the receive path defines no batch decode: receivers apply Deltas one at a time through verify-on-ingest (`apply_payload`, single), so a multi-Delta msgpack array would be dropped as malformed on receipt. A node that has accumulated several Deltas (e.g. an outbox being flushed) simply performs one publish per Delta in order.

> **Note — LXMF framing retained.** Only the RFed broadcast channel uses the compact envelope. §11.2 targeted delivery and §11.3 Paper Messages still embed Deltas in full LXMF messages (title `dacar/sync/delta`); that path is unaffected.
### 11.2 Targeted Asynchronous Delivery (LXMF Store-and-Forward)
For forward-secret, point-to-point delivery to offline nodes (bypassing the public RFed broadcast):
 1. **LXMF & Ratchets:** The target node configures an LXMF destination and calls enable_ratchets() (or enforce_ratchets()).
 2. **The Wrapper:** The Delta Push payload is embedded in an LXMF message with the exact title `dacar/sync/delta`. A node MAY alternatively send a **batch**: an LXMF message titled `dacar/sync/batch` whose content is a MessagePack **array** of Delta Push payloads (§5.3), packed to the transport's size limit. The batch envelope is pure packing and adds no trust or ordering: a receiving node MUST decode the array and pass **every** element through the same verify-on-ingest as a lone Delta (§11.2.4), applying valid elements and dropping invalid ones individually — never all-or-nothing. Nodes MUST accept both titles.
 3. **Wake-Up Integration:** LXMF Propagation Nodes queue the message. When the edge node wakes, it pulls pending messages, decrypts via ratchets, and applies the Delta to the CRDT.
 4. **Cryptographic Boundaries:** Reticulum's destination ratchets provide *transport confidentiality and forward secrecy* only. The receiving node MUST verify each Operation's Ed25519 signature(s) against the claimed Issuer's public key(s) — obtained by recalling the `RNS.Identity` behind the Issuer Hash (a standard RNS identity hash, §4.1) from the network's announce store, or from an explicitly registered keyset for Threshold Groups — **before** the Operation is allowed to mutate the CRDT (§5.2; verify-on-ingest). An Operation whose Issuer is unknown to the node, or whose signature fails this check, is dropped. The signature remains the sole source of authorization authenticity, ensuring a Delta is equally valid whether received via RFed, LXMF, or Optical Sneakernet. (Whether the verified Issuer is itself *authorized* — i.e. its authority traces to a Root Trust Anchor — is resolved separately by the Evaluation Engine, §7, against the converged state.)
### 11.3 Air-Gapped & Optical Transport (Paper Messages)
Because targeted Deltas are LXMF messages, they natively support LXMF’s **Paper Message** format. Administrators can export Deltas to high-density QR codes for physical sneakernet transport to air-gapped or radio-silent infrastructure. The receiving node scans the optical data and authenticates the payload exactly as if received via RF.
### 11.4 Spool-Based Store-and-Forward (RRCP)
Deltas ride the [RRCP](https://github.com/bergie/rrcp) spool as sealed Paper Messages inside `cmd=lxm` envelopes (RRCP SPEC §9), inheriting every RRCP convergence layer: RNS Link/Resource, BLE, LoRa, and sneakernet mounts. The `dacar` CLI publishes with `dacar spool publish` and ingests with `dacar spool ingest`.

* **Envelope grade and TTL:** grade and `ttl` MUST follow RRCP SPEC §9.3 — a batch carrying a REVOKE rides grade `0` (flash: every bearer, including LoRa satellite), pure-grant batches ride `G`; the envelope `ttl` MUST be at least the slowest receiver's intake horizon `H` (§9), so an envelope does not expire before its deltas become ingestible.
* **Envelope `cap`:** the token authorizes spool injection only — an `execute` GRANT on `rrcp:cmd:lxm` under the RRCP §9.2 trust boundary. When the spool receiver's trust anchor is this node's own identity (the natural deployment: one identity is both the Dacar store admin and the RRCP spool owner), `dacar spool publish` mints it directly from the store; the `--cap` override serves the provisioned model. The cap is entirely independent of the delta's issuer signature — authorizing spool injection never authorizes a grant.
* **Payload:** always sealed §11.3 Paper Messages (raw packet bytes or `lxm://` URI text) — one batch envelope per message under the paper MDU. The store artifact never crosses the spool; only self-describing, idempotent §5.3 operations do.
* **Ingest:** the receiving node unseals with its own RNS identity and feeds every title-routed payload through the same verify-on-ingest seam as every other transport (§11.2.4). The envelope-level authorization (RRCP §5) and the delta-level verification remain independent checks.
* **Bootstrap:** a receiver with no trust anchors fails closed (every ingest rejected) — the initial anchor set is a local provisioning act, never unsealed network traffic (RRCP §9.4).
* **Non-goal:** the spool carries sealed payloads opaquely and never mediates enforcement. Store-and-forward gives eventual consistency only; destructive operations still require the synchronous §8 Challenge over an RNS Link.
## 12. Security Considerations
 * **Permanent Deny Veto:** An Explicit Deny unconditionally overrides Allows until that specific Deny Tuple is revoked.
 * **Timestamp Manipulation:** Operations projecting >24 hours into the future MUST be rejected to prevent LWW bias.
 * **Partition Penalties:** A demoted administrator's stale grants remain valid on any node that has not yet synced the demotion operation, emphasizing the need for Strict Consistency Challenges on destructive actions.

* **Post-Quantum Threat Model — (a) Forgery of signed policy:** Grants, Revocations, and §8 Verdict Receipts are authenticated by Ed25519. Forgery of a Delta (§5.3) or a Verdict (§8.5) requires breaking Ed25519 itself at forging time. A sufficiently large quantum computer running Shor's algorithm would break this; a harvest-now-decrypt-later adversary would **not**, because nothing about Ed25519 keys or signatures is secret and nothing is recorded today for later attack — the attack surface is the signing keys, not the recorded traffic. Mitigation is *suite agility* (§5.4/§5.5): payloads carry an algorithm identifier inside the signed pre-image so verifiers can require a stronger suite for an issuer without touching v1 semantics.
* **Post-Quantum Threat Model — (b) Harvest-now-decrypt-later on transport:** RFed channel encryption (§11.1.1), LXMF transport (§11.2), and RNS links are X25519-based; traffic recorded today could be decrypted retroactively once X25519 is broken. This is a property of Reticulum's transports, **outside Dacar's control** — Dacar's payloads are plaintext-by-design once the transport decryption is undone (except the salt-derived hashes, §3.3). The appropriate response is upstream Reticulum/LXMF transport agility, not a Dacar-level change; Dacar documents only that recording Deltas creates no *additional* retroactive exposure. Deployments that need long-term confidentiality of their policy history should apply an application-layer envelope (e.g., Factotum or RRCP) around Dacar payloads; Dacar itself provides none.
* **What a recorded Delta reveals to a passive observer:** the Issuer and Grantee identity hashes (stable pseudonyms, correlatable across Deltas), the tuple structure (segment count, wildcard flag, deny-vs-allow relation family), timestamps, and — on RFed — the publishing node's transport identity.
* **What a recorded Delta does not reveal:** the Object and Relation plaintext labels, which remain protected by the Privacy Salt (§3.3) as long as the salt stays secret; a passive observer cannot enumerate which permissions exist, only their hash topology. The salt is a *long-lived* secret: an observer recording hash-bearing Deltas today can dictionary-attack them retroactively if the salt is later compromised — a confidentiality-at-rest concern (bounded by §9 pruning, which limits how much hash history is retained), not a signature concern.

## 13. Local Node Store

How a node persists its configuration, signing identity, HLC, CRDT state, aliases, plaintext ledger, issuer-identity cache, and outbox is an **implementation choice** — a node MAY use a relational database, a key-value store, cloud storage, or no persistence at all. This section defines a **recommended file-based layout** that implementations are **encouraged** to adopt when they persist to the local filesystem, so that independently-developed CLIs (e.g. the Python and JavaScript reference implementations) can read and write the **same** store directory interchangeably.

The byte formats below are **normative for implementations that choose this file layout**: to claim compatibility with the reference store, an implementation MUST produce byte-identical files for every record except the identity file name (§13.10). The canonical Python `Store` is the reference implementation; other implementations SHOULD match its on-disk bytes. Implementations using a different persistence backend (database, cloud, etc.) need not follow this layout, but SHOULD preserve the same logical records and field semantics where applicable.

### 13.1 File Layout

The store directory (conventionally `~/.dacar/`, mode `0700`) contains loose files at its root — one per record, with the exact filenames below. Implementations choosing this layout SHOULD NOT use subdirectories or a key-value `.bin` layout for these records.

| File | Mode | Record |
|---|---|---|
| `config` | `0600` | Node configuration (INI text, §13.2) |
| `clock.msgpack` | `0644` | Persisted HLC (§5.1, §13.3) |
| `state.msgpack` | `0600` | CRDT snapshot (§6, §13.4) |
| `aliases` | `0644` | Human-readable name map (§13.5) |
| `ledger.msgpack` | `0600` | Plaintext grant ledger (§13.6) |
| `identities.msgpack` | `0600` | Issuer public-key cache (§11.2.4, §13.7) |
| `outbox.msgpack` | `0600` | Locally-issued, not-yet-published Deltas (§11, §13.8) |
| `sent.msgpack` | `0600` | Durable replay log of published Deltas (§11, §13.9) |
| `identity` | `0600` | Node signing identity private key (§13.10) |
| `pq_public_keys.msgpack` | `0600` | PQ public-key cache (§13.12) |
| `identity_pq` | `0600` | Node PQ signing seed (§13.13) |

Secret records (the salt, CRDT state, plaintext labels, and node-local signed payloads) are `0600`; the HLC and aliases are `0644` (they carry no secret material). Modes SHOULD be set explicitly (independent of umask).

`identities.msgpack`, `outbox.msgpack`, `sent.msgpack`, and `pq_public_keys.msgpack` are **lazy**: a fresh `init` SHOULD NOT create them. They appear only when first written (first issuer remembered / first Delta queued or published / first PQ public key cached).

### 13.2 `config` — INI

The node configuration is an INI text file (as written by Python's `configparser` and RNS's own config files). Option keys are lowercase. Sections appear in fixed order, each followed by a blank line:

```ini
[salt]
primary = <64 hex chars (32-byte Privacy Salt)>
legacy0 = <64 hex chars>   # optional, up to 2 (§10.1)
legacy1 = <64 hex chars>   # optional

[trust]
anchors = <16-byte hex>, <16-byte hex>, ...   # Root Trust Anchors (§4.1)
authoritative = <16-byte hex>                  # optional
anchor_pq_commitments = <anchor_hex>=<64-hex>, ...   # optional; full SHA-256 PQ commitments (§4.1.1)
anchor_soft_transition = <anchor_hex>, ...           # optional; per-anchor v1 grace flag (§4.1.1)

[policy]
deletion_horizon_days = <int>                 # §9, default 180

[rfed]
topic = <string>            # §11.1, default dacar.policy.v1
node = <16-byte hex>         # optional: the rfed peer to publish to
```

The `anchors` value is a comma-separated list of 16-byte RNS identity hashes (hex). `authoritative` is a single identity hash (optional). Hex values are lowercase, no `0x` prefix. **Unknown-key preservation:** implementations MUST preserve option keys and sections they do not recognise when rewriting the `config` file, or refuse to rewrite it entirely — an implementation that silently drops unknown keys would, for example, discard `anchor_pq_commitments` on rewrite and thereby unpin an anchor with no warning (a fail-open regression). Malformed values in the optional keys (wrong hex length, malformed pairs) MUST cause a configuration parse error at load time (fail-closed), never a silent skip. Conformance tests MUST cover unknown-key round-tripping.

### 13.3 `clock.msgpack` — HLC

A MessagePack map with two integer keys (snake_case):

```json
{ "last_ms": <uint48>, "logical": <uint16> }
```

### 13.4 `state.msgpack` — CRDT Snapshot

The serialized CRDT state vector (§6): a MessagePack array of rows, one per Tuple, in insertion order. Each row is a 7-element array:

```json
[ relation_hash(16), [object_hash(16), ...], wildcard_bool, grantee(16), issuer(16), add_ts|null, remove_ts|null ]
```

The Tuple Hash (§6.1) is recoverable from the first five fields and is not stored. `add_ts`/`remove_ts` are HLC integers (§5.1) or `nil`. This payload is **trusted-local-only** — it carries no signature material and MUST NOT be accepted from the network; network convergence uses signed §5.3 Operations via verify-on-ingest (§11.2.4).

### 13.5 `aliases` — rnns Text

A UTF-8 text file naming known identities, one entry per line:

```
<16-byte hex hash> <name> [<name2> ...] [  # note]
```

Multiple names for one hash are space-separated on the same line. An optional `# note` (preceded by two spaces) may follow. The file ends with a trailing newline; an empty registry serializes to zero bytes. The reserved name `self` always points to the node's own signing identity. Lines whose first token is not a 32-hex-char hash are ignored.

### 13.6 `ledger.msgpack` — Plaintext Ledger

A MessagePack map keyed by the **hex-encoded Tuple Hash** (§6.1 — `sha256(preimage).hex()`) to a row recording the plaintext annotation for grants issued locally:

```json
{ "<tuple_hash_hex>": { "object": "<string>|null", "relation": "<string>|null", "wildcard": <bool>|null, "first_seen": <uint> } }
```

Keys are snake_case (`first_seen`). Network-received Deltas have no plaintext and are absent from this ledger. `first_seen` is the physical HLC timestamp (high 48 bits) of the issuing operation.

### 13.7 `identities.msgpack` — Issuer Public-Key Cache

A MessagePack map from a 16-byte Issuer hash (hex key) to its **32-byte Ed25519 public key** (the signing half of the 64-byte RNS public key):

```json
{ "<16-byte hex>": <32 raw bytes> }
```

Only single-identity entries (threshold 1) are stored; Threshold Group keysets (§4.1) are not persisted here (resolved via explicit registration). Entries with a value length other than 32 bytes MUST be dropped on load (defensive: a poisoned entry causes a signature mismatch, not a trust breach).

### 13.8 `outbox.msgpack` — Unpublished Deltas

A MessagePack array of raw transport payloads — §5.3 v1 arrays or §5.5 versioned envelopes — signed Operations issued locally but not yet published via RFed (§11.1) or LXMF (§11.2), in issuance order:

```json
[ <payload bytes>, ... ]
```

`publish --outbox` flushes the outbox: each Delta is published and, once the transport accepts it, **moves** to `sent.msgpack` (§13.9) — it is not cleared in place. Publish is fire-and-forget (no delivery confirmation), so the signed bytes are retained (now in the sent box) for re-delivery to peers that join later. A corrupted or non-array record MUST be treated as empty (the CLI must not crash).

### 13.9 `sent.msgpack` — Published Deltas (Durable Replay Log)

A MessagePack array of raw transport payloads — §5.3 v1 arrays or §5.5 versioned envelopes — signed Operations this node has published (own issuance), as exact signed bytes, in publication order:

```json
[ <payload bytes>, ... ]
```

A Delta moves **outbox → sent box** on send (deduplicating by payload bytes). `publish --sent` re-publishes every entry without modifying the log; the CRDT merge is idempotent, so re-publishing an already-delivered Delta is a no-op on peers. `publish --all` is `--outbox` + `--sent` (everything this node has issued). The sent box does **not** include deltas received from peers (those are reconstructed from converged state, §6) nor external payloads published via `publish <file>` (those are not this node's issuance). `prune` bounds both the outbox and the sent box by the §9 horizon. A corrupted or non-array record MUST be treated as empty (the CLI must not crash).

### 13.10 `identity` — Node Signing Identity

The node's own RNS signing identity private key, persisted library-natively. Python RNS writes 64 bytes — 32-byte X25519 private + 32-byte Ed25519 private. Since `@reticulum/core` 0.9.8 the JavaScript CLI persists the same 64-byte Python-compatible layout through its storage adapter; key files in the legacy 128-byte private+public layout written by older reticulum-js versions remain loadable. The divergence between implementations adopting this layout is therefore the **filename only**: the Python CLI writes `identity`, while the JavaScript CLI writes `identity.key` — the bytes are the same 64-byte format and interchangeable, so either CLI can load the other's key file explicitly (both `--identity PATH` flags accept it). The two files are distinct and may coexist in one store directory. The C++ implementation shares the Python 64-byte `identity` format (microReticulum serializes the same private-key layout), so its stores carry a signing identity usable by both.

A store directory therefore carries the signing identity filename of whichever implementation initialized it. All other records (§13.2–§13.9) — and the identity key bytes themselves — are identical across implementations, so a store created by one CLI is fully readable — and writable — by any other. An implementation that did not initialize the store will not find its own identity filename in the directory; it SHOULD re-`init`, or point its `--identity PATH` flag at the foreign identity file to adopt it and issue Operations.

### 13.11 Cross-Implementation Interoperability

Implementations adopting this file layout SHOULD produce a store in which every record matches the canonical format above — including the identity private key bytes, which all implementations now serialize in the same 64-byte Python-compatible layout; only the identity file *name* differs (§13.10) — so that two independently-developed `dacar` CLIs sharing one store directory (e.g. over a mounted volume or sneakernet) interoperate without conversion:

 * `init` produces the same file set (config, clock.msgpack, state.msgpack, ledger.msgpack, aliases — the lazy records are absent).
 * `grants` / `check` read the CRDT, ledger, and aliases written by either implementation.
 * `grant` / `revoke` append to the ledger using the §6.1 Tuple Hash as the key, and queue to the outbox, in a format readable by either.
 * `publish --outbox` moves published Deltas from the outbox to `sent.msgpack`; `publish --sent` / `publish --all` re-send from it, in a format readable by either.
 * `identity remember` writes the 32-byte Ed25519 public key to `identities.msgpack`.

The canonical Python `Store` is the reference implementation; other implementations SHOULD match its on-disk bytes.

### 13.12 `pq_public_keys.msgpack` — PQ Public-Key Cache

A MessagePack **map with a version key**, so future key formats can evolve without ambiguity:

```json
{ "version": 1, "keys": { "<32-byte-hex PQ commitment>": <raw PQ public key bytes> } }
```

Keys are the **full 32-byte SHA-256 hash** of the raw public key (the §4.1.1 PQ commitment — deliberately not the truncated 16-byte identity-hash convention). Lazy: not created by `init`; appears when the first PQ public key is cached. Entries whose key hash does not match the SHA-256 of the stored value MUST be dropped on load (defensive, mirroring §13.7). This record is **not** an extension of `identities.msgpack` (§13.7), which remains exactly as specified — v1 files stay byte-identical (§13.11).

### 13.13 `identity_pq` — Node PQ Signing Seed

The node's ML-DSA-65 private key, persisted as its **32-byte seed** (FIPS 204 seeds deterministically derive the expanded key). File mode `0600`; contents are exactly the 32 seed bytes, with no envelope. The seed MUST be generated from a dedicated CSPRNG and **MUST NEVER be derived from the node's RNS identity key or any other classical key**: Shor's algorithm recovering an Ed25519/X25519 private key from public material must not cascade into the PQ seed, or the hybrid layer adds nothing. The seed is backed up and rotated alongside `identity` (§13.10), never after it. A store without this file is simply a v1 node; adding it never modifies any existing record, so stores created by any implementation remain fully interoperable (§13.11).
