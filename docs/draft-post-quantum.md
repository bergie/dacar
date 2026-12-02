# DRAFT: Post-Quantum Signatures for Dacar — Suite Agility Groundwork

**Status:** DRAFT v4. Phase A has been reviewed and approved across three review rounds and is **committed to `SPEC.md` as SPEC 1.8**. Phase B is held pending the six-fix revision agenda (§C), now with reviewer-supplied design anchors (§G.1). **Version:** 4

**Framing:** two phases, with an explicit scope split after review:

- **Phase A — identifier groundwork (now in SPEC 1.8):** suite registry, v2 transport envelope with fail-closed dispatch, canonical versioned pre-image rule, Tuple Hash suite-invariance, out-of-band anchor PQ commitment with immediate pinning, PQ seed/cache store formats, parsing limits and a cost-weighted verification budget, the §8 verdict envelope reservation, and the §12 threat model. v1 wire formats, signature semantics, and store files are byte-identical. One flagged interpretive refinement (§B4 note): pinning enforcement is active only on nodes that implement the pinned suite's verification, so a v1-only network is behaviourally unchanged.
- **Phase B — held back (SPEC 2.0):** the suite 0x02 body definition, delegated-issuer key binding, suite floors for non-anchor issuers, Group ID v2, PQ public-key distribution. The reviewers identified six defects in the Phase B sketches (§C); these must be resolved before any Phase B spec text is finalized. The second reviewer offered to turn the six into a formal revision brief.

**Wording rule:** Dacar is never described as "quantum-safe", "quantum-proof", or similar anywhere in the spec or README. The approved framing is exactly the threat model now in SPEC §12.

---

## 0. Verification log — claims checked before being written into the spec

| Claim | Status |
|---|---|
| v1 receivers drop a `[suite, body]` 2-element payload without a code change | **Verified empirically** on the Python reference (`Operation.from_payload` raises `ValueError: payload must be an 8-element MessagePack array` for all six malformed variants, including `[2, bytes]`, `[2, [1,2,3]]`, `[2, "hello"]`, `[1, body]`, empty, and 9-element arrays) and on the JavaScript reference (same 8-element guard, thrown before any field indexing). C++: verified by inspection — `Operation.cpp:149` `unpackArraySize() != 8` rejects first. Pinned as a cross-implementation conformance test (§F). |
| Paper/QR capacity | **Verified** in LXMF 1.0.1 source (`LXMessage.py`): `QR_MAX_STORAGE = 2953`, `PAPER_MDU = ((2953 − len("lxm://")) × 6) // 8` = **2210 bytes** — a single code, base64-inflated, with no chunking in the library. Suite 0x02 Deltas exceed it; PQ public keys (1952 B) fit. |
| Node.js ships ML-DSA-65 in SubtleCrypto | **Verified locally on Node 26.7.0**: `crypto.subtle.generateKey({name:"ML-DSA-65"})` succeeds (emits an *experimental feature* warning). Consistent with the WICG "Modern Algorithms in the Web Cryptography API" spec (Oct 2026). |
| `@noble/post-quantum` is Cure53-audited | **Corrected — not true for this package.** The npm README states verbatim: *"The library has not been independently audited yet"*, with a **self-audit at 0.6.1 (Apr 2026)**. Cure53 audits cover the other noble libraries. If used, pin the exact release hash and track audit status. |
| `FiloSottile/mldsa` is a usable C library for ESP32-S3 | **Corrected — it is Go** (`mldsa.go`, `go.mod`; BSD-3-Clause, actively maintained). Fine for tooling, useless for microReticulum. The C++ candidate is **PQClean** (verified: `crypto_sign/ml-dsa-44|65|87`, FIPS 204-aligned, pushed Aug 2026; per-file licenses to be checked before vendoring). |
| Python `mldsa` (FiloSottile/mldsa-py) is a usable ML-DSA library | **Partially corrected — verify-only, by deliberate design** ("secrets can't be handled in constant-time in Python"). Ideal for every verifying node; signing needs a native path (resolved in D8). |
| ML-DSA verification is "orders of magnitude" costlier than Ed25519 | **Corrected by reviewer.** ML-DSA verification is roughly the same order of magnitude as Ed25519 verification (signing is the expensive operation; the real PQ costs are bandwidth and RAM). The original 16× weight was an unsound estimate and has been replaced (§B7). |
| `@noble/post-quantum` lacks a FIPS 204 context parameter | **Refuted — verified.** `ml_dsa65.sign(msg, secretKey, opts)` accepts `opts.context` and `verify(sig, msg, publicKey, opts)` consumes it (`getMessage()` wires it into the signed message). Together with mldsa-py's `context=` kwarg and PQClean's `crypto_sign_signature_ctx`, the native FIPS 204 context parameter is supported by all three libraries — resolving R1 (§G.1). |
| Older CLIs preserve unknown config keys on rewrite | **Refuted — confirmed fail-open in Python and JS.** Python `Store._write_config` built a fresh `ConfigParser` and JS `_encodeConfigIni` serialized only known fields: a rewrite silently dropped `anchor_pq_commitments` and unpinned the anchor. **Fixed in both implementations** (unknown keys/sections preserved verbatim on rewrite; known-optional keys never resurrected; byte-identical output for stores without unknown keys) with conformance tests in both suites. C++ has no INI config writer (config arrives via constructor params from the host application) — nothing to preserve. |
| Table sizes | **Corrected.** Exact msgpack arithmetic: v1 3-of-5 = **302 B**; v2 (−65) 3-of-5 ≈ **10.2 KB**; v2 (−87) 3-of-5 ≈ **14.2 KB**. N=1 sizes confirmed (170 B / ≈3.5 KB / ≈4.8 KB). |

---

## A. Phase A — scope now in SPEC 1.8

1. **Suite registry** (§5.4): 1-byte identifier space; 0x01 = exactly today's v1 behaviour; 0x02 reserved; 0x00 invalid; unknown suites rejected fail-closed.
2. **Versioned, canonical pre-image rule** (§5.4): suites ≥ 0x02 prepend their suite byte to their pre-image; all fields fixed-width or explicitly length-prefixed.
3. **v2 transport envelope** (§5.5): `[ <suite_byte>, <body> ]`; v1 receivers drop it fail-closed at the 8-element guard (verified, §0); one dispatch convention also reserved for §8 Verdicts.
4. **Tuple Hash suite-invariance** (§5.4, cross-referenced in §6.1).
5. **Root anchor PQ commitment** (§4.1): full SHA-256 (32 B), out-of-band, pinning effective at configuration for suite-capable nodes (with the 1.8-safe refinement, §B4 note).
6. **PQ store records** (§13.12/§13.13): versioned `pq_public_keys.msgpack` and the raw 32-byte `identity_pq` seed file; never derived from the RNS identity key.
7. **Parsing limits and cost-weighted verification budget** (§7.4).
8. **§12 threat model**: forgery-of-policy vs harvest-now-decrypt-later; what a recorded Delta reveals and does not.
9. **`[trust]` config keys** (§13.2): `anchor_pq_commitments` and `anchor_soft_transition`.

**Deliberately excluded from 1.8** (per review): binding semantics for delegated issuers, suite floors for non-anchor issuers, the suite 0x02 body definition, PQ public-key distribution, Group ID v2. These live in §C as the Phase B revision agenda.

---

## B. Phase A spec changes — as applied to SPEC.md

The following sections were merged into `SPEC.md` (uncommitted working tree):

- **§12 additions** — threat model (B1 text below).
- **§4.1 addition** — anchor PQ commitment with pinning-at-configuration (B4).
- **§5.4** — suite registry, versioned pre-image rule, canonicality, Tuple Hash invariance (B2).
- **§5.5** — v2 transport envelope, dispatch rules, verdict envelope reservation (B3, body sketch removed — that belongs to the 0x02 suite registration in Phase B).
- **§6.1 pointer** — suite invariance note.
- **§7.4** — parsing limits, cost-weighted verification budget, cheap-checks-first, never-all-or-nothing (B7, with the reviewer's weight correction).
- **§8.5 note** — verdict envelope reservation.
- **§13.1/§13.2/§13.12/§13.13** — store layout rows, `[trust]` config keys, PQ cache and seed records (B5).

Reference text preserved below for review traceability.

### B1. §12 threat model

> **Post-Quantum Threat Model.** Dacar separates two distinct threats.
>
> **(a) Forgery of signed policy.** Grants, Revocations, and §8 Verdict Receipts are authenticated by Ed25519. Forgery of a Delta (§5.3) or a Verdict (§8.5) requires breaking Ed25519 itself at forging time. A sufficiently large quantum computer running Shor's algorithm would break this; a harvest-now-decrypt-later adversary would **not**, because nothing about Ed25519 keys or signatures is secret and nothing is recorded today for later attack — the attack surface is the signing keys, not the recorded traffic. Mitigation is *suite agility* (§5.4/§5.5): payloads carry an algorithm identifier inside the signed pre-image so verifiers can require a stronger suite for an issuer without touching v1 semantics.
>
> **(b) Harvest-now-decrypt-later on transport.** RFed channel encryption (§11.1.1), LXMF transport (§11.2), and RNS links are X25519-based. Traffic recorded today could be decrypted retroactively once X25519 is broken. This is a property of Reticulum's transports, **outside Dacar's control**; Dacar's payloads are plaintext-by-design once the transport decryption is undone (except the salt-derived hashes, §3.3). The appropriate response is upstream Reticulum/LXMF transport agility, not a Dacar-level change; Dacar only documents that no *additional* retroactive exposure is created by recording Deltas.
>
> **What a recorded Delta reveals to a passive observer:** the Issuer and Grantee identity hashes (stable pseudonyms, correlatable across Deltas), the tuple structure (segment count, wildcard flag, deny-vs-allow relation family), timestamps, and — on RFed — the publishing node's transport identity. **What it does not reveal:** the Object and Relation plaintext labels, which remain protected by the Privacy Salt (§3.3) as long as the salt stays secret; a passive observer also cannot enumerate which permissions exist, only their hash topology. Note the salt is a *long-lived* secret: an observer recording hash-bearing Deltas today can dictionary-attack them retroactively if the salt is later compromised, which is a confidentiality-at-rest concern (§9 pruning bounds how much hash history is retained) rather than a signature concern.

### B2. §5.4 suite registry, versioned pre-image, Tuple Hash invariance

> **Suite registry.** Every Dacar Operation belongs to a **signature suite**, identified by a 1-byte value: `0x01` = Active (v1): Ed25519 only, over the §5.2 pre-image, exactly as specified there; the suite byte does **not** appear in the §5.2 pre-image, keeping v1 signatures byte-compatible. `0x02` = Reserved for a hybrid suite (Ed25519 plus an additional FIPS 204 signature); its pre-image, body layout, and verification rules are registered when the suite is activated; until then 0x02 payloads MUST be rejected. `0x00` = Invalid, MUST be rejected. Implementations MUST reject unknown suite values fail-closed.
>
> **Versioned pre-image rule (suites ≥ 0x02).** The signed pre-image for every suite except 0x01 begins with the suite byte, followed by that suite's own field layout. All pre-image fields MUST be fixed-width or carry an explicit length, so two distinct field-boundary choices can never produce the same pre-image bytes (the §5.2 fields already satisfy this). Every future signature is thereby domain-separated from v1 and from every other suite by construction.
>
> **Tuple Hash invariance.** The Tuple Hash (§6.1) MUST remain independent of the signature suite: computed identically for v1 and every future suite, so Grants and Revocations across suites resolve against each other in one LWW-Element-Set. Suite agility lives only in the signature layer and the transport envelope, never in the state layer (§6).

### B3. §5.5 v2 transport envelope (dispatch only; body deferred to suite registration)

> **Dispatch.** A §5.3 v1 payload is a MessagePack array whose element [0] is 16 bytes. Future-suite payloads travel as a MessagePack **2-element array**: `[ <suite_byte>, <body> ]`, `suite_byte` ≥ 0x02. A v1 receiver encountering such a payload MUST drop it as malformed (element [0] is not a 16-byte identity hash) — fail-closed, no v1 code change (verified on all three implementations, §0). A suite-aware receiver MUST dispatch on the suite byte and MUST NOT interpret a suite-0x01 payload as anything but a v1 payload. v1 and future-suite payloads MAY share a transport; each is verified under its own suite.
>
> **Verdict reservation (§8).** A future Verdict Receipt version carrying additional signature suites MUST reuse the same `[ <suite_byte>, <body> ]` convention, so one dispatch rule covers all signed Dacar payloads. The v1 verdict (§8.5) is unchanged.

### B4. §4.1 anchor PQ commitment (with the 1.8-safe pinning refinement)

> A Root Trust Anchor MAY additionally be configured with a **PQ commitment**: the **full SHA-256 hash (32 bytes)** of the anchor's ML-DSA-65 public key, pinned out-of-band (delivered with the anchor configuration, never over Dacar's own transports). Commitments use the full 32-byte SHA-256, **not** the truncated 16-byte identity-hash convention — PQ keys are large and only ever referenced by this hash, so the reference must be collision-resistant in full.
>
> **Pinning takes effect at configuration, not at fetch.** A node holding a configured PQ commitment for an anchor treats that anchor as **hybrid-pinned immediately**: v1-only Deltas purporting to come from that anchor MUST be rejected from the moment the commitment is configured, whether or not the PQ public key has been fetched. v2 Deltas from it verify only after the key has been fetched and `SHA-256(pk) == commitment` holds; until then verification fails — fail-closed in both directions.
>
> **1.8-safe refinement (flagged for reviewer confirmation).** Pinning enforcement is active on a node only once the node implements the pinned suite's verification (i.e., the suite is registered *and implemented* with its suite byte recognized). A v1-only node therefore behaves exactly as before — in a 1.8-only network, configuring a commitment is inert. Once suite 0x02 exists, every suite-capable node enforces the floor immediately upon seeing the configured commitment; nodes that implement the suite but lack the pinned key fail closed (reject v1, cannot yet verify v2) until the fetch succeeds. This reconciles "immediate pinning" with the reviewer's finding that pinning without a replacement path strands historical v1 grants: the re-issue sweep (§C, R4) ships with suite activation, so no deployment ever pins before it can re-issue.

### B5. §13.12/§13.13 PQ store records

> **`pq_public_keys.msgpack` — PQ public-key cache.** A MessagePack **map with a version key**: `{ "version": 1, "keys": { "<32-byte-hex PQ commitment>": <raw PQ public key bytes> } }`. Lazy (not created by `init`). Entries whose key hash does not match the SHA-256 of the value MUST be dropped on load. Not an extension of `identities.msgpack` (§13.7), which remains exactly as specified — v1 files stay byte-identical (§13.11).
>
> **`identity_pq` — node PQ signing seed.** The node's ML-DSA-65 private key as its **32-byte seed** (FIPS 204 seeds deterministically derive the expanded key), mode `0600`, contents exactly the 32 seed bytes, no envelope. The seed MUST be generated from a dedicated CSPRNG and MUST NEVER be derived from the node's RNS identity key or any classical key: Shor's algorithm recovering an Ed25519/X25519 private key from public material must not cascade into the PQ seed, or the hybrid layer adds nothing. Backed up and rotated alongside `identity` (§13.10), never after it. A store without this file is simply a v1 node.

### B7. §7.4 parsing limits and cost-weighted verification budget

> **Pre-parse length limits.** Receivers MUST enforce byte-length limits **before** parsing: a transport-payload candidate longer than 64 KB MUST be dropped unread; a §5.3 v1 payload must decode to exactly 8 elements; a §5.5 envelope to exactly 2. Within a decoded Delta: Segment Count S ≤ 8, signature member count N ≤ 8 (M ≤ 8 for Threshold Groups), batch length ≤ 32 Deltas per LXMF batch message. Any violation drops the payload before any hashing or signature work.
>
> > **v1-visible change (flagged, accepted by review).** v1 currently accepts any Segment Count a uint8 can express, any threshold M, and unbounded batch length. The caps above reject some payloads v1 permits. Rationale: PQ-era headroom and DoS hardening. Values retained as reviewed (OQ-8 → D7).
>
> **Cost-weighted per-message verification budget.** Alongside the §7.2 work bounds (max 10 recursion hops, max 50 visited nodes per request), receivers MUST enforce a per-message budget of **64 verification units**, weighted by each suite's registered verification weight **w**. The suite-0x01 weight is fixed at **1**. Weights for suites ≥ 0x02 are registered when the suite is activated and MUST be derived from **measured** verification times on the weakest supported hardware class (ESP32-class), not from desktop reference timings — ML-DSA verification is expected to be the same order of magnitude as Ed25519, not orders of magnitude (reviewer correction; §0). Until the §F5 benchmark lands, implementations MAY provisionally assume w = 4 for ML-DSA-65; the registered value supersedes the provisional one. The budget bounds worst-case verification stall per received message.
>
> **Node-level rolling budget.** Per-message caps do not bound a flood of individually-compliant messages. Receivers MUST additionally enforce a node-level rolling budget (default 4096 units per 60 seconds, configurable) that throttles sustained verification load.
>
> **Never all-or-nothing.** The budget does not override §11.2's batch semantics: receivers MUST process batch elements **in order until the budget is exhausted**, applying each verified element, and MUST drop the remainder individually — never rejecting the whole batch. Senders needing larger batches split across messages; this is a protocol-coordination note, not a receiver relaxation.
>
> **Cheap checks first.** Per element, receivers MUST order verification work: structure and length validation → HLC window (§12) → §9 intake horizon → issuer known → Ed25519 verification → heavier-suite verification last. A Delta failing any cheap check never reaches the expensive ones.

### §8.5 verdict envelope reservation

> A future Verdict Receipt version carrying additional signature suites MUST reuse the `[ <suite_byte>, <body> ]` envelope convention from §5.5, so one dispatch rule covers all signed Dacar payloads. The v1 verdict is unchanged.

### §13.2 `[trust]` config additions

> ```ini
> anchor_pq_commitments = <anchor_hex>=<64-hex>, ...   # optional; full SHA-256 PQ commitments (§4.1)
> anchor_soft_transition = <anchor_hex>, ...           # optional; per-anchor v1 grace flag (§4.1)
> ```

---

## C. Phase B — revision agenda (six fixes from reviewer 2; held until resolved)

**Resolved since this section was drafted:** R1 is resolved by verification (§G.1) — the native FIPS 204 `ctx` parameter is supported by all three libraries, and the reviewer reconfirmed the exact construction (`0x02 ‖ <§5.2 fields> ‖ <signer_pq_commitment>` with `dacar.suite.0x02.delta` as the ctx parameter). R2/R3/R4 anchors reconfirmed (§G.1), with R4's sweep sequencing pinned: re-issue active grants as Suite 0x02 from `ledger.msgpack` **before** clearing `anchor_soft_transition`, so late-joining nodes never diverge on historical v1 grants. R6 is decided (D8). R7–R8 (§C.2) are new cross-spec agenda items. The second reviewer's offer to write the formal revision brief is still pending the human's decision.

The second reviewer's offer to turn these into a formal revision brief is pending the human's decision; the items below are the draft's own restatement.

- **R1. The suite 0x02 body must carry each signer's PQ commitment.** The v2 body as sketched (§5.3 shape + signature pairs) has no slot for the 32-byte PQ commitment that §B3's key-binding rule and §B6's hash-reference distribution both require. Add a per-signer commitment field. Also settle **whether `ctx` is the FIPS 204 context parameter or a message prefix** — the v2 text currently does both, and all three libraries must support whichever is chosen (mldsa-py supports a context parameter; verify @noble/post-quantum's API before deciding).
- **R2. A Grant-carried commitment must be signed.** The v2 pre-image `0x02 ‖ §5.2 fields` has no slot for `issuer_pq_commitment`; riding outside the pre-image it is forgeable. Decide the pre-image slot and its relation to the Tuple Hash (commitments must not enter the Tuple Hash — §5.4 invariance). Also define a **recovery path for a lost PQ key**: create-once plus rotation-by-old-key leaves none; a grantor-signed rebind op would do.
- **R3. First-seen-wins is not convergent.** Two nodes seeing conflicting bindings in different orders end in different states. A binding is valid only if it matches a commitment from an anchor pin or a Grant; unanchored conflicts mark the issuer **unbound or poisoned**, so the outcome never depends on arrival order.
- **R4. Pinning breaks historical v1 Deltas.** A late-joining node rejects the pinned anchor's old v1 grants while nodes already holding them keep them — state divergence. HLC cutoffs don't fix this (forged signatures can be backdated). Safe rule: a **re-issue sweep at pinning** — re-sign active grants as v2 from the plaintext ledger and update `sent.msgpack` before the floor goes live.
- **R5. Verification weights must be measured, not assumed.** ML-DSA verify is same-order as Ed25519 verify (the expensive operation is signing; the real PQ costs are bandwidth and RAM). Weights come from measured Ed25519 **and** ML-DSA verify times on the same ESP32-S3 board (§F5 measures both). The 16× figure is withdrawn; §B7 now registers weights per suite from measurement. Per-message caps also don't bound floods — the node-level rolling budget (§B7) addresses that.
- **R6. Native signing binding (OQ-9 resolved).** Use a tiny `cffi`/`ctypes` wrapper around the **same vendored PQClean `ml-dsa-65` C files** needed for ESP32-S3 (one audited/tested C codebase across both runtimes), or delegate signing to the Node CLI on workstations. Option (c) (pure-Python signing) is unavailable from mldsa-py anyway and would add side-channel exposure on the signing machine. Note: adding the vendored C source is a new dependency — needs explicit approval.

**Held back from 1.8 pending R1–R4:** delegated-issuer key binding, suite floors for non-anchor issuers, the suite 0x02 body definition, PQ public-key distribution (§B6 of draft v2 — now Phase B only), Group ID v2.

### C.2 Cross-spec contract points (Factotum / Volvelle) — new Phase B agenda items

Two contract points between SPEC.md (Phase B) and `../volvelle/docs/factotum-like.md` (Factotum proto registry, `proposals.md` P4) that the revision brief must pin down; the draft deliberately records them without deciding (factotum-like.md is owned by the Volvelle repo — its local AGENTS.md governs any edit there):

- **R7. Factotum proto name and capability mapping for suite 0x02 verification.** `factotum-like.md` §4.2 states `proto=dacar` never changes meaning and PQ/hybrid Dacar key suites arrive as *new registry entries*; `proposals.md` P4 sketches the hybrid composite as `ed25519+ml-dsa` for manifest signing. The revision brief must define (a) the exact proto name under which a Factotum host verifies Suite 0x02 Deltas (candidate: a new `dacar`-derived registry entry such as `dacar-0x02` or the P4 composite name — the choice belongs to the Volvelle registry, not this spec), and (b) how a single ROM capability grant in `factotum/ctl` / a manifest `needs=` line maps to both `proto=dacar` (v1 verification) and the new proto (Suite 0x02 verification) — e.g. whether one grant covers both protos or the ROM declares both — so ROMs never silently drop valid v2 grants and v1 issuers keep working.
- **R8. Manifest `sig-algo` / `author=` provenance binding aligned with the Dacar PQ commitment.** `factotum-like.md` §2.1–2.2 defines `author=` as a raw public key whose length is declared by `sig-algo`. A hybrid `sig-algo` (e.g. `ed25519+ml-dsa65`) with an inlined author key would carry ~3,968 hex chars (64 for Ed25519 + 3904 for the ML-DSA-65 pk) — acceptable for rngit files on disk, but the alternative aligned with SPEC §4.1.1 is `author=<64-hex-ed25519>:<64-hex-SHA-256-PQ-commitment>`, reusing Dacar's 32-byte commitment convention so Factotum and Dacar can share one `pq_public_keys.msgpack` cache for both Dacar issuers and ROM authors. The revision brief (jointly with Volvelle's P4) must pick and specify the format; the Dacar side's commitment format (§4.1.1) is already stable for this purpose.

### Reviewer decisions recorded

- **D1.** Suite 0x02 = Ed25519 + **ML-DSA-65** (NIST Category 3; ~1.3 KB saved per signature vs −87, ~4 KB on 3-of-5, materially less ESP32-S3 stack; −87 remains relevant for CNSA 2.0 / NSS mandates only).
- **D2.** Suite floor for anchors = out-of-band pin, effective at configuration for suite-capable nodes (§B4, with the 1.8-safe refinement).
- **D3.** Delegated issuer binding = dedicated key-binding op — **but held for Phase B revision** (R1–R3) before any spec text.
- **D4.** PQ key fetch = LXMF request/response primary; any cached peer may serve (self-authenticating commitment); opportunistic Paper/QR caching; anti-amplification guards — all Phase B, tied to R3.
- **D5.** v2 Deltas on RFed = **Resource-over-link**.
- **D6 (OQ-7).** AEAD confidentiality layer **declined**: it would convert a salt compromise from a dictionary-attack risk into full plaintext exposure of policy history, and breaks the RFed single-packet budget whenever a stamp is present. Over-the-air confidentiality belongs in the transport layer (or RRCP/Factotum envelopes). Removed from the open questions; the §12 text retains the "outside Dacar's control" framing without the option.
- **D7 (OQ-8).** Caps kept: S ≤ 8, N/M ≤ 8, batch ≤ 32 as normative defaults (no deployment path needs more; predictable ESP32-S3 memory).
- **D8 (OQ-9).** Native signing binding via the shared vendored PQClean `ml-dsa-65` C source (cffi/ctypes), or Node-CLI signing on workstations. Open shipping question for the Python C extension: prebuilt wheels vs compiler requirement — recorded under R6; the Node fallback covers the gap meanwhile.
- **D9 (OQ-10).** Suite 0x02 Deltas: **declared non-support over LXMF 1.x Paper/QR**; suite 0x01 keeps working there indefinitely. Note (corrected in review round 3, §G): the 1952-byte PQ key vs 2210-byte paper MDU comparison ignored LXMF framing overhead (~150–200 B estimated: destination hash, signature, payload structure, encryption) — a real packed-size calculation is required before relying on paper key exchange; a raw (non-LXMF) QR fits easily either way.
- **D10 (OQ-6).** Verdict suite agility deferred to Phase B; the `[suite, body]` envelope reservation is in 1.8 so the convention exists.

---

## G. Review round 3 record — SPEC 1.8 finalized

All five fix-before-committing items and the three smaller items resolved:

1. **Unknown-key preservation (§13.2).** Spec text added: implementations MUST preserve unknown option keys/sections on rewrite or refuse to rewrite; malformed optional-key values MUST fail configuration load (never silently skip). Confirmed empirically that both Python and JS CLIs dropped unknown keys — **fixed in both** (unknown keys/sections preserved verbatim; known-optional keys that a write intentionally omits are not resurrected; byte-identical output when no unknown keys exist). Conformance tests added alongside the envelope-dispatch test in both suites. C++ has no config writer — nothing to fix.
2. **§4.1.1 contradiction resolved.** The normative sentence now carries the condition itself: pinning binds nodes that *have the configured commitment and implement the pinned suite's verification*; v1-only nodes do not enforce the floor and MUST surface a visible `pin configured but not enforced` warning so an inert pin is never mistaken for protection.
3. **Soft-transition semantics defined** (§4.1.1): the per-anchor flag suspends the pin's v1 rejection for that anchor during a planned migration; it MUST be surfaced as an active warning and MUST be cleared once the migration completes (e.g., after the R4 re-issue sweep).
4. **Threshold-group scope stated** (§4.1.1): PQ commitments apply only to single-identity anchors; a commitment configured for a Threshold-Group anchor is rejected at configuration load (fail-closed) until Group ID v2 defines group commitments.
5. **Rolling budget made principled** (§7.4): the 4096 units/60 s default is marked **provisional**, to be re-derived from measured ESP32-class verification times (§F5) rather than treated as calibrated; **exhaustion defers and retries** — unprocessed payloads are retained (store-and-forward transports already retain the data), never silently dropped, since silent drops lose legitimate grants.

Smaller items: **D9 corrected** — the 1952-byte PQ key vs the 2210-byte paper MDU comparison ignored LXMF framing (~150–200 B estimated: destination hash, signature, payload structure, encryption overhead), so a real packed-size calculation is required before relying on paper key exchange; a raw (non-LXMF) QR fits easily either way. **§12(b)** now points deployments needing long-term confidentiality of policy history to application-layer envelopes (Factotum/RRCP) — D6 stays intact with no Dacar mechanism. **D8/R6** records the open shipping question for the Python C extension (prebuilt wheels vs compiler requirement); the Node-CLI fallback covers the gap meanwhile.

### G.1 Design anchors for the Phase B revision brief (reviewer-supplied)

- **R1 (resolved by verification).** Use the **native FIPS 204 `ctx` parameter** (`ctx = b"dacar.suite.0x02.delta"`) — FIPS 204 already domain-separates ctx internally (`0x00 ‖ len(ctx) ‖ ctx ‖ M`), so prepending it to the message bytes would double-prefix. The signer's PQ commitment goes into the signed ML-DSA message: `0x02 ‖ <§5.2 fields> ‖ <signer_pq_commitment>`, with `dacar.suite.0x02.delta` passed as the ctx parameter. Verified uniform across all three libraries (§0).
- **R2/R3.** The delegate's `issuer_pq_commitment` is carried **inside the Grant and signed in the Grant's v2 pre-image**, making binding validity fully deterministic: a key-binding op is valid iff `SHA-256(pk) == issuer_pq_commitment` from an active Grant (or an out-of-band anchor pin) — arrival order never matters. **Lost-key recovery:** the granting parent/anchor issues a superseding Grant (higher HLC, new `issuer_pq_commitment`) or an explicit parent-signed rebind op — rooted in the parent's authority, so an attacker who broke the delegate's Ed25519 key cannot self-rebind.
- **R4.** Re-issue active grants as suite 0x02 from the plaintext ledger **before** enabling `anchor_pq_commitments`, with `anchor_soft_transition` available during rollout — late-joining nodes cannot diverge on historical v1 grants.

## OQ. — closed

All open questions are resolved: OQ-1 → D1, OQ-2 → D2, OQ-3 → D3, OQ-4 → D4, OQ-5 → D5, OQ-6 → D10 (deferred), OQ-7 → D6 (declined), OQ-8 → D7 (kept), OQ-9 → D8 (native binding), OQ-10 → D9 (non-support, corrected in §G). Remaining Phase B decisions live inside the R1–R6 agenda (§C).

---

## E. ML-DSA library report (reconciled after verification)

| Implementation | Verify | Sign | Candidate | License | Notes |
|---|---|---|---|---|---|
| Python | **Yes** — `mldsa` 1.0.1 (FiloSottile/mldsa-py) | **Yes, via D8** — cffi/ctypes wrapper over the shared vendored PQClean `ml-dsa-65` C source (same files as ESP32-S3); fallback: delegate signing to the Node CLI on workstations | verify: mldsa-py; sign: vendored C via cffi | mldsa-py: CC0-1.0 OR 0BSD | mldsa-py is verify-only by design (no constant-time signing in Python) — zero dependencies, single file, ideal for every verifying node. `liboqs-python` and `pqcrypto` avoided (native weight / Dilithium version skew). |
| JavaScript | **Yes** | **Yes** | `@noble/post-quantum` 0.7.1 | MIT | Pure JS, zero dependencies, browsers + Node/Deno — required anyway (Firefox/Safari lack native ML-DSA in SubtleCrypto). **Audit status: NOT independently audited**; self-audited at 0.6.1 (Apr 2026). Pin the exact release hash; track audit status. |
| C++ (ESP32-S3) | **Yes** (vendored) | **Yes** (vendored) | **PQClean** `crypto_sign/ml-dsa-65` | per-file (public domain / MIT / NIST-derived — check per source file before vendoring) | `FiloSottile/mldsa` is Go — not usable on microReticulum. PQClean's portable C must be vendored into the PlatformIO build; the **same files** back the Python signing wrapper (D8). **New dependency — needs explicit approval before Phase B code.** |

All licenses are EUPL-1.2-compatible.

---

## F. Test plan (Phase A deliverable in 1.8; Phase B targets pending §C)

**Implementation status (Phase A, this round):** F1's malformed matrix is a named conformance test in all three suites; the §7.4 caps/budget and cheap-checks-first intake are implemented in Python (26 tests) and JavaScript (15 tests); C++ implements the caps (3 Unity tests) — the budget machinery is deferred there pending F5. F2/F3 (KAT, fuzz) remain Phase B targets pending the vendored PQClean source; F5 (ESP32-S3 benchmark measuring Ed25519 *and* ML-DSA-65 verify) is the gate for the registered suite weights.

1. **Cross-implementation conformance baseline:** the §0 malformed-input matrix becomes a named test in all three suites (Python and JS pass empirically today; C++ verified by inspection at `Operation.cpp:149`, same case added as an automated test).
2. **Known-answer tests:** FIPS 204 ACVP vectors pinned as fixtures in all three implementations; byte-exact cross-implementation tests (Python signs → JS and C++ verify, and reverse), extending the RFed-compact fixture pattern.
3. **Decoder fuzz tests:** truncated arrays, oversized lengths, wrong element counts, N > cap, S > cap, unknown suite bytes, nested-depth bombs — all drop cleanly (no crash, no partial apply).
4. **Budget tests:** the §7.4 cost-weighted budget exercised with adversarial batch shapes (32×v1 N=1 passes at 32 units; 32×v1 3-of-5 partially applies, remainder dropped individually; v2 3-of-5 fits ≤ 1 Delta/message under provisional weights).
5. **ESP32-S3 benchmark (revised):** measure **both Ed25519 and ML-DSA-65 verify** (and sign) on the same board with the vendored PQClean code; derive registered suite weights from the measured ratio (R5). Benchmarks feed any revisit of the 64-unit budget and the node-level rolling budget defaults.
