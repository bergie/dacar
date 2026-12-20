# Changelog

All notable changes to Dacar will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Relicensed the specification (`SPEC.md`) from EUPL-1.2 to CC0-1.0 (public domain dedication), so the protocol can be adopted without license encumbrance. The reference implementations remain EUPL-1.2 (`pyproject.toml`, `jsr.json`, `library.json` unchanged).

## [1.9.1] - 2026-12-10

### Fixed (Python)

- `RfedDeltaSync.listen`'s fanout handler now answers the RFed §3.4 push contract correctly: the handler returns `False` on a §7.4 `BudgetExhausted` (and on any unexpected failure), which the `rfed` client answers `[false, "failed"]` so the node keeps the post queued for the next `pull` — previously it returned `None` (answered `[true]`, proof of delivery), so a budget-deferred post was lost despite the §7.4 never-drop rule; the old comment claiming the node keeps the post queued for a `None` return was wrong (found against rfed 1.0.1, jrl290/RFed#2). A payload that `apply_payload` swallowed (malformed/forged) still answers `True`, so the node never re-delivers it.

### Fixed (JavaScript)

- `RfedDeltaSync.listen`'s fanout handler now resolves `false` on a §7.4 `BudgetExhausted` (and on any unexpected failure) — the RFed §3.4 refusal that tells the node to keep the post queued for the next `pull` — and `true` on success and on a forged payload dropped in place, instead of fire-and-forgetting the result and always leaving the push unanswered-with-success (jrl290/RFed#2, mirroring the Python fix). NOTE: `@reticulum/rfed` 0.11 does not await the callback and answers `[true]` as soon as the post decodes, so the refusal only takes effect once the client honors the handler's return value (upstream reticulum-js); until then this documents intent and keeps the adapter correct against a fixed client.

### Fixed (C++)

- `test_challenge_udp` (the two-process §8 UDP interop) passed again: since the microReticulum RNS-1.6.2-stamp pin, the authority's announce only leaves the process once its destination PoW stamp is mined, and at the production stamp target (value 25 ≈ 2^25 hashes on the portable software SHA-256, measured ~62 s of CPU) that is far past the test's 15 s path deadline — the announce never arrived and the client timed out with "no path to the authority destination" (deterministic on Apple Silicon, marginal-at-best on x86; not a Dacar library fault). Both interop processes now install a test-cheap announce stamp policy via the sanctioned `RNS::Transport::set_stamp_values` — announce value/cost 16 in both processes (the new shared `test/tools/TestStampPolicy.h` documents the numbers; mirror of the Python fixture's `_disable_stamps` rationale, but keeping the stamp mine-and-validate legs exercised), path-request and link-request costs stay at their cheap defaults. The interop flow passes in ~1 s, all 16 native suites green.

### Changed (C++)

- Ported the C++ rfed client to the **RFed standard v3** device protocol, mirroring the Python `rfed` 1.0.1 and `@reticulum/rfed` 0.11 surfaces: one link to the node's single `rfed.link` destination (§3.1, link + Reticulum identify) gates a hello-gated session (§3.2, `[active, nil]`), with `/channel/subscribe` `[channel, wake]` in raw mode, `/channel/publish` `[channel, post, stamp or nil]`, `/channel/pull`, and live fanout served as `/channel/delivery` requests on the held link (registered on the outbound destination, as the standard serves link requests from the destination's handlers). The v1 per-service destinations (`rfed.channel.*` as destinations), the `rfed.delivery` inbound fanout destination, the concatenated `channel ‖ blob ‖ stamp` SEND frame, and the signed subscribe payload are gone — v3 identifies the caller with the link's identity, and oversized requests ride Resources automatically (§3.3), so the DATA/Resource split is the stack's business now. Live-delivery proof follows RFed §3.4: the push is answered `[true]` only when the application callback kept the post, `[false, "invalid"]` for an unreadable one, `[false, "failed"]` when no handler is set or the callback refuses/throws — which leaves the post queued on the node for the next pull (the §7.4 defer-never-drop contract, same as the Python/JS adapters). Refusals raise `RFed::Refused` with the node's reason; the §4.2 post stamp is mined at the announced cost (read from the node announce app_data `[name, cost, version, backup]`, position 6 of the hello overrides for VIPs). `wrap_dacar_delta` now returns the v3 `PackedPost` (`channel_hash`, `post`, `stamp`) and `rfed/Blob.h` keeps only the RTID prelude; the retired two-process `test_resource_publish`/`resource_sink` interop pair exercised the v1 publish wire paths (plain-destination DATA packets to `rfed.channel.publish`) that no longer exist. The §11.1.1 compact inner format is unchanged and still byte-verified against the canonical Python fixtures.

### Changed (Python)

- Ported the §11.1 transport to the `rfed` 1.0.1 package — the upstream RFed node + device client (https://github.com/jrl290/RFed, by the standard's author), which supersedes the former bergie rfed-python client — and raised the floor to `rfed>=1.0.1` (`lxmf` floor in the transport extra to 1.3.2, rfed 1.0.1's own; its channel framing imports LXMF/LXStamper at module level, so the rfed adapter now transitively needs lxmf). The client surface `RfedDeltaSync` relies on is unchanged on the wire (held `rfed.link` link, hello-gated session, raw subscribe/publish/pull, `on_message` fanout with the §3.4 return-value contract), so the adapter's behavior is identical; what moved is naming — migrated off the 0.2.0 compat shims before they are dropped: `rfed.client.RFedRefused` → `NotAccepted` (the CLI's `CliError` wrapping is unchanged), `PullPage`/`Page.posts` → `Page`/`Page.items` in the pull drain and the test doubles, `rfed.constants.MAGIC_RTID` → `PRELUDE_MAGIC` in the compact unwrapper, and test post-building `rfed.blob.wrap_raw_channel_message` → `rfed.channel.pack_raw_post` (returns `PackedPost` with `.post`; the fakes' node-side storage wraps exactly like the real client, via the channel name). The suites run clean under `-W error::DeprecationWarning`; full suite 444 tests OK.

## [1.9.0] - 2026-12-05

### Changed (Python)

- Ported the §11.1 transport to the **RFed v3** device protocol on the new `rfed` 0.2.0 client (`rns` pin raised to 1.6.2, pairing with the JS side's `@reticulum/*` 0.11.0). `RfedDeltaSync` now holds one hello-gated link session per node: `connect(node_hash)` opens the link to the node's `rfed.link` destination (§3.1), sends the hello (§3.2) and subscribes the Dacar channel in raw mode (§4.1); `publish`/`pull`/`unsubscribe` take the channel only (the node hash is fixed by the session), live fanout arrives via the client's `on_message` callback (replacing the v1 `listen_raw`/inbox surface), and `close()` ends the session. A refused session or post raises `RFedRefused`, wrapped as `CliError` by `run_publish`/`run_sync` — a failed session is loud. The compact §11.1.1 inner format is unchanged: v3 posts are opaque bytes to the node (RFed §4.2), and `rfed_compact.py` now ships only the Dacar-side unwrapper (`unwrap_dacar_delta`) — the framing is `rfed.blob.wrap_raw_channel_message`/`publish_raw`, identical on the wire to the JS implementation. `dacar --discover` resolves on `rfed.link` announces instead of `rfed.node`. The client doubles in the rfed test suites were ported to the v3 surface, with the fake nodes wrapping publishes exactly like the real client so the two-node round trips still exercise the genuine wrap→unwrap path. Full suite: 441 tests OK.

### Changed (JavaScript)

- The Node CLI now installs `@reticulum/node`'s fast stamp engine on boot (`rns_boot.js`). With the RNS 1.6.2 stamp defaults reticulum-js 0.11 adopts, the first announce of a destination mines a one-shot PoW stamp at value 25.0 — minutes of inline WebCrypto hashing on the default engine that would freeze `dacar` mid-announce; the node engine mines in a worker thread (measured ~10 s at the production target, off the event loop; the 0.10.2 destination stamp store persists it per destination, so it is paid once per destination). Wire format is byte-identical.

- Upgraded the `@reticulum/*` stack from `^0.10.0` to `^0.11.0` and ported the §11.1 transport to the **RFed v3** device protocol (reticulum-js 0.11 ported `@reticulum/rfed` to the RFed standard v3 and removed the v1 wire surface). `RfedDeltaSync` now holds one hello-gated link session per node: `connect(nodeHash)` opens the link to the node's `rfed.link` destination (§3.1), sends the hello (§3.2) and subscribes the Dacar channel in raw mode (§4.1); `publish`/`pull`/`unsubscribe` take the channel only (the node hash is fixed by the session), live fanout arrives via the client's `onMessage` callback (replacing the v1 `listen()`/`rfed.delivery` inbox), and `close()` ends the session. Publish throws on a node refusal instead of returning a per-call flag object — a failed session is loud. The compact §11.1.1 inner format is unchanged: v3 posts are opaque bytes to the node (RFed §4.2), so the RTID-prelude payload rides v3 nodes unmodified. `runPublishMany`/`runSync` request a transport path to `rfed.link` (the v1 per-service `rfed.channel.*` destinations no longer exist) and `dacar --discover` now resolves on `rfed.link` announces instead of `rfed.node`. Test-injected client doubles were ported to the v3 surface, and the test stamp opt-out (`test/_rns-stamps.js`) now also disables the RNS 1.6.2 default flips reticulum-js 0.11 adopts (link-request stamping, always-stamp link requests, the announce timebase throttle). The Python mirror now runs the same v3 protocol (see Changed (Python) above).

### Documentation

- SPEC §11 now enumerates the full transport family (§11.1 RFed broadcast, §11.2 targeted LXMF, §11.3 optical Paper Messages, §11.4 the RRCP spool) and states the shared verify-on-ingest invariant. README names the RRCP spool carrier alongside RFed/LXMF/QR and lists the `dacar spool publish`/`spool ingest` verbs in the quick-start sync step.

## [1.8.1] - 2026-12-05

### Fixed (JavaScript)

- The 1.8.0 JSR publish failed type-checking (TS2694): the generated declarations referenced `import("@reticulum/core").StorageAdapter`, but that `@typedef` lives in the dependency's *source* — its published entrypoint never re-exports it, so deno's checker (unlike local tsc with `--allowJs`) could not resolve it. `DacarStore` now declares the storage-backend KV contract as dacar's own `@typedef StorageAdapter` (`src/cli/store.js`) — the interface dacar actually requires, decoupled from the dependency's internals. Also fixed the `jsr.json` import map, which still pointed the bare `@reticulum/*` specifiers at `jsr:@reticulum/*@^0.9.3` — a wire-incompatible core for JSR consumers (package.json pins `^0.10.0`); the map now resolves to `npm:@reticulum/*@^0.10.0`, matching every other manifest. The spool-carrier module (`src/transport/spoolSync.js`) is no longer re-exported through the JSR `./transport` entrypoint (it is CLI-side, node-only — `node:fs` — and pulled the excluded `src/cli/*` into the JSR graph); node consumers reach it via the new `./transport/spoolSync` npm subpath. `make release-jsr-dry` passes locally.

### Added

- `scripts/release.js` (+ `make release V=<version>`): the release-prep driver for dacar/rrcp-shaped repos — a simplified `noflo/scripts/release.js`. Runs `make test`, bumps every discovered version manifest in lockstep (pyproject.toml, the package `__version__` — rewritten unconditionally after 1.7.0 shipped it stale — package.json, the two own-package package-lock entries, jsr.json), stamps the single `## [Unreleased]` changelog heading (fails loudly when missing or duplicated), writes `RELEASE_NOTES.md` for the rngit release editor, and makes one `Release <version>` commit. 16 smoketests on the pure helpers. It never tags, pushes, or publishes: `git tag v<version> && git push origin <branch> --tags` and the rngit release stay the maintainer's act. The publish pipeline (`release-python`/`release-js`/`release-jsr`, referenced by the release workflow) is unchanged; the two bare aggregates were renamed `publish`/`publish-dry`.

## [1.8.0] - 2026-12-05

### Added (Spec)

- §11.4, Spool-Based Store-and-Forward (RRCP): deltas ride the [RRCP](https://github.com/bergie/rrcp) spool as sealed Paper Messages inside `cmd=lxm` envelopes (RRCP SPEC §9), inheriting every RRCP convergence layer — RNS links, BLE, LoRa, sneakernet mounts. Grade/TTL routing follows RRCP §9.3 (REVOKE batches ride grade `0`, envelope TTL ≥ the receivers' intake horizon `H`); the envelope `cap` is an independent transport-cap trust boundary (`rrcp:cmd:lxm`/`execute`) that never substitutes for the delta's issuer signature; ingest is the same verify-on-ingest seam as every other transport; bootstrap fails closed (RRCP §9.4); the spool never mediates enforcement.

### Added (Python)

- The §11.4 cross-language fixture generator (`scripts/generate_rrcp_fixture.py`, work doc #20): authors the RRCP fixture the rrcp dispatcher suites consume — one `cmd=lxm` envelope (payload = sealed §11.3 Paper Message carrying one signed GRANT; transport cap minted by the store identity per §11.4; grade/TTL per RRCP §9.3) plus the pinned test key material. Everything except the ephemeral paper seal is deterministic (fixed identities, HLC, timestamps); the committed envelope bytes are the interop artifact, regenerated deliberately when the dacar codec changes. Conformance tests in `tests/test_rrcp_fixture.py` verify the deterministic header fields and that the generated artifact round-trips through dacar's own ingest path (unseal → verify-on-ingest → engine evaluate).

### Added (JavaScript)

- The §11.4 spool carrier JS port (work doc #20): `transport/spoolSync.js` — the same in-tree RRCP envelope codec and §2 spool layout (async Web-Crypto sha256; node-only filesystem, mirroring fileStore.js), `gradeForPayloads` §9.3 routing, and the transport-cap mint; `dacar spool publish` / `dacar spool ingest` CLI verbs with offline `--peer-identity` addressing and the outbox → sent-box durability recording; 16 tests (codec round trips and validation, layout/atomic enqueue/duplicates, cap-mint authorization through a receiver-side engine, and the two-node publish → spool → ingest round trip including the LWW revocation).
- The §11.4 spool carrier (work doc #20): `dacar.transport.spool_sync` — the in-tree RRCP envelope codec and §2 spool layout (byte-compatible with the canonical rrcp implementation; dacar cannot depend on rrcp since rrcp depends on dacar), the §9.3 grade routing (`grade_for_payloads`), and the transport-cap mint (`rrcp:cmd:lxm`/`execute` GRANT from the store's own identity over the store's salt — the natural single-identity deployment needs no out-of-band provisioning). Two new CLI verbs: `dacar spool publish` (pack outbox/sent/explicit deltas via the §11.3 paper packing and enqueue `cmd=lxm` jobs; peer addressed offline via `--peer-identity` or RNS-recalled; on successful enqueue the source deltas move outbox → sent box per the work doc #11 durability model; `--ttl` floored at the §9 intake horizon) and `dacar spool ingest` (scan the spool `rx/`, feed `cmd=lxm` payloads through the bound LXMRouter → title dispatch → `DeltaReceiver` verify-on-ingest, merge into the §13 store; consumed jobs removed, foreign commands left for the RRCP dispatcher). 18 tests: the envelope codec round trips and validation, the offline `rrcp.transport` destination derivation, the §2 layout/atomic enqueue, the transport-cap mint evaluated through a receiver-side engine, and two-node publish→spool→ingest round trips (grant applies, revocation rides flash grade and flips LWW state, outbox→sent recording, foreign jobs untouched).

- Post-quantum suite-agility groundwork in `SPEC.md` (work doc #19, draft in `docs/draft-post-quantum.md`): new §5.4 (signature suite registry — 0x01 is v1 Ed25519 byte-unchanged, 0x02 reserved for a hybrid FIPS 204 suite — plus the versioned, canonical pre-image rule with a deterministic/canonical-MessagePack mandate for future suites, and Tuple Hash suite-invariance), §5.5 (versioned `[suite, body]` transport envelope with fail-closed v1 dispatch, verified empirically against all three reference implementations, and the §8 verdict envelope reservation), §7.4 (pre-parse length limits, a cost-weighted 64-unit per-message verification budget with a provisional node-level rolling budget that defers — never silently drops — on exhaustion, and cheap-checks-first ordering, preserving §11.2's never-all-or-nothing batch semantics), §4.1.1 (optional out-of-band root-anchor PQ commitment — full 32-byte SHA-256, not truncated — pinning effective at configuration for suite-capable nodes with a mandatory `pin configured but not enforced` warning on v1-only nodes, defined soft-transition semantics, single-identity scope until Group ID v2, and the `[trust]` config keys `anchor_pq_commitments` / `anchor_soft_transition`), §12 (post-quantum threat model separating forgery-of-policy from harvest-now-decrypt-later, plus what a recorded Delta reveals and does not, and a pointer to application-layer envelopes for long-term policy-history confidentiality), and §13.12/§13.13 (versioned `pq_public_keys.msgpack` cache and the raw 32-byte `identity_pq` seed file, which must never be derived from the RNS identity key). v1 wire formats, signatures, and store files are byte-identical (§13.8/§13.9 wording updated to cover §5.5 versioned envelopes alongside §5.3 arrays, keeping the persistence layer consistent with the new envelope); delegated-issuer key binding, suite floors for non-anchor issuers, the 0x02 body layout, PQ public-key distribution, and Group ID v2 are deliberately held for the 2.0 revision (see the draft's Phase B revision agenda, including the Factotum cross-spec contract points R7–R8).

### Fixed (Python)

- `Store.save_config`/`_write_config` no longer silently drop unknown option keys and sections from the INI `config` (SPEC 1.8 §13.2 unknown-key preservation): keys written by newer implementations — e.g. the §4.1.1 `anchor_pq_commitments` — now survive a rewrite instead of silently unpinning an anchor. Known-optional keys that a write intentionally omits are not resurrected; stores without unknown keys produce byte-identical output as before. Conformance tests in `tests/test_pq_groundwork.py` (fail-closed §5.5 envelope dispatch + unknown-key preservation).

### Fixed (JavaScript)

- `DacarStore.saveConfig` no longer silently drops unknown option keys and sections from the INI `config` (SPEC 1.8 §13.2 unknown-key preservation), matching the Python fix. Conformance tests in `test/pq-groundwork.test.js`.

### Added (Python)

- The §11.4 cross-language fixture generator (`scripts/generate_rrcp_fixture.py`, work doc #20): authors the RRCP fixture the rrcp dispatcher suites consume — one `cmd=lxm` envelope (payload = sealed §11.3 Paper Message carrying one signed GRANT; transport cap minted by the store identity per §11.4; grade/TTL per RRCP §9.3) plus the pinned test key material. Everything except the ephemeral paper seal is deterministic (fixed identities, HLC, timestamps); the committed envelope bytes are the interop artifact, regenerated deliberately when the dacar codec changes. Conformance tests in `tests/test_rrcp_fixture.py` verify the deterministic header fields and that the generated artifact round-trips through dacar's own ingest path (unseal → verify-on-ingest → engine evaluate).
- SPEC 1.8 Phase A implementation: §7.4 pre-parse limits (64 KB dropped unread, Segment Count ≤ 8, signature count ≤ 8, batch ≤ 32) and the cost-weighted verification budget — `VerificationBudget` (64 units/message, suite-0x01 weight 1; provisional 4096 units/60 s node-level window) with defer-not-drop semantics: `BudgetExhausted` is raised on exhaustion and the RFed pull/fanout and LXMF delivery paths defer (RFed pull stops with pages pending on the node; LXMF logs and defers the message) instead of silently dropping. Cheap-checks-first intake: §12 future-skew and §9 intake-horizon predicates now run before signature verification (`StateVector.intake_allowed`, used by `ingest`). §4.1.1 out-of-band anchor PQ commitments: `anchor_pq_commitments` / `anchor_soft_transition` config parsing with fail-closed validation (§13.2), single-identity scope until Group ID v2, and the mandatory `pin configured but not enforced` / soft-transition warnings (surfaced in `dacar config show`). §13.12/§13.13 store records: `pq_public_keys.msgpack` (versioned, hash-validated on load) and `identity_pq` (32-byte seed, never derived from the RNS identity key). Network receivers (`sync`, paper import) enforce the default budget; local `apply` imports remain unlimited. 26 new conformance tests in `tests/test_pq_groundwork.py`.

### Added (JavaScript)

- Mirror of the Python SPEC 1.8 Phase A implementation in `@reticulum/dacar`: the same §7.4 caps and budgets (`MAX_PAYLOAD_SIZE`/`MAX_SEGMENTS`/`MAX_SIGNATURES`, `VerificationBudget`/`BudgetExhausted`, batch cap with per-message drop-remainder-individually semantics, defer-not-drop propagation through the RFed pull/fanout and LXMF delivery adapters), cheap-checks-first `StateVector.intakeAllowed`, §4.1.1 `Config` commitments and soft transitions with async Threshold-Group rejection (`validateAnchorPqCommitments`) and once-per-anchor warnings, fail-closed config decode of the new `[trust]` keys, and the §13.12/§13.13 records on `DacarStore` (`loadPqKeys`/`savePqKeys` with SHA-256 validation, `loadIdentityPq`/`saveIdentityPq`), registered in the file store's mode table. Network sync/paper paths enforce the default budget; local `apply` imports remain unlimited. 15 new conformance tests in `test/pq-groundwork.test.js`.

### Added (C++)

- SPEC 1.8 §7.4 decode caps in the microReticulum port: oversized payloads (64 KB) dropped unread, Segment Count capped at 8 (`MAX_OBJECT_SEGMENTS` — the pre-existing `MAX_SEGMENTS` 0xFF wire-encoding limit in Tuple.h is untouched), signature member count capped at 8, and LXMF batch length capped at 32 — all enforced before any hashing or signature work; three new Unity tests. The cost-weighted budget machinery is deliberately deferred pending the §F5 ESP32-S3 benchmark.

## [1.7.0] - 2026-11-24

### Changed (JavaScript)

- The `@reticulum/*` dependencies (`core`, `lxmf`, `node`, `rfed`) were bumped in lockstep from `^0.9.3` to `^0.9.8`. `@reticulum/core` 0.9.8 adopts the Python RNS canonical 64-byte private-key export (`X25519_priv ‖ Ed25519_priv`) as the default for `Identity.getPrivateKey()` (previously a reticulum-js-specific 128-byte priv+pub blob), so JS `identity.key` files are now interchangeable with Python Reticulum key files — including the canonical Python CLI's `--identity PATH`. Verified compatibility in both directions: legacy 128-byte key files written by 0.9.3 still load (`Identity.fromBytes` and `loadOrGenerate` accept both formats, identity hash and public key preserved), and JS-written 64-byte files load in Python RNS. No migration is needed; stored operations, keyrings, and wire formats are unaffected (they use public keys and identity hashes, which are unchanged).
- The `@reticulum/*` dependencies were further bumped in lockstep from `^0.9.8` to `^0.10.0`, adopting reticulum-js's RNS 1.6.1 parity: link MTU discovery is on by default (JS-initiated links now upgrade above 500 bytes over interfaces that can carry larger frames), announce and path-request stamp emission follows the RNS 1.6.1 defaults (stamped announces mined at `DESTINATION_VALUE` 25.0 on first announce and reused), and inbound announce-stamp validation now matches the Python reference's fractional cost grid. Type declarations are platform-agnostic (no `@types/node` needed to consume `@reticulum/core`). No Dacar-level API changes; the full suite passes. Note for test suites: headless `announce()` calls now mine a value-25.0 stamp inline (minutes of CPU) — the JS smoketests disable `Transport.STAMP_DESTINATIONS`/`STAMP_PATH_REQUESTS` process-wide for no-op broadcasts.

### Changed (Python)

- The `rns` dependency floor was bumped from `>=1.5.4` to `>=1.6.1` (matching the @reticulum/* 0.10.0 wire protocol: network stamps, announce-stamp validation, link MTU discovery), and the opt-in `lxmf` transport extra from `>=0.3` to `>=1.3.1` (the first LXMF release requiring `rns>=1.6.1`). Verified against pip `rns` 1.6.1 and `lxmf` 1.3.1; the full Python suite passes.

## [1.6.1] - 2026-10-10

### Added (JavaScript)

- `@reticulum/dacar/cli/fileStore` package export: the Node-only `DacarFileAdapter` (the Python-canonical loose-file store layout, work doc #9) is now importable through the package specifier alongside the already-public `./cli/session` and `./cli/store` subpaths, so library consumers can build their own store-backed tooling on the same on-disk format the two CLIs share.

## [1.6.0] - 2026-10-10

### Added (JavaScript)

- The Node `dacar` CLI is now feature-compatible with the canonical Python CLI's command surface and output conventions (`dacar/cli/commands.py`). Identities render as `<alias> (<hash>…)` everywhere (aliases take precedence over raw hashes), human summaries go to stderr and machine-readable data to stdout, and `hexToBytes` is now strict (`bytes.fromhex` parity).
- New commands: `salt new` / `salt set --hex|--file` (§10.2 rotation), `anchor add` / `anchor list`, `identity show` / `identity new` (rotates the self-anchor and re-points the `self` alias), `show <64-hex | alias:relation:object>`, `validate [--fix]` (corruption detection, Python parity — `--fix` is advisory-only there too), `prune` (§9 state pruning plus outbox/sent horizon pruning), `alias add|remove|list|resolve`, and `ledger annotate`.
- New `grant`/`revoke` flags: `--no-apply`, `-o/--out` (binary payload file), `--binary`, `--legacy <index>` (legacy salt hashing, §10.3), and `--copy-hashes <file>` (salt-free revoke by exact pre-hashed tuple fields); `<relation>`/`<object>` are now optional positionals, local apply failures raise a clear `local apply rejected (§9 stale / §12 future-skew)` error, and the detailed issuance summary (grantee/issuer/object/hlc/payload lines) matches Python.
- `init` now refuses to re-initialize an existing store, accepts a 32-byte salt file (or 64-hex) via `--salt`, and prints the Python-parity summary (salt/horizon lines + §3.3 fail-open and random-salt warnings).
- `config show` now reports legacy salts, the authoritative identity, the aliases entry count/path, and the §3.3 fail-open warning; `grants` gained `--grantee`/`--issuer` filters, `--effective` authority annotation, and the Python table layout (status, UTC timestamps, `◂ opaque` marker); `check` gained the best-effort matching-tuple trace; `apply` gained the batch fallback and per-delta detail line.
- Online commands accept the Python `--rns-config` flag and `$DACAR_RNS_CONFIG` env var (the historical JS `--rns-dir`/`$DACAR_RNS_DIR` keep working).
- `DacarStore.rotateIdentity()` on `src/cli/store.js` (identity rotation with anchor + `self` alias re-pointing), and the offline command implementations plus `runCommand` error-handling seam are exported from `src/cli/dacar.js` for direct testing.

### Fixed (JavaScript)

- JSR package score (was 70%): the package failed the *no slow types* check because the entrypoints were plain JS without type declarations, and the *module docs* check because JSR only accepts a module doc whose leading JSDoc block carries an `@module` tag.
- The entrypoints satisfy JSR's fast check via generated declaration files in `types/src/`, wired to the sources with `@ts-self-types` pragmas; npm consumers get the same declarations through new `types` conditions on the `.` and `./transport` exports. `deno publish` therefore no longer needs `--allow-slow-types` (Makefile `JSR_PUBLISH_FLAGS`).
- The declarations are generated at release time with `npm run types` (tsc, now a devDependency, plus `scripts/fix-dts.mjs`, which rewrites relative specifiers to `.d.ts` for Deno and copies module docs onto re-export-only barrels) and are not committed to git.
- `src/index.js` and `src/transport/index.js` now open with `@module @reticulum/dacar` and `@module @reticulum/dacar/transport` module docs.

## [1.5.0] - 2026-10-03

### Added
- **Minimal RFed channel client in C++** (§11.1/§11.1.1, work doc #16 Phase
  4b), structured for spin-out the same way the Python client became the
  standalone `rfed` package: the generic client lives in `cpp/src/rfed/`
  (namespace `RFed`, depends only on microReticulum — never on Dacar), and
  the Dacar-specific compact format is a thin layer on top:
  - `rfed/Constants.h` (wire constants: RTID magic, destination names,
    request paths, the 431-byte publish MDU, the 16-round stamp contract),
    `rfed/Channel` (deterministic channel derivation + `lxmf.delivery`
    hashes), `rfed/Stamp` (the standard-LXMF memory-hard HKDF workblock,
    16×256 B at rfed's rounds, with random-trial generation and value-based
    validation), `rfed/Blob` (SEND/fanout payload framing + RTID prelude
    verification), and `rfed/Client` (`subscribe`/`unsubscribe` with signed
    channel payloads and stamp-cost caching, `send_publish` on both wire
    paths a rfed node ingests — single-packet DATA and Resource-over-link for
    oversized payloads — paged `pull` with node error-code surfacing, and raw
    fanout listening on the client's `rfed.delivery` destination).
  - `Dacar/RfedCompact` — `wrap_dacar_delta`/`unwrap_dacar_delta` (§11.1.1):
    `"RTID" ‖ sender_pub ‖ delta`, EC-encrypted to the channel identity and
    framed with the channel hash + optional PoW stamp — wire-compatible with
    the Python and JavaScript compact formats.
  - The channel derivation clamps the X25519 scalar per RFC 7748 before
    loading it into microReticulum: the raw ladder there leaves clamping to
    the caller, so without the clamp C++ and Python derive *different*
    channel keypairs (and ECDH secrets) from the same seed. Flagged for
    upstream microReticulum (seeded identities are also how Provisioning and
    any other deterministic-identity feature will trip over this).
  - `test_rfed` (10 cases, byte-exact Python fixtures for channel derivation,
    delivery hashes, the 4 KiB stamp workblock, stamp values/validation,
    framing, prelude, subscribe payload/response shapes) and
    `test_rfed_compact` (5 cases — unwraps a Python-wrapped fixture byte-
    exactly and wraps/unwraps locally). The C++→Python direction is verified
    with the new `rfed_wrap_tool` (wrap a Delta in C++, unwrap it with
    `dacar.transport.rfed_compact`). The generic LXMF-tail channel codec is
    deliberately not ported yet — the spin-out can add it with an LXMF port.
  - A two-process publish interop test (`test_resource_publish` + the
    `resource_sink` minimal publish node, over UDP loopback): the DATA path
    (384-byte single-packet publish) and the Resource path (1724-byte
    transfer, ACCEPT_ALL ingestion) both arrive byte-exactly.
  - Publish-path finding: rfed-python's `PUBLISH_DATA_MAX = 431` does **not**
    fit a plain tokenized destination packet — the Token envelope adds ~99
    bytes over the PKCS7-padded payload, so a 431-byte publish packs to 531
    bytes and throws at pack time on Python RNS and microReticulum alike
    (verified identical packing). The largest payload that fits the default
    500 B MTU is 399 bytes; the C++ client routes everything above 384
    (`PUBLISH_DATA_PACKET_MAX`) through the Resource path. Upstream-worthy:
    rfed-python's plain publishes in the 385–431 range fail the same way.
- **Direct-link Delta push** (§11, work doc #16 Phase 4a) — the constrained-
  node transport, so a peer can deliver Deltas to an MCU-class node that runs
  neither rfed nor LXMF:
  - The receiving node exposes the `dacar.sync.v1` destination (naming
    constants added in all three implementations) and ingests Link-request
    payloads through verify-on-ingest (§11.2.4) — the transport adds no
    trust, the same precedent as optical Paper Messages (§11.3). Request
    path `delta`; a raw §5.3 payload or a §11.1 batch per request; the
    response is a byte-pinned ack (`{"applied": n}`) distinguishing "node
    refused (kept in outbox)" from "request lost (retry)".
  - **Python**: `dacar/transport/rns_sync.py` (`RnsSyncServer`,
    `handle_push`, `push_deltas`, ack codec) and the `dacar push <node>` CLI
    command — the target node's identity hash/alias is a positional, sources
    mirror `publish` (`<file>...` or `--outbox`/`--sent`/`--all` with the
    same durable outbox → sent lifecycle, doc #11), and the pusher announces
    its identity first so the node can recall the issuer.
  - **JavaScript**: `src/transport/rnsSync.js` (`RnsSyncServer`, `handlePush`,
    `pushDeltas`, `pushOne`, ack codec) and the `dacar push <node>` CLI
    command with the same source families and lifecycle; exported from
    `@reticulum/dacar/transport`.
  - **C++**: `DeltaReceiver::handle_push` + `DeltaReceiver::pack_ack` — the
    pure inbound seam an MCU firmware request handler needs on the
    `dacar.sync.v1` destination (register it on the RNS side and feed it the
    request bytes); ack bytes are pinned identical across implementations.
  - Tests: Python `test_transport_rns_sync` + `test_cli_push`, JS
    `transport-rns-sync.test.js` + `cli-push.test.js`, and six new C++
    `test_delta` cases (ack bytes, single/batch/duplicate/garbage/unknown
    issuer through the seam).
- **C++**: §8 Strict Consistency Challenge (work doc #16, Phase 3). The
  pure `Dacar/Challenge` module (fixture-tested against the canonical
  Python implementation): hashed multi-salt §8.3 challenge payloads, the
  §8.5 signed Freshness Receipts (pre-image, sign, verify, msgpack codec),
  the `AuthoritativeServer` (salt-binding via `salt_id_tag` + evaluation
  through `Engine::evaluate_hashes`), and the `ChallengeClient` (local
  pre-check, partition -> DENY, nonce/signature verification). The
  `Dacar/RnsChallenge` adapters wire it to microReticulum: an authority
  endpoint on `dacar.auth.v1` plus a client-side Link transport and link
  establishment — bin-wrapping payloads for Python-RNS wire parity.
  Verified three ways: 17 Unity tests with byte-exact fixtures (challenge
  payloads, receipts, full server transcripts with seeded clocks), the
  `test_rns_challenge` stack tests, and a two-process UDP interop test
  (`test_challenge_udp` + the standalone `challenge_authority` executable)
  running the real announce -> Link -> challenge -> receipt flow between
  two Reticulum stacks, covering ALLOW, divergent-state signed DENY, local
  deny, and partition -> DENY.
- **C++**: §13 persistence + configuration (work doc #16, Phase 2). A
  backend-neutral `Store` (`cpp/src/Dacar/Store.h`) holds the node's INI
  config, HLC, CRDT state, aliases, plaintext ledger, issuer public-key
  cache, and outbox/sent Delta logs over a `RecordIo` backend:
  - `PosixRecordIo` writes the §13 loose-file layout byte-identical to the
    canonical Python/JS stores (§13.1 file modes included, lazy records
    lazy), so a store directory moves between implementations by mounted
    volume or sneakernet — including the 64-byte `identity` record, which
    microReticulum reads/writes in the same format as Python RNS.
  - `MicroStoreRecordIo` keeps the same logical records in microStore's
    `BasicFileStore` for MCU flash targets (spec §13 permits alternative
    backends that preserve logical records).
  - The `dacar` Provisioning namespace (id 100) exposes salts, anchors,
    authoritative identity, deletion horizon, and rfed topic over
    microReticulum's standard provisioning transport for out-of-band
    MCU provisioning; salts are FF_SECRET, anchor changes apply live.
  - `Keyring` is now insertion-ordered (Python dict / JS Map parity) so
    `identities.msgpack` serializes identically across implementations.
  - Unity suite `test_store` validates every record codec against bytes
    produced by the canonical Python `Store` (INI encode/decode, clock,
    ledger, identities, aliases, outbox/sent), plus POSIX layout/mode/lazy
    checks, microStore record equivalence, and a provisioning boot-cycle
    test. Cross-verified bidirectionally against the Python CLI on a live
    store directory. `USTORE_MAX_VALUE_LEN` is raised to 16384 tree-wide
    (Dacar records exceed microStore's 1 KB default). `cpp/README.md`
    documents the build dependencies.
- **C++**: a C++ implementation of the Dacar core (`cpp/`) targeting
  microReticulum-class MCU nodes (ESP32, nRF52 — the constrained tier) and
  native platforms, structured as a PlatformIO library + CMake native build
  mirroring microReticulum's layout (work doc #16, Phase 1). Covers §3.3
  namespace hashing, §5.1 HLCs, §6.1 tuple hashing, §5.2/§5.3 signed
  operations and the MessagePack transport codec, §4.1 threshold groups,
  §11.2.4 verify-on-ingest, §6/§9/§12 the LWW-Element-Set CRDT with
  tombstone pruning and intake rejection, §7/§10.2 the evaluation engine
  (incl. the `evaluate_hashes` entry point for §8), the transport-agnostic
  Delta receive boundary, and §13.4 state snapshots. Blob containers use
  microReticulum's `ContainerAllocator` so policy state shares the
  firmware's TLSF/PSRAM memory pool, and the HLC reads `RNS::OS::ltime()`
  (boot millis + persisted offset on MCUs, epoch time on native).
  Dependencies are the same stack microReticulum already uses
  (microReticulum pinned to commit `40fa6288`, rweather/attermann Crypto,
  hideakitai/MsgPack, attermann/microStore) — no new third-party code.
  The Unity test suites (`cpp/test/`) are driven by byte-exact fixtures
  generated by the canonical Python implementation (`cpp/test/tools/
generate_fixtures.py`): identical namespace hashes, deterministic Ed25519
  signatures, byte-identical §5.3 payloads, §13.4 snapshots and §11.1 batch
  encodings, and identical engine verdicts across delegation, deny,
  cycle, depth-bound and multi-salt scenarios. `make test-cpp` runs the
  native suites; `pio test -e <env>` builds the on-device runner (nRF52840
  validated; T1000-E board wiring lives with the firmware project).

- **LXMF delivery, receiving, and Paper Messages in the CLIs** (work doc
  #14, §11.2/§11.3) — both implementations:
  - `grant`/`revoke`/`publish` gain `--lxmf <hash|alias>`: one-shot,
    store-and-forward delivery to one recipient via an LXMF propagation node
    (new `[lxmf]` config section, `proprietor = <hash>`; `--proprietor`
    overrides, `--direct` opts into opportunistic direct delivery). The
    announce invariant is enforced on every online command — load-bearing for
    LXMF issuer recall, unlike RFed's RTID prelude. Accepted Deltas move
    outbox → sent box exactly like RFed publishes (doc #11 lifecycle).
  - `dacar sync` gains an LXMF leg: after the rfed pull, the router
    (ratchets enabled, state persisted under `<store>/lxmf/`) syncs with the
    proprietor and routes every message through verify-on-ingest. Runs
    automatically when a proprietor is configured (`--lxmf` forces,
    `--no-lxmf` disables); an LXMF-only deployment (no rfed node) now works.
  - `dacar paper export` / `dacar paper import` (§11.3): multi-Delta
    `lxm://` Paper Message URIs, greedy chunk packing up to the paper MDU
    (~a dozen typical Deltas per QR; larger sets spill to multiple unordered,
    idempotent chunks), advisory completeness manifest (`--manifest`), and
    `--outbox`/`--sent`/`--all`/`--payload` source selection (default: newest
    outbox Delta, falling back to newest sent — the bootstrap use is
    `paper export <target> --all`).
  - New §11.2 **batch envelope** (title `dacar/sync/batch`): a msgpack array
    of signed Delta payloads under one LXMF message, applied element-wise
    through the same verify-on-ingest (per-element drops, never
    all-or-nothing). `SPEC.md` §11.2 amended normatively; receivers accept
    both titles (single-delta messages keep `dacar/sync/delta` for wire
    compatibility). Byte-identical codec across implementations, pinned by
    cross-implementation test vectors.

### Changed
- **JavaScript**: reticulum-js floor raised to `^0.9.3` across the
  `@reticulum/*` packages. `ensureNodeIdentity` is now implemented over the
  new `transport.recallOrSolicitIdentity` (recall → `path?` request → wait
  for the path-response announce, with concurrent solicitations for the same
  hash deduplicated) instead of a hand-rolled request-and-poll loop; the
  `pollInterval` option was dropped (announce-event driven now, no polling).
  External behavior is unchanged: the same `rfed node identity unknown for …
  wait for its announce` error is thrown on timeout. `LxmfDeltaDelivery.deliver`
  passes the new `LXMRouter.send` options bag (`{ linkId }`) instead of the
  legacy bare-link third argument, and direct publishes now benefit from the
  router's built-in identity solicitation. 0.9.3's rfed prelude key-binding
  enforcement (the prelude sender key's `lxmf.delivery` hash must match the
  LXMF `source_hash`) applies automatically via the dependency bump.
- **JavaScript**: `@reticulum/rfed` floor raised to `^0.9.2` — 0.9.2 fixes
  the rfed client's `PUBLISH_DATA_MAX` publish threshold (the historical
  431 B value did not fit a plain tokenized destination packet — the real
  single-packet ceiling is 399 B, and larger payloads take the
  Resource-over-link path). Same fix as the Python `rfed>=0.1.2` floor.
- **Python**: rfed floor raised to `rfed>=0.1.2` — 0.1.2 fixes the rfed
  client's `PUBLISH_DATA_MAX` publish threshold (the historical 431 B value
  did not fit a plain tokenized destination packet; publishes of 385–431
  bytes threw "packet size of 531 exceeds MTU of 500 bytes" at pack time —
  the real single-packet ceiling is 399 B, and larger payloads take the
  Resource-over-link path).
- **Python**: the RFed channel client now ships as its own pip package. The
  `dacar.rfed` subpackage (wire constants, channel derivation, LXMF tail
  codec, RTID envelope, PoW stamp contract, `RFedClient`) moved verbatim to
  the standalone `rfed` package
  (https://github.com/bergie/rfed-python), and `dacar` now depends on
  `rfed>=0.1`. Imports change from `dacar.rfed.*` to `rfed.*`; the
  Dacar-specific §11.1.1 compact inner format (`wrap_dacar_delta` /
  `unwrap_dacar_delta` / `DecodedDacarDelta`) moved to
  `dacar.transport.rfed_compact`. No behavior changes — the moved smoketests
  (stamp, client response decoding, publish link) now live in the new
  repository.
- **`SPEC.md` §11.1.1**: the `rfed.channel.publish` destination description no
  longer claims the destination is link-less/fire-and-forget-only — oversized
  publishes travel as `RNS.Resource` transfers over a link (single-packet
  budget: 399 bytes of payload at the default 500 B MTU), matching the `rfed`
  client / `@reticulum/rfed` behavior shipped since 1.4.0. The
  one-Delta-per-envelope rule is unchanged (the receive path still has no
  multi-Delta batch decode).
- **`SPEC.md` §13.10**: documents that the identity-record divergence is also a
  filename divergence (Python `identity` 64 B vs JavaScript `identity.key`
  128 B, which may coexist in one store), and fixes the section's internal
  references (the identity record is §13.10; byte-identical records span
  §13.2–§13.9).

### Fixed
- **Python**: `grant`/`revoke` now record the plaintext ledger's `first_seen`
  as the **physical HLC timestamp** (high 48 bits) per `SPEC.md` §13.6,
  instead of the full 64-bit HLC. The JavaScript CLI already wrote the
  physical part, so `ledger.msgpack` is now byte-identical across
  implementations (§13.11). `first_seen` is an annotation-only field (never
  rendered or used for evaluation), so stores written by earlier Python
  releases need no migration; new writes simply use the correct unit.

## [1.4.1] - 2026-09-21

### Changed
- **JavaScript**: Dependencies updated to the reticulum-js 0.9.0 package
  family. `@reticulum/core` 0.9.0 moved the identity recall store from
  class-level statics to instance-scoped transport caches, so
  `Destination.remember`/`recall` callers were migrated to the instance
  methods `rns.transport.rememberIdentity`/`recallIdentity`
  (`src/transport/rnsIdentity.js`, `src/transport/rfedSync.js`,
  `src/cli/session.js`, `src/cli/dacar.js`). `RnsIdentityResolver` now takes
  the `Reticulum` instance as its first constructor argument (the fallback
  resolver is second); `RfedDeltaSync` accepts an optional `rns` instance so
  received Deltas' transport senders are remembered into the instance cache.
  No wire-format or spec-level change.

### Fixed
- **Python**: `tests/test_rfed_stamp.py`
  `test_stamp_is_bound_to_material` was flaky (~6% of runs): it generated a
  random-trial stamp at cost 4 and asserted it must fail to validate against
  different material — but a stamp that merely meets cost 4 validates against
  *any* workblock with probability 2⁻⁴. The test now uses cost 16, where a
  coincidental match (2⁻¹⁶) is negligible. Test-only; no library code changed.

## [1.4.0] - 2026-09-20

### Changed
- **JavaScript**: Dependencies updated to the reticulum-js 0.8.2 package
  family. LXMF and rfed are no longer subpaths of `@reticulum/core` — they
  were spun out into their own packages — so `@reticulum/lxmf` and
  `@reticulum/rfed` are now declared dependencies and all imports moved:
  `@reticulum/core/src/lxmf/index.js` → `@reticulum/lxmf`,
  `@reticulum/core/src/rfed/index.js` → `@reticulum/rfed`
  (in `src/transport/lxmfSync.js`, `src/transport/rfedSync.js`,
  `src/cli/dacar.js` and the transport tests). `@reticulum/core` and
  `@reticulum/node` are bumped from `^0.7.0` to `^0.8.2`; the JSR import map
  gains the two new packages. No public Dacar API changed.
- **Python**: RNS requirement bumped from `>=1.4` to `>=1.5.4`, matching the
  reticulum-js 0.8.2 wire protocol generation.

### Added
- **Python**: `RFedClient.send_publish()` now supports oversized channel
  publishes over links, mirroring the reference rfed node and
  `@reticulum/rfed` 0.8.2. Payloads up to the link MDU (new constant
  `dacar.rfed.constants.PUBLISH_DATA_MAX`, 431 B at the default 500 B MTU)
  still go out as a single fire-and-forget DATA packet; anything larger is
  sent as an `RNS.Resource` over a link to the `rfed.channel.publish`
  destination (which accepts both paths) and awaited to `COMPLETE` —
  previously an oversized publish was fragmented into packets the node
  silently dropped. The return value for the Resource path is `True` iff the
  transfer concluded `COMPLETE`.
- **Python**: `RFedClient.pull()` now raises the new `dacar.rfed.client.RFedPullError`
  when the node answers with a numeric error code (`0xF0`
  ERROR_NO_IDENTITY / `0xF4` ERROR_INVALID_DATA) instead of silently
  returning an empty page, so callers can re-identify on a fresh link. This
  mirrors the `@reticulum/rfed` 0.8.2 client behaviour; previously a refusal
  was indistinguishable from an empty deferred queue.

## [1.3.0] - 2026-09-08

### Changed
- **Python**: RFed channel stamps now use the standard LXMF stamper.
  `dacar/rfed/stamp.py` no longer mirrors the interim `reticulum-rust`
  stub `LXStamper` (iterated SHA-256 workblock, sequential `u128` nonce
  search); it now implements the SPEC-correct mechanism — the memory-hard
  HKDF workblock byte-compatible with Python LXMF's `LXMF.LXStamper` and
  `@reticulum/core`'s `lxmf/stamper.js` at rfed's 16 expansion rounds
  (16 × 256 B = 4 KiB), with LXMF's random-trial stamp search and
  value-based validation. This matches the (upcoming, unreleased)
  `reticulum-rust` and `@reticulum/core` releases that fixed
  https://github.com/jrl290/Reticulum-rust/pull/2 upstream. Public API
  (`channel_stamp_workblock` / `generate_channel_stamp` /
  `validate_channel_stamp`, plus new `stamp_workblock` / `stamp_valid`)
  is unchanged apart from dropping the nonce-cap error path, but stamps
  generated against the old stub workblock are no longer valid (nor are
  ours on unfixed Rust nodes) — a protocol-level change, not an API one.
  New smoketests pin the workblock bytes to a Python-LXMF-derived vector
  and cross-check byte-identity with `LXMF.LXStamper` when installed.
  The JavaScript implementation needs no code change (it delegates
  stamping to `@reticulum/core`); its dependencies have been bumped to
  `@reticulum/core`/`@reticulum/node` `^0.7.0`, the first release carrying
  the standard-LXMF stamping.

## [1.2.2] - 2026-08-12

### Changed
- **Python & JavaScript**: RFed transport now remembers sender identities
  from received Deltas. When a Delta is received via RFed, the sender's
  public key (from the RTID prelude) is associated with the issuer hash
  (extracted from the Delta payload) using `RNS.Identity.remember()`
  (Python) or `Destination.remember()` (JavaScript). This populates the
  local identity cache so that future `RNS.Identity.recall()` calls succeed
  without needing a network announce. The change is best-effort (wrapped in
  try-except) and does not affect security — the real authentication still
  comes from the Delta's Ed25519 signature verification and trust anchor
  chain validation. This mirrors the existing behavior in the LXMF transport
  path and reduces network traffic for identity resolution.

## [1.2.1] - 2026-08-12

### Security
- **Python**: Strengthened Operation payload validation to reject malformed
  deltas that could corrupt state. The validation now explicitly checks each
  field's type before conversion using `_expect_bytes()` and `_expect_bool()`
  helpers that match the JavaScript implementation. Malformed payloads (e.g.,
  old-style batched deltas, wrong field types) now produce clear error
  messages identifying the specific field and issue (e.g., "issuer must be a
  16-byte binary blob, got list" or "object_hashes[0] must be 16 bytes, got str
  with length 9").
- **Python**: Added rejection logging to `DeltaReceiver.apply_payload()`.
  When `log_rejections=True` is set, rejected deltas are logged to stderr with
  detailed error messages. The `dacar sync` command now enables this logging
  by default to help users identify and debug invalid deltas received from
  RFed or other transports. This is critical for detecting when RFed storage
  contains old-style malformed payloads that should have been rejected.

### Added
- **Python**: New `dacar validate` command to check state integrity and detect
  corrupted tuples. The command checks for:
  - **Ledger corruption**: Object strings containing commas (ALWAYS invalid - objects use
    `:` separator, not `,`). This catches the corruption pattern from the bug report where
    objects were concatenated as `blog:publish,grib:request,sys:command`.
  - State corruption: Unusually many object segments or suspicious hash patterns.
  Provides guidance on how to clean up corrupted state. Run `dacar validate --fix` for
  cleanup instructions.

## [1.2.0] - 2026-08-11

### Added
- **`SPEC.md` §11.1.1 "Inner Format — Compact Dacar Envelope"**: documents
  the Dacar-specific RFed `inner_blob` (work doc #10). A §5.3 Delta is already
  self-addressed, self-timed, and self-signed, so wrapping it in a full LXMF
  message inside the RFed `inner_blob` only duplicates the
  destination/source/signature/timestamp and pushes a typical 170-byte Delta
  past the 500-byte RNS MTU (the `rfed.channel.publish` destination is
  fire-and-forget, no links/fragmentation). The compact envelope reuses the
  RTID prelude (`"RTID" ‖ sender_identity_pub(64) ‖ delta`) EC-encrypted to the
  derived channel identity; the Delta's own Ed25519 signature remains the sole
  authenticity check at verify-on-ingest (§11.2). Measured ~499 bytes on the
  wire for a typical Delta (multi-hop, with stamp). LXMF framing is retained
  for §11.2 targeted delivery and §11.3 Paper Messages — only the RFed
  broadcast channel uses the compact format.
- `SPEC.md` §13 "Local Node Store": a recommended file-based store layout
  (normative only for implementations that choose it) so that independently-
  developed CLIs can read and write the same store directory interchangeably.
  Documents the exact byte format of every record: INI `config`, snake_case
  `clock.msgpack`/`ledger.msgpack`/`identities.msgpack`, rnns-text `aliases`,
  the CRDT `state.msgpack` snapshot, the `outbox.msgpack` unsent queue, and
  the `sent.msgpack` durable replay log of published Deltas (work doc #11).
  The node signing identity private key is the sole intentional divergence
  (library-native format).

### Changed
- **Python RFed transport now publishes/receives Deltas in the compact
  Dacar inner format (§11.1.1, work doc #10)** instead of wrapping each Delta
  in a full LXMF message inside the RFed `inner_blob`. This fixes the
  `OSError: Packet size of 595 exceeds MTU of 500 bytes` failure on
  `dacar publish --all` (a 170-byte Delta now fits the 500-byte RNS MTU).
  `dacar.rfed.blob` gains `wrap_dacar_delta()` / `unwrap_dacar_delta()`
  (alongside the LXMF `wrap_channel_message` / `unwrap_channel_message`, kept
  for general RFed usage and LXMF/Paper-Message transport). `RFedClient` gains
  general raw-publish primitives — `send_publish()`, `channel()`,
  `stamp_cost()`, `listen_raw()` — so application-specific inner formats can be
  sent/received without assuming an LXMF envelope; `publish()`/`listen()`
  (LXMF path) are preserved for normal RFed usage. The `RfedDeltaSync`
  adapter now wraps/receives via the compact format and the obsolete
  `message_content` helper is removed. The JavaScript transport is migrated
  in the same change (see the JS entry below).
- **`dacar publish` now sends each Delta as its own rfed message** (one §5.3
  Operation per compact inner-format envelope, §11.1.1) instead of packing
  multiple Deltas into one msgpack batch. This is required by the ~500-byte
  RNS path MTU (the `rfed.channel.publish` destination is fire-and-forget,
  no link/fragmentation), and it also fixes a latent receive-side bug: every
  transport receiver applies Deltas one at a time via
  `DeltaReceiver.apply_payload` (single), so a multi-delta msgpack batch was
  silently dropped as malformed on receive. `publish --all` and multi-file
  `publish <f1> <f2>` now boot RNS + subscribe **once**, then publish each
  Delta via the shared `_publish_delta`/`run_publish_many` path (RNS is a
  singleton and cannot be re-booted per Delta). The now-dead
  `RfedDeltaSync.pack_payloads` alias is removed (`DeltaReceiver`'s
  `pack_payloads`/`apply_payloads` are retained for local `dacar apply <file>`
  batch import, §11.2).
- **Durable issuance log: outbox + sent box + re-send (work doc #11).** The
  outbox is split into two durable stores: the **outbox** (`outbox.msgpack`,
  the unsent queue — `grant`/`revoke` append here unless `--publish`) and the
  **sent box** (`sent.msgpack`, the durable replay log of every Delta this
  node has published, as exact signed bytes). A Delta moves **outbox → sent
  box** on send (deduplicating by payload bytes), so a dropped Delta is
  retryable and re-deliverable to peers that join later. Publish is
  fire-and-forget (no delivery confirmation), so the signed bytes must be
  retained — the sent box is that retention. `dacar publish` gains three
  explicit, orthogonal source flags: `--outbox` (flush the unsent queue,
  moving each to the sent box; the default when no flag is given), `--sent`
  (re-send every Delta in the sent box, idempotent — CRDT merge is a no-op
  for already-delivered deltas; the sent box is not modified), and `--all`
  (outbox + sent box). `grant --publish` / `revoke --publish` now enqueue to
  the outbox *before* sending (durability against a crash or failed
  transport) so the sent box is a complete issuance log. `dacar prune` bounds
  both the outbox and the sent box by the §9 horizon. External payloads
  published via `publish <file>` are not logged to the sent box (they are
  not this node's own issuance).
- **JavaScript port: durable issuance log + raw RFed transport (work doc #11,
  docs #8/#10).** The JS CLI now matches the Python reference for both the
  durable-log semantics and the compact-inner-format RFed transport, with
  store-level + wire-format interoperability verified cross-implementation
  (a Python-written `sent.msgpack` reads back in JS and vice versa; a
  Python-wrapped RFed `inner_blob` unwraps in JS and vice versa):
  - **Store**: `src/cli/store.js` gains `loadSent()` / `saveSent()` (the
    `sent.msgpack` durable replay log), mirroring `loadOutbox()` /
    `saveOutbox()`; `src/cli/fileStore.js` maps `sent.msgpack` to mode 0600.
    The format is byte-for-byte the Python record (msgpack array of bin
    payloads; corrupted/non-array → empty).
  - **Commands**: `src/cli/dacar.js` `cmdPublish` is rewritten for the
    `--outbox` / `--sent` / `--all` source flags (bare `publish` defaults to
    `--outbox`; empty is a no-op exit 0; `--all` = outbox + sent; files are
    exclusive with flags; dedup by exact bytes; external files are not logged
    to the sent box). A new pure-store `recordPublish(store, payloads,
    accepted, { recordToSent })` helper drains accepted deltas from the
    outbox and appends them to the sent box (dedup by bytes). `grant
    --publish` / `revoke --publish` enqueue to the outbox *before* sending
    (durability), then `recordPublish` moves outbox → sent on success.
  - **Transport**: `src/transport/rfedSync.js` is migrated off legacy
    LXMF-over-RFed onto `@reticulum/core`'s raw-publish primitives —
    `subscribeRaw()` (marks the channel for raw decode), `publishRaw()`
    (carries the Delta as the RTID-prelude application payload, no LXMF
    envelope), and `listen()` with `kind: "raw"` dispatch (the payload is
    the carried §5.3 Delta, routed through `DeltaReceiver.applyPayload`).
    `pull()` unwraps deferred `inner_blob`s via `unwrapRawChannelMessage`.
    `src/cli/session.js` gains `runPublishMany({ deltaPayloads, … })` (per-
    Delta transport acceptance, one Delta per message) with `runPublish` as a
    thin single-Delta wrapper. The obsolete LXMF-path `wrapChannelMessage` /
    `unwrapChannelMessage` / `LXMessage` imports are removed from `rfedSync.js`.
  - **Tests**: `test/transport-rfed.test.js` is rewritten for the raw API;
    `test/cli-publish.test.js` gains sent-box store tests + `recordPublish`
    tests (move-to-sent, partial-failure keeps unsent, idempotent re-send,
    external files not logged).
- `send_publish` now returns whether the transport accepted the outbound
  packet (`Packet.send()` result), and `dacar publish` reports the sent/total
  count honestly instead of implying node-side storage was confirmed.
- `dacar init` now warns when `--salt` is not provided, indicating that a unique
  random salt was generated and grants will be opaque across nodes unless they
  share the same salt (see README for salt sharing workflow).
- **Store format now matches the canonical Python `Store` byte-for-byte**
  (work doc #9): the JS CLI writes and reads the same `~/.dacar/` directory as
  the Python CLI. `config` is now INI (was msgpack array); `clock.msgpack` and
  `ledger.msgpack` use snake_case keys (`last_ms`, `first_seen`); `aliases` is
  rnns text (was msgpack); `identities.msgpack` stores 32-byte Ed25519 public
  keys (was 64-byte RNS keys); the ledger key is `sha256(preimage).hex()` (was
  the raw preimage hex); files are written as loose files at the store root
  (was `<dir>/dacar/<key>.bin`) with Python-matching modes (0600/0644).
- Bumped `@reticulum/core` and `@reticulum/node` to `^0.6.5` in both
  `package.json` (npm) and `jsr.json` (JSR `imports` map). This release of
  `@reticulum/core` exposes the raw-publish primitives (`subscribeRaw`,
  `publishRaw`, `wrapRawChannelMessage`, `unwrapRawChannelMessage`, `listen`
  with `kind: "raw"` dispatch) used by the JS RFed transport migration above.
- Migrated imports of `LXMessage`/`LXMRouter` to `@reticulum/core/src/lxmf/index.js`
  and of `RFedClient` plus the rfed helpers (`deliveryHashFor`, `deriveChannel`,
  `unwrapChannelMessage`, `wrapChannelMessage`) to `@reticulum/core/src/rfed/index.js`.
  `@reticulum/core` 0.6.x no longer re-exports these sizable, server-leaning
  modules from the package root; they are now imported by subpath on both npm
  and JSR. JSDoc `import("@reticulum/core")` type references to the moved
  symbols were updated accordingly.

### Fixed
- The JSR package `@reticulum/dacar` resolved `@reticulum/core` and
  `@reticulum/node` as **npm** dependencies (JSR reported `usesNpm: true` and
  the dependency graph showed `npm:@reticulum/core`) because `jsr.json` had no
  `imports` map, so JSR fell back to npm for the bare `@reticulum/*` specifiers
  in the source. Added an `imports` map (`jsr:@reticulum/core@^0.6.5`,
  `jsr:@reticulum/node@^0.6.5`) so JSR now resolves both from JSR. This also
  required moving the `RFedClient` deep import off
  `@reticulum/core/src/rfed/client.js` (not a JSR `exports` subpath) to the
  `./src/rfed/index.js` barrel.
- **`dacar sync`/`dacar publish` no longer time out with "rfed link to
  <derived-hash> not established"** when the rfed node's identity is known but
  no transport path to the specific `rfed.channel.*` destination is. RNS's
  `RNS.Link` (Python) and `@reticulum/core`'s `Link` (JS) do not proactively
  request a path before the first `LINKREQUEST`, so a request addressed to a
  destination with no known route is silently dropped by multi-hop peers and
  the link times out. Both clients now request a `path?` for the *specific*
  derived channel destination and wait for the node's path-response announce
  before linking/sending — mirroring rngit's `RNS.Transport.await_path` and the
  LXMF router's `_requestAndAwaitPath`:
  - **Python**: `RFedClient._ensure_path` (via `RNS.Transport.await_path`) is
    called by `_establish_link` (subscribe/unsubscribe/pull) and by `publish`
    before the fire-and-forget `Packet.send()`.
  - **JS**: `ensureRfedPath` in `src/cli/session.js` computes the derived
    `rfed.channel.*` destination hash and requests + awaits a path to it;
    `runPublish`/`runSync` (now taking an optional `rns`) call it for the
    `subscribe`+`publish`/`pull` destinations before delegating to `RFedClient`.
- **``dacar sync``/``grant --publish`` no longer fail to create an rfed
  subscription** (the node's subscription count did not increase). The Python
  ``RFedClient`` pre-msgpack-packed the ``/rfed/subscribe`` payload
  (``[channel_hash, pubkey, sig]``) into ``bytes`` before passing it to
  ``RNS.Link.request`` — but ``Link.request`` msgpack-encodes its ``data``
  argument itself, so the node received an opaque ``bin`` blob instead of an
  array, failed ``Array.isArray(data)`` in ``_verifySignedPayload``, and
  replied ``[false, null]``. ``run_sync``/``run_publish`` discarded that
  failure and proceeded to pull/publish anyway, so the topic had no subscription
  on the node and would not sync with peers. ``_signed_channel_payload`` now
  returns the **list** (matching the JS ``signedChannelPayload``), and
  ``run_sync``/``run_publish`` (Python) and ``runPublish``/``runSync`` (JS)
  now **raise** on a rejected subscribe instead of swallowing it, so this class
  of silent failure is caught. (JS was already encoding the payload correctly.)

## [1.1.2] - 2026-08-10

### Added
- Standalone `dacar publish` command (work doc #8, §11.1): publish a
  previously-signed Delta without re-signing it. `dacar publish <file>...`
  transmits the exact bytes of one (or several) signed payloads — a single
  Delta goes out raw, multiple are packed via `DeltaReceiver.pack_payloads`
  / `packPayloads` into one batch payload. `dacar publish --all` flushes a
  persisted outbox (`outbox.msgpack` / KV record, mode `0600`) of locally-issued,
  not-yet-published deltas: every `grant`/`revoke` that is **not** given
  `--publish` (and, in Python, `--no-apply`) enqueues the just-signed payload;
  `--all` packs the outbox into a batch, publishes it, then clears the outbox.
  `--all` on an empty outbox is a no-op (exit 0, no RNS boot). `prune` (§9)
  also drops outbox entries older than the deletion horizon — receivers
  intake-reject them anyway, so republishing is pointless. Input parsing mirrors
  `apply`: hex is auto-detected (whitespace-trimmed), `--binary` forces raw
  bytes, `-` reads stdin, multiple `<file>`s publish a batch. Implemented in
  both Python (canonical) and JavaScript, with smoketests
  (`tests/test_cli_publish.py`, `test/cli-publish.test.js`).
- Example `dacar` CLI commands for every step of the "Using Dacar" walkthrough
  in the top-level `README.md`.

### Fixed (JavaScript)
- `dacar` commands without positional arguments rejected `--store`,
  `--identity`, and `--full-hashes` with `Unknown option '--store'`. `buildOptions`
  (`src/cli/dacar.js`) gated those global flags behind `if (spec.positional &&
  spec.positional.length)`, so `init`, `sync`, `config show`, `grants`, and the
  new `publish` silently dropped them — `dacar init --store <dir>` crashed before
  writing any config, which in turn made `grant`/`revoke`/`sync` unreachable in a
  real run. The flags are now added unconditionally to every subcommand.
- `dacar grant`/`revoke` crashed with `toHex expects a Uint8Array` when recording
  the plaintext ledger: `ledger.set(toHex(tuple.key), …)` double-encoded the
  key — `Tuple.key` already returns the hex preimage string (the same key the
  CRDT maps entries by, `StateVector` line 128). The ledger now uses `tuple.key`
  directly, so `dacar grants`' plaintext lookup matches. (Latent — unreachable
  while `init --store` rejected `--store`.)
- `dacar grant`/`revoke` crashed with `payload.hex is not a function`:
  `out(payload.hex())` called a nonexistent method — `Uint8Array` exposes
  `toHex()`, not `hex()`. Now uses the shared `toHex()` helper, consistent with
  the rest of the CLI. (Latent — same `init --store` gating masked it.)

## [1.1.1] - 2026-08-09

### Added
- `--verbose` / `-v` flag for `dacar` online commands (`sync`, `grant
  --publish`, `revoke --publish`, `identity remember`). Raises the Reticulum
  log threshold to `DEBUG` and prints interface attach/online status plus each
  validated announce the transport sees (destination / name-hash / hops), so a
  failing `--discover` shows whether *any* announces are arriving and for which
  aspects. New Node-only `src/cli/rns_boot.js` (`bootRns` / `attachInterface`)
  hosts the boot + diagnostics; added smoketests `test/cli-rns-boot.test.js`.

### Fixed
- `dacar` online commands silently no-op'd then timed out: `bootRns`
  (`src/cli/dacar.js`) constructed interface objects (`LocalClientInterface`,
  `AutoInterface`, `TCPClientInterface`) and passed them to
  `rns.addInterface()` but never called `await iface.connect()`, and attached
  them *without* `isDefault = true`. With no connected streams, the
  interface's `_packetWriter` stayed `null`, so `TransportCore.broadcast()`
  silently skipped it — dacar's own announce and `path?` requests never went
  out, and peer announces (including the rfed node's `rfed.node` announce)
  never came in. The result was the `dacar sync --discover` "no rfed.node
  announce received within 30000ms" timeout even when an rfed node was
  actively announcing. `bootRns` now connects the chosen interface and
  attaches it as the default (mirroring `@reticulum/node`'s `rfed` CLI
  `attachInterface`), and `shared` falls back to `AutoInterface` when no rnsd
  is reachable so the node is still on the mesh.
- Scary `StateVector.fromPayload() is trusted-local-only…` warning during
  normal CLI use: the audible developer-footgun `console.warn` (meant to flag
  library misuse — deserializing attacker/network bytes) fired every time
  `dacar sync` / `grant` / `check` loaded the node's own persisted CRDT
  snapshot via `DacarStore.loadState()` — the legitimate, trusted-local use.
  `StateVector.fromPayload` now accepts `{ trusted: true }` to suppress the
  warning when the caller asserts it is loading its own store; `loadState`
  passes it. The JSDoc contract is unchanged; the default audible warning
  still fires for other callers. Added a crdt smoketest pinning both paths.
- Proactive rfed node identity fetch (work doc #6): when `--node <hash>`
  (or `--discover`) resolves to an rfed destination whose announce isn't in
  RNS's recall store yet, `dacar sync` / `dacar grant --publish` now send a
  `path?` request for that destination and wait (up to 15s) for the node's
  path-response announce to populate the recall store, instead of failing
  immediately with "rfed node identity unknown for <hash>; wait for its
  announce". New helpers: Python `dacar.cli.rns.ensure_node_identity` and JS
  `ensureNodeIdentity` (`src/cli/session.js`), wired into both `cmd_sync`/
  `cmd_publish` (Python) and `cmdSync`/`publishDelta` (JS). Added regression
  smoketests (`tests/test_cli_ensure_node_identity.py`,
  `test/cli-session-ensure-node.test.js`) exercising the recall/path-request/
  poll/timeout paths.

### Fixed
- Python `RFedClient` request-response decode (`dacar sync` / `grant
  --publish`): the `subscribe`, `unsubscribe`, and `pull` methods
  double-unpacked the RNS response with `msgpack.unpackb`, but RNS's
  `Link.request` already msgpack-unpacks the wire response and stores the
  resulting Python object on `RequestReceipt.response`. Calling
  `msgpack.unpackb` on that object raised
  `TypeError: a bytes-like object is required, not 'list'`, crashing
  `dacar sync --node <hash>` at the very first `subscribe`. The response is
  now decoded directly (mirroring the JavaScript reference). Added regression
  smoketests (`tests/test_rfed_client_response.py`) exercising the real
  `RFedClient` decode paths with a faked RNS Link.
- JavaScript `announceIdentity` (`dacar sync` / `grant --publish`): the
  `dacar.node` destination was created via `Destination.create(name,
  Destination.IN, identity, rns)`, but `Destination.IN` is a static *factory
  method* in `@reticulum/core`, not a Direction enum value (unlike Python
  RNS's `RNS.Destination.IN` constant). With `rns` landing in the `identity`
  slot and `interfaceLayer` left null, `announce()` threw
  `Destination not bound to an RNS instance.` It now uses the idiomatic
  `Destination.IN(name, DestType.SINGLE, identity, rns)` factory (mirroring
  `@reticulum/core`'s rfed/client.js), binding the destination to the booted
  Reticulum. Added regression smoketests (`test/cli-session-announce.test.js`)
  exercising the real headless `Reticulum` + `Identity`/`Destination` seam —
  the coverage gap (the CLI runners were only ever tested through fakes)
  that let both this and the Python double-unpack bug slip through.
- `--discover` autodiscovery (`dacar sync --discover` / `grant --publish
  --discover`) — **both runtimes**. Two layers were broken:
  - **JS `resolveRfedNode`** ignored the `discover` flag entirely (parsed
    but never consulted), always falling through to "no rfed node
    configured". It now mirrors Python's `_resolve_rfed_node` and calls the
    discovery helper when the flag is set (passing the booted `rns`).
    `publishDelta` was also reordered to boot RNS before resolving the node
    (required for discover mode, matching Python's `_publish_delta`).
  - **`discoverRfedNode` / `discover_rfed_node` listened for the wrong
    announce and derived a phantom hash.** Dacar syncs over rfed, and the rfed
    daemon (an external process; dacar ships only the client) announces
    `rfed.node` + the `rfed.channel.*` services under one identity. The code
    instead listened for `dacar.node` announces (a dacar peer's own signing
    identity, §11.2.4 — a different thing) and derived a hash for the
    non-existent destination `rfed.dacar.node`. Discovery therefore never
    produced a usable node hash. Both runtimes now filter for `rfed.node`
    announces (JS: by `detail.nameHash`; Python: by recomputing the
    `rfed.node` destination hash under the announced identity) and return the
    announce's own `destinationHash` directly — the rfed node's canonical
    identifier — with no derivation.
  - Additional JS bugs in the rewritten `discoverRfedNode`: the listener never
    called `resolve()` (only the timeout ever fired), the timeout *threw*
    instead of `reject()` (hanging the process forever on a no-peer timeout),
    it never returned the discovered hash, and referenced an undefined
    `HASH_SIZE`.
  - Additional Python bug in `discover_rfed_node`: `on_announce` never
    signaled its `Event`, so `found.wait()` blocked for the full timeout even
    when an announce arrived immediately; and it used `signal.SIGALRM`
    (main-thread-only, broken in nested CLI contexts). Replaced with
    `threading.Event.wait(timeout_s)` signaled by the announce callback.
  - Latent Python import bug: `discover_rfed_node` imported `CliError` from
    `dacar.cli.store` (where it doesn't exist); it's now imported from
    `dacar.cli.commands`.
  - The timeout error message now names what's missing: "no rfed.node
    announce received within Nms (ensure an rfed node is reachable and
    announcing)" instead of the vague "no rfed node discovered … (ensure
    peers are announcing on the rfed channel)".
  - Replaced the superficial derivation-only JS test with real
    `discoverRfedNode` coverage against a live headless transport
    (`test/cli-discovery.test.js`, 5 tests), and added Python parity
    (`tests/test_cli_discover_rfed_node.py`, 6 tests) — both dispatch real
    `rfed.node` / `rfed.channel.*` / `dacar.node` announces and assert the
    resolved hash is the announce's own destination hash.

## [1.1.0] - 2026-08-09

### Added
- Python `RfedDeltaSync` transport adapter (§11.1) — wraps the RFed client
  and routes received Deltas through the shared `DeltaReceiver`
  verify-on-ingest seam, mirroring the JavaScript implementation. The RFed
  client subpackage (`dacar.rfed`) is now packaged and ships in the wheel.
- `dacar.rfed` smoketests (`tests/test_transport_rfed.py`): publish wraps the
  Delta under the `dacar/sync/delta` title; `listen`/`pull` route through
  verify-on-ingest and swallow malformed/forged payloads; `pull` unwraps a
  real EC-encrypted rfed `inner_blob` end-to-end.
- One-shot online commands (work doc #4, §11.1): `dacar grant --publish`
  pushes a signed Delta to the rfed channel; `dacar sync` pulls pending
  Deltas and applies them through verify-on-ingest. Both use the
  attach-or-spawn RNS model (shared instance → AutoInterface default →
  user config) — no daemon, matching `rnx`/`lxsend`/`lxmsg`.
- `[rfed]` config section (`topic`, `node`) on the store, with `topic`
  defaulting to `dacar.policy.v1` per §11.1. Displayed in `dacar config show`;
  preserved across salt/identity rotations.
- `dacar.cli.rns` helpers: `resolve_config_dir` (priority: `--rns-config` →
  `$DACAR_RNS_CONFIG` → `~/.reticulum` → `<store>/rns` with a default
  AutoInterface config), `boot`, and `announce_identity` (the announce
  invariant, §11.2.4 — both online commands announce the node identity on
  start so receivers can recall the issuer pubkey).
- Online command smoketests (`tests/test_cli_online.py`): `run_publish`/
  `run_sync` wiring with a fake RFedClient; two-node round-trip (A publishes
  → B syncs → `check` ALLOW; revoke propagates → DENY; forged Delta dropped);
  `grant --publish` applies locally then publishes; `[rfed]` config round-
  trips and survives salt/identity rotations; RNS config dir priority;
  `announce_identity` creates the `dacar.node` destination; cross-node Delta
  applies via RNS recall (announce invariant, §11.2.4).
- Durable issuer identity cache (work doc #5): a dacar-owned persisted
  `Keyring` (`identities.msgpack`, mode `0600`) used as the
  `RnsIdentityResolver` fallback in `sync` and `grant --publish` — so issuers
  observed in a prior session (or seeded out-of-band) are resolvable without a
  live re-announce, closing the cross-runtime announce-persistence asymmetry
  (Python RNS persists all announces; reticulum-js persists only
  contacted/favorited). A `dacar.node` announce handler seeds the cache during
  the online window; `dacar identity remember/forget/list` commands seed, remove,
  and inspect the cache. `forget` refuses to purge an issuer that still has
  active grants in the live CRDT (would strand them — revokes become
  unverifiable); `--force` overrides.
- `Keyring` gained `forget()`, `entries()`, `__len__`, `__contains__` for cache
  management and listing.

## [1.0.0] - 2024-08-08

### Added
- Initial release of Dacar specification (v1.0-RC7)
- Python reference implementation
- JavaScript implementation for Node.js, Deno, Bun, and browsers
- Core authorization engine with tuple-based permissions
- LWW-Element-Set CRDT for eventually consistent state
- Namespace label privacy with salted HMAC-SHA256 hashing
- Hybrid Logical Clocks (HLC) for ordering
- Threshold groups (N-of-M) for multi-signature authority
- Recursive delegation evaluation with cycle detection
- Explicit deny support (deny beats allow)
- Time-horizon tombstone pruning for storage bounds
- Privacy salt rotation with legacy salt support
- Transport adapters:
  - RFed many-to-many convergence
  - LXMF targeted delivery to offline nodes
  - LXMF Paper Messages for air-gapped/optical (QR) transport
  - RNS Challenge for strict consistency on destructive operations
- Verify-on-ingest security boundary for all network deltas
- Ed25519 signature verification for operations
- MessagePack serialization for transport payloads
-  `dacar` command-line tool for offline-first grant management (work doc #2)
