/**
 * Conformance smoketests for the SPEC 1.8 post-quantum groundwork.
 *
 * Covers two Phase A deliverables from the post-quantum draft (§0/§F):
 *
 * 1. **Fail-closed envelope dispatch (§5.5 / §F1).** A v1 receiver MUST drop
 *    a future-suite 2-element `[ <suite_byte>, <body> ]` payload as malformed
 *    at the 8-element guard, before any field access.
 * 2. **Unknown-key preservation (§13.2 / §F1).** Unknown option keys and
 *    sections in the INI `config` MUST survive a rewrite, so a key written by
 *    a newer implementation (e.g. `anchor_pq_commitments`, §4.1.1) cannot be
 *    silently dropped — and thereby silently unpin an anchor — by an older
 *    CLI re-saving the config.
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { Identity, MemoryStorageAdapter, MsgPack, toHex } from "@reticulum/core";
import { Action, MAX_PAYLOAD_SIZE, MAX_SEGMENTS, MAX_SIGNATURES, Operation } from "../src/operation.js";
import { Tuple } from "../src/tuple.js";
import { HASH_SIZE, NamespaceHasher } from "../src/namespace.js";
import { packHlc } from "../src/hlc.js";
import { BudgetExhausted, DeltaReceiver, MAX_BATCH_SIZE, VerificationBudget } from "../src/delta.js";
import { Config, PQ_COMMITMENT_SIZE } from "../src/config.js";
import { Keyring } from "../src/verifier.js";
import { StateVector } from "../src/crdt.js";
import { DacarStore } from "../src/cli/store.js";

const HASHER = new NamespaceHasher(Uint8Array.from({ length: 32 }, (_, i) => i));
const GRANTEE = Uint8Array.from({ length: HASH_SIZE }, (_, i) => i + HASH_SIZE);
const NOW = 1_700_000_000_000;

/** @param {Identity} identity @returns {Promise<Uint8Array>} */
async function identityHashOf(identity) {
  return identity.identityHash;
}

/** @param {Uint8Array} issuer @param {{ signers?: Identity[], hlc?: bigint, segments?: number }} opts */
async function makeOp(issuer, { signers = [], hlc = packHlc(NOW, 0), segments = 2 } = {}) {
  const tuple = await Tuple.fromPlaintext({
    objectId: Array.from({ length: segments }, (_, i) => `seg${i}`).join(":"),
    relation: "calibrate",
    grantee: GRANTEE,
    issuer,
    hasher: HASHER,
  });
  const op = new Operation({ tuple, action: Action.GRANT, hlc });
  return signers.length ? op.sign(...signers) : op;
}

/** @param {Uint8Array} issuer @param {Identity} signer @param {Object} opts */
async function signedDelta(issuer, signer, opts = {}) {
  return (await makeOp(issuer, { ...opts, signers: [signer] })).toPayload();
}

/** @type {Array<[string, Array]>} — the §0 malformed-input matrix */
const ENVELOPE_VARIANTS = [
  ["v2-envelope [2, body]", [2, new Uint8Array(64).fill(1)]],
  ["[2, array-body]", [2, [1, 2, 3]]],
  ["[2, str]", [2, "hello"]],
  ["[0x01, body]", [1, new Uint8Array(200)]],
  ["empty", []],
  [
    "9-element v1+extra",
    [
      new Uint8Array(16),
      new Uint8Array(16),
      1,
      1,
      new Uint8Array(16),
      [new Uint8Array(16)],
      false,
      [new Uint8Array(64)],
      new Uint8Array(5),
    ],
  ],
];

describe("SPEC 1.8 groundwork (F1, §13.2)", () => {
  describe("fail-closed envelope dispatch (§5.5)", () => {
    for (const [name, fields] of ENVELOPE_VARIANTS) {
      it(`drops ${name} at the 8-element guard`, () => {
        assert.throws(() => Operation.fromPayload(MsgPack.encode(fields)), /8-element/);
      });
    }

    it("still decodes a structurally valid 8-element payload", () => {
      // Control: a structurally-valid v1 payload must NOT be rejected by the
      // 8-element shape guard itself (it may fail later, e.g. on signature
      // verification during ingest — that is a different seam).
      const payload = MsgPack.encode([
        new Uint8Array(16),
        new Uint8Array(16),
        1,
        1,
        new Uint8Array(16),
        [new Uint8Array(16)],
        false,
        [new Uint8Array(64)],
      ]);
      try {
        const decoded = Operation.fromPayload(payload);
        assert.ok(decoded);
      } catch (error) {
        assert.ok(!/8-element/.test(error.message), `unexpected shape-guard rejection: ${error.message}`);
      }
    });
  });

  describe("unknown-key preservation (§13.2)", () => {
    it("tolerates unknown [trust] keys on load", async () => {
      const adapter = new MemoryStorageAdapter();
      const store = await DacarStore.init(adapter, {
        salt: Uint8Array.from({ length: 32 }, (_, i) => i),
      });
      const current = new TextDecoder().decode(await adapter.get("dacar", "config"));
      const patched =
        current.replace(/anchors = .*/, (line) => `${line}\nanchor_pq_commitments = ${"aa".repeat(16)}=${"bb".repeat(32)}`) +
        "\n[future]\nsome_key = some_value\n";
      await adapter.set("dacar", "config", new TextEncoder().encode(patched));
      const config = await store.loadConfig(); // must not throw, must ignore
      assert.ok(config.anchors.length >= 1);
    });

    it("preserves unknown keys across a config rewrite", async () => {
      const adapter = new MemoryStorageAdapter();
      const store = await DacarStore.init(adapter, {
        salt: Uint8Array.from({ length: 32 }, (_, i) => i),
      });
      const current = new TextDecoder().decode(await adapter.get("dacar", "config"));
      const patched =
        current.replace(/anchors = .*/, (line) => `${line}\nanchor_pq_commitments = ${"aa".repeat(16)}=${"bb".repeat(32)}`) +
        "\n[future]\nsome_key = some_value\n";
      await adapter.set("dacar", "config", new TextEncoder().encode(patched));

      await store.saveConfig(await store.loadConfig());

      const out = new TextDecoder().decode(await adapter.get("dacar", "config"));
      assert.match(out, /anchor_pq_commitments = aaaa/);
      assert.match(out, /\[future\]\nsome_key = some_value/);
      // Known keys still rewritten correctly.
      assert.match(out, /deletion_horizon_days = 180/);
      assert.match(out, /anchors = /);
    });
  });

  describe("parsing limits (§7.4 / F4)", () => {
    it("drops oversized payloads unread", () => {
      assert.throws(() => Operation.fromPayload(new Uint8Array(MAX_PAYLOAD_SIZE + 1)), /pre-parse/);
    });

    it("caps segments at MAX_SEGMENTS", async () => {
      const identity = await Identity.generate();
      const issuer = identity.identityHash;
      await assert.rejects(
        () => makeOp(issuer, { signers: [identity], segments: MAX_SEGMENTS + 1 }),
        /§7\.4/,
      );
    });

    it("caps signatures at MAX_SIGNATURES", async () => {
      const identity = await Identity.generate();
      const issuer = identity.identityHash;
      await assert.rejects(
        () => makeOp(issuer, { signers: Array(MAX_SIGNATURES + 1).fill(identity) }),
        /§7\.4/,
      );
    });
  });

  describe("verification budget (§7.4 / F4)", () => {
    it("cost-weights by signature count", async () => {
      const identity = await Identity.generate();
      const op = await makeOp(identity.identityHash, { signers: [identity] });
      assert.equal(1, new VerificationBudget().unitsFor(op));
    });

    it("exhaustion defers instead of dropping", () => {
      let now = 100.0;
      const budget = new VerificationBudget({ windowUnits: 2, windowS: 60, clock: () => now });
      budget.reserve(2);
      assert.equal(0, budget.remaining());
      assert.throws(() => budget.reserve(1), BudgetExhausted); // defer, never drop
      now += 61;
      assert.equal(2, budget.remaining());
      budget.reserve(2);
    });

    it("per-message budget drops the remainder individually", async () => {
      const identity = await Identity.generate();
      const issuer = identity.identityHash;
      const kr = new Keyring().registerSingle(issuer, await identity.getPublicKey());
      const rx = new DeltaReceiver(new StateVector(), kr, {
        budget: new VerificationBudget({ perMessageUnits: 4, windowUnits: 4096 }),
      });
      const payloads = [];
      for (let i = 0; i < 6; i++) {
        payloads.push(await signedDelta(issuer, identity, { hlc: packHlc(NOW + i, 0) }));
      }
      const applied = await rx.applyPayloads(MsgPack.encode(payloads), { nowMs: NOW });
      assert.equal(4, applied); // floor(4 / 1) of 6 — remainder dropped individually
    });

    it("batch-length violations drop the whole payload before hashing", async () => {
      const identity = await Identity.generate();
      const issuer = identity.identityHash;
      const kr = new Keyring().registerSingle(issuer, await identity.getPublicKey());
      const rx = new DeltaReceiver(new StateVector(), kr);
      const payloads = [];
      for (let i = 0; i < MAX_BATCH_SIZE + 1; i++) payloads.push(await signedDelta(issuer, identity));
      assert.equal(0, await rx.applyPayloads(MsgPack.encode(payloads), { nowMs: NOW }));
    });
  });

  describe("cheap-checks-first (§7.4)", () => {
    it("stale forged deltas never reach verification", async () => {
      const identity = await Identity.generate();
      const issuer = identity.identityHash;
      const kr = new Keyring().registerSingle(issuer, await identity.getPublicKey());
      const rx = new DeltaReceiver(new StateVector(), kr);
      let consulted = 0;
      rx._resolver = () => {
        consulted += 1;
        return null;
      };
      const forged = await Identity.generate();
      const staleHlc = packHlc(NOW - 400 * 86_400_000, 0);
      const op = await makeOp(issuer, { signers: [forged], hlc: staleHlc });
      assert.equal(false, await rx.applyPayload(op.toPayload(), { nowMs: NOW }));
      assert.equal(0, consulted, "resolver must not be consulted before cheap checks");
    });
  });

  describe("anchor PQ commitments (§4.1.1)", () => {
    const ANCHOR = Uint8Array.from({ length: HASH_SIZE }, (_, i) => i);
    const COMMITMENT = new Uint8Array(PQ_COMMITMENT_SIZE).fill(7);
    // Hermetic: a non-default salt keeps these tests from consuming the
    // module-level null-salt once-flag — Bun runs all files in one process,
    // and config.test.js depends on that flag being unspent.
    const RANDOM_SALT = Uint8Array.from({ length: 32 }, (_, i) => (i + 1) * 7 % 256);

    it("round-trips a full 32-byte commitment", () => {
      const cfg = new Config({
        rootTrustAnchors: [ANCHOR],
        primarySalt: RANDOM_SALT,
        anchorPqCommitments: new Map([[toHex(ANCHOR), COMMITMENT]]),
      });
      assert.deepEqual(COMMITMENT, cfg.pqCommitmentFor(ANCHOR));
      assert.equal(false, cfg.isSoftTransition(ANCHOR));
    });

    it("requires the full 32-byte SHA-256 (not truncated)", () => {
      assert.throws(
        () => new Config({ rootTrustAnchors: [ANCHOR], primarySalt: RANDOM_SALT, anchorPqCommitments: new Map([[toHex(ANCHOR), COMMITMENT.slice(0, 16)]]) }),
        /§4\.1\.1/,
      );
    });

    it("requires a configured anchor", () => {
      assert.throws(
        () => new Config({ rootTrustAnchors: [ANCHOR], primarySalt: RANDOM_SALT, anchorPqCommitments: new Map([[toHex(Uint8Array.from({ length: 16 }, (_, i) => i + 1)), COMMITMENT]]) }),
        /unknown anchor/,
      );
    });

    it("rejects malformed hex fail-closed (§13.2)", () => {
      assert.throws(
        () => new Config({ rootTrustAnchors: [ANCHOR], primarySalt: RANDOM_SALT, anchorPqCommitments: new Map([["z".repeat(32), COMMITMENT]]) }),
        /§4\.1\.1/,
      );
    });
  });

  describe("PQ store records (§13.12/§13.13)", () => {
    it("is lazy and round-trips with hash validation", async () => {
      const adapter = new MemoryStorageAdapter();
      const store = await DacarStore.init(adapter, { salt: HASHER.salt });
      assert.equal(0, (await store.loadPqKeys()).size);
      const pk = new Uint8Array(1952).fill(1); // ML-DSA-65 public key size
      const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", pk));
      await store.savePqKeys(new Map([[toHex(digest), pk]]));
      const loaded = await store.loadPqKeys();
      assert.equal(1, loaded.size);
      assert.deepEqual(pk, loaded.get(toHex(digest)));
    });

    it("drops hash-mismatched entries on load (§13.12)", async () => {
      const adapter = new MemoryStorageAdapter();
      const store = await DacarStore.init(adapter, { salt: HASHER.salt });
      const pk = new Uint8Array(1952).fill(2);
      await store.savePqKeys(new Map([["f".repeat(64), pk]]));
      assert.equal(0, (await store.loadPqKeys()).size);
    });

    it("round-trips the 32-byte identity_pq seed", async () => {
      const adapter = new MemoryStorageAdapter();
      const store = await DacarStore.init(adapter, { salt: HASHER.salt });
      assert.equal(null, await store.loadIdentityPq());
      const seed = new Uint8Array(32).fill(3);
      await store.saveIdentityPq(seed);
      assert.deepEqual(seed, await store.loadIdentityPq());
      await assert.rejects(() => store.saveIdentityPq(new Uint8Array(31)), /§13\.13/);
    });
  });
});
