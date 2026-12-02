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
import { MemoryStorageAdapter, MsgPack } from "@reticulum/core";
import { Operation } from "../src/operation.js";
import { DacarStore } from "../src/cli/store.js";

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
});
