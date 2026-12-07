import { describe, it, before } from "node:test";
import assert from "node:assert/strict";
import { Identity } from "@reticulum/core";
import {
  deriveChannel,
  wrapRawChannelMessage,
} from "@reticulum/rfed";
import { Action, Operation } from "../src/operation.js";
import { Tuple } from "../src/tuple.js";
import { HASH_SIZE, NamespaceHasher } from "../src/namespace.js";
import { packHlc, physicalNowMs } from "../src/hlc.js";
import { RFED_TOPIC } from "../src/naming.js";
import { StateVector } from "../src/crdt.js";
import { Keyring } from "../src/verifier.js";
import { BudgetExhausted, DeltaReceiver } from "../src/delta.js";
import { RfedDeltaSync } from "../src/transport/rfedSync.js";

const HASHER = new NamespaceHasher(Uint8Array.from({ length: 32 }, (_, i) => i));
const GRANTEE = Uint8Array.from({ length: HASH_SIZE }, (_, i) => i + HASH_SIZE);
// Dated "now" so the §9 stale-horizon intake check (wall-clock default used by
// listen/pull, which call applyPayload without a nowMs override) accepts them.
const NOW = physicalNowMs();
const NODE = new Uint8Array(16).fill(7); // the node's rfed.link destination hash

/** @param {Uint8Array} issuer @param {Identity[]} signers @returns {Promise<Operation>} */
async function makeOp(issuer, signers = []) {
  const tuple = await Tuple.fromPlaintext({
    objectId: "sensor:wind", relation: "calibrate", grantee: GRANTEE, issuer, hasher: HASHER,
  });
  const base = new Operation({ tuple, action: Action.GRANT, hlc: packHlc(NOW, 0) });
  return signers.length ? base.sign(...signers) : base;
}

/**
 * A minimal RFedClient double for the RFed v3 device surface (reticulum-js
 * 0.11 `@reticulum/rfed`): one hello-gated link session, channel-name-only
 * calls, deliveries via the `onMessage` callback property.
 *
 * `connect` records the node hash; `hello` must precede `subscribeRaw` /
 * `publishRaw` / `pull` (the adapter's session discipline under test);
 * `publishRaw` records each payload; the `onMessage` property stashes the
 * callback so a test can invoke it with a decoded raw delivery object
 * (`{ kind: "raw", payload }`); `pull` drains enqueued posts (which a test
 * builds with `wrapRawChannelMessage` so the EC-decrypt unwrap is exercised).
 */
class FakeRFedClient {
  constructor() {
    /** @type {Array<{ channelName: string, payload: Uint8Array }>} */
    this.published = [];
    /** @type {((decoded: any) => void) | null} */ this.onMessage = null;
    /** @type {Uint8Array[]} */ this.deferred = [];
    this.connectedNode = null;
    this.helloDone = false;
    this.subscribed = null;
    this.closed = 0;
  }
  async connect(nodeHash) {
    this.connectedNode = new Uint8Array(nodeHash);
  }
  async hello() {
    this.helloDone = true;
    return { channels: [], distros: [], relays: [], waiting: [], lxmfHeld: 0, vipCost: null };
  }
  async subscribeRaw(channelName) {
    if (!this.helloDone) throw new Error("hello() first");
    this.subscribed = { nodeHash: this.connectedNode, channelName };
    return true;
  }
  async unsubscribe(channelName) {
    return true;
  }
  /** @param {string} channelName @param {Uint8Array} payload */
  async publishRaw(channelName, payload) {
    if (!this.helloDone) throw new Error("hello() first");
    this.published.push({ channelName, payload });
    return true;
  }
  /** @param {string} channelName @returns {{ posts: Uint8Array[], more: boolean }} */
  async pull(channelName) {
    if (!this.helloDone) throw new Error("hello() first");
    const posts = this.deferred.splice(0);
    return { posts, more: false };
  }
  async close() {
    this.closed++;
    this.helloDone = false;
  }
}

describe("RfedDeltaSync (§11.1, compact inner format, RFed v3 session)", () => {
  /** @type {Identity} */ let sender;
  /** @type {Uint8Array} */ let issuer;
  /** @type {Uint8Array} */ let publicKey;

  before(async () => {
    sender = await Identity.generate();
    issuer = sender.identityHash;
    publicKey = await sender.getPublicKey();
  });

  /** A DeltaReceiver keyed for the test sender. */
  function receiver() {
    const state = new StateVector();
    const keyring = new Keyring().registerSingle(issuer, publicKey);
    return { state, rx: new DeltaReceiver(state, keyring) };
  }

  it("connect opens the v3 session: link + hello + raw subscribe", async () => {
    const client = new FakeRFedClient();
    const sync = new RfedDeltaSync({ client, topic: "dacar.policy.v1" });
    await sync.connect(NODE);
    assert.deepEqual(client.connectedNode, NODE);
    assert.equal(client.helloDone, true);
    assert.equal(client.subscribed.channelName, "dacar.policy.v1");
    assert.equal(sync.connected, true);
  });

  it("publish sends the Delta as the raw payload (no LXMF envelope)", async () => {
    const client = new FakeRFedClient();
    const sync = new RfedDeltaSync({ client });
    const delta = (await makeOp(issuer, [sender])).toPayload();

    await sync.connect(NODE);
    const accepted = await sync.publish(delta);
    assert.equal(accepted, true); // no throw ⇒ accepted
    assert.equal(client.published.length, 1);
    assert.equal(client.published[0].channelName, RFED_TOPIC);
    // The raw Delta bytes are published verbatim — the client wraps them in
    // the RTID prelude + EC-encrypts; no LXMF serialisation.
    assert.deepEqual(client.published[0].payload, new Uint8Array(delta));
  });

  it("publish throws before connect (no session, no silent send)", async () => {
    const sync = new RfedDeltaSync({ client: new FakeRFedClient() });
    await assert.rejects(() => sync.publish(new Uint8Array([1])), /connect/);
  });

  it("listen routes a received raw Delta through verify-on-ingest", async () => {
    const { state, rx } = receiver();
    const client = new FakeRFedClient();
    const sync = new RfedDeltaSync({ receiver: rx, client });
    await sync.listen();

    const delta = (await makeOp(issuer, [sender])).toPayload();
    // The real client would EC-decrypt + unwrap the RTID prelude and deliver
    // `{ kind: "raw", payload }`; the fake hands the payload straight through.
    /** @type {any} */ (client.onMessage)({ kind: "raw", payload: new Uint8Array(delta) });
    for (let i = 0; i < 50 && state.size === 0; i++) {
      await new Promise((r) => setTimeout(r, 5));
    }

    assert.equal(state.size, 1);
  });

  it("listen swallows a malformed/forged Delta (never crashes, never mutates)", async () => {
    const { state, rx } = receiver();
    const client = new FakeRFedClient();
    const sync = new RfedDeltaSync({ receiver: rx, client });
    await sync.listen();

    /** @type {any} */ (client.onMessage)({
      kind: "raw",
      payload: new TextEncoder().encode("not a dacar delta"),
    });
    for (let i = 0; i < 20 && state.size !== 0; i++) {
      await new Promise((r) => setTimeout(r, 5));
    }

    assert.equal(state.size, 0);
  });

  it("listen ignores non-raw deliveries (defensive — not a raw channel)", async () => {
    const { state, rx } = receiver();
    const client = new FakeRFedClient();
    const sync = new RfedDeltaSync({ receiver: rx, client });
    await sync.listen();

    // A stray lxmf-kind delivery (shouldn't happen on a raw channel, but the
    // guard must not crash or apply it). Resolves true: the node need not
    // keep what this device cannot interpret.
    assert.equal(
      await /** @type {any} */ (client.onMessage)({ kind: "lxmf" }),
      true,
    );
    for (let i = 0; i < 10 && state.size !== 0; i++) {
      await new Promise((r) => setTimeout(r, 5));
    }
    assert.equal(state.size, 0);
  });

  it("listen refuses the push on budget exhaustion (defer, never drop)", async () => {
    // RFed §3.4: a handler that resolves `false` is the client's signal to
    // answer the push `[false, "failed"]`, so the node keeps the post queued
    // for the next pull.
    const client = new FakeRFedClient();
    const sync = new RfedDeltaSync({
      receiver: /** @type {any} */ ({
        applyPayload: () => Promise.reject(new BudgetExhausted("verification budget exhausted")),
      }),
      client,
    });
    await sync.listen();

    const delta = (await makeOp(issuer, [sender])).toPayload();
    assert.equal(
      await /** @type {any} */ (client.onMessage)({ kind: "raw", payload: new Uint8Array(delta) }),
      false,
    );
  });

  it("listen refuses the push on an unexpected failure (defer, never lose)", async () => {
    const client = new FakeRFedClient();
    const sync = new RfedDeltaSync({
      receiver: /** @type {any} */ ({
        applyPayload: () => Promise.reject(new Error("boom")),
      }),
      client,
    });
    await sync.listen();

    const delta = (await makeOp(issuer, [sender])).toPayload();
    assert.equal(
      await /** @type {any} */ (client.onMessage)({ kind: "raw", payload: new Uint8Array(delta) }),
      false,
    );
  });

  it("listen accepts the push on success and on a forged (swallowed) Delta", async () => {
    // RFed §3.4: a kept post — and a forged payload dropped in place — both
    // answer `[true]`, so the node never re-delivers them.
    const { state, rx } = receiver();
    const client = new FakeRFedClient();
    const sync = new RfedDeltaSync({ receiver: rx, client });
    await sync.listen();

    const delta = (await makeOp(issuer, [sender])).toPayload();
    assert.equal(
      await /** @type {any} */ (client.onMessage)({ kind: "raw", payload: new Uint8Array(delta) }),
      true,
    );
    for (let i = 0; i < 50 && state.size === 0; i++) {
      await new Promise((r) => setTimeout(r, 5));
    }
    assert.equal(state.size, 1);

    const forged = new Uint8Array(delta);
    forged[forged.length - 1] ^= 0xff; // flip a bit in the signature
    assert.equal(
      await /** @type {any} */ (client.onMessage)({ kind: "raw", payload: forged }),
      true,
    );
  });

  it("pull unwraps queued raw posts and applies their Deltas (verify-on-ingest)", async () => {
    const { state, rx } = receiver();
    const client = new FakeRFedClient();
    const sync = new RfedDeltaSync({ receiver: rx, client });

    // Produce a REAL rfed raw inner_blob so the EC-decrypt unwrap is exercised:
    // derive the channel, wrap a Delta with the raw codec, enqueue the post.
    const { identity: channelIdentity } = await deriveChannel(RFED_TOPIC);
    const delta = (await makeOp(issuer, [sender])).toPayload();
    const { innerBlob } = await wrapRawChannelMessage({
      channelIdentity,
      senderIdentity: sender,
      payload: delta,
    });
    client.deferred.push(innerBlob);

    await sync.connect(NODE);
    const applied = await sync.pull();
    assert.equal(applied, 1);
    assert.equal(state.size, 1);
  });

  it("pull drops a foreign/undecryptable post (never fatal)", async () => {
    const { state, rx } = receiver();
    const client = new FakeRFedClient();
    const sync = new RfedDeltaSync({ receiver: rx, client });

    // A post encrypted to a *different* channel identity: unwrapRawChannelMessage
    // fails to decrypt, and the adapter drops it rather than throwing.
    const { identity: otherIdentity } = await deriveChannel("other.channel");
    const { innerBlob } = await wrapRawChannelMessage({
      channelIdentity: otherIdentity,
      senderIdentity: sender,
      payload: new Uint8Array([1, 2, 3]),
    });
    client.deferred.push(innerBlob);

    await sync.connect(NODE);
    const applied = await sync.pull();
    assert.equal(applied, 0);
    assert.equal(state.size, 0);
  });

  it("close ends the session (publish throws again afterwards)", async () => {
    const client = new FakeRFedClient();
    const sync = new RfedDeltaSync({ client });
    await sync.connect(NODE);
    assert.equal(sync.connected, true);
    await sync.close();
    assert.equal(sync.connected, false);
    assert.equal(client.closed, 1);
    await assert.rejects(() => sync.publish(new Uint8Array([1])), /connect/);
  });

  it("listen/pull throw without a receiver", async () => {
    const sync = new RfedDeltaSync({ client: new FakeRFedClient() });
    await assert.rejects(() => sync.listen());
    await sync.connect(NODE);
    await assert.rejects(() => sync.pull());
  });
});
