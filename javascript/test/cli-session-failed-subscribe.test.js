/**
 * Smoketests for `runPublish`/`runSync` surfacing a failed v3 session.
 *
 * A refused connect/hello/subscribe (the v3 client throws on every refusal —
 * a `{ ok: false }` reply, a refused hello, an unsubscribe-during-session)
 * must raise, not be swallowed — the topic must have a subscription on the
 * node for peer sync to work, and a silent failure left `dacar sync`
 * completing without applying anything from the node.
 *
 * Mirrors Python's `tests/test_cli_online.py` `*_raises_on_failed_subscribe`.
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { Identity } from "@reticulum/core";
import { runPublish, runSync } from "../src/cli/session.js";
import { DeltaReceiver } from "../src/delta.js";
import { Keyring } from "../src/verifier.js";

const NODE = Uint8Array.from({ length: 16 }, () => 7);
const TOPIC = "dacar.policy.v1";

/** A fake RFedClient whose subscribe is refused (v3 reply `[false, reason]`). */
class FailingSubscribeClient {
  constructor() {
    this.published = [];
    this.subscribed = null;
    this.pulled = false;
  }
  async connect() {}
  async hello() {
    return { channels: [], distros: [], relays: [], waiting: [], lxmfHeld: 0, vipCost: null };
  }
  async subscribeRaw(channelName) {
    this.subscribed = channelName;
    throw new Error("subscribe refused: not_allowed");
  }
  async unsubscribe() {
    return true;
  }
  async publishRaw(channelName, payload) {
    this.published.push([channelName, payload]);
    return true;
  }
  async pull() {
    this.pulled = true;
    return { posts: [], more: false };
  }
  async close() {}
}

describe("runPublish/runSync — failed subscribe is loud (not silent)", () => {
  it("runPublish raises when the node rejects the subscribe", async () => {
    const client = new FailingSubscribeClient();
    await assert.rejects(
      () => runPublish({ deltaPayload: new Uint8Array([1, 2, 3]), nodeHash: NODE, topic: TOPIC, client }),
      /subscribe refused/i,
    );
    // Publish never happened — the failed subscribe short-circuits.
    assert.equal(client.published.length, 0);
  });

  it("runSync raises when the node rejects the subscribe", async () => {
    const client = new FailingSubscribeClient();
    const identity = await Identity.generate();
    const keyring = new Keyring().registerSingle(
      identity.identityHash,
      await identity.getPublicKey(),
    );
    const receiver = new DeltaReceiver(null, keyring);
    await assert.rejects(
      () => runSync({ nodeHash: NODE, topic: TOPIC, client, receiver }),
      /subscribe refused/i,
    );
    // Pull never happened — the failed subscribe short-circuits.
    assert.equal(client.pulled, false);
  });
});
