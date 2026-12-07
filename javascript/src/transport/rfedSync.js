/**
 * §11.1 eventual consistency via RFed (Reticulum Federation).
 *
 * Global convergence of the CRDT is handled by RFed's many-to-many broadcast:
 * each node publishes its signed Operations (§5.3 Deltas) to a shared channel
 * (default `dacar.policy.v1`, deployment-overridable), and receives peers'
 * Deltas via RFed fanout. Because every Delta is individually Ed25519-signed,
 * RFed need not be trusted: received bytes flow through the *same* verify-on-
 * ingest seam (`DeltaReceiver.applyPayload()`, §11.2.4) as LXMF and optical
 * delivery — **never** through the unauthenticated `StateVector.merge()` path.
 * A forged or stale Delta is simply dropped before it can mutate state.
 *
 * `RfedDeltaSync` wraps a `@reticulum/rfed` `RFedClient` (RFed standard **v3**,
 * reticulum-js 0.11). The device holds **one link** to the node's `rfed.link`
 * destination (§3): `connect()` opens it and identifies, `hello()` gates the
 * session, then subscribe/publish/pull ride the held link (§4). A Delta
 * travels in Dacar's **compact inner format** (§11.1.1): the raw §5.3 payload
 * is placed straight after the RTID source-identity prelude and EC-encrypted
 * to the derived channel identity — no LXMF envelope, which would only
 * duplicate the Delta's own destination/source/signature/timestamp. On receipt
 * the channel is the feed discriminator (every post on it is a Dacar Delta),
 * and the recovered Delta bytes are fed to `DeltaReceiver`. The wire protocol
 * is identical for raw and LXMF posts — the node knows a channel as a 16-byte
 * hash and nothing more (RFed §4.2); only this client's local decode differs.
 *
 * The Delta's own Ed25519 signature (§5.3 field [7]) is the authenticity check
 * at verify-on-ingest; the prelude's `sender_identity_pub` only identifies the
 * transport sender.
 *
 * §11.2 targeted delivery and §11.3 air-gapped/optical transport still use full
 * LXMF framing (`./lxmfSync.js`, Paper Messages); only the RFed broadcast
 * channel uses the compact format.
 *
 * This module is part of the optional transport layer: importing the pure core
 * never pulls it in. It depends on `@reticulum/rfed` (which itself builds on
 * `@reticulum/core`). It mirrors
 * `python/dacar/transport/rfed_sync.py` (the canonical implementation).
 *
 * Typical use:
 *
 * ```js
 * const client = new RFedClient({ identity, rns });
 * const sync = new RfedDeltaSync({ receiver: new DeltaReceiver(state, resolver), client });
 * await sync.connect(nodeHash);     // link (§3.1) + hello (§3.2) + subscribeRaw (§4.1)
 * await sync.listen();              // receive live fanout Deltas via client.onMessage
 * await sync.publish(deltaPayload); // fire-and-forget §4.2 post (stamps at the announced cost)
 * await sync.pull();                // drain queued posts (§4.4)
 * await sync.close();               // end the session (§3.6 semantics on the link)
 * ```
 */
/* @ts-self-types="../../types/src/transport/rfedSync.d.ts" */

import { MsgPack } from "@reticulum/core";
import {
  deriveChannel,
  unwrapRawChannelMessage,
} from "@reticulum/rfed";
import { RFED_TOPIC } from "../naming.js";
import { BudgetExhausted } from "../delta.js";

/**
 * The minimal `RFedClient` surface this adapter relies on — the RFed v3 device
 * side (reticulum-js 0.11 `@reticulum/rfed`). The real client satisfies it;
 * tests inject a fake. One hello-gated link session per client (§3); calls
 * take the channel name only (the node hash is fixed by `connect`).
 *
 * @typedef {Object} RFedClientLike
 * @property {(nodeHash: Uint8Array) => Promise<void>} connect
 *   Opens the link to the node's `rfed.link` (§3.1): LINKREQUEST, proof,
 *   identify. Does not send the hello.
 * @property {(opts?: { active?: boolean, since?: number | null }) => Promise<unknown>} hello
 *   Sends the hello (§3.2); nothing else may be sent until it is answered.
 * @property {(channelName: string, wake?: boolean) => Promise<boolean>} subscribeRaw
 *   Subscribes and marks the channel raw so deliveries decode via
 *   `unwrapRawChannelMessage` (not the LXMF path).
 * @property {(channelName: string) => Promise<boolean>} [unsubscribe]
 * @property {(channelName: string, payload: Uint8Array, opts?: { stamp?: Uint8Array | null }) => Promise<boolean>} publishRaw
 *   Publishes a raw application payload as a §4.2 post (wrapped in the RTID
 *   prelude + EC-encrypted to the channel identity by the client). Throws on
 *   a node refusal; `true` on acceptance.
 * @property {(channelName: string) => Promise<{ posts: Uint8Array[], more: boolean }>} pull
 *   One page of this device's queued posts (§4.4); repeat while `more`.
 * @property {((decoded: RfedDecodedRaw) => void) | null} onMessage
 *   Settable callback; the client invokes it for each decoded delivery.
 *   Channels subscribed via `subscribeRaw` carry `kind: "raw"` with a
 *   `payload` field (the unwrapped application bytes). The client performs
 *   the EC-decrypt + RTID-prelude unwrap.
 * @property {() => number | null} [stampCost]
 *   The node's announced §4.2 post cost (from its `rfed.link` announce
 *   app_data), or `null` when none heard / the node asks none.
 * @property {() => Promise<void>} close
 *   Closes the link (§3.6 semantics: a registration with nothing in it ends
 *   at the node).
 */

/**
 * The shape of the decoded delivery callback argument from `RFedClient` for
 * a raw channel. Only `kind` and `payload` are consumed here.
 *
 * @typedef {Object} RfedDecodedRaw
 * @property {"raw"|"lxmf"} kind
 * @property {Uint8Array} [payload] Raw application payload (`kind === "raw"`).
 * @property {import("@reticulum/core").Identity} [senderIdentity]
 * @property {Uint8Array} [senderPub]
 * @property {Uint8Array} [channelHash]
 * @property {string} [channelName]
 */

/**
 * §11.1 RFed Delta broadcast + receive, routed through verify-on-ingest.
 */
export class RfedDeltaSync {
  /** Default RFed channel (deployment-overridable, spec §11.1). */
  static DEFAULT_TOPIC = RFED_TOPIC;

  /**
   * @param {Object} opts
   * @param {import("../delta.js").DeltaReceiver | null} [opts.receiver]
   *   The shared DeltaReceiver (state + key resolver). May be omitted on a
   *   publish-only node (then `listen`/`pull` throw if called).
   * @param {RFedClientLike} opts.client A `@reticulum/rfed` `RFedClient`.
   * @param {import("@reticulum/core").Reticulum} [opts.rns] The Reticulum
   *   instance owning the identity recall store. When given, each received
   *   Delta's transport sender is remembered into it
   *   (`rns.transport.rememberIdentity`) so future RNS recalls succeed without
   *   an announce. Best-effort: reception works without it.
   * @param {string} [opts.topic] RFed channel name (default `dacar.policy.v1`).
   */
  constructor({ receiver = null, client, rns = null, topic = RFED_TOPIC }) {
    if (!client) throw new TypeError("RfedDeltaSync requires an RFedClient");
    /** @type {import("../delta.js").DeltaReceiver | null} */
    this._receiver = receiver;
    /** @type {RFedClientLike} */
    this._client = client;
    /** @type {import("@reticulum/core").Reticulum | null} */
    this._rns = rns;
    /** @type {string} */
    this._topic = topic;
    /** @type {Uint8Array | null} The connected node's `rfed.link` hash. */
    this._nodeHash = null;
  }

  /** @returns {string} The configured RFed channel name. */
  get topic() {
    return this._topic;
  }

  /** @returns {boolean} Whether the adapter holds a connected node session. */
  get connected() {
    return this._nodeHash !== null;
  }

  /**
   * The node's announced §4.2 post cost (best-effort, from the `rfed.link`
   * announce app_data), or `null` when unknown / the node asks none.
   * @returns {number | null}
   */
  stampCost() {
    return this._client.stampCost?.() ?? null;
  }

  /**
   * Opens the v3 session to a node: link (§3.1), hello (§3.2), and a raw-mode
   * subscription of the Dacar channel (§4.1). Call at least once per session
   * and again after the link drops (the client resets on link close; a
   * dropped subscription ends with the registration, §10).
   *
   * Uses `subscribeRaw` so incoming deliveries decode via
   * `unwrapRawChannelMessage` (the Dacar compact inner format), not the LXMF
   * path. Throws on any refusal — a failed session must not be mistaken for
   * a synced one.
   * @param {Uint8Array} nodeHash The node's `rfed.link` destination hash.
   * @returns {Promise<unknown>} The hello answer (§3.2 six-list; unused here
   *   beyond success, surfaced for callers that want the node's state).
   */
  async connect(nodeHash) {
    if (!(nodeHash instanceof Uint8Array)) {
      throw new TypeError("nodeHash must be a Uint8Array");
    }
    await this._client.connect(nodeHash);
    const answer = await this._client.hello();
    await this._client.subscribeRaw(this._topic);
    this._nodeHash = new Uint8Array(nodeHash);
    return answer;
  }

  /**
   * Removes the Dacar subscription (the session itself stays).
   * @returns {Promise<boolean>}
   */
  async unsubscribe() {
    if (!this._client.unsubscribe) {
      throw new Error("RFedClient has no unsubscribe");
    }
    return this._client.unsubscribe(this._topic);
  }

  /**
   * Publishes a Delta to the channel (§4.2 post, fire-and-forget delivery).
   *
   * The client wraps the raw Delta in the RTID prelude + EC-encrypts it to
   * the channel identity (`publishRaw` → `wrapRawChannelMessage`) and sends
   * it as one §4.2 publish on the held link, stamped at the node's announced
   * cost when it asks one. Throws when no session is connected or the node
   * refuses the post (e.g. `stamp_invalid` — re-`connect` to pick up a newer
   * announced cost). Returns `true` on acceptance — acceptance ≠ fanout
   * reachability (store-and-forward semantics, §8).
   * @param {Uint8Array} deltaPayload
   * @returns {Promise<boolean>}
   */
  async publish(deltaPayload) {
    if (!(deltaPayload instanceof Uint8Array)) {
      throw new TypeError("deltaPayload must be a Uint8Array");
    }
    if (!this._nodeHash) {
      throw new Error("RfedDeltaSync.publish requires connect(nodeHash) first");
    }
    return this._client.publishRaw(this._topic, new Uint8Array(deltaPayload));
  }

  /**
   * Starts listening for live fanout Deltas and routes each through
   * verify-on-ingest (§11.1, §11.2).
   *
   * Because the channel was subscribed via `subscribeRaw`, the client decodes
   * each §3.4 link push with `unwrapRawChannelMessage` and the callback
   * receives `{ kind: "raw", payload }`. The `payload` is the carried §5.3
   * Delta, fed to `DeltaReceiver.applyPayload()`, which authenticates it by
   * signature and swallows any malformed/forged payload so a bad message can
   * never crash the transport or mutate state.
   * @returns {Promise<void>}
   */
  async listen() {
    if (!this._receiver) {
      throw new Error("RfedDeltaSync.listen requires a receiver");
    }
    const receiver = this._receiver;
    this._client.onMessage = async (decoded) => {
      if (decoded?.kind !== "raw") return true; // not a raw channel payload — nothing to keep

      await this._rememberSender(decoded);

      // RFed §3.4: only the push's `[true]` answer proves delivery — a refusal
      // keeps the post queued on the node for the next pull. Resolve `false`
      // whenever the post was not kept: a §7.4 budget exhaustion defers it, as
      // does any unexpected failure (recover both via `pull`). A payload that
      // `applyPayload` swallowed (malformed/forged) is dropped for good —
      // `[true]` stops the node re-delivering it.
      // NOTE: @reticulum/rfed 0.11 does not await the callback and ignores its
      // return value (it answers `[true]` once the post decodes), so the
      // refusal below only takes effect with a client that honors it.
      try {
        await receiver.applyPayload(decoded.payload);
        return true;
      } catch (error) {
        if (error instanceof BudgetExhausted) {
          console.warn(`dacar: ${error.message} — fanout delta deferred (recover via pull, §7.4)`);
        } else {
          console.warn(`dacar: fanout delta deferred after ${error} (recover via pull, §7.4)`);
        }
        return false;
      }
    };
  }

  /**
   * Remembers a fanout/pull sender into the RNS identity recall store so
   * future RNS recalls succeed without needing an announce (best-effort —
   * failure never affects correctness, and it is skipped entirely when no
   * `rns` instance was given).
   *
   * The delta's issuer hash (field [0]) is inspected to confirm the payload
   * is a Dacar Delta before caching the transport sender's key under the
   * sender's identity hash.
   * @param {RfedDecodedRaw} decoded A decoded fanout delivery.
   * @returns {Promise<void>}
   */
  async _rememberSender(decoded) {
    if (!this._rns?.transport?.rememberIdentity) return;
    if (!decoded?.senderIdentity) return;
    try {
      // Extract issuer_hash (field [0]) from the delta to map identity.
      const decodedDelta = MsgPack.decode(decoded.payload);
      if (Array.isArray(decodedDelta) && decodedDelta.length > 0) {
        const issuerHash = decodedDelta[0];
        if (issuerHash instanceof Uint8Array && issuerHash.length === 16) {
          await this._rns.transport.rememberIdentity(
            decoded.senderIdentity.identityHash,
            decoded.senderIdentity.identityHash,
            decoded.senderPub,
            null,
          );
        }
      }
    } catch {
      // Remembering is best-effort; failure doesn't affect correctness.
    }
  }

  /**
   * Drains the node's queued posts for the channel (offline catch-up, §4.4)
   * and routes each through verify-on-ingest (§11.1).
   *
   * Each queued post is the EC-encrypted `inner_blob` (the node serves it
   * verbatim, as stored — posts are opaque to the node); it is EC-decrypted
   * with the derived channel identity and the recovered Dacar Delta
   * (`unwrapRawChannelMessage`) is applied. Foreign/undecryptable posts are
   * dropped, not fatal. Repeats until the node reports no more pending pages.
   * Returns the count of Deltas newly applied to the CRDT.
   * @returns {Promise<number>}
   */
  async pull() {
    if (!this._receiver) {
      throw new Error("RfedDeltaSync.pull requires a receiver");
    }
    const { identity: channelIdentity } = await deriveChannel(this._topic);
    const receiver = this._receiver;
    let applied = 0;
    let more = true;
    while (more) {
      const page = await this._client.pull(this._topic);
      for (const post of page.posts) {
        try {
          const decoded = await unwrapRawChannelMessage({
            innerBlob: post,
            channelIdentity,
          });

          await this._rememberSender(decoded);

          if (await receiver.applyPayload(decoded.payload)) {
            applied++;
          }
        } catch (error) {
          if (error instanceof BudgetExhausted) {
            // §7.4 node-level budget exhausted: DEFER — stop the drain and
            // leave the remaining posts queued on the rfed node for the
            // next sync (never silently drop, §7.4).
            console.warn(`dacar: ${error.message} — deferring remaining queued Deltas to the next sync`);
            return applied;
          }
          // a foreign/undecryptable post is dropped, never fatal
        }
      }
      more = !!page.more;
    }
    return applied;
  }

  /**
   * Closes the session: drops the link (the client's §3.6 semantics — a
   * registration with nothing in it ends at the node). Idempotent.
   * @returns {Promise<void>}
   */
  async close() {
    this._nodeHash = null;
    if (this._client.close) await this._client.close();
  }
}
