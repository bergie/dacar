/**
 * §11.2 targeted Delta delivery + §11.3 Paper Messages over LXMF.
 *
 * LXMF gives Dacar forward-secret, store-and-forward, point-to-point delivery
 * of Deltas to (possibly offline) nodes, alongside the public RFed broadcast
 * (§11.1, served by `./rfedSync.js`). A Delta (the §5.3 MessagePack payload)
 * is embedded as the *content* of an LXMF message whose title is the fixed
 * discriminator `dacar/sync/delta`; on receipt, only messages with that title
 * are fed to the shared {@link import("../delta.js").DeltaReceiver
 * DeltaReceiver} (verify-on-ingest, §11.2.4).
 *
 * §11.3 reuses the very same LXMF messages in LXMF's Paper Message encoding
 * (the `lxm://` URI, high-density QR), giving a fully air-gapped, optical
 * channel: export produces the encrypted URI; import feeds it straight back
 * through the router.
 *
 * This module is part of the optional transport layer: importing the pure core
 * never pulls it in. It depends on `@reticulum/lxmf` (which itself builds on
 * `@reticulum/core`).
 *
 * Typical use (receiver, wired to a {@link import("@reticulum/lxmf").LXMRouter
 * LXMRouter}):
 *
 * ```js
 * router.addEventListener("message", async (event) => {
 *   await delivery.handleMessage(event.detail.message);
 * });
 * ```
 *
 * Typical use (sender, to a known recipient `lxmf.delivery` hash):
 *
 * ```js
 * await delivery.deliver(deltaPayload, recipientDeliveryHash);
 * ```
 *
 * @example Receiver with a DeltaReceiver wired in
 * // event.detail.message is the LXMF message the router just decrypted.
 * await delivery.handleMessage(event.detail.message);
 */
/* @ts-self-types="../../types/src/transport/lxmfSync.d.ts" */

import { LXMessage as LXMFMessage, LXMFConstants } from "@reticulum/lxmf";
import { MsgPack } from "@reticulum/core";
import { LXMF_BATCH_TITLE, LXMF_DELIVERY_TITLE } from "../naming.js";
import { BudgetExhausted } from "../delta.js";

/**
 * Best-effort title of an LXMF message as text.
 *
 * Tolerates the title being a `Uint8Array` (some code paths leave it binary),
 * decoding it leniently. Used to filter on the fixed `dacar/sync/delta`
 * discriminator without ever touching the payload.
 * @param {{ title?: string | Uint8Array } | null} message
 * @returns {string}
 */
export function messageTitle(message) {
  const t = message ? message.title : undefined;
  if (typeof t === "string") return t;
  if (t instanceof Uint8Array) return new TextDecoder().decode(t);
  return "";
}

/**
 * Best-effort content of an LXMF message as raw bytes (the §5.3 Delta payload).
 *
 * `@reticulum/lxmf`'s `Message.deserialize()` UTF-8-decodes the content element
 * into `message.content`, which corrupts arbitrary binary Deltas. The raw bytes
 * are preserved on `_decodedPayload[2]` (the same field the library uses
 * internally for §5.6 signature re-verification), so this helper recovers the
 * exact bytes a Python peer sent with `content=<delta bytes>`. For an
 * in-process-constructed message whose `content` is already a `Uint8Array`, it
 * returns that directly.
 * @param {{ content?: string | Uint8Array, _decodedPayload?: any[] } | null} message
 * @returns {Uint8Array}
 */
export function messageContent(message) {
  // Deserialized message: the raw content bytes survive on the decoded payload.
  const raw = message ? message._decodedPayload : undefined;
  if (Array.isArray(raw) && raw[2] instanceof Uint8Array) {
    return new Uint8Array(raw[2]);
  }
  const c = message ? message.content : undefined;
  if (c instanceof Uint8Array) return new Uint8Array(c);
  if (typeof c === "string") return new TextEncoder().encode(c);
  return new Uint8Array(0);
}

// -- §11.2 batch envelope (work doc #14) ----------------------------------

/**
 * Encode signed Delta payloads as one batch envelope (§11.2, work doc #14).
 *
 * The wire format is the msgpack array `[payload, …]` (each element the exact
 * signed §5.3 bytes, `bin` on the wire) under the fixed title
 * {@link LXMF_BATCH_TITLE} — byte-identical with the Python reference's
 * `encode_batch`. Pure packing: every element keeps its own signature and is
 * verified individually at ingest.
 * @param {Uint8Array[]} payloads
 * @returns {Uint8Array}
 */
export function encodeBatch(payloads) {
  return MsgPack.encode(payloads.map((p) => new Uint8Array(p)));
}

/**
 * Decode a batch envelope into its Delta payloads.
 *
 * Strict: the content must be a msgpack array of binary payloads. Throws
 * `Error` for anything else (not msgpack, not an array, non-binary elements)
 * so {@link LxmfDeltaDelivery.handleMessage} can drop a malformed batch whole
 * without ever crashing the transport.
 * @param {Uint8Array | string} content
 * @returns {Uint8Array[]}
 */
export function decodeBatch(content) {
  const bytes = content instanceof Uint8Array ? content : new Uint8Array(content);
  let decoded;
  try {
    decoded = MsgPack.decode(bytes);
  } catch (e) {
    throw new Error(`batch content is not msgpack: ${e}`);
  }
  if (!Array.isArray(decoded) || decoded.length === 0) {
    throw new Error("batch content must be a non-empty msgpack array");
  }
  if (!decoded.every((p) => p instanceof Uint8Array)) {
    throw new Error("batch elements must be binary payloads");
  }
  return decoded;
}

/**
 * Greedily split payloads into chunks whose *encoded* batch fits `maxBytes`.
 *
 * Each chunk satisfies `encodeBatch(chunk).length <= maxBytes`; payloads stay
 * in order and are never split. A single payload whose encoded batch exceeds
 * `maxBytes` becomes an (oversized) singleton chunk — the caller checks the
 * transport limit (e.g. paper packing throws on `PAPER_MDU` overflow).
 * @param {Uint8Array[]} payloads
 * @param {number} maxBytes
 * @returns {Uint8Array[][]}
 */
export function packChunks(payloads, maxBytes) {
  /** @type {Uint8Array[][]} */
  const chunks = [];
  /** @type {Uint8Array[]} */
  let current = [];
  for (const payload of payloads) {
    const candidate = [...current, new Uint8Array(payload)];
    if (current.length && encodeBatch(candidate).length > maxBytes) {
      chunks.push(current);
      current = [new Uint8Array(payload)];
    } else {
      current = candidate;
    }
  }
  if (current.length) chunks.push(current);
  return chunks;
}

/**
 * Conservative content budget for paper chunks: `PAPER_MDU` minus the fixed
 * paper overhead measured against the reference LXMF (16 B destination prefix
 * + ~92 B identity encryption + ~127 B LXM msgpack framing ≈ 235 B; ratchets
 * shift it slightly, which `packPaperUris` absorbs by halving).
 * Cross-implementation chunk *boundaries* are irrelevant — only the batch
 * codec must interop — so a conservative budget is safe.
 */
export const PAPER_CONTENT_BUDGET = LXMFConstants.PAPER_MDU - 240;

/**
 * §11.2 targeted Delta delivery over LXMF; §11.3 Paper Message channel.
 *
 * The send paths (`deliver`, `makePaperUri`) are thin wrappers over a bound
 * `LXMRouter` / outbound `Destination`; the receive path (`handleMessage`) is
 * the title filter + verify-on-ingest seam and is fully testable without a
 * live network (the LXMF codec is pure).
 */
export class LxmfDeltaDelivery {
  /** Fixed title discriminator (spec §11.2). Aliases `LXMF_DELIVERY_TITLE`. */
  static TITLE = LXMF_DELIVERY_TITLE;

  /**
   * @param {Object} [opts]
   * @param {import("../delta.js").DeltaReceiver | null} [opts.receiver]
   *   The shared DeltaReceiver (state + key resolver). May be omitted on a
   *   send-only node (then `handleMessage` throws if called).
   * @param {import("@reticulum/lxmf").LXMRouter | null} [opts.router]
   *   Optional bound `LXMRouter` for `deliver` / `ingestPaperUri`.
   */
  constructor({ receiver = null, router = null } = {}) {
    /** @type {import("../delta.js").DeltaReceiver | null} */
    this._receiver = receiver;
    /** @type {import("@reticulum/lxmf").LXMRouter | null} */
    this._router = router;
  }

  // -- §11.2 send --------------------------------------------------------

  /**
   * Builds an LXMF message wrapping one §5.3 Delta payload (§11.2.2).
   *
   * The content is the raw Delta bytes (encoded `bin` on the wire, matching the
   * Python reference's `content=<delta bytes>`), under the fixed
   * `dacar/sync/delta` title. The returned message is *not yet sent*; pass it
   * to `router.send()` (or call {@link deliver}) to queue it for the network.
   * @param {Uint8Array} deltaPayload
   * @param {Uint8Array} destinationHash The recipient `lxmf.delivery` hash.
   * @param {Uint8Array} sourceHash The sender's `lxmf.delivery` hash.
   * @returns {import("@reticulum/lxmf").LXMessage}
   */
  makeMessage(deltaPayload, destinationHash, sourceHash) {
    if (!(deltaPayload instanceof Uint8Array)) {
      throw new TypeError("deltaPayload must be a Uint8Array");
    }
    return new LXMFMessage({
      destinationHash,
      sourceHash,
      // bin on the wire — round-trips byte-identical with the Python reference.
      content: new Uint8Array(deltaPayload),
      title: LxmfDeltaDelivery.TITLE,
    });
  }

  /**
   * Builds and queues a Delta for LXMF delivery via the bound router (§11.2).
   *
   * Uses the router's identity as the LXMF sender (and source hash). Delivery
   * method is chosen by the router (DIRECT link, falling back to opportunistic,
   * with identity solicitation when the recipient is not yet recallable).
   * @param {Uint8Array} deltaPayload
   * @param {Uint8Array} destinationHash The recipient `lxmf.delivery` hash.
   * @param {Object} [opts]
   * @param {Uint8Array | null} [opts.linkId] Reuse an existing DIRECT link id.
   * @returns {Promise<import("@reticulum/lxmf").LXMessage>}
   */
  async deliver(deltaPayload, destinationHash, { linkId = null } = {}) {
    if (!this._router) {
      throw new Error("LxmfDeltaDelivery.deliver requires a router");
    }
    const sourceHash = this._router.identity.identityHash;
    const message = this.makeMessage(deltaPayload, destinationHash, sourceHash);
    await this._router.send(message, this._router.identity, { linkId });
    return message;
  }

  /**
   * Builds an LXMF message wrapping multiple Deltas (batch envelope, §11.2,
   * work doc #14).
   *
   * Content is {@link encodeBatch} of `payloads` under the fixed title
   * `dacar/sync/batch`. Callers pre-chunk with {@link packChunks} so the
   * encoded content fits the transport limit. The message is *not yet sent*;
   * submit it to a propagation node or send it like any other.
   * @param {Uint8Array[]} payloads
   * @param {Uint8Array} destinationHash The recipient `lxmf.delivery` hash.
   * @param {Uint8Array} sourceHash The sender's `lxmf.delivery` hash.
   * @returns {import("@reticulum/lxmf").LXMessage}
   */
  makeBatchMessage(payloads, destinationHash, sourceHash) {
    return new LXMFMessage({
      destinationHash,
      sourceHash,
      content: encodeBatch(payloads),
      title: LXMF_BATCH_TITLE,
    });
  }

  // -- §11.2 receive -----------------------------------------------------

  /**
   * LXMF `message` event handler: filter by title, then apply the Delta
   * (§11.2.4).
   *
   * Returns `true` iff a Dacar Delta was applied to the CRDT, `false`
   * otherwise (wrong title, or a malformed/forged payload — which
   * `DeltaReceiver.applyPayload()` swallows so a bad message can never crash
   * the transport). Non-Dacar messages are passed through untouched.
   * @param {{ title?: string | Uint8Array, content?: string | Uint8Array, _decodedPayload?: any[] } | null} message
   * @returns {Promise<boolean>}
   */
  async handleMessage(message) {
    const title = messageTitle(message);
    if (title !== LxmfDeltaDelivery.TITLE && title !== LXMF_BATCH_TITLE) {
      return false;
    }
    if (!this._receiver) {
      throw new Error("LxmfDeltaDelivery.handleMessage requires a receiver");
    }
    if (title === LXMF_BATCH_TITLE) {
      let payloads;
      try {
        payloads = decodeBatch(messageContent(message));
      } catch {
        return false; // malformed batch: dropped whole, never crashes
      }
      // Apply EVERY element (no short-circuit: a batch is not satisfied by
      // its first good delta) and report whether any applied.
      const results = [];
      for (const p of payloads) {
        try {
          results.push(await this._receiver.applyPayload(p));
        } catch (error) {
          if (error instanceof BudgetExhausted) {
            // §7.4 node-level budget: defer, never drop — the issuer's
            // §13.9 sent-box replay or a later re-publish recovers it.
            console.warn(`dacar: ${error.message} — delta deferred, not dropped (§7.4)`);
            return false;
          }
          throw error;
        }
      }
      return results.some((ok) => ok);
    }
    try {
      return await this._receiver.applyPayload(messageContent(message));
    } catch (error) {
      if (error instanceof BudgetExhausted) {
        console.warn(`dacar: ${error.message} — delta deferred, not dropped (§7.4)`);
        return false;
      }
      throw error;
    }
  }

  // -- §11.3 Paper Messages (air-gapped / optical) ----------------------

  /**
   * Builds a §11.3 Paper Message (`lxm://` URI, QR-encodable) wrapping one
   * Delta.
   *
   * Same wrapping as {@link makeMessage} but encrypted to the recipient via
   * the outbound `lxmf.delivery` destination (which holds the recipient public
   * key), so the returned URI carries no plaintext Delta. `sourceIdentity`
   * signs the message; `outboundDestination` is the recipient's OUT
   * `lxmf.delivery` destination.
   * @param {Uint8Array} deltaPayload
   * @param {Uint8Array} destinationHash The recipient `lxmf.delivery` hash.
   * @param {Object} opts
   * @param {import("@reticulum/core").Identity} opts.sourceIdentity
   * @param {import("@reticulum/core").Destination} opts.outboundDestination
   * @returns {Promise<string>} The `lxm://` paper URI.
   */
  async makePaperUri(deltaPayload, destinationHash, { sourceIdentity, outboundDestination }) {
    const message = this.makeMessage(deltaPayload, destinationHash, sourceIdentity.identityHash);
    return message.toPaperUri(sourceIdentity, outboundDestination);
  }

  /**
   * Builds a §11.3 Paper Message URI wrapping a *chunk* of Deltas (work doc
   * #14): the batch envelope encrypted to the recipient, as one `lxm://` URI
   * (one QR). Pre-chunk with {@link packChunks} under
   * {@link PAPER_CONTENT_BUDGET}. Throws when the packed paper payload
   * exceeds `PAPER_MDU`.
   * @param {Uint8Array[]} payloads
   * @param {Uint8Array} destinationHash The recipient `lxmf.delivery` hash.
   * @param {Object} opts
   * @param {import("@reticulum/core").Identity} opts.sourceIdentity
   * @param {import("@reticulum/core").Destination} opts.outboundDestination
   * @returns {Promise<string>} The `lxm://` paper URI.
   */
  async makeBatchPaperUri(payloads, destinationHash, { sourceIdentity, outboundDestination }) {
    const message = this.makeBatchMessage(payloads, destinationHash, sourceIdentity.identityHash);
    return message.toPaperUri(sourceIdentity, outboundDestination);
  }

  /**
   * Feeds a scanned Paper Message URI back through the bound router (§11.3).
   *
   * The router decrypts it (it must own the delivery Identity) and dispatches
   * the recovered LXMF message as a `message` event, which
   * {@link handleMessage} then filters and applies. Returns the router's
   * ingest result (the reconstructed message, or `null` if it was not for this
   * node / already ingested).
   * @param {string} uri
   * @returns {Promise<import("@reticulum/lxmf").LXMessage | null>}
   */
  async ingestPaperUri(uri) {
    if (!this._router) {
      throw new Error("LxmfDeltaDelivery.ingestPaperUri requires a router");
    }
    return this._router.ingestUri(uri);
  }
}

/**
 * Split payloads into as few paper URIs as the paper MDU allows (§11.3, work
 * doc #14): greedy {@link packChunks} packing under
 * {@link PAPER_CONTENT_BUDGET}, then an adaptive pass — any chunk whose
 * packed paper payload exceeds `PAPER_MDU` (ratchets change the encryption
 * overhead) is halved and retried until every chunk fits. A lone payload
 * that still exceeds the MDU propagates the `TypeError`. Returns the list of
 * `lxm://` URIs (one per QR), unordered and independently verifiable.
 *
 * @param {Uint8Array[]} payloads
 * @param {Uint8Array} destinationHash The recipient `lxmf.delivery` hash.
 * @param {Object} opts
 * @param {import("@reticulum/core").Identity} opts.sourceIdentity
 * @param {import("@reticulum/core").Destination} opts.outboundDestination
 * @returns {Promise<string[]>}
 */
export async function packPaperUris(payloads, destinationHash, { sourceIdentity, outboundDestination }) {
  const delivery = new LxmfDeltaDelivery();

  /** @param {Uint8Array[]} chunk @returns {Promise<string[]>} */
  async function build(chunk) {
    try {
      return [
        await delivery.makeBatchPaperUri(chunk, destinationHash, { sourceIdentity, outboundDestination }),
      ];
    } catch (e) {
      if (!(e instanceof TypeError)) throw e;
      if (chunk.length === 1) throw e;
      const mid = Math.floor(chunk.length / 2);
      return [
        ...(await build(chunk.slice(0, mid))),
        ...(await build(chunk.slice(mid))),
      ];
    }
  }

  /** @type {string[]} */
  const uris = [];
  for (const chunk of packChunks(payloads, PAPER_CONTENT_BUDGET)) {
    uris.push(...(await build(chunk)));
  }
  return uris;
}
