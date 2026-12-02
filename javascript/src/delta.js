/**
 * Transport-agnostic Delta receive boundary (spec §11.2.4).
 *
 * Every transport — RFed (§11.1), LXMF store-and-forward (§11.2), and optical
 * Paper Messages (§11.3) — funnels incoming bytes through one identical path:
 * decode the §5.3 Operation payload, authenticate it via verify-on-ingest
 * (§5.2 / §11.2.4), and merge it into the CRDT. `DeltaReceiver` is that shared
 * boundary. Malformed or unauthenticated Deltas are dropped silently rather
 * than propagated into state or crashing a transport callback.
 *
 * This keeps the (optional) transport adapters thin: an adapter only has to
 * hand received bytes to `DeltaReceiver.applyPayload()`, regardless of whether
 * they arrived over RFed, LXMF, or a scanned QR code.
 */
/* @ts-self-types="../types/src/delta.d.ts" */

import { MsgPack } from "@reticulum/core";
import { MAX_PAYLOAD_SIZE, Operation } from "./operation.js";

/** §7.4: a batch (§11.2) carries at most this many Deltas. */
export const MAX_BATCH_SIZE = 32;
/** §7.4: verification units spendable per received message (cost-weighted). */
export const PER_MESSAGE_BUDGET_UNITS = 64;

/**
 * §7.4: the node-level rolling verification budget is spent. Thrown instead
 * of dropping: the caller (transport adapter) MUST retain the unprocessed
 * payload(s) for a later pass — silent drops lose legitimate grants on
 * store-and-forward paths.
 */
export class BudgetExhausted extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message);
    this.name = "BudgetExhausted";
  }
}

/**
 * Cost-weighted verification budget (SPEC 1.8 §7.4).
 *
 * Weights: suite-`0x01` (Ed25519) verification costs **1 unit**; suites ≥
 * `0x02` register their own weights, derived from *measured* verification
 * times on the weakest supported hardware class (§7.4).
 *
 * Two budgets are enforced:
 *
 * - **Per message:** at most `perMessageUnits` (default 64) verification
 *   units within one received message / RFed inner_blob. Elements are
 *   processed in order until the budget is exhausted; the remainder is
 *   dropped individually — batches are never all-or-nothing (§11.2).
 * - **Node-level rolling window:** at most `windowUnits` (default 4096 —
 *   provisional, §7.4) units per `windowS` seconds across all messages. On
 *   exhaustion the receiver defers: `BudgetExhausted` is thrown so the
 *   transport retains the payload for a later pass instead of dropping.
 */
export class VerificationBudget {
  static ED25519_WEIGHT = 1; // suite-0x01 weight, fixed by §7.4

  /**
   * @param {Object} [opts]
   * @param {number} [opts.perMessageUnits]
   * @param {number} [opts.windowUnits]
   * @param {number} [opts.windowS]
   * @param {() => number} [opts.clock] monotonic seconds (injectable for tests)
   */
  constructor({ perMessageUnits = 64, windowUnits = 4096, windowS = 60, clock = () => performance.now() / 1000 } = {}) {
    this.perMessageUnits = perMessageUnits;
    this.windowUnits = windowUnits;
    this.windowS = windowS;
    this._clock = clock;
    /** @type {Array<[number, number]>} (timestamp, units) */
    this._spends = [];
  }

  /** Verification cost of one decoded Operation, in units. @param {import("./operation.js").Operation} operation @returns {number} */
  unitsFor(operation) {
    return operation.signatures.length * VerificationBudget.ED25519_WEIGHT;
  }

  /** Units still spendable in the current rolling window. @returns {number} */
  remaining() {
    this._prune();
    return this.windowUnits - this._spends.reduce((sum, [, units]) => sum + units, 0);
  }

  /**
   * Spend `units` from the rolling window. Throws `BudgetExhausted` if the
   * window cannot cover the cost — the caller must defer (retain) the payload
   * rather than drop it (§7.4).
   * @param {number} units
   * @returns {void}
   */
  reserve(units) {
    if (units <= 0) return;
    this._prune();
    const spent = this._spends.reduce((sum, [, u]) => sum + u, 0);
    if (spent + units > this.windowUnits) {
      throw new BudgetExhausted(
        `verification budget exhausted: needs ${units} units, ${this.windowUnits - spent} remain ` +
          `in the ${this.windowS.toFixed(0)}s window (defer; do not drop, §7.4)`,
      );
    }
    this._spends.push([this._clock(), units]);
  }

  _prune() {
    const now = this._clock();
    while (this._spends.length && now - this._spends[0][0] > this.windowS) this._spends.shift();
  }
}

export class DeltaReceiver {
  /**
   * Decode -> verify -> apply incoming Delta payloads (§11.2.4).
   * @param {import("./crdt.js").StateVector} state
   * @param {import("./verifier.js").KeyResolver | import("./verifier.js").Keyring} keyResolver
   * @param {Object} [options]
   * @param {VerificationBudget} [options.budget] §7.4 budgets; without one,
   *   verification is unlimited (the local CLI/import paths are not network
   *   receivers).
   */
  constructor(state, keyResolver, { budget = undefined } = {}) {
    this._state = state;
    this._resolver = keyResolver;
    /** @type {VerificationBudget | undefined} */
    this._budget = budget;
  }

  /**
   * Apply one wire-format Delta.
   *
   * Returns `true` iff the payload decoded, authenticated, and was applied to
   * the CRDT. Malformed payloads are swallowed (return `false`) — a transport
   * callback must never crash on arbitrary bytes. Signature and CRDT-level
   * rejection (unknown Issuer, bad sig, stale/future) is delegated to
   * `StateVector.ingest()`.
   * @param {Uint8Array} payload
   * @param {Object} [options]
   * @param {number} [options.nowMs]
   * @param {number | null} [options.maxFutureMs]
   * @returns {Promise<boolean>}
   */
  async applyPayload(payload, options = {}) {
    if (payload.length > MAX_PAYLOAD_SIZE) return false; // §7.4: dropped unread
    let operation;
    try {
      operation = Operation.fromPayload(payload);
    } catch {
      return false; // malformed -> drop silently
    }
    // §7.4 node-level rolling budget: defer (retain) rather than drop.
    if (this._budget) this._budget.reserve(this._budget.unitsFor(operation));
    return this._state.ingest(operation, this._resolver, options);
  }

  /**
   * Authenticate and apply a *batch* of Deltas (§11.1, §11.2.4).
   *
   * The secure alternative to `StateVector.merge()` for network sync.
   * `payload` is a MessagePack array of §5.3 Operation payloads
   * (`MsgPack.encode([opA.toPayload(), opB.toPayload(), ...])`); each element
   * is decoded and run through `applyPayload()`, i.e. it is independently
   * Ed25519/threshold-authenticated before it may touch state. A single
   * forged, stale (§9), or future-skewed (§12) element is dropped without
   * affecting the rest of the batch.
   *
   * Returns the number of Deltas authenticated *and* applied. A malformed
   * outer payload (not a MessagePack array, undecodable) yields `0` and is
   * swallowed, so a transport callback can never crash on arbitrary bytes —
   * exactly like `applyPayload()`.
   *
   * > **Warning:** This is the *only* safe entry point for full-state / bulk
   * > convergence received over the network. `StateVector.merge()` /
   * > `StateVector.fromPayload()` are trusted-local snapshot primitives that
   * > perform **no** signature verification and **must not** be fed network
   * > bytes.
   *
   * @param {Uint8Array} payload A MessagePack array of Operation payloads.
   * @param {Object} [options]
   * @param {number} [options.nowMs]
   * @param {number | null} [options.maxFutureMs]
   * @returns {Promise<number>}
   */
  async applyPayloads(payload, options = {}) {
    if (payload.length > MAX_PAYLOAD_SIZE) return 0; // §7.4: dropped unread
    let items;
    try {
      items = MsgPack.decode(payload);
    } catch {
      return 0; // malformed outer payload -> drop silently
    }
    if (!Array.isArray(items)) return 0;
    if (items.length > MAX_BATCH_SIZE) {
      return 0; // §7.4: batch-length violation dropped before any hashing
    }
    if (this._budget && this._budget.remaining() <= 0) {
      throw new BudgetExhausted(
        `verification budget exhausted: ${this._budget.windowUnits} units per ${this._budget.windowS.toFixed(0)}s spent (defer; do not drop, §7.4)`,
      );
    }
    const perMessageUnits = this._budget ? this._budget.perMessageUnits : PER_MESSAGE_BUDGET_UNITS;
    let applied = 0;
    let spent = 0; // units spent within this message
    for (const item of items) {
      if (!(item instanceof Uint8Array)) continue; // skip non-bin elements
      let operation;
      try {
        operation = Operation.fromPayload(item);
      } catch {
        continue; // malformed element -> dropped individually
      }
      const cost = this._budget ? this._budget.unitsFor(operation) : operation.signatures.length;
      if (spent + cost > perMessageUnits) {
        break; // §7.4: per-message budget exhausted; remainder dropped individually
      }
      // Cheap checks first (§7.4), then the node-level budget, then ingest.
      if (!this._state.intakeAllowed(operation, options)) continue;
      if (this._budget) this._budget.reserve(cost);
      if (await this._state.ingest(operation, this._resolver, options)) applied += 1;
      spent += cost;
    }
    return applied;
  }

  /**
   * Encode a list of §5.3 Operation payloads as a batch (§11.1). Inverse of
   * `applyPayloads()`: `MsgPack.encode([...])` of already-signed Operation
   * payload byte-strings, suitable for publishing as one bulk sync message.
   * @param {Uint8Array[]} operationPayloads
   * @returns {Uint8Array}
   */
  static packPayloads(operationPayloads) {
    return MsgPack.encode(operationPayloads.map((p) => new Uint8Array(p)));
  }
}
