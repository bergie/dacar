/**
 * Node configuration: trust anchors, salts, and thresholds (§4, §10).
 *
 * Every Dacar node is bootstrapped out-of-band with one or more Root Trust
 * Anchors (single identities or Threshold Groups), a Privacy Salt (plus up to
 * two Legacy Salts for rotation, §10), and optionally an Authoritative Identity
 * for Strict Consistency (§8).
 */
/* @ts-self-types="../types/src/config.d.ts" */

import { toHex } from "@reticulum/core";
import {
  DEFAULT_SALT,
  HASH_SIZE,
  MAX_LEGACY_SALTS,
  SALT_SIZE,
  NamespaceHasher,
  bytesEqual,
} from "./namespace.js";

/** Default deletion horizon H (days), see §9. */
export const DEFAULT_DELETION_HORIZON_DAYS = 180;
const MS_PER_DAY = 24 * 60 * 60 * 1000;

/** §4.1.1: PQ commitments are the full SHA-256 (32 bytes), not the truncated
 * 16-byte identity-hash convention. */
export const PQ_COMMITMENT_SIZE = 32;

/**
 * Guard ensuring the fail-open null-salt notice is logged at most once per
 * process, so test suites and tooling that build many Configs are not flooded
 * while still flagging the footgun at first startup.
 */
let __nullSaltWarned = false;

/** §4.1.1: unenforced-pin warnings fire at most once per anchor per process. */
const __unenforcedPinWarned = new Set();

/** Strict hex decode (§13.2 fail-closed: malformed values never skip silently).
 * @param {string} hex
 * @returns {Uint8Array}
 */
function _hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-f]+$/.test(hex)) {
    throw new Error(`invalid hex value: ${hex}`);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * @typedef {Object} ConfigInit
 * @property {Iterable<Uint8Array>} rootTrustAnchors One or more 16-byte hashes.
 * @property {Uint8Array} [primarySalt] 32-byte Primary Privacy Salt.
 * @property {Uint8Array[]} [legacySalts] Ordered Legacy Salts (≤ MAX_LEGACY_SALTS).
 * @property {import("./threshold.js").ThresholdGroup[]} [thresholdGroups]
 * @property {Uint8Array} [authoritativeIdentity] One identity for §8, or omit.
 * @property {number} [deletionHorizonDays] Deletion horizon H (§9).
 * @property {Map<string, Uint8Array>} [anchorPqCommitments] §4.1.1 out-of-band PQ commitments: anchor hex → 32-byte full SHA-256.
 * @property {Set<string>} [anchorSoftTransition] §4.1.1 per-anchor soft-transition flags (anchor hex).
 */

export class Config {
  /** @param {ConfigInit} init */
  constructor({
    rootTrustAnchors,
    primarySalt = DEFAULT_SALT,
    legacySalts = [],
    thresholdGroups = [],
    authoritativeIdentity,
    deletionHorizonDays = DEFAULT_DELETION_HORIZON_DAYS,
    anchorPqCommitments = new Map(),
    anchorSoftTransition = new Set(),
  }) {
    const anchors = new Set();
    for (const anchor of rootTrustAnchors) {
      if (!(anchor instanceof Uint8Array) || anchor.length !== HASH_SIZE) {
        throw new TypeError(`trust anchor must be ${HASH_SIZE} bytes`);
      }
      anchors.add(toHex(anchor));
    }
    if (anchors.size === 0) {
      throw new Error("at least one Root Trust Anchor is required (§4.1)");
    }
    /** @type {Set<string>} hex of each Root Trust Anchor. */
    this.rootTrustAnchors = anchors;

    if (!(primarySalt instanceof Uint8Array) || primarySalt.length !== SALT_SIZE) {
      throw new TypeError(`primarySalt must be ${SALT_SIZE} bytes`);
    }
    /** @type {Uint8Array} */
    this.primarySalt = primarySalt;

    if (legacySalts.length > MAX_LEGACY_SALTS) {
      throw new Error(
        `at most ${MAX_LEGACY_SALTS} Legacy Salts are allowed (§10.2), got ${legacySalts.length}`,
      );
    }
    /** @type {Uint8Array[]} */
    this.legacySalts = legacySalts.map((s) => {
      if (!(s instanceof Uint8Array) || s.length !== SALT_SIZE) {
        throw new TypeError(`each legacy salt must be ${SALT_SIZE} bytes`);
      }
      return s;
    });

    /** @type {import("./threshold.js").ThresholdGroup[]} */
    this.thresholdGroups = [...thresholdGroups];

    if (authoritativeIdentity !== undefined) {
      if (!(authoritativeIdentity instanceof Uint8Array) || authoritativeIdentity.length !== HASH_SIZE) {
        throw new TypeError(`authoritativeIdentity must be ${HASH_SIZE} bytes`);
      }
      this.authoritativeIdentity = authoritativeIdentity;
    } else {
      this.authoritativeIdentity = undefined;
    }

    if (!(Number.isInteger(deletionHorizonDays) && deletionHorizonDays >= 1)) {
      throw new Error("deletionHorizonDays must be >= 1");
    }
    /** @type {number} */
    this.deletionHorizonDays = deletionHorizonDays;

    // §4.1.1: out-of-band PQ commitments — full 32-byte SHA-256, single-
    // identity anchors only (group rejection is async — see
    // validateAnchorPqCommitments(), called by store loaders).
    if (!(anchorPqCommitments instanceof Map)) {
      throw new TypeError("anchorPqCommitments must be a Map of anchor hex → 32-byte commitment");
    }
    for (const [anchorHex, commitment] of anchorPqCommitments) {
      if (typeof anchorHex !== "string" || !/^[0-9a-f]{32}$/.test(anchorHex)) {
        throw new Error(`anchor_pq_commitments keys must be 16-byte hex (§4.1.1), got ${anchorHex}`);
      }
      if (!(commitment instanceof Uint8Array) || commitment.length !== PQ_COMMITMENT_SIZE) {
        throw new Error(`PQ commitment for anchor ${anchorHex} must be ${PQ_COMMITMENT_SIZE} bytes (§4.1.1)`);
      }
      if (!anchors.has(anchorHex)) {
        throw new Error(`PQ commitment configured for unknown anchor ${anchorHex}`);
      }
    }
    /** @type {Map<string, Uint8Array>} anchor hex → 32-byte full SHA-256 PQ commitment. */
    this.anchorPqCommitments = anchorPqCommitments;

    if (!(anchorSoftTransition instanceof Set)) {
      throw new TypeError("anchorSoftTransition must be a Set of anchor hex");
    }
    for (const anchorHex of anchorSoftTransition) {
      if (typeof anchorHex !== "string" || !/^[0-9a-f]{32}$/.test(anchorHex)) {
        throw new Error(`anchor_soft_transition entries must be 16-byte hex (§4.1.1), got ${anchorHex}`);
      }
      if (!anchors.has(anchorHex)) {
        throw new Error(`anchor_soft_transition configured for unknown anchor ${anchorHex}`);
      }
    }
    /** @type {Set<string>} anchors whose pin is suspended during migration (§4.1.1). */
    this.anchorSoftTransition = anchorSoftTransition;

    // §4.1.1: surface unenforced pins so an inert pin is never mistaken for
    // protection. Warn once per anchor per process.
    for (const [anchorHex] of this.anchorPqCommitments) {
      if (this.anchorSoftTransition.has(anchorHex)) {
        if (!__unenforcedPinWarned.has(anchorHex)) {
          __unenforcedPinWarned.add(anchorHex);
          console.warn(
            `anchor ${anchorHex} has a PQ commitment with soft transition active: v1-only Deltas ` +
              "are accepted during migration (§4.1.1); clear the flag after re-issuing",
          );
        }
      } else if (!__unenforcedPinWarned.has(anchorHex)) {
        __unenforcedPinWarned.add(anchorHex);
        console.warn(
          `anchor ${anchorHex} has a PQ commitment but the pinned suite (0x02) is not implemented on ` +
            "this node: pin configured but not enforced (§4.1.1)",
        );
      }
    }

    // §3.3 fail-open guard: only warn once the Config is fully valid, so a
    // misconfiguration that already throws is not also noisily warned about.
    if (_isDefaultSalt(primarySalt) && !__nullSaltWarned) {
      __nullSaltWarned = true;
      console.warn(
        "Config started with the default null Privacy Salt: label hashes are " +
          "fail-open (trivially dictionary-attackable, §3.3). Set a strong " +
          "random primarySalt for any real deployment.",
      );
    }
  }

  /** Primary hasher, then Legacy hashers in order (§10.2). @returns {NamespaceHasher[]} */
  get hashers() {
    return [new NamespaceHasher(this.primarySalt), ...this.legacySalts.map((s) => new NamespaceHasher(s))];
  }

  /** @returns {NamespaceHasher} */
  get primaryHasher() {
    return new NamespaceHasher(this.primarySalt);
  }

  /** @param {Uint8Array} identityHash @returns {boolean} */
  isRootAnchor(identityHash) {
    return this.rootTrustAnchors.has(toHex(identityHash));
  }

  /** The out-of-band PQ commitment for a single-identity anchor (§4.1.1). @param {Uint8Array} anchorHash @returns {Uint8Array | undefined} */
  pqCommitmentFor(anchorHash) {
    return this.anchorPqCommitments.get(toHex(anchorHash));
  }

  /** True if the anchor's pin is suspended by a soft transition (§4.1.1). @param {Uint8Array} anchorHash @returns {boolean} */
  isSoftTransition(anchorHash) {
    return this.anchorSoftTransition.has(toHex(anchorHash));
  }

  /**
   * §4.1.1: reject commitments configured for Threshold-Group anchors
   * (fail-closed) until Group ID v2. Async because Group IDs are SHA-256
   * hashes (Web Crypto); store loaders call this after construction.
   * @returns {Promise<void>}
   */
  async validateAnchorPqCommitments() {
    for (const anchorHex of this.anchorPqCommitments.keys()) {
      const group = await this.groupFor(_hexToBytes(anchorHex));
      if (group) {
        throw new Error(
          `PQ commitment configured for Threshold-Group anchor ${anchorHex} — commitments apply only ` +
            "to single-identity anchors until Group ID v2 (§4.1.1)",
        );
      }
    }
  }

  /**
   * The Threshold Group with the given Group ID, or undefined (§4.1). Async
   * because Group IDs are SHA-256 hashes (Web Crypto).
   * @param {Uint8Array} groupIdBytes
   * @returns {Promise<import("./threshold.js").ThresholdGroup | undefined>}
   */
  async groupFor(groupIdBytes) {
    const target = toHex(groupIdBytes);
    for (const group of this.thresholdGroups) {
      if (toHex(await group.groupId()) === target) return group;
    }
    return undefined;
  }

  /** Deletion horizon in milliseconds. @returns {number} */
  get deletionHorizonMs() {
    return this.deletionHorizonDays * MS_PER_DAY;
  }
}

/**
 * @param {Uint8Array} salt
 * @returns {boolean} `true` iff `salt` is the all-zero fail-open default.
 */
function _isDefaultSalt(salt) {
  return bytesEqual(salt, DEFAULT_SALT);
}
