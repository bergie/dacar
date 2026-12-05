/**
 * RRCP spool carrier — §11.4: publish/ingest policy deltas via an RRCP spool.
 *
 * Canonical implementation: python/dacar/transport/spool_sync.py. Grant and
 * revocation deltas travel as sealed LXMF Paper Messages (the §11.3
 * artifacts, unchanged) inside `cmd=lxm` envelopes, riding every RRCP
 * convergence layer — RNS links, BLE, LoRa, and sneakernet mounts. This
 * module implements the two spool seams the `dacar` JS CLI exposes:
 *
 * - `publishToSpool` — pack Delta payloads as paper messages and write one
 *   `cmd=lxm` envelope per message into the spool's `tx/` queue. The
 *   envelope `cap` (RRCP §9.2) is a Dacar GRANT on `rrcp:cmd:lxm` with the
 *   `execute` relation, minted by the store's own identity over the store's
 *   own salt.
 * - `ingestFromSpool` — scan the spool's `rx/` for `cmd=lxm` envelopes and
 *   feed each sealed payload through the shared §11.2.4 ingest path.
 *
 * The RRCP envelope codec and spool layout are implemented in-tree (dacar
 * depending on @reticulum/rrcp would be a cycle — @reticulum/rrcp depends on
 * dacar). Node-only filesystem access (the CLI is node-only, mirroring
 * fileStore.js).
 */

import {
  chmod,
  mkdir,
  readdir,
  readFile,
  rename,
  stat,
  unlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";

import { Identity, toHex } from "@reticulum/core";
import { Clock } from "../hlc.js";
import { NamespaceHasher } from "../namespace.js";
import { Action, Operation } from "../operation.js";
import { Tuple } from "../tuple.js";

/** Wire protocol version (RRCP SPEC §3.1 `v`). */
export const PROTOCOL_VERSION = 1;

/** Header fields in canonical serialization order (RRCP SPEC §3.1). */
export const FIELD_ORDER = [
  "v",
  "id",
  "grade",
  "src",
  "dst",
  "via",
  "created",
  "ttl",
  "flags",
  "cmd",
  "args",
  "sha256",
  "cap",
];

/** Fields every envelope must carry. */
export const REQUIRED_FIELDS = [
  "v",
  "id",
  "grade",
  "src",
  "dst",
  "created",
  "ttl",
  "cmd",
  "cap",
];

/** The §2 spool directory layout. */
export const SPOOL_DIRECTORIES = [
  "tmp",
  "tx",
  "custody",
  "rx",
  "seen",
  "state",
];

/** Grade per RRCP §9.3: a batch carrying a REVOKE rides flash. */
export const GRADE_REVOCATION = "0";
/** Grade per RRCP §9.3: pure-grant traffic rides normal. */
export const GRADE_GRANT = "G";

/** The transport-cap object the envelope `cap` authorizes (RRCP §9.2). */
export const TRANSPORT_CAP_OBJECT = "rrcp:cmd:lxm";
/** The transport-cap relation. */
export const TRANSPORT_CAP_RELATION = "execute";

/** Minimum envelope `ttl`: at least the receivers' §9 intake horizon. */
export const MIN_TTL_SECONDS = 180 * 24 * 60 * 60;

/** A spool path is malformed, or an envelope cannot be serialized. */
export class SpoolError extends Error {}

/** An `.rrcp` envelope is malformed or fails validation. */
export class EnvelopeError extends Error {}

/**
 * Derive the peer's `rrcp.transport` destination hash offline:
 * SHA256(SHA256(name)[:10] || identityHash)[:16] — the same derivation the
 * rrcp implementations use, so a node can address spool envelopes to a peer
 * it has never linked with (the sneakernet case, RRCP §4.3).
 *
 * @param {Uint8Array} identityHash
 * @returns {Promise<Uint8Array>}
 */
export async function transportDestinationHash(identityHash) {
  if (identityHash.length !== 16) {
    throw new SpoolError(
      `identity hash must be 16 bytes, got ${identityHash.length}`,
    );
  }
  const nameBytes = new TextEncoder().encode("rrcp.transport");
  const nameHash = hexToBytes(await sha256HexBytes(nameBytes)).subarray(0, 10);
  const combined = new Uint8Array(nameHash.length + identityHash.length);
  combined.set(nameHash, 0);
  combined.set(identityHash, nameHash.length);
  return hexToBytes(await sha256HexBytes(combined)).subarray(0, 16);
}

/**
 * @param {string} text
 * @returns {boolean}
 */
function isPrintableAscii(text) {
  return /^[\x20-\x7e]*$/.test(text);
}

/**
 * Serialize one `.rrcp` envelope (RRCP SPEC §3): ndb header, blank line,
 * payload. Byte-compatible with the canonical rrcp codec.
 *
 * @param {Record<string, string>} fields
 * @param {Uint8Array} [payload]
 * @returns {Promise<Uint8Array>}
 */
export async function serializeEnvelope(fields, payload = new Uint8Array(0)) {
  fields = { ...fields };
  for (const key of REQUIRED_FIELDS) {
    if (!fields[key]) throw new EnvelopeError(`missing required field: ${key}`);
  }
  if (fields.v !== String(PROTOCOL_VERSION)) {
    throw new EnvelopeError(`unsupported protocol version: ${fields.v}`);
  }
  if (!/^[0-9A-Za-z]$/.test(fields.grade)) {
    throw new EnvelopeError(`invalid grade: ${fields.grade}`);
  }
  if (
    !/^[0-9a-f]{32}$/.test(fields.src) ||
    !/^[0-9a-f]{32}$/.test(fields.dst)
  ) {
    throw new EnvelopeError("src/dst must be 32-hex-char hashes");
  }
  if (!/^[0-9]+$/.test(fields.created) || !/^[0-9]+$/.test(fields.ttl)) {
    throw new EnvelopeError("created/ttl must be unsigned integers");
  }
  if (Number(fields.created) > 0xffffffff) {
    throw new EnvelopeError("created exceeds the 8-hex-char range");
  }
  if (payload.length) {
    fields.sha256 = await sha256HexBytes(payload);
  }
  /** @type {string[]} */
  const lines = [];
  for (const key of FIELD_ORDER) {
    const value = fields[key];
    if (key === "sha256" && !value) continue;
    if (value === undefined || value === null) continue;
    if (!isPrintableAscii(value)) {
      throw new EnvelopeError(`header field ${key} must be printable ASCII`);
    }
    lines.push(`${key}=${value}`);
  }
  const header = new TextEncoder().encode(lines.join("\n"));
  const separator = new Uint8Array([0x0a, 0x0a]);
  const out = new Uint8Array(header.length + separator.length + payload.length);
  out.set(header, 0);
  out.set(separator, header.length);
  out.set(payload, header.length + separator.length);
  return out;
}

/**
 * Parse one `.rrcp` envelope; verifies the payload digest when present.
 *
 * @param {Uint8Array} data
 * @returns {Promise<{ fields: Record<string, string>, payload: Uint8Array }>}
 */
export async function parseEnvelope(data) {
  let sep = -1;
  for (let i = 0; i + 1 < data.length; i++) {
    if (data[i] === 0x0a && data[i + 1] === 0x0a) {
      sep = i;
      break;
    }
  }
  const headerBlob = sep === -1 ? data : data.subarray(0, sep);
  const payload = sep === -1 ? new Uint8Array(0) : data.subarray(sep + 2);
  /** @type {Record<string, string>} */
  const fields = {};
  const text = new TextDecoder("utf-8", { fatal: true }).decode(headerBlob);
  for (const line of text.split("\n")) {
    if (!line) continue;
    const eq = line.indexOf("=");
    const key = line.slice(0, eq);
    if (eq < 0 || !key)
      throw new EnvelopeError(`malformed header line: ${line}`);
    fields[key] = line.slice(eq + 1);
  }
  for (const key of REQUIRED_FIELDS) {
    if (!fields[key]) throw new EnvelopeError(`missing required field: ${key}`);
  }
  if (payload.length) {
    const claimed = fields.sha256 ?? "";
    if (!claimed)
      throw new EnvelopeError("missing sha256 for non-empty payload");
    const actual = await sha256HexBytes(payload);
    if (claimed !== actual)
      throw new EnvelopeError("sha256 does not match payload");
  } else if (fields.sha256) {
    throw new EnvelopeError("sha256 present but payload is empty");
  }
  return { fields, payload };
}

/**
 * Create the §2 spool directory layout when missing.
 *
 * @param {string} path
 */
export async function ensureSpool(path) {
  for (const directory of SPOOL_DIRECTORIES) {
    await mkdir(join(path, directory), { recursive: true });
  }
}

/**
 * Atomically queue one job into `tx/` (§2.1 filename convention).
 *
 * @param {string} spoolDir
 * @param {Record<string, string>} fields
 * @param {Uint8Array} [payload]
 * @returns {Promise<string>} the queued file path
 */
export async function enqueueJob(
  spoolDir,
  fields,
  payload = new Uint8Array(0),
) {
  const data = await serializeEnvelope(fields, payload);
  const created = Number(fields.created).toString(16).padStart(8, "0");
  const name = `${fields.grade}-${created}-${fields.id}.rrcp`;
  const staging = join(spoolDir, "tmp", name);
  const destination = join(spoolDir, "tx", name);
  try {
    await stat(destination);
    throw new SpoolError(`job already queued: ${name}`);
  } catch (error) {
    if (!(error instanceof SpoolError)) {
      // not found: good, we can stage it
    } else {
      throw error;
    }
  }
  await writeFile(staging, data);
  await rename(staging, destination);
  return destination;
}

/**
 * Read every `.rrcp` job currently in `rx/`.
 *
 * @param {string} spoolDir
 * @returns {Promise<Array<{ path: string, fields: Record<string, string>, payload: Uint8Array }>>}
 */
export async function rxJobs(spoolDir) {
  const directory = join(spoolDir, "rx");
  /** @type {Array<{ path: string, fields: Record<string, string>, payload: Uint8Array }>} */
  const jobs = [];
  /** @type {string[]} */
  let names;
  try {
    names = await readdir(directory);
  } catch {
    return jobs;
  }
  for (const name of names.slice().sort()) {
    if (!name.endsWith(".rrcp")) continue;
    const path = join(directory, name);
    try {
      const data = new Uint8Array(await readFile(path));
      jobs.push({ path, ...(await parseEnvelope(data)) });
    } catch {
      // ingest-bound junk (§4.3): leave for the rrcpd dispatcher to consume
    }
  }
  return jobs;
}

/**
 * @param {string} path
 */
export async function removeRxJob(path) {
  await unlink(path);
}

/**
 * RRCP §9.3 grade routing: any REVOKE in the batch rides `0`.
 *
 * @param {Uint8Array[]} payloads
 * @returns {Promise<string>}
 */
export async function gradeForPayloads(payloads) {
  for (const payload of payloads) {
    const operation = await Operation.fromPayload(payload);
    if (operation.action === Action.REVOKE) return GRADE_REVOCATION;
  }
  return GRADE_GRANT;
}

/**
 * Mint the envelope `cap`: an `execute` GRANT on `rrcp:cmd:lxm`, signed by
 * the store's own identity over the store's namespace salt — the transport
 * cap and the policy plane are one Dacar namespace family (different
 * objects), so a receiver whose RRCP spool anchors on this identity accepts
 * the cap without extra provisioning.
 *
 * @param {import("@reticulum/core").Identity} identity
 * @param {Uint8Array} salt
 * @param {import("../hlc.js").Clock} [clock]
 * @returns {Promise<string>} base64url token
 */
export async function mintTransportCap(identity, salt, clock = null) {
  const hasher = new NamespaceHasher(salt);
  const tuple = await Tuple.fromPlaintext({
    objectId: TRANSPORT_CAP_OBJECT,
    relation: TRANSPORT_CAP_RELATION,
    grantee: identity.identityHash,
    issuer: identity.identityHash,
    hasher,
  });
  const hlc = clock ? clock.now() : new Clock().now();
  const operation = await new Operation({
    tuple,
    action: Action.GRANT,
    hlc,
  }).sign(identity);
  return toBase64Url(await operation.toPayload());
}

/**
 * Pack *payloads* as paper messages and enqueue `cmd=lxm` jobs.
 *
 * Reuses the §11.3 packing (one batch envelope per paper message under the
 * paper MDU). Each message becomes one `cmd=lxm` envelope in `tx/`: grade
 * routed per RRCP §9.3, `ttl` defaulting to the intake-horizon floor, `cap`
 * minted from the store identity unless overridden.
 *
 * @param {Object} opts
 * @param {string} opts.spoolDir
 * @param {Uint8Array[]} opts.payloads
 * @param {Uint8Array} opts.peerHash the peer's identity hash
 * @param {import("@reticulum/core").Identity} opts.senderIdentity
 * @param {Uint8Array} opts.salt
 * @param {string} [opts.cap] token override
 * @param {number} [opts.ttl]
 * @param {number} [opts.now] unix seconds
 * @param {import("@reticulum/core").Destination} [opts.destination] prebuilt
 *        recipient OUT `lxmf.delivery` destination (offline addressing)
 * @returns {Promise<string[]>} the queued envelope ids
 */
export async function publishToSpool({
  spoolDir,
  payloads,
  peerHash,
  senderIdentity,
  salt,
  cap,
  ttl,
  now,
  destination,
}) {
  if (!payloads.length) throw new SpoolError("no payloads to publish");
  await ensureSpool(spoolDir);
  const created =
    now === undefined ? Math.trunc(Date.now() / 1000) : Math.trunc(now);
  const envelopeTtl = ttl === undefined ? MIN_TTL_SECONDS : Math.trunc(ttl);
  if (envelopeTtl < MIN_TTL_SECONDS) {
    throw new SpoolError(
      `ttl below the §9 intake horizon floor (${MIN_TTL_SECONDS}s): ${envelopeTtl}`,
    );
  }
  const token = cap ?? (await mintTransportCap(senderIdentity, salt));
  const src = toHex(senderIdentity.identityHash);

  // the §11.3 packing produces `lxm://` URIs; decode them back to the raw
  // paper bytes the envelope payload carries (byte-identical with the
  // Python port's paper messages)
  const { LxmfDeltaDelivery, packPaperUris } = await import(
    "../transport/lxmfSync.js"
  );
  const { Message: LXMessage } = await import("@reticulum/lxmf/src/message.js");
  if (!destination) destination = await lxmfOutDestinationFor(peerHash);
  const delivery = new LxmfDeltaDelivery();
  // the paper destination hash is the recipient's lxmf.delivery *destination*
  // hash (identity + name), not the bare identity hash
  const uris = await packPaperUris(payloads, destination.destinationHash, {
    sourceIdentity: senderIdentity,
    outboundDestination: destination,
  });

  const grade = await gradeForPayloads(payloads);
  /** @type {string[]} */
  const queued = [];
  for (const uri of uris) {
    const envelopeId = randomId();
    const paperPayload = LXMessage.paperDataFromUri(uri);
    await enqueueJob(
      spoolDir,
      {
        v: String(PROTOCOL_VERSION),
        id: envelopeId,
        grade,
        src,
        dst: toHex(await transportDestinationHash(peerHash)),
        created: String(created),
        ttl: String(envelopeTtl),
        cmd: "lxm",
        cap: token,
      },
      paperPayload,
    );
    queued.push(envelopeId);
  }
  return queued;
}

/**
 * The peer's OUT `lxmf.delivery` destination for paper packing — recalled
 * from the RNS instance's announce table (the sender must have seen the
 * announce; the same requirement as `paper export`).
 *
 * @param {Uint8Array} peerHash
 * @param {any} [rns] the Reticulum instance when one is running
 * @returns {Promise<import("@reticulum/core").Destination>}
 */
async function lxmfOutDestinationFor(peerHash, rns = null) {
  const { Destination, DestType } = await import("@reticulum/core");
  const identity = rns ? await rns.transport.recallIdentity(peerHash) : null;
  if (!identity) {
    throw new SpoolError(
      `unknown LXMF destination ${toHex(peerHash)} — wait for its announce ` +
        "or pass a prebuilt destination (offline addressing)",
    );
  }
  return await Destination.OUT("lxmf.delivery", DestType.SINGLE, identity);
}

/**
 * Ingest every `cmd=lxm` job in `rx/` into the store (§11.4).
 *
 * Each sealed payload rides the §11.2.4 ingest path (the bound LXMRouter
 * decrypts and dispatches by title; the DeltaReceiver enforces
 * verify-on-ingest). Consumed `cmd=lxm` jobs are removed from `rx/`; other
 * commands belong to the RRCP dispatcher and are left untouched.
 *
 * @param {Object} opts
 * @param {string} opts.spoolDir
 * @param {import("@reticulum/core").Identity} opts.identity the store identity
 * @param {import("../cli/store.js").DacarStore} opts.store
 * @param {any} [opts.rns] the Reticulum instance
 * @returns {Promise<{ processed: number, applied: number, unsealed: number }>}
 */
export async function ingestFromSpool({
  spoolDir,
  identity,
  store,
  rns = null,
}) {
  const { LxmfDeltaDelivery } = await import("../transport/lxmfSync.js");
  const { bootLxmfRouter } = await import("../cli/session.js");
  const { RnsIdentityResolver } = await import("./rnsIdentity.js");
  const { DeltaReceiver, VerificationBudget } = await import("../delta.js");
  const { Keyring } = await import("../verifier.js");

  const keyring = await store.loadKeyring();
  keyring.registerSingle(identity.identityHash, await identity.getPublicKey());
  const config = await store.loadConfigValidated();
  const state = await store.loadState(config);
  const resolver = new RnsIdentityResolver(rns, keyring);
  const rx = new DeltaReceiver(state, resolver, {
    budget: new VerificationBudget(),
  });

  /** @type {Uint8Array[]} */
  const appliedPayloads = [];
  const innerApply = rx.applyPayload.bind(rx);
  rx.applyPayload = async (
    /** @type {Uint8Array} */ payload,
    /** @type {any} */ opts,
  ) => {
    const applied = await innerApply(payload, opts);
    if (applied) appliedPayloads.push(new Uint8Array(payload));
    return applied;
  };

  const router = await bootLxmfRouter({ identity, rns });
  const delivery = new LxmfDeltaDelivery({ receiver: rx, router });
  // EventTarget dispatch is synchronous but the listener is async (crypto,
  // verify-on-ingest) — track in-flight work so the applied count is final.
  /** @type {Set<Promise<void>>} */
  const inflight = new Set();
  /** @param {Event & { detail?: { message?: unknown } }} event */
  const onMessage = (event) => {
    const message = /** @type {any} */ (event).detail?.message;
    if (!message) return;
    const p = (async () => {
      await delivery.handleMessage(message);
    })();
    inflight.add(p);
    p.finally(() => inflight.delete(p));
  };
  router.addEventListener("message", onMessage);

  let processed = 0;
  let unsealed = 0;
  for (const job of await rxJobs(spoolDir)) {
    if (job.fields.cmd !== "lxm") continue;
    const uri = `lxm://${toBase64Url(job.payload)}`;
    const result = await delivery.ingestPaperUri(uri);
    if (result) unsealed += 1;
    processed += 1;
    await removeRxJob(job.path);
  }
  while (inflight.size) await Promise.all([...inflight]);
  router.removeEventListener("message", onMessage);

  if (appliedPayloads.length) await store.saveState(state);
  await store.saveKeyring(keyring);
  return { processed, applied: appliedPayloads.length, unsealed };
}

/** @returns {string} */
function randomId() {
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  return toHex(bytes);
}

/**
 * @param {Uint8Array} bytes
 * @returns {string} URL-safe base64, padding stripped
 */
function toBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

/**
 * @param {Uint8Array} bytes
 * @returns {Promise<string>}
 */
async function sha256HexBytes(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return toHex(new Uint8Array(digest));
}

/**
 * @param {string} hex
 * @returns {Uint8Array}
 */
function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}
