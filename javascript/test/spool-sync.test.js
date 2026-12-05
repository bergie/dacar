// §11.4 RRCP spool carrier — publish/ingest policy deltas via the spool.
//
// The envelope codec and spool layout mirror RRCP SPEC §2/§3 (in-tree; dacar
// depending on @reticulum/rrcp would be a cycle). The publish → ingest round
// trip reuses the §11.3 paper packing and the §11.2.4 verify-on-ingest path
// with two in-memory stores and real spool directories.

import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";

import {
  Destination,
  DestType,
  Identity,
  MemoryStorageAdapter,
  Reticulum,
  toHex,
} from "@reticulum/core";
import { DacarStore } from "../src/cli/store.js";
import { Config } from "../src/config.js";
import { StateVector } from "../src/crdt.js";
import { Engine } from "../src/engine.js";
import { Clock, packHlc, physicalNowMs } from "../src/hlc.js";
import { HASH_SIZE, NamespaceHasher } from "../src/namespace.js";
import { Action, Operation } from "../src/operation.js";
import {
  EnvelopeError,
  enqueueJob,
  ensureSpool,
  GRADE_GRANT,
  GRADE_REVOCATION,
  gradeForPayloads,
  ingestFromSpool,
  MIN_TTL_SECONDS,
  mintTransportCap,
  parseEnvelope,
  publishToSpool,
  rxJobs,
  SpoolError,
  serializeEnvelope,
  TRANSPORT_CAP_OBJECT,
  TRANSPORT_CAP_RELATION,
  transportDestinationHash,
} from "../src/transport/spoolSync.js";
import { Tuple } from "../src/tuple.js";
import { Keyring } from "../src/verifier.js";

import { disableStamps } from "./_rns-stamps.js";
disableStamps();

const SALT = Uint8Array.from({ length: 32 }, (_, i) => i);
const HASHER = new NamespaceHasher(SALT);
const GRANTEE = Uint8Array.from({ length: HASH_SIZE }, (_, i) => HASH_SIZE + i);

describe("envelope codec (RRCP SPEC §3, in-tree)", () => {
  const baseFields = () => ({
    v: "1",
    id: "019a4f12",
    grade: "G",
    src: "4d12e890aabbccdd1122334455667788",
    dst: "8f3a1c9b2e4d7011aabbccddeeff0011",
    created: "1795679520",
    ttl: "3628800",
    cmd: "lxm",
    cap: "dGVzdA",
  });

  it("serializes and parses byte-compatibly (canonical field order)", async () => {
    const payload = Uint8Array.from([0x00, 0x01, 0x02, 0xff]);
    const data = await serializeEnvelope(baseFields(), payload);
    let sep = -1;
    for (let i = 0; i + 1 < data.length; i++) {
      if (data[i] === 0x0a && data[i + 1] === 0x0a) {
        sep = i;
        break;
      }
    }
    const header = new TextDecoder().decode(data.subarray(0, sep));
    // sha256 sits in its canonical FIELD_ORDER position: after args, before cap
    assert.equal(header.split("\n")[0], "v=1");
    assert.ok(header.includes("sha256="));
    assert.ok(header.endsWith("cap=dGVzdA"));
    const { fields, payload: parsed } = await parseEnvelope(data);
    assert.deepEqual(new Uint8Array(parsed), payload);
    assert.equal(fields.cmd, "lxm");
    assert.equal(fields.sha256, await sha256HexFor(payload));
  });

  it("omits sha256 for an empty payload", async () => {
    const data = await serializeEnvelope(baseFields());
    assert.ok(!new TextDecoder().decode(data).includes("sha256="));
  });

  it("rejects a digest mismatch", async () => {
    const data = await serializeEnvelope(
      baseFields(),
      Uint8Array.from([1, 2, 3]),
    );
    const tampered = Uint8Array.from(data);
    tampered[tampered.length - 1] ^= 0x01;
    await assert.rejects(() => parseEnvelope(tampered), EnvelopeError);
  });

  it("rejects a missing required field", async () => {
    const fields = baseFields();
    delete fields.cap;
    await assert.rejects(() => serializeEnvelope(fields), EnvelopeError);
  });

  it("rejects non-ASCII header values", async () => {
    await assert.rejects(
      () => serializeEnvelope({ ...baseFields(), args: "nöt-ascii" }),
      EnvelopeError,
    );
  });

  it("derives the offline rrcp.transport destination hash", async () => {
    const identityHash = Uint8Array.from({ length: 16 }, (_, i) => i);
    const nameHash = hexToBytes(
      await sha256HexFor(new TextEncoder().encode("rrcp.transport")),
    ).subarray(0, 10);
    const combined = new Uint8Array(10 + 16);
    combined.set(nameHash, 0);
    combined.set(identityHash, 10);
    const expected = hexToBytes(await sha256HexFor(combined)).subarray(0, 16);
    assert.deepEqual(await transportDestinationHash(identityHash), expected);
    await assert.rejects(
      () => transportDestinationHash(new Uint8Array(4)),
      SpoolError,
    );
  });
});

describe("spool layout (RRCP SPEC §2)", () => {
  const tmp = mkdtempSync(join(tmpdir(), "dacar-spool-js-"));
  after(() => rmSync(tmp, { recursive: true, force: true }));

  const baseFields = (grade = "G") => ({
    v: "1",
    id: "019a4f12",
    grade,
    src: "4d12e890aabbccdd1122334455667788",
    dst: "8f3a1c9b2e4d7011aabbccddeeff0011",
    created: "1795679520",
    ttl: "3628800",
    cmd: "lxm",
    cap: "dGVzdA",
  });

  it("creates the §2 directory layout", async () => {
    const spool = join(tmp, "layout");
    await ensureSpool(spool);
    for (const dir of ["tmp", "tx", "custody", "rx", "seen", "state"]) {
      assert.ok(existsSync(join(spool, dir)));
    }
  });

  it("enqueues atomically with the §2.1 filename convention", async () => {
    const spool = join(tmp, "enqueue");
    await ensureSpool(spool);
    const path = await enqueueJob(spool, baseFields("0"), Uint8Array.from([1]));
    assert.equal(path.split("/").pop(), "0-6b07e520-019a4f12.rrcp");
    assert.ok(existsSync(join(spool, "tx", "0-6b07e520-019a4f12.rrcp")));
  });

  it("rejects a duplicate job id", async () => {
    const spool = join(tmp, "dup");
    await ensureSpool(spool);
    await enqueueJob(spool, baseFields());
    await assert.rejects(() => enqueueJob(spool, baseFields()), SpoolError);
  });

  it("rxJobs parses envelopes and skips junk", async () => {
    const spool = join(tmp, "rx");
    await ensureSpool(spool);
    await enqueueJob(spool, baseFields(), Uint8Array.from([9, 9]));
    writeFileSync(
      join(spool, "rx", "garbage.rrcp"),
      Uint8Array.from([1, 2, 3]),
    );
    // move the real job to rx/ (simulating delivery)
    const { rename, readdir } = await import("node:fs/promises");
    for (const name of await readdir(join(spool, "tx"))) {
      await rename(join(spool, "tx", name), join(spool, "rx", name));
    }
    const jobs = await rxJobs(spool);
    assert.equal(jobs.length, 1);
    assert.equal(jobs[0].fields.cmd, "lxm");
  });
});

describe("grade routing and the transport cap (§9.2/§9.3)", () => {
  it("gradeForPayloads with no payloads defaults to G", async () => {
    assert.equal(await gradeForPayloads([]), GRADE_GRANT);
  });

  it("mints a cap that authorizes execute on rrcp:cmd:lxm", async () => {
    const store = await DacarStore.init(new MemoryStorageAdapter(), {
      salt: SALT,
    });
    const identity = await store.loadIdentity();
    const token = await mintTransportCap(identity, SALT);
    // the receiver side: the RRCP spool's SharePolicy analog
    const config = new Config({
      rootTrustAnchors: [identity.identityHash],
      primarySalt: SALT,
    });
    const state = new StateVector();
    const keyring = new Keyring();
    keyring.registerSingle(
      identity.identityHash,
      await identity.getPublicKey(),
    );
    const { Operation: Op } = await import("../src/operation.js");
    const payload = base64UrlDecode(token);
    const operation = await Op.fromPayload(payload);
    await state.apply(operation);
    const engine = new Engine(config, state);
    assert.equal(
      await engine.evaluate(
        TRANSPORT_CAP_OBJECT,
        TRANSPORT_CAP_RELATION,
        identity.identityHash,
      ),
      true,
    );
    const stranger = Uint8Array.from({ length: 16 }, (_, i) => 64 + i);
    assert.equal(
      await engine.evaluate(
        TRANSPORT_CAP_OBJECT,
        TRANSPORT_CAP_RELATION,
        stranger,
      ),
      false,
    );
  });
});

describe("§11.4 round trip: publish → spool → ingest", () => {
  /** @type {any} */
  let rns;
  const tmp = mkdtempSync(join(tmpdir(), "dacar-spool-rt-js-"));
  after(() => {
    rmSync(tmp, { recursive: true, force: true });
    if (rns) rns.stop?.();
  });

  it("a grant travels the spool and evaluates ALLOW on the receiver", async () => {
    rns = new Reticulum({});
    const spool = join(tmp, "spool");
    const sender = await DacarStore.init(new MemoryStorageAdapter(), {
      salt: SALT,
    });
    const receiver = await DacarStore.init(new MemoryStorageAdapter(), {
      salt: SALT,
    });
    const senderIdentity = await sender.loadIdentity();
    const receiverIdentity = await receiver.loadIdentity();

    // cross-node bootstrap: the sender is a trusted anchor + keyring entry
    // on the receiver (the standard flow; the sender would have announced)
    await trustSenderOn(receiver, senderIdentity);

    // mint one grant on the sender and outbox it
    const grant = await signedDelta(sender, "sensor:wind", "calibrate", {
      grantee: receiverIdentity.identityHash,
    });
    await sender.saveOutbox([grant]);

    const destination = await Destination.OUT(
      "lxmf.delivery",
      DestType.SINGLE,
      receiverIdentity,
      rns,
    );
    const queued = await publishToSpool({
      spoolDir: spool,
      payloads: [grant],
      peerHash: receiverIdentity.identityHash,
      senderIdentity,
      salt: SALT,
      destination,
    });
    assert.equal(queued.length, 1);
    // the outbox drained (recordPublish is CLI-level; the module does not
    // touch it — the CLI test in dacar.js covers that)
    assert.deepEqual(await sender.loadOutbox(), [grant]);

    // simulate the RRCP dispatcher: the spooled job lands in rx/
    const { readdir, rename } = await import("node:fs/promises");
    const txNames = await readdir(join(spool, "tx"));
    assert.equal(txNames.length, 1);
    // a revocation would ride grade 0 (see the Python suite; the grant here is G)
    assert.ok(txNames[0].startsWith("G-"));
    await rename(join(spool, "tx", txNames[0]), join(spool, "rx", txNames[0]));

    const { processed, applied, unsealed } = await ingestFromSpool({
      spoolDir: spool,
      identity: receiverIdentity,
      store: receiver,
      rns,
    });
    assert.equal(processed, 1);
    assert.equal(unsealed, 1);
    assert.equal(applied, 1);

    // the grant evaluates ALLOW on the receiver
    const config = await receiver.loadConfigValidated();
    const state = await receiver.loadState(config);
    const engine = new Engine(config, state);
    assert.equal(
      await engine.evaluate(
        "sensor:wind",
        "calibrate",
        receiverIdentity.identityHash,
      ),
      true,
    );
    // the consumed job left rx/
    assert.equal((await readdir(join(spool, "rx"))).length, 0);
  });

  it("a revocation arriving after its grant flips the LWW state", async () => {
    const spool = join(tmp, "spool-revoke");
    const sender = await DacarStore.init(new MemoryStorageAdapter(), {
      salt: SALT,
    });
    const receiver = await DacarStore.init(new MemoryStorageAdapter(), {
      salt: SALT,
    });
    const senderIdentity = await sender.loadIdentity();
    const receiverIdentity = await receiver.loadIdentity();
    await trustSenderOn(receiver, senderIdentity);
    const destination = await Destination.OUT(
      "lxmf.delivery",
      DestType.SINGLE,
      receiverIdentity,
      rns,
    );

    const grant = await signedDelta(sender, "sensor:wind", "calibrate");
    await sender.saveOutbox([grant]);
    await publishToSpool({
      spoolDir: spool,
      payloads: [grant],
      peerHash: receiverIdentity.identityHash,
      senderIdentity,
      salt: SALT,
      destination,
    });
    // the revocation rides grade 0
    const revoke = await signedDelta(sender, "sensor:wind", "calibrate", {
      action: Action.REVOKE,
      grantee: receiverIdentity.identityHash,
    });
    await sender.saveOutbox([revoke]);
    await publishToSpool({
      spoolDir: spool,
      payloads: [revoke],
      peerHash: receiverIdentity.identityHash,
      senderIdentity,
      salt: SALT,
      destination,
    });

    // both jobs land in rx/ (dispatcher semantics: delivered in order)
    const { readdir, rename } = await import("node:fs/promises");
    for (const name of await readdir(join(spool, "tx"))) {
      await rename(join(spool, "tx", name), join(spool, "rx", name));
    }
    const jobs = await rxJobs(spool);
    const revocation = jobs.find((j) => j.fields.grade === GRADE_REVOCATION);
    assert.ok(revocation, "the revocation must ride grade 0");

    await ingestFromSpool({
      spoolDir: spool,
      identity: receiverIdentity,
      store: receiver,
      rns,
    });
    const config = await receiver.loadConfigValidated();
    const state = await receiver.loadState(config);
    const engine = new Engine(config, state);
    assert.equal(
      await engine.evaluate(
        "sensor:wind",
        "calibrate",
        receiverIdentity.identityHash,
      ),
      false,
    );
  });

  it("leaves foreign commands untouched in rx/", async () => {
    const spool = join(tmp, "spool-foreign");
    await ensureSpool(spool);
    await enqueueJob(
      spool,
      {
        v: "1",
        id: "00000001",
        grade: "A",
        src: "4d12e890aabbccdd1122334455667788",
        dst: "8f3a1c9b2e4d7011aabbccddeeff0011",
        created: "1795679520",
        ttl: "3628800",
        cmd: "sync-delta",
        args: "share=notes",
        cap: "dGVzdA",
      },
      Uint8Array.from([1]),
    );
    const { rename, readdir } = await import("node:fs/promises");
    for (const name of await readdir(join(spool, "tx"))) {
      await rename(join(spool, "tx", name), join(spool, "rx", name));
    }
    const store = await DacarStore.init(new MemoryStorageAdapter(), {
      salt: SALT,
    });
    const identity = await store.loadIdentity();
    const { processed } = await ingestFromSpool({
      spoolDir: spool,
      identity,
      store,
      rns,
    });
    assert.equal(processed, 0);
    assert.ok(existsSync(join(spool, "rx", "A-6b07e520-00000001.rrcp")));
  });

  it("rejects a ttl below the intake-horizon floor", async () => {
    const spool = join(tmp, "spool-ttl");
    const sender = await DacarStore.init(new MemoryStorageAdapter(), {
      salt: SALT,
    });
    const receiver = await DacarStore.init(new MemoryStorageAdapter(), {
      salt: SALT,
    });
    const senderIdentity = await sender.loadIdentity();
    const receiverIdentity = await receiver.loadIdentity();
    const grant = await signedDelta(sender, "sensor:wind", "calibrate");
    await sender.saveOutbox([grant]);
    const destination = await Destination.OUT(
      "lxmf.delivery",
      DestType.SINGLE,
      receiverIdentity,
      rns,
    );
    await assert.rejects(
      () =>
        publishToSpool({
          spoolDir: spool,
          payloads: [grant],
          peerHash: receiverIdentity.identityHash,
          senderIdentity,
          salt: SALT,
          destination,
          ttl: 60,
        }),
      SpoolError,
    );
  });
});

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/** @returns {Promise<Uint8Array>} a signed delta issued by the store */
async function signedDelta(
  store,
  objectId,
  relation,
  { action = Action.GRANT, grantee = GRANTEE } = {},
) {
  const config = await store.loadConfigValidated();
  const identity = await store.loadIdentity();
  const hasher = new NamespaceHasher(config.primarySalt);
  const tuple = await Tuple.fromPlaintext({
    objectId,
    relation,
    grantee,
    issuer: identity.identityHash,
    hasher,
  });
  const hlc = packHlc(physicalNowMs(), 0);
  const operation = await new Operation({ tuple, action, hlc }).sign(identity);
  const payload = operation.toPayload();
  const state = await store.loadState(config);
  await state.apply(operation);
  await store.saveState(state);
  return payload;
}

/** Seed *sender* as a trusted anchor + keyring entry on *receiver*. */
async function trustSenderOn(receiver, senderIdentity) {
  const raw = await receiver.loadConfig();
  const anchors = [...raw.anchors];
  if (!anchors.some((a) => toHex(a) === toHex(senderIdentity.identityHash))) {
    anchors.push(senderIdentity.identityHash);
  }
  await receiver.saveConfig({ ...raw, anchors });
  const keyring = await receiver.loadKeyring();
  keyring.registerSingle(
    senderIdentity.identityHash,
    await senderIdentity.getPublicKey(),
  );
  await receiver.saveKeyring(keyring);
}

/**
 * @param {Uint8Array} bytes
 * @returns {Promise<string>}
 */
async function sha256HexFor(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return toHex(new Uint8Array(digest));
}

/**
 * @param {string} token
 * @returns {Uint8Array}
 */
function base64UrlDecode(token) {
  const padded = token.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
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
