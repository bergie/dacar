/**
 * @module @reticulum/dacar/transport
 * @description Optional RNS/RFed/LXMF-dependent transport adapters for Dacar
 *   (spec §8, §11).
 *
 * These wire the pure, transport-agnostic core — the §8 `Challenge`/
 * `AuthoritativeServer`/`ChallengeClient` and the §11 `DeltaReceiver` — to the
 * concrete Reticulum transports from `@reticulum/core`, `@reticulum/lxmf`, and
 * `@reticulum/rfed` (since reticulum-js 0.8.2, LXMF and rfed are packages of
 * their own rather than core subpaths):
 *
 *   - {@link RnsIdentityResolver}      §3.1, §11.2.4  recall → verify key
 *   - {@link RnsChallengeServer} &c.   §8             Challenge over an RNS Link
 *   - {@link RnsSyncServer} &c.        §11            direct-link Delta push
 *   - {@link LxmfDeltaDelivery}        §11.2/§11.3    targeted LXMF + Paper Messages
 *   - {@link RfedDeltaSync}            §11.1          RFed many-to-many convergence
 *
 * Importing the pure core (`@reticulum/dacar`) does **not** import this
 * subpath: it is opt-in via `@reticulum/dacar/transport`. The adapters build
 * on the `@reticulum/*` reticulum-js packages (core, lxmf, rfed).
 */
/* @ts-self-types="../../types/src/transport/index.d.ts" */

export { RnsIdentityResolver } from "./rnsIdentity.js";

export {
  CHALLENGE_REQUEST_PATH,
  DEFAULT_CHALLENGE_TIMEOUT_MS,
  DEFAULT_ESTABLISH_TIMEOUT_MS,
  challengeRequestHandler,
  RnsChallengeServer,
  RnsLinkTransport,
  establishLink,
} from "./rnsChallenge.js";

export {
  SYNC_REQUEST_PATH,
  DEFAULT_PUSH_TIMEOUT_MS,
  DEFAULT_PATH_TIMEOUT_MS,
  packAck,
  unpackAck,
  handlePush,
  syncRequestHandler,
  RnsSyncServer,
  ensureSyncPath,
  pushDeltas,
} from "./rnsSync.js";

export {
  LxmfDeltaDelivery,
  messageTitle,
  messageContent,
} from "./lxmfSync.js";

export { RfedDeltaSync } from "./rfedSync.js";

export {
  GRADE_GRANT,
  GRADE_REVOCATION,
  MIN_TTL_SECONDS,
  SPOOL_DIRECTORIES,
  TRANSPORT_CAP_OBJECT,
  TRANSPORT_CAP_RELATION,
  EnvelopeError,
  SpoolError,
  enqueueJob,
  ensureSpool,
  gradeForPayloads,
  ingestFromSpool,
  mintTransportCap,
  parseEnvelope,
  publishToSpool,
  removeRxJob,
  rxJobs,
  serializeEnvelope,
  transportDestinationHash,
} from "./spoolSync.js";
