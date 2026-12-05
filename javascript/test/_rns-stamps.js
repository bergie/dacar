// Test/CI stamp opt-out for the JS reticulum-js stack (§11 transport tests).
//
// RNS 1.6.2 (reticulum-js 0.11.0 parity) turns stamp generation and
// enforcement on at the Transport class level: `STAMPS_ENABLED`,
// `STAMP_DESTINATIONS` (the first announce per destination mines a one-shot
// 25.0-value stamp), `STAMP_PATH_REQUESTS`, `STAMP_LINK_REQUESTS` +
// `ALWAYS_STAMP_LINK_REQUESTS` (every link request mines a keystamp at
// `LR_COST`), `STAMPS_ENFORCED` / `LR_STAMPS_ENFORCED` (unstamped announces,
// path requests and link requests are dropped/rejected), and the announce
// timebase emission throttle. Production keeps the stack defaults; tests
// don't mine proof-of-work, so every test file that boots a Reticulum
// imports this helper and calls it once at module scope.

import { TransportCore as Transport } from "@reticulum/core/src/transport/transport.js";

/** Disable stamp generation and enforcement for this process. */
export function disableStamps() {
  Transport.STAMPS_ENABLED = false;
  Transport.STAMP_DESTINATIONS = false;
  Transport.STAMP_PATH_REQUESTS = false;
  Transport.STAMP_LINK_REQUESTS = false;
  Transport.ALWAYS_STAMP_LINK_REQUESTS = false;
  Transport.STAMPS_ENFORCED = false;
  Transport.LR_STAMPS_ENFORCED = false;
  Transport.THROTTLE_TIMEBASE_ANNOUNCES = false;
}

disableStamps();
