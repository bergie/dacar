// Test/CI stamp opt-out for the JS reticulum-js stack (§11 transport tests).
//
// Python RNS 1.6.2 turns announce/path-request stamp generation and
// enforcement on at the Transport class level; reticulum-js 0.10.0 mirrors the
// knobs on `TransportCore` (`Transport.STAMPS_ENABLED`, `STAMP_DESTINATIONS` — the first announce
// per destination mines a one-shot 25.0-value stamp — and `STAMPS_ENFORCED` /
// `LR_STAMPS_ENFORCED`, which upstream keeps off in 0.10.0 but has pledged to
// flip with the Python line). Production keeps the stack defaults; tests don't
// mine proof-of-work, so every test file that boots a Reticulum imports this
// helper and calls it once at module scope.

import { TransportCore as Transport } from "@reticulum/core/src/transport/transport.js";

/** Disable stamp generation and enforcement for this process. */
export function disableStamps() {
  Transport.STAMPS_ENABLED = false;
  Transport.STAMP_DESTINATIONS = false;
  Transport.STAMPS_ENFORCED = false;
  Transport.LR_STAMPS_ENFORCED = false;
}

disableStamps();
