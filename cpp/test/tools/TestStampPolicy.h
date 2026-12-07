/*
 * Dacar C++ port — test stamp policy for the two-process interop tools.
 *
 * microReticulum at the RNS 1.6.2 integration pin turns announce
 * proof-of-work stamping on by default: an announce is only emitted once its
 * destination stamp is mined (target value 25.0 ≈ 2^25 hash attempts), and a
 * receiver drops announces whose stamp is worth less than its required cost
 * (23.5). The stock values exist for production networks; for the loopback
 * interop tests they are fatal — with the portable software SHA-256 the
 * default announce stamp takes ~60 s of CPU to mine, far past any test
 * deadline, so the client never sees a path.
 *
 * This mirrors the Python fixture's `tests/_rns_fixture.py::_disable_stamps`
 * rationale (tests don't mine production proof-of-work), but keeps the stamp
 * legs exercised: both processes mine and validate announce stamps at a
 * test-cheap value/cost of 16 (~2^16 ≈ 65 k hashes, well under a second),
 * instead of disabling stamping outright. Path-request and link-request
 * stamps stay at their (already cheap) defaults.
 *
 * Call once per process, after Reticulum is up and before any announce is
 * sent or expected. Both ends of a test must agree on the numbers — include
 * this header on both sides rather than restating them.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

namespace DacarTest {

	// The test-cheap announce stamp value/cost. Keep sender target and
	// receiver requirement equal: the receiver accepts only stamps worth at
	// least `cost`, and the sender mines until its stamp reaches `value`.
	constexpr double ANNOUNCE_STAMP_VALUE = 16.0;

	inline void applyStampPolicy() {
		// (destination_value, pr_value, lr_cost, destination_cost, pr_cost)
		RNS::Transport::set_stamp_values(
			ANNOUNCE_STAMP_VALUE,      // announce mining target (sender)
			15.8,                      // path-request mining target (default)
			12.5,                      // required link-request stamp cost (default)
			ANNOUNCE_STAMP_VALUE,      // required announce stamp value (receiver)
			15.8                       // required path-request stamp value (default)
		);
	}

} // namespace DacarTest
