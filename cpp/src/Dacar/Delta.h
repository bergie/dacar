/*
 * Dacar: Decentralized Access Control for Reticulum.
 *
 * Transport-agnostic Delta receive boundary (spec §11.2.4).
 *
 * Every transport — RFed (§11.1), LXMF store-and-forward (§11.2), and optical
 * Paper Messages (§11.3) — funnels incoming bytes through one identical path:
 * decode the §5.3 Operation payload, authenticate it via verify-on-ingest
 * (§5.2 / §11.2.4), and merge it into the CRDT. DeltaReceiver is that shared
 * boundary. Malformed or unauthenticated Deltas are dropped silently rather
 * than propagated into state or crashing a transport callback.
 *
 * This keeps the (optional) transport adapters thin: an adapter only has to
 * hand received bytes to DeltaReceiver::apply_payload, regardless of whether
 * they arrived over RFed, LXMF, or a scanned QR code.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include "Crdt.h"

#include <vector>

namespace Dacar {

	// §7.4: a batch (§11.2) carries at most this many Deltas.
	constexpr size_t MAX_BATCH_SIZE = 32;

	class DeltaReceiver {

	public:
		/*
		Bound to one StateVector and a KeyResolver; every transport adapter
		shares a single instance so the receive policy (graceful
		malformed-drop, verify-on-ingest) lives in one place.
		*/
		DeltaReceiver(StateVector& state, KeyResolver key_resolver)
			: _state(state), _resolver(std::move(key_resolver))
		{}
		~DeltaReceiver() = default;

		/*
		Apply one wire-format Delta.

		Returns true iff the payload decoded, authenticated, and was applied
		to the CRDT. Malformed payloads are swallowed (return false) — a
		transport callback must never crash on arbitrary bytes. Signature and
		CRDT-level rejection (unknown Issuer, bad sig, stale/future) is
		delegated to StateVector::ingest.

		Pass now_ms = -1 to use the current wall clock; max_future_ms = -1
		disables the §12 future-skew check.
		*/
		bool apply_payload(
			const RNS::Bytes& payload,
			int64_t now_ms = -1,
			int64_t max_future_ms = DEFAULT_MAX_FUTURE_MS
		);

		/*
		Authenticate and apply a *batch* of Deltas (§11.1, §11.2.4).

		The secure alternative to StateVector::merge() for network sync.
		`payload` is a MessagePack array of §5.3 Operation payloads; each
		element is decoded and run through apply_payload, i.e. it is
		independently Ed25519/threshold-authenticated before it may touch
		state. A single forged, stale (§9), or future-skewed (§12) element is
		dropped without affecting the rest of the batch.

		Returns the number of Deltas authenticated AND applied. A malformed
		outer payload (not a MessagePack array, undecodable) yields 0 and is
		swallowed, so a transport callback can never crash on arbitrary
		bytes — exactly like apply_payload.

		WARNING: this is the *only* safe entry point for full-state / bulk
		convergence received over the network. StateVector::merge() /
		StateVector::from_payload() are trusted-local snapshot primitives
		that perform no signature verification and must not be fed network
		bytes.
		*/
		size_t apply_payloads(
			const RNS::Bytes& payload,
			int64_t now_ms = -1,
			int64_t max_future_ms = DEFAULT_MAX_FUTURE_MS
		);

		/*
		Encode a list of §5.3 Operation payloads as a batch (§11.1): a
		MessagePack array of already-signed payload byte-strings, suitable
		for publishing as one bulk sync message. Inverse of apply_payloads.
		*/
		static RNS::Bytes pack_payloads(const Vector<RNS::Bytes>& operation_payloads);

		/*
		Direct-link Delta push inbound seam (§11, work doc #16 Phase 4a).

		Apply one Link-request payload — a raw §5.3 Delta, or a §11.1 batch
		of them (tried in that order; the two shapes are unambiguous) — and
		return the ack: a MessagePack map {"applied": n}. Every outcome yields
		an ack (even 0), so a pusher can distinguish "node refused (kept in
		its outbox)" from "request lost (retry)". Garbage and internal errors
		ack 0; this method never throws — a request handler must not crash on
		arbitrary bytes.

		This is the entire body an MCU firmware's request handler needs:
		register it on the dacar.sync.v1 destination (Naming.h) and feed it
		the request bytes; verify-on-ingest authenticates each Delta by the
		issuer's signature, so the transport adds no trust.
		*/
		RNS::Bytes handle_push(
			const RNS::Bytes& request,
			int64_t now_ms = -1,
			int64_t max_future_ms = DEFAULT_MAX_FUTURE_MS
		);

		/*
		Encode the push ack: a MessagePack map {"applied": n}. Byte-identical
		to the Python/JS acks (fixmap | fixstr "applied" | integer).
		*/
		static RNS::Bytes pack_ack(size_t applied);

	private:
		StateVector& _state;
		KeyResolver _resolver;

	};

}
