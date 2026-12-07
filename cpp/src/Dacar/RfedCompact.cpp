/*
 * Dacar: Decentralized Access Control for Reticulum.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "RfedCompact.h"

#include <stdexcept>

namespace Dacar {

	RFed::PackedPost wrap_dacar_delta(
		const RNS::Identity& channel_identity,
		const RNS::Identity& sender_identity,
		const RNS::Bytes& delta,
		size_t stamp_cost
	) {
		RFed::PackedPost packed;
		packed.channel_hash = channel_identity.hash();
		packed.post = RFed::pack_raw_post(channel_identity, sender_identity, delta);
		if (stamp_cost > 0) {
			packed.stamp = RFed::generate_channel_stamp(packed.channel_hash, packed.post, stamp_cost);
		}
		return packed;
	}

	DecodedDacarDelta unwrap_dacar_delta(
		const RNS::Bytes& inner_blob,
		const RNS::Identity& channel_identity
	) {
		const RNS::Bytes plaintext = channel_identity.decrypt(inner_blob);
		if (!plaintext) {
			throw std::invalid_argument(
				"rfed inner_blob EC-decryption failed (wrong channel?)"
			);
		}
		RNS::Bytes sender_pub;
		const RNS::Bytes delta = RFed::verify_rtid_prelude(plaintext, sender_pub);

		DecodedDacarDelta decoded;
		decoded.delta = delta;
		decoded.sender_pub = sender_pub;
		decoded.sender_identity = RNS::Identity(false);
		decoded.sender_identity.load_public_key(sender_pub);
		return decoded;
	}

}
