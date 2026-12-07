/*
 * rfed — the RTID prelude and raw-post framing.
 *
 * A raw channel post is what an application publishes and what the node
 * stores, syncs, and fans out verbatim — rfed never decrypts or inspects it
 * (RFed.md §4.2: posts are opaque to the node). The v3 wire carries the post
 * inside the /channel/publish request (`[channel, post, stamp]`) and inside
 * the §3.4 delivery push (`[channel, post]`) as msgpack bin values, so there
 * is no concatenated wire frame to split any more — the request packers in
 * Client.h build those arrays.
 *
 * What remains here is the source-identity prelude convention shared by the
 * raw-post packer (`pack_raw_post`, §4.2) and by Dacar's §11.1.1 compact
 * Delta format: `post` decrypts to
 *
 *     plaintext = "RTID"(4) ‖ sender_identity_pub(64) ‖ inner payload
 *
 * The inner payload after the prelude is a private agreement between
 * publishers and subscribers of a channel (keyed by `channel_hash`).
 *
 * The generic LXMF-tail channel-message codec (rfed-python's
 * `rfed.blob.wrap_channel_message`) is not part of this C++ port yet — the
 * launch consumer (Dacar's §11.1.1 compact Delta format) carries a raw Delta
 * in place of the LXMF tail and only needs the prelude primitives below.
 * Port the LXMF tail alongside `LxmfMessage` when the spin-out library needs
 * the full surface.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include "Constants.h"

#include "microReticulum/Bytes.h"

namespace RFed {

	// A packed raw channel post and its §4.2 stamp — the parts the
	// /channel/publish request carries as `[channel, post, stamp]`. Mirrors
	// the Python rfed `PackedPost`. `stamp` is empty when no stamp was made
	// (the node asks no cost).
	struct PackedPost {
		RNS::Bytes channel_hash;
		RNS::Bytes post;
		RNS::Bytes stamp;
	};

	/*
	Verify the RTID prelude of a decrypted channel-post plaintext and split
	off the sender's public-key bundle: `plaintext` must start with magic
	"RTID" followed by the 64-byte sender public key. Returns the remainder
	(the inner format's own tail) and writes the sender bundle to
	`sender_pub`. Throws std::invalid_argument on short plaintext or magic
	mismatch — receivers MUST refuse posts without "RTID".
	*/
	RNS::Bytes verify_rtid_prelude(
		const RNS::Bytes& plaintext,
		RNS::Bytes& sender_pub
	);

}
