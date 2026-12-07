/*
 * rfed — the RFed standard v3 wire-format constants.
 *
 * Mirrors the canonical RFed.md v3 standard ("the standard", spec/RFed.md in
 * jrl290/RFed) and the Python `rfed.constants` module. These values are
 * protocol-invariant: any change silently breaks interoperability with the
 * Python `rfed` package and the JavaScript `@reticulum/rfed` client.
 *
 * This tree is deliberately standalone — it depends only on microReticulum
 * (and MsgPack for the client's request envelopes), never on the Dacar
 * library — so it can be lifted into its own PlatformIO/CMake library the
 * same way the Python client was spun out of Dacar as the `rfed` package.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <cstddef>
#include <cstdint>

namespace RFed {

	// The 4-byte ASCII magic prefixing the RTID source-identity prelude inside
	// the channel EC envelope. Not length-prefixed, not little-endian.
	constexpr const char* MAGIC_RTID = "RTID";

	// Length of the RTID magic prelude.
	constexpr size_t MAGIC_LENGTH = 4;

	// Length of an Identity public-key bundle (X25519 ‖ Ed25519).
	constexpr size_t PUBLIC_KEY_LENGTH = 64;

	// Byte length of the full RTID prelude: magic(4) ‖ sender_pub(64).
	constexpr size_t PRELUDE_LENGTH = MAGIC_LENGTH + PUBLIC_KEY_LENGTH;

	// Length of a 16-byte channel/destination hash.
	constexpr size_t HASH_LENGTH = 16;

	// The RFed standard version this client speaks. A device uses only nodes
	// whose announce says this version (RFed.md §2).
	constexpr uint64_t VERSION = 3;

	// The node's one RFed destination, under the node identity: links only
	// ("heavy link for heavy use", RFed.md §2). Everything a device asks of a
	// node travels on one Reticulum link to it (§3).
	constexpr const char* APP_NAME = "rfed";
	constexpr const char* LINK_ASPECT = "link";

	// Request paths served on the link (RFed.md §3.3). A request is a
	// Reticulum link request: a path, and one msgpack value as data.
	constexpr const char* HELLO_PATH = "/hello";
	constexpr const char* CHANNEL_SUBSCRIBE_PATH = "/channel/subscribe";
	constexpr const char* CHANNEL_UNSUBSCRIBE_PATH = "/channel/unsubscribe";
	constexpr const char* CHANNEL_PUBLISH_PATH = "/channel/publish";
	constexpr const char* CHANNEL_PULL_PATH = "/channel/pull";

	// The node's push of a new post to a device holding its link (RFed.md
	// §3.4). The device's `[true]` answer is the proof of delivery; a refusal
	// (`[false, reason]`) leaves the post queued for the next pull.
	constexpr const char* CHANNEL_DELIVERY_PATH = "/channel/delivery";

	// Proof-of-work stamp expansion rounds for rfed channel post stamps: the
	// workblock of a post's stamp is 16 blocks of 256 bytes each (RFed.md
	// §4.2). Bumping it silently invalidates every stamp — a protocol-version
	// bump, never a patch.
	constexpr size_t STAMP_EXPAND_ROUNDS = 16;

	// Size in bytes of an rfed post stamp (an LXMF stamp).
	constexpr size_t STAMP_SIZE = 32;

	// A post of more bytes than this is refused `too_large` (RFed.md §4.2).
	constexpr size_t POST_BYTES = 1000000;

	// Refusal reasons a node answers a device request with (RFed.md §3.3);
	// the ones this client surfaces as exceptions.
	constexpr const char* REFUSAL_NO_IDENTITY = "no_identity";
	constexpr const char* REFUSAL_NO_HELLO = "no_hello";
	constexpr const char* REFUSAL_INVALID = "invalid";
	constexpr const char* REFUSAL_FAILED = "failed";
	constexpr const char* REFUSAL_STAMP_INVALID = "stamp_invalid";
	constexpr const char* REFUSAL_TOO_LARGE = "too_large";

	// Default request round-trip timeout in seconds.
	constexpr double DEFAULT_REQUEST_TIMEOUT = 15.0;

	// Default link establishment timeout in seconds.
	constexpr double DEFAULT_ESTABLISH_TIMEOUT = 15.0;

	// Default path-request wait timeout in seconds.
	constexpr double DEFAULT_PATH_TIMEOUT = 15.0;

	// Extra slack beyond the RNS request timeout before the client gives up,
	// so a response arriving a hair after RNS's own timeout is still
	// collected.
	constexpr double DEFAULT_TIMEOUT_GRACE = 2.0;

}
