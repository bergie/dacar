/*
 * rfed — the RTID prelude implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Blob.h"

#include <cstring>
#include <stdexcept>

namespace RFed {

	RNS::Bytes verify_rtid_prelude(const RNS::Bytes& plaintext, RNS::Bytes& sender_pub) {
		if (plaintext.size() < PRELUDE_LENGTH) {
			throw std::invalid_argument(
				"rfed prelude plaintext too short: " + std::to_string(plaintext.size()) + " bytes"
			);
		}
		if (memcmp(plaintext.data(), MAGIC_RTID, MAGIC_LENGTH) != 0) {
			throw std::invalid_argument("rfed prelude magic mismatch: expected \"RTID\"");
		}
		sender_pub = plaintext.mid(MAGIC_LENGTH, PUBLIC_KEY_LENGTH);
		return plaintext.mid(PRELUDE_LENGTH);
	}

}
