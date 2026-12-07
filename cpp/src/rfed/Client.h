/*
 * rfed — the RFed standard v3 channel client: one link, hello-gated session,
 * subscribe, publish, live delivery, and pull against a federation node.
 *
 * Speaks RFed standard v3 (RFed.md, spec/RFed.md in jrl290/RFed), mirroring
 * the Python `rfed.client.RFedClient` and the JavaScript `@reticulum/rfed`
 * 0.11 client:
 *
 *   - §2    the node announces one destination, `rfed.link`, whose app_data
 *           is `[name, cost | nil, version, backup]`;
 *   - §3.1  connect() opens one link to it and identifies with the device
 *           identity (the Device Address's identity);
 *   - §3.2  hello() gates the session — the node refuses everything else
 *           with `no_hello` until the hello is answered `[true]`;
 *   - §4.1  subscribe_raw()/unsubscribe() ride the held link;
 *   - §4.2  publish_raw() packs the RTID prelude, stamps the post at the
 *           announced cost, and sends `/channel/publish`;
 *   - §3.4  live deliveries arrive as `/channel/delivery` requests on the
 *           held link; the client answers `[true]` (proof of delivery),
 *           `[false, "invalid"]` for an unreadable post, or — by the
 *           application callback's return — `[false, "failed"]`, which
 *           leaves the post queued on the node for the next pull;
 *   - §4.4  pull() drains the queued posts page by page;
 *   - §3.6  close() drops the link (a registration with nothing in it ends
 *           at the node with the link).
 *
 * The generic LXMF-tail decode path is not part of this port yet (see
 * Blob.h) — raw channels only, which is what Dacar's §11.1.1 compact Delta
 * format rides.
 *
 * RNS-transport-dependent: needs a running RNS::Reticulum. Construction is
 * offline-safe — the link is opened inside connect().
 *
 * Threading model: microReticulum's callbacks are plain function pointers and
 * the MCU deployment pumps the stack from one thread (reticulum.loop()), so
 * request/link bookkeeping is single-flight process-wide state — do not run
 * concurrent client flows (matches the RnsChallenge transport model).
 *
 * Wire parity: Python clients umsgpack-encode `bytes` request values as
 * msgpack `bin`, and the node umsgpack-encodes structured responses, so this
 * client bin-wraps raw-byte request payloads and packs/unpacks msgpack
 * structures itself.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include "Blob.h"
#include "Channel.h"
#include "Constants.h"
#include "Stamp.h"

#include "microReticulum/Link.h"
#include "microReticulum/Reticulum.h"

#include <functional>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace RFed {

	// A §3.3 refusal: the node (or this client, for a local pre-check)
	// answered `[false, reason]`. What threw is always a loud failure — a
	// refused session or post must never be mistaken for a synced one.
	class Refused : public std::runtime_error {
	public:
		Refused(const std::string& reason, const std::string& request)
			: std::runtime_error(request + " refused: " + reason), reason(reason) {}
		Refused(const std::string& reason)
			: std::runtime_error("refused: " + reason), reason(reason) {}
		std::string reason;
	};

	// The app_data of a node's link announce (RFed.md §2): a msgpack array
	// `[bin name, uint | nil cost, uint version, bool backup]`. `cost` is the
	// stamp cost of a channel post, `nil` when the node asks none.
	struct NodeAnnounce {
		std::string name;
		bool has_stamp_cost = false;
		size_t stamp_cost = 0;
		uint64_t version = 0;
		bool backup = false;

		// A device of this standard uses only nodes that announce its version.
		bool usable() const { return version == VERSION; }
	};

	// Decode a node announce app_data. Throws std::invalid_argument on
	// anything the standard does not describe.
	NodeAnnounce decode_node_announce(const RNS::Bytes& app_data);

	// The §3.2 hello answer, as far as this client reads it: acceptance and
	// the VIP's own stamp cost of a post (position 6; `nil` — has_vip_cost
	// false — means the announced cost applies). The channel/Distro/relay/
	// waiting lists are opaque to the client. A refusal decodes to ok=false
	// with the node's `reason`.
	struct HelloAnswer {
		bool ok = false;
		bool has_vip_cost = false;
		size_t vip_cost = 0;
		std::string reason;   // the refusal reason when ok is false
	};

	// Decode a §3.2 hello answer. Throws std::invalid_argument on a form the
	// standard does not describe (a `[false, reason]` refusal decodes fine).
	HelloAnswer decode_hello_answer(const RNS::Bytes& answer);

	// Decode a `[true]` acceptance. Throws Refused with the node's reason on
	// `[false, reason]`, and std::invalid_argument on a form the standard
	// does not describe.
	void decode_accepted(const RNS::Bytes& answer);

	// One page of a §4.4 pull response: the queued posts of a channel, each
	// the EC-encrypted raw post served verbatim (prelude and all — the node
	// never reads posts). Repeat while `more` to drain the queue.
	struct PullPage {
		std::vector<RNS::Bytes> posts;
		bool more = false;
	};

	// Decode a §4.4 pull answer (`[true, [bin post, ...], bool more]`).
	// Throws std::invalid_argument on a form the standard does not describe.
	PullPage decode_pull_page(const RNS::Bytes& answer);

	// A decoded §3.4 delivery push: `[bin(16) channel, bin post]`, split.
	struct ChannelDelivery {
		RNS::Bytes channel_hash;
		RNS::Bytes post;
	};

	// Decode a §3.4 delivery push's request data. Throws
	// std::invalid_argument on a form the standard does not describe (the
	// push is answered `[false, "invalid"]`).
	ChannelDelivery decode_channel_delivery(const RNS::Bytes& data);

	// -- request packers (the msgpack value Reticulum carries as the request
	// data; exposed for wire-shape tests against the canonical vectors) --

	// §3.2: `[bool active, uint since or nil]` — since is always nil from
	// this client (backup-since hello is not part of the port yet).
	RNS::Bytes pack_hello_request(bool active);

	// §4.1: `[bin(16) channel, bool wake]`.
	RNS::Bytes pack_subscribe_request(const RNS::Bytes& channel_hash, bool wake);

	// §4.1: `bin(16)` channel.
	RNS::Bytes pack_unsubscribe_request(const RNS::Bytes& channel_hash);

	// §4.2: `[bin(16) channel, bin post, bin(32) stamp or nil]` — an empty
	// `stamp` packs as nil (a missing stamp is worth 0, §4.2).
	RNS::Bytes pack_publish_request(
		const RNS::Bytes& channel_hash,
		const RNS::Bytes& post,
		const RNS::Bytes& stamp
	);

	// The §3.4 push answers, already msgpack-encoded as the request handler's
	// response payload.
	RNS::Bytes pack_delivery_accepted();       // `[true]` — proof of delivery
	RNS::Bytes pack_delivery_failed();         // `[false, "failed"]` — keep queued
	RNS::Bytes pack_delivery_invalid();        // `[false, "invalid"]` — unreadable

	// The §3.4 on_message callback: on_message(channel_name, sender_pub,
	// payload) → keep. The payload is the carried inner format's own tail
	// after the RTID prelude (e.g. the Dacar §5.3 Delta). Returning false —
	// or throwing — refuses the push: the node keeps the post queued for the
	// next pull (defer, never drop). Returning true is the proof of delivery.
	using MessageCallback =
		std::function<bool(const std::string&, const RNS::Bytes&, const RNS::Bytes&)>;

	/*
	A rfed channel client. One client per process (see the threading-model
	note in the header docs).
	*/
	class RFedClient {

	public:
		RFedClient(RNS::Identity& identity, RNS::Reticulum& reticulum);
		~RFedClient();

		RFedClient(const RFedClient&) = delete;
		RFedClient& operator = (const RFedClient&) = delete;

		/*
		A channel's derived identity and channel hash (cached by name).
		*/
		const Channel& channel(const std::string& name);

		/*
		The newest announce of `node_link_address` from the path table
		(RFed.md §2). Returns false when no announce has been heard (or its
		app_data is unreadable). A device uses only usable() announces.
		*/
		bool heard_node(const RNS::Bytes& node_link_address, NodeAnnounce& out) const;

		/*
		The announce of the connected node (set by connect()). Invalid when no
		session is held.
		*/
		const NodeAnnounce& node_announce() const { return _announce; }

		/*
		The stamp cost a post is stamped at: the hello's VIP cost when the
		node told one (§3.2 position 6), otherwise the announced cost.
		Returns false when no session is held or the node asks no cost.
		*/
		bool stamp_cost(size_t& out_cost) const;

		/*
		Open the v3 session to a node (§3.1): resolve the path, build the
		`rfed.link` destination, open the link, and identify on it with the
		device identity. Registers the §3.4 delivery handler so the node's
		pushes are served from the moment the link comes up. An earlier link
		of this client is closed first. Throws std::runtime_error when the
		path or the link does not come up, and Refused (version mismatch) via
		usable() checks is left to the caller — read node_announce() after
		connect().
		*/
		void connect(const RNS::Bytes& node_link_address);

		// Whether a link session to a node is held (§3.1).
		bool connected() const;

		/*
		Send the §3.2 hello: `[bool active, uint since or nil]`. The answer's
		`[true]` gates every later request — until then the node refuses the
		session with `no_hello`. A silent registration (active=false, §7.2) is
		sent nothing by the node. Throws Refused with the node's reason
		(e.g. `no_backup`) and std::runtime_error when no session is held or
		the link died.
		*/
		HelloAnswer hello(bool active = true);

		/*
		Subscribe to a channel in raw mode (§4.1): `[channel, wake]`. `wake`
		true wakes the device for a post it could not be given live (§6.1).
		Throws Refused (e.g. `not_allowed`, `no_hello`) on refusal.
		*/
		bool subscribe_raw(const std::string& channel_name, bool wake = false);

		/*
		Remove a subscription (§4.1): `channel`. Answers `[true]` also when
		there was nothing to end. Throws Refused on refusal.
		*/
		bool unsubscribe(const std::string& channel_name);

		/*
		Publish the application's own bytes to a channel (§4.2): packed behind
		the RTID prelude (pack_raw_post), stamped at stamp_cost() when the
		node asks one, and sent as `[channel, post, stamp or nil]`. True when
		the node took it (`[true]`). Throws Refused (`stamp_invalid` — ask the
		network for the node's announce before stamping another post, the cost
		may have changed; `too_large`; `is_distro`) and std::runtime_error
		when no session is held.
		*/
		bool publish_raw(const std::string& channel_name, const RNS::Bytes& payload);

		/*
		Pull one page of the posts queued for the device under a channel
		(§4.4): the node takes them off its queue once the page has arrived.
		Repeat while page.more to drain. Throws Refused /
		std::runtime_error like the other requests.
		*/
		PullPage pull(const std::string& channel_name);

		/*
		Set the §3.4 live-delivery handler (see MessageCallback). Without a
		handler every push is answered `[false, "failed"]` and the post stays
		queued on the node for the next pull — set one before expecting live
		fanout.
		*/
		void on_message(MessageCallback callback);

		/*
		Close the session: drop the link (§3.6 — a registration with nothing
		in it ends at the node with the link). Idempotent.
		*/
		void close();

	private:
		RNS::Identity _identity;
		RNS::Reticulum& _reticulum;
		std::map<std::string, Channel> _channels;
		RNS::Destination _destination;
		RNS::Link _link;
		RNS::Bytes _node_link_address;
		NodeAnnounce _announce;
		bool _has_vip_cost = false;
		size_t _vip_cost = 0;
		bool _served = false;   // the §3.2 hello answered [true]
		MessageCallback _message_callback;

		RNS::Link _establish_link(const RNS::Destination& destination, double timeout);
		RNS::Bytes _request(
			const char* path,
			const RNS::Bytes& data,
			double timeout
		);

		// The §3.4 push, trampolined from the destination's request handler.
		// Returns the already-msgpack-encoded answer bytes.
		RNS::Bytes _handle_delivery(const RNS::Bytes& data);

		// Reverse lookup for the §3.4 push dispatch; empty when unknown.
		std::string _name_of(const RNS::Bytes& channel_hash) const;

		friend RNS::Bytes rfed_delivery_trampoline(
			const RNS::Bytes& path,
			const RNS::Bytes& data,
			const RNS::Bytes& request_id,
			const RNS::Bytes& link_id,
			const RNS::Identity& remote_identity,
			double requested_at
		);
	};

}
