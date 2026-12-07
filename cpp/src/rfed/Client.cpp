/*
 * rfed — the RFed standard v3 channel client implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Client.h"

#include "microReticulum/Log.h"
#include "microReticulum/Transport.h"
#include "microReticulum/Utilities/OS.h"

#include <MsgPack.h>

#include <stdexcept>

namespace RFed {

	// -- msgpack helpers (Python bytes wire parity) ---------------------------------

	namespace {

		RNS::Bytes bin_wrap(const RNS::Bytes& payload) {
			MsgPack::Packer p;
			p.packBinary(payload.data(), payload.size());
			return RNS::Bytes(p.data(), p.size());
		}

	} // namespace

	// -- request packers --------------------------------------------------------------

	RNS::Bytes pack_hello_request(bool active) {
		// §3.2: [bool active, uint since or nil]; this client always sends a
		// nil since (the backup-since hello, §7.3, is not part of the port).
		MsgPack::Packer p;
		p.packArraySize(2);
		p.packBool(active);
		p.packNil();
		return RNS::Bytes(p.data(), p.size());
	}

	RNS::Bytes pack_subscribe_request(const RNS::Bytes& channel_hash, bool wake) {
		// §4.1: [bin(16) channel, bool wake].
		MsgPack::Packer p;
		p.packArraySize(2);
		p.packBinary(channel_hash.data(), channel_hash.size());
		p.packBool(wake);
		return RNS::Bytes(p.data(), p.size());
	}

	RNS::Bytes pack_unsubscribe_request(const RNS::Bytes& channel_hash) {
		return bin_wrap(channel_hash);
	}

	RNS::Bytes pack_publish_request(
		const RNS::Bytes& channel_hash,
		const RNS::Bytes& post,
		const RNS::Bytes& stamp
	) {
		MsgPack::Packer p;
		p.packArraySize(3);
		p.packBinary(channel_hash.data(), channel_hash.size());
		p.packBinary(post.data(), post.size());
		if (stamp.size() == 0) {
			p.packNil(); // a missing stamp is worth 0 (§4.2)
		}
		else {
			p.packBinary(stamp.data(), stamp.size());
		}
		return RNS::Bytes(p.data(), p.size());
	}

	RNS::Bytes pack_delivery_accepted() {
		MsgPack::Packer p;
		p.packArraySize(1);
		p.packBool(true);
		return RNS::Bytes(p.data(), p.size());
	}

	RNS::Bytes pack_delivery_failed() {
		MsgPack::Packer p;
		p.packArraySize(2);
		p.packBool(false);
		p.pack(REFUSAL_FAILED);
		return RNS::Bytes(p.data(), p.size());
	}

	RNS::Bytes pack_delivery_invalid() {
		MsgPack::Packer p;
		p.packArraySize(2);
		p.packBool(false);
		p.pack(REFUSAL_INVALID);
		return RNS::Bytes(p.data(), p.size());
	}

	// -- response decoders --------------------------------------------------------------

	NodeAnnounce decode_node_announce(const RNS::Bytes& app_data) {
		if (!app_data) {
			throw std::invalid_argument("announce app_data is empty");
		}
		MsgPack::Unpacker u;
		if (!u.feed(app_data.data(), app_data.size()) || !u.isArray()) {
			throw std::invalid_argument("announce app_data is not a msgpack array");
		}
		const size_t count = u.unpackArraySize();
		if (count != 4) {
			throw std::invalid_argument("announce app_data is not [name, cost, version, backup]");
		}
		NodeAnnounce announce;
		if (!u.isStr()) {
			throw std::invalid_argument("announce name is not a str");
		}
		announce.name = u.unpackString();
		if (u.isNil()) {
			u.unpackNil(); // the node asks no cost
		}
		else if (u.isUInt()) {
			uint64_t cost = 0;
			if (!u.deserialize(cost)) {
				throw std::invalid_argument("announce cost is not a uint");
			}
			announce.has_stamp_cost = true;
			announce.stamp_cost = (size_t)cost;
		}
		else {
			throw std::invalid_argument("announce cost is neither uint nor nil");
		}
		if (!u.isUInt()) {
			throw std::invalid_argument("announce version is not a uint");
		}
		if (!u.deserialize(announce.version)) {
			throw std::invalid_argument("announce version is not a uint");
		}
		if (!u.isBool()) {
			throw std::invalid_argument("announce backup is not a bool");
		}
		announce.backup = u.unpackBool();
		return announce;
	}

	namespace {

		// A refusal's reason: the str at `[false, reason]`'s position 1 — the
		// unpacker stands there after answer_accepts consumed the header and
		// the bool. "" when absent/garbled (the node's own bad form).
		std::string refusal_reason(MsgPack::Unpacker& u) {
			if (u.isStr()) {
				return u.unpackString();
			}
			return std::string();
		}

		bool answer_accepts(const RNS::Bytes& answer, MsgPack::Unpacker& u, std::string& reason) {
			if (!answer) {
				throw std::runtime_error("no answer came back");
			}
			if (!u.feed(answer.data(), answer.size()) || !u.isArray()) {
				throw std::invalid_argument("the answer is not a msgpack array");
			}
			if (u.unpackArraySize() < 1 || !u.isBool()) {
				throw std::invalid_argument("the answer does not start with a bool");
			}
			const bool ok = u.unpackBool();
			if (!ok) {
				reason = refusal_reason(u);
			}
			return ok;
		}

	} // namespace

	HelloAnswer decode_hello_answer(const RNS::Bytes& answer) {
		HelloAnswer hello;
		MsgPack::Unpacker u;
		std::string reason;
		if (!answer_accepts(answer, u, reason)) {
			hello.reason = reason;
			return hello;
		}
		// The answer's positions 1..6 (§3.2): the channels, Distros, relays and
		// waiting lists (opaque here), then the LXMF count, then the VIP's own
		// cost of a post (nil: the announced cost applies).
		for (int i = 0; i < 4; i++) {
			if (!u.isArray()) {
				throw std::invalid_argument("the hello answer list is malformed");
			}
			u.unpackArraySize();
		}
		if (!u.isUInt()) {
			throw std::invalid_argument("the hello answer's LXMF count is not a uint");
		}
		uint64_t lxmf_held = 0;
		if (!u.deserialize(lxmf_held)) {
			throw std::invalid_argument("the hello answer's LXMF count is not a uint");
		}
		(void)lxmf_held;
		if (u.isNil()) {
			u.unpackNil(); // the announced cost applies
		}
		else if (u.isUInt()) {
			uint64_t vip_cost = 0;
			if (!u.deserialize(vip_cost)) {
				throw std::invalid_argument("the hello answer's VIP cost is not a uint");
			}
			hello.has_vip_cost = true;
			hello.vip_cost = (size_t)vip_cost;
		}
		else {
			throw std::invalid_argument("the hello answer's VIP cost is neither uint nor nil");
		}
		hello.ok = true;
		return hello;
	}

	void decode_accepted(const RNS::Bytes& answer) {
		MsgPack::Unpacker u;
		std::string reason;
		if (!answer_accepts(answer, u, reason)) {
			throw Refused(reason.empty() ? REFUSAL_INVALID : reason);
		}
	}

	PullPage decode_pull_page(const RNS::Bytes& answer) {
		PullPage page;
		MsgPack::Unpacker u;
		std::string reason;
		if (!answer_accepts(answer, u, reason)) {
			throw Refused(reason.empty() ? REFUSAL_INVALID : reason);
		}
		// The answer's positions (§4.4): the queued posts, then the more flag.
		if (!u.isArray()) {
			throw std::invalid_argument("the pull answer's posts are not a list");
		}
		const size_t posts = u.unpackArraySize();
		page.posts.reserve(posts);
		for (size_t i = 0; i < posts; i++) {
			if (!u.isBin()) {
				throw std::invalid_argument("a pulled post is not a bin");
			}
			MsgPack::bin_t<uint8_t> post;
			if (!u.deserialize(post)) {
				throw std::invalid_argument("a pulled post could not be read");
			}
			page.posts.push_back(RNS::Bytes(post.data(), post.size()));
		}
		if (!u.isBool()) {
			throw std::invalid_argument("the pull answer's more flag is not a bool");
		}
		page.more = u.unpackBool();
		return page;
	}

	ChannelDelivery decode_channel_delivery(const RNS::Bytes& data) {
		if (!data) {
			throw std::invalid_argument("the delivery push data is empty");
		}
		MsgPack::Unpacker u;
		if (!u.feed(data.data(), data.size()) || !u.isArray() || u.unpackArraySize() != 2) {
			throw std::invalid_argument("the delivery push is not [channel, post]");
		}
		if (!u.isBin()) {
			throw std::invalid_argument("the delivery push's channel is not a bin");
		}
		MsgPack::bin_t<uint8_t> channel_hash;
		if (!u.deserialize(channel_hash) || channel_hash.size() != HASH_LENGTH) {
			throw std::invalid_argument("the delivery push's channel is not bin(16)");
		}
		if (!u.isBin()) {
			throw std::invalid_argument("the delivery push's post is not a bin");
		}
		MsgPack::bin_t<uint8_t> post;
		if (!u.deserialize(post)) {
			throw std::invalid_argument("the delivery push's post could not be read");
		}
		ChannelDelivery delivery;
		delivery.channel_hash = RNS::Bytes(channel_hash.data(), channel_hash.size());
		delivery.post = RNS::Bytes(post.data(), post.size());
		return delivery;
	}

	// -- single-flight request bookkeeping ----------------------------------------------

	namespace {

		/*
		The Link request callbacks are plain function pointers; the
		single-threaded pump model means at most one client flow is in
		flight per process (mirrors RnsChallenge).
		*/
		volatile bool _request_done = false;
		volatile bool _request_ok = false;
		RNS::Bytes _request_response;

		void on_request_response(const RNS::RequestReceipt& receipt) {
			_request_response = const_cast<RNS::RequestReceipt&>(receipt).get_response();
			_request_ok = true;
			_request_done = true;
		}

		void on_request_failed(const RNS::RequestReceipt& receipt) {
			(void)receipt;
			_request_ok = false;
			_request_done = true;
		}

		volatile bool _link_established = false;
		volatile bool _link_closed = false;

		void on_link_established(RNS::Link& link) {
			(void)link;
			_link_established = true;
		}

		void on_link_closed(RNS::Link& link) {
			(void)link;
			_link_closed = true;
		}

		/*
		The §3.4 delivery push is served through a plain function pointer, so
		the process-wide client dispatches it (one client per node — the MCU
		deployment model). Registered on the OUT destination the link was
		opened to: Reticulum serves a request on a link from the handlers of
		that destination (RFed.md §3.4).
		*/
		RFedClient* _active_client = nullptr;

	} // namespace

	RNS::Bytes rfed_delivery_trampoline(
		const RNS::Bytes& path,
		const RNS::Bytes& data,
		const RNS::Bytes& request_id,
		const RNS::Bytes& link_id,
		const RNS::Identity& remote_identity,
		double requested_at
	) {
		(void)path;
		(void)request_id;
		(void)link_id;
		(void)remote_identity;
		(void)requested_at;
		if (_active_client != nullptr) {
			return _active_client->_handle_delivery(data);
		}
		return pack_delivery_failed();
	}

	// -- client -----------------------------------------------------------------------------

	RFedClient::RFedClient(RNS::Identity& identity, RNS::Reticulum& reticulum)
		: _identity(identity), _reticulum(reticulum),
		  _destination(RNS::Type::NONE), _link(RNS::Type::NONE) {
		_active_client = this;
	}

	RFedClient::~RFedClient() {
		close();
		if (_active_client == this) {
			_active_client = nullptr;
		}
	}

	const Channel& RFedClient::channel(const std::string& name) {
		auto found = _channels.find(name);
		if (found != _channels.end()) {
			return found->second;
		}
		const Channel derived = derive_channel(name);
		found = _channels.emplace(name, derived).first;
		return found->second;
	}

	bool RFedClient::heard_node(const RNS::Bytes& node_link_address, NodeAnnounce& out) const {
		const RNS::Bytes app_data = RNS::Identity::recall_app_data(node_link_address);
		if (!app_data) {
			return false;
		}
		try {
			out = decode_node_announce(app_data);
		}
		catch (const std::invalid_argument&) {
			return false; // an announce the standard does not describe is ignored
		}
		return true;
	}

	bool RFedClient::stamp_cost(size_t& out_cost) const {
		if (_node_link_address.size() == 0) {
			return false;
		}
		if (_has_vip_cost) {
			// §3.2 position 6: the VIP's own cost of a post, with 0 for "no
			// stamp asked".
			out_cost = _vip_cost;
			return true;
		}
		if (_announce.has_stamp_cost) {
			out_cost = _announce.stamp_cost;
			return true;
		}
		return false;
	}

	RNS::Link RFedClient::_establish_link(const RNS::Destination& destination, double timeout) {
		// A LINKREQUEST to a destination with no known route is broadcast and
		// silently dropped by multi-hop peers, so settle the path first:
		// send a path? request and pump until the node's path-response
		// announce populates the path table (rngit await_path pattern).
		if (!RNS::Transport::has_path(destination.hash())) {
			RNS::Transport::request_path(destination.hash());
			const double path_deadline = RNS::Utilities::OS::time() + DEFAULT_PATH_TIMEOUT;
			while (!RNS::Transport::has_path(destination.hash())) {
				_reticulum.loop();
				if (RNS::Utilities::OS::time() > path_deadline) {
					throw std::runtime_error(
						"no path to " + destination.hash().toHex() +
						" could be resolved (is the rfed node announcing and reachable?)"
					);
				}
				RNS::Utilities::OS::sleep(0.02);
			}
		}
		_link_established = false;
		_link_closed = false;
		RNS::Link link(destination, on_link_established, on_link_closed);
		const double deadline = RNS::Utilities::OS::time() + timeout;
		while (!_link_established) {
			_reticulum.loop();
			if (_link_closed) {
				throw std::runtime_error(
					"rfed link to " + destination.hash().toHex() + " was torn down while establishing"
				);
			}
			if (RNS::Utilities::OS::time() > deadline) {
				if (link && link.status() != RNS::Type::Link::CLOSED) {
					link.teardown();
				}
				throw std::runtime_error(
					"rfed link to " + destination.hash().toHex() + " not established"
				);
			}
			RNS::Utilities::OS::sleep(0.02);
		}
		return link;
	}

	RNS::Bytes RFedClient::_request(
		const char* path,
		const RNS::Bytes& data,
		double timeout
	) {
		if (!_link || _link.status() != RNS::Type::Link::ACTIVE) {
			throw std::runtime_error("the rfed session holds no link: connect first");
		}
		_request_response.clear();
		_request_done = false;
		_request_ok = false;
		const RNS::RequestReceipt receipt = _link.request(
			RNS::Bytes(path),
			data,
			on_request_response,
			on_request_failed,
			nullptr,
			timeout
		);
		if (!receipt) {
			throw std::runtime_error("Reticulum did not send the request"); // could not send
		}
		const double deadline = RNS::Utilities::OS::time() + timeout + DEFAULT_TIMEOUT_GRACE;
		while (!_request_done) {
			_reticulum.loop();
			if (_link_closed || _link.status() != RNS::Type::Link::ACTIVE) {
				throw std::runtime_error("the rfed link closed before the answer came");
			}
			if (RNS::Utilities::OS::time() > deadline) {
				throw std::runtime_error("the rfed request timed out"); // timed out
			}
			RNS::Utilities::OS::sleep(0.02);
		}
		if (!_request_ok) {
			throw std::runtime_error("the rfed request failed");
		}
		return _request_response;
	}

	void RFedClient::connect(const RNS::Bytes& node_link_address) {
		if (!node_link_address || node_link_address.size() != HASH_LENGTH) {
			throw std::invalid_argument("a node's link address is 16 bytes");
		}
		close();
		_node_link_address = RNS::Bytes(node_link_address);

		// The announce is read when the node is heard: cost and version come
		// from it (§2). A stale table entry is fine — the announce read is
		// best-effort here, publish_raw() re-checks the cost on stamp_invalid.
		NodeAnnounce announce;
		if (heard_node(_node_link_address, announce)) {
			_announce = announce;
		}

		const RNS::Identity node_identity = RNS::Identity::recall(_node_link_address);
		if (!node_identity) {
			const std::string hex = _node_link_address.toHex();
			_node_link_address.clear();
			throw std::runtime_error(
				"rfed node identity unknown for " + hex + "; wait for its announce"
			);
		}
		_destination = RNS::Destination(
			node_identity, RNS::Type::Destination::OUT, RNS::Type::Destination::SINGLE,
			APP_NAME, LINK_ASPECT
		);
		if (_destination.hash() != _node_link_address) {
			_node_link_address.clear();
			throw std::invalid_argument("the address is not an rfed.link destination");
		}
		// The node's pushes are requests on the device's own link (§3.4).
		_destination.register_request_handler(
			RNS::Bytes(CHANNEL_DELIVERY_PATH), rfed_delivery_trampoline,
			RNS::Type::Destination::ALLOW_ALL
		);
		_link = _establish_link(_destination, DEFAULT_ESTABLISH_TIMEOUT);
		// §3.1: identify with the identity the Device Address is made from,
		// before the hello behind it.
		_link.identify(_identity);
	}

	bool RFedClient::connected() const {
		return (bool)_link && _link.status() == RNS::Type::Link::ACTIVE;
	}

	HelloAnswer RFedClient::hello(bool active) {
		if (!connected()) {
			throw std::runtime_error("the rfed session holds no link: connect first");
		}
		const HelloAnswer answer = decode_hello_answer(
			_request(HELLO_PATH, pack_hello_request(active), DEFAULT_REQUEST_TIMEOUT)
		);
		if (!answer.ok) {
			throw Refused(answer.reason.empty() ? REFUSAL_INVALID : answer.reason, "hello");
		}
		_served = true;
		_has_vip_cost = answer.has_vip_cost;
		_vip_cost = answer.vip_cost;
		return answer;
	}

	bool RFedClient::subscribe_raw(const std::string& channel_name, bool wake) {
		if (!_served) {
			throw Refused(REFUSAL_NO_HELLO, CHANNEL_SUBSCRIBE_PATH);
		}
		const Channel& entry = channel(channel_name);
		decode_accepted(_request(
			CHANNEL_SUBSCRIBE_PATH,
			pack_subscribe_request(entry.channel_hash, wake),
			DEFAULT_REQUEST_TIMEOUT
		));
		return true;
	}

	bool RFedClient::unsubscribe(const std::string& channel_name) {
		if (!_served) {
			throw Refused(REFUSAL_NO_HELLO, CHANNEL_UNSUBSCRIBE_PATH);
		}
		const Channel& entry = channel(channel_name);
		decode_accepted(_request(
			CHANNEL_UNSUBSCRIBE_PATH,
			pack_unsubscribe_request(entry.channel_hash),
			DEFAULT_REQUEST_TIMEOUT
		));
		return true;
	}

	bool RFedClient::publish_raw(const std::string& channel_name, const RNS::Bytes& payload) {
		if (!_served) {
			throw Refused(REFUSAL_NO_HELLO, CHANNEL_PUBLISH_PATH);
		}
		if (payload.size() > POST_BYTES) {
			throw Refused(REFUSAL_TOO_LARGE, CHANNEL_PUBLISH_PATH);
		}
		const Channel& entry = channel(channel_name);
		// The post is packed once — EC encryption uses an ephemeral key, so
		// packing twice would mint two different ciphertexts — and stamped
		// before the post leaves: a cost of seconds of PoW must not run while
		// holding the link mid-request (§4.2).
		const RNS::Bytes post = pack_raw_post(entry.identity, _identity, payload);
		RNS::Bytes stamp;
		size_t cost = 0;
		if (stamp_cost(cost) && cost > 0) {
			stamp = generate_channel_stamp(entry.channel_hash, post, cost);
		}
		decode_accepted(_request(
			CHANNEL_PUBLISH_PATH,
			pack_publish_request(entry.channel_hash, post, stamp),
			DEFAULT_REQUEST_TIMEOUT
		));
		return true;
	}

	PullPage RFedClient::pull(const std::string& channel_name) {
		if (!_served) {
			throw Refused(REFUSAL_NO_HELLO, CHANNEL_PULL_PATH);
		}
		const Channel& entry = channel(channel_name);
		return decode_pull_page(_request(
			CHANNEL_PULL_PATH,
			pack_unsubscribe_request(entry.channel_hash),
			DEFAULT_REQUEST_TIMEOUT
		));
	}

	void RFedClient::on_message(MessageCallback callback) {
		_message_callback = callback;
	}

	void RFedClient::close() {
		_served = false;
		_has_vip_cost = false;
		_vip_cost = 0;
		_node_link_address.clear();
		if (_link && _link.status() != RNS::Type::Link::CLOSED) {
			try {
				_link.teardown();
			}
			catch (const std::exception&) {}
		}
		_link = RNS::Link(RNS::Type::NONE);
		_destination = RNS::Destination(RNS::Type::NONE);
	}

	std::string RFedClient::_name_of(const RNS::Bytes& channel_hash) const {
		const std::string needle = channel_hash.toHex();
		for (const auto& [name, entry] : _channels) {
			if (entry.channel_hash.toHex() == needle) {
				return name;
			}
		}
		return std::string();
	}

	RNS::Bytes RFedClient::_handle_delivery(const RNS::Bytes& data) {
		// §3.4: `[true]` is the proof of delivery; a refusal leaves the post
		// queued on the node for the next pull. An unreadable post is refused
		// "invalid", everything this client cannot keep is refused "failed".
		ChannelDelivery delivery;
		try {
			delivery = decode_channel_delivery(data);
		}
		catch (const std::invalid_argument&) {
			return pack_delivery_invalid();
		}
		const std::string name = _name_of(delivery.channel_hash);
		if (name.empty()) {
			// A channel this client was not given the name of: the post
			// stays with the node.
			return pack_delivery_failed();
		}
		RNS::Bytes sender_pub;
		RNS::Bytes payload;
		try {
			const RNS::Bytes plaintext = channel(name).identity.decrypt(delivery.post);
			if (!plaintext) {
				return pack_delivery_invalid(); // wrong channel / corrupt post
			}
			payload = verify_rtid_prelude(plaintext, sender_pub);
		}
		catch (const std::invalid_argument&) {
			return pack_delivery_invalid();
		}
		if (!_message_callback) {
			// Nothing keeps the post: never claim delivery without a keeper —
			// the node then queues it for the next pull.
			return pack_delivery_failed();
		}
		try {
			if (_message_callback(name, sender_pub, payload)) {
				return pack_delivery_accepted();
			}
			return pack_delivery_failed();
		}
		catch (const std::exception&) {
			// A throwing handler is a defer: the post stays queued.
			return pack_delivery_failed();
		}
	}

}
