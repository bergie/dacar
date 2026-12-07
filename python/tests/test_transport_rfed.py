"""Smoketests for §11.1 RFed convergence (spec §11.1).

The Dacar-specific logic is the compact inner format (raw §5.3 Delta in the
RTID prelude, no LXMF envelope) routed through verify-on-ingest; the rfed
machinery (channel derivation, EC envelope, PoW stamp, hello-gated session
wire format) is exercised in the standalone ``rfed`` package's test suite
(https://github.com/bergie/rfed-python) and upstream and is not re-tested
here. A *fake* RFed v3 ``RFedClient`` records publishes and replays
``on_message``/``pull``, so the adapter is tested without a live Reticulum —
mirroring ``javascript/test/transport-rfed.test.js``.

The :meth:`RfedDeltaSync.pull` path unwraps a *real* rfed ``inner_blob``
(EC-encrypted to the derived channel) so the decrypt→recover-Delta→verify-on-
ingest path is genuinely exercised end-to-end.

Requires the ``rns`` package (``dacar[transport]`` extra); no ``lxmf`` needed.
"""

from __future__ import annotations
import subprocess
import sys
import unittest

import RNS

from dacar import Action, DeltaReceiver, Keyring, Operation, StateVector, Tuple
from dacar.delta import BudgetExhausted
from dacar.hlc import pack, physical_now_ms
from dacar.namespace import HASH_SIZE, NamespaceHasher, SALT_SIZE
from dacar.naming import RFED_TOPIC
from dacar.transport.rfed_compact import unwrap_dacar_delta
from rfed.blob import wrap_raw_channel_message
from rfed.channel import derive_channel
from rfed.client import PullPage, RFedRefused
from dacar.transport.rfed_sync import RfedDeltaSync

from tests._rns_fixture import ensure_headless

HASHER = NamespaceHasher(bytes(range(SALT_SIZE)))
GRANTEE = bytes(range(HASH_SIZE, HASH_SIZE * 2))
# Dated "now" so the §9 stale-horizon intake check (wall-clock default used by
# listen/pull, which call apply_payload without a now_ms override) accepts them.
HLC = pack(physical_now_ms(), 0)
NODE = b"\x07" * 16  # the node's rfed.link destination hash


def _op(issuer, signer=None):
    t = Tuple.from_plaintext(
        object_id="sensor:wind", relation="calibrate", grantee=GRANTEE,
        issuer=issuer, hasher=HASHER,
    )
    base = Operation(tuple=t, action=Action.GRANT, hlc=HLC)
    return base.sign(signer) if signer is not None else base


class _FakeRFedClient:
    """A minimal RFed v3 client double — one hello-gated link session,
    channel-name-only calls, deliveries via the ``on_message`` callback.

    Mirrors the surface :class:`RfedDeltaSync` relies on (the same surface the
    real :class:`rfed.client.RFedClient` exposes): ``connect``/``hello``/
    ``subscribe_raw``/``publish_raw``/``pull``/``on_message``/``close``.
    """

    def __init__(self, identity):
        self.identity = identity
        self.published = []  # list of (channel_name, raw payload)
        self.on_message = None
        self.deferred = []  # list of queued inner_blob posts
        self.connected_node = None
        self.hello_done = False
        self.subscribed = None
        self.closed = 0

    def connect(self, node_hash):
        self.connected_node = bytes(node_hash)

    def hello(self):
        self.hello_done = True
        return object()  # the §3.2 six-list; the adapter ignores its contents

    def subscribe_raw(self, channel_name, wake=False):
        if not self.hello_done:
            raise RFedRefused("no_hello")
        self.subscribed = (self.connected_node, channel_name)
        return True

    def unsubscribe(self, channel_name):
        return True

    def publish_raw(self, channel_name, payload):
        if not self.hello_done:
            raise RFedRefused("no_hello")
        self.published.append((channel_name, bytes(payload)))
        return True

    def pull(self, channel_name):
        if not self.hello_done:
            raise RFedRefused("no_hello")
        posts = self.deferred[:]
        self.deferred = []
        return PullPage(posts=posts, more=False)

    def close(self):
        self.closed += 1
        self.hello_done = False


class RfedDeltaSyncTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ensure_headless()

    def setUp(self):
        self.identity = RNS.Identity()
        self.issuer = self.identity.hash

    def _receiver(self):
        """A DeltaReceiver keyed for the test sender identity."""
        state = StateVector()
        keyring = Keyring().register_single(self.issuer, self.identity.sig_pub_bytes)
        return state, DeltaReceiver(state, keyring)

    # -- v3 session (connect) ------------------------------------------------

    def test_connect_opens_the_v3_session(self):
        client = _FakeRFedClient(self.identity)
        sync = RfedDeltaSync(client=client, topic="dacar.policy.v1")
        sync.connect(NODE)
        self.assertEqual(client.connected_node, NODE)
        self.assertTrue(client.hello_done)
        self.assertEqual(client.subscribed, (NODE, "dacar.policy.v1"))
        self.assertTrue(sync.connected)

    def test_default_topic_is_spec_default(self):
        sync = RfedDeltaSync(client=_FakeRFedClient(self.identity))
        self.assertEqual(sync.topic, RFED_TOPIC)
        self.assertEqual(RfedDeltaSync.DEFAULT_TOPIC, RFED_TOPIC)

    def test_requires_a_client(self):
        with self.assertRaises(TypeError):
            RfedDeltaSync(client=None)  # type: ignore[arg-type]

    # -- §11.1 publish: the raw Delta is the payload (no LXMF envelope) ------

    def test_publish_sends_the_delta_verbatim(self):
        client = _FakeRFedClient(self.identity)
        sync = RfedDeltaSync(client=client)
        delta = _op(self.issuer, signer=self.identity.sig_prv).to_payload()

        sync.connect(NODE)
        self.assertTrue(sync.publish(delta))
        self.assertEqual(len(client.published), 1)
        channel_name, sent = client.published[0]
        self.assertEqual(channel_name, RFED_TOPIC)
        # The raw Delta bytes are published verbatim — the client wraps them
        # in the RTID prelude + EC-encrypts; no LXMF serialisation.
        self.assertEqual(sent, delta)

    def test_publish_throws_before_connect(self):
        sync = RfedDeltaSync(client=_FakeRFedClient(self.identity))
        with self.assertRaises(RuntimeError):
            sync.publish(b"\x01")

    # -- §11.1 listen: routes a received Delta through verify-on-ingest ------

    def test_listen_routes_received_delta_through_verify_on_ingest(self):
        state, rx = self._receiver()
        client = _FakeRFedClient(self.identity)
        sync = RfedDeltaSync(receiver=rx, client=client)
        sync.listen()
        self.assertIsNotNone(client.on_message)

        delta = _op(self.issuer, signer=self.identity.sig_prv).to_payload()
        # The real client would EC-decrypt + unwrap the RTID prelude and
        # deliver a DecodedPost(kind="raw"); the fake hands one straight
        # through.
        client.on_message(_Post(kind="raw", payload=delta))

        self.assertEqual(len(state), 1)

    def test_listen_swallows_malformed_payload(self):
        """A transport callback must never crash on arbitrary content."""
        state, rx = self._receiver()
        client = _FakeRFedClient(self.identity)
        sync = RfedDeltaSync(receiver=rx, client=client)
        sync.listen()

        client.on_message(_Post(kind="raw", payload=b"not a dacar delta"))

        self.assertEqual(len(state), 0)

    def test_listen_drops_forged_delta_without_mutating_state(self):
        """A Delta whose signature fails verify-on-ingest is dropped, not applied.

        The compact inner format defers authenticity to the Delta's own
        Ed25519 signature (§5.3 field [7]); a byte-flipped Delta decrypts fine
        but is rejected by :meth:`DeltaReceiver.apply_payload`.
        """
        state, rx = self._receiver()
        client = _FakeRFedClient(self.identity)
        sync = RfedDeltaSync(receiver=rx, client=client)
        sync.listen()

        delta = bytearray(_op(self.issuer, signer=self.identity.sig_prv).to_payload())
        delta[-1] ^= 0xFF  # flip a bit in the signature
        client.on_message(_Post(kind="raw", payload=bytes(delta)))

        self.assertEqual(len(state), 0)

    def test_listen_ignores_non_raw_deliveries(self):
        """A stray lxmf-kind delivery must not crash or apply (defensive)."""
        state, rx = self._receiver()
        client = _FakeRFedClient(self.identity)
        sync = RfedDeltaSync(receiver=rx, client=client)
        sync.listen()

        client.on_message(_Post(kind="lxmf", payload=None))

        self.assertEqual(len(state), 0)

    # -- §3.4 push refusal: the handler's return decides the node's queue -----

    def test_listen_refuses_push_on_budget_exhaustion(self):
        """§7.4 + RFed §3.4: a budget-exhausted handler returns ``False``, the
        client's signal to answer the push ``[false, "failed"]`` so the node
        keeps the post queued for the next pull (defer, never drop)."""
        state, rx = self._receiver()

        class _OutOfBudget:
            def apply_payload(self, payload):
                raise BudgetExhausted("verification budget exhausted")

        client = _FakeRFedClient(self.identity)
        sync = RfedDeltaSync(receiver=_OutOfBudget(), client=client)  # type: ignore[arg-type]
        sync.listen()

        delta = _op(self.issuer, signer=self.identity.sig_prv).to_payload()
        self.assertIs(client.on_message(_Post(kind="raw", payload=delta)), False)
        self.assertEqual(len(state), 0)

    def test_listen_refuses_push_on_unexpected_failure(self):
        """RFed §3.4: an unexpected handler failure also refuses the push so
        the post stays queued instead of being lost — a permanently unreadable
        post is dropped by the pull drain instead."""

        class _Broken:
            def apply_payload(self, payload):
                raise RuntimeError("boom")

        client = _FakeRFedClient(self.identity)
        sync = RfedDeltaSync(receiver=_Broken(), client=client)  # type: ignore[arg-type]
        sync.listen()

        delta = _op(self.issuer, signer=self.identity.sig_prv).to_payload()
        self.assertIs(client.on_message(_Post(kind="raw", payload=delta)), False)

    def test_listen_accepts_push_on_success_and_forged(self):
        """RFed §3.4: a kept post answers ``[true]`` (proof of delivery). A
        forged payload that apply_payload swallowed is dropped for good —
        also ``[true]``, so the node never re-delivers it."""
        state, rx = self._receiver()
        client = _FakeRFedClient(self.identity)
        sync = RfedDeltaSync(receiver=rx, client=client)
        sync.listen()

        delta = _op(self.issuer, signer=self.identity.sig_prv).to_payload()
        self.assertIs(client.on_message(_Post(kind="raw", payload=delta)), True)

        forged = bytearray(delta)
        forged[-1] ^= 0xFF
        self.assertIs(client.on_message(_Post(kind="raw", payload=bytes(forged))), True)

    # -- §11.1 pull: unwraps queued posts and applies their Deltas ------------

    def test_pull_unwraps_queued_posts_and_applies_deltas(self):
        """Exercises the real EC-decrypt unwrap: a true rfed inner_blob."""
        state, rx = self._receiver()
        client = _FakeRFedClient(self.identity)
        sync = RfedDeltaSync(receiver=rx, client=client)

        channel_identity, _channel_hash = derive_channel(RFED_TOPIC)
        delta = _op(self.issuer, signer=self.identity.sig_prv).to_payload()
        wrapped = wrap_raw_channel_message(
            channel_identity=channel_identity,
            sender_identity=self.identity,
            payload=delta,
        )
        client.deferred.append(wrapped.inner_blob)

        sync.connect(NODE)
        applied = sync.pull()
        self.assertEqual(applied, 1)
        self.assertEqual(len(state), 1)

    def test_pull_drops_foreign_post_without_crashing(self):
        """An undecryptable/foreign post is dropped, not fatal."""
        state, rx = self._receiver()
        client = _FakeRFedClient(self.identity)
        sync = RfedDeltaSync(receiver=rx, client=client)

        other_identity, _ = derive_channel("dacar.policy.other")
        wrapped = wrap_raw_channel_message(
            channel_identity=other_identity,
            sender_identity=self.identity,
            payload=b"\x01\x02\x03",
        )
        client.deferred.append(wrapped.inner_blob)

        sync.connect(NODE)
        self.assertEqual(sync.pull(), 0)
        self.assertEqual(len(state), 0)

    # -- session end ---------------------------------------------------------

    def test_close_ends_the_session(self):
        client = _FakeRFedClient(self.identity)
        sync = RfedDeltaSync(client=client)
        sync.connect(NODE)
        self.assertTrue(sync.connected)
        sync.close()
        self.assertFalse(sync.connected)
        self.assertEqual(client.closed, 1)
        with self.assertRaises(RuntimeError):
            sync.publish(b"\x01")

    # -- receiver required --------------------------------------------------

    def test_listen_and_pull_throw_without_receiver(self):
        sync = RfedDeltaSync(client=_FakeRFedClient(self.identity))
        with self.assertRaises(RuntimeError):
            sync.listen()
        sync.connect(NODE)
        with self.assertRaises(RuntimeError):
            sync.pull()


class _Post:
    """A minimal stand-in for ``rfed.client.DecodedPost`` (only the fields
    the adapter consumes)."""

    def __init__(self, *, kind, payload):
        self.kind = kind
        self.payload = payload
        self.sender_pub = None
        self.sender_identity = None
        self.channel_hash = b"\x00" * 16
        self.channel_name = RFED_TOPIC


class CorePurityTest(unittest.TestCase):
    def test_core_import_does_not_pull_transport_or_rfed_or_rns(self):
        """`import dacar` must stay free of the transport/rns/rfed stack."""
        out = subprocess.check_output(
            [sys.executable, "-c",
             "import sys, dacar; "
             "leaked=[m for m in ('dacar.transport','rfed','RNS','LXMF') "
             "if m in sys.modules]; "
             "assert not leaked, leaked; "
             "print('PURE')"],
            text=True,
        )
        self.assertIn("PURE", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
