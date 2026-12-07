"""§11.1 eventual consistency via RFed (Reticulum Federation).

Global convergence of the CRDT is handled by RFed's many-to-many broadcast:
each node publishes its signed Operations (§5.3 Deltas) to a shared channel
(default ``dacar.policy.v1``, deployment-overridable), and receives peers'
Deltas via RFed fanout. Because every Delta is individually Ed25519-signed,
RFed need not be trusted: received bytes flow through the *same* verify-on-
ingest seam (:meth:`DeltaReceiver.apply_payload`, §11.2) as LXMF and optical
delivery — **never** through the unauthenticated :meth:`StateVector.merge`
path. A forged or stale Delta is simply dropped before it can mutate state.

:class:`RfedDeltaSync` wraps a :class:`rfed.client.RFedClient` — the device
side of the ``rfed`` 1.0.1 package (the upstream RFed node + device client,
https://github.com/jrl290/RFed, standard v3). The device holds **one link**
to the node's ``rfed.link`` destination (RFed §3): :meth:`connect` opens it
and identifies, the hello gates the session, then subscribe/publish/pull
ride the held link (§4). A Delta travels in Dacar's **compact inner format**
(§11.1.1): the raw §5.3 payload is placed straight after the RTID
source-identity prelude and EC-encrypted to the derived channel identity —
no LXMF envelope, which would only duplicate the Delta's own
destination/source/signature/timestamp. On receipt the channel is the feed
discriminator (every post on it is a Dacar Delta), and the recovered Delta
bytes are fed to the :class:`DeltaReceiver`. The wire protocol is identical
for raw and LXMF posts — the node knows a channel as a 16-byte hash and
nothing more (RFed §4.2); only this client's local decode differs.

§11.2 targeted delivery and §11.3 air-gapped/optical transport still use full
LXMF framing (:mod:`dacar.transport.lxmf_sync`, Paper Messages); only the RFed
broadcast channel uses the compact format.

This module is part of the optional transport layer: importing the pure core
never pulls it in. It depends on ``rns`` + the ``rfed`` package; note that
rfed 1.0.1's channel framing imports ``lxmf`` at module level (its channel
posts ride LXMF's stamper), so the rfed adapter transitively needs lxmf too.
It mirrors ``javascript/src/transport/rfedSync.js``.

Typical use::

    client = RFedClient(identity=me, rns=rns)
    sync = RfedDeltaSync(receiver=DeltaReceiver(state, resolver), client=client)
    sync.connect(node_hash)          # link (§3.1) + hello (§3.2) + raw subscribe (§4.1)
    sync.listen()                    # receive live fanout Deltas (client.on_message)
    sync.publish(delta_payload)      # fire-and-forget §4.2 post (stamps at the announced cost)
    sync.pull()                      # drain queued posts (§4.4)
    sync.close()                     # end the session
"""

from __future__ import annotations

import sys
from typing import Any, Optional

import RNS

import dacar.serialization
from dacar.delta import BudgetExhausted, DeltaReceiver
from dacar.naming import RFED_TOPIC
from dacar.transport.rfed_compact import unwrap_dacar_delta
from rfed.channel import derive_channel

__all__ = ["RfedDeltaSync"]


class RfedDeltaSync:
    """§11.1 RFed Delta broadcast + receive, routed through verify-on-ingest.

    Mirrors ``RfedDeltaSync`` in ``javascript/src/transport/rfedSync.js``. The
    ``client`` is the minimal RFed v3 :class:`~rfed.client.RFedClient` surface
    this adapter relies on; tests may inject a fake.

    Parameters
    ----------
    receiver:
        The shared :class:`DeltaReceiver` (state + key resolver). May be
        ``None`` on a publish-only node (then :meth:`listen`/:meth:`pull`
        raise if called).
    client:
        A :class:`~rfed.client.RFedClient` (or compatible fake). Required.
    topic:
        RFed channel name (default :data:`~dacar.naming.RFED_TOPIC`).
    """

    #: Default RFed channel (deployment-overridable, spec §11.1).
    DEFAULT_TOPIC = RFED_TOPIC

    def __init__(
        self,
        *,
        receiver: Optional[DeltaReceiver] = None,
        client: Any,
        topic: str = RFED_TOPIC,
    ) -> None:
        if client is None:
            raise TypeError("RfedDeltaSync requires an RFedClient")
        self._receiver: Optional[DeltaReceiver] = receiver
        self._client = client
        self._topic = topic
        self._node_hash: Optional[bytes] = None

    @property
    def topic(self) -> str:
        """The configured RFed channel name."""
        return self._topic

    @property
    def connected(self) -> bool:
        """Whether the adapter holds a connected node session."""
        return self._node_hash is not None

    def stamp_cost(self) -> Optional[int]:
        """The node's announced §4.2 post cost, or ``None`` when unknown."""
        getter = getattr(self._client, "stamp_cost", None)
        if getter is None:
            return None
        if callable(getter):
            return getter()
        return getter  # a plain attribute/property value on a fake

    # -- v3 session (RFed §3) -----------------------------------------------

    def connect(self, node_hash: bytes) -> Any:
        """Open the v3 session to a node: link (§3.1), hello (§3.2), and a
        raw-mode subscription of the Dacar channel (§4.1).

        Call at least once per session and again after the link drops (the
        client resets on link close; a dropped subscription ends with the
        registration, §10).

        Uses ``subscribe_raw`` so incoming posts decode via the Dacar compact
        inner format, not the LXMF path. Raises on any refusal — a failed
        session must not be mistaken for a synced one. Returns the hello
        answer (the client's §3.2 :class:`~rfed.client.HelloAnswer`;
        unused here beyond success, surfaced for callers that want the
        node's state).
        """
        if not isinstance(node_hash, (bytes, bytearray)):
            raise TypeError("node_hash must be bytes")
        self._client.connect(bytes(node_hash))
        answer = self._client.hello()
        self._client.subscribe_raw(self._topic)
        self._node_hash = bytes(node_hash)
        return answer

    def unsubscribe(self) -> bool:
        """Remove the Dacar subscription (the session itself stays)."""
        return self._client.unsubscribe(self._topic)

    # -- §11.1 publish -----------------------------------------------------

    def publish(self, delta_payload: bytes) -> bool:
        """Publish a Delta to the channel (§4.2 post, fire-and-forget delivery).

        The client wraps the raw Delta in the RTID prelude + EC-encrypts it to
        the channel identity (``publish_raw``) and sends it as one §4.2
        publish on the held link, stamped at the node's announced cost when it
        asks one. Raises when no session is connected or the node refuses the
        post (e.g. ``stamp_invalid`` — re-:meth:`connect` to pick up a newer
        announced cost). Returns ``True`` on acceptance — acceptance ≠ fanout
        reachability (store-and-forward semantics, §8).
        """
        if not isinstance(delta_payload, (bytes, bytearray)):
            raise TypeError("delta_payload must be bytes")
        if self._node_hash is None:
            raise RuntimeError("RfedDeltaSync.publish requires connect(node_hash) first")
        return bool(self._client.publish_raw(self._topic, bytes(delta_payload)))

    # -- §11.1 receive (live fanout) ---------------------------------------

    def listen(self) -> None:
        """Start listening for live fanout Deltas and route each through
        verify-on-ingest (§11.1, §11.2).

        Because the channel was subscribed via ``subscribe_raw``, the client
        decodes each §3.4 link push with the raw codec and the ``on_message``
        callback receives a ``DecodedPost`` with ``kind == "raw"``. The
        ``payload`` is the carried §5.3 Delta, fed to
        :meth:`DeltaReceiver.apply_payload`, which authenticates it by
        signature and swallows any malformed/forged payload so a bad message
        can never crash the transport or mutate state.

        RFed §3.4: only the push's ``[true]`` answer is proof of delivery — a
        refusal keeps the post queued on the node for the next pull. The
        handler therefore returns ``False`` (the client answers
        ``[false, "failed"]``) whenever it could not keep the post:
        a §7.4 budget exhaustion defers it, as does any unexpected failure —
        recover both via the offline catch-up drain (:meth:`pull`). A payload
        that :meth:`~DeltaReceiver.apply_payload` swallowed (malformed/forged)
        is dropped for good: answering ``[true]`` stops the node re-delivering
        it.
        """
        if self._receiver is None:
            raise RuntimeError("RfedDeltaSync.listen requires a receiver")
        receiver = self._receiver

        def on_message(post: Any) -> bool:
            if getattr(post, "kind", None) != "raw":
                return True  # not a raw channel payload — nothing to keep

            self._remember_sender(post)

            try:
                receiver.apply_payload(post.payload)
            except BudgetExhausted as exc:
                # §7.4 node-level budget: defer, never drop. Refusing the push
                # answers it [false, "failed"] (RFed §3.4), so the rfed node
                # keeps the post queued for the next pull — recover via the
                # offline catch-up drain.
                print(f"dacar: {exc} — fanout delta deferred (recover via pull, §7.4)", file=sys.stderr)
                return False
            except Exception as exc:
                # An unexpected failure is a defer too: refuse the push so the
                # post stays queued instead of being lost (RFed §3.4). A post
                # that is permanently unreadable is dropped by the pull drain.
                print(f"dacar: fanout delta deferred after {exc!r} (recover via pull, §7.4)", file=sys.stderr)
                return False
            # apply_payload swallowed any malformed/forged payload itself, so
            # reaching here means the post was kept or deliberately dropped —
            # either way the node need not send it again.
            return True

        self._client.on_message = on_message

    def _remember_sender(self, post: Any) -> None:
        """Remember a fanout/pull sender into the RNS identity recall store so
        future RNS recalls succeed without needing an announce (best-effort:
        failure never affects correctness).

        The delta's issuer hash (field [0]) is inspected to confirm the
        payload is a Dacar Delta before caching the transport sender's key.
        """
        sender_pub = getattr(post, "sender_pub", None)
        if sender_pub is None:
            return
        try:
            # Extract issuer_hash (field [0]) from the delta to map identity.
            decoded_delta = dacar.serialization.unpackb(post.payload)
            if isinstance(decoded_delta, list) and len(decoded_delta) > 0:
                issuer_hash = decoded_delta[0]
                if isinstance(issuer_hash, (bytes, bytearray)) and len(issuer_hash) == 16:
                    RNS.Identity.remember(
                        bytes(issuer_hash),
                        bytes(issuer_hash),
                        bytes(sender_pub),
                        None,
                    )
        except Exception:
            # Remembering is best-effort; failure doesn't affect correctness.
            pass

    # -- §11.1 receive (offline catch-up via queued-post pull, §4.4) --------

    def pull(self) -> int:
        """Drain the node's queued posts for the channel (offline catch-up)
        and route each through verify-on-ingest (§11.1).

        Each queued post is the EC-encrypted ``inner_blob`` (the node serves
        it verbatim, as stored — posts are opaque to the node); it is
        EC-decrypted with the derived channel identity and the recovered Dacar
        Delta is applied. Foreign/undecryptable posts are dropped, not fatal.
        Repeats until the node reports no more pending pages. Returns the
        count of Deltas newly applied to the CRDT.
        """
        if self._receiver is None:
            raise RuntimeError("RfedDeltaSync.pull requires a receiver")
        channel_identity, _channel_hash = derive_channel(self._topic)
        receiver = self._receiver
        applied = 0
        more = True
        while more:
            page = self._client.pull(self._topic)
            for post in page.items:
                try:
                    decoded = unwrap_dacar_delta(
                        inner_blob=post, channel_identity=channel_identity
                    )
                    self._remember_sender(decoded)
                    if receiver.apply_payload(decoded.delta):
                        applied += 1
                except BudgetExhausted as exc:
                    # §7.4 node-level budget exhausted: DEFER — stop the drain
                    # and leave the remaining posts queued on the rfed node
                    # for the next sync (never silently drop, §7.4).
                    print(f"dacar: {exc} — deferring remaining queued Deltas to the next sync", file=sys.stderr)
                    return applied
                except Exception:
                    # a foreign/undecryptable post is dropped, never fatal
                    pass
            more = bool(getattr(page, "more", False))
        return applied

    # -- session end ---------------------------------------------------------

    def close(self) -> None:
        """Close the session: drop the link (the client's §3.6 semantics — a
        registration with nothing in it ends at the node). Idempotent."""
        self._node_hash = None
        closer = getattr(self._client, "close", None)
        if closer is not None:
            closer()
