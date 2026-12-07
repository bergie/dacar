"""Dacar compact inner format for RFed channels (§11.1.1).

For broadcasting Dacar Deltas over an RFed channel, the full LXMF envelope is
redundant — a §5.3 Delta is already self-addressed (Issuer Hash, field [0]),
self-timed (HLC, field [3]) and self-signed (Ed25519, field [7]) — and its
~111 bytes of framing push a typical 170-byte Delta past the 500-byte RNS
MTU. Dacar therefore reuses the rfed RTID prelude but carries the raw Delta
in place of the LXMF tail::

    plaintext    = "RTID"(4) ‖ sender_identity_pub(64) ‖ delta
    inner_blob   = EC_encrypt(channel_identity.X25519_pub, plaintext)  # the post
    publish      = [channel_hash(16), inner_blob, stamp?]              # RFed §4.2

The Delta's own signature is the authenticity check at verify-on-ingest
(§11.2, :meth:`dacar.delta.DeltaReceiver.apply_payload`); the prelude's
``sender_identity_pub`` only identifies the transport sender. The node knows
a channel as a 16-byte hash and nothing more (RFed v3 §4.2) — it treats the
post opaquely — so this is a private agreement between Dacar publishers and
subscribers, invisible to the Python/JS RFed nodes and to other RFed channel
applications (keyed by ``channel_hash``).

Framing (the RTID envelope and the §4.2 stamp) lives in the standalone
``rfed`` package (1.0.1, the upstream RFed node + device client —
https://github.com/jrl290/RFed): the adapter publishes via
``RFedClient.publish_raw`` and tests build posts with
``rfed.channel.pack_raw_post``. This module holds only the Dacar-specific
unwrap.
"""

from __future__ import annotations

from dataclasses import dataclass

import RNS

from rfed.constants import MAGIC_LENGTH, PRELUDE_LENGTH, PRELUDE_MAGIC

__all__ = [
    "DecodedDacarDelta",
    "unwrap_dacar_delta",
]


@dataclass(frozen=True)
class DecodedDacarDelta:
    """A decoded Dacar compact inner format (§11.1.1) channel post.

    Unlike the generic rfed LXMF envelope, there is no envelope signature to
    verify here: the carried ``delta`` is self-signed (§5.3 field [7]) and is
    authenticated downstream by :meth:`dacar.delta.DeltaReceiver.apply_payload`
    (verify-on-ingest, §11.2). ``sender_identity`` is reconstructed from the
    RTID prelude's public key purely so the caller can attribute/seed it.
    """

    delta: bytes
    sender_pub: bytes
    sender_identity: RNS.Identity


def unwrap_dacar_delta(
    *, inner_blob: bytes, channel_identity: RNS.Identity
) -> DecodedDacarDelta:
    """Decrypt a Dacar compact inner format ``inner_blob`` (§11.1.1).

    Inverse of ``rfed.channel.pack_raw_post``: EC-decrypts with the
    channel identity, verifies the RTID magic, recovers the sender public
    key, and returns the carried ``delta`` bytes. The Delta is **not**
    signature-verified here — that is deferred to verify-on-ingest
    (:meth:`dacar.delta.DeltaReceiver.apply_payload`, §11.2), which
    authenticates the Delta's own Ed25519 signature (field [7]) against the
    Issuer Hash (field [0]) via the :class:`KeyResolver`. A forged or stale
    Delta is thus dropped before it can mutate the CRDT, exactly as for
    LXMF/optical delivery.
    """
    plaintext = channel_identity.decrypt(bytes(inner_blob))
    if plaintext is None:
        raise ValueError("rfed inner_blob EC-decryption failed (wrong channel?)")
    plaintext = bytes(plaintext)
    if len(plaintext) < PRELUDE_LENGTH:
        raise ValueError(
            f"rfed prelude plaintext too short: {len(plaintext)} bytes "
            f"(need at least {PRELUDE_LENGTH} for the RTID prelude)"
        )

    # Verify magic — receivers MUST refuse blobs without "RTID".
    magic = plaintext[:MAGIC_LENGTH]
    if magic != PRELUDE_MAGIC:
        raise ValueError(
            f'rfed prelude magic mismatch: expected "RTID", got {magic!r}'
        )

    sender_pub = plaintext[MAGIC_LENGTH:PRELUDE_LENGTH]
    delta = plaintext[PRELUDE_LENGTH:]

    sender_identity = RNS.Identity(create_keys=False)
    sender_identity.load_public_key(sender_pub)

    return DecodedDacarDelta(
        delta=bytes(delta),
        sender_pub=bytes(sender_pub),
        sender_identity=sender_identity,
    )
