"""Generate the cross-language RRCP fixture authored by Dacar (SPEC §11.4).

Writes two files into the RRCP fixture directories:

* ``envelope-dacar-grant.rrcp`` — one ``cmd=lxm`` envelope as produced by the
  canonical ``dacar spool publish`` path: the payload is a sealed §11.3 Paper
  Message carrying one signed Dacar GRANT, the envelope ``cap`` is the
  ``rrcp:cmd:lxm``/``execute`` transport GRANT minted by the store's own
  identity, and the grade/TTL follow RRCP §9.3.
* ``dacar-grant-keys.txt`` — the pinned test key material and parameters the
  rrcp dispatcher fixture suites need to unseal, authorize, and evaluate.

The paper seal's ephemeral X25519 key is generated once at authoring time —
the committed envelope bytes ARE the interop artifact (only the seal is
non-reproducible; identities, the cap's HLC, and every header field are
pinned). Regenerate deliberately when the dacar codec changes, and re-copy
into both ``rrcp/javascript/test/fixtures`` and ``rrcp/cpp/test/fixtures``.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import RNS

from dacar import Action, Operation, Tuple
from dacar.hlc import pack, physical_now_ms
from dacar.namespace import HASH_SIZE, NamespaceHasher, SALT_SIZE
from dacar.transport import spool_sync

SALT = bytes(range(SALT_SIZE))
GRANTEE = bytes(range(HASH_SIZE, HASH_SIZE * 2))

def _clamped(seed):
    """Clamp the X25519 half of *seed* (RFC 7748): the microReticulum
    C++ port's Curve25519::eval does not clamp the scalar at use, so only
    pre-clamped key material derives the same public key — and the same
    identity hash — in both implementations."""
    blob = bytearray(seed)
    blob[0] &= 0xF8
    blob[31] = (blob[31] & 0x7F) | 0x40
    return bytes(blob)


#: Dacar store identity — the sender (issuer of the policy delta AND the
#: transport cap; the single-identity deployment of §11.4).
SENDER_PRIVATE_KEY = _clamped(bytes((i * 3 + 11) % 256 for i in range(64)))
#: The spool node's identity — the paper recipient that unseals.
RECIPIENT_PRIVATE_KEY = _clamped(bytes((i * 5 + 7) % 256 for i in range(64)))

ENVELOPE_ID = "dac00001"
CREATED = 1795679520
TTL = spool_sync.MIN_TTL_SECONDS
HLC = pack(physical_now_ms(), 0)


def main(target_dir: str) -> None:
    # the paper packing needs an RNS context (the ratchet-table lookup);
    # a transport-disabled headless instance is enough for offline authoring
    import tempfile

    if RNS.Reticulum.get_instance() is None:
        cfg = tempfile.mkdtemp(prefix="dacar-fixture-rns-")
        with open(os.path.join(cfg, "config"), "w") as handle:
            handle.write("[reticulum]\nenable_transport = False\nshare_instance = No\n\n[interfaces]\n")
        RNS.Reticulum(cfg)

    sender = RNS.Identity(create_keys=False)
    sender.load_private_key(SENDER_PRIVATE_KEY)
    recipient = RNS.Identity(create_keys=False)
    recipient.load_private_key(RECIPIENT_PRIVATE_KEY)

    # one signed policy GRANT (the delta the envelope carries)
    hasher = NamespaceHasher(SALT)
    tup = Tuple.from_plaintext(
        object_id="sensor:wind",
        relation="calibrate",
        grantee=GRANTEE,
        issuer=sender.hash,
        hasher=hasher,
    )
    delta = Operation(tuple=tup, action=Action.GRANT, hlc=HLC).sign(sender.sig_prv).to_payload()

    # the §11.3 paper seal (LXMF; ephemeral key — the committed bytes are the artifact)
    from dacar.transport.lxmf_sync import LxmfDeltaDelivery

    import RNS as _RNS

    destination = _RNS.Destination(
        recipient, _RNS.Destination.OUT, _RNS.Destination.SINGLE, "lxmf", "delivery"
    )
    source = _RNS.Destination(
        sender, _RNS.Destination.OUT, _RNS.Destination.SINGLE, "lxmf", "delivery"
    )
    delivery = LxmfDeltaDelivery()
    message = delivery.make_paper_message(delta, destination, source)
    paper_payload = delivery.paper_bytes(message)

    # the §11.4 envelope: transport cap minted by the store identity
    class _FixedClock:
        def now(self):
            return HLC

    cap = spool_sync.mint_transport_cap(sender, SALT, clock=_FixedClock())
    envelope = spool_sync.serialize_envelope(
        {
            "v": "1",
            "id": ENVELOPE_ID,
            "grade": spool_sync.GRADE_GRANT,
            "src": sender.hash.hex(),
            "dst": spool_sync.transport_destination_hash(recipient.hash).hex(),
            "created": str(CREATED),
            "ttl": str(TTL),
            "cmd": "lxm",
            "cap": cap,
        },
        paper_payload,
    )

    keys = {
        "sender_private_key": SENDER_PRIVATE_KEY.hex(),
        "sender_public_key": sender.get_public_key().hex(),
        "sender_identity_hash": sender.hash.hex(),
        "recipient_private_key": RECIPIENT_PRIVATE_KEY.hex(),
        "recipient_public_key": recipient.get_public_key().hex(),
        "recipient_identity_hash": recipient.hash.hex(),
        "salt": SALT.hex(),
        "grantee": GRANTEE.hex(),
        "object": "sensor:wind",
        "relation": "calibrate",
        "envelope_id": ENVELOPE_ID,
        "created": str(CREATED),
        "ttl": str(TTL),
        "grade": spool_sync.GRADE_GRANT,
        "dst": spool_sync.transport_destination_hash(recipient.hash).hex(),
    }

    os.makedirs(target_dir, exist_ok=True)
    with open(os.path.join(target_dir, "envelope-dacar-grant.rrcp"), "wb") as handle:
        handle.write(envelope)
    with open(os.path.join(target_dir, "dacar-grant-keys.txt"), "w") as handle:
        for key, value in keys.items():
            handle.write(f"{key}={value}\n")
    print(f"fixture written to {target_dir}")


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else None
    if target is None:
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        candidates = [
            os.path.join(here, os.pardir, os.pardir, "rrcp", "javascript", "test", "fixtures"),
        ]
        written = False
        for candidate in candidates:
            real = os.path.normpath(candidate)
            if os.path.isdir(os.path.dirname(real)):
                main(real)
                written = True
        if not written:
            main(os.getcwd())
    else:
        main(target)
