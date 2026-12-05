"""RRCP spool carrier — §11.4: publish/ingest policy deltas via an RRCP spool.

The RRCP spool (SPEC.md §9 of the RRCP spec) is a fourth §11 transport: grant
and revocation deltas travel as sealed LXMF Paper Messages (the §11.3
artifacts, unchanged) inside ``cmd=lxm`` envelopes, riding every RRCP
convergence layer — RNS links, BLE, LoRa, and sneakernet mounts. This module
implements the two spool seams the ``dacar`` CLI exposes:

* :func:`publish_to_spool` — pack Delta payloads as paper messages (reusing
  the §11.3 packing) and write one ``cmd=lxm`` envelope per message into the
  spool's ``tx/`` queue. The envelope ``cap`` (RRCP §9.2: "may this sender
  inject a paper job into my spool") is a Dacar GRANT on ``rrcp:cmd:lxm``
  with the ``execute`` relation, minted by the store's own identity over the
  store's own salt — so when the spool receiver anchors on the same identity
  (the natural deployment), no out-of-band provisioning is needed.
* :func:`ingest_from_spool` — scan the spool's ``rx/`` for ``cmd=lxm``
  envelopes and feed each sealed payload through the shared §11.2.4 ingest
  path (the LXMRouter paper ingest → title dispatch → ``DeltaReceiver``
  verify-on-ingest).

The RRCP envelope codec and spool layout are implemented in-tree because
rrcp depends on dacar — a dacar → rrcp dependency would be a cycle. The
codec mirrors the canonical implementation's wire bytes (§2.1 filename
convention, §3 header field order and payload digest).

Requires the ``transport`` extra only at call time (LXMF paper packing and
ingest); the envelope codec itself is pure.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import time
from typing import Dict, List, Optional, Tuple

from dacar.operation import Action, Operation
from dacar.tuple import Tuple

#: Wire protocol version (RRCP SPEC §3.1 ``v``).
PROTOCOL_VERSION = 1

#: Header fields in canonical serialization order (RRCP SPEC §3.1).
FIELD_ORDER = (
    "v",
    "id",
    "grade",
    "src",
    "dst",
    "via",
    "created",
    "ttl",
    "flags",
    "cmd",
    "args",
    "sha256",
    "cap",
)

#: Fields every envelope must carry.
REQUIRED_FIELDS = ("v", "id", "grade", "src", "dst", "created", "ttl", "cmd", "cap")

#: The §2 spool directory layout.
SPOOL_DIRECTORIES = ("tmp", "tx", "custody", "rx", "seen", "state")

#: Grade per RRCP §9.3: a batch carrying a REVOKE rides flash so it
#: outranks bulk sync on constrained bearers; pure-grant traffic rides
#: normal.
GRADE_REVOCATION = "0"
GRADE_GRANT = "G"

#: The transport-cap object the envelope ``cap`` authorizes (RRCP §9.2,
#: remote-execution command convention) and its relation.
TRANSPORT_CAP_OBJECT = "rrcp:cmd:lxm"
TRANSPORT_CAP_RELATION = "execute"

#: The minimum envelope ``ttl``: at least the receivers' §9 intake horizon
#: (RRCP §9.3). 180 days matches Dacar's default deletion horizon; callers
#: may raise both together for sneakernet-class deployments.
MIN_TTL_SECONDS = 180 * 24 * 60 * 60

_ID_RE = re.compile(r"^[0-9a-f]{8}$")
_HASH32_RE = re.compile(r"^[0-9a-f]{32}$")
_UINT_RE = re.compile(r"^[0-9]+$")
_GRADE_RE = re.compile(r"^[0-9A-Za-z]$")
_ASCII_RE = re.compile(r"^[\x20-\x7e]*$")


class SpoolError(ValueError):
    """A spool path is malformed, or an envelope cannot be serialized."""


class EnvelopeError(ValueError):
    """An ``.rrcp`` envelope is malformed or fails validation."""


def transport_destination_hash(identity_hash: bytes) -> bytes:
    """Derive the peer's ``rrcp.transport`` destination hash offline.

    SHA256(SHA256(name)[:10] ‖ identityHash)[:16] — the same derivation the
    rrcp implementations use, so a node can address spool envelopes to a
    peer it has never linked with (the sneakernet case, RRCP §4.3).
    """
    if len(identity_hash) != 16:
        raise SpoolError(f"identity hash must be 16 bytes, got {len(identity_hash)}")
    name_hash = hashlib.sha256(b"rrcp.transport").digest()[:10]
    return hashlib.sha256(name_hash + bytes(identity_hash)).digest()[:16]


def delivery_destination_hash(identity) -> bytes:
    """The store identity's ``lxmf.delivery`` destination hash (paper addressing)."""
    import RNS

    return bytes(RNS.Destination.hash_from_name_and_identity("lxmf.delivery", identity))


def _validate_field(key: str, value: str) -> None:
    if not isinstance(value, str):
        raise EnvelopeError(f"header field {key} must be a string")
    if not _ASCII_RE.match(value):
        raise EnvelopeError(f"header field {key} must be printable ASCII")


def serialize_envelope(fields: Dict[str, str], payload: bytes = b"") -> bytes:
    """Serialize one ``.rrcp`` envelope (RRCP SPEC §3): ndb header, blank
    line, payload. Byte-compatible with the canonical rrcp codec."""
    fields = dict(fields)
    for key in REQUIRED_FIELDS:
        if not fields.get(key):
            raise EnvelopeError(f"missing required field: {key}")
    if fields["v"] != str(PROTOCOL_VERSION):
        raise EnvelopeError(f"unsupported protocol version: {fields['v']!r}")
    if not _GRADE_RE.match(fields["grade"]):
        raise EnvelopeError(f"invalid grade: {fields['grade']!r}")
    if not _HASH32_RE.match(fields["src"]) or not _HASH32_RE.match(fields["dst"]):
        raise EnvelopeError("src/dst must be 32-hex-char hashes")
    for key in ("created", "ttl"):
        if not _UINT_RE.match(fields[key]):
            raise EnvelopeError(f"malformed {key}: {fields[key]!r}")
    if int(fields["created"]) > 0xFFFFFFFF:
        raise EnvelopeError("created exceeds the 8-hex-char range")
    payload = bytes(payload)
    if payload:
        fields["sha256"] = hashlib.sha256(payload).hexdigest()
    lines: List[str] = []
    for key in FIELD_ORDER:
        value = fields.get(key)
        if key == "sha256" and not value:
            continue
        if value is None:
            continue
        _validate_field(key, value)
        lines.append(f"{key}={value}")
    header = "\n".join(lines)
    try:
        encoded_header = header.encode("ascii")
    except UnicodeEncodeError as exc:
        raise EnvelopeError("header values must be ASCII") from exc
    return encoded_header + b"\n\n" + payload


def parse_envelope(data: bytes) -> Tuple[Dict[str, str], bytes]:
    """Parse one ``.rrcp`` envelope; verifies the payload digest when present."""
    data = bytes(data)
    sep = data.find(b"\n\n")
    header_blob, payload = (data, b"") if sep == -1 else (data[:sep], data[sep + 2 :])
    fields: Dict[str, str] = {}
    for raw_line in header_blob.split(b"\n"):
        if not raw_line:
            continue
        try:
            line = raw_line.decode("ascii")
        except UnicodeDecodeError as exc:
            raise EnvelopeError("header must be ASCII") from exc
        key, eq, value = line.partition("=")
        if not eq or not key:
            raise EnvelopeError(f"malformed header line: {line!r}")
        fields[key] = value
    for key in REQUIRED_FIELDS:
        if not fields.get(key):
            raise EnvelopeError(f"missing required field: {key}")
    claimed = fields.get("sha256", "")
    if payload:
        if not claimed:
            raise EnvelopeError("missing sha256 for non-empty payload")
        if claimed != hashlib.sha256(payload).hexdigest():
            raise EnvelopeError("sha256 does not match payload")
    elif claimed:
        raise EnvelopeError("sha256 present but payload is empty")
    return fields, payload


def ensure_spool(path: str) -> None:
    """Create the §2 spool directory layout when missing."""
    for directory in SPOOL_DIRECTORIES:
        os.makedirs(os.path.join(path, directory), exist_ok=True)


def enqueue_job(spool_dir: str, fields: Dict[str, str], payload: bytes = b"") -> str:
    """Atomically queue one job into ``tx/`` (§2.1 filename convention).

    Staged under ``tmp/`` then ``os.replace``d into ``tx/``, mirroring the
    canonical rrcp spool semantics. Returns the queued file path.
    """
    data = serialize_envelope(fields, payload)
    name = f"{fields['grade']}-{int(fields['created']):08x}-{fields['id']}.rrcp"
    staging = os.path.join(spool_dir, "tmp", name)
    destination = os.path.join(spool_dir, "tx", name)
    if os.path.exists(destination):
        raise SpoolError(f"job already queued: {name}")
    with open(staging, "wb") as handle:
        handle.write(data)
    os.replace(staging, destination)
    return destination


def _rx_dir(spool_dir: str) -> str:
    return os.path.join(spool_dir, "rx")


def rx_jobs(spool_dir: str) -> List[Tuple[str, Dict[str, str], bytes]]:
    """Read every ``.rrcp`` job currently in ``rx/`` as (path, fields, payload)."""
    jobs = []
    directory = _rx_dir(spool_dir)
    if not os.path.isdir(directory):
        return jobs
    for name in sorted(os.listdir(directory)):
        if not name.endswith(".rrcp"):
            continue
        path = os.path.join(directory, name)
        try:
            with open(path, "rb") as handle:
                fields, payload = parse_envelope(handle.read())
        except EnvelopeError:
            # ingest-bound junk (§4.3): leave for the rrcpd dispatcher to
            # consume; the CLI reports it as skipped
            continue
        jobs.append((path, fields, payload))
    return jobs


def remove_rx_job(path: str) -> None:
    os.remove(path)


def _paper_action(payload: bytes) -> Action:
    """Decode one §5.3 payload enough to learn its action (grade routing)."""
    operation = Operation.from_payload(payload)
    return operation.action


def grade_for_payloads(payloads: List[bytes]) -> str:
    """RRCP §9.3 grade routing: any REVOKE in the batch rides ``0``."""
    for payload in payloads:
        if _paper_action(payload) is Action.REVOKE:
            return GRADE_REVOCATION
    return GRADE_GRANT


def mint_transport_cap(identity, salt: bytes, clock=None) -> str:
    """Mint the envelope ``cap``: an ``execute`` GRANT on ``rrcp:cmd:lxm``.

    Signed by the store's own identity over the store's namespace salt —
    the transport cap and the policy plane are one Dacar namespace family
    (different objects), so a receiver whose RRCP spool anchors on this
    identity accepts the cap without extra provisioning.
    """
    import base64

    from dacar.namespace import NamespaceHasher
    from dacar.hlc import Clock

    hasher = NamespaceHasher(salt)
    tup = Tuple.from_plaintext(
        object_id=TRANSPORT_CAP_OBJECT,
        relation=TRANSPORT_CAP_RELATION,
        grantee=identity.hash,
        issuer=identity.hash,
        hasher=hasher,
    )
    hlc = clock.now() if clock is not None else Clock().now()
    operation = Operation(tuple=tup, action=Action.GRANT, hlc=hlc).sign(identity.sig_prv)
    return base64.urlsafe_b64encode(operation.to_payload()).decode("ascii")


def publish_to_spool(
    spool_dir: str,
    payloads: List[bytes],
    peer_hash: bytes,
    sender_identity,
    salt: bytes,
    cap: Optional[str] = None,
    ttl: Optional[int] = None,
    now: Optional[int] = None,
    destination=None,
) -> List[str]:
    """Pack *payloads* as paper messages and enqueue ``cmd=lxm`` jobs.

    Reuses the §11.3 packing (``pack_paper_messages`` — one batch envelope
    per paper message under the paper MDU). Each message becomes one
    ``cmd=lxm`` envelope in ``tx/``: grade routed per RRCP §9.3, ``ttl``
    defaulting to the intake-horizon floor, ``cap`` minted from the store
    identity unless overridden. *destination* optionally supplies the
    peer's prebuilt OUT ``lxmf.delivery`` destination (offline addressing
    via an identity file); otherwise the peer's identity is RNS-recalled.
    Returns the queued envelope ids.
    """
    if not payloads:
        raise SpoolError("no payloads to publish")
    ensure_spool(spool_dir)
    created = int(now) if now is not None else int(time.time())
    envelope_ttl = int(ttl) if ttl is not None else MIN_TTL_SECONDS
    if envelope_ttl < MIN_TTL_SECONDS:
        raise SpoolError(
            f"ttl below the §9 intake horizon floor ({MIN_TTL_SECONDS}s): {envelope_ttl}"
        )
    token = cap if cap is not None else mint_transport_cap(sender_identity, salt)
    src = sender_identity.hash.hex()

    from dacar.transport.lxmf_sync import LxmfDeltaDelivery, pack_paper_messages

    if destination is None:
        destination = _paper_destination(peer_hash)
    # the sender's own lxmf.delivery destination is the paper source (the
    # §11.3 packet carries it in the clear; it signs the container)
    import RNS

    source = RNS.Destination(
        sender_identity, RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery"
    )
    delivery = LxmfDeltaDelivery()
    try:
        messages = pack_paper_messages(
            [bytes(p) for p in payloads], destination, source=source
        )
    except TypeError as exc:
        raise SpoolError(f"spool publish: {exc}") from exc

    grade = grade_for_payloads(payloads)
    queued = []
    for message in messages:
        job_id = secrets.token_hex(4)
        envelope_id = secrets.token_hex(4)
        fields = {
            "v": str(PROTOCOL_VERSION),
            "id": envelope_id,
            "grade": grade,
            "src": src,
            "dst": transport_destination_hash(peer_hash).hex(),
            "created": str(created),
            "ttl": str(envelope_ttl),
            "cmd": "lxm",
            "cap": token,
        }
        enqueue_job(spool_dir, fields, delivery.paper_bytes(message))
        queued.append(envelope_id)
    return queued


def _paper_destination(peer_hash: bytes):
    """The peer's OUT ``lxmf.delivery`` destination for paper packing.

    Recalls the peer's identity from RNS's announce store (the sender must
    have seen the announce — the same requirement as ``paper export``).
    """
    import RNS

    identity = RNS.Identity.recall(bytes(peer_hash))
    if identity is None:
        raise SpoolError(
            f"unknown LXMF destination {peer_hash.hex()} — wait for its announce "
            "or pass --peer-identity (a file holding the peer's RNS identity)"
        )
    return RNS.Destination(
        identity, RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery"
    )


def ingest_from_spool(
    spool_dir: str,
    identity,
    store,
    rns_config: Optional[str] = None,
) -> Tuple[int, int, int]:
    """Ingest every ``cmd=lxm`` job in ``rx/`` into the store (§11.4).

    Feeds each sealed payload through the §11.2.4 ingest path (the bound
    LXMRouter decrypts and dispatches by title; ``DeltaReceiver`` enforces
    verify-on-ingest). ``cmd=lxm`` jobs are consumed (removed from ``rx/``)
    after processing; other commands belong to the RRCP dispatcher and are
    left untouched. Returns ``(processed, applied, unsealed)`` where
    *processed* counts the lxm envelopes consumed, *applied* the number of
    deltas that merged, and *unsealed* the messages the router accepted.
    """
    from dacar.cli.lxmf import boot_lxmf_router
    from dacar.cli.rns import boot
    from dacar.delta import DeltaReceiver, VerificationBudget
    from dacar.transport.lxmf_sync import LxmfDeltaDelivery
    from dacar.transport.rns_identity import RnsIdentityResolver

    boot(rns_config)

    keyring = store.load_keyring()
    keyring.register_single(identity.hash, identity.sig_pub_bytes)
    config = store.load_config()
    state = store.load_state(config)
    resolver = RnsIdentityResolver(fallback=keyring)
    rx = DeltaReceiver(state, resolver, budget=VerificationBudget())

    applied_payloads: List[bytes] = []
    _apply = rx.apply_payload

    def _recording_apply(payload, **kwargs):
        applied = _apply(payload, **kwargs)
        if applied:
            applied_payloads.append(bytes(payload))
        return applied

    rx.apply_payload = _recording_apply

    router = boot_lxmf_router(identity, store.path)
    delivery = LxmfDeltaDelivery(receiver=rx, router=router)
    router.register_delivery_callback(delivery.handle_delivery)

    processed = 0
    unsealed = 0
    for path, fields, payload in rx_jobs(spool_dir):
        if fields.get("cmd") != "lxm":
            continue
        if delivery.ingest_paper(payload):
            unsealed += 1
        processed += 1
        remove_rx_job(path)

    if applied_payloads:
        store.save_state(state)
    store.save_keyring(keyring)
    return processed, len(applied_payloads), unsealed
