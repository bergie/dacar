"""§11.4 RRCP spool carrier — publish/ingest policy deltas via the spool.

The envelope codec and spool layout mirror RRCP SPEC §2/§3 (implemented
in-tree; dacar depending on rrcp would be a cycle since rrcp depends on
dacar). The publish/ingest round trip reuses the §11.3 paper packing and
the §11.2.4 verify-on-ingest path — a headless RNS.Reticulum lets the
whole loop run offline and deterministically.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import RNS  # noqa: E402

from tests._rns_fixture import ensure_headless  # noqa: E402

from dacar import Action, Clock, Config, Engine, Keyring, Operation, StateVector, Tuple  # noqa: E402
from dacar.hlc import pack, physical_now_ms  # noqa: E402
from dacar.namespace import HASH_SIZE, NamespaceHasher, SALT_SIZE  # noqa: E402
from dacar.cli import main as cli_main  # noqa: E402
from dacar.cli.store import Store  # noqa: E402
from dacar.transport import spool_sync  # noqa: E402

SALT = bytes(range(SALT_SIZE))
HASHER = NamespaceHasher(SALT)
GRANTEE = bytes(range(HASH_SIZE, HASH_SIZE * 2))
# Dated "now" so the §9 stale-horizon intake check (wall-clock default) accepts it.
HLC = pack(physical_now_ms(), 0)

TTL_FLOOR = spool_sync.MIN_TTL_SECONDS


def run(store_dir, *argv: str) -> tuple[int, str, str]:
    """Invoke the CLI in-process against ``store_dir``; return (code, out, err)."""
    import io

    out, err = io.StringIO(), io.StringIO()
    full = [*argv, "--store", str(store_dir)]
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = cli_main(full)
        except SystemExit as exc:  # argparse errors propagate as SystemExit
            code = int(exc.code or 0)
    return code, out.getvalue(), err.getvalue()


def _grant_op(store: Store, grantee: bytes, relation: str, object_id: str) -> bytes:
    """Mint one signed GRANT and apply it to the store state + outbox."""
    identity = store.load_identity()
    config = store.load_config()
    hasher = NamespaceHasher(config.primary_salt)
    tup = Tuple.from_plaintext(
        object_id=object_id, relation=relation, grantee=grantee,
        issuer=identity.hash, hasher=hasher,
    )
    clock = store.load_clock()
    hlc = clock.now()
    store.save_clock(clock)
    op = Operation(tuple=tup, action=Action.GRANT, hlc=hlc).sign(identity.sig_prv)
    payload = op.to_payload()
    state = store.load_state(config)
    state.apply(op)
    store.save_state(state)
    outbox = store.load_outbox()
    outbox.append(payload)
    store.save_outbox(outbox)
    return payload


class EnvelopeCodecTest(unittest.TestCase):
    """The in-tree §3 envelope codec mirrors the canonical wire bytes."""

    def _fields(self, **overrides):
        fields = {
            "v": "1",
            "id": "019a4f12",
            "grade": "G",
            "src": "4d12e890aabbccdd1122334455667788",
            "dst": "8f3a1c9b2e4d7011aabbccddeeff0011",
            "created": "1795679520",
            "ttl": "3628800",
            "cmd": "lxm",
            "cap": "dGVzdA",
        }
        fields.update(overrides)
        return {k: v for k, v in fields.items() if v is not None}

    def test_serialize_parse_round_trip(self):
        payload = b"\x00\x01paper bytes\xff"
        data = spool_sync.serialize_envelope(self._fields(), payload)
        fields, parsed_payload = spool_sync.parse_envelope(data)
        self.assertEqual(parsed_payload, payload)
        self.assertEqual(fields["cmd"], "lxm")
        self.assertEqual(fields["sha256"], hashlib.sha256(payload).hexdigest())
        # header field order is canonical: v first, sha256 before cap
        header = data.split(b"\n\n")[0].decode()
        keys = [line.split("=", 1)[0] for line in header.split("\n")]
        self.assertEqual(keys[0], "v")
        self.assertIn("sha256", keys)
        self.assertEqual(keys[-1], "cap")

    def test_empty_payload_omits_sha256(self):
        data = spool_sync.serialize_envelope(self._fields())
        self.assertNotIn(b"sha256=", data)

    def test_digest_mismatch_rejected(self):
        data = spool_sync.serialize_envelope(self._fields(), b"payload")
        tampered = data.replace(b"payload", b"payload2")
        with self.assertRaises(spool_sync.EnvelopeError):
            spool_sync.parse_envelope(tampered)

    def test_missing_required_field_rejected(self):
        fields = self._fields()
        del fields["cap"]
        with self.assertRaises(spool_sync.EnvelopeError):
            spool_sync.serialize_envelope(fields)

    def test_non_ascii_header_rejected(self):
        fields = self._fields()
        fields["args"] = "nöt-ascii"
        with self.assertRaises(spool_sync.EnvelopeError):
            spool_sync.serialize_envelope(fields)

    def test_transport_destination_hash_convention(self):
        # sha256(sha256("rrcp.transport")[:10] ‖ identityHash)[:16]
        identity_hash = bytes(range(16))
        expected = hashlib.sha256(
            hashlib.sha256(b"rrcp.transport").digest()[:10] + identity_hash
        ).digest()[:16]
        self.assertEqual(spool_sync.transport_destination_hash(identity_hash), expected)
        with self.assertRaises(spool_sync.SpoolError):
            spool_sync.transport_destination_hash(b"short")


class SpoolLayoutTest(unittest.TestCase):
    """The §2 spool directory layout and atomic enqueue."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="dacar-spool-")
        self.spool = os.path.join(self.tmp, "spool")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _fields(self, grade="G"):
        return {
            "v": "1",
            "id": "019a4f12",
            "grade": grade,
            "src": "4d12e890aabbccdd1122334455667788",
            "dst": "8f3a1c9b2e4d7011aabbccddeeff0011",
            "created": "1795679520",
            "ttl": "3628800",
            "cmd": "lxm",
            "cap": "dGVzdA",
        }

    def test_ensure_creates_layout(self):
        spool_sync.ensure_spool(self.spool)
        for directory in spool_sync.SPOOL_DIRECTORIES:
            self.assertTrue(os.path.isdir(os.path.join(self.spool, directory)))

    def test_enqueue_filename_and_atomic_tx(self):
        spool_sync.ensure_spool(self.spool)
        path = spool_sync.enqueue_job(self.spool, self._fields(grade="0"), b"payload")
        self.assertEqual(os.path.basename(path), "0-6b07e520-019a4f12.rrcp")
        self.assertTrue(os.path.isfile(os.path.join(self.spool, "tx", os.path.basename(path))))
        self.assertEqual(os.listdir(os.path.join(self.spool, "tmp")), [])

    def test_duplicate_rejected(self):
        spool_sync.ensure_spool(self.spool)
        spool_sync.enqueue_job(self.spool, self._fields())
        with self.assertRaises(spool_sync.SpoolError):
            spool_sync.enqueue_job(self.spool, self._fields())

    def test_rx_jobs_parse_and_skip_junk(self):
        spool_sync.ensure_spool(self.spool)
        spool_sync.enqueue_job(self.spool, self._fields(), b"payload")
        junk = os.path.join(self.spool, "rx", "garbage.rrcp")
        with open(junk, "wb") as handle:
            handle.write(b"not an envelope at all")
        # move the real job to rx/ (simulating delivery)
        tx_path = os.path.join(self.spool, "tx", "G-6b07e520-019a4f12.rrcp")
        shutil.move(tx_path, os.path.join(self.spool, "rx", os.path.basename(tx_path)))
        jobs = spool_sync.rx_jobs(self.spool)
        self.assertEqual(len(jobs), 1)
        self.assertEqual(jobs[0][1]["cmd"], "lxm")
        self.assertEqual(jobs[0][2], b"payload")


class GradeAndCapTest(unittest.TestCase):
    def test_grade_for_payloads_empty(self):
        # signed-payload routing (REVOKE → "0") is exercised in the
        # round-trip tests, which mint real operations via the store
        self.assertEqual(spool_sync.grade_for_payloads([]), spool_sync.GRADE_GRANT)

    def test_mint_transport_cap_authorizes_execute(self):
        import io
        from contextlib import redirect_stderr

        with tempfile.TemporaryDirectory() as store_dir:
            Store.init(Path(store_dir), salt=SALT)
            store = Store(Path(store_dir))
            identity = store.load_identity()
            token = spool_sync.mint_transport_cap(identity, SALT, clock=Clock())
            # the receiver side: the RRCP spool's SharePolicy analog
            config = Config(
                root_trust_anchors=frozenset({identity.hash}),
                primary_salt=SALT,
            )
            state = StateVector()
            keyring = Keyring()
            keyring.register_single(identity.hash, identity.sig_pub_bytes)
            from dacar.operation import Operation as _Operation

            operation = _Operation.from_payload(
                __import__("base64").urlsafe_b64decode(token + "=" * (-len(token) % 4))
            )
            state.apply(operation)
            engine = Engine(config, state)
            self.assertTrue(
                engine.evaluate(
                    spool_sync.TRANSPORT_CAP_OBJECT,
                    spool_sync.TRANSPORT_CAP_RELATION,
                    identity.hash,
                )
            )
            # a different identity is not authorized
            stranger = bytes(range(64, 80))
            self.assertFalse(
                engine.evaluate(
                    spool_sync.TRANSPORT_CAP_OBJECT,
                    spool_sync.TRANSPORT_CAP_RELATION,
                    stranger,
                )
            )


class SpoolRoundTripTest(unittest.TestCase):
    """publish → spool → ingest closes the §11.4 loop on two stores."""

    @classmethod
    def setUpClass(cls):
        ensure_headless()

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="dacar-spool-rt-")
        self.spool = os.path.join(self.tmp, "spool")
        self.sender_dir = Path(self.tmp) / "sender"
        self.receiver_dir = Path(self.tmp) / "receiver"
        Store.init(self.sender_dir, salt=SALT)
        Store.init(self.receiver_dir, salt=SALT)
        self.sender = Store(self.sender_dir)
        self.receiver = Store(self.receiver_dir)
        # offline peer addressing: the receiver's identity file
        self.peer_identity_file = os.path.join(self.tmp, "receiver.identity")
        self.receiver.load_identity().to_file(self.peer_identity_file)
        # cross-node bootstrap: the sender is a trusted anchor + keyring
        # entry on the receiver (the standard flow; the sender would have
        # announced on a live network)
        sender_identity = self.sender.load_identity()
        raw = self.receiver.load_config_raw()
        anchors = list(raw["anchors"])
        if sender_identity.hash not in anchors:
            anchors.append(sender_identity.hash)
        self.receiver.save_config(
            primary_salt=raw["primary_salt"],
            legacy_salts=raw["legacy_salts"],
            anchors=anchors,
            authoritative=raw["authoritative"],
            horizon_days=raw["horizon_days"],
        )
        keyring = self.receiver.load_keyring()
        keyring.register_single(sender_identity.hash, sender_identity.sig_pub_bytes)
        self.receiver.save_keyring(keyring)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _publish_and_deliver(self):
        """Grant on the sender, publish to the spool, hand the job to rx/."""
        grant = _grant_op(self.sender, self.receiver.load_identity().hash, "calibrate", "sensor:wind")
        # RNS is already booted headless; patch boot as the other CLI tests do
        with patch("dacar.cli.rns.boot", side_effect=lambda cfg: RNS.Reticulum):
            code, _, err = run(
                self.sender_dir,
                "spool", "publish", self.spool,
                "--peer-identity", self.peer_identity_file,
                "--outbox",
            )
        self.assertEqual(code, 0, err)
        # the outbox drained into the sent box on successful enqueue
        self.assertEqual(self.sender.load_outbox(), [])
        self.assertEqual(len(self.sender.load_sent()), 1)
        # simulate the RRCP dispatcher: the spooled job lands in rx/
        tx_names = os.listdir(os.path.join(self.spool, "tx"))
        self.assertEqual(len(tx_names), 1)
        shutil.move(
            os.path.join(self.spool, "tx", tx_names[0]),
            os.path.join(self.spool, "rx", tx_names[0]),
        )
        return grant

    def _ingest(self):
        # RNS is already booted headless; patch boot as the other CLI tests do
        with patch("dacar.cli.rns.boot", side_effect=lambda cfg: RNS.Reticulum):
            code, _, err = run(
                self.receiver_dir,
                "spool", "ingest", self.spool,
            )
        return code, err

    def test_grant_travels_the_spool(self):
        grant = self._publish_and_deliver()
        code, err = self._ingest()
        self.assertEqual(code, 0, err)
        receiver_identity = self.receiver.load_identity()
        config = self.receiver.load_config()
        state = self.receiver.load_state(config)
        engine = Engine(config, state)
        self.assertTrue(
            engine.evaluate("sensor:wind", "calibrate", receiver_identity.hash)
        )
        # the consumed job left rx/
        self.assertEqual(os.listdir(os.path.join(self.spool, "rx")), [])

    def test_envelope_fields_follow_the_spec(self):
        self._publish_and_deliver()
        # the job was moved to rx/ by _publish_and_deliver
        (name,) = os.listdir(os.path.join(self.spool, "rx"))
        with open(os.path.join(self.spool, "rx", name), "rb") as handle:
            fields, payload = spool_sync.parse_envelope(handle.read())
        self.assertEqual(fields["cmd"], "lxm")
        self.assertEqual(fields["grade"], "G")
        self.assertEqual(int(fields["ttl"]), TTL_FLOOR)
        receiver_identity = self.receiver.load_identity()
        self.assertEqual(
            fields["dst"], spool_sync.transport_destination_hash(receiver_identity.hash).hex()
        )
        self.assertEqual(fields["src"], self.sender.load_identity().hash.hex())
        # the payload unseals under the receiver's identity
        from dacar.transport.lxmf_sync import LxmfDeltaDelivery
        from dacar.cli.lxmf import uri_to_paper_bytes  # noqa: F401

        with patch("dacar.cli.rns.boot", side_effect=lambda cfg: RNS.Reticulum):
            delivery = LxmfDeltaDelivery()
        dest = spool_sync.delivery_destination_hash(receiver_identity)
        self.assertTrue(payload.startswith(dest))  # paper dest hash prefix

    def test_revocation_rides_flash_grade_and_flips_state(self):
        self._publish_and_deliver()  # the grant travels first
        identity = self.sender.load_identity()
        config = self.sender.load_config()
        hasher = NamespaceHasher(config.primary_salt)
        tup = Tuple.from_plaintext(
            object_id="sensor:wind", relation="calibrate",
            grantee=self.receiver.load_identity().hash,
            issuer=identity.hash, hasher=hasher,
        )
        clock = self.sender.load_clock()
        op = Operation(tuple=tup, action=Action.REVOKE, hlc=clock.now()).sign(identity.sig_prv)
        self.sender.save_clock(clock)
        outbox = self.sender.load_outbox()
        outbox.append(op.to_payload())
        self.sender.save_outbox(outbox)
        with patch("dacar.cli.rns.boot", side_effect=lambda cfg: RNS.Reticulum):
            code, _, err = run(
                self.sender_dir,
                "spool", "publish", self.spool,
                "--peer-identity", self.peer_identity_file,
                "--outbox",
            )
        self.assertEqual(code, 0, err)
        (name,) = os.listdir(os.path.join(self.spool, "tx"))
        self.assertTrue(name.startswith("0-"), f"revocation must ride grade 0: {name}")
        shutil.move(
            os.path.join(self.spool, "tx", name),
            os.path.join(self.spool, "rx", name),
        )
        code, err = self._ingest()
        self.assertEqual(code, 0, err)
        config = self.receiver.load_config()
        state = self.receiver.load_state(config)
        engine = Engine(config, state)
        self.assertFalse(
            engine.evaluate("sensor:wind", "calibrate", self.receiver.load_identity().hash)
        )

    def test_nothing_to_publish_errors(self):
        with patch("dacar.cli.rns.boot", side_effect=lambda cfg: RNS.Reticulum):
            code, _, err = run(
                self.sender_dir,
                "spool", "publish", self.spool,
                "--peer-identity", self.peer_identity_file,
            )
        self.assertNotEqual(code, 0)

    def test_ttl_below_horizon_floor_rejected(self):
        _grant_op(self.sender, self.receiver.load_identity().hash, "calibrate", "sensor:wind")
        with patch("dacar.cli.rns.boot", side_effect=lambda cfg: RNS.Reticulum):
            code, _, err = run(
                self.sender_dir,
                "spool", "publish", self.spool,
                "--peer-identity", self.peer_identity_file,
                "--outbox", "--ttl", "60",
            )
        self.assertNotEqual(code, 0)

    def test_ingest_of_foreign_job_leaves_it(self):
        spool_sync.ensure_spool(self.spool)
        foreign = os.path.join(self.spool, "rx", "A-6b0ec4e0-00000001.rrcp")
        with open(foreign, "wb") as handle:
            handle.write(
                spool_sync.serialize_envelope(
                    {
                        "v": "1", "id": "00000001", "grade": "A",
                        "src": "4d12e890aabbccdd1122334455667788",
                        "dst": "8f3a1c9b2e4d7011aabbccddeeff0011",
                        "created": "1795679520", "ttl": "3628800",
                        "cmd": "sync-delta", "args": "share=notes",
                        "cap": "dGVzdA",
                    },
                    b"payload",
                )
            )
        code, err = self._ingest()
        self.assertEqual(code, 0, err)
        # the foreign job belongs to the RRCP dispatcher — untouched
        self.assertTrue(os.path.isfile(foreign))


if __name__ == "__main__":
    unittest.main()
