"""The §11.4 cross-language fixture generator (SPEC §11.4, work doc #20).

``scripts/generate_rrcp_fixture.py`` authors the Dacar-side RRCP fixture the
rrcp dispatcher suites consume: one ``cmd=lxm`` envelope whose payload is a
sealed §11.3 Paper Message carrying one signed GRANT, with the
``rrcp:cmd:lxm``/``execute`` transport cap minted by the store identity.
Everything except the paper seal's ephemeral X25519 key is pinned; this
suite verifies the regenerated artifact is well-formed, deterministic where
it can be, and round-trips through dacar's own ingest path.
"""

import os
import sys
import tempfile
import unittest

import RNS

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.generate_rrcp_fixture import (  # noqa: E402
    CREATED,
    ENVELOPE_ID,
    GRANTEE,
    RECIPIENT_PRIVATE_KEY,
    SALT,
    SENDER_PRIVATE_KEY,
    TTL,
    main as generate,
)

from dacar.transport import spool_sync  # noqa: E402


class RrcpFixtureGenerationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="dacar-rrcp-fixture-")
        self.out = os.path.join(self.tmp.name, "fixtures")
        generate(self.out)

    def _read(self, name):
        with open(os.path.join(self.out, name), "rb") as handle:
            return handle.read()

    def _keys(self):
        keys = {}
        for line in self._read("dacar-grant-keys.txt").decode().splitlines():
            key, sep, value = line.partition("=")
            if sep:
                keys[key] = value
        return keys

    def test_envelope_header_is_deterministic_and_spec_conformant(self):
        fields, payload = spool_sync.parse_envelope(self._read("envelope-dacar-grant.rrcp"))
        self.assertEqual(fields["v"], "1")
        self.assertEqual(fields["id"], ENVELOPE_ID)
        self.assertEqual(fields["cmd"], "lxm")
        self.assertEqual(fields["grade"], spool_sync.GRADE_GRANT)
        self.assertEqual(int(fields["created"]), CREATED)
        self.assertEqual(int(fields["ttl"]), TTL)
        self.assertGreaterEqual(int(fields["ttl"]), spool_sync.MIN_TTL_SECONDS)
        self.assertEqual(
            fields["dst"], spool_sync.transport_destination_hash(bytes.fromhex(self._keys()["recipient_identity_hash"])).hex()
        )
        self.assertTrue(payload)  # the sealed paper message

    def test_generated_files_round_trip_through_dacar(self):
        keys = self._keys()
        recipient = RNS.Identity(create_keys=False)
        recipient.load_private_key(bytes.fromhex(keys["recipient_private_key"]))
        sender = RNS.Identity(create_keys=False)
        sender.load_private_key(bytes.fromhex(keys["sender_private_key"]))

        from dacar.cli.lxmf import boot_lxmf_router
        from dacar.cli.rns import boot
        from dacar.delta import DeltaReceiver, VerificationBudget
        from dacar.transport.lxmf_sync import LxmfDeltaDelivery
        from dacar.transport.rns_identity import RnsIdentityResolver
        from dacar.verifier import Keyring

        if RNS.Reticulum.get_instance() is None:
            boot(None)  # headless instance when the generator has not made one
        # the receiver-side policy replica: the sender is the root anchor
        # and its Ed25519 key is pinned (the cross-node bootstrap)
        keyring = Keyring()
        keyring.register_single(sender.hash, sender.sig_pub_bytes)

        class _Receiver:
            state = None

        class _FakeStore:
            def load_keyring(self):
                return keyring

            def save_keyring(self, _keyring):
                pass

        payload = self._read("envelope-dacar-grant.rrcp")
        fields, paper = spool_sync.parse_envelope(payload)

        from dacar import Engine, Config, StateVector

        config = Config(
            root_trust_anchors=frozenset({sender.hash}),
            primary_salt=SALT,
        )
        state = StateVector()
        resolver = RnsIdentityResolver(fallback=keyring)
        rx = DeltaReceiver(state, resolver, budget=VerificationBudget())

        applied = []
        _apply = rx.apply_payload

        def _recording(payload_, **kwargs):
            ok = _apply(payload_, **kwargs)
            if ok:
                applied.append(bytes(payload_))
            return ok

        rx.apply_payload = _recording
        router = boot_lxmf_router(recipient, self.tmp.name)
        delivery = LxmfDeltaDelivery(receiver=rx, router=router)
        router.register_delivery_callback(delivery.handle_delivery)

        self.assertTrue(delivery.ingest_paper(paper))
        self.assertEqual(len(applied), 1)
        # the grant is evaluatable: sender-issued, receiver-known
        from dacar.engine import Engine as _Engine

        engine = _Engine(config, state)
        self.assertTrue(engine.evaluate(keys["object"], keys["relation"], GRANTEE))


if __name__ == "__main__":
    unittest.main()
