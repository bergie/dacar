"""Conformance smoketests for the SPEC 1.8 post-quantum groundwork.

Covers two Phase A deliverables from the post-quantum draft (§0/§F):

1. **Fail-closed envelope dispatch (§5.5 / §F1).** A v1 receiver MUST drop a
   future-suite 2-element ``[ <suite_byte>, <body> ]`` payload as malformed at
   the 8-element guard, before any field access — for every shape an early
   suite could take. Verified empirically here (work doc #19).

2. **Unknown-key preservation (§13.2 / §F1).** Unknown option keys and
   sections in the INI ``config`` MUST survive a rewrite, so a key written by
   a newer implementation (e.g. ``anchor_pq_commitments``, §4.1.1) cannot be
   silently dropped — and thereby silently unpin an anchor — by an older CLI
   re-saving the config.
"""

from __future__ import annotations

import configparser
import tempfile
import unittest
from pathlib import Path

from dacar import serialization
from dacar.cli.store import Store
from dacar.operation import Operation

# The exact malformed-input matrix verified during the §0 verification log.
_ENVELOPE_VARIANTS = {
    "v2-envelope [2, body]": [b"\x02", b"x" * 64],
    "[2, array-body]": [2, [1, 2, 3]],
    "[2, str]": [2, "hello"],
    "[0x01, body]": [1, b"\x00" * 200],
    "empty": [],
    "9-element v1+extra": [
        b"\x00" * 16,
        b"\x00" * 16,
        1,
        1,
        b"\x00" * 16,
        [b"\x00" * 16],
        False,
        [b"\x00" * 64],
        b"extra",
    ],
}


class EnvelopeDispatchTest(unittest.TestCase):
    """§5.5: future-suite payloads are dropped fail-closed by v1 decoders."""

    def test_two_element_envelope_dropped_before_field_access(self) -> None:
        for name, fields in _ENVELOPE_VARIANTS.items():
            with self.subTest(variant=name):
                payload = serialization.packb(fields)
                with self.assertRaises(ValueError) as ctx:
                    Operation.from_payload(payload)
                self.assertIn("8-element", str(ctx.exception))

    def test_valid_8_element_structure_still_decodes(self) -> None:
        # Control: a structurally-valid v1 payload reaches field validation
        # (it fails later on the unknown issuer, not at the shape guard).
        payload = serialization.packb(
            [b"\x00" * 16, b"\x00" * 16, 1, 1, b"\x00" * 16, [b"\x00" * 16], False, [b"\x00" * 64]]
        )
        try:
            Operation.from_payload(payload)
        except ValueError as exc:
            self.assertNotIn("8-element", str(exc))


class UnknownConfigKeyPreservationTest(unittest.TestCase):
    """§13.2: unknown keys/sections survive a config rewrite (Python CLI)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store = Store.init(Path(self._tmp.name), salt=bytes(range(32)))

    def _with_unknown_keys(self) -> None:
        config_path = self.store.config_path
        lines = config_path.read_text(encoding="utf-8").splitlines()
        out = []
        for line in lines:
            out.append(line)
            if line.startswith("anchors = "):
                out.append(f"anchor_pq_commitments = {'aa' * 16}={'bb' * 32}")
        out.extend(["", "[future]", "some_key = some_value"])
        config_path.write_text("\n".join(out) + "\n", encoding="utf-8")

    def test_unknown_keys_tolerated_on_load(self) -> None:
        self._with_unknown_keys()
        raw = self.store.load_config_raw()  # must not raise, must ignore
        self.assertTrue(raw["anchors"])

    def test_unknown_keys_survive_rewrite(self) -> None:
        self._with_unknown_keys()
        raw = self.store.load_config_raw()
        self.store.save_config(primary_salt=raw["primary_salt"], horizon_days=181)
        parser = configparser.ConfigParser()
        parser.read(self.store.config_path)
        self.assertEqual(
            parser.get("trust", "anchor_pq_commitments"),
            "aa" * 16 + "=" + "bb" * 32,
        )
        self.assertEqual(parser.get("future", "some_key"), "some_value")
        # Known keys still rewritten correctly.
        self.assertEqual(parser.get("policy", "deletion_horizon_days"), "181")
        self.assertTrue(parser.get("trust", "anchors"))


if __name__ == "__main__":
    unittest.main()
