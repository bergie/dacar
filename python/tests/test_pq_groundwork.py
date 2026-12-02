"""Conformance smoketests for the SPEC 1.8 post-quantum groundwork.

Covers the Phase A deliverables from the post-quantum draft (§0/§F):

1. **Fail-closed envelope dispatch (§5.5 / §F1).** A v1 receiver MUST drop a
   future-suite 2-element ``[ <suite_byte>, <body> ]`` payload as malformed at
   the 8-element guard, before any field access — for every shape an early
   suite could take. Verified empirically here (work doc #19).

2. **Unknown-key preservation (§13.2 / §F1).** Unknown option keys and
   sections in the INI ``config`` MUST survive a rewrite, so a key written by
   a newer implementation (e.g. ``anchor_pq_commitments``, §4.1.1) cannot be
   silently dropped — and thereby silently unpin an anchor — by an older CLI
   re-saving the config.

3. **Parsing limits and the cost-weighted verification budget (§7.4 / §F4).**
   Pre-parse caps (64 KB unread, S ≤ 8, N ≤ 8, batch ≤ 32), the per-message
   budget spent in order with the remainder dropped individually, and the
   node-level rolling budget that defers (raises ``BudgetExhausted``) rather
   than drops.

4. **Cheap-checks-first (§7.4).** The §12 future-skew and §9 intake-horizon
   predicates run before any signature work: a forged Delta with a stale or
   future-skewed timestamp never reaches Ed25519 verification.

5. **Anchor PQ commitments (§4.1.1).** Full 32-byte SHA-256 commitments,
   single-identity anchors only, fail-closed validation, and the mandatory
   ``pin configured but not enforced`` warning.

6. **PQ store records (§13.12/§13.13).** Versioned ``pq_public_keys.msgpack``
   cache (hash-mismatched entries dropped on load) and the raw 32-byte
   ``identity_pq`` seed file.
"""

from __future__ import annotations

import configparser
import hashlib
import tempfile
import unittest
import warnings
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dacar import Action, Keyring, StateVector, serialization
from dacar.cli.store import Store
from dacar.config import Config, UnenforcedPinWarning
from dacar.delta import (
    MAX_BATCH_SIZE,
    BudgetExhausted,
    DeltaReceiver,
    VerificationBudget,
)
from dacar.hlc import pack
from dacar.namespace import HASH_SIZE, SALT_SIZE, NamespaceHasher
from dacar.operation import MAX_PAYLOAD_SIZE, MAX_SEGMENTS, MAX_SIGNATURES, Operation
from dacar.threshold import ThresholdGroup
from dacar.tuple import Tuple

HASHER = NamespaceHasher(bytes(range(SALT_SIZE)))
GRANTEE = bytes(range(HASH_SIZE, HASH_SIZE * 2))
HLC = pack(1_700_000_000_000, 0)


def _identity_hash(priv: Ed25519PrivateKey) -> bytes:
    """RNS-style identity hash: SHA-256(public key) truncated to 16 bytes."""
    return hashlib.sha256(priv.public_key().public_bytes_raw()).digest()[:HASH_SIZE]


def _make_op(issuer: bytes, *, signers=(), hlc=HLC, segments=2, action=Action.GRANT) -> Operation:
    t = Tuple.from_plaintext(
        object_id=":".join(f"seg{i}" for i in range(segments)),
        relation="calibrate",
        grantee=GRANTEE,
        issuer=issuer,
        hasher=HASHER,
    )
    op = Operation(tuple=t, action=action, hlc=hlc)
    return op.sign(*signers) if signers else op


def _payload_with_sigs(issuer: bytes, sigs) -> bytes:
    """Hand-build a §5.3 payload bypassing the constructor's own caps."""
    return serialization.packb(
        [
            issuer,
            GRANTEE,
            int(Action.GRANT),
            1_700_000_000_000 << 16,
            bytes(16),
            [bytes(16)],
            False,
            list(sigs),
        ]
    )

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


class _ReceiverFixture(unittest.TestCase):
    """Shared fixtures for §7.4 receiver tests."""

    def _receiver(self, budget=None):
        priv = Ed25519PrivateKey.generate()
        issuer = _identity_hash(priv)
        kr = Keyring().register_single(issuer, priv.public_key().public_bytes_raw())
        rx = DeltaReceiver(StateVector(), kr, budget=budget)
        return rx, issuer, priv

    def _op(self, issuer, *, signers, hlc=HLC, segments=2, action=Action.GRANT):
        t = Tuple.from_plaintext(
            object_id=":".join(f"seg{i}" for i in range(segments)),
            relation="calibrate",
            grantee=GRANTEE,
            issuer=issuer,
            hasher=HASHER,
        )
        return Operation(tuple=t, action=action, hlc=hlc).sign(*signers)


class CapsTest(unittest.TestCase):
    """§7.4 pre-parse length limits and segment/signature caps."""

    def test_oversized_payload_dropped_unread(self) -> None:
        payload = b"\x00" * (MAX_PAYLOAD_SIZE + 1)
        with self.assertRaises(ValueError) as ctx:
            Operation.from_payload(payload)
        self.assertIn("pre-parse", str(ctx.exception))

    def test_segment_cap(self) -> None:
        priv = Ed25519PrivateKey.generate()
        issuer = _identity_hash(priv)
        with self.assertRaises(ValueError) as ctx:
            _make_op(issuer, signers=(priv,), segments=MAX_SEGMENTS + 1)
        self.assertIn("§7.4", str(ctx.exception))

    def test_signature_cap(self) -> None:
        priv = Ed25519PrivateKey.generate()
        issuer = _identity_hash(priv)
        sigs = tuple(bytes(64) for _ in range(MAX_SIGNATURES + 1))
        with self.assertRaises(ValueError):
            Operation.from_payload(_payload_with_sigs(issuer, sigs))

    def test_constructor_caps(self) -> None:
        priv = Ed25519PrivateKey.generate()
        issuer = _identity_hash(priv)
        with self.assertRaises(ValueError):
            _make_op(issuer, signers=(priv,) * (MAX_SIGNATURES + 1))


class VerificationBudgetTest(unittest.TestCase):
    """§7.4: cost-weighted rolling budget semantics."""

    def _budget(self, window_units=4, window_s=60.0):
        self.now = [100.0]
        return VerificationBudget(
            window_units=window_units,
            window_s=window_s,
            clock=lambda: self.now[0],
        )

    def test_weights_are_cost_weighted(self) -> None:
        priv = Ed25519PrivateKey.generate()
        op = _make_op(_identity_hash(priv), signers=(priv,))
        self.assertEqual(1, VerificationBudget().units_for(op))

    def test_exhaustion_raises_instead_of_dropping(self) -> None:
        budget = self._budget(window_units=2)
        budget.reserve(2)
        self.assertEqual(0, budget.remaining())
        with self.assertRaises(BudgetExhausted):
            budget.reserve(1)  # defer, never drop (§7.4)

    def test_window_expiry_recovers(self) -> None:
        budget = self._budget(window_units=2, window_s=10.0)
        budget.reserve(2)
        with self.assertRaises(BudgetExhausted):
            budget.reserve(1)
        self.now[0] += 11.0  # past the window
        self.assertEqual(2, budget.remaining())
        budget.reserve(2)


class BatchBudgetTest(_ReceiverFixture):
    """§7.4: per-message budget spent in order; remainder dropped individually.

    Never all-or-nothing (§11.2): verified elements apply, the rest does not
    invalidate them.
    """

    def test_per_message_budget_drops_remainder_individually(self) -> None:
        rx, issuer, priv = self._receiver(budget=VerificationBudget(per_message_units=4))
        payloads = []
        for i in range(6):
            op = self._op(issuer, signers=(priv,), hlc=pack(1_700_000_000_000 + i, 0))
            payloads.append(op.to_payload())
        batch = serialization.packb(payloads)
        applied = rx.apply_payloads(batch, now_ms=1_700_000_000_000)
        self.assertEqual(4, applied)  # floor(4 / 1) of 6 — remainder dropped individually

    def test_batch_cap_drops_whole_payload_before_hashing(self) -> None:
        rx, issuer, priv = self._receiver()
        payloads = [self._op(issuer, signers=(priv,)).to_payload() for _ in range(MAX_BATCH_SIZE + 1)]
        self.assertEqual(0, rx.apply_payloads(serialization.packb(payloads)))

    def test_node_level_exhaustion_defers(self) -> None:
        rx, issuer, priv = self._receiver(
            budget=VerificationBudget(window_units=2, window_s=60.0, clock=lambda: self._now[0])
        )
        self._now = [100.0]
        op = self._op(issuer, signers=(priv,))
        self.assertTrue(rx.apply_payload(op.to_payload(), now_ms=1_700_000_000_000))
        self.assertTrue(rx.apply_payload(op.to_payload(), now_ms=1_700_000_000_000))
        with self.assertRaises(BudgetExhausted):
            rx.apply_payload(op.to_payload(), now_ms=1_700_000_000_000)  # defer, not drop
        self._now[0] += 61.0
        self.assertTrue(rx.apply_payload(op.to_payload(), now_ms=1_700_000_000_000))


class CheapChecksFirstTest(_ReceiverFixture):
    """§7.4: §12/§9 intake predicates run before any signature work."""

    def _forged_op(self, issuer, hlc):
        # Correct structure, but signed by a key the issuer never published.
        forged_priv = Ed25519PrivateKey.generate()
        return self._op(issuer, signers=(forged_priv,), hlc=hlc)

    def test_stale_forged_delta_never_reaches_verification(self) -> None:
        rx, issuer, _ = self._receiver()
        calls = []
        rx._resolver = lambda issuer_hash: calls.append(issuer_hash) or None
        stale = pack(1_700_000_000_000 - 400 * 86_400_000, 0)  # beyond §9 horizon
        self.assertFalse(rx.apply_payload(self._forged_op(issuer, stale).to_payload(), now_ms=1_700_000_000_000))
        self.assertEqual([], calls, "resolver must not be consulted before cheap checks")

    def test_future_skewed_forged_delta_never_reaches_verification(self) -> None:
        rx, issuer, _ = self._receiver()
        calls = []
        rx._resolver = lambda issuer_hash: calls.append(issuer_hash) or None
        future = pack(1_700_000_000_000 + 25 * 3600_000, 0)  # beyond §12 skew
        self.assertFalse(rx.apply_payload(self._forged_op(issuer, future).to_payload(), now_ms=1_700_000_000_000))
        self.assertEqual([], calls)

    def test_well_timed_forged_delta_is_verified_and_dropped(self) -> None:
        rx, issuer, _ = self._receiver()
        calls = []
        rx._resolver = lambda issuer_hash: calls.append(issuer_hash) or None
        self.assertFalse(rx.apply_payload(self._forged_op(issuer, HLC).to_payload(), now_ms=1_700_000_000_000))
        self.assertEqual(1, len(calls), "control: the resolver is consulted once the cheap checks pass")


class AnchorPqCommitmentTest(unittest.TestCase):
    """§4.1.1: out-of-band anchor PQ commitments, fail-closed validation."""

    ANCHOR = bytes(range(16))
    COMMITMENT = hashlib.sha256(b"ml-dsa-65-pk").digest()

    def _config(self, **kwargs):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UnenforcedPinWarning)
            return Config(root_trust_anchors={self.ANCHOR}, **kwargs)

    def test_commitment_round_trip(self) -> None:
        cfg = self._config(anchor_pq_commitments={self.ANCHOR: self.COMMITMENT})
        self.assertEqual(self.COMMITMENT, cfg.pq_commitment_for(self.ANCHOR))

    def test_commitment_requires_full_32_bytes(self) -> None:
        with self.assertRaises(ValueError):
            self._config(anchor_pq_commitments={self.ANCHOR: self.COMMITMENT[:16]})

    def test_commitment_requires_known_anchor(self) -> None:
        with self.assertRaises(ValueError):
            self._config(anchor_pq_commitments={bytes(range(1, 17)): self.COMMITMENT})

    def test_group_anchors_rejected(self) -> None:
        m1, m2 = bytes(range(16, 32)), bytes(range(32, 48))
        group = ThresholdGroup((m1, m2), 1)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UnenforcedPinWarning)
            with self.assertRaises(ValueError) as ctx:
                Config(
                    root_trust_anchors={self.ANCHOR, group.group_id},
                    anchor_pq_commitments={group.group_id: self.COMMITMENT},
                    threshold_groups=(group,),
                )
        self.assertIn("single-identity", str(ctx.exception))

    def test_unenforced_pin_warning_is_mandatory(self) -> None:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            Config(root_trust_anchors={self.ANCHOR}, anchor_pq_commitments={self.ANCHOR: self.COMMITMENT})
        self.assertTrue(any(isinstance(w.message, UnenforcedPinWarning) for w in caught))

    def test_soft_transition_flag(self) -> None:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            cfg = Config(
                root_trust_anchors={self.ANCHOR},
                anchor_pq_commitments={self.ANCHOR: self.COMMITMENT},
                anchor_soft_transition={self.ANCHOR},
            )
        self.assertTrue(cfg.is_soft_transition(self.ANCHOR))
        self.assertTrue(any("soft transition" in str(w.message) for w in caught))

    def test_soft_transition_requires_known_anchor(self) -> None:
        with self.assertRaises(ValueError):
            self._config(anchor_soft_transition={bytes(range(1, 17))})


class PqStoreRecordsTest(unittest.TestCase):
    """§13.12/§13.13: PQ public-key cache and the node PQ seed."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store = Store.init(Path(self._tmp.name), salt=bytes(range(32)))

    def test_pq_keys_lazy(self) -> None:
        self.assertFalse(self.store.pq_keys_path.exists())
        self.assertEqual({}, self.store.load_pq_keys())

    def test_pq_keys_round_trip(self) -> None:
        pk = b"\x01" * 1952  # ML-DSA-65 public key size
        commitment = hashlib.sha256(pk).digest()
        self.store.save_pq_keys({commitment: pk})
        self.assertEqual({commitment: pk}, self.store.load_pq_keys())

    def test_pq_keys_hash_mismatch_dropped(self) -> None:
        pk = b"\x02" * 1952
        bogus = hashlib.sha256(b"other").digest()
        self.store.save_pq_keys({bogus: pk})
        # Corrupt the stored commitment (hand-edit the file).
        raw = self.store.pq_keys_path.read_bytes()
        self.store.pq_keys_path.write_bytes(raw.replace(bogus.hex().encode(), ("ff" * 32).encode()))
        self.assertEqual({}, self.store.load_pq_keys())

    def test_identity_pq_round_trip(self) -> None:
        seed = b"\x03" * 32
        self.store.save_identity_pq(seed)
        self.assertEqual(seed, self.store.load_identity_pq())
        self.assertTrue(self.store.identity_pq_path.exists())

    def test_identity_pq_missing_is_none(self) -> None:
        self.assertIsNone(self.store.load_identity_pq())

    def test_identity_pq_wrong_size_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.store.save_identity_pq(b"\x04" * 31)
        self.assertIsNone(self.store.load_identity_pq())


if __name__ == "__main__":
    unittest.main()
