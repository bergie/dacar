"""Transport-agnostic Delta receive boundary (spec §11.2.4).

Every transport — RFed (§11.1), LXMF store-and-forward (§11.2), and optical
Paper Messages (§11.3) — funnels incoming bytes through one identical path:
decode the §5.3 Operation payload, authenticate it via verify-on-ingest
(§5.2 / §11.2.4), and merge it into the CRDT. :class:`DeltaReceiver` is that
shared boundary. Malformed or unauthenticated Deltas are dropped silently
rather than propagated into state or crashing a transport callback.

This keeps the (optional) transport adapters thin: an adapter only has to
hand received bytes to :meth:`DeltaReceiver.apply_payload`, regardless of
whether they arrived over RFed, LXMF, or a scanned QR code.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import List, Optional

from dacar import serialization
from dacar.crdt import DEFAULT_MAX_FUTURE_MS, StateVector
from dacar.operation import MAX_PAYLOAD_SIZE, Operation
from dacar.verifier import KeyResolver

#: §7.4: a batch (§11.2) carries at most this many Deltas.
MAX_BATCH_SIZE = 32
#: §7.4: verification units spendable per received message (cost-weighted).
PER_MESSAGE_BUDGET_UNITS = 64


class BudgetExhausted(Exception):
    """§7.4: the node-level rolling verification budget is spent.

    Raised instead of dropping: the caller (transport adapter) MUST retain
    the unprocessed payload(s) for a later pass — silent drops lose
    legitimate grants on store-and-forward paths.
    """


class VerificationBudget:
    """Cost-weighted verification budget (SPEC 1.8 §7.4).

    Weights: suite-`0x01` (Ed25519) verification costs **1 unit**; suites
    ≥ `0x02` register their own weights, derived from *measured* verification
    times on the weakest supported hardware class (§7.4).

    Two budgets are enforced:

    * **Per message:** at most ``per_message_units`` (default 64) verification
      units may be spent within one received message / RFed inner_blob.
      Elements are processed in order until the budget is exhausted; the
      remainder is dropped individually — batches are never all-or-nothing
      (§11.2).
    * **Node-level rolling window:** at most ``window_units`` (default 4096 —
      provisional, §7.4) units per ``window_s`` seconds across all messages.
      On exhaustion the receiver defers: :class:`BudgetExhausted` is raised so
      the transport retains the payload for a later pass instead of dropping.
    """

    #: Suite-0x01 (Ed25519) verification weight, fixed by §7.4.
    ED25519_WEIGHT = 1

    def __init__(
        self,
        *,
        per_message_units: int = 64,
        window_units: int = 4096,
        window_s: float = 60.0,
        clock=time.monotonic,
    ) -> None:
        self.per_message_units = per_message_units
        self.window_units = window_units
        self.window_s = window_s
        self._clock = clock
        self._lock = threading.Lock()
        self._spends: deque = deque()  # (timestamp, units)

    def units_for(self, operation: Operation) -> int:
        """Verification cost of one decoded Operation, in units."""
        return len(operation.signatures) * self.ED25519_WEIGHT

    def _prune(self, now: float) -> int:
        while self._spends and now - self._spends[0][0] > self.window_s:
            self._spends.popleft()
        return sum(units for _, units in self._spends)

    def remaining(self) -> int:
        """Units still spendable in the current rolling window."""
        with self._lock:
            return self.window_units - self._prune(self._clock())

    def reserve(self, units: int) -> None:
        """Spend ``units`` from the rolling window.

        Raises :class:`BudgetExhausted` if the window cannot cover the cost —
        the caller must defer (retain) the payload rather than drop it.
        """
        if units <= 0:
            return
        with self._lock:
            now = self._clock()
            spent = self._prune(now)
            if spent + units > self.window_units:
                raise BudgetExhausted(
                    f"verification budget exhausted: needs {units} units, "
                    f"{self.window_units - spent} remain in the {self.window_s:.0f}s window "
                    "(defer; do not drop, §7.4)"
                )
            self._spends.append((now, units))


class DeltaReceiver:
    """Decode -> verify -> apply incoming Delta payloads (§11.2.4).

    Bound to one :class:`StateVector` and :data:`~dacar.verifier.KeyResolver`;
    every transport adapter shares a single instance so the receive policy
    (graceful malformed-drop, verify-on-ingest) lives in one place.

    When constructed with a :class:`VerificationBudget` (§7.4), per-message and
    node-level verification budgets are enforced; without one, verification is
    unlimited (the local CLI/import paths are not network receivers).
    """

    def __init__(
        self,
        state: StateVector,
        key_resolver: KeyResolver,
        *,
        budget: Optional[VerificationBudget] = None,
    ) -> None:
        self._state = state
        self._resolver = key_resolver
        self._budget = budget

    def apply_payload(
        self,
        payload: bytes,
        *,
        now_ms: Optional[int] = None,
        max_future_ms: Optional[int] = DEFAULT_MAX_FUTURE_MS,
        log_rejections: bool = False,
    ) -> bool:
        """Apply one wire-format Delta.

        Returns ``True`` iff the payload decoded, authenticated, and was applied
        to the CRDT. Malformed payloads are swallowed (return ``False``) — a
        transport callback must never crash on arbitrary bytes. Signature and
        CRDT-level rejection (unknown Issuer, bad sig, stale/future) is
        delegated to :meth:`StateVector.ingest`.

        If ``log_rejections`` is True, rejections are printed to stderr for
        debugging (useful during sync to identify invalid deltas).

        When a :class:`VerificationBudget` is configured, the node-level
        rolling budget gates every verification: on exhaustion,
        :class:`BudgetExhausted` is raised — the caller MUST retain the
        payload for a later pass (§7.4 defer, never drop).
        """
        if isinstance(payload, (bytes, bytearray)) and len(payload) > MAX_PAYLOAD_SIZE:
            return False  # §7.4: dropped unread
        try:
            operation = Operation.from_payload(payload)
        except (ValueError, TypeError) as e:
            if log_rejections:
                import sys
                print(f"dacar: rejected malformed delta: {e}", file=sys.stderr)
            return False  # malformed -> drop silently

        return self._authenticate_and_apply(
            operation,
            now_ms=now_ms,
            max_future_ms=max_future_ms,
            log_rejections=log_rejections,
        )

    def _authenticate_and_apply(
        self,
        operation: Operation,
        *,
        now_ms: Optional[int] = None,
        max_future_ms: Optional[int] = DEFAULT_MAX_FUTURE_MS,
        log_rejections: bool = False,
    ) -> bool:
        """Cheap checks first → node budget → issuer recall → verify-on-ingest."""
        # §7.4 cheap checks first: the §12 future-skew and §9 intake-horizon
        # predicates run BEFORE any signature work.
        if not self._state.intake_allowed(
            operation, now_ms=now_ms, max_future_ms=max_future_ms
        ):
            if log_rejections:
                import sys
                from dacar.hlc import unpack
                physical, _ = unpack(operation.hlc)
                now = now_ms if now_ms is not None else physical_now_ms()
                if physical > now + (max_future_ms or 0):
                    print("dacar: rejected delta: timestamp projects too far into the future (§12)", file=sys.stderr)
                else:
                    print(f"dacar: rejected delta: timestamp is stale (too old by {(now - physical) / 1000:.0f}s, horizon {self._state.deletion_horizon_ms / 1000:.0f}s)", file=sys.stderr)
            return False

        # §7.4 node-level rolling budget: defer (retain) rather than drop.
        if self._budget is not None:
            self._budget.reserve(self._budget.units_for(operation))

        # Check if issuer is known before attempting state ingest
        issuer_hash = operation.issuer
        keyset = self._resolver(issuer_hash)
        if keyset is None:
            if log_rejections:
                import sys
                print(f"dacar: rejected delta: unknown issuer {issuer_hash.hex()[:16]}... (not in keyring or RNS)", file=sys.stderr)
            return False
        
        result = self._state.ingest(
            operation, self._resolver, now_ms=now_ms, max_future_ms=max_future_ms
        )
        if log_rejections and not result:
            import sys
            # Signature verification failed (the §12/§9 cheap checks already
            # passed above).
            print(f"dacar: rejected delta: signature verification failed for issuer {issuer_hash.hex()[:16]}...", file=sys.stderr)
        return result

    def apply_payloads(
        self,
        payload: bytes,
        *,
        now_ms: Optional[int] = None,
        max_future_ms: Optional[int] = DEFAULT_MAX_FUTURE_MS,
        log_rejections: bool = False,
    ) -> int:
        """Authenticate and apply a *batch* of Deltas (§11.1, §11.2.4).

        The secure alternative to ``StateVector.merge()`` for network sync.
        ``payload`` is a MessagePack array of §5.3 Operation payloads
        (``serialization.packb([op_a.to_payload(), op_b.to_payload(), ...])``);
        each element is decoded and run through :meth:`apply_payload`, i.e. it
        is independently Ed25519/threshold-authenticated before it may touch
        state. A single forged, stale (§9), or future-skewed (§12) element is
        dropped without affecting the rest of the batch.

        Returns the number of Deltas authenticated *and* applied. A malformed
        outer payload (not a MessagePack array, undecodable) yields ``0`` and
        is swallowed, so a transport callback can never crash on arbitrary
        bytes — exactly like :meth:`apply_payload`.

        §7.4: batches longer than :data:`MAX_BATCH_SIZE` are dropped before any
        hashing or signature work; the cost-weighted per-message budget is
        spent in order and the remainder is dropped individually — never
        all-or-nothing (§11.2). Node-level budget exhaustion defers:
        :class:`BudgetExhausted` is raised so the transport retains the rest
        of the batch for a later pass.

        .. warning::
           This is the *only* safe entry point for full-state / bulk
           convergence received over the network. ``StateVector.merge()`` /
           ``StateVector.from_payload()`` are trusted-local snapshot primitives
           that perform **no** signature verification and **must not** be fed
           network bytes.
        """
        if not isinstance(payload, (bytes, bytearray, memoryview)):
            return 0
        if len(payload) > MAX_PAYLOAD_SIZE:
            return 0  # §7.4: dropped unread
        try:
            items = serialization.unpackb(payload)
        except (ValueError, TypeError):
            return 0  # malformed outer payload -> drop silently
        if not isinstance(items, list):
            return 0
        if len(items) > MAX_BATCH_SIZE:
            return 0  # §7.4: batch-length violation dropped before any hashing
        if self._budget is not None and self._budget.remaining() <= 0:
            raise BudgetExhausted(
                f"verification budget exhausted: {self._budget.window_units} units "
                f"per {self._budget.window_s:.0f}s spent (defer; do not drop, §7.4)"
            )
        applied = 0
        spent = 0  # units spent within this message
        for item in items:
            if not isinstance(item, (bytes, bytearray)):
                continue  # skip non-bin elements defensively
            try:
                operation = Operation.from_payload(bytes(item))
            except (ValueError, TypeError):
                continue  # malformed element -> dropped individually
            cost = self._budget.units_for(operation) if self._budget else len(operation.signatures)
            per_message_units = self._budget.per_message_units if self._budget else PER_MESSAGE_BUDGET_UNITS
            if spent + cost > per_message_units:
                break  # §7.4: per-message budget exhausted; remainder dropped individually
            if self._authenticate_and_apply(
                operation,
                now_ms=now_ms,
                max_future_ms=max_future_ms,
                log_rejections=log_rejections,
            ):
                applied += 1
            spent += cost
        return applied

    @staticmethod
    def pack_payloads(operation_payloads: List[bytes]) -> bytes:
        """Encode a list of §5.3 Operation payloads as a batch (§11.1).

        Inverse of :meth:`apply_payloads`: ``serialization.packb([...])`` of
        already-signed Operation payload byte-strings, suitable for publishing
        as one bulk sync message. Convenience wrapper so callers need not
        import :mod:`dacar.serialization` directly.
        """
        return serialization.packb([bytes(p) for p in operation_payloads])
