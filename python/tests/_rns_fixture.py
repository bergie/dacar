"""Shared headless RNS.Reticulum fixture for transport smoketests.

Starts one transport-disabled, no-interface Reticulum for the whole test process
so we can build real RNS Identities / Destinations / LXMF messages offline -- no
live network, deterministic. Safe to call from any number of TestCases
(idempotent); RNS's background threads mean we never tear it down.
"""

from __future__ import annotations

import os
import tempfile

import RNS

_started = False
_cfg_dir = None


def _disable_stamps() -> None:
    """Test/CI opt-out for RNS ≥ 1.6.2 announce/path-request stamping.

    RNS 1.6.2 turns stamp generation and enforcement on at the ``Transport``
    class level (``STAMPS_ENFORCED``, ``STAMP_DESTINATIONS``, ``STAMP_PRS``,
    ``STAMP_LRS``, ``ALWAYS_STAMP_LRS`` all default ``True``, with a default
    required announce cost of 23.5) and the ``[stamps]`` config section can
    only turn the knobs further on, never off. Production keeps those
    defaults; tests don't mine proof-of-work and the offline test peers don't
    carry stamps, so the fixture clears the flags after every boot — for both
    the boots this fixture performs and any Reticulum instance a caller (or an
    earlier import) already started.
    """
    for attribute in (
        "STAMPS_ENFORCED",
        "LR_STAMPS_ENFORCED",
        "STAMP_DESTINATIONS",
        "STAMP_PRS",
        "STAMP_LRS",
        "ALWAYS_STAMP_LRS",
    ):
        if hasattr(RNS.Transport, attribute):
            setattr(RNS.Transport, attribute, False)


def ensure_headless() -> None:
    """Ensure a headless RNS.Reticulum exists for this process."""
    global _started, _cfg_dir
    _disable_stamps()
    if _started:
        return
    if RNS.Reticulum.get_instance() is not None:
        _started = True
        return
    _cfg_dir = tempfile.mkdtemp(prefix="dacar-rns-")
    with open(os.path.join(_cfg_dir, "config"), "w") as f:
        f.write("[reticulum]\nenable_transport = False\nshare_instance = No\n\n[interfaces]\n")
    RNS.Reticulum(_cfg_dir)
    _started = True
