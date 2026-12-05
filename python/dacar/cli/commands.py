"""Command implementations for the ``dacar`` CLI (work doc #2).

Each ``cmd_*`` function takes the parsed argparse namespace, performs its work
against a :class:`~dacar.cli.store.Store`, prints a human summary on **stderr**
(and payload/data on **stdout**), and returns a process exit code. A
:class:`CliError` is raised for expected, recoverable failures (unknown alias,
rejected delta, etc.); :func:`dacar.cli.main` reports it and exits non-zero.

Output convention (work doc #2): every resolved identity is rendered as
``<alias> (<short-hash>…)``; with ``-v`` the full 32-hex hash is shown. Hashes
are authoritative; aliases are convenience only.
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple as _Tuple

from dacar import Action, Engine, Operation, Tuple
from dacar.delta import DeltaReceiver, VerificationBudget
from dacar.hlc import unpack, physical_now_ms
from dacar.naming import RFED_TOPIC
from dacar.namespace import DEFAULT_SALT, covers

from dacar.cli.store import (
    AliasRegistry,
    Store,
    _generate_salt,
    _parse_salt_value,
)

#: Inline short-hash prefix length (open item: proposed 7 hex chars).
SHORT_HASH_HEX = 7

#: Exit codes.
EXIT_OK = 0
EXIT_FAIL = 1


class CliError(Exception):
    """An expected, recoverable CLI failure (reported, non-zero exit)."""


# ---------------------------------------------------------------------------
# Rendering helpers
# ---------------------------------------------------------------------------


def _short(hash_bytes: bytes, full: bool = False) -> str:
    if full:
        return hash_bytes.hex()
    return hash_bytes.hex()[:SHORT_HASH_HEX] + "…"


def _err(msg: str) -> None:
    print(msg, file=sys.stderr)


def _utc(hlc: int) -> str:
    """Render an HLC's physical component as a UTC timestamp."""
    if not hlc:
        return "-"
    ms, _ = unpack(hlc)
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M")


def resolve_identity(value: str, aliases: AliasRegistry) -> bytes:
    """Resolve an alias or 16-byte (32-hex) hash to a 16-byte identity hash."""
    h = aliases.resolve(value)
    if h is not None:
        return h
    candidate = value.strip().lower()
    if candidate.startswith("0x"):
        candidate = candidate[2:]
    try:
        raw = bytes.fromhex(candidate)
    except ValueError:
        raise CliError(
            f"unknown identity {value!r} (not a known alias or 16-byte hex hash)"
        ) from None
    if len(raw) != 16:
        raise CliError(
            f"identity {value!r} is {len(raw)} bytes; expected 16 (32 hex)"
        )
    return raw


def render_identity(hash_bytes: bytes, aliases: AliasRegistry, *, full: bool = False) -> str:
    """Render ``<alias> (<short-hash>…)`` or ``? (<short-hash>…)``."""
    name = aliases.primary_name(hash_bytes)
    sh = _short(hash_bytes, full)
    return f"{name} ({sh})" if name else f"? ({sh})"


def render_relation(relation_hash: bytes, ledger_row: Optional[dict], *,
                    full: bool = False) -> str:
    if ledger_row and ledger_row.get("relation"):
        return ledger_row["relation"]
    return f"[{_short(relation_hash, full)}]"


def render_object(object_hashes: _Tuple[bytes, ...], wildcard: bool,
                  ledger_row: Optional[dict], *, full: bool = False) -> str:
    if ledger_row and ledger_row.get("object"):
        text = ledger_row["object"]
        return text
    n = len(object_hashes)
    if n == 0:
        return "[*]" if wildcard else "[∅]"
    head = _short(object_hashes[0], full)
    more = f" · {n} seg" if n > 1 else ""
    return f"[{head}{more}]"


# ---------------------------------------------------------------------------
# Lifecycle / config
# ---------------------------------------------------------------------------


def cmd_init(args) -> int:
    store_path = Path(args.store)
    if store_path.exists() and Store(store_path).exists():
        raise CliError(f"store already initialized at {store_path}")
    salt: Optional[bytes] = None
    salt_provided = args.salt is not None
    if salt_provided:
        salt = _parse_salt_value(args.salt)
        if salt == DEFAULT_SALT:
            _err("WARNING: --salt is the default null salt (§3.3 fail-open on privacy).")
    Store.init(
        store_path,
        salt=salt,
        horizon_days=args.horizon,
        identity_path=args.identity,
    )
    store = Store(store_path, identity_override=args.identity)
    identity = store.load_identity()
    aliases = store.load_aliases()
    config = store.load_config()
    _err(f"✔ initialized store at {store_path}")
    _err(f"  identity : {render_identity(identity.hash, aliases, full=args.full_hashes)}")
    _err(f"  anchor   : {render_identity(identity.hash, aliases, full=args.full_hashes)} (self)")
    _err(f"  salt     : {_short(config.primary_salt, full=args.full_hashes)} "
         f"({'default null — FAIL-OPEN' if config.primary_salt == DEFAULT_SALT else 'random'})")
    _err(f"  horizon  : {config.deletion_horizon_days} days")
    if config.primary_salt == DEFAULT_SALT:
        _err("  WARNING: primary salt is the default null (§3.3 fail-open on privacy).")
    if not salt_provided:
        _err("  WARNING: a unique random salt was generated. Grants will be opaque across")
        _err("           nodes unless they share the same salt (see README).")
    return EXIT_OK


def cmd_config_show(args) -> int:
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    raw = store.load_config_raw()
    full = args.full_hashes or args.reveal
    _err(f"store: {store.path}")
    reveal = args.reveal
    salt_display = raw["primary_salt"].hex() if reveal else "<masked (use --reveal)>"
    _err("[salt]")
    _err(f"  primary   : {salt_display}"
         + ("  ⚠ FAIL-OPEN (default null)" if raw["primary_salt"] == DEFAULT_SALT else ""))
    for i, legacy in enumerate(raw["legacy_salts"]):
        _err(f"  legacy{i}   : {legacy.hex() if reveal else '<masked>'}")
    _err("[trust]")
    aliases = store.load_aliases()
    for a in raw["anchors"]:
        _err(f"  anchor    : {render_identity(a, aliases, full=full)}")
    if raw["authoritative"] is not None:
        _err(f"  authoritative : {render_identity(raw['authoritative'], aliases, full=full)}")
    # §4.1.1: out-of-band PQ commitments — visible pin status, never inert-silent.
    for anchor, commitment in raw.get("anchor_pq_commitments", {}).items():
        soft = bytes(anchor) in set(raw.get("anchor_soft_transition", ()))
        _err(f"  pq commitment: {_short(commitment, full=full)} "
             f"({render_identity(anchor, aliases, full=full)}, full SHA-256)")
        if soft:
            _err("  WARNING: soft transition active — v1-only Deltas accepted during migration (§4.1.1);")
            _err("           clear the flag after re-issuing active grants under the pinned suite")
        else:
            _err("  WARNING: pin configured but not enforced (§4.1.1) — the pinned suite (0x02) is not")
            _err("           implemented on this node; do not treat this pin as protection yet")
    _err("[policy]")
    _err(f"  deletion_horizon_days : {raw['horizon_days']}")
    _err("[rfed]")
    _err(f"  topic : {raw.get('rfed_topic', RFED_TOPIC)}")
    node = raw.get("rfed_node")
    _err(f"  node  : {render_identity(node, aliases, full=full) if node else '(not set)'}")
    _err("[lxmf]")
    proprietor = raw.get("lxmf_proprietor")
    _err(f"  proprietor : {render_identity(proprietor, aliases, full=full) if proprietor else '(not set)'}")
    _err(f"[aliases] {len(aliases.entries)} entries ({store.aliases_path})")
    if raw["primary_salt"] == DEFAULT_SALT:
        _err("WARNING: primary salt is the default null (§3.3 fail-open on privacy).")
    return EXIT_OK


def cmd_salt_new(args) -> int:
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    raw = store.load_config_raw()
    # §10.2 rotation: old primary → legacy0, old legacy0 → legacy1, drop old legacy1.
    new_primary = _generate_salt()
    new_legacy = (raw["primary_salt"],) + raw["legacy_salts"][:1]
    new_legacy = new_legacy[:2]
    store.save_config(
        primary_salt=new_primary,
        legacy_salts=new_legacy,
        anchors=raw["anchors"],
        authoritative=raw["authoritative"],
        horizon_days=raw["horizon_days"],
    )
    _err("✔ rotated primary salt (old primary → legacy0, §10.2)")
    _err(f"  primary : {_short(new_primary, full=args.full_hashes)}"
         + ("  ⚠ FAIL-OPEN" if new_primary == DEFAULT_SALT else ""))
    for i, legacy in enumerate(new_legacy):
        _err(f"  legacy{i}: {_short(legacy, full=args.full_hashes)}")
    return EXIT_OK


def cmd_salt_set(args) -> int:
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    raw = store.load_config_raw()
    if args.hex is not None:
        try:
            salt = bytes.fromhex(args.hex)
        except ValueError:
            raise CliError(f"--hex is not valid hex: {args.hex!r}")
    elif args.file is not None:
        with open(args.file, "rb") as fh:
            data = fh.read()
        if len(data) != 32:
            raise CliError(f"salt file must contain 32 bytes, got {len(data)}")
        salt = data
    else:
        raise CliError("salt set requires --hex <hex> or --file <path>")
    if len(salt) != 32:
        raise CliError(f"salt must be 32 bytes, got {len(salt)}")
    store.save_config(
        primary_salt=salt,
        legacy_salts=raw["legacy_salts"],
        anchors=raw["anchors"],
        authoritative=raw["authoritative"],
        horizon_days=raw["horizon_days"],
    )
    _err(f"✔ set primary salt to {_short(salt, full=args.full_hashes)}"
         + ("  ⚠ FAIL-OPEN (default null)" if salt == DEFAULT_SALT else ""))
    return EXIT_OK


def cmd_anchor_add(args) -> int:
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    aliases = store.load_aliases()
    anchor = resolve_identity(args.hash, aliases)
    raw = store.load_config_raw()
    if anchor in raw["anchors"]:
        raise CliError(f"anchor already present: {render_identity(anchor, aliases, full=args.full_hashes)}")
    anchors = list(raw["anchors"])
    anchors.append(anchor)
    store.save_config(
        primary_salt=raw["primary_salt"],
        legacy_salts=raw["legacy_salts"],
        anchors=anchors,
        authoritative=raw["authoritative"],
        horizon_days=raw["horizon_days"],
    )
    _err(f"✔ added anchor {render_identity(anchor, aliases, full=args.full_hashes)}")
    return EXIT_OK


def cmd_anchor_list(args) -> int:
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    raw = store.load_config_raw()
    aliases = store.load_aliases()
    if not raw["anchors"]:
        _err("(no Root Trust Anchors configured)")
        return EXIT_OK
    _err(f"ROOT TRUST ANCHORS ({len(raw['anchors'])})")
    for a in raw["anchors"]:
        _err(f"  {render_identity(a, aliases, full=args.full_hashes)}")
    if raw["authoritative"] is not None:
        _err(f"authoritative: {render_identity(raw['authoritative'], aliases, full=args.full_hashes)}")
    return EXIT_OK


# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------


def cmd_identity_show(args) -> int:
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    identity = store.load_identity()
    if identity is None:
        raise CliError("no signing identity (run `dacar init` or `dacar identity new`)")
    aliases = store.load_aliases()
    _err(f"identity : {render_identity(identity.hash, aliases, full=args.full_hashes)}")
    if store.identity_override:
        _err(f"  source  : --identity {store.identity_override}")
    else:
        _err(f"  source  : {store.identity_default_path}")
    _err(f"  pubkey  : {identity.sig_pub_bytes.hex()}")
    if aliases.entries:
        _err("aliases  :")
        for entry in aliases.entries:
            _err(f"  {entry.hash.hex()}  {' '.join(entry.names)}"
                 + (f"  # {entry.note}" if entry.note else ""))
    return EXIT_OK


def cmd_identity_new(args) -> int:
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    old_hash, new_hash = store.rotate_identity()
    aliases = store.load_aliases()
    _err("✔ generated new signing identity")
    _err(f"  old : {_short(old_hash, full=args.full_hashes) if old_hash else '(none)'}")
    _err(f"  new : {render_identity(new_hash, aliases, full=args.full_hashes)}")
    _err(f"  file: {store.identity_default_path} (mode 0600)")
    _err("  NOTE: previous identity's signatures will no longer verify; "
         "self-anchor rotated to the new identity.")
    return EXIT_OK


# -- issuer identity cache (work doc #5) ------------------------------------

_PUBLIC_KEY_HEX_LEN = 64  # 32-byte Ed25519 public key as hex


def cmd_identity_remember(args) -> int:
    """Pre-load an issuer pubkey into the durable cache (work doc #5).

    Reads the pubkey from ``--pubkey <hex>`` / ``--file <path>`` if given, else
    boots RNS and tries :meth:`RNS.Identity.recall` (the live recall store,
    populated from persisted announces on Python RNS). Errors clearly if the
    issuer cannot be resolved out-of-band.
    """
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    aliases = store.load_aliases()
    issuer_hash = resolve_identity(args.hash, aliases)

    if args.pubkey is not None:
        try:
            sig_pub = bytes.fromhex(args.pubkey)
        except ValueError:
            raise CliError(f"--pubkey is not valid hex: {args.pubkey!r}")
        if len(sig_pub) != 32:
            raise CliError(f"--pubkey must be 32 bytes (64 hex), got {len(sig_pub)}")
    elif args.file is not None:
        sig_pub = Path(args.file).read_bytes()
        if len(sig_pub) != 32:
            raise CliError(f"pubkey file must contain 32 bytes, got {len(sig_pub)}")
    else:
        # Boot RNS if not already running, then try to recall (Python RNS loads
        # persisted announces).
        import RNS
        from dacar.cli.rns import boot, resolve_config_dir
        if RNS.Reticulum.get_instance() is None:
            config_dir = resolve_config_dir(store_path=args.store)
            boot(config_dir)
        recalled = RNS.Identity.recall(issuer_hash, from_identity_hash=True)
        if recalled is None:
            raise CliError(
                f"could not recall {render_identity(issuer_hash, aliases, full=args.full_hashes)} "
                "from RNS; use --pubkey <hex> or --file <path> to specify the key out-of-band"
            )
        sig_pub = recalled.sig_pub_bytes

    keyring = store.load_keyring()
    keyring.register_single(issuer_hash, sig_pub)
    store.save_keyring(keyring)
    _err(f"✔ remembered issuer {render_identity(issuer_hash, aliases, full=args.full_hashes)}")
    _err(f"  pubkey : {sig_pub.hex()}")
    _err(f"  cache  : {store.identities_path} ({len(keyring)} entries)")
    return EXIT_OK


def cmd_identity_forget(args) -> int:
    """Remove an issuer from the durable cache (work doc #5).

    Refuses to purge an issuer that still has *active* grants in the live CRDT:
    forgetting such an issuer would make its future revokes unverifiable,
    leaving those grants stuck (unrevocable from this node's perspective).
    Override with ``--force`` once you understand the consequence.
    """
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    aliases = store.load_aliases()
    issuer_hash = resolve_identity(args.hash, aliases)

    if not args.force:
        config = store.load_config()
        state = store.load_state(config)
        active = [
            tup for tup, add_ts, remove_ts in state.iter_entries()
            if tup.issuer == issuer_hash
            and add_ts is not None
            and (remove_ts is None or add_ts > remove_ts)
        ]
        if active:
            raise CliError(
                f"issuer {render_identity(issuer_hash, aliases, full=args.full_hashes)} "
                f"has {len(active)} active grant(s) in the live CRDT; forgetting it would "
                "make its revokes unverifiable (use --force to override)"
            )

    keyring = store.load_keyring()
    if not keyring.forget(issuer_hash):
        raise CliError(
            f"issuer {render_identity(issuer_hash, aliases, full=args.full_hashes)} "
            "not in the cache"
        )
    store.save_keyring(keyring)
    _err(f"✔ forgot issuer {render_identity(issuer_hash, aliases, full=args.full_hashes)}")
    _err(f"  cache : {store.identities_path} ({len(keyring)} entries)")
    return EXIT_OK


def cmd_identity_list(args) -> int:
    """List the durable issuer identity cache (work doc #5)."""
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    aliases = store.load_aliases()
    keyring = store.load_keyring()
    _err(f"ISSUER IDENTITY CACHE ({len(keyring)})  {store.identities_path}")
    if not len(keyring):
        _err("(none — use `dacar identity remember <hash>` to seed)")
        return EXIT_OK
    for issuer_hash, keyset in keyring.entries():
        pubkey = keyset.member_public_keys[0] if keyset.member_public_keys else b""
        _err(f"  {render_identity(issuer_hash, aliases, full=args.full_hashes)}  "
             f"pubkey={pubkey.hex()[:SHORT_HASH_HEX]}…")
    return EXIT_OK


# ---------------------------------------------------------------------------
# Issuing operations (grant / revoke)
# ---------------------------------------------------------------------------


def _build_tuple(args, store, config, aliases) -> _Tuple[Tuple, Optional[str], Optional[str], Optional[bool]]:
    """Return ``(tuple, object_id, relation, wildcard)`` for plaintext or copy-hashes."""
    grantee = resolve_identity(args.grantee, aliases)
    issuer = store.identity_hash()
    if getattr(args, "copy_hashes", None):
        relation_hash, object_hashes, wildcard = _parse_copy_hashes(args.copy_hashes)
        tup = Tuple(
            relation_hash=relation_hash,
            object_hashes=object_hashes,
            wildcard=wildcard,
            grantee=grantee,
            issuer=issuer,
        )
        return tup, None, None, None
    relation = args.relation
    object_id = args.object
    hasher = config.primary_hasher
    if getattr(args, "legacy", None) is not None:
        legacy = config.legacy_hashers
        if args.legacy >= len(legacy):
            raise CliError(
                f"--legacy index {args.legacy} out of range "
                f"(have {len(legacy)} legacy salts)"
            )
        hasher = legacy[args.legacy]
    wildcard = object_id.endswith("*") and object_id != "*"
    tup = Tuple.from_plaintext(
        object_id=object_id, relation=relation, grantee=grantee, issuer=issuer, hasher=hasher,
    )
    return tup, object_id, relation, wildcard


def _parse_copy_hashes(path: str) -> _Tuple[bytes, _Tuple[bytes, ...], bool]:
    """Parse a ``--copy-hashes`` file: ``relation_hash=<hex>`` etc."""
    relation_hash: Optional[bytes] = None
    object_hashes: List[bytes] = []
    wildcard = False
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = val.strip()
        if key == "relation_hash":
            relation_hash = bytes.fromhex(val)
        elif key == "object_hashes":
            object_hashes = tuple(bytes.fromhex(p) for p in val.split(":") if p)
        elif key == "wildcard":
            wildcard = val.lower() in ("true", "1", "yes")
    if relation_hash is None or len(relation_hash) != 16:
        raise CliError("--copy-hashes file must define a 16-byte relation_hash")
    return relation_hash, tuple(object_hashes), wildcard


def _issue(args, action: Action) -> int:
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    config = store.load_config()
    aliases = store.load_aliases()
    identity = store.load_identity()
    tup, object_id, relation, wildcard = _build_tuple(args, store, config, aliases)

    # Monotonic HLC, persisted across invocations.
    clock = store.load_clock()
    hlc = clock.now()
    store.save_clock(clock)

    op = Operation(tuple=tup, action=action, hlc=hlc).sign(identity.sig_prv)
    payload = op.to_payload()

    applied = False
    if not args.no_apply:
        state = store.load_state(config)
        applied = state.apply(op)
        if not applied:
            raise CliError("local apply rejected (§9 stale / §12 future-skew)")
        store.save_state(state)

    # Record plaintext ledger for any locally-issued op with known plaintext.
    # §13.6: first_seen is the *physical* HLC timestamp (high 48 bits), not
    # the full 64-bit HLC — matching the JavaScript CLI so ledger.msgpack
    # stays byte-identical across implementations (§13.11).
    if object_id is not None and relation is not None:
        ledger = store.load_ledger()
        physical_ms, _ = unpack(hlc)
        ledger.record(
            tup.hash(),
            object_id=object_id, relation=relation,
            wildcard=bool(wildcard), first_seen=physical_ms,
        )
        store.save_ledger(ledger)

    # Emit the signed payload (hex on stdout by default).
    if args.out:
        Path(args.out).write_bytes(payload)
        where = f"binary file {args.out}"
    elif args.binary:
        sys.stdout.buffer.write(payload)
        where = "binary on stdout"
    else:
        sys.stdout.write(payload.hex() + "\n")
        where = "hex on stdout"

    verb = "granted" if action == Action.GRANT else "revoked"
    mark = "✔"
    _err(f"{mark} {verb:8} {render_identity(tup.grantee, aliases, full=args.full_hashes)}  "
         f"{relation or '[hash]'}  on  {object_id or '[hash]'}")
    _err(f"  grantee : {render_identity(tup.grantee, aliases, full=args.full_hashes)}")
    _err(f"  issuer  : {render_identity(tup.issuer, aliases, full=args.full_hashes)}")
    if object_id is not None:
        nseg = len([s for s in object_id.split(":") if s]) if object_id != "*" else 0
        _err(f"  object  : {object_id}  ({nseg} segment{'s' if nseg != 1 else ''}"
             f"{', wildcard' if wildcard else ''})")
    else:
        _err(f"  object  : [copy-hashes, {len(tup.object_hashes)} segment(s)"
             f"{', wildcard' if tup.wildcard else ''}]")
    _err(f"  hlc     : 0x{hlc:016x}")
    _err(f"  payload : {where} ({len(payload)} bytes)")
    if args.no_apply:
        _err("  (not applied locally: --no-apply)")
    elif applied:
        _err("  (applied locally)")
    if getattr(args, "publish", False) or getattr(args, "lxmf", None):
        # Durability (work doc #11): enqueue the signed payload to the outbox
        # *before* the risky network send, so it survives a crash or failed
        # transport and can be retried via ``publish --outbox``. On send it
        # moves outbox → sent box (the durable replay log), so every issued
        # Delta lands in the durable log and can be re-sent to new peers.
        outbox = store.load_outbox()
        outbox.append(payload)
        store.save_outbox(outbox)
        lxmf_target = getattr(args, "lxmf", None)
        if lxmf_target:
            # --lxmf (§11.2, work doc #14): targeted delivery to one recipient
            # via the proprietor. With --publish *both* transports run (rfed
            # broadcast + targeted LXMF); alone, --lxmf is LXMF-only.
            accepted = _lxmf_publish_delta(args, store, identity, [payload])
            _record_publish(store, [payload], accepted, record_to_sent=True)
            if getattr(args, "publish", False):
                accepted = _publish_delta(args, store, identity, [payload])
                _record_publish(store, [payload], accepted, record_to_sent=True)
        else:
            accepted = _publish_delta(args, store, identity, [payload])
            _record_publish(store, [payload], accepted, record_to_sent=True)
        if accepted and accepted[0]:
            _err("  (published + logged to sent box)")
        else:
            _err("  (send failed; retained in outbox for retry)")
    else:
        # Outbox (work doc #8): queue locally-issued deltas for ``publish --outbox``.
        # ``--no-apply`` only governs local CRDT apply, not whether the delta was issued.
        outbox = store.load_outbox()
        outbox.append(payload)
        store.save_outbox(outbox)
        _err("  (queued in outbox: `dacar publish --outbox` to flush)")
    return EXIT_OK


def cmd_grant(args) -> int:
    return _issue(args, Action.GRANT)


def cmd_revoke(args) -> int:
    return _issue(args, Action.REVOKE)


# ---------------------------------------------------------------------------
# Receiving / evaluating
# ---------------------------------------------------------------------------


def _read_payload_input(path: str, force_binary: bool) -> bytes:
    if path == "-":
        data = sys.stdin.buffer.read()
    else:
        data = Path(path).read_bytes()
    if force_binary:
        return data
    # Auto-detect hex (open item): an all-hex, even-length ASCII blob decodes.
    try:
        text = data.decode("ascii").strip()
    except UnicodeDecodeError:
        return data
    if text and len(text) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in text):
        return bytes.fromhex(text)
    return data


# -- paper messages (§11.3, work doc #14) ---------------------------------


def _paper_source_payloads(args, store: Store) -> List[bytes]:
    """Select the Delta payload(s) a ``paper export`` packs (work doc #14).

    ``--payload`` takes precedence (an explicit hex blob or file, read with the
    same auto-detect as ``apply``); then the store flags -- ``--outbox``/
    ``--sent``/``--all`` select those stores wholesale; the default is the
    newest outbox Delta, falling back to the newest sent (the common
    "re-deliver this one grant to an air-gapped node" case). Deduplicated by
    exact bytes, first-seen order preserved.
    """
    if args.payload is not None:
        p = args.payload
        data = Path(p).read_bytes() if Path(p).exists() else _read_payload_input(p, args.binary)
        if not data:
            raise CliError(f"empty payload: {p}")
        return [data]
    outbox = [bytes(x) for x in store.load_outbox()]
    sent = [bytes(x) for x in store.load_sent()]
    if args.all:
        selected = outbox + sent
    elif args.outbox:
        selected = outbox
    elif args.sent:
        selected = sent
    else:
        selected = (outbox or sent)[-1:]
    if not selected:
        raise CliError(
            "nothing to export (outbox/sent empty; use --payload <hex|file>)"
        )
    seen: set = set()
    deduped: List[bytes] = []
    for payload in selected:
        if payload not in seen:
            seen.add(payload)
            deduped.append(payload)
    return deduped


def _paper_manifest(payloads: List[bytes], target: bytes, chunks: int) -> dict:
    """Build the advisory completeness manifest for a paper export.

    Unsigned by design (work doc #14): a tampered manifest can at worst report
    false-missing, never false-accept — every Delta passes per-element
    Ed25519 verify-on-ingest regardless. Digests key on the exact signed bytes.
    """
    import hashlib

    digests = [hashlib.sha256(p).hexdigest() for p in payloads]
    return {
        "version": 1,
        "target": target.hex(),
        "chunks": chunks,
        "delta_count": len(payloads),
        "delta_digests": digests,
        "set_digest": hashlib.sha256(b"".join(bytes(p) for p in payloads)).hexdigest(),
    }


def cmd_paper_export(args) -> int:
    """``dacar paper export`` — pack Delta(s) as §11.3 Paper Message URI(s).

    Emits one ``lxm://`` URI per paper message (greedy batch packing up to the
    paper MDU ≈ a dozen typical Deltas per QR; a larger set spills to several
    URIs — the normal case, chunks are unordered and independently
    verifiable). URIs go to stdout (one per line), ``--file`` collects them
    into one artifact, or ``--out-dir`` writes ``chunk-NNN.txt`` per QR.
    ``--manifest`` writes the advisory completeness JSON sidecar. The QR
    rendering itself is out of scope — any QR tool handles the URI.
    """
    import json

    from dacar.cli.lxmf import lxmf_out_destination
    from dacar.cli.rns import boot
    from dacar.transport.lxmf_sync import (
        LxmfDeltaDelivery,
        pack_paper_messages,
    )

    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    aliases = store.load_aliases()
    identity = store.load_identity()
    if identity is None:
        raise CliError("no signing identity (run `dacar init` or `dacar identity new`)")

    payloads = _paper_source_payloads(args, store)
    target = resolve_identity(args.target, aliases)

    boot(_resolve_rns_config_dir(args))
    try:
        destination = lxmf_out_destination(target)
    except ValueError as exc:
        raise CliError(str(exc)) from exc
    import RNS

    source = RNS.Destination(
        identity, RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery"
    )

    delivery = LxmfDeltaDelivery()
    if len(payloads) == 1:
        messages = [delivery.make_paper_message(payloads[0], destination, source)]
    else:
        try:
            messages = pack_paper_messages(payloads, destination, source)
        except TypeError as exc:
            raise CliError(f"paper export: {exc}") from exc
    uris = [m.as_uri() for m in messages]

    if args.out_dir is not None:
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        for i, uri in enumerate(uris, start=1):
            (out_dir / f"chunk-{i:03d}.txt").write_text(uri + "\n")
        _err(f"  wrote {len(uris)} chunk file(s) to {out_dir}")
    elif args.file is not None:
        Path(args.file).write_text("\n".join(uris) + "\n")
        _err(f"  wrote {len(uris)} URI(s) to {args.file}")
    else:
        for uri in uris:
            print(uri)

    manifest = _paper_manifest(payloads, target, len(uris))
    if args.manifest is not None:
        Path(args.manifest).write_text(json.dumps(manifest, indent=2) + "\n")
    _err(
        f"✔ exported {len(payloads)} delta(s) as {len(uris)} paper message(s) "
        f"to {_short(target, full=args.full_hashes)}"
        + (f" (manifest: {args.manifest})" if args.manifest else "")
    )
    return EXIT_OK


def cmd_paper_import(args) -> int:
    """``dacar paper import`` — apply scanned Paper Message URI(s) (§11.3).

    Accepts ``lxm://`` URI strings, files containing newline-separated URIs
    (as emitted by ``paper export --file``/``--out-dir``), or ``-`` for stdin.
    Chunks are unordered and idempotent (CRDT merge); every decrypted payload
    passes verify-on-ingest exactly like any other transport. ``--manifest``
    checks advisory completeness (applied vs missing digests). This node must
    own the delivery identity the export targeted.
    """
    import json

    from dacar.cli.lxmf import boot_lxmf_router, uri_to_paper_bytes
    from dacar.cli.rns import boot
    from dacar.transport.lxmf_sync import LxmfDeltaDelivery
    from dacar.transport.rns_identity import RnsIdentityResolver

    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    config = store.load_config()
    identity = store.load_identity()
    if identity is None:
        raise CliError("no signing identity (run `dacar init` or `dacar identity new`)")

    uris: List[str] = []
    for item in args.inputs:
        if item == "-":
            uris.extend(sys.stdin.read().splitlines())
        elif item.lower().startswith("lxm://"):
            uris.append(item.strip())
        else:
            uris.extend(Path(item).read_text().splitlines())
    uris = [u.strip() for u in uris if u.strip() and not u.strip().startswith("#")]
    if not uris:
        raise CliError("no lxm:// URIs given (pass URIs, files, or - for stdin)")

    boot(_resolve_rns_config_dir(args))
    keyring = store.load_keyring()
    keyring.register_single(identity.hash, identity.sig_pub_bytes)
    state = store.load_state(config)
    resolver = RnsIdentityResolver(fallback=keyring)
    rx = DeltaReceiver(state, resolver, budget=VerificationBudget())

    # Record the exact bytes that applied so the manifest check can tell
    # applied from missing (verify-on-ingest is untouched — this only observes).
    applied_payloads: List[bytes] = []
    _apply = rx.apply_payload

    def _recording_apply(payload, **kwargs):
        ok = _apply(payload, **kwargs)
        if ok:
            applied_payloads.append(bytes(payload))
        return ok

    rx.apply_payload = _recording_apply

    router = boot_lxmf_router(identity, store.path)
    delivery = LxmfDeltaDelivery(receiver=rx, router=router)
    router.register_delivery_callback(delivery.handle_delivery)

    ingested = 0
    for uri in uris:
        try:
            paper = uri_to_paper_bytes(uri)
        except ValueError as exc:
            _err(f"  ⚠ skipping invalid URI: {exc}")
            continue
        # ingest_paper routes through the registered delivery callback →
        # handle_delivery (title filter) → verify-on-ingest. Unknown-recipient
        # or duplicate messages return falsy without error.
        if delivery.ingest_paper(paper):
            ingested += 1

    if applied_payloads:
        store.save_state(state)
    store.save_keyring(keyring)

    _err(
        f"✔ imported {len(applied_payloads)} delta(s) "
        f"from {ingested}/{len(uris)} paper message(s)"
    )

    if args.manifest is not None:
        import hashlib

        manifest = json.loads(Path(args.manifest).read_text())
        applied_digests = {hashlib.sha256(p).hexdigest() for p in applied_payloads}
        missing = [d for d in manifest.get("delta_digests", []) if d not in applied_digests]
        if missing:
            _err(
                f"  ⚠ manifest: {len(missing)} of {manifest.get('delta_count', '?')} "
                "delta(s) missing — scan/import the remaining chunk(s)"
            )
        else:
            _err("  manifest: complete — all exported delta(s) applied")
    return EXIT_OK


def cmd_spool_publish(args) -> int:
    """``dacar spool publish`` — enqueue §11.4 ``cmd=lxm`` jobs into a spool.

    The payloads ride the §11.3 packing (one batch envelope per paper
    message under the paper MDU), so what lands in the spool's ``tx/`` is
    exactly the paper-export artifact wrapped in an RRCP envelope. Grade
    routing follows RRCP §9.3 (any REVOKE → ``0``, grants → ``G``) and the
    envelope ``ttl`` defaults to the §9 intake-horizon floor (RRCP §9.3:
    ``ttl`` ≥ the receivers' ``H``). The envelope ``cap`` is minted from
    this store's own identity — a GRANT on ``rrcp:cmd:lxm`` / ``execute``
    over the store's salt — unless ``--cap`` overrides it.
    """
    from dacar.cli.rns import boot
    from dacar.transport.spool_sync import (
        MIN_TTL_SECONDS,
        SpoolError,
        grade_for_payloads,
        mint_transport_cap,
        publish_to_spool,
        transport_destination_hash,
    )

    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    aliases = store.load_aliases()
    identity = store.load_identity()
    if identity is None:
        raise CliError("no signing identity (run `dacar init` or `dacar identity new`)")
    config = store.load_config()

    payloads = _paper_source_payloads(args, store)

    # peer addressing: an identity FILE works offline; a hash/alias needs
    # the RNS announce store (boot required for the recall — and for the
    # paper packing's destination encryption either way)
    from dacar.cli.lxmf import lxmf_out_destination

    destination = None
    if args.peer_identity:
        import RNS

        peer_identity = RNS.Identity.from_file(args.peer_identity)
        if peer_identity is None or peer_identity.get_public_key() is None:
            raise CliError(f"cannot load peer RNS identity file: {args.peer_identity}")
        peer_hash = peer_identity.hash
        destination = RNS.Destination(
            peer_identity, RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery"
        )
    elif args.peer:
        peer_hash = resolve_identity(args.peer, aliases)
    else:
        raise CliError("a peer (identity hash/alias, or --peer-identity file) is required")

    boot(_resolve_rns_config_dir(args))
    if destination is None:
        try:
            destination = lxmf_out_destination(peer_hash)
        except ValueError as exc:
            raise CliError(str(exc)) from exc

    clock = store.load_clock()
    cap = args.cap
    if cap is None:
        cap = mint_transport_cap(identity, config.primary_salt, clock=clock)
    store.save_clock(clock)

    try:
        queued = publish_to_spool(
            args.spool_dir,
            payloads,
            peer_hash,
            identity,
            config.primary_salt,
            cap=cap,
            ttl=args.ttl,
            destination=destination,
        )
    except SpoolError as exc:
        raise CliError(f"spool publish: {exc}") from exc
    grade = grade_for_payloads(payloads)
    _err(
        f"✔ queued {len(queued)} cmd=lxm job(s) in {args.spool_dir}/tx "
        f"(grade {grade}, ttl {args.ttl or MIN_TTL_SECONDS}s)"
    )
    _err(f"  dst     : {transport_destination_hash(peer_hash).hex()} (rrcp.transport)")
    # durability (work doc #11): the envelope is atomically in tx/ — move
    # the source deltas outbox → sent box, so a wiped spool is recoverable
    # via --sent
    _record_publish(store, payloads, [True] * len(payloads), record_to_sent=True)
    return EXIT_OK


def cmd_spool_ingest(args) -> int:
    """``dacar spool ingest`` — apply ``cmd=lxm`` jobs from the spool ``rx/``.

    Each sealed payload rides the §11.2.4 ingest path (the bound LXMRouter
    decrypts and dispatches by title; ``DeltaReceiver`` enforces
    verify-on-ingest per element). Consumed ``cmd=lxm`` jobs are removed
    from ``rx/``; other commands belong to the RRCP dispatcher and stay.
    """
    from dacar.transport.spool_sync import SpoolError, ingest_from_spool

    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    identity = store.load_identity()
    if identity is None:
        raise CliError("no signing identity (run `dacar init` or `dacar identity new`)")

    try:
        processed, applied, unsealed = ingest_from_spool(
            args.spool_dir, identity, store, rns_config=_resolve_rns_config_dir(args)
        )
    except SpoolError as exc:
        raise CliError(f"spool ingest: {exc}") from exc
    if processed == 0:
        _err(f"(no cmd=lxm jobs in {args.spool_dir}/rx)")
    else:
        _err(
            f"✔ ingested {applied} delta(s) from {unsealed}/{processed} "
            f"spool job(s) in {args.spool_dir}/rx"
        )
    return EXIT_OK


def cmd_apply(args) -> int:
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    config = store.load_config()
    state = store.load_state(config)
    keyring = store.keyring_for_verify()
    rx = DeltaReceiver(state, keyring)
    data = _read_payload_input(args.payload, args.binary)

    if not data:
        raise CliError("empty payload")

    # Try a single delta first; fall back to a batch.
    if rx.apply_payload(data):
        count = 1
        store.save_state(state)
        _err("✔ applied 1 delta")
        try:
            op = Operation.from_payload(data)
            aliases = store.load_aliases()
            ledger = store.load_ledger()
            _err(f"  {render_identity(op.grantee, aliases, full=args.full_hashes)}  "
                 f"{render_relation(op.relation_hash, ledger.lookup(op.tuple.hash()), full=args.full_hashes)}  "
                 f"{render_object(op.object_hashes, op.wildcard, ledger.lookup(op.tuple.hash()), full=args.full_hashes)}  "
                 f"← {render_identity(op.issuer, aliases, full=args.full_hashes)}")
        except (ValueError, TypeError):
            pass
        return EXIT_OK

    count = rx.apply_payloads(data)
    if count > 0:
        store.save_state(state)
        _err(f"✔ applied {count} delta(s) (batch)")
        return EXIT_OK

    _err("✘ delta rejected (unknown issuer, bad signature, stale §9, or malformed)")
    return EXIT_FAIL


def cmd_check(args) -> int:
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    config = store.load_config()
    state = store.load_state(config)
    aliases = store.load_aliases()
    ledger = store.load_ledger()
    engine = Engine(config, state)
    grantee = resolve_identity(args.grantee, aliases)
    allowed = engine.evaluate(args.object, args.relation, grantee)

    mark = "✔" if allowed else "✘"
    verdict = "ALLOW" if allowed else "DENY"
    _err(f"{mark} {verdict:5} {render_identity(grantee, aliases, full=args.full_hashes)}  "
         f"{args.relation}  {args.object}")

    # Best-effort trace: find the matching active tuples across all salts.
    matches = _find_matching_tuples(config, state, args.relation, args.object, grantee)
    if not matches:
        _err("  no matching active tuple")
    else:
        for kind, tup, hasher in matches:
            row = ledger.lookup(tup.hash())
            rel = row["relation"] if row and row.get("relation") else f"[{_short(tup.relation_hash, args.full_hashes)}]"
            obj = row["object"] if row and row.get("object") else "[hash]"
            issuer_label = render_identity(tup.issuer, aliases, full=args.full_hashes)
            anchor = "is a Root Trust Anchor" if config.is_root_anchor(tup.issuer) else "is NOT an anchor"
            tag = "deny" if kind == "deny" else "allow"
            _err(f"  {tag:5} : {issuer_label} {rel} {obj}  ({anchor})")
    return EXIT_OK if allowed else EXIT_FAIL


def _find_matching_tuples(config, state, relation: str, object_id: str,
                          grantee: bytes):
    """Yield ``(kind, tuple, hasher)`` for active tuples matching the request."""
    for hasher in config.hashers:
        allow_rh = hasher.hash_relation(relation)
        deny_rh = hasher.hash_relation("-" + relation)
        obj_hashes, _ = hasher.hash_object(object_id)
        for tup in state.active_tuples():
            if tup.grantee != grantee:
                continue
            if tup.relation_hash == deny_rh and covers(tup.object_hashes, tup.wildcard, obj_hashes):
                yield ("deny", tup, hasher)
            elif tup.relation_hash == allow_rh and covers(tup.object_hashes, tup.wildcard, obj_hashes):
                yield ("allow", tup, hasher)


# ---------------------------------------------------------------------------
# Inspection
# ---------------------------------------------------------------------------


def cmd_grants(args) -> int:
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    config = store.load_config()
    state = store.load_state(config)
    aliases = store.load_aliases()
    ledger = store.load_ledger()
    engine = Engine(config, state) if args.effective else None

    rows = []
    for tup, add_ts, remove_ts in state.iter_entries():
        active = add_ts is not None and (remove_ts is None or add_ts > remove_ts)
        if args.revoked and active:
            continue
        if not args.all and not args.revoked and not active:
            continue
        if args.grantee is not None:
            wanted = resolve_identity(args.grantee, aliases)
            if tup.grantee != wanted:
                continue
        if args.issuer is not None:
            wanted = resolve_identity(args.issuer, aliases)
            if tup.issuer != wanted:
                continue
        rows.append((tup, add_ts, remove_ts, active))

    label = "ACTIVE GRANTS" if not args.revoked else "REVOKED TOMBSTONES"
    if args.all:
        label = "ALL TUPLES"
    _err(f"{label} ({len(rows)}){'':>16}store: {store.path}")
    if not rows:
        _err("(none)")
        return EXIT_OK

    _err(f"{'GRANTEE':<20} {'RELATION':<10} {'OBJECT':<16} {'ISSUER':<20} {'STATUS':<8} {'TIMESTAMP'}")
    for tup, add_ts, remove_ts, active in rows:
        row = ledger.lookup(tup.hash())
        grantee = render_identity(tup.grantee, aliases, full=args.full_hashes)
        relation = render_relation(tup.relation_hash, row, full=args.full_hashes)
        obj = render_object(tup.object_hashes, tup.wildcard, row, full=args.full_hashes)
        issuer = render_identity(tup.issuer, aliases, full=args.full_hashes)
        if active:
            status = "active"
            ts = _utc(add_ts) if add_ts else "-"
        else:
            status = "revoked"
            ts = _utc(remove_ts) if remove_ts else "-"
        opaque = ""
        if not (row and row.get("object")):
            opaque = " ◂ opaque"
        effective = ""
        if engine is not None and row and row.get("object"):
            # The issuer is "effective" iff its authority traces to a root
            # anchor. A root anchor is effective by definition (the genesis
            # tuple is implicit, §4.2); a delegated issuer is effective iff
            # the engine grants it admin on this object.
            has_auth = config.is_root_anchor(tup.issuer) or engine.evaluate(
                row["object"], "admin", tup.issuer
            )
            effective = " ✔" if has_auth else " ⚠"
        _err(f"{grantee:<20} {relation:<10} {obj:<16} {issuer:<20} {status:<8} {ts}{opaque}{effective}")
    return EXIT_OK


def cmd_show(args) -> int:
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    config = store.load_config()
    state = store.load_state(config)
    aliases = store.load_aliases()
    ledger = store.load_ledger()

    ref = args.ref.strip()
    shown = False
    # Tuple-hash form (64 hex = 32 bytes).
    if len(ref) == 64:
        try:
            tuple_hash = bytes.fromhex(ref)
            entry = state.get(tuple_hash)
            if entry is not None:
                _print_tuple_detail(entry.tuple, entry.add_ts, entry.remove_ts, aliases, ledger, args.full_hashes)
                shown = True
        except ValueError:
            pass

    if not shown:
        # alias:relation:object form — search across issuers/salts.
        parts = ref.split(":")
        if len(parts) < 2:
            raise CliError("show expects a 64-hex tuple hash or <alias>:<relation>:<object>")
        grantee_alias = parts[0]
        relation = parts[1]
        object_id = ":".join(parts[2:]) if len(parts) > 2 else ""
        grantee = resolve_identity(grantee_alias, aliases)
        for hasher in config.hashers:
            allow_rh = hasher.hash_relation(relation)
            obj_hashes, _ = hasher.hash_object(object_id)
            for tup, add_ts, remove_ts in state.iter_entries():
                if tup.grantee != grantee:
                    continue
                if tup.relation_hash == allow_rh and covers(tup.object_hashes, tup.wildcard, obj_hashes):
                    _print_tuple_detail(tup, add_ts, remove_ts, aliases, ledger, args.full_hashes)
                    shown = True

    if not shown:
        raise CliError(f"no tuple found for {ref!r}")
    return EXIT_OK


def _print_tuple_detail(tup, add_ts, remove_ts, aliases, ledger, full) -> None:
    row = ledger.lookup(tup.hash())
    active = add_ts is not None and (remove_ts is None or add_ts > remove_ts)
    _err(f"tuple   : {tup.hash().hex()}")
    _err(f"  status  : {'ACTIVE' if active else 'REVOKED'}")
    _err(f"  grantee : {render_identity(tup.grantee, aliases, full=full)}")
    _err(f"  issuer  : {render_identity(tup.issuer, aliases, full=full)}")
    _err(f"  relation: {render_relation(tup.relation_hash, row, full=full)}")
    _err(f"  object  : {render_object(tup.object_hashes, tup.wildcard, row, full=full)}")
    _err(f"  wildcard: {tup.wildcard}")
    _err(f"  segments: {len(tup.object_hashes)}")
    _err(f"  added   : {_utc(add_ts) if add_ts else '-'}  (hlc 0x{add_ts:016x})" if add_ts else "  added   : -")
    _err(f"  removed : {_utc(remove_ts) if remove_ts else '-'}  (hlc 0x{remove_ts:016x})" if remove_ts else "  removed : -")


def cmd_prune(args) -> int:
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    config = store.load_config()
    state = store.load_state(config)
    count = state.prune()
    store.save_state(state)
    _err(f"✔ pruned {count} resolved tombstone pair(s) (§9)")
    # Also drop outbox entries older than the §9 horizon: such deltas are
    # intake-rejected by receivers (§9) so publishing them is pointless, and
    # this keeps the outbox bounded for long-lived offline nodes (work doc #8).
    dropped = _prune_outbox(store, state.deletion_horizon_ms)
    if dropped:
        _err(f"  outbox: pruned {dropped} stale delta(s) (older than horizon)")
    # And the sent box: stale entries would be intake-rejected on re-send, so
    # the durable replay log is bounded the same way (work doc #11).
    sent_dropped = _prune_sent(store, state.deletion_horizon_ms)
    if sent_dropped:
        _err(f"  sent: pruned {sent_dropped} stale delta(s) (older than horizon)")
    return EXIT_OK


def cmd_validate(args) -> int:
    """Validate state integrity and detect corrupted tuples.

    Corruption can happen if:
    - Old-style batched deltas were accepted before validation was strict
    - State file was manually modified
    - Bug in an earlier version of the code

    This command checks for:
    - Tuples with suspicious patterns (e.g., many object segments suggesting concatenation)
    - Ledger entries with invalid object strings (comma-separated = ALWAYS invalid)
    - Re-parses state to ensure it can round-trip safely
    """
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    config = store.load_config()
    state = store.load_state(config)
    aliases = store.load_aliases()
    ledger = store.load_ledger()

    suspicious = []
    checked_tuples = 0

    # First check all ledger entries (corruption is often here)
    for tuple_hash_hex, row in ledger.rows.items():
        object_str = row.get("object")
        if object_str:
            # Check if object string contains commas (ALWAYS invalid - objects use : separator)
            if "," in object_str:
                suspicious.append({
                    "source": "ledger",
                    "reason": f"INVALID: object contains comma (objects use ':' separator): '{object_str}'",
                    "tuple_hash": tuple_hash_hex,
                    "has_state_tuple": tuple_hash_hex in state._entries,
                })
            # Check if object string is unusually long (more than 100 chars)
            elif len(object_str) > 100:
                suspicious.append({
                    "source": "ledger",
                    "reason": f"object unusually long: {len(object_str)} chars",
                    "tuple_hash": tuple_hash_hex,
                    "object_preview": object_str[:80] + "...",
                    "has_state_tuple": tuple_hash_hex in state._entries,
                })

    # Then check state tuples
    for tup, add_ts, remove_ts in state.iter_entries():
        checked_tuples += 1

        # Skip if we already flagged this tuple from ledger
        if any(s["tuple_hash"] == tup.hash().hex() for s in suspicious):
            continue

        # Check ledger for suspicious patterns
        row = ledger.lookup(tup.hash())
        if row:
            # Check if object string contains commas (suggests concatenation)
            if row.get("object") and "," in row["object"]:
                suspicious.append({
                    "source": "ledger",
                    "reason": f"object contains commas: '{row['object']}'",
                    "tuple_hash": tup.hash().hex(),
                    "grantee": render_identity(tup.grantee, aliases, full=False),
                    "issuer": render_identity(tup.issuer, aliases, full=False),
                    "ledger_object": row["object"],
                    "segment_count": len(tup.object_hashes),
                })
                continue  # Skip further checks for this tuple

            # Check if object string is unusually long (more than 100 chars)
            if row.get("object") and len(row["object"]) > 100:
                suspicious.append({
                    "source": "ledger",
                    "reason": f"object unusually long: {len(row['object'])} chars",
                    "tuple_hash": tup.hash().hex(),
                    "grantee": render_identity(tup.grantee, aliases, full=False),
                    "issuer": render_identity(tup.issuer, aliases, full=False),
                    "ledger_object": row["object"][:80] + "...",
                })

        # Check for suspicious patterns in the tuple itself:
        # - Very long object_hashes (many segments) might indicate concatenation
        # - Check if any segment looks like it contains text (ASCII letters)

        if len(tup.object_hashes) > 10:  # More than 10 segments is unusual
            suspicious.append({
                "source": "state",
                "reason": f"unusual number of object segments: {len(tup.object_hashes)}",
                "tuple_hash": tup.hash().hex(),
                "grantee": render_identity(tup.grantee, aliases, full=False),
                "issuer": render_identity(tup.issuer, aliases, full=False),
                "segment_hashes": [h.hex()[:16] for h in tup.object_hashes[:5]],  # Show first 5
            })

        # Check if any segment hash looks like it might contain ASCII text
        # (real hashes should be random-looking)
        for h in tup.object_hashes:
            # Count ASCII printable characters in the hash
            printable = sum(1 for b in h if 32 <= b < 127)
            if printable > 8:  # More than half printable is suspicious
                suspicious.append({
                    "source": "state",
                    "reason": f"suspicious object segment hash (contains {printable}/16 printable ASCII chars)",
                    "tuple_hash": tup.hash().hex(),
                    "grantee": render_identity(tup.grantee, aliases, full=False),
                    "issuer": render_identity(tup.issuer, aliases, full=False),
                    "suspicious_hash": h.hex(),
                })
                break

    _err(f"Checked {checked_tuples} tuple(s) and {len(ledger.rows)} ledger entries")

    if suspicious:
        _err(f"Found {len(suspicious)} suspicious entry/entries:")
        for i, item in enumerate(suspicious, 1):
            _err(f"\n[{i}] [{item.get('source', 'unknown').upper()}] {item['reason']}")
            _err(f"    Tuple hash: {item['tuple_hash']}")
            if 'grantee' in item:
                _err(f"    Grantee: {item['grantee']}")
            if 'issuer' in item:
                _err(f"    Issuer: {item['issuer']}")
            if 'ledger_object' in item:
                _err(f"    Ledger object: {item['ledger_object']}")
            if 'object_preview' in item:
                _err(f"    Object preview: {item['object_preview']}")
            if 'segment_count' in item:
                _err(f"    Segment count: {item['segment_count']}")
            if 'has_state_tuple' in item:
                _err(f"    Has matching state tuple: {item['has_state_tuple']}")
            if 'segment_hashes' in item:
                _err(f"    First 5 segment hashes: {item['segment_hashes']}")
            if 'suspicious_hash' in item:
                _err(f"    Suspicious hash: {item['suspicious_hash']}")

        if args.fix:
            _err(f"\n⚠ --fix is not yet implemented")
            _err(f"  To manually clean up corrupted state:")
            _err(f"  1. Back up your store directory: cp -r {store.path} {store.path}.backup")
            _err(f"  2. Delete the corrupted files:")
            _err(f"     rm {store.state_path}")
            _err(f"     rm {store.ledger_path}")
            _err(f"  3. Re-sync from scratch: dacar sync")
            _err(f"\n  WARNING: This will remove all locally-issued grants that")
            _err(f"           haven't been published to RFed or backed up.")
            return EXIT_FAIL
        else:
            _err(f"\nTo remove corrupted entries, run: dacar validate --fix")
            _err(f"(This will require re-syncing from RFed to restore valid grants)")
            return EXIT_FAIL
    else:
        _err(f"✔ No corruption detected")
        return EXIT_OK


# ---------------------------------------------------------------------------
# Aliases / ledger
# ---------------------------------------------------------------------------


def cmd_alias_add(args) -> int:
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    aliases = store.load_aliases()
    hash_bytes = resolve_identity(args.hash, aliases)
    existing = aliases.resolve(args.name)
    if existing is not None and existing != hash_bytes:
        raise CliError(
            f"alias {args.name!r} already names a different hash "
            f"({_short(existing, full=args.full_hashes)})"
        )
    aliases.add(args.name, hash_bytes, note=args.note)
    store.save_aliases(aliases)
    _err(f"✔ alias {args.name!r} → {render_identity(hash_bytes, aliases, full=args.full_hashes)}")
    return EXIT_OK


def cmd_alias_remove(args) -> int:
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    aliases = store.load_aliases()
    if not aliases.remove(args.name):
        raise CliError(f"no alias named {args.name!r}")
    store.save_aliases(aliases)
    _err(f"✔ removed alias {args.name!r}")
    return EXIT_OK


def cmd_alias_list(args) -> int:
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    aliases = store.load_aliases()
    if not aliases.entries:
        _err("(no aliases)")
        return EXIT_OK
    for entry in aliases.entries:
        line = f"{entry.hash.hex()}  {' '.join(entry.names)}"
        if entry.note:
            line += f"  # {entry.note}"
        _err(line)
    return EXIT_OK


def cmd_alias_resolve(args) -> int:
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    aliases = store.load_aliases()
    h = aliases.resolve(args.name)
    if h is None:
        raise CliError(f"unknown alias {args.name!r}")
    # Print the full hash to stdout (machine-readable).
    sys.stdout.write(h.hex() + "\n")
    return EXIT_OK


def cmd_ledger_annotate(args) -> int:
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    try:
        tuple_hash = bytes.fromhex(args.tuple_hash)
    except ValueError:
        raise CliError(f"tuple-hash must be hex, got {args.tuple_hash!r}")
    if len(tuple_hash) != 32:
        raise CliError(f"tuple-hash must be 32 bytes (64 hex), got {len(tuple_hash)}")
    ledger = store.load_ledger()
    if not ledger.annotate(tuple_hash, object_id=args.object, relation=args.relation):
        # Ensure a row exists so annotate can populate it.
        row = ledger.ensure(tuple_hash)
        if args.object is not None:
            row["object"] = args.object
        if args.relation is not None:
            row["relation"] = args.relation
    store.save_ledger(ledger)
    _err(f"✔ annotated tuple {tuple_hash[:SHORT_HASH_HEX].hex()}…")
    return EXIT_OK


# ---------------------------------------------------------------------------
# Online commands (work doc #4 — one-shot, no daemon)
# ---------------------------------------------------------------------------


def _resolve_rfed_node(args, store: Store, aliases: AliasRegistry, rns: object = None) -> bytes:
    """Resolve the rfed node identity hash from --node or [rfed] node config."""
    node = getattr(args, "node", None)
    if node:
        return resolve_identity(node, aliases)
    raw = store.load_config_raw()
    if raw.get("rfed_node"):
        return raw["rfed_node"]
    if getattr(args, "discover", False) and rns is not None:
        from dacar.cli.rns import discover_rfed_node
        return discover_rfed_node(rns, timeout=30000)
    raise CliError(
        "no rfed node configured (use --node <hash>, --discover, or set [rfed] node in config)"
    )


def _resolve_topic(args, store: Store) -> str:
    """Resolve the rfed topic from --topic or [rfed] topic config."""
    topic = getattr(args, "topic", None)
    if topic:
        return topic
    raw = store.load_config_raw()
    return raw.get("rfed_topic", RFED_TOPIC)


def _resolve_lxmf_proprietor(args, store: Store, aliases: AliasRegistry):
    """Resolve the LXMF proprietor from --proprietor or [lxmf] config (§11.2).

    The proprietor (LXMF propagation node) is the store-and-forward queue both
    send legs (outbound propagation) and the receive leg (sync) talk to.
    Returns ``None`` when unconfigured.
    """
    value = getattr(args, "proprietor", None)
    if value:
        return resolve_identity(value, aliases)
    raw = store.load_config_raw()
    return raw.get("lxmf_proprietor")


def _resolve_lxmf_target(args, store: Store, aliases: AliasRegistry) -> bytes:
    """Resolve the recipient ``lxmf.delivery`` hash from --lxmf (hash|alias)."""
    value = getattr(args, "lxmf", None)
    if not value:
        raise CliError("no LXMF target given (use --lxmf <hash|alias>)")
    return resolve_identity(value, aliases)


def _resolve_rns_config_dir(args) -> str:
    """Resolve the RNS config directory per the priority order (work doc #4)."""
    from dacar.cli.rns import resolve_config_dir
    return resolve_config_dir(
        explicit=getattr(args, "rns_config", None),
        store_path=args.store,
    )


def run_publish_many(
    identity: object,
    payloads: List[bytes],
    node_hash: bytes,
    topic: str,
    client: object,
) -> List[bool]:
    """Publish signed Deltas to the rfed channel (§11.1, §11.1.1, work doc #4/#10/#11).

    Testable core: takes an explicit ``client`` (RFedClient or compatible fake)
    so tests inject doubles without booting RNS. The ``cmd_*`` wrappers handle
    RNS boot + announce + real client creation.

    Connects **once** (RFed v3 session: link §3.1 + hello §3.2 + raw subscribe
    §4.1) then publishes each Delta as its own compact inner-format post (one
    §5.3 Operation per envelope, §11.1.1) — RNS is a singleton that cannot be
    re-booted, and re-connecting per Delta would be wasteful. A refused
    session or post raises :class:`rfed.client.RFedRefused` (wrapped as
    :class:`CliError` — a failed session is loud). Returns a per-Delta list of
    transport-acceptance flags (fire-and-forget: transport acceptance ≠ node
    storage). The caller records accepted deltas in the sent box and removes
    them from the outbox (work doc #11).
    """
    from dacar.transport.rfed_sync import RfedDeltaSync
    from rfed.client import RFedRefused

    sync = RfedDeltaSync(client=client, topic=topic)
    try:
        sync.connect(node_hash)
        accepted = [sync.publish(payload) for payload in payloads]
    except RFedRefused as exc:
        raise CliError(
            f"rfed session to {_short(node_hash, full=False)} failed: {exc} — "
            "the topic will not sync with peers"
        ) from exc
    finally:
        sync.close()
    return accepted


def run_publish(
    identity: object,
    payload: bytes,
    node_hash: bytes,
    topic: str,
    client: object,
) -> bool:
    """Publish a single signed Delta to the rfed channel (§11.1, work doc #4).

    Thin convenience wrapper over :func:`run_publish_many` for the single-Delta
    case (``grant --publish`` / ``revoke --publish``). Returns the per-Delta
    transport acceptance. Kept for test clarity.
    """
    return run_publish_many(identity, [payload], node_hash, topic, client)[0]


def run_sync(
    store: Store,
    state: object,
    node_hash: bytes,
    topic: str,
    client: object,
    receiver: DeltaReceiver,
    verbose: bool = False,
) -> int:
    """Pull pending Deltas from the rfed channel and apply via verify-on-ingest.

    Testable core: takes an explicit ``client`` and ``receiver`` so tests inject
    doubles. Opens the RFed v3 session (connect → hello → raw subscribe),
    drains the queued posts, and ends the session. Routes every post through
    :meth:`DeltaReceiver.apply_payload` (§11.2.4) — never through the
    unauthenticated ``StateVector.merge`` path. A refused session raises
    :class:`CliError` (loud, not silent). Persists the CRDT if any Delta was
    applied. Returns the count applied.
    """
    from dacar.transport.rfed_sync import RfedDeltaSync
    from dacar.delta import DeltaReceiver as DR
    from rfed.client import RFedRefused

    # If verbose, wrap the receiver to log rejections
    if verbose:
        class LoggingReceiver(DR):
            def __init__(self, state, resolver):
                super().__init__(state, resolver)

            def apply_payload(self, payload, **kwargs):
                return super().apply_payload(payload, log_rejections=True, **kwargs)

        receiver = LoggingReceiver(receiver._state, receiver._resolver)

    sync = RfedDeltaSync(receiver=receiver, client=client, topic=topic)
    try:
        sync.connect(node_hash)
        applied = sync.pull()
    except RFedRefused as exc:
        raise CliError(
            f"rfed session to {_short(node_hash, full=False)} failed: {exc} — "
            "the topic will not sync with peers"
        ) from exc
    finally:
        sync.close()
    if applied > 0:
        store.save_state(state)
    return applied


def _publish_setup(args, store: Store, identity) -> tuple:
    """Boot RNS once, announce, and create the RFedClient (shared setup).

    Returns ``(client, node_hash, topic)``. Factored out of :func:`_publish_delta`
    so a multi-Delta publish (``dacar publish --all``/``--outbox`` / multi-file) boots RNS and
    announces **once** then publishes each Delta, rather than re-booting RNS per
    Delta (RNS is a singleton and cannot be re-initialised).
    """
    from dacar.cli.rns import announce_identity, boot, ensure_node_identity, register_announce_handler
    from rfed.client import RFedClient

    aliases = store.load_aliases()
    topic = _resolve_topic(args, store)

    # RNS must be booted first for discover mode
    config_dir = _resolve_rns_config_dir(args)
    rns = boot(config_dir)

    node_hash = _resolve_rfed_node(args, store, aliases, rns)
    # Proactively fetch the rfed node's identity: when --node is given (or
    # --discover derived it), the destination's announce may not yet be in
    # RNS's recall store. Send a path? request and wait for the announce
    # rather than failing with "wait for its announce" (work doc #6).
    ensure_node_identity(
        node_hash, on_request=lambda: _err("  requesting rfed node identity…")
    )
    announce_identity(identity)  # announce invariant (§11.2.4)

    # Seed the durable cache from any dacar.node announces observed during the
    # publish window (work doc #5, design decision #4).
    keyring = store.load_keyring()
    keyring.register_single(identity.hash, identity.sig_pub_bytes)
    register_announce_handler(keyring, on_save=store.save_keyring)

    client = RFedClient(identity=identity, rns=rns)
    return client, node_hash, topic


def _publish_delta(args, store: Store, identity, payloads: List[bytes]) -> List[bool]:
    """Online publish hook for ``grant --publish`` / ``revoke --publish`` / ``publish``.

    Boots RNS **once**, subscribes once, then publishes each Delta as its own
    compact inner-format message (§11.1.1). ``payloads`` is a list (a single
    Delta is passed as ``[payload]``). Returns a per-Delta list of transport-
    acceptance flags; the caller records accepted deltas in the sent box /
    removes them from the outbox (work doc #11). This is the RNS boot seam that
    tests patch with a fake client.
    """
    client, node_hash, topic = _publish_setup(args, store, identity)
    accepted = run_publish_many(identity, list(payloads), node_hash, topic, client)
    total = len(payloads)
    sent = sum(1 for ok in accepted if ok)
    # Fire-and-forget: "sent" counts transport-accepted packets, not node
    # storage. Be honest about the distinction so a silent node-side drop is not
    # mistaken for success.
    if sent < total:
        _err(f"  ⚠ only {sent}/{total} delta(s) accepted by the transport "
             f"(fire-and-forget: node storage is not confirmed)")
    _err(f"  sent {sent}/{total} delta(s) to rfed channel {topic!r} via "
         f"{_short(node_hash, full=args.full_hashes)}")
    return accepted


def _lxmf_publish_delta(args, store: Store, identity, payloads: List[bytes]) -> List[bool]:
    """Online LXMF delivery hook for ``--lxmf`` paths (§11.2, work doc #14).

    Boots RNS **once**, announces the node identity (the announce invariant is
    *load-bearing* for LXMF: receiving nodes recall the issuer from the
    announce store — §11.2.4), seeds the durable keyring, then pushes the
    Deltas to one recipient via the proprietor (PROPAGATED, store-and-forward;
    ``--direct`` opts into opportunistic direct delivery). Multi-Delta sends
    batch into as few messages as possible. Returns a per-Delta list of
    transport-acceptance flags for :func:`_record_publish` (work doc #11 — same
    outbox → sent-box lifecycle regardless of transport). This is the seam
    tests patch with a fake router.
    """
    from dacar.cli.lxmf import boot_lxmf_router, run_lxmf_publish
    from dacar.cli.rns import announce_identity, boot, register_announce_handler
    from dacar.transport.lxmf_sync import LxmfDeltaDelivery

    aliases = store.load_aliases()
    rns = boot(_resolve_rns_config_dir(args))
    announce_identity(identity)  # announce invariant (§11.2.4)

    # Durable issuer cache (work doc #5): same seeding as the rfed publish leg.
    keyring = store.load_keyring()
    keyring.register_single(identity.hash, identity.sig_pub_bytes)
    register_announce_handler(keyring, on_save=store.save_keyring)
    store.save_keyring(keyring)

    target = _resolve_lxmf_target(args, store, aliases)
    proprietor = _resolve_lxmf_proprietor(args, store, aliases)
    router = boot_lxmf_router(identity, store.path)
    delivery = LxmfDeltaDelivery()
    accepted, messages = run_lxmf_publish(
        list(payloads),
        target,
        proprietor,
        router,
        delivery,
        direct=bool(getattr(args, "direct", False)),
    )
    total = len(payloads)
    sent = sum(1 for ok in accepted if ok)
    method = "direct link" if getattr(args, "direct", False) else "proprietor"
    _err(f"  sent {sent}/{total} delta(s) in {messages} LXMF message(s) via {method} "
         f"to {_short(target, full=args.full_hashes)}")
    if sent < total:
        _err("  ⚠ failed delta(s) retained in the outbox for retry (`dacar publish --outbox`)")
    return accepted


def _record_publish(
    store: Store,
    payloads: List[bytes],
    accepted: List[bool],
    *,
    record_to_sent: bool,
) -> int:
    """Update the outbox + sent box after a publish attempt (work doc #11).

    - Remove every transport-accepted payload from the **outbox** (it has been
      sent, so it leaves the unsent queue).
    - If ``record_to_sent``, append transport-accepted payloads to the **sent
      box** (the durable replay log), deduplicating by exact bytes. Re-sends
      from the sent box (``publish --sent``) are already present, so this is a
      no-op for them.

    Returns the number of accepted deltas. Pure store logic (no RNS) so it runs
    even when :func:`_publish_delta` is patched in tests.
    """
    accepted_bytes = [bytes(p) for p, ok in zip(payloads, accepted) if ok]
    if not accepted_bytes:
        return 0
    # Drain accepted deltas from the outbox (they've been sent).
    outbox = store.load_outbox()
    if outbox:
        acc_set = set(accepted_bytes)
        new_outbox = [p for p in outbox if bytes(p) not in acc_set]
        if len(new_outbox) != len(outbox):
            store.save_outbox(new_outbox)
    # Append to the sent box (dedup by exact bytes, preserve order).
    if record_to_sent:
        sent = store.load_sent()
        existing = {bytes(p) for p in sent}
        changed = False
        for p in accepted_bytes:
            if p not in existing:
                sent.append(p)
                existing.add(p)
                changed = True
        if changed:
            store.save_sent(sent)
    return len(accepted_bytes)


def cmd_sync(args) -> int:
    """``dacar sync`` — pull pending Deltas from rfed and/or LXMF (§11.1/§11.2).

    One-shot: attach-or-spawn RNS, announce the node identity, then drain
    everything that arrived while offline — rfed channel first (subscribe +
    pull to empty), then LXMF proprietor sync (``request_messages_from_
    propagation_node``) when one is configured ([lxmf] proprietor, or
    ``--lxmf``/``--proprietor``; ``--no-lxmf`` skips). Every blob routes
    through verify-on-ingest; persist the CRDT, exit. No daemon —
    store-and-forward means transient online windows suffice (work doc #4,
    #14). An LXMF-only deployment (no rfed node) skips the rfed leg.
    """
    from dacar.cli.rns import announce_identity, boot, ensure_node_identity, register_announce_handler
    from dacar.transport.rns_identity import RnsIdentityResolver

    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    config = store.load_config()
    aliases = store.load_aliases()

    identity = store.load_identity()
    if identity is None:
        raise CliError("no signing identity (run `dacar init` or `dacar identity new`)")

    topic = _resolve_topic(args, store)

    # LXMF leg resolution (work doc #14): runs when a proprietor is configured
    # or forced with --lxmf (needs --proprietor / [lxmf] proprietor config);
    # --no-lxmf disables. Auto-when-configured resolves doc #4's open item.
    lxmf_proprietor = None if getattr(args, "no_lxmf", False) else _resolve_lxmf_proprietor(args, store, aliases)
    if getattr(args, "lxmf", False) and lxmf_proprietor is None:
        raise CliError(
            "--lxmf given but no proprietor configured "
            "(use --proprietor <hash> or set [lxmf] proprietor in config)"
        )

    # Boot RNS + announce (announce invariant, §11.2.4).
    config_dir = _resolve_rns_config_dir(args)
    rns = boot(config_dir)
    announce_identity(identity)

    # Durable issuer cache (work doc #5): load the persisted keyring, ensure our
    # own identity is in it, and register an announce handler so any
    # dacar.node announces observed during the sync window seed the cache for
    # future runs. The keyring is the RnsIdentityResolver fallback (RNS recall
    # is consulted first — announced identities win).
    keyring = store.load_keyring()
    keyring.register_single(identity.hash, identity.sig_pub_bytes)
    register_announce_handler(keyring, on_save=store.save_keyring)

    state = store.load_state(config)

    # rfed leg. Optional when the LXMF leg is available (an LXMF-only
    # deployment has no rfed node); otherwise the unresolvable node is the
    # error it always was.
    node_hash = None
    try:
        node_hash = _resolve_rfed_node(args, store, aliases, rns)
    except CliError:
        if lxmf_proprietor is None:
            raise
        _err("  (no rfed node configured — rfed leg skipped, LXMF only)")

    resolver = RnsIdentityResolver(fallback=keyring)
    rx = DeltaReceiver(state, resolver, budget=VerificationBudget())

    applied = 0
    if node_hash is not None:
        from rfed.client import RFedClient

        # Proactively fetch the rfed node's identity: when --node is given (or
        # --discover derived it), the destination's announce may not yet be in
        # RNS's recall store. Send a path? request and wait for the announce
        # rather than failing with "wait for its announce" (work doc #6).
        ensure_node_identity(
            node_hash, on_request=lambda: _err("  requesting rfed node identity…")
        )

        client = RFedClient(identity=identity, rns=rns)
        applied = run_sync(store, state, node_hash, topic, client, rx, verbose=True)

    # LXMF leg (§11.2.3 wake → pull → decrypt → apply, work doc #14).
    if lxmf_proprietor is not None:
        from dacar.cli.lxmf import boot_lxmf_router, run_lxmf_sync
        from dacar.transport.lxmf_sync import LxmfDeltaDelivery

        router = boot_lxmf_router(identity, store.path)
        delivery = LxmfDeltaDelivery(receiver=rx)
        try:
            applied_lxmf = run_lxmf_sync(
                rx, identity, lxmf_proprietor, router, delivery, verbose=True
            )
        except RuntimeError as exc:
            _err(f"  ⚠ LXMF sync failed: {exc}")
            applied_lxmf = 0
        if applied_lxmf > 0:
            applied += applied_lxmf
            store.save_state(state)
        _err(f"  LXMF: {applied_lxmf} delta(s) applied from proprietor")

    # Persist the keyring if any announces were observed during the window.
    store.save_keyring(keyring)

    _err(f"✔ synced: applied {applied} delta(s)"
         + (f" from rfed channel {topic!r}" if node_hash is not None else ""))
    return EXIT_OK


def cmd_publish(args) -> int:
    """``dacar publish`` — push signed delta(s) to the rfed channel (§11.1, doc #8/#11).

    Two source families (mutually exclusive):

      * ``dacar publish <file> [<file>...]`` — publish previously-signed delta
        payload(s). Files (or ``-`` for stdin) are read with the same
        hex/binary auto-detect as ``apply`` (+ ``--binary`` to force raw).
        The **exact signed bytes** are published — no re-signing, no new HLC,
        no local state change — so the receiver's verify-on-ingest
        authenticates the *original* issuer. These are external payloads and
        are **not** added to the sent box (they are not this node's issuance).

      * ``dacar publish [--outbox] [--sent] [--all]`` — publish this node's
        own issuance from its durable stores (work doc #11):

          - ``--outbox`` flushes the unsent queue; each Delta **moves** to the
            sent box (the durable replay log) once the transport accepts it.
          - ``--sent`` re-sends every Delta in the sent box (idempotent: CRDT
            merge is a no-op for already-delivered deltas). The sent box is
            not modified.
          - ``--all`` is ``--outbox`` + ``--sent`` (everything this node has
            issued).

        With no source flag and no files, ``--outbox`` is implied (the common
        "flush what I've issued" case). Bare ``publish`` on an empty outbox is
        a no-op (exit 0).

    Each Delta is published as its **own** rfed message (one §5.3 Operation
    per compact inner-format envelope, §11.1.1) — exactly like ``grant
    --publish``. This is required, not a stylistic choice: the
    ``rfed.channel.publish`` destination is fire-and-forget (no link, so no
    RNS Resource fragmentation) and capped by the ~500-byte path MTU, so a
    single message cannot carry more than one Delta. It is also the only form
    the receivers accept — every transport receiver applies Deltas one at a
    time via :meth:`DeltaReceiver.apply_payload` (§11.2), never the batch
    :meth:`DeltaReceiver.apply_payloads` helper (which is reserved for local
    ``dacar apply <file>`` batch import, not the network).

    All sources reuse the ``grant --publish`` machinery (boot RNS, announce the
    node identity, subscribe, publish) via :func:`_publish_delta`, then record
    accepted deltas via :func:`_record_publish` (sent box append + outbox drain).
    """
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    identity = store.load_identity()
    if identity is None:
        raise CliError("no signing identity (run `dacar init` or `dacar identity new`)")

    use_outbox = getattr(args, "outbox", False) or getattr(args, "all", False)
    use_sent = getattr(args, "sent", False) or getattr(args, "all", False)
    files = list(args.payloads or [])
    from_stores = use_outbox or use_sent

    if files and from_stores:
        raise CliError(
            "publish: use either <file>... or a source flag (--outbox/--sent/--all), not both"
        )
    # With no files and no source flag, ``--outbox`` is implied (doc #11): the
    # common case is "flush what I've issued".
    if not files and not from_stores:
        use_outbox = True

    to_publish: List[bytes] = []
    if use_outbox:
        to_publish.extend(store.load_outbox())
    if use_sent:
        to_publish.extend(store.load_sent())
    for path in files:
        data = _read_payload_input(path, args.binary)
        if not data:
            raise CliError(f"empty payload: {path}")
        to_publish.append(data)

    if not to_publish:
        which = " + ".join(
            name for name, on in (("outbox", use_outbox), ("sent", use_sent)) if on
        ) or "outbox"
        _err(f"nothing to publish ({which} empty)")
        return EXIT_OK

    # Dedup the send list by exact bytes, preserving first-seen order (a delta
    # could appear in both the outbox and the sent box after a partial-failure
    # recovery; sending it once is sufficient — CRDT merge is idempotent).
    seen: set = set()
    deduped: List[bytes] = []
    for payload in to_publish:
        b = bytes(payload)
        if b not in seen:
            seen.add(b)
            deduped.append(b)
    to_publish = deduped

    # External file payloads are not this node's issuance -> not logged to the
    # sent box. Anything sourced from a store (outbox/sent/--all) is recorded.
    record_to_sent = not bool(files)

    label_parts: List[str] = []
    if use_outbox:
        label_parts.append("outbox")
    if use_sent:
        label_parts.append("sent")
    if files:
        label_parts.append(f"{len(files)} file(s)")
    _err(f"  publishing {len(to_publish)} delta(s) ({' + '.join(label_parts)})")

    if getattr(args, "lxmf", None):
        # --lxmf <hash|alias> (§11.2, work doc #14): directed store-and-forward
        # delivery to one recipient via the proprietor instead of the rfed
        # broadcast — the bootstrap path (``publish --sent --lxmf new-node``).
        # The rfed leg is untouched: run ``publish`` without ``--lxmf`` for it.
        accepted = _lxmf_publish_delta(args, store, identity, to_publish)
    else:
        accepted = _publish_delta(args, store, identity, to_publish)
    n_sent = _record_publish(store, to_publish, accepted, record_to_sent=record_to_sent)

    if use_outbox and not files:
        # Outbox deltas move to the sent box on send (the durable replay log).
        _err(
            f"  ({n_sent} moved outbox → sent box; "
            "`dacar publish --sent` to re-send, `dacar prune` to bound growth)"
        )
    elif use_sent and not use_outbox and not files:
        _err("  (sent box re-sent; not modified — idempotent)")
    return EXIT_OK


def cmd_push(args) -> int:
    """``dacar push`` — push signed delta(s) to a node over a direct Link
    (§11, work doc #16 Phase 4a).

    The constrained-node path: rfed and LXMF are too heavy for an MCU running
    microReticulum, so the node exposes the ``dacar.sync.v1`` destination and
    this command sends raw §5.3 payloads to it over Link requests. The node
    ingests each Delta through verify-on-ingest (§11.2.4) — the transport
    adds no trust, exactly like optical Paper Messages (§11.3), so this works
    for any reachable dacar node.

    Sources are the same families as ``publish``: previously-signed payload
    file(s) (exact bytes, no re-sign, not this node's issuance → not recorded
    to the sent box), or this node's own issuance via ``--outbox``/``--sent``
    /``--all`` (implied ``--outbox``; accepted deltas drain from the outbox
    into the sent box, work doc #11).

    ``node`` (positional) is the target node's *identity hash* (or alias):
    the ``dacar.sync.v1`` destination is derived from it, its path is
    requested, and one Link carries all Deltas. The announce invariant
    (§11.2.4) is load-bearing here too: this node announces its identity
    before pushing, or the target drops the Deltas as "unknown issuer".
    """
    store = Store(args.store, identity_override=args.identity)
    store.ensure()
    identity = store.load_identity()
    if identity is None:
        raise CliError("no signing identity (run `dacar init` or `dacar identity new`)")

    aliases = store.load_aliases()
    target = resolve_identity(args.node, aliases)

    use_outbox = getattr(args, "outbox", False) or getattr(args, "all", False)
    use_sent = getattr(args, "sent", False) or getattr(args, "all", False)
    files = list(args.payloads or [])
    from_stores = use_outbox or use_sent

    if files and from_stores:
        raise CliError(
            "push: use either <file>... or a source flag (--outbox/--sent/--all), not both"
        )
    if not files and not from_stores:
        use_outbox = True

    to_push: List[bytes] = []
    if use_outbox:
        to_push.extend(store.load_outbox())
    if use_sent:
        to_push.extend(store.load_sent())
    for path in files:
        data = _read_payload_input(path, args.binary)
        if not data:
            raise CliError(f"empty payload: {path}")
        to_push.append(data)

    if not to_push:
        which = " + ".join(
            name for name, on in (("outbox", use_outbox), ("sent", use_sent)) if on
        ) or "outbox"
        _err(f"nothing to push ({which} empty)")
        return EXIT_OK

    # Dedup the send list by exact bytes, preserving first-seen order (a delta
    # could appear in both the outbox and the sent box after a partial-failure
    # recovery; sending it once is sufficient — CRDT merge is idempotent).
    seen: set = set()
    deduped: List[bytes] = []
    for payload in to_push:
        b = bytes(payload)
        if b not in seen:
            seen.add(b)
            deduped.append(b)

    # External file payloads are not this node's issuance -> not logged to the
    # sent box. Anything sourced from a store (outbox/sent/--all) is recorded.
    record_to_sent = not bool(files)

    label_parts: List[str] = []
    if use_outbox:
        label_parts.append("outbox")
    if use_sent:
        label_parts.append("sent")
    if files:
        label_parts.append(f"{len(files)} file(s)")
    _err(f"  pushing {len(deduped)} delta(s) ({' + '.join(label_parts)}) to "
         f"{render_identity(target, aliases, full=args.full_hashes)} via direct link")

    accepted = _push_deltas(args, store, identity, deduped, target)
    n_sent = _record_publish(store, deduped, accepted, record_to_sent=record_to_sent)

    applied = sum(1 for ok in accepted if ok)
    if applied < len(deduped):
        _err(f"  ⚠ {len(deduped) - applied} delta(s) not accepted by the node "
             "(refused or link lost; retained for retry)")
    if use_outbox and not files:
        _err(
            f"  ({n_sent} moved outbox → sent box; "
            "`dacar push --sent <node>` to re-send)"
        )
    elif use_sent and not use_outbox and not files:
        _err("  (sent box re-sent; not modified — idempotent)")
    return EXIT_OK


def _push_deltas(
    args, store: Store, identity, payloads: List[bytes], target: bytes
) -> List[bool]:
    """Online direct-link push hook for ``push`` (work doc #16 Phase 4a).

    Boots RNS **once**, announces the node identity (the announce invariant —
    without it the target drops every Delta as "unknown issuer"), seeds the
    durable issuer cache, then hands the whole batch to the transport's
    :func:`~dacar.transport.rns_sync.push_deltas` (one Link, one request per
    Delta). Returns per-Delta acceptance flags for :func:`_record_publish`.
    This is the RNS boot seam that tests patch with a fake.
    """
    from dacar.cli.rns import announce_identity, boot, register_announce_handler
    from dacar.transport.rns_sync import DEFAULT_PUSH_TIMEOUT, push_deltas as transport_push

    rns = boot(_resolve_rns_config_dir(args))
    announce_identity(identity)  # announce invariant (§11.2.4)

    # Durable issuer cache (work doc #5): same seeding as the other online legs.
    keyring = store.load_keyring()
    keyring.register_single(identity.hash, identity.sig_pub_bytes)
    register_announce_handler(keyring, on_save=store.save_keyring)
    store.save_keyring(keyring)

    timeout = getattr(args, "timeout", None) or DEFAULT_PUSH_TIMEOUT
    return transport_push(
        list(payloads),
        bytes(target),
        timeout=timeout,
        on_request=lambda: _err("  requesting node path…"),
    )


def _prune_payload_list(
    payloads: List[bytes], horizon_ms: int, *, now_ms: Optional[int] = None
) -> tuple:
    """Split ``payloads`` by the §9 horizon.

    Returns ``(kept, dropped)``. Entries whose HLC physical time is older than
    the horizon are intake-rejected by receivers (§9), so keeping/re-publishing
    them is pointless; entries that fail to decode are kept (do not destroy on a
    decode error).
    """
    now = now_ms if now_ms is not None else physical_now_ms()
    cutoff = now - horizon_ms
    kept: List[bytes] = []
    dropped = 0
    for payload in payloads:
        try:
            op = Operation.from_payload(payload)
            phys, _ = unpack(op.hlc)
        except (ValueError, TypeError):
            kept.append(payload)  # can't decode -> keep (don't destroy)
            continue
        if phys < cutoff:
            dropped += 1
        else:
            kept.append(payload)
    return kept, dropped


def _prune_outbox(store: Store, horizon_ms: int, *, now_ms: Optional[int] = None) -> int:
    """Drop outbox entries older than the §9 horizon (work doc #8).

    Such deltas are intake-rejected by receivers (§9), so publishing them is
    pointless; pruning keeps the outbox bounded for long-lived offline nodes.
    Returns the number dropped.
    """
    outbox = store.load_outbox()
    if not outbox:
        return 0
    kept, dropped = _prune_payload_list(outbox, horizon_ms, now_ms=now_ms)
    if dropped:
        store.save_outbox(kept)
    return dropped


def _prune_sent(store: Store, horizon_ms: int, *, now_ms: Optional[int] = None) -> int:
    """Drop sent-box entries older than the §9 horizon (work doc #11).

    The sent box is the durable replay log; entries older than the horizon are
    intake-rejected by receivers (§9) on re-send, so retaining them only grows
    the log. Mirrors :func:`_prune_outbox`. Returns the number dropped.
    """
    sent = store.load_sent()
    if not sent:
        return 0
    kept, dropped = _prune_payload_list(sent, horizon_ms, now_ms=now_ms)
    if dropped:
        store.save_sent(kept)
    return dropped
