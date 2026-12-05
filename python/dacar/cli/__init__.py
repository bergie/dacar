"""The ``dacar`` command-line tool (work doc #2).

An offline-first, daemon-free CLI for managing Dacar authorization grants:
issue signed Grant/Revoke operations, ingest received deltas (verify-on-ingest),
evaluate permissions locally, and inspect the CRDT state. Built on the
``dacar`` Python library.

Offline commands never start ``RNS.Reticulum`` — only ``RNS.Identity`` is used
for key load/create. The verify-on-ingest keyring resolves the node's own
identity (and any ``--identity PATH``); unknown issuers are dropped (§11.2.4).

Usage::

    dacar init
    dacar grant bergie read sensor:wind
    dacar check bergie read sensor:wind
    dacar grants
    dacar revoke bergie read sensor:wind
    dacar publish delta.hex          # or `dacar publish --outbox` to flush the outbox
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from dacar.config import DEFAULT_DELETION_HORIZON_DAYS
from dacar.naming import RFED_TOPIC
from dacar.namespace import MAX_LEGACY_SALTS

from dacar.cli.commands import CliError, EXIT_FAIL, EXIT_OK
from dacar.cli.store import StoreError

__all__ = ["main", "build_parser"]

#: Default store directory (overridable via ``--store`` or ``$DACAR_HOME``).
DEFAULT_STORE = "~/.dacar"


def _default_store() -> str:
    return os.environ.get("DACAR_HOME", DEFAULT_STORE)


def _add_global_flags(parser: argparse.ArgumentParser) -> None:
    """Global flags available on every mutating/querying command."""
    parser.add_argument("--store", default=None,
                        help="store directory (default: $DACAR_HOME or ~/.dacar)")
    parser.add_argument("--identity", default=None,
                        help="path to an RNS Identity file overriding the signing identity")
    parser.add_argument("-v", "--full-hashes", action="store_true",
                        help="show full 32-hex identity hashes instead of short prefixes")


def _add_online_flags(parser: argparse.ArgumentParser) -> None:
    """Flags for online commands (grant --publish, sync) that open RNS."""
    parser.add_argument("--node", default=None,
                        help="rfed node identity hash or alias (default: [rfed] node in config)")
    parser.add_argument("--discover", action="store_true",
                        help="autodiscover rfed node by waiting for announces")
    parser.add_argument("--interface", default="shared",
                        choices=["shared", "auto", "tcp"],
                        help="RNS interface mode (shared=attach to rnsd, auto=create default, tcp=direct TCP)")
    parser.add_argument("--topic", default=None,
                        help=f"rfed channel topic (default: {RFED_TOPIC!r} or [rfed] topic in config)")
    parser.add_argument("--rns-config", default=None,
                        help="RNS config directory (default: ~/.reticulum or $DACAR_RNS_CONFIG)")
    parser.add_argument("--proprietor", default=None,
                        help="LXMF propagation node hash or alias (default: [lxmf] proprietor in config)")


def _add_lxmf_flags(parser: argparse.ArgumentParser) -> None:
    """Flags for the targeted-LXMF send paths (§11.2, work doc #14)."""
    parser.add_argument("--lxmf", default=None, metavar="TARGET",
                        help="deliver to one recipient's lxmf.delivery hash or alias "
                             "via the proprietor (store-and-forward, §11.2) "
                             "instead of the rfed broadcast")
    parser.add_argument("--direct", action="store_true",
                        help="LXMF: opportunistic direct link delivery instead of "
                             "propagation (target must be reachable now)")


def _store_path(args) -> str:
    return os.path.expanduser(args.store if args.store else _default_store())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dacar",
        description="Offline-first Dacar grant management (issue, apply, check, inspect).",
    )
    sub = parser.add_subparsers(dest="command", metavar="<command>", required=True)

    # -- init ---------------------------------------------------------------
    p = sub.add_parser("init", help="bootstrap a node store")
    p.add_argument("--salt", default=None,
                   help="primary salt as 64-hex or a path to a 32-byte file (default: random)")
    p.add_argument("--horizon", type=int, default=DEFAULT_DELETION_HORIZON_DAYS,
                   help=f"deletion horizon in days (default: {DEFAULT_DELETION_HORIZON_DAYS})")
    _add_global_flags(p)
    p.set_defaults(func=_cmd_init)

    # -- config -------------------------------------------------------------
    p = sub.add_parser("config", help="show node configuration")
    config_sub = p.add_subparsers(dest="config_command", metavar="<subcommand>", required=True)
    pc = config_sub.add_parser("show", help="show config (salt masked unless --reveal)")
    pc.add_argument("--reveal", action="store_true", help="reveal the privacy salt")
    _add_global_flags(pc)
    pc.set_defaults(func=_cmd_config_show)

    # -- salt ---------------------------------------------------------------
    p = sub.add_parser("salt", help="manage the Privacy Salt")
    salt_sub = p.add_subparsers(dest="salt_command", metavar="<subcommand>", required=True)
    pn = salt_sub.add_parser("new", help="generate a new random primary salt (§10.2 rotation)")
    _add_global_flags(pn)
    pn.set_defaults(func=_cmd_salt_new)
    ps = salt_sub.add_parser("set", help="set the primary salt explicitly")
    ps.add_argument("--hex", default=None, help="salt as 64 hex characters")
    ps.add_argument("--file", default=None, help="path to a 32-byte salt file")
    _add_global_flags(ps)
    ps.set_defaults(func=_cmd_salt_set)

    # -- anchor -------------------------------------------------------------
    p = sub.add_parser("anchor", help="manage Root Trust Anchors")
    anchor_sub = p.add_subparsers(dest="anchor_command", metavar="<subcommand>", required=True)
    pa = anchor_sub.add_parser("add", help="add a Root Trust Anchor")
    pa.add_argument("hash", help="anchor identity hash or alias")
    _add_global_flags(pa)
    pa.set_defaults(func=_cmd_anchor_add)
    pl = anchor_sub.add_parser("list", help="list Root Trust Anchors")
    _add_global_flags(pl)
    pl.set_defaults(func=_cmd_anchor_list)

    # -- identity -----------------------------------------------------------
    p = sub.add_parser("identity", help="manage the signing identity")
    idn_sub = p.add_subparsers(dest="identity_command", metavar="<subcommand>", required=True)
    pi = idn_sub.add_parser("show", help="show the signing identity hash + aliases")
    _add_global_flags(pi)
    pi.set_defaults(func=_cmd_identity_show)
    pn = idn_sub.add_parser("new", help="generate a fresh RNS Identity (rotates the self-anchor)")
    _add_global_flags(pn)
    pn.set_defaults(func=_cmd_identity_new)
    pr = idn_sub.add_parser("remember", help="seed an issuer pubkey into the durable cache (work doc #5)")
    pr.add_argument("hash", help="issuer identity hash or alias")
    pr.add_argument("--pubkey", default=None, help="32-byte Ed25519 public key as 64 hex chars")
    pr.add_argument("--file", default=None, help="path to a 32-byte raw public key file")
    _add_global_flags(pr)
    pr.set_defaults(func=_cmd_identity_remember)
    pf = idn_sub.add_parser("forget", help="remove an issuer from the durable cache (work doc #5)")
    pf.add_argument("hash", help="issuer identity hash or alias")
    pf.add_argument("--force", action="store_true",
                    help="purge even if the issuer has active grants in the CRDT (may strand them)")
    _add_global_flags(pf)
    pf.set_defaults(func=_cmd_identity_forget)
    pl = idn_sub.add_parser("list", help="list the durable issuer identity cache (work doc #5)")
    _add_global_flags(pl)
    pl.set_defaults(func=_cmd_identity_list)

    # -- grant / revoke -----------------------------------------------------
    for name, verb in (("grant", "issue a signed Grant"), ("revoke", "issue a signed Revoke")):
        p = sub.add_parser(name, help=verb)
        p.add_argument("grantee", help="grantee identity hash or alias")
        p.add_argument("relation", nargs="?", default=None,
                       help="relation plaintext (e.g. read, admin, -read to deny)")
        p.add_argument("object", nargs="?", default=None,
                       help="object plaintext (e.g. sensor:wind; trailing * = wildcard)")
        p.add_argument("--no-apply", action="store_true",
                       help="sign and export only; do not merge into the local CRDT")
        p.add_argument("-o", "--out", default=None,
                       help="write the binary payload to this file instead of stdout")
        p.add_argument("--binary", action="store_true",
                       help="emit the payload as raw bytes on stdout (default: hex)")
        p.add_argument("--legacy", type=int, default=None,
                       help=f"use legacy salt index 0-{MAX_LEGACY_SALTS - 1} (§10.3)")
        p.add_argument("--copy-hashes", default=None,
                       help="revoke by exact pre-hashed tuple fields from a file (no salt)")
        p.add_argument("--publish", action="store_true",
                       help="publish the signed Delta to the rfed channel (online, §11.1)")
        _add_lxmf_flags(p)
        _add_online_flags(p)
        _add_global_flags(p)
        p.set_defaults(func=_cmd_grant if name == "grant" else _cmd_revoke)

    # -- sync ---------------------------------------------------------------
    p = sub.add_parser(
        "sync",
        help="pull pending Deltas from the rfed channel and/or the LXMF proprietor "
             "(online, §11.1/§11.2)",
    )
    p.add_argument("--lxmf", action="store_true",
                   help="force the LXMF proprietor sync leg (needs a proprietor)")
    p.add_argument("--no-lxmf", action="store_true",
                   help="skip the LXMF leg even when a proprietor is configured")
    _add_online_flags(p)
    _add_global_flags(p)
    p.set_defaults(func=_cmd_sync)

    # -- publish (work doc #8) ----------------------------------------------
    p = sub.add_parser(
        "publish",
        help="publish signed delta(s) to the rfed channel (online, §11.1)",
    )
    p.add_argument("payloads", nargs="*",
                   help="payload file path(s) (or - for stdin); hex or binary")
    p.add_argument("--outbox", action="store_true",
                   help="publish + move the outbox (unsent deltas) to the sent box (§11.1)")
    p.add_argument("--sent", action="store_true",
                   help="re-send every Delta in the sent box (durable replay log; idempotent)")
    p.add_argument("--all", action="store_true",
                   help="publish outbox + sent box (everything this node has issued)")
    p.add_argument("--binary", action="store_true",
                   help="treat file input as raw binary (skip hex auto-detect)")
    _add_lxmf_flags(p)
    _add_online_flags(p)
    _add_global_flags(p)
    p.set_defaults(func=_cmd_publish)

    # -- push (§11 direct-link delivery, work doc #16 Phase 4a) --------------
    p = sub.add_parser(
        "push",
        help="push signed delta(s) to a node over a direct Link "
             "(online, §11 — the constrained-node/MCU path)",
    )
    p.add_argument("node",
                   help="target node's identity hash or alias — its dacar.sync.v1 "
                        "destination is derived from it and the deltas are pushed "
                        "over a Link (verify-on-ingest on the node)")
    p.add_argument("payloads", nargs="*",
                   help="payload file path(s) (or - for stdin); hex or binary")
    p.add_argument("--outbox", action="store_true",
                   help="push + move the outbox (unsent deltas) to the sent box")
    p.add_argument("--sent", action="store_true",
                   help="re-send every Delta in the sent box (durable replay log; idempotent)")
    p.add_argument("--all", action="store_true",
                   help="push outbox + sent box (everything this node has issued)")
    p.add_argument("--binary", action="store_true",
                   help="treat file input as raw binary (skip hex auto-detect)")
    p.add_argument("--timeout", type=float, default=None,
                   help="per-Delta Link request timeout in seconds (default: 15)")
    p.add_argument("--interface", default="shared",
                   choices=["shared", "auto", "tcp"],
                   help="RNS interface mode (shared=attach to rnsd, auto=create default, tcp=direct TCP)")
    p.add_argument("--rns-config", default=None,
                   help="RNS config directory (default: ~/.reticulum or $DACAR_RNS_CONFIG)")
    _add_global_flags(p)
    p.set_defaults(func=_cmd_push)

    # -- paper messages (§11.3, work doc #14) --------------------------------
    paper = sub.add_parser(
        "paper",
        help="export/import Paper Messages (air-gapped optical transport, §11.3)",
    )
    paper_sub = paper.add_subparsers(dest="paper_command", metavar="<subcommand>", required=True)
    pe = paper_sub.add_parser(
        "export",
        help="pack Delta(s) as encrypted lxm:// paper message URI(s)",
    )
    pe.add_argument("target", help="recipient lxmf.delivery hash or alias")
    pe.add_argument("--payload", default=None,
                    help="explicit Delta payload (hex string or file path) instead of a store source")
    pe.add_argument("--outbox", action="store_true",
                    help="export every outbox Delta (not just the newest)")
    pe.add_argument("--sent", action="store_true",
                    help="export every sent-box Delta")
    pe.add_argument("--all", action="store_true",
                    help="export outbox + sent box (the whole issuance — bootstrap)")
    pe.add_argument("--file", default=None,
                    help="write all URIs to one file (newline-separated) instead of stdout")
    pe.add_argument("--out-dir", default=None,
                    help="write one chunk-NNN.txt file per paper message")
    pe.add_argument("--manifest", default=None,
                    help="write the advisory completeness manifest JSON to this path")
    pe.add_argument("--binary", action="store_true",
                    help="treat --payload file input as raw binary (skip hex auto-detect)")
    _add_online_flags(pe)
    _add_global_flags(pe)
    pe.set_defaults(func=_cmd_paper_export)
    pi = paper_sub.add_parser(
        "import",
        help="apply scanned lxm:// paper message URI(s) (verify-on-ingest)",
    )
    pi.add_argument("inputs", nargs="+",
                    metavar="URI|FILE",
                    help="lxm:// URI strings, files of newline-separated URIs, or - for stdin")
    pi.add_argument("--manifest", default=None,
                    help="check advisory completeness against this manifest JSON")
    _add_online_flags(pi)
    _add_global_flags(pi)
    pi.set_defaults(func=_cmd_paper_import)

    # -- spool (§11.4, the RRCP spool carrier) --------------------------------
    spool = sub.add_parser(
        "spool",
        help="publish/ingest policy deltas over an RRCP spool (§11.4)",
    )
    spool_sub = spool.add_subparsers(dest="spool_command", metavar="<subcommand>", required=True)
    ps = spool_sub.add_parser(
        "publish",
        help="pack Delta(s) as sealed paper messages and enqueue cmd=lxm jobs "
             "into the spool tx/ (§11.4)",
    )
    ps.add_argument("spool_dir", help="RRCP spool directory root (created when missing)")
    ps.add_argument("peer", nargs="?", default=None,
                    help="peer identity hash or alias (RNS-recalled; needs an announce)")
    ps.add_argument("--peer-identity", default=None,
                    help="peer RNS identity file (offline addressing; skips the recall)")
    ps.add_argument("--payload", default=None,
                    help="explicit Delta payload (hex string or file path) instead of a store source")
    ps.add_argument("--outbox", action="store_true",
                    help="publish every outbox Delta (not just the newest)")
    ps.add_argument("--sent", action="store_true",
                    help="publish every sent-box Delta")
    ps.add_argument("--all", action="store_true",
                    help="publish outbox + sent box (the whole issuance)")
    ps.add_argument("--binary", action="store_true",
                    help="treat --payload file input as raw binary (skip hex auto-detect)")
    ps.add_argument("--cap", default=None,
                    help="envelope cap token override (RRCP §9.2); the default mints an "
                         "execute grant on rrcp:cmd:lxm from this store's own identity")
    ps.add_argument("--ttl", type=int, default=None,
                    help="envelope lifetime seconds (default: the §9 intake-horizon floor)")
    _add_online_flags(ps)
    _add_global_flags(ps)
    ps.set_defaults(func=_cmd_spool_publish)
    pi = spool_sub.add_parser(
        "ingest",
        help="ingest cmd=lxm jobs from the spool rx/ into the store (§11.4)",
    )
    pi.add_argument("spool_dir", help="RRCP spool directory root")
    _add_online_flags(pi)
    _add_global_flags(pi)
    pi.set_defaults(func=_cmd_spool_ingest)

    # -- apply --------------------------------------------------------------
    p = sub.add_parser("apply", help="ingest a received delta payload (verify-on-ingest)")
    p.add_argument("payload", help="payload file path, or - for stdin (hex or binary)")
    p.add_argument("--binary", action="store_true", help="treat input as raw binary (skip hex auto-detect)")
    _add_global_flags(p)
    p.set_defaults(func=_cmd_apply)

    # -- check --------------------------------------------------------------
    p = sub.add_parser("check", help="evaluate a permission locally (ALLOW/DENY)")
    p.add_argument("grantee", help="grantee identity hash or alias")
    p.add_argument("relation", help="relation plaintext")
    p.add_argument("object", help="object plaintext (e.g. sensor:wind)")
    _add_global_flags(p)
    p.set_defaults(func=_cmd_check)

    # -- grants -------------------------------------------------------------
    p = sub.add_parser("grants", help="list grants in the local CRDT")
    p.add_argument("--all", action="store_true", help="include revoked tombstones")
    p.add_argument("--revoked", action="store_true", help="only revoked tombstones")
    p.add_argument("--grantee", default=None, help="filter by grantee alias or hash")
    p.add_argument("--issuer", default=None, help="filter by issuer alias or hash")
    p.add_argument("--effective", action="store_true",
                   help="annotate each row ✔/⚠ whether the issuer's authority traces to an anchor")
    _add_global_flags(p)
    p.set_defaults(func=_cmd_grants)

    # -- show ---------------------------------------------------------------
    p = sub.add_parser("show", help="show full detail for one tuple")
    p.add_argument("ref", help="64-hex tuple hash, or <alias>:<relation>:<object>")
    _add_global_flags(p)
    p.set_defaults(func=_cmd_show)

    # -- validate -----------------------------------------------------------
    p = sub.add_parser("validate", help="validate state integrity and detect corruption")
    p.add_argument("--fix", action="store_true", help="remove corrupted tuples (WARNING: cannot be undone)")
    _add_global_flags(p)
    p.set_defaults(func=_cmd_validate)

    # -- prune --------------------------------------------------------------
    p = sub.add_parser("prune", help="run §9 Time-Horizon Tombstone Pruning")
    _add_global_flags(p)
    p.set_defaults(func=_cmd_prune)

    # -- alias --------------------------------------------------------------
    p = sub.add_parser("alias", help="manage identity aliases (rnns hash name)")
    alias_sub = p.add_subparsers(dest="alias_command", metavar="<subcommand>", required=True)
    pa = alias_sub.add_parser("add", help="add a name for an identity hash")
    pa.add_argument("name", help="alias name")
    pa.add_argument("hash", help="identity hash (16-byte/32-hex) or existing alias")
    pa.add_argument("--note", default=None, help="optional dacar-local note")
    _add_global_flags(pa)
    pa.set_defaults(func=_cmd_alias_add)
    pr = alias_sub.add_parser("remove", help="remove an alias name")
    pr.add_argument("name", help="alias name to remove")
    _add_global_flags(pr)
    pr.set_defaults(func=_cmd_alias_remove)
    pl = alias_sub.add_parser("list", help="list all aliases")
    _add_global_flags(pl)
    pl.set_defaults(func=_cmd_alias_list)
    pr = alias_sub.add_parser("resolve", help="print the hash for an alias name")
    pr.add_argument("name", help="alias name")
    _add_global_flags(pr)
    pr.set_defaults(func=_cmd_alias_resolve)

    # -- ledger -------------------------------------------------------------
    p = sub.add_parser("ledger", help="manage the plaintext ledger")
    ledger_sub = p.add_subparsers(dest="ledger_command", metavar="<subcommand>", required=True)
    pa = ledger_sub.add_parser("annotate", help="annotate an opaque tuple's plaintext")
    pa.add_argument("tuple_hash", help="64-hex tuple hash")
    pa.add_argument("--object", default=None, help="object plaintext")
    pa.add_argument("--relation", default=None, help="relation plaintext")
    _add_global_flags(pa)
    pa.set_defaults(func=_cmd_ledger_annotate)

    return parser


# -- thin wrappers that resolve --store then dispatch to commands.py ---------


def _cmd_init(args):
    from dacar.cli.commands import cmd_init
    args.store = _store_path(args)
    return cmd_init(args)


def _cmd_config_show(args):
    from dacar.cli.commands import cmd_config_show
    args.store = _store_path(args)
    return cmd_config_show(args)


def _cmd_salt_new(args):
    from dacar.cli.commands import cmd_salt_new
    args.store = _store_path(args)
    return cmd_salt_new(args)


def _cmd_salt_set(args):
    from dacar.cli.commands import cmd_salt_set
    args.store = _store_path(args)
    return cmd_salt_set(args)


def _cmd_anchor_add(args):
    from dacar.cli.commands import cmd_anchor_add
    args.store = _store_path(args)
    return cmd_anchor_add(args)


def _cmd_anchor_list(args):
    from dacar.cli.commands import cmd_anchor_list
    args.store = _store_path(args)
    return cmd_anchor_list(args)


def _cmd_identity_show(args):
    from dacar.cli.commands import cmd_identity_show
    args.store = _store_path(args)
    return cmd_identity_show(args)


def _cmd_identity_new(args):
    from dacar.cli.commands import cmd_identity_new
    args.store = _store_path(args)
    return cmd_identity_new(args)


def _cmd_identity_remember(args):
    from dacar.cli.commands import cmd_identity_remember
    args.store = _store_path(args)
    return cmd_identity_remember(args)


def _cmd_identity_forget(args):
    from dacar.cli.commands import cmd_identity_forget
    args.store = _store_path(args)
    return cmd_identity_forget(args)


def _cmd_identity_list(args):
    from dacar.cli.commands import cmd_identity_list
    args.store = _store_path(args)
    return cmd_identity_list(args)


def _cmd_grant(args):
    from dacar.cli.commands import cmd_grant
    args.store = _store_path(args)
    return cmd_grant(args)


def _cmd_revoke(args):
    from dacar.cli.commands import cmd_revoke
    args.store = _store_path(args)
    return cmd_revoke(args)


def _cmd_apply(args):
    from dacar.cli.commands import cmd_apply
    args.store = _store_path(args)
    return cmd_apply(args)


def _cmd_check(args):
    from dacar.cli.commands import cmd_check
    args.store = _store_path(args)
    return cmd_check(args)


def _cmd_grants(args):
    from dacar.cli.commands import cmd_grants
    args.store = _store_path(args)
    return cmd_grants(args)


def _cmd_show(args):
    from dacar.cli.commands import cmd_show
    args.store = _store_path(args)
    return cmd_show(args)


def _cmd_prune(args):
    from dacar.cli.commands import cmd_prune
    args.store = _store_path(args)
    return cmd_prune(args)


def _cmd_validate(args):
    from dacar.cli.commands import cmd_validate
    args.store = _store_path(args)
    return cmd_validate(args)


def _cmd_alias_add(args):
    from dacar.cli.commands import cmd_alias_add
    args.store = _store_path(args)
    return cmd_alias_add(args)


def _cmd_alias_remove(args):
    from dacar.cli.commands import cmd_alias_remove
    args.store = _store_path(args)
    return cmd_alias_remove(args)


def _cmd_alias_list(args):
    from dacar.cli.commands import cmd_alias_list
    args.store = _store_path(args)
    return cmd_alias_list(args)


def _cmd_alias_resolve(args):
    from dacar.cli.commands import cmd_alias_resolve
    args.store = _store_path(args)
    return cmd_alias_resolve(args)


def _cmd_ledger_annotate(args):
    from dacar.cli.commands import cmd_ledger_annotate
    args.store = _store_path(args)
    return cmd_ledger_annotate(args)


def _cmd_sync(args):
    from dacar.cli.commands import cmd_sync
    args.store = _store_path(args)
    return cmd_sync(args)


def _cmd_publish(args):
    from dacar.cli.commands import cmd_publish
    args.store = _store_path(args)
    return cmd_publish(args)


def _cmd_push(args):
    from dacar.cli.commands import cmd_push
    args.store = _store_path(args)
    return cmd_push(args)


def _cmd_paper_export(args):
    from dacar.cli.commands import cmd_paper_export
    args.store = _store_path(args)
    return cmd_paper_export(args)


def _cmd_paper_import(args):
    from dacar.cli.commands import cmd_paper_import
    args.store = _store_path(args)
    return cmd_paper_import(args)


def _cmd_spool_publish(args):
    from dacar.cli.commands import cmd_spool_publish
    args.store = _store_path(args)
    return cmd_spool_publish(args)


def _cmd_spool_ingest(args):
    from dacar.cli.commands import cmd_spool_ingest
    args.store = _store_path(args)
    return cmd_spool_ingest(args)


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (CliError, StoreError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_FAIL
    except BrokenPipeError:
        return EXIT_OK
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return EXIT_FAIL


if __name__ == "__main__":
    sys.exit(main())
