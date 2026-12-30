"""
AgentProof command line. Run `agentproof <command> --help` for details.

    agentproof keygen  [--out KEYFILE]
    agentproof pubkey
    agentproof verify  LOG [--pubkey BASE64] [--expect-head HASH] [--expect-count N] [--anchor FILE]
                           [--history [--segment-dir DIR] [--allow-legacy-links]]
    agentproof anchor  LOG [--pubkey BASE64] [--label TEXT] [--out FILE]
    agentproof rotate  OLD_LOG NEW_LOG [--new-keyfile FILE]
    agentproof recover LOG
    agentproof intents LOG [--pubkey BASE64]

Exit codes: 0 the check passed, 1 the check failed, 2 the command could not run.
"""

import argparse
import base64
import json
import os
import sys
from pathlib import Path

from . import _format as F
from .anchor import make_anchor, verify_against_anchor
from .core import (
    ProofChainError,
    _read_keyfile,
    export_public_key,
    generate_key,
    recover_log,
    rotate_key,
    verify_chain_history,
    verify_log,
)
from .recorder import open_intents


def _write_keyfile(path, raw: bytes) -> None:
    """Create a private keyfile. Never overwrites one."""
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise ProofChainError(f"{path} already exists; refusing to overwrite a key") from None
    with os.fdopen(fd, "w") as f:
        json.dump({"secret": list(raw)}, f)
        f.flush()
        os.fsync(f.fileno())


def _pubkey_arg(text):
    if text is None:
        return None
    try:
        return F.check_pubkey(F.b64_strict(text.strip(), 32, "--pubkey"))
    except F.FormatError as e:
        raise ProofChainError(f"not a usable public key: {e}") from None


def _cmd_keygen(args):
    raw, b64 = generate_key()
    if args.out:
        _write_keyfile(args.out, raw)
        print(f"New Ed25519 key written to {args.out} (keep it secret).")
        print(f"Use it with AGENTPROOF_KEYFILE={args.out}")
        print(f"Public key: {export_public_key(signing_key=raw)}")
        return 0
    print("New Ed25519 key generated.")
    print(f"AGENTPROOF_SIGNING_KEY={b64}")
    print("\nStore this somewhere safe (env var or secrets manager).")
    print("It will never be printed again.")
    return 0


def _cmd_verify(args):
    pub = _pubkey_arg(args.pubkey)
    if args.anchor:
        try:
            anchor = F.strict_json(Path(args.anchor).read_bytes())[0]
        except (OSError, F.FormatError) as e:
            raise ProofChainError(f"anchor {args.anchor} cannot be read: {e}") from None
        ok, msg = verify_against_anchor(args.log_path, anchor, pubkey_bytes=pub)
        if not ok:
            print("FAIL: " + msg)
            return 1
        print("OK: " + msg)
    ok, msg = verify_log(args.log_path, pubkey_bytes=pub, expected_head=args.expect_head, expected_count=args.expect_count)
    if ok and args.history:
        ok, msg = verify_chain_history(args.log_path, pubkey_bytes=pub, segment_dirs=args.segment_dir,
                                       allow_legacy_links=args.allow_legacy_links)
    print(("OK: " if ok else "FAIL: ") + msg)
    return 0 if ok else 1


def _cmd_anchor(args):
    text = json.dumps(make_anchor(args.log_path, label=args.label, pubkey_bytes=_pubkey_arg(args.pubkey)), indent=1) + "\n"
    if args.out:
        F.atomic_write(args.out, text.encode())
        print(f"Anchor written to {args.out}. Publish it somewhere you cannot change later.")
    else:
        sys.stdout.write(text)
    return 0


def _cmd_rotate(args):
    if args.new_keyfile and Path(args.new_keyfile).expanduser().exists():
        new_raw = _read_keyfile(args.new_keyfile)      # finishing an interrupted rotation, or a key made earlier
    else:
        new_raw, new_b64 = generate_key()
        if args.new_keyfile:
            _write_keyfile(args.new_keyfile, new_raw)  # on disk before the old log is closed for good
    entry = rotate_key(args.old_log_path, args.new_log_path, new_signing_key=new_raw)
    print(f"Rotated. New chain segment started at {args.new_log_path}")
    print(f"The old key signed a handover and closed {args.old_log_path}")
    print(f"Linked to prior segment final hash: {entry['data']['prev_chain_final_hash']}")
    print(f"New public key: {export_public_key(signing_key=new_raw)}")
    if args.new_keyfile:
        print(f"The new key is in {args.new_keyfile}")
    else:
        print(f"\nAGENTPROOF_SIGNING_KEY={new_b64}")
        print("Store this somewhere safe. It will never be printed again.")
    return 0


def _cmd_recover(args):
    info = recover_log(args.log_path)
    if info is None:
        print("OK: the log is healthy, nothing was changed")
    else:
        print(f"Recovered. {info['damaged_bytes']} damaged bytes were set aside in {info['preserved_as']}")
        print("A signed log_recovered entry records their SHA-256.")
    return 0


def _cmd_intents(args):
    left = open_intents(args.log_path, pubkey_bytes=_pubkey_arg(args.pubkey))
    for x in left:
        print(f"NO OUTCOME: entry {x['entry']}  {x['tool']}  started {x['signed_at']}  call {x['call_id']}")
    print(f"FAIL: {len(left)} call(s) have no recorded outcome" if left else "OK: every started call has an outcome")
    return 1 if left else 0


def _parser():
    parser = argparse.ArgumentParser(prog="agentproof")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("keygen", help="Generate a new Ed25519 signing key")
    p.add_argument("--out", metavar="KEYFILE", help="write the key to a new private file instead of printing it")
    p.set_defaults(fn=_cmd_keygen)

    p = sub.add_parser("verify", help="Verify a signed log's hash chain and signatures")
    p.add_argument("log_path")
    p.add_argument("--pubkey", metavar="BASE64",
                   help="public key to verify against (omit to use the resolved private key's public half)")
    p.add_argument("--expect-head", metavar="HASH", help="fail unless the last entry has this entry_hash (catches a cut-off tail)")
    p.add_argument("--expect-count", metavar="N", type=int, help="fail unless the log has exactly N entries (catches a cut-off tail)")
    p.add_argument("--anchor", metavar="FILE", help="also check a published anchor; the log may have grown since")
    p.add_argument("--history", action="store_true", help="also verify every earlier segment the log was rotated from")
    p.add_argument("--segment-dir", metavar="DIR", action="append", help="where to look for earlier segments (default: the log's folder)")
    p.add_argument("--allow-legacy-links", action="store_true",
                   help="accept rotations made before format v2, whose links the old key never signed")
    p.set_defaults(fn=_cmd_verify)

    p = sub.add_parser("anchor", help="Print a checkpoint of the log's head, to publish somewhere you cannot edit")
    p.add_argument("log_path")
    p.add_argument("--pubkey", metavar="BASE64", help="also check every signature first")
    p.add_argument("--label")
    p.add_argument("--out", metavar="FILE")
    p.set_defaults(fn=_cmd_anchor)

    p = sub.add_parser("pubkey", help="Print the base64 public key for the resolved signing key")
    p.set_defaults(fn=lambda args: print(export_public_key()) or 0)

    p = sub.add_parser("rotate", help="Close a log with a handover signed by the old key and start a new one under a new key")
    p.add_argument("old_log_path", help="log signed under the key being retired")
    p.add_argument("new_log_path", help="path for the new log; must not already exist")
    p.add_argument("--new-keyfile", metavar="FILE", help="keep the new key in this file (made if missing) instead of printing it")
    p.set_defaults(fn=_cmd_rotate)

    p = sub.add_parser("recover", help="Repair a log whose last line was torn by a crash; the damaged bytes are kept")
    p.add_argument("log_path")
    p.set_defaults(fn=_cmd_recover)

    p = sub.add_parser("intents", help="List calls that were started but have no recorded outcome")
    p.add_argument("log_path")
    p.add_argument("--pubkey", metavar="BASE64")
    p.set_defaults(fn=_cmd_intents)
    return parser


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        return args.fn(args)
    except (ProofChainError, F.FormatError, OSError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
