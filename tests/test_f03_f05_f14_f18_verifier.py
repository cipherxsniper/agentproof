"""Findings 3, 4, 5, 14, 15, 18: the verifier must not be fooled, and must never raise on hostile input."""
import base64
import hashlib
import json
import subprocess
import sys

import pytest

from agentproof import make_anchor, sign_event, verify_against_anchor, verify_log
from helpers import b64, entries_of, keypair, lines_of, v1_line


def log3(tmp_path, n=3):
    raw, pub = keypair()
    p = tmp_path / "a.jsonl"
    for i in range(n):
        sign_event(p, "step", {"i": i}, signing_key=raw)
    return p, raw, pub


def cli(*a):
    return subprocess.run([sys.executable, "-m", "agentproof.cli", *map(str, a)], capture_output=True, text=True)


# -- 3: tail truncation ------------------------------------------------------------------------------------
def test_f03_truncation_is_caught_with_expected_head_or_count(tmp_path):
    p, raw, pub = log3(tmp_path)
    head = entries_of(p)[-1]["entry_hash"]
    ok, _ = verify_log(p, pubkey_bytes=pub, expected_head=head, expected_count=3)
    assert ok
    p.write_bytes(lines_of(p)[0] + b"\n")
    ok, msg = verify_log(p, pubkey_bytes=pub)
    assert ok and "newest entries" in msg, "with nothing to compare to, the message must say what was not checked"
    ok, msg = verify_log(p, pubkey_bytes=pub, expected_head=head)
    assert not ok and "head" in msg
    ok, msg = verify_log(p, pubkey_bytes=pub, expected_count=3)
    assert not ok and "3" in msg


def test_f03_cli_expected_values_and_anchor(tmp_path):
    p, raw, pub = log3(tmp_path)
    a = tmp_path / "anchor.json"
    r = cli("anchor", p, "--out", a)
    assert r.returncode == 0, r.stderr
    head = entries_of(p)[-1]["entry_hash"]
    good = cli("verify", p, "--pubkey", b64(pub), "--expect-head", head, "--expect-count", 3, "--anchor", a)
    assert good.returncode == 0, good.stdout + good.stderr
    p.write_bytes(lines_of(p)[0] + b"\n")
    for extra in (["--expect-head", head], ["--expect-count", 3], ["--anchor", a]):
        r = cli("verify", p, "--pubkey", b64(pub), *extra)
        assert r.returncode == 1 and r.stdout.startswith("FAIL"), (extra, r.stdout, r.stderr)


# -- 4: duplicate keys -------------------------------------------------------------------------------------
@pytest.mark.parametrize("where", ["top", "nested"])
def test_f04_duplicate_json_keys_are_rejected(tmp_path, where):
    raw, pub = keypair()
    line, _ = v1_line(raw, "pay", {"to": "good"})
    evil = line.replace('"data": {', '"data": {"to": "evil"}, "data": {', 1) if where == "top" else \
        line.replace('"to": "good"', '"to": "evil", "to": "good"')
    assert json.loads(evil) == json.loads(line) and evil != line
    p = tmp_path / "a.jsonl"
    p.write_text(evil + "\n")
    ok, msg = verify_log(p, pubkey_bytes=pub)
    assert not ok and "duplicate" in msg


# -- 5: signature malleability -----------------------------------------------------------------------------
def mangle_junk(s):
    return s[:10] + "!*\n" + s[10:]


def mangle_bits(s):          # unused trailing bits of the last base64 character
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    return s[:85] + alphabet[alphabet.index(s[85]) + 1] + "=="


@pytest.mark.parametrize("mangle", [mangle_junk, mangle_bits, lambda s: s + "=", lambda s: s + "AAAA"])
def test_f05_signature_must_be_canonical_base64_of_64_bytes(tmp_path, mangle):
    raw, pub = keypair()
    line, _ = v1_line(raw, "step", {"i": 1})
    e = json.loads(line)
    e["signature"] = mangle(e["signature"])
    msg = json.dumps({k: v for k, v in e.items() if k not in ("signature", "entry_hash")}, sort_keys=True).encode()
    e["entry_hash"] = hashlib.sha256(msg + e["signature"].encode()).hexdigest()
    p = tmp_path / "a.jsonl"
    p.write_text(json.dumps(e) + "\n")
    ok, msg = verify_log(p, pubkey_bytes=pub)
    assert not ok, "a new head hash was produced without the key"
    assert "signature" in msg


# -- 14: never raise ---------------------------------------------------------------------------------------
HOSTILE = [b"[]", b"5", b"null", b'"x"', b"{}", b"\xff\xfe{}", b"[" * 100000, b'{"a":' * 5000, b"1" * 10000, b"\x00",
           b'{"prev_hash": "genesis", "signature": 5, "entry_hash": 5}',
           b'{"prev_hash": "genesis", "signature": "\\ud800", "entry_hash": "x"}',
           b'{"prev_hash": "genesis", "signature": "%%%", "entry_hash": "x", "type": 1, "data": 2}',
           b'{"v": 2}', b'{"v": 99, "prev_hash": "genesis"}', b"\xef\xbb\xbf{}"]


@pytest.mark.parametrize("line", HOSTILE, ids=range(len(HOSTILE)))
def test_f14_hostile_lines_return_false(tmp_path, line):
    p = tmp_path / "a.jsonl"
    p.write_bytes(line + b"\n")
    ok, msg = verify_log(p, pubkey_bytes=keypair()[1])
    assert ok is False and msg


def test_f14_bad_public_keys(tmp_path):
    p, raw, pub = log3(tmp_path)
    for bad in (b"", b"short", b"x" * 33, b"\xff" * 32):
        ok, msg = verify_log(p, pubkey_bytes=bad)
        assert ok is False and "public key" in msg
    for bad in ("nope", "%%%", b64(b"x" * 31), b64(pub)[:-1], "é"):
        r = cli("verify", p, "--pubkey", bad)
        assert r.returncode == 2 and "Traceback" not in r.stderr and "public key" in r.stderr, r.stderr


def test_weak_public_key_cannot_vouch_for_anything(tmp_path):
    """Not in the brief. With the identity point as public key, S=0 'signs' every message without any key."""
    weak = b"\x01" + b"\x00" * 31
    e = {"type": "x", "data": {"claim": "anything"}, "prev_hash": "genesis", "signed_at": "2026-01-01T00:00:00+00:00"}
    msg = json.dumps(e, sort_keys=True).encode()
    e["signature"] = b64(weak + b"\x00" * 32)
    e["entry_hash"] = hashlib.sha256(msg + e["signature"].encode()).hexdigest()
    p = tmp_path / "a.jsonl"
    p.write_text(json.dumps(e) + "\n")
    ok, msg = verify_log(p, pubkey_bytes=weak)
    assert not ok, "a forged log verified under a weak public key"


# -- 15: sign the bytes you will re-read -------------------------------------------------------------------
@pytest.mark.parametrize("data", [{2: "a", 10: "b"}, {1.5: "x"}, {True: 1, None: 2}, {"f": 3.0, "g": 1e16, "h": 0.1},
                                  {"t": (1, 2)}, {"u": "\u2028\u0085\ud800 é😀"}, {"big": 10 ** 400}])
def test_f15_an_honest_entry_always_verifies(tmp_path, data):
    raw, pub = keypair()
    p = tmp_path / "a.jsonl"
    returned = sign_event(p, "x", data, signing_key=raw)
    sign_event(p, "x", data, signing_key=raw)
    ok, msg = verify_log(p, pubkey_bytes=pub)
    assert ok, msg
    assert returned == entries_of(p)[0], "the returned entry must equal what a reader sees"


@pytest.mark.parametrize("data", [{1: "a", "1": "b"}, {"x": float("nan")}, {"x": float("inf")}, {(1, 2): 3}])
def test_f15_what_cannot_be_reread_is_refused_and_writes_nothing(tmp_path, data):
    from agentproof import ProofChainError
    raw, pub = keypair()
    p = tmp_path / "a.jsonl"
    sign_event(p, "x", {}, signing_key=raw)
    before = p.read_bytes()
    with pytest.raises(ProofChainError):
        sign_event(p, "x", data, signing_key=raw)
    assert p.read_bytes() == before


def test_version_is_inside_the_signed_bytes(tmp_path):
    p, raw, pub = log3(tmp_path, 1)
    good = p.read_bytes()
    assert b'"v": 2' in good
    for old, new in ((b', "v": 2', b""), (b'"v": 2', b'"v": 1'), (b'"v": 2', b'"v": 3'), (b'"v": 2', b'"v": 2.0')):
        p.write_bytes(good.replace(old, new))
        assert verify_log(p, pubkey_bytes=pub)[0] is False


# -- 18: anchors -------------------------------------------------------------------------------------------
@pytest.mark.parametrize("count", [0, -1, True, 1.0, "1", None])
def test_f18_nonsense_anchor_counts_do_not_hold(tmp_path, count):
    p, raw, pub = log3(tmp_path)
    a = make_anchor(p)
    a["entry_count"] = count
    ok, msg = verify_against_anchor(p, a, pubkey_bytes=pub)
    assert not ok and "malformed" in msg


def test_f18_blank_lines_do_not_break_a_valid_anchor(tmp_path):
    p, raw, pub = log3(tmp_path)
    a = make_anchor(p)
    ls = lines_of(p)
    p.write_bytes(b"\n" + ls[0] + b"\n\n" + ls[1] + b"\n" + ls[2] + b"\n\n")
    ok, msg = verify_against_anchor(p, a, pubkey_bytes=pub)
    assert ok, msg
    assert make_anchor(p)["entry_count"] == 3


def test_f18_a_broken_log_cannot_be_anchored(tmp_path):
    from agentproof import ProofChainError
    p, raw, pub = log3(tmp_path)
    p.write_bytes(p.read_bytes().replace(b'"i": 1', b'"i": 7'))
    with pytest.raises(ProofChainError):
        make_anchor(p)
