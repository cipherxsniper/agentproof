"""Attacks beyond the findings: mutated logs, odd Unicode, huge entries, contention. Seeds are fixed, so a failure repeats."""
import json
import os
import random
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from agentproof import _format as F
from agentproof import ProofChainError, sign_event, verify_log
from helpers import FIXTURES, entries_of, keypair, lines_of, v1_line

ROOT = Path(__file__).resolve().parent.parent
RICH = [{"i": 0, "f": 3.0}, {"t": "café 😀 \u2028 \" \\ \u0000", "n": {"b": [1, None, True, -0.0, 1e300], "a": ""}}, {}, {"k" * 60: "v" * 400}]


def make(version, raw):
    out, prev = [], "genesis"
    for d in RICH:
        if version == 1:
            line, prev = v1_line(raw, "step", d, prev)
            out.append(line.encode())
        else:
            line, e = F.seal(raw, "step", d, prev)
            prev = e["entry_hash"]
            out.append(line)
    return out


def see(data, pub):
    got = []
    rep = F.scan_lines(F.iter_lines(__import__("io").BytesIO(data)), pub, lambda i, x: got.append(x.entry))
    return rep, got


SPLICES = [b'"', b"\\", b"{", b"}", b"[", b",", b":", b" ", b"\n", b"\r", b"\t", b"\x00", b"\xff", b"0", b"-", b"e5", b".0", b"null", b"\\u0000", b'"data": {}, ', b'"v": 2, ',
           "\u2028".encode(), b"\xef\xbb\xbf", b"=", b"\x0b", b"\x85", b"\xc2\x85", b"/**/", b'"a":1,"a":2,']


@pytest.mark.parametrize("version", [1, 2])
def test_no_mutation_changes_what_a_verified_log_says(version):
    """If a mutated log still verifies, it must say exactly what the original said, or be a shorter prefix of it."""
    rng = random.Random(20261230 + version)
    raw, pub = keypair()
    lines = make(version, raw)
    data = b"\n".join(lines) + b"\n"
    original = [json.loads(x) for x in lines]
    survived = 0
    edges = [i for i, c in enumerate(data) if c == 10]
    for _ in range(5000):
        b = bytearray(data)
        for _ in range(rng.choice((1, 1, 1, 2, 4))):
            if not b:
                break
            i, j = rng.randrange(len(b)), rng.randrange(len(b))
            if rng.random() < 0.15:                   # line ends are where harmless and harmful edits look alike
                i = min(len(b) - 1, max(0, rng.choice(edges) + rng.randrange(-1, 2)))
            kind = rng.randrange(6)
            if kind == 0:
                b[i] ^= 1 << rng.randrange(8)
            elif kind == 1:
                b[i:i] = rng.choice(SPLICES)
            elif kind == 2:
                del b[i:i + rng.choice((1, 2, 50))]
            elif kind == 3:
                i, j = min(i, j), max(i, j)
                b[i:i] = b[i:j][:400]
            elif kind == 4:
                b[i:i + 1] = rng.choice(SPLICES)
            else:
                b = b[: max(1, i)]
        rep, got = see(bytes(b), pub)                 # must not raise
        if rep.ok:
            survived += 1
            assert got == original[:len(got)], bytes(b)
            assert rep.head == original[len(got) - 1]["entry_hash"]
    assert survived > 50, "the harness should let harmless changes (blank lines, lost newline, clean cuts) through"


@pytest.mark.parametrize("version", [1, 2])
def test_every_single_byte_flip_in_an_entry_is_caught(version):
    raw, pub = keypair()
    line = make(version, raw)[1]
    first = make(version, raw)[0]
    good = F.parse_entry(line)
    for i in range(len(line)):
        for bit in (0, 5):
            b = bytearray(line)
            b[i] ^= 1 << bit
            try:
                x = F.parse_entry(bytes(b))
            except F.FormatError:
                continue
            assert not F.ed_verify(pub, x.body, x.signature) or x.entry == good.entry, (i, bytes(b))
    assert first != line


def random_value(rng, depth=0):
    k = rng.randrange(9 if depth < 4 else 6)
    if k == 0:
        return rng.choice([None, True, False])
    if k == 1:
        return rng.choice([0, -1, 2 ** 53, 2 ** 64, -10 ** 40, rng.randrange(10 ** 9)])
    if k == 2:
        return rng.choice([0.0, -0.0, 3.0, 1e16, 1e-7, 5e-324, 1.7976931348623157e308, rng.random(), rng.uniform(-1e20, 1e20)])
    if k in (3, 4, 5):
        return "".join(chr(rng.choice([rng.randrange(0x20), rng.randrange(0x7f), rng.randrange(0x3000), rng.randrange(0xD800, 0xE000),
                                       rng.randrange(0x10000, 0x110000)])) for _ in range(rng.randrange(8)))
    if k == 6:
        return [random_value(rng, depth + 1) for _ in range(rng.randrange(5))]
    return {rng.choice([str, int, float])(rng.randrange(50)): random_value(rng, depth + 1) for _ in range(rng.randrange(5))}


def test_whatever_can_be_signed_verifies_and_reads_back_the_same():
    rng = random.Random(7)
    raw, pub = keypair()
    chain, signed, refused = F.Chain(pub), 0, 0
    for _ in range(4000):
        data = random_value(rng)
        try:
            line, e = F.seal(raw, "x", data, chain.head)
        except F.FormatError as err:
            assert "duplicate" in str(err)            # {1: .., "1": ..} is the only thing refused here
            refused += 1
            continue
        assert chain.feed(line).entry == e
        assert json.dumps(json.loads(line), sort_keys=False)      # an ordinary parser reads it too
        signed += 1
    assert signed > 3500 and refused > 0


def test_pure_python_and_cryptography_agree_on_random_and_damaged_signatures():
    if F.BACKEND != "cryptography":
        pytest.skip("needs both backends")
    rng = random.Random(3)
    for i in range(150):
        sk, m = bytes(rng.randrange(256) for _ in range(32)), bytes(rng.randrange(256) for _ in range(i))
        pk, sig = F.pure_pub(sk), bytearray(F.pure_sign(sk, m))
        assert pk == F.ed_pub(sk) and bytes(sig) == F.ed_sign(sk, m)
        assert F.pure_verify(pk, m, bytes(sig)) and F.ed_verify(pk, m, bytes(sig))
        sig[rng.randrange(64)] ^= 1 << rng.randrange(8)
        assert F.pure_verify(pk, m, bytes(sig)) is F.ed_verify(pk, m, bytes(sig)) is False


def test_huge_and_deep_entries(tmp_path):
    raw, pub = keypair()
    p = tmp_path / "a.jsonl"
    t = time.monotonic()
    sign_event(p, "big", {"x": "y" * 20_000_000}, signing_key=raw)
    sign_event(p, "after", {}, signing_key=raw)
    sign_event(p, "brackets", {"x": "[{" * 100_000}, signing_key=raw)       # brackets in text are not nesting
    deep = cur = {}
    for _ in range(450):
        cur["a"] = cur = {}
    sign_event(p, "deep", deep, signing_key=raw)
    for _ in range(3000):
        cur["a"] = cur = {}
    before = p.stat().st_size
    with pytest.raises(ProofChainError):
        sign_event(p, "too deep", deep, signing_key=raw)
    assert p.stat().st_size == before
    ok, msg = verify_log(p, pubkey_bytes=pub)
    assert ok and "4 entries" in msg, msg
    assert time.monotonic() - t < 30


def test_unterminated_strings_do_not_make_the_parser_crawl():
    t = time.monotonic()
    for junk in (b'{"a": "' + b'\\"' * 200_000, b'["' * 100_000, b'{"' + b"\\" * 300_001, b"[" * 1000 + b'"' * 200_001):
        with pytest.raises(F.FormatError):
            F.parse_entry(junk)
    assert time.monotonic() - t < 10


WRITER = """
import sys, base64; sys.path.insert(0, sys.argv[1])
from agentproof import sign_event
key = base64.b64decode(sys.stdin.readline())
for i in range(int(sys.argv[4])): sign_event(sys.argv[2], "w", {"who": sys.argv[3], "i": i}, signing_key=key)
"""


def test_many_processes_never_fork_or_drop(tmp_path):
    """The old Windows lock gave up after 10 tries; this keeps 16 writers on one file."""
    import base64
    raw, pub = keypair()
    p, n, each = tmp_path / "a.jsonl", 16, 12
    ps = [subprocess.Popen([sys.executable, "-c", WRITER, str(ROOT), str(p), str(w), str(each)], stdin=subprocess.PIPE,
                           stderr=subprocess.PIPE, text=True) for w in range(n)]
    for q in ps:
        q.stdin.write(base64.b64encode(raw).decode() + "\n")
        q.stdin.close()
    errs = [(q.wait(), q.stderr.read()) for q in ps]
    assert all(rc == 0 for rc, _ in errs), errs
    ok, msg = verify_log(p, pubkey_bytes=pub, expected_count=n * each)
    assert ok, msg
    seen = {(e["data"]["who"], e["data"]["i"]) for e in entries_of(p)}
    assert len(seen) == n * each


def test_a_lock_held_longer_than_ten_seconds_is_waited_for(tmp_path):
    raw, pub = keypair()
    p = tmp_path / "a.jsonl"
    done = []
    with F.lock_for(p):
        t = threading.Thread(target=lambda: done.append(sign_event(p, "x", {}, signing_key=raw)))
        t.start()
        time.sleep(11)                               # msvcrt's own blocking lock raises after about 10 s
        assert not done and not p.exists()
    t.join(10)
    assert done and verify_log(p, pubkey_bytes=pub)[0]


def test_lock_timeout_is_an_error_not_a_hang_or_an_unlocked_write(tmp_path):
    raw, _ = keypair()
    p = tmp_path / "a.jsonl"
    with F.lock_for(p):
        with pytest.raises(F.LockTimeout):
            F.append(p, raw, "x", {}, timeout=0.2)
    assert not p.exists()


@pytest.mark.skipif(os.name == "nt", reason="needs symlink rights on Windows")
def test_two_names_for_one_log_share_one_lock(tmp_path):
    raw, _ = keypair()
    (tmp_path / "d").mkdir()
    p, link = tmp_path / "a.jsonl", tmp_path / "d" / "b.jsonl"
    sign_event(p, "x", {}, signing_key=raw)
    link.symlink_to(p)
    with F.lock_for(p):
        with pytest.raises(F.LockTimeout):
            F.append(link, raw, "x", {}, timeout=0.2)


def test_reading_while_writing_never_sees_a_false_alarm(tmp_path):
    raw, pub = keypair()
    p = tmp_path / "a.jsonl"
    sign_event(p, "x", {}, signing_key=raw)
    stop, bad = threading.Event(), []

    def read():
        while not stop.is_set():
            ok, msg = verify_log(p, pubkey_bytes=pub)
            if not ok:
                bad.append(msg)
    t = threading.Thread(target=read)
    t.start()
    for i in range(150):
        sign_event(p, "x", {"pad": "z" * 9000}, signing_key=raw)
    stop.set()
    t.join()
    assert not bad, bad[:2]


def test_v1_fixtures_survive_the_same_mutations():
    rng = random.Random(99)
    pubs = json.loads((FIXTURES / "v1" / "pubkeys.json").read_text())
    import base64
    for name in ("recorder.jsonl", "nan.jsonl", "floats.jsonl"):
        data = (FIXTURES / "v1" / name).read_bytes()
        pub = base64.b64decode(pubs[name])
        rep0, original = see(data, pub)
        assert rep0.ok
        for _ in range(800):
            b = bytearray(data)
            i = rng.randrange(len(b))
            b[i:i + rng.randrange(3)] = rng.choice(SPLICES)
            rep, got = see(bytes(b), pub)
            if rep.ok:
                assert json.dumps(got) == json.dumps(original[:len(got)])
