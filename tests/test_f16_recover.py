"""Finding 16: a crash mid-write must be repairable without losing evidence."""
import json
import subprocess
import sys

import pytest

from agentproof import ProofChainError, recover_log, sign_event, verify_log
from agentproof import _format as F
from helpers import FIXTURES, entries_of, keypair, lines_of, v1_line


def log(tmp_path, n=3):
    raw, pub = keypair()
    p = tmp_path / "a.jsonl"
    for i in range(n):
        sign_event(p, "step", {"i": i}, signing_key=raw)
    return p, raw, pub


def test_missing_final_newline_is_repaired_on_append(tmp_path):
    p, raw, pub = log(tmp_path)
    p.write_bytes(p.read_bytes().rstrip(b"\r\n"))
    assert verify_log(p, pubkey_bytes=pub)[0]
    sign_event(p, "step", {"i": 3}, signing_key=raw)
    ok, msg = verify_log(p, pubkey_bytes=pub)
    assert ok and "4 entries" in msg, msg


def test_v1_log_without_final_newline_can_be_extended(tmp_path):
    raw, pub = keypair()
    p = tmp_path / "a.jsonl"
    p.write_text(v1_line(raw, "step", {"x": 1.5})[0])
    sign_event(p, "step", {}, signing_key=raw)
    ok, msg = verify_log(p, pubkey_bytes=pub)
    assert ok and "2 entries" in msg, msg


@pytest.mark.parametrize("cut", [1, 40, 200])
def test_recover_preserves_the_damaged_tail_and_signs_what_happened(tmp_path, cut):
    p, raw, pub = log(tmp_path)
    whole = p.read_bytes()
    p.write_bytes(whole[:-cut - 1])
    tail = whole[:-cut - 1].split(b"\n")[-1]
    with pytest.raises(ProofChainError, match="recover"):
        sign_event(p, "step", {}, signing_key=raw)
    info = recover_log(p, signing_key=raw)
    assert (tmp_path / info["preserved_as"]).read_bytes() == tail
    e = entries_of(p)[-1]
    assert e["type"] == "log_recovered" and e["data"]["damaged_sha256"] == F.hashlib.sha256(tail).hexdigest()
    ok, msg = verify_log(p, pubkey_bytes=pub)
    assert ok and "3 entries" in msg, msg          # two good ones and the recovery record


def test_recover_refuses_damage_that_is_not_a_torn_tail(tmp_path):
    p, raw, _ = log(tmp_path)
    ls = lines_of(p)
    for bad in (ls[0] + b"\n" + ls[1][:50] + b"\n" + ls[2] + b"\n",          # damage in the middle
                ls[0] + b"\n" + ls[2] + b"\n"):                              # a complete entry in the wrong place
        p.write_bytes(bad)
        with pytest.raises(ProofChainError, match="not a torn"):
            recover_log(p, signing_key=raw)
        assert p.read_bytes() == bad and not list(tmp_path.glob("*.damaged-*"))


def test_recover_on_a_healthy_log_changes_nothing(tmp_path):
    p, raw, _ = log(tmp_path)
    before = p.read_bytes()
    assert recover_log(p, signing_key=raw) is None
    assert p.read_bytes() == before


def test_cli_recover(tmp_path):
    import base64, os
    p, raw, pub = log(tmp_path)
    p.write_bytes(p.read_bytes()[:-30])
    env = dict(os.environ, AGENTPROOF_SIGNING_KEY=base64.b64encode(raw).decode())
    r = subprocess.run([sys.executable, "-m", "agentproof.cli", "recover", str(p)], capture_output=True, text=True, env=env)
    assert r.returncode == 0 and ".damaged-" in r.stdout, r.stderr
    assert verify_log(p, pubkey_bytes=pub)[0]


def test_a_failed_write_leaves_the_log_as_it_was(tmp_path, monkeypatch):
    p, raw, pub = log(tmp_path)
    before = p.read_bytes()

    def half(fd, data):
        F.os.write(fd, bytes(data)[: len(data) // 2])
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(F, "_write_all", half)
    with pytest.raises(OSError):
        sign_event(p, "step", {}, signing_key=raw)
    assert p.read_bytes() == before


def test_appending_with_another_key_is_refused(tmp_path):
    p, raw, pub = log(tmp_path)
    before = p.read_bytes()
    with pytest.raises(ProofChainError, match="different key"):
        sign_event(p, "step", {}, signing_key=keypair()[0])
    assert p.read_bytes() == before


def test_keyfile_with_a_number_is_not_a_zero_key(tmp_path):
    """Not in the brief. bytes(32) is 32 zero bytes, so {"secret": 32} used to sign with an all-zero key."""
    k = tmp_path / "k.json"
    for bad in ({"secret": 32}, 32, {"secret": "x"}, {"nope": 1}, [1, 2], [300] * 32):
        k.write_text(json.dumps(bad))
        with pytest.raises(ProofChainError):
            sign_event(tmp_path / "a.jsonl", "x", {}, keyfile=k)
