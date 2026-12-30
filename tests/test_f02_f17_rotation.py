"""Findings 2 and 17: a rotation link must be approved by the OLD key, and walking it must be safe."""
import json
import os

import pytest

from agentproof import ProofChainError, rotate_key, sign_event, verify_chain_history, verify_log
from helpers import FIXTURES, b64, entries_of, keypair, lines_of, raw_v2_line, v1_line, v2_body


def victim(tmp_path):
    raw, pub = keypair()
    p = tmp_path / "victim.jsonl"
    for i in range(3):
        sign_event(p, "step", {"i": i}, signing_key=raw)
    return p, raw, pub


def link(p, pub):
    return {"prev_chain_log": str(p), "prev_chain_final_hash": entries_of(p)[-1]["entry_hash"], "prev_chain_pubkey": b64(pub)}


def test_f02_v1_hijack_is_never_reported_as_verified(tmp_path):
    p, _, vpub = victim(tmp_path)
    evil, epub = keypair()
    q = tmp_path / "evil.jsonl"
    q.write_text(v1_line(evil, "key_rotation", link(p, vpub))[0] + "\n")
    ok, msg = verify_chain_history(q, pubkey_bytes=epub)
    assert not ok and "unauthenticated legacy link" in msg
    ok, msg = verify_chain_history(q, pubkey_bytes=epub, allow_legacy_links=True)
    assert ok and "unauthenticated legacy link" in msg


def test_f02_v2_hijack_without_the_old_keys_handover_fails(tmp_path):
    p, _, vpub = victim(tmp_path)
    evil, epub = keypair()
    q = tmp_path / "evil.jsonl"
    q.write_bytes(raw_v2_line(evil, v2_body("key_rotation", {**link(p, vpub), "prev_chain_log": p.name, "prev_chain_entries": 3}))[0] + b"\n")
    for allow in (False, True):
        ok, msg = verify_chain_history(q, pubkey_bytes=epub, allow_legacy_links=allow)
        assert not ok and "did not approve" in msg


def test_f02_handover_to_one_key_cannot_be_claimed_by_another(tmp_path):
    p, old, vpub = victim(tmp_path)
    new, npub = keypair()
    rotate_key(p, tmp_path / "real.jsonl", new_signing_key=new, old_signing_key=old)
    evil, epub = keypair()
    q = tmp_path / "evil.jsonl"
    q.write_bytes(raw_v2_line(evil, v2_body("key_rotation", {**link(p, vpub), "prev_chain_log": p.name, "prev_chain_entries": 4}))[0] + b"\n")
    assert verify_chain_history(tmp_path / "real.jsonl", pubkey_bytes=npub)[0]
    ok, msg = verify_chain_history(q, pubkey_bytes=epub)
    assert not ok and "did not approve" in msg


def test_f02_rotate_refuses_a_key_that_never_signed_the_old_log(tmp_path):
    p, _, _ = victim(tmp_path)
    before = p.read_bytes()
    with pytest.raises(ProofChainError):
        rotate_key(p, tmp_path / "new.jsonl", new_signing_key=keypair()[0], old_signing_key=keypair()[0])
    assert p.read_bytes() == before and not (tmp_path / "new.jsonl").exists()


def test_f02_old_segment_is_closed(tmp_path):
    p, old, pub = victim(tmp_path)
    new, npub = keypair()
    rotate_key(p, tmp_path / "new.jsonl", new_signing_key=new, old_signing_key=old)
    last = entries_of(p)[-1]
    assert last["type"] == "key_handover" and last["data"]["new_pubkey"] == b64(npub)
    ok, msg = verify_log(p, pubkey_bytes=pub)
    assert ok and b64(npub) in msg
    with pytest.raises(ProofChainError, match="closed"):
        sign_event(p, "late", {}, signing_key=old)
    # even the old key's holder cannot add an entry behind the handover
    p.write_bytes(p.read_bytes() + raw_v2_line(old, v2_body(prev=last["entry_hash"]))[0] + b"\n")
    ok, msg = verify_log(p, pubkey_bytes=pub)
    assert not ok and "closed" in msg


def test_f02_interrupted_rotation_can_be_finished_with_the_same_new_key_only(tmp_path):
    p, old, _ = victim(tmp_path)
    new, npub = keypair()
    q = tmp_path / "new.jsonl"
    rotate_key(p, q, new_signing_key=new, old_signing_key=old)
    q.unlink()                                       # as if the machine died between the two writes
    with pytest.raises(ProofChainError, match="closed"):
        rotate_key(p, q, new_signing_key=keypair()[0], old_signing_key=old)
    rotate_key(p, q, new_signing_key=new, old_signing_key=old)
    ok, msg = verify_chain_history(q, pubkey_bytes=npub)
    assert ok and "5 entries verified" in msg and "2 segments" in msg, msg


def test_reserved_types_cannot_be_signed_by_accident(tmp_path):
    raw, _ = keypair()
    for t in ("key_handover", "key_rotation", "log_recovered"):
        with pytest.raises(ProofChainError, match="reserved"):
            sign_event(tmp_path / "a.jsonl", t, {}, signing_key=raw)


def test_f02_honest_v1_rotation_fixture_is_labelled_legacy():
    import base64
    d = FIXTURES / "v1"
    pub = base64.b64decode(json.loads((d / "pubkeys.json").read_text())["rotated_b.jsonl"])
    ok, msg = verify_chain_history(d / "rotated_b.jsonl", pubkey_bytes=pub)
    assert not ok and "unauthenticated legacy link" in msg
    ok, msg = verify_chain_history(d / "rotated_b.jsonl", pubkey_bytes=pub, allow_legacy_links=True)
    assert ok and "5 entries verified" in msg and "unauthenticated legacy link" in msg


def test_f17_self_reference_is_reported_not_recursed(tmp_path):
    raw, pub = keypair()
    p = tmp_path / "loop.jsonl"
    p.write_text(v1_line(raw, "key_rotation", {"prev_chain_log": str(p), "prev_chain_final_hash": "0" * 64,
                                               "prev_chain_pubkey": b64(pub)})[0] + "\n")
    ok, msg = verify_chain_history(p, pubkey_bytes=pub, allow_legacy_links=True)
    assert not ok and "cycle" in msg


def test_f17_untrusted_log_cannot_make_us_open_other_paths(tmp_path, monkeypatch):
    (tmp_path / "in").mkdir()
    secret, _, vpub = victim(tmp_path)               # lives outside the log's own folder
    evil, epub = keypair()
    q = tmp_path / "in" / "evil.jsonl"
    opened = []
    import builtins
    real_open = builtins.open
    monkeypatch.setattr(builtins, "open", lambda f, *a, **k: (opened.append(os.path.realpath(str(f))), real_open(f, *a, **k))[1])
    for name in (str(secret), "../victim.jsonl", "..\\victim.jsonl", "..", "", "C:victim.jsonl", "\\\\host\\share\\x", 7, None):
        q.write_text(v1_line(evil, "key_rotation", {**link(secret, vpub), "prev_chain_log": name})[0] + "\n")
        opened.clear()
        ok, msg = verify_chain_history(q, pubkey_bytes=epub, allow_legacy_links=True)
        assert not ok, name
        assert os.path.realpath(secret) not in opened, name
    q.write_text(v1_line(evil, "key_rotation", link(secret, vpub))[0] + "\n")
    ok, msg = verify_chain_history(q, pubkey_bytes=epub, allow_legacy_links=True, segment_dirs=[tmp_path])
    assert ok, msg                                   # the CALLER may name a folder


def test_long_rotation_history_does_not_recurse(tmp_path):
    raw, pub = keypair()
    p = tmp_path / "0.jsonl"
    sign_event(p, "step", {}, signing_key=raw)
    for i in range(1, 40):
        new, npub = keypair()
        q = tmp_path / f"{i}.jsonl"
        rotate_key(p, q, new_signing_key=new, old_signing_key=raw)
        p, raw, pub = q, new, npub
    ok, msg = verify_chain_history(p, pubkey_bytes=pub)
    assert ok and "40 segments" in msg, msg
