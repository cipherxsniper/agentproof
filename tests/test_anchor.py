"""
Tests for agentproof.anchor — external checkpoints that make history immutable
even to the key holder. Runnable directly (python tests/test_anchor.py) and
under pytest.
"""
import base64
import os
import tempfile

from agentproof import (
    export_public_key,
    generate_key,
    make_anchor,
    sign_event,
    verify_against_anchor,
    verify_log,
)


def _fresh_log(d, name):
    return os.path.join(d, name)


def test_anchor_holds_and_catches_holder_rewrite():
    raw, _ = generate_key()
    pub = base64.b64decode(export_public_key(signing_key=raw))
    d = tempfile.mkdtemp(prefix="ap_anchor_")

    log = _fresh_log(d, "a.log")
    sign_event(log, "e", {"i": 1}, signing_key=raw)
    sign_event(log, "e", {"i": 2}, signing_key=raw)
    sign_event(log, "e", {"i": 3}, signing_key=raw)

    anchor = make_anchor(log, label="checkpoint-1")
    assert anchor["entry_count"] == 3
    assert anchor["log_head_hash"]

    # happy path: anchor holds (third-party verify with the public key only)
    ok, msg = verify_against_anchor(log, anchor, pubkey_bytes=pub)
    assert ok, msg

    # appending more entries does not break an earlier anchor
    sign_event(log, "e", {"i": 4}, signing_key=raw)
    ok, msg = verify_against_anchor(log, anchor, pubkey_bytes=pub)
    assert ok, f"anchor should still hold after appends: {msg}"

    # HOLDER REWRITE: same key, a fresh chain with tampered content.
    # verify_log passes (it is a valid re-signed chain) ...
    rewritten = _fresh_log(d, "rewritten.log")
    sign_event(rewritten, "e", {"i": 1}, signing_key=raw)
    sign_event(rewritten, "e", {"i": 2}, signing_key=raw)
    sign_event(rewritten, "e", {"i": "TAMPERED"}, signing_key=raw)
    ok_plain, _ = verify_log(rewritten, pubkey_bytes=pub)
    assert ok_plain, "a re-signed chain is internally valid — that is the whole problem"

    # ... but the published anchor catches the rewrite.
    ok_anchor, msg_anchor = verify_against_anchor(rewritten, anchor, pubkey_bytes=pub)
    assert not ok_anchor, "anchor must reject a rewritten history"
    assert "rewritten" in msg_anchor or "mismatch" in msg_anchor, msg_anchor


def test_anchor_catches_truncation():
    raw, _ = generate_key()
    pub = base64.b64decode(export_public_key(signing_key=raw))
    d = tempfile.mkdtemp(prefix="ap_anchor_")

    log = _fresh_log(d, "a.log")
    for i in range(3):
        sign_event(log, "e", {"i": i}, signing_key=raw)
    anchor = make_anchor(log)

    short = _fresh_log(d, "short.log")
    sign_event(short, "e", {"i": 0}, signing_key=raw)
    ok, msg = verify_against_anchor(short, anchor, pubkey_bytes=pub)
    assert not ok and "removed" in msg, msg


def test_malformed_anchor_rejected():
    raw, _ = generate_key()
    pub = base64.b64decode(export_public_key(signing_key=raw))
    d = tempfile.mkdtemp(prefix="ap_anchor_")
    log = _fresh_log(d, "a.log")
    sign_event(log, "e", {"i": 1}, signing_key=raw)
    ok, msg = verify_against_anchor(log, {"nope": True}, pubkey_bytes=pub)
    assert not ok and "malformed" in msg, msg


if __name__ == "__main__":
    test_anchor_holds_and_catches_holder_rewrite()
    print("PASS: anchor holds, appends OK, holder-rewrite caught")
    test_anchor_catches_truncation()
    print("PASS: truncation caught")
    test_malformed_anchor_rejected()
    print("PASS: malformed anchor rejected")
    print("ALL PASS")
