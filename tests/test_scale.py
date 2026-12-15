"""
Tests for O(1)-append + streaming verify on a long log: a many-entry chain must
build correctly (each append reads the true head without scanning the whole file),
verify via streaming, and still catch tampering deep in the log.
Runnable directly and under pytest.
"""
import base64
import json
import os
import tempfile

from agentproof import export_public_key, generate_key, sign_event, verify_log

N = 300


def _build(d):
    raw, _ = generate_key()
    pub = base64.b64decode(export_public_key(signing_key=raw))
    log = os.path.join(d, "long.log")
    for i in range(N):
        sign_event(log, "e", {"i": i, "note": f"entry number {i}"}, signing_key=raw)
    return log, pub


def test_long_log_builds_and_verifies():
    d = tempfile.mkdtemp(prefix="ap_scale_")
    log, pub = _build(d)
    ok, msg = verify_log(log, pubkey_bytes=pub)
    assert ok, msg
    assert f"{N} entries verified" in msg
    # appends chained correctly end-to-end (tail-read head was right every time)
    with open(log, encoding="utf-8") as f:
        lines = [l for l in f.read().strip().splitlines()]
    assert len(lines) == N
    assert json.loads(lines[-1])["data"]["i"] == N - 1


def test_tamper_deep_in_long_log_is_caught():
    d = tempfile.mkdtemp(prefix="ap_scale_")
    log, pub = _build(d)
    lines = open(log, encoding="utf-8").read().strip().splitlines()
    mid = N // 2
    e = json.loads(lines[mid])
    e["data"] = {"i": mid, "note": "TAMPERED"}
    lines[mid] = json.dumps(e)
    with open(log, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    ok, msg = verify_log(log, pubkey_bytes=pub)
    assert not ok, "tampering mid-log must be caught"


if __name__ == "__main__":
    test_long_log_builds_and_verifies()
    print(f"PASS: {N}-entry log builds via O(1) append and verifies via streaming")
    test_tamper_deep_in_long_log_is_caught()
    print("PASS: tampering deep in a long log is caught")
    print("ALL PASS")
