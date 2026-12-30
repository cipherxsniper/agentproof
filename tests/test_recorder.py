"""
Tests for agentproof.recorder — boundary capture: sign what the agent actually
did, and let a third party confirm artifacts against the signed hashes.
Runnable directly (python tests/test_recorder.py) and under pytest.
"""
import base64
import os
import sys
import tempfile

from agentproof import (
    Recorder,
    export_public_key,
    generate_key,
    sha256_value,
    verify_artifact,
    verify_log,
)


def _rec(d):
    raw, _ = generate_key()
    pub = base64.b64decode(export_public_key(signing_key=raw))
    log = os.path.join(d, "agent.log")
    return Recorder(log_path=log, signing_key=raw), log, pub, raw


def test_decorator_records_result_and_chain_verifies():
    d = tempfile.mkdtemp(prefix="ap_rec_")
    rec, log, pub, _ = _rec(d)

    @rec.record()
    def add(a, b):
        return a + b

    assert add(2, 3) == 5
    ok, msg = verify_log(log, pubkey_bytes=pub)
    assert ok, msg

    # the signed entry committed to the REAL return value
    import json
    entry = json.loads(open(log, encoding="utf-8").read())
    matched, _ = verify_artifact(entry, body=5, pubkey_bytes=pub, role="result", opening=rec.open_commitment(entry, "result"))
    assert matched


def test_decorator_records_exception_and_reraises():
    d = tempfile.mkdtemp(prefix="ap_rec_")
    rec, log, pub, _ = _rec(d)

    @rec.record("boom")
    def boom():
        raise ValueError("nope")

    raised = False
    try:
        boom()
    except ValueError:
        raised = True
    assert raised, "the original exception must still propagate"
    # an entry was still signed, marked not-ok, and the chain is valid
    ok, msg = verify_log(log, pubkey_bytes=pub)
    assert ok, msg
    lines = open(log, encoding="utf-8").read().strip().splitlines()
    assert len(lines) == 1


def test_file_mutation_commits_before_and_after():
    d = tempfile.mkdtemp(prefix="ap_rec_")
    rec, log, pub, _ = _rec(d)
    target = os.path.join(d, "data.txt")
    with open(target, "w") as f:
        f.write("before")

    entry = rec.record_file_mutation(target, lambda: open(target, "w").write("after"))
    art = entry["data"]["artifacts"][0]
    assert art["sha256_before"] == sha256_value("before")
    assert art["sha256_after"] == sha256_value("after")
    assert art["sha256_before"] != art["sha256_after"]

    # a third party with the current file can confirm it matches the committed "after"
    matched, actual = verify_artifact(entry, path=target, pubkey_bytes=pub)
    assert matched and actual == art["sha256_after"]

    ok, msg = verify_log(log, pubkey_bytes=pub)
    assert ok, msg


def test_command_commits_real_stdout_hash():
    d = tempfile.mkdtemp(prefix="ap_rec_")
    rec, log, pub, _ = _rec(d)
    proc = rec.record_command([sys.executable, "-c", "print('hello-boundary')"])
    assert proc.returncode == 0

    lines = open(log, encoding="utf-8").read().strip().splitlines()
    import json
    data = json.loads(lines[-1])["data"]
    stdout_art = [a for a in data["artifacts"] if a["kind"] == "stdout"][0]
    # the recorded hash is the hash of the REAL stdout bytes
    expected = sha256_value(proc.stdout)
    assert stdout_art["sha256"] == expected

    ok, _ = verify_log(log, pubkey_bytes=pub)
    assert ok


def test_verify_artifact_rejects_tampered_bytes():
    d = tempfile.mkdtemp(prefix="ap_rec_")
    rec, log, pub, _ = _rec(d)
    entry = rec.record_http("GET", "https://example.com/x", 200, body=b"real-body")
    matched_true, _ = verify_artifact(entry, body=b"real-body", pubkey_bytes=pub)
    matched_false, _ = verify_artifact(entry, body=b"TAMPERED", pubkey_bytes=pub)
    assert matched_true and not matched_false


if __name__ == "__main__":
    test_decorator_records_result_and_chain_verifies()
    print("PASS: decorator records result, chain verifies, artifact matches")
    test_decorator_records_exception_and_reraises()
    print("PASS: exception recorded and re-raised")
    test_file_mutation_commits_before_and_after()
    print("PASS: file mutation commits before+after, third party can confirm")
    test_command_commits_real_stdout_hash()
    print("PASS: command commits real stdout hash")
    test_verify_artifact_rejects_tampered_bytes()
    print("PASS: verify_artifact accepts real bytes, rejects tampered")
    print("ALL PASS")
