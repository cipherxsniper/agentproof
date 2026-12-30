"""Finding 1: no log may contain, or let anyone guess, what passed through a tool."""
import hashlib
import json
import sys

import pytest

from agentproof import (Recorder, instrument, record_tool_calls, replay_log, verify_artifact, verify_log, wrap_tool_call,
                        record_http_call, record_openai_tool_call)
from helpers import entries_of, keypair

SECRET = "hunter2"


def rec(tmp_path, **k):
    raw, pub = keypair()
    p = tmp_path / "a.jsonl"
    return Recorder(log_path=p, signing_key=raw, **k), p, raw, pub


def hashes_of_guesses(v):
    """What an attacker with a dictionary would search a log for."""
    forms = [v, json.dumps(v), json.dumps({"args": [v], "kwargs": {}}), json.dumps({"args": [], "kwargs": {"password": v}}),
             json.dumps({"args": ["a"], "kwargs": {"password": v}}, sort_keys=True), json.dumps({"password": v})]
    return [hashlib.sha256(f.encode()).hexdigest() for f in forms]


def assert_clean(p, *secrets):
    text = p.read_text(encoding="utf-8")
    for s in secrets:
        assert s not in text
        for h in hashes_of_guesses(s):
            assert h not in text, f"an unsalted hash of {s!r} is in the log and can be guessed"


def test_arguments_results_and_errors_never_reach_the_log(tmp_path):
    r, p, raw, pub = rec(tmp_path)

    @r.record()
    def login(user, password):
        return "tok_" + password

    @r.record()
    def fail(password):
        raise ValueError(f"bad password {password}")

    login("a", password=SECRET)
    login("a", SECRET)
    with pytest.raises(ValueError):
        fail(SECRET)
    instrument(r, {"t": lambda password: password})["t"](SECRET)
    record_tool_calls(r, [{"id": "c", "name": "x", "input": {"password": SECRET}}], lambda n, a: a["password"])
    assert verify_log(p, pubkey_bytes=pub)[0]
    assert_clean(p, SECRET, "tok_" + SECRET)
    assert "ValueError" in p.read_text()                    # the kind of failure is still visible


def test_command_argv_never_reaches_the_log(tmp_path):
    r, p, _, pub = rec(tmp_path)
    r.record_command([sys.executable, "-c", "pass", "--password", SECRET])
    assert_clean(p, SECRET, "--password")
    assert verify_log(p, pubkey_bytes=pub)[0]


URL = "https://user:pw123@api.example.com/v1/bot123456:AAEhBOweik6ad9r_QXMENQjcrGbqCr4K-bc/send?key=sekrit#frag9"


def test_urls_lose_userinfo_query_fragment_and_token_like_path_parts(tmp_path):
    r, p, raw, _ = rec(tmp_path)
    r.record_http("GET", URL, 200, body=b"x")
    record_http_call(p, "GET", URL, 200, signing_key=raw)
    text = p.read_text()
    for bad in ("pw123", "sekrit", "frag9", "AAEhBOweik6ad9r", "user:"):
        assert bad not in text
    assert text.count("https://api.example.com/v1/") >= 2


def test_adapters_do_not_leak_messages_or_guessable_hashes(tmp_path):
    _, p, raw, pub = rec(tmp_path)

    @wrap_tool_call(p, signing_key=raw)
    def f(password):
        raise RuntimeError(f"rejected {password}")
    with pytest.raises(RuntimeError):
        f(SECRET)
    record_openai_tool_call(p, {"id": "c", "function": {"name": "g", "arguments": json.dumps({"password": SECRET})}}, SECRET,
                            signing_key=raw)
    record_http_call(p, "POST", "https://example.com/", 200, SECRET, SECRET, signing_key=raw)
    assert_clean(p, SECRET)
    assert verify_log(p, pubkey_bytes=pub)[0]


def test_equal_values_do_not_look_equal(tmp_path):
    r, p, _, _ = rec(tmp_path)
    f = r.record("f")(lambda x: x)
    f("yes"), f("yes")
    a, b = (e["data"] for e in entries_of(p))
    assert a["args_commit"] != b["args_commit"] and a["result_commit"] != b["result_commit"]


def test_a_commitment_can_be_opened_later_and_only_for_the_true_value(tmp_path):
    r, p, raw, pub = rec(tmp_path)
    r.record("f")(lambda x: {"paid": x})(5)
    e = entries_of(p)[0]
    key = r.open_commitment(e, "result")
    ok = verify_artifact(e, body={"paid": 5}, pubkey_bytes=pub, role="result", opening=key)
    assert ok.matched and ok.roles == ["result"]
    assert not verify_artifact(e, body={"paid": 6}, pubkey_bytes=pub, role="result", opening=key).matched
    assert not verify_artifact(e, body="{\"paid\": 5}", pubkey_bytes=pub, role="result", opening=key).matched
    # the key for one field opens nothing else
    assert not verify_artifact(e, body={"args": [5], "kwargs": {}}, pubkey_bytes=pub, role="args", opening=key).matched
    # a fresh Recorder with the same signing key can still open it; the key itself is not the signing key
    assert Recorder(log_path=p, signing_key=raw).open_commitment(e, "result") == key and raw.hex() not in key


def test_previews_are_opt_in_and_redacted(tmp_path):
    r, p, _, _ = rec(tmp_path, previews=True)

    @r.record()
    def login(user, password, headers=None):
        return {"access_token": "abc", "name": "bob", "note": "ghp_" + "a1B2" * 9}
    login("alice", SECRET, headers={"Authorization": "Bearer zzz999"})
    r.record_command([sys.executable, "-c", "pass", "--token", SECRET, f"--password={SECRET}", f"API_KEY={SECRET}"])
    with pytest.raises(ValueError):
        r.record("g")(lambda: (_ for _ in ()).throw(ValueError("password=" + SECRET)))()
    text = p.read_text()
    for bad in (SECRET, "zzz999", '\\"abc\\"', "a1B2a1B2"):
        assert bad not in text, bad
    assert "alice" in text and "bob" in text and "[redacted]" in text


def test_custom_redactor_and_redactor_failure(tmp_path):
    r, p, _, _ = rec(tmp_path, previews=True, redact=lambda v: 1 / 0)
    r.record("f")(lambda x: x)(SECRET)
    assert SECRET not in p.read_text() and "redactor failed" in p.read_text()


def test_plain_hashes_are_an_explicit_choice(tmp_path):
    from agentproof import sha256_value
    r, p, _, pub = rec(tmp_path, plain_hashes=True)
    r.record("f")(lambda x: x)("report")
    d = entries_of(p)[0]["data"]
    assert d["result_sha256"] == sha256_value("report") and "result_commit" not in d
    assert verify_artifact(entries_of(p)[0], body="report", pubkey_bytes=pub).roles == ["result"]
