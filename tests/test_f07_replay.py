"""Finding 7: a fixture that is wrong, unused or uncheckable must fail the replay."""
import pytest

from agentproof import Recorder, record_http_call, replay_log
from helpers import keypair


def setup(tmp_path, **k):
    raw, pub = keypair()
    p = tmp_path / "a.jsonl"
    r = Recorder(log_path=p, signing_key=raw, **k)
    r.record("pay")(lambda amount: {"id": amount})(5)
    return p, raw, pub, r


GOOD = {"args": {"args": [5], "kwargs": {}}, "result": {"id": 5}}


@pytest.mark.parametrize("plain", [True, False])
def test_recorder_entries_are_replayed(tmp_path, plain):
    p, raw, pub, r = setup(tmp_path, plain_hashes=plain)
    ok, msg = replay_log(p, fixtures={0: GOOD}, pubkey_bytes=pub, signing_key=raw)
    assert ok and "2 claim" in msg, msg
    ok, msg = replay_log(p, fixtures={0: {"request": GOOD["args"], "response": GOOD["result"]}}, pubkey_bytes=pub, signing_key=raw)
    assert ok and "2 claim" in msg, msg
    for bad in ({**GOOD, "result": {"id": 6}}, {**GOOD, "args": {"args": [6], "kwargs": {}}}, {"result": "COMPLETELY WRONG"}):
        ok, msg = replay_log(p, fixtures={0: bad}, pubkey_bytes=pub, signing_key=raw)
        assert not ok, bad


def test_third_party_can_replay_with_opening_keys(tmp_path):
    from helpers import entries_of
    p, raw, pub, r = setup(tmp_path)
    ok, msg = replay_log(p, fixtures={0: GOOD}, pubkey_bytes=pub)
    assert not ok and "opening" in msg
    e = entries_of(p)[0]
    keys = {k: r.open_commitment(e, k) for k in ("args", "result")}
    ok, msg = replay_log(p, fixtures={0: {**GOOD, "openings": keys}}, pubkey_bytes=pub)
    assert ok and "2 claim" in msg, msg


@pytest.mark.parametrize("fixtures", [{1: GOOD}, {-1: GOOD}, {"0": GOOD}, {0: {}}, {0: {"reqest": 1}}, {0: 5}, {0: GOOD, 7: GOOD}])
def test_unused_or_misspelled_fixtures_fail(tmp_path, fixtures):
    p, raw, pub, _ = setup(tmp_path, plain_hashes=True)
    ok, msg = replay_log(p, fixtures=fixtures, pubkey_bytes=pub)
    assert not ok and "fixture" in msg


def test_fixture_for_something_the_entry_does_not_record_fails(tmp_path):
    raw, pub = keypair()
    p = tmp_path / "a.jsonl"
    record_http_call(p, "GET", "https://example.com/", 200, signing_key=raw, plain_hashes=True)
    ok, msg = replay_log(p, fixtures={0: {"response": "x"}}, pubkey_bytes=pub)
    assert not ok and "fixture" in msg
