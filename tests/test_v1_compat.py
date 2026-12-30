"""Honest v1 logs, including the public live chains, must verify forever."""
import base64
import json

import pytest

from agentproof import read_identity, sign_event, verify_against_anchor, verify_log
from helpers import FIXTURES

V1 = FIXTURES / "v1"
PUBS = json.loads((V1 / "pubkeys.json").read_text())


@pytest.mark.parametrize("name", sorted(PUBS))
def test_every_v1_fixture_verifies(name):
    ok, msg = verify_log(V1 / name, pubkey_bytes=base64.b64decode(PUBS[name]))
    assert ok, msg


@pytest.mark.parametrize("log,pub,n", [("exam_chain.jsonl", "exam_pubkey.txt", 11),
                                       ("lanturn_first100.jsonl", "lanturn_pubkey.txt", 100)])
def test_public_live_chains_verify(log, pub, n):
    d = FIXTURES / "v1_live"
    ok, msg = verify_log(d / log, pubkey_bytes=base64.b64decode((d / pub).read_text().split()[0]))
    assert ok and f"{n} entries verified" in msg, msg


def test_v1_anchor_and_identity_still_hold():
    pub = base64.b64decode(PUBS["basic.jsonl"])
    ok, msg = verify_against_anchor(V1 / "basic.jsonl", json.loads((V1 / "basic.anchor.json").read_text()), pubkey_bytes=pub)
    assert ok, msg
    ok, claim = read_identity(V1 / "identity.jsonl", pubkey_bytes=base64.b64decode(PUBS["identity.jsonl"]))
    assert ok and claim["identity"] == "example.com"
