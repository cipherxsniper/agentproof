"""Finding 11: a policy must fail closed, and a denial must always be on record."""
import json

import pytest

from agentproof.policy import PolicyEngine, amount_at_or_above_threshold, amount_under_threshold, field_matches, field_starts_with
from agentproof import verify_log
from helpers import entries_of, keypair


def decide(tmp_path, engine, context):
    raw, pub = keypair()
    p = tmp_path / "a.jsonl"
    d = engine.check_action(p, "payment", context, signing_key=raw)
    es = entries_of(p)
    assert len(es) == 1 and es[0]["data"]["allowed"] is d.allowed and verify_log(p, pubkey_bytes=pub)[0]
    return d


SMALL = lambda: PolicyEngine().add_rule("small", amount_under_threshold(100), True, "ok")


@pytest.mark.parametrize("amount", ["5000", "5", [1], {}, True, float("nan"), float("-inf"), -1e9, -1, 1j])
def test_strange_amounts_are_denied_and_signed(tmp_path, amount):
    assert decide(tmp_path, SMALL(), {"amount": amount}).allowed is False


def test_deny_rule_with_default_allow_also_fails_closed(tmp_path):
    e = PolicyEngine(default_allow=True).add_rule("big", amount_at_or_above_threshold(100), False, "too big")
    for i, amount in enumerate(("5000", -1e9, float("nan"))):
        d = tmp_path / str(i)
        d.mkdir()
        assert decide(d, e, {"amount": amount}).allowed is False


def test_good_amounts_still_pass(tmp_path):
    for i, a in enumerate((0, 5, 99.99)):
        d = tmp_path / str(i)
        d.mkdir()
        assert decide(d, SMALL(), {"amount": a}).allowed is True
    d = tmp_path / "neg"
    d.mkdir()
    refunds = PolicyEngine().add_rule("r", amount_under_threshold(100, minimum=None), True, "refunds allowed")
    assert decide(d, refunds, {"amount": -5}).allowed is True


def test_raising_or_non_boolean_predicate_denies_without_leaking(tmp_path):
    async def later(a, c):
        return False
    for i, pred in enumerate((lambda a, c: c["secret-field"], lambda a, c: 1 / 0, lambda a, c: "yes", later)):
        d = tmp_path / str(i)
        d.mkdir()
        e = PolicyEngine(default_allow=True).add_rule("odd", pred, True, "ok")
        r = decide(d, e, {"amount": 1})
        assert r.allowed is False and r.rule_name == "odd" and "secret-field" not in (d / "a.jsonl").read_text()


def test_context_that_cannot_be_signed_is_denied(tmp_path):
    e = PolicyEngine().add_rule("all", lambda a, c: True, True, "ok")
    r = decide(tmp_path, e, {"x": float("nan")})
    assert r.allowed is False and "context" in r.reason


def test_field_matches_the_whole_value(tmp_path):
    p = field_matches("to", "acct_9")
    assert p("pay", {"to": "acct_9"})
    for bad in ("acct_9_EVIL", "acct_99", "xacct_9", "acct_9\n", ""):
        assert not p("pay", {"to": bad})
    assert not field_matches("to", "a|b")("pay", {"to": "bEVIL"})
    assert not p("pay", {})
    for odd in (["acct_9"], {"acct_9": 1}, 9):
        with pytest.raises(TypeError):
            p("pay", {"to": odd})
    assert field_starts_with("to", "acct_")("pay", {"to": "acct_77"})
