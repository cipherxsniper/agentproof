"""How the v1 fixtures were made. Only meaningful against agentproof at commit 070154b, the last v1 writer.

These logs are frozen history: every later verifier must keep accepting them. The signing keys were
throwaway, held in memory only, and never written anywhere; pubkeys.json holds the public halves.

    git worktree add /tmp/v1 070154b && PYTHONPATH=/tmp/v1 python tests/fixtures/make_v1_fixtures.py OUTDIR
"""
import base64
import json
import os
import sys
from pathlib import Path

import agentproof
from agentproof import (ProofChain, Recorder, export_public_key, generate_key, make_anchor, rotate_key,
                        sign_event, sign_identity)
from agentproof.adapters import record_http_call, wrap_tool_call
from agentproof.policy import PolicyEngine, amount_under_threshold


def main(out):
    assert not hasattr(agentproof, "FORMAT_VERSION"), "this must run against the v1 code (070154b)"
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    os.chdir(out)
    pubs = {}

    def new(name):
        raw, _ = generate_key()
        pubs[name] = export_public_key(signing_key=raw)
        return raw

    k = new("basic.jsonl")
    for i in range(5):
        sign_event("basic.jsonl", "step", {"i": i, "text": "caf\u00e9 \U0001f600", "nested": {"b": [1, None, True], "a": "x"}}, signing_key=k)

    k = new("floats.jsonl")
    for x in (3.0, 0.1, 1e16, 1e-7, -0.0, 1.5e300, 12345678901234567890):
        sign_event("floats.jsonl", "number", {"x": x}, signing_key=k)

    k = new("nan.jsonl")
    sign_event("nan.jsonl", "number", {"x": float("nan"), "y": float("inf"), "z": float("-inf")}, signing_key=k)

    k = new("recorder.jsonl")
    rec = Recorder(log_path="recorder.jsonl", signing_key=k)
    rec.record("add")(lambda a, b: a + b)(2, 3)
    try:
        rec.record("boom")(lambda: 1 / 0)()
    except ZeroDivisionError:
        pass
    rec.record_command(["python", "-c", "print(1)"])   # a bare name, so no local path is committed
    rec.record_http("GET", "https://example.com/x", 200, body=b"real-body")

    k = new("adapters_policy.jsonl")
    PolicyEngine().add_rule("small", amount_under_threshold(100), True, "ok").check_action(
        "adapters_policy.jsonl", "payment", {"amount": 50}, signing_key=k)
    wrap_tool_call("adapters_policy.jsonl", signing_key=k)(max)(1, 2)
    record_http_call("adapters_policy.jsonl", "POST", "https://example.com/pay", 200, {"amount": 5}, {"ok": True}, signing_key=k)

    k = new("identity.jsonl")
    sign_identity(ProofChain("identity.jsonl", signing_key=k), "example.com", "domain")

    old, k2 = new("rotated_a.jsonl"), new("rotated_b.jsonl")
    for i in range(3):
        sign_event("rotated_a.jsonl", "step", {"i": i}, signing_key=old)
    rotate_key("rotated_a.jsonl", "rotated_b.jsonl", new_signing_key=k2, old_signing_key=old)
    sign_event("rotated_b.jsonl", "step", {"i": 3}, signing_key=k2)

    Path("basic.anchor.json").write_text(json.dumps(make_anchor("basic.jsonl", label="v1 fixture"), indent=1) + "\n")
    # text mode on Windows wrote CRLF: that is honest v1 output too
    Path("crlf.jsonl").write_bytes(Path("basic.jsonl").read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    pubs["crlf.jsonl"] = pubs["basic.jsonl"]
    Path("pubkeys.json").write_text(json.dumps(pubs, indent=1, sort_keys=True) + "\n")
    for lock in Path(".").glob("*.lock"):
        lock.unlink()


if __name__ == "__main__":
    main(sys.argv[1])
