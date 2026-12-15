"""
Tests for the auto-instrumentation adapters: normalize_tool_call (OpenAI /
Anthropic / MCP shapes), instrument() (one-line self-signing toolset), and
record_tool_calls() (sign a whole turn of model tool calls, framework-agnostic).
Runnable directly and under pytest.
"""
import base64
import json
import os
import tempfile

from agentproof import (
    Recorder,
    export_public_key,
    generate_key,
    instrument,
    normalize_tool_call,
    record_tool_calls,
    verify_log,
)


def _rec(d):
    raw, _ = generate_key()
    pub = base64.b64decode(export_public_key(signing_key=raw))
    log = os.path.join(d, "agent.log")
    return Recorder(log_path=log, signing_key=raw), log, pub


def test_normalize_all_three_shapes():
    # OpenAI
    cid, name, args = normalize_tool_call(
        {"id": "c1", "type": "function",
         "function": {"name": "charge", "arguments": '{"amount": 50, "to": "x"}'}})
    assert cid == "c1" and name == "charge" and args == {"amount": 50, "to": "x"}

    # Anthropic tool_use
    cid, name, args = normalize_tool_call(
        {"type": "tool_use", "id": "c2", "name": "read_file", "input": {"path": "a.txt"}})
    assert cid == "c2" and name == "read_file" and args == {"path": "a.txt"}

    # MCP / plain
    cid, name, args = normalize_tool_call({"name": "search", "arguments": {"q": "hi"}})
    assert name == "search" and args == {"q": "hi"}

    # bad json arguments are preserved, not lost
    _, _, args = normalize_tool_call({"function": {"name": "f", "arguments": "not json"}})
    assert args == {"_raw": "not json"}


def test_instrument_dict_signs_every_call():
    d = tempfile.mkdtemp(prefix="ap_inst_")
    rec, log, pub = _rec(d)

    def add(a, b):
        return a + b

    tools = instrument(rec, {"add": add})
    assert tools["add"](2, 3) == 5          # behaves identically
    ok, msg = verify_log(log, pubkey_bytes=pub)
    assert ok, msg
    lines = open(log, encoding="utf-8").read().strip().splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["data"]["tool"] == "add"


def test_record_tool_calls_batch_mixed_shapes_and_error():
    d = tempfile.mkdtemp(prefix="ap_inst_")
    rec, log, pub = _rec(d)

    def executor(name, args):
        if name == "boom":
            raise RuntimeError("tool failed")
        return {"ok": True, "echo": args}

    calls = [
        {"id": "c1", "function": {"name": "greet", "arguments": '{"who":"world"}'}},  # OpenAI
        {"id": "c2", "name": "boom", "input": {}},                                    # Anthropic, will fail
        {"name": "search", "arguments": {"q": "x"}},                                  # MCP
    ]
    results = record_tool_calls(rec, calls, executor)   # raise_on_error=False
    assert [r["ok"] for r in results] == [True, False, True]
    assert results[0]["tool_call_id"] == "c1"
    assert "RuntimeError" in results[1]["error"]

    # every call (success AND failure) was signed, and the chain is valid
    ok, msg = verify_log(log, pubkey_bytes=pub)
    assert ok, msg
    lines = open(log, encoding="utf-8").read().strip().splitlines()
    assert len(lines) == 3


if __name__ == "__main__":
    test_normalize_all_three_shapes()
    print("PASS: normalize handles OpenAI / Anthropic / MCP + bad-json args")
    test_instrument_dict_signs_every_call()
    print("PASS: instrument() makes a toolset self-signing")
    test_record_tool_calls_batch_mixed_shapes_and_error()
    print("PASS: record_tool_calls signs a mixed-shape batch incl. a failed call")
    print("ALL PASS")
