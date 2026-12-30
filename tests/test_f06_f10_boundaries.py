"""Findings 6, 8, 9, 10, 12: the record must describe what really happened, whatever kind of tool ran."""
import asyncio
import functools
import inspect
import json
import subprocess
import sys

import pytest

from agentproof import (Recorder, instrument, open_intents, record_tool_calls, record_tool_calls_async, verify_artifact,
                        verify_log, wrap_tool_call)
from helpers import entries_of, keypair


def rec(tmp_path, **k):
    raw, pub = keypair()
    p = tmp_path / "a.jsonl"
    return Recorder(log_path=p, signing_key=raw, **k), p, raw, pub


def outcome(e):
    d = e["data"]
    return d["ok"] if "ok" in d else d["status"] == "ok"


# every way of wrapping a function, so that no finding is fixed in only one of them
def wrappers(tmp_path):
    r, p, raw, pub = rec(tmp_path, plain_hashes=True)
    return p, {"record": r.record("t"), "instrument": lambda f: instrument(r, {"t": f})["t"],
               "wrap_tool_call": wrap_tool_call(p, signing_key=raw, plain_hashes=True)}


WAYS = ["record", "instrument", "wrap_tool_call"]


@pytest.mark.parametrize("way", WAYS)
def test_f06_async_failure_is_signed_as_failure(tmp_path, way):
    p, w = wrappers(tmp_path)

    async def tool():
        await asyncio.sleep(0)
        raise RuntimeError("x")
    f = w[way](tool)
    assert inspect.iscoroutinefunction(f)
    c = f()
    assert not p.exists(), "nothing has run yet, so nothing may be signed"
    with pytest.raises(RuntimeError):
        asyncio.run(c)
    es = entries_of(p)
    assert len(es) == 1 and not outcome(es[0]) and es[0]["data"]["error_type"] == "RuntimeError"


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize("kind", ["async def", "partial", "lambda returning a coroutine", "async __call__"])
def test_f06_async_result_is_the_awaited_value(tmp_path, way, kind):
    p, w = wrappers(tmp_path)

    async def tool(x=5):
        await asyncio.sleep(0)
        return {"x": x}

    class C:
        async def __call__(self, x=5):
            return {"x": x}
    f = {"async def": tool, "partial": functools.partial(tool, 5), "lambda returning a coroutine": lambda: tool(), "async __call__": C()}[kind]

    async def go():
        return await w[way](f)()
    assert asyncio.run(go()) == {"x": 5}
    q = tmp_path / "ref"
    q.mkdir()
    rp, rw = wrappers(q)
    rw[way](lambda: {"x": 5})()
    key = "response_hash" if way == "wrap_tool_call" else "result_sha256"
    es = entries_of(p)
    assert len(es) == 1 and outcome(es[0]) and es[0]["data"][key] == entries_of(rp)[0]["data"][key]


@pytest.mark.parametrize("way", WAYS)
def test_f06_cancelled_task_is_not_success(tmp_path, way):
    p, w = wrappers(tmp_path)

    async def go():
        t = asyncio.ensure_future(w[way](lambda: asyncio.sleep(30))())
        await asyncio.sleep(0.01)
        t.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t
    asyncio.run(go())
    assert [outcome(e) for e in entries_of(p)] == [False]


@pytest.mark.parametrize("way", WAYS)
def test_f06_generators(tmp_path, way):
    p, w = wrappers(tmp_path)

    def good():
        got = yield 1
        yield got
        return "end"

    def bad():
        yield 1
        raise KeyError("k")
    g = w[way](good)()
    assert not p.exists()
    assert next(g) == 1 and g.send("sent") == "sent"
    with pytest.raises(StopIteration) as s:
        next(g)
    assert s.value.value == "end"
    it = w[way](bad)()
    next(it)
    with pytest.raises(KeyError):
        next(it)
    half = w[way](good)()
    next(half)
    half.close()
    es = entries_of(p)
    assert [outcome(e) for e in es] == [True, False, True]
    assert [e["data"]["stream"] for e in es] == [{"items": 2, "complete": True}, {"items": 1, "complete": False},
                                                  {"items": 1, "complete": False}]


@pytest.mark.parametrize("way", WAYS)
def test_f06_async_generators(tmp_path, way):
    p, w = wrappers(tmp_path)

    async def agen(fail):
        yield "a"
        await asyncio.sleep(0)
        if fail:
            raise OSError("x")
        yield "b"

    async def go():
        assert [x async for x in w[way](agen)(False)] == ["a", "b"]
        with pytest.raises(OSError):
            async for _ in w[way](agen)(True):
                pass
        g = w[way](agen)(False)
        await g.__anext__()
        await g.aclose()
    asyncio.run(go())
    es = entries_of(p)
    assert [outcome(e) for e in es] == [True, False, True]
    assert [e["data"]["stream"]["complete"] for e in es] == [True, False, False]


def test_f06_record_tool_calls_with_async_executor(tmp_path):
    r, p, _, pub = rec(tmp_path)

    async def ex(name, args):
        await asyncio.sleep(0)
        if name == "bad":
            raise RuntimeError("no")
        return args
    calls = [{"id": "1", "name": "ok", "input": {"a": 1}}, {"id": "2", "name": "bad", "input": {}}]
    out = record_tool_calls(r, calls, ex)                    # wrong function for the job: must not claim success
    assert [o["ok"] for o in out] == [False, False] and "record_tool_calls_async" in out[0]["error"]
    out = asyncio.run(record_tool_calls_async(r, calls, ex))
    assert [o["ok"] for o in out] == [True, False] and out[0]["result"] == {"a": 1}
    assert [e["data"]["ok"] for e in entries_of(p)] == [False, False, True, False]
    assert entries_of(p)[2]["data"]["tool_call_id"] == "1"


def test_record_tool_calls_does_not_swallow_ctrl_c(tmp_path):
    r, p, _, _ = rec(tmp_path)

    def ex(name, args):
        raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        record_tool_calls(r, [{"name": "x", "input": {}}], ex)
    assert [e["data"]["ok"] for e in entries_of(p)] == [False]


# -- 8: commands that never produce a CompletedProcess -----------------------------------------------------
def test_f08_missing_binary_timeout_and_check_are_signed(tmp_path):
    r, p, _, pub = rec(tmp_path)
    with pytest.raises(FileNotFoundError):
        r.record_command(["no-such-binary-agentproof"])
    with pytest.raises(subprocess.TimeoutExpired):
        r.record_command([sys.executable, "-c", "import time; time.sleep(20)"], timeout=0.5)
    with pytest.raises(subprocess.CalledProcessError):
        r.record_command([sys.executable, "-c", "print('o'); raise SystemExit(3)"], check=True)
    r.record_command([sys.executable, "-c", "raise SystemExit(4)"])
    ds = [e["data"] for e in entries_of(p)]
    assert [d["ok"] for d in ds] == [False, False, False, False]
    assert [d.get("error_type") for d in ds] == ["FileNotFoundError", "TimeoutExpired", "CalledProcessError", None]
    assert [d.get("exit") for d in ds] == [None, None, 3, 4]
    assert verify_log(p, pubkey_bytes=pub)[0]


# -- 9: arguments are hashed before the call ---------------------------------------------------------------
@pytest.mark.parametrize("way", WAYS)
def test_f09_a_tool_cannot_rewrite_its_own_input(tmp_path, way):
    p, w = wrappers(tmp_path)
    w[way](lambda order: order.update(amount=1))({"amount": 1000})
    w[way](lambda order: None)({"amount": 1000})
    key = "request_hash" if way == "wrap_tool_call" else "args_sha256"
    a, b = (e["data"][key] for e in entries_of(p))
    assert a == b


def test_f09_batch_executor(tmp_path):
    r, p, _, _ = rec(tmp_path, plain_hashes=True)
    record_tool_calls(r, [{"name": "x", "input": {"amount": 1000}}], lambda n, a: a.update(amount=1))
    record_tool_calls(r, [{"name": "x", "input": {"amount": 1000}}], lambda n, a: None)
    a, b = (e["data"]["args_sha256"] for e in entries_of(p))
    assert a == b


# -- 10: intent and outcome --------------------------------------------------------------------------------
def test_f10_a_crash_mid_tool_leaves_an_open_intent(tmp_path):
    r, p, raw, pub = rec(tmp_path, intents=True)
    r.record("fine")(lambda: 1)()
    code = ("import sys, os; from agentproof import Recorder\n"
            "r = Recorder(log_path=sys.argv[1], keyfile=sys.argv[2], intents=True)\n"
            "r.record('wipe_disk')(lambda: os._exit(9))()\n")
    k = tmp_path / "k.json"
    k.write_text(json.dumps(list(raw)))
    assert subprocess.run([sys.executable, "-c", code, str(p), str(k)], cwd=str(tmp_path.parent), env=_env()).returncode == 9
    assert [e["type"] for e in entries_of(p)] == ["tool_intent", "tool_call", "tool_intent"]
    left = open_intents(p, pubkey_bytes=pub)
    assert [x["tool"] for x in left] == ["wipe_disk"] and left[0]["entry"] == 2
    r2 = subprocess.run([sys.executable, "-m", "agentproof.cli", "intents", str(p), "--pubkey", _b64(pub)], capture_output=True, text=True, env=_env())
    assert r2.returncode == 1 and "wipe_disk" in r2.stdout


def test_f10_no_open_intents_when_everything_finished(tmp_path):
    r, p, _, pub = rec(tmp_path, intents=True)
    r.record("a")(lambda: 1)()
    with pytest.raises(ZeroDivisionError):
        r.record("b")(lambda: 1 / 0)()
    r.record_command([sys.executable, "-c", "pass"])
    list(r.record("g")(lambda: (x for x in (1, 2)))())
    assert open_intents(p, pubkey_bytes=pub) == [] and len(entries_of(p)) == 8


def test_f10_open_intents_refuses_a_broken_log(tmp_path):
    from agentproof import ProofChainError
    r, p, _, pub = rec(tmp_path, intents=True)
    r.record("a")(lambda: 1)()
    p.write_bytes(p.read_bytes().replace(b'"tool": "a"', b'"tool": "b"'))
    with pytest.raises(ProofChainError):
        open_intents(p, pubkey_bytes=pub)


# -- 12: verify_artifact -----------------------------------------------------------------------------------
def test_f12_an_unsigned_or_edited_entry_proves_nothing(tmp_path):
    from agentproof import sha256_value
    r, p, _, pub = rec(tmp_path)
    e = r.record_http("GET", "https://example.com/x", 200, body=b"real")
    assert verify_artifact(e, body=b"real", pubkey_bytes=pub).matched
    fake = {"type": "tool_call", "data": {"result_sha256": sha256_value(b"evil")}}
    m = verify_artifact(fake, body=b"evil", pubkey_bytes=pub)
    assert not m.matched and "entry" in m.reason
    e2 = json.loads(json.dumps(e))
    e2["data"]["artifacts"][0]["sha256"] = sha256_value(b"evil")
    assert not verify_artifact(e2, body=b"evil", pubkey_bytes=pub).matched
    assert not verify_artifact(e, body=b"real", pubkey_bytes=keypair()[1]).matched
    with pytest.raises(TypeError):
        verify_artifact(e, body=b"real")


def test_f12_roles_are_named_and_empty_matches_need_a_role(tmp_path):
    r, p, _, pub = rec(tmp_path)
    r.record_command([sys.executable, "-c", "import sys; sys.stdout.write('hi')"])
    e = entries_of(p)[-1]
    assert verify_artifact(e, body=b"hi", pubkey_bytes=pub).roles == ["stdout"]
    m = verify_artifact(e, body=b"", pubkey_bytes=pub)
    assert not m.matched and m.roles == ["stderr"] and "empty" in m.reason
    assert verify_artifact(e, body=b"", pubkey_bytes=pub, role="stderr").matched
    assert not verify_artifact(e, body=b"hi", pubkey_bytes=pub, role="stderr").matched
    f = tmp_path / "f.txt"
    f.write_text("before")
    e = r.record_file_mutation(f, lambda: f.write_text("after"))
    assert verify_artifact(e, path=f, pubkey_bytes=pub).roles == ["after"]
    assert verify_artifact(e, body="before", pubkey_bytes=pub).roles == ["before"]
    matched, actual = verify_artifact(e, path=f, pubkey_bytes=pub)      # still unpacks as a pair
    assert matched and len(actual) == 64


def _env():
    import os
    from pathlib import Path
    return dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parent.parent))


def _b64(b):
    import base64
    return base64.b64encode(b).decode()
