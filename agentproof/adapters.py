"""
agentproof.adapters -- framework adapters that wrap tool/function calls
and emit signed agentproof events recording what was called, what was
sent, and what came back, without agentproof depending on any specific
agent framework.

Same caveat as agentproof.core throughout: this proves an agent called
a tool with a given request and received a given response. It does NOT
prove the response was true, or that the tool did what its name claims
-- if a tool lies and the agent signs that lie, the signature is still
valid. That's a fundamental limit of signing, not a bug here.
"""

import inspect
import json
from pathlib import Path
from typing import Any, Callable, Optional, Union

from . import _format as F
from ._boundary import wrap
from .core import _seed, sign_event
from .redact import redact_url


def _hash_json(obj: Any) -> str:
    """Deterministic SHA-256 hash of a JSON-serializable object (or its
    repr(), if it isn't one)."""
    try:
        msg = json.dumps(obj, sort_keys=True, default=str).encode()
    except (TypeError, ValueError, RecursionError):
        msg = repr(obj).encode("utf-8", "surrogatepass")
    return F.hashlib.sha256(msg).hexdigest()


def _sealer(plain_hashes, *key_args):
    """Returns seal(name, role, value) -> the log fields for one value."""
    if plain_hashes:
        return lambda name, role, value: {f"{name}_hash": _hash_json(value)}
    root = F.commitment_root(_seed(*key_args))
    return lambda name, role, value: {f"{name}_commit": F.commit(root, role, value)}


class _LegacyCall:
    def __init__(self, sign, seal, tool, args, kwargs):
        self.sign, self.seal, self.done = sign, seal, False
        self.data = {"tool": tool, **seal("request", "args", {"args": args, "kwargs": kwargs})}

    def _write(self, fields, stream, complete):
        if not self.done:
            self.done = True
            more = {} if stream is None else {"stream": {"items": stream.items, "complete": complete}}
            self.sign({**self.data, **fields, **more})

    def finish(self, result, stream=None, complete=True):
        if stream is not None:
            result = {"stream_sha256": stream.digest(), "return": result}
        self._write({**self.seal("response", "result", result), "status": "ok"}, stream, complete)

    def fail(self, error, stream=None):
        self._write({"status": "error", "error_type": type(error).__name__}, stream, False)


def wrap_tool_call(
    log_path: Union[str, Path],
    signing_key=None,
    keyfile=None,
    env_var: str = "AGENTPROOF_SIGNING_KEY",
    keyfile_env_var: str = "AGENTPROOF_KEYFILE",
    plain_hashes: bool = False,
):
    """
    Decorator factory: wraps a Python function so every call is signed
    and appended to log_path as a "tool_call" event, recording the tool
    name, a commitment to (args, kwargs) made before the call, a
    commitment to the return value, and whether it succeeded or raised.
    On failure only the exception's class name is recorded: messages
    often repeat the input.

    Works with async functions, generators and async generators; those are
    recorded when they really finish.

    Commitments cannot be guessed at. With plain_hashes=True the log holds
    plain SHA-256 hashes instead, which anyone can check without a key, and
    which reveal short or guessable values to anyone who tries them.

        @wrap_tool_call("agent_run.log", signing_key=my_key)
        def read_file(path):
            return open(path).read()
    """
    keys = (signing_key, keyfile, env_var, keyfile_env_var)

    def decorator(fn: Callable):
        name = getattr(fn, "__name__", None) or type(fn).__name__
        return wrap(fn, lambda a, k: _LegacyCall(lambda data: sign_event(log_path, "tool_call", data, *keys),
                                                 _sealer(plain_hashes, *keys), name, a, k))
    return decorator


def record_openai_tool_call(
    log_path: Union[str, Path],
    tool_call: dict,
    result: Any,
    signing_key=None,
    keyfile=None,
    env_var: str = "AGENTPROOF_SIGNING_KEY",
    keyfile_env_var: str = "AGENTPROOF_KEYFILE",
    plain_hashes: bool = False,
) -> dict:
    """
    Record one OpenAI-style function/tool call.

    tool_call is expected to look like what the OpenAI API returns in
    message.tool_calls[i]:
        {"id": "...", "type": "function",
         "function": {"name": "...", "arguments": "<json string>"}}

    result is whatever your tool execution produced. Both are stored as
    commitments (see wrap_tool_call). Returns the signed entry.
    """
    if inspect.isawaitable(result) or inspect.isgenerator(result) or inspect.isasyncgen(result):
        raise TypeError("result has not happened yet: await or consume it first, then record it")
    keys = (signing_key, keyfile, env_var, keyfile_env_var)
    seal = _sealer(plain_hashes, *keys)
    fn = tool_call.get("function") or {}
    try:
        parsed_args = json.loads(fn.get("arguments", "{}"))
    except (TypeError, ValueError):
        parsed_args = fn.get("arguments")

    return sign_event(
        log_path, "openai_tool_call",
        {
            "tool_call_id": tool_call.get("id"),
            "tool": fn.get("name", "<unknown>"),
            **seal("request", "args", parsed_args),
            **seal("response", "result", result),
            "status": "ok",
        }, *keys)


def record_http_call(
    log_path: Union[str, Path],
    method: str,
    url: str,
    status_code: Optional[int],
    request_body: Any = None,
    response_body: Any = None,
    signing_key=None,
    keyfile=None,
    env_var: str = "AGENTPROOF_SIGNING_KEY",
    keyfile_env_var: str = "AGENTPROOF_KEYFILE",
    plain_hashes: bool = False,
) -> dict:
    """
    Record one outbound HTTP call an agent made. Framework-agnostic --
    pass whatever your HTTP client gave you (requests.Response,
    urllib, httpx, etc.) already pulled apart into these plain values.

    Of the URL, only scheme, host and path are stored: user info, the query
    and the fragment are dropped and token-like path parts are masked. The
    full URL is committed to. Bodies are committed to, not stored.
    """
    keys = (signing_key, keyfile, env_var, keyfile_env_var)
    seal = _sealer(plain_hashes, *keys)
    return sign_event(
        log_path, "http_call",
        {
            "method": method.upper(),
            "url": redact_url(url),
            "url_commit": F.commit(F.commitment_root(_seed(*keys)), "url", url),
            "status_code": status_code,
            **({} if request_body is None else seal("request", "args", request_body)),
            **({} if response_body is None else seal("response", "result", response_body)),
        }, *keys)


# --------------------------------------------------------------------------- #
# Auto-instrumentation (recommended): one line to make a toolset self-signing,
# and a batch recorder that understands OpenAI, Anthropic, and MCP tool-call
# shapes without importing any of those libraries. These record through a
# Recorder (agentproof.recorder), so they inherit boundary capture, the hash
# chain, key handling, rotation and anchoring.
# --------------------------------------------------------------------------- #

def normalize_tool_call(call: dict):
    """
    Extract (call_id, name, args) from a single tool call in any of the common
    shapes, so one adapter handles every major agent framework:

      - OpenAI:    {"id","function":{"name","arguments": "<json str>"}}
      - Anthropic: {"id"/"tool_use_id","name","input": {...}}   (tool_use block)
      - MCP/plain: {"name","arguments"/"input"/"params": {...}}

    args is always returned as a dict (a JSON-string arguments field is parsed;
    if it won't parse it's wrapped as {"_raw": <string>} rather than lost).
    """
    if not isinstance(call, dict):
        raise ValueError("tool call must be a dict")
    call_id = call.get("id") or call.get("tool_call_id") or call.get("tool_use_id")

    if isinstance(call.get("function"), dict):  # OpenAI function-call shape
        fn = call["function"]
        name = fn.get("name")
        raw = fn.get("arguments")
    else:  # Anthropic tool_use / MCP / plain
        name = call.get("name")
        raw = call.get("input")
        if raw is None:
            raw = call.get("arguments")
        if raw is None:
            raw = call.get("params")

    if raw is None:
        args: Any = {}
    elif isinstance(raw, str):
        try:
            args = json.loads(raw or "{}")
        except json.JSONDecodeError:
            args = {"_raw": raw}
    else:
        args = raw
    return call_id, name, args


def instrument(recorder, tools):
    """
    Make a whole toolset self-signing in one line. `tools` is either a dict
    {name: callable} or an iterable of callables; returns the same shape with
    each callable wrapped so every real call (its args, return value or
    exception, and duration) is recorded through `recorder`. Async tools and
    generators are recorded when they really finish.

        tools = instrument(recorder, {"read_file": read_file, "charge": charge})
        tools["charge"](amount=50, to="acct_9")   # signed automatically
    """
    if isinstance(tools, dict):
        return {name: recorder.record(name)(fn) for name, fn in tools.items()}
    return [recorder.record()(fn) for fn in tools]


def _hand_back(call_id, name, result=None, error=None):
    if error is not None:
        return {"tool_call_id": call_id, "name": name, "ok": False, "error": f"{type(error).__name__}: {error}"}
    return {"tool_call_id": call_id, "name": name, "ok": True, "result": result}


def _begin(recorder, call):
    call_id, name, args = normalize_tool_call(call)
    extra = {} if call_id is None else {"tool_call_id": str(call_id)}
    return call_id, name, args, recorder.begin(name or "<unknown>", args, extra=extra)


def record_tool_calls(recorder, tool_calls, executor, raise_on_error: bool = False):
    """
    Execute and sign a whole turn's worth of model tool calls, whatever the
    framework. `tool_calls` is the list a model returned (OpenAI/Anthropic/MCP
    shapes, mixed is fine); `executor(name, args) -> result` runs one tool.

    Each call's REAL args (committed to before the tool runs) and result (or
    error) are recorded through the Recorder. Returns a list of normalized
    results you can feed back to the model:
    {"tool_call_id", "name", "ok", "result" | "error"}. By default a
    tool error is captured as a failed result (so the agent loop continues and
    the model can react); set raise_on_error=True to propagate instead.
    KeyboardInterrupt, SystemExit and cancellation are recorded and always
    propagate.

    For an async executor use record_tool_calls_async. Here it is recorded as
    a failure, because nothing has run.
    """
    out = []
    for call in tool_calls:
        call_id, name, args, rec = _begin(recorder, call)
        try:
            result = executor(name, args)
            if inspect.isawaitable(result) or inspect.isasyncgen(result):
                if inspect.iscoroutine(result):
                    result.close()
                raise TypeError("the executor is async and has not run: use record_tool_calls_async")
            if inspect.isgenerator(result):
                result = list(result)
        except BaseException as e:  # noqa: BLE001 - record, then capture or re-raise
            rec.fail(e)
            if raise_on_error or not isinstance(e, Exception):
                raise
            out.append(_hand_back(call_id, name, error=e))
            continue
        rec.finish(result)
        out.append(_hand_back(call_id, name, result))
    return out


async def record_tool_calls_async(recorder, tool_calls, executor, raise_on_error: bool = False):
    """record_tool_calls for an async executor. Calls run one after another, in order."""
    out = []
    for call in tool_calls:
        call_id, name, args, rec = _begin(recorder, call)
        try:
            result = executor(name, args)
            if inspect.isawaitable(result):
                result = await result
            if inspect.isasyncgen(result):
                result = [x async for x in result]
        except BaseException as e:  # noqa: BLE001 - record, then capture or re-raise
            rec.fail(e)
            if raise_on_error or not isinstance(e, Exception):
                raise
            out.append(_hand_back(call_id, name, error=e))
            continue
        rec.finish(result)
        out.append(_hand_back(call_id, name, result))
    return out
