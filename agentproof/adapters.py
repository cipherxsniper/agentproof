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

import functools
import hashlib
import json
import time
from typing import Any, Callable, Optional, Union
from pathlib import Path

from .core import sign_event, ProofChainError


def _hash_json(obj: Any) -> str:
    """Deterministic SHA-256 hash of a JSON-serializable object (or its
    repr(), if it isn't one)."""
    try:
        msg = json.dumps(obj, sort_keys=True, default=str).encode()
    except (TypeError, ValueError):
        msg = repr(obj).encode()
    return hashlib.sha256(msg).hexdigest()


def wrap_tool_call(
    log_path: Union[str, Path],
    signing_key=None,
    keyfile=None,
    env_var: str = "AGENTPROOF_SIGNING_KEY",
    keyfile_env_var: str = "AGENTPROOF_KEYFILE",
):
    """
    Decorator factory: wraps a Python function so every call is signed
    and appended to log_path as a "tool_call" event, recording the tool
    name, a hash of (args, kwargs), a hash of the return value, and
    whether it succeeded or raised -- the exception type/message is
    recorded on failure too, so failed calls are auditable, not just
    successful ones.

    Raw arguments and return values are hashed, not stored verbatim --
    the log is meant to be shareable for verification without also
    leaking whatever was in the call.

        @wrap_tool_call("agent_run.log", signing_key=my_key)
        def read_file(path):
            return open(path).read()
    """
    def decorator(fn: Callable):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            request_hash = _hash_json({"args": args, "kwargs": kwargs})
            try:
                result = fn(*args, **kwargs)
            except Exception as e:
                sign_event(
                    log_path, "tool_call",
                    {
                        "tool": fn.__name__,
                        "request_hash": request_hash,
                        "status": "error",
                        "error_type": type(e).__name__,
                        "error_message": str(e),
                    },
                    signing_key=signing_key, keyfile=keyfile,
                    env_var=env_var, keyfile_env_var=keyfile_env_var,
                )
                raise
            sign_event(
                log_path, "tool_call",
                {
                    "tool": fn.__name__,
                    "request_hash": request_hash,
                    "response_hash": _hash_json(result),
                    "status": "ok",
                },
                signing_key=signing_key, keyfile=keyfile,
                env_var=env_var, keyfile_env_var=keyfile_env_var,
            )
            return result
        return wrapper
    return decorator


def record_openai_tool_call(
    log_path: Union[str, Path],
    tool_call: dict,
    result: Any,
    signing_key=None,
    keyfile=None,
    env_var: str = "AGENTPROOF_SIGNING_KEY",
    keyfile_env_var: str = "AGENTPROOF_KEYFILE",
) -> dict:
    """
    Record one OpenAI-style function/tool call.

    tool_call is expected to look like what the OpenAI API returns in
    message.tool_calls[i]:
        {"id": "...", "type": "function",
         "function": {"name": "...", "arguments": "<json string>"}}

    result is whatever your tool execution produced (will be hashed,
    not stored raw). Returns the signed entry.
    """
    fn = tool_call.get("function", {})
    name = fn.get("name", "<unknown>")
    try:
        parsed_args = json.loads(fn.get("arguments", "{}"))
    except json.JSONDecodeError:
        parsed_args = fn.get("arguments")

    return sign_event(
        log_path, "openai_tool_call",
        {
            "tool_call_id": tool_call.get("id"),
            "tool": name,
            "request_hash": _hash_json(parsed_args),
            "response_hash": _hash_json(result),
            "status": "ok",
        },
        signing_key=signing_key, keyfile=keyfile,
        env_var=env_var, keyfile_env_var=keyfile_env_var,
    )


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
) -> dict:
    """
    Record one outbound HTTP call an agent made. Framework-agnostic --
    pass whatever your HTTP client gave you (requests.Response,
    urllib, httpx, etc.) already pulled apart into these plain values.

    URL is stored verbatim (useful for audit review), but bodies are
    hashed, not stored -- request/response payloads often carry
    credentials or PII that shouldn't end up in a shareable log.
    """
    return sign_event(
        log_path, "http_call",
        {
            "method": method.upper(),
            "url": url,
            "status_code": status_code,
            "request_hash": _hash_json(request_body) if request_body is not None else None,
            "response_hash": _hash_json(response_body) if response_body is not None else None,
        },
        signing_key=signing_key, keyfile=keyfile,
        env_var=env_var, keyfile_env_var=keyfile_env_var,
    )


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
    exception, and duration) is recorded through `recorder`.

        tools = instrument(recorder, {"read_file": read_file, "charge": charge})
        tools["charge"](amount=50, to="acct_9")   # signed automatically
    """
    if isinstance(tools, dict):
        return {name: recorder.record(name)(fn) for name, fn in tools.items()}
    return [recorder.record(getattr(fn, "__name__", None))(fn) for fn in tools]


def record_tool_calls(recorder, tool_calls, executor, raise_on_error: bool = False):
    """
    Execute and sign a whole turn's worth of model tool calls, whatever the
    framework. `tool_calls` is the list a model returned (OpenAI/Anthropic/MCP
    shapes, mixed is fine); `executor(name, args) -> result` runs one tool.

    Each call's REAL args and result (or error) are recorded through the
    Recorder. Returns a list of normalized results you can feed back to the
    model: {"tool_call_id", "name", "ok", "result" | "error"}. By default a
    tool error is captured as a failed result (so the agent loop continues and
    the model can react); set raise_on_error=True to propagate instead.
    """
    out = []
    for call in tool_calls:
        call_id, name, args = normalize_tool_call(call)
        label = name or "<unknown>"
        t0 = time.time()
        try:
            result = executor(name, args)
        except BaseException as e:  # noqa: BLE001 - record, then capture or re-raise
            recorder.record_call(label, args=args, error=e, started_at=t0, ended_at=time.time())
            out.append({"tool_call_id": call_id, "name": name, "ok": False,
                        "error": f"{type(e).__name__}: {e}"})
            if raise_on_error:
                raise
            continue
        recorder.record_call(label, args=args, result=result, started_at=t0, ended_at=time.time())
        out.append({"tool_call_id": call_id, "name": name, "ok": True, "result": result})
    return out
