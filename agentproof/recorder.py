"""
agentproof.recorder — boundary capture: sign what an agent ACTUALLY did.

`sign_event` signs whatever dict you hand it, so a plain log proves the agent's
*self-report*. If the agent lies about a tool result and signs the lie, the
signature is still valid (see README "What this doesn't do").

The recorder closes that gap by signing at the **boundary** — the real tool
call and its real result — and committing to the actual bytes of each artifact
by hash:

  - a function/tool call: its arguments, return value (or exception), and timing
  - a file mutation: the file's SHA-256 *before and after* the change
  - a command: its argv, exit code, and the SHA-256 of real stdout/stderr
  - an HTTP exchange: method, url, status, and the SHA-256 of the real body

Each entry commits to a hash of the real artifact, not a description of it. A
third party who holds the artifact can then independently confirm the agent
really saw/produced exactly those bytes (`verify_artifact`) — the signature
alone never proved that. Large blobs (files, command output, HTTP bodies) are
committed to by hash only. Call arguments, return values, and file-mutation
return values are ALSO hashed, but as currently released a plain-text preview
of up to 200 characters of each is written into the log too, with no opt-out —
see SECURITY.md's "Log contents & privacy" before recording a call whose
arguments or results might contain a secret.

Everything signs through a ProofChain, so boundary-captured events inherit the
hash chain, key handling, rotation, and anchoring from the rest of agentproof.
"""
import functools
import hashlib
import json
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Optional

from .core import ProofChain

_UNSET = object()
_PREVIEW_LEN = 200


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(bytes(b)).hexdigest()


def _canon(x: Any) -> bytes:
    """Canonical bytes for hashing any value deterministically."""
    if isinstance(x, (bytes, bytearray)):
        return bytes(x)
    if isinstance(x, str):
        return x.encode("utf-8")
    return json.dumps(x, sort_keys=True, default=str, ensure_ascii=False).encode("utf-8")


def sha256_value(x: Any) -> str:
    return sha256_bytes(_canon(x))


def sha256_file(path) -> str:
    """Stream a file's SHA-256 without loading it all into memory."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _preview(x: Any, n: int = _PREVIEW_LEN) -> str:
    if isinstance(x, (bytes, bytearray)):
        return f"<{len(x)} bytes>"
    s = x if isinstance(x, str) else json.dumps(x, default=str, ensure_ascii=False)
    return s if len(s) <= n else s[:n] + "…"


def _to_bytes(x: Any) -> bytes:
    if isinstance(x, (bytes, bytearray)):
        return bytes(x)
    if x is None:
        return b""
    if isinstance(x, str):
        return x.encode("utf-8")
    return _canon(x)


class Recorder:
    """
    Signs boundary-captured tool activity into a ProofChain.

    Create it with an existing chain, or with the same key/log arguments
    ProofChain takes:

        rec = Recorder(log_path="agent.log", signing_key=key)
        rec = Recorder(chain=my_proofchain)
    """

    def __init__(self, chain: Optional[ProofChain] = None, log_path=None, **chain_kwargs):
        if chain is None:
            if log_path is None:
                raise ValueError("Recorder needs either chain= or log_path=")
            chain = ProofChain(log_path, **chain_kwargs)
        self.chain = chain

    # ---- low-level primitive -------------------------------------------------

    def record_call(
        self,
        tool: str,
        args: Any = _UNSET,
        result: Any = _UNSET,
        error: Optional[BaseException] = None,
        artifacts: Optional[list] = None,
        started_at: Optional[float] = None,
        ended_at: Optional[float] = None,
        event_type: str = "tool_call",
    ) -> dict:
        """Sign one boundary event. Returns the signed entry."""
        data: dict = {"tool": tool, "ok": error is None}
        if args is not _UNSET:
            data["args_sha256"] = sha256_value(args)
            data["args_preview"] = _preview(args)
        if result is not _UNSET:
            data["result_sha256"] = sha256_value(result)
            data["result_preview"] = _preview(result)
        if error is not None:
            data["error"] = f"{type(error).__name__}: {error}"[:500]
        if artifacts:
            data["artifacts"] = artifacts
        if started_at is not None:
            ended_at = ended_at if ended_at is not None else time.time()
            data["duration_ms"] = round((ended_at - started_at) * 1000, 3)
        return self.chain.sign_event(event_type, data)

    # ---- decorator -----------------------------------------------------------

    def record(self, tool: Optional[str] = None) -> Callable:
        """
        Decorator: sign every call to the wrapped function with its real
        arguments, real return value (or exception), and duration.

            @rec.record()
            def charge_card(amount, to): ...
        """
        def deco(fn: Callable) -> Callable:
            name = tool or getattr(fn, "__name__", "call")

            @functools.wraps(fn)
            def wrapper(*a, **k):
                t0 = time.time()
                try:
                    out = fn(*a, **k)
                except BaseException as e:  # noqa: BLE001 - record then re-raise
                    self.record_call(name, args={"args": a, "kwargs": k}, error=e,
                                     started_at=t0, ended_at=time.time())
                    raise
                self.record_call(name, args={"args": a, "kwargs": k}, result=out,
                                 started_at=t0, ended_at=time.time())
                return out

            return wrapper
        return deco

    # ---- specific boundaries -------------------------------------------------

    def record_file_mutation(self, path, fn: Callable, tool: str = "file_mutation"):
        """
        Hash `path` before and after running `fn`, and sign both hashes — so the
        proof commits to the exact bytes the file held before and after, not a
        description of the edit. Returns the signed proof entry.
        """
        p = Path(path).expanduser()
        before = sha256_file(p) if p.exists() else None
        t0 = time.time()
        try:
            out = fn()
        except BaseException as e:  # noqa: BLE001
            after_err = sha256_file(p) if p.exists() else None
            self.record_call(tool, args={"path": str(p)}, error=e,
                             artifacts=[{"kind": "file", "ref": str(p),
                                         "sha256_before": before, "sha256_after": after_err}],
                             started_at=t0, ended_at=time.time())
            raise
        after = sha256_file(p) if p.exists() else None
        return self.record_call(
            tool, args={"path": str(p)}, result={"changed": before != after, "returned": _preview(out)},
            artifacts=[{"kind": "file", "ref": str(p),
                        "sha256_before": before, "sha256_after": after}],
            started_at=t0, ended_at=time.time(),
        )

    def record_command(self, argv, tool: str = "command", **run_kwargs):
        """
        Run a subprocess and sign its argv, exit code, and the SHA-256 of the
        real stdout/stderr. Returns the CompletedProcess.
        """
        t0 = time.time()
        proc = subprocess.run(argv, capture_output=True, **run_kwargs)
        out_b, err_b = _to_bytes(proc.stdout), _to_bytes(proc.stderr)
        self.record_call(
            tool, args={"argv": list(argv)},
            result={"exit": proc.returncode},
            artifacts=[
                {"kind": "stdout", "sha256": sha256_bytes(out_b), "bytes": len(out_b)},
                {"kind": "stderr", "sha256": sha256_bytes(err_b), "bytes": len(err_b)},
            ],
            started_at=t0, ended_at=time.time(),
        )
        return proc

    def record_http(self, method: str, url: str, status: int, body: Any, tool: str = "http"):
        """Sign an HTTP exchange, committing to the SHA-256 of the real response body."""
        body_b = _to_bytes(body)
        return self.record_call(
            tool, args={"method": method, "url": url},
            result={"status": status},
            artifacts=[{"kind": "http_body", "ref": url,
                        "sha256": sha256_bytes(body_b), "bytes": len(body_b)}],
        )


def verify_artifact(entry: dict, *, body: Any = _UNSET, path=None):
    """
    Independently confirm an artifact matches what a signed entry committed to.

    Pass the entry (as returned by a Recorder method / read from the log) and
    EITHER the artifact's bytes (`body=`) or a file `path=`. Returns
    (matched: bool, actual_sha256: str). `matched` is True iff the artifact's
    hash equals some hash the entry committed to (a result hash or any
    artifact hash, including before/after).
    """
    data = entry.get("data", entry) if isinstance(entry, dict) else {}
    if path is not None:
        actual = sha256_file(path)
    elif body is not _UNSET:
        actual = sha256_value(body)
    else:
        raise ValueError("verify_artifact needs body= or path=")

    committed = set()
    if data.get("result_sha256"):
        committed.add(data["result_sha256"])
    if data.get("args_sha256"):
        committed.add(data["args_sha256"])
    for a in (data.get("artifacts") or []):
        for key in ("sha256", "sha256_before", "sha256_after"):
            if a.get(key):
                committed.add(a[key])
    return (actual in committed, actual)
