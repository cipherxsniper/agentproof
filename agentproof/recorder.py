"""
agentproof.recorder: boundary capture. Sign what an agent ACTUALLY did.

`sign_event` signs whatever dict you hand it, so a plain log proves the agent's *self-report*. The
recorder signs at the **boundary** instead, the real tool call and its real result:

  - a function/tool call (sync, async, generator or async generator): its arguments, committed to BEFORE
    the call runs, its outcome once that is really known, and its duration
  - a file mutation: the file's SHA-256 *before and after* the change
  - a command: its arguments, exit code, and the SHA-256 of real stdout/stderr, also when it is missing,
    times out or fails
  - an HTTP exchange: method, address, status, and the SHA-256 of the real body

What is stored in the clear: tool names, exception class names, file paths, program names, exit codes,
HTTP methods, statuses and addresses without their query, sizes and timings. Arguments, results, error
messages and full URLs are stored only as keyed commitments, which cannot be guessed at and can be opened
one by one later (`open_commitment`). File, stdout, stderr and HTTP body hashes are plain SHA-256 so that
anyone holding the artifact can check it; short or guessable ones can therefore be guessed. Pass
private_artifacts=True to commit to those as well.

Everything signs through a ProofChain, so these events inherit the hash chain, key handling, rotation and
anchoring from the rest of agentproof.
"""
import inspect
import os
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Optional

from . import _format as F
from ._boundary import wrap
from .core import ProofChain, ProofChainError, _resolve_pub, _seed
from .redact import redact, redact_url

_UNSET = object()
_PREVIEW_LEN = 200
INTENT = "tool_intent"


def sha256_bytes(b: bytes) -> str:
    return F.hashlib.sha256(bytes(b)).hexdigest()


def sha256_value(x: Any) -> str:
    return sha256_bytes(F.value_bytes(x))


def sha256_file(path) -> str:
    """Stream a file's SHA-256 without loading it all into memory."""
    h = F.hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _to_bytes(x: Any) -> bytes:
    return b"" if x is None else F.value_bytes(x)


class _Call:
    """One tool call in progress. Arguments are committed to when this is created."""

    def __init__(self, rec: "Recorder", tool: str, args: Any = _UNSET, shown: Any = _UNSET,
                 event_type: str = "tool_call", extra: Optional[dict] = None):
        self.rec, self.event_type, self.done, self.entry = rec, event_type, False, None
        self.data = {"tool": str(tool), **(extra or {})}
        if args is not _UNSET:
            self.data.update(rec._fields("args", args, shown))
        if rec.intents:
            self.data["call_id"] = uuid.uuid4().hex
            rec.chain.sign_event(INTENT, self.data)      # if this cannot be signed, the tool does not run
        self.t0 = time.perf_counter()

    def _sign(self, ok: bool, fields: dict, stream=None, complete=False, artifacts=None):
        if self.done:
            return self.entry
        self.done = True
        data = {**self.data, "ok": ok, **fields}
        if stream is not None:
            data["stream"] = {"items": stream.items, "complete": complete}
        if artifacts:
            data["artifacts"] = artifacts
        data["duration_us"] = round((time.perf_counter() - self.t0) * 1e6)
        self.entry = self.rec.chain.sign_event(self.event_type, data)
        return self.entry

    def finish(self, result=_UNSET, stream=None, complete=True, artifacts=None, ok=True, extra=None):
        fields = dict(extra or {})
        if stream is not None:
            result = {"stream_sha256": stream.digest(), "return": result}
        if result is not _UNSET:
            fields.update(self.rec._fields("result", result))
        return self._sign(ok, fields, stream, complete, artifacts)

    def fail(self, error: BaseException, stream=None, artifacts=None, extra=None):
        return self._sign(False, {**(extra or {}), **self.rec._error_fields(error)}, stream, False, artifacts)


class Recorder:
    """
    Signs boundary-captured tool activity into a ProofChain.

        rec = Recorder(log_path="agent.log", signing_key=key)
        rec = Recorder(chain=my_proofchain)

    intents=True            sign a `tool_intent` before each call and link it to the outcome by call_id, so a
                            crash mid-tool is visible (see open_intents). Costs one extra entry per call.
    plain_hashes=True       store plain SHA-256 of arguments and results instead of keyed commitments. Anyone
                            can then check them, and anyone can guess short ones.
    private_artifacts=True  use commitments for file, stdout, stderr and HTTP body hashes too.
    previews=True           also store up to 200 characters of arguments, results and errors, passed through
                            `redact` first. No redactor is complete: see agentproof.redact.
    """

    def __init__(self, chain: Optional[ProofChain] = None, log_path=None, *, intents: bool = False,
                 plain_hashes: bool = False, private_artifacts: bool = False, previews: bool = False,
                 redact: Callable[[Any], Any] = redact, **chain_kwargs):
        if chain is None:
            if log_path is None:
                raise ValueError("Recorder needs either chain= or log_path=")
            chain = ProofChain(log_path, **chain_kwargs)
        self.chain = chain
        self.intents, self.plain_hashes, self.private_artifacts = intents, plain_hashes, private_artifacts
        self.previews, self._redact = previews, redact

    def _root(self) -> bytes:
        c = self.chain
        return F.commitment_root(_seed(c._signing_key, c._keyfile, c._env_var, c._keyfile_env_var))

    def _show(self, value: Any) -> str:
        try:
            v = self._redact(value)
            s = v if isinstance(v, str) else F.value_bytes(v).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001 - a broken redactor must neither leak nor break the tool
            return "[redactor failed]"
        return s if len(s) <= _PREVIEW_LEN else s[:_PREVIEW_LEN] + "…"

    def _fields(self, role: str, value: Any, shown: Any = _UNSET) -> dict:
        out = {f"{role}_sha256": sha256_value(value)} if self.plain_hashes else \
            {f"{role}_commit": F.commit(self._root(), role, value)}
        if self.previews:
            out[f"{role}_preview"] = self._show(value if shown is _UNSET else shown)
        return out

    def _error_fields(self, error: BaseException) -> dict:
        try:
            text = str(error)
        except Exception:  # noqa: BLE001
            text = "<unprintable>"
        out = {"error_type": type(error).__name__, "error_commit": F.commit(self._root(), "error", text)}
        if self.previews:
            out["error_preview"] = self._show(text)
        return out

    def _artifact(self, kind: str, body: bytes, **more) -> dict:
        h = {"commit": F.commit(self._root(), kind, body)} if self.private_artifacts else {"sha256": sha256_bytes(body)}
        return {"kind": kind, **more, **h, "bytes": len(body)}

    def _file_artifact(self, path: Path, before: Optional[str], after: Optional[str]) -> dict:
        if self.private_artifacts:
            root = self._root()
            return {"kind": "file", "ref": str(path),
                    "commit_before": before and F.commit(root, "before", before),
                    "commit_after": after and F.commit(root, "after", after)}
        return {"kind": "file", "ref": str(path), "sha256_before": before, "sha256_after": after}

    # ---- low-level primitive -------------------------------------------------

    def begin(self, tool: str, args: Any = _UNSET, event_type: str = "tool_call", extra: Optional[dict] = None) -> _Call:
        """
        Start recording a call you run yourself. The arguments are committed to now, before the tool can
        change them. Then call .finish(result) or .fail(exception) on what this returns.
        """
        return _Call(self, tool, args, event_type=event_type, extra=extra)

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
        """
        Sign one finished event. The arguments are read now, after the fact: if the tool may have changed
        them, use begin() instead. Returns the signed entry.
        """
        data: dict = {"tool": str(tool), "ok": error is None}
        if args is not _UNSET:
            data.update(self._fields("args", args))
        if result is not _UNSET:
            data.update(self._fields("result", result))
        if error is not None:
            data.update(self._error_fields(error))
        if artifacts:
            data["artifacts"] = artifacts
        if started_at is not None:
            ended_at = ended_at if ended_at is not None else time.time()
            data["duration_us"] = max(0, round((ended_at - started_at) * 1e6))
        return self.chain.sign_event(event_type, data)

    # ---- decorator -----------------------------------------------------------

    def record(self, tool: Optional[str] = None) -> Callable:
        """
        Decorator: sign every call to the wrapped function with commitments to its real arguments and its
        real return value (or exception), and its duration.

            @rec.record()
            def charge_card(amount, to): ...

        Async functions are recorded when the await finishes, generators when they end or are closed.
        """
        def deco(fn: Callable) -> Callable:
            name = tool or getattr(fn, "__name__", None) or type(fn).__name__

            def begin(a, k):
                shown = _UNSET
                if self.previews:                  # name positional arguments, so `password` is recognised
                    try:
                        shown = dict(inspect.signature(fn).bind(*a, **k).arguments)
                    except (TypeError, ValueError):
                        shown = {"args": a, "kwargs": k}
                return _Call(self, name, {"args": a, "kwargs": k}, shown)
            return wrap(fn, begin)
        return deco

    # ---- specific boundaries -------------------------------------------------

    def record_file_mutation(self, path, fn: Callable, tool: str = "file_mutation"):
        """
        Hash `path` before and after running `fn`, and sign both hashes, so the proof commits to the exact
        bytes the file held before and after, not a description of the edit. Returns the signed entry.
        """
        p = Path(path).expanduser()

        def now():
            return sha256_file(p) if p.exists() else None
        before = now()
        call = _Call(self, tool, {"path": str(p)})
        try:
            out = fn()
            if inspect.isawaitable(out):
                if inspect.iscoroutine(out):
                    out.close()
                raise TypeError("record_file_mutation needs an ordinary function: an async one has not changed the file yet")
        except BaseException as e:
            call.fail(e, artifacts=[self._file_artifact(p, before, now())])
            raise
        after = now()
        return call.finish({"changed": before != after, "returned": out}, artifacts=[self._file_artifact(p, before, after)])

    def record_command(self, argv, tool: str = "command", **run_kwargs):
        """
        Run a subprocess and sign its arguments, exit code, and the SHA-256 of its real stdout/stderr. A
        missing program, a timeout and a non-zero exit are signed as failures. Returns the CompletedProcess,
        or raises what subprocess.run raised.
        """
        shell = isinstance(argv, (str, bytes)) or isinstance(argv, os.PathLike)
        args = argv if shell else [os.fsdecode(a) if isinstance(a, (bytes, os.PathLike)) else a for a in argv]
        extra = {} if shell or not args else {"program": os.path.basename(str(args[0]))}
        call = _Call(self, tool, {"argv": str(args) if isinstance(args, os.PathLike) else args}, extra=extra)

        def artifacts(out, err):
            return [self._artifact("stdout", _to_bytes(out)), self._artifact("stderr", _to_bytes(err))]
        try:
            proc = subprocess.run(args, capture_output=True, **run_kwargs)
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as e:
            code = getattr(e, "returncode", None)
            call.fail(e, artifacts=artifacts(e.stdout, e.stderr), extra={} if code is None else {"exit": code})
            raise
        except BaseException as e:
            call.fail(e)
            raise
        call.finish(artifacts=artifacts(proc.stdout, proc.stderr), ok=proc.returncode == 0, extra={"exit": proc.returncode})
        return proc

    def record_http(self, method: str, url: str, status: int, body: Any, tool: str = "http"):
        """Sign an HTTP exchange, committing to the real response body. The query string is never stored."""
        return _Call(self, tool, {"method": method, "url": url}).finish(
            artifacts=[self._artifact("http_body", _to_bytes(body), ref=redact_url(url))],
            extra={"method": str(method).upper(), "status": status})

    # ---- opening commitments later -------------------------------------------

    def open_commitment(self, entry: dict, role: str) -> str:
        """
        The opening key for one commitment in `entry` (role: args, result, error, stdout, stderr, http_body,
        before or after). Give it to someone together with the value, and verify_artifact(..., role=role,
        opening=key) proves to them that this value is what was committed to. It opens nothing else.
        Needs the signing key that wrote the entry.
        """
        for r, kind, stored in _committed(entry.get("data")):
            if r == role and kind == "commit":
                return F.open_commitment(self._root(), role, stored)
        raise ProofChainError(f"entry has no commitment for {role!r}")


def _committed(data):
    """Yield (role, 'sha256' or 'commit', stored value) for everything an entry commits to."""
    if not isinstance(data, dict):
        return
    for role in ("args", "result", "error"):
        for kind in ("sha256", "commit"):
            if isinstance(data.get(f"{role}_{kind}"), str):
                yield role, kind, data[f"{role}_{kind}"]
    for name, role in (("request", "args"), ("response", "result")):
        for key, kind in (("hash", "sha256"), ("commit", "commit")):
            if isinstance(data.get(f"{name}_{key}"), str):
                yield role, kind, data[f"{name}_{key}"]
    arts = data.get("artifacts")
    for a in arts if isinstance(arts, list) else []:
        if not isinstance(a, dict):
            continue
        for kind in ("sha256", "commit"):
            if isinstance(a.get(kind), str):
                yield str(a.get("kind")), kind, a[kind]
            for when in ("before", "after"):
                if isinstance(a.get(f"{kind}_{when}"), str):
                    yield when, kind, a[f"{kind}_{when}"]


class ArtifactMatch(tuple):
    """(matched, actual_sha256), plus .roles (what it matched, e.g. ["stdout"]) and .reason."""

    def __new__(cls, matched, actual, roles, reason):
        self = super().__new__(cls, (matched, actual))
        self.matched, self.actual_sha256, self.roles, self.reason = matched, actual, roles, reason
        return self


def verify_artifact(entry, *, pubkey_bytes: bytes, body: Any = _UNSET, path=None, role: Optional[str] = None,
                    opening: Optional[str] = None) -> ArtifactMatch:
    """
    Check that an artifact is what a signed entry committed to.

    entry         the entry as returned by the library or read from the log (a dict, or the raw line). Its
                  own signature is checked first against pubkey_bytes. That shows the entry is genuine, not
                  that it is in a particular log: use verify_log for that.
    body / path   the artifact itself.
    role          accept only this role: args, result, stdout, stderr, http_body, before, after, error.
                  Without it, look at .roles to see WHAT matched: a file equal to `before` is not proof of
                  the `after` state. An empty artifact matches every quiet command, so it needs a role.
    opening       the key from Recorder.open_commitment, for a value stored as a commitment. Needs a role.
    """
    if path is not None:
        actual, empty = sha256_file(path), Path(path).stat().st_size == 0
    elif body is not _UNSET:
        actual, empty = sha256_value(body), F.value_bytes(body) == b""
    else:
        raise ValueError("verify_artifact needs body= or path=")
    try:
        data = F.check_entry(entry, pubkey_bytes).entry.get("data")
    except F.FormatError as e:
        return ArtifactMatch(False, actual, [], f"the entry itself does not verify: {e}")

    roles, sealed = [], []
    for r, kind, stored in _committed(data):
        if role is not None and r != role:
            continue
        if kind == "sha256":
            hit = stored == actual
        elif opening is None or role is None:
            sealed.append(r)
            continue
        elif r in ("before", "after"):           # file commitments cover the file's hash, not its content
            hit = F.check_commitment(stored, r, actual, opening)
        else:
            hit = F.check_commitment(stored, r, Path(path).read_bytes() if path is not None else body, opening)
        if hit and r not in roles:
            roles.append(r)
    if roles and empty and role is None:
        return ArtifactMatch(False, actual, roles, "an empty artifact matches anything that produced no output; name the role")
    if roles:
        return ArtifactMatch(True, actual, roles, "matches " + ", ".join(roles))
    if sealed:
        return ArtifactMatch(False, actual, [], f"stored as a commitment ({', '.join(sealed)}): needs role= and opening=")
    return ArtifactMatch(False, actual, [], "no match")


def open_intents(log_path, pubkey_bytes: Optional[bytes] = None, signing_key=None, keyfile=None,
                 env_var: str = "AGENTPROOF_SIGNING_KEY", keyfile_env_var: str = "AGENTPROOF_KEYFILE") -> list:
    """
    Calls that were started but have no recorded outcome: the process died, or the outcome could not be
    signed. Verifies the log first and raises ProofChainError if it is not intact. Returns a list of
    {"entry", "call_id", "tool", "signed_at"}. A call still running right now is listed too.
    """
    started = {}

    def see(i, x):
        d = x.entry.get("data")
        cid = d.get("call_id") if isinstance(d, dict) else None
        if not isinstance(cid, str):
            return
        if x.entry["type"] == INTENT:
            started[cid] = {"entry": i, "call_id": cid, "tool": d.get("tool"), "signed_at": x.entry.get("signed_at")}
        else:
            started.pop(cid, None)
    rep = F.scan(Path(log_path).expanduser(), _resolve_pub(pubkey_bytes, signing_key, keyfile, env_var, keyfile_env_var), see)
    if not rep.ok:
        raise ProofChainError(rep.reason)
    return list(started.values())
