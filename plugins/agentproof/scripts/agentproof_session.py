#!/usr/bin/env python3
"""
AgentProof for Claude Code: signs what Claude Code does, called by its hooks and not by the model.

    agentproof_session.py hook                        read one hook event on stdin and sign it (used by hooks.json)
    agentproof_session.py verify LOG --pubkey KEY     check a session log with only the public key
    agentproof_session.py receipt LOG                 print the one-page receipt again
    agentproof_session.py open LOG N ROLE             the opening key for one commitment (args, result, error)
    agentproof_session.py pubkey                      print this machine's plugin public key
    agentproof_session.py signer --home DIR           run the separate signer (see SECURITY.md)

Standard library only. Nothing raw is stored: tool inputs, outputs, errors and paths become keyed
commitments. Tool names, ids, agent ids, outcomes and durations are stored in the clear.
"""
import os
import sys

# Loading the cryptography package takes far longer than one pure-Python signature, so hooks do without it.
if len(sys.argv) < 2 or sys.argv[1] == "hook":
    os.environ["AGENTPROOF_PURE_PYTHON"] = "1"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import base64  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import time  # noqa: E402
from datetime import datetime, timezone  # noqa: E402

import agentproof_format as F  # noqa: E402

VERSION = "0.4.0"
NOTARY = "https://aioceanblue.com/agentproof/notary/api/append"
MAX_MESSAGE = 64 * 1024 * 1024
OUTCOMES = ("tool_call", "tool_denied")


def option(name):
    return os.environ.get("CLAUDE_PLUGIN_OPTION_" + name, "").strip()


def default_home():
    return os.path.expanduser(option("HOME") or os.path.join("~", ".agentproof", "claude-code"))


def now():
    return datetime.now(timezone.utc).isoformat()


# ------------------------------------------------------------------------------------------------ store
class Store:
    """Key, logs, gap notes and receipts under one private folder."""

    def __init__(self, home, lock_timeout=10.0):
        self.home, self.lock_timeout = home, lock_timeout
        for d in ("", "logs", "receipts"):
            os.makedirs(os.path.join(home, d), mode=0o700, exist_ok=True)

    def seed(self):
        path = os.path.join(self.home, "key.json")
        for _ in range(2):
            try:
                with open(path, "rb") as f:
                    secret = json.loads(f.read())["secret"]
                if not isinstance(secret, list) or len(secret) != 32 or not all(type(b) is int and 0 <= b < 256 for b in secret):
                    raise ValueError
                return bytes(secret)
            except FileNotFoundError:
                self._new_key(path)
            except (ValueError, KeyError, TypeError):
                raise F.FormatError(f"{path} is not a valid key file")
        raise F.FormatError(f"{path} could not be created")

    def _new_key(self, path):
        with F.FileLock(path + ".lock", self.lock_timeout):
            if os.path.exists(path):
                return
            raw, tmp = os.urandom(32), f"{path}.tmp-{os.getpid()}"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump({"secret": list(raw), "created": now(), "note": "AgentProof key for Claude Code sessions. Keep it secret."}, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
            F.atomic_write(os.path.join(self.home, "pubkey.txt"), base64.b64encode(F.ed_pub(raw)) + b"\n")

    @staticmethod
    def name(session):
        s = session if isinstance(session, str) else ""
        return s if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,99}", s) else "x" + hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:32]

    def log(self, session):
        return os.path.join(self.home, "logs", self.name(session) + ".jsonl")

    # A gap note is NOT signed (signing is what just failed). The next event that can be signed records how
    # many notes there were and their hash, so the note cannot quietly disappear afterwards.
    def note_gap(self, session, event, why, call_id=None):
        path = self.log(session) + ".gaps"
        line = json.dumps({"t": now(), "event": event, "call_id": call_id, "why": why}).encode() + b"\n"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0), 0o600)
        try:
            os.write(fd, line)
            size = os.fstat(fd).st_size
        finally:
            os.close(fd)
        return size == len(line)            # True for the first note since the last signed event

    def _claim_gaps(self, path, seed):
        gaps = path + ".gaps"
        if not os.path.exists(gaps) or not os.path.getsize(gaps):
            return
        kept = f"{gaps}-{datetime.now(timezone.utc):%Y%m%dT%H%M%S%fZ}"
        try:
            os.replace(gaps, kept)
        except OSError:
            return                          # someone is writing a note right now: the next event picks it up
        with open(kept, "rb") as f:
            raw = f.read()
        F.append_locked(path, seed, "gap", {"reason": "could not be signed when it happened", "count": raw.count(b"\n"),
                                            "notes_sha256": hashlib.sha256(raw).hexdigest(), "notes_file": os.path.basename(kept)}, False)

    def append(self, session, build):
        """build(commitment root) -> list of (type, data). Returns the last entry written."""
        seed, path, entry = self.seed(), self.log(session), None
        with F.lock_for(path, self.lock_timeout):
            events = build(F.commitment_root(seed))
            try:
                self._claim_gaps(path, seed)
                for etype, data in events:
                    entry = F.append_locked(path, seed, etype, data, False)
            except F.FormatError:
                if F.recover_locked(path, seed) is None:      # raises if this is more than a torn last line
                    raise
                for etype, data in events:
                    entry = F.append_locked(path, seed, etype, data, False)
        return entry


# ------------------------------------------------------------------------------------------------ events
def _text(v, limit=200):
    return v[:limit] if isinstance(v, str) else None


def describe(p, root, mode, strict):
    """The (type, data) to sign for one hook payload, or None if that event is not signed."""
    event = p.get("hook_event_name")

    def seal(role, value):
        return F.commit(root, role, value)
    who = {k: _text(p[k]) for k in ("agent_id", "agent_type") if isinstance(p.get(k), str)}
    if event == "SessionStart":
        return "session_start", {"session_id": _text(p.get("session_id")), "source": _text(p.get("source")), "project_commit": seal("cwd", p.get("cwd")),
                                 "plugin": VERSION, "mode": mode, "strict": strict, **who}
    if event == "SessionEnd":
        return "session_end", {"reason": _text(p.get("reason"))}
    if event in ("SubagentStart", "SubagentStop"):
        return ("agent_start" if event == "SubagentStart" else "agent_stop"), who
    if event not in ("PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionDenied"):
        return None
    d = {"call_id": _text(p.get("tool_use_id")), "tool": _text(p.get("tool_name")), "args_commit": seal("args", p.get("tool_input")), **who}
    if event == "PreToolUse":
        return "tool_intent", {**d, "permission_mode": _text(p.get("permission_mode"))}
    if event == "PermissionDenied":
        return "tool_denied", {**d, "ok": False, "error_commit": seal("error", p.get("reason"))}
    if type(p.get("duration_ms")) is int:
        d["duration_ms"] = p["duration_ms"]
    if event == "PostToolUse":
        r = p.get("tool_response")
        if isinstance(r, dict) and r.get("interrupted") is True:
            d["interrupted"] = True
        if isinstance(r, dict) and r.get("isAsync") is True:
            d["background"] = True
        return "tool_call", {**d, "ok": True, "result_commit": seal("result", r)}
    return "tool_call", {**d, "ok": False, "error_commit": seal("error", p.get("error")), "interrupted": p.get("is_interrupt") is True}


class Summary:
    """What a session log says, collected while it is being verified."""

    def __init__(self, path, pub=None):
        self.tools, self.failed, self.denied, self.started, self.known = {}, 0, 0, {}, set()
        self.gaps, self.signed_notes, self.agents, self.no_intent, self.first, self.last, self.start, self.ended = 0, 0, 0, 0, None, None, None, None
        self.report = F.scan(path, pub, self._see)
        self.waiting_notes = 0
        try:
            with open(path + ".gaps", "rb") as f:
                self.waiting_notes = f.read().count(b"\n")
        except OSError:
            pass

    def _see(self, i, x):
        e, d = x.entry, x.entry.get("data")
        t, d = e.get("type"), d if isinstance(d, dict) else {}
        self.first, self.last = self.first or e.get("signed_at"), e.get("signed_at")
        cid = d.get("call_id")
        if t == "session_start":
            self.start, self.ended = self.start or e, None
        elif t == "session_end":
            self.ended = d.get("reason") or "unknown"
        elif t == "agent_start":
            self.agents += 1
        elif t == "tool_intent":
            self.tools[d.get("tool")] = self.tools.get(d.get("tool"), 0) + 1
            self.started[cid] = d.get("tool")
            self.known.add(cid)
        elif t in OUTCOMES:
            if cid not in self.known:
                self.no_intent += 1
                self.tools[d.get("tool")] = self.tools.get(d.get("tool"), 0) + 1
                self.known.add(cid)
            self.started.pop(cid, None)
            self.failed += t == "tool_call" and d.get("ok") is not True
            self.denied += t == "tool_denied"
        elif t == "gap":
            n = d.get("count")
            self.gaps += n if type(n) is int and n > 0 else 1
            self.known.update(c for c in d.get("call_ids") or [] if isinstance(c, str))

    def lines(self):
        calls = sum(self.tools.values())
        out = [f"Tool calls: {calls}" + (f" ({', '.join(f'{k} {v}' for k, v in sorted(self.tools.items(), key=lambda kv: (-kv[1], str(kv[0]))))})" if calls else ""),
               f"Failed: {self.failed}", f"Denied by the permission classifier: {self.denied}", f"Subagents started: {self.agents}",
               f"Started, no outcome recorded: {len(self.started)}" + (
                   f" ({', '.join(sorted({str(v) for v in self.started.values()}))}): blocked by a permission rule, interrupted, or still running" if self.started else ""),
               f"Outcome without a signed start: {self.no_intent}",
               f"Gaps (events that happened but were not signed at the time): {self.gaps + self.waiting_notes}"
               + (f", {self.waiting_notes} of them not yet recorded in the log" if self.waiting_notes else "")]
        if self.start is None:
            out.append("WARNING: the log has no session start, so signing began part-way through the session")
        return out


def receipt(path, pub_b64, notary=None):
    s = Summary(path)
    r = s.report
    if not r.ok:
        return f"# AgentProof receipt\n\n**THE LOG DOES NOT VERIFY: {r.reason}**\n\nLog: `{path}`\n"
    check = f'--pubkey {pub_b64} --expect-head {r.head} --expect-count {r.count}'
    script = os.path.abspath(__file__)
    body = "\n".join("- " + x for x in s.lines())
    state = f"ended ({s.ended})" if s.ended else "open: this receipt covers the session up to the last entry below"
    return f"""# AgentProof receipt

Session `{os.path.basename(path)[:-6]}`, {state}

- First entry: {s.first}
- Last entry: {s.last} (this machine's clock)
{body}

**Head:** `{r.head}`
**Entries:** {r.count}
**Public key:** `{pub_b64}`
**Notary:** {notary or 'not used'}

## Check it

    agentproof verify "{path}" {check}

or, with nothing installed:

    "{sys.executable}" "{script}" verify "{path}" {check}

Keep the head and the entry count somewhere else. Without them, nobody can tell if the newest entries were cut off.

This shows which calls Claude Code reported to its hooks, in this order, signed on this machine. It does not show
that a tool did what its name says. In the default mode the key is readable by this user account, so whoever
controls the account, including an agent running in it, could rewrite this log. SECURITY.md lists what each mode proves.
"""


def transcript_calls(path, since):
    """Tool call ids Claude Code wrote to its own transcript since the log began, or None if unreadable."""
    try:
        if os.path.getsize(path) > 200 * 1024 * 1024:
            return None
        out = []
        with open(path, "rb") as f:
            for line in f:
                if b'"tool_use"' not in line:
                    continue
                try:
                    e = json.loads(line)
                    if not isinstance(e.get("timestamp"), str) or e["timestamp"][:19] < since:
                        continue
                    content = (e.get("message") or {}).get("content")
                    out += [c["id"] for c in content if isinstance(c, dict) and c.get("type") == "tool_use" and isinstance(c.get("id"), str)]
                except (ValueError, TypeError, AttributeError, KeyError):
                    continue
        return out
    except (OSError, TypeError):
        return None


def handle(store, p, mode, strict):
    """Sign one hook payload. Returns {"line": the signed entry or None, "head", "receipt_path"}."""
    session, event = p.get("session_id"), p.get("hook_event_name")
    path, entry = store.log(session), None
    if event != "Stop":
        entry = store.append(session, lambda root: [e for e in [describe(p, root, mode, strict)] if e])
    out = {"line": None if entry is None else F.entry_line(entry).decode(), "log": path}
    if event in ("Stop", "SessionEnd") and os.path.exists(path):
        calls = p.get("_transcript_calls")
        if event == "Stop" and isinstance(calls, list):
            known = Summary(path).known
            missing = [c for c in dict.fromkeys(calls) if isinstance(c, str) and c not in known]
            if missing:
                e = store.append(session, lambda root: [("gap", {"reason": "in Claude's transcript but never reached the hook",
                                                                 "count": len(missing), "call_ids": missing[:500]})])
                out["line"], out["missing"] = F.entry_line(e).decode(), len(missing)
        pub = base64.b64encode(F.ed_pub(store.seed())).decode()
        out["receipt_path"] = os.path.join(store.home, "receipts", store.name(session) + ".md")
        F.atomic_write(out["receipt_path"], receipt(path, pub).encode("utf-8", "replace"))
        tail, _ = F.last_line(path)
        out["head"] = F.parse_entry(tail).entry_hash
    return out


# ------------------------------------------------------------------------------------------------ separate signer
def _address(text):
    host, _, port = text.rpartition(":")
    if not host or not port.isdigit():
        raise F.FormatError("signer address must look like 127.0.0.1:8717")
    return host.strip("[]"), int(port)


def ask_signer(address, token, pubkey, payload, strict, timeout):
    """
    Hand the event to the signer and check its answer. The reply must be signed by the pinned key and be
    about this event, so a different program listening on the port cannot quietly swallow events.
    """
    import socket
    pub = F.check_pubkey(F.b64_strict(pubkey, 32, "signer public key"))
    with socket.create_connection(_address(address), timeout) as s:
        s.settimeout(timeout)
        s.sendall(json.dumps({"token": token, "strict": strict, "payload": payload}).encode() + b"\n")
        with s.makefile("rb") as f:
            raw = f.readline(MAX_MESSAGE)
    reply = json.loads(raw or b"{}")
    if not isinstance(reply, dict) or reply.get("ok") is not True:
        raise F.FormatError(f"signer refused: {_text(reply.get('error')) if isinstance(reply, dict) else 'no answer'}")
    if payload.get("hook_event_name") != "Stop":
        x = F.check_entry(reply.get("line"), pub)
        d = x.entry["data"]
        if payload.get("tool_use_id") is not None and d.get("call_id") != _text(payload["tool_use_id"]):
            raise F.FormatError("signer answered about a different call")
    return reply


def serve(home, listen, token_file=None):
    """Run the signer. It appends events and writes receipts. No request makes it return, or use, the key otherwise."""
    import hmac
    import socketserver
    import threading
    store = Store(home, 30.0)
    pub = base64.b64encode(F.ed_pub(store.seed())).decode()
    token_file = token_file or os.path.join(home, "token")
    if not os.path.exists(token_file):
        fd = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(base64.urlsafe_b64encode(os.urandom(24)).decode())
    with open(token_file, encoding="ascii") as f:
        token = f.read().strip()
    if len(token) < 16:
        raise F.FormatError("the token must have at least 16 characters")
    slots = threading.BoundedSemaphore(32)

    class Handler(socketserver.StreamRequestHandler):
        timeout = 20

        def handle(self):
            with slots:
                try:
                    m = F.strict_json(self.rfile.readline(MAX_MESSAGE))[0]
                    if not isinstance(m, dict) or not hmac.compare_digest(str(m.get("token")).encode(), token.encode()):
                        raise F.FormatError("bad token")
                    if not isinstance(m.get("payload"), dict):
                        raise F.FormatError("no payload")
                    reply = {"ok": True, **handle(store, m["payload"], "separate signer", m.get("strict") is True)}
                except F.FormatError as e:
                    reply = {"ok": False, "error": str(e)}
                except Exception as e:  # noqa: BLE001 - one bad request must not stop the signer
                    reply = {"ok": False, "error": type(e).__name__}
                try:
                    self.wfile.write(json.dumps(reply).encode() + b"\n")
                except OSError:
                    pass

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = os.name != "nt"       # on Windows this flag would let another program share the port
        daemon_threads = True
        request_queue_size = 64

    with Server(_address(listen), Handler) as srv:
        host, port = srv.server_address[:2]
        print(f"AgentProof signer on {host}:{port}\n  signer_pubkey  {pub}\n  signer_token   in {token_file}\n"
              f"  logs           {os.path.join(home, 'logs')}\nThe key stays in {os.path.join(home, 'key.json')}.", flush=True)
        srv.serve_forever()


# ------------------------------------------------------------------------------------------------ notary (optional)
def notarize(home, session, head, final):
    log_id, log_key = option("NOTARY_LOG_ID"), option("NOTARY_LOG_KEY")
    if not log_id or not log_key:
        return None
    path = os.path.join(home, "receipts", Store.name(session) + ".notary.json")
    try:
        with open(path, encoding="utf-8") as f:
            before = json.load(f)
        if before.get("head") == head or (not final and time.time() - before.get("t", 0) < 60):
            return None
    except (OSError, ValueError, AttributeError):
        pass
    import urllib.request
    body = json.dumps({"log_id": log_id, "log_key": log_key, "entry_sha256": head, "kind": "session_head"}).encode()
    req = urllib.request.Request(os.environ.get("AGENTPROOF_NOTARY_URL") or NOTARY, body, {"Content-Type": "application/json", "User-Agent": "agentproof-plugin"})
    with urllib.request.urlopen(req, timeout=0.8 if final else 5) as r:
        got = json.loads(r.read(100000))
    F.atomic_write(path, json.dumps({"t": time.time(), "head": head, "seq": got.get("seq"), "log_url": got.get("log_url"), "receipt": got.get("receipt")}, indent=1).encode())
    return got.get("seq")


# ------------------------------------------------------------------------------------------------ the hook
def hook():
    strict = option("STRICT").lower() in ("true", "1", "yes")
    signer, home = option("SIGNER"), default_home()
    p, event, session, say = {}, "unreadable", None, None
    try:
        p = json.loads(sys.stdin.buffer.read().decode("utf-8", "surrogatepass"))
        event, session = p["hook_event_name"], p.get("session_id")
        final = event == "SessionEnd"             # Claude Code allows about 1.5 s for this one
        if event == "Stop" and isinstance(p.get("transcript_path"), str):
            started = p.get("_since") or _log_start(home, session, signer)
            p["_transcript_calls"] = transcript_calls(p["transcript_path"], started) if started else None
        if signer:
            r = ask_signer(signer, option("SIGNER_TOKEN"), option("SIGNER_PUBKEY"), p, strict, 0.9 if final else 10)
            if event == "SessionStart" and r.get("line"):
                Store(home).append_mark(session, r["line"])
        else:
            r = handle(Store(home, 0.8 if final else 10.0), p, "hook", strict)
        if r.get("missing"):
            say = f"AgentProof: {r['missing']} tool call(s) in this session never reached the signing hook. They are listed in the log as a gap."
        elif event == "SessionStart" and p.get("source") in ("startup", "resume"):
            say = "AgentProof is signing this session. Receipt after each turn: " + os.path.join(
                "<signer home>" if signer else home, "receipts", Store.name(session) + ".md")
        if r.get("head"):
            try:
                notarize(home, session, r["head"], final)
            except Exception as e:  # noqa: BLE001
                say = say or f"AgentProof: the head hash could not be sent to the notary ({type(e).__name__}). The local log is fine."
    except Exception as e:  # noqa: BLE001 - whatever goes wrong here must never break the user's work
        why = str(e) if isinstance(e, F.FormatError) else type(e).__name__
        first = True
        try:
            first = Store(home).note_gap(session, event, why, _text(p.get("tool_use_id")) if isinstance(p, dict) else None)
        except Exception:  # noqa: BLE001
            pass
        if strict and event in ("PreToolUse", "unreadable"):
            print(f"AgentProof strict mode: this call was blocked because it could not be signed ({why}).", file=sys.stderr)
            return 2
        if first:
            say = f"AgentProof: GAP. A {event} event could not be signed ({why}). Your work continues; the gap will be recorded."
    if say:
        sys.stdout.write(json.dumps({"systemMessage": say}))
    return 0


def _log_start(home, session, signer):
    """When signing began for this session, as YYYY-MM-DDTHH:MM:SS."""
    path = os.path.join(home, "logs", Store.name(session) + (".since" if signer else ".jsonl"))
    try:
        with open(path, "rb") as f:
            line = f.readline(MAX_MESSAGE)
        return line.decode()[:19] if signer else json.loads(line)["signed_at"][:19]
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _append_mark(self, session, line):
    path = os.path.join(self.home, "logs", self.name(session) + ".since")
    if not os.path.exists(path):
        F.atomic_write(path, json.loads(line)["signed_at"].encode())


Store.append_mark = _append_mark


# ------------------------------------------------------------------------------------------------ command line
def main(argv=None):
    import argparse
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["hook"]:
        return hook()
    ap = argparse.ArgumentParser(prog="agentproof_session.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify")
    v.add_argument("log")
    v.add_argument("--pubkey", required=True)
    v.add_argument("--expect-head")
    v.add_argument("--expect-count", type=int)
    r = sub.add_parser("receipt")
    r.add_argument("log")
    o = sub.add_parser("open")
    o.add_argument("log")
    o.add_argument("entry", type=int, help="entry number, counting from 0")
    o.add_argument("role", choices=["args", "result", "error", "cwd"])
    k = sub.add_parser("pubkey")
    s = sub.add_parser("signer")
    s.add_argument("--home", required=True, help="a folder only the signer's user can read")
    s.add_argument("--listen", default="127.0.0.1:8717")
    s.add_argument("--token-file")
    for x in (r, o, k):
        x.add_argument("--home", default=default_home())
    a = ap.parse_args(argv)
    try:
        if a.cmd == "signer":
            return serve(a.home, a.listen, a.token_file)
        if a.cmd == "pubkey":
            print(base64.b64encode(F.ed_pub(Store(a.home).seed())).decode())
            return 0
        if a.cmd == "receipt":
            print(receipt(os.path.abspath(a.log), base64.b64encode(F.ed_pub(Store(a.home).seed())).decode()))
            return 0
        if a.cmd == "open":
            found = []
            F.scan(a.log, None, lambda i, x: found.append(x.entry["data"]) if i == a.entry else None)
            stored = found and isinstance(found[0], dict) and found[0].get("project_commit" if a.role == "cwd" else a.role + "_commit")
            if not stored:
                raise F.FormatError(f"entry {a.entry} has no {a.role} commitment")
            print(F.open_commitment(F.commitment_root(Store(a.home).seed()), a.role, stored))
            return 0
        pub = F.check_pubkey(F.b64_strict(a.pubkey, 32, "--pubkey"))
        s = Summary(a.log, pub)
        rep = s.report
        why = rep.reason
        if rep.ok and a.expect_count is not None and rep.count != a.expect_count:
            why = f"expected {a.expect_count} entries, found {rep.count}: entries were removed or added"
        elif rep.ok and a.expect_head and rep.head != a.expect_head:
            why = f"expected head {a.expect_head}, found {rep.head}: entries were removed or added"
        if why:
            print("FAIL: " + why)
            return 1
        print(f"OK: {rep.count} entries verified, chain intact; head {rep.head}")
        if not a.expect_head and a.expect_count is None:
            print("    (no --expect-head or --expect-count, so removal of the newest entries cannot be ruled out)")
        for line in s.lines():
            print("  " + line)
        return 0
    except KeyboardInterrupt:
        return 0
    except (F.FormatError, OSError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
