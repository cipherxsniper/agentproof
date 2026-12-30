"""
End-to-end checks of the Claude Code plugin's hooks, run exactly as hooks.json runs them. Standard library only:
`python tests/plugin_hooks_check.py`, or through pytest (test_plugin_hooks.py).
"""
import base64
import hashlib
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "plugins" / "agentproof"
SCRIPT = PLUGIN / "scripts" / "agentproof_session.py"
SECRET = "hunter2-SECRET-value"


def bash():
    if os.name != "nt":
        return shutil.which("bash")
    git = shutil.which("git")          # not System32's bash.exe, which is WSL
    for base in ([Path(git).resolve().parents[i] for i in (1, 2)] if git else []) + [Path("C:/Program Files/Git")]:
        if (base / "bin" / "bash.exe").exists():
            return str(base / "bin" / "bash.exe")
    return None


class Session:
    def __init__(self, d, name="s-1", **options):
        self.d, self.name = Path(d), name
        self.home = self.d / "ap home"               # a space, as in many Windows user folders
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE", "AGENTPROOF"))}
        self.env.update(CLAUDE_PLUGIN_ROOT=str(PLUGIN), CLAUDE_PLUGIN_OPTION_HOME=str(self.home), AGENTPROOF_PYTHON=sys.executable)
        self.env.update({"CLAUDE_PLUGIN_OPTION_" + k: v for k, v in options.items()})
        self.log = self.home / "logs" / f"{name}.jsonl"

    def start(self, event, through_shell=False, **fields):
        p = {"session_id": self.name, "cwd": "/home/x/" + SECRET, "hook_event_name": event, **fields}
        if through_shell:
            hook = json.loads((PLUGIN / "hooks" / "hooks.json").read_text())["hooks"][event][0]["hooks"][0]
            cmd = [bash(), "-c", hook["command"]]
        else:
            cmd = [sys.executable, "-I", "-S", str(SCRIPT), "hook"]
        q = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.env)
        q.stdin.write(json.dumps(p).encode())
        q.stdin.close()
        q.stdin = None
        return q

    def fire(self, event, **fields):
        q = self.start(event, **fields)
        out, err = q.communicate(timeout=60)
        return q.returncode, out.decode(), err.decode()

    def call(self, i, ok=True, tool="Bash", **extra):
        f = {"tool_name": tool, "tool_use_id": f"toolu_{i}", "tool_input": {"command": f"login --password {SECRET}"}, **extra}
        a = self.fire("PreToolUse", permission_mode="default", **f)
        b = self.fire("PostToolUse", tool_response={"stdout": SECRET}, duration_ms=5, **f) if ok else \
            self.fire("PostToolUseFailure", error="Exit code 1 " + SECRET, is_interrupt=False, duration_ms=5, **f)
        return a, b

    def entries(self):
        return [json.loads(x) for x in self.log.read_bytes().splitlines()]

    def types(self):
        return [e["type"] for e in self.entries()]

    def cli(self, *args):
        r = subprocess.run([sys.executable, str(SCRIPT), *map(str, args)], capture_output=True, text=True, env=self.env, timeout=60)
        return r.returncode, r.stdout + r.stderr

    def pub(self):
        return (self.home / "pubkey.txt").read_text().strip()

    def verify(self, *extra):
        return self.cli("verify", self.log, "--pubkey", self.pub(), *extra)


def check_whole_session_as_claude_code_runs_it(d):
    s = Session(d)
    if not bash():
        print("  (no bash here: ran the script directly instead)")
    sh = bool(bash())
    rc, out, err = s.fire("SessionStart", through_shell=sh, source="startup")
    assert rc == 0 and "is signing this session" in json.loads(out)["systemMessage"], (rc, out, err)
    f = {"tool_name": "Bash", "tool_input": {"command": SECRET}}
    who = {"agent_id": "a1", "agent_type": "Explore"}
    for event, fields in [("PreToolUse", {**f, "tool_use_id": "t1"}), ("PostToolUse", {**f, "tool_use_id": "t1", "tool_response": {"stdout": SECRET}}),
                          ("PreToolUse", {**f, "tool_use_id": "t2"}), ("PostToolUseFailure", {**f, "tool_use_id": "t2", "error": SECRET, "is_interrupt": True}),
                          ("SubagentStart", who), ("PreToolUse", {**f, **who, "tool_use_id": "t3"}),
                          ("PostToolUse", {**f, **who, "tool_use_id": "t3", "tool_response": "x"}), ("SubagentStop", who),
                          ("PreToolUse", {**f, "tool_use_id": "t4"}), ("PermissionDenied", {**f, "tool_use_id": "t4", "reason": SECRET}),
                          ("PreToolUse", {**f, "tool_use_id": "t5"})]:
        got = s.fire(event, through_shell=sh, **fields)
        assert got == (0, "", ""), (event, got)
    assert s.fire("Stop", through_shell=sh)[0] == 0 and s.fire("SessionEnd", through_shell=sh, reason="other")[0] == 0
    assert s.types() == ["session_start", "tool_intent", "tool_call", "tool_intent", "tool_call", "agent_start", "tool_intent", "tool_call",
                         "agent_stop", "tool_intent", "tool_denied", "tool_intent", "session_end"]
    e = s.entries()
    assert e[2]["data"]["ok"] is True and e[4]["data"]["ok"] is False and e[4]["data"]["interrupted"] is True
    assert e[7]["data"]["agent_id"] == "a1" and e[10]["data"]["ok"] is False
    receipt = (s.home / "receipts" / "s-1.md").read_text(encoding="utf-8")
    for want in ("Tool calls: 5", "Failed: 1", "Denied by the permission classifier: 1", "Subagents started: 1", "Started, no outcome recorded: 1", "ended (other)", s.pub()):
        assert want in receipt, (want, receipt)
    # The exact command printed on the receipt works, needs only the public key, and fails after tampering.
    m = re.search(r"verify (\".*?\") --pubkey (\S+) --expect-head (\S+) --expect-count (\d+)", receipt)
    args = ["verify", m[1].strip('"'), "--pubkey", m[2], "--expect-head", m[3], "--expect-count", m[4]]
    (s.home / "key.json").rename(s.home / "key.away")
    rc, out = s.cli(*args)
    assert rc == 0 and "13 entries verified" in out, out
    good = s.log.read_bytes()
    for bad in (good.replace(b'"ok": false', b'"ok": true', 1), good[:good.rstrip().rindex(b"\n") + 1], b"".join(good.splitlines(True)[1:])):
        s.log.write_bytes(bad)
        rc, out = s.cli(*args)
        assert rc == 1 and out.startswith("FAIL"), out


def check_nothing_raw_is_stored(d):
    s = Session(d)
    s.fire("SessionStart", source="startup")
    s.call(1)
    s.call(2, ok=False)
    s.fire("PermissionDenied", tool_name="Bash", tool_use_id="t9", tool_input={"a": SECRET}, reason=SECRET)
    s.fire("Stop", last_assistant_message=SECRET)
    s.fire("SessionEnd", reason="other")
    plain = [hashlib.sha256(x).hexdigest().encode() for x in (SECRET.encode(), json.dumps({"stdout": SECRET}).encode())]
    n = 0
    for f in s.home.rglob("*"):
        if f.is_file():
            n += 1
            assert not any(x in f.read_bytes() for x in [SECRET.encode()] + plain), f
    assert n >= 5
    # One value can still be revealed later, on purpose.
    rc, opening = s.cli("open", s.log, 1, "args", "--home", s.home)
    assert rc == 0, opening
    sys.path.insert(0, str(ROOT / "plugins" / "agentproof" / "scripts"))
    import agentproof_format as F
    stored = s.entries()[1]["data"]["args_commit"]
    assert F.check_commitment(stored, "args", {"command": f"login --password {SECRET}"}, opening.strip())
    assert not F.check_commitment(stored, "args", {"command": "something else"}, opening.strip())


def check_parallel_calls_never_fork_or_drop(d, n=24):
    s = Session(d)                                    # no key and no log yet: the worst moment to start
    f = {"tool_name": "Bash", "tool_input": {"x": 1}}
    qs = [s.start("PreToolUse", tool_use_id=f"p{i}", **f) for i in range(n)]
    for q in qs:
        assert q.communicate(timeout=60)[0] == b"" and q.returncode == 0
    qs = [s.start("PostToolUse", tool_use_id=f"p{i}", tool_response="", **f) for i in range(n)]
    for q in qs:
        assert q.communicate(timeout=60)[0] == b"" and q.returncode == 0
    rc, out = s.verify("--expect-count", 2 * n)
    assert rc == 0 and f"Tool calls: {n} " in out and "no outcome recorded: 0" in out, out
    ids = [(e["type"], e["data"]["call_id"]) for e in s.entries()]
    assert len(set(ids)) == 2 * n


def check_failure_lets_work_continue_and_shows_the_gap(d):
    s = Session(d)
    s.call(1)
    key = (s.home / "key.json").read_bytes()
    (s.home / "key.json").write_bytes(b"{broken")
    (rc, out, _), (rc2, out2, _) = s.call(2)
    assert rc == rc2 == 0
    assert "GAP" in json.loads(out)["systemMessage"] and out2 == ""       # said once, not on every call
    (s.home / "key.json").write_bytes(key)
    s.call(3)
    s.fire("Stop")
    gap = [e["data"] for e in s.entries() if e["type"] == "gap"]
    assert len(gap) == 1 and gap[0]["count"] == 2
    notes = s.home / "logs" / gap[0]["notes_file"]
    assert hashlib.sha256(notes.read_bytes()).hexdigest() == gap[0]["notes_sha256"]
    rc, out = s.verify()
    assert rc == 0 and "signed at the time): 2" in out, out


def check_strict_mode_blocks_only_what_cannot_be_signed(d):
    s = Session(d, STRICT="true")
    assert s.call(1)[0] == (0, "", "")
    (s.home / "key.json").write_bytes(b"{broken")
    rc, _, err = s.fire("PreToolUse", tool_name="Bash", tool_use_id="x", tool_input={})
    assert rc == 2 and "blocked because it could not be signed" in err
    assert s.fire("PostToolUse", tool_name="Bash", tool_use_id="x", tool_input={}, tool_response="")[0] == 0    # it already ran


def check_a_tampered_log_is_not_silently_extended(d):
    s = Session(d, STRICT="true")
    s.call(1)
    b = s.log.read_bytes()
    s.log.write_bytes(b.replace(b'"ok": true', b'"ok":  true'))
    rc, _, err = s.fire("PreToolUse", tool_name="Bash", tool_use_id="x", tool_input={})
    assert rc == 2, err


def check_torn_last_line_is_set_aside_and_signed(d):
    s = Session(d)
    s.call(1)
    b = s.log.read_bytes()
    s.log.write_bytes(b[:-40])
    s.call(2)
    assert "log_recovered" in s.types() and s.verify()[0] == 0
    assert list((s.home / "logs").glob("*.damaged-*"))


def check_calls_that_skipped_the_hook_are_reported(d):
    s = Session(d)
    s.fire("SessionStart", source="startup")
    s.call(1)
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(time.time() + 2))
    t = Path(d) / "transcript.jsonl"
    t.write_text("".join(json.dumps({"type": "assistant", "timestamp": ts, "message": {"content": [{"type": "tool_use", "id": i, "name": "Bash", "input": {}}]}}) + "\n"
                         for i, ts in [("toolu_1", stamp), ("toolu_unsigned", stamp), ("toolu_before", "2020-01-01T00:00:00.000Z")]))
    rc, out, _ = s.fire("Stop", transcript_path=str(t))
    assert rc == 0 and "1 tool call(s)" in json.loads(out)["systemMessage"], out
    gap = [e["data"] for e in s.entries() if e["type"] == "gap"]
    assert [g["call_ids"] for g in gap] == [["toolu_unsigned"]]
    assert s.fire("Stop", transcript_path=str(t))[1] == ""                # reported once


def check_separate_signer(d):
    signer_home = Path(d) / "signer"
    with socket.socket() as x:
        x.bind(("127.0.0.1", 0))
        port = x.getsockname()[1]
    srv = subprocess.Popen([sys.executable, str(SCRIPT), "signer", "--home", str(signer_home), "--listen", f"127.0.0.1:{port}"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        banner = [srv.stdout.readline() for _ in range(5)]
        pub, token = banner[1].split()[1], (signer_home / "token").read_text()
        assert token not in "".join(banner)
        s = Session(d, SIGNER=f"127.0.0.1:{port}", SIGNER_TOKEN=token, SIGNER_PUBKEY=pub, STRICT="true")
        s.fire("SessionStart", source="startup")
        assert s.call(1) == ((0, "", ""), (0, "", ""))
        assert s.fire("Stop")[0] == 0
        assert not (s.home / "key.json").exists() and not s.log.exists(), "nothing to steal on the client side"
        log = signer_home / "logs" / "s-1.jsonl"
        rc, out = s.cli("verify", log, "--pubkey", pub)
        assert rc == 0 and "3 entries verified" in out, out
        assert SECRET.encode() not in log.read_bytes()
        # No request gets the key, and a wrong token gets nothing.
        seed = bytes(json.loads((signer_home / "key.json").read_text())["secret"])
        for msg in ({"token": token, "payload": {"hook_event_name": "key"}}, {"token": token, "get": "key"}, {"token": "no", "payload": {}}, [], 5):
            with socket.create_connection(("127.0.0.1", port), 10) as c:
                c.sendall(json.dumps(msg).encode() + b"\n")
                r = c.makefile("rb").read()
            assert not any(x in r for x in (seed, seed.hex().encode(), base64.b64encode(seed), json.dumps(list(seed)).encode()))
        assert len(log.read_bytes().splitlines()) == 3
        # An impostor with another key on that port is refused.
        other = base64.b64encode(bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")).decode()
        s.env["CLAUDE_PLUGIN_OPTION_SIGNER_PUBKEY"] = other
        assert s.fire("PreToolUse", tool_name="Bash", tool_use_id="z", tool_input={})[0] == 2
        s.env["CLAUDE_PLUGIN_OPTION_SIGNER_PUBKEY"] = pub
    finally:
        srv.kill()
        srv.wait()
        srv.stdout.close()
    assert s.fire("PreToolUse", tool_name="Bash", tool_use_id="y", tool_input={})[0] == 2      # signer gone, strict


def check_notary_gets_the_head_hash_and_nothing_else(d):
    got = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            body = b'{"ok": true, "seq": 7}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}/append"
        off = Session(Path(d) / "off")
        off.env["AGENTPROOF_NOTARY_URL"] = url
        off.call(1)
        off.fire("Stop")
        assert got == [], "off by default"
        on = Session(Path(d) / "on", NOTARY_LOG_ID="L", NOTARY_LOG_KEY="K")
        on.env["AGENTPROOF_NOTARY_URL"] = url
        on.call(1)
        on.fire("Stop")
        assert got == [{"log_id": "L", "log_key": "K", "entry_sha256": on.entries()[-1]["entry_hash"], "kind": "session_head"}], got
    finally:
        srv.shutdown()
        srv.server_close()


def check_odd_input_never_breaks_the_user(d):
    s = Session(d)
    for raw in (b"", b"not json", b"[]", b"5", b"{}", b'{"hook_event_name": "PreToolUse"}', b'{"hook_event_name": 5, "session_id": []}',
                b'{"hook_event_name": "PreToolUse", "session_id": "../../evil", "tool_input": "\\ud800", "tool_name": 7}',
                b'{"hook_event_name": "PostToolUse", "session_id": "s-1", "tool_response": NaN}', b"\xff\xfe"):
        r = subprocess.run([sys.executable, "-I", "-S", str(SCRIPT), "hook"], input=raw, capture_output=True, env=s.env, timeout=60)
        assert r.returncode == 0 and b"Traceback" not in r.stderr, (raw, r)
    assert not [f for f in Path(d).rglob("*evil*")]


CHECKS = [v for k, v in sorted(globals().items()) if k.startswith("check_")]


def measure(n=15):
    def ms(f):
        t = []
        for i in range(n):
            a = time.perf_counter()
            f(i)
            t.append((time.perf_counter() - a) * 1000)
        t.sort()
        return f"median {t[len(t) // 2]:.0f} ms, slowest {t[-1]:.0f} ms"
    with tempfile.TemporaryDirectory() as d:
        s = Session(d)
        f = {"tool_name": "Bash", "tool_input": {"command": "x" * 200}}
        s.fire("PreToolUse", tool_use_id="w", **f)
        print("bare python start      ", ms(lambda i: subprocess.run([sys.executable, "-I", "-S", "-c", "0"])))
        print("hook, script only      ", ms(lambda i: s.fire("PreToolUse", tool_use_id=str(i), **f)))
        if bash():
            print("hook, as hooks.json runs", ms(lambda i: s.fire("PreToolUse", through_shell=True, tool_use_id=f"s{i}", **f)))


def main():
    if "--latency" in sys.argv:
        return measure()
    for c in CHECKS:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) if sys.version_info >= (3, 10) else tempfile.TemporaryDirectory() as d:
            c(d)
        print("  ok", c.__name__[6:].replace("_", " "))
    print(f"plugin hooks: {len(CHECKS)} checks pass")


if __name__ == "__main__":
    main()
