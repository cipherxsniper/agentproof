"""Finding 19: parallel signs must all succeed, and the tool must agree with the library."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agentproof import verify_log
from helpers import FIXTURES, keypair, lines_of, v1_line

ROOT = Path(__file__).resolve().parent.parent
TOOL = [sys.executable, str(ROOT / "tools" / "agentproof_eval.py")]


@pytest.fixture(params=["cryptography", "pure-python"])
def env(request, tmp_path):
    e = dict(os.environ, AGENTPROOF_HOME=str(tmp_path / "home"))
    for k in ("AGENTPROOF_SIGNING_KEY", "AGENTPROOF_KEYFILE", "AGENTPROOF_PURE_PYTHON"):
        e.pop(k, None)
    if request.param == "pure-python":
        e["AGENTPROOF_PURE_PYTHON"] = "1"
    assert request.param in subprocess.run(TOOL + ["--version"], env=e, capture_output=True, text=True).stdout
    return e


def run(env, *a):
    return subprocess.run(TOOL + [str(x) for x in a], env=env, capture_output=True, text=True)


def test_f19_twelve_parallel_signs_with_no_key_yet(env, tmp_path):
    d = tmp_path / "repo"
    ps = [subprocess.Popen(TOOL + ["sign", "--claim", f"c{i}", "--dir", str(d)], env=env, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, text=True) for i in range(12)]
    out = [(p.communicate()[1], p.returncode) for p in ps]
    assert all(rc == 0 for _, rc in out), out
    r = run(env, "verify", "--dir", d)
    assert r.returncode == 0 and "12 entries verified" in r.stdout, r.stdout + r.stderr
    assert {json.loads(x)["data"]["claim"] for x in lines_of(d / "exam_chain.jsonl")} == {f"c{i}" for i in range(12)}
    import base64
    ok, msg = verify_log(d / "exam_chain.jsonl", pubkey_bytes=base64.b64decode((d / "pubkey.txt").read_text()))
    assert ok, msg
    assert not list(d.glob("*.tmp-*")) and not list((tmp_path / "home").glob("*.tmp-*"))


def test_f19_bad_pubkey_and_missing_files_are_clean_errors(env, tmp_path):
    d = tmp_path / "repo"
    r = run(env, "verify", "--dir", d)
    assert r.returncode == 2 and "Traceback" not in r.stderr
    assert run(env, "sign", "--claim", "x", "--dir", d).returncode == 0
    for bad in ("nope", "AAAA", "é"):
        r = run(env, "verify", "--dir", d, "--pubkey", bad)
        assert r.returncode == 2 and "Traceback" not in r.stderr, r.stderr


def test_the_tool_still_verifies_and_extends_a_v1_chain(env, tmp_path):
    raw, _ = keypair()
    d = tmp_path / "repo"
    d.mkdir()
    (d / "exam_chain.jsonl").write_text(v1_line(raw, "model.exam_result", {"claim": "old", "n": 5})[0] + "\n")
    import base64
    env["AGENTPROOF_SIGNING_KEY"] = base64.b64encode(raw).decode()
    r = run(env, "sign", "--claim", "new", "--dir", d)
    assert r.returncode == 0, r.stderr
    r = run(env, "verify", "--dir", d)
    assert r.returncode == 0 and "2 entries verified" in r.stdout
    pub = (FIXTURES / "v1_live" / "exam_pubkey.txt").read_text().split()[0]
    live = tmp_path / "live"
    live.mkdir()
    (live / "exam_chain.jsonl").write_bytes((FIXTURES / "v1_live" / "exam_chain.jsonl").read_bytes())
    r = run(env, "verify", "--dir", live, "--pubkey", pub)
    assert r.returncode == 0 and "11 entries verified" in r.stdout, r.stdout + r.stderr


def test_expected_head_and_count(env, tmp_path):
    d = tmp_path / "repo"
    for c in "ab":
        run(env, "sign", "--claim", c, "--dir", d)
    p = d / "exam_chain.jsonl"
    head = json.loads(lines_of(p)[-1])["entry_hash"]
    assert run(env, "verify", "--dir", d, "--expect-head", head, "--expect-count", 2).returncode == 0
    p.write_bytes(lines_of(p)[0] + b"\n")
    assert run(env, "verify", "--dir", d, "--expect-head", head).returncode == 1
    assert run(env, "verify", "--dir", d, "--expect-count", 2).returncode == 1


def test_copies_of_the_format_module_have_not_drifted():
    r = subprocess.run([sys.executable, str(ROOT / "tools" / "sync_format.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
