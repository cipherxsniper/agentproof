"""Every verifier in this repo must give the answer in test-vectors/manifest.json, with and without `cryptography`."""
import base64
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agentproof import verify_against_anchor, verify_chain_history, verify_log

ROOT = Path(__file__).resolve().parent.parent
V = ROOT / "test-vectors"
VECTORS = json.loads((V / "manifest.json").read_text(encoding="utf-8"))["vectors"]


def test_manifest_covers_every_file():
    assert {v["file"] for v in VECTORS} == {p.name for p in V.glob("*.jsonl")}
    assert len(VECTORS) > 60


@pytest.mark.parametrize("v", VECTORS, ids=lambda v: f"{v['file']}-{v['check']}")
def test_library(v):
    p, pub = V / v["file"], base64.b64decode(v["pubkey"])
    if v["check"] == "log":
        ok, msg = verify_log(p, pubkey_bytes=pub)
    elif v["check"] == "expect":
        assert verify_log(p, pubkey_bytes=pub)[0], "valid on its own, which is why the expected values matter"
        ok, msg = verify_log(p, pubkey_bytes=pub, expected_head=v["expected_head"], expected_count=v["expected_count"])
    elif v["check"] == "anchor":
        ok, msg = verify_against_anchor(p, v["anchor"], pubkey_bytes=pub)
    else:
        ok, msg = verify_chain_history(p, pubkey_bytes=pub)
    assert ok is v["valid"], (v["note"], msg)


# The eval tool and the plugin run as separate programs, so they are loaded from their own files.
RUN = """
import base64, importlib.util, json, sys
spec = importlib.util.spec_from_file_location("m", sys.argv[1]); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
out = []
for v in json.load(open(sys.argv[2] + "/manifest.json", encoding="utf-8"))["vectors"]:
    r = m.scan(sys.argv[2] + "/" + v["file"], base64.b64decode(v["pubkey"]))
    ok = r.ok and (v["check"] != "expect" or (r.head == v["expected_head"] and r.count == v["expected_count"]))
    out.append([v["file"], v["check"], ok, v["valid"], r.reason])
print(json.dumps([m.BACKEND, out]))
"""


@pytest.mark.parametrize("backend", ["cryptography", "pure-python"])
@pytest.mark.parametrize("program", ["tools/agentproof_eval.py", "plugins/agentproof/scripts/agentproof_format.py"])
def test_standalone_programs(program, backend):
    env = dict(os.environ)
    env.pop("AGENTPROOF_PURE_PYTHON", None)
    if backend == "pure-python":
        env["AGENTPROOF_PURE_PYTHON"] = "1"
    r = subprocess.run([sys.executable, "-c", RUN, str(ROOT / program), str(V)], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    got_backend, rows = json.loads(r.stdout)
    assert got_backend == backend
    wrong = [x for x in rows if x[1] in ("log", "expect") and x[2] is not x[3]]
    assert not wrong, wrong
