"""
Run with plain `python tests/standalone_check.py`, with nothing installed: no pytest, no cryptography.
Checks the eval tool and the plugin's format module against test-vectors/, then a sign and verify round trip,
then the plugin's hooks end to end.
"""
import base64
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
V = ROOT / "test-vectors"


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def main():
    if importlib.util.find_spec("cryptography"):
        os.environ["AGENTPROOF_PURE_PYTHON"] = "1"
    vectors = [v for v in json.loads((V / "manifest.json").read_text(encoding="utf-8"))["vectors"] if v["check"] == "log"]
    for program in ("tools/agentproof_eval.py", "plugins/agentproof/scripts/agentproof_format.py"):
        m = load(ROOT / program)
        assert m.BACKEND == "pure-python", m.BACKEND
        wrong = [v["file"] for v in vectors if m.scan(V / v["file"], base64.b64decode(v["pubkey"])).ok is not v["valid"]]
        assert not wrong, (program, wrong)
        print(f"{program}: {len(vectors)} vectors agree ({m.BACKEND})")

    with tempfile.TemporaryDirectory() as d:
        env = dict(os.environ, AGENTPROOF_HOME=str(Path(d) / "home"))
        tool = [sys.executable, str(ROOT / "tools" / "agentproof_eval.py")]
        subprocess.run(tool + ["sign", "--claim", "x", "--field", "n=1", "--dir", d], env=env, check=True, capture_output=True)
        out = subprocess.run(tool + ["verify", "--dir", d], env=env, check=True, capture_output=True, text=True).stdout
        assert "1 entries verified" in out
        print("eval tool: sign and verify round trip")

    hooks = ROOT / "tests" / "plugin_hooks_check.py"
    if hooks.exists():
        subprocess.run([sys.executable, str(hooks)], check=True)
    print("ALL STANDALONE CHECKS PASS")


if __name__ == "__main__":
    main()
