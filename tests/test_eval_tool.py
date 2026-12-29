import json, os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
CLI = [sys.executable, str(HERE / "tools" / "agentproof_eval.py")]


def run(args, cwd, env):
    return subprocess.run(CLI + args, cwd=cwd, env=env, capture_output=True, text=True)


def test_eval_roundtrip():
    with tempfile.TemporaryDirectory() as d:
        env = dict(os.environ, AGENTPROOF_KEYFILE=str(Path(d) / "key.json"))
        (Path(d) / "out.jsonl").write_text('{"ok": true}\n')
        assert run(["sign", "--claim", "t1", "--field", "right=3", "--field", "n=5", "--file", "out.jsonl"], d, env).returncode == 0
        assert run(["sign", "--claim", "t2 failed", "--field", "right=0"], d, env).returncode == 0
        r = run(["verify"], d, env); assert r.returncode == 0 and "2 entries verified" in r.stdout, r.stdout
        chain = Path(d) / "exam_chain.jsonl"; good = chain.read_text()
        chain.write_text(good.replace('"right": 0', '"right": 9')); assert run(["verify"], d, env).returncode == 1
        lines = good.splitlines(); chain.write_text(lines[1] + "\n" + lines[0] + "\n"); assert run(["verify"], d, env).returncode == 1
        chain.write_text(lines[0] + "\n"); assert run(["verify"], d, env).returncode == 0   # truncating the tail still verifies the head
        chain.write_text(good)
        other = dict(env, AGENTPROOF_KEYFILE=str(Path(d) / "other.json"))
        pub2 = Path(d) / "p2"; pub2.mkdir()
        run(["sign", "--claim", "x", "--dir", str(pub2)], d, other)
        wrong = (pub2 / "pubkey.txt").read_text().strip()
        assert run(["verify", "--pubkey", wrong], d, env).returncode == 1
        b = run(["badge", "me/m"], d, env); assert "verify-model/?repo=me/m" in b.stdout
        assert "0.1.1" in run(["--version"], d, env).stdout


if __name__ == "__main__":
    test_eval_roundtrip()
    print("ALL TESTS PASS")
