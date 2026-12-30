"""
Copy agentproof/_format.py into the two programs that must run without installing anything:
the single-file eval tool and the Claude Code plugin.

    python tools/sync_format.py           write the copies (the old file is kept as .bak_<time>)
    python tools/sync_format.py --check   exit 1 if a copy has drifted
"""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "agentproof" / "_format.py"
EMBEDDED = ROOT / "tools" / "agentproof_eval.py"
COPIED = ROOT / "plugins" / "agentproof" / "scripts" / "agentproof_format.py"
BEGIN = "# >>> agentproof/_format.py, copied by tools/sync_format.py. Do not edit here.\n"
END = "# <<< end of agentproof/_format.py\n"


def wanted():
    src = SOURCE.read_text(encoding="utf-8")
    out = {COPIED: "# Copied from agentproof/_format.py by tools/sync_format.py. Do not edit here.\n" + src}
    old = EMBEDDED.read_text(encoding="utf-8")
    a, b = old.index(BEGIN) + len(BEGIN), old.index(END)
    out[EMBEDDED] = old[:a] + src + old[b:]
    return out


def main():
    bad = 0
    for path, text in wanted().items():
        if path.exists() and path.read_text(encoding="utf-8") == text:
            continue
        if "--check" in sys.argv:
            print(f"{path.relative_to(ROOT)} differs from agentproof/_format.py: run python tools/sync_format.py")
            bad = 1
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            path.with_name(f"{path.name}.bak_{time.strftime('%Y%m%d%H%M%S')}").write_bytes(path.read_bytes())
        path.write_bytes(text.encode("utf-8"))
        print(f"wrote {path.relative_to(ROOT)}")
    return bad


if __name__ == "__main__":
    sys.exit(main())
