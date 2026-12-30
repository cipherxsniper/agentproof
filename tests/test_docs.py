"""The documents must not promise what the code does not do."""
import re
from pathlib import Path

import agentproof
from agentproof import cli

ROOT = Path(__file__).resolve().parent.parent
DOCS = ["README.md", "SECURITY.md", "SPEC.md", "plugins/agentproof/README.md", "plugins/agentproof/skills/agentproof/SKILL.md"]


def text(p):
    return (ROOT / p).read_text(encoding="utf-8")


def test_no_document_says_every_deletion_is_caught():
    for p in DOCS + ["agentproof/core.py", "agentproof/cli.py", "agentproof/__init__.py"]:
        for bad in ("always catch", "always be caught", "any edit, deletion", "Editing, deleting,", "unbreakable", "impossible to"):
            assert bad not in text(p), (p, bad)
    for p in ("README.md", "SECURITY.md"):
        assert "Removing the newest entries" in text(p)


def test_every_command_and_option_in_the_docs_exists(capsys):
    for p in DOCS:
        for line in re.findall(r"^\s*agentproof ([a-z]+ .*|[a-z]+)$", text(p), re.M):
            words = line.split("#")[0].split()
            try:
                cli.main([words[0], "--help"])
            except SystemExit as e:
                assert e.code == 0, line
            usage = capsys.readouterr().out
            for opt in [w for w in words if w.startswith("--")]:
                assert opt in usage, (p, line, opt)


def test_every_name_in_the_readme_api_list_exists():
    block = text("README.md").split("## Public API")[1].split("```")[1]
    for name in re.findall(r"^([A-Za-z_]+)", block, re.M):
        if name != "text":
            assert hasattr(agentproof, name), name


def test_files_and_tests_named_in_the_docs_exist():
    for p in DOCS:
        for t in re.findall(r"`(test_[a-z0-9_]+\.py)`", text(p)):
            assert (ROOT / "tests" / t).exists(), (p, t)
        for link in re.findall(r"\]\((?!http|#)([^)#]+)", re.sub(r"```.*?```", "", text(p), flags=re.S)):
            assert ((ROOT / p).parent / link).exists(), (p, link)
