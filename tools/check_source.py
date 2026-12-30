"""Compile every Python file and report functions or methods defined twice in the same scope."""
import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def duplicates(tree):
    for scope in ast.walk(tree):
        body = getattr(scope, "body", None)
        if not isinstance(body, list):
            continue
        seen = {}
        for n in body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                overload = any(isinstance(d, ast.Attribute) and d.attr in ("setter", "getter", "deleter") for d in n.decorator_list)
                if n.name in seen and not overload:
                    yield n.name, seen[n.name], n.lineno
                seen[n.name] = n.lineno


def main():
    bad = 0
    files = [p for p in ROOT.rglob("*.py") if not {".git", "build", "dist"} & set(p.relative_to(ROOT).parts)]
    for p in files:
        src = p.read_text(encoding="utf-8")
        compile(src, str(p), "exec")
        for name, a, b in duplicates(ast.parse(src)):
            print(f"{p.relative_to(ROOT)}: {name} defined on line {a} and again on line {b}")
            bad += 1
    print(f"{len(files)} files compile, {bad} duplicate definitions")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
