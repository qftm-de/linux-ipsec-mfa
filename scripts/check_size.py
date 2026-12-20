#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 René Döring
"""Prüft die Zeilengrenzen für Python-Dateien, Funktionen und Klassen."""

import ast
import sys
from pathlib import Path

SOURCE_LIMIT = 400
TEST_LIMIT = 600
FUNCTION_LIMIT = 50
CLASS_LIMIT = 200
ROOTS = ("linux_ipsec_mfa", "tests", "scripts", "lab")


def check_file(path: Path, limit: int) -> list[str]:
    source = path.read_bytes()
    lines = len(source.splitlines())
    if lines > limit:
        return [f"{path}: {lines} Zeilen (Grenze {limit}), aufteilen nach Verantwortung"]
    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as error:
        return [f"{path}:{error.lineno}: Syntaxfehler"]

    problems = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            continue
        maximum = CLASS_LIMIT if isinstance(node, ast.ClassDef) else FUNCTION_LIMIT
        length = node.end_lineno - node.lineno + 1
        if length > maximum:
            problems.append(
                f"{path}:{node.lineno}: {node.name} hat {length} Zeilen (Grenze {maximum})"
            )
    return problems


def check(root: Path) -> list[str]:
    problems = []
    for name in ROOTS:
        for path in sorted((root / name).rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            limit = TEST_LIMIT if name == "tests" or path.name.startswith("test_") else SOURCE_LIMIT
            problems.extend(check_file(path, limit))
    return problems


def selftest():
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "linux_ipsec_mfa").mkdir()
        (root / "linux_ipsec_mfa" / "ok.py").write_text("x = 1\n")
        (root / "linux_ipsec_mfa" / "fett.py").write_text("x = 1\n" * (SOURCE_LIMIT + 1))
        found = check(root)
        if len(found) != 1 or "fett.py" not in found[0]:
            raise SystemExit("Selbsttest der Größenprüfung fehlgeschlagen.")
    print("selftest ok")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
        sys.exit(0)
    issues = check(Path(__file__).resolve().parent.parent)
    print("\n".join(issues) if issues else "Groessen ok")
    sys.exit(1 if issues else 0)
