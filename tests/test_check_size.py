# SPDX-License-Identifier: GPL-2.0-or-later
from pathlib import Path

import pytest

from scripts.check_size import check, selftest


def test_selftest_fails_when_oversized_file_goes_undetected(monkeypatch) -> None:
    monkeypatch.setattr("scripts.check_size.check", lambda root: [])
    with pytest.raises(SystemExit, match="Selbsttest"):
        selftest()


@pytest.mark.parametrize(("folder", "limit"), [("scripts", 400), ("lab", 400), ("tests", 600)])
@pytest.mark.parametrize("ending", ["", "\n", "\r\n"])
def test_file_limit(tmp_path: Path, folder: str, limit: int, ending: str) -> None:
    path = tmp_path / folder / "example.py"
    path.parent.mkdir()
    path.write_text("pass\n" * (limit - 1) + "pass" + ending)
    assert check(tmp_path) == []

    path.write_text("pass\n" * limit + "pass" + ending)
    (problem,) = check(tmp_path)
    assert f"{limit + 1} Zeilen" in problem


@pytest.mark.parametrize(
    ("header", "limit"),
    [("def example():", 50), ("async def example():", 50), ("class Example:", 200)],
)
def test_definition_limit(tmp_path: Path, header: str, limit: int) -> None:
    path = tmp_path / "linux_ipsec_mfa" / "example.py"
    path.parent.mkdir()
    definition = header + "\n" + "    pass\n" * (limit - 1)
    path.write_text(definition)
    assert check(tmp_path) == []

    path.write_text(definition + "    pass\n")
    (problem,) = check(tmp_path)
    assert f"{limit + 1} Zeilen" in problem


def test_long_method_in_short_class(tmp_path: Path) -> None:
    path = tmp_path / "scripts" / "example.py"
    path.parent.mkdir()
    path.write_text("class Example:\n    def run(self):\n" + "        pass\n" * 50)
    (problem,) = check(tmp_path)
    assert "run" in problem
    assert "51 Zeilen" in problem


def test_syntax_error_reports_location_only(tmp_path: Path) -> None:
    path = tmp_path / "scripts" / "example.py"
    path.parent.mkdir()
    path.write_text("def unfinished(\n")
    (problem,) = check(tmp_path)
    assert "example.py:1" in problem
    assert "unfinished" not in problem
