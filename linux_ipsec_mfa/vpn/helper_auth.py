# SPDX-License-Identifier: GPL-2.0-or-later
"""Berechtigungsprüfung für Aufrufer am Unix-Socket des Hilfsdienstes via Polkit."""

import subprocess
from collections.abc import Callable
from pathlib import Path

POLKIT_ACTION_ID = "de.linux-ipsec-mfa.manage"
_PKCHECK = "/usr/bin/pkcheck"

CommandRunner = Callable[..., subprocess.CompletedProcess[str]]


def _default_runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )


def read_process_start_time(pid: int, *, stat_path: Path | None = None) -> str | None:
    if pid <= 0:
        return None
    target = stat_path if stat_path is not None else Path(f"/proc/{pid}/stat")
    try:
        raw = target.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    closing = raw.rfind(")")
    if closing < 0:
        return None
    fields = raw[closing + 1 :].split()
    # Feld 22 in /proc/<pid>/stat ist starttime; nach ')' beginnt Feld 3 (Index 0 -> Index 19).
    if len(fields) <= 19 or not fields[19].isdigit():
        return None
    return fields[19]


def authorize_peer(
    pid: int,
    uid: int,
    *,
    runner: CommandRunner = _default_runner,
    stat_path: Path | None = None,
) -> bool:
    if pid <= 0 or uid < 0:
        return False
    start_time = read_process_start_time(pid, stat_path=stat_path)
    if start_time is None:
        return False
    try:
        result = runner(
            [
                _PKCHECK,
                "--action-id",
                POLKIT_ACTION_ID,
                "--process",
                f"{pid},{start_time},{uid}",
            ]
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0
