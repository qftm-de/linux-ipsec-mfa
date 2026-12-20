# SPDX-License-Identifier: GPL-2.0-or-later
"""Berechtigungsprüfung für Aufrufer am Unix-Socket via pidfd, /proc und Polkit."""

import contextlib
import os
import select
import subprocess
from collections.abc import Callable
from pathlib import Path

POLKIT_ACTION_ID = "de.linux-ipsec-mfa.manage"
_PKCHECK = "/usr/bin/pkcheck"
_MIN_USER_UID = 1000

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
    if len(fields) <= 19 or not fields[19].isdigit():
        return None
    return fields[19]


def _pidfd_alive(pidfd: int) -> bool:
    ready, _, _ = select.select([pidfd], [], [], 0.0)
    return not ready


def authorize_peer(
    pid: int,
    uid: int,
    *,
    runner: CommandRunner = _default_runner,
    stat_path: Path | None = None,
    use_pidfd: bool | None = None,
) -> bool:
    if pid <= 0 or (uid != 0 and uid < _MIN_USER_UID):
        return False
    pin_pidfd = (stat_path is None) if use_pidfd is None else use_pidfd
    pidfd: int | None = None
    try:
        if pin_pidfd and hasattr(os, "pidfd_open"):
            pidfd = os.pidfd_open(pid, 0)
        start_time = read_process_start_time(pid, stat_path=stat_path)
        if start_time is None:
            return False
        result = runner(
            [
                _PKCHECK,
                "--action-id",
                POLKIT_ACTION_ID,
                "--process",
                f"{pid},{start_time},{uid}",
            ]
        )
        if result.returncode != 0:
            return False
        if pidfd is not None and not _pidfd_alive(pidfd):
            return False
        return read_process_start_time(pid, stat_path=stat_path) == start_time
    except (OSError, subprocess.SubprocessError):
        return False
    finally:
        if pidfd is not None:
            with contextlib.suppress(OSError):
                os.close(pidfd)
