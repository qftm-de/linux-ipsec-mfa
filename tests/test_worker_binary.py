# SPDX-License-Identifier: GPL-2.0-or-later
import os
import select
import signal
import socket
import subprocess
from pathlib import Path

import pytest

WORKER_BINARY = Path(__file__).resolve().parents[1] / "build" / "worker" / "linux-ipsec-mfa-worker"


def _require_worker() -> Path:
    if not WORKER_BINARY.exists():
        pytest.skip("Zuerst scripts/build_worker.sh ausführen")
    return WORKER_BINARY


def test_worker_rejects_pipe_and_stream_stdin():
    worker = _require_worker()
    with subprocess.Popen(
        ["/usr/bin/unshare", "-Urn", worker],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as proc:
        assert proc.stdout.read(1) == b"R"
        out, _ = proc.communicate(
            b"192.0.2.1\x00vpn.example.org\x00alice\x00psk\x00pw\x004d464101\x00",
            timeout=5,
        )
        assert not out
        assert proc.returncode != 0

    sender, receiver = socket.socketpair(type=socket.SOCK_STREAM)
    with (
        sender,
        receiver,
        subprocess.Popen(
            ["/usr/bin/unshare", "-Urn", worker],
            stdin=receiver,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as proc,
    ):
        receiver.close()
        assert proc.stdout.read(1) == b"R"
        sender.sendall(b"192.0.2.1\x00vpn.example.org\x00alice\x00psk\x00pw\x004d464101\x00")
        assert proc.wait(timeout=5) != 0
        assert not proc.stdout.read(1)


@pytest.mark.parametrize("bad_if_id", [b"", b"0", b"xyz", b"100000000"])
def test_worker_rejects_invalid_if_id(bad_if_id: bytes):
    worker = _require_worker()
    sender, receiver = socket.socketpair(type=socket.SOCK_SEQPACKET)
    with (
        sender,
        receiver,
        subprocess.Popen(
            ["/usr/bin/unshare", "-Urn", worker],
            stdin=receiver,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as proc,
    ):
        receiver.close()
        assert proc.stdout.read(1) == b"R"
        frame = b"\x00".join(
            (b"192.0.2.1", b"vpn.example.org", b"alice", b"psk", b"pw", bad_if_id, b"")
        )
        sender.sendall(frame)
        assert proc.wait(timeout=5) != 0
        assert not proc.stdout.read(1)


def test_worker_starts_isolated_ike_with_ephemeral_ports_and_valid_if_id():
    worker = _require_worker()
    sender, receiver = socket.socketpair(type=socket.SOCK_SEQPACKET)
    with (
        sender,
        receiver,
        subprocess.Popen(
            ["/usr/bin/unshare", "-Urn", worker],
            stdin=receiver,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as proc,
    ):
        receiver.close()
        assert proc.stdout.read(1) == b"R"
        frame = b"\x00".join(
            (b"192.0.2.1", b"vpn.example.org", b"alice", b"psk", b"pw", b"4d464101", b"")
        )
        sender.sendall(frame)
        got = b""
        while select.select([proc.stdout], [], [], 1.0)[0]:
            chunk = os.read(proc.stdout.fileno(), 1)
            if not chunk:
                break
            got += chunk
            if b"s" in got:
                break
        proc.send_signal(signal.SIGTERM)
        proc.kill()
        proc.wait(timeout=5)
        assert b"I" in got
        assert b"s" in got
