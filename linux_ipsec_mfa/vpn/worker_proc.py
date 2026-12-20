# SPDX-License-Identifier: GPL-2.0-or-later
"""Start, Rahmenformat und sauberes Beenden des nativen VPN-Workers."""

import contextlib
import os
import selectors
import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from linux_ipsec_mfa.core.connection import Credentials
from linux_ipsec_mfa.core.validation import normalize_credentials
from linux_ipsec_mfa.vpn.protocol import XFRM_IF_ID_HEX, is_allowed_ipv4


@dataclass(frozen=True)
class StartRequest:
    gateway_ip: str
    credentials: Credentials


def parse_start_request(msg: dict[str, object]) -> StartRequest:
    if msg.get("type") != "start":
        raise ValueError("Erste Nachricht muss ein Verbindungsstart sein.")
    gw_ip = msg.get("gateway_ip")
    if not isinstance(gw_ip, str):
        raise ValueError("Ungültige Gateway-IPv4-Adresse.")
    clean_ip = is_allowed_ipv4(gw_ip)
    raw_dns = msg.get("dns_servers", [])
    raw_domains = msg.get("dns_domains", [])
    raw_subnets = msg.get("remote_subnets", [])
    if (
        not isinstance(raw_dns, list)
        or not isinstance(raw_domains, list)
        or not isinstance(raw_subnets, list)
    ):
        raise ValueError("Ungültige Netzwerkoptionen.")
    raw_creds = Credentials(
        gateway=str(msg.get("gateway", "")),
        username=str(msg.get("username", "")),
        psk=str(msg.get("psk", "")),
        password=str(msg.get("password", "")),
        dns_servers=tuple(raw_dns),
        dns_domains=tuple(raw_domains),
        remote_subnets=tuple(raw_subnets),
    )
    clean = normalize_credentials(raw_creds)
    if len(clean.username.encode()) > 253 or any(
        len(v.encode()) > 1024 for v in (clean_ip, clean.gateway, clean.psk, clean.password)
    ):
        raise ValueError("Profilfeld zu lang.")
    return StartRequest(gateway_ip=clean_ip, credentials=clean)


def build_worker_frame(req: StartRequest) -> bytes:
    fields = (
        req.gateway_ip,
        req.credentials.gateway,
        req.credentials.username,
        req.credentials.psk,
        req.credentials.password,
        XFRM_IF_ID_HEX,
    )
    return b"\x00".join(value.encode("utf-8") for value in fields) + b"\x00"


def read_connected_line(fd: int) -> str:
    buf = bytearray(b"C")
    sel = selectors.DefaultSelector()
    sel.register(fd, selectors.EVENT_READ)
    deadline = time.monotonic() + 2.0
    try:
        while len(buf) < 512:
            left = deadline - time.monotonic()
            if left <= 0 or not sel.select(timeout=left):
                raise ValueError("Unvollständige Tunnel-Bestätigung.")
            ch = os.read(fd, 1)
            if not ch:
                raise ValueError("Worker vorzeitig beendet.")
            buf.extend(ch)
            if ch == b"\n":
                return buf.decode("ascii")
    finally:
        sel.close()
    raise ValueError("Tunnel-Bestätigung zu lang.")


class WorkerProcess:
    """Kapselt den einzelnen nativen Worker-Prozess und seinen privaten Kanal."""

    def __init__(self, worker_path: Path) -> None:
        self._path = worker_path
        self._proc: subprocess.Popen[bytes] | None = None
        self._channel: socket.socket | None = None

    @property
    def stdout_fd(self) -> int:
        assert self._proc is not None and self._proc.stdout is not None
        return self._proc.stdout.fileno()

    def start(self, req: StartRequest) -> None:
        sender, receiver = socket.socketpair(type=socket.SOCK_SEQPACKET)
        with receiver:
            try:
                self._proc = subprocess.Popen(
                    [str(self._path)],
                    stdin=receiver,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    env={},
                    bufsize=0,
                    close_fds=True,
                )
            except OSError:
                sender.close()
                raise
        self._channel = sender
        sel = selectors.DefaultSelector()
        sel.register(self.stdout_fd, selectors.EVENT_READ)
        try:
            if not sel.select(timeout=5.0) or os.read(self.stdout_fd, 1) != b"R":
                raise OSError("Worker nicht bereit.")
        finally:
            sel.close()
        self._channel.sendall(build_worker_frame(req))

    def send_code(self, code: str) -> None:
        if self._channel is None:
            raise OSError("Worker-Kanal geschlossen.")
        self._channel.sendall(code.encode("ascii") + b"\n")

    def stop(self, *, graceful: bool) -> None:
        if self._channel is not None:
            if graceful:
                with contextlib.suppress(OSError):
                    self._channel.sendall(b"QUIT\n")
            with contextlib.suppress(OSError):
                self._channel.close()
            self._channel = None
        if self._proc is None:
            return
        if graceful:
            with contextlib.suppress(subprocess.TimeoutExpired):
                self._proc.wait(timeout=4)
        if self._proc.poll() is None:
            with contextlib.suppress(OSError):
                self._proc.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                self._proc.wait(timeout=2)
        if self._proc.poll() is None:
            with contextlib.suppress(OSError):
                self._proc.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                self._proc.wait(timeout=2)
        if self._proc.stdout is not None:
            with contextlib.suppress(OSError):
                self._proc.stdout.close()
        self._proc = None
