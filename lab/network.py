# SPDX-License-Identifier: GPL-2.0-or-later
"""Ein einzelner Versuch im privaten Netzwerkraum. Keine globale VPN-Steuerung."""

import contextlib
import os
import socket
import subprocess
from collections.abc import Callable
from pathlib import Path
from threading import Thread

from gi.repository import Gio, GLib

from lab.protocol import (
    PROGRESS as _PROGRESS,
)
from lab.protocol import (
    STEPS as _STEPS,
)
from lab.protocol import (
    TUNNEL_CHECKS,
    TUNNEL_STAGES,
    format_connected_detail,
    is_valid_tunnel_event,
    profile_frame,
)
from linux_ipsec_mfa.core.connection import Credentials, State
from linux_ipsec_mfa.core.validation import is_valid_sms_code, validate_credentials

BUILD = Path(__file__).resolve().parents[1] / "build" / "sms-test"
BINARY = BUILD / "probe"
SLIRP = BUILD / "slirp/usr"
_WATCH = GLib.IO_IN | GLib.IO_HUP | GLib.IO_ERR


def _start_client():
    # Anonyme Unix-Verbindung, pro Nachricht genau ein Profil oder ein Einmalcode.
    sender, receiver = socket.socketpair(type=socket.SOCK_SEQPACKET)
    with receiver:
        try:
            process = subprocess.Popen(
                ["/usr/bin/unshare", "-Ur", BINARY],
                stdin=receiver,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env={},
                bufsize=0,
            )
        except OSError:
            sender.close()
            raise
    return process, sender


def _start_network(pid: int, writer: int):
    return subprocess.Popen(
        [
            SLIRP / "bin/slirp4netns",
            "--configure",
            "--disable-host-loopback",
            "--disable-dns",
            "--enable-seccomp",
            "--ready-fd",
            str(writer),
            str(pid),
            "tap0",
        ],
        env={"LD_LIBRARY_PATH": str(SLIRP / "lib/x86_64-linux-gnu")},
        pass_fds=(writer,),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _reap(client: subprocess.Popen, network: subprocess.Popen | None, graceful: bool):
    if graceful:
        with contextlib.suppress(subprocess.TimeoutExpired):
            client.wait(timeout=4)
    for process in (client, network):
        if process is not None:
            process.kill()
            process.wait()


class Probe:
    def __init__(self):
        self.on_change: Callable[[State], None] | None = None
        self._state = State.IDLE
        self._client = self._network = self._ready = self._channel = None
        self._watch = self._timeout = 0
        self._resolver = None
        self._expected = b""
        self.test_dns = ""
        self._findings: list[str] = []
        self._check_codes: list[bytes] = []
        self.detail = "Nur der Test erreicht das VPN. Auf dem Desktop bleibt das Netzwerk gleich."

    @property
    def state(self):
        return self._state

    def _set(self, state: State, text: str):
        self.detail = text
        self._state = state
        if self.on_change:
            self.on_change(state)

    def start(self, credentials: Credentials | None = None):
        if not credentials or self._state in (
            State.SIGNING_IN,
            State.WAITING,
            State.VERIFYING,
            State.CONNECTED,
        ):
            return
        gateway, _ = validate_credentials(credentials)
        self._expected = b"IPMFGACD"
        self._findings = []
        self._check_codes = []
        self._set(State.SIGNING_IN, "Bereite isolierten IPv4-Test vor.")
        self._deadline(20)
        self._resolver = Gio.Cancellable()
        Gio.Resolver.get_default().lookup_by_name_async(
            gateway, self._resolver, self._resolved, (credentials, self._resolver)
        )

    def _resolved(self, resolver, result, request):
        credentials, token = request
        if token is not self._resolver:
            return
        self._resolver = None
        try:
            addresses = resolver.lookup_by_name_finish(result)
            address = next(
                a.to_string() for a in addresses if a.get_family() == Gio.SocketFamily.IPV4
            )
            self._profile = profile_frame(credentials, address, self.test_dns)
            self._client, self._channel = _start_client()
            self._watch = GLib.io_add_watch(
                self._client.stdout.fileno(), GLib.PRIORITY_DEFAULT, _WATCH, self._isolated
            )
        except (OSError, GLib.Error, ValueError, StopIteration):
            self._finish(State.REJECTED, "IPv4-Adresse, Profil oder Testprogramm prüfen.")

    def _isolated(self, fd, condition):
        self._watch = 0
        try:
            if os.read(fd, 1) != b"R":
                raise OSError
            self._ready, writer = os.pipe()
            with os.fdopen(writer, "wb"):
                self._network = _start_network(self._client.pid, writer)
            self._watch = GLib.io_add_watch(
                self._ready, GLib.PRIORITY_DEFAULT, _WATCH, self._configured
            )
        except OSError:
            self._finish(State.REJECTED, "Netzwerkraum konnte nicht starten.")
        return False

    def _configured(self, fd, condition):
        self._watch = 0
        try:
            if os.read(fd, 1) != b"1":
                raise OSError
            self._channel.sendall(self._profile)
            self._profile = None
            self._deadline(45)
            self._watch = GLib.io_add_watch(
                self._client.stdout.fileno(), GLib.PRIORITY_DEFAULT, _WATCH, self._receive
            )
        except OSError:
            self._finish(State.REJECTED, "Privater Netzwerkzugang konnte nicht starten.")
        return False

    def _receive(self, fd, condition):
        try:
            event = os.read(fd, 1)
        except OSError:
            event = b""
        if event:
            self._event(event)
        elif self._state is State.CONNECTED:
            self._finish(State.REJECTED, "Tunnel unerwartet getrennt oder Abbau fehlgeschlagen.")
        else:
            self._finish(State.REJECTED, "Abbruch. Letzter Schritt – " + self.detail)
        return bool(self._watch)

    def _event(self, event: bytes):
        if event in _PROGRESS:
            self._set(self.state, _PROGRESS[event])
            return
        if event in TUNNEL_CHECKS:
            if self.state is not State.CONNECTED or not is_valid_tunnel_event(
                self._check_codes, event, bool(self.test_dns)
            ):
                self._finish(State.REJECTED, "Unerwartete Antwort des Testprogramms.")
                return
            self._check_codes.append(event)
            self._findings.append(TUNNEL_CHECKS[event])
            self._set(self.state, format_connected_detail(self._findings))
            return
        if (
            not event
            or event != self._expected[:1]
            or (event == b"A" and self.state is not State.VERIFYING)
            or (event == b"D" and len(self._check_codes) != len(TUNNEL_STAGES))
        ):
            self._finish(State.REJECTED, "Unerwartete Antwort des Testprogramms.")
            return
        self._expected = self._expected[1:]
        if event == b"D":
            self._finish(State.IDLE, "CHILD_SA installiert und Testtunnel sauber getrennt.")
        elif event == b"G":
            self._deadline(60)
            self._set(State.WAITING, _STEPS[event])
        elif event == b"C":
            self._deadline(67)
            self._set(State.CONNECTED, _STEPS[event])
        else:
            self._set(self.state, _STEPS[event])

    def submit_code(self, code: str) -> bool:
        if self.state is not State.WAITING or not is_valid_sms_code(code):
            return False
        try:
            self._channel.sendall(code.encode("ascii") + b"\n")
        except OSError:
            self._finish(State.REJECTED, "Der Versuch ist bereits beendet.")
            return False
        self._deadline(40)
        self._set(State.VERIFYING, "Code einmal übergeben. Warte auf Bestätigung.")
        return True

    def _deadline(self, seconds: int):
        if self._timeout:
            GLib.source_remove(self._timeout)
        self._timeout = GLib.timeout_add(seconds * 1000, self._expire)

    def _expire(self):
        self._timeout = 0
        self._finish(State.EXPIRED, "Zeit abgelaufen. Letzter Schritt – " + self.detail)
        return False

    def cancel(self):
        self._finish(State.CANCELLED, "Test abgebrochen.")

    def disconnect(self):
        self._finish(State.IDLE, "Test beendet.")

    def _finish(self, state, text):
        if self._resolver:
            token, self._resolver = self._resolver, None
            token.cancel()
        for source in (self._watch, self._timeout):
            if source:
                GLib.source_remove(source)
        self._watch = self._timeout = 0
        if self._ready is not None:
            os.close(self._ready)
            self._ready = None
        if self._client:
            self._channel.close()
            self._client.stdout.close()
            args = (self._client, self._network, self.state is State.CONNECTED)
            Thread(target=_reap, args=args).start()
        self._profile = self._client = self._network = self._channel = None
        self._findings = []
        self._check_codes = []
        self._set(state, text)
