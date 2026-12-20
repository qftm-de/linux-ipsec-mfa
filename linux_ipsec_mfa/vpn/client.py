# SPDX-License-Identifier: GPL-2.0-or-later
"""Unprivilegierter VPN-Client über den lokalen Hilfsdienst-Socket."""

import contextlib
import socket
from collections.abc import Callable
from pathlib import Path

from gi.repository import Gio, GLib

from linux_ipsec_mfa.core.connection import Credentials, State
from linux_ipsec_mfa.core.validation import is_valid_sms_code, normalize_credentials
from linux_ipsec_mfa.vpn.protocol import (
    DEFAULT_SOCKET_PATH,
    MAX_IPC_BYTES,
    decode_message,
    encode_message,
)

_WATCH = GLib.IO_IN | GLib.IO_HUP | GLib.IO_ERR
_ACTIVE_STATES = frozenset({State.SIGNING_IN, State.WAITING, State.VERIFYING, State.CONNECTED})
_TERMINAL_STATES = frozenset({State.IDLE, State.REJECTED, State.EXPIRED, State.CANCELLED})
_STATE_BY_VALUE = {state.value: state for state in State}


class VpnConnection:
    """Implementiert Connection über den privilegierten Hilfsdienst via SOCK_SEQPACKET."""

    def __init__(self, socket_path: Path = DEFAULT_SOCKET_PATH) -> None:
        self.on_change: Callable[[State], None] | None = None
        self._socket_path = socket_path
        self._state = State.IDLE
        self._detail = "Profil prüfen und Verbindung starten."
        self._sock: socket.socket | None = None
        self._watch = 0
        self._resolver: Gio.Cancellable | None = None

    @property
    def state(self) -> State:
        return self._state

    @property
    def detail_text(self) -> str:
        return self._detail

    def start(self, credentials: Credentials | None = None) -> None:
        if credentials is None or self._state in _ACTIVE_STATES:
            return
        clean = normalize_credentials(credentials)
        self._close_resources()
        self._set(State.SIGNING_IN, "Löse Gateway-Adresse auf.")
        self._resolver = Gio.Cancellable()
        Gio.Resolver.get_default().lookup_by_name_async(
            clean.gateway, self._resolver, self._on_resolved, (clean, self._resolver)
        )

    def submit_code(self, code: str) -> bool:
        if self._state is not State.WAITING or not is_valid_sms_code(code) or self._sock is None:
            return False
        try:
            self._sock.sendall(encode_message({"type": "sms", "code": code}))
        except OSError:
            self._fail("Verbindung zum VPN-Hilfsdienst unterbrochen.")
            return False
        self._set(State.VERIFYING, "Code einmal übergeben. Warte auf Bestätigung.")
        return True

    def cancel(self) -> None:
        if self._state not in (State.SIGNING_IN, State.WAITING, State.VERIFYING):
            return
        if self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.sendall(encode_message({"type": "cancel"}))
        self._close_resources()
        self._set(State.CANCELLED, "Anmeldung abgebrochen.")

    def disconnect(self) -> None:
        if self._state is not State.CONNECTED:
            return
        if self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.sendall(encode_message({"type": "disconnect"}))
                return
        self._close_resources()
        self._set(State.IDLE, "Verbindung getrennt.")

    def _on_resolved(
        self, resolver: Gio.Resolver, result: Gio.AsyncResult, request: object
    ) -> None:
        clean, token = request  # type: ignore[misc]
        if token is not self._resolver:
            return
        self._resolver = None
        try:
            addresses = resolver.lookup_by_name_finish(result)
            gateway_ip = next(
                addr.to_string() for addr in addresses if addr.get_family() == Gio.SocketFamily.IPV4
            )
        except (GLib.Error, StopIteration):
            self._fail("Gateway-Adresse konnte nicht als IPv4 aufgelöst werden.")
            return
        self._connect_helper(clean, gateway_ip)

    def _connect_helper(self, creds: Credentials, gateway_ip: str) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            sock.settimeout(5.0)
            sock.connect(str(self._socket_path))
            payload: dict[str, object] = {
                "type": "start",
                "gateway_ip": gateway_ip,
                "gateway": creds.gateway,
                "username": creds.username,
                "psk": creds.psk,
                "password": creds.password,
                "dns_servers": list(creds.dns_servers),
                "dns_domains": list(creds.dns_domains),
                "remote_subnets": list(creds.remote_subnets),
            }
            sock.sendall(encode_message(payload))
            sock.setblocking(False)
        except ValueError as error:
            sock.close()
            self._fail(str(error))
            return
        except OSError:
            sock.close()
            self._fail("VPN-Hilfsdienst nicht erreichbar (linux-ipsec-mfa-helper.service prüfen).")
            return
        self._sock = sock
        self._watch = GLib.io_add_watch(
            sock.fileno(), GLib.PRIORITY_DEFAULT, _WATCH, self._on_helper_io
        )

    def _on_helper_io(self, _fd: int, _condition: GLib.IOCondition) -> bool:
        if self._sock is None:
            return False
        try:
            raw = self._sock.recv(MAX_IPC_BYTES + 1)
        except BlockingIOError:
            return True
        except OSError:
            raw = b""
        if not raw or len(raw) > MAX_IPC_BYTES:
            self._fail("Verbindung zum VPN-Hilfsdienst unterbrochen.")
            return False
        try:
            msg = decode_message(raw)
        except ValueError:
            self._fail("Ungültige Antwort des VPN-Hilfsdienstes.")
            return False
        return self._dispatch(msg)

    def _dispatch(self, msg: dict[str, object]) -> bool:
        kind = msg.get("type")
        if kind == "error":
            self._fail(str(msg.get("message", "Fehler im VPN-Hilfsdienst.")))
            return False
        if kind != "state":
            return True
        new_state = _STATE_BY_VALUE.get(str(msg.get("state", "")))
        if new_state is None:
            self._fail("Unbekannter Zustand vom VPN-Hilfsdienst.")
            return False
        detail = str(msg.get("detail", ""))
        if new_state in _TERMINAL_STATES:
            self._close_resources()
            self._set(new_state, detail)
            return False
        self._set(new_state, detail)
        return True

    def _fail(self, detail: str) -> None:
        self._close_resources()
        self._set(State.REJECTED, detail)

    def _close_resources(self) -> None:
        if self._resolver is not None:
            token, self._resolver = self._resolver, None
            token.cancel()
        if self._watch:
            GLib.source_remove(self._watch)
            self._watch = 0
        if self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.close()
            self._sock = None

    def _set(self, state: State, detail: str) -> None:
        self._state = state
        self._detail = detail
        if self.on_change is not None:
            self.on_change(state)
