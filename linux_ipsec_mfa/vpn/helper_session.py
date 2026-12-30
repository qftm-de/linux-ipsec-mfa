# SPDX-License-Identifier: GPL-2.0-or-later
"""Einzelne VPN-Sitzung im privilegierten Hilfsdienst (Zustandsablauf und IPC)."""

import contextlib
import os
import selectors
import socket
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from linux_ipsec_mfa.core.connection import State
from linux_ipsec_mfa.core.validation import is_valid_sms_code
from linux_ipsec_mfa.vpn.netconfig import ActiveNetworkSummary, XfrmNetworkManager
from linux_ipsec_mfa.vpn.protocol import (
    MAX_IPC_BYTES,
    WORKER_PROGRESS,
    WORKER_STEPS,
    decode_message,
    encode_message,
    parse_worker_connected_line,
)
from linux_ipsec_mfa.vpn.worker_proc import (
    WorkerProcess,
    parse_start_request,
    read_connected_line,
)


@dataclass(frozen=True)
class _PublicSessionConfig:
    gateway_ip: str
    dns_servers: tuple[str, ...]
    dns_domains: tuple[str, ...]
    remote_subnets: tuple[str, ...]


def send_json(conn: socket.socket, payload: dict[str, object]) -> None:
    with contextlib.suppress(OSError):
        conn.sendall(encode_message(payload))


def _format_connected_text(summary: ActiveNetworkSummary) -> str:
    if summary.full_tunnel:
        routes = "Internetverkehr über IPv4 läuft durch den Tunnel, IPv6 nicht."
    else:
        routes = f"Durch den Tunnel erreichbar: {', '.join(summary.display_routes)}."
    if not summary.dns_servers:
        return f"{routes} VPN-DNS ist nicht aktiv."
    scope = f"für {', '.join(summary.dns_domains)} " if summary.dns_domains else ""
    return f"{routes} VPN-DNS ist {scope}aktiv."


class HelperSession:
    """Führt genau eine authentifizierte VPN-Sitzung aus und räumt danach immer auf."""

    def __init__(
        self,
        conn: socket.socket,
        worker_path: Path,
        net: XfrmNetworkManager,
        stop_event: threading.Event,
    ) -> None:
        self._conn = conn
        self._worker = WorkerProcess(worker_path)
        self._net = net
        self._stop = stop_event
        self._state = State.IDLE
        self._detail = "Bereite Verbindung vor."
        self._expected = b"IPMFGACD"
        self._sms_sent = False
        self._disconnecting = False
        self._deadline: float | None = None
        self._last_alert: str | None = None
        self._public: _PublicSessionConfig | None = None

    def run(self) -> None:
        try:
            self._conn.settimeout(10.0)
            raw = self._conn.recv(MAX_IPC_BYTES + 1)
            if not raw or len(raw) > MAX_IPC_BYTES:
                return
            req = parse_start_request(decode_message(raw))
            self._public = _PublicSessionConfig(
                gateway_ip=req.gateway_ip,
                dns_servers=req.credentials.dns_servers,
                dns_domains=req.credentials.dns_domains,
                remote_subnets=req.credentials.remote_subnets,
            )
            self._worker.start(req)
            del req, raw
            self._emit(State.SIGNING_IN, "Starte IPsec-IKEv2-Verbindung.")
            self._deadline = time.monotonic() + 45.0
            self._event_loop()
        except ValueError as error:
            self._emit(State.REJECTED, str(error))
        except OSError:
            self._emit(State.REJECTED, "VPN-Worker konnte nicht gestartet werden.")
        finally:
            self._worker.stop(graceful=self._disconnecting)
            self._net.cleanup()

    def _event_loop(self) -> None:
        wfd = self._worker.stdout_fd
        sel = selectors.DefaultSelector()
        sel.register(self._conn, selectors.EVENT_READ, data="client")
        sel.register(wfd, selectors.EVENT_READ, data="worker")
        try:
            while not self._stop.is_set():
                left = None if self._deadline is None else self._deadline - time.monotonic()
                if left is not None and left <= 0:
                    self._emit(State.EXPIRED, "Zeit abgelaufen. Letzter Schritt: " + self._detail)
                    return
                for key, _ in sel.select(timeout=0.5 if left is None else min(0.5, left)):
                    if key.data == "client" and not self._on_client_msg():
                        return
                    if key.data == "worker" and not self._on_worker_byte(wfd):
                        return
        finally:
            sel.close()

    def _on_client_msg(self) -> bool:
        try:
            raw = self._conn.recv(MAX_IPC_BYTES + 1)
        except OSError:
            return False
        if not raw or len(raw) > MAX_IPC_BYTES:
            return False
        try:
            msg = decode_message(raw)
        except ValueError:
            return False
        kind = msg.get("type")
        if kind == "sms":
            return self._handle_sms(msg.get("code"))
        if kind == "cancel":
            self._emit(State.CANCELLED, "Anmeldung abgebrochen.")
            return False
        if kind == "disconnect":
            self._disconnecting = True
            self._worker.stop(graceful=True)
            cleaned = self._net.cleanup()
            if cleaned:
                self._emit(State.IDLE, "Verbindung sauber getrennt.")
            else:
                self._emit(State.REJECTED, "Tunnel getrennt, Netzwerkabbau unvollständig.")
            return False
        return True

    def _handle_sms(self, code: object) -> bool:
        if (
            self._state is not State.WAITING
            or self._sms_sent
            or not isinstance(code, str)
            or not is_valid_sms_code(code)
        ):
            send_json(self._conn, {"type": "error", "message": "Ungültiger SMS-Code."})
            return True
        try:
            self._worker.send_code(code)
        except OSError:
            self._emit(State.REJECTED, "Der Anmeldeversuch ist bereits beendet.")
            return False
        self._sms_sent = True
        self._deadline = time.monotonic() + 40.0
        self._emit(State.VERIFYING, "Code einmal übergeben. Warte auf Bestätigung.")
        return True

    def _on_worker_byte(self, wfd: int) -> bool:
        try:
            event = os.read(wfd, 1)
        except OSError:
            event = b""
        if not event:
            if self._state is State.CONNECTED:
                msg = (
                    f"Verbindung wurde getrennt ({self._last_alert})"
                    if self._last_alert
                    else "Verbindung wurde getrennt."
                )
            else:
                msg = "Abbruch. Letzter Schritt: " + self._detail
            self._emit(State.REJECTED, msg)
            return False
        if event in WORKER_PROGRESS:
            if self._state is State.CONNECTED:
                self._last_alert = WORKER_PROGRESS[event]
            else:
                self._emit(self._state, WORKER_PROGRESS[event])
            return True
        if event != self._expected[:1] or (event == b"A" and self._state is not State.VERIFYING):
            self._emit(State.REJECTED, "Unerwartete Antwort des VPN-Workers.")
            return False
        self._expected = self._expected[1:]
        if event == b"G":
            self._deadline = time.monotonic() + 60.0
            self._emit(State.WAITING, WORKER_STEPS[event])
            return True
        if event == b"C":
            return self._handle_connected(wfd)
        if event == b"D":
            cleaned = self._net.cleanup()
            self._emit(
                State.IDLE if cleaned else State.REJECTED,
                "Verbindung sauber getrennt."
                if cleaned
                else "Tunnel getrennt, Netzwerkabbau unvollständig.",
            )
            return False
        self._emit(self._state, WORKER_STEPS[event])
        return True

    def _handle_connected(self, wfd: int) -> bool:
        assert self._public is not None
        try:
            lease = parse_worker_connected_line(read_connected_line(wfd))
            summary = self._net.apply(
                gateway_ip=self._public.gateway_ip,
                lease=lease,
                requested_subnets=self._public.remote_subnets,
                override_dns=self._public.dns_servers,
                domains=self._public.dns_domains,
            )
        except (ValueError, RuntimeError) as error:
            self._emit(State.REJECTED, str(error))
            return False
        self._deadline = None
        self._emit(
            State.CONNECTED,
            _format_connected_text(summary),
            extra={"routes": list(summary.display_routes), "dns_active": bool(summary.dns_servers)},
        )
        return True

    def _emit(self, state: State, detail: str, *, extra: dict[str, object] | None = None) -> None:
        self._state = state
        self._detail = detail
        payload: dict[str, object] = {"type": "state", "state": state.value, "detail": detail}
        if extra:
            payload.update(extra)
        send_json(self._conn, payload)
