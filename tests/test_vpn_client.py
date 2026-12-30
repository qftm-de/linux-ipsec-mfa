# SPDX-License-Identifier: GPL-2.0-or-later
import sys
import threading
import time
from pathlib import Path
from unittest.mock import Mock

from gi.repository import GLib

from linux_ipsec_mfa.core.connection import Credentials, State
from linux_ipsec_mfa.storage.profile import REAL_PROFILE_ID, ProfileStore
from linux_ipsec_mfa.ui.app import LinuxIpsecMfaApplication
from linux_ipsec_mfa.vpn.client import VpnConnection
from linux_ipsec_mfa.vpn.helper import HelperServer


def _pump_until(predicate, timeout: float = 4.0) -> bool:
    ctx = GLib.MainContext.default()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        while ctx.pending():
            ctx.iteration(False)
        if predicate():
            return True
        time.sleep(0.02)
    return bool(predicate())


def _make_fake_worker(tmp_path: Path) -> Path:
    script = tmp_path / "fake_worker.py"
    script.write_text(
        f"#!{sys.executable}\n"
        "import os, socket\n"
        "sock = socket.fromfd(0, socket.AF_UNIX, socket.SOCK_SEQPACKET)\n"
        "os.write(1, b'R')\n"
        "sock.recv(4096)\n"
        "for b in (b'I', b'P', b'M', b'F', b'G'):\n"
        "    os.write(1, b)\n"
        "if sock.recv(64) != b'012345\\n':\n"
        "    raise SystemExit(1)\n"
        "os.write(1, b'A')\n"
        "os.write(1, b'C198.51.100.10;0.0.0.0/0;203.0.113.53\\n')\n"
        "if sock.recv(64) == b'QUIT\\n':\n"
        "    os.write(1, b'D')\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def _start_server(tmp_path: Path):
    sock_path = tmp_path / "helper.sock"
    net = Mock()
    net.cleanup.return_value = True
    net.apply.return_value = Mock(
        routes=("0.0.0.0/1", "128.0.0.0/1"),
        display_routes=("0.0.0.0/0 (IPv4-Full-Tunnel, IPv6 nicht getunnelt)",),
        dns_servers=("192.0.2.53",),
        dns_domains=("intern.example",),
        full_tunnel=True,
    )
    server = HelperServer(
        socket_path=sock_path,
        worker_path=_make_fake_worker(tmp_path),
        net_manager=net,
        authorizer=lambda _pid, _uid: True,
        disable_dumpable=False,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    server.ready.wait(timeout=5)
    return server, thread, sock_path, net


_CREDS = Credentials(
    gateway="192.0.2.1",
    username="alice",
    psk="psk",
    password="pw",
    dns_servers=("192.0.2.53",),
    dns_domains=("intern.example",),
)


def test_vpn_connection_reports_missing_helper_cleanly(tmp_path: Path):
    conn = VpnConnection(socket_path=tmp_path / "missing.sock")
    seen: list[State] = []
    conn.on_change = seen.append
    conn.start(_CREDS)
    assert _pump_until(lambda: conn.state is State.REJECTED)
    assert "Hilfsdienst" in conn.detail_text


def test_vpn_connection_end_to_end_with_helper_server(tmp_path: Path):
    server, thread, sock_path, net = _start_server(tmp_path)
    try:
        conn = VpnConnection(socket_path=sock_path)
        seen: list[State] = []
        conn.on_change = seen.append
        conn.start(_CREDS)
        assert _pump_until(lambda: conn.state is State.WAITING)
        assert conn.submit_code("012345")
        assert _pump_until(lambda: conn.state is State.CONNECTED)
        assert conn.detail_text == (
            "Internetverkehr über IPv4 läuft durch den Tunnel, IPv6 nicht. "
            "VPN-DNS ist für intern.example aktiv."
        )
        conn.disconnect()
        assert _pump_until(lambda: conn.state is State.IDLE)
        assert net.cleanup.call_count >= 1
    finally:
        server.stop()
        thread.join(timeout=5)


def test_real_mode_application_hides_simulation_banner_and_uses_real_profile(tmp_path: Path):
    conn = Mock()
    conn.state = State.CONNECTED
    conn.detail_text = "Verbunden."
    store = ProfileStore(config_dir=tmp_path, secret_store=Mock(), profile=REAL_PROFILE_ID)
    app = LinuxIpsecMfaApplication(
        simulation=False,
        connection_factory=lambda: conn,
        profile_store=store,
        enable_tray=False,
        application_id=None,
    )
    app.register(None)
    app.activate()
    assert app.window is not None
    assert not app.window.simulation_banner.get_revealed()
    app.window.close()
    assert _pump_until(lambda: app.window is None)
    conn.disconnect.assert_called_once()
