# SPDX-License-Identifier: GPL-2.0-or-later
import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest.mock import Mock

import pytest

from linux_ipsec_mfa.vpn.helper import HelperServer
from linux_ipsec_mfa.vpn.helper_auth import authorize_peer, read_process_start_time
from linux_ipsec_mfa.vpn.helper_session import _format_connected_text
from linux_ipsec_mfa.vpn.netconfig import ActiveNetworkSummary, XfrmNetworkManager
from linux_ipsec_mfa.vpn.protocol import (
    TunnelLease,
    compute_active_routes,
    compute_dns_plan,
    decode_message,
    encode_message,
    parse_worker_connected_line,
)


def test_parse_worker_connected_line_and_route_dns_planning():
    lease = parse_worker_connected_line("C198.51.100.10;0.0.0.0/0;192.0.2.53,203.0.113.53\n")
    assert lease == TunnelLease(
        vip="198.51.100.10",
        negotiated_subnets=("0.0.0.0/0",),
        gateway_dns=("192.0.2.53", "203.0.113.53"),
    )
    assert parse_worker_connected_line("C198.51.100.10;192.0.2.0/24;\n").gateway_dns == ()
    for bad in (
        "X198.51.100.10;0.0.0.0/0;\n",
        "C127.0.0.1;0.0.0.0/0;\n",
        "C198.51.100.10;;\n",
        "C198.51.100.10;0.0.0.0/0;127.0.0.1\n",
    ):
        with pytest.raises(ValueError):
            parse_worker_connected_line(bad)

    assert compute_active_routes(("0.0.0.0/0",), ()) == (
        ("0.0.0.0/1", "128.0.0.1/1".replace(".1/", ".0/")),
        True,
    )
    assert compute_active_routes(("0.0.0.0/0",), ("192.0.2.0/24",)) == (("192.0.2.0/24",), False)
    with pytest.raises(ValueError):
        compute_active_routes(("192.0.2.0/24",), ("198.51.100.0/24",))

    plan_override = compute_dns_plan(
        ("203.0.113.53",), ("192.0.2.53",), ("intern.example",), ("192.0.2.0/24",)
    )
    assert plan_override.servers == ("192.0.2.53",)
    assert plan_override.routing_domains == ("~intern.example",)
    assert not plan_override.default_route

    # DNS außerhalb des Split-Tunnels wird abgelehnt (kein unverschlüsseltes DNS-Leck).
    with pytest.raises(ValueError):
        compute_dns_plan((), ("203.0.113.53",), ("intern.example",), ("192.0.2.0/24",))


def _make_ip_runner(state: dict[str, object]):
    calls: list[tuple[list[str], str | None]] = []

    def runner(argv, *, input=None, **_kwargs):
        calls.append((list(argv), input))
        if argv == ["/usr/sbin/ip", "-4", "-j", "route", "show"]:
            body = json.dumps([{"dst": "default", "gateway": "198.51.100.1", "dev": "enp3s0"}])
            return subprocess.CompletedProcess(argv, 0, stdout=body, stderr="")
        if argv[:5] == ["/usr/sbin/ip", "-j", "-d", "link", "show"]:
            if not state.get("iface"):
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="does not exist")
            body = json.dumps(
                [
                    {
                        "ifindex": 9,
                        "linkinfo": {
                            "info_kind": state.get("kind", "xfrm"),
                            "info_data": {"if_id": state.get("if_id", "0x4d464101")},
                        },
                    }
                ]
            )
            return subprocess.CompletedProcess(argv, 0, stdout=body, stderr="")
        if input and "link add " in input:
            state["iface"] = True
        if input and "link del " in input:
            state["iface"] = False
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    return runner, calls


def test_xfrm_netconfig_uses_batch_stdin_route_add_and_dbus_dns(tmp_path: Path):
    state: dict[str, object] = {"iface": False}
    runner, calls = _make_ip_runner(state)
    dns = Mock()
    mgr = XfrmNetworkManager(runner=runner, dns=dns, state_path=tmp_path / "active.json")
    lease = TunnelLease("198.51.100.10", ("0.0.0.0/0",), ("203.0.113.53",))

    summary = mgr.apply("192.0.2.1", lease, (), ("192.0.2.53",), ("intern.example",))
    assert summary.full_tunnel and "IPv6 nicht getunnelt" in summary.display_routes[0]
    # Keine Gateway-IP, VIP oder Route darf in Prozessargumenten erscheinen!
    for argv, _stdin in calls:
        joined = " ".join(argv)
        assert "192.0.2.1" not in joined
        assert "198.51.100.10" not in joined
        assert "192.0.2.53" not in joined
    batch_inputs = "\n".join(stdin for _argv, stdin in calls if stdin)
    assert "route add 192.0.2.1/32 via 198.51.100.1 dev enp3s0 proto 199" in batch_inputs
    assert "route add 0.0.0.0/1 dev xfrm-lipmfa0 src 198.51.100.10" in batch_inputs
    assert "route replace" not in batch_inputs
    dns.configure.assert_called_once_with(9, ("192.0.2.53",), ("~intern.example",), False)
    assert mgr.cleanup() is True
    dns.revert.assert_called_once_with(9)


def test_xfrm_netconfig_reuses_existing_gateway_host_route_without_owning_it(
    tmp_path: Path,
) -> None:
    state: dict[str, object] = {"iface": False}
    base_runner, calls = _make_ip_runner(state)
    live_routes = [
        {"dst": "default", "gateway": "198.51.100.1", "dev": "enp3s0"},
        {"dst": "192.0.2.1", "gateway": "198.51.100.1", "dev": "enp3s0"},
    ]

    def runner(argv, *, input=None, **_kwargs):
        if argv == ["/usr/sbin/ip", "-4", "-j", "route", "show"]:
            calls.append((list(argv), None))
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(live_routes), stderr="")
        return base_runner(argv, input=input)

    mgr = XfrmNetworkManager(runner=runner, dns=Mock(), state_path=tmp_path / "active.json")
    lease = TunnelLease("198.51.100.10", ("0.0.0.0/0",), ())
    summary = mgr.apply("192.0.2.1", lease, (), (), ())
    assert summary.full_tunnel
    batch_inputs = "\n".join(stdin for _argv, stdin in calls if stdin)
    assert "192.0.2.1/32" not in batch_inputs
    assert "route add 0.0.0.0/1 dev xfrm-lipmfa0 src 198.51.100.10" in batch_inputs
    assert mgr.cleanup() is True
    assert all("192.0.2.1/32" not in (stdin or "") for _argv, stdin in calls)


def test_xfrm_netconfig_refuses_foreign_iface_and_rolls_back_own_on_error(tmp_path: Path):
    foreign_state: dict[str, object] = {"iface": True, "kind": "xfrm", "if_id": "0x11111111"}
    runner, _calls = _make_ip_runner(foreign_state)
    mgr = XfrmNetworkManager(runner=runner, dns=Mock(), state_path=tmp_path / "active.json")
    lease = TunnelLease("198.51.100.10", ("0.0.0.0/0",), ())
    with pytest.raises(RuntimeError):
        mgr.apply("192.0.2.1", lease, (), (), ())
    assert foreign_state["iface"] is True  # Fremdes Interface bleibt unberührt!

    # Bei DNS-Fehler wird nur die eigene Schnittstelle sauber abgebaut.
    own_state: dict[str, object] = {"iface": False}
    runner2, _calls2 = _make_ip_runner(own_state)
    failing_dns = Mock()
    failing_dns.configure.side_effect = RuntimeError("dbus failed")
    mgr2 = XfrmNetworkManager(runner=runner2, dns=failing_dns, state_path=tmp_path / "a2.json")
    with pytest.raises(RuntimeError):
        mgr2.apply("192.0.2.1", lease, (), ("192.0.2.53",), ())
    assert own_state["iface"] is False


def test_xfrm_netconfig_cleans_up_after_partial_setup_and_retains_state_on_failed_cleanup(
    tmp_path: Path,
):
    state: dict[str, object] = {"iface": False, "fail_del": True}
    base_runner, _calls = _make_ip_runner(state)

    def flaky_runner(argv, *, input=None, **_kwargs):
        if input and "addr add " in input:
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="addr failed")
        if input and "link del " in input and state["fail_del"]:
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="busy")
        return base_runner(argv, input=input)

    state_file = tmp_path / "active.json"
    mgr = XfrmNetworkManager(runner=flaky_runner, dns=Mock(), state_path=state_file)
    lease = TunnelLease("198.51.100.10", ("0.0.0.0/0",), ())
    with pytest.raises(RuntimeError):
        mgr.apply("192.0.2.1", lease, (), (), ())
    # Interface wurde nach link add angelegt, erster Cleanup scheiterte -> State bleibt erhalten!
    assert state["iface"] is True
    assert state_file.is_file()
    assert mgr.cleanup() is False
    assert state_file.is_file()

    # Sobald link del gelingt, baut der erneute Cleanup sauber ab und entfernt die State-Datei.
    state["fail_del"] = False
    assert mgr.cleanup() is True
    assert state["iface"] is False
    assert not state_file.exists()


def test_xfrm_netconfig_treats_netlink_query_error_as_cleanup_failure(tmp_path: Path):
    state_file = tmp_path / "active.json"
    state_file.write_text('{"iface":"xfrm-lipmfa0"}', encoding="utf-8")
    err_runner = Mock(
        return_value=subprocess.CompletedProcess([], 1, stdout="", stderr="Cannot open netlink")
    )
    mgr = XfrmNetworkManager(runner=err_runner, dns=Mock(), state_path=state_file)
    mgr._created_iface = True
    assert mgr.cleanup() is False
    assert mgr._created_iface is True
    assert state_file.is_file()


def test_xfrm_netconfig_rejects_shadowing_local_route_for_vpn_dns(tmp_path: Path):
    def runner(argv, *, input=None, **_kwargs):
        if argv == ["/usr/sbin/ip", "-4", "-j", "route", "show"]:
            body = json.dumps(
                [
                    {"dst": "default", "gateway": "198.51.100.1", "dev": "enp3s0"},
                    {"dst": "192.0.2.0/24", "dev": "enp3s0"},
                ]
            )
            return subprocess.CompletedProcess(argv, 0, stdout=body, stderr="")
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="does not exist")

    mgr = XfrmNetworkManager(runner=runner, dns=Mock(), state_path=tmp_path / "shadow.json")
    lease = TunnelLease("198.51.100.10", ("0.0.0.0/0",), ("192.0.2.53",))
    with pytest.raises(RuntimeError, match="Vorrang"):
        mgr.apply("203.0.113.1", lease, (), ("192.0.2.53",), ())


def test_helper_auth_rejects_system_uids_and_calls_pkcheck(tmp_path: Path):
    stat_file = tmp_path / "stat"
    fields = ["42", "(my (app) 1)", "S"] + ["0"] * 18 + ["987654", "0"]
    stat_file.write_text(" ".join(fields) + "\n", encoding="utf-8")
    assert read_process_start_time(42, stat_path=stat_file) == "987654"

    seen: list[list[str]] = []

    def ok_runner(argv, **_kwargs):
        seen.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    assert not authorize_peer(42, 33, runner=ok_runner, stat_path=stat_file)
    assert seen == []
    assert authorize_peer(42, 1000, runner=ok_runner, stat_path=stat_file)
    assert seen == [
        [
            "/usr/bin/pkcheck",
            "--action-id",
            "de.linux-ipsec-mfa.manage",
            "--process",
            "42,987654,1000",
        ]
    ]


def _make_fake_worker(tmp_path: Path) -> Path:
    script = tmp_path / "fake_worker.py"
    script.write_text(
        f"#!{sys.executable}\n"
        "import os, socket\n"
        "sock = socket.fromfd(0, socket.AF_UNIX, socket.SOCK_SEQPACKET)\n"
        "os.write(1, b'R')\n"
        "parts = sock.recv(4096).split(b'\\x00')\n"
        "assert len(parts) == 7 and parts[5] == b'4d464101'\n"
        "for b in (b'I', b'P', b'M', b'F', b'G'):\n"
        "    os.write(1, b)\n"
        "assert sock.recv(64) == b'012345\\n'\n"
        "os.write(1, b'A')\n"
        "os.write(1, b'C198.51.100.10;0.0.0.0/0;203.0.113.53\\n')\n"
        "if sock.recv(64) == b'QUIT\\n':\n"
        "    os.write(1, b'D')\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def _start_test_server(tmp_path: Path, allow_flag: list[bool], worker_path: Path | None = None):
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
        worker_path=worker_path or _make_fake_worker(tmp_path),
        net_manager=net,
        authorizer=lambda _pid, _uid: allow_flag[0],
        disable_dumpable=False,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    server.ready.wait(timeout=5)
    return server, thread, sock_path, net


_START_MSG = {
    "type": "start",
    "gateway_ip": "192.0.2.1",
    "gateway": "vpn.example.org",
    "username": "alice",
    "psk": "geheimer-psk",
    "password": "geheimes-passwort",
    "dns_servers": ["192.0.2.53"],
    "dns_domains": ["intern.example"],
    "remote_subnets": [],
}


def test_helper_server_rejects_unauthorized_and_busy_callers(tmp_path: Path):
    allow = [False]
    server, thread, sock_path, net = _start_test_server(tmp_path, allow)
    try:
        net.recover_stale.assert_called_once()
        net.cleanup.assert_not_called()
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as denied:
            denied.settimeout(3)
            denied.connect(str(sock_path))
            assert decode_message(denied.recv(4096))["type"] == "error"

        allow[0] = True
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as first:
            first.settimeout(5)
            first.connect(str(sock_path))
            first.sendall(encode_message(_START_MSG))
            while decode_message(first.recv(4096)).get("state") != "warte_auf_sms":
                pass
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as second:
                second.settimeout(2)
                second.connect(str(sock_path))
                busy = decode_message(second.recv(4096))
                assert busy["type"] == "error" and "aktive" in str(busy["message"])
            first.sendall(encode_message({"type": "cancel"}))
    finally:
        server.stop()
        thread.join(timeout=5)


def test_helper_server_runs_full_sms_session_and_cleans_up(tmp_path: Path):
    server, thread, sock_path, net = _start_test_server(tmp_path, [True])
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
            client.settimeout(5)
            client.connect(str(sock_path))
            client.sendall(encode_message(_START_MSG))
            states: list[str] = []
            while True:
                raw = client.recv(4096)
                assert b"geheimer-psk" not in raw and b"geheimes-passwort" not in raw
                msg = decode_message(raw)
                if msg.get("type") != "state":
                    continue
                states.append(str(msg["state"]))
                if msg["state"] == "warte_auf_sms":
                    client.sendall(encode_message({"type": "sms", "code": "012345"}))
                elif msg["state"] == "verbunden":
                    net.apply.assert_called_once()
                    client.sendall(encode_message({"type": "disconnect"}))
                elif msg["state"] == "getrennt":
                    break
            assert "warte_auf_sms" in states and "verbunden" in states
            assert states[-1] == "getrennt"
            assert net.cleanup.call_count >= 1
    finally:
        server.stop()
        thread.join(timeout=5)


def test_helper_server_cleans_up_on_unexpected_client_close(tmp_path: Path):
    server, thread, sock_path, net = _start_test_server(tmp_path, [True])
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
            client.settimeout(5)
            client.connect(str(sock_path))
            client.sendall(encode_message(_START_MSG))
            while decode_message(client.recv(4096)).get("state") != "warte_auf_sms":
                pass
            client.sendall(encode_message({"type": "sms", "code": "012345"}))
            while decode_message(client.recv(4096)).get("state") != "verbunden":
                pass
        deadline = time.monotonic() + 3.0
        while net.cleanup.call_count < 1 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert net.cleanup.call_count >= 1
    finally:
        server.stop()
        thread.join(timeout=5)


def test_helper_preserves_last_worker_alert_on_disconnect_after_connected(tmp_path: Path):
    from linux_ipsec_mfa.vpn.protocol import WORKER_PROGRESS

    assert b"o" in WORKER_PROGRESS and b"e" in WORKER_PROGRESS
    script = tmp_path / "drop_worker.py"
    script.write_text(
        f"#!{sys.executable}\n"
        "import os, socket\n"
        "sock = socket.fromfd(0, socket.AF_UNIX, socket.SOCK_SEQPACKET)\n"
        "os.write(1, b'R')\n"
        "sock.recv(4096)\n"
        "for b in (b'I', b'P', b'M', b'F', b'G'):\n"
        "    os.write(1, b)\n"
        "assert sock.recv(64) == b'012345\\n'\n"
        "os.write(1, b'A')\n"
        "os.write(1, b'C198.51.100.10;0.0.0.0/0;203.0.113.53\\n')\n"
        "os.write(1, b'c')\n"
        "os.write(1, b'o')\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    server, thread, sock_path, _net = _start_test_server(tmp_path, [True], worker_path=script)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
            client.settimeout(5)
            client.connect(str(sock_path))
            client.sendall(encode_message(_START_MSG))
            final: dict[str, object] = {}
            while True:
                msg = decode_message(client.recv(4096))
                if msg.get("state") == "warte_auf_sms":
                    client.sendall(encode_message({"type": "sms", "code": "012345"}))
                elif msg.get("state") == "abgelehnt":
                    final = msg
                    break
            assert "Gateway antwortet nicht mehr" in str(final.get("detail", ""))
    finally:
        server.stop()
        thread.join(timeout=5)


@pytest.mark.parametrize(
    ("routes", "servers", "domains", "expected"),
    [
        (
            ("192.0.2.0/24", "198.51.100.0/24"),
            ("192.0.2.53",),
            (),
            "Durch den Tunnel erreichbar: 192.0.2.0/24, 198.51.100.0/24. VPN-DNS ist aktiv.",
        ),
        (
            (),
            (),
            (),
            "Internetverkehr über IPv4 läuft durch den Tunnel, IPv6 nicht. "
            "VPN-DNS ist nicht aktiv.",
        ),
    ],
)
def test_connected_text_names_reachable_networks(routes, servers, domains, expected):
    summary = ActiveNetworkSummary(
        routes=routes,
        display_routes=routes,
        dns_servers=servers,
        dns_domains=domains,
        full_tunnel=not routes,
    )
    assert _format_connected_text(summary) == expected
