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
from linux_ipsec_mfa.vpn.netconfig import XfrmNetworkManager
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

    assert compute_active_routes(("0.0.0.0/0",), ()) == (("0.0.0.0/1", "128.0.0.0/1"), True)
    assert compute_active_routes(("0.0.0.0/0",), ("192.0.2.0/24",)) == (("192.0.2.0/24",), False)
    with pytest.raises(ValueError):
        compute_active_routes(("192.0.2.0/24",), ("198.51.100.0/24",))

    plan_override = compute_dns_plan(("203.0.113.53",), ("192.0.2.53",), ("intern.example",))
    assert plan_override.servers == ("192.0.2.53",)
    assert plan_override.routing_domains == ("~intern.example",)
    assert not plan_override.default_route

    plan_auto = compute_dns_plan(("203.0.113.53",), (), ())
    assert plan_auto.servers == ("203.0.113.53",)
    assert plan_auto.routing_domains == ("~.",)
    assert plan_auto.default_route


def test_xfrm_network_manager_full_tunnel_and_split_dns():
    commands: list[list[str]] = []

    def runner(argv, **_kwargs):
        commands.append(list(argv))
        if argv[:4] == ["/usr/sbin/ip", "-4", "-j", "route"]:
            body = json.dumps([{"dst": "192.0.2.1", "gateway": "198.51.100.1", "dev": "enp3s0"}])
            return subprocess.CompletedProcess(argv, 0, stdout=body, stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    mgr = XfrmNetworkManager(runner=runner)
    lease = TunnelLease("198.51.100.10", ("0.0.0.0/0",), ("203.0.113.53",))
    summary = mgr.apply("192.0.2.1", lease, (), ("192.0.2.53",), ("intern.example",))
    assert summary.full_tunnel and summary.dns_servers == ("192.0.2.53",)
    expected = [
        "/usr/sbin/ip -4 route replace 192.0.2.1/32 via 198.51.100.1 dev enp3s0 proto 199",
        "/usr/sbin/ip link add dev mfa0 type xfrm if_id 0x4d464101",
        "/usr/sbin/ip -4 route replace 0.0.0.0/1 dev mfa0 src 198.51.100.10",
        "/usr/bin/resolvectl dns mfa0 192.0.2.53",
        "/usr/bin/resolvectl domain mfa0 ~intern.example",
        "/usr/bin/resolvectl default-route mfa0 no",
    ]
    joined = [" ".join(cmd) for cmd in commands]
    for line in expected:
        assert line in joined


def test_xfrm_network_manager_rolls_back_on_error():
    fail_cmds: list[list[str]] = []

    def failing_runner(argv, **_kwargs):
        fail_cmds.append(list(argv))
        if argv[0] == "/usr/bin/resolvectl":
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="err")
        if argv[:4] == ["/usr/sbin/ip", "-4", "-j", "route"]:
            payload = json.dumps([{"dst": "192.0.2.1", "dev": "enp3s0"}])
            return subprocess.CompletedProcess(argv, 0, stdout=payload, stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    lease = TunnelLease("198.51.100.10", ("0.0.0.0/0",), ("203.0.113.53",))
    mgr_fail = XfrmNetworkManager(runner=failing_runner)
    with pytest.raises(RuntimeError):
        mgr_fail.apply("192.0.2.1", lease, (), ("192.0.2.53",), ())
    assert ["/usr/sbin/ip", "link", "del", "dev", "mfa0"] in fail_cmds[-2:]
    assert ["/usr/sbin/ip", "-4", "route", "flush", "proto", "199"] in fail_cmds[-2:]


def test_helper_auth_parses_proc_stat_with_parens_and_calls_pkcheck(tmp_path: Path):
    stat_file = tmp_path / "stat"
    fields = ["42", "(my (app) 1)", "S"] + ["0"] * 18 + ["987654", "0"]
    stat_file.write_text(" ".join(fields) + "\n", encoding="utf-8")
    assert read_process_start_time(42, stat_path=stat_file) == "987654"

    seen: list[list[str]] = []

    def ok_runner(argv, **_kwargs):
        seen.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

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


def _start_test_server(tmp_path: Path, allow_flag: list[bool]):
    sock_path = tmp_path / "helper.sock"
    net = Mock()
    net.apply.return_value = Mock(
        routes=("0.0.0.0/1", "128.0.0.0/1"),
        display_routes=("0.0.0.0/0 (Full-Tunnel)",),
        dns_servers=("192.0.2.53",),
        dns_domains=("intern.example",),
        full_tunnel=True,
    )
    server = HelperServer(
        socket_path=sock_path,
        worker_path=_make_fake_worker(tmp_path),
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


def test_helper_server_rejects_unauthorized_peer(tmp_path: Path):
    server, thread, sock_path, _net = _start_test_server(tmp_path, [False])
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as denied:
            denied.settimeout(3)
            denied.connect(str(sock_path))
            msg = decode_message(denied.recv(4096))
            assert msg["type"] == "error"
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
            assert net.cleanup.call_count >= 2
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
        # Nach unerwartetem Schließen der Client-Verbindung muss der Helper aufräumen.
        deadline = time.monotonic() + 3.0
        while net.cleanup.call_count < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert net.cleanup.call_count >= 2
    finally:
        server.stop()
        thread.join(timeout=5)
