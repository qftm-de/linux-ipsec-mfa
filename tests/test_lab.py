# SPDX-License-Identifier: GPL-2.0-or-later
import os
import subprocess
from pathlib import Path

import pytest

from lab.network import BINARY, Probe, profile_frame
from lab.protocol import normalize_test_dns
from linux_ipsec_mfa.core.connection import Credentials, State

PROFILE = Credentials("vpn.example.org", "test", "psk", "pass\nwort")


def test_profile_frame_preserves_secrets_and_limits_input():
    data = profile_frame(PROFILE, "192.0.2.1")
    assert data == b"192.0.2.1\0vpn.example.org\0test\0psk\0pass\nwort\0\0"
    with_dns = profile_frame(PROFILE, "192.0.2.1", " 192.0.2.53 ")
    expected = b"\x00".join(
        (b"192.0.2.1", b"vpn.example.org", b"test", b"psk", b"pass\nwort", b"192.0.2.53", b"")
    )
    assert with_dns == expected
    with pytest.raises(ValueError):
        profile_frame(Credentials("vpn.example.org", "foo", "a" * 2048, "b"), "192.0.2.1")
    with pytest.raises(ValueError):
        profile_frame(PROFILE, "192.0.2.1", "127.0.0.1")


def test_normalize_test_dns_validates_ipv4_targets():
    assert normalize_test_dns("") == ""
    assert normalize_test_dns("   ") == ""
    assert normalize_test_dns(" 192.0.2.53 ") == "192.0.2.53"
    for invalid in (
        "0.0.0.0",
        "127.0.0.1",
        "127.1.2.3",
        "224.0.0.1",
        "255.255.255.255",
        "2001:db8::53",
        "dns.example.org",
    ):
        with pytest.raises(ValueError):
            normalize_test_dns(invalid)


def test_prompt_only_after_continuation_and_once_per_attempt():
    probe = Probe()
    probe._state = State.SIGNING_IN
    assert not probe.submit_code("0" * 6)
    probe._event(b"G")
    assert probe.state is State.REJECTED
    assert not probe.submit_code("0" * 6)


def test_native_process_cannot_start_in_host_network():
    if not BINARY.exists():
        pytest.skip("Zuerst lab/build.sh ausführen")
    result = subprocess.run([BINARY], input=b"", capture_output=True, timeout=5)
    assert result.returncode != 0
    assert not result.stdout


def test_private_probe_without_credentials_or_gateway():
    if not BINARY.exists():
        pytest.skip("Zuerst lab/build.sh ausführen")
    before = Path("/proc/self/ns/net").stat()
    with subprocess.Popen(
        ["/usr/bin/unshare", "-Ur", BINARY], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as process:
        assert process.stdout.read(1) == b"R"
        assert os.stat(f"/proc/{process.pid}/ns/net").st_ino != before.st_ino
        data, _ = process.communicate(b"", timeout=5)
        assert not data
        assert process.returncode != 0


def test_ui_only_offers_code_after_gtc_and_clears_after_submission():
    from unittest.mock import Mock

    from lab.app import LabController

    probe = Probe()
    controller = LabController(probe)
    assert "Simulation" not in controller.ui_state.simulation_notice
    erased = []
    controller.attach(on_clear_sms=lambda: erased.append(True))
    probe._state = State.SIGNING_IN
    probe._expected = b"IPMFGACD"
    channel = probe._channel = Mock()
    for event in (b"I", b"P", b"M", b"F"):
        probe._event(event)
        assert not controller.ui_state.show_sms_prompt
    probe._event(b"G")
    assert controller.ui_state.show_sms_prompt
    assert not controller.submit_sms_code("９" * 6)
    code = "0" * 5 + "9"
    assert controller.submit_sms_code(code)
    assert not controller.submit_sms_code(code)
    assert erased == [True]
    channel.sendall.assert_called_once_with(code.encode() + b"\n")
    assert code not in repr(controller.ui_state)
    probe._event(b"A")
    assert controller.ui_state.state is State.VERIFYING
    probe._event(b"C")
    assert controller.ui_state.state is State.CONNECTED
    assert "CHILD_SA" in controller.ui_state.detail_text
    controller.disconnect()
    assert controller.ui_state.state is State.IDLE


def test_cancel_before_resolver_callback_never_starts_client(monkeypatch):
    from gi.repository import GLib

    def unexpected(*args, **kwargs):
        pytest.fail("Abgebrochene Anmeldung darf keinen Dienst starten")

    monkeypatch.setattr(subprocess, "Popen", unexpected)
    probe = Probe()
    probe.start(Credentials("192.0.2.1", "test", "psk", "pw"))
    probe.cancel()
    ctx = GLib.MainContext.default()
    while ctx.pending():
        ctx.iteration(False)
    assert probe.state is State.CANCELLED


def test_unexpected_disconnect_not_reported_as_success():
    probe = Probe()
    probe._state = State.CONNECTED
    reader, writer = os.pipe()
    os.close(writer)
    try:
        assert not probe._receive(reader, None)
    finally:
        os.close(reader)
    assert probe.state is State.REJECTED


def test_status_details_preserve_auth_state_and_exclude_input():
    probe = Probe()
    probe._state = State.SIGNING_IN
    probe._expected = b"PMFGACD"
    probe._event(b"r")
    assert probe.state is State.SIGNING_IN
    assert "IKE_SA_INIT" in probe.detail
    probe._event(b"P")
    assert "PSK" in probe.detail
    probe._event(b"?")
    assert probe.state is State.REJECTED
    assert "?" not in probe.detail


def test_private_input_is_a_connected_socket_and_profile_arrives_as_one_message():
    import socket

    from lab.network import _start_client

    if not BINARY.exists():
        pytest.skip("Zuerst lab/build.sh ausführen")
    process, channel = _start_client()
    with process, channel:
        assert channel.type == socket.SOCK_SEQPACKET
        assert process.stdout.read(1) == b"R"
        channel.sendall(b"unvollstaendig")
        assert process.wait(timeout=5) != 0


def test_tunnel_check_events_require_connected_state_and_summarize():
    probe = Probe()
    probe._state = State.SIGNING_IN
    probe._expected = b"IPMFGACD"
    probe._event(b"S")
    assert probe.state is State.REJECTED

    probe = Probe()
    probe.test_dns = "192.0.2.53"
    probe._state = State.VERIFYING
    probe._expected = b"CD"
    probe._event(b"C")
    assert probe.state is State.CONNECTED
    for code in (b"S", b"E", b"T"):
        probe._event(code)
    assert probe.state is State.CONNECTED
    assert "CHILD_SA" in probe.detail
    assert "Split-Tunnel" in probe.detail
    assert "entspricht" in probe.detail
    assert "DNS-Antwort" in probe.detail
    assert "192.0.2" not in probe.detail


def test_tunnel_check_alternative_findings_and_reset():
    probe = Probe()
    probe.test_dns = "192.0.2.53"
    probe._state = State.VERIFYING
    probe._expected = b"CD"
    probe._event(b"C")
    for code in (b"W", b"u", b"o"):
        probe._event(code)
    assert probe.state is State.CONNECTED
    assert "Full-Tunnel" in probe.detail
    assert "keinen IPv4-DNS" in probe.detail
    assert "außerhalb" in probe.detail

    probe._event(b"D")
    assert probe.state is State.IDLE
    assert probe._findings == []
    assert probe._check_codes == []


def test_incomplete_or_contradictory_tunnel_sequences_are_rejected():
    for test_dns, seq in (
        ("", b"CD"),
        ("", b"CWNqD"),
        ("", b"CSuTD"),
        ("", b"CSEfD"),
        ("192.0.2.53", b"CSuqD"),
        ("192.0.2.53", b"CSW"),
    ):
        probe = Probe()
        probe.test_dns = test_dns
        probe._state = State.VERIFYING
        probe._expected = b"CD"
        for code in seq:
            probe._event(bytes([code]))
            if probe.state is State.REJECTED:
                break
        assert probe.state is State.REJECTED, f"Sequenz {seq!r} mit dns={test_dns!r} blieb offen"


def test_valid_sequence_without_override_and_without_gateway_dns():
    probe = Probe()
    probe._state = State.VERIFYING
    probe._expected = b"CD"
    for code in b"CSuqD":
        probe._event(bytes([code]))
    assert probe.state is State.IDLE


def test_lab_controller_validates_test_dns_before_starting_probe():
    from unittest.mock import Mock

    from lab.app import LabController

    probe = Probe()
    probe.start = Mock()
    dns_value = "127.0.0.1"
    controller = LabController(probe, get_test_dns=lambda: dns_value)
    assert not controller.connect(PROFILE)
    probe.start.assert_not_called()
    assert controller.ui_state.error_message is not None
    assert "DNS" in controller.ui_state.error_message

    dns_value = " 192.0.2.53 "
    assert controller.connect(PROFILE)
    assert probe.test_dns == "192.0.2.53"
    probe.start.assert_called_once()


def test_native_probe_rejects_disallowed_dns_target():
    import socket

    from lab.network import _start_client

    if not BINARY.exists():
        pytest.skip("Zuerst lab/build.sh ausführen")
    process, channel = _start_client()
    with process, channel:
        assert process.stdout.read(1) == b"R"
        channel.sendall(b"192.0.2.1\x00vpn.example.org\x00test\x00psk\x00pw\x00127.0.0.1\x00")
        assert process.wait(timeout=5) != 0
        assert not process.stdout.read(1)

    sender, receiver = socket.socketpair(type=socket.SOCK_STREAM)
    with (
        sender,
        receiver,
        subprocess.Popen(
            ["/usr/bin/unshare", "-Ur", BINARY],
            stdin=receiver,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as stream_proc,
    ):
        receiver.close()
        assert stream_proc.stdout.read(1) == b"R"
        sender.sendall(b"192.0.2.1\x00vpn.example.org\x00test\x00psk\x00pw\x00\x00")
        assert stream_proc.wait(timeout=5) != 0
        assert not stream_proc.stdout.read(1)
