# SPDX-License-Identifier: GPL-2.0-or-later
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from linux_ipsec_mfa.core.connection import Credentials, State
from linux_ipsec_mfa.core.validation import (
    normalize_credentials,
    parse_dns_domains,
    parse_dns_servers,
    parse_remote_subnets,
)
from linux_ipsec_mfa.storage.profile import REAL_PROFILE_ID, TEST_PROFILE_ID, ProfileStore
from linux_ipsec_mfa.storage.secrets import StorageError
from linux_ipsec_mfa.ui.controller import UiController
from linux_ipsec_mfa.ui.state import build_ui_state
from linux_ipsec_mfa.ui.tray import MENU_SIMULATION_ID, build_tray_snapshot
from linux_ipsec_mfa.vpn.simulation import Simulation


class _MemorySecrets:
    def __init__(self) -> None:
        self._pairs: dict[tuple[str, str], tuple[str, str]] = {}

    def set_pair(self, profile: str, secret_id: str, psk: str, password: str) -> None:
        self._pairs[(profile, secret_id)] = (psk, password)

    def get_pair(self, profile: str, secret_id: str) -> tuple[str, str] | None:
        return self._pairs.get((profile, secret_id))

    def delete_pair(self, profile: str, secret_id: str) -> None:
        self._pairs.pop((profile, secret_id), None)


def test_parse_dns_servers_normalizes_and_rejects_disallowed_values():
    assert parse_dns_servers("") == ()
    assert parse_dns_servers(" 192.0.2.53 , 198.51.100.53 , 192.0.2.53 ") == (
        "192.0.2.53",
        "198.51.100.53",
    )
    for bad in (
        "0.0.0.0",
        "127.0.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "2001:db8::53",
        "dns.example.org",
        "192.0.2.53, 198.51.100.53, 203.0.113.53",
    ):
        with pytest.raises(ValueError):
            parse_dns_servers(bad)


def test_parse_dns_domains_normalizes_and_rejects_invalid_values():
    assert parse_dns_domains("") == ()
    assert parse_dns_domains(" Intern.Example , sub.example.org , intern.example ") == (
        "intern.example",
        "sub.example.org",
    )
    for bad in (
        "~intern.example",
        ".intern.example",
        "intern.example.",
        "bad..example",
        "12345",
        ", ".join(f"d{i}.example.org" for i in range(9)),
    ):
        with pytest.raises(ValueError):
            parse_dns_domains(bad)


def test_parse_remote_subnets_validates_strict_cidrs():
    assert parse_remote_subnets("") == ()
    assert parse_remote_subnets(" 192.0.2.0/24 , 198.51.100.10/32 , 192.0.2.0/24 ") == (
        "192.0.2.0/24",
        "198.51.100.10/32",
    )
    for bad in (
        "0.0.0.0/0",
        "0.0.0.0/8",
        "127.0.0.0/8",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "192.0.2.1/24",
        "192.0.2.1",
        "2001:db8::/32",
        ", ".join(f"192.0.2.{i}/32" for i in range(17)),
    ):
        with pytest.raises(ValueError):
            parse_remote_subnets(bad)


def test_profile_store_persists_network_options_and_keeps_v1_compat(tmp_path: Path):
    assert REAL_PROFILE_ID != TEST_PROFILE_ID
    secrets = _MemorySecrets()
    store = ProfileStore(config_dir=tmp_path, secret_store=secrets, profile=REAL_PROFILE_ID)
    creds = Credentials(
        gateway="vpn.example.org",
        username="alice",
        psk="top-psk",
        password="top-password",
        dns_servers=("192.0.2.53",),
        dns_domains=("Intern.Example",),
        remote_subnets=("192.0.2.0/24",),
    )
    store.save(creds)
    raw_json = store.path.read_text(encoding="utf-8")
    assert "top-psk" not in raw_json
    assert "top-password" not in raw_json
    loaded = store.load()
    assert loaded == normalize_credentials(creds)

    # Legacy-Profil ohne optionale Netzfelder bleibt ladbar.
    data = json.loads(raw_json)
    for key in ("dns_servers", "dns_domains", "remote_subnets"):
        data.pop(key, None)
    store.path.write_text(json.dumps(data), encoding="utf-8")
    legacy = store.load()
    assert legacy is not None
    assert legacy.dns_servers == ()
    assert legacy.dns_domains == ()
    assert legacy.remote_subnets == ()

    # Ungültige Feldtypen in der JSON-Datei werden abgewiesen.
    data["dns_servers"] = "192.0.2.53"
    store.path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(StorageError):
        store.load()


def test_controller_and_tray_support_real_mode_and_network_options():
    conn = Mock()
    conn.state = State.IDLE
    conn.detail_text = "Zielnetze: 192.0.2.0/24"
    store = Mock()
    controller = UiController(conn, store, simulation_notice="")

    bad = Credentials("vpn.example.org", "alice", "psk", "pw", dns_servers=("127.0.0.1",))
    assert not controller.connect(bad)
    conn.start.assert_not_called()
    assert controller.ui_state.error_message is not None

    good = Credentials(
        " vpn.example.org ",
        " alice ",
        "psk",
        "pw",
        dns_servers=(" 192.0.2.53 ",),
        dns_domains=(" Intern.Example ",),
        remote_subnets=(" 192.0.2.0/24 ",),
    )
    assert controller.connect(good)
    conn.start.assert_called_once_with(
        Credentials(
            gateway="vpn.example.org",
            username="alice",
            psk="psk",
            password="pw",
            dns_servers=("192.0.2.53",),
            dns_domains=("intern.example",),
            remote_subnets=("192.0.2.0/24",),
        )
    )
    assert controller.ui_state.simulation_notice == ""
    assert controller.ui_state.detail_text == "Zielnetze: 192.0.2.0/24"

    real_ui = build_ui_state(State.CONNECTED, simulation_notice="", detail_text="Tunnel aktiv.")
    tray = build_tray_snapshot(real_ui)
    assert all(item.item_id != MENU_SIMULATION_ID for item in tray.menu_items)
    assert "Simulation" not in tray.tooltip_body
    assert tray.tooltip_body == "Tunnel aktiv."


def test_main_window_edits_optional_fields_and_hides_banner_when_empty(tmp_path: Path):
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from linux_ipsec_mfa.ui.window import MainWindow

    sim = Simulation(lambda _delay, _cb: None)
    store = ProfileStore(
        config_dir=tmp_path, secret_store=_MemorySecrets(), profile=REAL_PROFILE_ID
    )
    controller = UiController(sim, store, simulation_notice="")
    window = MainWindow(controller)
    assert not window.simulation_banner.get_revealed()

    window.gateway_entry.set_text("vpn.example.org")
    window.username_entry.set_text("alice")
    window.psk_entry.set_text("psk")
    window.password_entry.set_text("pw")
    window.dns_servers_entry.set_text("192.0.2.53")
    window.dns_domains_entry.set_text("intern.example")
    window.remote_subnets_entry.set_text("192.0.2.0/24")
    creds = window.get_credentials()
    assert creds.dns_servers == ("192.0.2.53",)
    assert creds.dns_domains == ("intern.example",)
    assert creds.remote_subnets == ("192.0.2.0/24",)
    window.close()
