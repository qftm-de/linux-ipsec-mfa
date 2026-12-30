# SPDX-License-Identifier: GPL-2.0-or-later
import re
from collections.abc import Callable

import gi

from linux_ipsec_mfa.core.connection import Credentials

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk  # noqa: E402


def _raw_csv_items(text: str) -> tuple[str, ...]:
    stripped = text.strip()
    if not stripped:
        return ()
    return tuple(part.strip() for part in re.split(r"[\s,]+", stripped))


class ProfileSection:
    """Aufklappbarer Profilbereich für Zugangsdaten und optionale Netzvorgaben."""

    def __init__(self, on_save: Callable[[], None]) -> None:
        self.group = Adw.PreferencesGroup()
        self.expander = Adw.ExpanderRow(title="Verbindungsprofil")
        self.expander.set_use_markup(False)
        self.expander.set_expanded(False)

        self.gateway_entry = Adw.EntryRow(title="Gateway")
        self.username_entry = Adw.EntryRow(title="Benutzername")
        self.psk_entry = Adw.PasswordEntryRow(title="PSK")
        self.password_entry = Adw.PasswordEntryRow(title="Passwort")
        self.dns_servers_entry = Adw.EntryRow(title="VPN-DNS (IPv4, optional)")
        self.dns_domains_entry = Adw.EntryRow(title="DNS-Routingdomänen (Split-DNS, optional)")
        self.remote_subnets_entry = Adw.EntryRow(title="Zielnetze (Split-Tunnel CIDR, optional)")
        self.gateway_entry.connect("changed", lambda _: self.update_subtitle())
        self.username_entry.connect("changed", lambda _: self.update_subtitle())

        save_row = Adw.ActionRow(title="Änderungen lokal und im Schlüsselbund sichern")
        self.save_button = Gtk.Button(label="Speichern")
        self.save_button.add_css_class("block")
        self.save_button.add_css_class("suggested-action")
        self.save_button.set_valign(Gtk.Align.CENTER)
        self.save_button.connect("clicked", lambda _: on_save())
        save_row.add_suffix(self.save_button)

        for row in (
            self.gateway_entry,
            self.username_entry,
            self.psk_entry,
            self.password_entry,
            self.dns_servers_entry,
            self.dns_domains_entry,
            self.remote_subnets_entry,
            save_row,
        ):
            self.expander.add_row(row)
        self.group.add(self.expander)
        self.update_subtitle()

    def set_credentials(self, credentials: Credentials) -> None:
        self.gateway_entry.set_text(credentials.gateway)
        self.username_entry.set_text(credentials.username)
        self.psk_entry.set_text(credentials.psk)
        self.password_entry.set_text(credentials.password)
        self.dns_servers_entry.set_text(", ".join(credentials.dns_servers))
        self.dns_domains_entry.set_text(", ".join(credentials.dns_domains))
        self.remote_subnets_entry.set_text(", ".join(credentials.remote_subnets))
        self.update_subtitle()

    def get_credentials(self) -> Credentials:
        return Credentials(
            gateway=self.gateway_entry.get_text(),
            username=self.username_entry.get_text(),
            psk=self.psk_entry.get_text(),
            password=self.password_entry.get_text(),
            dns_servers=_raw_csv_items(self.dns_servers_entry.get_text()),
            dns_domains=_raw_csv_items(self.dns_domains_entry.get_text()),
            remote_subnets=_raw_csv_items(self.remote_subnets_entry.get_text()),
        )

    def set_editable(self, editable: bool, can_save: bool) -> None:
        self.save_button.set_sensitive(can_save)
        for entry in (
            self.gateway_entry,
            self.username_entry,
            self.psk_entry,
            self.password_entry,
            self.dns_servers_entry,
            self.dns_domains_entry,
            self.remote_subnets_entry,
        ):
            entry.set_sensitive(editable)

    def update_subtitle(self) -> None:
        gateway = self.gateway_entry.get_text().strip()
        username = self.username_entry.get_text().strip()
        if gateway and username:
            self.expander.set_subtitle(f"{gateway} ({username})")
        elif gateway:
            self.expander.set_subtitle(gateway)
        else:
            self.expander.set_subtitle("Noch kein Profil konfiguriert")
