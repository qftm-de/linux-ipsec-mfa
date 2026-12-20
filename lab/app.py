# SPDX-License-Identifier: GPL-2.0-or-later
"""Separater Einstieg für den echten Einwahltest außerhalb des Alpha-Pakets."""

import ctypes
from collections.abc import Callable
from dataclasses import replace

from lab.network import Probe
from lab.protocol import normalize_test_dns
from linux_ipsec_mfa.core.connection import Credentials, State
from linux_ipsec_mfa.storage.profile import ProfileStore
from linux_ipsec_mfa.ui.controller import UiController
from linux_ipsec_mfa.ui.state import UiState


class LabController(UiController):
    def __init__(self, probe: Probe, *, get_test_dns: Callable[[], str] | None = None):
        self.probe = probe
        self._get_test_dns = get_test_dns
        super().__init__(probe, ProfileStore(profile="sms-labortest"))

    def connect(self, credentials: Credentials) -> bool:
        if not self.ui_state.can_connect:
            return False
        raw_dns = self._get_test_dns() if self._get_test_dns is not None else ""
        try:
            clean_dns = normalize_test_dns(raw_dns)
        except ValueError as error:
            self._info_message = None
            self._error_message = str(error)
            self._append_log("Verbindung nicht gestartet (ungültiger Test-DNS-Server).")
            self._notify()
            return False
        self.probe.test_dns = clean_dns
        return super().connect(credentials)

    @property
    def ui_state(self) -> UiState:
        ui = super().ui_state
        title = {
            State.REJECTED: "Test fehlgeschlagen",
            State.CONNECTED: "Tunnel im Testnetz aktiv",
        }.get(ui.state, ui.status_text)
        return replace(
            ui,
            status_text=title,
            detail_text=self.probe.detail,
            simulation_notice="Echter Login mit SMS – nur im isolierten Testnetz",
        )


def main() -> int:
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw

    from linux_ipsec_mfa.ui.window import MainWindow

    if ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) != 0:  # PR_SET_DUMPABLE
        raise SystemExit("Speicherabbilder lassen sich nicht deaktivieren.")

    def activate(app):
        if window := app.get_active_window():
            window.present()
            return
        dns_entry = Adw.EntryRow(title="Test-DNS-Server (IPv4, optional)")

        def report(ui):
            # Nur fest vorgegebene Schritte, keine Eingaben oder Meldungen der Gegenstelle.
            dns_entry.set_sensitive(ui.can_edit_profile)
            print(ui.detail_text, flush=True)

        controller = LabController(Probe(), get_test_dns=dns_entry.get_text)
        window = MainWindow(controller, application=app, on_state_applied=report)
        window.set_title("linux-ipsec-mfa – Einwahltest")
        window.connect_button.set_label("Einmal verbinden")
        window.profile_expander.add_row(dns_entry)
        window.load_initial_profile()
        window.profile_expander.set_expanded(True)
        window.present()

    app = Adw.Application(application_id="de.linux_ipsec_mfa.Einwahltest")
    app.connect("activate", activate)
    return app.run([])


if __name__ == "__main__":
    raise SystemExit(main())
