# SPDX-License-Identifier: GPL-2.0-or-later
import ctypes
import sys
from collections.abc import Callable, Sequence

import gi

from linux_ipsec_mfa.core.connection import Connection, Credentials
from linux_ipsec_mfa.storage.profile import REAL_PROFILE_ID, TEST_PROFILE_ID, ProfileStore
from linux_ipsec_mfa.ui.about import APP_ID
from linux_ipsec_mfa.ui.controller import ProfileRepository, UiController
from linux_ipsec_mfa.ui.state import SIMULATION_NOTICE, UiState
from linux_ipsec_mfa.ui.tray import TrayActions, TrayBackend, TrayController
from linux_ipsec_mfa.ui.tray_dbus import DbusTrayBackend
from linux_ipsec_mfa.ui.window import MainWindow
from linux_ipsec_mfa.vpn.client import VpnConnection
from linux_ipsec_mfa.vpn.simulation import TEST_CREDENTIALS, Simulation

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib  # noqa: E402


class GlibScheduler:
    """Verwaltet aktive GLib-Timer und bricht sie beim Schließen sauber ab."""

    def __init__(self) -> None:
        self._source_ids: set[int] = set()

    @property
    def pending_count(self) -> int:
        return len(self._source_ids)

    def schedule(self, delay_ms: int, callback: Callable[[], None]) -> None:
        holder: list[int] = []

        def _once() -> bool:
            if holder:
                self._source_ids.discard(holder[0])
            callback()
            return GLib.SOURCE_REMOVE

        source_id = int(GLib.timeout_add(delay_ms, _once))
        holder.append(source_id)
        self._source_ids.add(source_id)

    def clear(self) -> None:
        for source_id in tuple(self._source_ids):
            GLib.source_remove(source_id)
        self._source_ids.clear()


class LinuxIpsecMfaApplication(Adw.Application):
    """GTK-4-/libadwaita-Anwendung für echten IPsec-VPN-Betrieb oder Simulation."""

    def __init__(
        self,
        *,
        simulation: bool = True,
        connection_factory: Callable[[], Connection] | None = None,
        profile_store: ProfileRepository | None = None,
        default_credentials: Credentials | None = None,
        tray_backend: TrayBackend | None = None,
        enable_tray: bool = True,
        application_id: str | None = APP_ID,
    ) -> None:
        flags = Gio.ApplicationFlags.DEFAULT_FLAGS
        if application_id is None:
            flags |= Gio.ApplicationFlags.NON_UNIQUE
        super().__init__(application_id=application_id, flags=flags)
        if application_id is not None:
            GLib.set_prgname(application_id)
        self._simulation = simulation
        self._connection_factory = connection_factory
        default_profile = TEST_PROFILE_ID if simulation else REAL_PROFILE_ID
        self._profile_store = (
            profile_store if profile_store is not None else ProfileStore(profile=default_profile)
        )
        if default_credentials is None and simulation:
            self._default_credentials: Credentials | None = TEST_CREDENTIALS
        else:
            self._default_credentials = default_credentials
        self._tray_backend = tray_backend
        self._enable_tray = enable_tray
        self._scheduler: GlibScheduler | None = None
        self._tray: TrayController | None = None
        self.window: MainWindow | None = None

    def do_activate(self) -> None:
        if self.window is None:
            connection = self._create_connection()
            controller = UiController(
                connection=connection,
                profile_store=self._profile_store,
                default_credentials=self._default_credentials,
                simulation_notice=SIMULATION_NOTICE if self._simulation else "",
            )
            self.window = MainWindow(
                controller=controller,
                application=self,
                on_close=self._on_window_closed,
                on_state_applied=self._on_ui_state,
            )
            self._start_tray(controller)
            self.window.load_initial_profile()
        self.window.present()

    def _create_connection(self) -> Connection:
        if self._connection_factory is not None:
            self._scheduler = None
            return self._connection_factory()
        if not self._simulation:
            self._scheduler = None
            return VpnConnection()
        self._scheduler = GlibScheduler()
        return Simulation(self._scheduler.schedule)

    def _start_tray(self, controller: UiController) -> None:
        if not self._enable_tray:
            return
        backend = self._tray_backend if self._tray_backend is not None else DbusTrayBackend()
        actions = TrayActions(
            on_connect=self._tray_connect,
            on_cancel=controller.cancel,
            on_disconnect=controller.disconnect,
            on_show_window=self._tray_show_window,
            on_quit=self._tray_quit,
        )
        self._tray = TrayController(backend=backend, actions=actions)
        self._tray.start(controller.ui_state)

    def _on_ui_state(self, ui: UiState) -> None:
        if self._tray is not None:
            self._tray.update(ui)

    def _tray_connect(self) -> None:
        if self.window is not None:
            self.window.trigger_connect()

    def _tray_show_window(self) -> None:
        if self.window is not None:
            self.window.present()

    def _tray_quit(self) -> None:
        if self.window is not None:
            self.window.close()
        self.quit()

    def _on_window_closed(self) -> None:
        if self._tray is not None:
            self._tray.close()
            self._tray = None
        if self._scheduler is not None:
            self._scheduler.clear()
            self._scheduler = None
        self.window = None


def main(argv: Sequence[str] | None = None) -> int:
    if ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) != 0:  # PR_SET_DUMPABLE
        raise SystemExit("Speicherabbilder lassen sich nicht deaktivieren.")
    raw_args = list(sys.argv) if argv is None else list(argv)
    simulation = "--simulation" in raw_args[1:]
    gtk_args = [raw_args[0], *(arg for arg in raw_args[1:] if arg != "--simulation")]
    app = LinuxIpsecMfaApplication(simulation=simulation)
    return int(app.run(gtk_args))
