# SPDX-License-Identifier: GPL-2.0-or-later
import sys
from collections.abc import Callable, Sequence

import gi

from linux_ipsec_mfa.core.connection import Connection, Credentials
from linux_ipsec_mfa.storage.profile import ProfileStore
from linux_ipsec_mfa.ui.controller import ProfileRepository, UiController
from linux_ipsec_mfa.ui.window import MainWindow
from linux_ipsec_mfa.vpn.simulation import TEST_CREDENTIALS, Simulation

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib  # noqa: E402

APP_ID = "de.linux_ipsec_mfa.Client"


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
    """GTK-4-/libadwaita-Anwendung für die Alpha-Simulation."""

    def __init__(
        self,
        *,
        connection_factory: Callable[[], Connection] | None = None,
        profile_store: ProfileRepository | None = None,
        default_credentials: Credentials | None = TEST_CREDENTIALS,
        application_id: str | None = APP_ID,
    ) -> None:
        flags = Gio.ApplicationFlags.DEFAULT_FLAGS
        if application_id is None:
            flags |= Gio.ApplicationFlags.NON_UNIQUE
        super().__init__(application_id=application_id, flags=flags)
        self._connection_factory = connection_factory
        self._profile_store = profile_store if profile_store is not None else ProfileStore()
        self._default_credentials = default_credentials
        self._scheduler: GlibScheduler | None = None
        self.window: MainWindow | None = None

    def do_activate(self) -> None:
        if self.window is None:
            if self._connection_factory is not None:
                connection = self._connection_factory()
                self._scheduler = None
            else:
                self._scheduler = GlibScheduler()
                connection = Simulation(self._scheduler.schedule)
            controller = UiController(
                connection=connection,
                profile_store=self._profile_store,
                default_credentials=self._default_credentials,
            )
            self.window = MainWindow(
                controller=controller,
                application=self,
                on_close=self._on_window_closed,
            )
            self.window.load_initial_profile()
        self.window.present()

    def _on_window_closed(self) -> None:
        if self._scheduler is not None:
            self._scheduler.clear()
            self._scheduler = None
        self.window = None


def main(argv: Sequence[str] | None = None) -> int:
    app = LinuxIpsecMfaApplication()
    args = list(sys.argv) if argv is None else list(argv)
    return int(app.run(args))
