# SPDX-License-Identifier: GPL-2.0-or-later
from collections.abc import Callable
from pathlib import Path

import pytest

from linux_ipsec_mfa.storage.profile import ProfileStore
from linux_ipsec_mfa.storage.secrets import KeyringError
from linux_ipsec_mfa.ui.state import SIMULATION_NOTICE
from linux_ipsec_mfa.vpn.simulation import TEST_CODE, TEST_CREDENTIALS, Simulation


def _require_gtk():
    try:
        import gi

        gi.require_version("Gtk", "4.0")
        gi.require_version("Adw", "1")
        from gi.repository import Adw, Gdk, GLib, Gtk
    except (ImportError, ValueError) as exc:
        pytest.skip(f"GTK 4 / libadwaita nicht verfügbar: {exc}")
    if not Gtk.init_check():
        pytest.skip("Kein GTK-4-Display verfügbar (unter xvfb-run ausführen).")
    if Gdk.Display.get_default() is None:
        pytest.skip("Kein Gdk.Display verfügbar (unter xvfb-run ausführen).")
    Adw.init()
    return Gtk, Adw, GLib


def _pump_events(glib) -> None:
    ctx = glib.MainContext.default()
    while ctx.pending():
        ctx.iteration(False)


class _Clock:
    def __init__(self) -> None:
        self.now = 0
        self.pending: list[tuple[int, int, Callable[[], None]]] = []
        self._seq = 0

    def schedule(self, delay_ms: int, callback: Callable[[], None]) -> None:
        self._seq += 1
        self.pending.append((self.now + delay_ms, self._seq, callback))

    def deliver(self) -> None:
        event = min(self.pending, key=lambda item: (item[0], item[1]))
        self.pending.remove(event)
        self.now = event[0]
        event[2]()


class _FakeSecretStore:
    def __init__(self) -> None:
        self.items: dict[tuple[str, str], tuple[str, str]] = {}
        self.locked = False

    def get_pair(self, profile: str, generation: str) -> tuple[str, str] | None:
        if self.locked:
            raise KeyringError("Systemschlüsselbund ist gesperrt.")
        return self.items.get((profile, generation))

    def set_pair(self, profile: str, generation: str, psk: str, password: str) -> None:
        if self.locked:
            raise KeyringError("Systemschlüsselbund ist gesperrt.")
        self.items[(profile, generation)] = (psk, password)

    def delete_pair(self, profile: str, generation: str) -> None:
        if self.locked:
            raise KeyringError("Systemschlüsselbund ist gesperrt.")
        self.items.pop((profile, generation), None)


def _create_window(tmp_path: Path):
    from linux_ipsec_mfa.ui.controller import UiController
    from linux_ipsec_mfa.ui.window import MainWindow

    clock = _Clock()
    secrets = _FakeSecretStore()
    store = ProfileStore(config_dir=tmp_path, secret_store=secrets)
    window: MainWindow

    controller = UiController(
        connection=Simulation(clock.schedule),
        profile_store=store,
        default_credentials=TEST_CREDENTIALS,
    )
    window = MainWindow(controller=controller)
    window.load_initial_profile()
    return window, controller, clock, secrets, store


_ACTIONS = ("connect_button", "submit_sms_button", "cancel_button", "disconnect_button")


def _visible_actions(window) -> set[str]:
    return {name for name in _ACTIONS if getattr(window, name).get_visible()}


def test_window_shows_only_actions_that_apply(tmp_path: Path) -> None:
    _, _, glib = _require_gtk()
    window, _, clock, _, _ = _create_window(tmp_path)
    try:
        assert _visible_actions(window) == {"connect_button"}
        window.connect_button.emit("clicked")
        assert _visible_actions(window) == {"cancel_button"}
        assert window.busy_spinner.get_visible()
        clock.deliver()
        assert _visible_actions(window) == {"submit_sms_button", "cancel_button"}
        assert not window.busy_spinner.get_visible()
        window.sms_entry.set_text(TEST_CODE)
        window.submit_sms_button.emit("clicked")
        assert _visible_actions(window) == {"cancel_button"}
        clock.deliver()
        assert _visible_actions(window) == {"disconnect_button"}
    finally:
        window.close()
        _pump_events(glib)


def test_starting_and_ending_actions_never_share_a_position(tmp_path: Path) -> None:
    """Ein Doppelklick darf nicht den Knopf treffen, der danach an derselben Stelle erscheint."""
    _, _, glib = _require_gtk()
    window, _, _, _, _ = _create_window(tmp_path)
    try:
        start = window.connect_button.get_parent()
        end = window.cancel_button.get_parent()
        assert window.submit_sms_button.get_parent() is start
        assert window.disconnect_button.get_parent() is end
        assert start is not end
    finally:
        window.close()
        _pump_events(glib)


def test_status_font_is_loaded_for_the_app_only(tmp_path: Path) -> None:
    _, _, glib = _require_gtk()
    window, _, _, _, _ = _create_window(tmp_path)
    try:
        families = window.get_pango_context().get_font_map().list_families()
        assert "Archivo Expanded" in {family.get_name() for family in families}
    finally:
        window.close()
        _pump_events(glib)


def test_about_dialog_names_developer_license_and_version() -> None:
    from linux_ipsec_mfa import __version__

    gtk, _, _ = _require_gtk()
    from linux_ipsec_mfa.ui.about import build_about_dialog

    dialog = build_about_dialog()
    assert dialog.get_application_name() == "linux-ipsec-mfa"
    assert dialog.get_developer_name() == "Querfurt Marketing"
    assert dialog.get_version() == __version__
    assert dialog.get_license_type() == gtk.License.GPL_2_0


def test_window_shows_software_version(tmp_path: Path) -> None:
    from linux_ipsec_mfa import __version__

    _, _, glib = _require_gtk()
    window, _, _, _, _ = _create_window(tmp_path)
    try:
        _pump_events(glib)
        assert __version__ in window.header_title.get_subtitle()
    finally:
        window.close()
        _pump_events(glib)


def test_window_initial_layout_simulation_banner_and_masked_inputs(tmp_path: Path) -> None:
    _, adw, glib = _require_gtk()
    window, _, _, _, _ = _create_window(tmp_path)
    try:
        _pump_events(glib)
        assert window.simulation_banner.get_revealed()
        assert window.simulation_banner.get_title() == SIMULATION_NOTICE
        assert not window.profile_expander.get_expanded()
        assert not window.profile_expander.get_use_markup()

        subtitle = window.profile_expander.get_subtitle()
        assert TEST_CREDENTIALS.gateway in subtitle
        assert TEST_CREDENTIALS.username in subtitle
        assert TEST_CREDENTIALS.psk not in subtitle
        assert TEST_CREDENTIALS.password not in subtitle

        assert isinstance(window.psk_entry, adw.PasswordEntryRow)
        assert isinstance(window.password_entry, adw.PasswordEntryRow)
        assert isinstance(window.sms_entry, adw.PasswordEntryRow)

        assert window.connect_button.get_sensitive()
        assert window.save_button.get_sensitive()
        assert not window.cancel_button.get_sensitive()
        assert not window.disconnect_button.get_sensitive()
        assert not window.sms_revealer.get_reveal_child()
    finally:
        window.close()
        _pump_events(glib)


def test_window_full_simulated_connect_sms_and_disconnect_flow(tmp_path: Path) -> None:
    _, _, glib = _require_gtk()
    window, _, clock, _, _ = _create_window(tmp_path)
    try:
        window.connect_button.emit("clicked")
        _pump_events(glib)
        assert window.status_label.get_label() == "Anmeldung läuft"
        assert window.status_card.has_css_class("status-busy")
        assert not window.connect_button.get_sensitive()
        assert not window.save_button.get_sensitive()
        assert window.cancel_button.get_sensitive()

        clock.deliver()
        _pump_events(glib)
        assert window.status_label.get_label() == "Warte auf SMS-Code"
        assert window.status_card.has_css_class("status-warning")
        assert window.sms_revealer.get_reveal_child()

        window.sms_entry.set_text(TEST_CODE)
        window.sms_entry.emit("entry-activated")
        _pump_events(glib)
        assert window.status_label.get_label() == "Code wird geprüft"
        assert window.sms_entry.get_text() == ""
        assert not window.sms_revealer.get_reveal_child()

        clock.deliver()
        _pump_events(glib)
        assert window.status_label.get_label() == "Verbunden"
        assert window.status_card.has_css_class("status-success")
        assert window.disconnect_button.get_sensitive()
        assert window.simulation_banner.get_title() == SIMULATION_NOTICE

        window.disconnect_button.emit("clicked")
        _pump_events(glib)
        assert window.status_label.get_label() == "Getrennt"
        assert window.connect_button.get_sensitive()
    finally:
        window.close()
        _pump_events(glib)


def test_window_invalid_sms_code_shows_inline_error_and_keeps_prompt(tmp_path: Path) -> None:
    _, _, glib = _require_gtk()
    window, _, clock, _, _ = _create_window(tmp_path)
    try:
        window.connect_button.emit("clicked")
        clock.deliver()
        window.sms_entry.set_text("12345")
        window.submit_sms_button.emit("clicked")
        _pump_events(glib)
        assert window.feedback_label.get_visible()
        assert window.feedback_label.has_css_class("error")
        assert "sechs" in window.feedback_label.get_label().lower()
        assert window.sms_revealer.get_reveal_child()
    finally:
        window.close()
        _pump_events(glib)


def test_window_cancel_clears_sms_entry_and_hides_prompt(tmp_path: Path) -> None:
    _, _, glib = _require_gtk()
    window, _, clock, _, _ = _create_window(tmp_path)
    try:
        window.connect_button.emit("clicked")
        clock.deliver()
        window.sms_entry.set_text(TEST_CODE)
        window.cancel_button.emit("clicked")
        _pump_events(glib)

        assert window.sms_entry.get_text() == ""
        assert not window.sms_revealer.get_reveal_child()
        assert window.status_label.get_label() == "Abgebrochen"
        assert window.connect_button.get_sensitive()
    finally:
        window.close()
        _pump_events(glib)


def test_window_save_and_locked_keyring_feedback(tmp_path: Path) -> None:
    _, _, glib = _require_gtk()
    window, _, _, secrets, store = _create_window(tmp_path)
    try:
        window.gateway_entry.set_text("vpn2.example.org")
        window.save_button.emit("clicked")
        _pump_events(glib)
        assert window.feedback_label.get_visible()
        assert window.feedback_label.get_label() == "Profil gespeichert."
        saved = store.load()
        assert saved is not None and saved.gateway == "vpn2.example.org"

        secrets.locked = True
        window.gateway_entry.set_text("vpn3.example.org")
        window.save_button.emit("clicked")
        _pump_events(glib)
        assert window.feedback_label.get_visible()
        assert "gesperrt" in window.feedback_label.get_label()
        assert window.feedback_label.has_css_class("error")

        secrets.locked = False
        reloaded = store.load()
        assert reloaded is not None and reloaded.gateway == "vpn2.example.org"
    finally:
        window.close()
        _pump_events(glib)


def test_window_supports_light_and_dark_adwaita_themes(tmp_path: Path) -> None:
    _, adw, glib = _require_gtk()
    style_manager = adw.StyleManager.get_default()
    previous = style_manager.get_color_scheme()
    window, _, _, _, _ = _create_window(tmp_path)
    try:
        style_manager.set_color_scheme(adw.ColorScheme.FORCE_LIGHT)
        _pump_events(glib)
        assert not style_manager.get_dark()
        assert window.simulation_banner.get_revealed()

        style_manager.set_color_scheme(adw.ColorScheme.FORCE_DARK)
        _pump_events(glib)
        assert style_manager.get_dark()
        assert window.simulation_banner.get_revealed()
    finally:
        style_manager.set_color_scheme(previous)
        window.close()
        _pump_events(glib)


def test_application_activates_main_window_cleanly(tmp_path: Path) -> None:
    _, _, glib = _require_gtk()
    from linux_ipsec_mfa.ui.app import LinuxIpsecMfaApplication
    from linux_ipsec_mfa.ui.window import MainWindow

    store = ProfileStore(config_dir=tmp_path, secret_store=_FakeSecretStore())
    app = LinuxIpsecMfaApplication(
        profile_store=store,
        default_credentials=TEST_CREDENTIALS,
        enable_tray=False,
        application_id="de.linux_ipsec_mfa.TestWindowActivate",
    )
    app.register(None)
    app.activate()
    _pump_events(glib)
    first_window = app.window
    assert isinstance(first_window, MainWindow)
    assert first_window.simulation_banner.get_title() == SIMULATION_NOTICE

    first_window.connect_button.emit("clicked")
    _pump_events(glib)
    assert app._scheduler is not None and app._scheduler.pending_count > 0

    first_window.close()
    _pump_events(glib)
    assert app.window is None
    assert app._scheduler is None

    app.activate()
    _pump_events(glib)
    try:
        second_window = app.window
        assert isinstance(second_window, MainWindow)
        assert second_window is not first_window
    finally:
        if app.window is not None:
            app.window.close()
        _pump_events(glib)


def test_presented_window_focuses_sms_and_remasks_next_prompt(tmp_path: Path) -> None:
    gtk, _, glib = _require_gtk()
    window, _, clock, _, _ = _create_window(tmp_path)
    try:
        window.present()
        _pump_events(glib)
        window.connect_button.emit("clicked")
        clock.deliver()
        _pump_events(glib)

        delegate = window.sms_entry.get_delegate()
        assert isinstance(delegate, gtk.Text)
        assert not delegate.get_visibility()
        assert window.get_focus() in (window.sms_entry, delegate)

        delegate.set_visibility(True)
        assert delegate.get_visibility()
        window.sms_entry.set_text(TEST_CODE)
        window.cancel_button.emit("clicked")
        _pump_events(glib)
        assert window.sms_entry.get_text() == ""
        assert not delegate.get_visibility()

        window.connect_button.emit("clicked")
        clock.deliver()
        _pump_events(glib)
        assert not delegate.get_visibility()
    finally:
        window.close()
        _pump_events(glib)


def test_profile_subtitle_treats_special_chars_as_plain_text(tmp_path: Path) -> None:
    _, _, glib = _require_gtk()
    window, _, _, _, _ = _create_window(tmp_path)
    try:
        window.username_entry.set_text("alice & <bob>")
        _pump_events(glib)
        assert not window.profile_expander.get_use_markup()
        assert "alice & <bob>" in window.profile_expander.get_subtitle()
    finally:
        window.close()
        _pump_events(glib)


def test_cli_help_exits_cleanly() -> None:
    import subprocess
    import sys

    result = subprocess.run(
        [sys.executable, "-m", "linux_ipsec_mfa", "--help"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert result.returncode == 0
    assert "Usage" in result.stdout or "Aufruf" in result.stdout or "help" in result.stdout.lower()


def test_window_minilog_displays_steps_and_clears_on_click(tmp_path: Path) -> None:
    _, _, glib = _require_gtk()
    window, _, clock, _, _ = _create_window(tmp_path)
    try:
        assert not window.log_expander.get_expanded()
        assert not window.log_expander.get_use_markup()
        assert not window.clear_log_button.get_sensitive()

        window.log_expander.set_expanded(True)
        window.connect_button.emit("clicked")
        clock.deliver()
        window.sms_entry.set_text(TEST_CODE)
        window.submit_sms_button.emit("clicked")
        clock.deliver()
        _pump_events(glib)

        text = window.get_log_text()
        assert "Anmeldung läuft" in text
        assert "Warte auf SMS-Code" in text
        assert "Code wird geprüft" in text
        assert "Verbunden" in text
        assert TEST_CODE not in text
        assert window.clear_log_button.get_sensitive()
        assert "Verbunden" in window.log_expander.get_subtitle()

        window.clear_log_button.emit("clicked")
        _pump_events(glib)
        assert window.get_log_text() == ""
        assert not window.clear_log_button.get_sensitive()
        assert window.log_expander.get_subtitle() == "Noch keine Einträge"
    finally:
        window.close()
        _pump_events(glib)
