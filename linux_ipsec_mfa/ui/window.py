# SPDX-License-Identifier: GPL-2.0-or-later
from collections.abc import Callable

import gi

from linux_ipsec_mfa import __version__
from linux_ipsec_mfa.core.connection import Credentials
from linux_ipsec_mfa.ui.about import APP_NAME, build_about_dialog
from linux_ipsec_mfa.ui.controller import UiController
from linux_ipsec_mfa.ui.log_section import LogSection
from linux_ipsec_mfa.ui.profile_section import ProfileSection
from linux_ipsec_mfa.ui.state import SIMULATION_NOTICE, UiState
from linux_ipsec_mfa.ui.status_panel import StatusPanel
from linux_ipsec_mfa.ui.style import install_style

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk  # noqa: E402


class MainWindow(Adw.ApplicationWindow):
    """Hauptfenster des Clients mit Statusfläche, Profilbereich und Protokoll."""

    def __init__(
        self,
        controller: UiController,
        application: Adw.Application | None = None,
        on_close: Callable[[], None] | None = None,
        on_state_applied: Callable[[UiState], None] | None = None,
    ) -> None:
        super().__init__(
            application=application,
            title=APP_NAME,
            default_width=480,
            default_height=620,
        )
        install_style(self.get_display())
        self._controller = controller
        self._on_close = on_close
        self._on_state_applied = on_state_applied
        self._closed = False
        self._status = StatusPanel(
            on_connect=self.trigger_connect,
            on_submit_sms=self._on_submit_sms,
            on_cancel=controller.cancel,
            on_disconnect=controller.disconnect,
        )
        self._profile = ProfileSection(on_save=self._on_save)
        self._log = LogSection(on_clear=self._controller.clear_log)
        self._build_layout()
        self.connect("close-request", self._on_close_request)
        self._controller.attach(
            on_state_change=self.apply_ui_state,
            on_clear_sms=self._status.clear_sms,
            on_focus_sms=self._status.focus_sms,
        )

    @property
    def status_card(self) -> Gtk.Box:
        return self._status.root

    @property
    def status_label(self) -> Gtk.Label:
        return self._status.status_label

    @property
    def feedback_label(self) -> Gtk.Label:
        return self._status.feedback_label

    @property
    def busy_spinner(self) -> Gtk.Spinner:
        return self._status.spinner

    @property
    def sms_revealer(self) -> Gtk.Revealer:
        return self._status.sms_revealer

    @property
    def sms_entry(self) -> Adw.PasswordEntryRow:
        return self._status.sms_entry

    @property
    def submit_sms_button(self) -> Gtk.Button:
        return self._status.submit_sms_button

    @property
    def connect_button(self) -> Gtk.Button:
        return self._status.connect_button

    @property
    def cancel_button(self) -> Gtk.Button:
        return self._status.cancel_button

    @property
    def disconnect_button(self) -> Gtk.Button:
        return self._status.disconnect_button

    @property
    def profile_expander(self) -> Adw.ExpanderRow:
        return self._profile.expander

    @property
    def gateway_entry(self) -> Adw.EntryRow:
        return self._profile.gateway_entry

    @property
    def username_entry(self) -> Adw.EntryRow:
        return self._profile.username_entry

    @property
    def psk_entry(self) -> Adw.PasswordEntryRow:
        return self._profile.psk_entry

    @property
    def password_entry(self) -> Adw.PasswordEntryRow:
        return self._profile.password_entry

    @property
    def dns_servers_entry(self) -> Adw.EntryRow:
        return self._profile.dns_servers_entry

    @property
    def dns_domains_entry(self) -> Adw.EntryRow:
        return self._profile.dns_domains_entry

    @property
    def remote_subnets_entry(self) -> Adw.EntryRow:
        return self._profile.remote_subnets_entry

    @property
    def save_button(self) -> Gtk.Button:
        return self._profile.save_button

    @property
    def log_expander(self) -> Adw.ExpanderRow:
        return self._log.expander

    @property
    def clear_log_button(self) -> Gtk.Button:
        return self._log.clear_button

    def get_log_text(self) -> str:
        return self._log.get_text()

    def load_initial_profile(self) -> None:
        loaded = self._controller.load_initial_profile()
        if loaded is not None:
            self._profile.set_credentials(loaded)

    def get_credentials(self) -> Credentials:
        return self._profile.get_credentials()

    def apply_ui_state(self, ui: UiState) -> None:
        self.simulation_banner.set_title(ui.simulation_notice)
        self.simulation_banner.set_revealed(bool(ui.simulation_notice))
        self._status.apply(ui)
        self._profile.set_editable(ui.can_edit_profile, ui.can_save)

        self._log.set_entries(ui.log_entries)
        if self._on_state_applied is not None:
            self._on_state_applied(ui)

    def _build_layout(self) -> None:
        header = Adw.HeaderBar()
        self.header_title = Adw.WindowTitle(
            title=APP_NAME, subtitle=f"IPsec-IKEv2 · Version {__version__}"
        )
        header.set_title_widget(self.header_title)
        about_button = Gtk.Button(icon_name="help-about-symbolic", tooltip_text="Über")
        about_button.connect("clicked", lambda _: build_about_dialog().present(self))
        header.pack_start(about_button)
        self.simulation_banner = Adw.Banner(title=SIMULATION_NOTICE)
        self.simulation_banner.set_revealed(True)

        sections = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, css_classes=["sections"])
        sections.set_margin_start(12)
        sections.set_margin_end(12)
        sections.set_margin_bottom(24)
        sections.append(self._profile.group)
        sections.append(self._log.group)

        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        content.append(self._status.root)
        content.append(Adw.Clamp(maximum_size=548, child=sections))
        scroller = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER, child=content)
        scroller.set_vexpand(True)

        toolbar_view = Adw.ToolbarView()
        toolbar_view.add_top_bar(header)
        toolbar_view.add_top_bar(self.simulation_banner)
        toolbar_view.set_content(scroller)
        self.set_content(toolbar_view)

    def _on_close_request(self, _window: Gtk.Window) -> bool:
        if not self._closed:
            self._closed = True
            self._status.clear_sms()
            self._controller.attach()
            if self._controller.ui_state.can_disconnect:
                self._controller.disconnect()
            else:
                self._controller.cancel()
            if self._on_close is not None:
                self._on_close()
        return False

    def trigger_connect(self) -> None:
        self._controller.connect(self.get_credentials())

    def _on_save(self) -> None:
        self._controller.save_profile(self.get_credentials())

    def _on_submit_sms(self) -> None:
        self._controller.submit_sms_code(self.sms_entry.get_text())
