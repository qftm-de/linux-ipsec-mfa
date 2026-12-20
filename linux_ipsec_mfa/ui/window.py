# SPDX-License-Identifier: GPL-2.0-or-later
from collections.abc import Callable

import gi

from linux_ipsec_mfa import __version__
from linux_ipsec_mfa.core.connection import Credentials
from linux_ipsec_mfa.ui.controller import UiController
from linux_ipsec_mfa.ui.log_section import LogSection
from linux_ipsec_mfa.ui.profile_section import ProfileSection
from linux_ipsec_mfa.ui.state import SIMULATION_NOTICE, StatusTone, UiState
from linux_ipsec_mfa.ui.style import install_css

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk  # noqa: E402

_TONE_CLASSES = tuple(f"status-{tone.value}" for tone in StatusTone)


def _pill_button(label: str, *css_classes: str) -> Gtk.Button:
    button = Gtk.Button(label=label)
    button.add_css_class("pill")
    for name in css_classes:
        button.add_css_class(name)
    return button


def _mask_password_row(row: Adw.PasswordEntryRow) -> None:
    delegate = row.get_delegate()
    if isinstance(delegate, Gtk.Text):
        delegate.set_visibility(False)


def _apply_feedback(
    label: Gtk.Label,
    error_message: str | None,
    info_message: str | None,
) -> None:
    label.remove_css_class("error")
    label.remove_css_class("success")
    if error_message:
        label.set_label(error_message)
        label.add_css_class("error")
        label.set_visible(True)
    elif info_message:
        label.set_label(info_message)
        label.add_css_class("success")
        label.set_visible(True)
    else:
        label.set_label("")
        label.set_visible(False)


def _build_sms_section(
    on_submit: Callable[[], None],
) -> tuple[Gtk.Revealer, Adw.PasswordEntryRow, Gtk.Button]:
    group = Adw.PreferencesGroup(title="SMS-Bestätigung")
    sms_entry = Adw.PasswordEntryRow(title="SMS-Code (6 Ziffern)")
    sms_entry.connect("entry-activated", lambda _: on_submit())
    group.add(sms_entry)

    submit_row = Adw.ActionRow(title="Einmalcode prüfen")
    submit_button = _pill_button("Code bestätigen", "suggested-action")
    submit_button.set_valign(Gtk.Align.CENTER)
    submit_button.connect("clicked", lambda _: on_submit())
    submit_row.add_suffix(submit_button)
    group.add(submit_row)

    revealer = Gtk.Revealer(
        transition_type=Gtk.RevealerTransitionType.SLIDE_DOWN,
        reveal_child=False,
        child=group,
    )
    return revealer, sms_entry, submit_button


def _build_status_card(
    on_connect: Callable[[], None],
    on_cancel: Callable[[], None],
    on_disconnect: Callable[[], None],
) -> tuple[Gtk.Box, Gtk.Label, Gtk.Label, Gtk.Label, Gtk.Button, Gtk.Button, Gtk.Button]:
    card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
    card.add_css_class("card")
    card.add_css_class("status-card")

    top_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
    dot = Gtk.Box()
    dot.add_css_class("status-dot")
    dot.set_valign(Gtk.Align.CENTER)
    status_label = Gtk.Label(xalign=0, hexpand=True)
    status_label.add_css_class("title-2")
    top_row.append(dot)
    top_row.append(status_label)

    detail_label = Gtk.Label(xalign=0, wrap=True)
    detail_label.add_css_class("dim-label")
    feedback_label = Gtk.Label(xalign=0, wrap=True, visible=False)
    feedback_label.add_css_class("feedback-label")

    actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    actions.set_margin_top(4)
    connect_btn = _pill_button("Verbinden", "suggested-action")
    cancel_btn = _pill_button("Abbrechen")
    disconnect_btn = _pill_button("Trennen", "destructive-action")
    connect_btn.connect("clicked", lambda _: on_connect())
    cancel_btn.connect("clicked", lambda _: on_cancel())
    disconnect_btn.connect("clicked", lambda _: on_disconnect())
    for button in (connect_btn, cancel_btn, disconnect_btn):
        actions.append(button)
    for widget in (top_row, detail_label, feedback_label, actions):
        card.append(widget)
    return card, status_label, detail_label, feedback_label, connect_btn, cancel_btn, disconnect_btn


class MainWindow(Adw.ApplicationWindow):
    """Hauptfenster des Clients mit Karten-Layout, SMS-Schritt und Profilbereich."""

    def __init__(
        self,
        controller: UiController,
        application: Adw.Application | None = None,
        on_close: Callable[[], None] | None = None,
        on_state_applied: Callable[[UiState], None] | None = None,
    ) -> None:
        super().__init__(
            application=application,
            title="linux-ipsec-mfa",
            default_width=480,
            default_height=620,
        )
        install_css(self.get_display())
        self._controller = controller
        self._on_close = on_close
        self._on_state_applied = on_state_applied
        self._closed = False
        self._profile = ProfileSection(on_save=self._on_save)
        self._log = LogSection(on_clear=self._controller.clear_log)
        self._build_layout()
        self.connect("close-request", self._on_close_request)
        self._controller.attach(
            on_state_change=self.apply_ui_state,
            on_clear_sms=self._clear_sms_entry,
            on_focus_sms=self._focus_sms_entry,
        )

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
        self.status_label.set_label(ui.status_text)
        self.detail_label.set_label(ui.detail_text)
        for css_class in _TONE_CLASSES:
            self.status_card.remove_css_class(css_class)
        self.status_card.add_css_class(f"status-{ui.tone.value}")

        self.connect_button.set_sensitive(ui.can_connect)
        self.cancel_button.set_sensitive(ui.can_cancel)
        self.disconnect_button.set_sensitive(ui.can_disconnect)
        self._profile.set_editable(ui.can_edit_profile, ui.can_save)

        self.sms_revealer.set_reveal_child(ui.show_sms_prompt)
        self.sms_entry.set_sensitive(ui.can_submit_sms)
        self.submit_sms_button.set_sensitive(ui.can_submit_sms)
        _apply_feedback(self.feedback_label, ui.error_message, ui.info_message)
        self._log.set_entries(ui.log_entries)
        if self._on_state_applied is not None:
            self._on_state_applied(ui)

    def _build_layout(self) -> None:
        header = Adw.HeaderBar()
        self.header_title = Adw.WindowTitle(
            title="linux-ipsec-mfa", subtitle=f"IPsec-IKEv2 · Version {__version__}"
        )
        header.set_title_widget(self.header_title)
        self.simulation_banner = Adw.Banner(title=SIMULATION_NOTICE)
        self.simulation_banner.set_revealed(True)

        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        content.set_margin_top(18)
        content.set_margin_bottom(24)
        content.set_margin_start(18)
        content.set_margin_end(18)
        (
            self.status_card,
            self.status_label,
            self.detail_label,
            self.feedback_label,
            self.connect_button,
            self.cancel_button,
            self.disconnect_button,
        ) = _build_status_card(
            self._on_connect,
            self._controller.cancel,
            self._controller.disconnect,
        )
        content.append(self.status_card)
        self.sms_revealer, self.sms_entry, self.submit_sms_button = _build_sms_section(
            self._on_submit_sms
        )
        content.append(self.sms_revealer)
        content.append(self._profile.group)
        content.append(self._log.group)

        clamp = Adw.Clamp(maximum_size=500, child=content)
        scroller = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER, child=clamp)
        scroller.set_vexpand(True)

        toolbar_view = Adw.ToolbarView()
        toolbar_view.add_top_bar(header)
        toolbar_view.add_top_bar(self.simulation_banner)
        toolbar_view.set_content(scroller)
        self.set_content(toolbar_view)

    def _on_close_request(self, _window: Gtk.Window) -> bool:
        if not self._closed:
            self._closed = True
            self._clear_sms_entry()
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

    def _on_connect(self) -> None:
        self.trigger_connect()

    def _on_submit_sms(self) -> None:
        self._controller.submit_sms_code(self.sms_entry.get_text())

    def _clear_sms_entry(self) -> None:
        self.sms_entry.set_text("")
        _mask_password_row(self.sms_entry)

    def _focus_sms_entry(self) -> None:
        _mask_password_row(self.sms_entry)
        self.sms_entry.grab_focus()
