# SPDX-License-Identifier: GPL-2.0-or-later
from collections.abc import Callable

import gi

from linux_ipsec_mfa.ui.state import StatusTone, UiState

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk  # noqa: E402

_TONE_CLASSES = tuple(f"status-{tone.value}" for tone in StatusTone)


def _button(label: str, on_click: Callable[[], None], *css_classes: str) -> Gtk.Button:
    button = Gtk.Button(label=label, css_classes=["block", *css_classes])
    button.connect("clicked", lambda _: on_click())
    return button


class StatusPanel:
    """Statusfläche über die volle Breite mit SMS-Feld und den gerade möglichen Aktionen."""

    def __init__(
        self,
        *,
        on_connect: Callable[[], None],
        on_submit_sms: Callable[[], None],
        on_cancel: Callable[[], None],
        on_disconnect: Callable[[], None],
    ) -> None:
        self.status_label = Gtk.Label(xalign=0, wrap=True, hexpand=True)
        self.status_label.add_css_class("status-title")
        self.spinner = Gtk.Spinner(visible=False)
        self.spinner.set_size_request(24, 24)
        self.detail_label = Gtk.Label(xalign=0, wrap=True)
        self.feedback_label = Gtk.Label(xalign=0, wrap=True, visible=False)
        self.feedback_label.add_css_class("feedback-label")

        self.sms_entry = Adw.PasswordEntryRow(title="SMS-Code (6 Ziffern)")
        self.sms_entry.connect("entry-activated", lambda _: on_submit_sms())
        sms_group = Adw.PreferencesGroup(css_classes=["sms-field"])
        sms_group.add(self.sms_entry)
        self.sms_revealer = Gtk.Revealer(
            transition_type=Gtk.RevealerTransitionType.SLIDE_DOWN, child=sms_group
        )

        self.connect_button = _button("Verbinden", on_connect)
        self.submit_sms_button = _button("Code bestätigen", on_submit_sms)
        self.cancel_button = _button("Abbrechen", on_cancel, "quiet")
        self.disconnect_button = _button("Trennen", on_disconnect)
        self.root = self._build_layout()

    def apply(self, ui: UiState) -> None:
        self.status_label.set_label(ui.status_text)
        self.detail_label.set_label(ui.detail_text)
        for css_class in _TONE_CLASSES:
            self.root.remove_css_class(css_class)
        self.root.add_css_class(f"status-{ui.tone.value}")
        busy = ui.tone is StatusTone.BUSY
        self.spinner.set_visible(busy)
        self.spinner.set_spinning(busy)

        for button, available in (
            (self.connect_button, ui.can_connect),
            (self.submit_sms_button, ui.can_submit_sms),
            (self.cancel_button, ui.can_cancel),
            (self.disconnect_button, ui.can_disconnect),
        ):
            button.set_visible(available)
            button.set_sensitive(available)
        self.sms_revealer.set_reveal_child(ui.show_sms_prompt)
        self.sms_entry.set_sensitive(ui.can_submit_sms)
        self._apply_feedback(ui.error_message, ui.info_message)

    def clear_sms(self) -> None:
        self.sms_entry.set_text("")
        self._mask_sms()

    def focus_sms(self) -> None:
        self._mask_sms()
        self.sms_entry.grab_focus()

    def _mask_sms(self) -> None:
        delegate = self.sms_entry.get_delegate()
        if isinstance(delegate, Gtk.Text):
            delegate.set_visibility(False)

    def _apply_feedback(self, error_message: str | None, info_message: str | None) -> None:
        self.feedback_label.remove_css_class("error")
        if error_message:
            self.feedback_label.add_css_class("error")
        message = error_message or info_message or ""
        self.feedback_label.set_label(message)
        self.feedback_label.set_visible(bool(message))

    def _build_layout(self) -> Gtk.Box:
        title_row = Gtk.Box(spacing=12)
        title_row.append(self.status_label)
        title_row.append(self.spinner)

        # Beginnen links, Beenden rechts: Ein Doppelklick trifft so nie den Folgeknopf.
        start = Gtk.Box(hexpand=True)
        start.append(self.connect_button)
        start.append(self.submit_sms_button)
        end = Gtk.Box()
        end.append(self.cancel_button)
        end.append(self.disconnect_button)
        actions = Gtk.Box(spacing=8, vexpand=True, valign=Gtk.Align.END)
        actions.append(start)
        actions.append(end)

        column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        column.set_size_request(-1, 216)
        for setter in ("top", "bottom", "start", "end"):
            getattr(column, f"set_margin_{setter}")(24)
        for widget in (
            title_row,
            self.detail_label,
            self.feedback_label,
            self.sms_revealer,
            actions,
        ):
            column.append(widget)
        root = Gtk.Box(css_classes=["status-panel"])
        root.append(Adw.Clamp(maximum_size=548, hexpand=True, child=column))
        return root
