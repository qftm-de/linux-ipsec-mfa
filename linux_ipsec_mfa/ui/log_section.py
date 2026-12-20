# SPDX-License-Identifier: GPL-2.0-or-later
from collections.abc import Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk  # noqa: E402


class LogSection:
    """Aufklappbares Minilog für Verbindungsschritte ohne Geheimnisse."""

    def __init__(self, on_clear: Callable[[], None]) -> None:
        self.group = Adw.PreferencesGroup()
        self.expander = Adw.ExpanderRow(title="Aktivitätsprotokoll")
        self.expander.set_use_markup(False)
        self.expander.set_expanded(False)

        self.text_view = Gtk.TextView(
            editable=False,
            cursor_visible=False,
            wrap_mode=Gtk.WrapMode.WORD_CHAR,
            monospace=True,
        )
        self.text_view.set_top_margin(8)
        self.text_view.set_bottom_margin(8)
        self.text_view.set_left_margin(10)
        self.text_view.set_right_margin(10)

        scroller = Gtk.ScrolledWindow(
            hscrollbar_policy=Gtk.PolicyType.NEVER,
            min_content_height=120,
            max_content_height=180,
            child=self.text_view,
        )
        log_row = Gtk.ListBoxRow(activatable=False, selectable=False, child=scroller)

        clear_row = Adw.ActionRow(title="Protokoll nur im Arbeitsspeicher")
        self.clear_button = Gtk.Button(label="Leeren")
        self.clear_button.set_valign(Gtk.Align.CENTER)
        self.clear_button.set_sensitive(False)
        self.clear_button.connect("clicked", lambda _: on_clear())
        clear_row.add_suffix(self.clear_button)

        self.expander.add_row(log_row)
        self.expander.add_row(clear_row)
        self.group.add(self.expander)
        self._entries: tuple[str, ...] | None = None
        self.set_entries(())

    def set_entries(self, entries: tuple[str, ...]) -> None:
        if entries == self._entries:
            return
        self._entries = entries
        buf = self.text_view.get_buffer()
        buf.set_text("\n".join(entries))
        self.clear_button.set_sensitive(bool(entries))
        if entries:
            self.expander.set_subtitle(entries[-1])
            end_iter = buf.get_end_iter()
            self.text_view.scroll_to_iter(end_iter, 0.0, False, 0.0, 1.0)
        else:
            self.expander.set_subtitle("Noch keine Einträge")

    def get_text(self) -> str:
        buf = self.text_view.get_buffer()
        start, end = buf.get_bounds()
        return buf.get_text(start, end, False)
