# SPDX-License-Identifier: GPL-2.0-or-later
from typing import Any

_CSS = """
.status-card {
    padding: 18px;
    border-radius: 14px;
    border: 1px solid alpha(@window_fg_color, 0.12);
}

.status-dot {
    min-width: 12px;
    min-height: 12px;
    border-radius: 999px;
}

.status-badge {
    padding: 3px 10px;
    border-radius: 999px;
    background-color: alpha(@window_fg_color, 0.08);
}

.status-neutral .status-dot {
    background-color: alpha(@window_fg_color, 0.45);
}

.status-busy {
    border-color: alpha(@accent_bg_color, 0.55);
}
.status-busy .status-dot {
    background-color: @accent_bg_color;
}

.status-warning {
    border-color: alpha(@warning_bg_color, 0.70);
}
.status-warning .status-dot {
    background-color: @warning_bg_color;
}

.status-success {
    border-color: alpha(@success_bg_color, 0.70);
}
.status-success .status-dot {
    background-color: @success_bg_color;
}

.status-error {
    border-color: alpha(@error_bg_color, 0.70);
}
.status-error .status-dot {
    background-color: @error_bg_color;
}

.feedback-label {
    padding: 8px 12px;
    border-radius: 8px;
    background-color: alpha(@window_fg_color, 0.06);
}
"""


def build_css() -> str:
    return _CSS


def install_css(display: Any) -> None:
    if display is None:
        return
    import gi

    gi.require_version("Gtk", "4.0")
    from gi.repository import Gtk

    provider = Gtk.CssProvider()
    provider.load_from_string(_CSS)
    Gtk.StyleContext.add_provider_for_display(
        display,
        provider,
        Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
    )
