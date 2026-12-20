# SPDX-License-Identifier: GPL-2.0-or-later
from typing import Any

_CSS = """
@define-color env_primary #20365d;
@define-color env_secondary #354c73;
@define-color env_dark #132037;
@define-color env_accent #78d0ff;
@define-color env_light #bce7ff;
@define-color env_pale #e6f7ff;
@define-color env_muted #6f7d95;
@define-color env_warning #ffa187;
@define-color env_success #198754;
@define-color env_error #a8101e;

@define-color accent_bg_color #20365d;
@define-color accent_fg_color #ffffff;
@define-color accent_color #354c73;

.status-card {
    padding: 18px;
    border-radius: 14px;
    border: 1px solid alpha(@env_secondary, 0.28);
}

.status-dot {
    min-width: 12px;
    min-height: 12px;
    border-radius: 999px;
}

.status-badge {
    padding: 3px 10px;
    border-radius: 999px;
    background-color: alpha(@env_accent, 0.20);
}

.status-neutral .status-dot {
    background-color: @env_muted;
}

.status-busy {
    border-color: alpha(@env_accent, 0.85);
}
.status-busy .status-dot {
    background-color: @env_accent;
}

.status-warning {
    border-color: alpha(@env_warning, 0.85);
}
.status-warning .status-dot {
    background-color: @env_warning;
}

.status-success {
    border-color: alpha(@env_success, 0.80);
}
.status-success .status-dot {
    background-color: @env_success;
}

.status-error {
    border-color: alpha(@env_error, 0.80);
}
.status-error .status-dot {
    background-color: @env_error;
}

.feedback-label {
    padding: 8px 12px;
    border-radius: 8px;
    background-color: alpha(@env_light, 0.18);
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
