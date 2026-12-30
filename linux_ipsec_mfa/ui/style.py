# SPDX-License-Identifier: GPL-2.0-or-later
import ctypes
import functools
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from linux_ipsec_mfa.ui.state import StatusTone

ORANGE = "#ff4d00"
_FONT_FILE = Path(__file__).parent / "fonts" / "ArchivoExpanded-ExtraBold.ttf"


@dataclass(frozen=True)
class Palette:
    ink: str
    paper: str
    calm: str
    error: str


@dataclass(frozen=True)
class Surface:
    background: str
    text: str
    button_text: str


_LIGHT = Palette(ink="#121212", paper="#ffffff", calm="#f0f0ef", error="#b00020")
_DARK = Palette(ink="#ffffff", paper="#121212", calm="#2b2b2b", error="#ff8a80")


def palette(dark: bool) -> Palette:
    return _DARK if dark else _LIGHT


def tone_colors(dark: bool) -> dict[StatusTone, Surface]:
    """Orange steht nur für den fehlenden SMS-Code, die volle Fläche nur für den Tunnel."""
    colors = palette(dark)
    calm = Surface(colors.calm, colors.ink, colors.paper)
    return {
        StatusTone.NEUTRAL: calm,
        StatusTone.BUSY: calm,
        StatusTone.WARNING: Surface(ORANGE, _LIGHT.ink, _LIGHT.paper),
        StatusTone.SUCCESS: Surface(colors.ink, colors.paper, colors.ink),
        StatusTone.ERROR: calm,
    }


_BASE_CSS = """
@define-color accent_bg_color {ink};
@define-color accent_fg_color {paper};
@define-color accent_color {ink};

button.block {{ border-radius: 0; padding: 10px 24px; font-weight: 700; }}

.status-panel .status-title {{
    font-family: "Archivo Expanded";
    font-weight: 800;
    font-size: 25pt;
    letter-spacing: -0.03em;
}}
.status-panel button.block {{ border: 2px solid; }}
.status-panel button.block:hover {{ background-image: image(alpha(currentColor, 0.14)); }}
.status-panel button.block:active {{ background-image: image(alpha(currentColor, 0.26)); }}
.status-panel button.block:focus:focus-visible {{ outline-width: 2px; outline-offset: 2px; }}
.status-panel.status-error {{ box-shadow: inset 10px 0 {error}; }}

.sms-field list {{ border-radius: 0; box-shadow: none; border: 2px solid #121212; }}
.sms-field row {{ border-radius: 0; background-color: #ffffff; color: #121212; }}
.sms-field .title {{ opacity: 0.8; }}
.sms-field text {{ font-size: 15pt; letter-spacing: 0.2em; }}

.feedback-label {{ padding: 10px 14px; background-color: {paper}; color: {ink}; }}
.feedback-label.error {{ color: {error}; font-weight: 700; }}

.sections preferencesgroup {{ border-bottom: 1px solid alpha({ink}, 0.16); }}
.sections list.boxed-list {{ background: none; box-shadow: none; border-radius: 0; }}
.sections row {{ border-radius: 0; }}
"""

_TONE_CSS = """
.status-panel.status-{tone} {{ background-color: {background}; color: {text}; }}
.status-panel.status-{tone} button.block {{
    background-color: {text}; color: {button_text}; border-color: {text}; outline-color: {text};
}}
.status-panel.status-{tone} button.quiet {{ background-color: transparent; color: {text}; }}
"""


def build_css(dark: bool) -> str:
    tones = (
        _TONE_CSS.format(
            tone=tone.value,
            background=surface.background,
            text=surface.text,
            button_text=surface.button_text,
        )
        for tone, surface in tone_colors(dark).items()
    )
    colors = palette(dark)
    base = _BASE_CSS.format(
        ink=colors.ink, paper=colors.paper, calm=colors.calm, error=colors.error
    )
    return base + "".join(tones)


@functools.cache
def install_style(display: Any) -> None:
    """Lädt Schrift und Farben einmal je Display und folgt danach dem Hell-Dunkel-Wechsel."""
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, Gtk

    # Nur für diesen Prozess, nicht systemweit. Ohne Schrift greift die Systemschrift.
    ctypes.CDLL("libfontconfig.so.1").FcConfigAppFontAddFile(None, os.fsencode(_FONT_FILE))

    provider = Gtk.CssProvider()
    manager = Adw.StyleManager.get_for_display(display)

    def _reload(*_args: object) -> None:
        provider.load_from_string(build_css(manager.get_dark()))

    _reload()
    manager.connect("notify::dark", _reload)
    Gtk.StyleContext.add_provider_for_display(
        display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
    )
