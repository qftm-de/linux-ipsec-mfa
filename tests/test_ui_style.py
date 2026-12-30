# SPDX-License-Identifier: GPL-2.0-or-later
import pytest

from linux_ipsec_mfa.core.connection import State
from linux_ipsec_mfa.ui.state import StatusTone, build_ui_state
from linux_ipsec_mfa.ui.style import ORANGE, build_css, palette, tone_colors


def _luminance(color: str) -> float:
    channels = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast(first: str, second: str) -> float:
    high, low = sorted((_luminance(first), _luminance(second)), reverse=True)
    return (high + 0.05) / (low + 0.05)


@pytest.mark.parametrize("dark", [False, True])
@pytest.mark.parametrize("tone", list(StatusTone))
def test_every_status_surface_is_readable(tone: StatusTone, dark: bool) -> None:
    surface = tone_colors(dark)[tone]
    assert _contrast(surface.background, surface.text) >= 4.5
    assert _contrast(surface.text, surface.button_text) >= 4.5
    assert f".status-{tone.value}" in build_css(dark)


@pytest.mark.parametrize("dark", [False, True])
def test_error_color_is_readable_on_message_box_and_visible_as_bar(dark: bool) -> None:
    colors = palette(dark)
    assert _contrast(colors.error, colors.paper) >= 4.5
    assert _contrast(colors.error, tone_colors(dark)[StatusTone.ERROR].background) >= 3


@pytest.mark.parametrize("dark", [False, True])
def test_orange_appears_only_while_sms_code_is_missing(dark: bool) -> None:
    orange_tones = {t for t, s in tone_colors(dark).items() if s.background == ORANGE}
    orange_states = {s for s in State if build_ui_state(s).tone in orange_tones}
    assert orange_states == {State.WAITING}


def test_css_carries_no_provider_palette() -> None:
    css = (build_css(False) + build_css(True)).lower()
    for foreign in ("#20365d", "#354c73", "#78d0ff", "#bce7ff", "#e6f7ff", "#ffa187", "env_"):
        assert foreign not in css
