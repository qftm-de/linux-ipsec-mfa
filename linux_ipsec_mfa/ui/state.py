# SPDX-License-Identifier: GPL-2.0-or-later
from dataclasses import dataclass
from enum import Enum

from linux_ipsec_mfa.core.connection import State

SIMULATION_NOTICE = "Simulation – kein VPN-Tunnel"


class StatusTone(Enum):
    NEUTRAL = "neutral"
    BUSY = "busy"
    WARNING = "warning"
    SUCCESS = "success"
    ERROR = "error"


@dataclass(frozen=True)
class UiState:
    state: State
    status_text: str
    detail_text: str
    simulation_notice: str
    tone: StatusTone
    can_save: bool
    can_edit_profile: bool
    can_connect: bool
    can_cancel: bool
    can_disconnect: bool
    show_sms_prompt: bool
    can_submit_sms: bool
    error_message: str | None = None
    info_message: str | None = None
    log_entries: tuple[str, ...] = ()


_STATE_PRESENTATION: dict[State, tuple[str, str, StatusTone]] = {
    State.IDLE: (
        "Getrennt",
        "Profil prüfen und Verbindung starten.",
        StatusTone.NEUTRAL,
    ),
    State.SIGNING_IN: (
        "Anmeldung läuft",
        "Anmeldedaten werden geprüft. Warte auf SMS-Anforderung.",
        StatusTone.BUSY,
    ),
    State.WAITING: (
        "Warte auf SMS-Code",
        "Sechsstelligen SMS-Code eingeben und bestätigen.",
        StatusTone.WARNING,
    ),
    State.VERIFYING: (
        "Code wird geprüft",
        "Der SMS-Code wurde einmalig übergeben.",
        StatusTone.BUSY,
    ),
    State.CONNECTED: (
        "Verbunden",
        "Simulierter Ablauf erfolgreich abgeschlossen.",
        StatusTone.SUCCESS,
    ),
    State.REJECTED: (
        "Anmeldung abgelehnt",
        "Anmeldung fehlgeschlagen. Zugangsdaten oder SMS-Code prüfen.",
        StatusTone.ERROR,
    ),
    State.EXPIRED: (
        "Zeitüberschreitung",
        "Der Anmeldeversuch ist abgelaufen. Bitte erneut verbinden.",
        StatusTone.WARNING,
    ),
    State.CANCELLED: (
        "Abgebrochen",
        "Der Anmeldeversuch wurde abgebrochen.",
        StatusTone.NEUTRAL,
    ),
}

_EDITABLE_STATES = frozenset({State.IDLE, State.REJECTED, State.EXPIRED, State.CANCELLED})
_ACTIVE_STATES = frozenset({State.SIGNING_IN, State.WAITING, State.VERIFYING})


def state_label(state: State) -> str:
    return _STATE_PRESENTATION[state][0]


def build_ui_state(
    state: State,
    *,
    error_message: str | None = None,
    info_message: str | None = None,
    log_entries: tuple[str, ...] = (),
    simulation_notice: str = SIMULATION_NOTICE,
    detail_text: str | None = None,
) -> UiState:
    status_text, default_detail, tone = _STATE_PRESENTATION[state]
    editable = state in _EDITABLE_STATES
    waiting = state is State.WAITING
    return UiState(
        state=state,
        status_text=status_text,
        detail_text=detail_text if detail_text is not None else default_detail,
        simulation_notice=simulation_notice,
        tone=tone,
        can_save=editable,
        can_edit_profile=editable,
        can_connect=editable,
        can_cancel=state in _ACTIVE_STATES,
        can_disconnect=state is State.CONNECTED,
        show_sms_prompt=waiting,
        can_submit_sms=waiting,
        error_message=error_message,
        info_message=info_message,
        log_entries=log_entries,
    )
