# SPDX-License-Identifier: GPL-2.0-or-later
from collections import deque
from collections.abc import Callable
from datetime import datetime
from typing import Protocol, runtime_checkable

from linux_ipsec_mfa.core.connection import Connection, Credentials, State
from linux_ipsec_mfa.core.validation import is_valid_sms_code, normalize_credentials
from linux_ipsec_mfa.storage.secrets import KeyringError, StorageError
from linux_ipsec_mfa.ui.state import SIMULATION_NOTICE, UiState, build_ui_state, state_label

MAX_LOG_ENTRIES = 50
_SMS_FORMAT_ERROR = "Bitte genau sechs Ziffern (0–9) eingeben (führende Nullen bleiben erhalten)."
_SAVE_BLOCKED_ERROR = "Profil kann während einer aktiven Verbindung nicht gespeichert werden."
_TERMINAL_FAILURE_STATES = frozenset({State.REJECTED, State.EXPIRED, State.CANCELLED})


def _default_timestamp() -> str:
    return datetime.now().strftime("%H:%M:%S")


@runtime_checkable
class ProfileRepository(Protocol):
    def load(self) -> Credentials | None: ...

    def save(self, credentials: Credentials) -> None: ...


class UiController:
    """Verdrahtet Verbindungsablauf, Profilspeicher und UI-Zustand ohne GTK-Abhängigkeit."""

    def __init__(
        self,
        connection: Connection,
        profile_store: ProfileRepository,
        *,
        default_credentials: Credentials | None = None,
        on_state_change: Callable[[UiState], None] | None = None,
        on_clear_sms: Callable[[], None] | None = None,
        on_focus_sms: Callable[[], None] | None = None,
        now: Callable[[], str] | None = None,
        simulation_notice: str = SIMULATION_NOTICE,
    ) -> None:
        self._connection = connection
        self._store = profile_store
        self._default_credentials = default_credentials
        self._on_state_change = on_state_change
        self._on_clear_sms = on_clear_sms
        self._on_focus_sms = on_focus_sms
        self._now = now or _default_timestamp
        self._simulation_notice = simulation_notice
        self._state = connection.state
        self._sms_visible = connection.state is State.WAITING
        self._sms_submitted = False
        self._error_message: str | None = None
        self._info_message: str | None = None
        self._log_entries: deque[str] = deque(maxlen=MAX_LOG_ENTRIES)
        self._connection.on_change = self._handle_connection_state

    @property
    def ui_state(self) -> UiState:
        detail = getattr(self._connection, "detail_text", None)
        return build_ui_state(
            self._state,
            error_message=self._error_message,
            info_message=self._info_message,
            log_entries=tuple(self._log_entries),
            simulation_notice=self._simulation_notice,
            detail_text=detail if isinstance(detail, str) and detail else None,
        )

    def attach(
        self,
        *,
        on_state_change: Callable[[UiState], None] | None = None,
        on_clear_sms: Callable[[], None] | None = None,
        on_focus_sms: Callable[[], None] | None = None,
    ) -> None:
        self._on_state_change = on_state_change
        self._on_clear_sms = on_clear_sms
        self._on_focus_sms = on_focus_sms
        self._notify()

    def clear_log(self) -> None:
        self._log_entries.clear()
        self._notify()

    def load_initial_profile(self) -> Credentials | None:
        self._info_message = None
        try:
            loaded = self._store.load()
        except KeyringError as error:
            self._error_message = str(error)
            self._append_log("Profil laden fehlgeschlagen (Schlüsselbund).")
            self._notify()
            return None
        except StorageError as error:
            self._error_message = str(error)
            self._append_log("Profil laden fehlgeschlagen (Profildatei).")
            self._notify()
            return None
        self._error_message = None
        if loaded is not None:
            self._append_log("Gespeichertes Profil geladen.")
        self._notify()
        return loaded if loaded is not None else self._default_credentials

    def save_profile(self, credentials: Credentials) -> bool:
        if not self.ui_state.can_save:
            self._info_message = None
            self._error_message = _SAVE_BLOCKED_ERROR
            self._notify()
            return False
        try:
            self._store.save(credentials)
        except KeyringError as error:
            self._info_message = None
            self._error_message = str(error)
            self._append_log("Speichern fehlgeschlagen (Schlüsselbund).")
            self._notify()
            return False
        except StorageError as error:
            self._info_message = None
            self._error_message = str(error)
            self._append_log("Speichern fehlgeschlagen (Profildatei).")
            self._notify()
            return False
        self._error_message = None
        self._info_message = "Profil gespeichert."
        self._append_log("Profil gespeichert.")
        self._notify()
        return True

    def connect(self, credentials: Credentials) -> bool:
        if not self.ui_state.can_connect:
            return False
        try:
            normalized = normalize_credentials(credentials)
        except ValueError as error:
            self._info_message = None
            self._error_message = str(error)
            self._append_log("Verbindung nicht gestartet (ungültige Profildaten).")
            self._notify()
            return False
        self._error_message = None
        self._info_message = None
        self._connection.start(normalized)
        return True

    def submit_sms_code(self, code: str) -> bool:
        if self._state is not State.WAITING or self._sms_submitted:
            return False
        if not is_valid_sms_code(code):
            self._info_message = None
            self._error_message = _SMS_FORMAT_ERROR
            self._append_log("SMS-Code abgelehnt: ungültiges Format.")
            self._notify()
            return False
        self._error_message = None
        self._info_message = None
        self._sms_submitted = True
        accepted = self._connection.submit_code(code)
        if not accepted:
            self._sms_submitted = False
            return False
        if self._sms_visible:
            self._clear_sms()
        return True

    def cancel(self) -> None:
        if not self.ui_state.can_cancel:
            return
        self._error_message = None
        self._info_message = None
        self._connection.cancel()

    def disconnect(self) -> None:
        if not self.ui_state.can_disconnect:
            return
        self._error_message = None
        self._info_message = None
        self._connection.disconnect()

    def _handle_connection_state(self, new_state: State) -> None:
        previous_state = self._state
        was_waiting = self._sms_visible
        self._state = new_state
        self._error_message = None
        self._info_message = None
        if new_state is not previous_state:
            self._append_log(self._format_state_log(previous_state, new_state))
        if new_state is State.WAITING:
            self._sms_visible = True
            self._sms_submitted = False
        else:
            self._sms_submitted = False
            if was_waiting:
                self._clear_sms()
        self._notify()
        if (
            new_state is State.WAITING
            and not was_waiting
            and self._state is State.WAITING
            and self._on_focus_sms is not None
        ):
            self._on_focus_sms()

    def _format_state_log(self, previous_state: State, new_state: State) -> str:
        if new_state not in _TERMINAL_FAILURE_STATES:
            return state_label(new_state)
        detail = getattr(self._connection, "detail_text", None)
        suffix = f": {detail}" if isinstance(detail, str) and detail else ""
        if previous_state is State.CONNECTED:
            return f"Verbindung unterbrochen{suffix}"
        return f"{state_label(new_state)} (Schritt: {state_label(previous_state)}){suffix}"

    def _append_log(self, message: str) -> None:
        self._log_entries.append(f"{self._now()} {message}")

    def _clear_sms(self) -> None:
        self._sms_visible = False
        if self._on_clear_sms is not None:
            self._on_clear_sms()

    def _notify(self) -> None:
        if self._on_state_change is not None:
            self._on_state_change(self.ui_state)
