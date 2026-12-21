# SPDX-License-Identifier: GPL-2.0-or-later
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest

from linux_ipsec_mfa.core.connection import Credentials, State
from linux_ipsec_mfa.storage.profile import ProfileStore
from linux_ipsec_mfa.storage.secrets import KeyringError
from linux_ipsec_mfa.ui.controller import UiController
from linux_ipsec_mfa.ui.state import SIMULATION_NOTICE, StatusTone, UiState, build_ui_state
from linux_ipsec_mfa.vpn.simulation import (
    NO_SMS_USERNAME,
    TEST_CODE,
    TEST_CREDENTIALS,
    TEST_EXPIRED_CODE,
    Simulation,
)


class _Clock:
    def __init__(self) -> None:
        self.now = 0
        self.pending: list[tuple[int, int, Callable[[], None]]] = []
        self._seq = 0

    def schedule(self, delay_ms: int, callback: Callable[[], None]) -> None:
        self._seq += 1
        self.pending.append((self.now + delay_ms, self._seq, callback))

    def deliver(self) -> None:
        event = min(self.pending, key=lambda item: (item[0], item[1]))
        self.pending.remove(event)
        self.now = event[0]
        event[2]()


class _FakeSecretStore:
    def __init__(self) -> None:
        self.items: dict[tuple[str, str], tuple[str, str]] = {}
        self.locked = False

    def get_pair(self, profile: str, generation: str) -> tuple[str, str] | None:
        if self.locked:
            raise KeyringError("Systemschlüsselbund ist gesperrt.")
        return self.items.get((profile, generation))

    def set_pair(self, profile: str, generation: str, psk: str, password: str) -> None:
        if self.locked:
            raise KeyringError("Systemschlüsselbund ist gesperrt.")
        self.items[(profile, generation)] = (psk, password)

    def delete_pair(self, profile: str, generation: str) -> None:
        if self.locked:
            raise KeyringError("Systemschlüsselbund ist gesperrt.")
        self.items.pop((profile, generation), None)


def _make_harness(
    tmp_path: Path,
    *,
    secrets: _FakeSecretStore | None = None,
    default_credentials: Credentials | None = TEST_CREDENTIALS,
) -> tuple[UiController, _Clock, _FakeSecretStore, list[tuple[str, object]]]:
    clock = _Clock()
    secret_store = secrets if secrets is not None else _FakeSecretStore()
    profile_store = ProfileStore(config_dir=tmp_path, secret_store=secret_store)
    events: list[tuple[str, object]] = []
    controller = UiController(
        connection=Simulation(clock.schedule),
        profile_store=profile_store,
        default_credentials=default_credentials,
        on_state_change=lambda ui: events.append(("state", ui)),
        on_clear_sms=lambda: events.append(("clear_sms", None)),
        on_focus_sms=lambda: events.append(("focus_sms", None)),
    )
    return controller, clock, secret_store, events


@pytest.mark.parametrize(
    ("state", "tone", "save", "connect", "cancel", "disconnect", "sms"),
    [
        (State.IDLE, StatusTone.NEUTRAL, True, True, False, False, False),
        (State.SIGNING_IN, StatusTone.BUSY, False, False, True, False, False),
        (State.WAITING, StatusTone.WARNING, False, False, True, False, True),
        (State.VERIFYING, StatusTone.BUSY, False, False, True, False, False),
        (State.CONNECTED, StatusTone.SUCCESS, False, False, False, True, False),
        (State.REJECTED, StatusTone.ERROR, True, True, False, False, False),
        (State.EXPIRED, StatusTone.WARNING, True, True, False, False, False),
        (State.CANCELLED, StatusTone.NEUTRAL, True, True, False, False, False),
    ],
)
def test_build_ui_state_covers_every_connection_state(
    state: State,
    tone: StatusTone,
    save: bool,
    connect: bool,
    cancel: bool,
    disconnect: bool,
    sms: bool,
) -> None:
    ui = build_ui_state(state)
    assert ui.state is state
    assert ui.tone is tone
    assert ui.simulation_notice == SIMULATION_NOTICE
    assert ui.status_text
    assert ui.detail_text
    assert ui.can_save is save
    assert ui.can_edit_profile is save
    assert ui.can_connect is connect
    assert ui.can_cancel is cancel
    assert ui.can_disconnect is disconnect
    assert ui.show_sms_prompt is sms
    assert ui.can_submit_sms is sms


def test_simulation_notice_text_matches_specification() -> None:
    assert SIMULATION_NOTICE == "Simulation – kein VPN-Tunnel"


def test_full_happy_path_save_reload_connect_sms_and_disconnect(tmp_path: Path) -> None:
    controller, clock, secrets, events = _make_harness(tmp_path)
    assert controller.load_initial_profile() == TEST_CREDENTIALS

    custom = replace(TEST_CREDENTIALS, gateway="vpn2.example.org")
    assert controller.save_profile(custom)
    assert controller.ui_state.info_message == "Profil gespeichert."
    assert controller.ui_state.error_message is None

    restarted, clock, _, events = _make_harness(tmp_path, secrets=secrets)
    loaded = restarted.load_initial_profile()
    assert loaded == custom

    assert restarted.connect(loaded)
    assert restarted.ui_state.state is State.SIGNING_IN
    assert not restarted.ui_state.can_connect
    assert not restarted.ui_state.can_save
    assert restarted.ui_state.can_cancel
    assert not restarted.ui_state.show_sms_prompt

    events.clear()
    clock.deliver()
    assert restarted.ui_state.state is State.WAITING
    assert restarted.ui_state.show_sms_prompt
    assert restarted.ui_state.can_submit_sms
    assert [name for name, _ in events] == ["state", "focus_sms"]

    events.clear()
    assert restarted.submit_sms_code(TEST_CODE)
    assert restarted.ui_state.state is State.VERIFYING
    assert not restarted.ui_state.show_sms_prompt
    assert any(name == "clear_sms" for name, _ in events)
    assert TEST_CODE not in repr(vars(restarted))
    assert TEST_CODE not in repr(restarted.ui_state)

    clock.deliver()
    assert restarted.ui_state.state is State.CONNECTED
    assert restarted.ui_state.tone is StatusTone.SUCCESS
    assert restarted.ui_state.can_disconnect
    assert not restarted.ui_state.can_cancel
    assert not restarted.ui_state.can_connect
    assert restarted.ui_state.simulation_notice == SIMULATION_NOTICE

    restarted.disconnect()
    assert restarted.ui_state.state is State.IDLE
    assert restarted.ui_state.can_connect
    assert restarted.ui_state.can_save


@pytest.mark.parametrize("bad_code", ["", "12345", "1234567", "12345a", "１２３４５６"])
def test_invalid_sms_code_shows_error_and_keeps_prompt_open(
    tmp_path: Path,
    bad_code: str,
) -> None:
    controller, clock, _, events = _make_harness(tmp_path)
    assert controller.connect(TEST_CREDENTIALS)
    clock.deliver()
    events.clear()

    assert not controller.submit_sms_code(bad_code)
    assert controller.ui_state.state is State.WAITING
    assert controller.ui_state.show_sms_prompt
    assert controller.ui_state.error_message is not None
    assert "sechs" in controller.ui_state.error_message.lower()
    assert not any(name == "clear_sms" for name, _ in events)

    assert controller.submit_sms_code(TEST_CODE)
    assert controller.ui_state.error_message is None
    assert any(name == "clear_sms" for name, _ in events)


def test_cancel_during_waiting_clears_sms_and_reenables_controls(tmp_path: Path) -> None:
    controller, clock, _, events = _make_harness(tmp_path)
    assert controller.connect(TEST_CREDENTIALS)
    clock.deliver()
    events.clear()

    controller.cancel()
    assert controller.ui_state.state is State.CANCELLED
    assert not controller.ui_state.show_sms_prompt
    assert controller.ui_state.can_connect
    assert controller.ui_state.can_save
    assert any(name == "clear_sms" for name, _ in events)


def test_timeout_during_waiting_clears_sms_and_shows_warning(tmp_path: Path) -> None:
    controller, clock, _, events = _make_harness(tmp_path)
    assert controller.connect(TEST_CREDENTIALS)
    clock.deliver()
    events.clear()

    clock.deliver()
    assert controller.ui_state.state is State.EXPIRED
    assert controller.ui_state.tone is StatusTone.WARNING
    assert not controller.ui_state.show_sms_prompt
    assert controller.ui_state.can_connect
    assert any(name == "clear_sms" for name, _ in events)


def test_rejected_password_and_wrong_code_use_error_tone(tmp_path: Path) -> None:
    controller, clock, _, _ = _make_harness(tmp_path)
    assert controller.connect(replace(TEST_CREDENTIALS, password="falsch"))
    clock.deliver()
    assert controller.ui_state.state is State.REJECTED
    assert controller.ui_state.tone is StatusTone.ERROR
    assert controller.ui_state.can_connect

    assert controller.connect(TEST_CREDENTIALS)
    clock.deliver()
    assert controller.submit_sms_code("654321")
    clock.deliver()
    assert controller.ui_state.state is State.REJECTED
    assert controller.ui_state.tone is StatusTone.ERROR


def test_expired_code_and_missing_sms_end_in_expired(tmp_path: Path) -> None:
    controller, clock, _, _ = _make_harness(tmp_path)
    assert controller.connect(TEST_CREDENTIALS)
    clock.deliver()
    assert controller.submit_sms_code(TEST_EXPIRED_CODE)
    clock.deliver()
    assert controller.ui_state.state is State.EXPIRED

    assert controller.connect(replace(TEST_CREDENTIALS, username=NO_SMS_USERNAME))
    clock.deliver()  # Veralteter 60-s-Timer aus Versuch 1 wird ignoriert.
    assert controller.ui_state.state is State.SIGNING_IN
    clock.deliver()
    assert controller.ui_state.state is State.EXPIRED


def test_double_start_and_save_during_active_attempt_are_blocked(tmp_path: Path) -> None:
    controller, clock, _, _ = _make_harness(tmp_path)
    assert controller.connect(TEST_CREDENTIALS)
    assert not controller.connect(TEST_CREDENTIALS)
    assert not controller.save_profile(TEST_CREDENTIALS)
    assert controller.ui_state.error_message is not None

    clock.deliver()
    assert not controller.connect(TEST_CREDENTIALS)
    assert not controller.save_profile(TEST_CREDENTIALS)


def test_invalid_credentials_on_connect_or_save_show_error_without_starting(
    tmp_path: Path,
) -> None:
    controller, clock, _, _ = _make_harness(tmp_path)
    assert controller.save_profile(TEST_CREDENTIALS)

    bad = replace(TEST_CREDENTIALS, gateway="https://vpn.example.org/pfad")
    assert not controller.connect(bad)
    assert controller.ui_state.state is State.IDLE
    assert controller.ui_state.error_message is not None
    assert clock.pending == []

    assert not controller.save_profile(bad)
    assert controller.ui_state.error_message is not None
    assert controller.load_initial_profile() == TEST_CREDENTIALS


def test_locked_keyring_on_save_and_load_reports_error_and_preserves_profile(
    tmp_path: Path,
) -> None:
    controller, _, secrets, _ = _make_harness(tmp_path)
    assert controller.save_profile(TEST_CREDENTIALS)

    secrets.locked = True
    assert not controller.save_profile(replace(TEST_CREDENTIALS, gateway="vpn2.example.org"))
    assert controller.ui_state.error_message is not None
    assert "gesperrt" in controller.ui_state.error_message
    assert controller.ui_state.simulation_notice == SIMULATION_NOTICE

    restarted, _, _, _ = _make_harness(tmp_path, secrets=secrets)
    assert restarted.load_initial_profile() is None
    assert restarted.ui_state.error_message is not None
    assert "gesperrt" in restarted.ui_state.error_message
    assert restarted.ui_state.simulation_notice == SIMULATION_NOTICE

    secrets.locked = False
    assert restarted.load_initial_profile() == TEST_CREDENTIALS
    assert restarted.ui_state.error_message is None


def test_submit_sms_outside_waiting_returns_false(tmp_path: Path) -> None:
    controller, _, _, _ = _make_harness(tmp_path)
    assert not controller.submit_sms_code(TEST_CODE)
    assert isinstance(controller.ui_state, UiState)


def test_sms_is_cleared_before_hide_and_forwarded_only_once(tmp_path: Path) -> None:
    clock = _Clock()
    sim = Simulation(clock.schedule)
    submitted_count = 0
    original_submit = sim.submit_code

    def counting_submit(code: str) -> bool:
        nonlocal submitted_count
        submitted_count += 1
        return original_submit(code)

    sim.submit_code = counting_submit  # type: ignore[method-assign]
    sms_field = {"text": ""}
    states_when_hidden: list[tuple[State, str]] = []

    def on_state(ui: UiState) -> None:
        if not ui.show_sms_prompt:
            states_when_hidden.append((ui.state, sms_field["text"]))

    controller = UiController(
        connection=sim,
        profile_store=ProfileStore(config_dir=tmp_path, secret_store=_FakeSecretStore()),
        on_state_change=on_state,
        on_clear_sms=lambda: sms_field.__setitem__("text", ""),
    )
    assert controller.connect(TEST_CREDENTIALS)
    clock.deliver()
    sms_field["text"] = TEST_CODE
    assert controller.submit_sms_code(sms_field["text"])
    assert sms_field["text"] == ""
    assert (State.VERIFYING, "") in states_when_hidden
    assert not controller.submit_sms_code("654321")
    assert submitted_count == 1


@pytest.mark.parametrize("action", ["cancel", "submit"])
def test_reentrant_action_from_waiting_callback_clears_sms_and_skips_stale_focus(
    tmp_path: Path,
    action: str,
) -> None:
    clock = _Clock()
    sms_field = {"text": TEST_CODE}
    focus_calls = 0

    def on_focus() -> None:
        nonlocal focus_calls
        focus_calls += 1

    controller: UiController

    def on_state(ui: UiState) -> None:
        if ui.state is State.WAITING:
            if action == "cancel":
                controller.cancel()
            else:
                controller.submit_sms_code(sms_field["text"])

    controller = UiController(
        connection=Simulation(clock.schedule),
        profile_store=ProfileStore(config_dir=tmp_path, secret_store=_FakeSecretStore()),
        on_state_change=on_state,
        on_clear_sms=lambda: sms_field.__setitem__("text", ""),
        on_focus_sms=on_focus,
    )
    assert controller.connect(TEST_CREDENTIALS)
    clock.deliver()
    assert sms_field["text"] == ""
    assert focus_calls == 0
    expected = State.CANCELLED if action == "cancel" else State.VERIFYING
    assert controller.ui_state.state is expected


def test_direct_connect_normalizes_gateway_and_username_like_storage(tmp_path: Path) -> None:
    controller, clock, _, _ = _make_harness(tmp_path)
    padded = replace(
        TEST_CREDENTIALS,
        gateway=f"  {TEST_CREDENTIALS.gateway}  ",
        username=f"  {NO_SMS_USERNAME}  ",
    )
    assert controller.connect(padded)
    clock.deliver()
    assert controller.ui_state.state is State.EXPIRED


def test_profile_write_error_reports_error_and_keeps_existing_profile(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    controller, _, _, _ = _make_harness(tmp_path)
    assert controller.save_profile(TEST_CREDENTIALS)

    def fail_replace(src: Path, dst: Path) -> None:
        raise OSError("Datenträger voll")

    monkeypatch.setattr("linux_ipsec_mfa.storage.profile.os.replace", fail_replace)
    assert not controller.save_profile(replace(TEST_CREDENTIALS, gateway="vpn2.example.org"))
    assert controller.ui_state.info_message is None
    assert controller.ui_state.error_message is not None
    assert "gespeichert" in controller.ui_state.error_message
    assert controller.load_initial_profile() == TEST_CREDENTIALS


def test_minilog_tracks_steps_failure_phase_and_never_leaks_secrets(tmp_path: Path) -> None:
    controller, clock, _, _ = _make_harness(tmp_path)
    secret_creds = replace(
        TEST_CREDENTIALS,
        psk="ultra-geheimer-psk-99",
        password="falsches-geheim-passwort",
    )
    assert controller.connect(secret_creds)
    clock.deliver()
    entries = controller.ui_state.log_entries
    assert entries[-2].endswith(" Anmeldung läuft")
    assert entries[-1].endswith(" Anmeldung abgelehnt (Schritt: Anmeldung läuft)")

    assert controller.connect(TEST_CREDENTIALS)
    clock.deliver()
    assert controller.submit_sms_code("654321")
    clock.deliver()
    entries = controller.ui_state.log_entries
    assert entries[-3].endswith(" Warte auf SMS-Code")
    assert entries[-2].endswith(" Code wird geprüft")
    assert entries[-1].endswith(" Anmeldung abgelehnt (Schritt: Code wird geprüft)")

    joined = "\n".join(entries)
    for secret in (
        "ultra-geheimer-psk-99",
        "falsches-geheim-passwort",
        TEST_CREDENTIALS.psk,
        TEST_CREDENTIALS.password,
        "654321",
    ):
        assert secret not in joined


def test_minilog_deduplicates_unchanged_states_and_logs_failure_detail(tmp_path: Path) -> None:
    class _Connection:
        def __init__(self) -> None:
            self.state = State.IDLE
            self.on_change: Callable[[State], None] | None = None
            self.detail_text = ""

        def start(self, credentials: Credentials | None = None) -> None:
            self._emit(State.SIGNING_IN, "Schritt 1")
            self._emit(State.SIGNING_IN, "Schritt 2")
            self._emit(State.REJECTED, "Netzwerkbefehl fehlgeschlagen.")

        def _emit(self, state: State, detail: str) -> None:
            self.state = state
            self.detail_text = detail
            if self.on_change is not None:
                self.on_change(state)

        def submit_code(self, code: str) -> bool:
            return False

        def cancel(self) -> None:
            pass

        def disconnect(self) -> None:
            pass

    controller = UiController(
        connection=_Connection(),
        profile_store=ProfileStore(config_dir=tmp_path, secret_store=_FakeSecretStore()),
        now=lambda: "09:00:00",
    )
    assert controller.connect(TEST_CREDENTIALS)
    assert controller.ui_state.log_entries == (
        "09:00:00 Anmeldung läuft",
        "09:00:00 Anmeldung abgelehnt (Schritt: Anmeldung läuft): Netzwerkbefehl fehlgeschlagen.",
    )


def test_minilog_labels_unexpected_disconnect_from_connected_clearly(tmp_path: Path) -> None:
    class _DropConnection:
        def __init__(self) -> None:
            self.state = State.IDLE
            self.on_change: Callable[[State], None] | None = None
            self.detail_text = ""

        def start(self, credentials: Credentials | None = None) -> None:
            for st, msg in (
                (State.CONNECTED, "Verbunden (0.0.0.0/0; VPN-DNS aktiv)."),
                (State.REJECTED, "Verbindung wurde getrennt (Zeitüberschreitung)."),
            ):
                self.state = st
                self.detail_text = msg
                if self.on_change is not None:
                    self.on_change(st)

        def submit_code(self, code: str) -> bool:
            return False

        def cancel(self) -> None:
            pass

        def disconnect(self) -> None:
            pass

    controller = UiController(
        connection=_DropConnection(),
        profile_store=ProfileStore(config_dir=tmp_path, secret_store=_FakeSecretStore()),
        now=lambda: "03:15:30",
    )
    assert controller.connect(TEST_CREDENTIALS)
    assert controller.ui_state.log_entries == (
        "03:15:30 Verbunden",
        "03:15:30 Verbindung unterbrochen: Verbindung wurde getrennt (Zeitüberschreitung).",
    )


def test_minilog_uses_fixed_messages_on_storage_errors() -> None:
    class _LeakyRepo:
        def load(self) -> Credentials | None:
            raise KeyringError("Fehler mit leak-psk-load")

        def save(self, credentials: Credentials) -> None:
            raise KeyringError("Fehler mit leak-pw-save")

    controller = UiController(
        connection=Simulation(_Clock().schedule),
        profile_store=_LeakyRepo(),
        now=lambda: "06:00:00",
    )
    assert controller.load_initial_profile() is None
    assert not controller.save_profile(TEST_CREDENTIALS)
    joined = "\n".join(controller.ui_state.log_entries)
    assert "leak-psk-load" not in joined
    assert "leak-pw-save" not in joined
    assert "Schlüsselbund" in joined


def test_minilog_is_bounded_evicts_oldest_and_can_be_cleared(tmp_path: Path) -> None:
    counter = 0

    def next_ts() -> str:
        nonlocal counter
        counter += 1
        return f"00:00:{counter:02d}"

    controller = UiController(
        connection=Simulation(_Clock().schedule),
        profile_store=ProfileStore(config_dir=tmp_path, secret_store=_FakeSecretStore()),
        now=next_ts,
    )
    bad = replace(TEST_CREDENTIALS, gateway="https://ungueltig.example.org/x")
    for _ in range(65):
        controller.connect(bad)

    entries = controller.ui_state.log_entries
    assert len(entries) == 50
    assert entries[0].startswith("00:00:16 ")
    assert entries[-1].startswith("00:00:65 ")
    controller.clear_log()
    assert controller.ui_state.log_entries == ()
