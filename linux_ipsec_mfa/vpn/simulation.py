# SPDX-License-Identifier: GPL-2.0-or-later
from collections.abc import Callable

from linux_ipsec_mfa.core.connection import Credentials, State
from linux_ipsec_mfa.core.validation import is_valid_sms_code, validate_credentials

TEST_GATEWAY = "vpn.example.org"
TEST_USERNAME = "test-benutzer"
TEST_PSK = "test-psk"
TEST_PASSWORD = "test-passwort"
TEST_CODE = "012345"
TEST_EXPIRED_CODE = "000000"
NO_SMS_USERNAME = "test-ohne-sms"
TEST_CREDENTIALS = Credentials(
    gateway=TEST_GATEWAY,
    username=TEST_USERNAME,
    psk=TEST_PSK,
    password=TEST_PASSWORD,
)
REQUEST_DELAY_MS = 300
VERIFY_DELAY_MS = 500
SMS_TIMEOUT_MS = 60_000
REQUEST_TIMEOUT_MS = 90_000
ACTIVE = frozenset({State.SIGNING_IN, State.WAITING, State.VERIFYING})
RESTARTABLE = frozenset({State.IDLE, State.REJECTED, State.EXPIRED, State.CANCELLED})


class Simulation:
    """Simulierter Anmeldeablauf ohne Netzwerkzugriffe oder Systemänderungen."""

    def __init__(self, schedule: Callable[[int, Callable[[], None]], None]) -> None:
        self._schedule = schedule
        self._state = State.IDLE
        self._attempt = 0
        self.on_change: Callable[[State], None] | None = None

    @property
    def state(self) -> State:
        return self._state

    def start(self, credentials: Credentials | None = None) -> None:
        if self._state not in RESTARTABLE:
            return
        active = credentials or TEST_CREDENTIALS
        validate_credentials(active)
        self._attempt += 1
        attempt = self._attempt
        self._set_state(State.SIGNING_IN)
        if active.password != TEST_PASSWORD:
            self._transition_later(attempt, State.SIGNING_IN, REQUEST_DELAY_MS, State.REJECTED)
        elif active.username == NO_SMS_USERNAME:
            self._transition_later(attempt, State.SIGNING_IN, REQUEST_TIMEOUT_MS, State.EXPIRED)
        else:
            self._later(
                attempt,
                State.SIGNING_IN,
                REQUEST_DELAY_MS,
                lambda: self._request_code(attempt),
            )

    def submit_code(self, code: str) -> bool:
        if self._state is not State.WAITING or not is_valid_sms_code(code):
            return False
        attempt = self._attempt
        if code == TEST_EXPIRED_CODE:
            result = State.EXPIRED
        elif code == TEST_CODE:
            result = State.CONNECTED
        else:
            result = State.REJECTED
        self._set_state(State.VERIFYING)
        self._transition_later(attempt, State.VERIFYING, VERIFY_DELAY_MS, result)
        return True

    def cancel(self) -> None:
        if self._state not in ACTIVE:
            return
        self._attempt += 1
        self._set_state(State.CANCELLED)

    def disconnect(self) -> None:
        if self._state is not State.CONNECTED:
            return
        self._attempt += 1
        self._set_state(State.IDLE)

    def _request_code(self, attempt: int) -> None:
        self._set_state(State.WAITING)
        self._transition_later(attempt, State.WAITING, SMS_TIMEOUT_MS, State.EXPIRED)

    def _transition_later(
        self,
        attempt: int,
        expected: State,
        delay_ms: int,
        target: State,
    ) -> None:
        self._later(attempt, expected, delay_ms, lambda: self._set_state(target))

    def _later(
        self,
        attempt: int,
        expected: State,
        delay_ms: int,
        action: Callable[[], None],
    ) -> None:
        def fire() -> None:
            if self._attempt == attempt and self._state is expected:
                action()

        self._schedule(delay_ms, fire)

    def _set_state(self, state: State) -> None:
        if state is self._state:
            return
        self._state = state
        if self.on_change is not None:
            self.on_change(state)
