# SPDX-License-Identifier: GPL-2.0-or-later
from collections.abc import Callable
from dataclasses import replace

import pytest

from linux_ipsec_mfa.core.connection import Connection, State
from linux_ipsec_mfa.vpn.simulation import (
    NO_SMS_USERNAME,
    TEST_CODE,
    TEST_CREDENTIALS,
    TEST_EXPIRED_CODE,
    Simulation,
)


class Clock:
    """Geplante Rückmeldungen ohne Wartezeit einzeln zustellen."""

    def __init__(self) -> None:
        self.pending: list[tuple[int, Callable[[], None]]] = []

    def schedule(self, delay_ms: int, callback: Callable[[], None]) -> None:
        self.pending.append((delay_ms, callback))

    def deliver(self) -> None:
        event = min(self.pending, key=lambda item: item[0])
        self.pending.remove(event)
        event[1]()


def test_sms_is_accepted_only_once_in_same_attempt() -> None:
    clock = Clock()
    session = Simulation(clock.schedule)
    events = []
    session.on_change = events.append
    assert session.state == State.IDLE
    session.start()
    session.start()
    assert not session.submit_code("012345")
    clock.deliver()
    assert session.submit_code("012345")
    assert not session.submit_code("123456")
    clock.deliver()
    clock.deliver()  # Ein früher gestarteter Timer darf die Verbindung nicht beenden.
    session.start()
    session.cancel()
    assert session.state == State.CONNECTED
    session.disconnect()
    assert events == [
        State.SIGNING_IN,
        State.WAITING,
        State.VERIFYING,
        State.CONNECTED,
        State.IDLE,
    ]


@pytest.mark.parametrize(
    "value",
    ["", "12345", "1234567", "１２３４５６", "١٢٣٤٥٦", "12345 ", "12345a"],
)
def test_invalid_format_leaves_prompt_open(value: str) -> None:
    clock = Clock()
    session = Simulation(clock.schedule)
    session.start()
    clock.deliver()
    assert not session.submit_code(value)
    assert session.state == State.WAITING


def test_wrong_code_ends_attempt_until_manual_restart() -> None:
    clock = Clock()
    session = Simulation(clock.schedule)
    session.start()
    clock.deliver()
    assert session.submit_code("654321")
    clock.deliver()
    assert session.state == State.REJECTED
    assert not session.submit_code("012345")
    session.start()
    assert session.state == State.SIGNING_IN


def test_timeout_without_code() -> None:
    clock = Clock()
    session = Simulation(clock.schedule)
    session.start()
    clock.deliver()
    clock.deliver()
    assert session.state == State.EXPIRED
    assert not session.submit_code("012345")


@pytest.mark.parametrize("phase", [State.SIGNING_IN, State.WAITING, State.VERIFYING])
def test_cancel_invalidates_pending_callbacks_even_after_restart(phase: State) -> None:
    clock = Clock()
    session = Simulation(clock.schedule)
    session.start()
    if phase != State.SIGNING_IN:
        clock.deliver()
    if phase == State.VERIFYING:
        session.submit_code("012345")
    assert session.state == phase
    session.cancel()
    assert session.state == State.CANCELLED
    old_events, clock.pending = clock.pending, []
    session.start()
    if phase != State.SIGNING_IN:
        clock.deliver()
    if phase == State.VERIFYING:
        session.submit_code("654321")
    for _, callback in old_events:
        callback()
    assert session.state == phase


def test_simulation_implements_connection_interface() -> None:
    session = Simulation(Clock().schedule)
    assert isinstance(session, Connection)


def test_credentials_repr_hides_secrets() -> None:
    text = repr(TEST_CREDENTIALS)
    assert TEST_CREDENTIALS.gateway in text
    assert TEST_CREDENTIALS.username in text
    assert TEST_CREDENTIALS.psk not in text
    assert TEST_CREDENTIALS.password not in text


def test_fictional_test_data_is_provided() -> None:
    assert TEST_CREDENTIALS.gateway == "vpn.example.org"
    assert TEST_CODE == "012345"
    assert TEST_EXPIRED_CODE != TEST_CODE
    assert len(TEST_EXPIRED_CODE) == 6 and TEST_EXPIRED_CODE.isascii()
    assert TEST_EXPIRED_CODE.isdigit()


def test_rejected_password_ends_attempt() -> None:
    clock = Clock()
    session = Simulation(clock.schedule)
    session.start(replace(TEST_CREDENTIALS, password="falsches-passwort"))
    assert session.state == State.SIGNING_IN
    clock.deliver()
    assert session.state == State.REJECTED
    assert not session.submit_code(TEST_CODE)


def test_expired_code_ends_attempt() -> None:
    clock = Clock()
    session = Simulation(clock.schedule)
    session.start()
    clock.deliver()
    assert session.submit_code(TEST_EXPIRED_CODE)
    clock.deliver()
    assert session.state == State.EXPIRED
    assert not session.submit_code(TEST_CODE)


def test_missing_sms_request_times_out() -> None:
    clock = Clock()
    session = Simulation(clock.schedule)
    session.start(replace(TEST_CREDENTIALS, username=NO_SMS_USERNAME))
    clock.deliver()
    assert session.state == State.EXPIRED
    assert not session.submit_code(TEST_CODE)


def test_double_start_while_waiting_keeps_attempt() -> None:
    clock = Clock()
    session = Simulation(clock.schedule)
    events = []
    session.on_change = events.append
    session.start()
    clock.deliver()
    session.start()
    assert session.submit_code(TEST_CODE)
    clock.deliver()
    assert session.state == State.CONNECTED
    assert events == [State.SIGNING_IN, State.WAITING, State.VERIFYING, State.CONNECTED]


def _closure_values(func: Callable[[], None]) -> list[object]:
    values: list[object] = []
    for cell in func.__closure__ or ():
        value = cell.cell_contents
        values.append(value)
        if callable(value) and getattr(value, "__closure__", None):
            values.extend(_closure_values(value))
    return values


def test_submitted_code_is_not_retained() -> None:
    clock = Clock()
    session = Simulation(clock.schedule)
    session.start()
    assert len(clock.pending) == 1
    clock.deliver()
    assert session.submit_code(TEST_CODE)
    assert TEST_CODE not in repr(vars(session))
    for _, callback in clock.pending:
        assert TEST_CODE not in _closure_values(callback)


def test_cancelled_attempt_emits_no_late_status() -> None:
    clock = Clock()
    session = Simulation(clock.schedule)
    events = []
    session.on_change = events.append
    session.start()
    clock.deliver()
    session.cancel()
    stale, clock.pending = clock.pending, []
    session.start()
    clock.deliver()
    expected = list(events)
    for _, callback in stale:
        callback()
    assert events == expected
    assert session.state == State.WAITING


@pytest.mark.parametrize(
    "bad_credentials",
    [
        replace(TEST_CREDENTIALS, gateway=""),
        replace(TEST_CREDENTIALS, gateway="https://vpn.example.org/path"),
        replace(TEST_CREDENTIALS, username=""),
        replace(TEST_CREDENTIALS, psk=""),
        replace(TEST_CREDENTIALS, password=""),
    ],
)
def test_start_rejects_incomplete_or_invalid_credentials(bad_credentials) -> None:
    clock = Clock()
    session = Simulation(clock.schedule)
    with pytest.raises(ValueError):
        session.start(bad_credentials)
    assert session.state == State.IDLE
    assert clock.pending == []
