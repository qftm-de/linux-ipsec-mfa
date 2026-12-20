# SPDX-License-Identifier: GPL-2.0-or-later
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol, runtime_checkable


class State(Enum):
    IDLE = "getrennt"
    SIGNING_IN = "anmeldung"
    WAITING = "warte_auf_sms"
    VERIFYING = "pruefe_code"
    CONNECTED = "verbunden"
    REJECTED = "abgelehnt"
    EXPIRED = "abgelaufen"
    CANCELLED = "abgebrochen"


@dataclass(frozen=True)
class Credentials:
    gateway: str
    username: str
    psk: str = field(repr=False)
    password: str = field(repr=False)
    dns_servers: tuple[str, ...] = ()
    dns_domains: tuple[str, ...] = ()
    remote_subnets: tuple[str, ...] = ()


@runtime_checkable
class Connection(Protocol):
    on_change: Callable[[State], None] | None

    @property
    def state(self) -> State: ...

    def start(self, credentials: Credentials | None = None) -> None: ...

    def submit_code(self, code: str) -> bool: ...

    def cancel(self) -> None: ...

    def disconnect(self) -> None: ...
