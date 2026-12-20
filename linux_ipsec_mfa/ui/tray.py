# SPDX-License-Identifier: GPL-2.0-or-later
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from linux_ipsec_mfa.core.connection import State
from linux_ipsec_mfa.ui.state import UiState

MENU_STATUS_ID = 1
MENU_SIMULATION_ID = 2
MENU_SEP_TOP_ID = 3
MENU_CONNECT_ID = 4
MENU_CANCEL_ID = 5
MENU_DISCONNECT_ID = 6
MENU_SEP_BOTTOM_ID = 7
MENU_SHOW_ID = 8
MENU_QUIT_ID = 9

_ICONS: dict[State, str] = {
    State.IDLE: "network-vpn-disconnected-symbolic",
    State.SIGNING_IN: "network-vpn-acquiring-symbolic",
    State.WAITING: "network-vpn-acquiring-symbolic",
    State.VERIFYING: "network-vpn-acquiring-symbolic",
    State.CONNECTED: "network-vpn-symbolic",
    State.REJECTED: "dialog-error-symbolic",
    State.EXPIRED: "dialog-warning-symbolic",
    State.CANCELLED: "network-vpn-disconnected-symbolic",
}
_ATTENTION_STATES = frozenset({State.WAITING, State.REJECTED})


@dataclass(frozen=True)
class TrayMenuItem:
    item_id: int
    label: str
    enabled: bool
    kind: str = "standard"


@dataclass(frozen=True)
class TraySnapshot:
    icon_name: str
    status: str
    title: str
    tooltip_title: str
    tooltip_body: str
    menu_items: tuple[TrayMenuItem, ...]


@dataclass(frozen=True)
class TrayActions:
    on_connect: Callable[[], None]
    on_cancel: Callable[[], None]
    on_disconnect: Callable[[], None]
    on_show_window: Callable[[], None]
    on_quit: Callable[[], None]


@runtime_checkable
class TrayBackend(Protocol):
    def start(self, snapshot: TraySnapshot, actions: TrayActions) -> bool: ...

    def publish(self, snapshot: TraySnapshot) -> None: ...

    def close(self) -> None: ...


def build_tray_snapshot(ui: UiState) -> TraySnapshot:
    status = "NeedsAttention" if ui.state in _ATTENTION_STATES else "Active"
    header = [TrayMenuItem(MENU_STATUS_ID, f"Status: {ui.status_text}", False)]
    if ui.simulation_notice:
        header.append(TrayMenuItem(MENU_SIMULATION_ID, ui.simulation_notice, False))
    items = (
        *header,
        TrayMenuItem(MENU_SEP_TOP_ID, "", False, kind="separator"),
        TrayMenuItem(MENU_CONNECT_ID, "Verbinden", ui.can_connect),
        TrayMenuItem(MENU_CANCEL_ID, "Abbrechen", ui.can_cancel),
        TrayMenuItem(MENU_DISCONNECT_ID, "Trennen", ui.can_disconnect),
        TrayMenuItem(MENU_SEP_BOTTOM_ID, "", False, kind="separator"),
        TrayMenuItem(MENU_SHOW_ID, "Fenster einblenden", True),
        TrayMenuItem(MENU_QUIT_ID, "Beenden", True),
    )
    tooltip_body = (
        f"{ui.simulation_notice} | {ui.detail_text}" if ui.simulation_notice else ui.detail_text
    )
    return TraySnapshot(
        icon_name=_ICONS[ui.state],
        status=status,
        title="linux-ipsec-mfa",
        tooltip_title=f"linux-ipsec-mfa: {ui.status_text}",
        tooltip_body=tooltip_body,
        menu_items=items,
    )


def dispatch_menu_event(item_id: int, snapshot: TraySnapshot, actions: TrayActions) -> bool:
    item = next((entry for entry in snapshot.menu_items if entry.item_id == item_id), None)
    if item is None or item.kind != "standard" or not item.enabled:
        return False
    handlers: dict[int, Callable[[], None]] = {
        MENU_CONNECT_ID: actions.on_connect,
        MENU_CANCEL_ID: actions.on_cancel,
        MENU_DISCONNECT_ID: actions.on_disconnect,
        MENU_SHOW_ID: actions.on_show_window,
        MENU_QUIT_ID: actions.on_quit,
    }
    handler = handlers.get(item_id)
    if handler is None:
        return False
    handler()
    return True


class TrayController:
    """Verbindet UI-Zustand mit dem optionalen Tray-Backend ohne Absturz bei fehlendem Watcher."""

    def __init__(self, backend: TrayBackend, actions: TrayActions) -> None:
        self._backend = backend
        self._actions = actions
        self._active = False

    @property
    def active(self) -> bool:
        return self._active

    def start(self, initial_state: UiState) -> bool:
        snapshot = build_tray_snapshot(initial_state)
        self._active = self._backend.start(snapshot, self._actions)
        return self._active

    def update(self, ui: UiState) -> None:
        if not self._active:
            return
        self._backend.publish(build_tray_snapshot(ui))

    def close(self) -> None:
        if self._active:
            self._backend.close()
            self._active = False
