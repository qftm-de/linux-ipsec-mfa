# SPDX-License-Identifier: GPL-2.0-or-later
from collections.abc import Callable
from pathlib import Path

import pytest

from linux_ipsec_mfa.core.connection import State
from linux_ipsec_mfa.storage.profile import ProfileStore
from linux_ipsec_mfa.ui.state import SIMULATION_NOTICE, build_ui_state
from linux_ipsec_mfa.ui.tray import (
    MENU_CANCEL_ID,
    MENU_CONNECT_ID,
    MENU_DISCONNECT_ID,
    MENU_QUIT_ID,
    MENU_SHOW_ID,
    MENU_SIMULATION_ID,
    MENU_STATUS_ID,
    TrayActions,
    TrayController,
    TraySnapshot,
    build_tray_snapshot,
    dispatch_menu_event,
)
from linux_ipsec_mfa.vpn.simulation import TEST_CODE, TEST_CREDENTIALS, Simulation


def _require_gio():
    try:
        from gi.repository import Gio, GLib
    except ImportError as exc:
        pytest.skip(f"PyGObject Gio nicht verfügbar: {exc}")
    return Gio, GLib


def _require_gtk():
    try:
        import gi

        gi.require_version("Gtk", "4.0")
        gi.require_version("Adw", "1")
        from gi.repository import Adw, Gdk, GLib, Gtk
    except (ImportError, ValueError) as exc:
        pytest.skip(f"GTK 4 / libadwaita nicht verfügbar: {exc}")
    if not Gtk.init_check() or Gdk.Display.get_default() is None:
        pytest.skip("Kein GTK-4-Display verfügbar (unter xvfb-run ausführen).")
    Adw.init()
    return Gtk, Adw, GLib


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

    def get_pair(self, profile: str, generation: str) -> tuple[str, str] | None:
        return self.items.get((profile, generation))

    def set_pair(self, profile: str, generation: str, psk: str, password: str) -> None:
        self.items[(profile, generation)] = (psk, password)

    def delete_pair(self, profile: str, generation: str) -> None:
        self.items.pop((profile, generation), None)


class _RecordingTrayBackend:
    def __init__(self, *, available: bool = True) -> None:
        self.available = available
        self.started = False
        self.closed = False
        self.actions: TrayActions | None = None
        self.snapshots: list[TraySnapshot] = []

    def start(self, snapshot: TraySnapshot, actions: TrayActions) -> bool:
        self.actions = actions
        if not self.available:
            return False
        self.started = True
        self.snapshots.append(snapshot)
        return True

    def publish(self, snapshot: TraySnapshot) -> None:
        self.snapshots.append(snapshot)

    def close(self) -> None:
        self.closed = True


@pytest.mark.parametrize("state", list(State))
def test_build_tray_snapshot_includes_simulation_notice_in_every_state(state: State) -> None:
    ui = build_ui_state(state)
    snap = build_tray_snapshot(ui)

    assert SIMULATION_NOTICE in snap.tooltip_body
    items_by_id = {item.item_id: item for item in snap.menu_items}
    assert items_by_id[MENU_SIMULATION_ID].label == SIMULATION_NOTICE
    assert not items_by_id[MENU_SIMULATION_ID].enabled
    assert ui.status_text in items_by_id[MENU_STATUS_ID].label
    assert items_by_id[MENU_CONNECT_ID].enabled is ui.can_connect
    assert items_by_id[MENU_CANCEL_ID].enabled is ui.can_cancel
    assert items_by_id[MENU_DISCONNECT_ID].enabled is ui.can_disconnect
    assert items_by_id[MENU_SHOW_ID].enabled is True
    assert items_by_id[MENU_QUIT_ID].enabled is True
    assert snap.icon_name


def test_dispatch_menu_event_respects_enabled_state() -> None:
    called: list[str] = []
    actions = TrayActions(
        on_connect=lambda: called.append("connect"),
        on_cancel=lambda: called.append("cancel"),
        on_disconnect=lambda: called.append("disconnect"),
        on_show_window=lambda: called.append("show"),
        on_quit=lambda: called.append("quit"),
    )

    idle = build_tray_snapshot(build_ui_state(State.IDLE))
    assert dispatch_menu_event(MENU_CONNECT_ID, idle, actions)
    assert not dispatch_menu_event(MENU_DISCONNECT_ID, idle, actions)
    assert not dispatch_menu_event(MENU_CANCEL_ID, idle, actions)
    assert not dispatch_menu_event(MENU_SIMULATION_ID, idle, actions)
    assert not dispatch_menu_event(999, idle, actions)

    connected = build_tray_snapshot(build_ui_state(State.CONNECTED))
    assert not dispatch_menu_event(MENU_CONNECT_ID, connected, actions)
    assert dispatch_menu_event(MENU_DISCONNECT_ID, connected, actions)
    assert dispatch_menu_event(MENU_SHOW_ID, connected, actions)
    assert dispatch_menu_event(MENU_QUIT_ID, connected, actions)

    waiting = build_tray_snapshot(build_ui_state(State.WAITING))
    assert dispatch_menu_event(MENU_CANCEL_ID, waiting, actions)

    assert called == ["connect", "disconnect", "show", "quit", "cancel"]


def test_tray_controller_degrades_gracefully_when_watcher_missing() -> None:
    backend = _RecordingTrayBackend(available=False)
    actions = TrayActions(
        on_connect=lambda: None,
        on_cancel=lambda: None,
        on_disconnect=lambda: None,
        on_show_window=lambda: None,
        on_quit=lambda: None,
    )
    tray = TrayController(backend=backend, actions=actions)

    assert not tray.start(build_ui_state(State.IDLE))
    assert not tray.active
    tray.update(build_ui_state(State.CONNECTED))
    assert backend.snapshots == []
    tray.close()


class _FakeInvocation:
    def __init__(self) -> None:
        self.returned: object = None
        self.errors: list[str] = []

    def return_value(self, value: object) -> None:
        self.returned = value

    def return_dbus_error(self, name: str, msg: str) -> None:
        self.errors.append(f"{name}:{msg}")


class _FakeBus:
    def __init__(self, glib, *, fail_watcher: bool = False) -> None:
        self._glib = glib
        self._fail_watcher = fail_watcher
        self.objects: dict[str, tuple[object, object]] = {}
        self.signals: list[tuple[str, object]] = []
        self.unregistered: list[int] = []
        self.registered_watcher = False
        self._next_id = 1

    def get_unique_name(self) -> str:
        return ":1.42"

    def register_object(self, path, _iface, on_method, on_prop, _on_set) -> int:
        self.objects[path] = (on_method, on_prop)
        reg = self._next_id
        self._next_id += 1
        return reg

    def unregister_object(self, reg_id: int) -> bool:
        self.unregistered.append(reg_id)
        return True

    def call_sync(self, bus_name, _path, _iface, method, *_rest) -> object:
        if self._fail_watcher:
            raise self._glib.Error("No StatusNotifierWatcher")
        assert bus_name == "org.kde.StatusNotifierWatcher"
        assert method == "RegisterStatusNotifierItem"
        self.registered_watcher = True
        return self._glib.Variant("()", ())

    def emit_signal(self, _dest, _path, _iface, signal_name, params) -> bool:
        self.signals.append((signal_name, params))
        return True


def _noop_actions() -> TrayActions:
    return TrayActions(
        on_connect=lambda: None,
        on_cancel=lambda: None,
        on_disconnect=lambda: None,
        on_show_window=lambda: None,
        on_quit=lambda: None,
    )


def test_dbusmenu_layout_and_sni_properties_without_gtk3() -> None:
    _require_gio()
    from linux_ipsec_mfa.ui.tray_dbus import build_dbusmenu_layout, build_sni_tooltip

    snap = build_tray_snapshot(build_ui_state(State.WAITING))
    layout = build_dbusmenu_layout(snap)
    assert layout.get_type_string() == "(ia{sv}av)"
    root_id, root_props, children = layout.unpack()
    assert root_id == 0
    assert root_props["children-display"] == "submenu"
    labels = [child[1].get("label", "") for child in children]
    assert SIMULATION_NOTICE in labels
    assert "Verbinden" in labels
    assert "Abbrechen" in labels
    assert "Fenster einblenden" in labels

    tooltip = build_sni_tooltip(snap)
    assert tooltip.get_type_string() == "(sa(iiay)ss)"
    assert SIMULATION_NOTICE in tooltip.unpack()[3]


def test_dbus_tray_backend_cleans_up_when_watcher_missing() -> None:
    _, glib = _require_gio()
    from linux_ipsec_mfa.ui.tray_dbus import DbusTrayBackend

    fake_bus = _FakeBus(glib, fail_watcher=True)
    backend = DbusTrayBackend(bus=fake_bus)
    snap = build_tray_snapshot(build_ui_state(State.IDLE))
    assert not backend.start(snap, _noop_actions())
    assert sorted(fake_bus.unregistered) == [1, 2]


def test_dbus_tray_backend_dispatches_activate_and_menu_click() -> None:
    _, glib = _require_gio()
    from linux_ipsec_mfa.ui.tray_dbus import DbusTrayBackend

    called: list[str] = []
    actions = TrayActions(
        on_connect=lambda: called.append("connect"),
        on_cancel=lambda: called.append("cancel"),
        on_disconnect=lambda: called.append("disconnect"),
        on_show_window=lambda: called.append("show"),
        on_quit=lambda: called.append("quit"),
    )
    bus = _FakeBus(glib)
    backend = DbusTrayBackend(bus=bus)
    snap = build_tray_snapshot(build_ui_state(State.IDLE))
    assert backend.start(snap, actions)
    assert bus.registered_watcher

    sni_method, sni_prop = bus.objects["/StatusNotifierItem"]
    sni_method(
        bus,
        ":1.1",
        "/StatusNotifierItem",
        "org.kde.StatusNotifierItem",
        "Activate",
        None,
        _FakeInvocation(),
    )
    tooltip_val = sni_prop(
        bus, ":1.1", "/StatusNotifierItem", "org.kde.StatusNotifierItem", "ToolTip"
    )
    attn_icon = sni_prop(
        bus, ":1.1", "/StatusNotifierItem", "org.kde.StatusNotifierItem", "AttentionIconName"
    )
    assert SIMULATION_NOTICE in tooltip_val.unpack()[3]
    assert attn_icon.unpack() == snap.icon_name

    menu_method, _ = bus.objects["/MenuBar"]
    params = glib.Variant("(isvu)", (MENU_CONNECT_ID, "clicked", glib.Variant("i", 0), 0))
    inv_ok = _FakeInvocation()
    menu_method(bus, ":1.1", "/MenuBar", "com.canonical.dbusmenu", "Event", params, inv_ok)
    assert called == ["show", "connect"]
    assert inv_ok.errors == []
    backend.close()


def test_dbus_tray_backend_publish_emits_property_and_layout_signals() -> None:
    _, glib = _require_gio()
    from linux_ipsec_mfa.ui.tray_dbus import DbusTrayBackend

    bus = _FakeBus(glib)
    backend = DbusTrayBackend(bus=bus)
    assert backend.start(build_tray_snapshot(build_ui_state(State.IDLE)), _noop_actions())

    backend.publish(build_tray_snapshot(build_ui_state(State.CONNECTED)))
    sig_map = dict(bus.signals)
    assert {"NewIcon", "NewAttentionIcon", "NewToolTip", "NewStatus"} <= set(sig_map)
    assert {"LayoutUpdated", "ItemsPropertiesUpdated"} <= set(sig_map)
    updated_rows, removed_rows = sig_map["ItemsPropertiesUpdated"].unpack()
    assert removed_rows == []
    updated_by_id = dict(updated_rows)
    assert updated_by_id[MENU_CONNECT_ID]["enabled"] is False
    assert updated_by_id[MENU_DISCONNECT_ID]["enabled"] is True
    assert updated_by_id[MENU_SIMULATION_ID]["label"] == SIMULATION_NOTICE
    backend.close()


def test_dbusmenu_get_layout_properties_and_unknown_id_errors() -> None:
    _, glib = _require_gio()
    from linux_ipsec_mfa.ui.tray_dbus import DbusTrayBackend

    bus = _FakeBus(glib)
    backend = DbusTrayBackend(bus=bus)
    snap = build_tray_snapshot(build_ui_state(State.IDLE))
    assert backend.start(snap, _noop_actions())
    menu_method, _ = bus.objects["/MenuBar"]

    def call_menu(method: str, sig: str, args: tuple[object, ...]) -> _FakeInvocation:
        inv = _FakeInvocation()
        menu_method(
            bus, ":1.1", "/MenuBar", "com.canonical.dbusmenu", method, glib.Variant(sig, args), inv
        )
        return inv

    inv_layout = call_menu("GetLayout", "(iias)", (0, -1, []))
    assert inv_layout.errors == []
    rev, node = inv_layout.returned.unpack()
    assert rev == 1 and node[0] == 0
    assert SIMULATION_NOTICE in [child[1].get("label", "") for child in node[2]]

    inv_shallow = call_menu("GetLayout", "(iias)", (0, 0, ["children-display"]))
    assert inv_shallow.returned.unpack()[1] == (0, {"children-display": "submenu"}, [])

    assert call_menu("GetLayout", "(iias)", (999, -1, [])).errors

    inv_prop_false = call_menu("GetProperty", "(is)", (MENU_STATUS_ID, "enabled"))
    assert inv_prop_false.returned.unpack() == (False,)
    inv_prop_root = call_menu("GetProperty", "(is)", (0, "children-display"))
    assert inv_prop_root.returned.unpack() == ("submenu",)
    assert call_menu("GetProperty", "(is)", (999, "label")).errors

    inv_group = call_menu("GetGroupProperties", "(aias)", ([0, MENU_STATUS_ID], ["enabled"]))
    group_map = dict(inv_group.returned.unpack()[0])
    assert 0 in group_map and group_map[MENU_STATUS_ID] == {"enabled": False}

    bad_event = (999, "clicked", glib.Variant("i", 0), 0)
    assert call_menu("Event", "(isvu)", bad_event).errors
    assert call_menu("EventGroup", "(a(isvu))", ([bad_event],)).errors

    mixed = [(MENU_CONNECT_ID, "clicked", glib.Variant("i", 0), 0), bad_event]
    inv_mixed = call_menu("EventGroup", "(a(isvu))", (mixed,))
    assert inv_mixed.errors == []
    assert inv_mixed.returned.unpack() == ([999],)
    backend.close()


def test_application_wires_tray_updates_and_actions_under_xvfb(tmp_path: Path) -> None:
    _, _, glib = _require_gtk()
    from linux_ipsec_mfa.ui.app import LinuxIpsecMfaApplication

    clock = _Clock()
    tray_backend = _RecordingTrayBackend(available=True)
    store = ProfileStore(config_dir=tmp_path, secret_store=_FakeSecretStore())
    app = LinuxIpsecMfaApplication(
        connection_factory=lambda: Simulation(clock.schedule),
        profile_store=store,
        default_credentials=TEST_CREDENTIALS,
        tray_backend=tray_backend,
        application_id="de.linux_ipsec_mfa.TestTrayWired",
    )
    app.register(None)
    app.activate()
    ctx = glib.MainContext.default()
    while ctx.pending():
        ctx.iteration(False)

    try:
        assert tray_backend.started
        assert tray_backend.actions is not None
        assert SIMULATION_NOTICE in tray_backend.snapshots[-1].tooltip_body

        tray_backend.actions.on_connect()
        clock.deliver()
        assert app.window is not None
        assert app.window.status_label.get_label() == "Warte auf SMS-Code"

        app.window.sms_entry.set_text(TEST_CODE)
        app.window.submit_sms_button.emit("clicked")
        clock.deliver()
        assert app.window.status_label.get_label() == "Verbunden"
        assert SIMULATION_NOTICE in tray_backend.snapshots[-1].tooltip_body

        tray_backend.actions.on_disconnect()
        assert app.window.status_label.get_label() == "Getrennt"
    finally:
        if app.window is not None:
            app.window.close()
        while ctx.pending():
            ctx.iteration(False)

    assert tray_backend.closed


def test_application_remains_usable_without_tray_watcher(tmp_path: Path) -> None:
    _, _, glib = _require_gtk()
    from linux_ipsec_mfa.ui.app import LinuxIpsecMfaApplication

    clock = _Clock()
    tray_backend = _RecordingTrayBackend(available=False)
    store = ProfileStore(config_dir=tmp_path, secret_store=_FakeSecretStore())
    app = LinuxIpsecMfaApplication(
        connection_factory=lambda: Simulation(clock.schedule),
        profile_store=store,
        default_credentials=TEST_CREDENTIALS,
        tray_backend=tray_backend,
        application_id="de.linux_ipsec_mfa.TestTrayMissing",
    )
    app.register(None)
    app.activate()
    ctx = glib.MainContext.default()
    while ctx.pending():
        ctx.iteration(False)

    try:
        assert app.window is not None
        app.window.connect_button.emit("clicked")
        assert app.window.status_label.get_label() == "Anmeldung läuft"
    finally:
        if app.window is not None:
            app.window.close()
        while ctx.pending():
            ctx.iteration(False)
