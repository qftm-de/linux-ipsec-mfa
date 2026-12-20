# SPDX-License-Identifier: GPL-2.0-or-later
from typing import Any

from gi.repository import Gio, GLib

from linux_ipsec_mfa.ui.tray import TrayActions, TraySnapshot, dispatch_menu_event
from linux_ipsec_mfa.ui.tray_menu import (
    MENU_XML,
    SNI_XML,
    all_menu_props,
    build_dbusmenu_layout,
    build_dbusmenu_node,
    build_group_properties,
    build_items_properties_updated,
    build_sni_tooltip,
)

__all__ = [
    "DbusTrayBackend",
    "build_dbusmenu_layout",
    "build_sni_tooltip",
]

SNI_PATH = "/StatusNotifierItem"
SNI_INTERFACE = "org.kde.StatusNotifierItem"
MENU_PATH = "/MenuBar"
MENU_INTERFACE = "com.canonical.dbusmenu"
WATCHER_BUS = "org.kde.StatusNotifierWatcher"
WATCHER_PATH = "/StatusNotifierWatcher"
WATCHER_INTERFACE = "org.kde.StatusNotifierWatcher"
WATCHER_TIMEOUT_MS = 1000
_INVALID_ARGS = "org.freedesktop.DBus.Error.InvalidArgs"


class DbusTrayBackend:
    """Exportiert StatusNotifierItem und DBusMenu rein über Gio.DBus ohne GTK 3."""

    def __init__(self, bus: Any = None) -> None:
        self._bus = bus
        self._snapshot: TraySnapshot | None = None
        self._actions: TrayActions | None = None
        self._revision = 1
        self._registrations: list[int] = []

    def start(self, snapshot: TraySnapshot, actions: TrayActions) -> bool:
        bus = self._connect_bus()
        if bus is None:
            return False
        self._snapshot = snapshot
        self._actions = actions
        try:
            sni_info = Gio.DBusNodeInfo.new_for_xml(SNI_XML).interfaces[0]
            menu_info = Gio.DBusNodeInfo.new_for_xml(MENU_XML).interfaces[0]
            self._registrations.append(
                bus.register_object(
                    SNI_PATH, sni_info, self._on_sni_method, self._on_sni_prop, None
                )
            )
            self._registrations.append(
                bus.register_object(
                    MENU_PATH, menu_info, self._on_menu_method, self._on_menu_prop, None
                )
            )
            unique_name = bus.get_unique_name() or SNI_PATH
            bus.call_sync(
                WATCHER_BUS,
                WATCHER_PATH,
                WATCHER_INTERFACE,
                "RegisterStatusNotifierItem",
                GLib.Variant("(s)", (unique_name,)),
                None,
                Gio.DBusCallFlags.NONE,
                WATCHER_TIMEOUT_MS,
                None,
            )
        except GLib.Error:
            self.close()
            return False
        return True

    def publish(self, snapshot: TraySnapshot) -> None:
        self._snapshot = snapshot
        self._revision += 1
        if self._bus is None or not self._registrations:
            return
        try:
            self._bus.emit_signal(None, SNI_PATH, SNI_INTERFACE, "NewIcon", None)
            self._bus.emit_signal(None, SNI_PATH, SNI_INTERFACE, "NewAttentionIcon", None)
            self._bus.emit_signal(None, SNI_PATH, SNI_INTERFACE, "NewToolTip", None)
            self._bus.emit_signal(
                None,
                SNI_PATH,
                SNI_INTERFACE,
                "NewStatus",
                GLib.Variant("(s)", (snapshot.status,)),
            )
            self._bus.emit_signal(
                None,
                MENU_PATH,
                MENU_INTERFACE,
                "ItemsPropertiesUpdated",
                build_items_properties_updated(snapshot),
            )
            self._bus.emit_signal(
                None,
                MENU_PATH,
                MENU_INTERFACE,
                "LayoutUpdated",
                GLib.Variant("(ui)", (self._revision, 0)),
            )
        except GLib.Error:
            return

    def close(self) -> None:
        if self._bus is not None:
            for reg_id in self._registrations:
                self._bus.unregister_object(reg_id)
        self._registrations.clear()
        self._snapshot = None
        self._actions = None

    def _connect_bus(self) -> Any:
        if self._bus is not None:
            return self._bus
        try:
            self._bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        except GLib.Error:
            return None
        return self._bus

    def _on_sni_method(
        self, _bus: Any, _sender: str, _path: str, _iface: str, method: str, _params: Any, inv: Any
    ) -> None:
        if method == "Activate" and self._actions is not None:
            self._actions.on_show_window()
        inv.return_value(None)

    def _on_sni_prop(self, _bus: Any, _sender: str, _path: str, _iface: str, prop: str) -> Any:
        snap = self._snapshot
        if snap is None:
            return None
        mapping: dict[str, GLib.Variant] = {
            "Category": GLib.Variant("s", "Communications"),
            "Id": GLib.Variant("s", "linux-ipsec-mfa"),
            "Title": GLib.Variant("s", snap.title),
            "Status": GLib.Variant("s", snap.status),
            "IconName": GLib.Variant("s", snap.icon_name),
            "AttentionIconName": GLib.Variant("s", snap.icon_name),
            "ItemIsMenu": GLib.Variant("b", False),
            "Menu": GLib.Variant("o", MENU_PATH),
            "ToolTip": build_sni_tooltip(snap),
        }
        return mapping.get(prop)

    def _on_menu_method(
        self, _bus: Any, _sender: str, _path: str, _iface: str, method: str, params: Any, inv: Any
    ) -> None:
        snap = self._snapshot
        if snap is None:
            inv.return_dbus_error(_INVALID_ARGS, "Menü nicht initialisiert.")
            return
        if method == "GetLayout":
            self._handle_get_layout(snap, params, inv)
        elif method == "GetGroupProperties":
            ids, prop_names = params.unpack()
            inv.return_value(build_group_properties(snap, ids, prop_names))
        elif method == "GetProperty":
            self._handle_get_property(snap, params, inv)
        elif method == "Event":
            self._handle_event(snap, params, inv)
        elif method == "EventGroup":
            self._handle_event_group(snap, params, inv)
        elif method == "AboutToShow":
            inv.return_value(GLib.Variant("(b)", (False,)))
        elif method == "AboutToShowGroup":
            inv.return_value(GLib.Variant("(aiai)", ([], [])))
        else:
            inv.return_value(None)

    def _handle_get_layout(self, snap: TraySnapshot, params: Any, inv: Any) -> None:
        parent_id, depth, prop_names = params.unpack()
        node = build_dbusmenu_node(snap, int(parent_id), int(depth), prop_names)
        if node is None:
            inv.return_dbus_error(_INVALID_ARGS, f"Unbekannte Menü-ID: {parent_id}")
            return
        inv.return_value(GLib.Variant("(u(ia{sv}av))", (self._revision, node)))

    def _handle_get_property(self, snap: TraySnapshot, params: Any, inv: Any) -> None:
        item_id, name = params.unpack()
        props = all_menu_props(snap).get(int(item_id))
        if props is None or name not in props:
            inv.return_dbus_error(_INVALID_ARGS, f"Eigenschaft nicht gefunden: {item_id}.{name}")
            return
        inv.return_value(GLib.Variant("(v)", (props[name],)))

    def _handle_event(self, snap: TraySnapshot, params: Any, inv: Any) -> None:
        item_id, event_id, _data, _ts = params.unpack()
        valid_ids = {item.item_id for item in snap.menu_items}
        if int(item_id) not in valid_ids:
            inv.return_dbus_error(_INVALID_ARGS, f"Unbekannte Menü-ID: {item_id}")
            return
        if event_id == "clicked" and self._actions is not None:
            dispatch_menu_event(int(item_id), snap, self._actions)
        inv.return_value(None)

    def _handle_event_group(self, snap: TraySnapshot, params: Any, inv: Any) -> None:
        events = params.unpack()[0]
        valid_ids = {item.item_id for item in snap.menu_items}
        errors: list[int] = []
        for item_id, event_id, _data, _ts in events:
            if int(item_id) not in valid_ids:
                errors.append(int(item_id))
            elif event_id == "clicked" and self._actions is not None:
                dispatch_menu_event(int(item_id), snap, self._actions)
        if events and len(errors) == len(events):
            inv.return_dbus_error(_INVALID_ARGS, "Keine gültige Menü-ID in EventGroup.")
            return
        inv.return_value(GLib.Variant("(ai)", (errors,)))

    def _on_menu_prop(self, _bus: Any, _sender: str, _path: str, _iface: str, prop: str) -> Any:
        mapping: dict[str, GLib.Variant] = {
            "Version": GLib.Variant("u", 3),
            "TextDirection": GLib.Variant("s", "ltr"),
            "Status": GLib.Variant("s", "normal"),
            "IconThemePath": GLib.Variant("as", []),
        }
        return mapping.get(prop)
