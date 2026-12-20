# SPDX-License-Identifier: GPL-2.0-or-later
from gi.repository import GLib

from linux_ipsec_mfa.ui.tray import TrayMenuItem, TraySnapshot

SNI_XML = """
<node>
  <interface name="org.kde.StatusNotifierItem">
    <method name="Activate">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="SecondaryActivate">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="ContextMenu">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="Scroll">
      <arg name="delta" type="i" direction="in"/>
      <arg name="orientation" type="s" direction="in"/>
    </method>
    <signal name="NewIcon"/>
    <signal name="NewAttentionIcon"/>
    <signal name="NewToolTip"/>
    <signal name="NewStatus">
      <arg name="status" type="s"/>
    </signal>
    <property name="Category" type="s" access="read"/>
    <property name="Id" type="s" access="read"/>
    <property name="Title" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="IconName" type="s" access="read"/>
    <property name="AttentionIconName" type="s" access="read"/>
    <property name="ItemIsMenu" type="b" access="read"/>
    <property name="Menu" type="o" access="read"/>
    <property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
  </interface>
</node>
"""

MENU_XML = """
<node>
  <interface name="com.canonical.dbusmenu">
    <method name="GetLayout">
      <arg name="parentId" type="i" direction="in"/>
      <arg name="recursionDepth" type="i" direction="in"/>
      <arg name="propertyNames" type="as" direction="in"/>
      <arg name="revision" type="u" direction="out"/>
      <arg name="layout" type="(ia{sv}av)" direction="out"/>
    </method>
    <method name="GetGroupProperties">
      <arg name="ids" type="ai" direction="in"/>
      <arg name="propertyNames" type="as" direction="in"/>
      <arg name="properties" type="a(ia{sv})" direction="out"/>
    </method>
    <method name="GetProperty">
      <arg name="id" type="i" direction="in"/>
      <arg name="name" type="s" direction="in"/>
      <arg name="value" type="v" direction="out"/>
    </method>
    <method name="Event">
      <arg name="id" type="i" direction="in"/>
      <arg name="eventId" type="s" direction="in"/>
      <arg name="data" type="v" direction="in"/>
      <arg name="timestamp" type="u" direction="in"/>
    </method>
    <method name="EventGroup">
      <arg name="events" type="a(isvu)" direction="in"/>
      <arg name="idErrors" type="ai" direction="out"/>
    </method>
    <method name="AboutToShow">
      <arg name="id" type="i" direction="in"/>
      <arg name="needUpdate" type="b" direction="out"/>
    </method>
    <method name="AboutToShowGroup">
      <arg name="ids" type="ai" direction="in"/>
      <arg name="updatesNeeded" type="ai" direction="out"/>
      <arg name="idErrors" type="ai" direction="out"/>
    </method>
    <signal name="ItemsPropertiesUpdated">
      <arg name="updatedProps" type="a(ia{sv})"/>
      <arg name="removedProps" type="a(ias)"/>
    </signal>
    <signal name="LayoutUpdated">
      <arg name="revision" type="u"/>
      <arg name="parent" type="i"/>
    </signal>
    <property name="Version" type="u" access="read"/>
    <property name="TextDirection" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="IconThemePath" type="as" access="read"/>
  </interface>
</node>
"""


def _filter_props(
    props: dict[str, GLib.Variant],
    property_names: list[str] | tuple[str, ...],
) -> dict[str, GLib.Variant]:
    if not property_names:
        return props
    wanted = set(property_names)
    return {k: v for k, v in props.items() if k in wanted}


def _root_props() -> dict[str, GLib.Variant]:
    return {"children-display": GLib.Variant("s", "submenu")}


def _item_props(item: TrayMenuItem) -> dict[str, GLib.Variant]:
    if item.kind == "separator":
        return {
            "type": GLib.Variant("s", "separator"),
            "visible": GLib.Variant("b", True),
        }
    return {
        "type": GLib.Variant("s", "standard"),
        "label": GLib.Variant("s", item.label),
        "enabled": GLib.Variant("b", item.enabled),
        "visible": GLib.Variant("b", True),
    }


def all_menu_props(snapshot: TraySnapshot) -> dict[int, dict[str, GLib.Variant]]:
    result: dict[int, dict[str, GLib.Variant]] = {0: _root_props()}
    for item in snapshot.menu_items:
        result[item.item_id] = _item_props(item)
    return result


def build_dbusmenu_node(
    snapshot: TraySnapshot,
    parent_id: int = 0,
    recursion_depth: int = -1,
    property_names: list[str] | tuple[str, ...] = (),
) -> tuple[int, dict[str, GLib.Variant], list[GLib.Variant]] | None:
    if parent_id == 0:
        props = _filter_props(_root_props(), property_names)
        if recursion_depth == 0:
            return (0, props, [])
        children = [
            GLib.Variant(
                "(ia{sv}av)",
                (item.item_id, _filter_props(_item_props(item), property_names), []),
            )
            for item in snapshot.menu_items
        ]
        return (0, props, children)
    found = next((i for i in snapshot.menu_items if i.item_id == parent_id), None)
    if found is None:
        return None
    return (parent_id, _filter_props(_item_props(found), property_names), [])


def build_dbusmenu_layout(
    snapshot: TraySnapshot,
    parent_id: int = 0,
    recursion_depth: int = -1,
    property_names: list[str] | tuple[str, ...] = (),
) -> GLib.Variant | None:
    node = build_dbusmenu_node(snapshot, parent_id, recursion_depth, property_names)
    return None if node is None else GLib.Variant("(ia{sv}av)", node)


def build_group_properties(
    snapshot: TraySnapshot,
    ids: list[int] | tuple[int, ...],
    property_names: list[str] | tuple[str, ...] = (),
) -> GLib.Variant:
    props_by_id = all_menu_props(snapshot)
    target_ids = list(props_by_id) if not ids else [i for i in ids if i in props_by_id]
    rows = [
        (item_id, _filter_props(props_by_id[item_id], property_names)) for item_id in target_ids
    ]
    return GLib.Variant("(a(ia{sv}))", (rows,))


def build_items_properties_updated(snapshot: TraySnapshot) -> GLib.Variant:
    rows = [(item.item_id, _item_props(item)) for item in snapshot.menu_items]
    return GLib.Variant("(a(ia{sv})a(ias))", (rows, []))


def build_sni_tooltip(snapshot: TraySnapshot) -> GLib.Variant:
    return GLib.Variant(
        "(sa(iiay)ss)",
        (snapshot.icon_name, [], snapshot.tooltip_title, snapshot.tooltip_body),
    )
