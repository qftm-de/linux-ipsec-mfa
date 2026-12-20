# SPDX-License-Identifier: GPL-2.0-or-later
"""Konfiguriert VPN-DNS direkt über systemd-resolved D-Bus (keine IPs in Prozessargumenten)."""

import ipaddress
import socket
from typing import Protocol, runtime_checkable

_BUS_NAME = "org.freedesktop.resolve1"
_OBJ_PATH = "/org/freedesktop/resolve1"
_IFACE = "org.freedesktop.resolve1.Manager"
_TIMEOUT_MS = 5000


@runtime_checkable
class DnsConfigurator(Protocol):
    def configure(
        self,
        ifindex: int,
        servers: tuple[str, ...],
        routing_domains: tuple[str, ...],
        default_route: bool,
    ) -> None: ...

    def revert(self, ifindex: int) -> None: ...


def _call_resolve(method: str, signature: str, params: tuple[object, ...], err_msg: str) -> None:
    from gi.repository import Gio, GLib

    bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
    try:
        bus.call_sync(
            _BUS_NAME,
            _OBJ_PATH,
            _IFACE,
            method,
            GLib.Variant(signature, params),
            None,
            Gio.DBusCallFlags.NONE,
            _TIMEOUT_MS,
            None,
        )
    except GLib.Error as error:
        raise RuntimeError(err_msg) from error


class ResolvedDbusConfigurator:
    """Spricht org.freedesktop.resolve1.Manager über den System-D-Bus an."""

    def configure(
        self,
        ifindex: int,
        servers: tuple[str, ...],
        routing_domains: tuple[str, ...],
        default_route: bool,
    ) -> None:
        dns_entries = [(socket.AF_INET, ipaddress.IPv4Address(ip).packed) for ip in servers]
        domain_entries = [
            (entry[1:], True) if entry.startswith("~") else (entry, False)
            for entry in routing_domains
        ]
        err = "systemd-resolved konnte VPN-DNS nicht setzen."
        _call_resolve("SetLinkDNS", "(ia(iay))", (ifindex, dns_entries), err)
        _call_resolve("SetLinkDomains", "(ia(sb))", (ifindex, domain_entries), err)
        _call_resolve("SetLinkDefaultRoute", "(ib)", (ifindex, default_route), err)

    def revert(self, ifindex: int) -> None:
        _call_resolve(
            "RevertLink",
            "(i)",
            (ifindex,),
            "systemd-resolved konnte VPN-DNS nicht zurücksetzen.",
        )
