# SPDX-License-Identifier: GPL-2.0-or-later
"""Verwaltet ausschließlich das eigene XFRM-Interface, dessen Routen und resolvectl."""

import ipaddress
import json
import subprocess
from collections.abc import Callable
from dataclasses import dataclass

from linux_ipsec_mfa.vpn.protocol import (
    GATEWAY_ROUTE_PROTO,
    XFRM_IF_ID,
    XFRM_IFACE,
    TunnelLease,
    compute_active_routes,
    compute_dns_plan,
    is_allowed_ipv4,
)

_IP = "/usr/sbin/ip"
_RESOLVECTL = "/usr/bin/resolvectl"
_XFRM_MTU = "1380"

CommandRunner = Callable[..., subprocess.CompletedProcess[str]]


@dataclass(frozen=True)
class ActiveNetworkSummary:
    routes: tuple[str, ...]
    display_routes: tuple[str, ...]
    dns_servers: tuple[str, ...]
    dns_domains: tuple[str, ...]
    full_tunnel: bool


def _default_runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )


class XfrmNetworkManager:
    """Richtet XFRM-Interface mfa0, Routen und systemd-resolved isoliert ein und ab."""

    def __init__(
        self,
        *,
        runner: CommandRunner = _default_runner,
        iface: str = XFRM_IFACE,
        if_id: int = XFRM_IF_ID,
        gateway_route_proto: int = GATEWAY_ROUTE_PROTO,
    ) -> None:
        self._run = runner
        self._iface = iface
        self._if_id = if_id
        self._proto = str(gateway_route_proto)

    def cleanup(self) -> None:
        self._run([_IP, "link", "del", "dev", self._iface])
        self._run([_IP, "-4", "route", "flush", "proto", self._proto])

    def apply(
        self,
        gateway_ip: str,
        lease: TunnelLease,
        requested_subnets: tuple[str, ...],
        override_dns: tuple[str, ...],
        domains: tuple[str, ...],
    ) -> ActiveNetworkSummary:
        clean_gw = is_allowed_ipv4(gateway_ip)
        routes, full_tunnel = compute_active_routes(lease.negotiated_subnets, requested_subnets)
        dns_plan = compute_dns_plan(lease.gateway_dns, override_dns, domains)

        self.cleanup()
        try:
            if self._needs_gateway_pin(clean_gw, routes, full_tunnel):
                self._pin_gateway_route(clean_gw)
            self._create_interface(lease.vip)
            for cidr in routes:
                self._must_run(
                    [_IP, "-4", "route", "replace", cidr, "dev", self._iface, "src", lease.vip]
                )
            if dns_plan.servers:
                self._apply_dns(dns_plan.servers, dns_plan.routing_domains, dns_plan.default_route)
        except Exception:
            self.cleanup()
            raise

        display = ("0.0.0.0/0 (Full-Tunnel)",) if full_tunnel else routes
        return ActiveNetworkSummary(
            routes=routes,
            display_routes=display,
            dns_servers=dns_plan.servers,
            dns_domains=domains,
            full_tunnel=full_tunnel,
        )

    def _needs_gateway_pin(
        self,
        gateway_ip: str,
        routes: tuple[str, ...],
        full_tunnel: bool,
    ) -> bool:
        if full_tunnel:
            return True
        gw_addr = ipaddress.IPv4Address(gateway_ip)
        return any(gw_addr in ipaddress.IPv4Network(cidr, strict=True) for cidr in routes)

    def _pin_gateway_route(self, gateway_ip: str) -> None:
        proc = self._must_run([_IP, "-4", "-j", "route", "get", gateway_ip])
        try:
            entries = json.loads(proc.stdout)
        except json.JSONDecodeError as error:
            raise RuntimeError(
                "Aktuelle Route zum VPN-Gateway konnte nicht gelesen werden."
            ) from error
        if not isinstance(entries, list) or not entries or not isinstance(entries[0], dict):
            raise RuntimeError("Keine gültige Route zum VPN-Gateway gefunden.")
        route = entries[0]
        dev = route.get("dev")
        if not isinstance(dev, str) or not dev or dev == self._iface:
            raise RuntimeError("Ungültige Ausgangsschnittstelle für das VPN-Gateway.")
        cmd = [_IP, "-4", "route", "replace", f"{gateway_ip}/32"]
        next_hop = route.get("gateway")
        if isinstance(next_hop, str) and next_hop:
            cmd.extend(["via", is_allowed_ipv4(next_hop)])
        cmd.extend(["dev", dev, "proto", self._proto])
        self._must_run(cmd)

    def _create_interface(self, vip: str) -> None:
        if_id_hex = f"0x{self._if_id:08x}"
        self._must_run([_IP, "link", "add", "dev", self._iface, "type", "xfrm", "if_id", if_id_hex])
        self._must_run([_IP, "link", "set", "dev", self._iface, "mtu", _XFRM_MTU, "up"])
        self._must_run([_IP, "-4", "addr", "replace", f"{vip}/32", "dev", self._iface])

    def _apply_dns(
        self,
        servers: tuple[str, ...],
        routing_domains: tuple[str, ...],
        default_route: bool,
    ) -> None:
        self._must_run([_RESOLVECTL, "dns", self._iface, *servers])
        self._must_run([_RESOLVECTL, "domain", self._iface, *routing_domains])
        self._must_run(
            [_RESOLVECTL, "default-route", self._iface, "yes" if default_route else "no"]
        )

    def _must_run(self, argv: list[str]) -> subprocess.CompletedProcess[str]:
        proc = self._run(argv)
        if proc.returncode != 0:
            raise RuntimeError(f"Netzwerkbefehl fehlgeschlagen ({argv[0]}).")
        return proc
