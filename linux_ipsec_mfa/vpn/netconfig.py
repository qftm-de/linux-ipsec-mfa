# SPDX-License-Identifier: GPL-2.0-or-later
"""Verwaltet ausschließlich das eigene XFRM-Interface via ip -batch - und resolved-D-Bus."""

import contextlib
import ipaddress
import json
import os
import stat
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from linux_ipsec_mfa.vpn.protocol import (
    DEFAULT_STATE_PATH,
    GATEWAY_ROUTE_PROTO,
    XFRM_IF_ID,
    XFRM_IFACE,
    TunnelLease,
    compute_active_routes,
    compute_dns_plan,
    find_dns_shadowing_route,
    is_allowed_ipv4,
    match_host_route,
)
from linux_ipsec_mfa.vpn.resolved_dbus import DnsConfigurator, ResolvedDbusConfigurator

_IP = "/usr/sbin/ip"
_XFRM_MTU = "1380"

CommandRunner = Callable[..., subprocess.CompletedProcess[str]]


@dataclass(frozen=True)
class ActiveNetworkSummary:
    routes: tuple[str, ...]
    display_routes: tuple[str, ...]
    dns_servers: tuple[str, ...]
    dns_domains: tuple[str, ...]
    full_tunnel: bool


def _default_runner(
    argv: list[str], *, input: str | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv, input=input, capture_output=True, text=True, check=False, timeout=10
    )


def _parse_iface_entry(raw_stdout: str, if_id_hex: str, if_id: int) -> tuple[int, bool] | None:
    try:
        items = json.loads(raw_stdout)
    except json.JSONDecodeError:
        return None
    if not isinstance(items, list) or not items or not isinstance(items[0], dict):
        return None
    entry = items[0]
    ifindex = entry.get("ifindex")
    linkinfo = entry.get("linkinfo", {})
    info_data = linkinfo.get("info_data", {}) if isinstance(linkinfo, dict) else {}
    found_id = info_data.get("if_id") if isinstance(info_data, dict) else None
    owned = (
        isinstance(linkinfo, dict)
        and linkinfo.get("info_kind") == "xfrm"
        and found_id in (if_id_hex, if_id)
    )
    return (ifindex, owned) if isinstance(ifindex, int) else None


def _write_state_file(path: Path, payload: dict[str, object]) -> None:
    with contextlib.suppress(OSError):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle)


class XfrmNetworkManager:
    """Richtet nur das eigene XFRM-Interface ein und räumt ausschließlich eigene Ressourcen ab."""

    def __init__(
        self,
        *,
        runner: CommandRunner = _default_runner,
        dns: DnsConfigurator | None = None,
        iface: str = XFRM_IFACE,
        if_id: int = XFRM_IF_ID,
        gateway_route_proto: int = GATEWAY_ROUTE_PROTO,
        state_path: Path = DEFAULT_STATE_PATH,
    ) -> None:
        self._run = runner
        self._dns = dns if dns is not None else ResolvedDbusConfigurator()
        self._iface = iface
        self._if_id = if_id
        self._if_id_hex = f"0x{if_id:08x}"
        self._proto = str(gateway_route_proto)
        self._state_path = state_path
        self._created_iface = False
        self._pinned_route_spec: str | None = None

    def recover_stale(self) -> None:
        """Räumt nach einem Absturz nur Ressourcen ab, deren Eigentum lokal belegt ist."""
        try:
            st = os.lstat(self._state_path)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or (st.st_mode & 0o077):
                return
            data = json.loads(self._state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(data, dict) or data.get("iface") != self._iface:
            return
        if data.get("if_id") != self._if_id_hex:
            return
        pinned = data.get("pinned_route")
        self._created_iface = bool(data.get("created_iface", True))
        self._pinned_route_spec = pinned if isinstance(pinned, str) and pinned else None
        self.cleanup()

    def cleanup(self) -> bool:
        """Entfernt nur eigene Ressourcen und behält Eigentumsflags bei Fehlschlag."""
        ok = True
        if self._created_iface:
            if self._delete_owned_iface():
                self._created_iface = False
            else:
                ok = False
        if self._pinned_route_spec is not None:
            proc = self._run(
                [_IP, "-4", "-batch", "-"],
                input=f"route del {self._pinned_route_spec}\n",
            )
            if proc.returncode == 0 or "No such process" in (proc.stderr or ""):
                self._pinned_route_spec = None
            else:
                ok = False
        if ok:
            with contextlib.suppress(OSError):
                self._state_path.unlink(missing_ok=True)
        else:
            self._save_state()
        return ok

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
        dns_plan = compute_dns_plan(lease.gateway_dns, override_dns, domains, routes)

        status, _, _ = self._inspect_iface()
        if status == "present":
            raise RuntimeError(f"Schnittstelle {self._iface} existiert bereits.")
        if status == "error":
            raise RuntimeError("Schnittstellenstatus konnte nicht abgefragt werden.")

        live_routes = self._read_live_routes()
        if find_dns_shadowing_route(live_routes, dns_plan.servers, routes, self._iface):
            raise RuntimeError("Eine bestehende lokale Route hat Vorrang vor dem VPN-DNS-Server.")

        try:
            self._pin_gateway_route(clean_gw, routes, live_routes)
            ifindex = self._create_interface_and_routes(lease.vip, routes)
            if dns_plan.servers:
                self._dns.configure(
                    ifindex, dns_plan.servers, dns_plan.routing_domains, dns_plan.default_route
                )
        except Exception:
            self.cleanup()
            raise

        display = ("0.0.0.0/0 (IPv4-Full-Tunnel, IPv6 nicht getunnelt)",) if full_tunnel else routes
        return ActiveNetworkSummary(
            routes=routes,
            display_routes=display,
            dns_servers=dns_plan.servers,
            dns_domains=domains,
            full_tunnel=full_tunnel,
        )

    def _read_live_routes(self) -> list[object]:
        proc = self._must_run([_IP, "-4", "-j", "route", "show"])
        try:
            entries = json.loads(proc.stdout)
        except json.JSONDecodeError as error:
            raise RuntimeError("Routingtabelle konnte nicht gelesen werden.") from error
        if not isinstance(entries, list):
            raise RuntimeError("Ungültige Routingtabelle.")
        return entries

    def _inspect_iface(self) -> tuple[str, int, bool]:
        proc = self._run([_IP, "-j", "-d", "link", "show", "dev", self._iface])
        if proc.returncode != 0:
            absent = "does not exist" in (proc.stderr or "")
            return ("absent", 0, False) if absent else ("error", 0, False)
        parsed = _parse_iface_entry(proc.stdout, self._if_id_hex, self._if_id)
        return ("error", 0, False) if parsed is None else ("present", parsed[0], parsed[1])

    def _delete_owned_iface(self) -> bool:
        status, ifindex, owned = self._inspect_iface()
        if status == "absent":
            return True
        if status != "present" or not owned:
            return False
        with contextlib.suppress(RuntimeError):
            self._dns.revert(ifindex)
        proc = self._run([_IP, "-batch", "-"], input=f"link del dev {self._iface}\n")
        return proc.returncode == 0 and self._inspect_iface()[0] == "absent"

    def _pin_gateway_route(
        self, gateway_ip: str, routes: tuple[str, ...], live_routes: list[object]
    ) -> None:
        gw_addr = ipaddress.IPv4Address(gateway_ip)
        tunnel_prefix = max(
            (
                ipaddress.IPv4Network(cidr, strict=True).prefixlen
                for cidr in routes
                if gw_addr in ipaddress.IPv4Network(cidr, strict=True)
            ),
            default=-1,
        )
        if tunnel_prefix < 0:
            return
        prefixlen, dev, next_hop = match_host_route(live_routes, gateway_ip, self._iface)
        if prefixlen > tunnel_prefix:
            return
        via = f" via {next_hop}" if next_hop else ""
        spec = f"{gateway_ip}/32{via} dev {dev} proto {self._proto}"
        self._must_run([_IP, "-4", "-batch", "-"], input=f"route add {spec}\n")
        self._pinned_route_spec = spec
        self._save_state()

    def _create_interface_and_routes(self, vip: str, routes: tuple[str, ...]) -> int:
        # Erst link add allein ausführen und Eigentum sichern, bevor weitere Schritte laufen.
        self._must_run(
            [_IP, "-batch", "-"],
            input=f"link add dev {self._iface} type xfrm if_id {self._if_id_hex}\n",
        )
        self._created_iface = True
        self._save_state()
        setup = (
            f"link set dev {self._iface} mtu {_XFRM_MTU} up\naddr add {vip}/32 dev {self._iface}\n"
        )
        self._must_run([_IP, "-batch", "-"], input=setup)
        route_lines = [f"route add {cidr} dev {self._iface} src {vip}" for cidr in routes]
        self._must_run([_IP, "-4", "-batch", "-"], input="\n".join(route_lines) + "\n")
        status, ifindex, owned = self._inspect_iface()
        if status != "present" or not owned:
            raise RuntimeError("XFRM-Schnittstelle konnte nach Anlage nicht verifiziert werden.")
        return ifindex

    def _save_state(self) -> None:
        payload: dict[str, object] = {
            "iface": self._iface,
            "if_id": self._if_id_hex,
            "created_iface": self._created_iface,
            "pinned_route": self._pinned_route_spec,
        }
        _write_state_file(self._state_path, payload)

    def _must_run(
        self, argv: list[str], *, input: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        proc = self._run(argv, input=input)
        if proc.returncode != 0:
            raise RuntimeError(f"Netzwerkbefehl fehlgeschlagen ({argv[0]}).")
        return proc
