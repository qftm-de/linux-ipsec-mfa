# SPDX-License-Identifier: GPL-2.0-or-later
"""Gemeinsames IPC-Protokoll, Routing- und DNS-Planung für den VPN-Hilfsdienst."""

import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path

from linux_ipsec_mfa.core.validation import (
    parse_dns_domains,
    parse_dns_servers,
    parse_remote_subnets,
)

DEFAULT_SOCKET_PATH = Path("/run/linux-ipsec-mfa/helper.sock")
DEFAULT_STATE_PATH = Path("/run/linux-ipsec-mfa/active-net.json")
DEFAULT_WORKER_PATH = Path("/usr/lib/linux-ipsec-mfa/linux-ipsec-mfa-worker")
XFRM_IFACE = "xfrm-lipmfa0"
XFRM_IF_ID = 0x4D464101
XFRM_IF_ID_HEX = f"{XFRM_IF_ID:08x}"
GATEWAY_ROUTE_PROTO = 199
MAX_IPC_BYTES = 8192

WORKER_PROGRESS: dict[bytes, str] = {
    b"s": "IKE_SA_INIT vorbereitet. Warte auf die erste Antwort.",
    b"r": "Antwort auf IKE_SA_INIT empfangen.",
    b"h": "IKE_AUTH gestartet. Warte auf das Gateway.",
    b"a": "Erste IKE_AUTH-Antwort empfangen.",
    b"i": "Gateway-Identität weicht vom Profil ab.",
    b"p": "Gateway-Prüfung fehlgeschlagen.",
    b"l": "Anmeldung fehlgeschlagen.",
    b"k": "Die IKE-Parameter passen nicht.",
    b"c": "Die ESP-Parameter passen nicht.",
    b"b": "Unerwartetes Antwortformat.",
    b"x": "Der Kernel konnte den Tunnel nicht installieren.",
    b"n": "Keine lokale Route zum Gateway.",
    b"t": "Zielnetze stimmen nicht überein.",
    b"o": "Gateway antwortet nicht mehr (Zeitüberschreitung).",
    b"e": "IKE-Sitzung ist abgelaufen.",
}
WORKER_STEPS: dict[bytes, str] = {
    b"I": "IKEv2 gestartet. Warte auf die Gateway-Anmeldung.",
    b"P": "Gateway per PSK bestätigt. Warte auf die Passwortprüfung.",
    b"M": "Passwort bestätigt. Warte auf die Fortsetzung.",
    b"F": "Fortsetzung erkannt. Warte auf die Codeanforderung.",
    b"G": "SMS-Code innerhalb von 60 Sekunden bestätigen.",
    b"A": "Code angenommen. Warte auf Tunnelaufbau.",
}


@dataclass(frozen=True)
class TunnelLease:
    vip: str
    negotiated_subnets: tuple[str, ...]
    gateway_dns: tuple[str, ...]


@dataclass(frozen=True)
class DnsPlan:
    servers: tuple[str, ...]
    routing_domains: tuple[str, ...]
    default_route: bool


def encode_message(payload: dict[str, object]) -> bytes:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_IPC_BYTES:
        raise ValueError("IPC-Nachricht zu groß.")
    return raw


def decode_message(raw: bytes) -> dict[str, object]:
    if not raw or len(raw) > MAX_IPC_BYTES:
        raise ValueError("Ungültige IPC-Nachrichtengröße.")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("Ungültige IPC-Nachricht.") from error
    if not isinstance(parsed, dict):
        raise ValueError("IPC-Nachricht muss ein JSON-Objekt sein.")
    return parsed


def is_allowed_ipv4(value: str) -> str:
    clean = value.strip()
    if not clean or not clean.isascii():
        raise ValueError("Ungültige IPv4-Adresse.")
    try:
        addr = ipaddress.IPv4Address(clean)
    except ipaddress.AddressValueError as error:
        raise ValueError("Ungültige IPv4-Adresse.") from error
    first = addr.packed[0]
    if first == 0 or first == 127 or first >= 224:
        raise ValueError("Nicht zulässige IPv4-Adresse.")
    return str(addr)


def _parse_negotiated_subnets(raw: str) -> tuple[str, ...]:
    if not raw:
        raise ValueError("Keine ausgehandelten Zielnetze erhalten.")
    result: list[str] = []
    for token in raw.split(","):
        if token == "0.0.0.0/0":
            if token not in result:
                result.append(token)
            continue
        parsed = parse_remote_subnets(token)
        for item in parsed:
            if item not in result:
                result.append(item)
    if not result:
        raise ValueError("Keine ausgehandelten Zielnetze erhalten.")
    return tuple(result)


def parse_worker_connected_line(line: str) -> TunnelLease:
    clean = line.rstrip("\r\n")
    if not clean.startswith("C"):
        raise ValueError("Ungültige Tunnel-Bestätigung des Workers.")
    parts = clean[1:].split(";")
    if len(parts) != 3:
        raise ValueError("Ungültiges Format der Tunnel-Bestätigung.")
    vip = is_allowed_ipv4(parts[0])
    subnets = _parse_negotiated_subnets(parts[1])
    gw_dns = parse_dns_servers(parts[2]) if parts[2] else ()
    return TunnelLease(vip=vip, negotiated_subnets=subnets, gateway_dns=gw_dns)


def compute_active_routes(
    negotiated: tuple[str, ...],
    requested: tuple[str, ...],
) -> tuple[tuple[str, ...], bool]:
    neg_nets = [ipaddress.IPv4Network(cidr, strict=True) for cidr in negotiated]
    if requested:
        req_clean = parse_remote_subnets(requested)
        for cidr in req_clean:
            net = ipaddress.IPv4Network(cidr, strict=True)
            if not any(net.subnet_of(allowed) for allowed in neg_nets):
                raise ValueError(
                    "Gewünschtes Zielnetz ist nicht Teil der ausgehandelten Tunnel-Zielnetze."
                )
        return req_clean, False
    if "0.0.0.0/0" in negotiated:
        return ("0.0.0.0/1", "128.0.0.0/1"), True
    return negotiated, False


_DEV_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,14}$")


def match_host_route(
    routes: list[object], target_ip: str, forbidden_dev: str
) -> tuple[int, str, str | None]:
    target = ipaddress.IPv4Address(target_ip)
    best: tuple[int, int, str, str | None] | None = None
    for entry in routes:
        if not isinstance(entry, dict):
            continue
        dev = entry.get("dev")
        if not isinstance(dev, str) or not _DEV_RE.fullmatch(dev) or dev == forbidden_dev:
            continue
        dst = entry.get("dst", "default")
        if not isinstance(dst, str):
            continue
        try:
            net = (
                ipaddress.IPv4Network("0.0.0.0/0")
                if dst == "default"
                else ipaddress.IPv4Network(dst if "/" in dst else f"{dst}/32", strict=False)
            )
        except ValueError:
            continue
        if target not in net:
            continue
        gw_raw = entry.get("gateway")
        next_hop = is_allowed_ipv4(gw_raw) if isinstance(gw_raw, str) and gw_raw else None
        metric = entry.get("metric", 0)
        rank = (net.prefixlen, -(metric if isinstance(metric, int) else 0))
        if best is None or rank > (best[0], best[1]):
            best = (rank[0], rank[1], dev, next_hop)
    if best is None:
        raise RuntimeError("Keine gültige Ausgangsroute zum VPN-Gateway gefunden.")
    return best[0], best[2], best[3]


def find_dns_shadowing_route(
    live_routes: list[object],
    dns_servers: tuple[str, ...],
    tunnel_routes: tuple[str, ...],
    own_iface: str,
) -> str | None:
    """Prüft, ob eine spezifischere lokale Fremdroute einen VPN-DNS-Server überschattet."""
    if not dns_servers:
        return None
    tunnel_nets = [ipaddress.IPv4Network(cidr, strict=True) for cidr in tunnel_routes]
    for server in dns_servers:
        addr = ipaddress.IPv4Address(server)
        own_prefix = max((n.prefixlen for n in tunnel_nets if addr in n), default=-1)
        for entry in live_routes:
            if not isinstance(entry, dict) or entry.get("dev") == own_iface:
                continue
            dst = entry.get("dst", "default")
            if not isinstance(dst, str) or dst == "default":
                continue
            try:
                net = ipaddress.IPv4Network(dst if "/" in dst else f"{dst}/32", strict=False)
            except ValueError:
                continue
            if addr in net and net.prefixlen >= own_prefix:
                return server
    return None


def compute_dns_plan(
    gateway_dns: tuple[str, ...],
    override_dns: tuple[str, ...],
    domains: tuple[str, ...],
    active_routes: tuple[str, ...] = ("0.0.0.0/1", "128.0.0.0/1"),
) -> DnsPlan:
    servers = parse_dns_servers(override_dns) if override_dns else parse_dns_servers(gateway_dns)
    if not servers:
        return DnsPlan(servers=(), routing_domains=(), default_route=False)
    route_nets = [ipaddress.IPv4Network(cidr, strict=True) for cidr in active_routes]
    for server in servers:
        addr = ipaddress.IPv4Address(server)
        if not any(addr in net for net in route_nets):
            raise ValueError("VPN-DNS-Server liegt außerhalb der gewählten Split-Tunnel-Zielnetze.")
    clean_domains = parse_dns_domains(domains)
    if clean_domains:
        return DnsPlan(
            servers=servers,
            routing_domains=tuple(f"~{domain}" for domain in clean_domains),
            default_route=False,
        )
    return DnsPlan(servers=servers, routing_domains=("~.",), default_route=True)
