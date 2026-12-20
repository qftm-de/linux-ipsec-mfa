# SPDX-License-Identifier: GPL-2.0-or-later
"""Gemeinsames IPC-Protokoll, Routing- und DNS-Planung für den VPN-Hilfsdienst."""

import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path

from linux_ipsec_mfa.core.validation import (
    parse_dns_domains,
    parse_dns_servers,
    parse_remote_subnets,
)

DEFAULT_SOCKET_PATH = Path("/run/linux-ipsec-mfa/helper.sock")
DEFAULT_WORKER_PATH = Path("/usr/lib/linux-ipsec-mfa/linux-ipsec-mfa-worker")
XFRM_IFACE = "mfa0"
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


def compute_dns_plan(
    gateway_dns: tuple[str, ...],
    override_dns: tuple[str, ...],
    domains: tuple[str, ...],
) -> DnsPlan:
    servers = parse_dns_servers(override_dns) if override_dns else parse_dns_servers(gateway_dns)
    if not servers:
        return DnsPlan(servers=(), routing_domains=(), default_route=False)
    clean_domains = parse_dns_domains(domains)
    if clean_domains:
        return DnsPlan(
            servers=servers,
            routing_domains=tuple(f"~{domain}" for domain in clean_domains),
            default_route=False,
        )
    return DnsPlan(servers=servers, routing_domains=("~.",), default_route=True)
