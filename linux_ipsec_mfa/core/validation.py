# SPDX-License-Identifier: GPL-2.0-or-later
import ipaddress
import re
from collections.abc import Sequence

from linux_ipsec_mfa.core.connection import Credentials

_MAX_HOSTNAME_LENGTH = 253
MAX_USERNAME_BYTES = 253
MAX_SECRET_BYTES = 1024
_MAX_DNS_SERVERS = 2
_MAX_DNS_DOMAINS = 8
_MAX_REMOTE_SUBNETS = 16
_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_DISALLOWED_SUBNETS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)


def is_valid_sms_code(value: str) -> bool:
    return len(value) == 6 and value.isascii() and value.isdigit()


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _is_valid_hostname(value: str) -> bool:
    if not value or len(value) > _MAX_HOSTNAME_LENGTH or not value.isascii():
        return False
    if _has_control_chars(value) or any(ch.isspace() for ch in value):
        return False
    if not _HOSTNAME_RE.fullmatch(value):
        return False
    return not value.rsplit(".", maxsplit=1)[-1].isdigit()


def is_valid_gateway(value: str) -> bool:
    if not value or len(value) > _MAX_HOSTNAME_LENGTH or not value.isascii():
        return False
    if "%" in value or _has_control_chars(value) or any(ch.isspace() for ch in value):
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        return True
    return _is_valid_hostname(value)


def _split_items(raw: str | Sequence[str], label: str) -> list[str]:
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return []
        tokens = [part.strip() for part in re.split(r"[\s,]+", stripped)]
        if any(not token for token in tokens):
            raise ValueError(f"Ungültige Eingabe für {label}.")
        return tokens
    items: list[str] = []
    for entry in raw:
        if not isinstance(entry, str):
            raise ValueError(f"Ungültige Eingabe für {label}.")
        clean = entry.strip()
        if not clean:
            raise ValueError(f"Ungültige Eingabe für {label}.")
        items.append(clean)
    return items


def parse_dns_servers(raw: str | Sequence[str]) -> tuple[str, ...]:
    result: list[str] = []
    for item in _split_items(raw, "VPN-DNS"):
        if not item.isascii() or any(ch.isspace() for ch in item):
            raise ValueError("Ungültige IPv4-Adresse für VPN-DNS.")
        try:
            addr = ipaddress.IPv4Address(item)
        except ipaddress.AddressValueError as error:
            raise ValueError("Ungültige IPv4-Adresse für VPN-DNS.") from error
        first = addr.packed[0]
        if first == 0 or first == 127 or first >= 224:
            raise ValueError("Ungültige IPv4-Adresse für VPN-DNS.")
        text = str(addr)
        if text not in result:
            result.append(text)
    if len(result) > _MAX_DNS_SERVERS:
        raise ValueError(f"Höchstens {_MAX_DNS_SERVERS} DNS-Server zulässig.")
    return tuple(result)


def parse_dns_domains(raw: str | Sequence[str]) -> tuple[str, ...]:
    result: list[str] = []
    for item in _split_items(raw, "Suchdomänen"):
        if not _is_valid_hostname(item):
            raise ValueError("Ungültige DNS-Suchdomäne (nur Hostname-Labels ohne ~).")
        lowered = item.lower()
        if lowered not in result:
            result.append(lowered)
    if len(result) > _MAX_DNS_DOMAINS:
        raise ValueError(f"Höchstens {_MAX_DNS_DOMAINS} Suchdomänen zulässig.")
    return tuple(result)


def parse_remote_subnets(raw: str | Sequence[str]) -> tuple[str, ...]:
    result: list[str] = []
    for item in _split_items(raw, "Zielnetze"):
        if "/" not in item or not item.isascii() or any(ch.isspace() for ch in item):
            raise ValueError("Ungültiges Zielnetz (IPv4-CIDR erforderlich, z. B. 192.0.2.0/24).")
        try:
            net = ipaddress.IPv4Network(item, strict=True)
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError) as error:
            raise ValueError(
                "Ungültiges Zielnetz (Netzwerkadresse im CIDR-Format angeben, z. B. 192.0.2.0/24)."
            ) from error
        if net.prefixlen == 0:
            raise ValueError("Für Full-Tunnel das Zielnetz-Feld leer lassen.")
        if any(net.overlaps(bad) for bad in _DISALLOWED_SUBNETS):
            raise ValueError("Zielnetz liegt in einem nicht zulässigen IPv4-Bereich.")
        text = str(net)
        if text not in result:
            result.append(text)
    if len(result) > _MAX_REMOTE_SUBNETS:
        raise ValueError(f"Höchstens {_MAX_REMOTE_SUBNETS} Zielnetze zulässig.")
    return tuple(result)


def validate_network_options(
    dns_servers: str | Sequence[str] = (),
    dns_domains: str | Sequence[str] = (),
    remote_subnets: str | Sequence[str] = (),
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    return (
        parse_dns_servers(dns_servers),
        parse_dns_domains(dns_domains),
        parse_remote_subnets(remote_subnets),
    )


def validate_public_fields(gateway: str, username: str) -> tuple[str, str]:
    clean_gateway = gateway.strip()
    clean_username = username.strip()
    if not is_valid_gateway(clean_gateway):
        raise ValueError("Ungültige Gateway-Adresse (Hostname oder IP-Adresse erforderlich).")
    if not clean_username or _has_control_chars(clean_username):
        raise ValueError("Ungültiger Benutzername.")
    if len(clean_username.encode("utf-8")) > MAX_USERNAME_BYTES:
        raise ValueError("Benutzername ist zu lang.")
    return clean_gateway, clean_username


def normalize_credentials(credentials: Credentials) -> Credentials:
    gateway, username = validate_public_fields(credentials.gateway, credentials.username)
    if not credentials.psk or "\x00" in credentials.psk:
        raise ValueError("Ungültiger PSK.")
    if len(credentials.psk.encode("utf-8")) > MAX_SECRET_BYTES:
        raise ValueError("PSK ist zu lang.")
    if not credentials.password or "\x00" in credentials.password:
        raise ValueError("Ungültiges Passwort.")
    if len(credentials.password.encode("utf-8")) > MAX_SECRET_BYTES:
        raise ValueError("Passwort ist zu lang.")
    dns_servers, dns_domains, remote_subnets = validate_network_options(
        credentials.dns_servers,
        credentials.dns_domains,
        credentials.remote_subnets,
    )
    return Credentials(
        gateway=gateway,
        username=username,
        psk=credentials.psk,
        password=credentials.password,
        dns_servers=dns_servers,
        dns_domains=dns_domains,
        remote_subnets=remote_subnets,
    )


def validate_credentials(credentials: Credentials) -> tuple[str, str]:
    normalized = normalize_credentials(credentials)
    return normalized.gateway, normalized.username
