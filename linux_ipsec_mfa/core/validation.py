# SPDX-License-Identifier: GPL-2.0-or-later
import ipaddress
import re

from linux_ipsec_mfa.core.connection import Credentials

_MAX_HOSTNAME_LENGTH = 253
_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def is_valid_sms_code(value: str) -> bool:
    return len(value) == 6 and value.isascii() and value.isdigit()


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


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
    if not _HOSTNAME_RE.fullmatch(value):
        return False
    return not value.rsplit(".", maxsplit=1)[-1].isdigit()


def validate_public_fields(gateway: str, username: str) -> tuple[str, str]:
    clean_gateway = gateway.strip()
    clean_username = username.strip()
    if not is_valid_gateway(clean_gateway):
        raise ValueError("Ungültige Gateway-Adresse (Hostname oder IP-Adresse erforderlich).")
    if not clean_username or _has_control_chars(clean_username):
        raise ValueError("Ungültiger Benutzername.")
    return clean_gateway, clean_username


def validate_credentials(credentials: Credentials) -> tuple[str, str]:
    gateway, username = validate_public_fields(credentials.gateway, credentials.username)
    if not credentials.psk or "\x00" in credentials.psk:
        raise ValueError("Ungültiger PSK.")
    if not credentials.password or "\x00" in credentials.password:
        raise ValueError("Ungültiges Passwort.")
    return gateway, username
