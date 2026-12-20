# SPDX-License-Identifier: GPL-2.0-or-later
"""Feste Statusmeldungen, Rahmenformat und Validierung für den Einwahltest."""

from ipaddress import AddressValueError, IPv4Address

from linux_ipsec_mfa.core.connection import Credentials
from linux_ipsec_mfa.core.validation import validate_credentials

PROGRESS: dict[bytes, str] = {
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
STEPS: dict[bytes, str] = {
    b"I": "IKEv2 gestartet. Warte auf die Gateway-Anmeldung.",
    b"P": "Gateway per PSK bestätigt. Warte auf die Passwortprüfung.",
    b"M": "Passwort bestätigt. Warte auf die Fortsetzung.",
    b"F": "Fortsetzung erkannt. Warte auf die Codeanforderung.",
    b"G": "SMS-Code innerhalb von 60 Sekunden bestätigen.",
    b"A": "Code angenommen. Warte auf die abschließende Gateway-Prüfung.",
    b"C": "CHILD_SA installiert. Der Test trennt spätestens nach 60 Sekunden.",
}
TUNNEL_CHECKS: dict[bytes, str] = {
    b"W": "Zielnetze: 0.0.0.0/0 (Full-Tunnel).",
    b"S": "Zielnetze: eingegrenzt (Split-Tunnel).",
    b"E": "IKEv2-DNS: entspricht dem eingegebenen Test-DNS.",
    b"N": "IKEv2-DNS: Gateway hat einen IPv4-DNS-Server geliefert.",
    b"u": "IKEv2-DNS: Gateway hat keinen IPv4-DNS-Server geliefert.",
    b"T": "Tunnel-DNS-Test: DNS-Antwort durch den Tunnel empfangen.",
    b"f": "Tunnel-DNS-Test: Keine gültige DNS-Antwort durch den Tunnel.",
    b"o": "Tunnel-DNS-Test: Ziel-DNS liegt außerhalb der Tunnel-Zielnetze (kein Paket gesendet).",
    b"q": "Tunnel-DNS-Test: Kein Ziel-DNS für die Prüfung vorhanden.",
}
TUNNEL_STAGES: tuple[bytes, ...] = (b"WS", b"ENu", b"Tfoq")
_DNS_ERROR = "Ungültige IPv4-Adresse für den Test-DNS-Server."


def normalize_test_dns(value: str) -> str:
    clean = value.strip()
    if not clean:
        return ""
    if not clean.isascii() or any(ch.isspace() for ch in clean):
        raise ValueError(_DNS_ERROR)
    try:
        address = IPv4Address(clean)
    except AddressValueError as error:
        raise ValueError(_DNS_ERROR) from error
    first = address.packed[0]
    if first == 0 or first == 127 or first >= 224:
        raise ValueError(_DNS_ERROR)
    return str(address)


def profile_frame(credentials: Credentials, address: str, dns_server: str = "") -> bytes:
    gateway, user = validate_credentials(credentials)
    clean_dns = normalize_test_dns(dns_server)
    fields = [
        str(IPv4Address(address)),
        gateway,
        user,
        credentials.psk,
        credentials.password,
        clean_dns,
    ]
    parts = [value.encode() for value in fields]
    if len(parts[2]) > 253 or any(len(part) > 1024 for part in parts):
        raise ValueError("Profilfeld zu lang.")
    return b"\0".join(parts) + b"\0"


def is_valid_tunnel_event(codes: list[bytes], event: bytes, has_override: bool) -> bool:
    stage = len(codes)
    if stage >= len(TUNNEL_STAGES) or event not in TUNNEL_STAGES[stage]:
        return False
    if stage == 1 and event == b"E" and not has_override:
        return False
    if stage == 2:
        has_target = has_override or codes[1] in (b"N", b"E")
        return (event == b"q") if not has_target else (event != b"q")
    return True


def format_connected_detail(findings: list[str]) -> str:
    if not findings:
        return STEPS[b"C"]
    return "CHILD_SA installiert. " + " ".join(findings)
