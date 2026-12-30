# linux-ipsec-mfa

**Unabhängiger Open-Source-Client für die IPsec-IKEv2-Einwahl mit SMS-Code unter Ubuntu 24.04 und Linux Mint 22.** Erstes Zielprofil ist der IPsec-Einwahlzugang von envia TEL. Wer bereits einen eigenen Zugang hat, meldet sich mit Gateway, PSK, Benutzername und Passwort an und bestätigt den sechsstelligen SMS-Code im selben Verbindungsversuch.

**Aktueller Stand (Version `0.4.0`, 30. Dezember 2026):** Neue Oberfläche, mit einer echten Einwahl unter **Linux Mint 22** bestätigt. Einwahl, Tunnel und DNS arbeiten wie in `0.3.0`. Die Desktop-Verbindung mit SMS-Bestätigung, eigener XFRM-Schnittstelle (`xfrm-lipmfa0`), optionalem VPN-DNS/Split-DNS/Split-Tunnel und getrenntem `systemd`-Hilfsdienst ist mit `0.3.0` unter **Linux Mint 22** im 15-Stunden-Dauerbetrieb bestätigt (einschließlich mehrerer `CHILD_SA`- und `IKE_SA`-Schlüsselerneuerungen sowie automatischem, rückstandsfreiem Abbau bei Zwangstrennung). **Ubuntu 24.04** teilt dieselbe Paketbasis; der separate Praxistest steht noch aus. Der Offline-Simulationsmodus bleibt über `linux-ipsec-mfa --simulation` verfügbar.

<p align="center">
  <img src="docs/assets/screenshot-connected.png" alt="linux-ipsec-mfa 0.4.0 im verbundenen Zustand mit Platzhalterprofil vpn.example.org" width="480">
</p>

## Warum ein eigener Client?

Der [kostenlose FortiClient VPN 7.4.3 für Linux](https://docs.fortinet.com/document/forticlient/7.4.3/administration-guide/269779) unterstützt kein IPsec. Das unveränderte Ubuntu-Systempaket strongSwan `5.9.13` verwirft nach der Passwortprüfung die erweiterte EAP-Erfolgsmeldung des Gateways (`EAP Success/Failure has data`), sodass keine Codeeingabe erscheint.

`linux-ipsec-mfa` nutzt einen isolierten, minimal gepatchten strongSwan-Worker auf einer eigenen XFRM-Schnittstelle, lässt die Systeminstallation von strongSwan unverändert und täuscht keine fremde Clientidentität vor.

## Funktionen und Sicherheit

- **Moderne Desktop-Oberfläche:** GTK 4 und libadwaita mit System-Tray-Indikator (D-Bus), aufklappbarem Verbindungsprofil, integriertem SMS-Schritt und Minilog.
- **Sichere Ablage:** Profildaten (Gateway, Benutzername sowie optionale VPN-DNS-, Routingdomänen- und Split-Tunnel-Vorgaben) liegen lokal im Benutzerverzeichnis; PSK und Passwort ausschließlich im Systemschlüsselbund (`libsecret`). Der sechsstellige SMS-Code wird nie gespeichert und nach einmaliger Übergabe verworfen.
- **Privilegientrennung:** Die Oberfläche läuft mit normalen Benutzerrechten. Der schmale `systemd`-Hilfsdienst (`linux-ipsec-mfa-helper.service`) prüft Aufrufer per `SO_PEERCRED`, `pidfd` und Polkit, verwaltet ausschließlich die eigene XFRM-Schnittstelle `xfrm-lipmfa0` über `ip -batch -` sowie `systemd-resolved` über D-Bus (keine Adressen oder Geheimnisse in Prozessargumenten oder Logs) und räumt beim Trennen rückstandsfrei auf.

## Installation und Dokumentation

- [Installation, Beispielprofil und Deinstallation (0.4.0)](docs/installation.md)
- [Testbericht vom 20. Dezember 2026](docs/einwahltest-2026-12-20.md) und [isolierter Einwahltest](docs/einwahltest.md)
- [Spezifikation](docs/spezifikation.md), [Umsetzungsplan](docs/plan.md) und [Prüfliste zur Veröffentlichung](docs/pruefung.md)

Bitte keine echten Gateway-Adressen, internen Netze, Zugangsdaten, Profil-Exporte, SMS-Codes oder Rohprotokolle in Issues oder Beiträge aufnehmen.

## Unabhängigkeit und Lizenz

`linux-ipsec-mfa` ist ein unabhängiges Open-Source-Projekt von [Querfurt Marketing](https://qftm.de/) ohne Verbindung zu envia TEL oder Fortinet. envia TEL bezeichnet das erste Zielprofil; FortiGate® und FortiClient® sind Marken von Fortinet, Inc. Das Projekt enthält keine Herstellerprogramme, Logos oder Kundenprofile.

Der eigene Quellcode, die selbst verfasste Dokumentation und die eigenen Beispiele stehen unter der GNU General Public License, Version 2 oder jeder späteren Version nach Wahl der Nutzer (`GPL-2.0-or-later`). Der Lizenztext steht in der Datei [LICENSE](LICENSE). Für statisch im Worker eingebundene Bibliotheken aus Ubuntu-strongSwan gelten deren jeweilige Lizenzhinweise in [packaging/copyright](packaging/copyright); bei Weitergabe eines Binär-DEB steht das korrespondierende Quellpaket (`scripts/build_source_bundle.py`) am selben Ort bereit. Die Schrift Archivo in `linux_ipsec_mfa/ui/fonts/` steht unter der [SIL Open Font License 1.1](linux_ipsec_mfa/ui/fonts/OFL.txt).

## Unterstützung

Das Projekt bleibt unabhängig und unter `GPL-2.0-or-later`. Wer die Entwicklung unterstützen möchte, kann das über [GitHub Sponsors](https://github.com/sponsors/qftm-de) tun. Eine Spende begründet keinen Anspruch auf Support, eine bestimmte Weiterentwicklung oder eine Verbindung zu envia TEL.

## Mitwirken und Sicherheit

Wir entwickeln den Client auf [GitHub](https://github.com/qftm-de/linux-ipsec-mfa). Melde Fehler und Vorschläge über die [Issue-Formulare](https://github.com/qftm-de/linux-ipsec-mfa/issues/new/choose). Bitte [Sicherheitsprobleme vertraulich melden](SECURITY.md).

Die [Hinweise zum Mitwirken](CONTRIBUTING.md) erklären die lokalen Prüfungen und den Ablauf eines Pull Requests. Änderungen stehen im [Changelog](CHANGELOG.md).
