# linux-ipsec-mfa

**Entwurf für einen unabhängigen Open-Source-Client für Ubuntu und Linux Mint.** Ziel ist die IPsec-Einwahl von envia TEL. Wer bereits einen solchen Zugang hat, soll nach Eingabe von Benutzername und Passwort den sechsstelligen SMS-Code im selben Verbindungsversuch eingeben können.

**Die Alpha 0.1 simuliert die Anmeldung.** Am 20. Dezember 2026 gelangen auf Linux Mint 22 mit dem separaten [Einwahltest](docs/einwahltest.md) die echte Anmeldung per SMS, der Tunnelaufbau, eine DNS-Antwort durch den IPsec-Tunnel und die saubere Trennung. Der [Testbericht](docs/einwahltest-2026-12-20.md) dokumentiert den Ablauf für diesen Zugang.

## Warum ein eigener Client?

Der [kostenlose FortiClient VPN 7.4.3 für Linux](https://docs.fortinet.com/document/forticlient/7.4.3/administration-guide/269779) unterstützt kein IPsec. Fortinet nennt für die [separat lizenzierte Standalone-Ausgabe 7.4.9](https://docs.fortinet.com/document/forticlient/7.4.9/forticlient-standalone-user-guide/725845/introduction) IKEv2 auch unter Linux. Ob diese Ausgabe den SMS-Dialog dieses Zugangs unterstützt, ist offen.

Der freie Linux-Client soll die bestehende Zwei-Faktor-Anmeldung unterstützen. Die Nutzer tragen die Daten ihres eigenen Zugangs lokal ein.

## Geplanter Ablauf

Die Anwendung soll ein Profil verwalten. Gateway und Benutzername gehören in die lokale Profilkonfiguration, PSK (Pre-Shared Key) und Passwort in den Systemschlüsselbund. Der Client soll den SMS-Code nur im laufenden Versuch verwenden und anschließend verwerfen.

1. Gateway, PSK, Benutzername und Passwort eingeben und **Speichern** wählen.
2. **Connect** wählen. Der Client startet IKEv2 und wartet auf die Codeanforderung des Gateways.
3. Sobald die Anforderung eintrifft, zeigt der Client **Warte auf SMS-Code**. Den empfangenen sechsstelligen Code eingeben und bestätigen. Der Client übermittelt ihn im selben Anmeldeversuch.
4. Sobald der IPsec-Tunnel steht, zeigt der Client **Verbunden** an und bietet **Trennen** an.

## Projektstand

Das unveränderte strongSwan-Paket 5.9.13 verwirft nach der Passwortprüfung die erweiterte EAP-Erfolgsmeldung. Der Testclient verarbeitet die Fortsetzung im selben Versuch und fragt den Code im GTK-Fenster ab. Er nutzt einen eigenen Netzwerkraum. Desktop-Anwendungen verwenden diesen Tunnel nicht.

Für die nächste Etappe im [Umsetzungsplan](docs/plan.md) fehlen noch die Desktop-Integration (Routen und VPN-DNS einschließlich optionaler DNS-Vorgabe) und der Test auf Ubuntu 24.04.

Die [Spezifikation](docs/spezifikation.md) beschreibt den Anmeldeablauf, den technischen Stand, die Anforderungen an den Umgang mit Zugangsdaten und die Tests für eine erste Veröffentlichung.

Bitte keine echten Gateway-Adressen, Zugangsdaten, Profil-Exporte, SMS-Codes oder Rohprotokolle in Issues oder Beiträge aufnehmen.

## Unabhängigkeit und Lizenz

`linux-ipsec-mfa` ist ein unabhängiges Projekt. envia TEL bezeichnet den vorgesehenen Einwahlzugang. FortiGate® und FortiClient® sind Marken von Fortinet, Inc. Die Namen beschreiben das Zielsystem und den verwendeten Windows-Client. Das Projekt liefert keine Herstellersoftware oder Kundenprofile mit.

Eigener Projektcode ist unter **GPL-2.0-or-later** vorgesehen. Der Lizenztext steht in [LICENSE](LICENSE).

## Mitwirken und Sicherheit

Wir entwickeln den Client auf [GitHub](https://github.com/qftm-de/linux-ipsec-mfa). Melde Fehler und Vorschläge über die [Issue-Formulare](https://github.com/qftm-de/linux-ipsec-mfa/issues/new/choose). Bitte [Sicherheitsprobleme vertraulich melden](SECURITY.md).

Die [Hinweise zum Mitwirken](CONTRIBUTING.md) erklären die lokalen Prüfungen und den Ablauf eines Pull Requests. Änderungen stehen im [Changelog](CHANGELOG.md).
