# Changelog

Das Format folgt [Keep a Changelog](https://keepachangelog.com/de/1.1.0/), Versionen folgen
PEP 440.

## 0.4.0 - 2026-12-30

Neue Oberfläche, am 30. Dezember 2026 mit einer echten Einwahl unter Linux Mint 22 bestätigt. Einwahl, Tunnel und DNS arbeiten wie in 0.3.0. Der Praxistest unter Ubuntu 24.04 steht weiter aus.

### Geändert

- Neue Oberfläche in Schwarz, Weiß und Orange für helles und dunkles Design. Die Statusfläche füllt das Fenster, Orange erscheint nur bei der Eingabe des SMS-Codes. Die bisherige Palette entfällt.
- Die Statusfläche zeigt nur noch die gerade möglichen Aktionen. Beginnen steht links, Beenden rechts, damit ein Doppelklick nie den Folgeknopf trifft.
- Abgelehnte und abgelaufene Anmeldungen tragen einen roten Balken, Fehlermeldungen stehen in einem eigenen Feld.
- Die Verbindungsanzeige beschreibt Tunnel und VPN-DNS in ganzen Sätzen.
- Neues App-Symbol.

### Hinzugefügt

- Über-Fenster mit Version, Absender, Quellcode und Lizenz.
- Schriftschnitt Archivo Expanded ExtraBold (SIL OFL 1.1) für die Statuszeile, nur innerhalb der App geladen.

## 0.3.0 - 2026-12-21

Erstes reguläres Release nach erfolgreichem 15-Stunden-Dauerlauf unter Linux Mint 22 (einschließlich mehrerer `CHILD_SA`- und `IKE_SA`-Schlüsselerneuerungen sowie automatischem, rückstandsfreiem Abbau bei ISP-Zwangstrennung). Ubuntu 24.04 teilt dieselbe Paketbasis; der separate Praxistest steht noch aus.

### Verbessert

- Bei einer unerwarteten Unterbrechung einer bereits aktiven Verbindung meldet das Aktivitätsprotokoll jetzt klar `Verbindung unterbrochen: <Ursache>` statt `Anmeldung abgelehnt (Schritt: Verbunden)`.
- [README.md](README.md), [Installationsanleitung](docs/installation.md) und [Umsetzungsplan](docs/plan.md) auf Version `0.3.0` und den bestätigten Langzeitbetrieb aktualisiert.

## 0.2.1 - 2026-12-20

### Korrigiert

- Laufzeitüberwachung des nativen XFRM-Workers (`native/worker.c`, `native/worker_peer.h`) toleriert jetzt automatische `CHILD_SA`- und `IKE_SA`-Schlüsselerneuerungen (`CHILD_REKEYING`, `CHILD_REKEYED`, `IKE_REKEYING`, kurze Übergangsfrist bei laufender `IKE_SA`) und aktualisiert die aktive `IKE_SA`-ID nach einem IKE-Rekey, statt die Verbindung nach rund 60 Minuten selbst abzubrechen.
- Phase-2-ESP-Vorschläge decken beim Rekeying sowohl PFS-Gateways (`aes256-sha256-ecp384`, `aes256-sha256-ecp256`, `aes256-sha256-modp2048`) als auch Gateways ohne PFS (`aes256-sha256`) ab; die lokale `CHILD_SA`-Rekey-Zeit startet bei 52 bis 55 Minuten vor einer typischen 60-Minuten-Grenze.
- Der Hilfsdienst meldet bei unerwarteter Trennung einer laufenden Verbindung die letzte gemeldete Worker-Warnung (einschließlich DPD-Zeitüberschreitung und abgelaufener IKE-Sitzung) im Aktivitätsprotokoll.

## 0.2.0 - 2026-12-20

Erste funktionsfähige Desktop-Vorabversion mit echter IPsec-IKEv2-Einwahl und SMS-Code (bestätigt unter Linux Mint 22; Abnahme unter Ubuntu 24.04 steht aus).

### Hinzugefügt

- Nativer XFRM-VPN-Worker (`native/`, `scripts/build_worker.sh`) auf Basis des Ubuntu-Noble-Quellpakets strongSwan `5.9.13-2ubuntu4.24.04.5` mit eigenem GPLv2-Patch für die EAP-GTC-Fortsetzung, dynamischen lokalen IKE-Ports, `DPD`, Rekeying-Unterstützung und strenger `IDr`-Bindung.
- Privilegierter `systemd`-Hilfsdienst (`linux-ipsec-mfa-helper.service`) mit `SO_PEERCRED`, `pidfd`-Prüfung, Polkit-Autorisierung (`de.linux-ipsec-mfa.manage`), isolierter XFRM-Schnittstelle `xfrm-lipmfa0` (`ip -batch -`), `systemd-resolved`-Steuerung über D-Bus und verifiziertem Rollback inklusive Crash-Recovery.
- Optionale Profilfelder für VPN-DNS (IPv4), DNS-Routingdomänen (Split-DNS) und Split-Tunnel-Zielnetze (CIDR) bei strikter Validierung und Trennung von Echtprofil (`enviatel`) und Simulationsprofil (`simulation`).
- Echte `VpnConnection`-Anbindung in Hauptfenster und System-Tray; Offline-Simulation bleibt über `--simulation` verfügbar.
- Aktualisiertes DEB-Build-Skript (`linux-ipsec-mfa_0.2.0_amd64.deb`), GPLv2-Quellpaket-Skript (`scripts/build_source_bundle.py`) sowie [Installationsanleitung](docs/installation.md).
- Eigene Farbpalette, Versionsanzeige im Fenstertitel, dedupliziertes Minilog mit Fehlerdetails und GitHub-Sponsors-Konfiguration (`.github/FUNDING.yml`).

### Korrigiert

- Bereits vorhandene spezifischere Host-Routen zum VPN-Gateway werden wiederverwendet, ohne bestehende Systemrouten zu überschreiben oder beim Trennen zu löschen.
- Abfragefehler bei `ip link show` werden beim Cleanup von nachweislich nicht vorhandenen Schnittstellen getrennt behandelt.

## 0.1.0a1 - 2026-12-20

### Hinzugefügt

- Vollständige GTK-4-/libadwaita-Oberfläche mit simuliertem SMS-Ablauf, `libsecret`-Profilspeicher, System-Tray-Indikator (D-Bus), aufklappbarem Minilog und lokalem Alpha-DEB-Paket.
- Isolierter Einwahltest (`lab/`) mit lokalem EAP-Dialog, Tunnel-/DNS-Check und bereinigtem Testbericht (`docs/einwahltest-2026-12-20.md`).
- Projektkonfiguration, GitHub Actions (Ruff, pytest, Größenprüfung, Gitleaks), Vorlagen und Dokumentation unter `docs/`.
