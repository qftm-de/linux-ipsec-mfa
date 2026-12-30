# Installation, Betrieb und Deinstallation (Version 0.4.0)

Version `0.4.0` stellt die installierbare Desktop-Anwendung für Ubuntu 24.04 und Linux Mint 22 (amd64) mit GTK 4, libadwaita, Systemschlüsselbund (`libsecret`) und getrenntem XFRM-VPN-Hilfsdienst (`linux-ipsec-mfa-helper.service`) bereit. Der reale Dauerbetrieb (15 Stunden inklusive Schlüsselerneuerung und automatischem Abbau bei Zwangstrennung) ist mit `0.3.0` am eigenen Zugang unter **Linux Mint 22** bestätigt; Ubuntu 24.04 teilt dieselbe Paketbasis, der separate Praxistest steht noch aus.

## 1. Lokal aus den Quellen bauen

Voraussetzungen auf Ubuntu Noble / Linux Mint 22 (amd64): `gcc`, `make`, `dpkg-dev`, `patch`, `curl`, `flex`, `bison`, `libssl-dev`, `python3`.

```bash
./scripts/build_worker.sh
python3 scripts/build_deb.py
```

Die gebaute Datei liegt unter `dist/linux-ipsec-mfa_0.4.0_amd64.deb`. Für eine GPLv2-konforme Weitergabe des Binärpakets zusätzlich das korrespondierende Quellpaket (eigener Code, Patch, Build-Skripte und SHA256-geprüfte Ubuntu-strongSwan-Quellen) erzeugen:

```bash
python3 scripts/build_source_bundle.py
```

Ergebnis: `dist/linux-ipsec-mfa_0.4.0_source.tar.gz`.

## 2. Installieren

```bash
sudo apt install ./dist/linux-ipsec-mfa_0.4.0_amd64.deb
```

APT installiert fehlende Laufzeitabhängigkeiten automatisch (`python3-gi`, `gir1.2-gtk-4.0`, `gir1.2-adw-1`, `gir1.2-secret-1`, `iproute2`, `systemd-resolved`, `polkitd`, `libssl3t64`). Danach prüfen, dass der eigene Hilfsdienst aktiv ist:

```bash
systemctl status linux-ipsec-mfa-helper.service
```

Der Dienst greift nicht in bestehende strongSwan-Installationen oder andere VPN-Profile ein.

## 3. Einrichten und verbinden (fiktives Beispielprofil)

Anwendung über das Menü unter **Netzwerk** / **Internet** -> **linux-ipsec-mfa** oder im Terminal mit `linux-ipsec-mfa` starten.

| Feld | Beispiel (Platzhalter) | Hinweis |
|---|---|---|
| Gateway | `vpn.example.org` | Hostname oder IPv4-Adresse des eigenen Gateways |
| Benutzername | `alice` | Eigener VPN-Benutzername |
| PSK | *(verdeckt)* | Wird nur im Systemschlüsselbund gespeichert |
| Passwort | *(verdeckt)* | Wird nur im Systemschlüsselbund gespeichert |
| VPN-DNS (IPv4, optional) | `192.0.2.53` | Leer lassen für automatischen Gateway-DNS; eintragen zum Überschreiben |
| DNS-Routingdomänen (Split-DNS, optional) | `intern.example` | Leer = Standard-DNS-Route über VPN (`~.`); eingetragen = nur diese Domänen |
| Zielnetze (Split-Tunnel CIDR, optional) | `192.0.2.0/24` | Leer = Full-Tunnel vom Gateway (`0.0.0.0/0`); eingetragen = nur diese Netze |

1. Angaben eingeben und **Speichern** wählen.
2. **Verbinden** wählen. Sobald die SMS eintrifft und das Gateway den Code anfordert, erscheint das verdeckte SMS-Eingabefeld.
3. Genau sechs Ziffern (inklusive führender Nullen) eingeben und **Code bestätigen** wählen.
4. Sobald **Verbunden** angezeigt wird, sind die aktiven Zielnetze und der DNS-Status sichtbar. Hinweis: Im IPv4-Full-Tunnel wird IPv6 bewusst nicht getunnelt.

Für einen reinen Offline-Trockenlauf ohne echten VPN-Zugriff lässt sich der Simulationsmodus weiterhin starten:

```bash
linux-ipsec-mfa --simulation
```

## 4. Sauberen Abbau prüfen

Nach **Trennen** (oder Schließen des Fensters) prüfen, dass keine eigene Schnittstelle, Route oder DNS-Vorgabe zurückbleibt:

```bash
ip link show xfrm-lipmfa0
ip -4 route show
resolvectl status
```

`ip link show xfrm-lipmfa0` muss melden, dass das Gerät nicht existiert (`does not exist`).

## 5. Deinstallieren und gespeicherte Zugangsdaten löschen

Paket entfernen (stoppt und deaktiviert `linux-ipsec-mfa-helper.service`):

```bash
sudo apt remove linux-ipsec-mfa
```

Lokale Profildateien entfernen:

```bash
rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/linux-ipsec-mfa/profile-enviatel.json"
rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/linux-ipsec-mfa/profile-simulation.json"
```

Gespeicherte Geheimnisse (PSK und Passwort) aus dem Systemschlüsselbund entfernen:

```bash
secret-tool clear application linux-ipsec-mfa profile enviatel
secret-tool clear application linux-ipsec-mfa profile simulation
```

Falls `secret-tool` nicht installiert ist (`sudo apt install libsecret-tools`), lassen sich die Einträge alternativ über **Passwörter und Schlüssel** (`seahorse`) löschen.
