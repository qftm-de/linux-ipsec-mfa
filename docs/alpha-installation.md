# Lokale Installation und Abnahme der Alpha 0.1

Die Alpha `0.1.0~alpha1` führt ausschließlich eine lokale Simulation aus (`Simulation – kein VPN-Tunnel`). Sie sendet keine Netzwerkanfragen und ändert weder strongSwan-Konfigurationen noch Routen oder DNS-Einstellungen.

## 1. DEB-Paket lokal bauen

```bash
python3 scripts/build_deb.py
```

Das Paket liegt anschließend unter `dist/linux-ipsec-mfa_0.1.0~alpha1_all.deb`.

## 2. Installieren

Über APT (löst Laufzeitabhängigkeiten `python3-gi`, `gir1.2-gtk-4.0`, `gir1.2-adw-1` und `gir1.2-secret-1` automatisch auf):

```bash
sudo apt install ./dist/linux-ipsec-mfa_0.1.0~alpha1_all.deb
```

Alternativ per Doppelklick im grafischen Paketinstaller (GDebi unter Linux Mint 22 bzw. App Center unter Ubuntu 24.04).

## 3. Starten und simulieren

- Über das Anwendungsmenü unter **Netzwerk** (unter Linux Mint Cinnamon: **Internet**) -> **linux-ipsec-mfa** oder im Terminal mit `linux-ipsec-mfa`.
- Fiktive Standardwerte: Gateway `vpn.example.org`, Benutzername `test-benutzer`, gültiger SMS-Code `012345`, abgelaufener Code `000000`, fehlende SMS-Anforderung bei Benutzer `test-ohne-sms`.
- Profil speichern, Anwendung schließen, neu starten und prüfen, dass die Angaben wieder geladen werden.

## 4. Prüfen, dass Netzwerk und strongSwan unverändert bleiben

Vor und nach Installation, Simulation und Deinstallation vergleichen:

```bash
ip route show table all
resolvectl status
sudo swanctl --list-sas
sudo find /etc/swanctl /etc/ipsec.d -maxdepth 2 -type f 2>/dev/null | sort | xargs -r sudo sha256sum
```

Das Paket enthält keine Maintainer-Skripte (`postinst`/`prerm`/`postrm`) und keine Dateien unter `/etc/`.

## 5. Deinstallieren und Testdaten entfernen

Anwendung entfernen:

```bash
sudo apt remove linux-ipsec-mfa
```

Lokale Testprofildatei entfernen:

```bash
rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/linux-ipsec-mfa/profile-simulation.json"
```

Gespeicherte Testgeheimnisse (PSK und Passwort des Simulationsprofils) aus dem Systemschlüsselbund entfernen:

```bash
secret-tool clear application linux-ipsec-mfa profile simulation
```

Falls `secret-tool` nicht installiert ist (`sudo apt install libsecret-tools`), lassen sich die beiden Einträge `linux-ipsec-mfa (simulation): PSK` und `linux-ipsec-mfa (simulation): Passwort` alternativ über **Passwörter und Schlüssel** (`seahorse`) löschen.
