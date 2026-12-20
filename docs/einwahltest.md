# Isolierter Einwahltest unter Linux Mint 22

Der Test in `lab/` führt eine **echte Anmeldung** aus. Nur der Testprozess nutzt den Tunnel. Die Alpha 0.1 und ihr DEB bleiben bei der Simulation. Der Einwahltest gehört nicht zum Paket.

## Bauen und starten

Auf einem Ubuntu-Noble-System mit amd64-Prozessor werden GCC, Make, dpkg-dev, Patch, curl, Flex, Bison, libssl-dev, Python 3, PyGObject, GTK 4, libadwaita und libsecret benötigt. Für den Netzwerkraum braucht der Benutzer Zugriff auf `/dev/net/tun`, unprivilegierte Benutzer- und Netzwerk-Namespaces, util-linux und die Laufzeitbibliotheken für GLib und libseccomp.

Im Projektverzeichnis ohne sudo ausführen.

```bash
./lab/build.sh
python3 -m lab.app
```

Der erste Bau lädt die angegebenen Ubuntu-Quell- und Binärpakete in den Benutzer-Cache und prüft ihre SHA256-Werte. Die Werte stammen aus den signierten Noble-Paketlisten. Der Bau nutzt die Ubuntu-Patches und kompiliert eigene statisch eingebundene strongSwan-Bibliotheken. Die Dateien unter `build/sms-test/` bleiben lokal. Der Bau kontaktiert kein VPN-Gateway und startet keinen Dienst auf dem Host.

## Ein Versuch

1. Im Fenster **Einwahltest** das Profil des eigenen Zugangs eingeben. **Speichern** ist optional und verwendet das separate Profil `sms-labortest`. Nur Gateway und Benutzername kommen als Profildaten in die JSON-Datei. Der Schlüsselbund verwahrt PSK und Passwort. Optional lässt sich im Fenster ein **Test-DNS-Server (IPv4, optional)** für den isolierten Tunneltest angeben; dieses Feld wird nicht gespeichert.
2. **Einmal verbinden** löst genau einen Versuch aus. Die IPv4-Auflösung nutzt den Desktop. Beim Zielprofil sendet das Gateway seine IPv4-Adresse als IKE-Identität. Der Client verlangt deshalb genau die zum Verbindungsaufbau ausgewählte Adresse und prüft den PSK. Gateways mit einem Namen als IKE-Identität fallen nicht unter dieses Testprofil. Der Testprozess erzeugt einen eigenen Netzwerkraum und bezieht den Netzwerkzugang über slirp4netns. Er nutzt die bestehende Verbindung des Hosts. Er ändert weder dessen Routen noch dessen DNS oder VPN-Dienst.
3. Erst bei einer EAP-GTC-Anforderung den neuen SMS-Code im verdeckten Feld bestätigen. Der Client akzeptiert sechs ASCII-Ziffern einschließlich führender Nullen. Die Eingabezeit beträgt lokal höchstens 60 Sekunden. Das Gateway kann den Versuch früher beenden. Nach einem Abbruch den alten Code verwerfen.
4. **Tunnel im Testnetz aktiv** erfordert eine aufgebaute IKE-SA und eine installierte CHILD_SA. Anschließend prüft der Testclient über feste Statusmeldungen, ob das Gateway Full-Tunnel (`0.0.0.0/0`) oder Split-Tunnel ausgehandelt und einen IPv4-DNS-Server per IKEv2 geliefert hat. Liegt der eingegebene oder gelieferte DNS-Server innerhalb der ausgehandelten Tunnel-Zielnetze, führt der Client einen kurzen DNS-Prüfablauf (bis zu drei UDP-Anfragen) über eine per `IP_XFRM_POLICY` fest an die `CHILD_SA` gebundene Verbindung von der zugewiesenen virtuellen IPv4-Adresse aus; ohne aktive ESP-SA verhindert der Kernel jeden Klartextversand. **Trennen** oder spätestens 60 Sekunden nach dem Aufbau beendet den Test.

Die Statusausgabe enthält nur vorgegebene Schritte. Nur diese Schritte zur Diagnose weitergeben. Profildaten, Codes, Rohprotokolle und Screenshots mit Eingaben bleiben privat. Zugangsdaten und Code laufen über ein privates Unix-Socketpaar zum jeweiligen Prozess. Der Client öffnet keine VICI-Schnittstelle. Er meldet keine fremde Clientidentität.

## Nachweis und Grenzen

`lab/build.sh` prüft mit einer lokalen EAP-Gegenstelle den PSK-Nachweis, EAP-MSCHAPv2, die Fortsetzung mit und ohne zweite Identitätsabfrage, GTC und die abschließende AUTH-Prüfung mit strongSwan sowie den IKEv2-DNS-Attribut-Handler, die Verkehrsselektor-Prüfung und die lokale UDP-DNS-Antwortprüfung. Falscher PSK, unerwartete Erfolgsnachricht, doppelte Codeanforderung, ungültige Eingabe, Eingabeabbruch und falsche Abschlussbestätigung müssen scheitern. Die Tests bauen keinen echten Tunnel auf. `pytest tests/test_lab.py` prüft die Übergabe an die Oberfläche und nach dem Bau zusätzlich die Prozessisolation.

Nur im separaten Testprogramm erkennt der Client die GTC-Fortsetzung nach der bestätigten Passwortprüfung. Er verlangt eine passende EAP-Kennung und eine reguläre GTC-Anfrage. Push bleibt ausgeschlossen. Die Berichte [strongSwan #3117](https://github.com/strongswan/strongswan/discussions/3117) und [#3120](https://github.com/strongswan/strongswan/issues/3120) beschreiben vergleichbare Abläufe. Der Test übernimmt keinen Drittpatch. Das getestete Gateway bestätigte den Ablauf am 20. Dezember 2026.

## Ergebnis am eigenen Zugang

Am 20. Dezember 2026 gelang auf Linux Mint 22 die Anmeldung mit SMS einschließlich Tunnelaufbau und automatischer Trennung nach 60 Sekunden. Der [ausführliche Testbericht](einwahltest-2026-12-20.md) erklärt den Abbruch mit dem Systempaket, die Korrektur der Gateway-Identität und die einzelnen Nachweise bis zum Abbau. Er enthält außerdem die getesteten Versionen, Zeitgrenzen und Hinweise zur Fehlersuche.

Nach dem ersten Einzellauf haben wir die lokale Übergabe auf ein Unix-Socketpaar umgestellt, den Schutz vor Speicherabbildern vorgezogen und den isolierten Tunnel- und DNS-Check ergänzt. In einem zweiten Lauf um 09:11 Uhr MEZ am 20. Dezember 2026 bestätigte genau dieser Stand auf Linux Mint 22 den Full-Tunnel (`0.0.0.0/0`), einen vom Gateway gelieferten IPv4-DNS-Server (abweichend vom lokal eingetragenen internen Test-DNS), eine gültige DNS-Antwort des eingetragenen internen DNS-Servers durch den IPsec-Tunnel sowie die saubere Trennung. Die Desktop-Integration und die Abnahme unter Ubuntu 24.04 stehen aus. Vor einem erneuten Start ein noch geöffnetes Testfenster der vorherigen Version schließen.

## Quellen und Änderungen vom 20. Dezember 2026

- [strongSwan aus Ubuntu Noble](https://security.ubuntu.com/ubuntu/pool/main/s/strongswan/), Version `5.9.13-2ubuntu4.24.04.5`, GPL-2.0-or-later mit OpenSSL-Ausnahme gemäß `debian/copyright`. Der eigene Patch ändert EAP-Paketprüfung, EAP-Clientablauf, GTC-Eingabe und das Löschen von Puffern im separaten Bau. Die Systeminstallation bleibt unverändert.
- [slirp4netns](https://archive.ubuntu.com/ubuntu/pool/universe/s/slirp4netns/), `1.2.1-1build2`, GPL-2.0-or-later, und [libslirp](https://archive.ubuntu.com/ubuntu/pool/main/libs/libslirp/), `4.7.0-1ubuntu3.1`, BSD-3-Clause und Expat. Der Bau entpackt die unveränderten amd64-Pakete lokal. Lizenzhinweise liegen unter `build/sms-test/slirp/usr/share/doc/`.
