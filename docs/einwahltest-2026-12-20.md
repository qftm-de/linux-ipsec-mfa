# Testbericht vom 20. Dezember 2026 zur IPsec-Einwahl mit SMS

**Zwei erfolgreiche Durchläufe unter Linux Mint 22 am 20. Dezember 2026.** Zwischen 08:16 und 08:17 Uhr MEZ nahm das Gateway am eigenen envia-TEL-Zugang den im GTK-Fenster eingegebenen SMS-Code in derselben IKEv2-Sitzung an und baute den Tunnel auf und wieder ab. Um 09:11 Uhr MEZ gelang der zweite Lauf mit dem gehärteten `SOCK_SEQPACKET`-Stand einschließlich nachgewiesenem DNS-Datenverkehr durch den IPsec-Tunnel (`0.0.0.0/0` Full-Tunnel, `INTERNAL_IP4_DNS` empfangen, gültige DNS-Antwort eines lokal eingegebenen internen DNS-Servers über eine per `IP_XFRM_POLICY` an die `CHILD_SA` gebundene Verbindung) und sauberer Trennung. Der Tunnel galt nur für den separaten Netzwerkraum.

[Bau und Bedienung](einwahltest.md) · [Spezifikation](spezifikation.md) · [Weitere Abnahme](plan.md)

## Warum die SMS ankam und die Eingabe ausblieb

Der SMS-Versand und die Aufforderung zur Eingabe sind zwei getrennte Schritte. Das Gateway konnte die SMS bereits nach der Passwortprüfung auslösen. Vor der eigentlichen Codeabfrage schickte es noch eine besondere EAP-Erfolgsmeldung mit Zusatzdaten. Das installierte strongSwan verwarf diese Nachricht. Dadurch kam der Dialog nie bis zu der Stelle, an der der Client einen Code entgegennehmen kann. In diesem Versuch erhielt das Gateway vom Client keinen Code zur Prüfung.

Beim ersten Einsatz des eigenen Testclients trat ein zweites Problem auf. Er erwartete den Hostnamen als Identität des Gateways. Das Gateway verwendete für diesen Zugang seine IPv4-Adresse. Dadurch brach der Testclient schon **vor der Passwortprüfung** ab. Die Korrektur bestand darin, die erwartete Identität an die konkret ausgewählte Zieladresse zu binden und den PSK weiterhin zu prüfen.

## Verlauf der Untersuchung

| Schritt | Beobachtung | Schlussfolgerung oder Änderung |
|---|---|---|
| Ausgangslauf mit dem Systempaket | Nach Korrektur des Benutzernamens und Abgleich der Parameter erreichte `swanctl --initiate` die IKE-Aushandlung, NAT-T, die PSK-Prüfung, EAP-Identity und den Erfolg von EAP-MSCHAPv2. Die SMS kam an. In Antwort 4 von `IKE_AUTH` scheiterte die EAP-Prüfung. | Die Fehlertexte `EAP Success/Failure has data` und `EAP verification failed` grenzten den Abbruch auf die Verarbeitung der Nachricht ein. Es entstand keine `CHILD_SA`. |
| Vergleich ohne Gateway | Die unveränderte `libcharon` akzeptierte ein reguläres EAP-Success und eine eigenständige GTC-Anfrage. Sie verwarf ein erweitertes EAP-Success. | Eine Eingabemaske allein hätte das Problem nicht gelöst. Der Client muss zuerst die Fortsetzung erkennen. |
| Erster isolierter Versuch | Der neue Testclient meldete einen Fehler bei der Gateway-Prüfung. | Die allgemeine Meldung ließ die genaue Ursache offen. Wir ergänzten feste Statusmeldungen für die einzelnen Schritte. |
| Zweiter isolierter Versuch | Die erste Antwort auf `IKE_AUTH` traf ein. Die darin enthaltene Identität des Antwortenden (`IDr`) wich von der erwarteten ab. | Beim lokalen Vergleich mit dem früheren PSK-Erfolg stimmte die IPv4-Identität mit Zieladresse und Paketquelle überein. Sie gehörte auch zu den aufgelösten Adressen. Wir hielten nur die Übereinstimmung fest. |
| Erster Versuch mit korrigierter Identität | Die Gateway- und Passwortprüfung gelang. Der Client erkannte die Fortsetzung und öffnete die verdeckte Codeeingabe. Nach einmaliger Bestätigung folgten der EAP-Abschluss, der Tunnelaufbau und die automatische Trennung. | Der vollständige Ablauf gelang an diesem Zugang im isolierten Netzwerkraum. |

## Woran wir den Erfolg erkennen

Die Kürzel verknüpfen die Beobachtungen mit [network.py](../lab/network.py), [probe.c](../lab/probe.c) und [sms_peer.h](../lab/sms_peer.h). Sie bezeichnen feste Zustände des Testprogramms. Der Bericht enthält keine Paketmitschnitte.

| Schritt | Nachweis im erfolgreichen Versuch |
|---|---|
| `I`, `s`, `r` | Der Client startete IKEv2, bereitete `IKE_SA_INIT` vor und empfing die Antwort. |
| `h`, `a` | Er bereitete die erste `IKE_AUTH`-Nachricht vor und empfing eine Antwort ohne gemeldete Identitätsabweichung. Die PSK-Bestätigung folgte separat. |
| `P` | strongSwan hatte die Gegenstelle per PSK bestätigt. Die erste EAP-Identitätsanfrage erreichte den Client. |
| `M` | Das MSCHAPv2-Modul prüfte den Erfolgsnachweis und erzeugte die erwartete Bestätigung. |
| `F` | Der Client erkannte das erweiterte EAP-Success mit passender Kennung und wartete auf die nächste Anfrage. |
| `G` | Erst die EAP-GTC-Anfrage öffnete die Eingabe. Der Nutzer bestätigte den Code einmal im Testfenster. |
| `A` | Auf die GTC-Antwort folgte ein reguläres EAP-Success mit passender Kennung. Zu diesem Zeitpunkt stand die abschließende IKE-AUTH-Prüfung noch aus. |
| `C` | strongSwan meldete den Aufbau erfolgreich. Der Testclient prüfte zusätzlich `IKE_ESTABLISHED` und `CHILD_INSTALLED`. Erst jetzt zeigte die Oberfläche **Tunnel im Testnetz aktiv** an. |
| `D` | Nach rund 60 Sekunden bestätigte strongSwan den gezielten Abbau der eigenen IKE-Sitzung. Anschließend endeten der Testclient und `slirp4netns`. |

Der Client kontrollierte während der Haltezeit ungefähr einmal pro Sekunde beide Verbindungszustände. Beim Abbau verwendete er die eindeutige Kennung der eigenen IKE-Sitzung und wartete bis zu drei Sekunden auf die Bestätigung. Die beobachteten Standardschnittstellen und Routenmetriken des Desktops stimmten vor und nach dem Test überein. Ein vollständiger Vergleich aller Routen und DNS-Einstellungen fand nicht statt.

## Aufbau des Testclients

### System und Bau

| Komponente | Stand auf dem Testsystem |
|---|---|
| Betriebssystem | Linux Mint 22 Wilma, amd64, Kernel `6.17.0-1028-oem` |
| strongSwan | Systempaket und Quellbasis des separaten Baus `5.9.13-2ubuntu4.24.04.5` aus Ubuntu Noble |
| Compiler und OpenSSL | GCC `13.3.0-6ubuntu2~24.04.2`, `libssl3t64` `3.0.13-0ubuntu3.18` |
| Oberfläche | Python `3.12.3`, PyGObject `3.48.2-1`, GTK `4.14.5+ds-0ubuntu0.10`, libadwaita `1.5.0-1ubuntu2`, libsecret `0.21.4-1build3` |
| Netzwerkzugang | `slirp4netns` `1.2.1-1build2`, `libslirp0` `4.7.0-1ubuntu3.1` |

[build.sh](../lab/build.sh) enthält die Paketquellen, SHA256-Prüfsummen und Compileroptionen. Der Bau prüft die Dateien gegen die hinterlegten Werte aus den signierten Noble-Paketlisten. Beim Entpacken mit `dpkg-source --no-check` prüft er die Signatur der `.dsc`-Datei nicht nochmals. Er wendet den [eigenen Patch](../lab/strongswan.patch) auf die Ubuntu-Quellen an und bindet `libstrongswan` und `libcharon` statisch sowie `libcrypto` dynamisch ein. Die [Quellen und Lizenzen](einwahltest.md#quellen-und-änderungen-vom-20-dezember-2026) stehen in der Anleitung.

Die Downloads liegen unter `${XDG_CACHE_HOME:-$HOME/.cache}/linux-ipsec-mfa`, das Testprogramm unter `build/sms-test/probe`. Der Bau benötigt weder `sudo` noch `make install`. Er ersetzt keine Systembibliothek. Die Alpha 0.1 und ihr DEB bleiben eine Simulation. Der erfolgreiche Lauf verwendete einen lokalen Arbeitsstand. Für die damals ausgeführte Binärdatei liegt keine gesonderte Prüfsumme vor.

### Verbindung und Isolation

| Einstellung | Verhalten im Testprofil |
|---|---|
| Gateway | Der Desktop löst den Hostnamen auf. Die erste IPv4-Adresse dient als Ziel und als exakt erwartete `IDr`. Der Client akzeptiert keinen Platzhalter für die Identität. Für andere Profile kann die korrekte Identität abweichen. |
| Lokale Identität | Der eingegebene Benutzername dient als IKE-Identität `IDi` und EAP-Identität. |
| IKEv2 | Vorschlag `aes256-sha256-ecp384`, DH-Gruppe 20, Fragmentierung aktiviert, UDP 500 und bei NAT-T UDP 4500. Ein Anmeldeversuch pro Start mit `keyingtries = 1`. |
| IPsec | ESP im Tunnelmodus mit `aes256-sha256`. Der Client fordert eine virtuelle IPv4-Adresse mit `0.0.0.0` an. |
| Verkehrsselektoren | Lokal dynamisch, entfernt `0.0.0.0/0` als Vorschlag im Testnetz. Daraus lässt sich weder das ausgehandelte Zielnetz noch eine Umleitung des Desktop-Verkehrs ableiten. |

[app.py](../lab/app.py) startet das eigene GTK-Fenster. [network.py](../lab/network.py) startet pro Versuch genau einen Client über `/usr/bin/unshare -Ur`. [probe.c](../lab/probe.c) prüft die Benutzerabbildung und erzeugt mit `CLONE_NEWNET` einen eigenen Netzwerkraum. Erst danach kann der Client den Kernel-Treiber für IPsec laden. Die Einstellungen der Gegenstelle stehen in [peer.h](../lab/peer.h).

`slirp4netns` stellt über `tap0` den äußeren Netzwerkzugang bereit. Der Client verwendet `kernel-netlink` für IPsec im eigenen Netzwerkraum. Er öffnet keinen VICI-Socket und steuert den VPN-Dienst des Desktops nicht. Ein Browser auf dem Desktop eignet sich deshalb nicht als Nachweis für Datenverkehr im Testtunnel.

### Fortsetzung nach der Passwortprüfung

1. Der angepasste Parser akzeptiert die Erweiterung nur im strongSwan-Bibliothekskontext `sms-test`. Zulässig sind EAP-Success mit insgesamt fünf Byte und Zusatz `06` oder sechs Byte und Zusatz `06 00`. `06` steht für EAP-GTC. Eine erweiterte Fehlermeldung oder ein anderer Typ scheitert.
2. [sms_peer.h](../lab/sms_peer.h) verlangt einen abgeschlossenen PSK-Nachweis, EAP-Identity, die MSCHAPv2-Challenge und die vom Modul geprüfte MSCHAPv2-Erfolgsantwort. Ein verfrühter Erfolg oder eine unpassende EAP-Kennung beendet den Versuch.
3. Bei gültiger Fortsetzung wiederholt der Client die MSCHAPv2-Bestätigung mit derselben Kennung, Typ 26 und Opcode 3. Danach erlaubt er höchstens eine weitere Identitätsabfrage vor der GTC-Anfrage.
4. [sms_prompt.h](../lab/sms_prompt.h) fordert ausschließlich für diese GTC-Anfrage sechs ASCII-Ziffern an. Führende Nullen bleiben erhalten. Bei Abbruch, ungültiger Eingabe oder Zeitablauf endet der Versuch. Das Passwort dient nie als Ersatz für den Code.
5. Nach der einmaligen Antwort akzeptiert der Client nur ein reguläres EAP-Success von vier Byte mit passender Kennung. Eine zweite Codeanforderung scheitert. strongSwan übernimmt die abschließende AUTH-Prüfung.

Die lokalen Tests decken beide Formen des Zusatzes sowie den Ablauf mit und ohne zweite Identitätsabfrage ab. Die festen Statusmeldungen unterscheiden diese Varianten nicht. Welche Variante das echte Gateway verwendete, bleibt daher offen.

### Eingaben und Zeitgrenzen

Das separate Profil heißt `sms-labortest`. Bei **Speichern** enthält die Datei `profile-sms-labortest.json` unter `$XDG_CONFIG_HOME/linux-ipsec-mfa/` oder ersatzweise `~/.config/linux-ipsec-mfa/` den Gateway-Eintrag, den Benutzernamen und technische Metadaten einschließlich Schlüsselbundverweis. PSK und Passwort speichert der Client ausschließlich über libsecret. Er speichert den SMS-Code nicht und leert das Eingabefeld nach der Übergabe.

**Zweiter Lauf mit `SOCK_SEQPACKET` und Tunnel-DNS-Prüfung (09:11 Uhr MEZ).** Nach dem ersten Lauf stellte der Testclient die Übergabe von einer Pipe auf ein privates Unix-Socketpaar (`SOCK_SEQPACKET`) um, deaktivierte Speicherabbilder bereits vor der Bereitschaftsmeldung bzw. vor dem Öffnen des GTK-Fensters und ergänzte eine isolierte Tunnel- und DNS-Prüfung ([dns_attr.h](../lab/dns_attr.h), [tunnel_check.h](../lab/tunnel_check.h)). Im echten Durchlauf um 09:11 Uhr MEZ bestätigte dieser Stand den vollständigen SMS-Ablauf bis `CHILD_INSTALLED`, meldete `0.0.0.0/0` (Full-Tunnel) als ausgehandeltes Zielnetz sowie einen vom Gateway per IKEv2 (`INTERNAL_IP4_DNS`) gelieferten IPv4-DNS-Server, der von dem lokal im Fenster eingetragenen internen Test-DNS-Server abwich. Die DNS-Anfrage an den eingetragenen internen DNS-Server über eine per `IP_XFRM_POLICY` (`OUT`/`IN`, `IPPROTO_ESP`, `XFRM_MODE_TUNNEL`, `reqid` der `CHILD_SA`) gebundene Verbindung erhielt eine vollständige DNS-Antwort durch den Tunnel. Danach wurde der Tunnel sauber getrennt. Für Version 0.2 folgt daraus, dass ein optionales DNS-Feld im Profil sinnvoll ist, weil der per IKEv2 gelieferte DNS-Server vom gewünschten internen DNS abweichen kann.

Bei frühen Abstürzen der lokalen Tests legte das System Speicherabbilder an. Diese Tests verwendeten ausschließlich synthetische Daten. Die Abbilder blieben außerhalb des Projekts in der Verwaltung von systemd. Der Schutz vor Speicherabbildern garantiert keine vollständige Löschung aller Kopien im Arbeitsspeicher.

| Phase | Lokale Grenze |
|---|---|
| Auflösung und Vorbereitung des Testnetzes | 20 Sekunden in der Oberfläche. Der native Client wartet nach seiner Bereitschaft höchstens 15 Sekunden auf das Profil. |
| Nach Profilübergabe bis zur Codeanforderung | 45 Sekunden |
| Eingabe nach GTC-Anfrage | 60 Sekunden. Das Gateway kann den Versuch früher beenden. |
| Nach Übergabe des Codes | 40 Sekunden bis zur Bestätigung des Aufbaus |
| Gesamter Verbindungsaufbau in strongSwan | 150 Sekunden ab dem Aufruf von `initiate`. Diese Grenze läuft parallel zu den einzelnen Phasen. |
| Installierter Tunnel | Rund 60 Sekunden bis zum automatischen Abbau. Die Oberfläche begrenzt diese Phase einschließlich Abbau auf 67 Sekunden. |

## Wiederholung und Fehlersuche

Für den Nachbau zuerst die [Voraussetzungen](einwahltest.md#bauen-und-starten) prüfen. Die folgenden Befehle im Projektverzeichnis lösen keine SMS aus. Der Bau kann Ubuntu-Pakete herunterladen.

```bash
./lab/build.sh
python3 scripts/check_size.py --selftest
python3 scripts/check_size.py
ruff check .
ruff format --check
xvfb-run -a python3 -m pytest -rs
```

| Lokale Prüfung am 20. Dezember 2026 | Ergebnis |
|---|---|
| [C-Dialog mit lokaler Gegenstelle](../lab/test_dialog.c) | Sechs EAP-Durchläufe sowie Tests für IKEv2-DNS-Attribut-Handler, Verkehrsselektoren, DNS-Paket-/RR-/Zeigerprüfung und den isolierten Kernel-Test `/usr/bin/unshare -Urn test_dialog 5` (`IP_XFRM_POLICY`-Klartextsperre) bestanden. |
| [Python-Tests zum Einwahltest](../tests/test_lab.py) und übrige Tests | 176 bestanden, einer übersprungen. Der optionale Schreib- und Lesetest am echten Schlüsselbund war deaktiviert. |
| Größenprüfung einschließlich Selbsttest, Ruff, Formatierung und Gitleaks | Alle Prüfungen bestanden (`bandit` und `pip-audit` lokal nicht installiert). |

Für eine spätere echte Wiederholung ein noch geöffnetes Testfenster der vorherigen Version schließen. Mit `python3 -m lab.app` starten und die [Schritte für einen Versuch](einwahltest.md#ein-versuch) befolgen. Erst **Einmal verbinden** startet eine echte Anmeldung. Bei Fehlern den letzten bestätigten Schritt festhalten. Keine Zugangsdaten, SMS-Codes, Gateway-Adressen oder Rohprotokolle weitergeben.

| Letzter bestätigter Schritt | Was als Nächstes zu prüfen ist |
|---|---|
| Vorbereitung vor `I` | Bau des Testprogramms, IPv4-Auflösung, Benutzer- und Netzwerk-Namespaces sowie Zugriff auf `/dev/net/tun` prüfen. |
| Erste IKE-Antwort, aber kein `P` | Bei expliziter Identitätsabweichung die erwartete `IDr` mit dem Profil abgleichen. Eine allgemeine Gateway-Fehlermeldung allein beweist keinen falschen PSK. |
| `M` ohne `F` | Verwendeten Client und Paketstand prüfen. Am Systempaket endete der Ablauf beim erweiterten EAP-Success. |
| `F` ohne `G` | Die eigentliche GTC-Anfrage fehlt noch. Ein SMS-Empfang allein reicht zum Eingeben des Codes nicht aus. |
| `G` ohne `A` | Eingabezeit und Sitzungsende prüfen. Aus einem Abbruch allein lässt sich kein falscher Code ableiten. Einen alten Code nicht erneut verwenden. |
| `A` ohne `C` | Abschlussprüfung, ESP-Vorschlag, Verkehrsselektoren und Installation im Kernel getrennt prüfen. |
| `C` ohne `D` | Bei automatischem Abbau fehlt die Erfolgsbestätigung. Bei manuellem Trennen beendet die Oberfläche die Beobachtung früher. |

## Noch offene Nachweise

Der isolierte Dienstzugriff durch den Tunnel (DNS-Antwort des lokal eingegebenen internen DNS-Servers über die per `IP_XFRM_POLICY` gebundene `CHILD_SA`) und die saubere Trennung sind mit dem aktuellen Stand unter Linux Mint 22 belegt.

Offen sind Ubuntu 24.04, die Integration in die installierte Anwendung, Desktop-Routen und VPN-DNS (`systemd-resolved` einschließlich optionaler DNS-Vorgabe), manuelle Unterbrechung und Zeitablauf am realen Gateway sowie längere Verbindungen mit Schlüsselerneuerung. Der Einzellauf erlaubt keine Aussage über andere Gateway-Versionen oder Profile.
