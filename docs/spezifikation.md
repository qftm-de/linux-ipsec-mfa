# Spezifikation für linux-ipsec-mfa

Stand 20. Dezember 2026. Diese Spezifikation beschreibt den geplanten Client und die offenen Fragen zum ersten Zielprofil. Funktionsnachweise am Gateway sind unten als solche gekennzeichnet.

## Ziel und Umfang

Linux-Nutzer mit einem bestehenden VPN-Zugang sollen sich an einem FortiGate®-Gateway anmelden und den per SMS zugestellten Einmalcode im selben Verbindungsversuch eingeben können. Als erstes Zielprofil dient der IPsec-Einwahlzugang von envia TEL. Nutzer geben die Parameter ihres eigenen Zugangs lokal ein. Für die Nutzung gelten die jeweiligen Zugangsbedingungen.

Die erste Version ist eine Desktop-Anwendung für Ubuntu und Linux Mint. Sie verwaltet ein Profil für envia TEL und bietet **Speichern**, **Connect**, **Abbrechen** und **Trennen** an. Eine Statusanzeige begleitet die Anmeldung. Automatische Wiederverbindung, mehrere Anbieterprofile und andere MFA-Verfahren bleiben späteren Versionen vorbehalten.

## Verbindungsprofil

| Eingabefeld | Inhalt | Speicherung |
|---|---|---|
| Gateway | Hostname oder IP-Adresse des VPN-Gateways | Lokale Profilkonfiguration |
| PSK | Vom Anbieter bereitgestellter Pre-Shared Key für das IKEv2-Profil | Systemschlüsselbund |
| Benutzername | Benutzername für den VPN-Zugang | Lokale Profilkonfiguration |
| Passwort | Passwort für die Benutzeranmeldung | Systemschlüsselbund |

Alle vier Angaben sind für einen Verbindungsversuch erforderlich. PSK und Passwort erscheinen als verdeckte Eingaben. **Speichern** legt das Profil ab oder aktualisiert es. Bei einem Fehler im Schlüsselbund oder beim Schreiben der Konfiguration meldet der Client den Fehler. Ein bereits gespeichertes Profil bleibt bei einem fehlgeschlagenen Speichervorgang verwendbar. Beim nächsten Start lädt der Client das Profil und verwendet die gespeicherten Geheimnisse nach Zugriff auf den Schlüsselbund. Der SMS-Code gehört ausschließlich zum aktuellen Anmeldeversuch.

## Was bisher belegt ist

| Befund | Quelle |
|---|---|
| envia TEL beschreibt IPsec-Einwahl mit FortiClient auf Windows und optionalem zweiten Faktor per SMS oder E-Mail. Ein Linux-Profil oder ein Protokoll für die Codeabfrage wird in dieser Leistungsbeschreibung nicht spezifiziert. | [envia TEL, enSecure Site, Abschnitt 2.2](https://api2.enviatel.de/ProductDocuments/v1/files/UPL1307136#page=6) |
| Die Anmeldung mit FortiClient unter Windows einschließlich SMS-Code funktioniert am konkreten Zugang. Die Version des Referenzclients und die MFA-Methode des Gateways sind noch nicht erfasst. | Bestätigung des Nutzers für den eigenen Zugang |
| Der kostenlose FortiClient VPN 7.4.3 für Linux unterstützt kein IPsec. | [FortiClient 7.4.3, Standalone VPN client](https://docs.fortinet.com/document/forticlient/7.4.3/administration-guide/269779) |
| Laut Fortinet gab es bis Version 8.0.1 keine neue Ausgabe des kostenlosen VPN-only-Clients. Für die separat lizenzierte Standalone-Ausgabe 7.4.9 dokumentiert Fortinet IKEv2 auch unter Linux. Der SMS-Ablauf des Zielprofils ist damit nicht belegt. | [Versionsvergleich 8.0.1](https://docs.fortinet.com/document/forticlient/8.0.1/administration-guide/269675/forticlient-feature-comparison) · [Standalone 7.4.9](https://docs.fortinet.com/document/forticlient/7.4.9/forticlient-standalone-user-guide/725845/introduction) |
| Fortinet beschreibt für die IKEv2-Codeabfrage im FortiClient eine Fortinet-spezifische EAP-Erweiterung. | [Fortinet, IKEv2 und MFA](https://community.fortinet.com/fortigate-3/technical-tip-required-firmware-software-versions-for-using-fortitoken-mobile-or-otp-mfa-with-fortigate-ikev2-dialup-ipsec-219452) |
| Auf Linux Mint 22 mit strongSwan `5.9.13-2ubuntu4.24.04.5` gelangen am 20. Dezember 2026 `IKE_SA_INIT` (`AES_CBC_256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/ECP_384`), NAT-T, PSK-Authentifizierung, `EAP_IDENTITY` und `EAP_MSCHAPV2` (`EAP-MS-CHAPv2 succeeded`). Das Gateway löste daraufhin eine echte SMS aus und sendete in `IKE_AUTH` Antwort 4 ein erweitertes `EAP-Success`-Paket mit Zusatzdaten. Das unveränderte Systempaket strongSwan 5.9.13 verwarf dieses Paket mit `EAP Success/Failure has data` / `EAP verification failed` und erreichte keine Codeabfrage und keine `CHILD_SA`. | Bereinigter Einzellauf mit `swanctl --initiate` auf Linux Mint 22, 20. Dezember 2026 |
| Andere Nutzer beschreiben eine ähnliche FortiGate-Fortsetzung vor EAP-GTC. Der eigene Testclient übernimmt keinen Drittpatch. | [strongSwan-Diskussion #3117](https://github.com/strongswan/strongswan/discussions/3117) · [Issue #3120](https://github.com/strongswan/strongswan/issues/3120) |
| Auf Linux Mint 22 bestätigte der separate Testclient die IPv4-Identität des Gateways per PSK, durchlief EAP-MSCHAPv2 und erkannte die Fortsetzung. Nach der einmaligen SMS-Eingabe im GTK-Fenster gelangen die abschließende AUTH-Prüfung, die Installation der `CHILD_SA` (`0.0.0.0/0` Full-Tunnel), der Empfang eines per IKEv2 gelieferten IPv4-DNS-Servers, eine gültige DNS-Antwort eines lokal eingegebenen abweichenden internen DNS-Servers durch den IPsec-Tunnel (`IP_XFRM_POLICY`) und die saubere Trennung. | [Testbericht vom 20. Dezember 2026](einwahltest-2026-12-20.md), eigener Bau aus dem Ubuntu-Quellpaket `5.9.13-2ubuntu4.24.04.5` |

Der Nachweis gilt für einen Zugang im isolierten Netzwerkraum. Die Version `0.2.0` integriert den XFRM-Worker, den privilegierten Hilfsdienst (`linux-ipsec-mfa-helper.service`), optionale DNS-/Split-Tunnel-Profilfelder und das DEB-Paket. Der praktische Installationstest mit echtem Desktop-Routing und VPN-DNS unter Linux Mint 22 sowie die Abnahme unter Ubuntu 24.04 stehen noch aus.

## Anmeldeablauf

| Zustand | Verhalten des Clients |
|---|---|
| Getrennt | Gespeichertes Profil laden und bei Bedarf bearbeiten. **Connect** startet den Versuch mit den aktuell eingegebenen oder geladenen Angaben. **Speichern** übernimmt Änderungen für spätere Starts. |
| Anmeldung läuft | IKEv2 mit Gateway und PSK starten und die Benutzeranmeldung mit Benutzername und Passwort durchführen. Auf die Codeanforderung des Gateways warten. **Abbrechen** anbieten und während des Versuchs einen weiteren Start sperren. |
| Warte auf SMS-Code | Nach der Codeanforderung des Gateways ein verdecktes Eingabefeld zeigen und **Code bestätigen** anbieten. Genau sechs ASCII-Ziffern akzeptieren und führende Nullen erhalten. |
| Code wird geprüft | Den Code einmalig an den laufenden Anmeldeversuch übergeben und das Eingabefeld leeren. Auf die Antwort oder den Ablauf des Versuchs warten. |
| Verbunden | Den Status erst melden, wenn die IPsec-Verbindung steht und die zugehörige `CHILD_SA` installiert ist. Die eingerichteten Zielnetze anzeigen und **Trennen** anbieten. |
| Fehlgeschlagen oder abgebrochen | Den Versuch beenden und die Ursache so genau anzeigen, wie sie gemeldet wurde. Bei einem allgemeinen Authentifizierungsfehler offenlassen, welcher Faktor abgelehnt wurde. |

Eine erneute Codeeingabe im selben Versuch setzt eine weitere Anforderung des Gateways voraus. Falls der Versuch bereits beendet ist, muss der Nutzer bewusst neu verbinden. Die erste Version startet keine automatischen Anmeldeversuche und löst keine automatischen SMS-Anforderungen aus.

## Technischer Entwurf

- **VPN-Unterbau.** strongSwan ist der Ausgangspunkt für IKEv2, IPsec und Einbindung in Linux. VICI bietet eine dokumentierte Schnittstelle für den Tunnelstatus und das Verbindungsmanagement. Der standardmäßige EAP-GTC-Client bezieht sein Geheimnis aus dem Credential Manager. Eine interaktive Abfrage für den FortiGate-Dialog braucht eine passende Schnittstelle im VPN-Unterbau. [VICI-Dokumentation](https://docs.strongswan.org/docs/latest/plugins/vici.html) · [EAP-GTC-Client](https://docs.strongswan.org/docs/6.0/plugins/eap-gtc.html)
- **Interaktive MFA.** Der Unterbau muss die Codeanforderung an die Oberfläche melden und den eingegebenen Code an dieselbe laufende Sitzung zurückgeben können. Ein erfolgreiches `swanctl --initiate` ohne diesen Dialog reicht als Nachweis für das Zielprofil nicht aus.
- **Konfiguration.** Das Profil enthält Gateway, Benutzername und die vom Anbieter vorgegebenen IKEv2- und IPsec-Parameter. Freigegebene Zielnetze und DNS-Vorgaben kommen bei Bedarf hinzu. Der Client lädt PSK und Passwort aus dem Systemschlüsselbund. Das veröffentlichte Beispielprofil verwendet Platzhalter.
- **Status und Trennen.** Status aus dem VPN-Unterbau lesen. Beim Trennen oder Abbruch nur die diesem Profil zugeordneten Sitzungen, Routen und DNS-Einstellungen entfernen. Andere VPN-Verbindungen bleiben in Betrieb.
- **Berechtigungen.** Die Texteingabe läuft mit Benutzerrechten. Änderungen an IPsec, Routen und DNS erfolgen über den dafür vorgesehenen VPN-Dienst. VICI selbst authentifiziert keine Aufrufer. Bei Einsatz von VICI den Unix-Socket durch Dateirechte schützen und der Oberfläche nur die für das eigene Profil nötigen Aktionen erlauben.
- **Versionsumfang.** Die erste Verbindung dient als Beleg für genau das getestete Profil. Weitere FortiGate-Versionen und Profile gelten erst nach einem eigenen Test als kompatibel.

## Zugangsdaten und Verbindungsprüfung

- Gateway-Authentifizierung und zweiten Faktor nach den Anforderungen des freigegebenen Profils prüfen.
- PSK, Passwort und SMS-Code verdeckt eingeben. Zugangsdaten über eine geschützte lokale Schnittstelle übergeben. Argumentlisten, Umgebungsvariablen, Shell-Historie und Logs bleiben frei von Zugangsdaten.
- Den SMS-Code nur im laufenden Versuch im Speicher halten und nach Verwendung oder Abbruch verwerfen.
- PSK und Passwort auf **Speichern** im Systemschlüsselbund ablegen. Die lokale Profilkonfiguration enthält die übrigen Profildaten und die Zuordnung zum Schlüsselbund.
- Gateway-Adressen aus Kundenzugängen, interne Netze, Zugangsdaten und rohe Diagnoseprotokolle aus Beispielen, Tests und öffentlichen Issues heraushalten.

## Nachweis unter Linux und Reihenfolge der Umsetzung

1. Die funktionierende Windows-Anmeldung dient als Referenz für den sichtbaren Ablauf. Mit öffentlicher Dokumentation, den eigenen zulässigen Profilangaben und einem lokalen Test unter Ubuntu prüfen, bis zu welchem Schritt der Linux-Dienst kommt. Für den Testbericht genügen System- und Paketversionen, erkannte Anmeldeschritte und Ergebnis.
2. Prüfen, ob der VPN-Dienst eine tatsächliche Codeanforderung empfangen und die Eingabe derselben Sitzung zuordnen kann. Die Übergabe zunächst mit einem simulierten Dialog testen. Für den Funktionsnachweis am eigenen berechtigten Zugang müssen die Anmeldung mit SMS-Code, die Installation der `CHILD_SA` und der Zugriff auf einen erlaubten Testdienst gelingen. Bleibt die Codeanforderung aus, den letzten beobachteten Schritt dokumentieren.
3. Das Profilfenster mit Schlüsselbund-Anbindung und die Statusanzeige für Anmeldung, SMS-Abfrage und Tunnel umsetzen. Den SMS-Dialog mit der laufenden VPN-Sitzung verbinden. Positive und negative Tests durchführen.
4. Eine Installationsanleitung, ein Beispielprofil mit Platzhaltern und die getesteten Plattformen dokumentieren. Eine Vorschau erst veröffentlichen, wenn der Anmeldeablauf am Zielprofil bestätigt ist.

## Abnahmetests

| Fall | Erwartetes Ergebnis |
|---|---|
| Profil speichern und Anwendung neu starten | Gateway und Benutzername werden wieder geladen. Die Anwendung kann PSK und Passwort aus dem Schlüsselbund abrufen. |
| Speichern bei nicht verfügbarem Schlüsselbund | Der Client meldet den Fehler. Ein vorhandenes Profil bleibt verwendbar. |
| **Connect** bei vollständigem Profil | Ein Anmeldeversuch startet. Das Codefeld erscheint erst bei einer Codeanforderung des Gateways. |
| Gültiges Passwort und gültiger SMS-Code | Codeabfrage erscheint, Tunnel steht und ein freigegebener Dienst im Zielnetz ist erreichbar. |
| Gültiger Code mit führender Null | Der Client übergibt die sechs Ziffern unverändert. |
| Falsches Passwort | Der Versuch endet ohne Tunnel. Die Meldung bleibt allgemein, falls das Gateway keinen genaueren Grund liefert. |
| Falscher oder abgelaufener Code | Der Versuch erhält keinen Zugriff. Eine neue Codeabfrage erscheint nur, wenn das Gateway sie anfordert. |
| Code bleibt aus oder Nutzer bricht ab | Der Versuch endet kontrolliert. Für das Profil bleiben keine aktiven Sitzungen, Routen oder DNS-Einträge zurück. |
| Gateway-Authentifizierung schlägt fehl | Die Verbindung wird abgebrochen und der Fehler sichtbar gemeldet. |
| Zielnetz und DNS | Die vorgesehenen Zielnetze sind erreichbar und die VPN-DNS-Vorgaben greifen. Der übrige Datenverkehr folgt dem freigegebenen Routingprofil. |
| Trennen bei einer weiteren aktiven VPN-Verbindung | Nur das ausgewählte Profil wird getrennt. |
| Diagnose und Ablage | Passwort, PSK und SMS-Code erscheinen weder in der Profilkonfiguration noch in Prozessargumenten oder Logs. Der SMS-Code wird auch nicht im Schlüsselbund abgelegt. |

## Veröffentlichung

`linux-ipsec-mfa` ist unabhängig von envia TEL und Fortinet. envia TEL bezeichnet das erste Zielprofil. FortiGate® und FortiClient® sind Marken von Fortinet, Inc. Das Projekt enthält keine Herstellerprogramme, Logos oder Kundenprofile.

Für den ersten Stand ist eigener Quellcode mit dem SPDX-Hinweis `GPL-2.0-or-later` vorgesehen. strongSwan soll separat aus den Paketquellen installiert werden. Vor der Übernahme fremder Dateien ihre Herkunft und Lizenz prüfen und die erforderlichen Hinweise erhalten. Die [Prüfliste zur Veröffentlichung](pruefung.md) unterscheidet den aktuellen Entwurf von einer späteren Paketverteilung.
