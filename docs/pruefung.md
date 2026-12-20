# Prüfliste zur Veröffentlichung von linux-ipsec-mfa

Stand 20. Dezember 2026 · [Projektbeschreibung](../README.md) · [Spezifikation](spezifikation.md)

**Ziel ist ein unabhängiger Linux-Client für die IPsec-Einwahl von envia TEL mit SMS-Code.** Nutzer bringen einen eigenen Zugang mit. Der Client soll den regulären zweiten Faktor im laufenden Anmeldeversuch unterstützen. Die Veröffentlichung umfasst den eigenen Code, die Anleitung und ein fiktives Beispiel.

## Was der Entwurf bereits abdeckt

- Die [Spezifikation](spezifikation.md) dokumentiert die Windows-Anmeldung sowie die [erfolgreiche, isolierte SMS-Einwahl einschließlich DNS-Datenverkehr im Tunnel unter Linux Mint 22](einwahltest-2026-12-20.md). Die Desktop-Integration und ein erfolgreicher Ubuntu-Test stehen aus.
- Das Projekt enthält Quellcode, Tests, Dokumentation und die Konfiguration für GitHub Actions. Der Lizenztext in [LICENSE](../LICENSE) stimmt bytegenau mit der GNU GPL Version 2 auf dem Prüfsystem überein. Es gibt keine mitgelieferten Fremdpakete oder Kundenprofile.
- Der Projektname ist eigenständig. Die Anbieternamen beschreiben das Zielprofil und die verwendeten Produkte. Diese Abgrenzung beibehalten, Logos weglassen und keine offizielle Unterstützung behaupten ([§ 23 MarkenG](https://www.gesetze-im-internet.de/markeng/__23.html), [Fortinets Markenhinweise](https://www.fortinet.com/corporate/about-us/contact-us/fortinet-trademark-guidelines)).

## Was vor der Weitergabe zu klären ist

**1. Rechte an den eigenen Inhalten.** Für eine eigenständige Umsetzung ist wichtig, wie der Code und die Dokumentation entstanden sind. Die Funktion eines Programms ist als solche vom urheberrechtlichen Schutz des Programmcodes ausgenommen. Geschützte Texte, Grafiken und Code dürfen deshalb nicht einfach übernommen werden ([EuGH C-406/10, Rn. 39–46 und 66–70](https://eur-lex.europa.eu/legal-content/DE/TXT/?uri=CELEX%3A62010CJ0406)). Bei Entwicklung im Rahmen von Arbeitsaufgaben die Verfügungsrechte prüfen ([§ 69b UrhG](https://www.gesetze-im-internet.de/urhg/__69b.html)).

**2. Geltungsbereich der Lizenz.** Die README sieht `GPL-2.0-or-later` für künftigen Code vor. Die geltende Lizenz für die eigenen Texte und Beispiele ist noch nicht ausdrücklich benannt. Eine einheitliche Lizenz hält den Aufwand klein. Falls alle nötigen Rechte vorliegen, eignet sich folgende Formulierung für die README.

> Der eigene Quellcode, die selbst verfasste Dokumentation und die eigenen Beispiele stehen unter der GNU General Public License, Version 2 oder jeder späteren Version nach Wahl der Nutzer (`GPL-2.0-or-later`). Der Lizenztext steht in der Datei `LICENSE`. Für fremde Inhalte gelten deren jeweilige Lizenzhinweise.

**3. Zugang und Testdaten.** Die Veröffentlichung des Clients und die Nutzung eines konkreten Anschlusses sind getrennte Fragen. Die [Leistungsbeschreibung von envia TEL, Abschnitt 2.2](https://api2.enviatel.de/ProductDocuments/v1/files/UPL1307136#page=6) beschreibt Windows und den optionalen zweiten Faktor. Daraus lässt sich keine Aussage zur Zulässigkeit eines Drittclients für einen bestimmten Vertrag ableiten. Für Tests gelten die Bedingungen des eigenen Zugangs. In Git und öffentlichen Issues nur fiktive Adressen wie `vpn.example.org` und bereinigte Testergebnisse verwenden. Keine echten Profile, Schlüssel, SMS, Mitschnitte oder Rohlogs hochladen.

**4. Herkunft fremder Inhalte.** Eigenen Code mit Urheberhinweis und `SPDX-License-Identifier: GPL-2.0-or-later` kennzeichnen. Ab der ersten fremden Komponente Quelle, Version, Lizenz, Änderungen und Art der Einbindung dokumentieren. Auch für Patches aus einem öffentlichen Issue die konkrete Lizenz prüfen. Bei unklaren Rechten den Code weglassen. Ein Quellenverweis ersetzt keine Lizenz.

## Welche Weitergabe ist geplant?

| Umfang | Was dafür zu tun ist |
|---|---|
| Eigener Quellcode und Dokumentation | Lizenztext und Hinweise beilegen. Für strongSwan die separat zu installierenden Ubuntu-Pakete und getesteten Versionen nennen. |
| Eingebundene Bibliotheken, Plugins oder übernommene Dateien | Lizenzen und Kompatibilität der konkreten Bestandteile prüfen. Hinweise erhalten und Änderungen an übernommenen GPLv2-Dateien mit Datum kenntlich machen. Die [VICI-Dokumentation](https://docs.strongswan.org/docs/latest/plugins/vici.html) unterscheidet Protokoll, Header und Bibliotheken. |
| Späterer Binärdownload unter GPLv2, etwa ein DEB-Paket | Am einfachsten am selben Downloadort den vollständigen zugehörigen Quellcode einschließlich Änderungen sowie Build- und Installationsskripten anbieten. Für alle mitgelieferten Komponenten die jeweiligen Weitergabepflichten erfüllen ([GPLv2, Ziffern 1–3 und 9](https://spdx.org/licenses/GPL-2.0-or-later.html)). |

## Windows als Referenz

Die Bestätigung des erfolgreichen Logins reicht als Beschreibung des Benutzerablaufs. Zur Entwicklung öffentliche Dokumentation und eigene Linux-Tests nutzen. Keine Fortinet-Software oder vertraulichen Unterlagen verteilen und keine fremde Clientidentität vortäuschen.

Die [allgemeine Fortinet-EULA vom September 2026, Ziffer 2](https://www.fortinet.com/content/dam/fortinet/assets/legal/EULA.pdf) enthält Beschränkungen für die Weitergabe, Reverse Engineering und die Nutzung zur Entwicklung ähnlicher Produkte. Bei einer weitergehenden Analyse wären die [Bedingungen der installierten Version](https://www.fortinet.com/corporate/about-us/legal) und das anwendbare Recht zu prüfen. Das deutsche Recht unterscheidet Beobachten bei berechtigter Nutzung von Dekompilierung zur Interoperabilität. Für Letztere gelten enge Voraussetzungen und Grenzen der Weitergabe ([§ 69d Abs. 3](https://www.gesetze-im-internet.de/urhg/__69d.html), [§ 69e](https://www.gesetze-im-internet.de/urhg/__69e.html), [§ 69g Abs. 2 UrhG](https://www.gesetze-im-internet.de/urhg/__69g.html)).

## Vor der ersten nutzbaren Version

- [ ] Den vollständigen Ablauf vom Login bis zum Zugriff auf einen erlaubten Testdienst unter Ubuntu belegen. Abbruch, falschen Code und sauberes Trennen gemäß Spezifikation prüfen. Mint getrennt ausweisen.
- [ ] Installation, Deinstallation und Entfernen der gespeicherten Schlüsselbundeinträge erklären. Ein fiktives Beispielprofil ergänzen. Vor einer öffentlichen Freigabe den [Meldeweg für Sicherheitsprobleme](../SECURITY.md) für externe Personen einrichten und testen.
- [ ] Den tatsächlichen Inhalt der Veröffentlichung auf Lizenzhinweise, vollständige Quellen und versehentlich enthaltene Kunden- oder Testdaten prüfen.

Diese Bestandsaufnahme ersetzt keine rechtliche Einzelfallprüfung. Die konkreten Verträge, die akzeptierten Softwarebedingungen und der künftige Code lagen nicht vor.
