# Umsetzungsplan für linux-ipsec-mfa

Stand 20. Dezember 2026

**Erstes Ziel ist eine lokal installierbare Alpha für Ubuntu 24.04 und Linux Mint 22.** Damit lässt sich der gesamte Bedienablauf vom Speichern eines fiktiven Profils bis zum Trennen ausprobieren. Für diese Tests werden weder ein VPN-Zugang noch eine echte SMS benötigt.

Die [Spezifikation](spezifikation.md) beschreibt den Zielzustand. Wir ziehen die Oberfläche und den Paketbau vor. Die echte VPN-Anbindung folgt nach dem technischen Nachweis am eigenen Zugang.

## 0.1 Alpha – Oberfläche und lokales DEB-Paket

Wir setzen die Alpha in sechs kleinen, einzeln testbaren Segmenten um (je Segment eigener Commit/PR mit grünem Gate).

### Segment 1 – Core und Simulation (`core/`, `vpn/simulation.py`)

- [x] Eine gemeinsame Schnittstelle für Simulation und VPN-Dienst definieren. Sie unterstützt Start, Codeübergabe, Abbruch und Trennen. Statusmeldungen und Codeanforderungen gehören jeweils zu einem konkreten Verbindungsversuch.
- [x] In der Alpha ausschließlich die Simulation aktivieren und fiktive Testdaten bereitstellen. Keine Gateway-Anfragen senden oder Netzwerkeinstellungen ändern.
- [x] Genau sechs ASCII-Ziffern einschließlich führender Nullen akzeptieren. Den SMS-Code einmalig übergeben und anschließend verwerfen.
- [x] Erfolg, abgelehntes Passwort, falschen oder abgelaufenen Code, ausbleibende SMS, Zeitüberschreitung und Abbruch testen. Doppelstarts sperren und verspätete Meldungen beendeter Versuche ignorieren.

### Segment 2 – Profil und Schlüsselbund (`storage/`)

- [x] Gateway und Benutzername lokal speichern. PSK und Passwort über libsecret (`gir1.2-secret-1`) im Systemschlüsselbund ablegen. Das Testprofil von späteren echten Profilen getrennt halten.
- [x] Speichern, Ändern und Laden nach einem Neustart testen. Bei gesperrtem Schlüsselbund oder Schreibfehler eine verständliche Meldung zeigen und das bisherige Profil erhalten.
- [x] Nach den Unit-Tests mit injizierbarem SecretStore den echten `gir1.2-secret-1`-Adapter prüfen und den Diff per `security-pruefen` gegenlesen.

### Segment 3 – UI-Zustandsmodell und Verdrahtung (`ui/state.py`, Controller)

- [x] **Speichern**, **Verbinden**, **Abbrechen** und **Trennen** je nach Verbindungszustand aktivieren. Status mit Text und Farbe abbilden und in jedem Zustand **Simulation – kein VPN-Tunnel** vorgeben.
- [x] Ablauf zwischen `core/`, `storage/` und Oberfläche ohne Display vollständig per `pytest` prüfen (einschließlich SMS-Feld-Steuerung, Leeren nach Übergabe/Abbruch und Fehleranzeige).

### Segment 4 – Modernes GTK-4-/libadwaita-Hauptfenster (`ui/window.py`, `ui/app.py`)

- [x] Eine moderne, deutschsprachige Client-Oberfläche mit Python 3, PyGObject, GTK 4 und libadwaita erstellen (`gir1.2-gtk-4.0`, `gir1.2-adw-1` lokal installieren). Ein aufgeräumtes Karten-Layout mit HeaderBar, prominenter Statusanzeige (Text und Farbe) und klarer Hauptaktion umsetzen. Helles und dunkles Desktop-Design prüfen.
- [x] Die Profileinstellungen für Gateway, Benutzername, PSK und Passwort sauber gegliedert oder aufklappbar statt als permanent offenes Rohformular anzeigen. PSK und Passwort verdeckt mit Umschalter zum Ein- und Ausblenden eingeben.
- [x] Nach einer simulierten Codeanforderung den verdeckten SMS-Code-Schritt nahtlos im Hauptfenster (ohne störendes Popup) einblenden und fokussieren.
- [x] Oberfläche unter `xvfb-run` und manuell auf dem Desktop prüfen.

### Segment 5 – System-Tray-Indikator (`ui/tray.py`, `ui/tray_dbus.py`)

- [x] Einen System-Tray-Indikator (StatusNotifierItem und DBusMenu über D-Bus, ohne GTK-3-Abhängigkeit im Prozess) für den Verbindungsstatus sowie schnelles Verbinden, Trennen und Einblenden bereitstellen.
- [x] In jedem Zustand **Simulation – kein VPN-Tunnel** auch im Tray-Status ausweisen. Falls die Desktop-Umgebung keinen Tray-Watcher anbietet, bleibt das Hauptfenster uneingeschränkt nutzbar.

### Segment 6 – Paket und Abnahme (`packaging/`, Build-Skript)

- [x] Ein Build-Skript für `linux-ipsec-mfa_0.1.0~alpha1_all.deb` erstellen. Laufzeitabhängigkeiten (einschließlich `python3-gi`, `gir1.2-gtk-4.0`, `gir1.2-adw-1` und `gir1.2-secret-1`) im Paket deklarieren, ein eigenes Symbol und einen Menüeintrag unter **Netzwerk** mitliefern.
- [ ] Installation per APT und über den grafischen Paketinstaller auf beiden Zielsystemen testen. Die Anwendung aus dem Menü starten, das gespeicherte Profil laden und die Anwendung wieder deinstallieren. Das Entfernen der Testdaten aus dem Schlüsselbund dokumentieren.
- [ ] Prüfen, dass Installation, Simulation und Deinstallation bestehende VPN-Verbindungen, strongSwan-Konfiguration, Routen und DNS unverändert lassen.

**Abnahme für 0.1** ist der vollständige simulierte Durchlauf aus dem installierten Paket auf beiden Zielsystemen. Die Alpha bleibt lokal.

## 0.2 – Zugang prüfen und echte VPN-Anbindung umsetzen

Stand 20. Dezember 2026 (Linux Mint 22, strongSwan `5.9.13-2ubuntu4.24.04.5`): Nach Korrektur des Benutzernamens und Abgleich der IKEv2-/ESP-Parameter (`AES256/SHA256`, `ECP_384` / DH-Gruppe 20, `vips = 0.0.0.0`) gelangen PSK-Authentifizierung, `EAP_IDENTITY` und `EAP_MSCHAPV2` (`EAP-MS-CHAPv2 succeeded`). Das Gateway löste eine echte SMS aus. In `IKE_AUTH` Antwort 4 sendete es ein erweitertes `EAP-Success`-Paket mit Zusatzdaten, das das unveränderte Systempaket strongSwan 5.9.13 mit `EAP Success/Failure has data` / `EAP verification failed` verwarf.

- [x] Den [isolierten Einwahltest](einwahltest.md) mit dem lokalen EAP-Dialog bauen und ohne echte Zugangsdaten prüfen.
- [x] Vor dem nächsten Anmeldeversuch Gateway, Benutzername, PSK, Passwort und IKEv2-Parameter lokal mit den Angaben des Anbieters abgleichen. Geheimnisse aus Protokollen, Prozessargumenten und Testberichten heraushalten.
- [ ] Unter Ubuntu 24.04 einen einzelnen Anmeldeversuch mit strongSwan manuell starten. Prüfen, ob der Dienst die Codeanforderung erkennt und den Code in derselben Sitzung übergeben kann. Keine automatischen Wiederholungen auslösen.
- [x] Bei ausbleibender Codeanforderung Systemversion, Paketversion und letzten bestätigten Anmeldeschritt festhalten. Die Unterstützung des konkreten MFA-Dialogs klären, bevor die echte Verbindung in der Oberfläche aktiviert wird.
- [x] [Einwahl unter Linux Mint 22 am 20. Dezember 2026](einwahltest-2026-12-20.md). Am eigenen Gateway den SMS-Code im selben Versuch übergeben, `CHILD_SA` im isolierten Netzwerkraum installieren und den Tunnel nach 60 Sekunden sauber trennen.
- [x] Den Zugriff auf einen ausdrücklich freigegebenen Testdienst durch den Tunnel prüfen (20. Dezember 2026, 09:11 Uhr MEZ, Linux Mint 22: DNS-Antwort des lokal eingegebenen internen DNS-Servers über per `IP_XFRM_POLICY` gebundene `CHILD_SA` im isolierten Netzwerkraum empfangen; Gateway vergab `0.0.0.0/0` Full-Tunnel und einen abweichenden IKEv2-DNS).
- [x] Den nachgewiesenen Ablauf über die gemeinsame Schnittstelle in die Oberfläche integrieren. Die Oberfläche mit Benutzerrechten ausführen und dem VPN-Dienst (`linux-ipsec-mfa-helper.service`) die Netzwerkkonfiguration überlassen (`0.2.0`-DEB-Paket mit nativem XFRM-Worker, `ip -batch -` und `systemd-resolved`-D-Bus).
- [x] **Verbunden** erst bei installierter `CHILD_SA` anzeigen und am eigenen Zugang unter Linux Mint 22 im echten Desktop-Betrieb bestätigen (20./21. Dezember 2026: 15 Stunden Dauerlauf über mehrere `CHILD_SA`- und ein volles 8-Stunden-`IKE_SA`-Rekeying, DPD-Erkennung und rückstandsfreier Abbau nach ISP-Zwangstrennung).
- [ ] Nachkontrolle von sauberem Trennen, Deinstallation und vollständiger Abnahme unter Ubuntu 24.04 dokumentieren.

**Abnahme für 0.2** ist eine über die installierte Anwendung gestartete, per SMS bestätigte und sauber getrennte Verbindung unter Linux Mint 22 (bestätigt) und Ubuntu 24.04 (offen).

## 0.4 – Eigenständiger Auftritt

- [x] Farben des ersten Zielanbieters durch eine eigene Gestaltung in Schwarz, Weiß und Orange ersetzen. Orange steht nur für den fehlenden SMS-Code. Kein Firmenlogo in der App, der Absender steht im Über-Fenster.
- [x] Nur mögliche Aktionen zeigen, Fehler eigenständig darstellen, Kontraste für Hell und Dunkel per `pytest` prüfen.
- [x] Neue Oberfläche mit einer echten Einwahl unter Linux Mint 22 prüfen (30. Dezember 2026).
- [x] Version auf `0.4.0` setzen und Screenshot in der README erneuern.
- [x] DEB und Quellpaket veröffentlichen.

## 1.0 – Abnahme und Veröffentlichung

- [ ] Die [Abnahmetests](spezifikation.md#abnahmetests) unter Ubuntu 24.04 und Linux Mint 22 durchführen. Ergebnisse und getestete Versionen je System getrennt dokumentieren.
- [x] Installation, Aktualisierung, Deinstallation, Löschen der Zugangsdaten, fiktives Beispielprofil ([installation.md](installation.md)) und GPLv2-Quellpaket-Bau (`scripts/build_source_bundle.py`) dokumentieren.
- [ ] Privaten Meldeweg für Sicherheitsprobleme auf GitHub (Private Vulnerability Reporting) testen (auf GitHub aktiviert und in [SECURITY.md](../SECURITY.md) verlinkt; externer Praxistest steht noch aus).
- [ ] Die [Prüfliste zur Veröffentlichung](pruefung.md) vollständig abarbeiten und Version 1.0 nach erfolgreicher Abnahme auf beiden Zielsystemen veröffentlichen. Die Kompatibilitätsangabe auf die geprüften Profile und Versionen beschränken.

## Wartung und laufende Pflege

### Ubuntu-Sicherheitsupdates für `strongswan`

Da der native Worker (`linux-ipsec-mfa-worker`) `libstrongswan` und `libcharon` aus Ubuntu Noble statisch einbindet, muss bei jedem Ubuntu-Sicherheitsupdate für `strongswan` ein neues Patch-Release gebaut werden:

1. Neue Paketversion und SHA256-Prüfsummen (`.orig.tar.bz2`, `.debian.tar.xz`, `.dsc`) von `security.ubuntu.com` in `scripts/build_worker.sh`, `scripts/build_source_bundle.py` und `packaging/copyright` aktualisieren.
2. `./scripts/build_worker.sh` ausführen und prüfen, dass der Patch mit `--fuzz=0` sauber anwendet und die nativen Worker-Tests bestehen.
3. Version in `linux_ipsec_mfa/__init__.py`, `pyproject.toml`, `scripts/build_deb.py` und `CHANGELOG.md` hochzählen (z. B. `0.2.1`).
4. Neues DEB (`python3 scripts/build_deb.py`) und korrespondierendes GPLv2-Quellpaket (`python3 scripts/build_source_bundle.py`) bauen, mit der gesamten Prüfkette verifizieren und beide Dateien samt SHA256-Summen gemeinsam als neues GitHub-Release veröffentlichen.

### Kleinigkeiten zum Nachziehen (Code-, CI- und Repo-Hygiene)

- [ ] Produktive Patch-/Header-Dateien (`strongswan.patch`, `sms_peer.h`, `sms_prompt.h`) aus `lab/` sauber in `native/` übernehmen, damit der Produktiv-Build nicht mehr von `lab/` abhängt.
- [ ] GitHub Actions (`.github/workflows/ci.yml`) um statische Typprüfung (`mypy`) und einen automatischen Worker-Build (`./scripts/build_worker.sh`) erweitern.
- [ ] Gemischte ASCII-Umlaute (`ae/oe/ue`) in älteren Dateien (`scripts/check_size.py`, `pyproject.toml`) bei Gelegenheit vereinheitlichen.
- [x] Bereits gemergten Branch `github-basis` auf GitHub löschen, sodass nur `main` verbleibt.
- [ ] Optional: Einheitliche `SPDX-FileCopyrightText`-Zeilen und `AUTHORS` ergänzen sowie Git-Tags ab `v1.0.0` signieren (SSH oder GPG).
- [ ] Nach `1.0` (Roadmap-Issues): `arm64`-DEB und Debian 13 (Issue `#2`), sowie bei konkreter Nachfrage Android-Machbarkeit über strongSwan-Android prüfen (Issue `#3`).
