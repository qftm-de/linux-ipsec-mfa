# Mitwirken

Beiträge zu `linux-ipsec-mfa` stehen unter `GPL-2.0-or-later`. Mit einem Pull Request
bestätigst du, dass du deinen Beitrag unter dieser Lizenz einreichst.

## Regeln

- **Nur fiktive Daten verwenden.** Keine echten Gateway-Adressen, Zugangsdaten,
  Profil-Exporte, SMS-Codes oder Rohprotokolle in Issues, Commits, Tests oder Pull Requests.
  Verwende Platzhalter wie `vpn.example.org` und bereinige Ausgaben.
- **Deutsch und sachlich schreiben.** Verwende Fachbegriffe nur bei Bedarf und verzichte auf
  Geviertstriche.
- **Änderungen klein halten.** Löse ein Problem pro Pull Request. Teile Code nach
  Verantwortung auf. Ziele auf höchstens 300 Zeilen je Quelldatei.
- **Größen prüfen.** `python3 scripts/check_size.py` prüft die harten Grenzen für
  Python-Dateien (400 Zeilen, Tests 600), Funktionen und Methoden (50) sowie Klassen (200).
  Die Prüfung zählt Definitionen von der `def`- oder `class`-Zeile bis zum Ende des letzten
  Ausdrucks oder der letzten Anweisung.
- **Tests vor Code schreiben.** Zeige den Fehler zuerst mit einem fehlschlagenden Test.
  Reine Dokumentations- und Konfigurationsänderungen sind davon ausgenommen.
- **Fremde Inhalte dokumentieren.** Nenne Quelle, Version, Lizenz und Änderungen.
  Übernimm keine Inhalte mit unklaren Rechten.

## Lokal prüfen

Erstelle einen Branch von `main`. Unter Ubuntu 24.04 oder Linux Mint 22 brauchst du
`python3-venv`, `python3-gi`, `gir1.2-gtk-4.0`, `gir1.2-adw-1`, `gir1.2-secret-1`, `xvfb`, `xauth` und
[Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1).
Die virtuelle Umgebung greift auf die GTK-Bindungen des Systems zu.

```bash
/usr/bin/python3 -m venv --system-site-packages .venv
source .venv/bin/activate
python3 -m pip install ruff==0.16.1 pytest==9.1.1
```

Führe vor jedem Pull Request diese Prüfungen im Projektverzeichnis aus.

```bash
ruff check . && ruff format --check .
python3 scripts/check_size.py --selftest && python3 scripts/check_size.py
gitleaks dir . --redact
gitleaks git . --redact --log-opts=--all
xvfb-run -a python3 -m pytest
```

## Pull Request

Lade deinen Branch auf GitHub hoch und öffne einen Pull Request gegen `main`.
Beschreibe kurz die Änderung, das getestete System und die Ergebnisse.
GitHub Actions prüft jeden Branch und jeden Pull Request. Warte vor dem
Zusammenführen, bis alle Prüfungen erfolgreich waren.

[Sicherheitsprobleme vertraulich melden](SECURITY.md).
