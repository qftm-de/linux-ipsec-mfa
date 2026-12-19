# Changelog

Das Format folgt [Keep a Changelog](https://keepachangelog.com/de/1.1.0/), Versionen folgen
PEP 440.

## 0.1.0a1 - Unveröffentlicht

### Hinzugefügt

- Spezifikation, Umsetzungsplan und Prüfliste unter `docs/`.
- Projektkonfiguration, GitHub-Issue-Formulare und Vorlage für Pull Requests.
- GitHub Actions für Ruff, pytest, Größenprüfung und Gitleaks sowie wöchentliche
  Dependabot-Prüfungen für Actions.

### Korrigiert

- Die Größenprüfung akzeptiert Dateien an der Zeilengrenze auch mit abschließendem
  Zeilenumbruch und prüft die Grenzen für Funktionen, Methoden und Klassen.
- Der Selbsttest der Größenprüfung erkennt Fehler auch mit `python3 -O`.

### Offen

- Siehe [Umsetzungsplan für die Alpha](docs/plan.md).
