# Net Watch

Zeigt in Echtzeit, welches Programm mit wem im Netz spricht, warnt bei Auffälligkeiten und macht Regeln für die Windows-Firewall einfach.

Die App ist auf Englisch. Diese Anleitung nennt die englischen Bezeichnungen in Klammern, wo es hilft.

## Starten

`NetWatch.exe` doppelklicken und die Nachfrage der Benutzerkontensteuerung bestätigen. Eine Installation ist nicht nötig.

- Die Administratorrechte braucht Net Watch, um Datenmengen je Programm zu messen und Firewall-Regeln zu ändern. Ohne sie zeigt es nur die Verbindungen.
- Die Datei ist nicht signiert. Windows SmartScreen kann deshalb beim ersten Start warnen.
- Benötigt Windows 10 oder 11 (64 Bit) mit der WebView2-Laufzeit. Unter Windows 11 ist sie vorinstalliert.
- `NetWatch.exe --demo` startet mit erfundenen Daten und ändert nichts am PC.
- Beim Schließen läuft Net Watch neben der Uhr weiter. Beenden: Rechtsklick auf das Symbol.

## Bereiche

| Bereich | Inhalt |
|---|---|
| Live | Adernpaare zwischen deinem PC (grün), dem Internet (rot) und dem Heimnetz (gelb). Blau ist Empfang, Orange ist Versand |
| Connections | Jede Verbindung mit Name, Anbieter, Land, Zweck und Datenmenge. Rundrufe im Heimnetz (broadcast) sind gebündelt, beendete Verbindungen ausgeblendet |
| Programs | Signatur, Hersteller, Verbrauch, Sperren mit einem Klick |
| World map | Länder, in die Daten gehen |
| Firewall | Regeln als Satz formulieren, vorhandene Regeln, offene Ports, abgewiesene Verbindungen |
| Alerts | Meldungen mit Erklärung und passenden Aktionen |
| History | Verbrauch nach Stunde oder Tag, je Programm und Ziel |

## Wovor Net Watch warnt

Neue Programme, Programme ohne oder mit ungültiger Signatur, getarnte Systemprozesse, auffällige Ports, Kontakt zu gemeldeten Adressen (Sperrliste freiwillig), regelmäßiges Melden im festen Takt, ungewöhnlich große Uploads, Port- und Netzwerk-Scans, Zugriffe aus dem Internet, neu geöffnete Ports, ausgeschaltete Firewall, fremde Änderungen an Firewall-Regeln, geänderte Hardware-Adresse des Routers, viele fehlgeschlagene Namensabfragen.

In den ersten 30 Minuten lernt Net Watch, welche Programme normal sind. Ein Virenscanner ist es nicht: Es sieht nur, wer mit wem spricht, nicht den Inhalt.

## Firewall-Regeln

- Regeln von Net Watch heißen „Net Watch: …“ und stehen auch in der Windows-Firewall. Sie gelten weiter, wenn Net Watch nicht läuft.
- Fremde Regeln lassen sich ein- und ausschalten, aber nicht löschen.
- Vor der ersten Änderung des Tages sichert Net Watch alle Regeln als `firewall-backup-….wfw` im Datenordner. Zurückspielen: „Windows Defender Firewall mit erweiterter Sicherheit“ öffnen, Aktion, Richtlinie importieren.
- Der Internet-Stopp (Lockdown) bleibt auch nach einem Neustart aktiv. Er besteht aus zwei Regeln, die sich notfalls dort von Hand löschen lassen.

## Grenzen

- Manche Browser lösen Namen selbst auf. Dann erscheint der Anbieter statt der Webseite. Abhilfe: Settings, „Read server names from TLS“.
- Länder beziehen sich auf die Registrierung des Netzes, nicht auf den Standort des Servers.
- „Open ports“ ist eine Schätzung anhand der Firewall-Regeln. Ob der Router weiterleitet, sieht Net Watch nicht.
- Andere Sicherheitsprogramme können die Windows-Firewall ersetzen. Dann wirken Regeln von Net Watch nicht.

## Daten

Alles liegt in `%LOCALAPPDATA%\NetWatch`. Net Watch sendet keine Nutzungsdaten. Ins Netz geht es nur für die Rückwärtssuche von Namen (abschaltbar) und für die Sperrliste (standardmäßig aus).

Zum Entfernen: Autostart (Start with Windows) und Mitschreiben (Record rejected connections) abschalten, eigene Regeln löschen, dann die EXE und den Datenordner löschen.

## Quellcode

Im Ordner `quellcode`, gebaut mit `build.bat` (Go ab 1.26). Alle Bibliotheken liegen bei.

- Oberfläche: `ui/`, Kern: `engine.go`, Erkennung: `detect.go`, Regeln: `rules.go`, Windows: `win_*.go`
- Geo-Daten: ip-location-db (PDDL, gemeinfrei). Karte: Natural Earth (gemeinfrei).
- Bibliotheken: go-webview2, go-winloader, go-ole, golang.org/x/sys, Lizenzen jeweils in `third_party/`.
