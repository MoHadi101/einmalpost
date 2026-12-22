# <img src="icon.svg" width="40" alt=""> Einmalpost

Nachrichten, lange Texte und Passwörter über einen Link teilen, der genau einmal funktioniert. Sicher drin, dann Asche.

**Live-Demo:** https://mohamadalhadeportfolio.netlify.app/einmalpost/

![Einmalpost](screenshot.webp)

## Funktionen

- **Senden:** Text eingeben, Link verschicken, einmal abrufen
- **Anfordern:** Link verschicken und einen Text sicher zurückbekommen
- **Lange Texte:** bis 10 Millionen Zeichen, übertragen in verschlüsselten Teilen mit Fortschrittsanzeige
- **Verbrennen:** empfangenen Text mit einem Klick vernichten
- Text kopieren oder als Datei speichern, Generator für sichere Passwörter
- Englisch, Deutsch und Arabisch, passend zur Browsersprache
- Kein Konto, keine Datenbank, keine Speicherung

## So funktioniert es

1. Der Browser erzeugt einen zufälligen AES-256-Schlüssel. Er steht im Link hinter dem `#` und wird deshalb nie an einen Server gesendet.
2. Beide Browser verbinden sich direkt über WebRTC. Der öffentliche PeerJS-Dienst vermittelt nur die Verbindung.
3. Der Inhalt wird mit AES-256-GCM verschlüsselt übertragen. Nach dem ersten Abruf ist der Link ungültig.

## Grenzen

- Die Seite des Absenders muss offen bleiben, bis der Link benutzt wurde.
- Wer den Link zuerst öffnet, bekommt den Inhalt.
- Manche Firmennetze blockieren WebRTC.
- Dies ist ein Lernprojekt ohne unabhängige Sicherheitsprüfung.

## Lokal starten

```bash
python -m http.server 8000
```

Danach http://localhost:8000 öffnen.

## Technik

HTML, CSS und JavaScript ohne Framework, Web Crypto API, WebRTC mit [PeerJS](https://peerjs.com/) (MIT-Lizenz)
