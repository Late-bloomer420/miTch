# Evidenzgraph · isolierter UI-Entwurf

Statische, eigenständig öffnende HTML-Datei. Ausschließlich fiktive Daten,
keine Wallet-Anbindung, keine Live-Sitzungen, keine Datenbank, kein Tracking.
Graph und Liste benutzen dieselben Fixture-Knoten und -Verbindungen.

## Was bedeutet eine Verbindung?

Eine Kante steht für einen ausdrücklich angegebenen Zusammenhang:
beispielsweise »diese Präsentation basiert auf diesem Nachweis« oder »diese
Prüfentscheidung hat die fiktive Freigabe ausgelöst«. Eine frühere Handlung
ist nicht allein wegen ihrer Zeitposition Ursache einer späteren. Der
Graph hat keinen globalen Personen- oder Credential-Schlüssel. Wenn die
Wallet eine Verknüpfung zwischen zwei Vorgängen nicht verlässlich belegen
kann, wird sie nicht gezeichnet.

## Fristen und Wiederverwendung

| Frage | Nicht verwechseln mit |
| --- | --- |
| Wie lange gilt das ausgestellte Credential? | Wie lange bleibt die Anfragesitzung offen? |
| Darf dieses Credential erneut als Grundlage verwendet werden? | Darf dieselbe konkrete Präsentation erneut akzeptiert werden? |
| Wann wurde ein Vorgang lokal beobachtet? | Wie lange speichert ein Empfänger Daten? |
| Was sieht die Wallet im Datenfluss? | Was hat ein externer Dienst tatsächlich gespeichert oder gelöscht? |

Die angezeigten Zeiten sind Werte der fiktiven Vorgänge und keine
Vorgaben eines Formats. Ein wiederverwendbares Credential kann mehrere
getrennte, einmalige Präsentationen ermöglichen. Ein Händlerbeleg
bleibt ein separater Nachweis einer Prüfentscheidung und keine
Aussage über fremde Speicher oder Löschung.

## Testfälle

- 18+ freigegeben: Anfrage, Entscheidung, einmalige Präsentation und
  Übermittlung des Booleans.
- 18+ abgebrochen: kein Versand; kein konstruierter Versandknoten.
- Beschäftigung: ein wiederverwendbarer Ausgangsnachweis mit ausdrücklich
  verbundenen, getrennten Vorgängen und unterschiedlichen beobachteten Folgen.

Nicht als Aussage über die Kürzel »JWC/JWVC«, echte Laufzeiten oder
EU-Wallet-Interop lesen. Keine Änderung an bestehenden Menüs,
Audit-Logs, Protokollen, Verifiern oder öffentlichen Deployments.

## Browser-Prüfung · 19. Dezember 2026

Lokale Chromium-Vorschau: Alle drei Beispielfälle in Graph und Liste
geöffnet. Knoten-IDs und Abhängigkeitskanten stimmten paarweise exakt
überein. Pro Fall einen Knoten per Enter geöffnet und die Detailansicht
geprüft:

| Testfall | Knoten / Kanten | Geprüftes Detail |
| --- | ---: | --- |
| 18+ zugestimmt | 9 / 8 | Nur Präsentation A als verbraucht markiert |
| 18+ abgelehnt | 4 / 3 | Keine Präsentation gesendet |
| Beschäftigung | 9 / 8 | Ausleihe ausdrücklich mit Präsentation B verknüpft |

Zweiter Chromium-Test bei 375 und 1280 px: kein horizontales Überlaufen,
keine Seitenfehler, keine externen Requests oder Web Storage. Dies ist
ein UI-Test mit hinterlegten Zusammenhängen. Er prüft weder echte
Credentials noch die Nutzbarkeit im Vergleich mit realen Anwendern.
