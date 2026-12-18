# Research: Wo amtliche Wallet-Nachweise einen Arbeitsschritt ersetzen könnten

**Stand:** 2026-12-14  
**Tags:** `research`, `product-discovery`, `wallet-interop`, `data-minimisation`  
**Status:** Öffentliche Quellen und begrenzte Demo-Evidenz; keine Produktentscheidung, kein Betreiber-Pilot.  
**Bezug:** [#380: Pilot-Hypothese](https://github.com/Late-bloomer420/miTch/issues/380), [#326: Vergleich mit bestehenden Lösungen](https://github.com/Late-bloomer420/miTch/issues/326), [#97: EU-Interop](https://github.com/Late-bloomer420/miTch/issues/97).

## Kurzfazit

Eine weitere Wallet oder ein generischer QR-Alterscheck ist nach diesem Vergleich kein sinnvoller Ausgangspunkt. Die relevante Frage lautet: **Welcher konkrete Arbeitsschritt oder welche zusätzliche Datenkopie entfällt, wenn ein bereits verfügbarer amtlicher Nachweis in einem bestehenden Ablauf akzeptiert wird?**

Der am besten eingrenzbare nächste Versuch ist die **Erstfreischaltung bei einem regionalen Carsharing-Betreiber**. Die Lieferung mit eigenen Fahrern bleibt als Vergleich offen. Für keines von beiden sind Bedarf, Budget, erlaubter Zugriff auf die Nachweisquelle oder ein Vorteil gegenüber einer direkten Anbindung belegt.

## Carsharing: Erstfreischaltung statt Prüfung bei jeder Fahrt

| Beleg aus öffentlicher Primärquelle | Was daraus nicht folgt |
| --- | --- |
| **floMOBIL (Tirol):** [Detailanleitung](https://flo-mobil.com/so-einfach-funktionierts) nennt Online-Registrierung und Führerscheinprüfung bei persönlicher Kartenabholung; die [Startseite](https://flo-mobil.com/) nennt alternativ Videocall und Postversand der Karte. Die [verlinkte Datenschutzerklärung, §§ 3.2–3.9](https://flo-mobil.com/wp-content/uploads/2024/03/20231101-Datenschutzerklaerung-floMOBIL.pdf) nennt Führerscheinnummer, Ausstellungsdaten und Klassen, mögliche Medien zur Führerscheinprüfung, den Plattformdienstleister cantamen und die Führerscheinbehörde als Quelle für die Gültigkeitsprüfung. | Welcher Pfad an welchem Standort tatsächlich genutzt wird, ob ein Call aufgezeichnet oder eine Kopie aufbewahrt wird, welche Datenfelder für die Freigabe zwingend sind oder wie die Behördenprüfung eingebunden ist. Eine allgemeine Aufbewahrungsregel ist keine belegte Löschfrist für Dokumentbilder. |
| **ÖBB Rail&Drive:** [Registrierungsanleitung](https://www.railanddrive.at/de/so-gehts/privatkund-innen) führt ID-Austria-Registrierung und Führerscheinprüfung getrennt auf. Die [Datenschutzerklärung, §§ 3 und 5](https://www.railanddrive.at/de/datenschutzerklaerung) benennt Onfido für die digitale Prüfung und Speicherung der übermittelten Führerscheindaten im Rail&Drive-Backend. Für den Weg über wegfinder nennt die [FAQ des Anbieters](https://wegfinder.at/de/faq/carsharing) Vorder- und Rückseite sowie ein Gesichtsvideo. | Ob die Prüfung nach ID-Austria-Registrierung exakt denselben Weg nimmt. Die Beschreibung für wegfinder ist kein Beleg für alle Rail&Drive-Kanäle. |
| **Bestehende Alternativen:** [ÖAMTC easy way](https://www.oeamtc.at/thema/elektromobilitaet/shared-mobility-55863516) bietet eine einmalige Führerscheinprüfung für teilnehmende Mobilitätsangebote; der Führerschein wird dafür hinterlegt. [Zemtu](https://www.zemtu.com/de/produkt/ki) bietet Carsharing-Betreibern bereits eine automatische Prüfung per Dokument und Selfie über Stripe Identity. | Wiederverwendbarkeit und Automatisierung allein sind keine Differenzierung. Für den betrachteten Betreiber ist nicht gezeigt, dass diese Angebote einen amtlichen Nachweis ohne Dokumentbilder akzeptieren. |
| **Amtliche Basis:** [eAusweise](https://www.id-austria.gv.at/de/verwenden/eausweise) stellt den digitalen Führerschein zum Vorzeigen bereit. [ID Austria für Service Provider](https://www.id-austria.gv.at/de/unternehmen-service-provider/informieren) nennt Führerscheindaten als Beispiel für Daten aus Registern. Der [öffentliche Attributkatalog](https://www.id-austria.gv.at/de/developer/registrieren/personenmerkmale) listet beim Abruf vier Altersgrenzen, aber kein gesondertes Attribut für den Führerscheinstatus. | Kein verifizierter API-Zugang oder produktiver Nachweis für miTch. Umgekehrt beweist die öffentliche Liste nicht, dass es keinen freigegebenen Partnerpfad gibt. |

**Hypothese:** Ein Betreiber könnte einen Termin, einen Videocall oder die Weitergabe von Dokumentbildern bei der Erstfreischaltung einsparen. Das Kundenkonto, die Zuordnung zur Zahlung und zur Fahrt sowie erforderliche Aufzeichnungen bleiben davon getrennt. Die einzelnen Pflichtfelder, die Aktualität des Nachweises und der Umgang mit nicht unterstützten Führerscheinen müssen mit dem Betreiber bestimmt werden; keine pauschale Behauptung, dass ein Ja/Nein genügt.

## Altersbeschränkte Lieferung: bestehende Bausteine ernst nehmen

| Öffentliche Evidenz | Grenze |
| --- | --- |
| [Inndrinks, AGB § 6.1](https://www.inndrinks.at/terms) beschreibt die Sichtprüfung eines Lichtbildausweises bei Übergabe. [Spätii Innsbruck](https://www.spaetii-innsbruck.at/product-page/eristoff-vodka-0-05-shot) weist bei einem 18+-Artikel auf die Kontrolle bei Lieferung hin. | Keine Beobachtung einer realen Übergabe, kein Einblick in Fahrer-App, Verweigerungsgründe, Protokollierung oder Abrechnung. |
| [Wolt Drive](https://developer.wolt.com/docs/wolt-drive) und [API-Referenz](https://developer.wolt.com/docs/api/wolt-drive) dokumentieren, wie ein Händler eine Prüfung bei Zustellung anfordert und eine Händlerreferenz mitgibt. | Kein öffentlich verifizierter Weg, auf dem der Fahrer bei Übergabe einen ID-Austria- oder EU-Wallet-Nachweis verarbeitet. Zustellstatus ist nicht automatisch ein separat belegter Altersprüfstatus. |
| [SpätiToGo Click & Collect](https://spaetitogo.at/de/click-und-collect-betreiber) verbindet Bestellung, Altersprüfung (auch über ID Austria) und Automatenausgabe. Laut [Datenschutzerklärung](https://spaetitogo.at/de/datenschutz) wird der Ergebnisstatus für bezahlte Bestellungen zur Qualitätssicherung erfasst. [easyID](https://easyid.at/faq.html) bietet für Automaten Sitzungen und Ergebnisrückgabe über API/Webhook; bei ID Austria gibt der Anbieter an, kein Geburtsdatum zu erhalten. | SpätiToGo ist Abholung, kein Kurierprozess. Ein bestellbezogenes Ergebnis bleibt zuordenbar. easyIDs Eignung, Nutzungsrechte und Datenflüsse für unabhängige Zusteller sind nicht belegt. Anbieterangaben sind keine unabhängige Prüfung und kein ZK-Nachweis. |

**Resthypothese:** Ein Händler mit eigenen Fahrern könnte einen offiziellen Nachweis in sein bestehendes Bestellsystem übernehmen, ohne den Zusteller zu wechseln. Die Freigabe müsste an genau diese Bestellung gebunden sein. Identität des Empfängers ist eine eigene Anforderung, falls der Händler sie prüfen muss. Bestellnummern, Zeitstempel und Infrastruktur-Logs können auch ohne Geburtsdatum eine Zuordnung ermöglichen.

## Was miTch bisher tatsächlich belegt

- [Public-Demo #406](https://github.com/Late-bloomer420/miTch/pull/406): synthetischer SD-JWT mit ausstellersigniertem `age_over_18`, kein Longfellow/BBS+-Pfad und kein amtlicher Nachweis.
- Ein 18+-Lauf wurde per iPhone-Kamera durchgeführt. Am 14.12. ergaben separate Läufe über den QR-Link in der echten Wallet-PWA im Browser `NOT_ELIGIBLE` und `CANCELLED`. Diese beiden Läufe belegen keinen physischen Scan; der sichtbare Status allein ist kein vollständiger Nachweis zu Transport oder Log-Aufbewahrung.
- [Longfellow #407](https://github.com/Late-bloomer420/miTch/pull/407) belegt einen nativen Linux-Research-Spike mit fiktivem mdoc. Er ist kein iPhone-, EU-Wallet- oder Produktionsnachweis. Die [EU-Referenzlösung](https://digital-strategy.ec.europa.eu/en/policies/eu-age-verification) und der [Referenz-Verifier](https://github.com/eu-digital-identity-wallet/av-srv-verifier-endpoint) sind die Vergleichsbasis, nicht ein Anlass zum Nachbau. Die Verfügbarkeit der Referenz ist von nationalem Rollout zu unterscheiden.

## Nächster Arbeitsschritt und Entscheidung

1. **Einen realen Ablauf bei floMOBIL nachvollziehen, ohne Kundendaten.** Leitfrage: „Könnt ihr uns eine typische Erstfreischaltung anhand eines anonymisierten Beispiels zeigen? Wer prüft den Führerschein wann, was landet in welchem System, und welcher Schritt würde bei einem amtlichen digitalen Nachweis entfallen?“ Zusätzlich Dauer, Häufigkeit, manuelle Rückfragen, Sonderfälle ohne unterstützten Nachweis und Verantwortliche für Freigabe erheben. Keine Anbieter kontaktiert, kein Konto angelegt, keine Buchung ausgelöst.
2. **Nur bei bestätigtem Aufwand** den offiziell verfügbaren Nachweispfad und die minimal nötigen Felder mit dem Betreiber klären. Gelangen z. B. Führerscheinnummer, Bilder oder eine kontobezogene Kennung zum Betreiber, Dienstleister oder in Logs? Dauer, Zugriff und Löschprozess je Station dokumentieren. Mit synthetischen Daten prüfen, dass ein fehlender, nicht aktueller oder nicht zur Anfrage passender Nachweis nicht automatisch freigibt. Kein echter Dokumentupload.
3. **Entscheidung:** Direkt anbinden, wenn ein bestehender Weg das Problem löst. Nur den fehlenden Schritt ergänzen, wenn der Betreiber dessen Nutzen bestätigt und der amtliche Pfad zugänglich ist. Abbrechen, wenn weder Aufwand noch Datenübertragung messbar sinkt oder der rechtliche/technische Zugang fehlt.

## Attributübergreifender Vergleich: Alter und Partner-Mitgliedertarif

**Research-These:** Der interessante Teil von miTch könnte die Übergabe einer gezielten, überprüfbaren Berechtigung an den jeweiligen Dienst sein. Alter ist dafür der bereits getestete Referenzfall, aber keine Festlegung auf einen Markt. Carsharing und Lieferung bleiben recherchierte Kandidaten; der frühere Vorschlag zur Betreiberklärung ist keine getroffene Pilotentscheidung.

| Fall | Konkrete Entscheidung | Wer bestätigt was? | Was braucht der prüfende Dienst? | Stand |
| --- | --- | --- | --- | --- |
| 18+ bei Übergabe | Erfüllt der Empfänger die Altersgrenze für diese Bestellung? | In der Live-Demo bestätigt der Demo-Aussteller `age_over_18` für fiktive Profile. | Für die Altersentscheidung das geprüfte Ja/Nein; eine Bestellung darf nur mit ihrem eigenen Prüfergebnis verknüpft werden. Einen nötigen Empfängerabgleich ersetzt das nicht. | Signierte Demo-Aussage getestet. Kein Nachweis aus einer amtlichen Wallet und kein Betreiber-Pilot. |
| Mitgliedertarif bei einem externen Partner | Gilt die Tarifberechtigung jetzt für dieses Angebot? | Hypothese: Ein Verein oder Programmträger bestätigt die aktuelle, angebotsbezogene Berechtigung. | Für den reinen Tarifentscheid genügt als Ziel ein gültiger, zur Anfrage passender Berechtigungsnachweis. Mitgliedsnummer, Mitgliederliste und Geburtsdatum werden dafür nicht vorausgesetzt; was Partner für Abrechnung oder Missbrauchsschutz tatsächlich brauchen, ist offen. | Beispiel für den Vergleich. Kein ausgestellter Nachweis, kein Test mit einem Partner und keine geprüfte Nachfrage. |

**Vergleichskriterien:** Entscheidung, vertrauenswürdige Quelle und verbleibende Daten getrennt erfassen. Zwischen einem geprüften Nein, fehlender Prüfbarkeit und Abbruch unterscheiden. Bei zeitlich begrenzter Berechtigung darf ein abgelaufener oder nicht ausreichend aktueller Nachweis nicht automatisch freigeben. Ein Ergebnis an einer Bestellung oder Buchung bleibt zuordenbar; ein knapper Nachweis ist keine Anonymitätsgarantie.

**Widerlegung:** Wenn Sichtprüfung, Mitgliedsausweis, vorhandene Schnittstelle oder eine einfache Liste den Ablauf bereits ausreichend lösen, wird nichts nachgebaut. Der zweite Fall rechtfertigt eine technische Anbindung erst, wenn derselbe Entscheidungsablauf wiederverwendbar ist und ein realer Partner zeigt, dass damit ein konkreter Arbeitsschritt oder eine zusätzliche Datenkopie entfällt.

Diese Notiz ergänzt die bestehenden Issues; sie ändert keine Roadmap, Release-Freigabe oder Akzeptanzkriterien.
