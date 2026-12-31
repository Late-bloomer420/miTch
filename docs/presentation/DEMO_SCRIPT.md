# miTch Live-Demo Script (7 Min)

**Scope:** synthetische Demonstration, keine Produktions- oder Compliance-Freigabe.
Die Zeitangaben sind ein geplanter Ablauf, kein Beleg für einen bestandenen
7-Minuten-Test. Nur im jeweiligen Durchlauf tatsächlich beobachtete Ergebnisse
als Ergebnis vorführen. Keine echten personenbezogenen Daten oder Zugangsschlüssel.

## 0:00–0:30 — Hook

„Wer fragte was, was ging tatsächlich raus, und was wissen wir danach nicht?
miTch vermittelt Datenanfragen und macht Entscheidungen nachvollziehbar.
Es soll nur eingesetzt werden, wenn ein konkreter Arbeitsschritt entfällt.“

## 0:30–2:30 — Szenario 1: Altersprüfung

1. [Öffentliche Live-Demo öffnen](https://late-bloomer420.github.io/miTch/#live-crypto-proof).
2. Klar zwischen dem QR-Pfad zur gehosteten Wallet und der ausdrücklich
   gewählten **Wallet-Simulation im Browser** unterscheiden. Auch die Simulation
   ruft den echten Demo-Worker auf; sie ist kein physischer Gerätewechsel.
3. Fiktive 18+- und U18-Profile wählen. Beobachteten Ausgang und HTTP-Status
   vergleichen, „nicht berechtigt“, „nicht prüfbar“ und Abbruch unterscheiden.
   Bei Fehler keinen illustrierten Erfolg als echte Prüfung ausgeben.
4. Reduziertes Testprotokoll öffnen: Ausgang, HTTP-Status und vom Verifier
   gemeldete Claim-Namen (soweit vorhanden). Das ist kein Inspektor für
   Roh-Payloads, JWE oder den Wallet-Audit-Log. Keine Roh-Proofs, Session-IDs
   oder personenbezogenen Werte anzeigen.

**Zwei getrennte Pfade:** Das ältere SD-JWT-Referenzprofil übermittelte das
numerische Alter (im Quellcode geprüft, nicht live). Der öffentliche
QR-Browsertest vom 19.12.2026 übermittelte fachlich nur das ausstellersignierte
`age_over_18`-Boolean; technische Kennungen wurden weiterhin übertragen.
Der [Commit des QA-Berichts
`70a1a10`](https://github.com/Late-bloomer420/miTch/blob/70a1a10/docs/qa/MERCHANT_QR_BROWSER_2026-12-19.md)
ist **nicht** der Stand des live getesteten Workers. Dessen gemeldeter Health-Tag
war laut Bericht `3f5fbfad`. Die Aussage des selbstsignierenden Demo-Issuers
ist kein ZK-Beweis, amtlicher Identitätsnachweis oder Beleg für Unverknüpfbarkeit.
Ein QR-Browserlauf ist keine Abnahme mit der physischen Handykamera.

**Browser-Simulation, 30.12.2026, 09:19 MEZ, UI-Beobachtung:** Der aktuell
abgerufene Live-Worker meldete unverändert den Health-Tag
`3f5fbfad1f1c886ab49496536ab53f74b8e146af` (Deployment vom 13.12.),
auch im 19.12.-Bericht beobachtet. `d9d7b343` ist der Master- und
Pages-Stand, nicht der Worker-Stand. Die Revision der Wallet-Assets
war nicht nachgewiesen. 18+ bestätigte
HTTP 200 CONFIRMED, nur `age_over_18` gemeldet; U18 403 NOT_ELIGIBLE,
Widerrufspreset 403 UNVERIFIABLE, Abbruch 200 CANCELLED (jeweils keine
Claim-Namen gemeldet). Das UI meldete beim Abbruch keine Präsentation;
kein Netzwerk-Payload-Mitschnitt. Kein externer Wallet-Handoff, keine
physische Kamera, kein 125-%-Zoom- oder 7-Minuten-Abnahmetest.

## 2:30–3:30 — Szenarien 2/3: Consent und Notfallzugriff

Anhand der bestehenden synthetischen Darstellungen Anfrage, freigegebene
Felder, Ablehnung und Unbekanntes erklären. Es sind Illustrationen,
keine abgenommene EHR-Integration, echte Notfallfreigabe oder dauerhafte
Audit-Speicherung. Bei WebAuthn den beobachteten Authenticator und Ausgang
benennen; eine Simulationsfreigabe ist keine Gerätebiometrie.
Verschlüsselungs- und Cleanup-Illustrationen beweisen keine Speicherung
oder Löschung beim Empfänger.

## 3:30–4:30 — Szenario 4: Apotheke und Double-Spending

Die vorgesehene Nullifier-Entscheidung anhand eines fiktiven Rezepts erläutern.
Eine erfolgreiche erste Einlösung mit anschließend sichtbarer Ablehnung
der zweiten Einlösung ist im öffentlichen interaktiven Pfad nicht belegt.
**Fallback:** „Heute zeige ich die Doppel-Einlösung nicht als funktionierend;
die Ablehnung ist hier nicht live nachgewiesen.“
Keine absolute Anonymität, apothekenübergreifende Durchsetzung oder
erfolgreichen externen Widerruf behaupten.

## 4:30–5:30 — Evidenz und Händlerablauf

Das vorhandene reduzierte Testprotokoll sowie die als synthetisch
gekennzeichnete Audit-Liste nutzen. Ein Graph oder Roh-Payload-/JWE-/Audit-
Inspektor ist kein geprüfter Bestandteil dieser Demo. Die Liste muss dieselbe
Frage beantworten wie ein Graph: „Wer fragte was, was ging tatsächlich raus,
und was wissen wir danach nicht?“ Unbeobachtete Empfängerverarbeitung,
Aufbewahrung und Löschung bleiben unbekannt.

Ein signierter Händlerbeleg bestätigt eine Entscheidung, **keine Löschung**.
Separate Zahlungsbereitschaft ist nicht belegt. Zuerst prüfen, welche konkrete
Rückfrage oder welchen manuellen Nachweis ein Beleg ersetzt. „SDK“ entscheidet
nicht über die rechtliche Rolle. Entscheidend ist, wer den Verifier betreibt,
Daten verarbeitet und Zwecke oder wesentliche Mittel mitbestimmt, geprüft
am konkreten Einsatz ([EDPB-Leitlinien 07/2020](https://www.edpb.europa.eu/documents/guideline/guidelines-072020-on-the-concepts-of-controller-and-processor-in-the-gdpr_en)).

## 5:30–6:30 — Technischer Stack und Q&A

| Oberfläche / Verfahren | Was gezeigt oder behauptet werden darf |
|---|---|
| Öffentlicher Live-Proof | Demo-signiertes ES256-SD-JWT, Holder-Binding, selektiertes Boolean; kein ZK. QR-Wallet und Browser-Simulation getrennt. Quelle: [Worker README](../../deploy/cloudflare-worker/README.md). |
| Multi-Service-Referenz SD-JWT | Separates numerisches Altersprofil; historischer Code-Fund, nicht der heutige öffentliche Pfad. |
| Andere öffentliche Szenarien | Synthetische Anfrage-, Policy-, Consent-, Audit- und Cleanup-Illustrationen. Keine Endpunkt-Abnahme je Szenario. |
| mdoc | Synthetische Holder; Proximity-Transport simuliert mit konstantem Transcript. Online-Key-Validierung lokal statt Verifier-DeviceAuth. |
| Widerruf | Öffentliche Demo-Fixtures sind kein VeriCred-zu-miTch-Ausstellungs-/Widerrufs-E2E; externe IETF Token Status List-Kompatibilität offen. Cache und Netzwerkoffenlegung separat belegen. |
| WebAuthn | Getrennt von Simulationsfreigabe; keine physische Biometrie ohne Geräte-Test behaupten. |
| Standards | Protokollbausteine und Ziele u. a. OID4VP/OID4VCI, SD-JWT und mdoc; kein vollständiger EUDI/HAIP-Stack, keine Zertifizierung, kein externer Wallet-Interop-Nachweis. |

Bekannte Blocker für echte Personen: [#348](https://github.com/Late-bloomer420/miTch/issues/348),
[#428](https://github.com/Late-bloomer420/miTch/issues/428),
[#429](https://github.com/Late-bloomer420/miTch/issues/429) und ADR-001-Linkability;
keine vollständige Production-Freigabe. OHTTP und Digital Credentials API ohne
separaten Nachweis nicht als live verfügbar zeigen.

## 6:30–7:00 — Outro / Call to action

Genau eine reale Kassen- oder Übergabesituation mit fiktiven Nachweisen messen:
Vergleich des bestehenden Ablaufs mit miTch. Scans, Doppelerfassung und
manuelle Rückfragen getrennt für Kund:in, Personal und Support zählen.
Entfällt kein Schritt ohne neuen Schritt, die Integration nicht nachbauen.
Datenflüsse sichtbar machen statt mehr personenbezogene Daten verteilen.

## Pre-Flight-Checkliste (keine Abnahme-Ergebnisse)

- Quellcode-Kandidat und separate Pages-, Wallet- und Worker-Revisionen notieren.
- Nur fiktive Profile und frischen Testkontext nutzen; keine Schutzmechanismen
  umgehen oder bestehende Nutzer-Wallet zurücksetzen.
- Erlaubnis, Ablehnung, technische Nichtprüfbarkeit und Abbruch getrennt
  beobachten; ausgelassene Fälle als nicht getestet markieren.
- Durchlauf bei 125 % Zoom, gemessene Dauer (nicht Zielzeit) dokumentieren.
- Physischer Kamera-Test benötigt einen eigenen Geräte-Beleg zur Revision.
- Bei Fehler gekennzeichneten Fallback nutzen, keine automatische Simulation.
- Beobachtungen datieren; Code-Lektüre, Live-Beobachtung und ältere QA trennen.
