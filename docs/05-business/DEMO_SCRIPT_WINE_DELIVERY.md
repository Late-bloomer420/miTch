# Demo-Skript: „Wein-Lieferung an die Tür" (15 Minuten, Vertriebsdemo)

**Zielgruppe:** Betreiber von Online-Shops und Lieferservices für altersbeschränkte Waren (Alkohol, Tabak, E-Zigaretten), DACH.
**Ziel:** In 15 Minuten vom heutigen Problem zur funktionierenden Wallet-Prüfung an der Tür, plus Zahlen und nächstem Schritt.
**Pilot-Kontext:** [#380](https://github.com/Late-bloomer420/miTch/issues/380) (Entscheid), [#372](https://github.com/Late-bloomer420/miTch/issues/372) (Audit-Angebot), [#374](https://github.com/Late-bloomer420/miTch/issues/374) (Pricing).
**Status:** Arbeitsgrundlage. Keine Zertifizierungs-, Compliance- oder Produktionszusagen.

---

## Setup (vor dem Gespräch, ca. 5 Minuten)

- Baut auf dem bestehenden Demo-Stack auf ([docs/DEMO_SCRIPT.md](https://github.com/Late-bloomer420/miTch/blob/master/docs/DEMO_SCRIPT.md)): `pnpm demo` startet Verifier-Backend (3104), Store-UI (5185), Demo-Wallet (5184), Mock-Issuer (3005). DEMO_MODE, ausschließlich Testdaten.
- Zwei Geräte: Laptop (Shop-Backend und Fahrer-/Kassen-Ansicht), Smartphone (Wallet).
- Demo-Credential im Mock-Issuer vorbereitet: Person 20+, Predicate „über 18" (und einmal „über 16" für die Bier/Wein-Variante).
- QR-Flow aus VeriCred PR #352 vorab einmal trocken durchlaufen.

---

## Ablauf mit Minutierung

### 0-2 min: Problem, nicht Pitch
Fragen stellen (Interview-Kit Modul A, Fragen 2 und 5):
- „Wie prüfen Sie heute das Alter an der Tür? Was kostet Sie eine Prüfung?"
- „Was passiert bei einer Fehlabgabe an Minderjährige? Wer haftet?"

Kernsatz JuSchG: Die Altersprüfung gehört zur Übergabe, nicht nur zur Bestellung, und die Abgabe muss dokumentiert werden. Auf Bestellebene alone reicht rechtlich nicht.

### 2-5 min: Heute-Simulation (Kontrast)
- Bestellung im Shop, dann Ausweiskontrolle an der Tür: Fahrer tippt Geburtsdatum ab, Ausweis wird fotografiert oder vermerkt, Kunde wartet.
- Schmerzpunkte benennen: Wartezeit an der Tür, Diskretion gegenüber dem Fahrer, Haftung, wachsender Datensatz beim Händler.

### 5-8 min: Wallet-Prüfung (der Moment)
- Gleiche Bestellung. An der Tür: QR-Code. Kunde scannt mit der Wallet.
- Wallet zeigt: „Dieser Händler möchte wissen: über 18." Ein Tap.
- Ergebnis in ~3 Sekunden: „über 18 bestätigt". Kein Geburtsdatum, kein Name, kein Ausweisfoto, nichts zum Speichern.

### 8-11 min: Backend-Sicht (der Compliance-Moment)
- Shop-Dashboard: dokumentierte Abgabe mit Zeitstempel und Prüfnachweis (Receipt-Referenz). Null PII gespeichert.
- Explizit zeigen, was gespeichert wird (Nachweis) und was nicht (keine Ausweisdaten).
- „Bei einer Kontrolle liegt der Prüfnachweis vor, ohne dass Sie Identitätsdaten vorgehalten haben."

### 11-13 min: Zahlen
- Heute: 1-3 € pro AV-Check bei Dienstleistern, oder Personalzeit plus Haftungsrisiko bei manueller Prüfung.
- Wallet-Check: Bruchteil davon; Referenzpunkte: Didit-Preisliste ab 0,15 USD (NFC), unser Zielkorridor darunter (#374). Im Erstgespräch keine festen Preise zusagen.
- Keine Ausweisdaten im System: weniger DSGVO-Oberfläche, kein Passfoto-Archiv, saubere Datenminimierungs-Bilanz.

### 13-15 min: Nächster Schritt
- Angebot: kostenloses 30-Minuten-Erstgespräch, dann Wallet-Readiness-Audit (#372), dann Pilot mit einem einzigen Prüfschritt (Tür oder Checkout, Kit Modul A, Frage 7).
- Ohne Druck schließen: „Wenn Ihre Kundschaft 2027 noch keine Wallet hat, ändert sich für Sie nichts. Die Lösung wächst mit."

---

## Fallback-Linien (Einwände)

| Einwand | Antwort |
| --- | --- |
| „Meine Kunden haben gar keine Wallet." | 2026/27 teilweise korrekt. Der Papier-/Ausweisweg bleibt legal und bleibt. Die Wallet-Prüfung ist additiv; mit den deutschen Wallets ab 02.01.2027 kommt die erste Nutzerwelle von selbst. |
| „Ist das rechtlich anerkannt?" | eIDAS 2 und die EUDI-Wallet sind EU-Recht. Wir behaupten keine Zertifizierung (Stand Nov. 2026 hat kein Mitgliedstaat eine zertifizierte Wallet); wir zeigen Prüfnachweis und Architektur. |
| „Was kostet das?" | Preismodell in Arbeit (#374), Zielkorridor deutlich unter 0,15 USD pro Check. Konkrete Preise erst im zweiten Gespräch. |
| „Datenschutz?" | Genau der Punkt: Beim Händler landet kein Geburtsdatum und kein Ausweisfoto, nur ein kryptografisches Ja/Nein mit Nachweis. |
| „Unsere Fahrer brauchen das nicht, wir verkaufen kaum Alkohol." | Dann ist der Checkout-Prüfschritt der kleinere Test. Falls gar keine altersbeschränkten Waren: kein Lead, offen sagen (Kit-Regel: offen sagen, wenn ein Audit jetzt nichts bringt). |

---

## Do's & Don'ts

- Nur Demo-Daten (DEMO_MODE). Keine Zertifizierungs-, Compliance- oder Produktionszusagen.
- Im Erstgespräch nicht verhandeln (Kit, Abschnitt D).
- Scorecard direkt danach privat ausfüllen (Kit, Abschnitt 9); niemals ausgefüllte Scorecards ins Repo.
- Nach dem Gespräch zählen: eine abgeschlossene Demo = ein Interview, sofern die Pflichtfelder beantwortet sind (Kit, Abschnitt 10).

---

## Verweise

- [#380](https://github.com/Late-bloomer420/miTch/issues/380) Pilot-Entscheidung Alterhandel
- [#372](https://github.com/Late-bloomer420/miTch/issues/372) Wallet-Readiness-Audit (Services-Wedge)
- [#374](https://github.com/Late-bloomer420/miTch/issues/374) Per-Check-Pricing
- [#326](https://github.com/Late-bloomer420/miTch/issues/326) IDV-Baseline-Vergleich
- [Business Case 33](https://github.com/Late-bloomer420/miTch/blob/master/docs/specs/33_Business_Case_01_Age_Verification.md) (Szenario und KPIs)
- [docs/DEMO_SCRIPT.md](https://github.com/Late-bloomer420/miTch/blob/master/docs/DEMO_SCRIPT.md) (technisches Setup)
- VeriCred PR #352 (QR-Verifikations-Flow)
