# Wallet-Readiness-Audit: Arbeitspaket für österreichische KMUs

> Arbeitspaket zu [Issue #372](https://github.com/Late-bloomer420/miTch/issues/372) (Services-Wedge, Q1 2027).
> Stand der Recherche: 11. Dezember 2026.

Dieses Paket enthält die Audit-Vorlage (das, was der Kunde am Ende bekommt) und die Outreach-E-Mail (das, womit du das Gespräch startest).

---

## Teil 1: Die Audit-Vorlage

### Deckblatt

> **Wallet-Readiness-Audit für [Firma]**
> Erstellt am [Datum] von Jonas Meyer
> Geltungsbereich: [Standorte / Online-Services / Prozesse]
> Nächste Review: [Datum + 3 Monate] — die Rechtsakte ändern sich laufend.

### 1. Pflicht-Check (2 Seiten)

Die zentrale Frage ist nicht "Haben wir eine Wallet?", sondern "Müssen wir eine akzeptieren — und wann?"

| Prüfpunkt | Frage | Ergebnis |
| --- | --- | --- |
| Sektor | Gehört das Unternehmen zu den Art. 5f(2)-Sektoren (Banken, Energie, Verkehr, Gesundheit, Telekom) oder ist es eine sehr große Online-Plattform (> 45 Mio. EU-Nutzer)? |  |
| Authentifizierungs-Pflicht | Ist das Unternehmen gesetzlich oder vertraglich verpflichtet, starke Nutzerauthentifizierung zu verwenden? |  |
| Größe | **Achtung, oft übersehen:** Kleinst- und kleine Unternehmen sind von der Akzeptanzpflicht ausgenommen. Mittelständische Kunden stehen oft daneben und wissen es nicht. |  |
| Termine | Öffentliche Stellen: ab 24.12.2026. Private Akteure der genannten Sektoren: spätestens 24.12.2027. AMLR (Geldwäsche-VO) gilt ab 10.07.2027 und akzeptiert eID auf Niveau "substanziell" oder "hoch". |  |
| Freiwilligkeit | Nutzung ist für Endkunden immer freiwillig; bestehende Kanäle müssen offen bleiben. Niemand muss die Wallet einführen — man muss sie nur annehmen können. |  |

### 2. Prozess-Scan (pro Prozess 1 Seite)

Für jeden relevanten Prozess (Check-in, Onboarding, Altersprüfung, Login, Vertragsabschluss, Zahlungsfreigabe):

- **Heute:** Welche Daten werden erhoben, wie gespeichert, wie lange aufbewahrt?
- **Wallet-tauglich:** Könnte der Nachweis per selektiver Offenlegung erbracht werden ("über 18" statt Geburtsdatum, "Identität bestätigt" statt Ausweiskopie)?
- **Beherbergung konkret (Meldegesetz 1991, RIS-Stand 23.10.2026):** Das Gästeverzeichnis ist für **jeden** Gast (Österreicher:in und Ausländer:in) Pflicht, binnen 24 Stunden, mit Unterschrift. Pflichtfelder: Vor- und Familienname, Geburtsdatum, Geschlecht, Staatsangehörigkeit, Herkunftsland, Adresse samt Postleitzahl. Bei ausländischen Gästen zusätzlich: Art, Nummer, Ausstellungsdatum und Ausstellungsbehörde des Reisedokuments. Aufbewahrung: **7 Jahre** (MeldeV § 16). Familienangehörige: nur Name + Geburtsdatum; Reisegruppen ab 8 Personen: Sammelliste über die Reiseleitung.
- **Wichtig, ehrlich einordnen:** Die Meldefelder selbst sind gesetzlich fix — hier kann keine Wallet "minimieren". Der Wert liegt (a) in der Automatisierung: Wallet-PID füllt das Gästeverzeichnis verifiziert statt abzutippen, (b) in der Übererhebung darüber hinaus (Reisepass-Fotokopien, Kennzeichen, Marketing-Daten), (c) bei ausländischen Gästen: Reisedokument-Daten als verifizierte Attribute statt Vorlage des physischen Dokuments.
- **Deutschland-Vergleich:** Seit 1.1.2025 ist die besondere Meldepflicht für deutsche Staatsbürger:innen abgeschafft (Bürokratieentlastungsgesetz IV); ausländische Gäste füllen weiterhin einen Meldeschein (1 Jahr Aufbewahrung). Wer AT/DE-Prozesse betreibt, hat zwei unterschiedliche Register zu führen — ein Wallet-Prozess kann beide bedienen.
- **Gäste-Realität 2027:** Ausländische Kund:innen bringen bereits Wallets mit. Dänemark (AltID, live seit Juni 2026), Italien (IT-Wallet, 10,1 Mio. Aktivierungen), Frankreich (France Identité) sind heute aktiv; Deutschland startet am 2. Januar 2027 mit rund 40 Partnern. Österreich folgt voraussichtlich im Sommer 2027 (QR-Login, Altersnachweis in der ID-Austria-App).
- **Aufwand:** Klein (API-Integration), mittel (Prozessumbau) oder groß (Systemwechsel)?

### 3. Daten-Minimierungs-Bilanz (1 Seite)

- Wo werden heute mehr Daten erhoben als nötig? (Jede überflüssige Ausweiskopie ist ein DSGVO-Risiko, das ab 2027 vermeidbar wird.)
- **Grenze ehrlich benennen:** Gesetzlich vorgeschriebene Felder (z. B. Gästeverzeichnis nach Meldegesetz) sind von der Minimierung ausgenommen. Die Bilanz misst die **Differenz** zwischen rechtlichem Minimum und tatsächlicher Erhebung — das ist der echte Hebel.
- Welche Speicherfristen laufen Gefahr, mit der selektiven Offenlegung obsolet zu werden? (Achtung: Die 7-Jahre-Frist des Gästeverzeichnisses bleibt, egal wie die Daten erhoben wurden.)
- Konkrete Einsparung: Was kostet heute die physische Ausweisprüfung pro Vorgang (Zeit, Personal, Archivierung)?

### 4. Maßnahmen-Plan (1-2 Seiten)

Priorisierte Tabelle: Maßnahme, Aufwand (Tage), Kosten, Priorität, Zieltermin. Drei Kategorien:

1. **Jetzt sinnvoll (2027 Q1-Q2):** Sandbox-Tests mit dem deutschen d-you-Referenzcode (Open Source auf GitHub verfügbar) und dem EU-Referenz-Wallet; Prozessdesign für selektive Offenlegung.
2. **Mit dem österreichischen Rollout (Sommer 2027):** ID-Austria-Anbindung, QR-Login, Altersnachweis.
3. **Spätestens zur Pflicht (24.12.2027):** Vollständige Akzeptanzfähigkeit, falls das Unternehmen unter Art. 5f(2) fällt.

### Anhang: Quellen für den Kunden

- Verordnung (EU) 2024/1183 (eIDAS 2) und Durchführungsrechtsakte
- Offizielle d-you-Projektseite: https://eudi-wallet.gov.de
- EU-Referenzimplementierung: https://github.com/eu-digital-identity-wallet
- ID-Austria / eAusweise: https://www.oesterreich.gv.at

---

## Teil 2: Outreach-E-Mail (Deutsch)

**Betreff:** Digitale Identität 2027 — betrifft das auch Sie? (30 Minuten, kostenlos)

> Guten Tag [Name],
>
> ab Sommer 2027 bekommt die ID-Austria-App EU-Funktionen: QR-Login und digitalen Altersnachweis. Spätestens Ende 2027 müssen Unternehmen bestimmter Sektoren die europäische digitale Brieftasche (EUDI Wallet) akzeptieren — und Ihre Kund:innen aus Deutschland bringen sie ab dem 2. Januar 2027 bereits mit.
>
> Was das konkret für [Firma] bedeutet, ist in 30 Minuten geklärt. Wir gehen mit Ihnen drei Fragen durch:
>
> 1. **Trifft Sie die Akzeptanzpflicht überhaupt?** (Viele Unternehmen sind ausgenommen — viele unterschätzen sie auch.)
> 2. **Wo fragen Sie heute mehr Daten ab, als Sie brauchen?** Jede Ausweiskopie ist ein Risiko, das 2027 vermeidbar wird.
> 3. **Was kostet es, früh dabei zu sein — und was kostet es, es zu verpassen?**
>
> Wir bauen die zugrunde liegende Technologie selbst und wissen nicht nur, was 2027 kommt, sondern implementieren es heute. Das Erstgespräch ist kostenlos; wenn ein vertieftes Audit für Sie jetzt nichts bringt, sagen wir Ihnen das offen.
>
> Freundliche Grüße
> Jonas Meyer

---

## Recherche-Stand (für die eigene Vorbereitung, nicht für den Kunden)

- **Noch keine zertifizierte EUDI Wallet irgendeines Mitgliedstaats** (Stand Nov 2026); die Kommission hat noch keine Liste veröffentlicht. Produktion: Dänemark (AltID), Italien (IT-Wallet), Frankreich; ~8 öffentliche Piloten, ~22 geschlossene Piloten/LSPs.
- **Deutschland:** d-you startet 2. Januar 2027 mit ~40 Partnern; Quellcode öffentlich (GitHub-Organisation german-national-wallet); Sandbox für Unternehmen offen.
- **Österreich:** Pilotstufe; ID Austria wird 2027 in der bestehenden App zur EUDI Wallet ausgebaut (BRZ als Betreiber, A-SIT-Referenz-Wallet Valera); QR-Login und Altersnachweis ab Sommer 2027; Interoperabilität mit anderen EU-Wallets laut Opposition erst Q1 2027.
- **Wettbewerbs-Preispunkt:** Didit kündigt EUDI-Wallet-Verifizierung bei 0,15 USD pro Check an. Das ist die Referenz, unter der das VeriCred-Verifier-API (#374) liegen oder differenzieren muss.
- **Offene Middleware als Konkurrenz im Services-Markt:** EUDIPLO (Linux Foundation Decentralized Trust) — Open-Source-Self-Hosting für Wallet-Integration. Argument dagegen: es erlöst niemanden vom Pflicht-Check und Prozessdesign.
