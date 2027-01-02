# miTch — Jahresend-Stand 2026: Demo-Freeze und offene Belege

## Nachtrag — 02.01.2027 (Deployment von `57f7c65`)

Beide Läufe wurden am 01.01.2027 um 20:40/20:41 MEZ von Hand auf `57f7c65d` gestartet.

- **Worker:** [Lauf #2](https://github.com/Late-bloomer420/miTch/actions/runs/53189461443) erfolgreich, auch die Live-Prüfung. `/health` meldete am 02.01. Tag `57f7c65d` und Version `7e01813f-4160-4de2-ae86-fe41c37d242e`.
- **Wallet:** [Lauf #4](https://github.com/Late-bloomer420/miTch/actions/runs/53189414529) insgesamt fehlgeschlagen. Der Upload zu Cloudflare Pages war erfolgreich; danach scheiterte die Live-Prüfung, weil `/assets/index-D2pykLPu.js` rund eine Sekunde später noch als `text/html` ausgeliefert wurde. Die Sicherheits-Header der Startseite hatte die Prüfung da bereits bestanden. Am 02.01. lieferte dieselbe URL JavaScript; der Dateiname entspricht dem lokalen Build von `57f7c65`.
- **Ursache (Schlussfolgerung, nicht von Cloudflare bestätigt):** Verzögerung beim Verteilen der neuen Datei. Die Prüfung wiederholte nur den Abruf der Startseite, nicht den der Skriptdatei. Sie wartet jetzt begrenzt (höchstens 10 Versuche im Abstand von 3 s) und schlägt bei dauerhaft falschem Typ weiterhin fehl.

**Nicht belegt:** ein vollständig grüner Wallet-Lauf, `nosniff` auf der ausgelieferten Skriptdatei, iPhone-Scan und 7-Minuten-Durchlauf. Kein Tag gesetzt.

## Nachtrag — 31.12.2026 (neuer Freeze-Kandidat `57f7c65`)

**Kandidat:** [`57f7c65d`](https://github.com/Late-bloomer420/miTch/commit/57f7c65d0fbd962ecbcf5a842ae95a0a8a5f59c2) statt `dcdfd6e6`. Beide Deploy-Workflows checken den Master-Stand zum Zeitpunkt des Starts aus. Ein älterer Kandidat würde also nicht ausgeliefert. Tag weiterhin nicht gesetzt, kein Deployment von Worker oder Wallet, keine Produktionsfreigabe.

**Unterschied `dcdfd6e6` → `57f7c65`:** ein Commit; nur `CHANGELOG.md`, `package.json` und `pnpm-lock.yaml` (js-yaml, hono, minimatch auf gepatchte Versionen). Aus beiden Ständen lokal gebaut sind das Worker-Bundle (`dist/worker.js`, SHA256 `fd3c33665ed8af34fe5e5bf060e08a2ef611ff1753ec31fa3267ca329abbe301`) und der Wallet-Build mit den URLs aus `deploy-wallet.yml` byte-identisch. Das ist ein lokaler Vergleich, kein Nachweis des später ausgelieferten Artefakts.

**Lokal auf `57f7c65`** (frischer Checkout, frozen install, pnpm 10.34.9, Build und Tests ohne Turbo-Cache, synthetische Daten):

| Prüfung | Ergebnis |
|---|---|
| Build | 32/32 Tasks |
| Tests | 50/50 Tasks; 2.834 Vitest bestanden, 1 übersprungen; Worker 41/41 |
| Lint | 14/14 Tasks, 0 Fehler, 7 Warnungen |
| Website-Regression | 19/19 |
| Lokaler Browser-Smoke (`pnpm demo` + `demo:smoke`, Chromium, virtueller Passkey) | bestanden |
| Browser-Tests der Demo-Seite | 9/9; Testdatei aus #422 (`26197bc2`, nicht auf master), simulierter Worker, nur der Browser-Pfad lokal angepasst |
| Dependency-Audit | high/critical 0; 3 moderate und 1 low, alle `glob`; `--prod` 0 |

**GitHub auf `57f7c65`:** [CI #1329](https://github.com/Late-bloomer420/miTch/actions/runs/52868324440), [Security #1310](https://github.com/Late-bloomer420/miTch/actions/runs/52868324468), [Container #311](https://github.com/Late-bloomer420/miTch/actions/runs/52868324485) und [Pages #346](https://github.com/Late-bloomer420/miTch/actions/runs/52868743920) erfolgreich.

**Weiterhin offen:** Worker- und Wallet-Deployment, gehosteter QR-Handoff mit physischer iPhone-Kamera, 7-Minuten-Durchlauf mit 125 % Zoom, vollständiges License-/Package-Gate. Jeder weitere Merge vor dem Deployment verschiebt den Kandidaten erneut; dann sind Unterschied und betroffene Prüfungen neu zu belegen.

## Nachtrag — 30.12.2026, 14:48 MEZ (Review und Merge-Entscheidung)

Die nachfolgende Erstaufnahme auf `d9d7b343` bleibt ein historischer, separat abgegrenzter Nachweis, kein Test des neueren Kandidaten.

- **#433**: Owner-Entscheidung Apache-2.0 für projekt-eigene Lizenzangaben; [PR-Head 503fde5c, CI](https://github.com/Late-bloomer420/miTch/actions/runs/52754436951), [Security](https://github.com/Late-bloomer420/miTch/actions/runs/52754437003), [Container](https://github.com/Late-bloomer420/miTch/actions/runs/52754436920) erfolgreich, gemergt als [b82360ad](https://github.com/Late-bloomer420/miTch/commit/b82360adee2126789cad9d6b97d0e4291f57bbf1). Drittcode, insbesondere QR-Bibliothek unter MIT, bleibt unter seiner eigenen Lizenz. Dies löst den dokumentierten Projektwiderspruch, nicht das vollständige License-/Package-Gate.
- **#431**: [PR-Head a8b989c4, CI](https://github.com/Late-bloomer420/miTch/actions/runs/52711307395), [Security](https://github.com/Late-bloomer420/miTch/actions/runs/52711307404), [Container](https://github.com/Late-bloomer420/miTch/actions/runs/52711307446) erfolgreich; gemergt als [a9cc321d](https://github.com/Late-bloomer420/miTch/commit/a9cc321d5901963d9e0b58301d753cc227dedb71). Der Fix betrifft nur den synthetischen öffentlichen Worker-Pfad. Keine neue Worker-Auslieferung damit belegt.
- **#432**: [QR-Lizenz-Staging separat nachgewiesen](https://github.com/Late-bloomer420/miTch/pull/432#issuecomment-8217625826) auf dc9d59f; die dortigen [CI](https://github.com/Late-bloomer420/miTch/actions/runs/52728857483), [Security](https://github.com/Late-bloomer420/miTch/actions/runs/52728857411), [Container](https://github.com/Late-bloomer420/miTch/actions/runs/52728857340) sind erfolgreich. Neuer Merge-Kandidat berücksichtigt beide Master-Merges und ergänzt das Pages-Artefakt um Root-LICENSE und Projekt-NOTICE; neue CI für den neuen Head erforderlich.
- **Browser:** Laut ergänzendem Owner-/Kalenderbericht vom 30.12. wurde der lokale Browser-Smoke auf `d9d7b343` nachgeholt, 9/9 Browserfälle aus #422 mit simuliertem Worker bestanden. Berichtete Evidenz, keine eigene Wiederholung dieses Laufs, kein aktueller physischer iPhone-Scan und kein vollständiger gehosteter Dry-Run.
- **Worker:** Quellcode-Vergleich zwischen [3f5fbfad und d9d7b343](https://github.com/Late-bloomer420/miTch/compare/3f5fbfad1f1c886ab49496536ab53f74b8e146af...d9d7b343dfa599c20a8dee2d755943d182b30bb7): unter deploy/cloudflare-worker nur README geändert, keine Änderung an src/packages/connect; Lockfile geändert. Das stützt die gemeldete Codegleichheit des *vorherigen* Freeze-Stands, nicht die Identität des gebauten Artefakts oder den Rollout von #431. Wallet-Deployment laut Owner zuletzt 13.12.; aktuelle gehostete End-to-End-Abnahme weiterhin offen.

**Nächster technischer Schritt (aktualisiert):** am 02.01.2027, 10:00–12:30 MEZ, nach den drei Merges und den Checks auf dem neuen Master Worker und Wallet koordiniert deployen; Pages kann bereits automatisch nach erfolgreicher Master-Push-CI deployen. Revisionen und tatsächliche Deployment-Ergebnisse getrennt belegen, synthetischen QR-Handoff mit physischer iPhone-Kamera und vollständigen 7-Minuten-Dry-Run (125 % Zoom, sichtbare Negativfälle) prüfen. Tag nur bei vollständigem Gate-PASS. Kein Tag am 30.12.; keine Produktionsfreigabe. Der externe VeriCred-/IETF-Widerrufspfad #400 sowie #414/#415 bleiben offen, aber bis nach diesem Freeze/Dry-Run geparkt, nicht der unmittelbare nächste Arbeitsschritt. Übergabetest-Vorbereitung 15.01.; keine Käufer-/Pilot-Evidenz aus einem Kalendereintrag.

---

## Erstaufnahme — 30.12.2026 morgens

**Stand:** 30.12.2026 (MEZ). **Freeze-Kandidat:** `d9d7b343dfa599c20a8dee2d755943d182b30bb7` (master, #340). **Tag: nicht gesetzt.** Keine Produktionsfreigabe. Die unten aufgeführten Gates sind nicht vollständig bestanden; der Quellcode-Kandidat bleibt unverändert. Dieses Dokument ist ein datierter QA-Abgleich, keine Zertifizierung.

## Revisionen und Beleggrenzen

| Oberfläche | Nachweis |
|---|---|
| master | [d9d7b343](https://github.com/Late-bloomer420/miTch/commit/d9d7b343dfa599c20a8dee2d755943d182b30bb7), am 30.12. erneut gelesen, unverändert seit #340 am 23.12. |
| GitHub Actions | [CI #1281](https://github.com/Late-bloomer420/miTch/actions/runs/51336048784), [Security #1253](https://github.com/Late-bloomer420/miTch/actions/runs/51336049041), [Container #263](https://github.com/Late-bloomer420/miTch/actions/runs/51336048973), auf exakt diesem SHA am 23.12. erfolgreich; heute erneut gelesen, nicht heute erneut ausgeführt. |
| GitHub Pages | [Deploy #342, Run 51336676084](https://github.com/Late-bloomer420/miTch/actions/runs/51336676084), Job 158597239102, Checkout und Pages-Build-Version exakt d9d7b343; historischer Deployment-Erfolg am 23.12., Startseite am 30.12. live geladen. |
| Worker | [Live /health](https://askmi-live-api.askmi.workers.dev/health) am 30.12.: `3f5fbfad1f1c886ab49496536ab53f74b8e146af`, Deployment vom 13.12., mock issuer. Nicht master und nicht neuer Fix. |
| Wallet | [https://askmi-wallet.pages.dev/](https://askmi-wallet.pages.dev/) lädt, Asset `/assets/index-4k7PAbcm.js`; kein öffentlich sichtbarer Commit-Nachweis. |

## Was die öffentliche Demo zeigt

Fiktive Testdaten, live Browser-UI am 30.12. um ca. 09:19 MEZ, **Direct Browser Wallet Simulation gegen echten Edge-Verifier** (kein physischer Gerätewechsel, keine Netzwerk-Payload-Aufzeichnung):

| Fall | UI / HTTP | Verifier gemeldete Claim-Namen |
|---|---|---|
| 18+ | CONFIRMED, 200 | age_over_18 |
| Unter 18 | NOT_ELIGIBLE / POLICY_DENIED, 403 | keine gemeldet |
| Widerruf-Preset | UNVERIFIABLE / POLICY_DENIED, 403 | keine gemeldet |
| Abbruch | CANCELLED / USER_CANCELLED, 200; UI meldet keine Präsentation | keine gemeldet |

Die UI zeigte das QR-Bild, einen Link zur gehosteten Wallet sowie den Wartezustand; Abbruch beendete das lokale Polling. Der externe Wallet-Handoff, physische iPhone-Kamera und allfälliger installierter PWA-Modus waren nicht Teil dieses aktuellen Laufs. Das redigierte Testprotokoll ist klickbar und zeigt test/outcome/httpStatus/reportedClaims, ist aber kein vollständiger Payload-/JWE-/Wallet-Audit-Inspektor. Die illustrative Audit-Liste zeigte den Ablauf und ausdrücklich simulierte Freigabe und Cleanup; Reset All setzte die Illustration zurück. Kein Nachweis der Löschung beim Empfänger. Eine klickbare erste E-Rezept-Einlösung und sichtbare Ablehnung der zweiten Einlösung wurden nicht gefunden; im Skript ist der Fallback aktiv. Keine physische Gerätebiometrie; Browser meldete keinen Platform-Authenticator. Kein 125-%-Zoom- oder gemessener 7-Minuten-Durchlauf.

**Zwei getrennte Alterspfade:** Das ältere Referenzprofil übermittelte das numerische Alter (im Quellcode geprüft, nicht live). Im öffentlichen QR-Browsertest vom 19.12.2026 wurde fachlich nur `age_over_18` übertragen; technische Kennungen wurden übertragen. [QA-Bericht](https://github.com/Late-bloomer420/miTch/blob/70a1a10/docs/qa/MERCHANT_QR_BROWSER_2026-12-19.md): `70a1a10` ist der Bericht-Commit, nicht der Stand des live getesteten Workers. Die heutige UI-Beobachtung ist ein anderer Test; sie belegt nicht unabhängig die tatsächlichen Netzwerk-Payloads. Signierter Boolean eines Demo-Issuers ist kein ZK-Prädikat, amtlicher Nachweis oder Unlinkability-Beleg.

## Korrekturen und offene Integration

- [Worker-Fix #431](https://github.com/Late-bloomer420/miTch/pull/431), head `a8b989c410d32daf293c6f7962953359b6d45c92`: lokal auf d9d7b343 vorbereitet und als eigener Draft veröffentlicht, nicht gemerged/deployt. Der verpflichtende Revocation-Check aus Connect wird im eingebetteten Worker-Profil durchgesetzt; synthetische gültige Fixtures erhalten eine gültige Statusreferenz. Alte Demo-Credentials ohne Statusreferenz benötigen Neuausstellung. Kein neuer externer Statuslisten-Parser. Separater Node 22.24.0/pnpm 10.34.9 Frozen-Install; Dependency-Build, Connect **66/66**, Worker Typecheck und **41/41** Standard-Worker-Tests erfolgreich; unabhängige statische Diff-Prüfung ohne neuen P0/P1/medium-Befund (keine unabhängige Testausführung); `git diff --check` sauber. Alle sechs Remote-Blobs mit den lokal geprüften Dateien abgeglichen. Local diff SHA256 `16661d7cd4259eaf77fdc8859a3d195cd29889962db7415d38e34be3a8aa9b30`. Log SHA256 `c950f01c6c90e81731299ce24ca0c4f8c5a13a0dcee2055e5b7d7aa50d853099`. Nicht als auf master oder live behoben bewerten.
- [#400](https://github.com/Late-bloomer420/miTch/issues/400) weiterhin offen: miTch auf d9d7b343 verwendet Legacy StatusList2021 (`credentialSubject.encodedList`, kein Inflate im Prüfer, MSB-first). [VeriCred main 6c2dcaf](https://github.com/askmi-dev/vericred/blob/6c2dcaf268149d319d7c1287fd01a22d237d963b/src/revocation/statuslist.ts#L149-L154) hat IETF Token Status List, ZLIB und LSB-first. Keine gepaarte erfolgreiche Ausgabe → ALLOW → Widerruf → DENY nachgewiesen. #342 gilt für seinen geprüften generischen OID4VP-Pfad; der oben separat korrigierte öffentliche Worker ist nicht automatisch abgedeckt.
- [#414](https://github.com/Late-bloomer420/miTch/pull/414) (7b664cd, [historische CI](https://github.com/Late-bloomer420/miTch/actions/runs/50777753634)) dokumentiert isolierte Proxy- und Formatvergleiche; [#415](https://github.com/Late-bloomer420/miTch/pull/415) (f50915e, [historische CI](https://github.com/Late-bloomer420/miTch/actions/runs/50780186883)) begrenzt Cache durch signierte exp/ttl. Beide Draft, nicht master. Öffentlicher eingebetteter Demo-Statuscheck ruft keinen externen Issuer zur Widerrufsprüfung auf; kein Nachweis dynamischer externer Revocation, IP-Anonymität oder Infrastruktur-Logfreiheit. Für externe Liste positive/negative Bitordnungs- und Inflate-Testvektoren, Cache/Staleness und E2E getrennt nachweisen.
- #427 Dependency-Fix bereits über #340 auf master: parse5 8.1.1 in package.json / pnpm-lock.yaml; historisches Audit-Gate auf d9d7b343 bestanden. Kein zweiter Merge erforderlich. PR offen, als redundant schließen empfohlen.
- Doku in diesem Draft: README, 7-Minuten-Skript (Zielzeit, keine gemessene Zeit) und QA-Review-Korrektur. [Owner-Entscheidung](https://github.com/Late-bloomer420/miTch/pull/340#issuecomment-7993144925) präzisiert: Entire Code Review/Slop auf d613b99 abgebrochen, auf 3258fbb beendet ohne neue Findings, sieben frühere offen, Entire Gates fehlgeschlagen; Security und Privacy Guardian liefen nicht. Keine Produktionsfreigabe.

**Remote CI auf #431:** Nach Erstellung am 30.12. [CI #1290](https://github.com/Late-bloomer420/miTch/actions/runs/52711307395), [Security #1262](https://github.com/Late-bloomer420/miTch/actions/runs/52711307404) und [Container #272](https://github.com/Late-bloomer420/miTch/actions/runs/52711307446) erfolgreich auf dem genannten Draft-Head. Keine Aussage über Merge- oder Deployment-Stand.

## Gates gegen den unveränderten Kandidaten

Frischer isolierter Checkout von `d9d7b343` am 30.12., Node 22.24.0, pnpm 10.34.9, synthetische Daten. Keine Wiederverwendung einer alten Arbeitskopie; keine Änderung an master. Lokale Läufe sind keine GitHub-Action-Runnumbers; die historischen Pipeline-Nachweise sind oben separat verlinkt.

| Gate | Ergebnis und konkrete Evidenz |
|---|---|
| Clean-Install-Smoke | **Teilweise, nicht bestanden als Gesamtgate**: `pnpm install --frozen-lockfile`: Exit 0, 38 workspace projects, 474 dependencies, 1m52.5s, Lockfile unverändert. `pnpm build`: 32/32 Tasks, 0 cached, 21.42s. `pnpm demo` im Sandbox-Kontext blockiert durch tsx IPC EPERM; alternativer Start aus kompilierten Services und Vite-Frontends im Testmodus: vier HTTP-200-Antworten (Issuer/Verifier health, Demo/Wallet). Lokaler Browser-Core-Flow nicht verifiziert: Chromium Wrapper ohne Binary; offizieller Playwright-Download HTTP 403. Kein Ersatz durch Aufweichen der Umgebung. |
| Privacy | **Teilweise**: heutige oben protokollierte UI, Quellcode prüft genau einen Boolean vor Signatur/POST, Dec19 scoped QA; kein aktueller Netzwerk-Payload- oder Hosting-/Retention-Nachweis. |
| Security | **Teilweise / offen**: `pnpm test` 50/50 Tasks, 17 gecachte Build-Tasks, 31 Vitest-Gruppen 2.834 bestandene Tests plus Worker 40/40; Wallet 397, Policy Engine 350, Shared Crypto 351, Verifier Backend 296, Connect 66, Revocation-Statuslist 34. `pnpm lint`: 14/14 Tasks, 0 Fehler, 7 Warnungen. Lokale leere POSTs `/present` und `/oid4vp-present` jeweils HTTP400 `MISSING_SESSION_ID`. Der bekannte Demo-Revocation-Vertragsfehler bleibt auf master; #431 fixiert den isolierten Teil im Draft. #422 nicht auf master; E2E nicht neu ausgeführt. |
| Dependency-Audit | **Bestanden im Scope high/critical**: `pnpm audit --json` und `--prod`, Repository-Audit-Gate Exit 0; critical=0, high=0, zwei niedrigere Befunde (hono low GHSA-fchq-xxfc-3c5m auch production; minimatch moderate GHSA-p9q2-3w37-w9wr nicht production). Log SHA256 `46e08383427c0ac7701ac5584e405ec945ff239909d68566aa013e2c6d9d0fbf`. |
| License / Package | **Offen**: `pnpm licenses list --json` Exit 0, 413 Einträge / 11 Lizenzklassen, keine Unknown; zwei MPL-2.0 lightningcss/linux binary. Root LICENSE Apache-2.0, docs/context/NOTICE nennt widersprüchlich MIT; 38 aktive Manifeste (34 ohne license, 3 MIT, 1 UNLICENSED; private Pakete nicht automatisch fehlerhaft). Zugehörigkeit und beabsichtigte Veröffentlichung prüfen. Vendorte qrcode-Datei nennt v2.0.4 und MIT nur im Kurzheader; vollständiger [Upstream-Lizenztext js2.0.4](https://github.com/kazuhikoarase/qrcode-generator/blob/js2.0.4/LICENSE) wurde in diesem Draft neben die Datei gelegt, keine Änderung des JS oder Behauptung byteidentischer Provenienz. Distribution und übrige Lizenzzuordnung bleiben offen. Inventar SHA256 `f5cbef937ebc4f7c563590bfeb7be32f9944335feaabadc51f4a068fa70b656f`. |
| Usability | **Offen**: vier Fälle der Live-UI und illustrative Liste/Reset beobachtet; kein nachgewiesener 125%-Zoom, 7-Minuten-Abnahmelauf, echtes WebAuthn, Double-Spend oder iPhone-Scan auf der aktuellen Revision. |
| CI (historisch) | 23.12. [CI #1281](https://github.com/Late-bloomer420/miTch/actions/runs/51336048784), Security und Container grün auf d9d7b343, erneut lesend geprüft. Kein aktuelles remote full rerun. |
| Pages (historisch + live) | [Deploy #342](https://github.com/Late-bloomer420/miTch/actions/runs/51336676084) d9d7b343; URL live 30.12., Worker und Wallet getrennt. |

Sanitisierte Logauszüge und SHA256 der lokalen Originale (keine rohen Nachweise, Session-IDs, Credentials oder Geheimnisse veröffentlicht):

- install: `Done in 1m 52.5s using pnpm v10.34.9`, `17262f423245487792c7bf9c2c455caf6e9f4d4cee4185a2f719bd28bbfb2f8a`
- build: `32 successful, 32 total`, `279321fe560027d33057f296357b93795a2805a66fd6599f72d6af20af2ced0c`
- HTTP boot: `db5cde44aadff5c144496d8371f0a0f34be7ce3f880b0ac06d25198674cfcad3`
- empty POSTs: `2356dd5bd6ade3c45a35cf51cc9063772a489e09fa7830b7da88c3c935f6c0bf`
- Browser-Smoke-Umgebungsfehler: `30236c7e5e49f990ed662819a8516d0113435aa84cca84bffef04782bcc76d60`
- `pnpm test`: `2bdb50e6803e6bbb48d16f7fcb6d8c5d53a86118d32c530185973a876a1e8709`
- `pnpm lint`: `8faccaf04ce6f7d0254c740c50826c9949779623c021aa9f71d1975b881ea380`

Zusätzliche frische Checks: Rebrand-/Archived-Imports-/Capabilities-Guards Exit 0 (24 Capability-Einträge); Website-Regression `node --test site/tests/*.test.mjs` 19/19, Log SHA256 `4473c8a82d15ae5b4121ee9e43dd1a8914af0ad00fe98e5cae07eb9752be64c8`. Keine vollständige browserbasierte Gate-Ausführung.

## Kalender-Abgleich und Q1 2027

| Aufgabe | Status zum Stichtag / Belegart |
|---|---|
| 1 Proxy | **ERLEDIGT – im Code geprüft**: öffentlicher Einstieg nutzt die Connect-Worker-Routen; #414 historischer isolierter Test, kein neuer externer Verifierpfad. |
| 2 OAuth Status List | **OFFEN** – Formatkonflikt #400 besteht; #431 behebt einen beschränkten Demo-Vertragsfehler separat. |
| 3 OHTTP | **OFFEN** – Architekturentwurf [DECISION_003](https://github.com/Late-bloomer420/miTch/blob/d9d7b343/docs/03-architecture/decisions/DECISION_003_Revocation_Status.md), kein ausführbarer RFC 9458-Relaistest belegt. |
| 4 DC API | **OFFEN** – [Handover-Bibliothek](https://github.com/Late-bloomer420/miTch/blob/d9d7b343/src/packages/mdoc/src/handover.ts#L65-L80) und Testvektoren vorhanden (Code gelesen); aktiver Browserpfad Redirect/QR, kein getesteter DC-API-Aufruf/Origin-Binding gegen Phishing. |
| 5 Double-Spend | **OFFEN** – nicht klickbar belegt; Fallback statt erfundenem Ergebnis. |
| 6 Inspector | **OFFEN** – redigiertes Testprotokoll und illustrative Audit-Liste live gesehen, kein vollständiger Inspektor. |
| 7 Demo-Skript | **OFFEN** – in diesem Draft ehrlich neu formuliert; nicht gemergt, 7-Minuten-Slot nicht gemessen. Der separat benannte Entwurf vom 23.12. war in den zugänglichen Quellen nicht auffindbar. |
| 8 Dry-Run | **OFFEN** – aktueller Teil-Lauf oben protokolliert; kein vollständiger Protokoll-PASS. |
| 9 Account-Security | Separater privater Betriebscheck, kein öffentliches Detail oder Gate-PASS. |
| 10 Bugfixes aus dem 28./29.12. | **UNVERIFIZIERT** – damals keine neuen master-Merges oder zugänglich ausgefüllte Dry-Run-Reihe, heutige #431 separat. |
| 11 Doku | **OFFEN** – README, Skript, QA-Korrektur in diesem Draft überprüft, nicht auf master. |
| 12 Pages | **ERLEDIGT – belegt** zum historischen Deploy und heutiger Startseiten-Beobachtung; separate Worker/Wallet-Aussage beachten. |
| 13 Tag | **OFFEN** – bewusst nicht gesetzt, Gates nicht vollständig. |
| 14 Live-Demo | **OFFEN** im vollständigen Scope – vier synthetische Browser-UI-Ergebnisse verifiziert, aktueller vollständiger Wallet-Handoff offen. |
| 15 Jahresend-Stand | **ERLEDIGT – belegt als vorliegender QA-Bericht**, kein Freeze- oder Release-PASS. |
| 16 RC-Gates | **OFFEN** – Teilnachweise, siehe Tabelle. |
| 17 iPhone | **OFFEN** – kein neuer datierter physischer Kamera-Beleg zur jeweiligen Revision. |
| 18 #314 | **OFFEN** – Draft, aktuell mergeable/behind (17 Commits hinter master), frühere Konfliktangabe nicht aktuell bestätigt; Rebase/Review nach Freeze. |
| 19 Stack und übrige PRs | **OFFEN** – #352/#362/#383/#425 27 Commits hinter master, #352 nicht mergeable, Stack-Basis abgleichen. #408/#409/#410 nach Freeze beurteilen. #416–#419/#421 neue Features nicht im Freeze. #422 Draft, aktueller Head 3a19636; [historischer Browser-Testlauf](https://github.com/Late-bloomer420/miTch/actions/runs/50778488008) mit 9/9 Mock-Worker-Tests, nicht aktuelle Live-Evidenz; auf master fehlt das test:site:browser-Skript. |
| 20 GitHub-Abschluss | **ERLEDIGT als dieser Release-/QA-Draft** – kein Tag, Merge oder Deployment. |

**Was simuliert bleibt:** Proximity-Transport mit konstantem Transcript; Online-mDoc-Key-Validierung lokal statt Verifier-DeviceAuth. Synthetische Holder, keine Production-Freigabe. OHTTP-Relay nicht nachgewiesen; DC API nur Library-Bausteine. [#348](https://github.com/Late-bloomer420/miTch/issues/348), [#428](https://github.com/Late-bloomer420/miTch/issues/428), [#429](https://github.com/Late-bloomer420/miTch/issues/429) und ADR-001-Linkability bleiben offen; #430 ist eine separate, nicht gemergte Teilkorrektur. Keine Aussage über private Findings; keine Änderung der bisherigen Freigabegrenze.

**Nächster technischer Schritt (historischer Vorschlag der Erstaufnahme):** #431 auf exaktem Head reviewen, CI und unabhängigen Scope-Test abgleichen; kein Merge/Deploy aufgrund dieser Teilnachweise allein. Externe Liste getrennt interoperabel machen und gepaarten synthetischen Ausstellungs-/Widerrufs-Lauf dokumentieren. Danach vollständige Gates auf dem tatsächlich gewählten Kandidaten wiederholen, inklusive getrennt gepinnter Worker/Wallet/Pages-Revisionen. Erst danach Tag entscheiden. Siehe aktualisierten Nachtrag oben für die gültige Reihenfolge und die Parkentscheidung.

**Richtung:** Datenflüsse sichtbar machen statt mehr personenbezogene Daten verteilen. Nächster Produktschritt: Übergabetest an genau einer echten Übergabesituation (18+-Nachweis einer konkreten Bestellung zuordnen, mit fiktiven Nachweisen; Schritte getrennt für Kund:in, Personal und Support zählen). Ohne nachweislich entfallenen Schritt wird die Integration nicht nachgebaut. Leitfrage für Liste und Graph: Wer fragte was, was ging tatsächlich raus, und was wissen wir danach nicht? Die Liste muss dieselbe Antwort geben.

Separate Zahlungsbereitschaft für einen Händlerbeleg ist nicht belegt; erst prüfen, welche konkrete Rückfrage oder welchen manuellen Nachweis ein Beleg ersetzt. Ein signierter Beleg bestätigt eine Entscheidung, **keine Löschung**. „SDK“ entscheidet nicht über die rechtliche Rolle: maßgeblich sind Betreiber, Datenverarbeitung und Mitbestimmung über Zwecke oder wesentliche Mittel am konkreten Einsatz ([EDPB-Leitlinien 07/2020](https://www.edpb.europa.eu/documents/guideline/guidelines-072020-on-the-concepts-of-controller-and-processor-in-the-gdpr_en)).
