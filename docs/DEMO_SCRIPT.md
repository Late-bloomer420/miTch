# miTch Live Demo Script (historisch)

> Dieses Skript beschreibt ältere lokale Szenarien und ist kein aktueller Testnachweis. Für die [öffentliche Demo](https://late-bloomer420.github.io/miTch/) und die Abgrenzung zum lokalen Referenzpfad siehe [README](../README.md#what-is-askmi).
**Zielgruppe:** Uni-Präsentation, technisch-informiertes Publikum
**Dauer:** 8–12 Min Demo + Fragen
**Setup-Zeit:** 5 Min vorher

---

## Voraussetzungen

```bash
# 1. Repo klonen und installieren
git clone https://github.com/Late-bloomer420/miTch.git
cd miTch
pnpm install

# 2. Alle Services starten (drei Terminals)
pnpm dev
# Startet parallel:
#   wallet-pwa      → http://localhost:5174
#   issuer-mock     → http://localhost:3005
#   verifier-demo   → http://localhost:3004

# 3. Sanity Check: Tests müssen grün sein
pnpm test
# Ergebnisse mit Revision und Testumfang dokumentieren; keine feste historische Sollzahl.

```

`pnpm demo` (also reached through `dev-demo.sh` and `dev-demo.ps1`) starts an isolated
demo on its own ports: verifier backend `3104`, store UI `5185`, demo wallet `5184`,
mock issuer `3005`. It exports
`CORS_ALLOWED_ORIGINS=http://localhost:5184,http://localhost:5185` and refuses to start
if one of those ports is taken. The demo wallet uses its own databases and passkey and
holds test credentials only. With the demo running, `pnpm demo:smoke` drives the Connect
flow in headless Chrome.

The scenarios below were written for the manually started services (`pnpm dev:wallet`,
`pnpm dev:verifier`), which keep the canonical ports `5174` (wallet), `5175` (optional
verifier UI) and `3004` (backend). The wallet dev server serves HTTPS with a self-signed
certificate by default (`ASKMI_DEV_HTTPS=0` switches it to HTTP), so for those export
`CORS_ALLOWED_ORIGINS=https://localhost:5174,http://localhost:5174,http://localhost:5175`
(or an intentionally restricted equivalent); other browser origins are rejected with HTTP 403.

**Browser:** Chrome/Firefox, DevTools offen auf Console-Tab.
**Port-Regel:** Die Wallet-Abnahme läuft auf `https://localhost:5174` (Zertifikatswarnung
einmal bestätigen; mit `ASKMI_DEV_HTTPS=0` auf `http://localhost:5174`). Wenn Vite auf
`5175` ausweicht, läuft noch ein alter Dev-Server auf `5174`; für Release-Abnahmen den
alten Prozess stoppen und die Wallet wieder auf `5174` starten.

---

## Szenario 1 — Liquor Store (Altersverifikation) 🍺

**Illustratives Szenario:** Alice kauft online Wein; der Shop fordert einen Altersnachweis. Welche Daten der Verifier sieht, hängt vom gewählten Profil ab.

### Schritte
1. Browser öffnen: `http://localhost:5174`
2. Wallet lädt — "Age Credential" ist bereits vorhanden (Gov Issuer)
3. Auf **"🍺 Liquor Store (18+)"** klicken
4. Policy Engine evaluiert — Consent Sheet erscheint
5. **Was der Zuschauer sieht:**
   - Grünes "Low Risk"-Banner
   - Claims-Anzeige prüfen. Der [historisch geprüfte lokale SD-JWT-Pfad](qa/ACTIVE_AGE_PROFILE_2026-10-25.md) übermittelte numerisches `age`; die öffentliche Demo übermittelt stattdessen den signierten Boolean.
6. **"✅ Approve Disclosure"** klicken
7. Die Verifier-Antwort und den offengelegten Claim für das ausgewählte Profil prüfen.

**Nicht aus der Anzeige ableiten:** Zero-Knowledge, Schlüsselvernichtung oder Unverknüpfbarkeit. [#171](https://github.com/Late-bloomer420/miTch/issues/171) verfolgt den separaten Single-use-Nachweis.

---

## Szenario 2 — Hospital Doctor Login (Multi-VC) 🏥

**Narrative:** "Dr. Weber will auf das Krankenhaus-System zugreifen. Er braucht: Altersverifikation + Berufsausweis (Arztlizenz)."

### Schritte
1. Auf **"🏥 Hospital (Doctor Login)"** klicken
2. Policy Engine: zwei Requirements → `PROMPT`
3. **Was der Zuschauer sieht:**
   - Gelbes "Medium Risk"-Banner
   - Zwei Credential-Gruppen: AgeCredential + EmploymentCredential
   - `⚠️ role`, `⚠️ licenseId` (raw claims — Arzt muss zustimmen)
4. **"✅ Approve Disclosure"** klicken
5. Beide VP Tokens werden separat signiert

**Talking Point:** "Minimal Disclosure — der Verifier bekommt nur role und licenseId, nicht das vollständige Arbeitsverhältnis."

---

## Szenario 3 — EHDS Emergency Room (Biometrie) 🚨

**Narrative:** "Alice ist bewusstlos in der Notaufnahme. Der Notarzt braucht ihre Blutgruppe und Allergien. SOFORT. Aber die Daten sind hochsensibel."

### Schritte
1. Auf **"🚨 EHDS Emergency (Break Glass)"** klicken
2. Policy Engine: `PROMPT + BIOMETRIC REQUIRED`
3. **Was der Zuschauer sieht:**
   - Rotes "High Risk"-Banner
   - `⚠️ bloodGroup`, `⚠️ allergies`, `⚠️ activeProblems`
   - Biometrie-Block: "High-sensitivity data. Confirm with fingerprint..."
4. **"👤 Verify Now"** klicken → WebAuthn-Dialog (Fingerprint/PIN)
5. Nach Bestätigung: **"✅ Approve Disclosure"** wird entsperrt
6. Console: `Presence proof: <signature-hash>`

**Talking Point:** "Layer 2 — biometrische Präsenzbestätigung ist kryptografisch an die DecisionID gebunden. Kein Replay möglich."

---

## Szenario 4 — Pharmacy ePrescription 💊

**Narrative:** "Alice holt ihr Amoxicillin ab. Die Apotheke braucht das Rezept — genau einmal verwendbar, max. 30 Tage alt."

### Schritte
1. Auf **"💊 Pharmacy (ePrescription)"** klicken
2. Policy Engine: Freshness-Check — Rezept 1 Tag alt → ALLOW
3. **Was der Zuschauer sieht:**
   - Grünes "Low Risk"-Banner
   - `⚠️ medication`, `⚠️ dosageInstruction`
4. Genehmigen
5. **DEMO EXTRA:** In DevTools: `prescriptionCredential(45)` — simuliert abgelaufenes Rezept
   - Ergebnis: `DENY` mit `CREDENTIAL_TOO_OLD`

**Talking Point:** "Freshness Gates — ein 6 Monate altes Rezept wird automatisch abgelehnt. Keine Logik im Frontend nötig — die Policy Engine entscheidet."

---

## Stress-Demo (Optional, 2 Min) ⚡

**"Was passiert bei einem Angriff?"**

1. **Veto-Test:** Im PolicyEditor `evil-tracker.com` zur Veto-Liste hinzufügen
   - Nächste Anfrage von diesem Verifier → sofortiges `DENY`
2. **Expired Challenge:** In Console `window.debugExpireChallenge()` aufrufen
   - WebAuthn Challenge läuft ab → `CHALLENGE_EXPIRED`
3. **1000 Pairwise DIDs:** Console-Eingabe:
   ```js
   // Zeigt dass alle DIDs unique sind — keine Clusterung
   console.time('1000 DIDs');
   const dids = new Set();
   for(let i=0; i<1000; i++) dids.add(`did:peer:0z${Math.random().toString(36).slice(2)}`);
   console.log('Unique:', dids.size); // 1000
   console.timeEnd('1000 DIDs');
   ```

---

## Troubleshooting

| Problem | Lösung |
|---|---|
| `EADDRINUSE` Port belegt | `pkill -f "vite\|tsx"` dann `pnpm dev` |
| Wallet zeigt "Locked" | Seite neu laden (Session Keys sind ephemeral) |
| WebAuthn nicht verfügbar | Sicherheitswarnung akzeptieren oder `localhost` verwenden |
| Tests rot | `pnpm install` → `pnpm test` |
| Biometrie-Dialog erscheint nicht | Chrome braucht HTTPS oder `localhost` |
| `did:peer resolution failed` | Ist erwartet für unbekannte DIDs — zeigt Fail-Closed |

---

## Kern-Botschaften für Rückfragen

- **"Wie unterscheidet sich das von OAuth?"** — OAuth schickt Identity-Token. miTch schickt nur kryptografischen Beweis. Der Verifier sieht nie eine persistente ID.
- **"Was wenn der Server die Logs auswertet?"** — Pairwise DIDs sind pro Session. Selbst wenn zwei Logs verglichen werden, sind die DIDs verschieden.
- **"DSGVO-Compliance?"** — Art. 5(1)(c) Data Minimisation, Art. 25 Privacy by Design. Keine PII landet beim Verifier außer dem was explizit disclosed wird.
- **"Wann ist das produktionsreif?"** — PoC-Status. Für Produktion: HSM-backed keys, certified QEAA issuers, eIDAS 2.0 notified body audit.
