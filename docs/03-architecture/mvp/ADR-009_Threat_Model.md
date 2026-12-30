# ADR-009 — Formal Threat Model (STRIDE-basiert)

> **Hinweis:** Es existieren zwei `ADR-009`-Dateien mit unterschiedlichem Thema: **diese** (mvp/) ist das Threat Model; `docs/compliance/ADR/ADR-009.md` betrifft WebAuthn Native vs. HMAC-Proxy. Beide sind in ihrer Sammlung autoritativ — siehe `docs/DOCS_CANON.md` → "Architecture Decision Records (3 Sammlungen)".

**Status:** Accepted (technical) — pending external review
**Date:** 2026-03-13 (initial), aktualisiert 2026-06-08
**Owner:** Architecture Lead
**Decision:** Vollständiges STRIDE Threat Model + Mitigations für alle vier Manifest-Prinzipien als P0-Basis für Phase 3

**Status-Begründung (2026-06-08):** Alle technischen Acceptance Criteria erfüllt; STRIDE-Tabelle deckt jetzt auch die Sprint-1- (Identity Firewall, U-20/U-21) und Sprint-Proof-Randomization-Mitigations (U-11/U-12) ab. **GAP-4** (externer Security-Reviewer) bleibt offen — menschliche Vorbedingung für `Accepted` ohne Zusatz, nicht automatisierbar.

## Context

Das Manifest steht auf vier Säulen, die der Code strukturell erzwingt. Es existiert jedoch **kein formalisiertes STRIDE Threat Model**, obwohl umfangreiche Threat-Analysen in Specs (05, 49) und im Evidence Pack P0 vorliegen.
EUDI-CIR und DSGVO Art. 32 verlangen explizit ein Risiko-Assessment. Dieses ADR konsolidiert die vorhandene Evidenz in STRIDE-Form.

**Quellen:**
- `docs/specs/05_Threat_Model.md` — 6 Top-Level-Threats (T-01–T-06)
- `docs/specs/49_Agentic_Threat_Model_and_Controls.md` — 6 Agentic-Threats (T-A1–T-A6)
- `docs/ops/EVIDENCE_PACK_P0.md` — G-01–G-06 mit Threat Mappings + Test-Evidenz
- Repo-weite Testdateien (alle Pfade per Glob verifiziert)

## Decision

**Formalisierung des vorhandenen Threat Models** in STRIDE-Struktur mit:
- STRIDE pro Komponente (Policy-Engine, Crypto-Shredding, Wallet-PWA, Audit Log, Blind Provider, Pairwise DIDs, WebAuthn)
- Priorisierte Mitigations mit explizitem Evidenz-Status
- Gap-Analyse mit Residualrisiken
- 3 Test-Szenarien (Cold-Boot, Verifier-Collusion, Device-Loss)

---

## STRIDE-Tabelle

### Evidenz-Status-Legende

- **belegt** — Testdatei + Testname verifiziert, Mitigation in CI-Gate
- **teilweise belegt** — Code vorhanden, Tests eingeschränkt oder nur architektonisch adressiert
- **offen** — dokumentiert, nicht implementiert oder nicht testbar

### S — Spoofing

| # | Komponente | Threat | Manifest-Prinzip | Mitigation | Evidenz-Status | Test-Referenz |
|---|---|---|---|---|---|---|
| S-1 | Policy Engine | Fake Verifier gibt sich als bekannter Verifier aus | Smart Policy Engine | Verifier-Fingerprint: SHA256-Hash im Policy-Rule; Mismatch → PROMPT (User entscheidet) | belegt | `policy-engine/src/__tests__/verifier-fingerprint.test.ts` — "PROMPT (not ALLOW) when fingerprint does not match" |
| S-2 | Policy Engine | Unbekannter Verifier umgeht Policy | Smart Policy Engine | Fail-Closed: Unbekannter Verifier → DENY; Golden Invariant als Merge-Gate | belegt | `integration-tests/src/fail-closed-golden.test.ts` — "unknown verifier → DENY (never ALLOW)" |
| S-3 | DID Resolution | MITM / gefälschtes DID-Dokument | Smart Policy Engine | Quorum-basierte DID-Resolution (strict: 3/3, balanced: 2/3); Inkonsistenz → DENY | belegt | `shared-crypto/test/did-quorum.test.ts` — "detects INCONSISTENT when backends disagree" |
| S-4 | DID Resolution | DID-Resolution-Fehler (Netzwerk, Timeout, malformed) | Smart Policy Engine | Alle Fehler → DIDResolutionError (fail-closed); 6 Fehlerklassen getestet | belegt | `integration-tests/src/fail-closed-golden.test.ts` — "network error / HTTP 500 / timeout / unsupported method / empty DID / malformed → DIDResolutionError" |

### T — Tampering

| # | Komponente | Threat | Manifest-Prinzip | Mitigation | Evidenz-Status | Test-Referenz |
|---|---|---|---|---|---|---|
| T-1 | Policy Engine | Claim-Name-Injection (Path Traversal, Wildcards, Template-Injection) | Smart Policy Engine | Whitelist-basierte Input Validation: nur alphanumerisch + Underscore/Hyphen; rejects `../`, `.`, `/`, `*`, `$`, >128 Zeichen | belegt | `policy-engine/src/__tests__/input-validation.test.ts` — "rejects path traversal", "rejects wildcards", etc. |
| T-2 | Policy Engine | Protokoll-Downgrade (Replay-Protection, Step-Up abverhandeln) | Smart Policy Engine | Capability Negotiation: Security-kritische Flags → DENY bei Mismatch; DOWNGRADE_ATTACK Deny-Code | belegt | `policy-engine/src/__tests__/capability-negotiation.test.ts` — "DENY: unsafe downgrade attempt is rejected" |
| T-3 | Anti-Replay | Replay einer Präsentation (Nonce-Wiederverwendung) | Smart Policy Engine | Atomare Nonce-Konsumierung; zweite Verwendung → DENY (`DENY_BINDING_NONCE_REPLAY`); Audience-Scoping | belegt | `shared-crypto/test/presentation-binding.test.ts` — "replay same nonce → DENY" (BindingNonceStore) und "replay same presentation → DENY" (validateBinding) |
| T-4 | Anti-Replay | Abgelaufene / manipulierte Timestamps | Smart Policy Engine | TTL-basierte Binding-Expiry (Default 5 min) mit ±30s Clock-Skew-Toleranz; abgelaufen/manipuliert → DENY (`DENY_BINDING_EXPIRED`) | belegt | `shared-crypto/test/presentation-binding.test.ts` — "expired nonce (beyond skew) → DENY", "clock skew beyond tolerance → DENY", "nonce within clock skew → ALLOW" |
| T-5 | Audit Log | Manipulation der Audit-Kette (Einfügen, Löschen, Umordnen, Signatur-Swap) | Crypto-Shredding | Hash-Chain + Per-Entry-Signatur + Report-Signatur; 6 Angriffsvektoren getestet | belegt | `audit-log/test/adversarial_audit.test.ts` — "Payload Tampering detected", "Cherry-Picking detected", "Reordering detected", "Signature Swap detected" |
| T-6 | Policy Engine | ALLOW ohne nachvollziehbare Grundlage | Smart Policy Engine | Allow Assertion Grounding: ALLOW erfordert ruleId + reason + policy_hash; ohne → ALLOW_WITHOUT_EVIDENCE | belegt | `policy-engine/src/__tests__/allow-assertion.test.ts` — "fails for ALLOW with no evidence" |
| T-7 | Wallet / Policy | Policy-Persistenz fire-and-forget — Fehler bei `savePolicy()` stumm verschluckt | Smart Policy Engine | **SECURE-1 F-02:** `savePolicy()` war `void …catch(console.error)` — In-Memory-State konnte lautlos von persistiertem State divergieren. Jetzt `async`, persist-before-mutate, Fehler werden nach oben gegeben (commit 6fb7e08). | belegt | `wallet-pwa/src/__tests__/WalletService.test.ts` — F-02 persist-before-mutate test |
| T-8 | Wallet / Crypto | `getIdentityPublicKey()` las falsches Feld — gab immer `null` zurück | Crypto-Shredding | **SECURE-1 F-01:** Cast `{ publicKey? }` vs. tatsächliches Feld `auditPublicKey` in `AuditLog.setAuditKeys()` — Key-Lookup scheiterte lautlos. Korrigiert auf `auditPublicKey` (commit 14ab393). | belegt | `wallet-pwa/src/__tests__/WalletService.test.ts` — F-01 key-field regression test |
| T-9 | Shared-Crypto / WebAuthn | `WebAuthnService.verifyPresence()` false-success stub — gab `true` ohne kryptografische Prüfung | Human-in-the-Loop | **SECURE-1 F-03:** Zero-caller `@deprecated` Stub tombstoned → wirft jetzt fail-closed (commit dc0bdca). Kein aktiver Bypass (0 Call-Sites), latentes Risiko für künftige Aufrufer eliminiert. | belegt | `src/packages/shared-crypto/test/webauthn-fail-closed.test.ts` — F-03 fail-closed on verifyPresence |
| T-10 | Shared-Crypto / WebAuthn | IndexedDB-Fehler in `savePasskeyMeta()` / `saveIdentityKeyMeta()` stumm verschluckt | Human-in-the-Loop | **SECURE-1 F-16/F-18:** Leere `catch`-Blöcke ließen fehlgeschlagene Meta-Saves unbemerkt — `isIdentityRegistered()` würde danach `false` liefern und das Security-Level lautlos senken. Jetzt: fail-closed rethrow (commit fb764bb). | belegt | `src/packages/shared-crypto/test/webauthn-save-failclosed.test.ts` — F-16/F-18 rethrow tests |

> **Anti-Replay Evidenz-Umzug (2026-07-07):** T-3/T-4 verwiesen zuvor auf das
> archivierte PoC-Paket `@askmi/poc-hardened` (`nonceStore.test.ts` /
> `requestGuards.test.ts`). Das produktive Anti-Replay lebt in
> `shared-crypto/src/nonce-store.ts` (`BindingNonceStore` + `validateBinding`,
> TTL + Audience-Binding + Clock-Skew, `DENY_BINDING_NONCE_REPLAY` /
> `DENY_BINDING_EXPIRED`) und ist dort belegt (`presentation-binding.test.ts`,
> 20/20 grün, 2026-07-07). Damit hängt kein Threat-Beleg mehr an `poc-hardened`.

### R — Repudiation

| # | Komponente | Threat | Manifest-Prinzip | Mitigation | Evidenz-Status | Test-Referenz |
|---|---|---|---|---|---|---|
| R-1 | Audit Log | Nutzer/System bestreitet Schlüsselvernichtung | Crypto-Shredding | Signed Shredding Receipt: KEY_CREATED → KEY_DESTROYED → signiertes Vernichtungszertifikat; Audit-Chain verifizierbar | belegt | `audit-log/test/proof_of_shredding.test.ts` — "Shredding Receipt Exported & Signed", "Audit Chain Integrity: VERIFIED" |
| R-2 | Crypto-Shredding | Ephemeral Key nach Shredding weiterverwendet | Crypto-Shredding | shred() → $0x00-Overwrite; Zugriff nach shred() → SECURITY VIOLATION; isShredded()-State | belegt | `shared-crypto/test/ephemeral.test.ts` — "Memory zeroing via shred() prevents further access" |
| R-3 | Policy Engine | ALLOW-Entscheidung nicht nachvollziehbar | Smart Policy Engine | Jedes ALLOW gebunden an ruleId, reason, evidenceAt, policy_hash | belegt | `policy-engine/src/__tests__/allow-assertion.test.ts` — "passes for valid ALLOW with evidence" |

### I — Information Disclosure

| # | Komponente | Threat | Manifest-Prinzip | Mitigation | Evidenz-Status | Test-Referenz |
|---|---|---|---|---|---|---|
| I-1 | Policy Engine | Oracle-Angriff: Verifier probt Policy-Regeln über Fehlermeldungen | Smart Policy Engine | Anti-Oracle: 27+ interne Deny-Codes → ≤4 generische Verifier-Buckets; "no such user" ≈ "policy denied" | belegt | `policy-engine/src/__tests__/anti-oracle.test.ts` — "verifier CANNOT distinguish 'no such user' from 'policy denied'", "total verifier bucket count ≤ 4" |
| I-2 | Pairwise DIDs | Cross-Verifier-Korrelation über persistente DIDs | Blind Provider | Pairwise-Ephemeral DIDs: neue DID pro Verifier pro Session; HKDF-Derivation; Proofs nicht übertragbar | belegt | `shared-crypto/test/unlinkability.test.ts` — "100 verifiers cannot correlate any two DIDs", "proof signed for verifier A cannot be verified against verifier B" |
| I-3 | Pairwise DIDs | Key-Material nach Session-Ende extrahierbar | Crypto-Shredding | Pairwise-DID-Keys: destroy() → isShredded()=true; sign() nach destroy() → throws; 50 Concurrent Interactions sicher | belegt | `shared-crypto/test/pairwise-did.test.ts` — "signing key is zeroed after destroy()", "50 concurrent interactions each shredded" |
| I-4 | SecureStorage | Credential-Daten im Klartext auf Disk | Crypto-Shredding | AES-256-GCM Encryption at Rest; Raw Storage enthält kein Klartext-PII; falscher Schlüssel → Decryption Failed | belegt | `secure-storage/test/persistence.test.ts` — "encrypted at rest — raw storage contains no plaintext PII", "wrong key → decryption fails" |
| I-5 | Policy Engine | Pairwise-DID in DENY-Response leakt Nutzer-Identität | Blind Provider | DENY-Verdict enthält keine pairwise_did; nur ALLOW/PROMPT erhalten DID | belegt | `policy-engine/src/__tests__/pairwise-did-proof.test.ts` — "DENY verdict does NOT include pairwise_did" |
| I-6 | Policy Engine | Datenabfluss in nicht-adäquate Jurisdiktionen | Blind Provider | GDPR-Transfer-Check: EU→EU erlaubt, nicht-adäquat → blockiert; ISO-3166-Whitelist; **SECURE-1 F-04:** `isAllowedByGeoScope()` war doppelt fail-open (undetermined country + unknown scope → jeweils `true`); beide Pfade jetzt fail-closed DENY (commit 8bf997e) | belegt | `policy-engine/src/__tests__/jurisdiction.test.ts` — "checkGDPRDataTransfer blocks non-adequate countries"; `src/packages/policy-engine/src/__tests__/ehds-geo-scope.test.ts` — F-04 fail-closed paths |
| I-7 | Revocation | Widerrufs-Status unbekannt → Credential trotzdem akzeptiert | Smart Policy Engine | Fail-Closed: High-Risk → DENY bei fetch-Fehler; Revocation unavailable → DENY (never ALLOW) | belegt | `integration-tests/src/fail-closed-golden.test.ts` — "network error → DENY, never ALLOW" |
| I-8 | Wallet UI / DataFlow | Browser-/OS-/Netzwerk-Layer-Tracker greifen auf Identifier-Oberflächen zu, ohne dass der Nutzer es sieht | Human-in-the-Loop | Identity Firewall: `IDENTITY_ACCESS_DETECTED`-Audit-Events mit PII-minimaler `IdentityFirewallMetadata` (sanitisiertes `actor_label`, keine Roh-Cookies/IPs/UA-Strings); literal `blocked: false` (informierend, nicht blockend); DataFlowPanel-Badge + Timeline-Eintrag | belegt | Sprint 1 Abschlussreview 2026-06-07 — `wallet-pwa/src/__tests__/WalletService.test.ts`, `DataFlowPanel.test.tsx`; `data-flow/src/__tests__/service.test.ts` (Kategorie `identity`); siehe `docs/tasks/SPRINT_01_IDENTITY_FIREWALL.md` |
| I-9 | Wallet / OID4VP | Cross-Verifier-Korrelation über stabile Holder-Bindings (`cnf`) und wiederverwendete Issuer-Signaturen | Blind Provider | Ephemeral Holder Binding: `generateHolderBinding()` (P-256, non-extractable) erzeugt pro Batch-Member einen frischen Holder-Key → distinkte `cnf`-JWKs; Single-Use Credential Pool (`credential-pool.ts`) mit FIFO-Auswahl und fail-closed Exhaustion; Honesty-Boundary: Unlinkability durch Nicht-Wiederverwendung, nicht durch Multi-Show-Krypto (BBS+ deferred); **gilt nicht für mdoc:** ein mdoc wird wiederverwendet, DeviceKey, MSO, Digests, Salts und Issuer-Signatur sind bei jedem Verifier gleich (API-04) | belegt | `shared-crypto/src/holder-binding.test.ts` (Cross-Binding-Negativtest); `wallet-pwa/src/__tests__/credential-pool.test.ts`; siehe `docs/tasks/SPRINT_PROOF_RANDOMIZATION.md` |
| I-10 | OID4VP Verifier | Credential-Authentizität nur strukturell geprüft — Issuer-Signatur nie kryptografisch verifiziert | Smart Policy Engine | **SECURE-1 F-14:** `verifyAuthorizationResponse()` ist jetzt async und verdrahtet `validateSDJWTVC` + `validateKeyBindingJWT` aus `@askmi/shared-crypto`. Neue Opts `verifyCredentialSignatures`, `resolveIssuerKey`, `expectedAudience`; neues Ergebnisfeld `signaturesVerified`. Fail-closed bei fehlendem Resolver, Null-/falschem Key, KB-JWT-Mismatch oder unbekanntem Format. Opt-in; strukturelle Prüfung rückwärtskompatibel (commit 703f06d). | belegt | `src/packages/oid4vp-verifier/src/__tests__/response-verifier.crypto.test.ts` — 7 TDD-Crypto-Tests (RED→GREEN), 60 Tests gesamt grün |

### D — Denial of Service

| # | Komponente | Threat | Manifest-Prinzip | Mitigation | Evidenz-Status | Test-Referenz |
|---|---|---|---|---|---|---|
| D-1 | Policy Engine | Verifier flutet Verifikations-Anfragen | Smart Policy Engine | Rate Limiting: per-Verifier + per-User Limits; Token-Bucket; RATE_LIMIT_VERIFIER / RATE_LIMIT_USER | belegt | `policy-engine/src/__tests__/rate-limiter.test.ts` — "blocks when verifier limit exceeded", "different verifiers have independent limits" |
| D-2 | Policy Engine | Proof-Fatigue: Nutzer durch häufige Prompts erschöpft | Human-in-the-Loop | Prompt-Quota pro Zeitfenster; bei Erschöpfung → auto-DENY; Warnung bei 80% | belegt | `policy-engine/src/__tests__/proof-fatigue.test.ts` — "triggers fatigue after exceeding max", "warns at 80% threshold" |
| D-3 | Policy Engine | Policy-Ambiguität führt zu unerwarteten Verdikten | Smart Policy Engine | Deny-Wins Conflict Resolution: ANY DENY > ANY PROMPT > ALL ALLOW; leere Verdicts → DENY | belegt | `policy-engine/src/__tests__/deny-code-disambiguation.test.ts` — "NO_MATCHING_RULE is produced when no rule matches" |
| D-4 | Wallet Network Layer | Traffic-Analyse über Request-Größe und -Timing (Linkability gegen passive Beobachter) | Blind Provider | Anti-Fingerprinting: Header-/JSON-Normalisierung + Payload-Padding (`padToBlockSize`) + Network Timing Jitter (legacy U-22/U-23, ursprüngliche Phase-1.3-Gruppe) | belegt | `wallet-pwa/src/__tests__/anti-fingerprinting.test.ts` (`wallet-pwa/src/utils/anti-fingerprinting.ts` Sektion "U-23: Network Timing Jitter") |

### E — Elevation of Privilege

| # | Komponente | Threat | Manifest-Prinzip | Mitigation | Evidenz-Status | Test-Referenz |
|---|---|---|---|---|---|---|
| E-1 | WebAuthn | Niedrig-privilegierte Aktion umgeht Step-Up-Auth | Human-in-the-Loop | Session-basierte Step-Up-Auth: High-Sensitivity erzwingt WebAuthn; unbekannte Session → fail-secure | belegt | `webauthn-verifier/src/__tests__/step-up-auth.test.ts` — "evaluateStepUp requires step-up for high sensitivity", "requires step-up for unknown session" |
| E-2 | Policy Engine | Anomal hohe ALLOW-Rate deutet auf Policy-Bypass | Smart Policy Engine | Allow Rate Guard: >90% ALLOW-Rate → flagged als suspicious; Minimum 10 Entscheidungen vor Bewertung | belegt | `policy-engine/src/__tests__/allow-assertion.test.ts` — "flags suspicious when all decisions are ALLOW" |


### Gehostete Live-Demo (`askmi-live-api`) — Ergänzung 2026-12-12

Diese Zeilen betreffen den Cloudflare Worker in `deploy/cloudflare-worker/` (Demo-Issuer, Verifier und Demo-Trust-List in einer Komponente, siehe [ADR-014](ADR-014_Hosted_Live_Demo_Cloudflare_Worker.md)). Sie gelten nur für die öffentliche Demo mit fiktiven Daten und fließen **nicht** in die Zählung der Acceptance-Kriterien unten ein, die sich auf die Kernkomponenten bezieht. Belege: [`docs/qa/HOSTED_LIVE_DEMO_WORKER_2026-12-12.md`](../../qa/HOSTED_LIVE_DEMO_WORKER_2026-12-12.md). Testdatei, wenn nicht anders angegeben: `deploy/cloudflare-worker/src/bundle-smoke.test.mjs` (seit #395 im Pflicht-Check „Build & Test“ über das Workspace-Paket `@askmi/live-api-worker`).

| # | STRIDE | Threat | Mitigation | Evidenz-Status | Test-Referenz / Beleg |
|---|---|---|---|---|---|
| HD-1 | S | Fälschung von Demo-Credentials mit dem Issuer-Schlüssel, der bis #391 im Klartext im KV lag (Lesezugriff über Dashboard oder API-Token genügte) | Schlüssel nur als Worker-Secret `ISSUER_PRIVATE_JWK`, offline erzeugt; kein Lazy-Keygen, kein KV-Schreiben; fehlendes/ungültiges Secret oder inkonsistentes Schlüsselpaar → `503 issuer_key_unavailable`; Rotation auf `key-2026-12`, alter KV-Eintrag gelöscht | belegt (Code + Live) | „missing, malformed, wrong-curve, or public-only ISSUER_PRIVATE_JWK fails closed …“, „… no issuer key in KV“, „credential signed with a rotated/different issuer key is rejected“; Live-Checks im QA-Record Abschnitt 4. Residual: Expositionsfenster des alten Schlüssels (QA-Record Abschnitt 6) |
| HD-2 | S/E | Clickjacking und Zugriff auf Wallet-Speicher, weil die Wallet die Origin mit der Marketingseite und allen anderen Pages-Sites des Accounts teilt; GitHub Pages liefert keine `frame-ancestors`/CSP-Header | geplant: eigenes Cloudflare-Pages-Projekt mit `_headers` (PR-D), Stilllegung des alten Pfads | offen | — |
| HD-3 | T | Fail-open-Eingaben: unbekanntes Profil → `adult`, unbekannte Felder, Statusindex außerhalb der Liste → „nicht widerrufen“, optionales `exp`, doppelte Disclosures, ungeprüfte `vct`/`kid` | Feld-Positivliste, unbekanntes Profil → `400`; `exp` Pflicht; Duplikate abgelehnt; `vct`/`kid` exakt; ungültige Status-Referenz → `invalid_status_reference` auf POST und GET | belegt | „POST /credential rejects dateOfBirth, unknown fields …“, „negative VC claim checks …“, „out-of-range and malformed status_list references …“; Mutationstests im QA-Record Abschnitt 2 |
| HD-4 | T | Replay bzw. doppelte Nutzung einer Session über mehrere Edge-Standorte, weil „consume“ aus KV-Lesen und -Schreiben besteht | Replay an einem Standort → `409`; atomares `consume` per Durable Object geplant (PR-E) | teilweise belegt | „adult … replay blocked (409)“ (ein Standort); standortübergreifend nicht getestet |
| HD-5 | R | Live-Version lässt sich keinem geprüften Commit zuordnen (Deploys vom PR-Branch und aus nicht committetem Code vor A1) | A1/A2 vom Owner von `master` mit Merge-SHA als Tag deployt; Deploy-Workflow nur von `master` mit Environment-Schutz geplant (PR-B) | teilweise belegt | `wrangler deployments list` im QA-Record Abschnitt 5 |
| HD-6 | I | Erhebung echter Geburtsdaten (`dateOfBirth`) über die öffentliche Seite und die API | Feld serverseitig abgelehnt (`400 unknown_field`, live bestätigt); Seite fragt nur noch fiktive Profile ab (#384) | belegt (für den aktuellen Stand) | „POST /credential rejects dateOfBirth …“; Live-Check im QA-Record Abschnitt 4. Residual: historische Fenster im QA-Record Abschnitt 6 |
| HD-7 | I | Session-IDs in URLs landen in Cloudflare-Invocation-Logs (100 %) und Traces (10 %); Ausnahmetexte in Antworten | eigene Logs nur mit Positivliste (Routen-Templates, feste Codes, keine IP); keine Ausnahmetexte mehr in Antworten; Sampling und Aufbewahrung bei Cloudflare noch nicht entschieden | teilweise belegt | „positive-list logging redacts session IDs …“, „… no raw exception leak“; Cloudflare-Logs nicht geprüft |
| HD-8 | I | Verifier erhält das numerische `age`, obwohl `isOver18` genügt (Policy `age-liquor-store-v1`) | in der Demo offen ausgewiesen; `isOver18`-only-Policy als Vorschlag über das ADOPT-Gate geplant (PR-F) | offen | — |
| HD-9 | D | Unauthentifizierte Ausstellung und Session-Erzeugung erschöpfen KV-Schreibkontingent oder Kosten | Rate-Limit-Binding pro Client-IP und Standort (30/60 s) → `429`; fehlendes Binding → `503`; nur Kostenbremse, kein exakter Missbrauchsschutz | teilweise belegt | „rate limiting enforces 429 …, and fails closed 503 when binding missing“ (Mock); kein Lasttest |
| HD-10 | E | Wer eine Session-ID kennt, kann die Session abfragen und abbrechen (der Nonce aus `GET …/request` reicht für `cancel`) | für die Demo akzeptiert und dokumentiert; für einen Pilot separates Polling-Geheimnis der Relying Party | offen (bewusst akzeptiert) | — |

**Liveness vs. Readiness:** `/health` liest seit #391 weder KV noch den Schlüssel und zeigt nur, dass der Worker antwortet und ein Secret gesetzt ist. Bis einschließlich A1 rief `/health` die Schlüsselerzeugung auf (`getOrCreateIssuerKeys`), ein Uptime-Poll konnte also den Schlüssel anlegen. Ob der Signierschlüssel nutzbar ist, zeigt `GET /.well-known/jwks.json` mit dem erwarteten `kid`.

**Bewusste Grenze (kein Threat im Sinne einer Lücke):** Issuer, Verifier und Trust-List sind dieselbe Partei; die gehostete Wallet lädt ihre Trust-List von dieser Partei. Die Demo belegt den kryptografischen Ablauf, nicht Vertrauen (ADR-014).

---

## Manifest-Prinzip-Abdeckung

| Manifest-Prinzip | STRIDE-Einträge | Abdeckung |
|---|---|---|
| **Smart Policy Engine** | S-1, S-2, S-3, S-4, T-1, T-2, T-3, T-4, T-6, T-7, I-1, I-6, I-7, I-10, D-1, D-2, D-3, E-2, R-3 | Alle 6 STRIDE-Kategorien |
| **Crypto-Shredding** | T-5, T-8, R-1, R-2, I-3, I-4 | T, R, I |
| **Blind Provider** | I-2, I-5, I-6, I-9, I-10, D-4 | I, D |
| **Human-in-the-Loop** | D-2, E-1, I-8, T-9, T-10 | D, E, I, T |

Alle vier Manifest-Prinzipien haben mindestens eine belegte STRIDE-Zeile. **SECURE-1 ergänzte T-7–T-10 und I-10** (5 neue Einträge, alle belegt).

---

## Test-Szenarien

### Szenario 1: Cold-Boot Attack

**Threat:** Angreifer extrahiert Schlüsselmaterial aus RAM nach App-Crash oder Device-Freeze.
**STRIDE:** I (Information Disclosure)

**Mitigations:**
- **(belegt)** SecureMemory $0x00-Wipe: `shred()` überschreibt Buffer mit Nullen; Zugriff nach shred() → SECURITY VIOLATION
  → `shared-crypto/test/ephemeral.test.ts`: "Memory zeroing via shred() prevents further access"
- **(belegt)** EphemeralKey auto-shred: Lifecycle Create → Use → Shred → Fail
  → `shared-crypto/test/ephemeral.test.ts`: "Lifecycle: Create -> Use -> Shred -> Fail"
- **(belegt)** Pairwise-DID-Keys nach Session zerstört
  → `shared-crypto/test/pairwise-did.test.ts`: "signing key is zeroed after destroy()"

**Residualrisiko (offen):** JavaScript-Runtime bietet keine Garantie für physische RAM-Löschung. `TypedArray.fill(0)` ist best-effort — der GC kann Kopien im Heap hinterlassen. Hardware-basierte Lösung (TEE) in ADR-010 vorgesehen, aber deferred.

### Szenario 2: Verifier-Collusion

**Threat:** Zwei oder mehr Verifier (z.B. Liquor Store + Pharmacy) korrelieren Nutzer-Identitäten über DIDs oder Credential-Metadata.
**STRIDE:** I (Information Disclosure)

**Mitigations:**
- **(belegt)** Pairwise-Ephemeral DIDs: Neue DID pro Verifier pro Session; 100 Verifier → 100 verschiedene DIDs; Proofs nicht übertragbar
  → `shared-crypto/test/unlinkability.test.ts`: "100 verifiers cannot correlate any two DIDs", "proof signed for verifier A cannot be verified against verifier B DID"
- **(belegt)** HKDF-Derivation: Deterministisch pro Master+Verifier+Nonce; verschiedene Sessions → verschiedene DIDs
  → `shared-crypto/test/unlinkability.test.ts`: "same master + different verifiers → different DIDs"
- **(belegt)** DENY-Verdict ohne pairwise_did
  → `policy-engine/src/__tests__/pairwise-did-proof.test.ts`: "DENY verdict does NOT include pairwise_did"

**Mitigations (2026-06-08 ergänzt):**
- **(belegt)** Ephemeral Holder Binding + Single-Use Credential Pool: jedes Batch-Member erzeugt eine distinkte `cnf`-JWK (siehe I-9); Wallet wählt pro Präsentation ein ungenutztes Member (`credential-pool.ts`, fail-closed Exhaustion).
  → `shared-crypto/src/holder-binding.test.ts`: Cross-Binding-Negativtest; `wallet-pwa/src/__tests__/credential-pool.test.ts`.
- **(belegt)** Anti-Fingerprinting (siehe D-4): Header-/JSON-Normalisierung, Payload-Padding, Network Timing Jitter (legacy U-22/U-23) reduzieren Linkability gegen passive Beobachter zwischen Verifiern.
  → `wallet-pwa/src/__tests__/anti-fingerprinting.test.ts`.

**Residualrisiko (mitigated, documented residual):** SECURE-1 (GAP-3): Anti-Oracle-Timing-Varianz-Regressions-Guard hinzugefügt; Branching-Audit fand keinen sekretabhängigen I/O-Branch auf dem Entscheidungspfad; U-23 Network Timing Jitter bleibt erhalten. **Honesty boundary:** Echte Konstant-Zeit-Ausführung ist in einer Browser-JS/V8-Runtime (JIT, GC, Deopt) unerreichbar. SECURE-1 liefert einen getesteten bounded-variance Guard + beibehaltenen Jitter + dokumentiertes Residual — **keine mathematische Konstant-Zeit-Garantie**. Siehe `anti-oracle.test.ts → "indistinguishable DENY paths have bounded mean-timing spread"`. Echte kryptografische Multi-Show-Unlinkability eines einzelnen Credentials (BBS+ / blinded issuance) ist explizit deferred (siehe Sprint-Plan; U-10/U-13 als Future-Phase).

### Szenario 3: Device-Loss

**Threat:** Gerät gestohlen; Angreifer versucht Zugriff auf gespeicherte Credentials und Schlüsselmaterial.
**STRIDE:** I (Information Disclosure) + E (Elevation of Privilege)

**Mitigations:**
- **(belegt)** AES-256-GCM Encryption at Rest: Raw Storage enthält kein Klartext-PII; falscher Schlüssel → Decryption Failed (nicht partial data)
  → `secure-storage/test/persistence.test.ts`: "encrypted at rest — raw storage contains no plaintext PII", "wrong key → decryption fails (fail-closed)"
- **(belegt)** WebAuthn Step-Up: High-Sensitivity-Operationen erfordern biometrische/PIN-Bestätigung; unbekannte Session → fail-secure
  → `webauthn-verifier/src/__tests__/step-up-auth.test.ts`: "evaluateStepUp requires step-up for high sensitivity", "evaluateStepUp requires step-up for unknown session"
- **(belegt)** Credential-Deletion tatsächlich wirksam
  → `secure-storage/test/persistence.test.ts`: "delete credential → actually removed from storage"

**Residualrisiko (geschlossen mit Residual — SECURE-1 GAP-2 Korrektur):** `src/packages/shared-crypto/src/recovery.ts` implementiert echtes Shamir Secret Sharing (2-of-3 über GF(2⁸)) als „Trust Circle" Social Recovery und ist in `WalletService.ts` + `App.tsx` verdrahtet (QA-Evidenz: `docs/qa/WALLET_RECOVERY_RC_2026-06-04.md`). Der frühere ADR-009-Eintrag „Recovery nicht implementiert" war veraltet. **Verbleibendes Residual:** kein Remote-Wipe (Hardware-seitig nicht lösbar ohne TEE, siehe GAP-1); Guardian-Trust-Annahmen (Social-Recovery-Modell setzt vertrauenswürdige Kontakte voraus). ADR-006 (Recovery Strategy) weiterhin PROPOSED für die formale Governance.

---

## Gap-Analyse

| # | Gap | Prio | Status | Mitigation-Pfad |
|---|---|---|---|---|
| GAP-1 | JavaScript-Runtime bietet keine physische RAM-Löschung; `TypedArray.fill(0)` ist best-effort | 🟡 | **Offen** — kein Fix in Browser möglich | TEE-Integration (ADR-010, deferred) |
| GAP-2 | Recovery bei Device-Loss — kein Remote-Wipe, kein Guardian *(früherer Stand: nicht implementiert)* | 🟢 | **Geschlossen mit Residual (2026-07-13)** — Shamir Secret Sharing (2-of-3, GF(2⁸)) als Trust-Circle-Social-Recovery in `shared-crypto/src/recovery.ts` implementiert und in `WalletService.ts` + `App.tsx` verdrahtet (QA: `docs/qa/WALLET_RECOVERY_RC_2026-06-04.md`). Residual: kein Remote-Wipe (TEE-Vorbedingung, GAP-1); Guardian-Trust-Annahmen. | ADR-006 (PROPOSED) für formale Governance; Remote-Wipe folgt GAP-1 / ADR-010 |
| GAP-3 | Timing-Side-Channel bei Anti-Oracle: verschiedene Code-Pfade können unterschiedliche Latenz haben | 🟡 | **Mitigiert, dokumentiertes Residual (2026-07-13)** — SECURE-1: Branching-Audit fand keinen sekretabhängigen I/O-Branch; bounded-variance Regressions-Guard (`anti-oracle.test.ts → "indistinguishable DENY paths have bounded mean-timing spread"`, < 2 ms amortisierter Mean-Spread über 500 Iterationen); U-23 Network Timing Jitter beibehalten. **Honesty boundary:** Echte Konstant-Zeit-Ausführung ist in einer Browser-JS/V8-Runtime (JIT, GC, Deopt) unerreichbar — SECURE-1 liefert einen getesteten bounded-variance Guard + dokumentiertes Residual, keine mathematische Konstant-Zeit-Garantie. | Kein weiterer Code-Mitigation nötig; Residual akzeptiert und dokumentiert |
| GAP-4 | Externer Security Review nicht durchgeführt | 🔴 | **Offen** — menschliche Vorbedingung für `Accepted` ohne Zusatz | Reviewer zuweisen + Review durchführen (SECURE-2) |

---

## Acceptance Evidence — Fail-Closed-Bewertung

| Kriterium | Status | Begründung |
|---|---|---|
| STRIDE-Tabelle deckt alle 4 Manifest-Prinzipien | **Erfüllt** | Alle 4 Prinzipien haben belegte STRIDE-Zeilen (siehe Manifest-Prinzip-Abdeckung) |
| Mind. 12 Mitigations mit Test-Vektoren | **Erfüllt** | 30 STRIDE-Einträge (22 Baseline + I-8/I-9/D-4 Sprint 1 & Proof-Randomization + T-7/T-8/T-9/T-10/I-10 SECURE-1; I-6 wurde ergänzt, nicht neu hinzugefügt), alle mit Evidenz-Status "belegt" und verifizierter Testdatei-/Sprint-Referenz |
| Gap-Analyse < 5 offene Risiken | **Erfüllt** | 4 Gaps: GAP-1 🟡 offen, GAP-2 🟢 geschlossen mit Residual, GAP-3 🟡 mitigiert mit dokumentiertem Residual, GAP-4 🔴 offen — effektiv 2 ungelöste Risiken (GAP-1 🟡, GAP-4 🔴) |
| 3 Test-Szenarien | **Erfüllt** | Cold-Boot, Verifier-Collusion, Device-Loss — jeweils mit belegten Mitigations + Residualrisiken |
| Review durch Architecture Lead + 1 externer Security Reviewer | **Nicht erfüllt** | Menschliche Aktion, kein Reviewer zugewiesen (GAP-4 🔴) |

**Konsequenz (aktualisiert 2026-07-13):** ADR-009 ist **Accepted (technical) — pending external review**. SECURE-1 schließt GAP-2 (Recovery implementiert) und mitigiert GAP-3 (bounded-variance Guard + dokumentiertes Residual). GAP-1 (Browser-RAM) und GAP-4 (externer Review) bleiben offen. Vollständiges `Accepted` erst nach:
1. Externer Security Reviewer bestätigt STRIDE-Tabelle + Gap-Analyse (GAP-4 🔴)
2. Architecture Lead Sign-Off

---

## Alternatives Considered

- Nur interne Security Patterns (Phase 3) → unzureichend für Auditoren
- Externes Audit ohne internes Model → zu spät und teuer

## Consequences

✅ DSGVO Art. 25 + 32 + EUDI-CIR Compliance durch Design
✅ Mathematisch beweisbare Garantien für Shredding & Unlinkability
✅ Alle Mitigations mit belegbarer Test-Evidenz
⚠️ Externer Review als menschliche Vorbedingung offen

## Implementation Notes

Siehe Task S-10 im BACKLOG (Phase 3). Dieses ADR dokumentiert ausschließlich vorhandene Evidenz — kein neuer Code, keine neuen Tests.

### Public demo: over-disclosure at the verifier boundary

For the proposed `age-over-18-v1` public demo profile, a fixture selects a
Boolean at issuance. The signed credential contains neither exact age nor
birth date, and Connect checks the allowlist and Boolean type independently
of the Wallet. Unknown or invalid evidence never yields a positive decision.
The legacy profile is a separate compatibility path, not a fallback. Protocol
metadata, the holder public key and hosted service metadata remain observable;
this does not establish unlinkability. See [the Worker data-flow and rollout
notes](../../../deploy/cloudflare-worker/README.md#public-boolean-only-age-profile).

## References

- BSI TR-02102-1 (Kryptografische Verfahren)
- EUDI-CIR 2024/2977–2981
- OWASP Threat Modeling
- miTch-Manifest (Human-in-the-Loop + Crypto-Shredding)
- `docs/specs/05_Threat_Model.md` — Praktisches Threat Model (T-01–T-06)
- `docs/specs/49_Agentic_Threat_Model_and_Controls.md` — Agentic Threats (T-A1–T-A6)
- `docs/ops/EVIDENCE_PACK_P0.md` — Guarantee Evidence (G-01–G-06)

## Change Log

+ 2026-03-13: Initial Proposal (PROPOSED)
+ 2026-03-18: STRIDE-Tabelle vollständig (22 Einträge, alle belegt), 3 Test-Szenarien, Gap-Analyse (4 Gaps), Fail-Closed Acceptance-Bewertung. Status bleibt PROPOSED (externer Review offen).
+ 2026-06-08: Sprint-1-Mitigations (Identity Firewall → I-8) und Sprint-Proof-Randomization-Mitigations (Ephemeral Holder Binding + Single-Use Pool → I-9) als STRIDE-Zeilen integriert; D-4 (Traffic-Analyse → Anti-Fingerprinting) ergänzt; Verifier-Collusion-Szenario Residualrisiko aktualisiert (Jitter ist belegt); GAP-3 auf "teilweise belegt" runtergestuft; Manifest-Prinzip-Abdeckung um I-8/I-9/D-4 erweitert. Status: **Accepted (technical) — pending external review** (GAP-4 🔴 bleibt). Siehe `docs/tasks/SPRINT_04_THREAT_MODEL_FINALIZATION.md`.
+ 2026-07-13: **SECURE-1 Reconciliation.** (1) **GAP-2 korrigiert:** `shared-crypto/src/recovery.ts` implementiert echtes Shamir-Secret-Sharing (2-of-3, GF(2⁸)) Trust-Circle-Recovery, verdrahtet in `WalletService.ts` + `App.tsx`; GAP-2-Status auf „geschlossen mit Residual" (kein Remote-Wipe; Guardian-Trust-Annahmen). (2) **GAP-3 mitigiert:** SECURE-1 fand keinen sekretabhängigen I/O-Branch; bounded-variance Regressions-Guard hinzugefügt; Residual dokumentiert (echte Konstant-Zeit in V8 unerreichbar). (3) **STRIDE erweitert:** 5 neue Einträge (T-7 policy-persist, T-8 key-field-mismatch, T-9 WebAuthn-false-success-stub, T-10 IndexedDB-swallow, I-10 credential-sig-verification) aus SECURE-1 F-01/F-02/F-03/F-14/F-16/F-18. I-6 um F-04 fail-closed geo-scope ergänzt (augmented, not a new row). (4) **Fail-Closed-Acceptance-Tabelle** auf 30 STRIDE-Einträge + neue GAP-Statuszeilen aktualisiert. GAP-1 🟡 und GAP-4 🔴 bleiben offen. Verifiziert: 46/46 Turbo-Tasks grün (2026-07-13). Siehe `docs/qa/SECURE_1_GAP_CLOSURE_2026-07-13.md`.
+ 2026-12-12: Abschnitt „Gehostete Live-Demo (`askmi-live-api`)“ mit HD-1 bis HD-10 ergänzt (ADR-014, QA-Record `HOSTED_LIVE_DEMO_WORKER_2026-12-12.md`). Nicht Teil der Acceptance-Zählung der Kernkomponenten.
