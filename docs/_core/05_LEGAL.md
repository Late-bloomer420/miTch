# miTch Legal — DSGVO-Basis & Crypto-Shredding

**Quelle: docs/04-legal/MEMO_GDPR_SHREDDING.md (interner Engineering-Entwurf, 2026-01-26; keine geprüfte Rechtsmeinung, siehe BACKLOG DP-05)**

---

## Arbeitshypothese (nicht rechtlich geprüft)

Crypto-Shredding von `K_trans` (AES-256) nach Session-Abschluss **soll** das  
"Recht auf Löschung" nach **DSGVO Art. 17** erfüllen. Das ist eine Annahme, bis eine unabhängige Prüfung vorliegt (DP-05).

Argumentationsbasis (ungeprüft):
- GDPR Recital 26: Anonymisierte Daten sind keine personenbezogenen Daten mehr
- ~~EDPB Guidelines 04/2020~~: falsches Zitat (behandeln Standortdaten/Contact-Tracing im COVID-Kontext) — nicht verwenden
- Österreichische DSB: im Entwurf behauptet, aber keine Entscheidung zitiert oder verifiziert
- DSGVO Art. 32(1)(a): Verschlüsselung als explizit genannte geeignete Maßnahme

---

## Wie Crypto-Shredding funktioniert

```
1. Session startet → K_trans (AES-256) wird generiert (einmalig, pro Session)
2. Alle PII der Session → mit K_trans verschlüsselt → in Audit-Log geschrieben
3. Session endet → K_trans wird überschrieben (SecureBuffer.shred()) + Pointer nullified
4. Rückstand im Log: Ciphertext = mathematisch nicht unterscheidbar von Rauschen
```

Ohne `K_trans`: keine Wiederherstellung möglich. Brute-Force AES-256: computationally infeasible.

---

## Verbleibende Risiken (aus dem Entwurf)

| Risiko | Mitigation |
|---|---|
| **Quantum-Angriff** (BSI: praktisch ab ~2030) | Post-Quantum Migration (ML-DSA) auf Roadmap; Datenretention < kryptographischer Horizont |
| **Key Leakage vor Shredding** | Memory Protection (perspektivisch TEE), Code-Audits |

---

## Was das für die Architektur bedeutet

- `K_trans` darf **niemals** geloggt werden
- `K_trans` muss im Memory sicher überschrieben werden (kein GC-Dependency)
- Der Audit-Log darf nur Ciphertext enthalten, nie Plaintext-PII
- Eine künftige Rechtsprüfung muss **die tatsächliche Implementierung** bewerten — Änderungen am Shredding-Mechanismus erfordern Neubewertung

---

## Status

Legal Opinion: NICHT VORHANDEN — nur interner Engineering-Entwurf (DP-05)  
Unabhängiges externes Audit: AUSSTEHEND (empfohlen vor erster kommerzieller Nutzung)
