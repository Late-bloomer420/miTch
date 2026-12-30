# ADR-008 — Batch Credentials Strategy (Unlinkable Multi-Credential Issuance)

**Status:** PROPOSED
**Date:** 2026-03-14
**Owner:** Architecture Lead
**Decision:** Batch-Issuance von bis zu 8 Credentials in einer Session mit per-Credential Shredding und Nullifier-Rotation

## Context
Nach ADR-007 (AI Orchestrator) fehlt eine formale Strategie für Batch-Credentials.
Im Backlog (Task B-08) und in der REFACTORING_ROADMAP wird „batch_credential“ nur als Stub erwähnt.
EUDI-CIR und DSGVO Art. 25 verlangen, dass auch Massenfreigaben (z. B. Führerschein + Alter + Student-Status gleichzeitig) keine Linkability oder Metadata-Leaks erzeugen dürfen.

## Decision
**Batch-Issuance wird strukturell erzwungen durch:**
- **Single Session mit Multi-SD-JWT**: Ein WebAuthn-Confirm → bis zu 8 unabhängige SD-JWTs mit je eigenem pairwise-ephemeren Key
- **Per-Credential Nullifier + Shredding**: Jeder Credential erhält eigenen HKDF-derived Key; nach Auslieferung sofort $0x00-Überschreiben des jeweiligen Keys
- **Policy-Engine Batch-Check**: `allowBatch(n)` prüft lokal Datensparsamkeit + Unlinkability-Score; bei > 0 → Fail-Closed
- **Blind Provider Enforcement**: miTch-Proxy sieht nur den finalen Batch-Proof, niemals die einzelnen Credentials oder deren Zusammenhang

**Technische Umsetzung:**
- `@askmi/wallet-core` erweitert um `issueBatchCredentials(claims[])`
- `@askmi/shared-crypto` rotiert automatisch Nullifier pro Credential
- Fail-Closed: Bei jeder Batch-Session wird die Session-ID sofort nach Abschluss shredded

## Alternatives Considered
- Separate Sessions pro Credential → schlechte UX + mehr Human-in-the-Loop-Interaktionen
- Ein großer zusammenhängender JWT → verstößt massiv gegen Unlinkability + Blind Provider

## Consequences
✅ **Human-in-the-Loop** bleibt erhalten (ein WebAuthn-Confirm für den gesamten Batch)
✅ **Crypto-Shredding** wird auf Batch-Ebene erweitert (pro-Credential $0x00)
✅ **Smart Policy Engine** entscheidet lokal über Batch-Größe und Zulässigkeit
✅ **Blind Provider** bleibt blind (kein Zusammenhang zwischen Credentials sichtbar)

## Acceptance Evidence
- Test-Suite: 8-Credential-Batch + Linkability-Attack-Vektoren
- Demo in `verifier-demo` (Batch vs. Single)
- EVIDENCE_PACK-Erweiterung mit Performance-Messung

## Implementation Notes
- Task B-08 in BACKLOG Phase 3 (Batch Credential Support)
- Verknüpfung mit ADR-001 (Credential Stack), ADR-005 (Metadata) und ADR-006 (Recovery)

## References
- miTch-Manifest (Crypto-Shredding + Blind Provider)
- EUDI-CIR Art. 9 (Unlinkability) + Art. 12 (Batch Support)
- SD-JWT RFC (Multi-Claim Batching)
- BSI TR-02102 (Schlüsselrotation)

## Change Log
+ 2026-03-14: Initial Proposal (PROPOSED)

## Proposed implementation addendum — stored SD-JWT release boundary (#171, 2026-12-30)

Narrow repair candidate for the existing stored SD-JWT flow only. It does not
change the batch issuance strategy, add ZK capabilities or close #171/#429.

- After the existing request/capsule authorization, read the matching format,
  metadata and payload from one encrypted storage revision. Do not decrypt a
  consumed or wrong-format row. For single-use only, coordinate preparation and
  release with the existing credential-key-pair / reset Web Lock (bounded wait;
  no unavailable-lock fallback). Snapshot the request and recheck the same
  authorization and exact allowed claims at grant, before CAS, and before
  return. Expiry during commit consumes conservatively without release.
- Proof generation is local. Before releasing the first prepared token, replace
  the exact encrypted revision with an encrypted empty tombstone in one
  read-write IndexedDB transaction. Wait for transaction commit. A concurrently
  changed, deleted or consumed row, unavailable atomic adapter or aborted
  transaction does not release a token. No ordinary public return of the token
  can precede committed consumption.
- A known failure in local proof preparation does not consume. From successful
  conditional replacement onward, consume conservatively, including a failed
  or uncertain subsequent network attempt; do not make a credential reusable.
  This may require fresh issuance even when the proof never reached a recipient.
  The user sees the consumed metadata, not an external erasure or delivery claim.
- Reusable stored credentials keep their existing reusable behavior. Logical
  replacement of stored ciphertext is not physical disk or RAM erasure. Existing
  encrypted revision identity is a concurrency precondition, not an integrity
  guarantee for the unauthenticated index metadata, nor protection from rollback
  or an attacker copying the key/token before consumption.
- Alternatives: an in-memory flag or check-then-save alone fails across tabs and
  can recreate a deleted row. Consuming before local proof preparation loses
  credentials on known pre-release errors. Waiting until after network response
  allows concurrent or uncertain-delivery reuse. The chosen **local release**
  boundary eliminates that window without claiming that the network received it.
- Active issuance creates a fresh random storage ID. The lower-level
  addSdJwtVc/save import API can still replace an existing ID; copied credentials,
  reimports under another ID, old wallet versions and restored backups remain
  separate rollback/reimport concerns. The legacy generatePresentation path,
  its audit state machine, proximity sending, and the complete shared lifecycle
  remain open (#429/#171); no production or unlinkability claim follows.

Evidence and residual risk: [2026-12-30 scoped candidate QA](../../qa/STORED_SDJWT_RELEASE_BOUNDARY_2026-12-30.md).
