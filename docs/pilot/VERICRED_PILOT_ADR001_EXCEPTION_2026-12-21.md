# ADR-001 exception: stable identifiers in the VeriCred QR pilot (2026-12-21)

**Status:** Approved, time-boxed. Approved by the repository owner (Late-bloomer420) on 2026-12-21 in the project review thread.
**Scope:** The VeriCred QR pilot path only (PRs #352, #362, #383), as reviewed at head `7408a70c80cb473a79c22b9800f9a9ed53476838`.
**Expires:** at whichever comes first: the end of the VeriCred pilot, the exit criteria below being met, or 2027-03-31.

This record documents a deliberate deviation. It is not evidence that the pilot is unlinkable, and it does not weaken the ADR-001 goal.

## The constraint

ADR-001 ([`docs/specs/27_ADR_Closure_Record.md`](../specs/27_ADR_Closure_Record.md)) says: "No cross-RP stable identifiers in proof artifacts." DECISION_005 and [`METADATA_BUDGET_V1`](../ops/METADATA_BUDGET_V1.md) support the same promise. This is a project promise. SD-JWT VC and OID4VP do not require it.

## What deviates

Facts, checked against the code at the head above:

- `src/apps/wallet-pwa/src/services/VeriCredPilotOffer.ts` (credential import, about lines 105–112) checks `iss`, `vct`, `cnf.jkt`, `status` and `exp`. It accepts issuer-signed, always-visible `sub` and `jti` and stores the credential.
- Every presentation sends the whole issuer JWT. A verifier therefore receives:
  - `sub`, an issuer-side pseudonym that is stable per holder;
  - `jti`, a credential identifier that is the same every time the credential is presented;
  - `status.idx`, the holder key (`cnf.jkt`) and the issuer signature. These are linkable too, as with any reused SD-JWT VC (compare threat model I-9).
- `src/packages/oid4vp/src/demo-flow.ts` adds `'jti'` to `METADATA_KEYS`. The verifier treats it as metadata rather than as an unexpected claim, so these credentials are accepted rather than failing closed.
- The dry-run record [`VERICRED_QR_BROWSER_DRY_RUN_2026-12-05.md`](VERICRED_QR_BROWSER_DRY_RUN_2026-12-05.md) observed these fields. It also observed that the issuer's interop log records `credentialIds` and `holderEmail`.

## Impact

- Any verifier can recognize the same credential, and so the same holder, across sessions.
- Verifiers that share data can link the holder across relying parties.
- If the issuer and a verifier collude, the issuer log can re-identify the holder.

The pilot's claim minimization still holds: the only business claim disclosed is `age_over_18`. The deviation is about linkability, not about what is disclosed.

## Why accept it for now

This is an assessment, not a fact. The pilot needs a working end-to-end flow with an external issuer, and the issuer controls the credential format. Rejecting `sub`/`jti` in the wallet would block the pilot until VeriCred changes its issuance. A visible, bounded exception is preferred to a silent one.

## Conditions while the exception is active

1. **Gating:** the path stays behind the pilot-only configuration: verifier `VERICRED_QR_PILOT=1`, wallet `VITE_VERICRED_PILOT_*` in development builds. It must not become a default or production path.
2. **Holders:** Synthetic holders only. Real-person data remains prohibited until all ADR-001 exception exit criteria are satisfied, negative tests pass, issuer logging and retention policies are approved, and residual correlation risks are explicitly reviewed. Neither logging approval nor exception expiry constitutes authorization.
3. **Claims:** no pilot material, demo, sales or marketing text may claim unlinkability or "no tracking across sites" for this flow. Claim minimization (a single boolean) may be stated.
4. **Visibility:** threat model entry I-11 in [`ADR-009_Threat_Model.md`](../03-architecture/mvp/ADR-009_Threat_Model.md) and finding PV-01 in [`FINDINGS_BACKLOG.md`](FINDINGS_BACKLOG.md) stay open until the exit criteria are met.

## Exit criteria (closes the exception)

1. VeriCred issues pilot credentials without always-visible `sub` and `jti`, or makes them selectively disclosable and the wallet never discloses them.
2. `redeemVeriCredPilotOffer` rejects issuer-signed payloads that carry always-visible `sub` or `jti`, with a negative test.
3. `'jti'` is removed from `METADATA_KEYS` in `demo-flow.ts`, so the verifier fails closed again, with a negative test.
4. Remaining linkability through reused `cnf`/signature/`status.idx` is handled as in I-9 (single-use credentials or batch issuance), or recorded as a residual risk that has been explicitly reviewed.

Expiry ends the exception, not the prohibition on real-person data in condition 2.

## Provenance

- Finding raised by the "miTch Privacy & Protocol Invariant Guardian" review of `cb92c12..7408a70` on 2026-12-19, then verified against the source. Severity medium. Confidence high that the identifiers are transmitted.
- A security review of the same range found no exploitable vulnerability.
- The owner chose "document an ADR-001 exception" over "reject in the wallet" and "clarify with VeriCred first".
- On 2026-12-23 the owner tightened condition 2. It previously required synthetic holders only until the issuer logging policy was agreed, which would have allowed real holders while the identifiers were still correlatable.
