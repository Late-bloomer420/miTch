# INTERNAL ENGINEERING DRAFT — Crypto-Shredding and GDPR Art. 17

> **Status (2026-12-09): internal engineering draft, not legal advice, not a legal opinion.**
> No external counsel has reviewed or signed this document. An earlier version carried an attorney
> name, title and "Approved and Signed" block whose authorship could not be verified in this
> repository (see honest-scope note of 2026-10-27, issue #235). That attribution and signature were
> removed so this file cannot be mistaken for a signed opinion. Independent review is tracked as
> **DP-05** in [`docs/BACKLOG.md`](../BACKLOG.md). Until then, the erasure effect described here is an
> **assumption**, not an established legal position (`docs/MATURITY_AND_LIMITATIONS.md`).

**Audience:** AskMI/miTch team (internal)
**Original draft date:** 2026-01-26
**Subject:** Can crypto-shredding of a per-session key serve as erasure under GDPR Art. 17?

---

## 1. Summary

This draft describes the engineering argument that destroying the per-session decryption key
(`K_trans`), while retaining the encrypted audit artifacts, may satisfy the "right to erasure"
(Art. 17 GDPR), provided the key has sufficient entropy and is destroyed irreversibly.

**This is a hypothesis to be tested by qualified counsel and, where relevant, a DPO.** It must not be
presented externally as a legal conclusion.

## 2. Technical Fact Pattern (design intent)

The design intends a "Forget-Me-Not" protocol characterized by:
1.  **Ephemeral Key Generation**: A unique symmetric key `K_trans` (AES-256) is generated for each presentation session.
2.  **Encryption of PII**: Personal data generated during the session is encrypted with `K_trans` before being written to the audit log.
3.  **Destruction**: Upon session completion, `K_trans` is overwritten in memory (`SecureBuffer.shred()`) and the pointer is nullified.
4.  **Residual Data**: The encrypted ciphertext remains in the log; without the key it cannot be read by reasonable means.

Implementation caveats that bear directly on the legal argument: browser JavaScript cannot guarantee
secret erasure (runtime copies, GC), `secure-memory` lists runtime copies/timeout cancellation as open,
and `audit-log` durable storage has open findings (`CLAUDE.md`, `docs/MATURITY_AND_LIMITATIONS.md`).
A legal review must assess the implemented path, not only this design description.

## 3. Engineering Argument (unreviewed)

### 3.1. Erasure and anonymisation
The GDPR does not prescribe a physical deletion method. Recital 26 states that anonymous data is no
longer personal data. The argument is that ciphertext whose key no longer exists anywhere is, in
effect, beyond use. **Open question for counsel:** whether retained ciphertext is "anonymous" under
Recital 26 or remains encrypted (pseudonymised) personal data, and whether that suffices for Art. 17.

### 3.2. Encryption as a technical measure (Art. 32)
Encryption is named in Art. 32(1)(a) as an appropriate technical measure. That establishes encryption
as a security measure; it does **not** by itself establish that key destruction equals erasure.

### 3.3. Sources — corrected
*   **EDPB Guidelines 04/2020** — cited in the original draft as supporting key destruction as
    anonymisation. **This citation is incorrect:** Guidelines 04/2020 concern location data and
    contact-tracing tools in the context of the COVID-19 outbreak. Do not cite them for this point.
    (Also recorded in BACKLOG DP-05.)
*   **Austrian DSB** — the original draft claimed the DSB "has ruled in favor of deletion concepts where
    re-identification is technically impossible". **No decision was cited and none has been verified.**
    Counsel should identify whether any DSB decision on anonymisation as a means of deletion applies,
    and whether it extends to key destruction.
*   Sources still to be researched by counsel: EDPB/WP29 guidance on anonymisation techniques, national
    DPA guidance on encryption-based deletion, and any CJEU case law on the identifiability test.

## 4. Risks to the Argument

*   **Quantum / cryptographic horizon**: if the cipher is later broken, retained ciphertext becomes
    readable again. Mitigation: retention shorter than the cryptographic horizon; PQC roadmap.
*   **Key leakage before destruction**: if `K_trans` is logged, copied or leaked, erasure is void.
    Mitigation: memory protection (prospectively a TEE), code audits, tests that the key is never logged.
*   **Implementation gap**: see caveats in §2.

## 5. Status

No formal legal opinion exists. Required before any external claim that crypto-shredding fulfils
Art. 17: independent review by qualified counsel (BACKLOG DP-05).
