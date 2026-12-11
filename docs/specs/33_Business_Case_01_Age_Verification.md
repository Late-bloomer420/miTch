# 33 — Business Case 01: Privacy-Preserving Age Verification (16/18+) — Age-Restricted Commerce Pilot

Stand: 2026-12-11 — updated per the pilot decision in [#380](https://github.com/Late-bloomer420/miTch/issues/380): delivery-level scenario, DACH focus, floor pricing from #374.

## 1) Positioning (core clarification)
miTch is **not** an Identity Provider.
miTch is a **user-controlled authorization/proof mediation layer**:
- authoritative identity data (e.g., DOB) stays with issuer/state systems and/or user-controlled wallet storage
- the requester gets only the **minimal proof** needed for the specific purpose (`age_gte=16/18`)
- the requester does **not** receive raw DOB, ID copies, or account data unless policy and law explicitly require it

Primary scenario (per #380): **age-restricted commerce in DACH — alcohol, tobacco, e-cigarettes — at checkout and at the door (delivery level).** German JuSchG § 9 requires the check at handover, not just at order level; Austria: Land-level youth protection law (verify per Bundesland before launch).

This aligns with the project's non-negotiables (minimization, fail-closed, no centralized identity custody).

---

## 2) Problem
Age-restricted sellers must verify age at handover and document the check. Today this means ID checks by delivery staff, AV vendors at EUR 1-3 per check, non-compliant self-declaration, or full ID uploads. Over-collection (DOB storage, passport photos) creates GDPR risk; under-collection creates JuSchG liability (fines, licence risk, failed inspections).

## 3) Solution
For each verification request:
1. RP asks for predicate (`age_gte=16/18`) with purpose + policy reference.
2. User device/wallet validates request against local policy.
3. Proof is generated using issuer-backed credential/status context.
4. RP receives an allow/deny + receipt reference; no raw identity payload. **The receipt doubles as the documented proof of the age check at handover.**

---

## 4) Why now
- The JuSchG delivery-level duty is unambiguous and enforced; DSA proceedings against adult platforms make data-minimised age assurance the regulatory state of the art
- EUDI wallets arrive in DE on 02.01.2027 and in AT around summer 2027; German customers bring wallets from January
- Age verification market projected from ~USD 2.1bn (2025) to ~USD 7.65bn (2035), ~13.8% CAGR
- Didit's public price list ($0.15 NFC, $0.30-0.33 full KYC) shows the IDV price umbrella is breaking; cryptographic predicate checks cost fractions of a cent

---

## 5) ICP (Ideal Customer Profile)
- DACH online shops for alcohol, tobacco, e-cigarettes (self-serve, no procurement gate)
- Delivery platforms and services with alcohol in the basket (Getränkedienste, grocery/meal delivery)
- Wholesalers with B2C shops
- Phase 2 (same core): marketplaces (DSA Art. 30 trader verification), carsharing (mDL)

---

## 6) MVP scope
- Predicate: `age_gte=18` (mandatory); `age_gte=16` for beer/wine in DE
- Optional second predicate: `residency_eq=AT/DE`
- 1 issuer integration path
- 2 RPs for pilot (target: one shop + one delivery service, per the G-ARC gate in #380)
- Deterministic deny codes + WORM receipts (PII-minimal) — the receipt is the JuSchG documentation artifact

---

## 7) Monetization (floor pricing per #374)
- Per-verification: **EUR 0.02-0.08 per check** — clearly below Didit's $0.15 NFC floor and 10-30x below incumbent AV vendors at EUR 1-3 per check
- Volume tiers; monthly platform fee + bundled verification quota for shops
- Compliance add-on: audit-ready documentation export (receipts, gap register)

---

## 8) KPI for pilot success
- Verification success rate in controlled pilot
- Replay/context-swap blocked rate (target 100% blocked)
- Raw PII leakage findings (target 0)
- p95 verification latency ≤ 3 s at the door
- RP integration time-to-first-success < 1 day (self-serve)
- Cost per documented handover vs. incumbent AV (target: 10x lower)

---

## 9) Risk notes
- Issuer/status integration fidelity determines real trust value
- Degraded mode policy must remain deny-biased for high-risk cases
- AT youth protection is Land-level law: verify per Bundesland before launch
- Wallet adoption at the door is partial in 2027: the paper/ID fallback stays mandatory; the wallet path is additive, not a replacement
- The EU age verification solution may be free for VLOPs: differentiation lives with non-VLOP shops and privacy

---

## 10) Messaging sentence (external)
DE: „miTch weist das Alter kryptografisch nach, ohne dass Ausweisdaten beim Händler landen — an der Tür in drei Sekunden, dokumentiert und DSGVO-sauber."
EN: "miTch verifies age eligibility with cryptographic proof while keeping raw identity data out of requester systems — three seconds at the door, documented, GDPR-clean."

Related: #380 (pilot decision), #284 (monetization track), #283 (DE+AT age matrix), #326 (IDV baseline), #374 (pricing model), askmi-dev/vericred#66 (verifier API), askmi-dev/vericred PR #352 (QR verification flow).
