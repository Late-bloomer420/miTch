# Changelog

What changed on `master`, one line per merged pull request, newest first.

**Rules**

- This file records _what_ was merged, not whether it works. Test results, verified scope and dates live in the linked records under [`docs/qa/`](docs/qa/README.md); task state lives in [`docs/BACKLOG.md`](docs/BACKLOG.md); the current operating snapshot lives in [`STATE.md`](STATE.md). Do not copy test counts or status claims here.
- Every pull request adds its own line under the current month: its title, the PR link and, if it adds or updates a QA record, a link to that record.
- Entries are not rewritten after merge. A later correction is a new line that links the earlier PR.
- The log starts at the evidence baseline of 2026-10-14. Earlier changes: [`docs/SESSION_HISTORY.md`](docs/SESSION_HISTORY.md) and `git log`.

## 2026-12

- fix(mdoc): API-04 remainder — received DeviceNameSpacesBytes, OpenID4VP 1.0 handover, device-bound wallet DeviceAuth ([#340](https://github.com/Late-bloomer420/miTch/pull/340)) — evidence: [`API04_MDOC_DEVICE_AUTH_REMAINDER_2026-12-01.md`](docs/qa/API04_MDOC_DEVICE_AUTH_REMAINDER_2026-12-01.md)

## 2026-11

- docs(business): sourced competitor examples (openapi, Digidentity) and Nictiz/VWS healthcare-wallet event in S07 ([#320](https://github.com/Late-bloomer420/miTch/pull/320))
- fix: API audit Stage 0 — close API-01..05 with code and negative tests ([#312](https://github.com/Late-bloomer420/miTch/pull/312)) — evidence: [`API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md`](docs/qa/API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md)
- docs(adr): ADR-012 audit anchor backend (RFC 9162 log default, L2 optional, no own chain) for #295/L2A-03 + post-merge QA record ([#315](https://github.com/Late-bloomer420/miTch/pull/315)) — evidence: [`POST_MERGE_VERIFICATION_2026-11-20.md`](docs/qa/POST_MERGE_VERIFICATION_2026-11-20.md)
- docs(changelog): add #298, #300 and #302 ([#309](https://github.com/Late-bloomer420/miTch/pull/309))
- perf: port Jules micro-optimizations from closed #163 and #164 ([#308](https://github.com/Late-bloomer420/miTch/pull/308))
- docs(qa): build/test performance baseline 2026-11-19 ([#304](https://github.com/Late-bloomer420/miTch/pull/304)) — evidence: [`BUILD_TEST_PERFORMANCE_BASELINE_2026-11-19.md`](docs/qa/BUILD_TEST_PERFORMANCE_BASELINE_2026-11-19.md)
- fix(audit-log): label fallback anchor receipts as mocked ([#301](https://github.com/Late-bloomer420/miTch/pull/301))
- fix(demo): Startskript passt zur HTTPS-Wallet, Trace meldet Zustellung wahrheitsgemäß ([#265](https://github.com/Late-bloomer420/miTch/pull/265))
- docs: Archiv-Inventar für Pakete und Doku-Ordner (Vorschläge, nichts verschoben) ([#266](https://github.com/Late-bloomer420/miTch/pull/266))
- docs: map observable trust assurances, role boundaries and milestones ([#178](https://github.com/Late-bloomer420/miTch/pull/178))
- perf: Optimize Date sorting using Schwartzian transform ([#165](https://github.com/Late-bloomer420/miTch/pull/165))
- docs: introduce CHANGELOG.md and record the #189 merge in STATE and backlog ([#249](https://github.com/Late-bloomer420/miTch/pull/249))
- docs(qa): review the 2026-11-03 API audit against d7f0e77 (#299) ([#302](https://github.com/Late-bloomer420/miTch/pull/302)) — evidence: [`API_AUDIT_REVIEW_2026-11-18.md`](docs/qa/API_AUDIT_REVIEW_2026-11-18.md)
- docs(session): record Session 23 — #247 scope split assessed and not carried out ([#300](https://github.com/Late-bloomer420/miTch/pull/300))
- test(verifier-demo): cover credential expiry in the age_over_18 profile ([#298](https://github.com/Late-bloomer420/miTch/pull/298)) — evidence: [`AGE_OVER_18_EXPLORATION_PROFILE_2026-11-18.md`](docs/qa/AGE_OVER_18_EXPLORATION_PROFILE_2026-11-18.md)
- fix: clarify age claims and test issuer-attested disclosure ([#287](https://github.com/Late-bloomer420/miTch/pull/287))
- docs(tasks): scope slim age-verifier template and map open PRs ([#290](https://github.com/Late-bloomer420/miTch/pull/290))
- fix(shared-crypto): trust list fails closed outside explicit dev mode (#240) ([#276](https://github.com/Late-bloomer420/miTch/pull/276))
- fix(verifier-demo): select issuer JWKS key by kid, fail closed when ambiguous ([#292](https://github.com/Late-bloomer420/miTch/pull/292)) — evidence: [`ISSUER_KID_SELECTION_2026-11-18.md`](docs/qa/ISSUER_KID_SELECTION_2026-11-18.md)
- docs(security): static inventory of reduced-assurance modes (#242) ([#279](https://github.com/Late-bloomer420/miTch/pull/279))
- chore(ci): remove Gemini bot workflows and slash commands (no API quota) ([#303](https://github.com/Late-bloomer420/miTch/pull/303))
- feat(verifier-demo): add non-official age_over_18 exploration profile ([#291](https://github.com/Late-bloomer420/miTch/pull/291)) — evidence: [`AGE_OVER_18_EXPLORATION_PROFILE_2026-11-18.md`](docs/qa/AGE_OVER_18_EXPLORATION_PROFILE_2026-11-18.md)
- docs(security): STRIDE × LINDDUN threat model roadmap and issue mapping ([#187](https://github.com/Late-bloomer420/miTch/pull/187))
- docs(architecture): decoupling audit ARCH-01..09, re-verified against 624cf9a ([#188](https://github.com/Late-bloomer420/miTch/pull/188))
- docs(security): Security- und Privacy-Review 2026-10-19 ([#192](https://github.com/Late-bloomer420/miTch/pull/192))
- docs: research intake — formal verification & discrete math in credential systems (#196–#199) ([#200](https://github.com/Late-bloomer420/miTch/pull/200))
- docs(eudi): reconcile upstream requirements through November 9 ([#228](https://github.com/Late-bloomer420/miTch/pull/228))
- docs(design): pre-login "what websites can already see" panel (#220) ([#234](https://github.com/Late-bloomer420/miTch/pull/234))
- chore(verifier-demo): remove stray npm package-lock.json (13 phantom Dependabot alerts) ([#231](https://github.com/Late-bloomer420/miTch/pull/231))
- docs(session): record Session 22 — trail #16 merge, ruleset repair, Dependabot cleanup ([#274](https://github.com/Late-bloomer420/miTch/pull/274))
- docs: phase0-security forensics, method assessment, Reticulum research input ([#244](https://github.com/Late-bloomer420/miTch/pull/244)) — evidence: [`PHASE0_SECURITY_CLEANUP_FORENSICS_2026-10-29.md`](docs/qa/PHASE0_SECURITY_CLEANUP_FORENSICS_2026-10-29.md), [`PHASE0_SECURITY_METHOD_ASSESSMENT_2026-10-29.md`](docs/qa/PHASE0_SECURITY_METHOD_ASSESSMENT_2026-10-29.md)
- docs(compliance): honesty pass — regulatory role map, corrected gap report, honest-scope headers ([#236](https://github.com/Late-bloomer420/miTch/pull/236))
- fix(deps): wave 2 — clear remaining 93 Dependabot alerts via pnpm overrides (audit now 0) ([#272](https://github.com/Late-bloomer420/miTch/pull/272))
- fix(deps): clear all 153 Dependabot alerts (stray lockfile, zod 4, pnpm 10, override waves) ([#269](https://github.com/Late-bloomer420/miTch/pull/269))
- docs(agents): never change repo settings/rulesets via API/CLI without explicit approval ([#267](https://github.com/Late-bloomer420/miTch/pull/267))
- docs(architecture): 2026-11-03 API/protocol audit, 4-stage v2 plan, QR/onboarding & HPI/k-TAA unlinkability + enable Entire ([#247](https://github.com/Late-bloomer420/miTch/pull/247)) — evidence: [`API_PROTOCOL_REALITY_AUDIT_2026-11-03.md`](docs/qa/API_PROTOCOL_REALITY_AUDIT_2026-11-03.md)

## 2026-10

- fix(deps): pin fast-uri >=3.1.7 — clear 7 high advisories (SEC-AUDIT-2) ([#229](https://github.com/Late-bloomer420/miTch/pull/229)) — evidence: [`SECURITY_AUDIT_2_FAST_URI_2026-10-25.md`](docs/qa/SECURITY_AUDIT_2_FAST_URI_2026-10-25.md)
- chore: pre-transfer cleanup — restore ADOPT-1 spec, ignore local tool output ([#233](https://github.com/Late-bloomer420/miTch/pull/233))
- fix(deps): pin body-parser 1.20.9 for the Express 4 runtime chain (SEC-AUDIT-2) ([#227](https://github.com/Late-bloomer420/miTch/pull/227)) — evidence: [`SECURITY_AUDIT_2_BODY_PARSER_2026-10-25.md`](docs/qa/SECURITY_AUDIT_2_BODY_PARSER_2026-10-25.md)
- chore(deps): upgrade Vite 6 to 8 in wallet-pwa and verifier-demo frontend ([#230](https://github.com/Late-bloomer420/miTch/pull/230))
- test(shared-crypto): share SLH-DSA keygen/sign fixture on top of #225 ([#226](https://github.com/Late-bloomer420/miTch/pull/226)) — evidence: [`PQC_SLH_DSA_TEST_TIMEOUT_2026-10-25.md`](docs/qa/PQC_SLH_DSA_TEST_TIMEOUT_2026-10-25.md)
- test(shared-crypto): scoped 120s timeout for SLH-DSA-SHA2-128s tests ([#225](https://github.com/Late-bloomer420/miTch/pull/225))
- docs(qa): record wallet-side WebAuthn assertion verification (#218) ([#223](https://github.com/Late-bloomer420/miTch/pull/223)) — evidence: [`WEBAUTHN_ASSERTION_VERIFICATION_2026-10-25.md`](docs/qa/WEBAUTHN_ASSERTION_VERIFICATION_2026-10-25.md), [`WEBAUTHN_FAIL_CLOSED_2026-07-12.md`](docs/qa/WEBAUTHN_FAIL_CLOSED_2026-07-12.md)
- fix(connect): enforce stored age profile and integrate wallet handoff ([#224](https://github.com/Late-bloomer420/miTch/pull/224)) — evidence: [`CONNECT_PROFILE_INTEGRATION_2026-10-25.md`](docs/qa/CONNECT_PROFILE_INTEGRATION_2026-10-25.md)
- feat(wallet): verify passkey-signed decision capsules (closes #218) ([#222](https://github.com/Late-bloomer420/miTch/pull/222))
- feat(wallet): verifiable proof tokens signed with the identity key ([#221](https://github.com/Late-bloomer420/miTch/pull/221))
- feat(shared-crypto): verifiable passkey identity assertions ([#219](https://github.com/Late-bloomer420/miTch/pull/219))
- test(verifier-backend): raise vitest timeout to 30s — app-import flake fix ([#211](https://github.com/Late-bloomer420/miTch/pull/211))
- fix(wallet): boot once per mount under StrictMode ([#217](https://github.com/Late-bloomer420/miTch/pull/217))
- fix(wallet-pwa,shared-crypto): resolve onboarding and WebAuthn console warnings ([#216](https://github.com/Late-bloomer420/miTch/pull/216))
- chore: unblock the merge queue — advisory Gemini review, re-applied #147/#148 ([#153](https://github.com/Late-bloomer420/miTch/pull/153))
- style(wallet): run Prettier on App.tsx ([#215](https://github.com/Late-bloomer420/miTch/pull/215))
- feat(wallet): cut navigation from 10 to 7 tabs ([#213](https://github.com/Late-bloomer420/miTch/pull/213))
- fix(wallet): honest trust badge and polish the trusted channel layout ([#210](https://github.com/Late-bloomer420/miTch/pull/210))
- fix(wallet-pwa): move CSP frame-ancestors from meta tag to HTTP response headers ([#212](https://github.com/Late-bloomer420/miTch/pull/212))
- fix(verifier): enforce one-shot numeric-age presentation profile ([#208](https://github.com/Late-bloomer420/miTch/pull/208)) — evidence: [`ACTIVE_AGE_PROFILE_2026-10-25.md`](docs/qa/ACTIVE_AGE_PROFILE_2026-10-25.md)
- fix(ci): fail on critical audit findings and unverifiable reports ([#194](https://github.com/Late-bloomer420/miTch/pull/194)) — evidence: [`SECURITY_AUDIT_GATE_2026-10-24.md`](docs/qa/SECURITY_AUDIT_GATE_2026-10-24.md), [`SECURITY_AUDIT_GATE_2026-10-25.md`](docs/qa/SECURITY_AUDIT_GATE_2026-10-25.md)
- fix(deps): pin proxy-addr >=2.0.8 — clear the critical audit advisory (SEC-AUDIT-2) ([#206](https://github.com/Late-bloomer420/miTch/pull/206))
- ci: run required checks on merge_group events ([#209](https://github.com/Late-bloomer420/miTch/pull/209))
- style(wallet): calm trusted channel surface ([#129](https://github.com/Late-bloomer420/miTch/pull/129))
- fix(deps): raise postcss override floor to 8.5.25 ([#207](https://github.com/Late-bloomer420/miTch/pull/207))
- docs: harden G1 interview kit against accidental PII commits ([#202](https://github.com/Late-bloomer420/miTch/pull/202))
- docs: carry repository ecosystem map over from #141 ([#205](https://github.com/Late-bloomer420/miTch/pull/205))
- chore(phase0-security): remove commented-out erasure demo ([#204](https://github.com/Late-bloomer420/miTch/pull/204))
- fix(predicates): use crypto.randomUUID for decisionId ([#203](https://github.com/Late-bloomer420/miTch/pull/203))
- docs(poc-hardened): scope DPIA erasure and breach claims to what AskMI can prove ([#191](https://github.com/Late-bloomer420/miTch/pull/191))
- fix(security): port #141 code hardening — recovery fail-closed, verifier CORS/session isolation ([#195](https://github.com/Late-bloomer420/miTch/pull/195))
- feat(discrete-core): Vorlesung „Mengen & Abbildungen" als fail-closed Kernbibliothek ([#189](https://github.com/Late-bloomer420/miTch/pull/189)) — evidence: [`DISCRETE_CORE_REVIEW_2026-10-23.md`](docs/qa/DISCRETE_CORE_REVIEW_2026-10-23.md)
- docs: add AskMI G1 interview kit ([#201](https://github.com/Late-bloomer420/miTch/pull/201))
- feat(connect): ADOPT-1.2-code — first @askmi/connect implementation slice ([#193](https://github.com/Late-bloomer420/miTch/pull/193)) — evidence: [`CONNECT_LIFECYCLE_CORRECTION_2026-10-24.md`](docs/qa/CONNECT_LIFECYCLE_CORRECTION_2026-10-24.md)
- test(verifier-sdk): make ciphertext-tamper test deterministic ([#190](https://github.com/Late-bloomer420/miTch/pull/190))
- docs: preserve goals and scoped evidence; qualify demo assurances ([#174](https://github.com/Late-bloomer420/miTch/pull/174)) — evidence: [`PCC_LEARNINGS_REPO_AUDIT_2026-10-14.md`](docs/qa/PCC_LEARNINGS_REPO_AUDIT_2026-10-14.md)
