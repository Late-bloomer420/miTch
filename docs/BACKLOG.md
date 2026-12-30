# AskMI — Master Backlog

**2026-11-21 — full local run at `b00eb14`:** build 31/31, test 49/49 (2659 passed, 0 failed),
lint 0 errors, and all three apps start and answer probes; [dated evidence](qa/FULL_BUILD_TEST_DEV_2026-11-21.md).
This is current evidence, not a goal change. Open acceptance work stays as listed: the
clean-checkout RC report and failure-gating browser E2E (Wave 1 exit), a re-run of the real
credential flow, and the `wallet-pwa` Vite config warnings (`__dirname`, extensionless import).

**2026-11-19 — Build/test runtime baseline (branch `docs/qa-perf-baseline-2026-11-19`, clean revision `70c7aef`):**
first measured baseline for `pnpm build`/`pnpm test` (Windows, Node 24, 12 cores): warm test run 1.7 s turbo ("FULL TURBO", 49/49 cached) / 3.3 s wall; full cold test graph (`turbo run test --force`, 50 tasks incl. `@askmi/poc-hardened`, which `pnpm test` excludes) 3 m 7.5 s turbo / **3 m 11.1 s wall**. Top suite wall clocks under that full load: evidence 83.3 s (13.6 s isolated — ~6x CPU contention; its real `spawnSync` subprocess tests are the package's purpose, no change recommended) and wallet-pwa 78.2 s (worker-aggregated import time dominates; environment startup measured 6 ms). A preliminary timing taken on an unversioned dirty local tree was retracted as non-reproducible and is superseded by these committed-revision numbers. `turbo.json` defines no `inputs`; CI keeps a cold Turbo cache per run plus a duplicate `pnpm build` in the layer-validation job. [Dated evidence, commands and limits](qa/BUILD_TEST_PERFORMANCE_BASELINE_2026-11-19.md). Follow-ups proposed, NOT implemented: turbo `inputs`, CI Turbo cache, wallet-pwa module-import-cost investigation, demo/pilot environment hosting (owner decision). Docs-only; no code changed, no release or pilot gate moves.

## What to work on first

Start with the [first delivery milestone](https://github.com/Late-bloomer420/miTch/milestone/1). It brings together two questions. Can a buyer describe a costly problem in approving a hotel check-in request? Can a reviewer establish exactly what information survives one synthetic age check? DACH hospitality is the commercial hypothesis. The age check is a technical reference. Product owns any decision to change the first market.

| Order | Who leads | First action | What counts as done |
|---|---|---|---|
| Now | Product owner | Reconcile the private interview tally for the **22 November 2026** offer review. Use the [interview kit](05-business/ASKMI_G1_INTERVIEW_KIT.md). | The founder records the G1 and G2 decisions, anonymised counts or explicit unknowns, and the next action in the [commercial tracker](https://github.com/Late-bloomer420/miTch/issues/143). [Review task #305](https://github.com/Late-bloomer420/miTch/issues/305) |
| In parallel | Assurance lead, with an engineer to run the fixture | Follow one synthetic age check from issuer to application. Record which claims and artifacts each recipient can see or retain. | A reviewer can repeat the run from its revision and command. The table covers disclosures, receipts, logs and exports and identifies surfaces the reviewer could not inspect. [Evidence task #260](https://github.com/Late-bloomer420/miTch/issues/260) |
| At the decision | Product owner | Compare one buyer's workflow with its incumbent approach, using the discovery results. Choose a measurable difference such as staff minutes spent approving a change to a claim request. Record how the baseline was measured. | The owner names the buyer role, country, workflow and alternative, then records a reason to pursue, narrow, partner or park. [Buyer decision #284](https://github.com/Late-bloomer420/miTch/issues/284) |

### From discovery to a success story

1. **Buyer evidence.** G1 calls for 20 interviews, at least eight problem confirmations and three interviews with a budget owner, procurement trigger or deadline. G2 calls for two design partners and at least one paid Readiness Sprint with signed scope and success criteria. If evidence falls short, keep the expansion hold and record the next discovery question. [Market roadmap](GTM_SPRINT_ROADMAP.md)
2. **A repeatable handoff.** Once a partner agrees to a readiness exercise, write down the starting workflow, one metric and the success threshold together. Have someone outside the implementation team repeat the synthetic exercise. Record the observed value, revision, profile and limitations. Official-wallet interoperability and the live-credential pilot have separate acceptance criteria in the [technical roadmap](RELEASE_READINESS_ROADMAP.md) and [release tracker](https://github.com/Late-bloomer420/miTch/issues/142).
3. **A story the partner can verify.** Write one paragraph with the original problem, the before and after measurements, the workflow tested, what failed or remains unknown, and the partner's next decision. Get the partner's approval for any public wording. Keep raw scorecards and contracts private.

### Running the work

Use the GitHub label for the group leading the task.

- `group: product` owns buyer, offer and priority decisions.
- `group: engineering` owns the working integration and its reproducible handoff.
- `group: assurance` reviews privacy and security evidence and records residual findings.

One person can cover several roles. When the author also reviews a result, record it as a self-review. The existing independent review gate still applies.

- **Intake.** Search for the outcome first. Add a checklist to the existing issue when the same person can deliver it. Open a linked delivery task for a separate owner or separately verifiable result. Select one `group:` label for the lead. Keep existing component, security and decision labels where applicable.
- **Weekly selection.** At a 20-minute weekly review, open the milestone, read the evidence on the last item and choose one next action per available owner. An assignee is the person who has taken the work. Unassigned items are available. Record blockers on the issue with the decision needed and who can make it. Work outside the milestone stays in the backlog.
- **Handoff.** Engineering gives Assurance the revision, profile, command and expected result. Assurance records what was observed and what remains unknown. Product uses that record when discussing a capability with a buyer. Close the issue when its acceptance evidence is linked. The roadmap owner records any gate change on the relevant tracker.
- **When to form a department.** At each monthly review, look for a group with recurring work, a named lead with time to own it, and decisions or handoffs that repeatedly stall. If those conditions hold, give that lead a written mandate, capacity and a measure they own. Until then, manage the work through the group label and issue assignee.

**2026-11-18 — audit-log L2 anchor honest status (`fix/audit-log-l2-anchor-honest-status`, base `58d0af9`, change `a7ed22d`):**
PR #297 stops the L2 anchor client from reporting mocked submissions as `confirmed` and unchecked verifications as verified (SECURE-1 F-05/F-06, tasks `L2A-01`..`L2A-04`). This is a mitigation: no real anchoring exists. [Scoped evidence and limits](qa/L2_ANCHOR_HONEST_STATUS_2026-11-18.md). The SECURE-1 records stay unchanged; real anchoring remains OPEN under #294, backend decision under #295; `StateAnchorClient` labeling landed via #301 (`21fc573`), #296 close proposed. No release or pilot gate moves.

**2026-11-03 — API & protocol reality audit + 4-stage v2 architecture plan (`chore/enable-entire`, executable baseline `002ce5e`):**
recorded 7 scoped findings (`API-01`..`API-07`) in [`qa/API_PROTOCOL_REALITY_AUDIT_2026-11-03.md`](qa/API_PROTOCOL_REALITY_AUDIT_2026-11-03.md) and the 4-stage architecture & remediation plan (`API-V2-S0`..`S3`) in [`tasks/API_V2_ARCHITECTURE_PLAN_2026-11-03.md`](tasks/API_V2_ARCHITECTURE_PLAN_2026-11-03.md). Qualifies overlapping claims in `EUDI_CIR_MATRIX.md` and `03_ARCHITECTURE.md` (`API-06` closed in docs) without duplicating `#170`–`#173` or `#97`. Code remediation starts in Stage 0 (`API-V2-S0`); no release or pilot gate moves.

**2026-10-25 — #170 remaining Connect integration:** implemented on the fix
branch, with a stored-request wallet handoff, mounted verifier adapter, exact
numeric-age profile and real signed HTTP negatives. [Evidence and limits](qa/CONNECT_PROFILE_INTEGRATION_2026-10-25.md).
Implementation and scoped closure are tracked in #224 (closes #170 on merge);
#97, #171–#173 and pilot/release gates remain open. The older active-route entry below describes
its earlier partial slice.

**2026-10-25 — #170 active-route slice:** server-owned request snapshot, one-shot
attempt reservation, numeric-age eligibility and exact disclosure/VCT/submission
checks implemented on the fix branch. Real-signature HTTP negatives and minimized
results: [dated evidence](qa/ACTIVE_AGE_PROFILE_2026-10-25.md).
#170 remains OPEN for separate Connect profile enforcement and integration;
no pilot gate moves.

**2026-10-25 — minimum critical audit gate (#194):** PR #206 remediates the
critical proxy-addr advisory; the shared gate now passes the live report with
0 critical / 49 high findings and all 17 regression tests. Both audit workflows
enforce critical findings and unverifiable-report failures. [Scoped evidence](qa/SECURITY_AUDIT_GATE_2026-10-25.md).
High-severity enforcement/remediation remains OPEN under #185.

**2026-11-13 — high/critical audit gate (PR #257):** supersedes the last sentence above once
#257 merges. The shared gate then denies on any high or critical advisory. The PR reports
0 critical / 0 high (dated registry output; no `docs/qa/` record yet). #185 remains OPEN for
evidence provenance, SBOM/signed provenance, conformance and independent validation.

**2026-11-18 — time-boxed exception (PR #257):** GHSA-fc5q-39xc-vjpf (picomatch ≤ 4.0.7,
high, ReDoS) has no patched release and reaches only dev tooling. It is excepted in
`scripts/security-audit-exceptions.json` until 2026-12-18, and only while the
production-only audit (`pnpm audit --prod`) stays clean. Critical findings are never
excepted; entries expire after at most 90 days. Dated registry output, no `docs/qa/` record.

**2026-11-20 — exception removed; PR backlog cleared (base `8dd7f3e`):** the picomatch entry is
removed (the advisory no longer appears; the gate passes without it). The high/critical gate now
has its first [dated QA record](qa/SECURITY_AUDIT_GATE_2026-11-20.md), including a synthetic
negative. Stale npm lockfiles are removed. The PR cleanup that started 2026-10-23 is complete,
with 0 open PRs; [timeline, roadmap mapping and branch list](ops/PR_BRANCH_CLEANUP_2026-11-20.md).
New open tasks:

| Task | Priority | Status | Acceptance |
|---|---|---|---|
| SEC-AUDIT-5a pin pnpm in app images | P1 | Implemented in #310: corepack `pnpm@10.34.9`; images also moved from end-of-life `node:20` to `node:22`; guard `scripts/check-toolchain-pins.test.mjs` in CI. The first CI image run (2026-12-01) exposed older build defects, fixed in #310 ([evidence](qa/CONTAINER_IMAGES_2026-12-01.md)); the CI container-smoke result is authoritative | `issuer-mock`, `verifier-demo/backend` and `wallet-pwa` Dockerfiles use `pnpm@10.34.9` (corepack or explicit version); image build succeeds |
| SEC-AUDIT-5b frozen install in security workflow | P1 | Implemented in #310 | `ci-security.yml` uses `pnpm install --frozen-lockfile`; audit job stays green |
| BR-01 delete merged/closed branches | P2 | OPEN, owner | 60 listed branches deleted by the owner (agent push was refused with 403); three no-PR branches decided |
| W0-PIN Node version pin | P2 | OPEN, owner decision | CI and all images now use Node 22 (end of life 2027-04-30). Owner chooses 22 or 24 for local development, then declares it (`engines` or `.nvmrc`); CI, images and the guard's supported set follow |

## Current evidence-linked work — 2026-10-14

### Observable trust follow-up (planning, #178)

| Work | Priority / sequence | Status | Boundary |
|---|---|---|---|
| #175 understandable assurances and visible outcomes | P1 after first verified outcome | OPEN | Link existing evidence to plain-language promises; no new universal guarantee |
| #176 role separation and provider dependency/exit | P2 design; before independence claims | OPEN design | Selected RP profile; actual interoperability stays #97 |
| #177 agent advice versus authenticated action consent | P2 design; before live agent actions | OPEN contract investigation | Evaluation Boolean is not an approval token; runtime enforcement before a live action connector |

Product goals stay as listed in [Goals retained](security/TRUST_ASSURANCES_AND_ROLE_BOUNDARIES.md#goals-retained-implementation-gaps-remain-visible). [Five outcome milestones](security/TRUST_ASSURANCES_AND_ROLE_BOUNDARIES.md) fit inside #142's existing waves. No dates or gates change. #170's active-route slice is implemented and merged (#208/#224, closed 2026-10-25; [scoped evidence](qa/CONNECT_PROFILE_INTEGRATION_2026-10-25.md), limits per [dated evidence](qa/ACTIVE_AGE_PROFILE_2026-10-25.md)); remaining runtime work stays #171 and applicable #172/#173, plus the wallet-side final gate #180/#181. Do not duplicate those issues.

Executable baseline: `cacbc95e5ef884e59c688aea41081f8fb7f12fa6`.
[Current findings](security/REPO_EVIDENCE_STATUS_2026-10-14.md), [dated probes](qa/PCC_LEARNINGS_REPO_AUDIT_2026-10-14.md),
[release roadmap](RELEASE_READINESS_ROADMAP.md), #142 and #143 link current work to the existing component records below.

| Task | Priority | Status | Acceptance / owner |
|---|---|---|---|
| ADOPT-1.0/1.1/1.2 | Design | Accepted designs only (#158/#159/#160) | Does not mean SDK/core/store implemented |
| ADOPT-1.2-code / EV-01/02 | P0 | Implemented #208 + #224; #170 closes on merge | Stored request, crypto + numeric-age eligibility + exact scope, single-process atomic sessions and signed HTTP negatives; [evidence](qa/CONNECT_PROFILE_INTEGRATION_2026-10-25.md) |
| EV-03 real SD-JWT single-use | P1 / profile-required P0 | OPEN #171 | Atomically reserve/consume stored single-use, holder lifecycle and honest cleanup |
| EV-04 Tier-2 sink integration | P1 | OPEN #172 | Inventory actual outputs first; apply existing schema only to in-scope exports/telemetry; preserve Tier 1 |
| EV-06 revision-bound evidence | P1 | OPEN #173 / SEC-AUDIT-3 | Actual-file hash and source/profile/config; active-path coverage |
| EV-05 audit CI gate | P0 | Gate criterion implemented: critical #194 (2026-10-25), high #257 (2026-11-19), no exceptions since 2026-11-20 ([evidence](qa/SECURITY_AUDIT_GATE_2026-11-20.md)); closure decision with #185 owner | Critical/high and audit failures block; preserve #152 runner |
| Key separation / decision randomness | Existing | Randomness fixed via #203 (#151 closed 2026-10-25); key separation #150 closed unmerged 2026-10-25, re-review still open | Re-review on current base with targeted format/key/randomness tests |
| S-11 / #122 named layer gap | Scoped | Implemented #125; scoped closure supported | Two negatives plus fresh 63-test schema/metadata/security run; not full health readiness |
| Naming / #95 | Decision | Superseded by AskMI + #158 | No implementation guarantee attached |
| G-100.5 / #97 | Profile | OPEN | Exact current official age/mdoc/ZKP semantics plus interoperability evidence |
| G0/G1 | Gate | OPEN, elapsed targets | No broad expansion until reviewed; public 20/8/3 tally missing, not private-activity inference |
| GAP-1/GAP-4/F-19/F-20 | Residual | OPEN | Runtime erasure/external review/durable audit/explicit unlinkability downgrade |
| L2A-01 (F-05/F-06 honest status) | P1 (proposed) | Implemented, scoped; #297 merged | Mocked receipts are `mocked`, unchecked verification is `unverifiable`; [evidence](qa/L2_ANCHOR_HONEST_STATUS_2026-11-18.md). Does not close F-05/F-06 or provide real anchoring |
| L2A-02 real anchoring | P2 (proposed) | OPEN #294 | Real submit and verify, integration negatives, dated evidence; depends on L2A-03 |
| L2A-03 anchor backend ADR + port | P2 (proposed) | ADR-012 drafted (Proposed, #315) — owner decision pending on #295; port still OPEN | RFC 9162 transparency log as default, L2 contract optional, no own chain; `AnchorProvider` port + privacy constraints in [ADR-012](../compliance/ADR/ADR-012.md) |
| L2A-04 `StateAnchorClient` labeling | P1 (proposed) | Implemented via #301 (`21fc573`); #296 close proposed, owner confirmation pending (evidence comment 7032389824) | Dev-fallback receipts are `network: 'mock'`, `status: 'mocked'`; export test green (34/34 audit-log suite) |

These documentation edits do not implement the open fixes or close a release/market gate. Docs-only edits do not require a full repository re-audit; revalidate affected paths/profiles/dependencies.
Earlier component checkmarks and evidence remain valid for their recorded scopes. New findings qualify only overlapping paths/claims.

## API & Protocol v2 — 4-Stage Remediation & Architecture Roadmap (2026-11-03)

Quelle: [`qa/API_PROTOCOL_REALITY_AUDIT_2026-11-03.md`](qa/API_PROTOCOL_REALITY_AUDIT_2026-11-03.md) und [`tasks/API_V2_ARCHITECTURE_PLAN_2026-11-03.md`](tasks/API_V2_ARCHITECTURE_PLAN_2026-11-03.md). Ergänzt bestehende Issues (`#170`–`#173`, `#97`, `#143`) ohne sie zu duplizieren.

| ID | Stage / Prio | Status | Beschreibung | Akzeptanzkriterium / Owner |
|---|---|---|---|---|
| API-01 | Stage 0 / 🔴 P0 | Fixed for the demo wallet, scoped (#265, #277, #312; browser smoke PASS 2026-11-20, [evidence](qa/API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md)). Open: `age_over_18` profile for the regular wallet = #97 decision | 4-Wege-Browser-E2E-Bruch zwischen `@askmi/connect`, `verifier-demo`, `wallet-pwa` und `issuer-mock` beheben & `claim-contract.ts` anbinden | `connect/src/core/profile.ts` nutzt `claim-contract.ts` (`age_over_18`); HTTPS/CORS-Origins, `demo=wallet`-Handoff und `issuer-mock` `iss` konsistent; ungemockter E2E-Test mit echter `DemoPolicy` grün |
| API-02 | Stage 0 / 🔴 P0 | Fixed, scoped; merged via #312 (real PolicyEngine + SD-JWT negative, [evidence](qa/API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md)) | Policy-Bypass in `wallet-pwa/src/App.tsx:959-961` (`presentOID4VP`) schließen | `presentOID4VP` übergibt ausschließlich `decisionCapsule.authorized_requirements`; Negativtest beweist Ausschluss nicht-autorisierter Claims |
| API-03 | Stage 0 / 🔴 P0 | Fixed, scoped: (b) #288; (a)(d) merged via #312, (c) pinned by test ([evidence](qa/API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md)) | RFC 9901 §7.1 SD-JWT VC Härtung & verpflichtende KB-JWT-Prüfung | `validateSDJWTVC` prüft `typ` (`dc+sd-jwt`/`vc+sd-jwt`) & `algorithms`; `extractDisclosedClaims` wirft Fehler statt `continue`; kein `~~` bei 0 Disclosures; `response-verifier.ts` erzwingt KB-JWT bei `cnf`/`expectedNonce` |
| API-04 | Stage 0 / 🟡 P1 | Fixed, scoped: verifier structure #312 ([evidence](qa/API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md)); mdoc DeviceAuth end to end ([evidence and limits](qa/API04_MDOC_DEVICE_AUTH_REMAINDER_2026-12-01.md)). Open: real proximity engagement transcript, mdoc issuer trust, no active mdoc route, **repeated presentations of one mdoc are linkable across verifiers** (needs batch/single-use mdocs). Synthetic holders only. Real-person data remains prohibited for mdoc while this linkability is unresolved. **Release blockers for any real-world mdoc deployment:** issuer trust ([#348](https://github.com/Late-bloomer420/miTch/issues/348)) and one verifier defect handled privately per `SECURITY.md` | ISO/IEC 18013-5 §9.1.3.6 `DeviceAuthenticationBytes` in `@askmi/mdoc` | `mdoc/src/device-auth.ts` nutzt Detached Payload (`payload: null`) über `Tag24(CBOR(["DeviceAuthentication", SessionTranscript, docType, DeviceNameSpacesBytes]))` + `OpenID4VPHandover` |
| API-05 | Stage 0 / 🟡 P1 | Fixed, scoped: trust list #276; status list + server WebAuthn merged via #312 ([evidence](qa/API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md)) | Fail-Closed Signaturen in `trust-list-resolver`, `revocation-statuslist` & `webauthn-verifier` | Kein `verified: true` ohne `anchorPublicKey`; keine 4h-Grace bei `riskTier === 'high'`; Status-Listen-Signatur (`statuslist+jwt`) & Server-WebAuthn-Signatur werden kryptografisch geprüft |
| API-06 | Stage 0 / 🟢 P2 | ✅ Docs (`chore/enable-entire`) | Falsche `@sd-jwt/*`-Bibliotheksangabe in `docs/_core/03_ARCHITECTURE.md:10` korrigieren | Dokumentiert In-House-Implementierung auf `jose` + WebCrypto in `@askmi/shared-crypto` |
| API-07 | Stage 1–3 / 🟡 P1 | OPEN (#97) | Pre-Final-Protokollbasis (DIF PE v2, `client_id_scheme`, `redirect_uri`, statisches `walletBaseUrl`, draft-13 `/batch_credential`, custom LOTL JSON, custom `askmi-poe`) auf OpenID4VP 1.0 Final / OpenID4VCI 1.0 Final / W3C DC API / ETSI TS 119 602 LoTE / EUDI TS07–TS08 heben | 100 % Standard-Basislinie für Dritt-Wallets & Dritt-Verifier; WRPRC/LoTE statt custom JSON; Volltext-Definition in `docs/security/REPO_EVIDENCE_STATUS_2026-10-14.md` (API-07) |
| API-V2-S1 | Stage 1 / 🔴 P0 | OPEN (#143 / #97) | G0/G1-Evidenz auswerten & primäres Süd-Credential-Profil festlegen | Zielrolle (RP / Intermediär / Wallet-SDK) aus G0/G1 belegt; Entscheidung zwischen `dc+sd-jwt` (`urn:eudi:pid:1`) und `mso_mdoc` (`eu.europa.ec.av.1`) dokumentiert |
| API-V2-S2 | Stage 2 / 🟡 P1 | OPEN (#171) | `@askmi/wallet-guard` SDK extrahieren + 3-Wege-RP-Nord-API in `@askmi/connect` | `@askmi/wallet-guard` als eigenständiges Package extrahiert (`wallet-pwa` als Hülle + Produktpfad); `VerificationSessionCore` bedient `/askmi/connect/sessions`, `/v2/verifications` (REST) und OIDC-Provider-Bridge |
| API-V2-S3 | Stage 3 / 🟡 P1 | OPEN (#97) | OpenID4VP 1.0 Final (DCQL, Client ID Prefixes, `response_uri`, `verifier_info`), W3C DC API, ETSI TS 119 602 LoTE & optionale `askmi_ext` | 100 % Standard-OpenID4VP-1.0 / W3C-DC-API-Basislinie für Dritt-Wallets & Dritt-Verifier + optionale `askmi_ext` Negotiation für AskMI-zu-AskMI Policy-/DecisionCapsule-Bindung |
| API-V2-ONBOARD | Stage 2–3 / 🟡 P1 | OPEN (#97 / #176) | Zero-Account Ausweis-/ePass- & Photo-ID-Bootstrap (ICAO 9303 ePass NFC ohne PIN inkl. Chip/Active Auth + nPA eID mit PIN + Optisches Photo-ID-Fallback) | ePass MRZ + NFC liest `EF.SOD`/`DG1`/`DG2` ohne 6-stellige eID-PIN + Chip/Active Auth gegen Klonen + lokaler Selfie-Check (beim deutschen nPA ist `DG2` EAC-geschützt → dort eID mit PIN oder Photo-ID-Fallback); „Passkey = Account“ lokal im Tresor, Zero-Retention beim Issuer (nur geblindeter Revocation-Handle); ehrliche LoA-Kennzeichnung (`#174`/`#176`) |
| API-V2-QR | Stage 2–3 / 🟡 P1 | OPEN (#110 / #174 / #196) | Hybride Online-/Offline-QR-Architektur & ehrlicher Anti-Relay-Phishing-Schutz (Fett/Küsters `#196` + Apple PCC Observable Trust) | (1) Online Universal-QR (`https://` App-Link/PWA-Fallback + `openid4vp://`, auch via EU-DMA-App-Distribution nutzbar) + Offline-Kassen-QR (`ProximityView`/ZKP-QR); (2) rotierende QRs + automatischer BLE/Optik-Nähe-Check; (3) ehrliche UI-Anzeige (🟢 Nähe bestätigt = 1-Tap vs. 🟡 externer Screen = 1-Tap auf Layer 0, 2-stelliges Number-Matching auf Layer 1/2) |
| API-V2-ZKP | Stage 3 / 🟡 P1 | OPEN (#97 / #182 / #199 / U-10..U-13) | 2-Spur-Unlinkability: EUDI-Standard (`SD-JWT`/`mdoc` Single-Use `#171`) + HPI Multi-Show ZKP (`av-demo.hpi.de` BBS+ mit P-256 Hardware-Binding), Boneh–Boyen (`10.1007/978-3-540-24676-3_4`) & Dynamic $k$-TAA (`10.1007/11832072_8`) | Spur A für Standard-EUDI-Verifier (Single-Use-Pool `#171`); Spur B evaluiert/integriert HPI Commit-and-Prove (BBS+ auf ECDSA P-256 Hardware-Key) für unbegrenzte Multi-Show-Beweise ohne Nachladen + $q$-SDH-basierte Dynamic $k$-TAA Scope-Nullifier (Bot-Schutz / „Login ohne Registrierung“ bei 0 Cross-RP-Korrelation) + ehrliches UI-Badge (`🟢 Multi-Show ZKP` vs. `🟡 Standard-EUDI Einmal-Token`) |

## discrete-core — Vorlesungs-Kernbibliothek (2026-10-23)

Quelle: kein existierendes Issue/Spec; initiiert aus der MCI-Vorlesung *Mengen & Abbildungen* (Hartmann Kap. 1.2–1.3, Computational Thinking). Rein additives, zero-runtime-dependency Paket — kein Canon/ADR-Trace, deshalb hier als eigener Arbeitsrahmen getrackt.

| Task | Priority | Status | Acceptance / owner |
|---|---|---|---|
| DC-01 | 🟢 P2 | ✅ gemergt ([#189](https://github.com/Late-bloomer420/miTch/pull/189), `f4c0073`) | `@askmi/discrete-core`: Relation/Mapping/compose/inverse + miTch-Guards (`findDuplicateKeys`, `analyzeComposition`, `verifyBijectionPair`, `verifyTrustEquivalence`); fail-closed `MappingError`-Codes; 45 Vitest-Tests grün auf master `002ce5e` (2026-11-02) |
| DC-02 | 🟢 P2 | ✅ gemergt (#189) | Review-Punkte aus dem PR-Audit behoben: `verifyBijectionPair`-Mengenkompatibilitäts-Guard (fail-closed bei inkompatiblen deklarierten Mengen, 2 negative Tests), unbenutzter generischer Parameter `_N` aus `CompositionAnalysis` entfernt, README „dependency-free" → „zero runtime dependencies" präzisiert |
| DC-03 | 🟢 P2 | ✅ | Merge-Kriterien PR #189: CI grün auf Head ✅, Draft-Status aufgehoben ✅, Owner-Approval und Merge ✅ (`f4c0073`, 2026-10-25). Festgehalten in [`CHANGELOG.md`](../CHANGELOG.md) (eingeführt mit #249), `STATE.md` und hier |
| DC-04 | 🟢 P2 | ✅ F-1–F-4 (`beeae79`), F-5/Framing (`44306b1`) | Review-Befunde 2026-10-23 ([QA](qa/DISCRETE_CORE_REVIEW_2026-10-23.md)) vor Merge beheben: F-1 `Relation`-Pair-Index (Trust-Check n=80 ≈ 27 s), F-2 `equivalenceClasses` fail-closed, F-3 Fixture `age:17 → 18+` ersetzen, (F-4 SameValueZero ✅ in `95f1fe3`); README-Framing (kein transitives Trust-Modell) |

Nicht Teil dieser Arbeit: keine Verdrahtung in Wallet/Verifier (reine Logik-Bibliothek, umgeht nicht die Policy Engine); kein bestehender P0/P1-Backlog-Eintrag wird dadurch geschlossen.

## Evidence- und Doku-Konsolidierung (2026-11-02)

Übersicht und Plan: [#251](https://github.com/Late-bloomer420/miTch/issues/251). Ziel: jede Aussage hat genau eine Heimat, alle anderen Stellen verlinken. Verschieben statt kopieren; datierte Protokolle in `docs/qa/` bleiben unverändert (Korrekturen als neuer Eintrag). Jeder Schritt aktualisiert `docs/DOCS_CANON.md` im selben PR. Owner-Entscheidungen vom 2026-11-02: CHANGELOG rückwirkend ab der Evidence-Baseline 2026-10-14; `docs/qa/README.md` wird der einzige Einstieg in die Belege.

| Task | Priority | Status | Acceptance / owner |
|---|---|---|---|
| DOC-01 ([#252](https://github.com/Late-bloomer420/miTch/issues/252)) | 🟢 P2 | 🟡 PR [#249](https://github.com/Late-bloomer420/miTch/pull/249) | `CHANGELOG.md` eingeführt, ab 2026-10-14 nachgetragen (jeder seither gemergte PR; Link zum QA-Protokoll nur dort, wo der PR eines hinzufügt oder ändert; ohne eigene Testzahlen); Rolle in `DOCS_CANON.md`; PR-Vorlage verlangt eine Zeile pro PR |
| DOC-02 ([#253](https://github.com/Late-bloomer420/miTch/issues/253)) | 🟢 P2 | ⏳ | Inventar aller Beleg-Orte (`docs/qa/`, `docs/qa/evidence-reports/`, `data/evidence/`, `docs/ops/EVIDENCE_PACK_P0.md`, `docs/security/REPO_EVIDENCE_STATUS_2026-10-14.md`, `docs/AUDIT_2026_03.md`, `docs/pilot/`, Trust-Kit- und Marketing-Indizes) mit Rolle und Entscheidung behalten/verschieben/archivieren/nur verlinken; noch keine Verschiebung |
| DOC-03 ([#254](https://github.com/Late-bloomer420/miTch/issues/254)) | 🟢 P2 | ⏳ | `docs/qa/README.md` als einziger Index: 12 fehlende Protokolle (Stand 2026-11-02) eintragen; Trust-Kit-, Marketing- und Security-Index verweisen hinein statt Zahlen zu kopieren; `DOCS_CANON.md` angepasst |
| DOC-04 ([#255](https://github.com/Late-bloomer420/miTch/issues/255)) | 🟢 P2 | ⏳ | `STATE.md` nur noch Momentaufnahme: Abschnitte „Recent additions“ verschieben, nicht kopieren (ab 2026-10-14 in `CHANGELOG.md`, älteres nach `docs/SESSION_HISTORY.md`); `SESSION_HISTORY.md` als abgeschlossen markieren |
| DOC-05 ([#256](https://github.com/Late-bloomer420/miTch/issues/256)) | 🟢 P3 | ⏳ optional | CI-Check: jedes Protokoll in `docs/qa/` steht im Index, relative Links in `CHANGELOG.md`/`docs/qa/README.md` lösen auf |

## Existing task/change records

> **Rolle:** Autoritatives Task-Tracking — was ist erledigt, was ist offen, was ist geplant.
> Für operativen Health-Snapshot (Tests, Lint, Demo) siehe [`../STATE.md`](../STATE.md).

**Stand:** 2026-06-07 (Truth-Alignment: master bei `fb879cc`/PR #81; voller AskMI-Rebrand via PR #70 gemerged; Epic 2–5 Advisory-Arbeit (#71–#81) dokumentiert in `STATE.md` + Session 17; ältere Video-Gap-Tabellen teilweise durch Phase-1–Phase-4 + Epic-Arbeit überholt)
**Update 2026-06-10:** EPIC G-100 verfeinert — G-100.1/.2 auf EUDI-geformten Claim-Contract (Design-Doc + Branch `feature/g100-claim-contract`); EUDI-Interop-Gap als G-100.5 + Issue [#97](https://github.com/Late-bloomer420/miTch/issues/97) ehrlich getrackt; `verifier-browser`-Deprecation als G-100.6; widersprüchliche „G-100 ✅"-Altzeile (1.2) als nur-teilweise/History korrigiert.

**Update 2026-06-11:** EPIC G-100 P0-Block **geschlossen** — G-100.2 (Contract, PR #98), G-100.1 (asOf-Determinismus, PR #99), G-100.6 (verifier-browser archiviert + Import-Guard, PR #100) alle ✅ auf `master`. Neu: G-100.7 (flaky anti-oracle Timing-Test). Offen bleibt G-100.4 (Correlation IDs), G-100.5 (#97 EUDI-Interop/mdoc-AV+ZKP, deferred) und G-130.1 (Passkey-Onboarding als erzwungener Default, laufender Branch `feature/g130-passkey-default-onboarding`).

**Update 2026-06-20 (H-10 Truth-Alignment):** `master` steht jetzt bei `20478f0`/**PR #104** (war `fb879cc`/#81 in den Stand-Zeilen oben). Seither gemerged: G-100.7 (#102), **G-130.1 Passkey-Onboarding gelandet** (#103 + #104) → der ⏳-Eintrag in EPIC G-130 unten ist auf ✅ korrigiert. G-100.7 (#102) ✅. **Statuskonvention geklärt** (löst den scheinbaren Widerspruch): die `Phase 3 — Identity Ecosystem & UX ✅`-Zeilen sind die *groben Meilenstein-Rollups* (G-120/G-130/G-150 als Konzept gelandet); die `Video Gap Analysis`-EPIC-Tabellen (G-110.x … G-170.x) sind die *granulare Re-Skopierung* vom 2026-05-31 und werden einzeln getrackt — beide beschreiben dieselben Bereiche auf unterschiedlicher Granularität, kein Widerspruch. **Capsule-Sig-„Failures" gelöst** (Rebrand-AAD-Drift, kein Crypto-Bug) — Evidenz [`qa/CAPSULE_SIG_ROOTCAUSE_2026-06-18.md`](qa/CAPSULE_SIG_ROOTCAUSE_2026-06-18.md). Voller Suite-Lauf 2026-06-20: 46/46 Turbo-Test-Tasks grün. Noch offen/ehrlich: G-100.4, G-100.5/#97, U-10–U-13 (BBS+), G-110/G-120/G-140/G-150/G-160/G-170 (granular), S-10, Issue #95.

**Update 2026-07-04 (G-100.4 branch closure):** `feat/g100.4-correlation-ids` schließt den Correlation-ID-Pfad lokal: `shared-types` definiert `txn_*` IDs + Resolver, OID4VP-Verifier und `VerifierSDK` minten non-semantische IDs, OID4VP parsing/encoding erhält sie, `policy-engine` spiegelt sie in der `DecisionCapsule`, Wallet-Audit (`POLICY_EVALUATED`, `VP_GENERATED`, Proximity-`VP_SENT`) gruppiert über dieselbe ID, und `issuer-mock` spiegelt `x-correlation-id` auf `/credential` + `/credential/mdoc`. Validierung 2026-07-04: `pnpm run guard:rebrand`, `pnpm lint`, `pnpm test` → 46/46 Turbo-Tasks grün; zusätzlich gezielt `shared-types`, `oid4vp`, `oid4vp-verifier`, `verifier-sdk`, `policy-engine`, `wallet-pwa` Tests sowie Builds für `shared-types`, `oid4vp`, `oid4vp-verifier`, `issuer-mock`, `wallet-pwa`. Noch nicht auf `master` gemerged.

**Update 2026-06-21 (G-140 Layer-2 PR1 + Merges, superseded below):** master jetzt `1d0264d`/**PR #112**. Gemerged seit H-10: #110 (H-10 docs), #109 (EU-boundaries/Layer-2 Fundament 08/09 + Entsch. 1&2), #108 (dependabot), #106 (4-Fenster-Launcher konsolidiert), **#112 (G-140 Layer-2 PR1)**. PR1 = `WalletService.evaluateRequest()` loggt ein neutrales, PII-minimales `POLICY_EVALUATED`-Event auf JEDEM Verdict (requested_claims roh inkl. Over-Ask, authorized, denied = requested−authorized, verdict, reason_codes; neuer Typ `DisclosureDecisionMetadata`). Zu diesem Zeitpunkt war G-140.1 noch offen; die Folge-PRs #114/#115/#116 schließen die Kette im Update direkt darunter. Noch offen/PRs: #111 (dependabot vite), #105 (wallet public-preview, exposure — hold).

**Update 2026-06-21 (G-140 Layer-2 sequence closed):** master jetzt `c118f93`/**PR #116**. G-140.1 ist über die kleine PR-Kette **#112 → #114 → #115 → #116** gelandet: raw requested/authorized/denied auf jedem Verdict, DataFlow liest DENY + Over-Ask ehrlich, proximity mdoc ist sichtbar, und proximity mdoc wird vor Disclosure policy-geroutet. Demo-Regel `did:askmi:proximity-reader` erlaubt exakt `given_name` + `family_name`; Over-Ask wird nicht geteilt, DENY bleibt als sichtbare Layer-2-Transaktion erhalten. Validierung #116: wallet-pwa 162/162, data-flow 67/67, `pnpm test` 46/46 Turbo-Tasks, `pnpm build` 29/29, `guard:rebrand` grün. Noch offen/PRs: #111 (dependabot vite), #105 (wallet public-preview, exposure — hold).

**Update 2026-06-22:** #111 (dependabot `vite` 6.4.2→6.4.3, reine Dev-/Build-Abhängigkeit — nur `pnpm-lock.yaml` + 2 `package.json`, kein Runtime-Code) gemerged → master jetzt `1a86d62` (war `c118f93`/#116). Noch offen: **#105** (wallet public-preview, exposure — **hold**).

**Update 2026-06-24 (G-140 surfacing follow-up #119/#120):** master jetzt `e9bec3c`/**PR #120** (war `1a86d62`/#111). Die G-140 Sichtbarkeits-Kette ist mit dem Surfacing-Follow-up komplett: **#119** (Substrat — Sensitivität als reine Projektion von `layer-resolver` `0/1/2→low/medium/high`, unmapped→`unclassified`; `requested_claim_layers` auf jedem `POLICY_EVALUATED`; `DataFlowTransaction.claimSensitivity`; Enforcement **unangetastet** via separater `VISIBILITY_LAYER_MAP`-Superset, Guard-Test sichert `bloodGroup===WELT`) und **#120** (Display — neutrale Pro-Claim-Sensitivitäts-Badges in `DataFlowPanel`, Panel von Toggle zu **dauerhafter erstklassiger Sektion**). Validierung: `pnpm test` 46/46 Turbo grün, `guard:rebrand` grün. Ehrliches Side-Finding (damals getrackt, im Update 2026-06-25 geschlossen): der policy-engine Layer-Check **unterschützt** Demo-Health-Vokabular (`bloodGroup`/`medication`/`role` = WELT enforcement-seitig); die Visibility zeigt sie als `high`. **#105** bleibt **hold** (exposure). Scope-Check 2026-06-22: #105 ist auf *Scope/Stale*, nicht Code-Korrektheit blockiert (einziger Merge-Konflikt = diese Datei, narrativ). Drei Teile: A) Cloudflare-`trycloudflare.com`-Tunnel (wallet/issuer/verifier) + Download-Tooling = exposure-sensibel, widerspricht der Stable-Hosted-Env-Präferenz; B) issuer-mock CORS-Wildcard für `*.trycloudflare.com`; C) low-risk & nützlich = `DecisionCapsule.service_endpoint` + Verifier-Key-Fallback via `/did.json`. Empfehlung: gehalten lassen; bei Bedarf nur Teil C als kleine, saubere PR salvagen; A/B nur bei bewusster Hosted-Preview-Neuausrichtung.

**Update 2026-07-01 (S-11 Enforcement-Layer geschlossen):** S-11 ist im Arbeitsstand geschlossen und heute validiert. Die konkreten Health-/Professional-Claims (`bloodGroup`, `allergies`, `activeProblems`, `emergencyContacts`, `medication`, `dosageInstruction`, `refillsRemaining`, `role`, `licenseId`) sind jetzt im Enforcement-`LAYER_MAP` als `VULNERABLE` klassifiziert; die Visibility bleibt ein Superset fuer display-only Claims. Legitime Doctor/EHDS/Research/Pharmacy-Regeln deklarieren explizit `minimumLayer: VULNERABLE`, sodass Consent, Presence, Break-Glass, HDAB und Geo-Scope nicht durch fruehe `LAYER_VIOLATION`s kurzgeschlossen werden. Negative Regression: WELT/default-Verifier bekommen `bloodGroup` nicht, Layer-1-Verifier bekommen `licenseId` nicht. Validierung: `pnpm --filter @askmi/layer-resolver test`, `pnpm --filter @askmi/policy-engine test`, `pnpm --filter @askmi/integration-tests exec vitest run src/demo-scenarios.test.ts`, `pnpm test` (46/46 Turbo-Tasks) und `pnpm guard:rebrand` gruen.

**Update 2026-07-13 (Dead-Code-Sichtung — parked, nicht gelöscht):** Eine knip-Sichtung fand eine in sich geschlossene, aber **nirgends verdrahtete** Komponenten-Insel in `wallet-pwa`, die de facto die **schon getrackte** Visual-Rendering-Arbeit ist (E-45 / V-01–V-04) bzw. Proximity-UX (G-110). Kein `App.tsx`-Pfad importiert die Wurzeln. **Bewusst behalten** (TODO-Marker im Code, Backlog-Referenz), nicht entfernt: `components/SecureIframeRenderer.tsx` (V-02, sandboxed CSP-iframe), `components/CredentialRenderer.tsx` (V-01 renderMethod + V-03 svg-mustache + V-04 digestMultibase), `components/CredentialCard.tsx` (E-45 branded card), `components/ProximityView.tsx` + `services/ProximityService.ts` (G-110 / E-11 ISO-18013-5 Proximity-UI), `components/DocumentsTab.tsx` (Proof-of-Existence-Tab, `DocumentService` bleibt anderweitig genutzt). Deshalb bleiben auch die zugehörigen Deps `mustache`/`@types/mustache` (CredentialRenderer) und `qrcode.react` (ProximityView) deklariert. **Aufgeräumt:** ungenutzte `i18n/medical-terms.ts` in `utils/i18n.ts` konsolidiert (E-38/T-C3, war Dublette der `CLAIM_DICTIONARY`); ungenutzte `jose`-Dependency aus `verifier-demo/backend` und `@askmi/revocation-statuslist` entfernt. `@simplewebauthn/*` in `webauthn-verifier` bleibt bewusst deklariert (per ADR-009 für die künftige vollständige Signatur-Verifikation reserviert).

**Update 2026-07-13 (SECURE-1 Gap-Closure — 6 Fail-Closed Bugs + F-14 Credential-Sig-Verification + GAP-3 Guard):** Sprint SECURE-1 schloss 6 fail-closed Bugs (F-01 wrong key field, F-02 fire-and-forget savePolicy, F-03 false-success WebAuthn stub, F-04 double fail-open geo-scope, F-16/F-18 swallowed IndexedDB errors) + F-14 (echte SD-JWT VC Issuer-Signatur- + KB-JWT-Verifikation in oid4vp-verifier, opt-in, fail-closed) + GAP-3 (bounded-variance timing guard, kein sekretabhängiger I/O-Branch gefunden). 22 Findings insgesamt: 6 fixed + F-14 + 7 documented-residual + 9 not-a-bug. Validierung 2026-07-13: **46/46 Turbo-Tasks grün**, 0 Lint-Errors + 7 pre-existing `no-explicit-any`-Warnings in wallet-pwa (Baseline unverändert), `guard:rebrand` grün. Threat-Model-Gaps: **GAP-2 geschlossen mit Residual** (Shamir-Recovery war bereits implementiert — ADR-009-Eintrag war veraltet); **GAP-3 mitigiert** (bounded-variance Guard + dokumentiertes Residual — echte Konstant-Zeit in V8 unerreichbar); **GAP-1** (Browser-RAM) und **GAP-4** (externer Security-Review) bleiben offen. Evidenz: `docs/qa/SECURE_1_GAP_CLOSURE_2026-07-13.md`.

**Update 2026-07-13 (Fail-Closed für GDPR-Outward-Actions — 2 Bugs behoben):** Beim Prüfen einer ESLint-„unused proofToken"-Meldung fielen zwei echte Bugs in `WalletService` auf, die jetzt behoben + getestet sind. (1) **False-Success:** `requestDataErasure` (CIR 2024/2982 I9) und `reportRelyingParty` (Art. 7) gaben bedingungslos `success:true` zurück und schrieben Audit `status:'SENT'`/`REPORT_SENT`, **ohne** je etwas zu senden — der signierte `proofToken` wurde verworfen (Netzwerk-POST auskommentiert bzw. ganz fehlend). Jetzt: gemeinsamer `postSignedRequest()`-Helfer POSTet den signierten Token echt und **fail-closed** — Erfolg nur bei HTTP 2xx, sonst `success:false` + Audit `status:'FAILED'` (mit `delivery_error`/`http_status`); bei Erfolg wird `proof_token` in den unveränderlichen Audit-Trail geschrieben. Beide Methoden sind jetzt symmetrisch. (2) **signData Key-Name-Mismatch:** `signData()` las per Cast `auditLog.privateKey`/`publicKey`, während `AuditLog.setAuditKeys()` unter `auditPrivateKey`/`auditPublicKey` speichert → `signData` warf **immer** „Identity keys not available", d. h. der ganze Erasure-/Report-Pfad war faktisch tot. Korrigiert. Neue Coverage: 5 Tests in `WalletService.test.ts` (2xx→SENT+proof_token, HTTP-Fehler→fail-closed, Netzwerk-Fehler→fail-closed, für Erasure + Report). **UI-Anbindung erledigt (2026-07-13):** die pro-Transaktion-Controls im `DataFlowPanel` („🗑️ Löschung anfordern" / „🚩 Melden") existierten bereits, aber `App.tsx` übergab **kein** `onAction` → Klick war ein No-op. Jetzt ist `handleDataFlowAction(type, decisionId)` verdrahtet: ruft `requestDataErasure`/`reportRelyingParty` (Report mit `window.prompt`-Grund), spiegelt das fail-closed-Ergebnis via `addLog` (Erfolg/Fehler) und lässt das Panel über den Audit-Refresh die neue `ERASURE_REQUESTED`/`REPORT_SENT`-Transaktion zeigen. Der Erasure-Button bleibt disabled, wenn die Transaktion keinen `erasure_endpoint` hat. Coverage: 2 `DataFlowPanel`-Wiring-Tests (Buttons → `onAction` mit korrekter `decision_id`; disabled ohne Endpoint).

**Update 2026-07-17 (SECURE-2 + ADOPT-0a/0b real credential path — live verifiziert):** master jetzt `bb34003`/**PR #137** (war `e9bec3c`/#120 in den älteren Stand-Zeilen). Gemerged seit SECURE-1: **#133** (`turbo dev dependsOn ^build`), **#134** (SECURE-2 internes Evidence-Pack + runnable Harness), **#135 (ADOPT-0a)** echte SD-JWT-VC-Ausstellung + Speicherung, **#136 (ADOPT-0b)** echte Credential-Präsentation aus der gespeicherten VC, **#137** Korrektur-Fix (Verifier dekodiert SD-JWT-Disclosures; Issuer stellt den angefragten Claim `age` aus — beide Bugs waren unit-grün aber e2e kaputt). **ERLEDIGT (live verifiziert 2026-07-17 gegen frische current-`master`-Server):** Der echte Pfad Wallet→issuer-mock→Verifier `/oid4vp-present` funktioniert end-to-end — Ausstellung `vc+sd-jwt` (holder-bound `cnf`) → selektive Offenlegung nur `age` + KB-JWT → Verifier löst den Issuer-Key **autoritativ** über die Trust-List/JWKS auf und dekodiert die Disclosures. Drei Live-Fälle grün: Happy-Path (`200 disclosedClaims:{age:24}`), **Circular-Verification geschlossen** (Angreifer-signierte Cred mit vertrautem `iss` + eigenem `issuer_jwk` → `403 Signature verification failed`, wallet-gelieferter Key ignoriert), **fail-closed Trust-Gate** (`did:web:evil.example` → `403 untrusted_or_unresolvable_issuer`). `pnpm test` → **47/47 Turbo-Tasks** grün. Real-Facts-Fund: auf `:3004`/`:5174` liefen 3 Tage alte Zombie-Prozesse (pre-merge Code) — vor jeder Live-Demo den laufenden Prozess als current bestätigen. Evidenz: [`qa/ADOPT_0AB_LIVE_VERIFICATION_2026-07-17.md`](qa/ADOPT_0AB_LIVE_VERIFICATION_2026-07-17.md). **OFFEN / KNOWN GAP:** (a) nur das `age`/liquor-store-Szenario läuft mit echter Credential end-to-end — Doctor/EHDS/Pharmacy fallen korrekt fail-closed ("no matching credential"); (b) Browser-UI-Click-through (wallet-pwa `:5174` HTTPS + IndexedDB + In-Browser-OID4VCI/QR) **nicht** automatisiert gefahren — nur der HTTP-Pfad; (c) **GEFIXT 2026-10-24 auf `feat/adopt-1-connect-slice`:** `pnpm dev` scheiterte an `@askmi/poc-hardened` (`ERR_MODULE_NOT_FOUND`) — Ursache: extensionslose Relative-Imports in den unter plain Node geladenen ESM-Dist-Ausgaben von `@askmi/shared-crypto` + `@askmi/revocation-statuslist` (`type: module`); Quellen tragen jetzt explizite `.js`-Suffixe, `poc-hardened` bootet via `tsc && node dist/server.js` (Node v24.16.0), Paket-Tests grün (285/26/132); (d) verifier-demo **Frontend** (`:5175`) `/wallet-present` bleibt die **simulierte** Wallet (ephemere Issuer-Keys), nicht der echte ADOPT-Pfad; (e) Carry-over-Minors: issuer-mock 500 statt 400 bei nicht-P-256 Holder-JWK, `x-correlation-id` beim OID4VCI-Fetch fallen gelassen. **Nächster Track:** ADOPT-1 (`@askmi/connect` "Sign in with AskMI" Kit) — Re-Brainstorm auf realer Faktenbasis, gedrafteter Spec nur als „old truth".

**Update 2026-09-20 (DPIA & Demo-Aussagen):** Neuer Abschnitt „DPIA & öffentliche Demo-Aussagen“ (DP-01…DP-05, CL-01…CL-03). DP-01 umgesetzt: Die öffentliche Demo zeigt statt einer scheinbar fertigen DPIA nur noch den Status „in Vorbereitung“. Es existiert noch keine abgeschlossene oder freigegebene DPIA; die Fristen DP-02 bis DP-04 sind Vorschläge. Ebenfalls umgesetzt: CL-01 (Demo-Aussagen bereinigt) und CL-02 (Kostenmodell mit Belegen und einstellbaren Annahmen); neu: CL-04, CL-05.

**Update 2026-10-01 (Research intake + ADOPT-1 gate):** Die September-Dokumente `EXTERNAL_DESK_AUDIT_EUDI_2026-09-11.md`, `USE_CASE_LANDSCAPE_AND_SEQUENCED_ROADMAP_2026-09-11.md` und `USE_CASES_AND_GTM_BRAINSTORM_2026-09-11.md` sind eingeordnet als Research-/Strategie-Inputs, **nicht** als Zertifizierung, Rechtsgutachten, Customer Validation oder autoritativer Delivery-Backlog. Neuer Plan `docs/tasks/ADOPT_1_CONNECT_PLAN.md` beschreibt den nächsten Gate für `@askmi/connect` / "Sign in with AskMI": zuerst RP-deployed Verifier-/Policy-Integration, keine AskMI-issued Attestations, keine Zertifizierungsclaims, keine Exposure-Aktionen.

**Update 2026-10-01 (ADOPT-1.0 Produktgrenze entschieden):** `docs/tasks/ADOPT_1_PRODUCT_BOUNDARY_DECISION.md` akzeptiert die erste `@askmi/connect`-Grenze: relying-party deployed Verifier-/Policy-Integration, erster Slice nur Age/Liquor-Store auf dem echten ADOPT-0a/0b-Pfad, keine AskMI-issued Credentials, keine issuer-equivalent Claims, keine Roh-Credentials oder stabilen Personenkennungen in genereller Telemetrie. ADOPT-1.1 (Minimal Session Contract) bleibt der nächste offene Gate vor Code.

**Update 2026-10-01 (ADOPT-1.1 Minimal Session Contract entschieden):** `docs/tasks/ADOPT_1_MINIMAL_SESSION_CONTRACT.md` definiert den ersten `@askmi/connect`-Contract: registrierte Policy `age-liquor-store-v1`, neue `/askmi/connect/sessions`-Routen, one-shot Session-State-Machine, pluggable SessionStore, stabile Fehlercodes und negative Tests inkl. explizitem Ausschluss der simulierten `/wallet-present`-Route. ADOPT-1.2 (SDK/API Shape) ist der nächste offene Gate vor Code.

**Update 2026-10-01 (ADOPT-1.2 SDK/API Shape + Security-Audit-Remediation gestartet):** `docs/tasks/ADOPT_1_SDK_API_SHAPE.md` akzeptiert die erste SDK-Grenze: neues `@askmi/connect`-Package, framework-agnostic Core, `InMemoryAskMIConnectSessionStore`, dünner Express-Adapter, Browser-Handoff-Helper, keine Holder-Keys/Credential-Bytes/arbitrary Claims als App-Input, kein `/wallet-present`-Simulationserfolg. `docs/security/SECURITY_AUDIT_ROADMAP_2026-10-01.md` startet die Security-Audit-Spur in kleinen PRs: zuerst #151/#152 prüfen und sauber neu landen, danach Dependency-Alert-Batches und Evidence-Freshness.

**Update 2026-10-23 (ADOPT-1.2-code erster Code-Slice auf Branch):** Branch `feat/adopt-1-connect-slice` implementiert den ersten `@askmi/connect` Code-Slice nach ADOPT-1.1/1.2: framework-agnostic Core (`createAskMIConnect` mit Policy-Registry `age-liquor-store-v1`, Session-State-Machine, cryptografisch zufälligen `askmi_sess_`-IDs/Nonces), `InMemoryAskMIConnectSessionStore` (one-shot consume, deleteExpired), Express-Adapter (`/askmi/connect/sessions`-Routen, stabile Fehlercodes → ADOPT-1.1-HTTP-Tabelle) und Browser-Handoff-Helper als Subpath-Exports. Verifikation greift auf den echten ADOPT-0-Pfad zu (`@askmi/oid4vp` `validateSDJWTPresentation` + trust-gegate Issuer-Key-Resolution, fail-closed ohne Resolver); `eligible` ist separate Policy-Entscheidung (`age >= 18`), nicht bloß Signatur-Validität (#170-Finding). 37 Tests decken die ADOPT-1.1-Negativmatrix ab (Kollision, unknown/expired/terminal, replay, wrong audience/nonce, UNTRUSTED_ISSUER default, INSUFFICIENT_CLAIMS, POLICY_DENIED age 12, `SIMULATED_ROUTE_REJECTED` für `/wallet-present`-Bodies, PII-minimale Status-Responses). Validierung 2026-10-23 auf dem Branch: Package build/lint grün, 37/37 Tests, `pnpm test` 47/47 Turbo-Tasks, `pnpm lint` 12/12, `guard:rebrand` grün. Noch nicht auf `master` gemerged; Core importiert keine Express-Typen.

**Update 2026-10-24 (PR #193 lifecycle correction, branch only):** distinguish resolver infrastructure failure from untrusted issuer; a failed consumed attempt is terminal (new session/nonce to retry). Store updates now atomically enforce TTL and absorbing terminal states; Express rejected handlers persist guarded failure or explicitly report unavailable persistence. Custom stores must adopt the revised update API. [Scoped tests/evidence](qa/CONNECT_LIFECYCLE_CORRECTION_2026-10-24.md); human review + head CI pending. #170 stays open; independent audit gate/critical dependency triage stays under #185.

**Update 2026-10-25 (#218 wallet-side WebAuthn assertion verification):** passkey-signed decision capsules were only label-checked; they are now verified against the device's registered passkey key. Landed via #219 (`faadb28`, verifiable assertions + real public key at registration), #221 (`87c5ab7`, proof tokens on the identity key, replaces #150) and #222 (`4b7e393`, capsule verification, legacy passkeys → unverified + one-time re-register prompt); #218 closed. Wallet-side only, not a server-side WebAuthn verifier; open limits (sign counter, legacy passkeys, `verifyPresence`/presence propagation, `proof_token` in audit → #172) in [`qa/WEBAUTHN_ASSERTION_VERIFICATION_2026-10-25.md`](qa/WEBAUTHN_ASSERTION_VERIFICATION_2026-10-25.md).

**Leitsatz:** *"Alle sind AskMI."*

---

## Legende
- 🔴 P0 — Blocker / Must-Have für nächsten Meilenstein
- 🟡 P1 — Wichtig, sollte bald passieren
- 🟢 P2 — Nice-to-have / Langfristig
- ✅ — Erledigt

---

## ADOPT-1 — AskMI Connect Gate (proposed)

Quelle: [`tasks/ADOPT_1_CONNECT_PLAN.md`](tasks/ADOPT_1_CONNECT_PLAN.md). Dieser Abschnitt ist der nächste konkrete Arbeitsrahmen nach ADOPT-0a/0b; er bleibt Gate/Plan, bis Umsetzung explizit gestartet wird.

| ID | Prio | Status | Beschreibung | Akzeptanzkriterium |
|---|---|---|---|---|
| ADOPT-1.0 | 🔴 P0 | ✅ | Produktgrenze für `@askmi/connect` festgelegt: RP-deployed Verifier-/Policy-Integration, erster Slice nur Age/Liquor-Store mit echtem ADOPT-0a/0b-Pfad; keine AskMI-issued Credentials, keine issuer-equivalent Claims, keine Roh-Credentials in genereller Telemetrie. Siehe [`tasks/ADOPT_1_PRODUCT_BOUNDARY_DECISION.md`](tasks/ADOPT_1_PRODUCT_BOUNDARY_DECISION.md). | Entscheidung dokumentiert; keine Ausgabe wird als neue EUDI-Credential oder issuer-equivalent proof beschrieben |
| ADOPT-1.1 | 🔴 P0 | ✅ | Minimalen Verification-Session-Contract definiert: `age-liquor-store-v1`, neue `/askmi/connect/sessions`-Routen, one-shot Present, Status-GET, Store-Interface, stabile Fehlercodes und negative Tests gegen die simulierte `/wallet-present`-Route. Siehe [`tasks/ADOPT_1_MINIMAL_SESSION_CONTRACT.md`](tasks/ADOPT_1_MINIMAL_SESSION_CONTRACT.md). | Schema dokumentiert; wrong audience, reused nonce, missing session/trust, invalid signature und insufficient claims sind fail-closed Fälle |
| ADOPT-1.2 | 🟡 P1 | ✅ | SDK/API-Schnitt für `@askmi/connect` entworfen: neues Package, framework-agnostic Core, InMemory Store, dünner Express-Adapter, Browser-Handoff-Helper, constrained policy registration. Siehe [`tasks/ADOPT_1_SDK_API_SHAPE.md`](tasks/ADOPT_1_SDK_API_SHAPE.md). | Kein Holder-Key/Credential-Byte-Export; Sample nutzt echten ADOPT-0 Pfad, nicht `/wallet-present` Simulation |
| ADOPT-1.2-code | 🔴 P0 | ⏳ #170 — PR #193, corrective commit awaiting human review/CI | Ersten `@askmi/connect` Code-Slice bauen: Core, Store, Express-Adapter, Handoff-Helper und negative Tests | Package baut/testet; zwei Sessions kollidieren nicht; wrong audience/nonce/replay/expiry/simulated route fail-closed |
| ADOPT-1.3 | 🟡 P1 | ⏳ | Ersten Vertikal-Pilot nur über Discovery-Gates auswählen (Buyer, Land, Credential-Quelle, Schmerz, Rechts-/Retention-Annahmen, paid-pilot path) | Kein 72-Use-Case-Buildout; ein konkreter Pilot erfüllt die Gates oder wird verworfen |

---

## Sprint 02 — Big Audit Follow-Ups (2026-06-04)

Quelle: `docs/tasks/SPRINT_02_BIG_AUDIT.md` und
`docs/qa/BIG_AUDIT_CONSTANTS_CONTRACTS_2026-06-04.md`.

| ID | Prio | Status | Beschreibung | Akzeptanzkriterium |
|---|---|---|---|---|
| S2-01 | ✅ | ✅ | Gemeinsame AskMI Runtime-/Demo-Konstanten für Identifier, Env-Namen, Storage-Keys und Scenario-VCTs | `@askmi/shared-types` exportiert die Contracts; aktive Pilot-Flows nutzen sie |
| S2-02 | ✅ | ✅ | Wallet Policy Manifest nicht mehr im Klartext-`localStorage` speichern | Aktive Policy liegt in `SecureStorage`; Legacy-Key wird einmalig migriert und entfernt; Systemdokument erscheint nicht in `getCredentials()` |
| S2-03 | ✅ | ✅ | Active-code Rebrand Guard in CI | `src`, `.github`, Root Configs brechen bei `@mitch/*`, `did:mitch`, `mitch.demo`, `MitchPolicyEvaluator` |
| S2-04 | ✅ | ✅ | Demo-Scenario-Fixtures prüfen/extrahieren | Canonical `ASKMI_SCENARIO_CLAIMS` in `@askmi/shared-types`; Wallet- und Verifier-Backend-Fixtures leiten daraus ab (Backend aliast `birthDate`→`dateOfBirth` an der Protokollgrenze); Frontend-Anzeige-Copy bleibt lokal; `doctor-login` age-Drift (24/35) auf 35 vereinheitlicht |
| S2-05 | ✅ | ✅ | Trust-/StatusList-Test-Fixtures als Testhelper | `@askmi/revocation-statuslist/test-helpers` exportiert `makeStatusListEntry`/`makeStatusListCredential`; `revocation-statuslist`-Tests und `@askmi/integration-tests` nutzen sie ohne Copy/Paste; Bitstring-Encoding bleibt pro Aufrufer lokal (kein geändertes Revocation-Verhalten) |

---

## DPIA & öffentliche Demo-Aussagen (2026-09-20)

Quelle: Aussagen-Prüfung der öffentlichen Demo vom 2026-09-20 und DPIA-Arbeitsentwurf. Es existiert **noch keine abgeschlossene oder freigegebene DPIA**; die Demo zeigt bis dahin nur einen Status-Hinweis. Die Fristen sind Vorschläge, weil die Doku kein Pilotdatum nennt. Sie gelten, bis ein Pilotstart festgelegt ist. Vorschlag für ein Freigabe-Gate: kein Pilot mit echten personenbezogenen Daten vor freigegebener DPIA (Art. 35 Abs. 1 DSGVO verlangt die Bewertung vor der Verarbeitung).

| ID | Prio | Status | Beschreibung | Akzeptanzkriterium |
|---|---|---|---|---|
| DP-01 | 🔴 P0 | ✅ | Demo: DPIA-Overlay, Tab, Popup und Badge zeigen nur noch „in Vorbereitung“ statt einer scheinbar fertigen DPIA („Version 1.0 — March 2026“) | Keine Stelle der öffentlichen Demo behauptet eine abgeschlossene DPIA; das Overlay nennt die geplante Gliederung nach Art. 35 Abs. 7 (EN/DE), ohne Termine |
| DP-02 | 🔴 P0 | ⏳ | **Frist 2026-10-31:** Grundsatzentscheidungen: Verantwortlicher und Rolle von AskMI im Pilot, Produkt-DPIA oder Pilot-DPIA, Datenschutzbeauftragte/r benennen, Hosting/Auftragsverarbeiter/Standorte, Inhalt des Audit-Logs klären (`MEMO_GDPR_SHREDDING.md` nennt verschlüsselte personenbezogene Daten, `METADATA_BUDGET_V1.md` verbietet Roh-PII) | Entscheidungen schriftlich festgehalten, Widerspruch beim Audit-Inhalt aufgelöst |
| DP-03 | 🔴 P0 | ⏳ | **Frist 2026-11-30:** Erster vollständiger DPIA-Entwurf (Art. 35 Abs. 7 lit. a–d) mit bewerteten Risiken | Alle vier Abschnitte ausgefüllt, Risiken mit Wahrscheinlichkeit, Schwere und Restrisiko bewertet |
| DP-04 | 🟡 P1 | ⏳ | **Frist 2026-12-15:** Review durch die/den Datenschutzbeauftragte/n, Sicht der Betroffenen (Art. 35 Abs. 2, 9), bei hohem Restrisiko Vorab-Konsultation (Art. 36) | Freigabe dokumentiert; erst dann ersetzt die freigegebene DPIA den Hinweis aus DP-01 |
| DP-05 | 🟡 P1 | ⏳ | Rechtsmemo `docs/04-legal/MEMO_GDPR_SHREDDING.md` unabhängig prüfen lassen: Es stützt die Löschwirkung auf „EDPB Guidelines 04/2020“, diese behandeln Standortdaten im COVID-Kontext | Unabhängige Stellungnahme liegt vor; bis dahin wird die Löschwirkung nur als Annahme ausgewiesen |
| CL-01 | 🔴 P0 | ✅ | Demo-Aussagen bereinigen: „CIR 82%“, grüne Compliance-Häkchen, Interoperabilitäts-Flaggen, Absolutformulierungen („cannot“, „mathematically“), Kennzeichnung als Simulation (FNV-Hash statt SHA-256, `Date.now()` im Nullifier), reale Organisationsnamen als fiktive Verifier. **Umgesetzt 2026-09-20** (Wortlaut, echtes SHA-256 mit Sitzungs-Seed, Simulationshinweis, fiktive Namen, „Frequency cap“ statt „Sybil Prevention“, EHDS-Text ohne ungeprüfte Artikelnummer) | Alle in der Aussagen-Prüfung genannten Aussagen sind qualifiziert oder ersetzt; offene Belege und rechtliche Prüfung siehe CL-04 und CL-05 |
| CL-02 | 🟡 P1 | ✅ | Kostenmodell der Demo: belegte Werte (IBM-Report als Annahme mit Ausgabe und USD, HSM- und CDN-Listenpreise, Beispielpreis Verifizierung) mit Quelle und Stand kennzeichnen; alle übrigen Posten als frei einstellbare Annahmen; keine „Ersparnis in %“ als Überschrift. **Umgesetzt 2026-09-20**: ein Modell in USD für Session-Panel, Szenario-Panels und Jahresrechner; belegt sind Veriff-Beispielpreis, AWS CloudHSM (Fixkosten, Frankfurt 1,92 USD/h) und CloudFront, alles andere ist einstellbare Annahme; IBM 2025 nur als Kontext | Jeder Wert trägt ein Etikett mit Quelle und Stand oder ist als Annahme einstellbar |
| CL-03 | 🟢 P2 | ⏳ | Doku angleichen: Namensregel (miTch = Dach, AskMI = Produkt) in `MATURITY_AND_LIMITATIONS.md`; Compliance-Prozentwerte in Gap-Report, CIR-Matrix und `STATE.md` vereinheitlichen | Keine widersprüchlichen Zahlen oder Regeln zwischen den Dokumenten |
| CL-04 | 🟡 P1 | ⏳ | Neue Website-Aussagen der Demo mit Beleg in `docs/05-business/marketing/06-claim-evidence-map.md` eintragen (Nullifier und Pairwise-ID aus Seed, Simulationshinweis, Kostenmodell mit Etiketten) | Jede öffentliche Aussage der Demo hat einen Eintrag mit Beleg oder ist als Annahme oder Simulation gekennzeichnet |
| CL-05 | 🟡 P1 | ⏳ | EHDS-Aussagen der Demo rechtlich prüfen: Die frühere Angabe „Art. 33“ und der Satz, Direktzugriff sei „auch mit Einwilligung“ unzulässig, waren nicht belegbar und sind entfernt. Zu prüfen: korrekte Artikel für den HDAB-Weg und der Anwendungsbeginn der Sekundärnutzung gegen den offiziellen Text der Verordnung (EU) 2025/327 | Jede EHDS-Aussage der Demo nennt den geprüften Artikel und den geltenden Zeitpunkt oder ist gestrichen |

---

## Gehostete Live-Demo (`askmi-live-api`) — Folgearbeit (2026-12-12)

Quelle: Review der Demo-Änderungen (#381, #382, #384, #385) am 2026-12-12, gehärtet in #387 (A1) und #391 (A2). Entscheidung: [ADR-014](03-architecture/mvp/ADR-014_Hosted_Live_Demo_Cloudflare_Worker.md); Threat-Einträge HD-1 bis HD-10 in [ADR-009](03-architecture/mvp/ADR-009_Threat_Model.md); Belege: [`qa/HOSTED_LIVE_DEMO_WORKER_2026-12-12.md`](qa/HOSTED_LIVE_DEMO_WORKER_2026-12-12.md). Die Demo verarbeitet nur fiktive Profile; für einen Pilot gilt zusätzlich das DPIA-Gate DP-02 bis DP-04.

| ID | Prio | Status | Beschreibung | Akzeptanzkriterium |
|---|---|---|---|---|
| LD-01 | 🔴 P0 | ✅ | Fail-closed-Eingaben und Verifikation, `dateOfBirth` serverseitig abgelehnt (S5, S6) | #387 gemergt und live (Version `b00518f3`); Negativtests mit Grund-Assertion; seit #395 im Pflicht-Check „Build & Test“ |
| LD-02 | 🔴 P0 | ✅ | Issuer-Schlüssel nur als Worker-Secret, kein KV-Keygen, Rotation, alter KV-Schlüssel gelöscht; Rate-Limit als Kostenbremse (S1, S4) | #391 gemergt und live (Version `519c92b1`); `kv key list --prefix "issuer:"` leer |
| LD-03 | 🔴 P0 | ✅ | Worker als Workspace-Paket mit Lint und CI; Cross-Verify gegen `@askmi/shared-crypto`/`@askmi/oid4vp` (A3, SL-4); Deploy-Workflow nur von `master` mit Environment-Schutz; Pages-Deploy an CI koppeln; berührte Actions per SHA pinnen (PR-B) | #395 gemergt (`a33fadb`); erster Pages-Lauf nach CI ([Run 48943562394](https://github.com/Late-bloomer420/miTch/actions/runs/48943562394)); erster `deploy-worker.yml`-Lauf 2026-12-13 auf `3f5fbfa` ([Run 49157109034](https://github.com/Late-bloomer420/miTch/actions/runs/49157109034)); restliche Workflows per SHA gepinnt mit #423. Offen: Konsolidierung der beiden SD-JWT-Implementierungen (Catalog `divergent`) |
| LD-04 | 🟡 P1 | ✅ | Wallet auf eigene Origin mit CSP und `frame-ancestors 'none'`; alten Pfad `/miTch/wallet/` stilllegen; CSP für die Seite (S2, PR-D) | #401 (eigene Origin `askmi-wallet.pages.dev`, `_headers`) und #420 (Hinweisseite statt Legacy-PWA, lokale Bereinigung, Site-CSP per `<meta>`); Live-Header und Stilllegung in [`LEGACY_WALLET_DECOMMISSION_2026-12-19.md`](qa/LEGACY_WALLET_DECOMMISSION_2026-12-19.md). Rest: `style-src 'unsafe-inline'` wegen drei `<style>`-Blöcken in der Wallet; GitHub Pages kann keine HTTP-Header setzen (nur `<meta>`-CSP, kein `frame-ancestors`) |
| LD-05 | 🟡 P1 | ✅ | Session-Store mit atomarem `consume` (ein Durable Object pro Session) (S3, PR-E) | #399 gemergt (`1d03aca`) und über `deploy-worker.yml` deployt (2026-12-13, Run oben); Nebenläufigkeit lokal unter `workerd` und in der CI-Suite geprüft ([`SESSION_QA_2026-12-12_8610dd0.md`](qa/SESSION_QA_2026-12-12_8610dd0.md)). Nicht gemessen: Atomarität auf der Cloudflare-Produktion selbst |
| LD-06 | 🟡 P1 | 🟡 | Öffentliche Demo nur mit Boolean `age_over_18`; Wortlaut der Seite präzisieren (SL-1 bis SL-3), eine Sprache pro Oberfläche, Trust-List als `DEMO` kennzeichnen (A4, PR-F) | Boolean-Pfad mit #406 umgesetzt ([DECISION-008](03-architecture/decisions/DECISION_008_Public_Demo_Age_Threshold.md), Status „proposed for review“; [`PUBLIC_DEMO_AGE_THRESHOLD_2026-12-13.md`](qa/PUBLIC_DEMO_AGE_THRESHOLD_2026-12-13.md)); live nur `age_over_18` übertragen laut [`LEGACY_WALLET_DECOMMISSION_2026-12-19.md`](qa/LEGACY_WALLET_DECOMMISSION_2026-12-19.md). Offen: Wortlaut (VeriCred-Label, Konfetti, „Real“, gemischte Sprache) und `/v1/eudi-lotl.json` mit `trustLevel` → #396 bzw. Folge-PR |
| LD-07 | 🟡 P1 | ⏳ | **Owner-Entscheidung:** Pflicht-Reviews für `deploy/**` (oder Code-Owner); der Worker-Test läuft seit #395 im Pflicht-Check „Build & Test“ | Entscheidung festgehalten; Regelsatz entsprechend oder Begründung, warum nicht |
| LD-08 | 🟡 P1 | ⏳ | Cloudflare-Logs: Sampling der Invocation-Logs/Traces und Aufbewahrung festlegen; Session-IDs in URLs berücksichtigen (S8) | Werte in `wrangler.jsonc` und README dokumentiert, mit Begründung |
| LD-09 | 🟢 P2 | ⏳ | `@askmi/connect`: strukturierte Fehlercodes vom Validator statt Regex auf Freitext (öffentliche API, Owner-Freigabe nötig) | Freigabe dokumentiert; `mapValidationError` ohne Regex |
| LD-10 | 🟢 P2 | ⏳ | Rollen trennen: Issuer, Verifier und Trust-List getrennt; Wallet-Trust-List statisch statt vom Verifier geladen (A2) — Voraussetzung für einen Pilot | Getrennte Deploys und Schlüssel; Wallet lädt keine Trust-List vom Verifier |
| LD-11 | 🟢 P2 | ⏳ | Relying-Party-Polling-Geheimnis statt „wer die Session-ID kennt, steuert die Session“ (S7) — Voraussetzung für einen Pilot | Poll und Cancel erfordern ein Geheimnis, das nicht im Wallet-Request steht |

---

## Legacy-Audit: Unlinkability-Gruppe U-01–U-23 (Traceability)

Die ursprüngliche „Phase 1 — Unlinkability"-Gruppe (`U-01`–`U-23`) stammt aus dem ersten
Master-Backlog (`656a07b`) und wurde beim v1.0-RC-Restructure (`4a19176`) aus der
Tabellenstruktur entfernt (ersetzt durch E-/G-/R-Epics). **Die IDs wurden nicht migriert,
die Arbeit aber überwiegend geliefert.** Vollständiges Audit (2026-06-08, `4a19176` hat nur
README/STATE/BACKLOG editiert, keine Datei gelöscht):

| Legacy-Block | IDs | Status | Wo auf `master` |
|---|---|---|---|
| 1.1 Pairwise-Ephemeral DIDs | U-01–U-03 | ✅ | Spec 111, `shared-crypto/src/pairwise-did.ts` |
| 1.2 Randomisierte Proofs | U-10–U-13 | ⬜ **offen** | [`tasks/SPRINT_PROOF_RANDOMIZATION.md`](tasks/SPRINT_PROOF_RANDOMIZATION.md) (Review 1: B+C, BBS+ deferred) |
| 1.3a Identity Firewall | U-20, U-21 | ✅ | `IDENTITY_ACCESS_DETECTED`, `data-flow` Kategorie `identity` — [`tasks/SPRINT_01_IDENTITY_FIREWALL.md`](tasks/SPRINT_01_IDENTITY_FIREWALL.md) |
| 1.3b Anti-Fingerprinting | U-22, U-23 | ✅ | `wallet-pwa/src/utils/anti-fingerprinting.ts` (Padding + „U-23: Network Timing Jitter") |

**Ergebnis:** Nichts wurde fälschlich gelöscht. Einziges offenes Cluster: U-10–U-13
(= Sprint Proof-Randomization). Enforcement/Blocking von Trackern war bewusst nicht Teil
von 1.3 (nur Sichtbarmachung + Anti-Korrelation).

---

## Video Gap Analysis → Delivery Backlog (2026-05-31)

Quelle für diese Sektion: Analyse der drei Referenz-Demos (Web Wallet, Unified Identity, MCP Agent Identity).
Ziel: miTch auf **produktreife, wiederverwendbare Identity-Flows** heben (nicht nur Tech-Demo).

**Sprint-0-Hinweis (2026-06-04):** Diese Sektion ist der ursprüngliche
Delivery-Backlog aus der Video-Gap-Analyse. Einige Epics wurden danach in den
Phasen 1-4 geschlossen und sind weiter unten als erledigt markiert. Die Zeilen
unten bleiben als Herkunft/Nachverfolgung sichtbar, sind aber nicht automatisch
aktuelle P0-Blocker. Aktuelle operative Evidence liegt in `STATE.md` und
`docs/qa/`; neue Arbeit sollte als frische Sprint-Datei unter `docs/tasks/`
geplant werden.

### EPIC G-100 — E2E Reliability & Predicate Contract Hardening

| ID | Prio | Status | Beschreibung | Akzeptanzkriterium |
|---|---|---|---|---|
| G-100.1 | 🔴 P0 | ✅ | Determinismus-Root-Cause behoben: clock-abhängige Altersberechnung (`new Date()`) → injizierbares `asOf` durch `evaluatePredicates`, Alters-Mathematik auf kanonische `computeAgeOnDate` (UTC) zentralisiert. **PR #99** (`c069e96`). Vokabular-Drift (a) ist latent (Wallet+Verifier nutzen dieselbe `ageAtLeast`, Hashes matchen) → als separates Konsistenz-Item nach G-100.5/Contract-Adoption verschoben, kein Determinismus-Blocker. | Liquor-Szenario deterministisch grün ✅ (asOf-Tests inkl. 10×-Reproduzierbarkeit; predicates 78/78, policy-engine 319/319 lokal) |
| G-100.2 | 🔴 P0 | ✅ | Versionierter, **EUDI-geformter** Claim/Predicate-Contract: kanonischer `age_over_18` + Format-Binding-Schicht (SD-JWT-VC `age_equal_or_over` unter `urn:eudi:pid:1`; mdoc-PID + AV `eu.europa.ec.av.1` reserviert), Alias-Layer (fail-closed `UnknownClaimError`), `asOf`-Determinismus, ajv-`validateClaimRequest`. Schema in `shared-types` (Zero-Dep-Leaf), ajv in `verifier-sdk`. **PR #98** (`595272f`). Design: [`superpowers/specs/2026-06-10-eudi-claim-contract-design.md`](superpowers/specs/2026-06-10-eudi-claim-contract-design.md). | Versioniertes JSON-Schema + Contract-Tests ✅; SD-JWT-`age_equal_or_over` korrekt; fail-closed ✅ |
| G-100.3 | 🔴 P0 | ✅ | 5-Szenarien E2E-Matrix in CI (Liquor, Doctor, EHDS, Pharmacy, Revoked) | CI bricht bei 1 Szenario-Regression — erledigt via PR #69 (`test(verifier): automate pilot five-scenario smoke matrix`) |
| G-100.4 | 🟡 P1 | ✅ | Correlation IDs über Wallet/Verifier/Issuer: `txn_*` Resolver in `shared-types`; Verifier/OID4VP mintet; Wallet/Policy/Audit/Issuer erhalten und spiegeln die ID. Branch `feat/g100.4-correlation-ids`, lokale Validierung 2026-07-04 grün. | Jede Demo-Transaktion end-to-end tracebar |
| G-100.5 | 🟡 P1 | ⏳ | **EUDI-Interop-Gap (ehrliches Tracking, [#97](https://github.com/Late-bloomer420/miTch/issues/97))**: voller mdoc-`eu.europa.ec.av.1`-Pfad + ECDSA-ZKP (AV-Profil ist mdoc-only, ZKP recommended). Bewusst deferred — Pilot läuft auf SD-JWT-Pfad. | Issue #97 bleibt offen bis mdoc-AV-Pfad + ZKP geliefert oder bewusst verworfen |
| G-100.6 | 🟡 P1 | ✅ | `verifier-browser` (PoC-Stub `mockResponse: success:true`, Signaturprüfung übersprungen) → `archive/prototypes/` (git mv, History erhalten) + CI-Guard `guard:archived-imports`. **PR #100** (`efc6950`). | Paket in `archive/` ✅; CI bricht bei Re-Import aus aktivem Tree ✅ (negativ-getestet) |
| G-100.7 | 🟢 P2 | ✅ | **Flaky Timing-Test** behoben: `anti-oracle.test.ts` misst jetzt den **Pro-Aufruf-Durchschnitt** über 2000 Iterationen (`< 0.1ms`) statt einer Einzelmessung `< 1ms` — Jitter wird amortisiert. 3× lokal stabil 14/14. | Kein last-abhängiger CI-Flake mehr aus anti-oracle ✅ |

### EPIC G-110 — QR + Deep-Link Handoff

| ID | Prio | Status | Beschreibung | Akzeptanzkriterium |
|---|---|---|---|---|
| G-110.1 | 🔴 P0 | ✅ | Verifier zeigt immer QR + „Open in Wallet“ Link. Bereits in `VerifierPanel` vorhanden; am 2026-07-04 mit `VerifierPanel.test.tsx` für alle 5 Szenarien gegen SVG-QR + Wallet-Link-Parameter abgesichert. | Dual Path (Scan/Click) in allen 5 Szenarien |
| G-110.2 | 🟡 P1 | ⏳ | Handoff-State-Machine (created/scanned/opened/completed/expired) | UX zeigt klaren Zustand + Retry |
| G-110.3 | 🟡 P1 | ⏳ | Ablauf-/TTL-Handling für Requests | Abgelaufene Requests werden fail-closed und verständlich kommuniziert |

### EPIC G-120 — Auth Window / Popup Credential Presentation

| ID | Prio | Status | Beschreibung | Akzeptanzkriterium |
|---|---|---|---|---|
| G-120.1 | 🔴 P0 | ⏳ | Branded Auth-Popup (`window.open`) inkl. Callback/Close | Verifier erhält garantiert Callback oder Timeout |
| G-120.2 | 🟡 P1 | ⏳ | Popup Blocker Fallback (same-tab flow) | Flow funktioniert auch ohne Popup-Rechte |
| G-120.3 | 🟡 P1 | ⏳ | Session-Binding zwischen opener und wallet | Kein Cross-Tab/Cross-Origin Confusion möglich |

### EPIC G-130 — Passkey-first Wallet Unlock

| ID | Prio | Status | Beschreibung | Akzeptanzkriterium |
|---|---|---|---|---|
| G-130.1 | 🔴 P0 | ✅ | Passkey-Onboarding als erzwungener Default vor Wallet-/Presentation-Nutzung; bei WebAuthn-fähigem Gerät wird ein fehlender Passkey zuerst registriert und danach für den Unlock verlangt. **Gelandet via PR #103 (`ab4d970`, enforce passkey onboarding) + PR #104 (`20478f0`, Get/Refresh credential UI), inkl. Model-A device-bound passkey, durable vault, first-run welcome, expliziter Reset.** | Wallet startet nicht offen; Demo-Flow ist erst nach Passkey-Unlock bedienbar ✅ |
| G-130.2 | 🟡 P1 | ⏳ | Recovery/Fallback UX (device unavailable) | Klarer Fallback ohne Dead-End |

### EPIC G-140 — Consent & Disclosure UX

| ID | Prio | Status | Beschreibung | Akzeptanzkriterium |
|---|---|---|---|---|
| G-140.1 | 🟡 P1 | ✅ | Layer-2 requested/allowed/withheld sichtbar und proximity mdoc policy-geroutet (#112/#114/#115/#116); Pro-Claim-Sensitivität + dauerhaftes erstklassiges DataFlow-Panel (#119/#120) | Nutzer sieht exakt was verlangt, autorisiert, geteilt oder zurückgehalten wurde, inkl. neutraler Sensitivität pro Claim; DENY bleibt sichtbar |
| G-140.2 | 🟡 P1 | ⏳ | Ergebnis-Screen + Return-to-verifier UX | Erfolgs-/Fehler-Rückgabe konsistent |

### EPIC G-150 — “Sign in with AskMI” Integration Kit

| ID | Prio | Status | Beschreibung | Akzeptanzkriterium |
|---|---|---|---|---|
| G-150.1 | 🟡 P1 | ⏳ | OIDC-style Adapter + Button SDK | Referenzintegration läuft in Demo-App |
| G-150.2 | 🟡 P1 | ⏳ | Server Middleware (Node) für Verifier | Minimal-Setup < 30min dokumentiert |

### EPIC G-160 — Partner Reuse & Trust Onboarding

| ID | Prio | Status | Beschreibung | Akzeptanzkriterium |
|---|---|---|---|---|
| G-160.1 | 🟡 P1 | ⏳ | Partner-/Verifier-Registry + trust onboarding | Neuer Partner kann ohne Code-Änderung onboardet werden |
| G-160.2 | 🟢 P2 | ⏳ | Reusable policy packs (internal/external partners) | Standard-Packs versioniert verfügbar |

### EPIC G-170 — MCP / Agent Identity Surface

| ID | Prio | Status | Beschreibung | Akzeptanzkriterium |
|---|---|---|---|---|
| G-170.1 | 🟢 P2 | ⏳ | MCP tools: issue / request-proof / verify / did ops | Agent-Flow funktioniert mit Audit-Trail |
| G-170.2 | 🟢 P2 | ⏳ | Delegated-authority guardrails | Agent darf nur policy-konforme Aktionen |

---

---

## Phase 0 — Foundation (DONE ✅)

Alle P0 + P1 Gaps geschlossen. 34/34 Turbo Tasks, 155+ Tests, 0 Audit Vulns.

| ID | Status | Beschreibung |
|---|---|---|
| G-01 | ✅ | DID Resolution + Signaturverifikation |
| G-02 | ✅ | StatusList2021 Revocation Runtime (Fail-Closed Bug gefixt) |
| G-03 | ✅ | Policy Determinism + 31 Deny Reason Codes + Anti-Oracle |
| G-04 | ✅ | Anti-Replay Binding (Canonicalization, Nonce Store, TTL) |
| G-05 | ✅ | eID Issuer Simulator (SD-JWT VC, ES256, DID Document) |
| G-06 | ✅ | Credential Persistence (AES-256-GCM + IndexedDB) |
| G-07 | ✅ | Key Separation (ECDH-P256 enc vs ECDSA signing) |
| G-08 | ✅ | JWE Encrypted Credentials at Rest |
| G-09 | ✅ | L2/Blockchain Anchoring Stubs |
| G-10 | ✅ | WebAuthn Step-Up + Challenge Expiry |
| AI-01–06 | ✅ | Alle Audit Issues geschlossen |
| EHDS T-A1–D1 | ✅ | 12 EHDS Tasks komplett |

---

## Phase 1 — Unlinkability ("Alle sind AskMI") ✅

### 1.1 Pairwise-Ephemeral DIDs (Spec 111)
| ID | Status | Beschreibung | Spec |
|---|---|---|---|
| U-01 | ✅ | `pairwise-did.ts` — did:peer Generation + HKDF Derivation | Spec 111 |
| U-02 | ✅ | did:peer Resolution in `did.ts` (inline, kein Netzwerk) | Spec 111 |
| U-03 | ✅ | Unlinkability Tests (Cross-Verifier, Cross-Session, Anti-Korrelation) | Spec 111 |
| U-04 | ✅ | Key Shredding nach Interaktion (EphemeralKey Integration) | Spec 111 |
| U-05 | ✅ | Policy Engine: Pairwise DID in Proof-Generierung einbinden | Spec 111 |

### 1.2 Demo Reliability & Handoff (Phase 1.3 Stabilisierung) ✅
| ID | Status | Beschreibung |
|---|---|---|
| G-100 | ⚠️ teilweise | Erster `AGE_NOT_VERIFIED`-Fix (Claim-Normalisierung `dateOfBirth`) — **hielt nicht deterministisch**. Vollständige Behebung jetzt via EPIC G-100 oben (G-100.1/.2, versionierter EUDI-Contract + `asOf`). Diese Zeile bleibt nur als History. |
| G-110 | ✅ | Robuster QR/Deep-Link Handoff (`SCANNED`, `EXPIRED` Zustände + `/notify-scan`) |

---

## Phase 2 — Architecture & Modularity 🟡

### 2.1 Decoupling (Refactoring Phase 6)
| ID | Status | Beschreibung |
|---|---|---|
| R-01 | ✅ | `IStorageAdapter` — Entkopplung von SecureStorage und IndexedDB |
| R-02 | ⚠️ teilweise | `wallet-core` enthält Repository-/Evaluator-/Presentation-Ports und einen kleinen Facade-Entwurf; `App.tsx` konstruiert aber weiterhin den PWA-lokalen `WalletService` (2.464 Zeilen @ `002ce5e`). Runtime-Cutover und Entfernung der Doppel-Autorität sind offen (ARCH-01/ARCH-09). |

### 2.2 Canonical Architecture Decoupling Audit (2026-08-20, re-checks 2026-10-23 @ `624cf9a` und 2026-11-01 @ `002ce5e`)

Quelle und vollständige Akzeptanz-Gates:
[`03-architecture/ARCHITECTURE_DECOUPLING.md`](03-architecture/ARCHITECTURE_DECOUPLING.md).

| ID | Prio | Status | Beschreibung | Akzeptanzkriterium |
|---|---|---|---|---|
| ARCH-01 | 🟡 P1 | ⬜ offen | Zwei Wallet-Orchestrierungs-Autoritäten: PWA-lokaler Monolith vs. unverdrahteter `wallet-core`-Facade | PWA nutzt genau einen injizierten `wallet-core`-Facade; lokaler Doppel-Service entfernt |
| ARCH-02 | 🔴 P0 | Verhalten korrigiert (#345), Typvertrag offen | Online-SD-JWT und Proximity-mdoc prüfen ALLOW und Auswahl vor dem Raw-Read; [scoped QA](qa/ARCH_02_WALLET_AUTHORIZATION_2026-12-03.md) | Ein `AuthorizedPresentationPlan` ist einzige Builder-Eingabe; DENY/PROMPT und ID-Mismatch erreichen keinen Builder |
| ARCH-02a | 🟡 P1 | 🟡 teilweise | Der Platzhalter `deviceSignature: 0xdeadbeef` (festgestellt 2026-10-23, bestätigt @ `002ce5e`) ist mit API-04 / #340 durch eine echte Signatur mit dem DeviceKey aus dem MSO ersetzt. Offen: `ProximityView` übergibt weiterhin das konstante SessionTranscript `[null, null, null]`, die Signatur ist damit wiederverwendbar | Echte DeviceAuth über das SessionTranscript mit dem DeviceKey aus dem MSO, oder Proximity-Pfad ausdrücklich als Demo ohne Holder-Bindung gekennzeichnet und von jeder Proximity-Aussage ausgenommen |
| ARCH-03 | 🔴 P0 | ⬜ offen | `PolicyEngine` mischt Entscheidung, Rate-State, Clock/UUID, WebCrypto, Capsule, Pairwise-DID und Signing; Pairwise-Fehler läuft aktuell ohne DID weiter | Pure deterministische Policy; erforderliche Crypto-/Binding-Fehler resultieren fail-closed in DENY |
| ARCH-04 | 🟡 P1 | ⬜ offen (#130 gemergt, Residual) | Presentability wird getrennt über `consumedAt`, Pool-`usedAt`, Lifecycle-`status` und Presentation-Consumption bestimmt; #130 (gemergt) behebt O(n²), aber nicht die geteilte Status-Autorität | Ein zentraler Eligibility-/Lifecycle-Service; nullifiziertes ältestes Pool-Member verdeckt kein aktives Geschwister |
| ARCH-05 | 🟡 P1 | 🟡 teilweise | `signData()` signiert seit #221 mit dem Identity-Key (kein Private-Audit-Key-Cast mehr); `getIdentityPublicKey()` liest aber weiter `auditPublicKey` per Cast, der Audit-Key dient damit noch als Device-Engagement-Identity-Key | Getrennte `IdentitySigner`-/Audit-Key-Capabilities; keine Private-State-Casts über Paketgrenzen |
| ARCH-06 | 🟢 P2 | ⬜ offen | `shared-crypto` exportiert Status-/Trust-Resolver und hängt von `revocation-statuslist` ab | Crypto-Primitives ohne Status-/Netzwerk-Infrastruktur; Resolver hinter eigenen Ports |
| ARCH-07 | 🟡 P1 | ⬜ offen | Mehrere inkompatible `DecisionCapsule`-/Policy-Contracts und breites `shared-types` mit 21 direkten Produktions-Consumern | Ein versionierter Capsule-/Policy-Contract; Storage-Metadata von Policy-View getrennt |
| ARCH-08 | 🟡 P1 | ⬜ offen | Architekturgrenzen sind dokumentiert, aber ESLint/CI prüfen keine erlaubte Import-Richtung oder Zyklen | Statische Import-, Deep-Import-, Cycle- und Boundary-Cast-Checks in CI |
| ARCH-09 | 🟡 P1 | ⬜ offen | Dependency-Inversion in `wallet-core` unvollständig: konkrete Browser-/Storage-/Audit-/Policy-Abhängigkeiten; `IPresentationManager` nicht verdrahtet | `wallet-core` hängt nur von Domain + Ports ab; konkrete Adapter im PWA-Composition-Root |

---

## Phase 3 — Identity Ecosystem & UX ✅

### 3.1 Integrations
| ID | Status | Beschreibung |
|---|---|---|
| G-130 | ✅ | Passkey-First Unlock (Windows Hello / FaceID / TouchID) |
| G-120 | ✅ | Secure Auth Popups (`window.opener` bridge) |
| G-150 | ✅ | OIDC-style "Sign in with AskMI" Ready |

---

## Phase 4 — Final Compliance & TSL ✅

| ID | Status | Beschreibung |
|---|---|---|
| E-40 | ✅ | Live EUDI Trust List (TSL) Integration |
| E-41 | ✅ | TSL Signature Verification (eIDAS 2.0 Compliance) |
| E-42 | 🟡 | Historical internal mapping; current functional conformance unproven |

---

## Phase 2 — EUDI / eIDAS 2.0 Kompatibilität 🟡

### 2.1 OpenID-Protokolle
| ID | Prio | Beschreibung | Standard |
|---|---|---|---|
| E-01 | ✅ | OID4VP (OpenID for Verifiable Presentations) — E-01a–E-01d complete | OIDF.OID4VP |
| E-02 | ✅ | OID4VCI (OpenID for Verifiable Credential Issuance) — 32 tests | OIDF.OID4VCI |
| E-03 | ✅ | SIOPv2 (Self-Issued OpenID Provider v2) — 15 tests | OIDF.SIOPv2 |
| E-04 | ✅ | OAuth 2.0 Attestation-Based Client Auth — attestation+pop chain | RFC6749 ext |
| E-05 | ✅ | DPoP (Demonstrating Proof-of-Possession) — 13 tests | RFC 9449 |

### 2.2 Credential-Formate
| ID | Prio | Beschreibung | Standard |
|---|---|---|---|
| E-10 | ✅ | SD-JWT VC Compliance (draft 11) — 17 tests, vct/cnf/kb-jwt | I-D.ietf-oauth-sd-jwt-vc |
| E-11 | ✅/🟡 | ISO/IEC 18013-5 (mdoc) Support — mobiler Führerschein — `@askmi/mdoc`: CBOR Codec, COSE Sign1, **COSE_Mac0** (HMAC-SHA-256, ECDH+HKDF Key Derivation), Offline-Verifikation (5-Step), x5chain, DeviceResponse Parser, **mdoc-builder** (`buildMdocDocument()` Issuance-Pipeline) — 169 tests; **Wallet** (73/73): `addMdocCredential()`, Presentation-Path, Demo-Seed; **Verifier** (52/52): `verifyMdocPresentation()`, `mso_mdoc` OID4VP-Typen; **Hybrid Issuance**: `mso_mdoc` in OID4VCI, issuer-mock `POST /credential/mdoc` (mDL, 7 Elements). **Ehrliche Grenze:** EU-AV-Profil `eu.europa.ec.av.1` + ECDSA-ZKP ist nicht vollständig wired und wird in G-100.5 / Issue [#97](https://github.com/Late-bloomer420/miTch/issues/97) offen gehalten. | ISO.18013-5 |
| E-12 | 🟢 | Designated Verifier Signatures (JOSE draft 1) | DVS-JOSE |
| E-13 | ✅ | High Assurance Interoperability Profile — direct_post.jwt, verifier attestation | OpenID4VC HAIP |

### 2.3 Kryptographie (BSI/SOG-IS Konformität)
| ID | Prio | Beschreibung |
|---|---|---|
| E-20 | ✅ | brainpoolP256r1 Support (noble-curves, RFC 5639 §3.4) — 7 tests |
| E-21 | ✅ | brainpoolP384r1 Support (RFC 5639 §3.6, SHA-384) — keygen, sign, verify, ECDH, key export, 7 tests + 2 cross-curve isolation |
| E-22 | 🟢 | brainpoolP512r1 Support (optional, höchste Sicherheit) |
| E-23 | ✅ | ECDH secp256r1 + HMAC-SHA2 MAC Verification — 10 tests |

### 2.4 Regulatory Compliance
| ID | Prio | Beschreibung | Referenz |
|---|---|---|---|
| E-30 | ✅ | Historical PID/EAA implementation mapping; no complete current-rulebook compliance evidence | EU Implementing Reg |
| E-31 | ✅ | CIR 2024/2979 Compliance (Integrität + Brainpool + Hardware Binding) | EU Implementing Reg |
| E-32 | ✅ | CIR 2024/2982 Compliance (Protokolle + mdoc Proximity + GDPR Rights) | EU Implementing Reg |
| E-33 | ✅ | CIR 2024/2981 — Zertifizierungsanforderungen verstehen + LoA High Readiness | EU Implementing Reg |

| E-34 | 🟢 | CIR 2025/846 Cross-Border Identity Matching | EU Implementing Reg |
| E-35 | 🟢 | CIR 2025/848 Relying Party Registration | EU Implementing Reg |
| E-36 | 🟢 | DSGVO Verarbeitungsverzeichnis (Art. 30) | DSGVO |
| E-37 | 🟢 | Betroffenenrechte-Implementierung (Auskunft, Löschung, Berichtigung) | DSGVO |
| E-38 | ✅ | EHDS Compliance (T-C2, T-C3) — Secondary Use Opt-Out + Localized Terms | EHDS |

### 2.5 Pilot & Production Readiness (New Gaps)
| ID | Prio | Beschreibung | Referenz |
|---|---|---|---|
| E-40 | ✅ | EUDI Trust List Integration (TSL) — eIDAS Node Connector | Pilot Blocker |
| E-41 | ✅ | OID4VCI Batch Issuance Support (§7) | CIR 2024/2977 |
| E-42 | ✅ | Formal Certification Process (Common Criteria Evaluation) — Security Target (ST) documented | CIR 2024/2981 |
| E-45 | 🟡 | Visual Credential Rendering (W3C Spec) — Sandboxed SVG/Mustache & HTML Branding | W3C VC-Render |

---

## Phase 5 — Visual & Branding (UX Layer) 🟡

Basierend auf: `W3C Verifiable Credential Rendering Methods v1.0`

> **Hinweis (2026-07-13):** Eine **nicht verdrahtete** Referenz-Implementierung dieser Zeilen existiert bereits im Code (parked, TODO-Marker): `wallet-pwa/src/components/CredentialRenderer.tsx` (V-01 `renderMethod`, V-03 svg-mustache, V-04 `verifyDigestMultibase`), `wallet-pwa/src/components/SecureIframeRenderer.tsx` (V-02 sandboxed CSP-iframe), `wallet-pwa/src/components/CredentialCard.tsx` (Branded Card). Offen = Einbindung in die Wallet-UI, nicht Neubau.

| ID | Prio | Beschreibung | Standard |
|---|---|---|---|
| V-01 | 🟡 | `renderMethod` Property Support in SD-JWT VC Parser — Impl. parked in `CredentialRenderer.tsx` (unwired) | W3C VC-Render |
| V-02 | 🟡 | Sandboxed Iframe Renderer mit strikter CSP (No-Tracking Enforcement) — Impl. parked in `SecureIframeRenderer.tsx` (unwired) | W3C §4.2 |
| V-03 | 🟢 | `svg-mustache` Template-Engine Integration für Branded Cards — Impl. parked in `CredentialRenderer.tsx` (unwired) | W3C §3.1.1 |
| V-04 | 🟢 | Cryptographic Digest Verification (`digestMultibase`) für Templates — Impl. parked in `CredentialRenderer.tsx` (unwired) | W3C §3.1.3 |

---

## 5. Compliance Status (CIR 2024/2981 & 2982)
- **Total requirements:** 53
- **Implemented:** 52 ✅
- **Partial:** 1 🟡 — formal Common Criteria certification (CC conformance, E-42; external evaluation pending)
- **Historical internal mapping total (not compliance/readiness evidence):** 52/53 entries; superseded for current status by the open findings register. Historical reference: [`../STATE.md`](../STATE.md) and [`compliance/EUDI_CIR_MATRIX.md`](compliance/EUDI_CIR_MATRIX.md)

---

## Phase 3 — Security Hardening (Salt Typhoon Patterns) 🟡

Basierend auf: `memory/miTch_security_patterns_memory.md` — *lokale OpenClaw-Workspace-Notiz, nicht im Repo und nicht portabel (siehe `DOCS_CANON.md` → „Agent and Memory Surfaces").*

| ID | Prio | Beschreibung | Angriffsmuster |
|---|---|---|---|
| S-01 | ✅ | `verifier_fingerprint` in Policy Manifest Spec | Fake Verifier Spoofing |
| S-02 | ✅ | `manifest_version` Monotonic Counter + `manifest_hash` | Manifest Rollback |
| S-03 | ✅ | Input Validation Schema (Whitelist-basiert) für Policy Parser | Claim-Name Injection |
| S-04 | ✅ | Komponenten-Isolations-Modell (Engine/Consent/Audit) | Internal Privilege Escalation |
| S-05 | ✅ | Zero Trust intern dokumentieren + implementieren | Chained Attacks |
| S-10 | 🟡 | Formales Threat Model (STRIDE) — ADR-009: STRIDE-Tabelle vollständig (31 Einträge nach SECURE-1, alle belegt), 3 Szenarien, Gaps reconciled (GAP-2 geschlossen mit Residual — Shamir-Recovery war bereits implementiert; GAP-3 mitigiert — bounded-variance Guard, dokumentiertes Residual, echte Konstant-Zeit in V8 unerreichbar; GAP-1 Browser-RAM offen; GAP-4 externer Review offen). Status: **Accepted (technical) — pending external review** (GAP-4 🔴 bleibt menschliche Vorbedingung) | BSI TR-02102 + EUDI-CIR Risiko-Assessment |
| S-11 | ✅ | **Enforcement-Layer schuetzt Health/Professional-Vokabular** ([Issue #122](https://github.com/Late-bloomer420/miTch/issues/122)) — geschlossen/validiert 2026-07-01: `bloodGroup`/`allergies`/`activeProblems`/`emergencyContacts`/`medication`/`dosageInstruction`/`refillsRemaining`/`role`/`licenseId` sind Enforcement-seitig `VULNERABLE`; legitime Doctor/EHDS/Research/Pharmacy-Regeln optieren explizit mit `minimumLayer: VULNERABLE` ein. Regressionen sichern, dass WELT/default-Verifier `bloodGroup` und Layer-1-Verifier `licenseId` mit `LAYER_VIOLATION` verlieren, waehrend autorisierte Layer-2 Demo-Flows weiter gruen bleiben. | Low-Layer-Verifier erhalten keine Layer-2-Gesundheits-/Professional-Claims mehr; 46/46 Turbo-Tasks + rebrand guard gruen |

---

## Phase 4 — Controlled Insight (Konzept) 🟢

Basierend auf: `docs/00-welt/concept_controlled_insight.md`

| ID | Prio | Beschreibung |
|---|---|---|
| CI-01 | 🟢 | Stufe 0 (Opaque) — Default, bereits implementiert durch Unlinkability |
| CI-02 | 🟢 | Stufe 1 (Mirror) — Lokale Analyse auf Device, Muster-Visualisierung |
| CI-03 | 🟢 | Stufe 2 (Delegate) — Zeitlich begrenzte, granulare Freigabe an Dienste |
| CI-04 | 🟢 | Datenwert-Dashboard (Visualisierung) |
| CI-05 | 🟢 | Delegations-Management UI mit Crypto-Shredding bei Widerruf |

---

## Housekeeping 🟢

| ID | Prio | Beschreibung |
|---|---|---|
| H-01 | ✅ | ESLint Sweep: 0 errors, 0 warnings (war 170 warnings + 2 errors) |
| H-02 | 🟢 | `mitch-temp` Repo archivieren |
| H-03 | 🟢 | `AskMI---Policy-Enforcement-Layer` Repo löschen |
| H-04 | ✅ | GitHub `main` Branch löschen (nur `master` behalten) — war bereits gelöscht |
| H-05 | ✅ | `.gitattributes` mit `* text=auto eol=lf` (Line-Ending Fix) |
| H-06 | ✅ | Demo E2E Flow testen (5 Szenarien) — 1812 Tests pass |
| H-07 | ✅ | Uni-Präsentation vorbereiten — OUTLINE.md + ARCHITECTURE.md |
| H-08 | ✅ | Branch/PR-Consolidation (2026-05-27): alle 10 offenen PRs auf `master` aufgelöst, Branch-Sprawl 22→3. Nur net-new value gesalvaged (Trust Kit #35, B2B-Use-Cases + Agent-Skills + ADR-010 #37, MCP-Freeze-Decisions #38, Verifier fail-closed + no-PII-log #34, PII-Substring-Testfix #36, `_tmp_*` gitignore #39); stale-base PRs ohne Wert mit Begründung geschlossen (#14/#16/#17/#18/#24/#26/#27/#30). **Kein Paperclip auf master** (Pflicht erfüllt); Suite 100% grün (44/44 Tasks, 1787 Tests) |
| H-09 | ✅ | npm scope alignment (2026-06-04): drei veröffentlichte Pakete als `@askmi/shared-types`, `@askmi/shared-crypto`, `@askmi/revocation-statuslist`; vollständiger Workspace-Rebrand auf AskMI / `@askmi/*`; PR #66 auf `master` gemerged |
| H-10 | ✅ | Sprint 0 Repo Truth Alignment: `STATE.md`, `docs/BACKLOG.md`, `docs/SESSION_HISTORY.md`, `docs/qa/`, `AGENTS.md`, `CLAUDE.md` und historische Session-Dateien konsolidieren. **2026-06-20 Pass (Branch `docs/h10-truth-alignment`):** master-Pointer #81→#104 korrigiert, G-130.1 ✅, Status-Widerspruch (Phase-3-Rollup vs. Video-Gap-Granular) geklärt, Capsule-Sig-Resolution als QA-Evidenz abgelegt, SESSION_HISTORY Session 18 ergänzt. **2026-06-24 Pass (Branch `docs/g140-surfacing-truth-align`):** master-Pointer auf `e9bec3c`/#120 (G-140 Surfacing #119/#120) aktualisiert; **`AGENTS.md`/`CLAUDE.md` Review erledigt** — Drift korrigiert (Turbo-Task-Zahl 45→46; `layer-resolver`-Beschreibung korrekt: Protection-Layer + Sensitivity-View). **2026-06-24 Abschluss:** `docs/qa/`-Sichtung erledigt — Index [`docs/qa/README.md`](qa/README.md) ergänzt (alle Dateien als datierte Evidenz-Records bestätigt, kein Task-Tracking). **H-10 geschlossen.** |

---

## Architecture Decision Records (ADR-001–013)

Alle ADRs liegen in `docs/03-architecture/mvp/`. Zusätzlich in `docs/compliance/ADR/`: `ADR-009.md` (WebAuthn Native Verifier — anderes Thema als ADR-009 Threat Model) und `ADR-010.md` (Regulatory-Positioning Boundary for Age Verification — gesalvaged via #37, renumbered von 013).

| ADR | Titel | Status | Bezug |
|-----|-------|--------|-------|
| ADR-001 | Credential Stack (SD-JWT VC) | ACCEPTED | im Repo umgesetzt |
| ADR-002 | WebAuthn Native Strategy | ACCEPTED | im Repo umgesetzt |
| ADR-003 | Revocation Strategy (StatusList2021) | ACCEPTED | im Repo umgesetzt |
| ADR-004 | Consent UX Strategy (Human-in-the-Loop First) | PROPOSED | dokumentiert |
| ADR-005 | Metadata Minimization Strategy (Unlinkability First) | PROPOSED | dokumentiert |
| ADR-006 | Recovery Strategy (Device Loss) | PROPOSED | dokumentiert; REFACTORING_ROADMAP |
| ADR-007 | AI Orchestrator Integration (Scoped Delegation) | PROPOSED | dokumentiert |
| ADR-008 | Batch Credentials Strategy (Unlinkable Multi-Credential) | PROPOSED | dokumentiert |
| ADR-009 | Threat Model (STRIDE) | PROPOSED | STRIDE-Tabelle + Szenarien + Gaps vollständig; externer Review offen |
| ADR-010 | TEE Integration Strategy | PROPOSED | dokumentiert; deferred T-31 |
| ADR-011 | Claim-Level Encryption (Per-Claim SD-JWT) | PROPOSED | dokumentiert; deferred F-07 |
| ADR-012 | ISO 18013-5 mdoc & Offline Verification | PROPOSED | dokumentiert; E-11 komplett: Offline-Verifikation + COSE_Mac0 (169 tests) + Wallet (73/73) + Verifier (52/52) + Hybrid Issuance (builder + issuer-mock) |
| ADR-013 | WalletService Monolith Decomposition Strategy | PROPOSED | kanonischer Boundary-Audit + Akzeptanz-Gates in `03-architecture/ARCHITECTURE_DECOUPLING.md`; aktive Sequenz nur in `REFACTORING_ROADMAP.md` (Phase 6 Migration Sequence) |

---

## Referenzen

### EU/eIDAS
- ARF: https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework
- EUDI Wallet Repos: https://github.com/eu-digital-identity-wallet
- STS Roadmap: https://github.com/orgs/eu-digital-identity-wallet/projects/29/views/2
- Deutsche Architektur: https://gitlab.opencode.de/bmi/eudi-wallet/eidas-2.0-architekturkonzept
- EHDS: https://health.ec.europa.eu/ehealth-digital-health-and-care/european-health-data-space-regulation-ehds_en

### Implementing Regulations (2024-2025)
- CIR 2024/2977 (PID + EAA): https://data.europa.eu/eli/reg_impl/2024/2977/oj
- CIR 2024/2979 (Integrity): https://data.europa.eu/eli/reg_impl/2024/2979/oj
- CIR 2024/2980 (Notifications): https://data.europa.eu/eli/reg_impl/2024/2980/oj
- CIR 2024/2981 (Certification): https://data.europa.eu/eli/reg_impl/2024/2981/oj
- CIR 2024/2982 (Protocols): https://data.europa.eu/eli/reg_impl/2024/2982/oj
- CIR 2025/846 (Cross-Border): https://data.europa.eu/eli/reg_impl/2025/846/oj
- CIR 2025/848 (RP Registration): https://data.europa.eu/eli/reg_impl/2025/848/oj

### Standards
- SD-JWT: https://datatracker.ietf.org/doc/draft-ietf-oauth-selective-disclosure-jwt/
- OID4VP: https://openid.net/specs/openid-4-verifiable-presentations-1_0.html
- OID4VCI: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html
- SIOPv2: https://openid.net/specs/openid-connect-self-issued-v2-1_0.html
- ISO 18013-5: https://www.iso.org/standard/69084.html
- BBS+ Signatures: https://www.w3.org/TR/vc-di-bbs/
- did:peer: https://identity.foundation/peer-did-method-spec/

### Intern
- Policy Manifest v2.0: `docs/00-welt/mitch_policy_manifest.md`
- Controlled Insight: `docs/00-welt/concept_controlled_insight.md`
- Spec 111: `docs/specs/111_Unlinkability_Phase1_Pairwise_Ephemeral_DIDs.md`

#### Lokale Workspace-Notizen (nicht im Repo, nicht portabel)
> Diese Dateien liegen ausschließlich in der lokalen OpenClaw-Workspace-Memory, nicht im Repo-Commit. Beim Klonen ohne den Workspace sind die Pfade tote Verweise. Siehe `DOCS_CANON.md` → „Agent and Memory Surfaces".
- Unlinkability Vision: `memory/unlinkability-vision.md`
- Security Patterns: `memory/miTch_security_patterns_memory.md`
- EHDS Research: `memory/eudi-compliance-research.md`
