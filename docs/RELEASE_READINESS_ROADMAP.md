# AskMI × EUDI release-readiness roadmap

> **Repository reconciliation — 2026-10-14:** planning content consolidated from source-watch PR #169
> (`4d4cc604337a88738ec51d9f1ce448d5330e0f56`) onto executable baseline `cacbc95e5ef884e59c688aea41081f8fb7f12fa6`.
> This imports no #141 security code and closes no technical/market gate. #170–#173 and EV-05 must be dispositioned.
> [Current findings](security/REPO_EVIDENCE_STATUS_2026-10-14.md) and [dated evidence](qa/PCC_LEARNINGS_REPO_AUDIT_2026-10-14.md)
> qualify only overlapping paths/claims and preserve existing component evidence. Official-source coordinates are refreshed in the 28 December summary below; they are not a newly run interop matrix.

**Status:** Active, evidence-gated integrated plan  
**Baseline date:** 2026-12-28  
**Technical/readiness tracker:** [GitHub issue #142](https://github.com/Late-bloomer420/miTch/issues/142)  
**GTM sprint tracker:** [GitHub issue #143](https://github.com/Late-bloomer420/miTch/issues/143)  
**Complete 26-sprint GTM plan:** [GTM_SPRINT_ROADMAP.md](GTM_SPRINT_ROADMAP.md)  
**Baseline candidate:** [Pull request #141](https://github.com/Late-bloomer420/miTch/pull/141)  
**Official-source lock:** [EUDI source baseline](eudi/EUDI_SOURCE_BASELINE.md)

> AskMI is development/evaluation software. This roadmap does not claim EUDI certification, LoA High, production readiness, customers, revenue, or European Commission endorsement. Dates and commercial targets are planning hypotheses; a gate closes only with revision-bound technical evidence or anonymised, auditable market evidence.

## Current acceptance summary — 2026-12-28

This is the only current summary of the source watch. It carries forward the still-open acceptance points of the November 23 to December 28 reviews; the classified upstream findings and primary links stay in the dated deltas of the source baseline: [December 28](eudi/EUDI_SOURCE_BASELINE.md#upstream-delta--2026-12-28), [December 21](eudi/EUDI_SOURCE_BASELINE.md#upstream-delta--2026-12-21), [December 14](eudi/EUDI_SOURCE_BASELINE.md#upstream-delta--2026-12-14), [December 7](eudi/EUDI_SOURCE_BASELINE.md#upstream-delta--2026-12-07), [November 30](eudi/EUDI_SOURCE_BASELINE.md#upstream-delta--2026-11-30), [November 23](eudi/EUDI_SOURCE_BASELINE.md#upstream-delta--2026-11-23). The November 9 and older sections further down are dated records. The next review updates this section in place instead of adding another one.

This roadmap and the source baseline carry the same 2026-12-28 source lock, which replaces the November 9 lock through [#322](https://github.com/Late-bloomer420/miTch/pull/322). Released reference UIs are build 45, Android core 2.0.0 and iOS Kit 1.5.4. Evidence recorded against earlier builds stays valid for its original revision only.

### Open acceptance by wave

**Wave 1 — issuance and disclosure (API-07)**

- Issuer identity: exact issuer metadata identifier, configured authorization-response `iss` handling, and refusal of a wrong or missing issuer before token exchange. EC interim guidance uses unsigned-request-object PAR with WIA/proof.
- Issuance: refuse a wrong credential type before storage; keep the original document on a reissuance mismatch; enable required-claim validation explicitly, before storage; handle batches shorter than the key count; isolate concurrent issuance, authorization handlers and metadata caches per issuer.
- Proofs: explicit proof-fallback and algorithm policy, per-credential key bounds, bounded custom parameters. Native development schedulers need upgrade/delete/reset race coverage.
- Tokens and nonces: DPoP nonce propagation, bounded recovery from a missing or invalid attestation nonce, deferred errors and interval/retry persistence, rotated refresh tokens after restart, original authorization lifetime.
- Selection: typed key/index/wildcard paths, nested and array selections, type-only requests, unavailable credentials, VCT alternatives and optional/multiple credential sets. Distinguish an unresolved DCQL query from a warning-only over-request; cover absent expiry and remaining-use limits.
- Disclosure: refuse an indivisible disclosure that would reveal an unapproved sibling; separate that case from selectable descendants. Test container-versus-child selection, disclosure recursion and rejection of unused disclosures. Compare displayed consent with the exact serialized presentation.
- Profile fixtures: keep EC interim readings apart from the ETSI/legal texts: RFC 9901, ISO 18013-5:2021, vct/aka_vcts matching with non-disclosable derived aliases, empty portrait opt-out, PID administrative dates. Do not adopt newer catalog drafts silently or relax AskMI policy based on the ARF #777 interpretation.
- PID issuer main's `nbf` and embedded-policy changes are not a new issuer release. Upstream SD-JWT #192/#194 stay unresolved until revision-specific evidence exists.

**Wave 2 — trust, registration and status**

- Status: verify status-token signer trust for JWT and CWT with owner-specific trust and cache isolation; apply the earliest cache expiry, authenticated freshness and sequence. Test draft-20 WIA/KA status validation and MSO revocation top-level signer binding; preserve the published status-determination URI spelling. The upstream LoTE freshness fix is on main, not automatically in released consumers.
- Trust anchors: explicit LoTE signer anchors without fallback to demo trust; evidence that configured PubEAA anchors load if in scope; absent or forged issuer chains; vct/issuer allowlists in the chosen enforcement mode. Warning mode must never hide missing trust.
- Registration: validate every DocRequest and the whole-request signer/WRPRC binding, including subject, intermediary and intended use; stop invalid issuer registration before outbound attestation. Cover `cnf.jwk`, raw JWT registration fields, CBOR CWT `euWrprc`, typed paths, legacy rows, string-valued WRPRC/intermediary fields, natural/legal-person certificate policies, CWT header cardinality and ambiguous identities.
- Annotate the December EC header errata; do not remove signature or trust validation. STS #710/#711 are reported ambiguities, not settled policy. Registration main fixes are not a new v0.2.2 release; EJBCA TLS and identity/lifecycle issues remain open.

**Wave 3 — wallet interoperability (API-V2-S3)**

- Pin exact build-45 UI/core coordinates. Android storage written by 2.0.0 cannot be read by 1.x. Post-tag changes, such as the screen-reader hidden-value fixes, are not released behavior; test accessibility output separately.
- Consent binding: request replacement after approval, consent-bound retry, superseded issuance cancellation, selected key unlock, early disconnect, optional/multiple selections, typed consent values, session isolation, teardown and concurrency negatives.
- Reader/request identity, HTTPS and type checks, response date fixtures.
- Send no error to an unauthenticated RP endpoint for an invalid signed Request Object in the covered flow (DC API excluded).
- Authorize the age threshold actually disclosed and keep requested and presented audit fields separate. `zkRequired` must not fall back to full disclosure.
- Test refreshed `TYPES_ONLY` registration. Keep native credential registration, PWA installation, OS-camera invocation and in-wallet scanning as separate evidence. Browser evidence does not extend to native DeviceAuth.
- The trust-library ServiceInformation anchor proposal remains open.

**Wave 4 — conformance, evidence and operations**

- Map applicable FCAF v0.1.0-beta.1 case IDs and ICS choices; keep its 339 beta cases apart from excluded draft and registration-dependent cases, and submitted-branch errata apart from beta.1. Manual cases need manual evidence. A beta document is not a completed run, and the self-declared implementation directory is not certification.
- Record the tested profile, revision, binary, environment, deployed issuer image digest, exact native key policy and dependency exposure. Template 1.6 category conflicts and the Topic AA review remain profile decisions.
- Inspect every log sink with synthetic markers for OAuth secrets and credential payloads across success, error, debug and export paths. Audit must reflect approved claims and the actual send outcome without unnecessary identifiers. Reference-wallet history, deletion-request and DPA-reporting features are baseline, not AskMI differentiation.

### AskMI evidence and next steps

Compared with master [d9d7b34](https://github.com/Late-bloomer420/miTch/commit/d9d7b343dfa599c20a8dee2d755943d182b30bb7), its canonical documents, [backlog](https://github.com/Late-bloomer420/miTch/blob/d9d7b343dfa599c20a8dee2d755943d182b30bb7/docs/BACKLOG.md), implementation and #142. The watch itself ran no runtime or device tests.

| Evidence | What it credits | What it leaves open |
|---|---|---|
| [Stage 0 remediation, November 20](qa/API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md) | Delivered fixes with their recorded limits | Owner-specific ETSI status integration; Profile C remains non-official |
| [ARCH-02, December 3](qa/ARCH_02_WALLET_AUTHORIZATION_2026-12-03.md) | Wallet authorization boundary: refused paths read no raw claims and build nothing | Native DeviceAuth, wire-level atomic disclosure |
| [Public demo, December 13](qa/PUBLIC_DEMO_AGE_THRESHOLD_2026-12-13.md) | Issuer-signed Boolean age claim, local Worker/wallet tests | Government-eID interoperability |
| [Legacy wallet, December 19](qa/LEGACY_WALLET_DECOMMISSION_2026-12-19.md) | Hosted Worker/Wallet pairing and adult/minor Chromium outcomes for that deployment | Post-deployment legacy-route check, physical-phone QR and Home Screen behavior |
| [Privacy/workflow, December 20](qa/PRIVACY_AND_WORKFLOW_HARDENING_2026-12-20.md) | Font removal and workflow SHA pins | Release readiness |
| [API-04 remainder](qa/API04_MDOC_DEVICE_AUTH_REMAINDER_2026-12-01.md), merged with [#340](https://github.com/Late-bloomer420/miTch/pull/340) on December 23 | DeviceAuth and key-lifecycle components | Simulated proximity/constant transcript, inactive mdoc verifier route, wire-format limits, linkability; closes neither API-07 nor official-wallet interoperability |

The [request parser](https://github.com/Late-bloomer420/miTch/blob/d9d7b343dfa599c20a8dee2d755943d182b30bb7/src/packages/oid4vp/src/presentation-request.ts) still requires Presentation Exchange, and the signed StatusList2021 code implements its own contract. Neither proves DCQL or EUDI LoTE parity. `@askmi/oid4vci` is an unused issuer-side package, not a wallet issuance client. VeriCred browser/HTTPS evidence in unmerged [#352](https://github.com/Late-bloomer420/miTch/pull/352) is separate from the public demo.

1. **Smallest next engineering step:** implement [#429](https://github.com/Late-bloomer420/miTch/issues/429) together with [#171](https://github.com/Late-bloomer420/miTch/issues/171) as one reservation/generation/send lifecycle, starting with the recorded late-failure regression. At d9d7b34 the [WalletService](https://github.com/Late-bloomer420/miTch/blob/d9d7b343dfa599c20a8dee2d755943d182b30bb7/src/apps/wallet-pwa/src/services/WalletService.ts) records VP_GENERATED and consumes credentials before verifier-key resolution and encryption. Preserve no-reuse when the send outcome is uncertain; cover concurrent use, deletion during consumption and honest audit/export outcomes.
2. Handle [#428](https://github.com/Late-bloomer420/miTch/issues/428) recovery/startup separately without bypassing passkey authentication. #428, #429 and [#348](https://github.com/Late-bloomer420/miTch/issues/348) remain open; real-person use is not cleared.
3. Complete the legacy-route check and the physical-phone QR smoke with fictional credentials; record deployment IDs, OS/device and outcomes.
4. Use **API-V2-S1** to choose role and credential profile, then implement one **API-V2-S3 / API-07** official-wallet presentation slice with negative trust, registration and error outcomes. Add serialized fixtures for missing chain, status owner and parent-versus-child disclosure first, as one bounded request → policy → consent → serialized disclosure → log trace under #260.

Product priority is not decided here: [#390](https://github.com/Late-bloomer420/miTch/pull/390) records an age-restricted-commerce kit while the backlog describes hospitality; reconcile through #143/#284, and #305 remains the product-owner decision. The November 23 Wave 3 date is a planning target, not completed prerequisites. No readiness gate closes and no target date changes. AskMI remains middleware/reference tooling, not a certified EUDI Wallet Solution.

### Gemini project watch

As of 2026-12-28 the tracked October 20 deadline is **69 days overdue**; migration or formal project retirement remains unconfirmed in the reviewed repository and #142. Removal of the repository bot ([#303](https://github.com/Late-bloomer420/miTch/pull/303)), the absence of a Gemini workflow and an empty GEMINI.md do not prove that all Cloud consumers are gone.

- **Blocker:** no project-level workload/usage inventory and no execution or retirement evidence.
- **Next action:** attach a redacted Cloud inventory to #142, then either confirm zero consumers with owner-approved retirement, or pin a supported provider/model/CLI and record one successful execution that identifies the actual model. Do not restart the retired bot for this.
- **Lifecycle:** the [Cloud lifecycle](https://docs.cloud.google.com/gemini/platform/models/model-versions) retains October 20 for 2.5 Flash. The [Developer API lifecycle](https://aistudio.google.com/docs/deprecations#gemini-2.5-flash-models) describes alias routing to 3.5 Flash-Lite from December 1, which is not evidence of this project's migration.
- **January 28, 2027 pricing watch: unverified.** The Cloud source uses that date for 3.6/3.7 Flash retirement; [public pricing](https://aistudio.google.com/docs/pricing) announces January 12 Gemini 4 cache-write changes. Obtain the original account-specific notice before changing cost assumptions.

## Product decision

AskMI will not fork or replace the European Commission reference wallets. Its commercial category is an **independent EUDI request-governance and evidence layer**: purpose-bound claim minimisation, fail-closed policy decisions, request/schema drift detection, and revision-bound evidence across verifier/connector paths. Transport adapters and verifier integration are enabling components, not the product category.

The first market-validation wedge is DACH travel/hospitality, using one purpose-bound hotel pre-arrival/check-in journey. The preferred scale channel is identity/IAM/system integrators. Age verification remains a demonstration/policy recipe rather than the core market.

The product path is an open Policy SDK, a self-hosted Evidence Gateway, and a paid four-to-six-week Readiness Sprint. Discovery and paid readiness/design work may proceed before pilot readiness; a live credential pilot may not bypass the technical, security, privacy, legal, and operating gates below.

The repository's browser wallet remains a test/reference harness, not a certified EUDI Wallet Solution.

The public EC implementation is a multi-repository organization, not one monolithic "original wallet" repo. The primary mobile anchors are the official [Android wallet](https://github.com/eu-digital-identity-wallet/eudi-app-android-wallet-ui) and [iOS wallet](https://github.com/eu-digital-identity-wallet/eudi-app-ios-wallet-ui), backed by their official core libraries.

## Authority and evidence

### Observable trust outcomes — additive planning, 2026-10-14

Product goals stay as listed in [Goals retained](security/TRUST_ASSURANCES_AND_ROLE_BOUNDARIES.md#goals-retained-implementation-gaps-remain-visible). The [assurance and role contract](security/TRUST_ASSURANCES_AND_ROLE_BOUNDARIES.md) defines TR-1 understandable promises (#175), TR-2 one bounded real transaction (#171; #170 closed 2026-10-25 via #224), TR-3 authenticated agent authority (#177), TR-4 role/provider dependencies and exit (#176/#97), and TR-5 operating evidence (#172/#173 and existing independent/release gates). These milestones refine the existing waves; they are not completed controls, new calendar commitments or replacements for G0/G1. #178 owns this documentation intake. The first code slice (#170) landed via #208/#224 on 2026-10-25 with scoped evidence; the next runtime slices are #171 and applicable #172/#173.

| Surface | Authority |
|---|---|
| [EUDI source baseline](eudi/EUDI_SOURCE_BASELINE.md) | Official source/version lock and AskMI role boundary |
| This roadmap | Technical sequencing, hard pilot gates, dependencies, and planning windows |
| [GTM sprint roadmap](GTM_SPRINT_ROADMAP.md) | Complete 26-sprint market-validation, offer, pilot-learning, conversion, and stop-gate plan |
| [Issue #142](https://github.com/Late-bloomer420/miTch/issues/142) | Live technical/readiness checklist and current evidence links |
| [Issue #143](https://github.com/Late-bloomer420/miTch/issues/143) | Live GTM sprint/gate tracker and anonymised market evidence |
| [BACKLOG.md](BACKLOG.md) | Individual task state and priority |
| [STATE.md](../STATE.md) | Current operational snapshot |
| [RC checklist](RELEASE_CANDIDATE_CHECKLIST.md) | Clean-checkout release evidence |
| [Maturity and limitations](MATURITY_AND_LIMITATIONS.md) | Permitted product/evidence language |
| [docs/qa](qa/) | Dated, revision-bound validation records |

Internal tests establish implementation behavior only. They do not establish legal compliance, certification, external interoperability, or LoA High.

## Current implementation truth

| Area | Repository truth | Classification | Consequence |
|---|---|---|---|
| Policy mediation | Fail-closed policy engine, claim enforcement, audit/data-flow surfaces, negative tests | Implemented internally | Exercise through official-wallet interop |
| SD-JWT VC | Issuance, disclosure, key-binding, verification primitives | Internal; rulebook conformance unproven | Map exact PID/EAA rulebooks and official payloads |
| mdoc | CBOR/COSE, MSO, issuer/device auth, offline verification | Internal; official interop unproven | Add PID/mDL vectors, transport, reader-auth, status |
| OpenID4VP | Presentation Exchange / presentation_definition | Partial; current EC profile uses DCQL | Implement OpenID4VP 1.0 + DCQL; legacy must be explicit |
| OpenID4VCI | Custom/draft subset with offer, proof, issuance, batch | Partial; 1.0 not demonstrated | Align metadata, grants, nonce, deferred/notification, encryption, errors |
| HAIP/attestation | Custom verifier/client attestation helpers | Partial; current-profile equivalence unproven | Reconcile against current HAIP and official tests |
| Trust | JSON DID-list PoC and configurable anchor path | PoC; not ETSI LoTE/Trusted Lists | Add ETSI TS 119 602/119 612 and RP certificate validation |
| Status/revocation | Status-list prototypes and checks | Partial; profile coverage unproven | Validate signer, freshness, failure, privacy semantics |
| Identity/key seam | WebAuthn-backed path and identity guardian | Useful seam; not WSCA/WSCD certification | Keep browser claims narrow; rely on native wallet security |
| Issuer connection | eID connector simulated; national eID modes are stubs | Demo only | Exclude real PID issuance until a provider exists |
| Browser wallet | Complete demo journey and recovery controls | Reference harness | Use for CI/diagnostics, never certification claims |
| External evidence | No official-wallet interop, FCAF result, protocol result, or independent security review | Missing | Blocks pilot go/no-go |

## Claims correction

The June 2026 CIR matrix is a historical internal engineering checklist. Its "98%" total, LoA High row, hardware-binding row, and FCAF-readiness row are not conformance or certification evidence. Replace it with requirement-level traceability against the locked official baseline. Until then, no percentage may appear in release or marketing claims.

## Source-watch acceptance additions — 2026-11-09

The [November 9 registry](eudi/EUDI_SOURCE_BASELINE.md#upstream-delta--2026-11-09) locks Android core v0.32.0, iOS core v0.59.0 and web issuer v0.11.0. Both released UIs remain build 43. These additions supersede earlier version coordinates, not historical test results.

- **Wave 1 — oid4vci / issuer-mock / oid4vp:** adopt per-frontend issuer and AS metadata; prove nonce/offer single-use, exact authorization-response issuer/state, discovery mismatch rejection, scoped proof/identifier requests, deferred encryption/interval, PAR and mTLS metadata handling. Record per-document issuance/key settings; retry failures without duplicating successes.
- **Waves 1–3 — oid4vp / policy-engine / mdoc:** block affected parity claims pending absent-claims/empty-selection and all-prefix Request Object type tests for open upstream WalletKit #550, transfer #156 and VP #267. VCI #398 remains an upstream issuer-binding risk. A closed upstream issue or new core tag does not prove a fix is in the selected dependency.
- **Wave 2 — trust/status integration:** test effective key protection and explicit overrides, issuer/LoTE/credential integrity, CRL/OCSP checker presence and fallback, status cache ttl/exp and trust-config reset, critical EKU profile handling, and separate status-signer/reader/registration roles. Use issuer v0.11.0 PID encoding and batch-revocation fixtures. Preserve separate admin/backend credentials and explicit test-only deployment settings.
- **Wave 3 — adapters / official-device matrix:** re-run transcript key selection and session-bound response/audit cases, including overlapping transports and stale callbacks if proximity is in scope. Require authenticated reader identity; neither warning-mode BLE nor missing authentication is pilot evidence. Test mobile development hardening separately from build 43: offer origin and resolved issuer, locked links, consent-to-response equality, status blocking and terminal outcomes. Keep QES/DC API deferred.
- **Waves 1/3 — verifier:** add mixed PID/non-PID credential sets and alternative VCT cases; retain request-bound crypto validation independently of a backend decode utility. Test rejected, timed-out and failed submissions without false completion.
- **Wave 4 / #173:** attach exact UI/core/dependency SHA, profile/policy, test inputs, results and limitations. Preserve valid scoped Connect and internal test evidence. This docs-only review ran no runtime/device tests.

**Immediate decision:** on 2026-11-09 the coordinates above became this roadmap's locked source registry (superseded by the 2026-12-28 lock in the [EUDI source baseline](eudi/EUDI_SOURCE_BASELINE.md)); earlier registries, including the October 12 one, are historical. The November 23 integration start is a planning target with prerequisite evidence still required. No gate, commercial stop rule or target date is changed by this update.

## Source-watch acceptance additions — 2026-11-02

Use [the November 2 source registry](eudi/EUDI_SOURCE_BASELINE.md#upstream-delta--2026-11-02): Android core v0.31.1, iOS core v0.57.2, official web issuer v0.10.1. Neither released wallet UI moved from build 43.

- **Wave 1 / #97:** require strict typed DCQL age matching, with format-specific path and coercion negatives.
- **Wave 2:** pin TS5 v1.6 read-schema fixtures separately from Launchpad testing; validate registration roles, status signatures and JWT/CWT serialization, and use the new test issuer chain with a stale-chain negative.
- **Wave 3:** record Android registration trust and revocation mode, iOS status policy and the actual UI/core pairing. Reject unauthenticated error-return destinations (#238/#239). Label NFC versus QR evidence only if tested.
- Preserve the October requirements below. Only overlapping evidence needs rerunning; this source review closes no gate and does not move the pilot date.

## Source-watch acceptance additions — 2026-10-26

The [26 October source baseline](eudi/EUDI_SOURCE_BASELINE.md#upstream-delta--2026-10-26) was the planning coordinate on that date: iOS core v0.56.6, PID issuer v0.11.2 and web issuer v0.10.0. Released Android/iOS UIs remain build 43; iOS UI build 43 integrates v0.52.1. The entries below remain current requirements; only their version coordinates are historical and must not be mistaken for the current core lock (the 2026-11-09 registry above).

- **Wave 1:** add token-authorized credential identifier/configuration binding, explicit request/response encryption policy and algorithm negatives, and authorization-server metadata cache isolation/reset/failure tests.
- **Wave 2:** add ambiguous/missing-key and encryption-key SD-JWT negatives; adopt v0.11.2 Type Metadata fixtures without weakening JWT checks. Validate web-issuer `issuer_info` registration certificates (signature/trust/status/validity/issuer/scope); metadata presence alone is not trust.
- **Wave 3:** record `readerTrustPolicy`, exhaustive `readerAuthenticationStatus` and `jarSigningAlg`; keep the pilot enforce-only. Remove dependence on the deleted reader-validity Boolean. Test supported/mismatched/unsupported request-signing algorithms. Record opt-in per-key attestation proofs, ordering, nonce and authentication context; reject invalid/missing/reordered proofs.
- **Waves 1–3:** add whole-object versus leaf DCQL minimisation tests for the unreleased verifier birthplace change. It does not authorize more disclosure.
- **Wave 4:** retain released FCAF v0.0.10 and separately label submitted test revisions; beta/RC timing is not certification evidence.
- **Scope:** QES remains deferred. Reject unconfigured transaction-data types; upstream functionality does not expand the pilot automatically.

This carries forward the 19 October proposal in #179 and its request-signing-algorithm review finding. It does not close that PR, technical issues, or G0/G1; no target dates move. Follow the current BACKLOG for scoped implementation progress rather than treating the older issue #142 intake paragraph as current runtime truth.

## Delivery timeline

```mermaid
gantt
    title AskMI × EUDI evidence-gated roadmap
    dateFormat YYYY-MM-DD
    axisFormat %b %d
    section Baseline
    Truth and source lock :active, w0, 2026-08-26, 10d
    PR and supply-chain cleanup :done, w0c, 2026-10-23, 2026-11-20
    section Protocol
    OID4VP and OID4VCI parity :w1, 2026-09-07, 33d
    section Trust
    Rulebooks and trust services :w2, 2026-10-12, 40d
    section Interop
    Official wallet integration :w3, 2026-11-23, 54d
    section Assurance
    Conformance and external review :crit, w4, 2027-01-18, 68d
    section Pilot
    Conditional pilot decision :milestone, pilot, 2027-03-31, 0d
```

Production is intentionally unscheduled.

**Schedule variance — 2026-11-20:** the Wave 0 repository-convergence work ran from 23 October to
20 November and ended about eleven weeks after the planned window closed, with 0 open PRs and a
high/critical audit gate without exceptions. Wave 0 itself stays open; see the
[checkpoint below](#repository-convergence-checkpoint--2026-11-20). Later wave dates are not moved
by this record.

**Schedule variance — 2026-10-12:** Wave 0 and G0 remain open while the source-baseline stack through PR #168 is unlanded. The G1 buyer gate due 11 October also elapsed without a published completed-interview tally or evidence for 20 interviews, at least 8 problem confirmations and at least 3 buyer/procurement/deadline signals. G1 remains open and the stated stop rule applies: pause broad product expansion until the buyer/workflow/category hypothesis is evidenced or revised. No technical or commercial gate closes from elapsed time.

## Integrated market-validation track

The technical Waves 0–4 remain hard readiness gates. They now run beside the complete [26-sprint GTM and pilot-validation plan](GTM_SPRINT_ROADMAP.md), tracked live in [issue #143](https://github.com/Late-bloomer420/miTch/issues/143).

| Commercial gate | Target | Required evidence |
|---|---:|---|
| G0 — truth | 13 Sep 2026 | #141 merged/re-baselined; truthful claims and product boundary |
| G1 — buyer | 11 Oct 2026 | 20 interviews; at least 8 problem confirmations; 3 budget/procurement/deadline signals |
| G2 — offer | 22 Nov 2026 | two design partners and at least one paid Readiness Sprint |
| G3 — interop/package | 17 Jan 2027 | frozen Android/iOS matrix, two adapter paths, measured unassisted quickstart |
| G4 — conditional pilot | 31 Mar 2027 | Waves 0–4, no P0/P1/high unresolved finding, legal/privacy scope and runbooks |
| G5 — conversion | 20 Jun 2027 | at least three paying organisations, one annual conversion, repeated buyer/problem |
| G6 — year one | 29 Aug 2027 | honest review against 5–8 customers, two channels, and €200k–€400k exit-ARR planning target |

A missed buyer or offer gate stops broad product expansion. A missed pilot gate moves the pilot date and cannot be waived commercially. Commercial counts and revenue are planning targets, not forecasts or current-state claims.

Customer discovery, synthetic-data demonstrations, and paid readiness/design engagements may run before G4. No live credential pilot starts before the 31 March go/no-go and its linked evidence. Public GitHub evidence must remain anonymised and must not contain prospect/customer names, contact data, confidential notes, contracts, or raw customer data.

## Wave 0 — truth, source lock, and repository convergence

**Target:** 26 August–4 September 2026

- Reconcile #141 security changes against current master and rerun final-head checks. Its original three inline threads are resolved; the PR still has baseline conflicts. Documentation publication alone is not the security merge.
- Close/re-scope stale PRs using the disposition table below.
- Lock [ARF v3.0.0](https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework/releases/tag/v3.0.0) and exact official component tags.
- Replace the CIR percentage with traceability fields: requirement, source/version, AskMI role, implementation, test, external evidence, status, owner, review date.
- Freeze the pilot profile: AskMI verifier/middleware + official Android first; iOS parity before pilot.
- Pin Node/pnpm consistently and remove or quarantine stale npm lockfiles.

**Exit:** one canonical revision; no stale PR presented as merge-ready; dated source lock; consistent middleware/reference-harness wording; unsupported percentages marked historical.

### Repository convergence checkpoint — 2026-11-20

Evidence for the Wave 0 items it touches, at base `8dd7f3e`. The roadmap owner records any
checkbox change in #142.

| Wave 0 item | Evidence | Proposed status |
|---|---|---|
| Reconcile #141 security changes | Code fixes ported in #195 (2026-10-25); #141 closed | Evidenced; owner to tick |
| Close/re-scope stale PRs | #105, #139, #140, #141, the EUDI upstream chain (#144, #145, #146, #156, #157, #168, #169), #163/#164 and #248 closed with reasons; #129, #130 merged; 0 open PRs on 2026-11-20 | Evidenced; owner to tick |
| Pin Node/pnpm; remove stale npm lockfiles | pnpm 10.34.9 in `packageManager` and CI (#257) and in all four images (#310); images on Node 22 like CI; CI guard against drift; stale lockfiles removed (#310). Open: Node major for local development (owner decision 22 or 24) | Evidenced for CI and images; local Node pin open |
| EV-05 audit threshold (Wave 0 remediation row) | Critical #194, high #257; no exceptions since 2026-11-20 | Gate criterion implemented; #185 stays open |
| Source lock, CIR traceability, pilot profile freeze | Not assessed here | Unchanged |

[Dated audit evidence](qa/SECURITY_AUDIT_GATE_2026-11-20.md) ·
[Cleanup timeline, mapping and branch list](ops/PR_BRANCH_CLEANUP_2026-11-20.md)

## Wave 1 — current protocol parity

**Target:** 7 September–9 October 2026

### OpenID4VP 1.0 and DCQL

- Add DCQL parsing, validation, authorization, and minimal-disclosure mapping.
- Support official same-device/cross-device request and response profiles, request objects, nonce/state/session binding, and current response modes.
- Reject ambiguous negotiation and unsupported requests; preserve Presentation Exchange only behind an explicit legacy profile.
- Add replay, expiry, mix-up, redirect, downgrade, malformed-request, and over-disclosure tests.

### OpenID4VCI 1.0

- Align issuer/auth-server metadata, credential configurations/offers, authorization-code and pre-authorized-code grants, PKCE/PAR where applicable, nonce, proof, token, credential, batch, deferred, notification, encrypted response, and errors.
- Remove custom field names and draft assumptions at public boundaries.
- Add key binding, replay handling, and privacy-aware batch behavior.
- Run against the locked official issuer and official wallet-core examples.
- Test both attested-client and public-client modes introduced in iOS Wallet Kit v0.40.9; if authorization-server metadata omits client-attestation algorithms, require an explicit configured client ID and record the selected mode.
- Treat client mode and credential-proof mode as separate policy dimensions. Default to attested proofs; allow v0.52+ plain JWT proof only for an explicit issuer/profile policy, constrain algorithms to the supported ES256/ES384/ES512 set, record the decision, and test downgrade rejection.
- Bind JWT and key-attestation proof `iss` to the resolved client ID from the active issuer configuration, not to the credential-issuer identifier. Include a regression where those identifiers differ for attested and explicitly allowed plain-proof modes.
- Require signed SD-JWT credentials with an explicit positive algorithm allowlist; add missing-signature, `alg: none`, unsupported-algorithm and invalid-signature negatives.
- When authorization-server metadata advertises RFC 9207 support, require and validate the authorization-response `iss` against the expected issuer; cover missing, mismatched and mix-up responses, and preserve discovery/metadata/offer/authorization/token error classes.
- Issue unique, immutable, short-lived/single-use credential-offer URIs; test repeated cached resolution, expiry, and replay, and never depend on mutating offer content behind an unchanged URI.
- Support and test multiple credential identifiers in one offer/response, preserving per-credential configuration, proof, result and error state.
- Make issuance-proof profile selection explicit across Android/iOS evidence: ETSI/attested remains the deny-biased default; any Standard/plain or no-proof mode requires a named profile decision and downgrade-negative coverage.

### CI and exit evidence

- Add failure-gating browser E2E and container build/start smoke tests.
- Commit the ADOPT/live probe as a rerunnable gate.
- Publish a clean-checkout RC report for one exact SHA.
- Publish a profile matrix: supported, legacy, rejected, unimplemented.
- Record official issuer ↔ AskMI wallet/harness and AskMI issuer ↔ official wallet flows; no protocol claim rests only on unit tests.

## Wave 2 — credential rulebooks, trust, and registration

**Target:** 12 October–20 November 2026

### Credential profiles

- Implement exact current PID schemas for SD-JWT VC and mdoc and the mDL profile required by the pilot.
- Resolve issue #97 using rulebook-defined age semantics, not a repo-local claim shape.
- Validate namespaces, types, mandatory/optional attributes, metadata, validity, key binding, and disclosure.
- Align PID schemas and fixtures to the tagged PID issuer (current lock v0.11.2 per the 2026-11-09 registry; the v0.11.1 tag is a historical coordinate): remove separate house-number and `trust_anchor` claims, add administrative-validity dates, allow derived/optional expiry, and distinguish administrative validity from credential issuance/expiry.
- Define a fail-closed SD-JWT certificate-header policy for `x5c`, `x5u`, and `x5t#S256`; any remote certificate retrieval must be allowlisted and bounded, and the thumbprint and trusted chain must match.
- Define status/revocation per format and record dependencies on evolving ISO work.
- For JWT status tokens, require an explicit asymmetric algorithm allowlist and trusted signer chain; reject missing algorithm, `none`, HS/MAC, invalid and unsupported values before accepting certificate-trust warnings or status content.
- Defer AV/ZKP and additional attestations unless the frozen pilot requires them.

### Trust and relying-party services

- Replace the JSON DID-list PoC on the pilot path with ETSI TS 119 602 LoTE and/or ETSI TS 119 612 Trusted List processing required by the selected EC profile.
- Validate list signatures, anchors, service status, validity, rollover, revocation, cache expiry, network failure, and rollback.
- Make certificate revocation an explicit production-profile setting and prove fail-closed CRL/OCSP behavior, bounded cache lifetime, cleanup, outage handling and rollback. Use Trust Validator v0.3.0-alpha only as a reference until a stable gate anchor is selected.
- Validate relying-party access and registration certificates, registered scope, and intended use.
- Exercise RP registration v0.2.2 contracts: object-shaped credential/provided-attestation metadata, certificate-history selection, intermediary identifiers, and status-list references.
- For the Launchpad 2026 legal-person/no-intermediary profile, pin TS5 v1.3, TS6 v1.1, ETSI TS 119 411-8 v1.1.1 and ETSI TS 119 475 v1.2.1; prove WRPAC issuance precedes WRPRC, and keep the password-protected PKCS#12 private key out of source, logs and artifacts. Test intermediary flows separately.
- Preserve registered WRP, access-certificate subject, presenter/intermediary, intended-use identifier, certificate revision/status, and validation source as distinct audit fields.
- Define a dedicated OID4VP presentation-audit record and identifier: create it as non-completed before credential selection, update that presentation record idempotently, complete only after successful response delivery, and keep cancellation, rejection, failure and interruption non-completed with `reasonOfNoncompletion`. Store requested/presented paths and nested WRPRC `srv_description` without claim values.
- Define a separate OID4VCI issuance-audit record and identifier that remains stable across token-refresh/retry attempts and records per-credential, background-update and unsuccessful issuance outcomes. Never reuse an issuance identifier or record type for a presentation lifecycle.
- Bind policy to trusted issuer, RP identity, registration scope, rulebook, and requested attributes.
- Create trust onboarding, suspension, revocation, incident, and outage runbooks.

**Exit:** requirement traceability for frozen PID/mDL profiles; negative tests for untrusted issuer/RP, excess scope, stale/revoked trust, and outages; dated trust ceremony/rollover/revocation evidence.

## Wave 3 — official EC wallet integration and pilot hardening

**Target:** 23 November 2026–15 January 2027

Integration order: official Android wallet/core, official iOS wallet/core, official EC issuer/verifier comparison anchors, then AskMI as verifier middleware/adapter—not a replacement wallet.

Current released mobile anchors are Android and iOS 2026.12.45-Demo build 45 ([source baseline](eudi/EUDI_SOURCE_BASELINE.md#locked-versions), locked 2026-12-28). Android build 45 integrates core v2.0.0; iOS build 45 integrates Wallet Kit v1.5.4. Build-44 and older results remain historical and do not satisfy the current matrix.

- Record exact tags/SHAs, profile, credential, device/OS, configuration, result, deviations, logs, and artifacts for every run.
- For iOS Wallet Kit v0.40.9+ evidence, record the OpenID4VCI client mode and the credential-offer URI/cache, expiry, and replay results.
- Treat the iOS wallet UI build and wallet-core tag as separate coordinates; do not claim an untested UI/core combination.
- For iOS wallet evidence, use iOS 17+, delete and reissue pre-v0.50 stored credentials, record the SwiftData/keychain backend and app-group configuration, prove registration reconciliation immediately after issuance/storage changes, record authentication prompt count/context lifetime, and capture the ETSI revocation setting with fail-closed status negatives. (Wallet Kit v0.54.8 and build 43 with v0.52.1 are historical coordinates; the current core lock is v1.5.4.)
- Record client mode, credential-proof mode, proof `iss`/resolved client ID, device-signature algorithm and separate issuance/presentation transaction-log state transitions for the tested wallet-kit version (v0.54.8 results are historical); cover stable issuance retry IDs, background updates, nested `srv_description`, rejection with and without redirect, cancellation, interruption, failed delivery and successful delivery. Do not carry build-43 UI evidence forward as v0.54.8 evidence.
- Gate every X.509 OpenID4VP response on successful reader authentication bound to the active request identity. Test missing trust evaluation, untrusted/invalid certificate and signature, malformed or incomplete decoding, stale state after failure, overlapping receives and response attempts after unauthenticated requests; reset authentication, consent and selected-data state between requests.
- Treat Android main's issuer-specific authorization resumption and revoked-document UI refresh as watch regressions until they are in a tagged UI build; do not relabel main-branch evidence as a tagged build.
- For the current released Android UI (build 45; build-43 evidence is historical), record biometric authenticator strength and cover strong-capable success, weak-only rejection, cancellation, terminal errors and duplicate-prompt prevention; rerun reader-auth, missing-chain, invalid-signature, rejected-presentation, multiple-credential and explicit proof-profile negatives. (Core v0.31.0 and v0.32.0 are historical coordinates; the current core lock is v2.0.0.)
- Treat TrustMark as display metadata only; its presence must never satisfy certification, trust or gate evidence.
- Keep verifier UI v0.13.1 and verifier endpoint v0.12.3 as separate coordinates. Test the endpoint status-check configuration rename, wallet-`iss`/JAR-`aud` binding, authorization-request `iat`, validation outcomes and typed response-return failures.
- Complete handoff state, request TTL, popup/same-tab fallback, session binding, recovery, and return-to-verifier UX.
- Deliver verifier adapter/button and server middleware with deny-biased defaults.
- Establish hosted staging with explicit origins, keys, trust sources, retention, health checks, and artifact traceability.
- Run same-device, cross-device, expiry, retry, denial, partial-consent, revocation, trust-failure, and recovery paths.
- Include proximity only if transport, reader auth, status limits, and official-device evidence are ready.
- Keep Digital Credentials API deferred for the frozen pilot unless scope is explicitly reopened. Verifier UI v0.13.0 now tags the ITB/DC API flow, but the release does not change the frozen scope.

**Exit:** Android and iOS official-wallet matrices pass; a new RP integrates without source changes or insecure defaults; browser wallet remains labelled as a harness.

## Wave 4 — conformance, assurance, and operations

**Target:** 18 January–26 March 2027

### Functional conformance

- Create an Implementation Conformance Statement for the exact AskMI role/profile.
- Run applicable tests from locked [FCAF v0.0.10](https://github.com/eu-digital-identity-wallet/eudi-doc-functional-conformance-assessment/releases/tag/v0.0.10) and archive results.
- Run applicable OpenID Foundation protocol conformance tests.
- Reuse/adapt the official [EUDI testing application](https://github.com/eu-digital-identity-wallet/eudi-doc-testing-application) for UI/device evidence.
- Record exclusions/failures; never convert non-applicable tests into coverage.
- State that FCAF is functional evidence, not security/privacy certification.

### Security, privacy, and operations

- Complete independent security/cryptographic review and disposition findings.
- Deploy production-grade key management, rotation, recovery, and separation.
- Implement session storage for the target topology.
- Review correlation/linkability, batch, RP impersonation, injection, replay, downgrade, recovery, and trust compromise.
- Exercise monitoring, incident/vulnerability response, backup/restore, rollback, privacy/deletion/reporting, and support runbooks.
- Complete legal/privacy review for actual pilot actors, data, jurisdiction, retention, processors, and user communications.

**Exit:** no unresolved critical/high finding; revision-bound FCAF/ICS/protocol results; exercised runbooks; signed pilot scope, owners, metrics, stop conditions, and exit criteria.

## Conditional limited-pilot gate

**Target decision:** 31 March 2027

A go decision requires Waves 0–4 with linked evidence; official Android/iOS interop; no P0/P1 or high unresolved finding; deployment traceability; exercised trust/key/session/ops/privacy/support controls; named owners; and a written decision that does not claim production readiness or Wallet Solution certification. Material official-profile changes move the date and invalidate affected evidence.

## Deferred/out of pilot scope

- competing as a proprietary wallet, generic all-wallet connector, or standalone age-verification vendor;
- managed processing or retention of raw credentials before demand, architecture, privacy, and legal review justify it;
- becoming a certified EUDI Wallet Solution or claiming LoA High/WSCA/WSCD compliance;
- qualified electronic signatures, Digital Credentials API, wallet-to-wallet, backup/migration/multi-device continuity;
- ZKP/BBS+ and advanced anonymous credentials;
- national PID issuance through simulated eID connectors; and
- production launch.

## PR and issue disposition

| Item | Required action |
|---|---|
| PR #141 | Merge as truth/source-roadmap baseline after final review/checks |
| PR #140 | Separate PostCSS from the Vite 8/toolchain migration |
| PR #138 | Already merged 2026-10-01; preserve its accepted ADOPT/research alignment |
| PR #130 | Already merged; preserve existing pool work and track real-SD-JWT parity under #171 |
| PR #139 | Closed historical mixed-scope input; no completion inferred from closure |
| PR #129 | Re-scope UX after protocol/profile decisions |
| PR #105 | Close stale tunnel work; separately justify endpoint fallback |
| Issue #97 | Keep open until official age semantics are evidenced |
| Issue #122 | Scoped fix #125 is present; close with the current two negatives/63-test focused evidence |
| Issue #95 | Superseded by AskMI naming and accepted #158 product boundary |

**Outcome 2026-11-20:** #141 closed after its code fixes landed in #195. #140 closed (the PostCSS
floor landed in #207). #105 and #139 closed. #129 and #130 merged. No PR is open. Details:
[cleanup record](ops/PR_BRANCH_CLEANUP_2026-11-20.md).

## Production gate — intentionally undated

Production becomes schedulable only after successful pilot exit plus durable governance, external assurance, interoperability, legal/privacy review, operational controls, and support. If AskMI becomes a Wallet Solution, it needs a separate certification programme; this roadmap neither grants nor predicts certification.

## Update discipline

- Update issue #142 when a gate changes; link evidence.
- Update the source baseline when an official dependency/profile changes.
- Update BACKLOG.md for task state and STATE.md for operational facts.
- Store dated verification in docs/qa with exact revisions/environment.
- Never close a gate from a plan, stale branch, internal percentage, or historical run.

## Active remediation linked to the waves — 2026-10-14

| Work | Gate | Implementation/evidence status |
|---|---|---|
| #170 ADOPT request/session/eligibility | Wave 1 / ADOPT-1.2-code | Open; existing helpers do not close the active HTTP path |
| #171 real SD-JWT single-use | Waves 1/4 | Open; preserve delivered legacy B+C mechanism |
| #172 audit/telemetry sinks | Wave 4 | Open; schema exists, runtime integration/retention not established |
| #173 source-bound evidence/file bytes | Waves 0/1/4, SEC-AUDIT-3 | Open; 10 manifest PASS do not cover these counterexamples |
| EV-05 CI audit threshold | Wave 0, #141 / SEC-AUDIT-1/2 | Open; critical synthetic JSON exits 0 on master. **Update 2026-11-20:** critical (#194) and high (#257) now deny on master, no exceptions; [evidence](qa/SECURITY_AUDIT_GATE_2026-11-20.md). Closure with #185 owner |
| GAP-1/GAP-4 and F-19/F-20 | Wave 4/residuals | Explicitly open; no downgrade hidden by a success label |

Do not move G0/G1 or promote future sprints from this documentation-only reconciliation.
Numerical `age` is the current accepted Connect profile; a no-raw-age claim needs an explicit profile decision under #97.

## Single-show deniable presentations

Scope the experiment to one synthetic ES256 credential, one anonymous holder key and one authenticated designated verifier per presentation. Keep the existing reference flow as the comparison baseline. Multi-show unlinkability, age-predicate proofs, changes to issuance services, EUDI interoperability certification and production rollout are outside this experiment.

| Order | Deliverable | Exit condition |
| --- | --- | --- |
| [1 · Baseline](https://github.com/Late-bloomer420/miTch/issues/260) | Trace one ordinary age check | Reproducible inventory of what an outside party can verify |
| [2 · Profile](https://github.com/Late-bloomer420/miTch/issues/261) | Specify wire format, key trust and single-use rules | Independent cryptographic review completed and findings resolved |
| [3 · Fixture](https://github.com/Late-bloomer420/miTch/issues/262) | Implement wallet proof, verifier and simulator in isolation | Reproducible positive and negative vectors |
| [4 · Evaluation](https://github.com/Late-bloomer420/miTch/issues/263) | Exercise replay, races, restart and evidence leakage | Reviewed comparison with baseline and explicit stop, revise or continue decision |

Each stage depends on the previous stage. Only the baseline is ready to start.

[Design rationale and review gates](security/DENIABLE_ECDSA_PRESENTATIONS.md)
