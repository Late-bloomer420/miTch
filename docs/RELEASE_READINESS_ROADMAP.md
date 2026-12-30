# AskMI × EUDI release-readiness roadmap

> **Repository reconciliation — 2026-10-14:** planning content consolidated from source-watch PR #169
> (`4d4cc604337a88738ec51d9f1ce448d5330e0f56`) onto executable baseline `cacbc95e5ef884e59c688aea41081f8fb7f12fa6`.
> This imports no #141 security code and closes no technical/market gate. #170–#173 and EV-05 must be dispositioned.
> [Current findings](security/REPO_EVIDENCE_STATUS_2026-10-14.md) and [dated evidence](qa/PCC_LEARNINGS_REPO_AUDIT_2026-10-14.md)
> qualify only overlapping paths/claims and preserve existing component evidence. Official-source coordinates are refreshed in the 28 December section below; they are not a newly run interop matrix.

**Status:** Active, evidence-gated integrated plan  
**Baseline date:** 2026-12-28  
**Technical/readiness tracker:** [GitHub issue #142](https://github.com/Late-bloomer420/miTch/issues/142)  
**GTM sprint tracker:** [GitHub issue #143](https://github.com/Late-bloomer420/miTch/issues/143)  
**Complete 26-sprint GTM plan:** [GTM_SPRINT_ROADMAP.md](GTM_SPRINT_ROADMAP.md)  
**Baseline candidate:** [Pull request #141](https://github.com/Late-bloomer420/miTch/pull/141)  
**Official-source lock:** [EUDI source baseline](eudi/EUDI_SOURCE_BASELINE.md)

> AskMI is development/evaluation software. This roadmap does not claim EUDI certification, LoA High, production readiness, customers, revenue, or European Commission endorsement. Dates and commercial targets are planning hypotheses; a gate closes only with revision-bound technical evidence or anonymised, auditable market evidence.

## Acceptance update — 2026-12-28

[Classified delta and official release coordinates](eudi/EUDI_SOURCE_BASELINE.md#upstream-delta--2026-12-28). Released reference UIs move to build 45, Android core to 2.0.0 and iOS Kit to 1.5.4. Historical acceptance records remain scoped to their original versions.

- **Wave 1 / API-07:** test exact issuer identity and configured authorization-response iss handling, DPoP nonce, nested/array selections, unavailable credentials and type-only requests. PID main's nbf/embedded-policy changes are not yet a new issuer release.
- **Wave 2:** preserve status-owner trust and earliest cache-expiry acceptance. Upstream LoTE freshness fix is merged on main, not automatically in released consumers. STS #710/#711 remain reported ambiguities, not settled policy.
- **Wave 3:** re-pin build-45 evidence; test request replacement after approval, early disconnect, optional/multiple selections and refreshed TYPES_ONLY registration. Android 2.0.0 storage cannot be read by 1.x. Authorize the actual age threshold disclosed; keep requested versus presented audit fields separate. zkRequired must not downgrade to full disclosure.
- **Wave 3 privacy follow-up:** screen-reader hidden-value fixes landed after build 45; test accessibility output separately. Trust-library ServiceInformation anchor proposal remains open.
- **Wave 4:** keep FCAF submitted-branch errata changes separate from beta.1. Its new implementation directory is self-declared, not certification.

Compared master [d9d7b34](https://github.com/Late-bloomer420/miTch/commit/d9d7b343dfa599c20a8dee2d755943d182b30bb7), canonical documents, [backlog](https://github.com/Late-bloomer420/miTch/blob/d9d7b343dfa599c20a8dee2d755943d182b30bb7/docs/BACKLOG.md), implementation and #142. [#340](https://github.com/Late-bloomer420/miTch/pull/340) merged December 23: credit DeviceAuth/key-lifecycle component evidence, but its [QA](https://github.com/Late-bloomer420/miTch/blob/d9d7b343dfa599c20a8dee2d755943d182b30bb7/docs/qa/API04_MDOC_DEVICE_AUTH_REMAINDER_2026-12-01.md) retains simulated proximity/constant transcript, inactive mdoc verifier route, wire-format limits and linkability. It does not close API-07 or official-wallet interoperability. [#348](https://github.com/Late-bloomer420/miTch/issues/348), [#428](https://github.com/Late-bloomer420/miTch/issues/428), [#429](https://github.com/Late-bloomer420/miTch/issues/429) remain open; real-person use is not cleared.

The [current WalletService](https://github.com/Late-bloomer420/miTch/blob/d9d7b343dfa599c20a8dee2d755943d182b30bb7/src/apps/wallet-pwa/src/services/WalletService.ts) still records VP_GENERATED and consumes credentials before later verifier-key resolution/encryption. **Smallest next engineering step:** implement #429 together with #171 as one reservation/generation/send lifecycle, starting with the recorded late-failure regression; preserve no-reuse when send outcome is uncertain. Cover concurrent use, deletion during consumption and honest audit/export outcomes. Handle #428's recovery/startup separately without bypassing passkey authentication. Do this before expanding a real-person pilot; keep physical-phone/official-wallet tests synthetic. No new duplicate issue or gate closure.

Merging this change adopts the 2026-12-28 source lock; until then master keeps the November 9 lock. No readiness gate or target date changes. AskMI remains middleware/reference tooling, not a certified Wallet Solution.

**Gemini — 2026-12-28:** 0 days remaining; **69 days overdue** against October 20. Migration or formal project retirement remains unconfirmed in the reviewed repository/#142. No Gemini workflow is in the current tree and GEMINI.md is empty; neither proves that all Cloud consumers are gone. Biggest blocker: missing provider-specific project inventory and execution/retirement evidence. Next action: attach a redacted Cloud workload/usage inventory to #142, then either confirm zero consumers with owner-approved retirement or pin a supported provider/model/CLI and record one successful execution identifying the actual model. [Cloud lifecycle](https://docs.cloud.google.com/gemini/platform/models/model-versions) retains October 20; [Developer API lifecycle](https://aistudio.google.com/docs/deprecations#gemini-2.5-flash-models) describes December 1 alias routing to 3.5 Flash-Lite, not evidence of this project's migration. Preserve the **January 28, 2027 pricing watch as unverified**: the Cloud source uses that date for 3.6/3.7 retirement; [public pricing](https://aistudio.google.com/docs/pricing) announces January 12 Gemini 4 cache-write changes. Obtain the original account-specific notice before changing cost assumptions.

## Acceptance update — 2026-12-21

See the [classified source delta](eudi/EUDI_SOURCE_BASELINE.md#upstream-delta--2026-12-21) for official links, resolved release commits and authority limits. This section supersedes overlapping December 14 observations only; historical evidence remains scoped to its original revision.

- **Wave 1 / API-07:** update issuance fixtures for EC interim unsigned-request-object PAR with WIA/proof; distinguish iOS unresolved DCQL failure, warning-only over-request handling, absent expiry and remaining-use limits.
- **Wave 2:** re-pin verifier endpoint v0.12.3 and independent iOS Kit v1.5.0. Verify status-token signer trust for JWT/CWT and vct/issuer allowlists in the chosen enforcement mode. Apply WRPRC subject/intermediary/intended-use validation and annotate the December EC header errata; do not remove signature/trust validation.
- **Wave 3 / API-V2-S3:** test invalid signed Request Objects without sending errors to unauthenticated RP endpoints in the covered flow (DC API excluded). Separate native credential registration/privacy, PWA installation and OS-camera invocation. Released UIs stay build 44/core 1.0.0; main eu-eaap fixes and proposed Android core 1.1.0 are not released UI evidence.
- **Wave 4:** map applicable FCAF v0.1.0-beta.1 case IDs and ICS choices; distinguish its 339 beta cases from excluded draft/registration-dependent cases. A beta document is not a completed conformance run.

### Current evidence and smallest next step

At master `d1b5271e5f8bb4e593b9b7580d94e4794ddc2df0`, [December 19 QA](qa/LEGACY_WALLET_DECOMMISSION_2026-12-19.md) records hosted Worker/Wallet pairing and adult/minor Chromium outcomes. Credit this observed deployment; do not keep describing pairing as wholly unobserved. The same record leaves post-deployment legacy-route verification and physical-phone QR/Home Screen behavior open. [December 20 QA](qa/PRIVACY_AND_WORKFLOW_HARDENING_2026-12-20.md) adds scoped font/privacy and workflow-pin evidence, not release readiness.

1. Complete the documented post-deployment legacy-route check and real-phone QR smoke with fictional credentials; record deployed IDs, OS/device and outcomes.
2. Use existing **API-V2-S1** to choose the role and credential profile. Implement one **API-V2-S3 / API-07** official-wallet presentation slice against the pinned releases, with applicable beta cases and negative trust/registration/error outcomes. Existing Presentation Exchange and signed StatusList2021 code do not prove DCQL/LoTE parity.
3. Reconcile and review **PR #322** against current master before adopting its source lock. Master still has the November 9 lock. No new duplicate backlog, target-date reset or gate closure is made here.

**Gemini:** 62 days overdue (0 remaining) against October 20; project migration/retirement remains unconfirmed. Obtain a redacted Cloud consumer/usage inventory and either owner-confirmed zero-consumer retirement or pinned provider/model/CLI plus execution evidence. No Gemini workflow and an empty GEMINI.md do not establish project retirement. Developer API alias auto-routing is not a deliberate migration. Preserve the unverified January 28 pricing notice separately from Google's January 28 lifecycle and January 12 cache-pricing dates; [primary sources and limits](eudi/EUDI_SOURCE_BASELINE.md#gemini-project-watch--2026-12-21).

AskMI remains middleware/reference tooling, not a certified EUDI Wallet Solution. No runtime/device tests were executed by this watch and no readiness gate is closed.

## Acceptance update — 2026-12-14

The [source baseline](eudi/EUDI_SOURCE_BASELINE.md#upstream-delta--2026-12-14) records all classified changes and primary sources. Keep released build 44/core 1.0.0 separate from independent iOS core 1.3.2. New service anchors require profile-specific revalidation, not automatic evidence carry-forward.

- **Wave 1:** test wrong-type issuance, preserve original documents on reissuance mismatch, explicitly enable required-claim validation, handle short batches and bounded nonce recovery. Separate atomic disclosure from selectable descendants.
- **Wave 2:** test absent issuer chains, status-list signatures and trust-owner contexts, authenticated expiry, registration legacy rows and typed paths. Registration main fixes are not a new v0.2.2 release; EJBCA TLS and identity/lifecycle issues remain open.
- **Wave 3:** pin released UI/core/service coordinates and scanner entry points; eu-eaap reports require OS-camera and in-wallet tests. Keep actual DCQL/native-device evidence separate from the Boolean browser demo.
- **Wave 4/product:** use Q4 artifacts with their tested profile/revision, reconcile FCAF certificate/errata assumptions, and treat reference history/deletion-request/DPA-reporting as baseline features. Audit must reflect approved claims and successful retry without retaining unnecessary IDs. No new product scope or gate closure.

### AskMI reconciliation and next work

Reviewed master [3f5fbfad1f1c886ab49496536ab53f74b8e146af](https://github.com/Late-bloomer420/miTch/commit/3f5fbfad1f1c886ab49496536ab53f74b8e146af), canonical baseline/roadmap, [backlog](https://github.com/Late-bloomer420/miTch/blob/3f5fbfad1f1c886ab49496536ab53f74b8e146af/docs/BACKLOG.md), capability catalog, relevant implementation and #142. Master still carries the November 9 source lock; #322 contains the later proposals. This update extends that dedicated branch, not master.

The active public demo now uses an issuer-signed Boolean age claim in merged [#406](https://github.com/Late-bloomer420/miTch/pull/406). Its [December 13 QA](https://github.com/Late-bloomer420/miTch/blob/3f5fbfad1f1c886ab49496536ab53f74b8e146af/docs/qa/PUBLIC_DEMO_AGE_THRESHOLD_2026-12-13.md) records local Worker/signature/page-runner and wallet tests, distinguishes browser simulation from QR wallet handoff, and defines a dependency gate for publication. It explicitly does not establish paired hosted deployment, real-phone QR or government-eID interoperability. The [active request parser](https://github.com/Late-bloomer420/miTch/blob/3f5fbfad1f1c886ab49496536ab53f74b8e146af/src/packages/oid4vp/src/presentation-request.ts) still requires Presentation Exchange; current DCQL parity is not established.

The [status-list package](https://github.com/Late-bloomer420/miTch/blob/3f5fbfad1f1c886ab49496536ab53f74b8e146af/src/packages/revocation-statuslist/src/index.ts) has live-mode signature and issuer-key checks, while the public Worker uses its own demo route. Preserve these distinctions; no upstream report is asserted as a reproduced AskMI defect. Draft [#352](https://github.com/Late-bloomer420/miTch/pull/352) remains at b67501f7962b205a715ee01a0ddc923839633393 with separate VeriCred browser/HTTPS evidence; do not confuse that branch with the newly merged public demo.

**Smallest next working step:** verify the deployed Wallet → Worker → Pages pairing against #406's documented gate, then capture the four fictional outcomes and OS-camera handoff on a physical phone. For the separate EUDI assurance lane, first add missing-chain/status-owner and parent-versus-child disclosure negatives using real serialized fixtures. Reuse the existing cataloged implementation; @askmi/oid4vci is an unused issuer-side package, not evidence of an integrated wallet issuance client.

Product direction is not decided by this watch: newer [#390](https://github.com/Late-bloomer420/miTch/pull/390) records an age-restricted-commerce discovery kit, while the canonical backlog still describes hospitality. Reconcile that planning difference through #143/#284; do not silently rewrite product priority or infer buyer validation from EC feature completion. AskMI remains middleware/reference tooling, not a certified EUDI Wallet Solution. No readiness gate or date advances.

### Gemini migration / retirement — 2026-12-14

**0 days remaining; 55 days past October 20, 2026.** No project-level completion evidence was found in the inspected repository and #142. The repository's Gemini bot removal (#303) remains distinct from Cloud project retirement; the current root GEMINI.md is empty, not migration evidence.

[Google's current lifecycle](https://docs.cloud.google.com/gemini/platform/models/model-versions) still lists October 20 retirement for Gemini 2.5 Flash. Biggest blocker: no redacted Cloud workload/usage inventory proving zero consumers or the replacement provider/model. Next action: attach that inventory to #142 and either document formal retirement or a pinned supported model plus successful execution. No need to restart the removed bot.

Keep the January 28, 2027 pricing watch **unverified** until the actual account notice is available. Google's lifecycle uses that date for Gemini 3.6/3.7 Flash retirement. The [current public pricing page](https://aistudio.google.com/docs/pricing) instead announces Gemini 4 cache-write pricing changes for January 12, 2027; applicability depends on the actual replacement route/model. Do not substitute either event for the unverified account notice.

## Acceptance update — 2026-12-07

The [source baseline](eudi/EUDI_SOURCE_BASELINE.md#upstream-delta--2026-12-07) records the full classified findings and primary sources. Build 44 and core 1.0.0 replace the current wallet acceptance coordinates; historical evidence retains its original scope. Version 1.0 is not certification.

| Workstream | Additional acceptance before claiming parity |
|---|---|
| Wave 1: issuance and disclosure | Atomic disclosures must not leak unapproved siblings; wrong credential type must be refused before storage. Exercise missing attestation nonce, rotated refresh tokens after restart, concurrent issuance and original authorization lifetime. |
| Wave 2: trust and registration | Validate every DocRequest and whole-request signer/WRPRC binding; stop invalid issuer registration before outbound attestation. Test cnf.jwk, raw JWT registration fields, CBOR CWT euWrprc, authenticated cache freshness/sequence and ambiguous registration identities. |
| Wave 3: wallet interoperability | Pin build-44 UI/core tags and commit SHAs from baseline; test consent-bound retries, selected key unlock, superseded issuance cancellation and physical-device handoffs. Preserve existing browser evidence without extending it to native DeviceAuth. |
| Wave 4: evidence and operations | Pin FCAF branch/commit and corrected fixture layout; inspect all log sinks. Template 1.6 category conflicts and Topic AA review remain profile decisions, not silently adopted requirements. Official AV/ZKP scenarios do not expand the synthetic SD-JWT pilot scope. |

### Current AskMI evidence and next working step

Compared with [master 50a278a](https://github.com/Late-bloomer420/miTch/commit/50a278a415d15d9542c772ebbac24d9fbda915e9), the canonical backlog and #142; the November 23/30 source proposal remains in [PR #322](https://github.com/Late-bloomer420/miTch/pull/322). Earlier dated sections remain historical, not current status.

- Merged [ARCH-02 evidence](https://github.com/Late-bloomer420/miTch/blob/50a278a415d15d9542c772ebbac24d9fbda915e9/docs/qa/ARCH_02_WALLET_AUTHORIZATION_2026-12-03.md) at merge `8f98d4775826f44afc2e1dcd38b3f61d2698df30` records 308 wallet tests including 19 authorization-boundary cases: refused paths have zero raw reads/builder calls; allowed paths select the authorized credential/claims. Preserve this scoped progress. Mocked builder-boundary tests do not establish native DeviceAuth or actual wire-level atomic disclosure.
- Draft [PR #352](https://github.com/Late-bloomer420/miTch/pull/352), reviewed head `b67501f7962b205a715ee01a0ddc923839633393`, now contains [December 6 HTTPS/browser evidence](https://github.com/Late-bloomer420/miTch/blob/b67501f7962b205a715ee01a0ddc923839633393/docs/pilot/VERICRED_QR_HTTPS_BROWSER_2026-12-06.md): tested AskMI `5e16516506037ce42c54a5ce003ec73922799bf2` / VeriCred `d742e37ed9ddf556ea59e5e5829c79a5a54acd37`, Linux/Chromium/virtual passkey, separate loopback HTTPS origins and synthetic identities. Adult/minor send one presentation with true/false age result; decline sends none. Thirteen controlled-clock tests bound cache reuse by local TTL, signed TTL and signed expiry, with unavailable/expired replacement denied. This is draft evidence, not merged production behavior.
- **Next pilot step:** on an isolated test network with device-trusted HTTPS, run the same adult/minor/decline QR handoffs on a physical iPhone; record exact revisions, device/OS/browser, consent, callback counts, status refresh and redacted logs. Do not repeat a stale claim that the browser HTTPS/cache work is still missing.
- **Next EUDI engineering step:** add a real SD-JWT fixture where one indivisible disclosure contains an approved child and an unauthorized sibling; require refusal before sending. Then add whole-request reader/registration trust and certificate-encoding negatives from the table. Current PE-based OID4VP and browser wallet remain a subset, not current DCQL/native-wallet parity.
- Keep [backlog](https://github.com/Late-bloomer420/miTch/blob/50a278a415d15d9542c772ebbac24d9fbda915e9/docs/BACKLOG.md) priorities: product/interview decision #305 and assurance trace #260. No market, readiness or interoperability gate closes, and no target date advances through this source review.

### Gemini project migration / retirement

As of 2026-12-07: **0 days remaining; 48 days past the tracked October 20 deadline**, with project migration/retirement still unconfirmed. [Google's platform lifecycle](https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/model-versions) lists Gemini 2.5 Flash retirement on October 20, 2026. Removal of the repository bot in [PR #303](https://github.com/Late-bloomer420/miTch/pull/303) and absence of Gemini-named paths in the inspected current tree do not prove zero Cloud consumers.

Biggest blocker: no project-level workload/usage evidence establishing the effective provider/model or formal retirement. Next action: attach a redacted Cloud workload and usage inventory to #142; either demonstrate zero consumers and document retirement, or pin a supported provider/model and record a successful execution. Do not restart the retired bot merely to produce evidence.

Preserve the **January 28, 2027 pricing watch as unverified** pending the actual account notice. The lifecycle page uses that date for Gemini 3.6/3.7 Flash retirement; the [official public pricing page](https://aistudio.google.com/docs/pricing) does not substantiate a January 28 pricing change. Do not conflate those events.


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

## Source-watch acceptance additions — 2026-11-30

The [November 30 registry](eudi/EUDI_SOURCE_BASELINE.md#upstream-delta--2026-11-30) records WalletKit v0.66.0, EC interim conformance readings and open upstream reports. Both released apps remain build 43. PR #322 is still a proposal; source review closes no gate.

- **Wave 1 — oid4vp / policy-engine / SD-JWT:** add typed numeric-key/index and wildcard fixtures, container-versus-child selection, disclosure recursion and unused-disclosure rejection. Compare the displayed consent with the exact serialized presentation and allowed policy. Keep upstream SD-JWT #192/#194 unresolved until revision-specific evidence exists.
- **Wave 1 — oid4vci:** verify authorization-response issuer before token exchange, mandatory claims before storage, bounded custom parameters, deferred interval/retry persistence, token refresh and per-issuer concurrency isolation. Native development schedulers require upgrade/delete/reset race coverage; released build-43 evidence does not cover them.
- **Wave 2 — trust / registration / status:** supply explicit LoTE signer anchors; reject missing/wrong anchors without a fallback to demo trust. Add string-valued WRPRC/intermediary fixtures, typed paths, natural/legal-person certificate policies and CWT header cardinality. Preserve the published status-determination URI spelling. Test draft-20 WIA/KA status validation and MSO revocation top-level signer binding.
- **Waves 1–3 — profile fixtures:** record EC interim readings separately from authentic ETSI/legal texts: RFC 9901; ISO 18013-5:2021; vct/aka_vcts matching and non-disclosable derived aliases; empty portrait opt-out; PID administrative date fields. Do not silently adopt newer catalog drafts or relax AskMI policy based on the ARF #777 interpretation.
- **Waves 3–4 — evidence / audit-log / #260:** synthetic marker checks across success/error/debug/export logs for OAuth secrets and credential payloads; manual consent, session isolation and partial-issuance cases. Record exact native key policy and dependency exposure; upstream reports alone are not AskMI vulnerability proofs.
- **Next working step:** review this consolidated PR, then use existing #260 and implementation tasks for one bounded request → policy → consent → serialized disclosure → log trace, with revision/profile/command and negative fixtures. Backlog #305 remains the separate product-owner decision. No new dates or completed gates are inferred.

**Gemini watch — November 30:** 0 days remaining, **41 days past October 20**; project migration/retirement remains unconfirmed. [PR #303](https://github.com/Late-bloomer420/miTch/pull/303) removed the repository bot, but that does not inventory other Cloud consumers. Blocker: missing project-level usage and workload evidence. Next action: attach a redacted inventory confirming zero consumers/formal retirement, or each remaining workload's provider, supported model and successful request. Do not restart the retired bot for this check. [Google lifecycle](https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/model-versions) still lists October 20 for 2.5 Flash. Preserve January 28, 2027 as an unresolved pricing-notice watch: the lifecycle lists 3.6/3.7 Flash retirement on that date, while [public pricing](https://aistudio.google.com/docs/pricing) provides no matching January 28 notice. Obtain the actual project billing notice before asserting a price change.

## Source-watch acceptance additions — 2026-11-23

Use the [November 23 source registry](eudi/EUDI_SOURCE_BASELINE.md#upstream-delta--2026-11-23). Independent iOS core moves to v0.64.0; both released mobile UIs remain build 43.

- **Wave 1:** DCQL path direction, absent claims, VCT alternatives and optional/multiple credential sets; explicit proof-fallback/algorithm policy, per-credential key bounds, deferred errors, authorization-handler and concurrent metadata-cache isolation.
- **Wave 2:** owner-specific status trust and cache isolation; evidence that configured PubEAA LoTE anchors actually load if in scope. Preserve fail-closed behavior; never use warning mode to conceal missing trust.
- **Wave 3:** reader/request identity and HTTPS/type checks, typed consent values, response date fixtures, and transport-bound consent/teardown/concurrency negatives. A new core tag or closed upstream issue does not establish passing official-device evidence.
- **Wave 4:** applicable manual FCAF cases require manual evidence; record exact BrowserStack binary/environment and deployed issuer image digest.
- Preserve the delivered [Stage 0 fixes and limits](qa/API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md), current BACKLOG and #260/#305 work. Signed local status-list validation is not owner-specific ETSI integration; Profile C remains non-official and the parser remains Presentation Exchange.
- **Planning checkpoint:** November 23 is the Wave 3 target start, not completion of prerequisites. Reconcile current evidence and the November 22 offer-review decision in #143/#305 before declaring readiness. No gate, date or commercial stop rule changes here.

AskMI remains middleware/reference tooling, not a certified EUDI Wallet Solution. This is a source review only; no new runtime or device PASS is claimed.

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
