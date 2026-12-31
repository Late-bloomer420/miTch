# Docs Canon

## Evidence navigation and maintenance — 2026-10-14

GitHub is the authoritative home of code, dated evidence, open findings and live trackers.
External reports/chats are inputs, not a second task-tracking authority.

| Topic | Canonical source |
|---|---|
| Additional scoped findings and links to their evidence | [security/REPO_EVIDENCE_STATUS_2026-10-14.md](security/REPO_EVIDENCE_STATUS_2026-10-14.md); this index does not replace topic/component evidence below |
| Exact dated observations and reproducible probes | [qa/PCC_LEARNINGS_REPO_AUDIT_2026-10-14.md](qa/PCC_LEARNINGS_REPO_AUDIT_2026-10-14.md), [qa/API_PROTOCOL_REALITY_AUDIT_2026-11-03.md](qa/API_PROTOCOL_REALITY_AUDIT_2026-11-03.md), reviewed at `d7f0e77` in [qa/API_AUDIT_REVIEW_2026-11-18.md](qa/API_AUDIT_REVIEW_2026-11-18.md); Stage 0 remediation of API-01..05 in [qa/API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md](qa/API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md), API-04 remainder in [qa/API04_MDOC_DEVICE_AUTH_REMAINDER_2026-12-01.md](qa/API04_MDOC_DEVICE_AUTH_REMAINDER_2026-12-01.md) |
| API & protocol v2 architecture and 4-stage plan | [tasks/API_V2_ARCHITECTURE_PLAN_2026-11-03.md](tasks/API_V2_ARCHITECTURE_PLAN_2026-11-03.md) |
| Slim age-verifier template: scope, open-PR mapping, profile decision (planning, not evidence) | [tasks/AGE_VERIFIER_TEMPLATE_SCOPE_2026-11-17.md](tasks/AGE_VERIFIER_TEMPLATE_SCOPE_2026-11-17.md) |
| What code exists, where it lives, what to reuse (reference layer; facts, not evidence) | [reference/capabilities.yaml](reference/capabilities.yaml), rules in [reference/README.md](reference/README.md), #363 |
| Task state | [BACKLOG.md](BACKLOG.md), linked implementation issues #170–#173 and planning owners #175–#177 |
| Operating snapshot | [../STATE.md](../STATE.md) |
| Change history (what merged on master since 2026-10-14) | [../CHANGELOG.md](../CHANGELOG.md); one line per merged PR with links to the PR and its QA record. It holds no test results or status claims; earlier history: [SESSION_HISTORY.md](SESSION_HISTORY.md) |
| Technical sequence / live gate | [RELEASE_READINESS_ROADMAP.md](RELEASE_READINESS_ROADMAP.md), #142 |
| Market hypotheses / live gate | [GTM_SPRINT_ROADMAP.md](GTM_SPRINT_ROADMAP.md), #143 |
| Competitive positioning vs. identity-verification incumbents (draft, claims not yet individually sourced) | [05-business/COMPETITIVE_POSITIONING.md](05-business/COMPETITIVE_POSITIONING.md); competitor statements are public self-descriptions pending verification per its TODO list |
| Dated upstream version registry | [eudi/EUDI_SOURCE_BASELINE.md](eudi/EUDI_SOURCE_BASELINE.md); not implementation/interoperability evidence |
| Wallet backup/recovery research: stateless biometric seed derivation (external paper review) | [research/BIOMETRIC_WALLET_SEED_RESEARCH_2026-12-15.md](research/BIOMETRIC_WALLET_SEED_RESEARCH_2026-12-15.md), linked from #142 and #286; research note, no implementation evidence |

**Preserve goals when correcting status.** Missing implementation or evidence does not retire or weaken an agreed product goal. Present the goal, the scoped current evidence, and the remaining work/acceptance criteria separately. Fingerprinting prevention, control of every disclosure and complete user-inspectable transaction history remain goals until explicitly changed by a product decision. A threat model defines how progress is tested; it must not silently narrow the goal. Preserve dated evidence and link unresolved work.

A spec is normative/planned behavior, not proof of implementation. An accepted design is not completed code.
Existing component evidence remains authoritative for its stated scope. A newer counterexample qualifies only an overlapping claim/path/profile; it does not invalidate unrelated passed tests or completed work.
Keep original QA run dates/SHAs and outcomes immutable. Attach later findings in a separate record or navigation entry.
Close a technical issue only with fix commit and profile-specific negatives/integration evidence; close market gates only with auditable counts/artifacts.

For each reviewed claim, link the component/path, profile/configuration, source revision, verification date, test/observation and known limits. A source SHA records where the observation was made; it does not require a fresh whole-repository audit whenever prose changes. Recheck affected claims when their implementation, relevant dependencies/configuration or profile changes. Unchanged evidence retains its original date and scope. Broad release/deployment claims require broader integration/release checks.

Distinguish reproduced defects, integration gaps, externally unvalidated assurances, deliberate system boundaries and planned functions. Missing evidence is not proof of a malfunction. A component implementation is not automatically an integrated application guarantee.

This file defines the authoritative document per topic area and serves as navigation entry point.

---

## Engineering documentation and explainability (Definition of Done)

For every material implementation change, update the affected canonical documentation and link it from the PR. Keep explanations proportional to risk and scope; routine fixes need no new standalone document or ADR.

| Tier | Applies to (examples) | Minimum documentation |
|---|---|---|
| Routine | typo, dependency patch within the same major, bug fix that adds no new data flow, storage, trust boundary or failure mode | PR description and a regression test where behavior changed |
| Material | new or changed data flow, storage, retention or deletion; new dependency or reused third-party code; changed API or error behavior | all points below, in the affected canonical document and the PR; a dated `docs/qa/` record when evidence is claimed |
| Critical | cryptography, keys, trust decisions, authentication/authorization, unlinkability claims, exceptions to fail-closed (e.g. break-glass) | everything for Material, plus an ADR, a threat-model entry (ADR-009) and negative/failure-path tests before code lands |

When in doubt, use the higher tier.

- **Purpose and implementation:** explain the problem, component responsibility, relevant call/data flow, interfaces, inputs, outputs, side effects, and failure behavior. Use precise code links and explain non-obvious invariants in comments rather than restating syntax.
- **Design rationale:** explain significant trade-offs and rejected alternatives; use the existing ADR conventions for architectural decisions. Distinguish the intended design from actual implemented behavior.
- **Technology and provenance:** for new or changed third-party dependencies, copied/adapted code, datasets and standards, record the upstream source and version/revision, applicable license and notices, intended-use restrictions, and update/ownership strategy where relevant. Distinguish project-authored code from reuse. Do not copy or integrate material until its intended-use rights are resolved. Use existing manifests/lockfiles and license records as canonical sources rather than duplicating inventories.
- **Security and privacy:** identify affected trust boundaries, data categories, storage/retention/deletion, authorization and fail-closed behavior, assumptions, and residual risks. Preserve justified audit retention and integrity; do not make unsupported privacy, security or compliance claims.
- **Verification:** link dated QA evidence, exact source revision, runtime/profile, executed commands and results, including relevant positive, negative and failure-path tests. Mark unexecuted checks and distinguish planned, implemented, tested and integrated behavior.
- **Learning and review:** provide a concise explanation of the relevant engineering concept and trade-off in the PR or affected component documentation; a reviewer should be able to understand the implementation without an agent transcript.

Documentation and verification are part of completion, not optional follow-up. Follow the source hierarchy below; do not create a second status tracker, duplicate canonical records, or commit secrets, personal data or raw agent transcripts. A documentation-only change does not establish a runtime or release-gate PASS.

## Document Hierarchy

| Dokument | Zweck | Rolle |
|----------|-------|-------|
| `STATE.md` | Operativer Health-Snapshot (Tests, Lint, Audit, Demo) | Was läuft? |
| `CHANGELOG.md` | Was wurde auf `master` gemergt (eine Zeile pro PR, verlinkt PR und QA-Protokoll) | Was hat sich geändert? |
| `docs/BACKLOG.md` | Autoritatives Task-Tracking (erledigt / offen / geplant) | Was ist erledigt, was fehlt? |
| `docs/specs/SPECS_STATUS_INDEX.md` | Statusübersicht aller 112 Specs | Spec-Navigation |
| `docs/DOCS_CANON.md` | Dokumenten-Autorität und Navigation (diese Datei) | Einstiegspunkt |
| `docs/03-architecture/ARCHITECTURE_DECOUPLING.md` | Kanonische Layer-Grenzen, Coupling-Findings und Akzeptanz-Gates | Wie muss Code abhängen, was ist offen? |
| `docs/REFACTORING_ROADMAP.md` | Deferred Architekturarbeit (PoC → Production) | Größere Umbauten |
| `docs/qa/` | Datierte QA-/Evidence-Artefakte | Was wurde konkret geprüft? |

## Authoritative Sources

- **P0 closure evidence (security + fail-closed test proof):** `docs/ops/EVIDENCE_PACK_P0.md`
- **Pilot execution record:** `docs/pilot/PILOT_DRY_RUN_01.md`
- **Pilot findings source:** `docs/pilot/PILOT_DRY_RUN_01_FINDINGS.md`
- **Pilot findings tracking/backlog:** `docs/pilot/FINDINGS_BACKLOG.md`
- **Capability handshake + downgrade handling:** `docs/protocol/CAP_NEGOTIATION_V1.md`
- **Metadata budget + anti-correlation controls:** `docs/ops/METADATA_BUDGET_V1.md`
- **Failure-mode operations playbooks:** `docs/ops/RUNBOOKS_V1.md`
- **Accountable audit export schema:** `docs/ops/AUDIT_EXPORT_SCHEMA_V1.md`
- **MCP server architecture (Epic 5):** `docs/mcp-server-architecture.md`
- **QA evidence archive:** `docs/qa/`

## Navigation

- **Worker and wallet Cloudflare path, selective session QA:** [qa/SESSION_QA_2026-12-12_8610dd0.md](qa/SESSION_QA_2026-12-12_8610dd0.md); local Worker tests and reported live health probe, with deployment and network limits.
- **Public demo real-browser Chromium E2E suite (Playwright, mocked edge):** [qa/PUBLIC_SITE_BROWSER_E2E_2026-12-20.md](qa/PUBLIC_SITE_BROWSER_E2E_2026-12-20.md); real WebCrypto ES256 SD-JWT/KB-JWT, fail-closed UI, QR sanitization, XSS checks, `ubuntu-24.04` CI trail, and 5/5 mutation verification (does not cover live edge network or physical device scans).
- **Public demo browser E2E after the mock refactor (current record, 2026-12-30):** [qa/PUBLIC_SITE_BROWSER_E2E_2026-12-30.md](qa/PUBLIC_SITE_BROWSER_E2E_2026-12-30.md); evidence pinned to file blobs, 8/8 local subtests and 8/8 repeatable mutations (updated 2026-12-31); same mocked-edge limits.
- **Public demo live browser review & legacy `/miTch/wallet/` retirement (PR-D Part 2, S2):** [qa/LEGACY_WALLET_DECOMMISSION_2026-12-19.md](qa/LEGACY_WALLET_DECOMMISSION_2026-12-19.md); live pre-change review plus local static/Chromium/mutation verification for retiring `/miTch/wallet/` on `github.io` (post-merge live Pages check pending).

- **Security review with scoped 2026-11-13 static reconciliation:** [security/SECURITY_REVIEW_2026-10-19.md](security/SECURITY_REVIEW_2026-10-19.md); preserves dated runtime evidence and is not a new security PASS.
- **Reduced-assurance modes, static inventory 2026-11-13 (#242):** [security/REDUCED_ASSURANCE_MODES_2026-11-13.md](security/REDUCED_ASSURANCE_MODES_2026-11-13.md); lists dev/mock/fallback paths at `a688164` and whether each needs an explicit opt-in. Read from code, not executed; not a closure of #242.

- **Audit-log L2 anchor honest status (SECURE-1 F-05/F-06 mitigation, tasks L2A-01..04):** [qa/L2_ANCHOR_HONEST_STATUS_2026-11-18.md](qa/L2_ANCHOR_HONEST_STATUS_2026-11-18.md); supplements the unchanged SECURE-1 records. Real anchoring remains open (#294, #295, #296).
- **Post-merge re-check of the anchor honest status and strict SD-JWT disclosure validation at `4696bce`, with open items and known failing tests (#377):** [qa/ANCHOR_AND_DISCLOSURE_POST_MERGE_2026-12-11.md](qa/ANCHOR_AND_DISCLOSURE_POST_MERGE_2026-12-11.md); scoped re-verification, not a closure of F-05 / F-06.

- **Spec status index (all 112 specs classified):** `docs/specs/SPECS_STATUS_INDEX.md`
- **Master Backlog (offene Arbeit + ADR-Sektion):** `docs/BACKLOG.md`
- **Canonical architecture decoupling model:** `docs/03-architecture/ARCHITECTURE_DECOUPLING.md`
- **Session History (abgeschlossene Sessions):** `docs/SESSION_HISTORY.md`
- **QA evidence (date-specific validation records):** `docs/qa/`
- **Branch hygiene manifests (dated cleanup records):** `docs/ops/BRANCH_CLEANUP_2026-06-06.md`; PR/branch cleanup with roadmap/gate mapping: `docs/ops/PR_BRANCH_CLEANUP_2026-11-20.md`
- **Epic 4–5 execution plan (Scout & Advisor record):** `docs/EXECUTION_PLAN_epic4-5.md`
- **Verifier-facing Commercial Trust Kit (narrative, technical appendix, evidence index, security sign-off):** `docs/05-business/trust-kit/README.md`
- **September 2026 external-style EUDI desk assessment (research, not certification/legal advice):** `docs/compliance/EXTERNAL_DESK_AUDIT_EUDI_2026-09-11.md`
- **September 2026 use-case and GTM research (proposal, not approved backlog):** `docs/05-business/USE_CASE_LANDSCAPE_AND_SEQUENCED_ROADMAP_2026-09-11.md` and `docs/05-business/USE_CASES_AND_GTM_BRAINSTORM_2026-09-11.md`
- **Carrier (Rechtsform) and revenue model proposal with Sep/Oct 2026 survey sources (PROPOSED, not decided):** `docs/05-business/CARRIER_AND_REVENUE_MODEL_PROPOSAL_2026-11-03.md`
- **First paying use case decision brief for #284 (PROPOSED, not decided; not buyer evidence):** `docs/05-business/FIRST_PAYING_USE_CASE_DECISION_BRIEF_2026-11-23.md`; age-verifier baseline vs EU AV solution, official verifier and IDV vendors (#326): `docs/qa/AGE_VERIFIER_BASELINE_COMPARISON_2026-11-23.md`
- **First-mover options and EU legal variance (PROPOSED research note; trackers #330, #338):** `docs/05-business/FIRST_MOVER_OPTIONS_AND_EU_LEGAL_VARIANCE_2026-11-23.md`
- **RP-side registration-scope pre-check, discovery for #338 (no code, no decision):** `docs/tasks/RP_SCOPE_PRECHECK_DISCOVERY_2026-11-23.md`; interview kit variant B / module D in `docs/05-business/ASKMI_G1_INTERVIEW_KIT.md`
- **ADOPT-1 planning gate ("Sign in with AskMI" / `@askmi/connect`):** `docs/tasks/ADOPT_1_CONNECT_PLAN.md`
- **ADOPT-1.0 product boundary decision:** `docs/tasks/ADOPT_1_PRODUCT_BOUNDARY_DECISION.md`
- **ADOPT-1.1 minimal session contract:** `docs/tasks/ADOPT_1_MINIMAL_SESSION_CONTRACT.md`
- **Repository ecosystem (canonical repo, related repositories, consolidation rule):** `docs/REPOSITORY_ECOSYSTEM.md`
- **ADOPT-1.2 SDK/API shape:** `docs/tasks/ADOPT_1_SDK_API_SHAPE.md`
- **Security audit remediation roadmap:** `docs/security/SECURITY_AUDIT_ROADMAP_2026-10-01.md`
- **STRIDE × LINDDUN threat-model roadmap and issue register (maps T-IDs to EV-01..EV-09):** `docs/security/THREAT_MODEL_ROADMAP_2026-10-23.md`
- **Phase-0 threat-model narrative (surviving source for the "lost" hardening content):** `src/packages/phase0-security/EXECUTIVE_SUMMARY.md` — the strategy narrative (platform-vendor bypass, split-key 3-share design, memory/network/supply-chain/seizure/AI defenses with per-strategy pros/cons) lost from the deleted root `ADVANCED_SECURITY_HARDENING.ts` survives here; only the `HARDENING_CHECKLIST` const and `RECOMMENDATION MATRIX` are unrecovered (see `docs/qa/PHASE0_SECURITY_CLEANUP_FORENSICS_2026-10-29.md`).
- **Archive inventory (packages and docs folders; proposals pending owner decision, nothing moved):** `docs/ARCHIVE_INVENTORY_2026-11-11.md`

- **Observable trust milestones and assurance/role boundaries:** `docs/security/TRUST_ASSURANCES_AND_ROLE_BOUNDARIES.md` (planning; #175–#177, complements existing component evidence and #170–#173).

## Research And Strategy Inputs

These documents are useful inputs, but they do not override `STATE.md`,
`docs/BACKLOG.md`, specs, ADRs or dated QA evidence:

- `docs/compliance/EXTERNAL_DESK_AUDIT_EUDI_2026-09-11.md` — external-style desk assessment of EUDI trust boundaries, product routes and certification limits. It is not an accredited audit, certification, legal opinion or production approval.
- `docs/05-business/USE_CASE_LANDSCAPE_AND_SEQUENCED_ROADMAP_2026-09-11.md` — broad use-case landscape and sequenced roadmap proposal. It is not customer validation or delivery commitment.
- `docs/05-business/USE_CASES_AND_GTM_BRAINSTORM_2026-09-11.md` — earlier GTM brainstorm; superseded for breadth by the landscape document, still useful for the verifier-vs-issuer framing.
- `docs/context/EXTERNAL_INPUT_RETICULUM_CRYPTO_2026-10-29.md` — external observation on Reticulum's crypto governance patterns (authoritative primitive list, labeled fallback tiers, honest limitation statements). Research input only; explicitly not a miTch analogue and no dependency or architecture decision.
- `docs/research/FORMAL_VERIFICATION_CREDENTIALS_RESEARCH_2026-10-24.md` — research intake on formal verification and discrete math in credential systems (OIDF formal analysis of OID4VCI/OID4VP, SD-JWT vs ZKP disclosure families, unlinkability definitions, discrete-core limits). Research input only; not QA evidence, not an architecture or dependency decision — implementation is tracked via issues #196–#199.

## Agent and Memory Surfaces

| Ort | Rolle |
|-----|-------|
| `AGENTS.md` | Aktuelle repo-lokale Regeln fuer Codex/OpenClaw/Coding Agents |
| `CLAUDE.md` | Aktuelle repo-lokale Regeln fuer Claude Code |
| `docs/archive/CLAUDE_TASKS_session10.md` | Historisches Session-10-Artefakt (archiviert), nicht aktueller Arbeitsauftrag |
| `.agent/skills/**` | Versionierte repo-lokale Skills |
| `.codex/agents/**` | Versionierte repo-lokale Codex-Agent-Konfiguration |
| `.agents/`, `.claude/`, `.qodo/` | Lokale/ignored Agent-Runtime oder Tool-Konfiguration |
| workspace `memory/*` | Private lokale OpenClaw-Memory, nicht portable Repo-Wahrheit |

Wenn diese Flaechen widersprechen, gelten fuer den Repo-Stand zuerst
`docs/DOCS_CANON.md`, `STATE.md`, `docs/BACKLOG.md`, `AGENTS.md` und die
jeweilige aktuelle Tool-Datei. Historische Session-Aufgaben duerfen nicht als
neuer Auftrag behandelt werden.

## Architecture Decision Records (3 Sammlungen)

| Ort | Scope | Index |
|-----|-------|-------|
| `docs/03-architecture/decisions/` | Frühe Phase-0 Decision Notes (DECISION_001–007) | [README](03-architecture/decisions/README.md) |
| `docs/03-architecture/mvp/` | Formale Architektur-Strategie-ADRs (ADR-001–013) | [README](03-architecture/mvp/README.md) |
| `docs/compliance/ADR/` | Compliance- und implementierungsnahe ADRs (ADR-001–009) | [README](compliance/ADR/README.md) |

**Hinweis:** ADR-001–009 existieren in `mvp/` und `compliance/ADR/` mit unterschiedlichen Themen. Die READMEs in den jeweiligen Ordnern erklären die Abgrenzung. Konkretes Beispiel ADR-009: `mvp/ADR-009_Threat_Model.md` ist das STRIDE Threat Model (Sprint 4: Accepted — pending external review); `compliance/ADR/ADR-009.md` ist die WebAuthn-Native-vs-HMAC-Proxy-Entscheidung. Beide Dateien tragen oben einen wechselseitigen "siehe auch"-Hinweis.

## Conflict Resolution Rules

- If a public claim conflicts with a reproduced finding, qualify the overlapping claim with its specific dated evidence. Preserve other component Evidence Pack results; the finding index is navigation, not a global override.
- A protocol spec defines intended behavior; dated active-path evidence defines observed implementation. STATE must expose any gap rather than present a normative spec as implementation.
- If BACKLOG.md conflicts with STATE.md regarding completion status, BACKLOG.md is authoritative for task tracking, STATE.md for operational status.
- If an older architecture diagram, milestone rollup, or audit conflicts with
  `docs/03-architecture/ARCHITECTURE_DECOUPLING.md` on dependency direction or
  current coupling findings, the canonical decoupling document wins. Backlog
  status remains authoritative in `docs/BACKLOG.md`.
- If QA evidence conflicts with STATE.md, prefer the newer dated evidence for
  the specific validation it records, then update STATE.md in the next docs
  alignment pass.
- If repo docs reference workspace `memory/*`, treat that as local/private
  context, not as portable public evidence.
