# AskMI documentation

Organised like the documentation of mature software projects: four kinds of documents, each for a different need,
plus the project records that say what is true right now. [`DOCS_CANON.md`](DOCS_CANON.md) stays the authority
when two documents disagree. This page only sorts what exists; it adds no claims.

| You want to…                                           | Kind                | Start here                          |
| ------------------------------------------------------ | ------------------- | ----------------------------------- |
| get it running and see it work                         | **Tutorials**       | [Tutorials](#tutorials)             |
| do one specific task                                   | **How-to guides**   | [How-to guides](#how-to-guides)     |
| look up what code exists, an interface or a format     | **Reference**       | [Reference](#reference)             |
| understand why it is built this way                    | **Explanation**     | [Explanation](#explanation)         |
| know the current state, what changed, what was checked | **Project records** | [Project records](#project-records) |

## Tutorials

Learning by doing, start to finish.

- Quick start: [root README → Quick Start](../README.md#quick-start)
- Live demo walkthrough: [`presentation/DEMO_SCRIPT.md`](presentation/DEMO_SCRIPT.md) and [`DEMO_SCRIPT.md`](DEMO_SCRIPT.md) (two demo scripts exist; see [Known overlaps](#known-overlaps))
- **Missing:** a first-integration tutorial (verifier requests an age proof from the wallet, end to end).

## How-to guides

One task, one page.

- Contribute a change: [`context/CONTRIBUTING.md`](context/CONTRIBUTING.md) and the PR rules in [`DOCS_CANON.md`](DOCS_CANON.md#engineering-documentation-and-explainability-definition-of-done)
- Operate the pilot (incidents): [`ops/RUNBOOKS_V1.md`](ops/RUNBOOKS_V1.md)
- Integrate as a verifier: [`../src/packages/verifier-sdk/README.md`](../src/packages/verifier-sdk/README.md)
- Use the policy engine from an agent (MCP): [`../src/packages/mcp-server/README.md`](../src/packages/mcp-server/README.md)
- Run the security evidence harness: [`../src/packages/evidence/README.md`](../src/packages/evidence/README.md)
- **Missing:** how to add a credential type, how to add a capability (beyond the rule in [`reference/README.md`](reference/README.md#rules)).

## Reference

Facts to look up; checked against code where stated.

- **What code exists and what to reuse:** [`reference/capabilities.yaml`](reference/capabilities.yaml), rules and package index in [`reference/README.md`](reference/README.md)
- Specs and their status: [`specs/SPECS_STATUS_INDEX.md`](specs/SPECS_STATUS_INDEX.md)
- Protocol: [`protocol/CAP_NEGOTIATION_V1.md`](protocol/CAP_NEGOTIATION_V1.md)
- Formats and models: [`policies/DECISION_CAPSULE_MODEL.md`](policies/DECISION_CAPSULE_MODEL.md), [`policies/PROPORTIONALITY_POLICY_MODEL.md`](policies/PROPORTIONALITY_POLICY_MODEL.md), [`ops/AUDIT_EXPORT_SCHEMA_V1.md`](ops/AUDIT_EXPORT_SCHEMA_V1.md), [`ops/METADATA_BUDGET_V1.md`](ops/METADATA_BUDGET_V1.md)
- Regulatory mapping: [`compliance/EUDI_CIR_MATRIX.md`](compliance/EUDI_CIR_MATRIX.md); upstream versions: [`eudi/EUDI_SOURCE_BASELINE.md`](eudi/EUDI_SOURCE_BASELINE.md)

## Explanation

Background, design reasoning and decisions.

- Foundations: [`_core/01_NORTH_STAR.md`](_core/01_NORTH_STAR.md), [`_core/02_POLICY.md`](_core/02_POLICY.md), [`_core/03_ARCHITECTURE.md`](_core/03_ARCHITECTURE.md), [`_core/08_EU_BOUNDARIES.md`](_core/08_EU_BOUNDARIES.md), [`_core/10_KEY_PROTECTION_REALITY.md`](_core/10_KEY_PROTECTION_REALITY.md)
- Architecture: [`03-architecture/ARCHITECTURE_DECOUPLING.md`](03-architecture/ARCHITECTURE_DECOUPLING.md), [`ARCHITECTURE_ZERO_TRUST.md`](ARCHITECTURE_ZERO_TRUST.md), [`ops/TRUST_ANCHOR_ARCHITECTURE.md`](ops/TRUST_ANCHOR_ARCHITECTURE.md), [`ops/DEPLOYMENT_STRATEGY.md`](ops/DEPLOYMENT_STRATEGY.md), diagrams in [`presentation/ARCHITECTURE.md`](presentation/ARCHITECTURE.md)
- Limits, stated plainly: [`MATURITY_AND_LIMITATIONS.md`](MATURITY_AND_LIMITATIONS.md)
- Decisions (ADRs): [`03-architecture/mvp/`](03-architecture/mvp/README.md), [`compliance/ADR/`](compliance/ADR/README.md), [`03-architecture/decisions/`](03-architecture/decisions/README.md), and one file in `architecture/decisions/` (see [Known overlaps](#known-overlaps))

## Project records

What is true now, what changed, what was checked. These are the sources [`DOCS_CANON.md`](DOCS_CANON.md) ranks.

| Question                             | Source                                                                                                                                                                                           |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Which document wins?                 | [`DOCS_CANON.md`](DOCS_CANON.md)                                                                                                                                                                 |
| What runs right now?                 | [`../STATE.md`](../STATE.md)                                                                                                                                                                     |
| What merged?                         | [`../CHANGELOG.md`](../CHANGELOG.md)                                                                                                                                                             |
| What is open?                        | [`BACKLOG.md`](BACKLOG.md)                                                                                                                                                                       |
| What was checked, with which result? | [`qa/README.md`](qa/README.md), [`security/REPO_EVIDENCE_STATUS_2026-10-14.md`](security/REPO_EVIDENCE_STATUS_2026-10-14.md)                                                                     |
| Where are we going?                  | [`RELEASE_READINESS_ROADMAP.md`](RELEASE_READINESS_ROADMAP.md), [`GTM_SPRINT_ROADMAP.md`](GTM_SPRINT_ROADMAP.md), deferred architecture work: [`REFACTORING_ROADMAP.md`](REFACTORING_ROADMAP.md) |
| What happened before?                | [`SESSION_HISTORY.md`](SESSION_HISTORY.md)                                                                                                                                                       |

## Known overlaps

Listed so nobody builds on the wrong copy; resolving them is tracked in #363.

- Two demo scripts: [`DEMO_SCRIPT.md`](DEMO_SCRIPT.md) and [`presentation/DEMO_SCRIPT.md`](presentation/DEMO_SCRIPT.md).
- Four ADR folders; the number ADR-013 is used in `03-architecture/mvp/`, in `architecture/decisions/` and (with #360) in `compliance/ADR/`.
- Code-level duplicates (two mock issuers, two `WalletService` classes, two `PolicyEngine` classes, two SD-JWT verifier paths): see [`reference/README.md`](reference/README.md) and the `unused`/`divergent` entries in the catalog.

## Canonical Locations

| Folder                       | Content                                             | Notes                                                                                                                                                                                                                                                                   |
| ---------------------------- | --------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `specs/`                     | **All numbered spec docs (00–112)**                 | Single source of truth; Status in `SPECS_STATUS_INDEX.md`                                                                                                                                                                                                               |
| `00-welt/`                   | Project vision & manifesto files                    | MASTER_BRIEF, digital_rights_charter, mitch_policy_manifest                                                                                                                                                                                                             |
| `01-grundversorgung/`        | Phase-specific overrides (if any differ from specs) | Mostly emptied after dedup                                                                                                                                                                                                                                              |
| `03-architecture/decisions/` | Frühe Phase-0 Decision Notes                        | DECISION_001–007; [README](03-architecture/decisions/README.md)                                                                                                                                                                                                         |
| `03-architecture/mvp/`       | Formale Architektur-Strategie-ADRs                  | ADR-001–012; [README](03-architecture/mvp/README.md)                                                                                                                                                                                                                    |
| `compliance/ADR/`            | Compliance- und implementierungsnahe ADRs           | ADR-001–009; [README](compliance/ADR/README.md)                                                                                                                                                                                                                         |
| `04-legal/`                  | Legal documents                                     | Unique content                                                                                                                                                                                                                                                          |
| `05-business/`               | Business documents                                  | Unique content; entry: [COMPETITIVE_POSITIONING.md](05-business/COMPETITIVE_POSITIONING.md) (draft), [USE_CASE_LANDSCAPE_AND_SEQUENCED_ROADMAP_2026-09-11.md](05-business/USE_CASE_LANDSCAPE_AND_SEQUENCED_ROADMAP_2026-09-11.md), [marketing/](05-business/marketing/) |
| `context/`                   | Context documents                                   | Unique content                                                                                                                                                                                                                                                          |
| `ops/`                       | Operational docs                                    | EVIDENCE_PACK_P0, METADATA_BUDGET, RUNBOOKS                                                                                                                                                                                                                             |
| `pilot/`                     | Pilot execution records                             | PILOT_DRY_RUN_01, FINDINGS_BACKLOG                                                                                                                                                                                                                                      |
| `protocol/`                  | Protocol specs                                      | CAP_NEGOTIATION_V1                                                                                                                                                                                                                                                      |

## Rule

**Do not duplicate spec docs.** If a numbered spec (e.g. `42_Pilot_Critical_Config.md`) exists in `specs/`, do not copy it elsewhere. Link or reference it instead.
