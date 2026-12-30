# AskMI — The Forgetting Layer

> **Privacy-preserving proof mediation for digital identity.**
> Policy-mediated disclosure: request only the attributes or proofs needed for a defined transaction.


[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![pnpm](https://img.shields.io/badge/maintained%20with-pnpm-cc00ff.svg)](https://pnpm.io/)

**[🔴 Live Demo](https://late-bloomer420.github.io/miTch/)** — public synthetic demo with a live Edge verification path (hosted reference Wallet or explicitly selected browser simulation). Other scenarios are illustrations; the multi-service SD-JWT reference flow is separate. Not a production release or certification.

---

## What is AskMI?

AskMI develops policy and verifier integration components for identity transactions. The accepted Connect design places the verifier at the relying party; the wallet retains custody and the original issuer remains authoritative. The older SD-JWT reference profile transfers numeric `age` to the verifier (source inspection, not a live retest; see the [dated 25 October 2026 QA record](docs/qa/ACTIVE_AGE_PROFILE_2026-10-25.md)). Returning an eligibility result to the application does not mean the verifier received only a Boolean. The public QR browser test on 19 December 2026 disclosed only the demo issuer-signed `age_over_18` Boolean as a substantive claim. Technical protocol identifiers were still transmitted. [QA report at its own commit `70a1a10`](https://github.com/Late-bloomer420/miTch/blob/70a1a10/docs/qa/MERCHANT_QR_BROWSER_2026-12-19.md) is not the deployed Worker revision. This issuer assertion over synthetic data is not a zero-knowledge proof, national-issuer proof or official-wallet interoperability ([#97](https://github.com/Late-bloomer420/miTch/issues/97)).

- **Not a wallet product** — the reference wallet is a test harness; national EUDI wallet interoperability remains to be demonstrated
- **Not a blockchain** — ephemeral keys, crypto-shredding, no on-chain PII
- **Not an identity provider** — the wallet-edge product direction avoids central identity custody; reference wallet storage and verifier data flows have separate boundaries

**Core principle:** fail-closed, deny-biased policy evaluation. Integration must enforce the resulting decision on its own request/presentation path.

---

## Integration findings — 14 October 2026

At source `cacbc95e5ef884e59c688aea41081f8fb7f12fa6`, targeted checks reproduced request-binding/replay gaps on `/oid4vp-present` (#170) and a stored-SD-JWT single-use/UI mismatch (#171). Issuer-signature, disclosure-digest and holder-binding work remains implemented. #172 covers scoped audit-export integration; #173 covers evidence provenance and report serialization. These findings do not invalidate unrelated component tests.

See the [finding index](docs/security/REPO_EVIDENCE_STATUS_2026-10-14.md), [dated probes](docs/qa/PCC_LEARNINGS_REPO_AUDIT_2026-10-14.md), and [release roadmap](docs/RELEASE_READINESS_ROADMAP.md). Accepted Connect contracts (#158–#160) are designs; the Connect package is not implemented at this baseline.

## Quick Start

```bash
git clone https://github.com/Late-bloomer420/miTch.git
cd miTch
pnpm install --frozen-lockfile
pnpm dev        # wallet-pwa (5174), verifier-demo (3004), issuer-mock (3005)
```

`pnpm dev` has a dated `@askmi/poc-hardened` startup limitation; use the per-service commands in the [ADOPT live record](docs/qa/ADOPT_0AB_LIVE_VERIFICATION_2026-07-17.md) when applicable.

```bash
pnpm test       # record the result and revision of this run

pnpm lint       # check this checkout
pnpm build      # compile all packages
```

---

## npm Packages

AskMI is the active product/package brand. All workspace packages use the
`@askmi/*` scope.

Packages recorded as published in the repository rename notes:

- `@askmi/shared-types`
- `@askmi/shared-crypto`
- `@askmi/revocation-statuslist`

See [docs/NPM_SCOPE_RENAME_ASKMI.md](docs/NPM_SCOPE_RENAME_ASKMI.md) for the
rename scope and verification notes.

---

## How It Works

```
Issuer (eID/gov)  →  Wallet (Edge)  →  AskMI Policy Engine  →  Verifier (shop/hospital)
                                            ↓
                                     Profile-selected data
                          (numeric age in the historical reference flow;
                           signed Boolean in the public demo)
```

1. **Issuance** — Issuer issues credential (SD-JWT VC via OID4VCI; the reference service is a mock issuer)
2. **Storage** — Credential stored locally, AES-256-GCM encrypted
3. **Request** — Verifier asks for attributes via OID4VP
4. **Mediation** — Policy Engine evaluates: what's asked vs. what's allowed
5. **Proof** — Policy-selected claims or results leave the device; signature and binding requirements depend on the selected path
6. **Shredding** — Applicable ephemeral key/buffer material is cleaned up; verifier retention is a separate responsibility

---

## Architecture

**DeviceAuth scope:** Proximity transport is simulated with a constant transcript; online mdoc key validation is local to the wallet, not verifier-side DeviceAuth. Synthetic holders only; no production clearance. Known blockers include [#348](https://github.com/Late-bloomer420/miTch/issues/348), [#428](https://github.com/Late-bloomer420/miTch/issues/428), [#429](https://github.com/Late-bloomer420/miTch/issues/429) and ADR-001 linkability.

pnpm monorepo (Turborepo) — **29 packages, 3 apps**.


### Core

| Package | Purpose |
|---|---|
| `@askmi/policy-engine` | Fail-closed rule evaluator · 31+ deny codes |
| `@askmi/shared-crypto` | ECDSA · AES-256-GCM · HKDF · SD-JWT · pairwise DIDs · PQC (ML-DSA, ML-KEM) |
| `@askmi/predicates` | Locally evaluated, signed predicates (`isOver18`, `isStudent`, …); not an issuer-authenticated ZK proof |
| `@askmi/shared-types` | Shared TypeScript types across all packages |
| `@askmi/data-flow` | Transaction transparency · grouped audit views |

### Protocol

| Package | Purpose |
|---|---|
| `@askmi/oid4vci` | OpenID for Verifiable Credential Issuance |
| `@askmi/oid4vp` | OpenID for Verifiable Presentations + SIOPv2 |
| `@askmi/oid4vp-verifier` | Verifier-side OID4VP request handling |
| `@askmi/mdoc` | ISO 18013-5 mDL/mdoc: CBOR codec, COSE Sign1 |
| `@askmi/verifier-sdk` | Server SDK: decrypt · verify · replay-check |
| `@askmi/verifier-browser` | Browser-side verifier integration |
| `@askmi/mcp-server` | MCP interface for LLM agents (Claude Desktop) |

### Storage & Security

| Package | Purpose |
|---|---|
| `@askmi/secure-storage` | AES-256-GCM credential store (Pluggable Adapters) |
| `@askmi/secure-memory` | Secure in-memory key handling |
| `@askmi/wallet-core` | Wallet logic + CRDT multi-device sync |
| `@askmi/webauthn-verifier` | WebAuthn step-up authentication |
| `@askmi/audit-log` | Append-only hash/signature-chain audit helpers; storage durability is deployment-specific |
| `@askmi/revocation-statuslist` | StatusList2021 — fail-closed revocation |
| `@askmi/anchor-service` | Merkle batch anchoring + L2 stubs |

### Identity & Compliance

| Package | Purpose |
|---|---|
| `@askmi/eid-issuer-connector` | eID/ID Austria bridge for credential issuance |
| `@askmi/layer-resolver` | DID + layer resolution |
| `@askmi/phase0-security` | Security hardening patterns |

### Demos & Testing

| Package | Purpose |
|---|---|
| `@askmi/poc-hardened` | Hardened proof-of-concept (standalone demo) |
| `@askmi/demo-liquor-store` | Age verification demo scenario |
| `@askmi/benchmarks` | Performance benchmarks |
| `@askmi/integration-tests` | Cross-package integration tests |
| `@askmi/mock-issuer` | Mock credential issuer for testing |
| `@askmi/secure-ui-test` | UI security testing |
| `@askmi/consent-ui` | Reusable consent components and flows |

**Apps:** `wallet-pwa` (React PWA) · `verifier-demo` (Express + frontend) · `issuer-mock` (OID4VCI server)

---

## Key Properties

| Property | How |
|---|---|
| **Fail-Closed** | Policy deny paths have scoped tests; HTTP session/eligibility integration is tracked in #170 |
| **Unlinkability** | Pairwise-DID helpers reduce identifier correlation; credential/network correlation is separate |
| **Data Minimization** | Policy-selected disclosure; the older reference SD-JWT profile disclosed numeric age; public demo uses the signed Boolean. These are separate paths |
| **Crypto-Shredding** | Owned-buffer cleanup; single-use on the stored-SD-JWT path is tracked in #171 |
| **WORM Audit** | Integrity-chained, user-readable local records; external export has its own schema |
| **Passkey-First** | WebAuthn-based onboarding/unlock; authenticator and fallback behavior are configuration-dependent |
| **Zero Identity Custody** | Wallet-edge design goal; verifier receipt of disclosed attributes and retention remain explicit data flows |

---

## Compliance mapping (engineering targets, not certification)

The table identifies relevant mechanisms and intended coverage; it does not establish legal compliance, external conformance, or operational controls. See [maturity and limitations](docs/MATURITY_AND_LIMITATIONS.md).

| Standard | Status |
|---|---|
| **GDPR Art. 25** | Privacy-by-design target: policy-mediated data minimization |
| **GDPR Art. 32** | Integrity-chained local audit helpers, AES-256-GCM storage; operational controls still deployment-specific |
| **eIDAS 2.0 / EUDI** | Relevant protocol components and design targets; HAIP conformance and official-wallet interoperation not established |
| **CIR (Implementing Regulation)** | Detailed component mapping ([matrix](docs/compliance/EUDI_CIR_MATRIX.md)); no certification percentage |
| **EHDS** | Break-glass/WebAuthn design and synthetic illustrations, not deployment approval |

---

## Use Cases

- **🍺 Age Verification** — Public demo uses a signed Boolean; the separate older reference profile disclosed numeric age
- **🎓 Student Discount** — Prove enrollment without sharing student ID
- **🏥 Health Data (EHDS)** — Emergency access with WebAuthn step-up + audit trail
- **📺 Ad-Tech Blind Provider** — Demographic verification without tracking (nullifier-based sybil protection)

---

## Decision evidence and operator roles

A signed merchant receipt confirms a verifier decision, not deletion. Separate willingness to pay for the receipt is not established; first measure the concrete manual check or proof it replaces. The term SDK does not determine the legal role: assess who operates the verifier, processes data, and determines purposes or essential means in the concrete deployment ([EDPB Guidelines 07/2020](https://www.edpb.europa.eu/documents/guideline/guidelines-072020-on-the-concepts-of-controller-and-processor-in-the-gdpr_en)).

## Docs

| Document | Link |
|---|---|
| **Documentation index** (tutorials, how-to, reference, explanation, project records) | [docs/README.md](docs/README.md) |
| What code exists and what to reuse | [docs/reference/](docs/reference/README.md) |
| Architecture | [docs/presentation/ARCHITECTURE.md](docs/presentation/ARCHITECTURE.md) |
| Demo Script | [docs/presentation/DEMO_SCRIPT.md](docs/presentation/DEMO_SCRIPT.md) |
| Specs (114) | [docs/specs/](docs/specs/) |
| ADRs (12) | [docs/03-architecture/mvp/](docs/03-architecture/mvp/) |
| P0 Evidence Pack | [docs/ops/EVIDENCE_PACK_P0.md](docs/ops/EVIDENCE_PACK_P0.md) |
| Compliance Matrix | [docs/compliance/EUDI_CIR_MATRIX.md](docs/compliance/EUDI_CIR_MATRIX.md) |
| Refactoring Roadmap | [docs/REFACTORING_ROADMAP.md](docs/REFACTORING_ROADMAP.md) |
| Backlog | [docs/BACKLOG.md](docs/BACKLOG.md) |

---

## License

[Apache 2.0](LICENSE) — **Maintainer:** [@Late-bloomer420](https://github.com/Late-bloomer420)
