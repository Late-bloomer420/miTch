# Reference — what code we have and what to reuse

Our other docs answer _what was decided_ (ADRs, specs) and _what was checked_ (`docs/qa/`, `CHANGELOG.md`).
This folder answers **what code exists, where it lives, who uses it, and which implementation to reuse**.
It is the reference layer in the sense of Diátaxis-style project docs (tutorials, how-to, reference, explanation).

Tracking issue: [#363](https://github.com/Late-bloomer420/miTch/issues/363).

## `capabilities.yaml`

One entry per capability. Every path and symbol was checked against the `verified_at` commit.
The catalog records facts about code. It does not certify security, completeness or standards
conformance. For that, follow the `evidence` and `decisions` links.

| Field                    | Meaning                                                                                       |
| ------------------------ | --------------------------------------------------------------------------------------------- |
| `id`                     | Stable key; other entries refer to it (`use_instead`, `counterpart`)                          |
| `area`                   | `issuance`, `presentation`, `verification`, `keys-storage`, `policy`, `audit`, `test-helpers` |
| `status`                 | see below                                                                                     |
| `does`                   | What the code does, in one or two sentences, observed from the source                         |
| `code`                   | Defining file and symbol (function, class, const or method)                                   |
| `used_by`                | Files that call it outside tests (for test helpers: test files)                               |
| `tests`                  | Test files that exercise it (a list, not a coverage claim)                                    |
| `decisions` / `evidence` | ADRs and plans / dated QA records                                                             |
| `history`                | PRs that introduced or changed it                                                             |
| `use_instead`            | The entry to reuse when this one is a second implementation                                   |
| `open`                   | Linked issues or PRs; open questions stay marked as open                                      |

| `status`      | Meaning                                                                                         |
| ------------- | ----------------------------------------------------------------------------------------------- |
| `active`      | Called from an app or a package an app uses                                                     |
| `divergent`   | Active, but re-implements something another entry already does (see `use_instead`)              |
| `unused`      | Not imported by any app's production code (may still be used by tests, demos or other packages) |
| `prototype`   | Confined to a prototype/PoC package                                                             |
| `test-helper` | Test-only code                                                                                  |

## Rules

1. **Before adding code**, search the catalog (and the code) for the capability. If an entry exists, reuse it or
   say in the PR why not.
2. **When you add, move or rename a capability**, update its entry in the same PR and set `verified_at` to the
   commit you checked.
3. The catalog does not decide which of two implementations survives. That is its own decision, linked under `open`.
4. CI runs `pnpm guard:capabilities` (`scripts/check-capability-catalog.mjs`). It fails when a listed file is gone,
   a `symbol` is no longer defined in its file, a `used_by` file no longer references the capability, or an entry
   breaks the schema above. Run it locally before pushing a catalog change. It checks code locations, not behaviour.

The first pass covers the core paths only (issuance, presentation, verification, keys and storage, revocation,
policy, audit, consent, test helpers). Package READMEs: see below.

## Packages and apps

Every package and app has a README. Those written for #363 follow one template: what it is, entry point and exports, used by, depends on, limits, not for. Older READMEs keep their own structure.

| Path                                                                                       | Package                                               | Status                                                                                                                                                                                      |
| ------------------------------------------------------------------------------------------ | ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`src/apps/issuer-mock`](../../src/apps/issuer-mock/README.md)                             | @askmi/issuer-mock                                    | active — demo issuer the wallet talks to (port 3005)                                                                                                                                        |
| [`src/apps/verifier-demo`](../../src/apps/verifier-demo/README.md)                         | verifier-demo (backend, frontend, legacy root server) | active — `backend/` is the verifier the demo runs (port 3004)                                                                                                                               |
| [`src/apps/wallet-pwa`](../../src/apps/wallet-pwa/README.md)                               | @askmi/wallet-pwa                                     | active — the wallet (React 18 + Vite PWA, port 5174)                                                                                                                                        |
| [`src/packages/anchor-service`](../../src/packages/anchor-service/README.md)               | @askmi/anchor-service                                 | prototype — no importer outside its own package                                                                                                                                             |
| [`src/packages/audit-log`](../../src/packages/audit-log/README.md)                         | @askmi/audit-log                                      | active — used by the wallet                                                                                                                                                                 |
| [`src/packages/benchmarks`](../../src/packages/benchmarks/README.md)                       | Fleetbench Reference Workloads                        | no importer outside the package (older README)                                                                                                                                              |
| [`src/packages/connect`](../../src/packages/connect/README.md)                             | @askmi/connect                                        | active — used by the verifier-demo backend                                                                                                                                                  |
| [`src/packages/consent-ui`](../../src/packages/consent-ui/README.md)                       | @askmi/consent-ui                                     | no importer outside the package (older README)                                                                                                                                              |
| [`src/packages/data-flow`](../../src/packages/data-flow/README.md)                         | @askmi/data-flow                                      | active — used by the wallet UI                                                                                                                                                              |
| [`src/packages/demo-liquor-store`](../../src/packages/demo-liquor-store/README.md)         | @askmi/demo-liquor-store                              | prototype — interactive demo script                                                                                                                                                         |
| [`src/packages/discrete-core`](../../src/packages/discrete-core/README.md)                 | @askmi/discrete-core                                  | no importer outside the package (older README)                                                                                                                                              |
| [`src/packages/eid-issuer-connector`](../../src/packages/eid-issuer-connector/README.md)   | @askmi/eid-issuer-connector                           | prototype — simulator; real connectors are stubs                                                                                                                                            |
| [`src/packages/evidence`](../../src/packages/evidence/README.md)                           | @askmi/evidence                                       | active — run via `pnpm evidence`; CI (`evidence-platforms`) tests the runner and typechecks it                                                                                              |
| [`src/packages/integration-tests`](../../src/packages/integration-tests/README.md)         | @askmi/integration-tests                              | active — cross-package tests                                                                                                                                                                |
| [`src/packages/layer-resolver`](../../src/packages/layer-resolver/README.md)               | @askmi/layer-resolver                                 | active — policy-engine, data-flow, wallet-pwa, demo-liquor-store (older README)                                                                                                             |
| [`src/packages/mcp-server`](../../src/packages/mcp-server/README.md)                       | @askmi/mcp-server                                     | Experimental — `evaluate_disclosure` wired to the policy engine over a non-authoritative **mock scope** by default, with an opt-in local JSON evaluation scope via `MITCH_WALLET_DB` (v0.2) |
| [`src/packages/mdoc`](../../src/packages/mdoc/README.md)                                   | @askmi/mdoc                                           | active — used by issuer-mock and the wallet                                                                                                                                                 |
| [`src/packages/mock-issuer`](../../src/packages/mock-issuer/README.md)                     | @askmi/mock-issuer                                    | unused by apps — second mock issuer                                                                                                                                                         |
| [`src/packages/oid4vci`](../../src/packages/oid4vci/README.md)                             | @askmi/oid4vci                                        | unused — no importer outside its own package                                                                                                                                                |
| [`src/packages/oid4vp-verifier`](../../src/packages/oid4vp-verifier/README.md)             | @askmi/oid4vp-verifier                                | unused by apps                                                                                                                                                                              |
| [`src/packages/oid4vp`](../../src/packages/oid4vp/README.md)                               | @askmi/oid4vp                                         | active — wallet, verifier backend and connect use it                                                                                                                                        |
| [`src/packages/phase0-security`](../../src/packages/phase0-security/README.md)             | AskMI Phase-0 Security Implementation                 | no importer outside the package (older README)                                                                                                                                              |
| [`src/packages/poc-hardened`](../../src/packages/poc-hardened/README.md)                   | @askmi/poc-hardened — Reference / NOT production      | prototype — excluded from root build, lint and test (older README)                                                                                                                          |
| [`src/packages/policy-engine`](../../src/packages/policy-engine/README.md)                 | @askmi/policy-engine                                  | active — wallet-pwa, mcp-server, wallet-core, layer-resolver, consent-ui (older README)                                                                                                     |
| [`src/packages/predicates`](../../src/packages/predicates/README.md)                       | @askmi/predicates                                     | active — wallet, verifier backend, policy engine, verifier-sdk                                                                                                                              |
| [`src/packages/revocation-statuslist`](../../src/packages/revocation-statuslist/README.md) | @askmi/revocation-statuslist                          | active — via shared-crypto `statusResolver`                                                                                                                                                 |
| [`src/packages/secure-memory`](../../src/packages/secure-memory/README.md)                 | @askmi/secure-memory                                  | unused — no importer                                                                                                                                                                        |
| [`src/packages/secure-storage`](../../src/packages/secure-storage/README.md)               | @askmi/secure-storage                                 | active — used by the wallet                                                                                                                                                                 |
| [`src/packages/secure-ui-test`](../../src/packages/secure-ui-test/README.md)               | Secure UI Sandbox Tests                               | no importer outside the package (older README)                                                                                                                                              |
| [`src/packages/shared-crypto`](../../src/packages/shared-crypto/README.md)                 | @askmi/shared-crypto                                  | active — the shared crypto layer                                                                                                                                                            |
| [`src/packages/shared-types`](../../src/packages/shared-types/README.md)                   | @askmi/shared-types                                   | active — type definitions for all packages                                                                                                                                                  |
| [`src/packages/verifier-sdk`](../../src/packages/verifier-sdk/README.md)                   | @askmi/verifier-sdk                                   | active — verifier-demo (backend and legacy root server) (older README)                                                                                                                      |
| [`src/packages/wallet-core`](../../src/packages/wallet-core/README.md)                     | @askmi/wallet-core                                    | partly used — the PWA imports only `ReputationSensor`                                                                                                                                       |
| [`src/packages/webauthn-verifier`](../../src/packages/webauthn-verifier/README.md)         | @askmi/webauthn-verifier                              | unused — listed by integration-tests, no import found                                                                                                                                       |
