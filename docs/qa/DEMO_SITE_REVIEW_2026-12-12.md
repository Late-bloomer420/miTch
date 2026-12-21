# Demo site review: Cloudflare live proof, hosted wallet, Sovereign Trust UI — 2026-12-12

**Date:** 2026-12-12
**Revision checked:** `origin/master` @ `990cb82` (commits `dfbf2ae`, `e536d37`, `b735535`, `4366440`, `990cb82` / #384)
**Method:** static source reading with file/line references. No builds, lint, tests (`pnpm test`, `deploy/cloudflare-worker/src/bundle-smoke.test.mjs`), or live requests against `askmi-live-api.askmi.workers.dev` were executed (`node_modules` were not installed in the review worktree, and GitHub HTTPS access was unavailable).
**Status note:** This is a dated point-in-time review record, not a security PASS, and it does not act as task tracking or change any backlog/gate status.

| Commit | Scope | PR reference in commit |
|---|---|---|
| `dfbf2ae` | `site/` + `wallet-pwa` + `.github/workflows/pages.yml`: live Cloudflare proof, cross-device QR, hosted `/wallet/`, Sovereign Trust UI (+1,315 / −229) | none, empty body |
| `e536d37` | `.github/workflows/pages.yml`: `pnpm build:topo` → `pnpm build` | none |
| `b735535` | new `deploy/cloudflare-worker` (`askmi-live-api`): issuer + verifier (+1,630) | none, empty body |
| `4366440` | Worker: positive-list route templates, fixed error classes, `CF_VERSION_METADATA` | none |
| `990cb82` | #384: fictional age fixtures only in public flows, CI test, wallet card contrast | #384 |

---

## Summary verdict

The demo now executes a real cryptographic round trip (ES256 SD-JWT VC + KB-JWT, verified by the reused `@askmi/connect`). Corrective PR #384 and the "Known Limitations" box are honest improvements. However, this change set is a **product and architecture pivot**: a site whose status bar previously stated *"No Server Required"* now operates a public Cloudflare backend acting simultaneously as issuer, verifier, and trust list, storing its signing key in KV. Under [`docs/DOCS_CANON.md`](../DOCS_CANON.md#engineering-documentation-and-explainability-definition-of-done), this is **Critical tier** work (cryptography/keys, trust decisions, new processor, new data flows) and landed without an ADR, ADR-009 threat-model entry, dated `docs/qa/` record, `CHANGELOG.md` entry, capability catalog update, or CI coverage for `deploy/cloudflare-worker`.

---

## 1. Slop and accuracy

| ID | Finding | Location |
|---|---|---|
| SL-1 | **"Real" overload:** ~52 occurrences in `site/index.html` ("Real Backend (No Simulation)", "Real OID4VP Connect QR Code", "via Real Wallet PWA"). #384 narrowed one heading; claim-bearing labels should be precise (e.g. "live-signed test credential"). | [`site/index.html`](../../site/index.html#L5720) |
| SL-2 | **Untraceable external citation:** "VeriCred Audit §4 positive-list logging" in Worker code and "VeriCred states (Audit §4)" in the UI. VeriCred is the sibling repo `askmi-dev/vericred`; no §4 logging spec exists in this repo, conflicting with the [consolidation rule](../REPOSITORY_ECOSYSTEM.md#consolidation-rule). | [`deploy/cloudflare-worker/src/worker.ts`](../../deploy/cloudflare-worker/src/worker.ts#L321) |
| SL-3 | **Labels that misstate behavior:** "3. Signed Nonce Cancel" (nothing is signed; the nonce is echoed back); `/v1/eudi-lotl.json` with `trustLevel: 'HIGH'` for a self-asserted demo issuer; "Zero Data Architecture Principle" as an invented quote attribution. | [`site/index.html`](../../site/index.html#L5938), [`deploy/cloudflare-worker/src/worker.ts`](../../deploy/cloudflare-worker/src/worker.ts#L422-L442) |
| SL-4 | **Untested interop claim:** header comment states `webcrypto-sdjwt.ts` "cross-verifies 1:1 with `@askmi/shared-crypto` (`jose`) and `@askmi/oid4vp`"; no test checks this. | [`deploy/cloudflare-worker/src/webcrypto-sdjwt.ts`](../../deploy/cloudflare-worker/src/webcrypto-sdjwt.ts#L1-L5) |
| SL-5 | **Duplicated crypto/JWT logic:** base64url and SD-JWT/KB-JWT handling now lives in `shared-crypto`, `oid4vp`, the Worker, inline in `site/index.html`, and an unverified JWT decode in `WalletService.addSdJwtVc`. | multiple |
| SL-6 | **Code hygiene:** 4 wallet files lost trailing newlines; Worker lines exceed Prettier's 100-char limit (`pnpm format` not run); churned umlaut comment in `DemoPolicy.ts`; `issueBirthDate` state is dead code on the public path; `bundle.mjs` locates `esbuild` via lexicographical sort (`esbuild@0.9` sorts after `0.25`). | `dfbf2ae`, [`deploy/cloudflare-worker/scripts/bundle.mjs`](../../deploy/cloudflare-worker/scripts/bundle.mjs) |
| SL-7 | **Mixed language & tone:** German and English mixed in one status string ("✅ Bestätigt — Age eligibility confirmed (18+) via Real Wallet PWA"); confetti triggered on age confirmation. | [`site/index.html`](../../site/index.html) |
| SL-8 | **Commit hygiene:** 1,399-line `feat` mixes site, wallet, and CI with empty commit bodies. | `dfbf2ae`, `b735535` |
| SL-9 | **Stale documentation:** `site/README.md` still states `index.html` is "the entire deploy artifact" with no relative assets, though `vendor/qrcode.min.js` and `/wallet/` are now deployed. | [`site/README.md`](../../site/README.md) |

---

## 2. Security (scoped to public demo with fictional credentials)

Severities below are scoped to a public demo using fictional credentials; they would be higher in a pilot or production deployment.

| ID | Severity | Finding | Recommended fix |
|---|---|---|---|
| **S1** | High | **Issuer signing key generated lazily and stored in plain text in shared `SESSIONS` KV** as an exportable private JWK. Any request (including `GET /health`) can trigger creation. Under KV eventual consistency, concurrent PoP generation causes last-write-wins key churn and random verification failures; KV read access allows credential forgery trusted by `DEMO_POLICY`. | Generate the key offline and inject via Worker secret (`wrangler secret put` / Secrets Store) with a fixed `kid` and rotation note. Remove lazy generation and keep KV for sessions only. ([`issuer.ts`](../../deploy/cloudflare-worker/src/issuer.ts#L21-L55)) |
| **S2** | High | **Hosted wallet shares origin with the marketing site and all other GitHub Pages repos under `late-bloomer420.github.io`.** Wallet IndexedDB keys are accessible across that origin. GitHub Pages does not support custom HTTP response headers, so `frame-ancestors` and `X-Frame-Options` (moved to headers in `ebb0d70`) are **not delivered**, leaving "Accept & Prove" clickjackable. `site/index.html` has no CSP, uses inline `onclick`, and loads a vendored minified script. | Host `/wallet/` on its own origin supporting HTTP headers (e.g. Cloudflare Pages with `_headers` setting CSP + `frame-ancestors 'none'`). Add a CSP to `site/index.html`. |
| **S3** | Medium | **One-shot / replay protection relies on non-atomic, eventually consistent KV read-then-write** ([`kv-store.ts`](../../deploy/cloudflare-worker/src/kv-store.ts#L100-L109)). Honestly noted in code comments, but UI presents replay blocking as "real", weakening `a65774d`. | Replace KV session store with a per-`sessionId` SQLite Durable Object with atomic `consume`. |
| **S4** | Medium | **Unauthenticated, unrate-limited issuance and session creation.** KV write quota (free plan: 1k writes/day) can be exhausted or run up costs. | Add Cloudflare Workers Rate Limiting on `POST /credential` and `POST /askmi/connect/sessions`; remove KV access from `/health`. |
| **S5** | Medium | **Worker still accepts `dateOfBirth`** ([`worker.ts`](../../deploy/cloudflare-worker/src/worker.ts#L466-L480)) and `README.md` advertises it (#384 only changed the clients). Between `dfbf2ae` (2026-12-11 20:15) and #384 (2026-12-12 04:25), the public site invited real birth dates and sent them to Cloudflare without a privacy notice. | Remove `dateOfBirth` server-side, reject unknown fields/profiles, and record a short dated data-flow note covering that exposure window. |
| **S6** | Medium | **Fail-open defaults:** unknown `profile` defaults to `adult` (`worker.ts:467-468`); out-of-range status index returns **not revoked** ([`issuer.ts`](../../deploy/cloudflare-worker/src/issuer.ts#L104-L111)); `exp` is optional in verification ([`webcrypto-sdjwt.ts`](../../deploy/cloudflare-worker/src/webcrypto-sdjwt.ts#L138-L140)); duplicate disclosures are not rejected; `vct` and `kid` are unchecked; failure class is parsed via regex on message text ([`worker.ts`](../../deploy/cloudflare-worker/src/worker.ts#L641-L644)); wallet reads issuer DID from an **unverified** JWT with silent fallback to localhost ([`WalletService.ts`](../../src/apps/wallet-pwa/src/services/WalletService.ts#L1791)). | Fail closed on every unknown/missing field and add negative tests. |
| S7 | Low | **Bearer session ID:** anyone holding `sessionId` can call `GET /request` (obtaining the nonce), cancel the session, and read `GET /sessions/:id`. | Document for the demo; separate RP polling secret for any pilot. |
| S8 | Low | **"Positive-list logging" covers only `logEvent`.** `wrangler.jsonc` enables `invocation_logs` at 100% and `traces` at 10% ([`wrangler.jsonc`](../../deploy/cloudflare-worker/wrangler.jsonc#L6-L18)), which record request URLs (including session IDs in path segments). | Narrow the claim or lower sampling / enable redaction, and document log retention. |
| S9 | Low | **Housekeeping:** raw exception text returned to clients (`Signature verify threw: …`); verifier DID `did:web:…:verifier` does not resolve; localhost origins in production CORS allowlist; Pages deploy is not gated on CI; GitHub Actions not pinned to commit SHAs. | Clean up in follow-up hardening PRs. |

**Positive controls observed:** DOM rendering in the new live-proof section uses `textContent`/`replaceChildren`; JSON request bodies are size-bounded (64 KB) and streamed; CORS enforces an allowlist; wallet handoff URL origin is sanitized; `__proto__`/`constructor`/`prototype` disclosure names are rejected; status-list URI validation fails closed; `@askmi/connect` is reused and restricts disclosed claims to `age` without persisting numeric age in the outcome.

---

## 3. Context and architectural decisions

| ID | Implicit decision | Impact |
|---|---|---|
| **A1** | **Hosted backend + new processor (Cloudflare)** added to "The Forgetting Layer". | Product pivot adding a trust boundary, data flows, and vendor. Requires an ADR and privacy notice. `deploy/` is outside `pnpm-workspace.yaml`, so it receives **no build, lint, typecheck, audit, or test in CI**. |
| **A2** | **Issuer, verifier, and trust list share one Worker and one KV namespace** (`VITE_TSL_URL` points to the same Worker). | Proves a crypto round trip, not trust separation. Acceptable only as a clearly labeled demo; must not become pilot architecture. |
| **A3** | **SD-JWT issue/verify re-implemented** in `webcrypto-sdjwt.ts` while `@askmi/oid4vp` is stubbed out in `bundle.mjs`. | Triggers the [reuse-before-build rule](../../AGENTS.md) (`sdjwt-vc-issue` and `verifier-sdjwt-active` already exist in [`docs/reference/capabilities.yaml`](../reference/capabilities.yaml)). Needs documented rationale or catalog update. |
| **A4** | **Numeric `age` is disclosed** even though the issued credential also carries `isOver18`. | Inherited from ADOPT-1.1 `age-liquor-store-v1` and honestly disclosed, but the flagship demo shares more than the minimal boolean predicate. |
| **A5** | **Wallet adds a new trusted issuer + `rule-age-proof-live-cf-01`** ([`DemoPolicy.ts`](../../src/apps/wallet-pwa/src/data/DemoPolicy.ts#L88-L99)). | Trust/policy change is Critical tier; no tests were updated. |
| **A6** | **Site and wallet share one origin** (see S2). | Origin isolation is a wallet-grade requirement. |
| **A7** | **Pages deploy now builds the full monorepo**, ungated by CI. | Marketing site availability now depends on monorepo build health. |

---

## 4. Documentation compliance (`DOCS_CANON.md` Definition of Done — Critical tier)

| Requirement | `dfbf2ae` / `b735535` / `4366440` / `e536d37` | `#384` |
|---|---|---|
| PR description & link | **FAIL** (no PR ref, empty commit bodies; GitHub UI not verified) | PASS |
| `CHANGELOG.md` entry | **FAIL** | **FAIL** |
| Canonical docs updated (`STATE.md`, `BACKLOG.md`, `DOCS_CANON.md`, `docs/reference/`) | **FAIL** (no mention in `docs/`) | n/a |
| Capability catalog + `pnpm guard:capabilities` | **FAIL** (new SD-JWT implementation uncataloged) | n/a |
| Provenance & licensing (`qrcode.min.js` v2.0.4 MIT, `esbuild`) | **FAIL** (no notice record or integrity hash) | n/a |
| Security & privacy (boundaries, data categories, retention) | PARTIAL (limitations box & README; no DOB exposure note, KV TTL, or log retention) | PARTIAL |
| ADR | **FAIL** | n/a |
| Threat-model entry (ADR-009) | **FAIL** | n/a |
| Negative/failure-path tests before landing | PARTIAL (`bundle-smoke.test.mjs` not in CI; missing tampered sig, wrong `aud`/`nonce`, expired, bad disclosure tests) | PASS (in CI) |
| Dated `docs/qa/` record with SHA & commands | **FAIL** | **FAIL** |
| Conventional commits | PASS | PASS |

---

## 5. Recommendations and suggested PR sequence

### P0 — before next external demo
1. **Key custody (S1):** Offline-generated signing key stored as Worker secret, fixed `kid`, remove lazy KV generation, sessions-only KV.
2. **Close DOB path & fail-closed fixes (S5, S6):** Remove `dateOfBirth` server-side; return 400 on unknown profiles/fields; deny out-of-range status index; require `exp`; record dated data-flow note for 2026-12-11 20:15 – 2026-12-12 04:25.
3. **Rate limiting (S4)** on issuance and session creation; remove KV access from `/health`.
4. **Worker in CI:** Add as workspace package `@askmi/live-api-worker`, run typecheck/lint/smoke + negative crypto tests in CI, deploy via GitHub Actions with environment protection.
5. **Retroactive docs:** ADR ("Hosted live demo on Cloudflare"), ADR-009 threat-model entry, `CHANGELOG.md` entries, and capability catalog update.

### P1 — next iteration
6. **Wallet origin isolation** with HTTP CSP and `frame-ancestors` headers; add CSP to `site/index.html` (S2).
7. **Durable Object session store** with atomic `consume` (S3).
8. **Wording pass (SL-1..3):** Rename `/v1/eudi-lotl.json` to `demo-trust-list.json` (`trustLevel: 'DEMO'`); remove or source "VeriCred Audit §4"; replace "Real" with precise labels; single language per surface; drop confetti.
9. **Reuse decision (A3):** Either reuse `@askmi/shared-crypto` (`jose`) in the Worker, or catalog `webcrypto-sdjwt.ts` and add a cross-verification test against `@askmi/shared-crypto`.

### P2
10. **New Connect policy version requesting `isOver18` only** (requires ADOPT gate decision) (A4).
11. **Split issuer, verifier, and trust-list roles**; static trust list in wallet instead of fetching from verifier (A2).
12. **Gate Pages deploy on CI**, pin GitHub Actions to SHAs, update `site/README.md`, add third-party notices for `qrcode.min.js`, run Prettier formatting (SL-6).

### Suggested PR slices
1. **PR-A:** Worker hardening (key secret, remove DOB, fail-closed checks, rate limit + negative tests)
2. **PR-B:** Worker in pnpm workspace + CI + GitHub Actions deploy workflow
3. **PR-C:** Retroactive docs (ADR, ADR-009 entry, `CHANGELOG.md`, capability catalog)
4. **PR-D:** Wallet origin split + HTTP CSP / `frame-ancestors` headers
5. **PR-E:** Durable Object session store (atomic one-shot)
6. **PR-F:** Wording pass + `isOver18`-only policy proposal

---

## Open questions for maintainer alignment

1. **Deploy path:** How is `askmi-live-api` deployed today (manual `wrangler deploy`) and who holds the Cloudflare token?
2. **Domain:** Is a custom domain/subdomain available for isolating the wallet origin (e.g. `wallet.<domain>` on Cloudflare Pages)?
3. **Review history:** Were PRs/reviews used for `dfbf2ae`, `e536d37`, `b735535`, and `4366440`?
4. **Numeric age:** Is numeric `age` acceptable for the public demo, or should we open the gate for an `isOver18`-only policy?
5. **VeriCred:** Should VeriCred concepts be formally referenced across repos, or should those labels be removed here?
