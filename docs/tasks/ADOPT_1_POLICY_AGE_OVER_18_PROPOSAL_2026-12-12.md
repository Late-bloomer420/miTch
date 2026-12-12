# ADOPT-1.x gate proposal: `age-over-18-v1` (boolean-only age policy)

Status: **PROPOSAL, needs owner decision** (2026-12-12). Not implemented.
Inspected revision: `origin/master` @ `9a7e0af`.
Related: [ADOPT-1.2 SDK/API shape](ADOPT_1_SDK_API_SHAPE.md),
[ADR-014 hosted live demo](../03-architecture/mvp/ADR-014_Hosted_Live_Demo_Cloudflare_Worker.md) (residual A4),
backlog LD-06.

## Problem

The only registered `@askmi/connect` policy, `age-liquor-store-v1`, requests and requires the numeric
claim `age` (`src/packages/connect/src/core/policies.ts`). The verifier rejects every other disclosed
claim (`src/packages/connect/src/core/verifier.ts`, `key !== 'age'`). The public live demo therefore
shows the verifier a person's exact age to answer a yes/no question. The demo credential already
carries an issuer-signed boolean `isOver18` (`deploy/cloudflare-worker/src/issuer.ts`).

Fact: the result returned to the application (`eligible`) does not contain the age. Fact: the verifier
backend still receives it. Assessment: for the flagship demo of a data-minimisation product this is the
wrong default.

## Proposal

Register a second policy and switch the public demo to it. Keep `age-liquor-store-v1` unchanged for
existing integrations and tests.

| Field                         | `age-liquor-store-v1` (today) | `age-over-18-v1` (proposed)         |
| ----------------------------- | ----------------------------- | ----------------------------------- |
| requested / required claims   | `age`                         | `isOver18` (name: see decision 2)   |
| eligibility rule              | `age` is a finite number ≥ 18 | claim is exactly `true`             |
| presentation definition field | `$.age`, number, minimum 18   | `$.isOver18`, boolean, const `true` |
| other disclosed claims        | rejected                      | rejected                            |

## What this does and does not change

- **Does:** the verifier no longer learns the exact age.
- **Does not:** it is still selective disclosure of an issuer-attested claim, not a zero-knowledge
  proof. The issuer signature and holder key binding are presented as before; presentations of the
  same credential remain linkable for a colluding verifier (unchanged by this proposal).
- **Does not:** fix the issuer = verifier = trust list boundary of the demo (ADR-014).

## Impact (files a code PR would touch)

1. `@askmi/connect` (public API, additive):
   - `AskMIConnectPolicyId` union gains `'age-over-18-v1'`.
   - `AskMIConnectPolicy`, `AskMIConnectProvenance`: literal types (`purpose`, `requestedClaims`,
     `requiredClaims`, `profile`) become per-policy unions.
   - `profile.ts`: request builder takes the policy (field path and filter per policy).
   - `verifier.ts`: the allowed-claims filter comes from the policy instead of the literal `'age'`.
   - `policies.ts`: `evaluatePolicyResult` switches by policy id; unknown ids fail closed.
   - Tests: positive and negative cases per policy, including "numeric `age` disclosed under
     `age-over-18-v1` → `POLICY_DENIED`" and "`isOver18: false` → not eligible".
2. Worker (`deploy/cloudflare-worker`): no verifier change beyond the `@askmi/connect` update. Issuer:
   see decision 3.
3. Wallet (`src/apps/wallet-pwa`): `DemoPolicy.ts` rule `rule-age-proof-live-cf-01` allows `isOver18`
   instead of `age`; check that the presentation path selects the disclosure by the requested field.
4. Site (`site/index.html`): `policyId` in both session-create calls; the "Claim Granularity" note
   (currently "discloses numeric `age`") is updated.
5. Docs: this file moves to ACCEPTED or REJECTED; ADR-014 residual A4 and backlog LD-06 updated.

## Owner decisions needed

1. **Gate:** accept a second registered policy (the registry comment requires a policy-pack gate)?
2. **Claim name:** keep the existing `isOver18`, or align with the EUDI PID naming before it spreads.
   The current PID rulebook naming has to be checked against the source before choosing; this
   proposal does not assume it.
3. **Demo credential contents:** after the switch, should the issuer still include `age` (needed only
   for `age-liquor-store-v1`) and the fictional `dateOfBirth`? Recommendation: drop `dateOfBirth` in
   any case; keep `age` only while a demo path still uses the old policy.
4. **Sequencing:** one code PR for connect + worker + wallet + site, or connect first, then the demo
   switch. Recommendation: connect first (reviewable API change), then the switch.

## Acceptance evidence for the code PR

- Connect unit tests for both policies, including the negative cases above, with a mutation check that
  removing the per-policy claim filter makes a test fail.
- Worker bundle smoke and cross-verify suites green.
- Live check after deploy: a session with `age-over-18-v1` returns `CONFIRMED` for the adult fixture,
  `NOT_ELIGIBLE` for the minor fixture, and `claimsShared: ["isOver18"]`.
