# QA characterization — audit preparation vs delivery (#429)

**Date:** 2026-12-30. **Source:** miTch `f571a10ac9455bd0820abd87f7db788832457ac1` (draft #439 candidate); master comparison `dcdfd6e62c5d5c066f48568cfe647ff7da882c11`. Source diff confirms that `data-flow`, `DataFlowPanel`, `consent-manager`, and the OID4VP `demo-flow.ts` projection/receipt implementation are unchanged between those revisions. **Scope:** synthetic fixture, not runtime network evidence or physical device/receiver testing. No production edit, deployment, merge or release-gate movement.

## Observed source boundaries

- `wallet-pwa/src/services/WalletService.ts:1455,1575–1604`: legacy `generatePresentation` logs `VP_GENERATED` and `claims_shared`, consumes eligible credentials, then resolves the target key / encrypts at 1664–1726. A later error may leave audit entries without a released packet. The earlier per-mdoc `VP_GENERATED` also makes a first-event-wins aggregate unreliable. Existing legacy expiry/approval/atomic multi-credential consumption remain separate fixes.
- `WalletService.ts:2402–2417`: `generateProximityResponse` logs `VP_SENT` with `status: SUCCESS` before returning locally built bytes. `ProximityView.tsx:47–63` is parked, uses a placeholder transcript and mock delayed transport; there is no real receiver confirmation.
- `App.tsx:347–359, 700–730, 1085–1143`: legacy and OID4VP call `recordDelivery` when an HTTP answer was received; a rejection (including a rate limiter) is still an HTTP answer. Existing `acknowledged` means the app's response success/accepted test, not independently verified remote processing, claim retention or deletion. A browser fetch error cannot distinguish packets never sent from delivery without response. The stored OID4VP path has no legacy `VP_GENERATED` manifest; the source at `oid4vp/src/demo-flow.ts:495–529` makes a consent receipt from prepared `disclosedClaims`, including when the outcome is rejected.
- `data-flow/src/service.ts:47–100` counts raw/proven claims from first `VP_GENERATED`, falling back to historical proximity `VP_SENT`; `claimsWithheld` is derived from these sets whether or not a packet was released. `WalletService.ts:1150–1151` independently records raw `requested_claims` and policy `authorized_claims`.
- Downstream `wallet-pwa/src/components/DataFlowPanel.tsx:105,141–188` renders the counts and says “Keine Daten geteilt” when both are empty; `utils/trace-steps.ts:25–39` uses any `VP_SENT`; `consent-manager/model.ts:85–86,134–136` treats `claimsShared` as allowed claims and `null` withheld as zero; `data-flow/src/labels.ts:9–10`, `summary.ts:23–54` and `InsightAggregator.ts:61–84` infer delivery, withheld claims, minimization, consumers and local key destruction semantics. `summary.ts:44–46` says “Daten vergessen” based only on key events. A signed receipt can attest a decision, not deletion.

## Executed independent acceptance probe

Repository-pinned pnpm 10.34.9 via Corepack, Node v24.24.0, Vitest 4.1.12, Linux. `pnpm install --frozen-lockfile` completed with 474 packages. Scoped builds `pnpm --filter @askmi/shared-types build` and `pnpm --filter @askmi/layer-resolver build` passed. `TURBO_TELEMETRY_DISABLED=1 DO_NOT_TRACK=1 pnpm --filter @askmi/data-flow test delivery-lifecycle.characterization.test.ts` returned 1. This was an intentionally red test-only fixture (appendix; not added to the normal test suite). No full build or full application test is claimed here.

| Synthetic fixture | Expected delivery projection | Observed projection | Result |
|---|---|---|---|
| ALLOW + legacy bundle generated only | No confirmed shared/proven claims; actual withholding unknown | shared `[age]`, proven `[age >= 18]`, withheld `[birthDate]` | FAIL |
| ALLOW + historical proximity local SUCCESS | No confirmed shared claims; actual withholding unknown | shared `[age]`, withheld `[birthDate]` | FAIL |
| ALLOW + generated + HTTP rejection | HTTP answer rejected; remote processing unknown | shared `[age]`, proven `[age >= 18]`, withheld `[birthDate]` | FAIL |
| ALLOW + stored OID4VP accepted HTTP response, no exact manifest | HTTP answer accepted; exact transferred claim list unknown | shared `[]`, withheld `[age, birthDate]` | FAIL |
| DENY + no presentation | policy blocked known requested names | shared `[]`, withheld `[age,birthDate]` | PASS |
| ALLOW + generated + acknowledged HTTP answer | retain original generation and response evidence | both source event fields preserved | PASS (source evidence only) |

4 failing tests, 2 passing controls, 9 failed assertions; log SHA-256 `7b6602795b3c0069a980482faac4e1ac6f83f13f9db4e3a17d6503b7be55f608`. The two controls do not establish remote delivery or retention. The fixtures model exactly the documented producer metadata; no actual person, credential, network transfer or external service was used in this test.

## Next smallest coherent implementation: read-only historical projection

Do not change signed original audit events or issuance/eligibility in this PR. Add a derived, explicitly typed observation shared by every projection consumer, e.g. `deliveryEvidence: 'POLICY_BLOCKED' | 'PREPARATION_RECORDED' | 'HTTP_ANSWER_ACCEPTED' | 'HTTP_ANSWER_REJECTED' | 'HISTORICAL_PROXIMITY_UNVERIFIED' | 'UNKNOWN'`, separate `authorizedClaims`, `preparedClaims`/`preparedPredicates` and a nullable *confirmed actual claim* list; names only, never raw values. These are provenance categories, not a workflow state machine or legal result. Do not equate no record with no delivery. Preserve source evidence and historic signatures unchanged; conflicting or duplicate attempt events remain unknown unless independently correlated. Existing array fields may remain for compatibility, but no consumer may infer zero from an unknown claim list.

| Existing input | Derived evidence/UI | Confirmed actual claims / withholding |
|---|---|---|
| Explicit policy DENY, no contradictory event | Blocked by policy, no presentation recorded | Known policy-blocked names; no presentation asserted for this decision, not evidence about other transfers |
| Only VP_GENERATED | Local preparation recorded (legacy, even before full encryption); delivery unknown | Actual claim list unknown; display names as prepared, not shared |
| Historical PROXIMITY_PRESENTATION VP_SENT | Local response prepared; simulated transport, delivery unknown | Unknown; preserve prepared names |
| ONLINE/OID4VP VP_SENT with acknowledged true/false | HTTP answered, app accepted/rejected | Preserve local preparation where present; no claim-level confirmed transfer inferred solely from answer |
| Unmarked/ambiguous VP_SENT, inconsistent decision or partial audit history | Historical/unknown | Unknown, do not assert withheld or none shared |

First implementation must include all dependent displays together: data-flow service/labels/types, summary, Trace, DataFlowPanel, ConsentManager model/panel receipt labels, InsightAggregator/Sovereignty metrics. Distinguish authorized (policy), locally prepared, observed HTTP answer, confirmed remote claims (unknown here), and local key destruction (not deletion). Confirmed-claim counts must not fall through to “Keine Daten geteilt” when unknown; summary/key lifecycle must not say data was forgotten; unknown is neither a minimized nor a confirmed consumer event. Existing policy-denied/identity evidence and erasure/report capability must continue to work under scoped tests; do not make a new erasure request automatically.

Acceptance: all six characterization cases above, add exact state checks and UI tests for unknown vs known denial (including case with no raw claims), receipt-history historical compatibility, conflicting attempts, event order, multiple mdoc bundle generation, partial history, unchanged audit hash chain and genuine accepted/rejected transport observation. Only a separate, correlated receiver result tied to the exact presentation may populate confirmed actual claim names; a decision receipt alone cannot establish deletion. No change to eligibility or credential release in this slice.

Then separate PRs: (1) truthful producer events after full proof preparation/return, submission start and HTTP answer (failure before fetch vs no response unknown), attach decision+attempt identifiers and names-only prepared manifest; remove premature proximity VP_SENT (simulation remains explicitly labeled); (2) shared release-boundary lifecycle for legacy multi-credential and proximity, including immutable authorization snapshot, expiry rechecks, reset locks and atomic all-or-nothing consumption/recovery; (3) independent real transport and receiver evidence. Neither this characterization nor #439's per-row fix closes #429/#171 or authorizes real-person use.

## Appendix: exact fixture (temporary test file)

Save the code block as `src/packages/data-flow/src/__tests__/delivery-lifecycle.characterization.test.ts` in a detached test checkout, run the command above, and remove the red fixture before ordinary CI. The fixture uses no external network or IDs.

```ts
import { describe, expect, it } from 'vitest';
import type { AuditLogEntry } from '@askmi/shared-types';
import { DataFlowService } from '../service';

const decision_id = 'synthetic-review-429';
const verifier_did = 'did:askmi:verifier-test';
const events = (
  action: AuditLogEntry['action'],
  metadata: Record<string, unknown>,
  index: number,
): AuditLogEntry => ({
  id: `synthetic-${index}`,
  timestamp: new Date(index * 1000).toISOString(),
  action,
  previousHash: '0'.repeat(64),
  currentHash: 'a'.repeat(64),
  metadata: { decision_id, verifier_did, ...metadata },
});
const policy = (verdict: 'ALLOW' | 'DENY' = 'ALLOW') => events('POLICY_EVALUATED', {
  verdict, requested_claims: ['age', 'birthDate'], authorized_claims: verdict === 'ALLOW' ? ['age'] : [],
}, 1);
const generated = () => events('VP_GENERATED', {
  claims_shared: ['age'], proven_claims: ['age >= 18'], used_zkp: true,
}, 2);
const onlineAnswer = (acknowledged: boolean) => events('VP_SENT', {
  context: 'ONLINE_PRESENTATION', acknowledged,
}, 3);
const service = new DataFlowService();
const build = (entries: AuditLogEntry[]) => service.buildTransactions(entries)[0];

describe('#429 future acceptance — no fabricated actual delivery', () => {
  it('legacy generation by itself does not establish any shared or withheld claims', () => {
    const txn = build([policy(), generated()]);
    expect.soft(txn.claimsShared).toEqual([]);
    expect.soft(txn.provenClaims).toEqual([]);
    expect.soft(txn.claimsWithheld).toBeNull();
    expect(txn.events.some(e => e.action === 'VP_SENT')).toBe(false);
  });
  it('historical proximity success at local DeviceResponse creation does not establish delivery', () => {
    const txn = build([policy(), events('VP_SENT', {
      context: 'PROXIMITY_PRESENTATION', status: 'SUCCESS',
      claims_requested: ['age', 'birthDate'], claims_shared: ['age'],
    }, 2)]);
    expect.soft(txn.claimsShared).toEqual([]);
    expect.soft(txn.claimsWithheld).toBeNull();
  });
  it('a rejected HTTP answer does not establish that the verifier processed the prepared claims', () => {
    const txn = build([policy(), generated(), onlineAnswer(false)]);
    expect.soft(txn.claimsShared).toEqual([]);
    expect.soft(txn.provenClaims).toEqual([]);
    expect.soft(txn.claimsWithheld).toBeNull();
  });
  it('a stored OID4VP HTTP answer without a prepared manifest must not infer the requested claims were withheld', () => {
    const txn = build([policy(), events('VP_SENT', {
      context: 'OID4VP_PRESENTATION', acknowledged: true,
    }, 3)]);
    expect.soft(txn.claimsShared).toEqual([]);
    expect.soft(txn.claimsWithheld).toBeNull();
    expect(txn.events.find(e => e.action === 'VP_SENT')?.metadata?.acknowledged).toBe(true);
  });
  it('an explicit deny without any presentation keeps the known request and blocked claims', () => {
    const txn = build([policy('DENY')]);
    expect(txn.claimsShared).toEqual([]);
    expect(txn.claimsWithheld).toEqual(['age', 'birthDate']);
  });
  it('an acknowledged legacy submission preserves its local evidence rather than dropping the event', () => {
    const txn = build([policy(), generated(), onlineAnswer(true)]);
    expect(txn.events.find(e => e.action === 'VP_SENT')?.metadata?.acknowledged).toBe(true);
    expect(txn.events.find(e => e.action === 'VP_GENERATED')?.metadata?.claims_shared).toEqual(['age']);
  });
});

```
