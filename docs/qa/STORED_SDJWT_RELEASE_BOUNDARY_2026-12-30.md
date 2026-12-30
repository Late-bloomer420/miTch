# Stored SD-JWT release boundary — local QA (2026-12-30)

**Source baseline:** master `dcdfd6e62c5d5c066f48568cfe647ff7da882c11`,
clean temporary checkout. **Candidate:** local review diff only; not merged or
deployed. Node v24.24.0, pnpm 10.34.9, Vitest 4.1.12, Linux; synthetic keys and
credentials, Node WebCrypto and fake IndexedDB, plus jsdom/mock wallet UI.
No hosted API, actual BLE/NFC, iPhone, production data or recipient deletion
was tested. No raw proofs, credentials or private keys in this report.

## Baseline (reproduced; user protection not passed)

- Frozen install: 474 dependencies, 13/13 wallet dependency build tasks.
- Five synthetic characterization assertions on the unchanged implementation
  passed, meaning five defects were reproduced, not a release PASS:
  1. issuer-signed Boolean SD-JWT validated locally and presented twice under
     different nonces, sharing the same issuer JWT; stored credential remained
     unconsumed and retrievable;
  2. concurrent authorized stored presentations both returned;
  3. deliberately failed late verifier-key resolution left no returned VP or
     VP_SENT, but retained KEY_USED, VP_GENERATED, consumed credential and
     data-flow claimsShared;
  4. legacy two concurrent signed approvals returned encrypted VPs, and a
     stale approval returned again after consumption;
  5. local mdoc response generation (no transport invoked) recorded VP_SENT/SUCCESS.
- Existing ARCH-02 authorization boundary + older single-use wiring tests:
  24 passed (68 skipped), no implication that all profiles prevent reuse.
- Test-first intended behavior: four failures on baseline (second release,
  two service instances returning simultaneously, reload not consumed,
  deletion after preparation returned token), two controls passed (reusable,
  failed preparation). UI wording tests failed on the original App.
- Baseline characterization script SHA-256:
  `6112d69f7533b1ecb2d7f4bef10740077fd3c8807697e220728d4c0b2631bb30`.
  Baseline characterization log SHA-256:
  `bb6519e343e42f37908135c8c387811eb9b1ecb67a0ba94131ddf28c6b35e02b`.
  Characterization was performed in a temporary test file; the candidate ships
  the regression assertions instead, rather than normalizing the defects.

## Candidate behavior

The stored SD-JWT path uses the existing authorization guard and a single
matching encrypted row revision. Single-use locally prepares under the same
Web Lock as reset, commits a compare-and-replace tombstone before returning a
token, and removes the current stored private JWK and issuer token from that
row. The CAS compares current ciphertext revision and unconsumed-single-use
metadata, rejects changed/deleted rows and waits for commit. The original
request is snapshotted, and the same decision and allowed claims are checked
again at lock acquisition, before CAS and before releasing the token. Expiry
during the commit consumes but does not release the credential. Metadata remains
unencrypted as previously; this does not authenticate index tags. Reusable
credentials remain reusable. The actual delivery and storage state are distinct;
local preparation failure is retriable, but the committed release boundary is
conservative even if subsequent submission fails. The OID4VP UI no longer
labels preparation as disclosure or completion as forgotten, logs claim names
rather than response values, and describes a no-response submission as unknown.

## Executed verification

Commands (pinned pnpm 10.34.9 on PATH):
- `pnpm install --frozen-lockfile`
- `pnpm exec turbo run build --filter='@askmi/wallet-pwa^...'`
- `pnpm --filter @askmi/secure-storage build`
- `pnpm --filter @askmi/wallet-pwa test src/__tests__/stored-sdjwt-single-use.test.ts`
  — 13/13 scoped regression assertions pass, including reset, no Web Locks,
  mocked storage abort, expiry at grant/after preparation/during commit, and
  changed authorized claims. The four timing/mutation assertions failed on the
  immediately preceding local candidate (before the rechecks), with the nine
  previous assertions passing. Clock advance is controlled at the mocked lock
  grant and preparation/commit boundaries; not a physical browser test.
- `pnpm --filter @askmi/secure-storage test` — 22/22 pass, including independent
  transaction race, stale/deleted row, real put then transaction abort, missing
  conditional adapter and wrong-format/consumed row rejection.
- `pnpm --filter @askmi/wallet-pwa test src/App.test.tsx -t 'labels OID4VP|keeps OID4VP'`
  — 2/2 pass on candidate (47 skipped); same tests against original App 2 failed.
- `pnpm --filter @askmi/wallet-pwa test` — 35/35 test files, **412/412** passed on
  the final local candidate; no full monorepo or deployed test.
- `pnpm --filter @askmi/secure-storage lint` and
  `pnpm --filter @askmi/wallet-pwa lint` — both pass, wallet 0 errors / 7 pre-existing warnings.

## Sanitized proof references

Local logs remain private; SHA-256 identifies their exact collected output,
not a new release attestation. Test output contains no real credentials.

| Record | SHA-256 |
|---|---|
| Before, regression (4 fail / 2 pass) | `cbcb13ff1ab8849bb497feecd05cccf438a5f4e0c7eaa4352e60c9ab476dab84` |
| Earlier candidate, additional timing regression (4 fail / 9 pass) | `5a325c9e92ea1eb5da644bc284d3d4e6aaf6c968f49caf92183bb92a63e5e4ec` |
| After, regression (13/13) | `ef6e7d065ebe543a9fe42ebdfc8983f6d84f89590ff45f6ea8970edbfee7c526` |
| After, UI (2/2 scoped) | `fabafdd30894ab0025bfde94f1f6ec23f30125990c34c53e1357a233180a12cb` |
| After, secure storage (22/22) | `2a29b99a2a262fec38a5a904c90c88e212c2fe3d4beef19850b56c3e30786333` |
| After, complete wallet (412/412) | `a562da3e6779dea7517e10f4cd2022628b6ed7a6872db33c8175e6658843d436` |
| After, wallet lint | `cc768565bb3f889dfd691b933d7b531bfa744a6818aca6bc2c6d78e122ef564f` |

Existing secure-storage/src/index.ts contains CRLF; it was preserved.
`git -c core.whitespace=cr-at-eol diff --check` passes with the original
line-ending convention.

## Scope / still open

This is protection of the ordinary same-revision stored SD-JWT return boundary,
not a shared lifecycle for legacy generatePresentation / proximity or evidence
of external delivery, unlinkability, physical wiping, local metadata tamper
resistance or backup rollback protection. The public issuance method uses a fresh
random ID; low-level add/import can still replace a row, and reimporting a
copied issuer token under another ID, restoring an old vault, older binary mixing,
multiple devices or issuer collusion are not closed by this per-row transition.
#171 remains open pending wider lifecycle review; #429's legacy false-shared
audit/source and simulated proximity success remain reproduced and open. No
real-person use or gate advancement. Existing recordDelivery and consent receipt semantics still depend on HTTP response/rejection; that observation is not proof of exactly what the remote party received or retained. See ADR-008/009 addenda and #171/#429.
