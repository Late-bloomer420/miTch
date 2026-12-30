# API-04 remainder: mdoc DeviceAuth end to end — 2026-12-01

**Tracks:** the open API-04 items listed in §4 of
[`API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md`](API_AUDIT_STAGE0_REMEDIATION_2026-11-20.md)
(that record stays unchanged). **Scope:** §1–§3 are the dated record of 2026-12-01, for
base `master` @ `f203034` and code head `168f6a1`. §4 covers all later changes on the branch, which
now contains `master` @ `3d5bfd7`. Runtime of §1–§3: Node v22.23.5, pnpm 10.34.9, Linux container,
headless Chromium 1243 for the browser check.
**Method:** code changes with tests; each new negative was also run against the previous code
where noted. Not a security PASS, not an interoperability claim against third-party wallets or
readers, and no gate moves.

## 1. Result per open item

| Open item (2026-11-20) | State | Commit | Proof |
|---|---|---|---|
| DeviceNameSpaces re-encoded from the parsed map | **fixed**: Tag 24 items remember their inner bytes; `parseDeviceResponse` keeps `deviceSigned.nameSpacesBytes`; `verifyMdocOffline` verifies over them | `080bae1` | `mdoc/test/handover-api04.test.ts`: a non-canonical DeviceNameSpaces encoding verifies as received and fails when re-encoded (the previous behaviour) |
| `OpenID4VPHandover` missing | **added as library functions only** (no wallet or verifier flow calls them yet, see §3): `buildOpenID4VPHandover`, `buildOpenID4VPDCAPIHandover`, `openID4VPSessionTranscript` per OpenID4VP 1.0 Final (9 July 2025) Appendix B.2.6.1/B.2.6.2 — `[null, null, ["OpenID4VPHandover", sha256(CBOR([clientId, nonce, jwkThumbprint\|null, responseUri]))]]` | `080bae1` | same file: field binding, malformed-input rejection, a signature for one verifier fails for another |
| Wallet sends a mock `deviceSignature` (`0xdeadbeef`) | **fixed**: demo mDL built with `buildMdocDocument`, MSO bound to a non-extractable wallet device key; DeviceAuth is a detached COSE_Sign1 over `DeviceAuthenticationBytes`; DeviceNameSpaces sent as Tag 24; no key → no presentation | `168f6a1` | `wallet-pwa/src/__tests__/mdoc-device-auth.test.ts`: verifies against the key from the MSO, fails for another transcript, refuses without a key — both tests fail on the previous code |
| (found during the work) issuer-mock generated the device key itself and dropped the private half | **fixed**: `/credential/mdoc` binds the P-256 public JWK from `proof.jwk`; missing, non-P-256 or private JWK → 400 | `3fb5c01` | `issuer-mock/src/mdoc-issuance.test.ts`: issue → holder signs → `parseDeviceResponse` → `verifyMdocOffline` valid; another key fails the device-auth step |

The OpenID4VP structure was checked against the specification text
(<https://openid.net/specs/openid-4-verifiable-presentations-1_0.html>, "Status: Final", read
2026-12-01), not taken from memory.

## 2. Commands and results (head `168f6a1`)

| Command | Result |
|---|---|
| `pnpm build` | 31/31 tasks |
| `pnpm test` | 49/49 tasks, 2674 tests passed, 0 failed |
| `pnpm lint` | 13/13 tasks; 0 errors, 7 existing warnings in wallet-pwa |
| `pnpm demo` + `scripts/demo-wallet-smoke.mjs` (headless Chromium, `executablePath` instead of `channel: 'chrome'`, temporary copy deleted) | `PASS` |

## 3. Limits (not closed by this record)

- **Proximity transport:** `ProximityView` still passes `[null, null, null]` as SessionTranscript.
  The ISO/IEC 18013-5 proximity transcript (`DeviceEngagementBytes`, `EReaderKeyBytes`, Handover)
  needs the reader's ephemeral key from a real engagement; the current proximity channel is a
  simulation. The signature now binds whatever transcript is passed, so a real engagement can
  plug in without changing the signing code.
- **Demo issuer:** the seeded mDL is signed by an ephemeral demo key (`did:example` issuer). A
  verifier must not trust it; issuer trust for mdoc is not wired.
- **Issuance into the wallet:** no wallet flow calls issuer-mock `/credential/mdoc`.
  `addMdocCredential` can keep a matching device key, but only tests call it. "End to end" in
  this record means the components verify each other's output in tests, not a user-facing flow.
- **No active mdoc route** in verifier-demo or Connect; `@askmi/oid4vp-verifier`
  `verifyMdocPresentation` takes the SessionTranscript from its caller.
- **Linkability:** repeated presentations of one mdoc are linkable across verifiers through the
  device key, MSO, digests, salts and issuer signature. This does not meet ADR-001 ("No cross-RP
  stable identifiers in proof artifacts"). The fix is one device key
  and MSO per presentation (batch or single-use mdocs). Synthetic holders only. Real-person data remains prohibited for mdoc while this linkability is unresolved.
- **Wire format:** `issuerAuth` and `deviceSignature` are wrapped in byte strings and
  `IssuerSignedItem`s are not Tag 24. The parser rejects the inline COSE_Sign1 form, so third-party
  wallets and readers are not expected to interoperate (existed before this change).
- **EMacKey / COSE_Mac0:** key derivation unchanged.
- **API surface:** additive only (`getEmbeddedCborBytes`, `EmbeddedCbor`, `embedCbor`,
  handover builders, `DeviceNameSpacesInput`, optional `DeviceSigned.nameSpacesBytes`).
  Behaviour change: issuer-mock `/credential/mdoc` now requires `proof.jwk`.
- **API-07** (OpenID4VP 1.0 request/response protocol: DCQL, Client ID prefixes, `response_uri`)
  is unchanged; the handover builder is a building block for it, not the migration itself.

## 4. Changes after review — 2026-12-22 and 2026-12-23

Condensed from the review rounds on `4d870b5` … `d613b99`; the longer version is in the git history
of this file. Every behaviour change has a negative test that failed on the code before it.

**mdoc credentials in the wallet**

| Topic | Behaviour now |
|---|---|
| Credential and key in two databases | Seeding, import, deletion and reset hold one Web Lock. The key is written first and removed again if the credential write fails |
| Browser without Web Locks, or lock request fails | mdoc import, presentation (proximity and online) and single deletion are refused and change nothing; no demo mDL is seeded. Other credentials need the lock only while a missing or unusable demo mDL is being seeded |
| Deletion fails half-way | Key first. If the credential cannot be removed, `DeletionIncompleteError`; its claims are no longer disclosed, in person or online, and deleting again finishes it, also after a restart. If the key store itself keeps failing, neither deletion nor reset gets past the first step |
| Wallet reset | The wallet locks and clears its memory first, then deletes keys, vault, and keys again. With Web Locks it never runs without the lock: after 5 s it stops with `ResetBlockedError`, deletes nothing, stays locked and asks to close the other wallet tabs and retry. Without Web Locks it wipes directly, because no tab can write an mdoc. A partial failure is reported and can be retried without unlocking; if another tab blocks the database, the retry waits until that tab is closed. The other holder keys on reset are #357 / PR #359 |
| Key held by another tab | mdoc keys are read from storage, not from a cache, so a deleted key is unusable everywhere |
| Failed demo-key write at start | No new demo mDL is stored. An old one without a key is not disclosed, in person or online; the next start or credential import repairs it. Synthetic data only |
| Failed deletion or reset | Shown in an alert, because the lock screen hides the log |
| `addMdocCredential` | Rejects an extractable key, a key the MSO does not name, and an ID that is already stored |
| Device key missing or not the one in the MSO | No disclosure and no success entry in the audit log, in person or online. A request for several credentials is refused as a whole if one of them is missing, also if it or its key is deleted while the request runs: all are checked before use and again directly before the first audit entry. There is no lock, so a deletion that finishes after the second check counts as after the presentation |
| Cleanup after a failed credential write | A failing cleanup is logged; the caller gets the original error |
| No authorized element, in person | Nothing is sent, because the MSO alone makes the credential recognizable. Online, where no MSO is sent, a presentation without claims is still sent and audited |

**Packages**

- `verifyMdocOffline` rejects a `DeviceSigned` without Tag 24 `nameSpacesBytes` (owner approval
  2026-12-22). Callers that build an `MdocDocument` in memory must set it.
- `BrowserIndexedDBAdapter.save` and `delete` report success only after their transaction has
  committed. An aborted import is reported as failed, is not audited and leaves no key. A write
  also fails, instead of waiting forever with the lock held, if the browser force-closes the
  database; Chromium then may send only `close` and a request error, but no `abort`. The wallet
  has to be reloaded afterwards.
- Handover tests use the example hashes of OpenID4VP 1.0 Appendix B.2.6.1 and B.2.6.2.
- issuer-mock does not check proof of possession; the comment says so.

**Not claimed:** the key check on the online path happens inside the wallet only. No DeviceAuth is
sent there, so the verifier gets no proof of the device key. This is not online mdoc DeviceAuth and
says nothing about interoperability.

**Known limit:** start-up waits without a time limit while another tab holds the lock, if the demo mDL
is missing or unusable; the wallet opens once that tab is closed. After a failed reset, a device without
a passkey has to reload. Both are [#428](https://github.com/Late-bloomer420/miTch/issues/428), accepted
for synthetic use only. The success entry of an online presentation is written before single-use
consumption and encryption; if one of these fails, nothing is sent but the entry stays (same order on
`master`, not changed here).

**Rejected alternatives:** taking the lock over from a hanging tab (its import could be reported as failed,
still succeed, and miss its audit entry) or wiping without the lock after a timeout; a home-made lock for browsers without Web Locks (hard to prove safe);
credential-first deletion (could leave a private key behind unnoticed).

**Reviews (correction, 2026-12-30).** Entire's Code review and Slop runs on `d613b99` were
cancelled. Both completed on `3258fbb` with no new findings, but seven earlier
findings remained and Entire Gates failed. Entire's Security review and the miTch
Privacy & Protocol Guardian did **not** run. See the [owner decision of 2026-12-23](https://github.com/Late-bloomer420/miTch/pull/340#issuecomment-7993144925),
which supersedes the earlier wording and authorizes synthetic use only. A second Claude agent
without the authoring conversation reviewed `4f48ed6` read-only: no critical or high finding. Owner
decision of 2026-12-23: this is accepted as compensating evidence for this scoped development merge,
not as independent assurance or production approval. A second review of this kind covered `de43db7`:
no blocker for synthetic use, but it found the online disclosure without a key and the early success of
`save`, both fixed after it. A third one covered `d613b99`: no blocker for synthetic use, but it found
the hanging write after a forced close and the leftover entry of a refused multi-credential request, both
fixed after it. Later commits are not part of these reviews.

**Release blockers for any real-world mdoc deployment** (on `master`, not changed here, no route in
use reaches them): self-asserted issuer trust
([#348](https://github.com/Late-bloomer420/miTch/issues/348)), and a second verifier defect handled
privately per `SECURITY.md`. #428 must be resolved before real-person use. Also open, not a blocker by itself: duplicate CBOR map keys are accepted,
the last one wins. With two mdocs of the same docType, only the first by ID can be presented.

**Checks for §4**, run locally on the changed tree before the commit (Node v22.24.0, pnpm 10.34.9,
Linux container, headless Chromium 1243):

| Command | Result |
|---|---|
| `pnpm build` / `pnpm test` / `pnpm lint` | 32/32 tasks / 50/50 tasks, 2834 tests passed, 0 failed / 14/14 tasks, 0 errors, 7 existing warnings |
| `pnpm guard:rebrand`, `guard:archived-imports`, `guard:capabilities`; `pnpm audit` | pass; 0 high, 0 critical |
| `pnpm demo` + `pnpm demo:smoke` | `PASS` |
| `pnpm demo` + `pnpm demo:two-tab` | `PASS`, 5 scenarios: two real tabs with real Web Locks and IndexedDB; without the lock in deletion the check fails |
| Forced database close during a vault write (site data cleared over CDP, script not in the repository) | Adapter alone, 40 saves and 40 deletions: 12 hung before the fix, 0 after. Whole wallet, 15 mdoc imports and 15 deletions with the close timed just before the write: 30 hung with the lock held before, 0 after; lock free, no success entry |

The browser checks are run by hand, not in CI. Not a security PASS; no gate moves.
