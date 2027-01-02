# Wallet reset and cross-identity isolation — RC05-DEL-01 (#357)

**Date:** 2026-12-09 · **Baseline:** `50a278a415d15d9542c772ebbac24d9fbda915e9` (master) · **Fix branch:** `test/357-wallet-reset-isolation`
**Runtime:** Node v22.23.5, Vitest 4.1.12 (jsdom, `fake-indexeddb`), Playwright 1.58.2 with Chromium 158.0.8127.88 (headless), wallet-pwa via `vite --port 5174` (`ASKMI_DEV_HTTPS=0`), issuer-mock on port 3005.
**Documentation tier (#355):** Material — privacy data lifecycle of the holder wallet.

This record is evidence as of its date only. It is not a release, compliance or GDPR-erasure claim.

## 1. Question

After an explicit "Reset wallet", can the next identity enrolled in the same browser see or export data of the previous identity?

## 2. Method

- **Browser reproduction (before and after the fix).** A Playwright script drove the real wallet UI with a CDP WebAuthn virtual authenticator (CTAP2, internal, resident key, user verification). Identity A enrolled, then three canaries were planted:
  1. a synthetic consent receipt `CANARY-IDENTITY-A` in `sessionStorage`, in the same shape the app persists;
  2. audit events from the local "Prove Age" (liquor-store) request;
  3. five holder private keys from Tools → "Batch issue 5".

  The script then took an inventory of all stores, read the user-facing audit and consent exports, ran Settings → Reset, re-enrolled identity B in the same tab, reloaded, and repeated the inventory and exports. All data is synthetic, and no production or user data was touched.
- **Cancellation.** The same flow with the confirmation dialog dismissed.
- **Unit tests.** `src/apps/wallet-pwa/src/__tests__/wallet-reset-isolation.test.ts` (four tests). Three of them failed at the baseline before the fix was written.
- **Static inspection** of backup and cache paths (§4, rows marked *static*).

Scripts and raw output were kept outside the repository in the session scratchpad. The relevant values are quoted below.

## 3. Results

| # | Case | Baseline `50a278a` | After fix | Verdict |
|---|---|---|---|---|
| 1 | Consent receipt canary after reset, same tab (`sessionStorage`, UI, consent export) | present in all three | absent; export disabled (empty history) | **FAIL → PASS** |
| 2 | Consent receipt canary after reload | present | absent | **FAIL → PASS** |
| 3 | Holder private keys (`mitch_holder_keys_v1`) after reset, re-enrollment and reload | 5 → 5 → 5 | 5 → 0 → 0 | **FAIL → PASS** |
| 4 | Identity A's `POLICY_EVALUATED` / liquor-store verifier in identity B's signed audit export, same tab | present (9 entries, 8094 bytes) | absent (0 entries, 604 bytes) | **FAIL → PASS** |
| 5 | Same audit export after reload | absent (in-memory only) | absent | PASS (both) |
| 6 | Trace panel state ("1 item" / ALLOW) after reset | carried over | "Waiting" / "Idle" / "Nothing yet" | **FAIL → PASS** |
| 7 | Encrypted wallet DB `mitch_wallet_v1` | 12 → 7 | 12 → 7 | PASS. The 7 records after reset match a fresh `ensureSeeded()` demo seed on bootstrap. The 5 batch credentials are gone. Identity is inferred from the counts, not compared record by record. |
| 8 | Local passkey registration (`askmi_passkey_db`) | 1 → 0 → 1 (re-enrolled) | same | PASS |
| 9 | OS authenticator credential | 1 → 1 | 1 → 1 | Expected: reset does not remove OS passkeys. The dialog text now says so (§5). |
| 10 | Cancellation (dialog dismissed) | — | nothing cleared: receipt canary, 5 holder keys, 12 credentials and audit export all unchanged; no re-enrollment screen | **PASS** |
| 11 | Partial failure: holder-key shredding throws | — | `resetWallet()` rejects with "Wallet reset incomplete" after still dropping the wallet DB and the audit log; the UI shows "Reset failed" and leaves receipts and UI state for a retry | **PASS** (unit test; the UI path is static reading only, not reproduced in the browser) |
| 12 | `localStorage` | empty | empty | PASS |
| 13 | Unit suite wallet-pwa | — | 26 files, 312 tests passed; `tsc --noEmit` clean; ESLint 0 errors (3 existing `no-explicit-any` warnings in `App.tsx`) | PASS |
| 14 | Second open tab with its own `sessionStorage` | — | — | **NOT TESTED** |
| 15 | Physical erasure on disk (IndexedDB/LevelDB compaction) | — | — | **NOT TESTED** (see residuals) |

## 4. Data lifecycle inventory (wallet-pwa, holder side)

| Store | Content | Owner identity bound? | On reset (after fix) | Evidence |
|---|---|---|---|---|
| IndexedDB `mitch_wallet_v1` | encrypted credentials, policy | yes | deleted (`SecureStorage.reset`), then demo seed recreated | browser |
| IndexedDB `mitch_holder_keys_v1` / `holder_keys` | non-extractable holder private keys for single-use batch credentials | yes | **cleared** (`deleteAllKeys`, new) | browser + unit |
| IndexedDB `askmi_passkey_db` | local passkey registration (credential ID, public key) | yes | cleared (`WebAuthnService.clearRegistration`), recreated on re-enrollment | browser |
| `sessionStorage` `mitch_consent_receipt_history` + module memory | consent receipts (verifier, purpose, shared claims, outcome) | yes | **cleared** (`clearConsentReceiptHistory`, new) | browser + unit |
| In-memory `AuditLog('user-wallet-001')` | signed audit chain of this session | yes | **replaced by a new instance**; old records are dropped, not edited | browser + unit |
| React state (receipts, last receipt, request, OID4VP request, privacy consent, reputation reports, logs, evaluation) | session UI state | yes | **reset** in `handleResetWallet` | browser |
| OS / platform authenticator | passkey private key | yes | **not removed** (out of the web app's reach) | browser (virtual authenticator) |
| `localStorage` | — | — | empty in this flow | browser |
| Backups / Cache Storage | — | — | no backup path and no `caches` / service-worker cache usage in `wallet-pwa/src` | *static* |

## 5. Change summary

- `utils/crypto-db.ts`: new `deleteAllKeys()` clears the `holder_keys` store. It clears rather than deletes the database so an open connection cannot block the reset.
- `consent-manager/receipt-store.ts`: new `clearConsentReceiptHistory()`.
- `services/WalletService.ts` `resetWallet()`: also shreds holder keys and replaces the audit log instance. Every step is attempted, and any failure surfaces as `AggregateError('Wallet reset incomplete')` instead of a silent partial reset.
- `App.tsx` `handleResetWallet`: clears receipt history and the identity-bound React state listed in §4. The confirmation text now names holder keys, consent receipts and the activity log, and states that the OS passkey stays in the device's password manager.

No public package API changes. No new dependencies.

## 6. Provenance and licences

The code changes are original to this branch. Tooling used for evidence only, not shipped: Playwright 1.58.2 (Apache-2.0) and the Chromium DevTools Protocol WebAuthn domain; `fake-indexeddb` (Apache-2.0, already a dev dependency).

## 7. Residual risks and open decisions

1. **Audit retention at reset — decided by the owner on 2026-12-09: offer an export first.** See §9. The wallet itself keeps nothing after the reset; the copy, if any, is a file the user saved.
2. **Logical, not physical, erasure.** IndexedDB `clear()` and `deleteDatabase` remove records logically. The browser may keep bytes on disk until compaction. Holder keys are non-extractable `CryptoKey`s, which limits but does not remove this risk. No crypto-shredding claim is made.
3. **Other tabs.** `sessionStorage` is per tab. A second open wallet tab keeps its own receipt copy until it is closed. Not tested.
4. **OS passkey.** Remains until the user deletes it in the platform's password manager. The text now says so; the wallet does not claim removal.
5. **Tier-2/external outputs** (verifier-side records, anchors) are outside this check and tracked under #172.

## 8. Learning summary

- A "reset" is only as complete as the inventory behind it. The vault was cleared correctly, but three side stores added later (holder keys for batch issuance, the receipt store, the in-memory audit log) were never connected to the reset path. Each new identity-bound store needs a reset hook and a regression test when it is introduced.
- A reload hid one defect (the audit log) and not the others. Testing only "after reload" would have under-reported the problem. The same-tab path is the realistic one.
- Deleting data and destroying keys are different guarantees. The browser gives us logical deletion; anything stronger needs a key hierarchy designed for crypto-shredding.

## 9. Addendum (same day) — signed audit export offered before reset

Owner decision 2026-12-09: before the old identity's audit trail is discarded, the user is offered a local copy.

- After the reset is confirmed, and only if the audit log has entries, a second dialog asks: "Download your signed audit report before resetting?" OK saves the same signed report as the audit panel, as a file on the device; Cancel resets without a copy.
- If the user asked for a copy and the export fails, the reset is **not** started (fail-closed: no deletion without the copy the user wanted).
- `utils/download-json.ts` is now shared by the audit panel and the reset path, so both write the same format (no second copy of the download code).

| # | Case | Result | Verdict |
|---|---|---|---|
| 16 | Export accepted before reset (browser, same script as §3) | `mitch-audit-report-before-reset-….json` saved, 8069 bytes, contains identity A's `POLICY_EVALUATED` and the liquor-store verifier, the same size as identity A's own export; afterwards cases 1–8 unchanged from §3 (receipts 0, holder keys 0, identity B's export 604 bytes without A's entries) | **PASS** |
| 17 | Export declined (OK on reset, Cancel on export) | no file; reset completes, holder keys 0, receipts 0, identity B's audit view empty | **PASS** |
| 18 | Export fails | reset not started | **NOT TESTED** in the browser; read from source |
| 19 | wallet-pwa suite after this change | 27 files, 313 tests passed; `tsc --noEmit` clean | PASS |

## 10. Addendum 2026-12-10 — export never starts the reset (owner review on #359)

**Finding (owner review of `18cc582`).** `downloadJson()` only starts the browser download and returns. The §9 flow then logged "saved" and started the reset. A download that is blocked or cancelled afterwards would have lost the audit history without the copy the user asked for. §9 case 18 had not covered this.

**Change.** The two `window.confirm` dialogs are replaced by `components/ResetWalletDialog.tsx`:
- **Export signed audit report** starts the download and only reports "Download started. The wallet cannot confirm that the file was saved…". It never deletes anything.
- After an export: **File checked – reset now**, **Export again**, **Reset without export**, **Cancel**.
- Only **File checked – reset now** and the explicit **Reset without export** delete. Without audit history there is no export step, only **Reset wallet** and **Cancel**.
- The dialog text states that the export is an optional copy of the history, not a backup, and cannot restore the wallet.

**Browser acceptance (2026-12-10, same runtime as §1, synthetic data, Playwright `download.cancel()` for the blocked download):**

| # | Case | Result | Verdict |
|---|---|---|---|
| 20 | Export, download cancelled | status "Download started…"; no reset: receipts present, 5 holder keys, 12 credentials, passkey 1, no enrollment screen; "Export again" offered | **PASS** |
| 21 | Export again, saved | file read before any reset: 8069 bytes, contains identity A's `POLICY_EVALUATED`, the liquor-store verifier and the report signature; wallet still unchanged | **PASS** |
| 22 | "File checked – reset now" | reset runs: receipts 0, holder keys 0, credentials 12 → 7 (fresh demo seed), enrollment screen; identity B's audit export 604 bytes without A's entries, consent export empty | **PASS** |
| 23 | Cancel | dialog closed; receipts, 5 holder keys, 12 credentials and A's audit export (8069 bytes) unchanged | **PASS** |
| 24 | "Reset without export" | reset runs without a download: receipts 0, holder keys 0, enrollment screen | **PASS** |
| 25 | Unit / component | `ResetWalletDialog.test.tsx` (7 cases incl. failed export → nothing deleted, export still available), App test for export-without-reset, the three existing App reset tests moved to the dialog; wallet-pwa 29 files, 331 tests passed; `tsc --noEmit` clean | **PASS** |

§9 case 18 ("export fails → reset not started") is now covered by the component test; in the browser, a cancelled download (case 20) is the realistic form of it.

## 11. Addendum 2026-12-30 — merged with the #340 reset hardening

`master` gained a reworked `resetWallet()` in #340 (`d9d7b34`): the wipe runs under the credential key-pair Web Lock, a reset that cannot take the lock fails as `ResetBlockedError`, and a partial wipe fails as `DeletionIncompleteError` ("Reset the wallet again to finish"). Merging it into this branch changes two statements above; the earlier rows stay as recorded for their SHA.

- **Structure:** #340's lock and error handling are kept. This branch adds to it: the audit-log instance is replaced together with the in-memory key state, before anything is deleted, and `wipeStores()` shreds **every** holder key with `deleteAllKeys()` (before and after the vault reset), not only the mdoc device-key pool. The mdoc pool is still deleted first, outside the error wrapper, as #340 requires.
- **§3 row 11 / §5:** a failed holder-key shred now rejects with `DeletionIncompleteError`, not `AggregateError('Wallet reset incomplete')`, and the wipe stops at the first failure instead of attempting every step. The audit log is still dropped. `wallet-reset-isolation.test.ts` asserts the new error name.
- **Test adapted:** #340's `deletion-alerts.test.tsx` confirmed the reset with `window.confirm`; it now confirms in this branch's reset dialog. The assertions (alert text, locked wallet) are unchanged.
- **Evidence (local, merge of `98c9d5c` with master `d9d7b34`, Node 22):** wallet-pwa 37 files, 410 tests passed; `tsc --noEmit` clean. Browser reproduction not repeated.

## 12. Addendum 2026-12-30 — automated review findings

Nine findings of the Entire review of `c9cb0fa` were checked against the code. All nine describe real behavior; one was solved differently than proposed (passkey, below). This changes statements in §10 and §11; those rows stay as recorded for their SHA.

- **Audit log and blocked reset (§11 "Structure").** The audit log is no longer replaced before the lock is taken. `ResetBlockedError` now keeps it. It is dropped at the end of a started wipe, also when that wipe fails, so entries written during the wipe go too. `initialize()` keeps the signing key pair of a retained log; otherwise the kept entries would fail signature verification after the next unlock. That signing key therefore stays in memory while the wallet is locked after a blocked reset.
- **One key deletion before the vault, inside the error wrapper (§11).** The separate mdoc pool deletion is gone, because `deleteAllKeys()` covers it. Every failure of a started wipe is now a `DeletionIncompleteError`.
- **Failed wipe and session state.** The UI now clears consent receipts, credential list and the other session state also when the wipe fails. The passkey registration is deliberately kept in that case: without it, the next start would offer enrollment and open the credentials that are still stored to whoever enrolls. The alert says so. After `ResetBlockedError` nothing is cleared.
- **Late audit entries.** The dialog compares the newest audit entry with the one it offered or exported. If the history grew, it deletes nothing and asks again. "Reset without export" stays an unconditional choice once an export was offered.
- **Dialog.** Now a native modal `<dialog>`: the browser keeps the page behind it inert and shows it above the lock screen. Focus starts on Cancel and returns to the opener; Escape cancels, except while a reset runs. Height is limited to the viewport and the dialog scrolls.

**Evidence (changes on top of `c9cb0fa`, Node 22, Vitest 4.1.12, Chromium 159.0.8154.112 headless, virtual authenticator, synthetic data):**

| # | Case | Result | Verdict |
|---|---|---|---|
| 26 | wallet-pwa suite, `tsc --noEmit`, ESLint | 37 files, 418 tests passed; clean; 0 errors (7 existing `any` warnings) | **PASS** |
| 27 | New service and App tests against the sources of `c9cb0fa` | the 4 tests for kept log, entry during the wipe, first key deletion failing and failed-wipe cleanup fail there | **FAIL → PASS** |
| 28 | Browser: Tab ×8 and Shift+Tab ×5 in the dialog opened from Settings, Tab ×8 after an export | focus only on dialog controls or the browser's own UI, never on Settings controls | **PASS** |
| 29 | Browser: viewport 568×260, and 740×360 after an export | dialog ends inside the viewport; Cancel reachable by scrolling | **PASS** |
| 30 | Browser: Escape | dialog closed, focus back on "Reset device wallet" | **PASS** |
| 31 | Browser: lock held by a second tab, reset from the lock screen, then retry after closing that tab | alert "nothing was deleted" after 5 s; retry reaches enrollment | **PASS** |
| 32 | Browser: failed wipe, late audit entry | — | **NOT TESTED** in the browser; component and App tests only |

**Still open:** a non-mdoc credential whose write is already running does not take the reset lock (§11 covers mdoc only). Whether such a write can land after the wipe was not tested.

## 13. Addendum 2026-12-30 — issuance that is running during a reset

**Question left open in §12:** can a non-mdoc credential that is being issued while the wallet is reset end up in the next wallet? **Yes, at `534773e`.** `fetchAndStoreSdJwtVc()` and `fetchCredentialBatch()` wait for the issuer and then use the storage the service holds at that moment. If the reset and the following start finish first, that is the storage of the next identity. The credential, its holder key and an audit entry were stored there.

**Change.** `WalletService` counts started wipes. An issuance remembers the count when it begins and stops with `WalletWasResetError` before it stores a credential or key, or writes an audit entry, once a wipe has started. This covers SD-JWT VC, batch, `addIssuedCredential` and mdoc imports. A write that is already on its way to the deleted database is refused by IndexedDB, because the deletion closes that connection. Taking the reset lock for these writes was rejected: it would hold the lock during a network request and would make non-mdoc credentials depend on Web Locks.

| # | Case (`reset-during-issuance.test.ts`, `fake-indexeddb`) | `534773e` | After fix | Verdict |
|---|---|---|---|---|
| 33 | SD-JWT VC, issuer answers after the new wallet is open | credential stored in the new wallet | rejected; new wallet and audit log unchanged | **FAIL → PASS** |
| 34 | Batch of two, same timing | both stored | rejected; no credential, no key | **FAIL → PASS** |
| 35 | Batch, reset before the first credential is written | not stored; browser error | same | PASS (both) |
| 36 | Batch, reset after the first credential is written | second one stored in the new wallet | rejected; no credential, no key | **FAIL → PASS** |
| 37 | wallet-pwa suite, `tsc --noEmit`, ESLint | — | 38 files, 422 tests passed; clean; 0 errors | PASS |

**NOT TESTED:** the same timing in a real browser, a running mdoc import across a reset in the same tab beyond the existing lock tests, and an issuance in a second tab. In a second tab the deletion closes the storage connection, so its credential write should be refused (read from source); a holder key written in the short gap after a stored batch credential could remain.

## 14. Addendum 2026-12-31 — session data, late work and other tabs

Observed at `0fd10eb` (cases 38 to 43), at `17f4ba2` (44 to 46), at `8b35f82` (47 to 49), at `dfc8b9c` (50 to 59) and at `d2665ac` (60). Each case has a test in `src/apps/wallet-pwa/src/App.test.tsx`, case 41 in `ResetWalletDialog.test.tsx`, cases 48 and 49 in `request-url.test.ts`, cases 56 and 57 in `init-failure-policy.test.ts`, cases 51, 54 and 58 in `src/packages/shared-crypto/test/webauthn-registered-passkey.test.ts`.

| # | Before | Behavior that must hold |
|---|---|---|
| 38 | The cached biometric proof (`sessionStorage` `askmi_webauthn_session`, missing in §4) survived the reset. With a consent timeout above 0 it could approve a disclosure for the next person. | A started wipe removes it. |
| 39 | A presentation still waiting for the verifier stored its receipt for the new identity and opened the wallet. | Each identity has its own `WalletApp` instance. Work of the old one cannot reach the new one. |
| 40 | Verifiers received the same `X-AskMI-Session-Id` before and after the reset and could link both identities. | A new identity has a new session id. |
| 41 | After a blocked reset the activity history could be exported from the lock screen. | Export requires an unlock. |
| 42 | A second tab kept receipts, cached proof and audit log of the old identity (§7.3). | After the wipe, the other tabs are told to clear their session data and reload. |
| 43, 44 | Work ending late opened the locked wallet, also while the biometric prompt was showing. | Only startup, unlock, enrollment and reset leave a lock status. |
| 45 | If only removing the passkey link failed, old data stayed visible. | The UI state is cleared before that step. |
| 46 | A request to the old identity stayed in the URL and was picked up again by a reload, in this tab and in others. | A started wipe removes the request from the URL. |
| 47 | Two tabs on the welcome screen could both enroll. The second one replaced the passkey of the new identity. | One tab at a time checks for an identity and registers. A tab that finds one shows the lock screen. A tab does not wait for the prompt of another one, it says so and can try again. |
| 48 | Opened at a path starting with `//`, the reset stopped after the wipe: the passkey link stayed and other tabs were not told. | Removing the request from the URL works for every path. |
| 49 | A tab opened by a verifier or Connect link reloaded to the landing page after a reset. | It reloads into the wallet. |
| 50 | A tab that missed the message of case 42 (frozen, on another page, or the resetting tab was closed) kept receipts and cached proof. `sessionStorage` survives a reload, so a reload did not help. | The wipe changes a marker in `localStorage`. A tab whose own marker differs clears its session data at startup, before unlocking, when it becomes visible and when the marker changes. |
| 51 | A passkey of the old identity that remained in another authenticator unlocked the wallet of the new one. | Unlock and presence checks accept only the passkey registered for this wallet. If none is registered, no passkey is accepted. |
| 52 | After the reload that follows a reset, the wallet told its opener again that it was ready, so the opener could resend the request meant for the old identity. Going back in the browser history could bring back an older request in the URL. | Reloading or going back after a reset does not announce readiness and removes a request from the URL. This ends with the next link or opener request, which is meant for the current identity. |
| 53 | The dismissed passkey notice of the old identity stayed dismissed for the new one. | A completed wipe removes that setting. |
| 54 | If the passkey database could not be read, the wallet opened without a passkey, and a reset could report success although the passkey link remained. | The wallet shows the lock screen with unlock and reset, and the reset reports the failure. If no passkey is registered, unlocking starts the wallet again instead of accepting any passkey. |
| 55 | With a registered passkey, the wallet opened at startup without an unlock while the platform authenticator was unavailable. Not caused by the reset. | A registered passkey always means the lock screen. |
| 56 | If the start failed twice, a later try skipped the saved policy, and requests were decided with the default policy. | The wallet decides nothing until every step of the start has succeeded. A saved policy that needs no change is not written again, so a full storage does not lock the wallet. |
| 57 | A policy of an older version (`localStorage`) was lost when saving it failed once, and it survived a reset. | It is removed after it was saved, and by a wipe. |
| 58 | With WebAuthn switched off after the enrollment, a software signature unlocked the wallet. | Unlocking fails as long as a passkey is registered. |
| 59 | A reset finished in another tab reloaded a tab in the middle of its own reset, and the reason for a failure was not shown. | The tab finishes its own reset first and then checks whether another one was reported. If its own reset was blocked, the message names the other reset instead of saying that nothing was deleted. |
| 60 | If the resetting tab was closed during the wipe, no tab said that data may remain, and a tab that had started meanwhile kept what it had loaded. | The marker says that a wipe is running. Once the wallet lock is free, a tab that started meanwhile or later checks whether the wipe ended. If not, one tab says so, and the session data of every tab is cleared. |

**Remains open:**
- A tab in which the browser blocks `localStorage` or `sessionStorage` cannot detect a missed reset (case 50).
- Without Web Locks an interrupted wipe is not reported, nor if the reporting tab is closed before it shows the message (case 60).
- If the tab is closed after the wipe but before the passkey link is removed, the link stays and the next start shows the lock screen. Another reset removes it. Read from source.
- After a reset and a newer link in the same tab, going back further than that link can still show a request made to the old identity. The wallet answers it only when the user accepts it.
- All enrollments on one host use the same user handle, so an authenticator that syncs passkeys may replace the passkey of a wallet in another browser. That wallet then stays locked and can only be reset. Not reproduced.
- An update that raises the policy version replaces the rules of the user with the default rules (`normalizePolicy`). Read from source, older than #359.
- Read from source, not reproduced: registering the passkey again for an existing identity does not take the enrollment lock of case 47, so a reset in another tab can overlap with it.
- Read from source, not reproduced, and older than #359: with configured opener origins, a request from the opener starts evaluation even while the wallet UI is locked.
