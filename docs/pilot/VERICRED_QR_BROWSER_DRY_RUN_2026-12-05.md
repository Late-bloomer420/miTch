# VeriCred QR browser dry run — 5 December 2026

This run used the changes proposed with this record on miTch base `50a278a415d15d9542c772ebbac24d9fbda915e9` and the companion VeriCred changes on base `9951fec4b989ad3d850af48454e6caa4feec756f`. Node 24.22.3, pnpm 10.34.9, Playwright and headless Chromium with a virtual WebAuthn authenticator. All holder records were synthetic.

The test decoded the real VeriCred offer QR and the rendered verifier QR from PNG pixels. It pasted the decoded offer into the real miTch wallet and used the decoded verifier URL for the wallet handoff. The issuer, wallet and verifier ran as separate processes. The test did not substitute a mock issuer or a verifier-side synthetic presentation. The verifier checked the signed local trust list with a configured P-256 anchor. HTTP and the development trust setting were used on loopback. A physical phone camera scan and a device-to-device deployment were outside this run.

| Case | Issuance and wallet import | Verifier result | Presentation requests |
| --- | --- | --- | --- |
| Synthetic adult | Success | `eligible: true`, UI confirmed 18+ | 1 |
| Synthetic minor | Success | `eligible: false`, UI under 18 | 1 |
| Consent declined | Success | Wallet declined before sending | 0 |

## Observed data

- The accepted requests carried `vp_token`, `state`, `presentation_submission` and padding. The only disclosed business claim was the JSON boolean `age_over_18`. Neither the disclosures nor the issuer JWT contained a name or date of birth.
- The issuer JWT exposed these technical field names: `iss`, `vct`, `iat`, `exp`, `jti`, `sub`, `cnf`, `status`, `_sd`, and `_sd_alg`. These include a credential identifier, an issuer-side pseudonym and a status reference. The test established claim minimization, with no unlinkability conclusion. The resulting cross-verifier linkability is an approved, time-boxed ADR-001 exception: [`VERICRED_PILOT_ADR001_EXCEPTION_2026-12-21.md`](VERICRED_PILOT_ADR001_EXCEPTION_2026-12-21.md).
- The verifier returned `ok`, `result`, `disclosedClaims: null`, and a consent receipt. The receipt contained `id`, `verifier`, `purpose`, `claimsShared`, `timestamp`, and `decisionId`. The app displayed eligibility.
- The wallet audit export showed `KEY_USED` with `context` and `issuer`; `POLICY_EVALUATED` with requested/authorized/denied claim names, decision and correlation IDs, reason codes, claim-layer metadata, source, verdict, and verifier DID; and `VP_SENT` with acknowledgement, context, and decision ID. The declined run had a decision event and zero `VP_SENT` entries. The exported chain verified in each browser case.
- The issuer's interop log recorded token issuance and credential issuance. The issuance detail includes `credentialIds` and `holderEmail`. Synthetic holders only. Real-person data remains prohibited until all ADR-001 exception exit criteria are satisfied, negative tests pass, issuer logging and retention policies are approved, and residual correlation risks are explicitly reviewed. Neither logging approval nor exception expiry constitutes authorization. (Condition updated 2026-12-23; see the [ADR-001 exception](VERICRED_PILOT_ADR001_EXCEPTION_2026-12-21.md).) Raw tokens, keys, QR contents and technical identifier values are omitted here.

## Repeat the test

1. Configure the VeriCred `AgeCredential` with `credential.vct` set to `https://askmi.demo/vct/vericred-age-pilot-v0`. Use disposable holders with birth dates on either side of the threshold. Start VeriCred with its hosted verifier disabled. Verify that metadata advertises the VCT and the issuer publishes its public JWKS.
2. Start the miTch verifier with `VERICRED_QR_PILOT=1`, the matching `ISSUER_BASE_URL` and `ISSUER_DID`, an operator-configured signed trust list and anchor, `VERIFIER_BASE_URL` matching the verifier origin, and exact wallet and verifier UI origins in `CORS_ALLOWED_ORIGINS`.
3. Start the wallet in its development environment with `VITE_VERICRED_PILOT_ISSUER_URL`, `VITE_VERICRED_PILOT_ISSUER_DID` and `VITE_VERICRED_PILOT_VERIFIER_URL` set to the matching origins and identity. Start the verifier UI with `VITE_VERICRED_QR_PILOT=1` and `VITE_WALLET_URL` set to the wallet origin. Configure `VITE_BACKEND_URL` if the verifier backend is served at a different origin from the default.
4. Use a fresh browser profile per case. Select **VeriCred QR Pilot** in the verifier UI and open the QR. In the wallet, import the decoded VeriCred offer and accept the verification request. Check the transmitted claim names, application result, the Wallet **Trace → Allowed → Download Signed Audit Report** export, and the issuer interop log. Run again with a fresh offer and a fresh verifier session for the minor and the consent decline.

For the physical scan, use reachable HTTPS origins with certificates the phone trusts and update the same origin settings. Real proximity device authentication remains a separate release requirement.
