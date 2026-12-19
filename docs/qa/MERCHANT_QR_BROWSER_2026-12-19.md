# QA: QR → Wallet → verifier decision → merchant receipt, 2026-12-19

This is a browser walkthrough with fictional data, not a release or compliance
sign-off. The browser path and the server-side SDK path were observed separately.

## Test surfaces

- **Public demo:** [GitHub Pages](https://late-bloomer420.github.io/miTch/#live-crypto-proof),
  [hosted Wallet PWA](https://askmi-wallet.pages.dev/) and the
  [Edge Worker health endpoint](https://askmi-live-api.askmi.workers.dev/health).
  The public `/health` response reported deploy tag
  `3f5fbfad1f1c886ab49496536ab53f74b8e146af`, not #418.
- **Closed sandbox, same repository UI:** tested #418 source
  `9d8b8830989f26f805c18caf2a451de9124aa36b`, in Linux Chromium
  158.0.8127.0 (Playwright 1.58.2), Node 24.24.0, pnpm 10.34.9.
  Frozen dependencies and hosted-mode Wallet build (`VITE_BASE_PATH=/` and
  the deployment's normal Worker issuer/TSL/Connect configuration).
  Browser requests to Pages, Wallet and the Worker were routed to loopback
  with external requests blocked; no calls to the live service in this run.
  The relay served repository HTML and the rebuilt Wallet assets, and ran the
  real bundled Worker with its SQLite-backed session Durable Object class under
  the local in-memory SQLite fixture. It did not synthesize verification
  responses. The merchant screen was a test-only checkout with a server using
  the actual `@askmi/connect/merchant` adapter and a pinned ephemeral receipt
  key; it was not a deployed merchant UI.
- Opening the decoded link in a fresh phone-sized Chromium context simulated
  the handoff from a separate desktop context. The Wallet enrolled a CDP
  virtual WebAuthn authenticator. No native wallet, physical device,
  camera, device biometrics, or production hosting/log retention was tested.

## Browser steps and independent checks

1. From the public site click **Test mit Wallet per QR starten**, or from the
   test checkout click **Wallet-QR erstellen**. In the merchant case request
   the receipt immediately; it must return `pending`.
2. Decode the QR image pixels with ZXing-C++ 3.0.0 / jsQR 1.4.0, compare the
   decoded string to the visible Wallet link, check HTTPS Wallet origin and
   the Connect request target, then open the **decoded** string, not the
   anchor, in the second context. The QR used `state`, `nonce` and
   `request_uri`; it contained no merchant secret.
3. Enroll the virtual passkey from the Wallet screen. For three profiles use
   **Get fictional test credential**, then **Accept & Prove**. For decline
   click **Decline request** before issuing anything.
4. Read the terminal public outcome and inspect the captured browser
   network response separately. Decode the disclosure fields of the normal
   SD-JWT presentation in memory; no token or value outside the test Boolean
   is retained in this report. For the merchant checkout, read the regular
   public outcome from its allowlisted site context and the receipt from the
   test checkout server independently.
5. The configured owner can read a signed receipt only on a positive
   outcome. The actual SDK verifies the signature against the pinned key
   before the checkout shows confirmation. The second test merchant reads
   `not_found` before and after the decision. For the merchant-bound runs,
   neither the Wallet response nor the public verdict contains the receipt.
   Negative and declined sessions return `terminal` rather than a receipt.

## Closed sandbox results

All eight journeys finished. All eight QR screenshots in the final sandbox
run decoded at their rendered size and matched the Wallet link.

| Fictional case | Public demo UI / status | Wallet presentation | Owner receipt in merchant flow |
| --- | --- | --- | --- |
| 18+ | `CONFIRMED` | HTTP 200; `age_over_18: true` | `ready`, SDK signature verified |
| Under 18 | `NOT_ELIGIBLE` | HTTP 403; `age_over_18: false` | `terminal`, no receipt |
| Revoked credential | `UNVERIFIABLE` | HTTP 403; Boolean present, not accepted | `terminal`, no receipt |
| Declined in Wallet | `CANCELLED` | Zero issuance requests and zero presentations; one cancel | `terminal`, no receipt |

The only substantive disclosure was the Boolean `age_over_18`. No
numeric age, date of birth or name was disclosed in the observed presentation.
This is not a claim that the protocol lacks technical identifiers.

## Public demo results

The public sweep finished all four fictional cases with the same outcomes
and Wallet-side HTTP results as above. The public deployment was not tested
for merchant receipts. In a separate positive run, a standard-size screenshot
decoded on the first attempt and the live page showed `CONFIRMED`.

**QR caveat:** In the four-case live sweep, 0/4 decoded from the
standard rendered screenshot; 4/4 required decoding the native QR
image raster with added white margin. A preceding live retest also stopped at
the minor case because neither the standard screenshot nor an enlarged
screenshot decoded. In the successful sweep, every decoded URL matched the
visible Wallet link and was used for navigation; no fallback clicked that link.
This establishes the encoded handoff and functional flow, not reliable
camera scanning at the public QR's 180-pixel display size. Check readability
on physical iPhone and Android devices before claiming camera-scan acceptance.

No deployment or merge was performed. The browser cases use the miTch demo
issuer only; they do not establish VeriCred interoperability or resolve
[miTch #400](https://github.com/Late-bloomer420/miTch/issues/400).
The [sanitized observations](MERCHANT_QR_BROWSER_2026-12-19.results.json)
do not include QR values, session IDs, credentials, proofs or receipts.
