# Synthetic hospitality age check over loopback HTTPS, 6 December 2026

| Tested component | Revision |
| --- | --- |
| miTch wallet, verifier and Status List checker | [`5e16516506037ce42c54a5ce003ec73922799bf2`](https://github.com/Late-bloomer420/miTch/commit/5e16516506037ce42c54a5ce003ec73922799bf2) |
| VeriCred issuer | [`d742e37ed9ddf556ea59e5e5829c79a5a54acd37`](https://github.com/askmi-dev/vericred/commit/d742e37ed9ddf556ea59e5e5829c79a5a54acd37) |

Linux, Node 22.23.5, pnpm 10.34.9, Chromium 156.0.8078.79, Playwright and a virtual platform authenticator. Each case used a fresh browser context and synthetic holder. The issuer, wallet, verifier API and verifier UI used separate processes and loopback HTTPS origins. The HTTPS proxy forwarded to local development processes. Node trusted the disposable TLS certificate and Chromium pinned its public key. The verifier loaded an operator-signed trust list over HTTPS with the corresponding P-256 anchor and verified the issuer's JWKS and signed status.

| Synthetic case | Observed verifier UI | Presentation POSTs | Disclosed business claims |
| --- | --- | ---: | --- |
| Adult, approved | Ja | 1 | `age_over_18: true` |
| Minor, approved | Nein | 1 | `age_over_18: false` |
| Imported credential, then declined request | No decision | 0 | None sent |

For each case, the runner decoded the issuer's offer PNG and the verifier's rendered QR from screenshot pixels. It compared each decoded value with the generated URI, opened the decoded wallet URL, enrolled the test passkey and imported the decoded offer. For accepted requests it approved disclosure, waited for the verifier result, counted requests to `/oid4vp-present` and decoded every disclosure in the transmitted token. For the decline it waited for the banner to disappear and observed two further verifier polling intervals.

The verifier QR previously encoded the default wallet address even with `VITE_WALLET_URL` set. On the corrected revision both decoded origins matched their configuration. The issuer's on-disk interop log contained neither identifier field, either accepted credential's raw `jti`, nor any synthetic email. The issuer regression also exercises cleanup of legacy log details on read/write. Existing offline copies and backups have their own retention requirements.

## Revalidation

At the tested miTch revision, all 13 signed Status List tests passed. With a controlled clock, each of local cache lifetime, signed `ttl` and signed `exp` independently triggered a fetch at its boundary. An unavailable source and an expired replacement returned DENY. A fresh signed replacement returned ALLOW. This expiry evidence comes from the checker suite. The browser cases exercised live signed status on the successful presentation path.

## Repeat the browser cases

Follow the [pilot configuration](VERICRED_QR_BROWSER_DRY_RUN_2026-12-05.md#repeat-the-test) with the two revisions above and three disposable holder records. Use four distinct TLS origins. This run used `https://localhost:7443` for VeriCred, `:7444` for the verifier API, `:7445` for the wallet and `:7446` for the verifier UI. Set `ISSUER_URL` to the external issuer origin and `ISSUER_DID` to its port-encoded did:web identifier. Set `ASKMI_TSL_URL` and `ASKMI_TSL_ANCHOR_JWK` on the verifier. On the UI set `VITE_WALLET_URL` and `VITE_BACKEND_URL` to the external origins. Select **VeriCred QR Pilot**. Start each row from a fresh offer and a new verifier session. Inspect the presentation network requests, result text and the issuer log for that run.

The outstanding physical acceptance step is to repeat both handoffs with an iPhone camera on an isolated network with device-trusted HTTPS origins. This record supplies browser evidence on draft branches. Proximity DeviceAuth remains a separate release gate.
