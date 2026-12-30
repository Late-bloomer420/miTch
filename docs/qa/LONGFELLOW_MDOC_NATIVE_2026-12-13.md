# Longfellow mdoc feasibility: native proof round trip (2026-12-13)

Scope: isolated research harness, not a feature or release acceptance. miTch
base `3f5fbfad1f1c886ab49496536ab53f74b8e146af`; exact experiment head in the
PR. Upstream Longfellow v0.9 `fe83ec6c4efa5f98bc2439c8b06e5eccd153aca0`
(Apache-2.0), spec 7, one attribute. Linux x86_64, GCC 14.2.0, OpenSSL 3.5.10,
Python 3.12.16 with cbor2 5.8.0 and cryptography 50.0.0. No upstream identifiers,
proofs, test credential contents, or private keys included in this report.

## What ran

- [Build and run commands](../../scripts/spikes/longfellow-mdoc/README.md#run-on-linux).
  Built the upstream C API into a standalone test binary. OpenSSL deprecated
  SHA256-call warnings from upstream were not build errors.
- Generated fresh synthetic issuer and device keys, two synthetic mdocs and two
  different challenge transcripts. Passed the signed device response only to the
  native prover. An independent invocation of the native verifier received only
  the proof, expected Boolean statement and associated public inputs.
- One recorded run completed in 13.4 seconds wall time for the complete harness,
  not a phone measurement. The adult proof was 360,084 bytes; the minor proof was
  361,108 bytes. These are sample sizes, not fixed limits.

| Check | Result |
|---|---|
| Proof for signed `true`, original transcript and expected issuer key | Verified |
| Same proof with a different transcript | Rejected |
| Same proof with an unrelated issuer key | Rejected |
| Proof for signed `false`, original transcript and expected issuer key | Verified as false, not an approval |
| Same minor proof verified against expected `true` | Rejected |

## Re-run after review cleanup (2026-12-30)

Constants and comments in the harness were cleaned up: `run.sh` now reads the
circuit id from the compiled binary. All five checks above gave the same result
before (`046b69c`) and after the change. Same upstream pin and Python packages;
Linux x86_64, GCC 13.3.0, OpenSSL 3.0.13, Python 3.13.18. The circuit file is
still pinned by SHA-256. No new claim beyond the 2026-12-13 record.

## Next evidence

One successful native round trip does not resolve the key question in
[ADR #360](https://github.com/Late-bloomer420/miTch/pull/360): can the holder
generate the proof locally on the intended iPhone path? Next, choose a pinned
Apache-2.0 prover build or an official compatible wallet, use the actual EU
OpenID4VP/Digital Credentials API request binding rather than the local fixture
transcript, and measure latency, peak memory and bytes on the iPhone. The
verifier must use its own session challenge and a reviewed issuer trust path,
and fail closed if the profile is unavailable. Do not silently downgrade.
The separate SD-JWT lifecycle in [#171](https://github.com/Late-bloomer420/miTch/issues/171)
is not changed or closed. The public demo is not changed.
