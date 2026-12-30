# Longfellow mdoc harness: re-run before and after the review cleanup (2026-12-30)

Follow-up to the unchanged [2026-12-13 record](LONGFELLOW_MDOC_NATIVE_2026-12-13.md).
It covers one question: did the cleanup in
[#434](https://github.com/Late-bloomer420/miTch/pull/434) change the harness
results? It adds no new claim about security, unlinkability or any product.

| | |
|---|---|
| Before | `046b69c` (head of #407) |
| After | `416b884` (harness code of #434; the later commit adds only this record) |
| Upstream | Longfellow v0.9 `fe83ec6c4efa5f98bc2439c8b06e5eccd153aca0`, unmodified |
| Environment | Linux x86_64 cloud container, GCC 13.3.0, OpenSSL 3.0.13, libzstd 1.5.5, Python 3.13.18, cbor2 5.8.0, cryptography 50.0.0 |
| Commands | `build.sh`, then `run.sh`, each on a `git archive` export of the revision |

Python 3.13 differs from the 3.12 named in the harness README. Fixtures and keys
are generated anew on every run and proofs are randomized, so byte sizes differ
between runs. The output below is the complete console output of `run.sh`,
followed by its exit code. It was recorded by the author of the change; CI does
not run this harness.

## Before: `046b69c`

```text
prove code=0 bytes=361108
verify code=0
PASS: adult on original transcript
verify code=5
PASS: adult proof on different transcript rejected
verify code=5
PASS: adult proof with unrelated issuer key rejected
prove code=0 bytes=360276
verify code=0
PASS: minor on original transcript (false statement)
verify code=5
PASS: minor proof presented as true rejected
exit=0
```

## After: `416b884`

```text
prove code=0 bytes=360884
verify code=0
PASS: adult on original transcript
verify code=5
PASS: adult proof on different transcript rejected
verify code=5
PASS: adult proof with unrelated issuer key rejected
prove code=0 bytes=360692
verify code=0
PASS: minor on original transcript (false statement)
verify code=5
PASS: minor proof presented as true rejected
exit=0
```

In both runs the two matching proofs verified and the three mismatches were
refused with upstream code 5 (`MDOC_VERIFIER_GENERAL_FAILURE`).
