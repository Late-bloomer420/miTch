# Longfellow mdoc harness: re-run before and after the review cleanup (2026-12-30)

Follow-up to the unchanged [2026-12-13 record](LONGFELLOW_MDOC_NATIVE_2026-12-13.md).
It covers one question: did the cleanup in
[#434](https://github.com/Late-bloomer420/miTch/pull/434) change the harness
results? It adds no new claim about security, unlinkability or any product.

| | |
|---|---|
| Before | `046b69c` (head of #407) |
| After | `416b884` (first cleanup state of #434) and `920719f` (corrected exit codes, see the last section) |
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

## Correction: `920719f`

Up to `416b884` the harness returned exit code 1 for every verifier error, so
`run.sh` would have printed "rejected" for a proof that was never checked. The
results above are not affected: each refusal shows code 5 and used a complete
proof that verifies with its matching inputs. Since `920719f` only code 5
counts as a rejection, and a proof cut to 10,000 bytes must exit 2.

```text
prove code=0 bytes=360660
verify code=0
PASS: adult on original transcript
verify code=5
PASS: adult proof on different transcript rejected
verify code=5
PASS: adult proof with unrelated issuer key rejected
prove code=0 bytes=360500
verify code=0
PASS: minor on original transcript (false statement)
verify code=5
PASS: minor proof presented as true rejected
verify code=8
PASS: truncated proof reported as unusable input, not as a rejection
exit=0
```

Counter-check: the `920719f` script run against the `416b884` binary ends with

```text
verify code=8
FAIL: truncated proof not reported as unusable input (1)
exit=1
```
