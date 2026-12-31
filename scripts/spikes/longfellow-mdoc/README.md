# Longfellow mdoc feasibility spike (offline, not production)

Related: [ADR #360](https://github.com/Late-bloomer420/miTch/pull/360).
The public SD-JWT demo and [its decision record](../../../docs/03-architecture/decisions/DECISION_008_Public_Demo_Age_Threshold.md)
are unchanged. This harness has no network or production import, and is not
part of the standard build. It is not a second issuer or a fallback path.

## Run on Linux

Requires Bash, Git, a C++20 compiler, OpenSSL and zstd development headers,
and Python 3.12 with the following isolated **test-only** packages:

```sh
python3 -m venv /tmp/mitch-lfzk-venv
source /tmp/mitch-lfzk-venv/bin/activate
pip install 'cbor2==5.8.0' 'cryptography==50.0.0'
git clone --depth 1 --branch v0.9 https://github.com/longfellow-zk/longfellow-zk.git /tmp/lfzk-upstream
bash scripts/spikes/longfellow-mdoc/build.sh /tmp/lfzk-upstream /tmp/mitch-lfzk-build
bash scripts/spikes/longfellow-mdoc/run.sh /tmp/lfzk-upstream /tmp/mitch-lfzk-build/lfzk-native
```

The build pins Apache-2.0 upstream commit
[`fe83ec6`](https://github.com/longfellow-zk/longfellow-zk/tree/fe83ec6c4efa5f98bc2439c8b06e5eccd153aca0)
and checks tracked files are clean. The run pins the input bytes of the upstream
one-attribute system `longfellow-libzk-v1`, circuit spec 7, by SHA-256. Neither the
upstream source, circuits, nor its sample credentials are copied into miTch.
`cbor2` (MIT) and `cryptography` (Apache-2.0 OR BSD-3-Clause) are isolated fixture
dependencies, not new wallet dependencies. Revalidate upstream revision, circuit
bytes, tests and review status together when changing the pin.

## What is actually tested

An isolated generator creates throwaway ES256 issuer/device keys and signs
fictional mdocs containing `age_over_18` plus a dummy family name. It signs
device authentication for transcript A. The verifier command receives the
proof, the expected transcript from its own side, one expected Boolean
statement, time and the issuer's public key; **it is not passed the device
response, raw issuer signature, name, or a signer private key**. All files are
local in a temporary directory, removed after the script exits. This is
ordinary temporary-file cleanup, not a physical-erasure claim.

A successful `false` proof means only that the signed claim was false. It is
never an age gate approval. The same adult proof must be refused for a different
transcript or a different issuer key; a valid minor proof must not satisfy
`true`. Failure to build, produce a proof or reach the verifier is distinct
from a cryptographic rejection: in `verify` mode the binary exits 1 only for
upstream code 5 (`MDOC_VERIFIER_GENERAL_FAILURE`) and 2 for any other error,
which a truncated proof exercises. Proof bytes and synthetic credentials are not
included in console summaries, commits or reports.

The proof does not bind the namespace. Upstream v0.9 uses `namespace_id` only to
compare requested attributes with each other; the public inputs carry the
element identifier and value, and docType enters through the transcript hash. A
verifier build expecting a different namespace accepted the same proof (local
probe, 2026-12-31). A verifier must not treat the namespace as proven.

This directly exercises the native C API and prebuilt circuit, not iOS, WASM,
a signed government credential, revocation, wallet key storage, OID4VP/DC API
interop, a spent-session store, or cross-verifier unlinkability. The test
trust pin is a synthetic public key and the fixture transcript is deliberately
local, not a claim of EU conformance. See the [EU age verification ZK annex](https://github.com/eu-digital-identity-wallet/av-doc-technical-specification/blob/main/docs/annexes/annex-B/annex-B-zkp.md).
