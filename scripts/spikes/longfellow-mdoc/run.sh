#!/usr/bin/env bash
# Invoke the test-only prover and verifier in separate processes.
set -euo pipefail
umask 077
upstream=${1:?pass the pinned upstream source directory}
binary=${2:?pass the compiled lfzk-native executable}
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
hash=$("$binary" circuit-id)
circuit="$upstream/lib/circuits/mdoc/circuits/$hash"
expected=9016d173d8a579a104591b85826798bfbb03eafa7b376ad18c5344eab3a92769
actual=$(sha256sum "$circuit")
[[ "${actual%% *}" == "$expected" ]] || { echo 'Unexpected circuit bytes' >&2; exit 2; }
python3 "$(dirname "$0")/synthetic.py" "$scratch/fixture"
f="$scratch/fixture"
reject() {
  local name=${1:?} rc
  shift
  if "$@"; then printf 'FAIL: %s accepted\n' "$name" >&2; exit 1
  else rc=$?
    [[ "$rc" == 1 ]] || { printf 'FAIL: %s did not reach verification (%s)\n' "$name" "$rc" >&2; exit 1; }
    printf 'PASS: %s rejected\n' "$name"
  fi
}
"$binary" prove "$circuit" "$f/a.cbor" "$f/issuer.txt" true "$scratch/adult.proof" "$f/adult.cbor"
"$binary" verify "$circuit" "$f/a.cbor" "$f/issuer.txt" true "$scratch/adult.proof"
printf 'PASS: adult on original transcript\n'
reject "adult proof on different transcript" "$binary" verify "$circuit" "$f/b.cbor" "$f/issuer.txt" true "$scratch/adult.proof"
reject "adult proof with unrelated issuer key" "$binary" verify "$circuit" "$f/a.cbor" "$f/other-issuer.txt" true "$scratch/adult.proof"
"$binary" prove "$circuit" "$f/a.cbor" "$f/issuer.txt" false "$scratch/minor.proof" "$f/minor.cbor"
"$binary" verify "$circuit" "$f/a.cbor" "$f/issuer.txt" false "$scratch/minor.proof"
printf 'PASS: minor on original transcript (false statement)\n'
reject "minor proof presented as true" "$binary" verify "$circuit" "$f/a.cbor" "$f/issuer.txt" true "$scratch/minor.proof"
head -c 10000 "$scratch/adult.proof" > "$scratch/truncated.proof"
rc=0
"$binary" verify "$circuit" "$f/a.cbor" "$f/issuer.txt" true "$scratch/truncated.proof" || rc=$?
[[ "$rc" == 2 ]] || { printf 'FAIL: truncated proof not reported as unusable input (%s)\n' "$rc" >&2; exit 1; }
printf 'PASS: truncated proof reported as unusable input, not as a rejection\n'
