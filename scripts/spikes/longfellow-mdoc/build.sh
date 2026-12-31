#!/usr/bin/env bash
# Build the original upstream C API and our standalone test-only harness.
set -euo pipefail
upstream=${1:?pass the upstream source directory}
out=${2:?pass a fresh scratch build directory}
pin=fe83ec6c4efa5f98bc2439c8b06e5eccd153aca0
[[ "$(git -C "$upstream" rev-parse HEAD)" == "$pin" ]] || {
  echo "Expected Longfellow upstream $pin (v0.9)" >&2; exit 2;
}
[[ -z "$(git -C "$upstream" status --porcelain --untracked-files=no)" ]] || {
  echo 'Use an unmodified tracked upstream checkout.' >&2; exit 2;
}
mkdir -p "$out"
root="$upstream/lib"
arch=()
case "$(uname -m)" in
  x86_64) arch=(-mpclmul);;
  aarch64|arm64) arch=(-march=armv8-a+crypto);;
esac
files=(circuits/mdoc/mdoc_zk.cc circuits/mdoc/mdoc_decompress.cc circuits/mdoc/zk_spec.cc
       circuits/sha/flatsha256_witness.cc circuits/sha/sha256_constants.cc
       ec/p256.cc ec/p256k1.cc algebra/nat.cc algebra/crt.cc util/log.cc util/crypto.cc)
paths=()
for f in "${files[@]}"; do paths+=("$root/$f"); done
"${CXX:-c++}" -std=c++20 -O2 -DNDEBUG "${arch[@]}" -I"$root" \
  "$(dirname "$0")/native.cc" "${paths[@]}" -lcrypto -lzstd -pthread -o "$out/lfzk-native"
