#!/usr/bin/env bash
# Run only against the temporary Compose project and its synthetic HTTPS fixture.
set -euo pipefail
base=$(cd "$(dirname "$0")/.." && pwd)
scratch=$(mktemp -d)
project="askmi-drill-${RANDOM}-$$"
dc=(docker compose --project-name "$project" -f "$scratch/compose.yaml" -f "$scratch/drill.yaml")
cleanup() {
  "${dc[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf -- "$scratch"
}
trap cleanup EXIT
mkdir -p "$scratch/local" "$scratch/fixture" "$scratch/build"
cp "$base"/{compose.yaml,prometheus.yml,alertmanager.yml,alerts.yml} "$scratch/"
cp "$base/test/"{fixture.mjs,package.json,package-lock.json,Dockerfile} "$scratch/build/"
cp "$base/../dist/worker.js" "$scratch/fixture/"
cd "$scratch"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=fixture' \
  -addext 'subjectAltName=DNS:fixture' -keyout fixture/tls.key -out fixture/tls.crt 2>/dev/null
node --input-type=module <<'JS'
import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
writeFileSync('fixture/drill-key.json', JSON.stringify(privateKey.export({ format: 'jwk' })), { mode: 0o600 });
const { x, y } = publicKey.export({ format: 'jwk' });
writeFileSync('local/operator.json', JSON.stringify({
  origin: 'https://fixture:8443', expectedService: 'askmi-live-api', instance: 'drill',
  publicKey: { kid: 'key-2026-12', x, y },
}));
JS
node "$base/configure.mjs"
cp fixture/tls.crt local/generated/
node --input-type=module <<'JS'
import { readFileSync, writeFileSync } from 'node:fs';
const path = 'local/generated/blackbox.yml';
const config = JSON.parse(readFileSync(path));
for (const mod of Object.values(config.modules)) mod.http.tls_config = { ca_file: '/config/tls.crt' };
writeFileSync(path, JSON.stringify(config));
JS
printf '%s\n' http://fixture:8080/alert > local/receiver.url
printf '%s\n' http://fixture:8080/heartbeat > local/heartbeat.url
# Use a private project network; publish only the dummy receiver on a random loopback port.
cat > drill.yaml <<'YAML'
services:
  fixture:
    build: ./build
    volumes: ["./fixture:/fixture:ro"]
    ports: ["127.0.0.1::8080"]
  prometheus:
    ports: !override ["127.0.0.1::9090"]
YAML
"${dc[@]}" config --quiet
"${dc[@]}" up -d
receiver="http://$("${dc[@]}" port fixture 8080)"
prom="http://$("${dc[@]}" port prometheus 9090)"
wait_for() {
  local limit=$1 description=$2 start=$SECONDS
  shift 2
  until "$@"; do
    if (( SECONDS - start >= limit )); then echo "Timed out: $description" >&2; return 1; fi
    sleep 2
  done
  echo "PASS: $description ($((SECONDS - start))s)"
}
event() { curl -fsS "$receiver/events" | jq -e --arg name "$1" 'index($name) != null' >/dev/null; }
probe() {
  curl -fsSG "$prom/api/v1/query" --data-urlencode "query=probe_success{check=\"$1\"}" |
    jq -e --arg value "$2" '.data.result | length == 1 and .[0].value[1] == $value' >/dev/null
}
mode() { curl -fsS -X POST "$receiver/mode/$1"; }

wait_for 120 'independent receiver got heartbeat' event heartbeat
wait_for 90 'baseline health' probe health 1
wait_for 90 'baseline public key' probe jwks 1
mode wrong-key
wait_for 85 'wrong coordinates with same kid fail readiness' probe jwks 0
probe health 1
mode wrong-service
wait_for 300 'operator receiver got outage on HTTP 200 with wrong service' event WorkerProbeFailed/health/firing
probe jwks 1
mode healthy
wait_for 100 'operator receiver got recovery' event WorkerProbeFailed/health/resolved
"${dc[@]}" stop prometheus blackbox alertmanager
wait_for 115 'independent watcher detected missing monitor' event monitor-missing
"${dc[@]}" start prometheus blackbox alertmanager
wait_for 120 'watcher received recovery heartbeat' event monitor-restored
