// Usage: pnpm install --frozen-lockfile; pnpm build; pnpm exec playwright install chromium
// node scripts/browser-stored-sdjwt-acceptance.mjs
// Test-only, localhost; never points to production. No personal data or raw tokens in stdout.
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { chromium } from 'playwright';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const url = 'http://127.0.0.1:5189/browser-probes/stored-sdjwt.html';
const origin = new URL(url).origin;
const appDir = fileURLToPath(new URL('../src/apps/wallet-pwa/', import.meta.url));
const server = spawn(process.execPath, [path.join(appDir, 'node_modules/vite/bin/vite.js'), '--host', '127.0.0.1', '--port', '5189', '--strictPort'], {
  cwd: appDir, env: { ...process.env, ASKMI_DEV_HTTPS: '0' }, stdio: 'ignore',
});
let browser;
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
const timeout = async (probe, label, ms = 10000) => {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await probe()) return; await wait(50); }
  throw new Error('Timeout: ' + label);
};
const emit = (label, result) => console.log(JSON.stringify({ label, result }));

try {
  emit('runtime', {
    revision: execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
    node: process.version,
    browser: 'chromium',
  });
  await timeout(async () => {
    if (server.exitCode !== null) throw new Error('Local Vite exited before readiness');
    try {
      const response = await fetch(url);
      return response.ok && (await response.text()).includes('Synthetic stored SD-JWT browser acceptance');
    } catch { return false; }
  }, 'local Vite', 30000);
  browser = await chromium.launch();
  emit('browser-version', browser.version());
  const context = await browser.newContext({ serviceWorkers: 'block' });
  const external = [];
  await context.route('**/*', route => {
    if (new URL(route.request().url()).origin === origin) return route.continue();
    external.push(new URL(route.request().url()).origin);
    return route.abort();
  });
  const a = await context.newPage();
  const b = await context.newPage();
  const call = (page, method, ...args) => page.evaluate(({ method, args }) => window.sdjwtProbe[method](...args), { method, args });
  const load = async page => {
    await page.goto(url);
    await page.waitForFunction(() => !!window.sdjwtProbe);
    const native = await call(page, 'native');
    assert.equal(native.secureContext, true);
    assert.equal(native.indexedDB, true);
    assert.equal(native.webLocks, true);
    assert.equal(native.subtle, true);
    await call(page, 'initialize');
    return native;
  };
  const natives = [await load(a), await load(b)];
  assert.equal(natives[0].database, natives[1].database);
  emit('native browser primitives across same-origin independent pages', natives);
  const release = result => {
    assert.equal(result.released, true);
    assert.equal(result.allowedOnly, true);
    assert.equal(result.keyBoundShape, true);
    assert.equal(result.rawAbsent, true);
    assert.equal(result.noFalseDelivery, true);
  };
  const spent = async (page, id) => assert.deepEqual(await call(page, 'state', id), { consumed: true, storedProofReadable: false });
  const unspent = async (page, id) => assert.deepEqual(await call(page, 'state', id), { consumed: false, storedProofReadable: true });

  for (let i = 0; i < 5; i++) {
    const id = 'synthetic-race-' + i;
    await call(a, 'fixture', id);
    await call(a, 'hold');
    const left = call(a, 'present', id, 'left-' + i);
    const right = call(b, 'present', id, 'right-' + i);
    try {
      await timeout(async () => await call(a, 'pending') === 2, 'both independent pages waiting after record read', 3500);
    } finally { await call(a, 'unlock'); }
    const outcomes = await Promise.all([left, right]);
    assert.equal(outcomes.filter(r => r.released).length, 1);
    release(outcomes.find(r => r.released));
    const loser = outcomes.find(r => !r.released);
    assert.equal(loser.noFalseDelivery, true);
    assert.equal(loser.rawAbsent, true);
    assert.equal(loser.error, null);
    await spent(a, id);
    await spent(b, id);
    emit('cross-tab race ' + i, { releases: 1, durableTombstone: true, privateMaterialUnavailable: true, allowedOnly: true, noFalseDelivery: true, rawAbsent: true });
  }
  await load(b);
  await spent(b, 'synthetic-race-0');
  assert.equal((await call(b, 'present', 'synthetic-race-0', 'reload')).released, false);
  emit('reload tombstone', 'PASS');

  await call(a, 'fixture', 'synthetic-expiry');
  await call(a, 'hold');
  const expiry = call(b, 'present', 'synthetic-expiry', 'expiry', 1000);
  try {
    await timeout(async () => await call(a, 'pending') === 1, 'queued expiry', 800);
    await wait(1200);
  } finally { await call(a, 'unlock'); }
  const expired = await expiry;
  assert.equal(expired.released, false);
  assert.equal(expired.error, null);
  assert.equal(expired.noFalseDelivery, true);
  await unspent(b, 'synthetic-expiry');
  emit('authorization expiry while genuinely queued', 'PASS');

  await call(a, 'fixture', 'synthetic-lock-timeout');
  await call(a, 'hold');
  const blocked = call(b, 'present', 'synthetic-lock-timeout', 'lock-timeout');
  try {
    await timeout(async () => await call(a, 'pending') === 1, 'queued lock timeout', 3500);
    const timeoutResult = await blocked;
    assert.equal(timeoutResult.released, false);
    assert.equal(timeoutResult.error, 'AbortError');
  } finally { await call(a, 'unlock'); }
  await unspent(b, 'synthetic-lock-timeout');
  release(await call(b, 'present', 'synthetic-lock-timeout', 'lock-retry'));
  await spent(b, 'synthetic-lock-timeout');
  emit('real lock timeout denies; explicit retry is safe', 'PASS');

  await call(a, 'fixture', 'synthetic-reusable', false);
  release(await call(a, 'present', 'synthetic-reusable', 'reuse-1'));
  release(await call(b, 'present', 'synthetic-reusable', 'reuse-2'));
  await unspent(b, 'synthetic-reusable');
  emit('reusable control', 'PASS');

  // Native APIs are used above; this isolated override tests the fail-closed feature-detection branch.
  await call(a, 'fixture', 'synthetic-no-lock');
  await b.evaluate(() => Object.defineProperty(navigator, 'locks', { value: undefined, configurable: true }));
  assert.equal((await call(b, 'present', 'synthetic-no-lock', 'no-lock')).released, false);
  await unspent(b, 'synthetic-no-lock');
  emit('simulated unavailable Web Locks', 'PASS');
  assert.deepEqual(external, [], 'Browser attempted a non-local HTTP request');
  emit('external HTTP requests', 0);
  emit('scoped result', 'PASS — native browser WalletService/storage only; no real verifier, WebAuthn, UI, camera or deployment evidence');
} catch (error) {
  console.error(error instanceof Error ? error.message : 'Unknown error');
  process.exitCode = 1;
} finally {
  await browser?.close();
  if (server.exitCode === null) {
    server.kill('SIGTERM');
    await Promise.race([once(server, 'exit'), wait(2000)]);
  }
}
