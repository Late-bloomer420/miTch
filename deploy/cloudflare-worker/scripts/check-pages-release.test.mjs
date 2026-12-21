/* global URL, Response */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { assertPublicDemoDependencies } from './check-pages-release.mjs';
import { parsePagesHeadersFile } from '../../../src/apps/wallet-pwa/scripts/verify-headers.mjs';

const headers = parsePagesHeadersFile(readFileSync(new URL(
  '../../../src/apps/wallet-pwa/public/_headers', import.meta.url
), 'utf8')).get('/*');
const html = readFileSync(new URL('../../../src/apps/wallet-pwa/index.html', import.meta.url), 'utf8');
const health = {
  publicDemo: { policyId: 'age-over-18-v1', walletBaseUrl: 'https://askmi-wallet.pages.dev/' },
  issuerKey: 'configured',
  sessionStore: 'configured',
};
function fixtures({ worker = health, page = html, walletHeaders = headers } = {}) {
  return async (url) => url.endsWith('/health')
    ? Response.json(worker)
    : new Response(page, { status: 200, headers: walletHeaders });
}
test('allows Pages publication with the Boolean worker and hardened Boolean wallet', async () => {
  await assertPublicDemoDependencies(fixtures());
});
test('holds Pages when a reachable Worker lacks the Boolean contract or routes to a different wallet', async () => {
  await assert.rejects(assertPublicDemoDependencies(fixtures({ worker: {} })), /Boolean profile/);
  await assert.rejects(assertPublicDemoDependencies(fixtures({ worker: {
    ...health, publicDemo: { ...health.publicDemo, walletBaseUrl: 'https://other.invalid/' },
  } })), /handoff origin/);
});
test('holds Pages when a reachable wallet has stale content or missing security headers', async () => {
  await assert.rejects(assertPublicDemoDependencies(fixtures({ page: '<html></html>' })), /Boolean build/);
  await assert.rejects(assertPublicDemoDependencies(fixtures({ walletHeaders: {} })), /Missing Content-Security-Policy header/);
});
