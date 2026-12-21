/* global console, fetch, AbortSignal */
import process from 'node:process';
import { pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';
import { assertWalletSecurityHeaders } from '../../../src/apps/wallet-pwa/scripts/verify-headers.mjs';

const workerOrigin = 'https://askmi-live-api.askmi.workers.dev';
const walletOrigin = 'https://askmi-wallet.pages.dev/';
const policy = 'age-over-18-v1';

export async function assertPublicDemoDependencies(request = fetch) {
  const options = { cache: 'no-store', redirect: 'manual', signal: AbortSignal.timeout(10000) };
  const [worker, wallet] = await Promise.all([
    request(workerOrigin + '/health', options),
    request(walletOrigin, options),
  ]);
  assert.equal(worker.status, 200, 'Worker must respond on /health');
  const health = await worker.json();
  assert.equal(health.publicDemo?.policyId, policy, 'Live Worker is not serving the Boolean profile');
  assert.equal(health.publicDemo?.walletBaseUrl, walletOrigin, 'Unexpected live Wallet handoff origin');
  assert.equal(health.issuerKey, 'configured', 'Worker issuer key is unavailable');
  assert.equal(health.sessionStore, 'configured', 'Worker session store is unavailable');
  assert.equal(wallet.status, 200, 'Dedicated Wallet must respond with a successful status');
  assertWalletSecurityHeaders(wallet.headers, { workerApiOrigin: workerOrigin });
  assert.match(await wallet.text(), /<meta name="askmi-demo-policy" content="age-over-18-v1"/,
    'Live dedicated Wallet is not the Boolean build');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await assertPublicDemoDependencies();
  console.log('Live Worker and dedicated Wallet advertise the expected Boolean demo contract.');
}
