import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const section = html.slice(html.indexOf('id="live-crypto-proof"'), html.indexOf('<!-- ══ SECTION A:'));
const start = html.indexOf('    async function runLiveCryptoProof(');
const end = html.indexOf('\n    }', start) + '\n    }'.length;
assert(start >= 0 && end > start, 'live proof runner must be available');

test('public browser demo presents only fictional scenarios and identifies the data boundary', () => {
  assert.match(section, /Cloudflare demo issuer uses a preset birth date/);
  assert.match(section, /verifier receives the test credential's numeric age/);
  assert.match(section, /not a national eID or an official age check/);
  assert.doesNotMatch(section, /<input[^>]*type="date"|Your Birth Date|live-dob-input/);
  assert.deepEqual([...section.matchAll(/runLiveCryptoProof\('([^']+)'\)/g)].map(m => m[1]),
    ['adult', 'minor', 'revoked', 'cancel']);
});

test('direct browser route sends preset names only; old custom mode and cancelled flow do not issue', async () => {
  const calls = [];
  const context = {
    LIVE_API_BASE: 'https://fixture.invalid',
    crypto: { subtle: {
      async generateKey() { return { publicKey: {}, privateKey: {} }; },
      async exportKey() { return { kty: 'EC' }; },
    } },
    document: { getElementById() { return { style: {}, textContent: '' }; } },
    renderLiveSteps() {},
    renderLiveVerdict() {},
    fetch: async (url, options) => {
      calls.push({ url, body: options?.body ? JSON.parse(options.body) : undefined });
      const reply = (value) => ({ ok: true, status: 200, json: async () => value });
      if (url.endsWith('/sessions')) return reply({ sessionId: 'fixture' });
      if (url.endsWith('/request')) return reply({ authRequest: { nonce: 'fixture' } });
      if (url.endsWith('/cancel')) return reply({ outcome: 'CANCELLED' });
      if (url.endsWith('/credential')) return { ok: false, status: 400, json: async () => ({}) };
      throw new Error('Unexpected mocked route: ' + url);
    },
  };
  vm.createContext(context);
  vm.runInContext(html.slice(start, end), context);

  for (const mode of ['adult', 'minor', 'revoked']) {
    await vm.runInContext(`runLiveCryptoProof('${mode}')`, context);
    assert.deepEqual(calls.at(-1), {
      url: 'https://fixture.invalid/credential',
      body: { proof: { jwk: { kty: 'EC' } }, profile: mode },
    });
  }
  calls.length = 0;
  await vm.runInContext("runLiveCryptoProof('custom')", context);
  assert.equal(calls.length, 0);
  await vm.runInContext("runLiveCryptoProof('cancel')", context);
  assert.equal(calls.at(-1).url, 'https://fixture.invalid/askmi/connect/sessions/fixture/cancel');
  assert(!calls.some(({url}) => url.endsWith('/credential')));
});
