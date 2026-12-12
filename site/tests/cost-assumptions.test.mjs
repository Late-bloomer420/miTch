import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

// Exercise the public generic-flow renderer, not a duplicate calculator.
const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const start = html.indexOf('    const COSTS =');
const end = html.indexOf('    // ─── Revocation', start);
assert(start >= 0 && end > start, 'public cost renderer must be available');

test('unknown deployment costs never become zero prices or savings claims', () => {
  const elements = new Map();
  const context = {
    activeScenario: null,
    document: {
      getElementById(id) {
        if (!elements.has(id)) elements.set(id, { style: {}, innerHTML: '' });
        return elements.get(id);
      },
    },
  };
  vm.createContext(context);
  vm.runInContext(html.slice(start, end), context);

  for (const phase of ['issuance', 'verification']) {
    vm.runInContext(`renderCosts('${phase}')`, context);
    const rows = elements.get('cost-AskMI').innerHTML.split('</li>');
    for (const label of ['PII Storage', 'Data Breach Risk']) {
      const row = rows.find((value) => value.includes(`<span>${label}</span>`));
      assert(row?.includes('Unknown'), `${phase}: ${label} must be unknown`);
      assert(!row.includes('€0.000'), `${phase}: ${label} is not a zero cost`);
    }
    const summary = elements.get('cost-savings').innerHTML;
    assert(summary.includes('Total cost and savings: unknown'));
    assert(!/\d+%/.test(summary), 'incomplete input must not yield percentage savings');
    assert(!summary.includes('Users/Jahr'), 'no annual savings extrapolation');
    assert(!summary.includes('NaN'), 'known subtotal remains numeric');
    assert(elements.get('cost-AskMI-total').innerHTML.includes('unknown costs'));
  }
});

test('complete embedded script remains syntactically valid', () => {
  const first = html.indexOf('<script>');
  const last = html.lastIndexOf('</script>');
  assert(first >= 0 && last > first);
  new vm.Script(html.slice(first + '<script>'.length, last));
});

test('every selectable scenario preserves unknown exposure and suppresses savings', () => {
  const elements = new Map();
  const context = { activeScenario: null, document: { getElementById(id) {
    if (!elements.has(id)) elements.set(id, { style: {}, innerHTML: '' });
    return elements.get(id);
  } } };
  vm.createContext(context);
  const from = html.indexOf('    const SCENARIOS =');
  const to = html.indexOf('    let activeScenario =', from);
  assert(from >= 0 && to > from);
  vm.runInContext(html.slice(from, to), context);
  vm.runInContext(html.slice(start, end), context);
  const keys = vm.runInContext('Object.keys(SCENARIOS)', context);
  assert(keys.length >= 5);
  for (const key of keys) {
    context.activeScenario = key;
    vm.runInContext("renderCosts('verification')", context);
    const summary = elements.get('cost-savings').innerHTML;
    assert(summary.includes('Total cost and savings: unknown'), key);
    assert(!/\d+%/.test(summary), key);
    assert(elements.get('cost-AskMI').innerHTML.includes('Unknown'), key);
    assert(elements.get('cost-AskMI-total').innerHTML.includes('unknown costs'), key);
  }
});

test('annual TCO excludes missing storage/risk from claims of total savings', () => {
  const elements = new Map();
  const context = { document: { getElementById(id) {
    if (!elements.has(id)) elements.set(id, { value: '100000', textContent: '', innerHTML: '' });
    return elements.get(id);
  } } };
  vm.createContext(context);
  const from = html.indexOf('    function updateTCO()');
  const to = html.indexOf('    const tcoSlider =', from);
  assert(from >= 0 && to > from);
  vm.runInContext(html.slice(from, to), context);
  vm.runInContext('updateTCO()', context);
  assert(elements.get('tco-savings').textContent.includes('Unknown'));
  assert(!/\d+%/.test(elements.get('tco-savings').textContent));
  assert(!/€\s*0/.test(elements.get('tco-savings').textContent));
});

test('hospital and deletion comparison do not promise universal erasure', () => {
  for (const claim of ['Data cryptographically deleted', 'permanently unreadable',
    'Crypto-Shredding = Löschbeweis', '>Nirgends</div>', '>Unmöglich</div>',
    'All data forgotten', '🗑 deleted', '❌ no — shredded',
    'Raw data is shredded', 'Everything else is cryptographically destroyed']) assert(!html.includes(claim), claim);
});

test('interactive break-glass and breach descriptions retain deployment uncertainty', async () => {
  const elements = new Map();
  const context = { delay: async () => {}, document: { getElementById(id) {
    if (!elements.has(id)) elements.set(id, { textContent: '', innerHTML: '', style: {} });
    return elements.get(id);
  } } };
  vm.createContext(context);
  const begin = html.indexOf('    async function ucRunBreakGlass()');
  const finish = html.indexOf('    function ucFlagVendor', begin);
  assert(begin >= 0 && finish > begin);
  vm.runInContext(html.slice(begin, finish), context);
  await vm.runInContext('ucRunBreakGlass()', context);
  const log = [...elements.values()].map(e => e.innerHTML).join(' ');
  assert(log.includes('depend on deployment and authorization'));
  assert(!log.includes('permanent in the audit trail'));
  const from = html.indexOf('    const AskMIBreachEvents =');
  const to = html.indexOf('    async function playBreachAnimation()', from);
  assert(from >= 0 && to > from);
  vm.runInContext(html.slice(from, to), context);
  const events = vm.runInContext('AskMIBreachEvents.map(e => e.desc).join(" ")', context);
  assert(events.includes('unbekannt'));
  for (const claim of ['Kosten: € 0', 'Keine PII gespeichert', 'Keine Meldepflicht',
    'Kein Bußgeld-Risiko', 'Kein Reputationsschaden']) assert(!events.includes(claim), claim);
});


test('scenario metadata and audit labels do not claim global unlinkability or real shredding', () => {
  for (const claim of ['no cross-verifier tracking is possible', 'not linkable to other services',
    'no linkability', 'no continuous fingerprinting is possible',
    'IVB never learns which university', 'Both are structurally blocked',
    '[BLOCKED by policy]', '[BLOCKED — tracking]',
    'No profiling possible', 'Control exactly what leaves your wallet at every transaction',
    'Every transaction that touches your wallet is logged', 'STRUCTURAL IMPOSSIBILITY', '[structurally impossible]',
    'Logging elevated access to immutable audit chain',
    'can_identify_user:</span> <span class="vf">false</span>',
    'can_infer_claims:</span> <span class="vf">false</span>',
    "addAudit('crypto_shred'", "addAudit('session_key_shredded'"]) assert(!html.includes(claim), claim);
  assert(html.includes("addAudit('cleanup_illustrated'"));
  assert(html.includes("addAudit('session_cleanup_illustrated'"));
});

const liveSection = html.slice(html.indexOf('id="live-crypto-proof"'), html.indexOf('<!-- ══ SECTION A:'));
const liveStart = html.indexOf('    async function runLiveCryptoProof(');
const liveEnd = html.indexOf('\n    }', liveStart) + '\n    }'.length;
assert(liveStart >= 0 && liveEnd > liveStart, 'live proof runner must be available');

test('public browser demo presents only fictional scenarios and identifies the data boundary', () => {
  assert.match(liveSection, /Cloudflare demo issuer uses a preset birth date/);
  assert.match(liveSection, /verifier receives the test credential's numeric age/);
  assert.match(liveSection, /not a national eID or an official age check/);
  assert.doesNotMatch(liveSection, /<input[^>]*type="date"|Your Birth Date|live-dob-input/);
  assert.deepEqual([...liveSection.matchAll(/runLiveCryptoProof\('([^']+)'\)/g)].map(m => m[1]),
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
  vm.runInContext(html.slice(liveStart, liveEnd), context);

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
