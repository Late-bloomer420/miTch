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
  assert.match(liveSection, /fiktive Testdaten/);
  assert.match(liveSection, /einzige Altersangabe das signierte Ja oder Nein/);
  assert.match(liveSection, /Kein amtlicher ID-Austria- oder EUDI-Nachweis, kein Zero-Knowledge-Beweis/);
  assert.match(liveSection, /Technische Kennungen und Netzwerkdaten sind davon nicht erfasst/);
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
    publicDemoTestReport() {},
    liveTourExplanation() {},
    fetch: async (url, options) => {
      calls.push({ url, body: options?.body ? JSON.parse(options.body) : undefined });
      const reply = (value) => ({ ok: true, status: 200, json: async () => value });
      if (url.endsWith('/sessions')) return reply({ sessionId: 'fixture', policy: { id: 'age-over-18-v1' } });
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
    assert.deepEqual(calls.find(({url}) => url.endsWith('/sessions')).body, { policyId: 'age-over-18-v1' });
    assert.deepEqual(calls.at(-1), {
      url: 'https://fixture.invalid/credential',
      body: { proof: { jwk: { kty: 'EC' } }, profile: mode, policyId: 'age-over-18-v1' },
    });
  }
  calls.length = 0;
  await vm.runInContext("runLiveCryptoProof('custom')", context);
  assert.equal(calls.length, 0);
  await vm.runInContext("runLiveCryptoProof('cancel')", context);
  assert.equal(calls.at(-1).url, 'https://fixture.invalid/askmi/connect/sessions/fixture/cancel');
  assert(!calls.some(({url}) => url.endsWith('/credential')));
});

test('only the dedicated wallet origin root can become a QR target', () => {
  const start = html.indexOf('    function sanitizeWalletHandoffUrl(');
  const end = html.indexOf('\n    }', start) + '\n    }'.length;
  const parse = vm.runInNewContext(html.slice(start, end) + '; sanitizeWalletHandoffUrl', { URL });
  const u = new URL(parse('https://askmi-wallet.pages.dev/?state=fixture&nonce=test'));
  assert.equal(u.origin, 'https://askmi-wallet.pages.dev');
  assert.equal(u.pathname, '/');
  assert.equal(u.searchParams.get('state'), 'fixture');
  for (const target of [
    'https://late-bloomer420.github.io/miTch/wallet',
    'https://late-bloomer420.github.io/miTch/wallet/',
    'https://late-bloomer420.github.io/other/wallet/',
    'https://askmi-wallet.pages.dev/other',
    'https://askmi-wallet.pages.dev.example.org/',
    'https://user@askmi-wallet.pages.dev/',
    'http://askmi-wallet.pages.dev/',
  ]) assert.equal(parse(target), null, target);
});

test('public demo never shows confirmed without the explicit Boolean-profile decision', () => {
  const start = html.indexOf('    function liveAgeOutcome(');
  const end = html.indexOf('\n    }', start) + '\n    }'.length;
  const outcome = vm.runInNewContext(html.slice(start, end) + '; liveAgeOutcome');
  const body = { status: 'verified', outcome: 'CONFIRMED', result: { eligible: true },
    policy: { id: 'age-over-18-v1' }, provenance: { claimsShared: ['age_over_18'] } };
  assert.equal(outcome(true, body), 'CONFIRMED');
  assert.equal(outcome(false, body), 'UNVERIFIABLE');
  for (const change of [{ result: undefined }, { result: { eligible: false } },
    { policy: { id: 'age-liquor-store-v1' } }, { provenance: { claimsShared: ['age'] } }]) {
    assert.equal(outcome(true, { ...body, ...change }), 'UNVERIFIABLE');
  }
  assert.equal(outcome(false, { status: 'failed', outcome: 'NOT_ELIGIBLE' }), 'NOT_ELIGIBLE');
  assert.equal(outcome(true, { status: 'failed', outcome: 'CANCELLED' }), 'CANCELLED');
});

test('test report does not echo session data, unexpected fields or claim names', () => {
  const start = html.indexOf('    function publicDemoTestReport(');
  const end = html.indexOf('\n    }', start) + '\n    }'.length;
  const report = vm.runInNewContext(html.slice(start, end) + '; publicDemoTestReport');
  const body = {
    sessionId: 'private-id', vp_token: 'private-token', nonce: 'private-challenge',
    provenance: { claimsShared: ['age', 'birth_date'], credentialId: 'private-credential' },
  };
  assert.deepEqual({ ...report('wallet-qr', 'UNVERIFIABLE', 422, body) }, {
    test: 'wallet-qr', outcome: 'UNVERIFIABLE', httpStatus: 422, reportedClaims: 'unexpected claim set',
  });
  assert.equal(report('browser-simulation', 'CONFIRMED', 200, {
    provenance: { claimsShared: ['age_over_18'] },
  }).reportedClaims, 'age_over_18 only');
  assert.equal(report('browser-simulation', 'CANCELLED', 200, {}).reportedClaims, 'none reported');
});

test('guided demo keeps QR and browser controls distinct and labels the result region', () => {
  const qr = liveSection.indexOf('Echte Wallet per QR');
  const browser = liveSection.indexOf('Wallet-Simulation im Browser');
  const result = liveSection.indexOf('2. Ergebnis vergleichen');
  const reflection = liveSection.indexOf('3. Auf einen eigenen Ablauf übertragen');
  assert(qr >= 0 && qr < browser && browser < result && result < reflection);
  assert.match(liveSection.slice(qr, browser), /id="live-btn-qr"[^>]*startLiveWalletQrSession/);
  assert.doesNotMatch(liveSection.slice(qr, browser), /runLiveCryptoProof/);
  assert.doesNotMatch(liveSection.slice(browser, result), /startLiveWalletQrSession/);
  assert.match(liveSection, /id="live-edge-verdict" role="status"/);
});

test('outcome explanations distinguish a valid no from failure and cancellation', () => {
  const start = html.indexOf('    function liveTourExplanation(');
  const end = html.indexOf('\n    }', start) + '\n    }'.length;
  const explanation = vm.runInNewContext(html.slice(start, end) + '; liveTourExplanation');
  assert.match(explanation('CONFIRMED'), /signierten Testnachweis für 18\+/);
  assert.match(explanation('NOT_ELIGIBLE'), /gültiger Testnachweis sagt Nein/);
  assert.match(explanation('UNVERIFIABLE'), /sagt nichts über das Alter/);
  assert.match(explanation('CANCELLED'), /keine Altersentscheidung/);
});

test('public site loads no third-party CDN stylesheets, fonts, or scripts on page load', () => {
  assert.doesNotMatch(
    html,
    /fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com/i,
    'site/index.html must not contact third-party font or asset CDNs'
  );
  assert.doesNotMatch(
    html,
    /<link[^>]+rel=["'](?:stylesheet|preconnect|dns-prefetch|preload)["'][^>]+href=["']https?:\/\//i,
    'site/index.html must not preconnect or load external stylesheets'
  );
  assert.doesNotMatch(
    html,
    /<script[^>]+src=["']https?:\/\//i,
    'site/index.html must not load external scripts'
  );
});
