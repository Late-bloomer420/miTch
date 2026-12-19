/**
 * Start isolated merchant/PWA browser contexts; never requests live hosts.
 * Prerequisites and optional screenshots: README.md.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import process from 'node:process';
import { chromium, devices } from 'playwright';
import { API, SHOP, WALLET, createPreviewFixture } from './preview-server.mjs';

const shotDir = process.env.SHOT_DIR;
const executablePath = process.env.CHROMIUM_EXECUTABLE || undefined;
const fixture = await createPreviewFixture();
const browser = await chromium.launch({ executablePath, headless: !process.argv.includes('--headed'), args: ['--disable-dev-shm-usage'] });
if (shotDir) await mkdir(shotDir, { recursive: true });

const id = (page, value) => page.getByTestId(value);
function waitCopy(locator, pattern) {
  return locator.getByText(pattern, { exact: false }).first().waitFor({ timeout: 15_000 });
}
function decodeQr(screenshot) {
  const script = [
    'from PIL import Image',
    'from io import BytesIO',
    'import sys, zxingcpp',
    'item = zxingcpp.read_barcode(Image.open(BytesIO(sys.stdin.buffer.read())), formats=zxingcpp.BarcodeFormat.QRCode)',
    "print(item.text if item else '')",
  ].join('\n');
  const run = spawnSync(process.env.QR_PYTHON || 'python3', ['-c', script], { input: screenshot, encoding: 'utf8' });
  assert.equal(run.status, 0, 'Install optional Pillow and ZXing-C++ for --decode-qr.');
  const result = run.stdout.trim();
  assert(result, 'QR pixels could not be decoded at rendered size');
  return result;
}

const observations = [];
const contexts = [];
let stage = 'initialization';
function mark(next) { stage = next; if (process.env.PREVIEW_DEBUG === '1') console.error('stage:', next); }
const sameOriginRequests = [];
const pageErrors = [];
const externalHosts = new Set();

async function makeContext(contextOptions) {
  const context = await browser.newContext({ ...contextOptions, serviceWorkers: 'block' });
  contexts.push(context);
  context.setDefaultTimeout(10_000);
  await context.route('**/*', async (route) => {
    const incoming = route.request();
    const url = new URL(incoming.url());
    if (![SHOP, WALLET, API].includes(url.origin)) {
      externalHosts.add(url.hostname);
      await route.abort();
      return;
    }
    const headers = await incoming.allHeaders();
    // Playwright exposes the original Origin header for cross-origin Wallet
    // calls. A same-origin merchant POST always originates on the test UI.
    if (!headers.origin && url.origin === SHOP && incoming.method() === 'POST' &&
        new URL(incoming.frame().url()).origin === SHOP) headers.origin = SHOP;
    try {
      const out = await fixture.serve(new Request(url, {
        method: incoming.method(), headers, body: incoming.postDataBuffer() || undefined,
      }));
      if (url.origin === SHOP && incoming.method() === 'POST') {
        sameOriginRequests.push({ path: url.pathname, status: out.status, data: await out.clone().json() });
      }
      await route.fulfill({ status: out.status, headers: Object.fromEntries(out.headers), body: Buffer.from(await out.arrayBuffer()) });
    } catch (error) {
      // Do not include URL/query, token, or body in output when the fixture fails.
      console.error('fixture error:', error.name);
      await route.abort('failed');
    }
  });
  return context;
}

function watchPage(page) {
  page.on('pageerror', (error) => pageErrors.push(error.name));
  return page;
}

async function bodyOverflow(page) {
  return page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
}

try {
  const desk = await makeContext({ viewport: { width: 1280, height: 900 }, locale: 'de-AT' });
  const checkout = watchPage(await desk.newPage());
  await checkout.goto(SHOP);
  await id(checkout, 'start-check').waitFor();
  assert(await bodyOverflow(checkout) <= 0);
  if (shotDir) await checkout.screenshot({ path: join(shotDir, 'haendler-pruefung.png'), animations: 'disabled', fullPage: true });

  const cases = [
    ['adult', 'CONFIRMED', /Bestätigt/i],
    ['minor', 'NOT_ELIGIBLE', /Nicht erfüllt/i],
    ['revoked', 'UNVERIFIABLE', /Nicht prüfbar/i],
    ['decline', 'CANCELLED', /Abgebrochen/i],
  ];
  for (const [profile, expected, label] of cases) {
    // Reload deliberately: new session per case; test that finished summaries
    // (not the old handoff) survive this same local browser context.
    mark(profile + ' start');
    await checkout.reload();
    await id(checkout, 'start-check').click();
    const qr = id(checkout, 'wallet-qr');
    await qr.waitFor();
    await qr.evaluate((image) => image.decode());
    const href = await id(checkout, 'wallet-handoff').getAttribute('href');
    const flowStart = sameOriginRequests.length;
    const pending = checkout.waitForResponse((response) =>
      new URL(response.url()).pathname === '/check' && response.request().method() === 'POST'
    );
    await checkout.getByRole('button', { name: 'Ergebnis prüfen', exact: true }).click();
    assert.equal((await (await pending).json()).merchant, 'pending');
    const target = process.argv.includes('--decode-qr') ? decodeQr(await qr.screenshot({ animations: 'disabled' })) : href;
    assert.equal(target, href, 'rendered QR and adjacent link point to the same Wallet request');
    const parsed = new URL(target);
    assert.equal(parsed.origin, WALLET);
    assert.deepEqual([...parsed.searchParams.keys()].sort(), ['nonce', 'request_uri', 'state']);
    assert.equal(new URL(parsed.searchParams.get('request_uri')).origin, API);
    await checkout.waitForFunction(() => /prüf|wallet|warte/i.test(document.body.innerText));

    mark(profile + ' Wallet');
    const phone = await makeContext({ ...devices['iPhone 13'] });
    const walletPage = watchPage(await phone.newPage());
    const cdp = await phone.newCDPSession(walletPage);
    let passkeys = 0;
    cdp.on('WebAuthn.credentialAdded', () => passkeys++);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
        isUserVerified: true, automaticPresenceSimulation: true },
    });
    let issued = 0, presentations = 0, cancelled = 0;
    walletPage.on('request', (req) => {
      const requestUrl = new URL(req.url());
      if (requestUrl.origin !== API || req.method() !== 'POST') return;
      if (requestUrl.pathname === '/credential') issued++;
      if (requestUrl.pathname.endsWith('/presentation')) presentations++;
      if (requestUrl.pathname.endsWith('/cancel')) cancelled++;
    });
    await walletPage.goto(target);
    await walletPage.getByRole('button', { name: /Create my AskMI account/i }).click({ timeout: 15_000 });
    await walletPage.getByText(/Wallet im Browser · Synthetischer QR-Test/i).waitFor();
    const sent = walletPage.waitForResponse((response) =>
      response.request().method() === 'POST' && new URL(response.url()).origin === API &&
      new URL(response.url()).pathname.endsWith(profile === 'decline' ? '/cancel' : '/presentation')
    );
    if (profile === 'decline') {
      await walletPage.getByRole('button', { name: /Decline request/i }).click();
    } else {
      await walletPage.getByRole('combobox', { name: /Fictional age scenario/i }).selectOption(profile);
      await walletPage.getByRole('button', { name: 'Get fictional test credential', exact: true }).click();
      await walletPage.getByRole('button', { name: /Accept & Prove/i }).click({ timeout: 15_000 });
    }

    await sent;
    mark(profile + ' decision');
    await checkout.getByRole('button', { name: 'Ergebnis prüfen', exact: true }).click();
    const status = id(checkout, 'check-status');
    await status.waitFor();
    // Allow either a status text element itself or a container with heading.
    await checkout.waitForFunction(
      ([id, pattern]) => new RegExp(pattern, 'i').test(document.querySelector('[data-testid="' + id + '"]')?.textContent || ''),
      ['check-status', label.source], { timeout: 15_000 }
    );
    const recorded = sameOriginRequests.slice(flowStart).find((row) => row.path === '/check' && row.data.outcome === expected);
    assert(recorded, 'visible result matches server verdict');
    assert.equal(recorded.data.verified, profile === 'adult');
    assert.equal(recorded.data.merchant, profile === 'adult' ? 'ready' : 'terminal');
    assert.equal(recorded.data.other, 'not_found');
    assert.match(await id(checkout, 'receipt-status').innerText(), profile === 'adult' ? /Signatur bestätigt/i : /Kein Händler-Beleg/i);
    assert.deepEqual(Object.keys(recorded.data).sort(), ['merchant', 'other', 'outcome', 'verified']);
    assert.equal(passkeys, 1);
    assert.equal(issued, profile === 'decline' ? 0 : 1);
    assert.equal(presentations, profile === 'decline' ? 0 : 1);
    assert.equal(cancelled, profile === 'decline' ? 1 : 0);
    if (shotDir && profile === 'adult') {
      await checkout.screenshot({ path: join(shotDir, 'haendler-ergebnis.png'), animations: 'disabled', fullPage: true,
        mask: [qr, id(checkout,'wallet-handoff')], maskColor: '#dce4ec' });
    }
    observations.push({ profile, outcome: expected, receipt: recorded.data.merchant, verifiedReceipt: recorded.data.verified,
      otherMerchant: recorded.data.other, presentations, issued, cancelled, virtualPasskey: true });
    await phone.close();
  }

  mark('history and persistence');
  await checkout.reload();
  await id(checkout, 'history-tab').click();
  const history = id(checkout, 'history-list');
  await history.waitFor();
  for (const [, , label] of cases) await waitCopy(history, label);
  const localSnapshot = await checkout.evaluate(() => ({
    local: Object.fromEntries(Object.entries(localStorage)),
    session: Object.fromEntries(Object.entries(sessionStorage)),
  }));
  const rows = JSON.parse(localSnapshot.local['mitch-merchant-preview-v1']);
  assert.equal(rows.length, 4);
  for (const row of rows) {
    assert.deepEqual(Object.keys(row).sort(), ['date', 'outcome']);
    assert.match(row.date, /^\d{4}-\d{2}-\d{2}$/);
  }
  assert.deepEqual(rows.map((row) => row.outcome).sort(), cases.map(([, outcome]) => outcome).sort());
  const serialized = JSON.stringify(localSnapshot);
  assert(!/askmi_sess_|bearer|receipt_jws|receipt_hash|request_uri|date_of_birth|birthDate|vp_token/i.test(serialized));
  for (const row of sameOriginRequests.filter((x) => x.path === '/start')) {
    assert(!serialized.includes(row.data.sessionId));
    assert(!serialized.includes(row.data.walletUrl));
  }
  if (shotDir) await checkout.screenshot({ path: join(shotDir, 'haendler-verlauf.png'), animations: 'disabled', fullPage: true });

  mark('clear history');
  checkout.once('dialog', (dialog) => dialog.accept());
  await id(checkout, 'clear-history').click();
  const maybeConfirm = checkout.getByRole('button', { name: /Jetzt löschen|Verlauf endgültig löschen/i });
  if (await maybeConfirm.count()) await maybeConfirm.click();
  await checkout.reload();
  await id(checkout, 'history-tab').click();
  await checkout.waitForFunction(() => !/Nicht erfüllt|Nicht prüfbar|Abgebrochen|Bestätigt/.test(
    document.querySelector('[data-testid="history-list"]')?.innerText || ''
  ));
  assert.equal(await checkout.evaluate(() => localStorage.getItem('mitch-merchant-preview-v1')), null);

  mark('mobile checkout');
  const compact = await makeContext({ viewport: { width: 390, height: 844 }, isMobile: true, deviceScaleFactor: 1, hasTouch: true });
  const compactPage = watchPage(await compact.newPage());
  await compactPage.goto(SHOP);
  assert(await bodyOverflow(compactPage) <= 0, 'no horizontal overflow at 390px');
  await compactPage.keyboard.press('Tab');
  assert(await compactPage.evaluate(() => document.activeElement !== document.body), 'keyboard focus enters preview');
  if (shotDir) await compactPage.screenshot({ path: join(shotDir, 'haendler-mobil.png'), animations: 'disabled', fullPage: true });

  assert.deepEqual(pageErrors, []);
  assert.equal(fixture.diagnostics.otherMerchantAlwaysNotFound, true);
  console.log(JSON.stringify({ browser: browser.version(), qrPixelsDecoded: process.argv.includes('--decode-qr'),
    cases: observations, historySurvivesReload: true, historyCanBeCleared: true, historyHasNoHandoffSecrets: true,
    mobileNoHorizontalOverflow: true, externalRequestsBlocked: [...externalHosts], pageErrors }, null, 2));
} catch (error) {
  console.error('Browser check stopped at:', stage, '|', error.name);
  process.exitCode = 1;
  if (process.env.PREVIEW_DEBUG === '1') {
    console.error(String(error.message).split('\n').slice(0, 5).join('\n').replace(/https?:\/\/[^\s)]+/g, '[URL]').replace(/askmi_sess_[\w-]+/g, '[session]'));
    console.error(JSON.stringify(sameOriginRequests.filter((row) => row.path === '/check').slice(-2)));
  }
} finally {
  await Promise.all(contexts.map((context) => context.close()));
  await browser.close();
  fixture.close();
}
