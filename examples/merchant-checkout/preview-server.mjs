/**
 * Isolated browser fixture. NOT an HTTP service or a production verifier.
 * Browser requests are routed into this module by browser-smoke.mjs.
 * No fetch to production and no real mail, payment, storage, or identity.
 */
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { DatabaseSync } from 'node:sqlite';
import { createMerchantReceiptClient } from '../../src/packages/connect/dist/merchant/client.js';
import worker, { SessionDurableObject } from '../../deploy/cloudflare-worker/dist/worker.js';

export const SHOP = 'https://merchant.synthetic.test';
export const WALLET = 'https://askmi-wallet.pages.dev';
export const API = 'https://askmi-live-api.askmi.workers.dev';

const assets = new Map([
  ['/', ['index.html', 'text/html; charset=utf-8']],
  ['/app.js', ['app.js', 'text/javascript; charset=utf-8']],
  ['/styles.css', ['styles.css', 'text/css; charset=utf-8']],
  ['/qr.js', ['../../site/vendor/qrcode.min.js', 'text/javascript; charset=utf-8']],
]);
const walletContent = new Map([
  ['.html', 'text/html; charset=utf-8'], ['.js', 'text/javascript; charset=utf-8'],
  ['.css', 'text/css; charset=utf-8'], ['.webmanifest', 'application/manifest+json'],
  ['.svg', 'image/svg+xml'], ['.png', 'image/png'], ['.ico', 'image/x-icon'],
  ['.woff2', 'font/woff2'], ['.json', 'application/json'],
]);
const verdicts = new Set(['CONFIRMED', 'NOT_ELIGIBLE', 'UNVERIFIABLE', 'CANCELLED']);
const noStore = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' };
const json = (body, status = 200) => Response.json(body, { status, headers: noStore });

async function keyPair() {
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  return { publicKey: keys.publicKey, secret: JSON.stringify(await crypto.subtle.exportKey('jwk', keys.privateKey)) };
}

function sqliteNamespace() {
  const rows = new Map();
  return {
    idFromName: String,
    get(key) {
      if (!rows.has(key)) {
        const db = new DatabaseSync(':memory:');
        const instance = new SessionDurableObject({
          storage: {
            sql: {
              exec(query, ...args) {
                const sql = db.prepare(query);
                if (/^\s*SELECT\b/i.test(query)) return { toArray: () => sql.all(...args) };
                sql.run(...args);
                return { toArray: () => [] };
              },
            },
            setAlarm: async () => {},
            deleteAll: async () => db.exec('DELETE FROM session_state'),
          },
          blockConcurrencyWhile: async (fn) => fn(),
        }, {});
        rows.set(key, { db, instance });
      }
      return { fetch: (input, init) => rows.get(key).instance.fetch(input instanceof Request ? input : new Request(input, init)) };
    },
    close() {
      for (const { db } of rows.values()) db.close();
      rows.clear();
    },
  };
}

async function staticResponse(relativePath, type, extra = {}) {
  try {
    const body = await readFile(new URL(relativePath, import.meta.url));
    return new Response(body, { headers: { ...noStore, ...extra, 'Content-Type': type } });
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    return new Response(null, { status: 404, headers: noStore });
  }
}

export async function createPreviewFixture() {
  const issuer = await keyPair();
  const signer = await keyPair();
  const storage = sqliteNamespace();
  const ownerSecret = randomBytes(32).toString('base64url');
  const otherSecret = randomBytes(32).toString('base64url');
  const receiptKeyId = 'merchant-preview-ephemeral';
  const diagnostics = { otherMerchantAlwaysNotFound: true, serverReceiptChecks: 0 };
  const env = {
    PUBLIC_BASE_URL: API, WALLET_BASE_URL: WALLET + '/',
    ISSUER_PRIVATE_JWK: issuer.secret, DECISION_RECEIPTS: 'true',
    RECEIPT_PRIVATE_JWK: signer.secret, RECEIPT_KEY_ID: receiptKeyId,
    SANDBOX_MERCHANT_SECRETS: JSON.stringify({ owner: ownerSecret, other: otherSecret }),
    SESSION_STORE: storage, RATE_LIMITER: { limit: async () => ({ success: true }) },
  };
  const fixtureFetch = (url, init) => worker.fetch(new Request(url, init), env);
  const merchant = (label, secret) => createMerchantReceiptClient({
    baseUrl: API, token: label + '.' + secret, receiptKey: signer.publicKey, receiptKeyId, fetchFn: fixtureFetch,
  });
  const owner = merchant('owner', ownerSecret);
  const other = merchant('other', otherSecret);

  // The actual SDK protects the receipt with the merchant binding. This QA
  // fixture also remembers only the IDs it started itself; no arbitrary relay.
  const started = new Map();
  return {
    diagnostics,
    async serve(request) {
      const { origin, pathname } = new URL(request.url);
      if (origin === API) return worker.fetch(request, env);
      if (origin === WALLET && request.method === 'GET') {
        const filename = pathname === '/' ? 'index.html' : pathname.slice(1);
        if (!/^(?:assets\/)?[a-zA-Z0-9._-]+$/.test(filename) || filename === '.' || filename === '..') {
          return new Response(null, { status: 404, headers: noStore });
        }
        const type = walletContent.get(filename.slice(filename.lastIndexOf('.')));
        return type ? staticResponse('../../src/apps/wallet-pwa/dist/' + filename, type) :
          new Response(null, { status: 404, headers: noStore });
      }
      if (origin !== SHOP) return new Response(null, { status: 404, headers: noStore });
      if (request.method === 'GET' && assets.has(pathname)) {
        const [file, type] = assets.get(pathname);
        const headers = pathname === '/' ? {
          'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'",
          'Referrer-Policy': 'no-referrer',
        } : {};
        return staticResponse(file, type, headers);
      }
      if (request.method !== 'POST' || request.headers.get('Origin') !== SHOP) {
        return json({ message: 'Nicht verfügbar.' }, 404);
      }
      if (pathname === '/start') {
        // Bound total fixture rows. Restart the isolated fixture for more runs.
        if (started.size >= 24) return json({ message: 'Testlimit erreicht.' }, 429);
        const session = await owner.createSession();
        started.set(session.sessionId, session.expiresAt);
        return json(session, 201);
      }
      if (pathname === '/check') {
        const body = await request.text();
        if (body.length > 256) return json({ message: 'Ungültige Testsession.' }, 400);
        let id;
        try { id = JSON.parse(body)?.sessionId; } catch { return json({ message: 'Ungültige Testsession.' }, 400); }
        if (!started.has(id)) return json({ message: 'Testsession nicht gefunden.' }, 404);
        const result = await fixtureFetch(API + '/askmi/connect/sessions/' + encodeURIComponent(id));
        if (!result.ok) return json({ message: 'Prüfstatus nicht verfügbar.' }, 503);
        const decision = await result.json();
        const a = await owner.getReceipt(id), b = await other.getReceipt(id);
        diagnostics.otherMerchantAlwaysNotFound &&= b.status === 'not_found';
        diagnostics.serverReceiptChecks++;
        return json({
          outcome: verdicts.has(decision.outcome) ? decision.outcome : null,
          merchant: a.status,
          verified: a.status === 'ready' && a.receipt.verified === true,
          other: b.status,
        });
      }
      return json({ message: 'Nicht verfügbar.' }, 404);
    },
    close: () => storage.close(),
  };
}
