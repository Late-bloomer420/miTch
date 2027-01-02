/* global console, fetch, setTimeout, URL */
/**
 * Cloudflare Pages `_headers` parser & post-deploy live header smoke verifier for `@askmi/wallet-pwa`.
 *
 * Verifies every required security header & CSP directive on the hosted Wallet origin
 * (including `frame-ancestors 'none'`, absence of `'unsafe-eval'`, `connect-src`, COOP,
 * `Permissions-Policy`, `Referrer-Policy`, `X-Content-Type-Options`, `X-Frame-Options`),
 * plus delivery of `index.html` and its built JS module entry.
 *
 * Note: `@askmi/wallet-pwa` currently ships no Service Worker (`sw.js`), so this smoke
 * verifies `index.html` and the Vite module bundle instead of asserting a non-existent `/sw.js`.
 */
import assert from 'node:assert/strict';
import process from 'node:process';
import { pathToFileURL } from 'node:url';

export const DEFAULT_WORKER_API_ORIGIN = 'https://askmi-live-api.askmi.workers.dev';

/**
 * Parses a Cloudflare Pages `_headers` file into a map of route -> lowercased header map.
 */
export function parsePagesHeadersFile(content) {
  const routes = new Map();
  let currentRoute = null;
  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (!/^\s/.test(rawLine)) {
      currentRoute = trimmed;
      if (!routes.has(currentRoute)) routes.set(currentRoute, {});
      continue;
    }
    if (!currentRoute) {
      throw new Error(`Header line before any route pattern: ${rawLine}`);
    }
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx <= 0) {
      throw new Error(`Malformed header line: ${rawLine}`);
    }
    const name = trimmed.slice(0, colonIdx).trim().toLowerCase();
    const value = trimmed.slice(colonIdx + 1).trim();
    routes.get(currentRoute)[name] = value;
  }
  return routes;
}

/**
 * Parses a `Content-Security-Policy` header string into a map of directive -> token array.
 */
export function parseCspDirectives(cspValue) {
  const directives = new Map();
  for (const part of String(cspValue ?? '').split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const name = tokens[0].toLowerCase();
    directives.set(name, tokens.slice(1));
  }
  return directives;
}

/**
 * Asserts all required PR-D (S2) security headers on a lowercased header record or Fetch Headers.
 */
export function assertWalletSecurityHeaders(headersLike, opts = {}) {
  const workerOrigin = (opts.workerApiOrigin || DEFAULT_WORKER_API_ORIGIN).replace(/\/+$/, '');
  const getHeader = (name) => {
    if (typeof headersLike?.get === 'function') {
      return headersLike.get(name);
    }
    return headersLike?.[name.toLowerCase()] ?? null;
  };

  const csp = getHeader('content-security-policy');
  assert.ok(csp, 'Missing Content-Security-Policy header');
  const directives = parseCspDirectives(csp);

  assert.deepEqual(directives.get('default-src'), ["'self'"], 'CSP default-src must be self');
  assert.deepEqual(directives.get('script-src'), ["'self'"], 'CSP script-src must be self only');
  assert.ok(!csp.includes("'unsafe-eval'"), 'CSP must never allow unsafe-eval');
  assert.deepEqual(
    directives.get('connect-src'),
    ["'self'", workerOrigin],
    `CSP connect-src must be 'self' ${workerOrigin}`
  );
  assert.deepEqual(
    directives.get('img-src'),
    ["'self'", 'data:', 'blob:'],
    "CSP img-src must be 'self' data: blob:"
  );
  const styleSrc = directives.get('style-src');
  assert.ok(
    styleSrc &&
      styleSrc[0] === "'self'" &&
      (styleSrc.length === 1 || (styleSrc.length === 2 && styleSrc[1] === "'unsafe-inline'")),
    `CSP style-src must be 'self' (with optional documented 'unsafe-inline'), got: ${String(styleSrc)}`
  );
  assert.deepEqual(directives.get('worker-src'), ["'self'"], "CSP worker-src must be 'self'");
  assert.deepEqual(directives.get('manifest-src'), ["'self'"], "CSP manifest-src must be 'self'");
  assert.deepEqual(directives.get('object-src'), ["'none'"], "CSP object-src must be 'none'");
  assert.deepEqual(directives.get('base-uri'), ["'none'"], "CSP base-uri must be 'none'");
  assert.deepEqual(directives.get('form-action'), ["'self'"], "CSP form-action must be 'self'");
  assert.deepEqual(
    directives.get('frame-ancestors'),
    ["'none'"],
    "CSP frame-ancestors must be 'none'"
  );

  assert.equal(getHeader('x-frame-options'), 'DENY', 'X-Frame-Options must be DENY');
  assert.equal(
    getHeader('x-content-type-options'),
    'nosniff',
    'X-Content-Type-Options must be nosniff'
  );
  assert.equal(getHeader('referrer-policy'), 'no-referrer', 'Referrer-Policy must be no-referrer');
  assert.equal(
    getHeader('cross-origin-opener-policy'),
    'same-origin',
    'Cross-Origin-Opener-Policy must be same-origin'
  );

  const permissions = getHeader('permissions-policy');
  assert.ok(permissions, 'Missing Permissions-Policy header');
  for (const requiredToken of ['camera=()', 'microphone=()', 'geolocation=()']) {
    assert.ok(
      permissions.includes(requiredToken),
      `Permissions-Policy must disable ${requiredToken}, got: ${permissions}`
    );
  }
}

export async function fetchWithRetries(url, options = {}) {
  const attempts = options.attempts ?? 6;
  const delayMs = options.delayMs ?? 3000;
  let lastResponse = null;
  let lastError = null;

  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    try {
      const response = await fetch(url, { redirect: 'manual', ...options.fetchOptions });
      lastResponse = response;
      if (!options.validate || options.validate(response)) return response;
      lastError = new Error(options.validationError?.(response) || `Validation failed for ${url}`);
    } catch (error) {
      lastError = error;
    }

    if (attempt < attempts) {
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  }

  if (lastError) throw lastError;
  return lastResponse;
}

async function runLiveHeaderSmoke() {
  const walletBaseUrl = (process.env.WALLET_BASE_URL || '').replace(/\/+$/, '');
  const workerApiOrigin = (process.env.WORKER_API_ORIGIN || DEFAULT_WORKER_API_ORIGIN).replace(
    /\/+$/,
    ''
  );
  if (!walletBaseUrl) {
    throw new Error('WALLET_BASE_URL environment variable is required');
  }

  let rootRes = null;
  let rootHtml = '';
  rootRes = await fetchWithRetries(`${walletBaseUrl}/`, {
    validate: (res) => res.status === 200,
    validationError: (res) => `GET ${walletBaseUrl}/ did not return HTTP 200 (got ${res.status})`,
  });
  rootHtml = await rootRes.text();

  assert.ok(rootRes, `GET ${walletBaseUrl}/ did not return HTTP 200`);
  const contentType = rootRes.headers.get('content-type') || '';
  assert.ok(
    contentType.toLowerCase().includes('text/html'),
    `Expected text/html for /, got: ${contentType}`
  );
  assert.ok(rootHtml.includes('<div id="root">'), 'index.html missing <div id="root">');
  assertWalletSecurityHeaders(rootRes.headers, { workerApiOrigin });

  // Verify the built module entry script referenced by index.html is served cleanly with nosniff.
  const scriptMatch = /<script[^>]+type="module"[^>]+src="([^"]+)"/i.exec(rootHtml);
  assert.ok(scriptMatch, 'index.html missing Vite module entry <script type="module" src="...">');
  const scriptUrl = new URL(scriptMatch[1], `${walletBaseUrl}/`).toString();
  const assetRes = await fetchWithRetries(scriptUrl, {
    validate: (res) =>
      res.status === 200 &&
      String(res.headers.get('content-type') || '')
        .toLowerCase()
        .includes('javascript'),
    validationError: (res) =>
      `Expected HTTP 200 and JavaScript content-type for ${scriptUrl}, got: ${res.status} ${
        res.headers.get('content-type') || 'unknown content-type'
      }`,
  });
  assert.equal(assetRes.status, 200, `Expected HTTP 200 for entry module ${scriptUrl}`);
  assert.equal(assetRes.headers.get('x-content-type-options'), 'nosniff');

  console.log(
    `Live wallet header smoke OK: ${walletBaseUrl}/ (200 text/html, all security headers + frame-ancestors 'none') & ${scriptMatch[1]} (200 js)`
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await runLiveHeaderSmoke();
}
