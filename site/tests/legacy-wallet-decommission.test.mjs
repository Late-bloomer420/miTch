/* global URL, setTimeout, clearTimeout, queueMicrotask */
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

const ROOT = new URL('../../', import.meta.url);
const siteHtml = readFileSync(new URL('site/index.html', ROOT), 'utf8');
const walletNoticeHtml = readFileSync(new URL('site/wallet/index.html', ROOT), 'utf8');
const walletNoticeCss = readFileSync(new URL('site/wallet/style.css', ROOT), 'utf8');
const cleanupJs = readFileSync(new URL('site/wallet/cleanup.js', ROOT), 'utf8');
const pagesYml = readFileSync(new URL('.github/workflows/pages.yml', ROOT), 'utf8');

function extractMetaCsp(html) {
  const match = html.match(
    /<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"\s*\/?>/i
  );
  assert.ok(match, 'Expected <meta http-equiv="Content-Security-Policy"> tag');
  const directives = new Map();
  for (const part of match[1].split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    directives.set(tokens[0].toLowerCase(), tokens.slice(1));
  }
  return { raw: match[1], directives };
}

function makeMockStorage(initialEntries) {
  const map = new Map(Object.entries(initialEntries));
  return {
    get length() {
      return map.size;
    },
    key(idx) {
      return Array.from(map.keys())[idx] ?? null;
    },
    getItem(k) {
      return map.has(k) ? map.get(k) : null;
    },
    setItem(k, v) {
      map.set(String(k), String(v));
    },
    removeItem(k) {
      map.delete(k);
    },
    clear() {
      throw new Error('Cleanup must remove only AskMI/miTch keys, never call storage.clear()');
    },
    _entries() {
      return Object.fromEntries(map.entries());
    },
  };
}

function makeMockDom() {
  const listeners = new Map();
  const makeNode = (tag) => {
    const node = {
      tagName: tag.toUpperCase(),
      children: [],
      textContent: '',
      className: '',
      hidden: true,
      disabled: false,
      get firstChild() {
        return this.children[0] ?? null;
      },
      removeChild(child) {
        const idx = this.children.indexOf(child);
        if (idx >= 0) this.children.splice(idx, 1);
      },
      appendChild(child) {
        this.children.push(child);
        return child;
      },
      addEventListener(event, fn) {
        if (!listeners.has(node)) listeners.set(node, new Map());
        listeners.get(node).set(event, fn);
      },
      dispatch(event) {
        return listeners.get(node)?.get(event)?.();
      },
    };
    return node;
  };

  const btn = makeNode('button');
  const statusEl = makeNode('div');
  let domReadyFn = null;

  const document = {
    addEventListener(event, fn) {
      if (event === 'DOMContentLoaded') domReadyFn = fn;
    },
    getElementById(id) {
      if (id === 'cleanup-btn') return btn;
      if (id === 'cleanup-status') return statusEl;
      return null;
    },
    createElement(tag) {
      return makeNode(tag);
    },
  };

  return {
    document,
    btn,
    statusEl,
    triggerReady() {
      assert.ok(domReadyFn, 'cleanup.js must register DOMContentLoaded listener');
      domReadyFn();
    },
  };
}

test('site/index.html links directly to dedicated wallet origin and declares CSP meta without unsafe-eval', () => {
  assert.doesNotMatch(
    siteHtml,
    /<a[^>]+href=["'](?:\.\/)?(?:\/miTch\/)?wallet\/?["']/i,
    'Static wallet links must not point to retired /miTch/wallet/'
  );
  assert.match(
    siteHtml,
    /<a[^>]+href="https:\/\/askmi-wallet\.pages\.dev\/"[^>]*>.*Wallet.*<\/a>/i,
    'Static wallet CTA must link to https://askmi-wallet.pages.dev/'
  );
  assert.match(siteHtml, /<meta\s+name="referrer"\s+content="no-referrer"/i);

  const csp = extractMetaCsp(siteHtml);
  assert.ok(!csp.raw.includes("'unsafe-eval'"), 'site CSP must never allow unsafe-eval');
  assert.deepEqual(csp.directives.get('default-src'), ["'self'"]);
  assert.deepEqual(csp.directives.get('style-src'), ["'self'", "'unsafe-inline'"]);
  assert.deepEqual(csp.directives.get('font-src'), ["'self'"]);
  assert.deepEqual(csp.directives.get('connect-src'), [
    "'self'",
    'https://askmi-live-api.askmi.workers.dev',
  ]);
  assert.deepEqual(csp.directives.get('object-src'), ["'none'"]);
  assert.deepEqual(csp.directives.get('form-action'), ["'none'"]);
});

test('site/wallet/index.html ships strict CSP with zero inline scripts/styles and links to askmi-wallet.pages.dev', () => {
  const csp = extractMetaCsp(walletNoticeHtml);
  assert.ok(!csp.raw.includes("'unsafe-inline'"), 'legacy notice CSP must not allow unsafe-inline');
  assert.ok(!csp.raw.includes("'unsafe-eval'"), 'legacy notice CSP must not allow unsafe-eval');
  assert.deepEqual(csp.directives.get('default-src'), ["'none'"]);
  assert.deepEqual(csp.directives.get('script-src'), ["'self'"]);
  assert.deepEqual(csp.directives.get('style-src'), ["'self'"]);
  assert.deepEqual(csp.directives.get('connect-src'), ["'none'"]);
  assert.deepEqual(csp.directives.get('object-src'), ["'none'"]);
  assert.deepEqual(csp.directives.get('base-uri'), ["'none'"]);
  assert.deepEqual(csp.directives.get('form-action'), ["'none'"]);

  assert.doesNotMatch(walletNoticeHtml, /<style[\s>]/i, 'no inline <style> blocks');
  assert.doesNotMatch(walletNoticeHtml, /\son[a-z]+\s*=/i, 'no inline event handlers');
  assert.doesNotMatch(walletNoticeHtml, /\sstyle\s*=/i, 'no inline style attributes');
  assert.match(walletNoticeHtml, /<link\s+rel="stylesheet"\s+href="style\.css">/i);
  assert.match(walletNoticeHtml, /<script\s+src="cleanup\.js"\s+defer><\/script>/i);
  assert.match(walletNoticeHtml, /href="https:\/\/askmi-wallet\.pages\.dev\/"/);
  assert.ok(walletNoticeCss.includes('--bg:'), 'external stylesheet must be present');
});

test('site/wallet/cleanup.js is valid JS, avoids innerHTML/clear(), deletes only exact wallet stores, preserves landing-page/unrelated keys and /x/wallet/ SW scopes', async () => {
  new vm.Script(cleanupJs);
  assert.doesNotMatch(cleanupJs, /innerHTML|outerHTML|eval\(/);
  assert.doesNotMatch(cleanupJs, /(?:localStorage|sessionStorage)\.clear\s*\(/);
  assert.doesNotMatch(
    cleanupJs,
    /['"]guidedDemoCompleted['"]/,
    'cleanup must not delete unprefixed generic key guidedDemoCompleted on shared github.io origin'
  );

  for (const requiredDb of [
    'mitch_wallet_v1',
    'mitch_holder_keys_v1',
    'askmi_passkey_db',
    'mitch_audit_log',
    'askmi-audit-log',
    'askmi_demo_wallet_v1',
    'askmi_demo_holder_keys_v1',
  ]) {
    assert.ok(cleanupJs.includes(`'${requiredDb}'`), `cleanup.js must cover DB ${requiredDb}`);
  }

  const deletedDbs = [];
  const dom = makeMockDom();
  const local = makeMockStorage({
    askmi_user_policy: '{"v":1}',
    askmi_passkey_registration: '{"id":"p1"}',
    askmi_identity_key_registration: '{"id":"i1"}',
    'askmi.visibilityPanelDismissed': '1',
    'askmi.passkeyReRegisterPromptDismissed': '1',
    __askmi_policy_manifest_v1: '{}',
    // Landing-page keys (site/index.html) MUST be preserved
    askmi_passkey: '{"cred":"keep-landing-passkey"}',
    askmi_theme: 'dark',
    // Unrelated repo key MUST be preserved
    other_repo_theme: 'light',
  });
  const session = makeMockStorage({
    askmi_webauthn_session: 'tok',
    mitch_consent_receipt_history: '[]',
    // Unprefixed generic key and unrelated repo key MUST be preserved
    guidedDemoCompleted: 'true',
    other_repo_session: 'keep-me',
  });
  const unregisteredScopes = [];

  const context = {
    URL,
    document: dom.document,
    localStorage: local,
    sessionStorage: session,
    setTimeout,
    clearTimeout,
    indexedDB: {
      deleteDatabase(name) {
        deletedDbs.push(name);
        const req = {};
        queueMicrotask(() => req.onsuccess?.());
        return req;
      },
    },
    navigator: {
      serviceWorker: {
        async getRegistrations() {
          return [
            {
              scope: 'https://late-bloomer420.github.io/miTch/wallet/',
              async unregister() {
                unregisteredScopes.push(this.scope);
                return true;
              },
            },
            {
              scope: 'https://late-bloomer420.github.io/miTch/wallet/nested/',
              async unregister() {
                unregisteredScopes.push(this.scope);
                return true;
              },
            },
            {
              scope: 'https://late-bloomer420.github.io/other-repo/wallet/',
              async unregister() {
                unregisteredScopes.push(this.scope);
                return true;
              },
            },
            {
              scope: 'https://late-bloomer420.github.io/x/wallet/',
              async unregister() {
                unregisteredScopes.push(this.scope);
                return true;
              },
            },
            {
              scope: 'https://late-bloomer420.github.io/miTch/wallet-other/',
              async unregister() {
                unregisteredScopes.push(this.scope);
                return true;
              },
            },
          ];
        },
      },
    },
  };

  vm.createContext(context);
  vm.runInContext(cleanupJs, context);
  dom.triggerReady();
  dom.btn.dispatch('click');

  await new Promise((r) => setTimeout(r, 30));

  assert.deepEqual(deletedDbs.sort(), [
    'askmi-audit-log',
    'askmi_demo_holder_keys_v1',
    'askmi_demo_wallet_v1',
    'askmi_passkey_db',
    'mitch_audit_log',
    'mitch_holder_keys_v1',
    'mitch_wallet_v1',
  ]);
  assert.ok(!deletedDbs.includes('other_repo_notes'), 'unrelated DB must be untouched');

  assert.deepEqual(local._entries(), {
    askmi_passkey: '{"cred":"keep-landing-passkey"}',
    askmi_theme: 'dark',
    other_repo_theme: 'light',
  });
  assert.deepEqual(session._entries(), {
    guidedDemoCompleted: 'true',
    other_repo_session: 'keep-me',
  });
  assert.deepEqual(unregisteredScopes, [
    'https://late-bloomer420.github.io/miTch/wallet/',
    'https://late-bloomer420.github.io/miTch/wallet/nested/',
  ]);

  assert.equal(dom.statusEl.hidden, false);
  assert.equal(dom.statusEl.className, 'status ok');
  assert.match(dom.statusEl.children[0].textContent, /cleared from this origin/i);
});

test('site/wallet/cleanup.js survives SecurityError from localStorage getter and still cleans sessionStorage, IndexedDB, and SW with warning', async () => {
  const dom = makeMockDom();
  const deletedDbs = [];
  const unregisteredScopes = [];
  const session = makeMockStorage({
    askmi_webauthn_session: 'tok',
    other_repo_session: 'keep-me',
  });

  const context = {
    URL,
    document: dom.document,
    sessionStorage: session,
    setTimeout,
    clearTimeout,
    indexedDB: {
      deleteDatabase(name) {
        deletedDbs.push(name);
        const req = {};
        queueMicrotask(() => req.onsuccess?.());
        return req;
      },
    },
    navigator: {
      serviceWorker: {
        async getRegistrations() {
          return [
            {
              scope: 'https://late-bloomer420.github.io/miTch/wallet/',
              async unregister() {
                unregisteredScopes.push(this.scope);
                return true;
              },
            },
          ];
        },
      },
    },
  };
  vm.createContext(context);
  // Define throwing getter inside the VM global so `typeof localStorage` / `localStorage`
  // actually throws SecurityError (just like browsers under blocked storage access).
  vm.runInContext(
    "Object.defineProperty(globalThis, 'localStorage', { configurable: true, get() { const e = new Error('The operation is insecure.'); e.name = 'SecurityError'; throw e; } });",
    context
  );
  vm.runInContext(cleanupJs, context);
  dom.triggerReady();
  dom.btn.dispatch('click');

  await new Promise((r) => setTimeout(r, 30));

  assert.equal(deletedDbs.length, 7, 'IndexedDB cleanup must still run when localStorage throws');
  assert.deepEqual(
    session._entries(),
    { other_repo_session: 'keep-me' },
    'sessionStorage cleanup must still run when localStorage throws'
  );
  assert.deepEqual(unregisteredScopes, ['https://late-bloomer420.github.io/miTch/wallet/']);
  assert.equal(dom.statusEl.hidden, false);
  assert.equal(dom.statusEl.className, 'status warn');
  const listItems = dom.statusEl.children[1].children.map((li) => li.textContent).join(' ');
  assert.match(listItems, /localStorage: unavailable/i);
});

test('site/wallet/cleanup.js reports blocked IndexedDB deletion as warning instead of failing silently', async () => {
  const dom = makeMockDom();
  const context = {
    URL,
    document: dom.document,
    localStorage: makeMockStorage({}),
    sessionStorage: makeMockStorage({}),
    setTimeout,
    clearTimeout,
    indexedDB: {
      deleteDatabase(name) {
        const req = {};
        queueMicrotask(() => {
          if (name === 'mitch_wallet_v1') req.onblocked?.();
          else req.onsuccess?.();
        });
        return req;
      },
    },
    navigator: {},
  };

  vm.createContext(context);
  vm.runInContext(cleanupJs, context);
  dom.triggerReady();
  dom.btn.dispatch('click');

  await new Promise((r) => setTimeout(r, 30));

  assert.equal(dom.statusEl.className, 'status warn');
  const listItems = dom.statusEl.children[1].children.map((li) => li.textContent).join(' ');
  assert.match(listItems, /blocked.*mitch_wallet_v1/i);
});

test('pages.yml retires legacy wallet-pwa build, copies static notice, keeps #406 release gate and SHA-pinned actions', () => {
  assert.match(pagesYml, /node deploy\/cloudflare-worker\/scripts\/check-pages-release\.mjs/);
  assert.doesNotMatch(pagesYml, /src\/apps\/wallet-pwa\/dist/);
  assert.doesNotMatch(pagesYml, /@askmi\/wallet-pwa build/);
  assert.match(pagesYml, /cp site\/wallet\/index\.html _site\/wallet\/index\.html/);
  assert.match(pagesYml, /cp site\/wallet\/style\.css _site\/wallet\/style\.css/);
  assert.match(pagesYml, /cp site\/wallet\/cleanup\.js _site\/wallet\/cleanup\.js/);

  const usesLines = [...pagesYml.matchAll(/uses:\s*([^\s#]+)/g)].map((m) => m[1]);
  assert.ok(usesLines.length >= 4, 'expected pinned actions in pages.yml');
  for (const actionRef of usesLines) {
    assert.match(
      actionRef,
      /@[0-9a-f]{40}$/,
      `Action in pages.yml must be pinned to 40-char SHA, got: ${actionRef}`
    );
  }
});
