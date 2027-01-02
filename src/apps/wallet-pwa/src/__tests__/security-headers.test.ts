import { describe, expect, it, vi } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import {
  assertWalletSecurityHeaders,
  fetchEntryModule,
  parsePagesHeadersFile,
} from '../../scripts/verify-headers.mjs';

describe('Cloudflare Pages _headers (PR-D / S2)', () => {
  const headersPath = path.resolve(__dirname, '../../public/_headers');

  it('defines all required security headers and strict CSP including frame-ancestors none', () => {
    const raw = fs.readFileSync(headersPath, 'utf8');
    const routes = parsePagesHeadersFile(raw);
    const wildcardHeaders = routes.get('/*');
    expect(wildcardHeaders).toBeDefined();
    expect(() => assertWalletSecurityHeaders(wildcardHeaders)).not.toThrow();
  });

  it('rejects a policy missing frame-ancestors none or containing unsafe-eval', () => {
    const raw = fs.readFileSync(headersPath, 'utf8');
    const wildcardHeaders = parsePagesHeadersFile(raw).get('/*')!;

    const withoutFrameAncestors = {
      ...wildcardHeaders,
      'content-security-policy': wildcardHeaders['content-security-policy'].replace(
        /;?\s*frame-ancestors\s+'none'/i,
        ''
      ),
    };
    expect(() => assertWalletSecurityHeaders(withoutFrameAncestors)).toThrow(/frame-ancestors/i);

    const withUnsafeEval = {
      ...wildcardHeaders,
      'content-security-policy': wildcardHeaders['content-security-policy'].replace(
        "script-src 'self'",
        "script-src 'self' 'unsafe-eval'"
      ),
    };
    expect(() => assertWalletSecurityHeaders(withUnsafeEval)).toThrow(/script-src|unsafe-eval/i);
  });
});

describe('post-deploy entry module check', () => {
  const html = () => new Response('<html>', { headers: { 'content-type': 'text/html' } });
  const js = () => new Response('', { headers: { 'content-type': 'application/javascript' } });
  const sleep = async () => {};

  it('waits until the new asset is served as JavaScript', async () => {
    const queue = [html(), html(), js()];
    const { type } = await fetchEntryModule('https://wallet.test/a.js', {
      fetchImpl: async () => queue.shift()!,
      sleep,
    });
    expect(type).toContain('javascript');
    expect(queue).toHaveLength(0);
  });

  it('works with the defaults the live check uses', async () => {
    vi.stubGlobal('fetch', async () => js());
    try {
      const { type } = await fetchEntryModule('https://wallet.test/a.js');
      expect(type).toContain('javascript');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('stops after the attempt limit and reports the wrong type', async () => {
    let calls = 0;
    const { type } = await fetchEntryModule('https://wallet.test/a.js', {
      fetchImpl: async () => {
        calls += 1;
        return html();
      },
      sleep,
      attempts: 4,
    });
    expect(calls).toBe(4);
    expect(type).toContain('text/html');
  });
});
