import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import {
  assertWalletSecurityHeaders,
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
