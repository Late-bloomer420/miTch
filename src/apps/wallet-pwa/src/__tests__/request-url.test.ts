import { afterEach, describe, expect, it } from 'vitest';
import { walletRoute } from '../runtime';
import { removeRequestFromUrl } from '../utils/request-url';

const origin = window.location.origin;

describe('removeRequestFromUrl', () => {
  afterEach(() => window.history.replaceState({}, '', `${origin}/`));

  it.each(['/', '//', '/wallet/'])('keeps the path %s and stays in the wallet', (path) => {
    window.history.replaceState(
      {},
      '',
      `${origin}${path}?endpoint=https://v.test&scenario=liquor-store&sessionId=old#x`
    );
    removeRequestFromUrl();
    expect(window.location.href).toBe(`${origin}${path}?demo=wallet`);
    expect(walletRoute(window.location.search)).toBe('wallet');
  });
});
