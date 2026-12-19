import { afterEach, describe, expect, it, vi } from 'vitest';
import { StatusListRevocationChecker } from '../index.js';
import { makeStatusListCredential, makeStatusListEntry, signStatusListCredential } from '../test-helpers.js';

const start = Date.UTC(2026, 11, 19);
const entry = makeStatusListEntry(0);

async function fixture({ exp, ttl, local }: { exp: number; ttl: number; local: number }) {
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const list = makeStatusListCredential({ encodedList: 'AAAAAA==' });
  const first = await signStatusListCredential(list, keys.privateKey, { exp: start / 1000 + exp, ttl });
  const next = await signStatusListCredential(list, keys.privateKey, { exp: start / 1000 + 300, ttl: 30 });
  const fetchFn = vi.fn<typeof fetch>().mockImplementation(async () => new Response(first));
  const checker = new StatusListRevocationChecker({
    statusListMode: 'live',
    cacheTtlMs: local,
    resolveStatusListKey: async () => keys.publicKey,
    fetchFn,
  });
  return { checker, fetchFn, next };
}

afterEach(() => vi.useRealTimers());

describe('authenticated status-list freshness', () => {
  it.each([
    { boundary: 'exp', exp: 6, ttl: 90, local: 90_000, from: 6_000 },
    { boundary: 'ttl', exp: 90, ttl: 6, local: 90_000, from: 6_000 },
    { boundary: 'local limit', exp: 90, ttl: 90, local: 6_000, from: 6_000 },
  ])('refreshes at $boundary, not before', async ({ exp, ttl, local, from }) => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(start);
    const { checker, fetchFn, next } = await fixture({ exp, ttl, local });
    await expect(checker.checkRevocation(entry)).resolves.toMatchObject({ decision: 'ALLOW', fromCache: false });
    fetchFn.mockImplementation(async () => new Response(next));
    vi.setSystemTime(start + from - 1);
    await expect(checker.checkRevocation(entry)).resolves.toMatchObject({ decision: 'ALLOW', fromCache: true });
    expect(fetchFn).toHaveBeenCalledTimes(1);
    vi.setSystemTime(start + from);
    await expect(checker.checkRevocation(entry)).resolves.toMatchObject({ decision: 'ALLOW', fromCache: false });
    expect(fetchFn).toHaveBeenCalledTimes(2);
  });

  it.each([
    { boundary: 'exp', exp: 10, ttl: 30 },
    { boundary: 'ttl', exp: 30, ttl: 10 },
  ])('deduplicates failed refreshes and stops low-risk grace at signed $boundary', async ({ exp, ttl }) => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(start);
    const { checker, fetchFn } = await fixture({ exp, ttl, local: 5_000 });
    const batch = [
      { statusEntry: entry, riskTier: 'low' as const },
      { statusEntry: makeStatusListEntry(1), riskTier: 'high' as const },
    ];
    expect((await checker.checkRevocationBatch(batch)).map(x => x.decision)).toEqual(['ALLOW', 'ALLOW']);
    expect(fetchFn).toHaveBeenCalledTimes(1);
    fetchFn.mockImplementation(async () => new Response(null, { status: 503 }));
    vi.setSystemTime(start + 5_000);
    const stale = await checker.checkRevocationBatch(batch);
    expect(stale[0]).toMatchObject({ decision: 'ALLOW', graceMode: true });
    expect(stale[1]).toMatchObject({ decision: 'DENY', reason: 'STATUS_SOURCE_UNAVAILABLE' });
    expect(fetchFn).toHaveBeenCalledTimes(2);
    vi.setSystemTime(start + 10_000);
    const expired = await checker.checkRevocationBatch(batch);
    for (const result of expired) {
      expect(result).toMatchObject({ decision: 'DENY', reason: 'STATUS_SOURCE_UNAVAILABLE', graceMode: false });
    }
    expect(fetchFn).toHaveBeenCalledTimes(3);
  });

  it('checks one freshly obtained list for a batch at ttl zero, but never reuses it as fresh', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(start);
    const { checker, fetchFn } = await fixture({ exp: 50, ttl: 0, local: 90_000 });
    const batch = [{ statusEntry: entry }, { statusEntry: makeStatusListEntry(1) }];
    expect((await checker.checkRevocationBatch(batch)).map(x => x.decision)).toEqual(['ALLOW', 'ALLOW']);
    expect(fetchFn).toHaveBeenCalledTimes(1);
    await expect(checker.checkRevocation(entry)).resolves.toMatchObject({ decision: 'ALLOW', fromCache: false });
    expect(fetchFn).toHaveBeenCalledTimes(2);
  });
});
