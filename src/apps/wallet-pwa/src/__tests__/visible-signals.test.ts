import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import {
  collectVisibleSignals,
  POTENTIAL_SIGNALS,
  UNKNOWN_SIGNALS,
  type SignalEnv,
} from '../utils/visible-signals';

const env = (): SignalEnv => ({
  navigator: {
    userAgent: 'TestAgent/1.0',
    userAgentData: {
      brands: [{ brand: 'Chromium', version: '140' }],
      platform: 'Linux',
      mobile: false,
    },
    languages: ['de-AT', 'en'],
    hardwareConcurrency: 8,
    deviceMemory: 4,
    maxTouchPoints: 0,
    globalPrivacyControl: true,
    doNotTrack: null,
    cookieEnabled: true,
    connection: { effectiveType: '4g' },
    permissions: { query: vi.fn().mockResolvedValue({ state: 'prompt' }) },
  },
  screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24 },
  devicePixelRatio: 1,
  matchMedia: (q: string) => ({ matches: q === '(prefers-color-scheme: dark)' }),
  timeZone: 'Europe/Vienna',
});

const byId = async (e: SignalEnv) =>
  Object.fromEntries((await collectVisibleSignals(e)).map((s) => [s.id, s]));

describe('collectVisibleSignals', () => {
  it('never prints "undefined" when the screen reports only some of its values', async () => {
    const s = await byId({ ...env(), screen: { width: 1920, availWidth: 1920 } });
    expect(s.screen.value).not.toContain('undefined');
  });

  it('reads the observed values from the environment it is given', async () => {
    const s = await byId(env());
    expect(s.browser.value).toContain('TestAgent/1.0');
    expect(s.browser.value).toContain('Chromium 140');
    expect(s.languages.value).toBe('de-AT, en');
    expect(s.timezone.value).toBe('Europe/Vienna');
    expect(s.screen.value).toContain('1920×1080');
    expect(s.display.value).toContain('dark');
    expect(s.privacy.value).toContain('Global Privacy Control: on');
    expect(s.permissions.value).toContain('camera: prompt');
  });

  it('says "not exposed" when an API is missing or throws', async () => {
    const s = await byId({
      navigator: {
        permissions: { query: vi.fn().mockRejectedValue(new TypeError('unsupported')) },
      },
    });
    for (const signal of Object.values(s)) expect(signal.value).toContain('not exposed');
  });

  it('labels every item and explains it (G4)', async () => {
    const all = [...(await collectVisibleSignals(env())), ...POTENTIAL_SIGNALS, ...UNKNOWN_SIGNALS];
    for (const s of all) {
      expect(['observed', 'potential', 'unknown']).toContain(s.layer);
      expect(s.reveals.length).toBeGreaterThan(0);
      if (s.layer !== 'observed') expect(s).not.toHaveProperty('value');
    }
  });

  it('flags display preferences as sensitive only when an accessibility setting is on', async () => {
    expect((await byId(env())).display.sensitive).toBe(false);
    const reduced = {
      ...env(),
      matchMedia: (q: string) => ({ matches: q === '(prefers-reduced-motion: reduce)' }),
    };
    expect((await byId(reduced)).display.sensitive).toBe(true);
    const contrast = {
      ...env(),
      matchMedia: (q: string) => ({ matches: q === '(prefers-contrast: more)' }),
    };
    expect((await byId(contrast)).display.sensitive).toBe(true);
  });

  it('gives the browser row a short form without the full user-agent string', async () => {
    const browser = (await byId(env())).browser;
    expect(browser.layer === 'observed' && browser.short).toBe('Chromium 140 · Linux · not mobile');
    expect(browser.layer === 'observed' && browser.full).toBe('TestAgent/1.0');
  });

  it('has no service import, network call, storage, score or hash (G1-G3)', () => {
    const src = readFileSync(resolve(__dirname, '../utils/visible-signals.ts'), 'utf8');
    expect(src).not.toMatch(/^import /m);
    expect(src).not.toMatch(
      /fetch\(|XMLHttpRequest|sendBeacon|WebSocket|RTCPeerConnection|new Image|localStorage|sessionStorage|indexedDB|crypto\.|score/i
    );
  });
});
