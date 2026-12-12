/**
 * What any website can read about this browser without asking (#220).
 * Design: docs/superpowers/specs/2026-10-27-pre-login-visibility-panel-design.md
 *
 * Pure and on-device: no imports, no network, no persistence, no combined identifier.
 */

interface SignalBase {
  id: string;
  label: string;
  reveals: string;
  sensitive?: boolean;
}

export type VisibleSignal =
  | (SignalBase & { layer: 'observed'; value: string; short?: string; full?: string })
  | (SignalBase & { layer: 'potential' | 'unknown' });

export type ObservedSignal = Extract<VisibleSignal, { layer: 'observed' }>;

/** The slice of the browser the collector reads. Everything is optional: browsers differ. */
export interface SignalEnv {
  navigator?: {
    userAgent?: string;
    userAgentData?: {
      brands?: { brand: string; version: string }[];
      platform?: string;
      mobile?: boolean;
    };
    languages?: readonly string[];
    hardwareConcurrency?: number;
    deviceMemory?: number;
    maxTouchPoints?: number;
    globalPrivacyControl?: boolean;
    doNotTrack?: string | null;
    cookieEnabled?: boolean;
    connection?: { effectiveType?: string };
    permissions?: { query(d: { name: PermissionName }): Promise<{ state: string }> };
  };
  screen?: {
    width?: number;
    height?: number;
    availWidth?: number;
    availHeight?: number;
    colorDepth?: number;
  };
  devicePixelRatio?: number;
  matchMedia?: (query: string) => { matches: boolean };
  timeZone?: string;
}

const NOT_EXPOSED = 'not exposed by this browser';

const parts = (...items: (string | false | undefined)[]): string =>
  items.filter(Boolean).join(' · ') || NOT_EXPOSED;

const size = (w?: number, h?: number): string | undefined =>
  w === undefined || h === undefined ? undefined : `${w}×${h}`;

const has = <T>(v: T | undefined | null, format: (v: T) => string): string | undefined =>
  v === undefined || v === null ? undefined : format(v);

// Only the accessibility settings can hint at health needs; dark mode alone cannot.
function displayPreferences(matchMedia: SignalEnv['matchMedia']): {
  value: string;
  sensitive: boolean;
} {
  if (!matchMedia) return { value: NOT_EXPOSED, sensitive: false };
  const on = (q: string) => matchMedia(q).matches;
  const reducedMotion = on('(prefers-reduced-motion: reduce)');
  const moreContrast = on('(prefers-contrast: more)');
  return {
    value: parts(
      on('(prefers-color-scheme: dark)') ? 'dark mode' : 'light or no preference',
      reducedMotion ? 'reduced motion' : 'motion not reduced',
      moreContrast ? 'more contrast' : 'contrast not increased'
    ),
    sensitive: reducedMotion || moreContrast,
  };
}

// Querying a permission state never shows a prompt.
async function permissionStates(permissions: NonNullable<SignalEnv['navigator']>['permissions']) {
  if (!permissions) return NOT_EXPOSED;
  const states = await Promise.all(
    (['geolocation', 'camera', 'microphone', 'notifications'] as const).map(async (name) => {
      try {
        return `${name}: ${(await permissions.query({ name })).state}`;
      } catch {
        return `${name}: ${NOT_EXPOSED}`;
      }
    })
  );
  return states.join(' · ');
}

export async function collectVisibleSignals(env: SignalEnv): Promise<ObservedSignal[]> {
  const nav = env.navigator ?? {};
  const uaData = nav.userAgentData;
  const screen = env.screen ?? {};
  const observed = (
    id: string,
    label: string,
    value: string,
    reveals: string,
    extra: { sensitive?: boolean; short?: string; full?: string } = {}
  ): ObservedSignal => ({ layer: 'observed', id, label, value, reveals, ...extra });

  const lowEntropy = [
    ...(uaData?.brands?.map((b) => `${b.brand} ${b.version}`) ?? []),
    uaData?.platform,
    has(uaData?.mobile, (m) => (m ? 'mobile' : 'not mobile')),
  ];

  const display = displayPreferences(env.matchMedia);

  return [
    observed(
      'browser',
      'Browser and operating system',
      parts(...lowEntropy, nav.userAgent),
      'Your browser, its version and your operating system.',
      { short: lowEntropy.filter(Boolean).join(' · '), full: nav.userAgent }
    ),
    observed(
      'languages',
      'Languages',
      parts(nav.languages?.join(', ')),
      'Which languages you read, which often hints at your country.'
    ),
    observed('timezone', 'Time zone', parts(env.timeZone), 'Roughly where you are.'),
    observed(
      'screen',
      'Screen',
      parts(
        size(screen.width, screen.height),
        has(size(screen.availWidth, screen.availHeight), (s) => `usable ${s}`),
        has(env.devicePixelRatio, (r) => `pixel ratio ${r}`),
        has(screen.colorDepth, (d) => `${d}-bit colour`)
      ),
      'Your device class. Combined with other values it narrows you down.'
    ),
    observed(
      'hardware',
      'Hardware',
      parts(
        has(nav.hardwareConcurrency, (n) => `${n} processor threads`),
        has(nav.deviceMemory, (n) => `about ${n} GB memory`)
      ),
      'Roughly what price class your device is in.'
    ),
    observed(
      'touch',
      'Touch',
      parts(has(nav.maxTouchPoints, (n) => `${n} touch points`)),
      'Whether this is likely a phone, tablet or desktop.'
    ),
    observed(
      'display',
      'Display preferences',
      display.value,
      'Your settings. Accessibility settings can hint at health needs.',
      { sensitive: display.sensitive }
    ),
    observed(
      'privacy',
      'Privacy signals',
      parts(
        has(nav.globalPrivacyControl, (v) => `Global Privacy Control: ${v ? 'on' : 'off'}`),
        has(nav.doNotTrack, (v) => `Do Not Track: ${v}`),
        has(nav.cookieEnabled, (v) => `cookies: ${v ? 'enabled' : 'disabled'}`)
      ),
      'Whether you asked sites not to track you. Ironically, this is also a signal.'
    ),
    observed(
      'connection',
      'Connection',
      parts(nav.connection?.effectiveType),
      'Your rough network type.'
    ),
    observed(
      'permissions',
      'Permissions for this site',
      await permissionStates(nav.permissions),
      'Whether this site already has access.'
    ),
  ];
}

const note = (
  layer: 'potential' | 'unknown',
  id: string,
  label: string,
  reveals: string
): VisibleSignal => ({ layer, id, label, reveals });

/** Static text only. Nothing here is computed, on purpose. */
export const POTENTIAL_SIGNALS: readonly VisibleSignal[] = [
  note(
    'potential',
    'ip',
    'IP address and approximate location',
    'Every server you contact sees it. This panel does not look it up.'
  ),
  note(
    'potential',
    'fingerprint',
    'Graphics and audio fingerprints, GPU model, installed fonts',
    'Tiny differences that can identify a device across sites.'
  ),
  note(
    'potential',
    'client-hints',
    'Exact operating system version and device model',
    'Available on request in Chromium browsers.'
  ),
  note(
    'potential',
    'sensors',
    'Precise location, camera, microphone',
    'Only after you allow a permission prompt.'
  ),
  note(
    'potential',
    'cookies',
    'Cookies, storage and third-party scripts',
    'Recognise you when you come back, and across sites.'
  ),
  note(
    'potential',
    'behaviour',
    'How you type, scroll and move the mouse',
    'Habits that can help tell people apart.'
  ),
];

export const UNKNOWN_SIGNALS: readonly VisibleSignal[] = [
  note('unknown', 'retention', 'What servers store about you', 'And for how long they keep it.'),
  note(
    'unknown',
    'profiling',
    'Whether it is combined into a profile',
    'With data from other sites or sources.'
  ),
  note('unknown', 'sharing', 'Who it is shared with or sold to', 'A browser cannot show this.'),
];
