import { timingSafeEqual } from 'node:crypto';

const encoder = new TextEncoder();
const format = /^Bearer ([A-Za-z0-9_-]{1,48})\.([A-Za-z0-9_-]{43})$/i;
const validSecret = /^[A-Za-z0-9_-]{43}$/;
const fakeSecret = 'A'.repeat(43);

export function authenticateSandboxMerchant(authorization: string, registry: string): string | null {
  const match = format.exec(authorization);
  if (!match || registry.length > 8192) return null;
  try {
    const merchants: unknown = JSON.parse(registry);
    if (!merchants || typeof merchants !== 'object' || Array.isArray(merchants)) return null;
    const [, owner, candidate] = match;
    const keys = merchants as Record<string, unknown>;
    const entries = Object.entries(keys);
    if (entries.length > 64 || entries.some(([label, secret]) =>
      !/^[A-Za-z0-9_-]{1,48}$/.test(label) || typeof secret !== 'string' || !validSecret.test(secret)
    ) || new Set(entries.map(([, secret]) => secret)).size !== entries.length) return null;
    const item = Object.hasOwn(keys, owner) ? keys[owner] : undefined;
    const configured = typeof item === 'string' && validSecret.test(item) ? item : undefined;
    const matches = timingSafeEqual(encoder.encode(candidate), encoder.encode(configured ?? fakeSecret));
    return matches && configured ? owner : null;
  } catch {
    return null;
  }
}
