import { readFileSync } from 'node:fs';
import { URL as FileURL } from 'node:url';
import { expect, it } from 'vitest';

it('publishes the Home Screen entry within each wallet deployment path', () => {
  const contents = (path: string) => readFileSync(new FileURL(path, import.meta.url), 'utf8');
  expect(contents('../../index.html')).toContain('href="%BASE_URL%wallet.webmanifest"');
  const manifest = JSON.parse(contents('../../public/wallet.webmanifest'));
  expect(manifest.display).toBe('standalone');
  for (const root of [
    'https://late-bloomer420.github.io/miTch/wallet/',
    'https://askmi-wallet.pages.dev/',
  ]) {
    const manifestUrl = new URL('wallet.webmanifest', root);
    for (const field of ['id', 'start_url', 'scope']) {
      expect(new URL(manifest[field], manifestUrl).href).toBe(root);
    }
    const icon = new URL(manifest.icons[0].src, manifestUrl);
    expect(icon.href).toBe(root + 'wallet-icon.svg');
    expect(contents('../../public/wallet-icon.svg')).toContain('<svg');
  }
});
