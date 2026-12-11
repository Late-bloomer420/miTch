import { describe, it, expect, vi, afterEach } from 'vitest';
import request from 'supertest';

// #293: the status-list URI embedded in credentials must follow ISSUER_BASE_URL, so a
// verifier on another host can reach it. Module-level config, so import after setting env.
afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetModules();
});

async function issue(app: import('express').Express) {
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
  const res = await request(app).post('/credential').send({ proof: { jwk } });
  expect(res.status).toBe(200);
  return JSON.parse(Buffer.from(res.body.credential.split('~')[0].split('.')[1], 'base64url').toString());
}

describe('#293: status-list URI uses the public issuer base URL', () => {
  it('embeds ISSUER_BASE_URL (trailing slash trimmed) in credential and served list', async () => {
    vi.stubEnv('ISSUER_BASE_URL', 'https://issuer.example.test/');
    const { app, ready } = await import('./index');
    await ready;
    const payload = await issue(app);
    expect(payload.status.status_list.uri).toBe('https://issuer.example.test/status-list/1');
    const list = await request(app).get('/status-list/1');
    expect(list.body.id).toBe('https://issuer.example.test/status-list/1');
  });

  it('keeps the local default when ISSUER_BASE_URL is unset', async () => {
    vi.stubEnv('ISSUER_BASE_URL', '');
    const { app, ready } = await import('./index');
    await ready;
    const payload = await issue(app);
    expect(payload.status.status_list.uri).toMatch(/^http:\/\/localhost:\d+\/status-list\/1$/);
  });
});
