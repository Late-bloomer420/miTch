import { describe, it, expect } from 'vitest';
import request from 'supertest';
import { app, ready } from './index'; // export `app` (Express) and a `ready` promise for issuer key init if not already exported
import { validateSDJWTVC, extractCNFPublicKey } from '@askmi/shared-crypto';

async function holderJwk() {
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  return { pub: await crypto.subtle.exportKey('jwk', kp.publicKey) };
}

describe('issuer-mock /credential issues vc+sd-jwt', () => {
  it('rejects a request without a holder proof (fail-closed)', async () => {
    await ready;
    const res = await request(app).post('/credential').send({ credential_definition: { type: ['AgeCredential'] } });
    expect(res.status).toBe(400);
  });
  it('issues a vc+sd-jwt bound to the supplied holder key', async () => {
    await ready;
    const { pub } = await holderJwk();
    const res = await request(app).post('/credential').send({ proof: { jwk: pub }, credential_definition: { type: ['AgeCredential'] } });
    expect(res.status).toBe(200);
    expect(res.body.format).toBe('vc+sd-jwt');
    const issuerJwt = res.body.credential.split('~')[0];
    // issuer public key from the mock's jwks
    const jwks = await request(app).get('/.well-known/jwks.json');
    const issuerPub = await crypto.subtle.importKey('jwk', jwks.body.keys[0], { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
    const v = await validateSDJWTVC(issuerJwt, issuerPub);
    expect(v.ok).toBe(true);
    const cnf = await extractCNFPublicKey(v.payload!);
    expect(cnf).not.toBeNull();
  });
  it('names its JWKS signing key in the credential header kid', async () => {
    await ready;
    const { pub } = await holderJwk();
    const res = await request(app).post('/credential').send({ proof: { jwk: pub }, credential_definition: { type: ['AgeCredential'] } });
    const header = JSON.parse(Buffer.from(res.body.credential.split('.')[0], 'base64url').toString());
    const jwks = await request(app).get('/.well-known/jwks.json');
    expect(header.kid).toBe('key-1');
    expect(jwks.body.keys.map((k: { kid: string }) => k.kid)).toEqual([header.kid]);
  });
});

describe('#293: issued credentials carry a status claim', () => {
  it('embeds status.status_list pointing at the served status list', async () => {
    await ready;
    const { pub } = await holderJwk();
    const res = await request(app)
      .post('/credential')
      .send({ proof: { jwk: pub }, credential_definition: { type: ['AgeCredential'] } });
    expect(res.status).toBe(200);
    const payload = JSON.parse(Buffer.from(res.body.credential.split('~')[0].split('.')[1], 'base64url').toString());
    expect(payload.status?.status_list?.idx).toBe(0);
    expect(payload.status?.status_list?.uri).toMatch(/\/status-list\/1$/);
  });
});

describe('API-01.4: issuer identifier matches the verifier default', () => {
  it('signs with ASKMI_DEMO.issuerUri, which the bundled trust list lists', async () => {
    await ready;
    const { ASKMI_DEMO } = await import('@askmi/shared-types');
    const { readFileSync } = await import('node:fs');
    const { pub } = await holderJwk();
    const res = await request(app)
      .post('/credential')
      .send({ proof: { jwk: pub }, credential_definition: { type: ['AgeCredential'] } });
    const payload = JSON.parse(Buffer.from(res.body.credential.split('~')[0].split('.')[1], 'base64url').toString());
    expect(payload.iss).toBe(ASKMI_DEMO.issuerUri);
    const lotl = JSON.parse(readFileSync(new URL('../public/v1/eudi-lotl.json', import.meta.url), 'utf8'));
    expect(lotl.issuers).toContain(ASKMI_DEMO.issuerUri);
  });
});
