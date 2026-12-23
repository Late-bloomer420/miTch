import { describe, it, expect } from 'vitest';
import request from 'supertest';
import { app, ready } from './index';
import {
  buildDeviceAuthenticationBytes,
  buildDeviceResponse,
  createSign1,
  decodeMdoc,
  parseDeviceResponse,
  verifyMdocOffline,
  openID4VPSessionTranscript,
  buildOpenID4VPHandover,
  type IssuerSigned,
} from '@askmi/mdoc';

// The mDL is bound to the wallet's device key; the holder can produce a valid DeviceAuth.

async function issuerKey(): Promise<CryptoKey> {
  const jwks = await request(app).get('/.well-known/jwks.json');
  return crypto.subtle.importKey('jwk', jwks.body.keys[0], { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
}

const ISSUER = 'http://localhost:3005';
const seconds = () => Math.floor(Date.now() / 1000);
const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
const newKey = () => crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);

/** OID4VCI key proof, with optional defects. */
async function holderProof(
  key: CryptoKeyPair,
  change: { header?: Record<string, unknown>; payload?: Record<string, unknown> } = {}
): Promise<string> {
  const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', key.publicKey);
  const header = { typ: 'openid4vci-proof+jwt', alg: 'ES256', jwk: { kty, crv, x, y }, ...change.header };
  const input = `${b64(header)}.${b64({ aud: ISSUER, iat: seconds(), ...change.payload })}`;
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    key.privateKey,
    new TextEncoder().encode(input)
  );
  return `${input}.${Buffer.from(signature).toString('base64url')}`;
}

describe('issuer-mock /credential/mdoc', () => {
  const post = (proof?: unknown) => request(app).post('/credential/mdoc').send({ proof });
  const refusal = async (jwt: unknown) => {
    const res = await post({ proof_type: 'jwt', jwt });
    return [res.status, res.body.error, res.body.credential];
  };

  it('issues for a valid proof', async () => {
    await ready;
    expect((await post({ proof_type: 'jwt', jwt: await holderProof(await newKey()) })).status).toBe(200);
  });

  it('rejects a request without a proof, also with a bare public JWK', async () => {
    await ready;
    expect((await post()).status).toBe(400);
    const jwk = await crypto.subtle.exportKey('jwk', (await newKey()).publicKey);
    expect((await post({ jwk })).status).toBe(400);
  });

  it('rejects a proof signed by another key than the one it names', async () => {
    await ready;
    const [named, signer] = [await newKey(), await newKey()];
    const jwt = await holderProof({ publicKey: named.publicKey, privateKey: signer.privateKey });
    expect(await refusal(jwt)).toEqual([400, 'invalid_proof', undefined]);
  });

  it('rejects a proof changed after signing', async () => {
    await ready;
    const [header, , signature] = (await holderProof(await newKey(), { payload: { iat: seconds() - 1000 } })).split('.');
    expect(await refusal(`${header}.${b64({ aud: ISSUER, iat: seconds() })}.${signature}`)).toEqual([400, 'invalid_proof', undefined]);
  });

  it.each([
    ['another audience', { payload: { aud: 'https://other.example' } }],
    ['no audience', { payload: { aud: undefined } }],
    ['an old proof', { payload: { iat: seconds() - 360 } }],
    ['a proof from the future', { payload: { iat: seconds() + 360 } }],
    ['no issue time', { payload: { iat: undefined } }],
    ['another token type', { header: { typ: 'JWT' } }],
    ['alg none', { header: { alg: 'none' } }],
  ])('rejects %s', async (_name, change) => {
    await ready;
    expect(await refusal(await holderProof(await newKey(), change))).toEqual([400, 'invalid_proof', undefined]);
  });

  it('rejects a private JWK (the wallet must never send its private key)', async () => {
    await ready;
    const key = await newKey();
    const jwk = await crypto.subtle.exportKey('jwk', key.privateKey);
    expect(await refusal(await holderProof(key, { header: { jwk } }))).toEqual([400, 'device_key_required', undefined]);
  });

  it.each(['', 'a.b', 'a.b.c', 'bnVsbA.bnVsbA.AA', 42, null])('rejects malformed input %j', async (jwt) => {
    await ready;
    expect((await post({ proof_type: 'jwt', jwt })).status).toBe(400);
  });

  it('binds the wallet key: holder signs DeviceAuth, verifier accepts; another key is rejected', async () => {
    await ready;
    const device = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const res = await request(app)
      .post('/credential/mdoc')
      .send({ proof: { proof_type: 'jwt', jwt: await holderProof(device) } });
    expect(res.status).toBe(200);
    const docBytes = Buffer.from(res.body.credential, 'base64url');
    const doc = decodeMdoc<Map<string, unknown>>(new Uint8Array(docBytes));
    const docType = doc.get('docType') as string;
    const issued = doc.get('issuerSigned') as Map<string, unknown>;
    const issuerSigned = {
      nameSpaces: issued.get('nameSpaces'),
      issuerAuth: issued.get('issuerAuth'),
    } as IssuerSigned;

    const transcript = openID4VPSessionTranscript(
      await buildOpenID4VPHandover({ clientId: 'verifier', nonce: 'n-1', responseUri: 'https://verifier/post' })
    );
    const present = async (signer: CryptoKey) => {
      const deviceSignature = await createSign1({
        payload: buildDeviceAuthenticationBytes(transcript, docType),
        privateKey: signer,
        detachedPayload: true,
      });
      const responseBytes = buildDeviceResponse([
        {
          docType,
          issuerSigned,
          deviceSigned: { nameSpaces: new Map(), deviceAuth: { deviceSignature } },
        },
      ]);
      const parsed = parseDeviceResponse(responseBytes);
      return verifyMdocOffline({
        document: parsed.documents[0],
        sessionTranscript: transcript,
        issuerPublicKey: await issuerKey(),
      });
    };

    const ok = await present(device.privateKey);
    expect(ok.steps.find((s) => s.step === 'device-auth')?.valid).toBe(true);
    expect(ok.valid).toBe(true);

    const other = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const bad = await present(other.privateKey);
    expect(bad.valid).toBe(false);
    expect(bad.steps.find((s) => s.step === 'device-auth')?.valid).toBe(false);
  });

  // Last: it uses up the limit for this file.
  it('limits the number of requests', async () => {
    await ready;
    let last = 0;
    for (let i = 0; i < 61 && last !== 429; i++) last = (await post()).status;
    expect(last).toBe(429);
    expect((await request(app).get('/health')).status).toBe(200);
  });
});
