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

// API-04: the mDL is bound to the wallet's device key; the holder can produce a valid DeviceAuth.

async function issuerKey(): Promise<CryptoKey> {
  const jwks = await request(app).get('/.well-known/jwks.json');
  return crypto.subtle.importKey('jwk', jwks.body.keys[0], { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
}

describe('issuer-mock /credential/mdoc', () => {
  it('rejects a request without a device key (fail-closed)', async () => {
    await ready;
    expect((await request(app).post('/credential/mdoc').send({})).status).toBe(400);
    expect(
      (await request(app).post('/credential/mdoc').send({ proof: { jwk: { kty: 'OKP', crv: 'Ed25519', x: 'AA' } } })).status
    ).toBe(400);
  });

  it('rejects a private JWK (the wallet must never send its private key)', async () => {
    await ready;
    const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const priv = await crypto.subtle.exportKey('jwk', kp.privateKey);
    expect((await request(app).post('/credential/mdoc').send({ proof: { jwk: priv } })).status).toBe(400);
  });

  it('binds the wallet key: holder signs DeviceAuth, verifier accepts; another key is rejected', async () => {
    await ready;
    const device = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const res = await request(app)
      .post('/credential/mdoc')
      .send({ proof: { jwk: await crypto.subtle.exportKey('jwk', device.publicKey) } });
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
});
