import { describe, test, expect, beforeAll } from 'vitest';
import { createHash } from 'node:crypto';
import {
  buildOpenID4VPHandover,
  buildOpenID4VPDCAPIHandover,
  openID4VPSessionTranscript,
} from '../src/handover';
import { buildDeviceAuthenticationBytes, verifyDeviceSignature, verifyDeviceAuth } from '../src/device-auth';
import { createSign1 } from '../src/cose';
import { encode, decodeMdoc, EmbeddedCbor } from '../src/cbor';
import { parseDeviceResponse } from '../src/mdoc-parser';
import { exportCoseKey } from '../src/cose-key';
import type { MobileSecurityObject, SessionTranscript } from '../src/mdoc-types';

const DOCTYPE = 'org.iso.18013.5.1.mDL';
let device: CryptoKeyPair;

beforeAll(async () => {
  device = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
});

const sha256 = (b: Uint8Array) => new Uint8Array(createHash('sha256').update(b).digest());
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

describe('API-04: OpenID4VP 1.0 Handover (Appendix B.2.6)', () => {
  test('redirect handover = ["OpenID4VPHandover", sha256(CBOR([clientId, nonce, null, responseUri]))]', async () => {
    const h = await buildOpenID4VPHandover({
      clientId: 'x509_san_dns:verifier.example',
      nonce: 'n-0S6_WzA2Mj',
      responseUri: 'https://verifier.example/post',
    });
    expect(h[0]).toBe('OpenID4VPHandover');
    const expected = sha256(encode(['x509_san_dns:verifier.example', 'n-0S6_WzA2Mj', null, 'https://verifier.example/post']));
    expect(hex(h[1] as Uint8Array)).toBe(hex(expected));
  });

  test('matches the example hashes in OpenID4VP 1.0 Appendix B.2.6.1 and B.2.6.2', async () => {
    const nonce = 'exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA';
    const jwkThumbprint = new Uint8Array(
      Buffer.from('4283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047', 'hex')
    );
    const redirect = await buildOpenID4VPHandover({
      clientId: 'x509_san_dns:example.com',
      nonce,
      jwkThumbprint,
      responseUri: 'https://example.com/response',
    });
    expect(hex(redirect[1] as Uint8Array)).toBe(
      '048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac'
    );
    const dcApi = await buildOpenID4VPDCAPIHandover({ origin: 'https://example.com', nonce, jwkThumbprint });
    expect(hex(dcApi[1] as Uint8Array)).toBe(
      'fbece366f4212f9762c74cfdbf83b8c69e371d5d68cea09cb4c48ca6daab761a'
    );
  });

  test('redirect handover binds jwkThumbprint (encrypted response) and every field', async () => {
    const thumb = new Uint8Array(32).fill(7);
    const base = { clientId: 'c', nonce: 'n', responseUri: 'https://r' };
    const plain = hex((await buildOpenID4VPHandover(base))[1] as Uint8Array);
    const withThumb = hex((await buildOpenID4VPHandover({ ...base, jwkThumbprint: thumb }))[1] as Uint8Array);
    expect(withThumb).not.toBe(plain);
    for (const changed of [{ clientId: 'c2' }, { nonce: 'n2' }, { responseUri: 'https://r2' }]) {
      expect(hex((await buildOpenID4VPHandover({ ...base, ...changed }))[1] as Uint8Array)).not.toBe(plain);
    }
  });

  test('DC API handover = ["OpenID4VPDCAPIHandover", sha256(CBOR([origin, nonce, null]))]', async () => {
    const h = await buildOpenID4VPDCAPIHandover({ origin: 'https://verifier.example', nonce: 'n' });
    expect(h[0]).toBe('OpenID4VPDCAPIHandover');
    expect(hex(h[1] as Uint8Array)).toBe(hex(sha256(encode(['https://verifier.example', 'n', null]))));
  });

  test('rejects malformed inputs', async () => {
    await expect(buildOpenID4VPHandover({ clientId: '', nonce: 'n', responseUri: 'r' })).rejects.toThrow();
    await expect(buildOpenID4VPHandover({ clientId: 'c', nonce: 'n', responseUri: 'r', jwkThumbprint: new Uint8Array(16) })).rejects.toThrow();
    await expect(buildOpenID4VPDCAPIHandover({ origin: 'origin:https://x', nonce: 'n' })).rejects.toThrow();
  });

  test('SessionTranscript is [null, null, Handover]; a signature for one verifier fails for another', async () => {
    const t1 = openID4VPSessionTranscript(await buildOpenID4VPHandover({ clientId: 'verifier-a', nonce: 'n', responseUri: 'https://a/post' }));
    const t2 = openID4VPSessionTranscript(await buildOpenID4VPHandover({ clientId: 'verifier-b', nonce: 'n', responseUri: 'https://a/post' }));
    expect(t1[0]).toBeNull();
    expect(t1[1]).toBeNull();
    const sig = await createSign1({
      payload: buildDeviceAuthenticationBytes(t1, DOCTYPE),
      privateKey: device.privateKey,
      detachedPayload: true,
    });
    expect((await verifyDeviceSignature(sig, device.publicKey, t1, DOCTYPE)).valid).toBe(true);
    expect((await verifyDeviceSignature(sig, device.publicKey, t2, DOCTYPE)).valid).toBe(false);
  });
});

describe('API-04: DeviceNameSpacesBytes are verified as received', () => {
  // Non-canonical encoding: keys in descending order. A canonical re-encoder sorts them,
  // which changes the bytes; the signature covers the bytes as sent.
  const rawNameSpaces = new Uint8Array([
    0xa2,
    0x64, ...Buffer.from('z.ns'), 0xa1, 0x61, 0x78, 0x01,
    0x64, ...Buffer.from('a.ns'), 0xa1, 0x61, 0x79, 0x02,
  ]);

  test('raw bytes differ from a canonical re-encoding of the same map', () => {
    const decoded = decodeMdoc<Map<string, unknown>>(rawNameSpaces);
    expect(hex(encode(decoded))).not.toBe(hex(rawNameSpaces));
  });

  test('parsed DeviceResponse keeps the bytes and device auth verifies over them', async () => {
    const transcript: SessionTranscript = [null, null, 'handover'];
    const deviceSignature = await createSign1({
      payload: buildDeviceAuthenticationBytes(transcript, DOCTYPE, rawNameSpaces),
      privateKey: device.privateKey,
      detachedPayload: true,
    });
    const response = encode(new Map<string, unknown>([
      ['version', '1.0'],
      ['documents', [new Map<string, unknown>([
        ['docType', DOCTYPE],
        ['issuerSigned', new Map<string, unknown>([['nameSpaces', new Map()], ['issuerAuth', new Uint8Array([0x80])]])],
        ['deviceSigned', new Map<string, unknown>([
          ['nameSpaces', new EmbeddedCbor(rawNameSpaces)],
          ['deviceAuth', new Map([['deviceSignature', deviceSignature]])],
        ])],
      ])]],
      ['status', 0],
    ]));
    const parsed = parseDeviceResponse(response);
    const deviceSigned = parsed.documents[0].deviceSigned!;
    expect(hex(deviceSigned.nameSpacesBytes!)).toBe(hex(rawNameSpaces));

    const mso = {
      docType: DOCTYPE,
      deviceKeyInfo: { deviceKey: await exportCoseKey(device.publicKey) },
    } as unknown as MobileSecurityObject;
    // As received → valid
    expect((await verifyDeviceAuth(deviceSigned.deviceAuth, mso, transcript, undefined, deviceSigned.nameSpacesBytes)).valid).toBe(true);
    // Re-encoded map (the pre-fix behaviour) → the same honest signature fails
    expect((await verifyDeviceAuth(deviceSigned.deviceAuth, mso, transcript, undefined, deviceSigned.nameSpaces)).valid).toBe(false);
  });
});
