// @vitest-environment node
import { describe, it, expect, beforeEach } from 'vitest';
import {
  buildOpenID4VPHandover,
  decodeCoseSign1,
  decodeMdoc,
  importCoseKey,
  openID4VPSessionTranscript,
  parseDeviceResponse,
  verifyDeviceSignature,
} from '@askmi/mdoc';
import { WalletService } from '../services/WalletService';
import { deleteKey } from '../utils/crypto-db';

// API-04: the wallet's proximity mdoc presentation carries a real DeviceAuth
// (previously a constant 0xdeadbeef "mock signature").

const NS = 'org.iso.18013.5.1';
const DOCTYPE = 'org.iso.18013.5.1.mDL';

/** Device key as bound by the issuer in the MSO (not as claimed by the wallet). */
async function msoDeviceKey(issuerAuth: Uint8Array): Promise<CryptoKey> {
  const payload = decodeCoseSign1(issuerAuth).payload!;
  const mso = decodeMdoc<Map<string, unknown>>(payload);
  const deviceKeyInfo = mso.get('deviceKeyInfo') as Map<string, unknown>;
  return importCoseKey(deviceKeyInfo.get('deviceKey') as Map<number, unknown>);
}

describe('API-04: wallet proximity DeviceAuth', () => {
  let wallet: WalletService;
  beforeEach(async () => {
    wallet = new WalletService();
    await wallet.initialize('test-pin-1234', 'mdoc-device-auth-test');
  });

  it('signs DeviceAuthenticationBytes with the MSO-bound device key; another transcript fails', async () => {
    const transcript = openID4VPSessionTranscript(
      await buildOpenID4VPHandover({ clientId: 'did:askmi:proximity-reader', nonce: 'n-1', responseUri: 'https://reader/post' })
    );
    const bytes = await wallet.generateProximityResponse('mdoc-mdl-001', [{ ns: NS, element: 'given_name' }], transcript, {
      decisionId: 'mdoc-device-auth',
      verifierDid: 'did:askmi:proximity-reader',
    });
    const doc = parseDeviceResponse(bytes).documents[0];
    const deviceSigned = doc.deviceSigned!;
    // Sent as DeviceNameSpacesBytes (Tag 24): the parser recovers the exact bytes.
    expect(deviceSigned.nameSpacesBytes).toBeDefined();
    expect(Array.from(deviceSigned.deviceAuth.deviceSignature!)).not.toEqual([0xde, 0xad, 0xbe, 0xef]);
    // Transmitted COSE payload is nil (detached).
    expect(decodeCoseSign1(deviceSigned.deviceAuth.deviceSignature!).payload).toBeNull();

    const key = await msoDeviceKey(doc.issuerSigned.issuerAuth);
    const sig = deviceSigned.deviceAuth.deviceSignature!;
    expect((await verifyDeviceSignature(sig, key, transcript, DOCTYPE, deviceSigned.nameSpacesBytes)).valid).toBe(true);

    const otherTranscript = openID4VPSessionTranscript(
      await buildOpenID4VPHandover({ clientId: 'did:askmi:other-reader', nonce: 'n-1', responseUri: 'https://reader/post' })
    );
    expect((await verifyDeviceSignature(sig, key, otherTranscript, DOCTYPE, deviceSigned.nameSpacesBytes)).valid).toBe(false);
  });

  it('fails closed without a device key instead of sending a placeholder', async () => {
    const fresh = new WalletService();
    await fresh.initialize('test-pin-1234', 'mdoc-device-auth-test');
    // Drop both the durable and the session copy of the device key.
    await deleteKey('mdoc-mdl-001');
    (fresh as unknown as { holderKeys: Map<string, CryptoKeyPair> }).holderKeys.delete('mdoc-mdl-001');
    await expect(
      fresh.generateProximityResponse('mdoc-mdl-001', [{ ns: NS, element: 'given_name' }], [null, null, null], {
        decisionId: 'mdoc-no-key',
        verifierDid: 'did:askmi:proximity-reader',
      })
    ).rejects.toThrow(/device key/);
  });
});
