/**
 * Test helper: stub a signed VC-JWT status list (API-05) where only
 * `revokedIdx` (MSB-first bitstring) is revoked, and wire the status-list
 * key resolver to the given issuer key. Used by tests that exercise the
 * active verifier path, which fails closed on a missing status claim (#293).
 */
import { vi } from 'vitest';
import { statusResolver } from '@askmi/shared-crypto';

export const TEST_STATUS_LIST_URI = 'https://status.test.example/list-1';

export async function stubSignedStatusList(
  issuerKeys: CryptoKeyPair,
  issuerUri: string,
  revokedIdx?: number,
  uri: string = TEST_STATUS_LIST_URI
): Promise<void> {
  const bitstring = new Uint8Array(64);
  if (revokedIdx !== undefined) {
    bitstring[Math.floor(revokedIdx / 8)] = 1 << (7 - (revokedIdx % 8));
  }
  const statusList = {
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    id: uri,
    type: ['VerifiableCredential', 'StatusList2021Credential'],
    issuer: issuerUri,
    issuanceDate: new Date().toISOString(),
    credentialSubject: {
      id: `${uri}#list`,
      type: 'StatusList2021',
      statusPurpose: 'revocation',
      encodedList: Buffer.from(bitstring).toString('base64'),
    },
  };
  const b64u = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
  const enc = (value: unknown) => b64u(new TextEncoder().encode(JSON.stringify(value)));
  const signingInput = `${enc({ alg: 'ES256', typ: 'vc+jwt' })}.${enc({
    iss: issuerUri,
    iat: Math.floor(Date.now() / 1000),
    vc: statusList,
  })}`;
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    issuerKeys.privateKey,
    new TextEncoder().encode(signingInput)
  );
  const jws = `${signingInput}.${b64u(new Uint8Array(sig))}`;
  const fetchFn = vi.fn().mockResolvedValue({ ok: true, text: async () => jws });
  statusResolver.setFetch(fetchFn as never);
  statusResolver.setStatusListKeyResolver(async (iss) =>
    iss === issuerUri ? issuerKeys.publicKey : null
  );
}
