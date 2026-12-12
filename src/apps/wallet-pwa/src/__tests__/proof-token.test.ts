import { describe, expect, it } from 'vitest';
import {
  createProofToken,
  decodeProofTokenHeader,
  verifyProofToken,
  type ProofTokenSigner,
} from '../utils/proof-token';
import { fakePasskey } from './helpers/fake-passkey';

const enc = new TextEncoder();
const b64url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');

async function p256() {
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ]);
  return { keys, jwk: await crypto.subtle.exportKey('jwk', keys.publicKey) };
}

/** Software signer: raw P-256 ECDSA (P1363), like the wallet's session identity key. */
async function softwareSigner() {
  const { keys } = await p256();
  const signer: ProofTokenSigner = {
    key: 'software-session',
    kid: 'did:askmi:user-wallet-001#software-identity-key',
    sign: async (input) =>
      new Uint8Array(
        await crypto.subtle.sign(
          { name: 'ECDSA', hash: 'SHA-256' },
          keys.privateKey,
          enc.encode(input)
        )
      ),
  };
  return { signer, publicKey: keys.publicKey };
}

/** Hardware signer: a simulated passkey answering like navigator.credentials.get. */
async function passkeySigner(rpId = 'wallet.example') {
  const passkey = await fakePasskey(rpId);
  const signer: ProofTokenSigner = {
    key: 'hardware-passkey',
    kid: 'did:askmi:user-wallet-001#passkey-identity-key',
    sign: (input) => passkey.sign(input),
  };
  return { signer, jwk: passkey.jwk };
}

const PAYLOAD = { type: 'ProofOfExistence', hash: 'abc123', hashAlg: 'SHA-256' };

/** Replace one dot-separated part of a token. */
const withPart = (token: string, index: number, value: string) =>
  token
    .split('.')
    .map((p, i) => (i === index ? value : p))
    .join('.');

describe('proof tokens: software session key', () => {
  it('labels the token and verifies with the session public key', async () => {
    const { signer, publicKey } = await softwareSigner();
    const token = await createProofToken(PAYLOAD, signer);

    expect(token.split('.')).toHaveLength(3);
    expect(decodeProofTokenHeader(token)).toEqual({
      typ: 'askmi-poe',
      v: 2,
      alg: 'ES256',
      key: 'software-session',
      kid: 'did:askmi:user-wallet-001#software-identity-key',
      enc: 'base64url',
    });
    const result = await verifyProofToken(token, { softwarePublicKey: publicKey });
    expect(result).toEqual({
      valid: true,
      header: decodeProofTokenHeader(token),
      payload: PAYLOAD,
    });
  });

  it('rejects a changed payload', async () => {
    const { signer, publicKey } = await softwareSigner();
    const token = await createProofToken(PAYLOAD, signer);
    const forged = withPart(
      token,
      1,
      b64url(enc.encode(JSON.stringify({ ...PAYLOAD, hash: 'x' })))
    );
    expect(await verifyProofToken(forged, { softwarePublicKey: publicKey })).toEqual({
      valid: false,
      reason: 'BAD_SIGNATURE',
    });
  });

  it('covers the header too: a changed kid breaks the signature', async () => {
    const { signer, publicKey } = await softwareSigner();
    const token = await createProofToken(PAYLOAD, signer);
    const header = { ...decodeProofTokenHeader(token)!, kid: 'did:askmi:someone-else#key' };
    const forged = withPart(token, 0, b64url(enc.encode(JSON.stringify(header))));
    expect(await verifyProofToken(forged, { softwarePublicKey: publicKey })).toEqual({
      valid: false,
      reason: 'BAD_SIGNATURE',
    });
  });

  it('reports NO_PUBLIC_KEY when no session key is given', async () => {
    const { signer } = await softwareSigner();
    const token = await createProofToken(PAYLOAD, signer);
    expect(await verifyProofToken(token, {})).toEqual({ valid: false, reason: 'NO_PUBLIC_KEY' });
  });
});

describe('proof tokens: hardware passkey', () => {
  it('labels the token and verifies against the stored passkey public key', async () => {
    const { signer, jwk } = await passkeySigner();
    const token = await createProofToken(PAYLOAD, signer);

    expect(decodeProofTokenHeader(token)).toMatchObject({
      alg: 'webauthn-es256',
      key: 'hardware-passkey',
      enc: 'base64url',
    });
    const result = await verifyProofToken(token, {
      publicKeyJwk: jwk,
      expectedRpId: 'wallet.example',
      expectedOrigin: 'https://wallet.example',
    });
    expect(result).toMatchObject({ valid: true, payload: PAYLOAD });
  });

  it('rejects a changed payload (challenge no longer matches)', async () => {
    const { signer, jwk } = await passkeySigner();
    const token = await createProofToken(PAYLOAD, signer);
    const forged = withPart(
      token,
      1,
      b64url(enc.encode(JSON.stringify({ ...PAYLOAD, hash: 'x' })))
    );
    expect(
      await verifyProofToken(forged, { publicKeyJwk: jwk, expectedRpId: 'wallet.example' })
    ).toEqual({ valid: false, reason: 'CHALLENGE_MISMATCH' });
  });

  it('rejects a token signed by a different passkey', async () => {
    const { signer } = await passkeySigner();
    const other = await passkeySigner();
    const token = await createProofToken(PAYLOAD, signer);
    expect(
      await verifyProofToken(token, { publicKeyJwk: other.jwk, expectedRpId: 'wallet.example' })
    ).toEqual({ valid: false, reason: 'BAD_SIGNATURE' });
  });

  it('cannot be checked without the stored public key or the expected rpId', async () => {
    const { signer, jwk } = await passkeySigner();
    const token = await createProofToken(PAYLOAD, signer);
    expect(await verifyProofToken(token, { expectedRpId: 'wallet.example' })).toEqual({
      valid: false,
      reason: 'NO_PUBLIC_KEY',
    });
    expect(await verifyProofToken(token, { publicKeyJwk: jwk })).toEqual({
      valid: false,
      reason: 'NO_EXPECTED_RP_ID',
    });
  });
});

describe('proof tokens: malformed and legacy input', () => {
  it('rejects the old unlabelled v1 format (ES256-PoC, hex signature)', async () => {
    const legacy = `${btoa('{"alg":"ES256-PoC","kid":"x"}')}.${btoa('{}')}.${'ab'.repeat(64)}`;
    expect(await verifyProofToken(legacy, {})).toEqual({
      valid: false,
      reason: 'UNSUPPORTED_FORMAT',
    });
  });

  it('reports MALFORMED instead of throwing on garbage', async () => {
    for (const bad of ['', 'a.b', 'a.b.c.d', '!!.??.**']) {
      expect(await verifyProofToken(bad, {})).toEqual({ valid: false, reason: 'MALFORMED' });
    }
  });
});
