import 'fake-indexeddb/auto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ASKMI_STORAGE_KEYS } from '@askmi/shared-types';
import { WebAuthnService } from '../src/webauthn';
import { fakePlatformAuthenticator } from './helpers/fake-authenticator';

const assertionFrom = (id: number) => ({
  rawId: new Uint8Array([id, id, id]).buffer,
  response: {
    signature: new ArrayBuffer(8),
    authenticatorData: new ArrayBuffer(37),
    clientDataJSON: new ArrayBuffer(2),
  },
});

/** Enrolls a wallet identity, then lets the authenticator answer with `get`. */
async function enrollThenAnswerWith(get: ReturnType<typeof vi.fn>) {
  const auth = await fakePlatformAuthenticator();
  vi.stubGlobal('PublicKeyCredential', class {});
  vi.stubGlobal('location', { hostname: 'wallet.example', origin: 'https://wallet.example' });
  vi.stubGlobal('navigator', { credentials: auth.credentials });
  const registration = await WebAuthnService.registerIdentityKey('wallet.example');
  vi.stubGlobal('navigator', { credentials: { ...auth.credentials, get } });
  return registration;
}

beforeEach(() => WebAuthnService.clearRegistration());
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('presence is proven only by the passkey registered for this wallet', () => {
  it('asks for that passkey and rejects another one', async () => {
    const get = vi.fn(async () => assertionFrom(9));
    const { credentialId } = await enrollThenAnswerWith(get);

    await expect(WebAuthnService.provePresence('unlock')).rejects.toThrow(
      'WEBAUTHN_UNREGISTERED_CREDENTIAL'
    );
    const { allowCredentials } = (get.mock.calls as never[][])[0][0]['publicKey'] as {
      allowCredentials: Array<{ id: ArrayBuffer }>;
    };
    expect(
      allowCredentials.map(({ id }) => Buffer.from(new Uint8Array(id)).toString('base64url'))
    ).toEqual([credentialId]);
  });

  it('rejects another passkey in the cross-device fallback too', async () => {
    const get = vi
      .fn()
      .mockRejectedValueOnce(Object.assign(new Error('elsewhere'), { name: 'InvalidStateError' }))
      .mockResolvedValueOnce(assertionFrom(9));
    await enrollThenAnswerWith(get);
    await expect(WebAuthnService.provePresence('unlock')).rejects.toThrow(
      'WEBAUTHN_CROSS_DEVICE_FAILED'
    );
  });

  it('drops a cached proof of another passkey and asks again', async () => {
    const stored = new Map([
      [
        ASKMI_STORAGE_KEYS.webauthnSession,
        JSON.stringify({ credentialId: 'old', signature: 'old', timestamp: Date.now() }),
      ],
    ]);
    vi.stubGlobal('sessionStorage', {
      getItem: (key: string) => stored.get(key) ?? null,
      setItem: (key: string, value: string) => stored.set(key, value),
      removeItem: (key: string) => stored.delete(key),
    });
    const get = vi.fn(async () => assertionFrom(9));
    await enrollThenAnswerWith(get);
    await expect(WebAuthnService.provePresenceDetailed('consent', 5)).rejects.toThrow(
      'WEBAUTHN_UNREGISTERED_CREDENTIAL'
    );
    expect(stored.size).toBe(0);
  });
});

describe('an unreadable passkey database is not an empty one', () => {
  it('reports the failure instead of "not registered" or "cleared"', async () => {
    vi.stubGlobal('indexedDB', {
      open: () => {
        throw new Error('unreadable');
      },
    });
    await expect(WebAuthnService.isIdentityRegistered()).rejects.toThrow('unreadable');
    await expect(WebAuthnService.clearRegistration()).rejects.toThrow('unreadable');
  });

  it('reports a removal that the browser rolls back', async () => {
    const remove = IDBObjectStore.prototype.delete;
    vi.spyOn(IDBObjectStore.prototype, 'delete').mockImplementation(function (
      this: IDBObjectStore,
      key
    ) {
      const request = remove.call(this, key);
      request.addEventListener('success', () => this.transaction.abort());
      return request;
    });
    await expect(WebAuthnService.clearRegistration()).rejects.toBeDefined();
  });
});
