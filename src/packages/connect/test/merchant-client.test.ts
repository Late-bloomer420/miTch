import { describe, expect, it, vi } from 'vitest';
import { createMerchantReceiptClient } from '../src/merchant/client.js';

const baseUrl = 'https://worker.fixture.test';
const token = 'merchant-test.' + 'A'.repeat(43);
const receiptKeyId = 'verifier-test';
const sessionId = 'askmi_sess_aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
const hash = 'B'.repeat(43);

async function fixture() {
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ]);
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const message =
    encode({ alg: 'ES256', typ: 'askmi-decision-receipt+jwt', kid: receiptKeyId }) +
    '.' +
    encode({ verified: true, receipt_hash: hash });
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    keys.privateKey,
    new TextEncoder().encode(message)
  );
  const receipt = {
    verified: true,
    receipt_hash: hash,
    receipt_jws: message + '.' + Buffer.from(signature).toString('base64url'),
  };
  const fetchFn = vi.fn<typeof fetch>();
  const client = createMerchantReceiptClient({
    baseUrl,
    token,
    receiptKeyId,
    receiptKey: keys.publicKey,
    fetchFn,
  });
  return { receipt, fetchFn, client };
}

describe('server-side Connect merchant receipt client', () => {
  it('reuses Connect session creation and keeps the token in the HTTPS header', async () => {
    const { fetchFn, client } = await fixture();
    const expiresAt = '2026-12-19T15:00:00Z';
    const walletUrl = 'https://wallet.fixture.test/?state=synthetic';
    fetchFn.mockResolvedValueOnce(
      Response.json(
        { merchantReceipt: true, sessionId, expiresAt, handoff: { url: walletUrl } },
        { status: 201 }
      )
    );
    await expect(client.createSession()).resolves.toEqual({ sessionId, expiresAt, walletUrl });
    const [url, init] = fetchFn.mock.calls[0];
    expect(String(url)).toBe(baseUrl + '/askmi/connect/sessions');
    expect(init).toMatchObject({
      method: 'POST',
      redirect: 'error',
      cache: 'no-store',
      credentials: 'omit',
      headers: { Authorization: 'Bearer ' + token },
    });
    expect(init?.body).toBe(JSON.stringify({ policyId: 'age-over-18-v1' }));
  });

  it('does not present an older Worker success as merchant-bound', async () => {
    const { fetchFn, client } = await fixture();
    fetchFn.mockResolvedValue(
      Response.json(
        {
          sessionId,
          expiresAt: '2026-12-19T15:00:00Z',
          handoff: { url: 'https://wallet.fixture.test/' },
        },
        { status: 201 }
      )
    );
    await expect(client.createSession()).rejects.toThrow('Merchant session could not be created');
  });

  it('returns only a receipt signed by the pinned verifier key', async () => {
    const { receipt, fetchFn, client } = await fixture();
    fetchFn.mockResolvedValueOnce(Response.json(receipt));
    await expect(client.getReceipt(sessionId)).resolves.toEqual({ status: 'ready', receipt });
    expect(String(fetchFn.mock.calls[0][0])).toBe(
      baseUrl + '/askmi/connect/sessions/' + sessionId + '/receipt'
    );
    const otherVerifier = await fixture();
    otherVerifier.fetchFn.mockResolvedValueOnce(Response.json(receipt));
    await expect(otherVerifier.client.getReceipt(sessionId)).resolves.toEqual({
      status: 'invalid_receipt',
    });
  });

  it('keeps waiting, denied, expired and unavailable separate', async () => {
    const { fetchFn, client } = await fixture();
    for (const [status, expected] of [
      [202, 'pending'],
      [401, 'unauthorized'],
      [404, 'not_found'],
      [409, 'terminal'],
      [410, 'expired'],
      [503, 'unavailable'],
    ] as const) {
      fetchFn.mockResolvedValueOnce(new Response(null, { status }));
      await expect(client.getReceipt(sessionId)).resolves.toEqual({ status: expected });
    }
    fetchFn.mockResolvedValueOnce(
      new Response(null, { status: 429, headers: { 'Retry-After': '60' } })
    );
    await expect(client.getReceipt(sessionId)).resolves.toEqual({
      status: 'rate_limited',
      retryAfterSeconds: 60,
    });
    const before = fetchFn.mock.calls.length;
    await expect(client.getReceipt('not-a-session')).resolves.toEqual({ status: 'not_found' });
    expect(fetchFn).toHaveBeenCalledTimes(before);
  });
});
