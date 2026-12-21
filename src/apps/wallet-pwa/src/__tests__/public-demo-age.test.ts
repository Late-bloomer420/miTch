import { afterEach, describe, expect, it, vi } from 'vitest';
import { createSDJWTDisclosures } from '@askmi/shared-crypto';

vi.mock('../config', () => ({
  CONFIG: {
    ISSUER_ENDPOINT: 'https://askmi-live-api.askmi.workers.dev',
    VERIFIER_ENDPOINT: 'https://askmi-live-api.askmi.workers.dev/askmi/connect/sessions',
  },
}));

import { WalletService } from '../services/WalletService';

afterEach(() => vi.unstubAllGlobals());

describe('public demo credential in the Wallet', () => {
  it('only requests the synthetic Boolean profile and selects the issued credential for presentation', async () => {
    const issuerDid = 'did:web:askmi-live-api.askmi.workers.dev';
    const verifierDid = issuerDid + ':verifier';
    const { _sd, disclosures } = await createSDJWTDisclosures({ age_over_18: false });
    const data = btoa(JSON.stringify({ iss: issuerDid, _sd })).replace(/=/g, '');
    const fixture = `header.${data}.signature~${disclosures[0]}~`;
    const fetcher = vi.fn(async (_url: string, _init?: RequestInit) =>
      ({ ok: true, json: async () => ({ credential: fixture }) }) as Response
    );
    vi.stubGlobal('fetch', fetcher);
    const wallet = new WalletService();
    await wallet.initialize('test-pin', 'public-demo-age-tests');
    const id = await wallet.fetchAndStoreSdJwtVc(undefined, {
      profile: 'minor',
      policyId: 'age-over-18-v1',
    });
    const sent = JSON.parse(String(fetcher.mock.calls[0][1]?.body));
    expect(sent).toMatchObject({ profile: 'minor', policyId: 'age-over-18-v1' });
    expect(sent).not.toHaveProperty('dateOfBirth');
    expect(sent.proof.jwk).not.toHaveProperty('d');
    expect((await wallet.getCredentials()).find((c) => c.id === id)?.claims).toEqual(['age_over_18']);

    const request = {
      verifierId: verifierDid,
      origin: 'https://askmi-live-api.askmi.workers.dev',
      nonce: crypto.randomUUID(),
      requestedClaims: ['age_over_18'],
      requestedProvenClaims: [],
    };
    const anotherId = await wallet.fetchAndStoreSdJwtVc(undefined, {
      profile: 'adult',
      policyId: 'age-over-18-v1',
    });
    expect(anotherId).not.toBe(id);
    const decision = await wallet.evaluateRequest(
      request, { timestamp: Date.now() }, 'sd-jwt-vc', id
    );
    expect(decision.verdict).toBe('ALLOW');
    expect(decision.decisionCapsule?.authorized_requirements?.[0]?.selected_credential_id).toBe(id);
    const legacy = await wallet.evaluateRequest(
      { ...request, requestedClaims: ['age'] }, { timestamp: Date.now() }, 'sd-jwt-vc'
    );
    expect(legacy.verdict).toBe('DENY');
  });
});
