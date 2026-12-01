import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { buildSDJWTPresentation, SCENARIO_VCT, validateSDJWTPresentation } from '@askmi/oid4vp';
import {
  buildCNFClaim,
  createKeyBindingJWT,
  issueSDJWTVC,
  statusResolver,
  trustListResolver,
} from '@askmi/shared-crypto';
import { ASKMI_DEMO } from '@askmi/shared-types';
import { app, setIssuerKeyResolver } from '../app';

describe('active numeric-age profile', () => {
  let issuer: CryptoKeyPair;
  let holder: CryptoKeyPair;
  beforeAll(async () => {
    const keys = () =>
      crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    issuer = await keys();
    holder = await keys();
    trustListResolver.setFetch(
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({
          id: 'test',
          version: '1',
          validUntil: '2030-01-01T00:00:00Z',
          issuers: [ASKMI_DEMO.issuerUri],
          verifiers: [ASKMI_DEMO.verifierDid],
        }),
      })
    );
    trustListResolver.clearCache();
    // #293: the active path checks revocation, so stub a signed status list
    // (VC-JWT from the issuer key) where index 0 is not revoked.
    const bitstring = new Uint8Array(64);
    const statusList = {
      '@context': ['https://www.w3.org/2018/credentials/v1'],
      id: 'https://issuer.mitch.test/status-list/1',
      type: ['VerifiableCredential', 'StatusList2021Credential'],
      issuer: ASKMI_DEMO.issuerUri,
      issuanceDate: new Date().toISOString(),
      credentialSubject: {
        id: 'https://issuer.mitch.test/status-list/1#list',
        type: 'StatusList2021',
        statusPurpose: 'revocation',
        encodedList: Buffer.from(bitstring).toString('base64'),
      },
    };
    const b64u = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
    const json = (value: unknown) => b64u(new TextEncoder().encode(JSON.stringify(value)));
    const signingInput = `${json({ alg: 'ES256', typ: 'vc+jwt' })}.${json({
      iss: ASKMI_DEMO.issuerUri,
      iat: Math.floor(Date.now() / 1000),
      vc: statusList,
    })}`;
    const signature = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      issuer.privateKey,
      new TextEncoder().encode(signingInput)
    );
    const statusJws = `${signingInput}.${b64u(new Uint8Array(signature))}`;
    const fetchFn = vi.fn().mockResolvedValue({ ok: true, text: async () => statusJws });
    statusResolver.setFetch(fetchFn as never);
    statusResolver.setStatusListKeyResolver(async (iss) =>
      iss === ASKMI_DEMO.issuerUri ? issuer.publicKey : null
    );
  });
  beforeEach(async () => {
    setIssuerKeyResolver(async () => issuer.publicKey);
    await request(app).post('/reset').set('X-AskMI-Session-Id', 'profile').expect(200);
  });
  async function body(
    claims: Record<string, unknown>,
    vct = SCENARIO_VCT['liquor-store'],
    audience?: string
  ) {
    const {
      body: { authRequest },
    } = await request(app)
      .get('/authorize?scenario=liquor-store')
      .set('X-AskMI-Session-Id', 'profile')
      .expect(200);
    const { presentationSubmission } = await buildSDJWTPresentation({
      request: authRequest,
      issuerPrivateKey: issuer.privateKey,
      holderKeyPair: holder,
      claims: { age: 24 },
      vct,
      issuerDid: ASKMI_DEMO.issuerUri,
    });
    // Sign exactly the supplied claims, including excess claims; the demo builder filters them.
    const jwt = await issueSDJWTVC(
      {
        iss: ASKMI_DEMO.issuerUri,
        vct,
        cnf: await buildCNFClaim(holder.publicKey),
        iat: Math.floor(Date.now() / 1000),
        // #293: status claim required — the active verifier path fails closed without it.
        status: { status_list: { idx: 0, uri: 'https://issuer.mitch.test/status-list/1' } },
        ...claims,
      },
      issuer.privateKey
    );
    const kb = await createKeyBindingJWT(
      {
        aud: audience ?? authRequest.client_id,
        nonce: authRequest.nonce,
        sdJwtWithDisclosures: `${jwt}~`,
      },
      holder.privateKey
    );
    if (claims.age === 12) {
      const cryptographic = await validateSDJWTPresentation({
        vpTokenString: `${jwt}~${kb}`,
        presentationSubmission,
        request: authRequest,
        issuerPublicKey: issuer.publicKey,
        checkTrust: true,
        checkRevocation: true,
      });
      expect(cryptographic.ok).toBe(true);
      expect(cryptographic.disclosedClaims?.age).toBe(12);
    }
    return {
      vp_token: `${jwt}~${kb}`,
      presentation_submission: presentationSubmission,
      state: authRequest.state,
    };
  }
  function submit(payload: object) {
    return request(app).post('/oid4vp-present').set('X-AskMI-Session-Id', 'profile').send(payload);
  }
  it.each([{ age: 12 }, { age: '24' }, {}, { age: true }, { age: 24, name: 'Private Name' }])(
    'rejects signed claims outside the accepted policy: %j',
    async (claims) => {
      const payload = await body(claims);
      await submit(payload).expect(403);
      await submit(payload).expect(403);
      expect(
        (await request(app).get('/status').set('X-AskMI-Session-Id', 'profile')).body.status
      ).toBe('FAILED');
    }
  );
  it('rejects a valid signature over the wrong credential type', async () => {
    await submit(await body({ age: 24 }, 'https://example.org/unrelated')).expect(403);
  });
  it('rejects a holder-signed response for another audience', async () => {
    await submit(await body({ age: 24 }, undefined, 'did:web:other.example')).expect(403);
  });
  it('consumes malformed attempts before allowing a retry', async () => {
    const payload = await body({ age: 24 });
    await submit({ ...payload, vp_token: 123 }).expect(400);
    await submit(payload).expect(403);
  });
  it('consumes the attempt when the resolver throws', async () => {
    const payload = await body({ age: 24 });
    setIssuerKeyResolver(async () => {
      throw new Error('private upstream details');
    });
    const response = await submit(payload).expect(500);
    expect(JSON.stringify(response.body)).not.toContain('private upstream details');
    setIssuerKeyResolver(async () => issuer.publicKey);
    await submit(payload).expect(403);
  });
  it('rejects a submission for another definition', async () => {
    const payload = await body({ age: 24 });
    payload.presentation_submission.definition_id = 'other';
    await submit(payload).expect(403);
  });
  it('returns eligibility without returning or retaining the numeric age', async () => {
    const response = await submit(await body({ age: 24 })).expect(200);
    expect(response.body.result).toEqual({ eligible: true, profile: 'askmi-numeric-age-v0' });
    expect(response.body.disclosedClaims).toBeNull();
    const status = await request(app).get('/status').set('X-AskMI-Session-Id', 'profile');
    expect(status.body.disclosedClaims).toBeNull();
    expect(status.body.result).toEqual({ eligible: true, profile: 'askmi-numeric-age-v0' });
  });
  it.each(['/wallet-present', '/present'])(
    'does not allow %s to satisfy an active authorization',
    async (route) => {
      const payload = await body({ age: 24 });
      await request(app)
        .post(route)
        .set('X-AskMI-Session-Id', 'profile')
        .send({ scenarioId: 'liquor-store' })
        .expect(403);
      await submit(payload).expect(200);
      await request(app)
        .post(route)
        .set('X-AskMI-Session-Id', 'profile')
        .send({ scenarioId: 'liquor-store' })
        .expect(403);
    }
  );
});
