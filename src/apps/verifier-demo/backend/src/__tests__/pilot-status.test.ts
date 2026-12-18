import express from 'express';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { app, createStatusHandler } from '../app';

const profile = 'vericred-age-pilot-v0';

describe('pilot eligibility in GET /status', () => {
  it.each([
    { label: 'confirmed', decision: { eligible: true }, expected: { eligible: true, profile } },
    { label: 'not eligible', decision: { eligible: false }, expected: { eligible: false, profile } },
    { label: 'no decision', decision: {}, expected: null },
  ])('serializes a verified snapshot: $label', async ({ decision, expected }) => {
    // Mount the production handler with a synthetic snapshot. An incomplete
    // verified record is not intentionally produced by the presentation route.
    const fixture = express();
    fixture.get('/status', createStatusHandler(() => ({
      status: 'VERIFIED',
      timestamp: Date.now(),
      issuer: 'did:example:issuer',
      authorization: { request: { client_id: 'did:example:verifier' } },
      profile,
      disclosedClaims: null,
      consentReceipt: null,
      ...decision,
    })));

    const response = await request(fixture).get('/status').expect(200);
    expect(response.body.result).toEqual(expected);
  });

  it('returns no result from the registered route while the session is waiting', async () => {
    const response = await request(app)
      .get('/status')
      .set('X-AskMI-Session-Id', 'pilot-status-waiting')
      .expect(200);

    expect(response.body.status).toBe('WAITING');
    expect(response.body.result).toBeNull();
  });
});
