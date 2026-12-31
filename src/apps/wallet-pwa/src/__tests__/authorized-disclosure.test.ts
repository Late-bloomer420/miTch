// @vitest-environment node
import { describe, expect, it, vi } from 'vitest';
vi.mock('../runtime', () => ({
  isDemoRuntime: true,
  walletDatabaseName: 'askmi_api02_test',
  holderDatabaseName: 'askmi_api02_holder_test',
  identityUserHandle: 'AskMI-demo-identity-key-v1',
}));
import {
  buildCNFClaim,
  buildSdJwtPresentation,
  createSDJWTDisclosures,
  issueSDJWTVC,
} from '@askmi/shared-crypto';
import type { DecisionCapsule } from '@askmi/shared-types';
import { WalletService } from '../services/WalletService';
import {
  authorizedDisclosureClaims,
  heldBackClaims,
  type HeldBackGroup,
} from '../utils/authorized-disclosure';

const ES256 = { name: 'ECDSA', namedCurve: 'P-256' } as const;

function decodeDisclosureNames(vpToken: string): string[] {
  return vpToken
    .split('~')
    .slice(1)
    .filter((s) => s.length > 0 && !s.includes('.'))
    .map((d) => {
      const json = atob(d.replace(/-/g, '+').replace(/_/g, '/'));
      return (JSON.parse(json) as [string, string, unknown])[1];
    });
}

describe('API-02: presentation discloses only policy-authorized claims', () => {
  it('fails closed without a capsule, on DENY and on an empty authorization', () => {
    expect(authorizedDisclosureClaims(null, ['age'])).toEqual([]);
    expect(authorizedDisclosureClaims(undefined, ['age'])).toEqual([]);
    expect(
      authorizedDisclosureClaims(
        {
          verdict: 'DENY',
          authorized_requirements: [
            {
              credential_type: 'AgeCredential',
              allowed_claims: ['age'],
              proven_claims: [],
              selected_credential_id: 'c1',
              issuer_trust_refs: [],
            },
          ],
        },
        ['age']
      )
    ).toEqual([]);
    expect(
      authorizedDisclosureClaims({ verdict: 'ALLOW', authorized_requirements: [] }, ['age'])
    ).toEqual([]);
  });

  it('never adds claims the verifier did not request', () => {
    expect(
      authorizedDisclosureClaims(
        {
          verdict: 'ALLOW',
          authorized_requirements: [
            {
              credential_type: 'AgeCredential',
              allowed_claims: ['age', 'isOver18'],
              proven_claims: [],
              selected_credential_id: 'c1',
              issuer_trust_refs: [],
            },
          ],
        },
        ['age']
      )
    ).toEqual(['age']);
  });

  it('real policy engine + real SD-JWT: an over-asking verifier receives only the authorized claim', async () => {
    // 1. Real WalletService / PolicyEngine with the shipped demo policy (no evaluateRequest mock).
    const wallet = new WalletService();
    await wallet.initialize('test-pin', 'api02-test');
    const verifierRequested = ['age', 'isOver18'];
    const result = await wallet.evaluateRequest(
      {
        verifierId: 'did:askmi:verifier-liquor-store',
        requestedClaims: verifierRequested,
        requestedProvenClaims: [],
        origin: 'http://localhost:3104',
        nonce: crypto.randomUUID(),
      },
      { timestamp: Date.now(), userDID: 'did:example:test' }
    );
    expect(result.verdict).not.toBe('DENY');
    const authorized = authorizedDisclosureClaims(result.decisionCapsule, verifierRequested);
    expect(authorized).toEqual(['age']);

    // 2. Real issuer-signed SD-JWT VC with three disclosable claims.
    const issuer = await crypto.subtle.generateKey(ES256, true, ['sign', 'verify']);
    const holder = await crypto.subtle.generateKey(ES256, true, ['sign', 'verify']);
    const { _sd, disclosures } = await createSDJWTDisclosures({
      age: 24,
      dateOfBirth: '2000-01-01',
      isOver18: true,
    });
    const issuerJwt = await issueSDJWTVC(
      {
        iss: 'did:web:localhost%3A3005',
        vct: 'https://askmi.demo/vct/age-credential',
        iat: Math.floor(Date.now() / 1000),
        cnf: await buildCNFClaim(holder.publicKey),
        _sd,
      },
      issuer.privateKey
    );
    const stored = `${issuerJwt}~${disclosures.join('~')}~`;

    // 3. The pre-fix code passed `verifierRequested` here; the fix passes `authorized`.
    const presented = await buildSdJwtPresentation(stored, authorized, holder.privateKey, {
      aud: 'did:askmi:verifier-liquor-store',
      nonce: 'n-1',
    });
    expect(Object.keys(presented.disclosedClaims)).toEqual(['age']);
    expect(decodeDisclosureNames(presented.vpToken)).toEqual(['age']);

    // Counter-check: the raw verifier request would have leaked isOver18.
    const overAsk = await buildSdJwtPresentation(stored, verifierRequested, holder.privateKey, {
      aud: 'did:askmi:verifier-liquor-store',
      nonce: 'n-2',
    });
    expect(decodeDisclosureNames(overAsk.vpToken).sort()).toEqual(['age', 'isOver18']);
  });
});

describe('heldBackClaims', () => {
  const req = (requested: string[], allowed: string[], proven: string[] = []) => ({
    credential_type: 'T',
    allowed_claims: allowed,
    proven_claims: proven,
    selected_credential_id: 'c',
    issuer_trust_refs: [],
    requested_claims: requested,
  });

  /** Short form: `name`, or `name~` when only the rest is held back, `name?` when unclear. */
  const names = (groups: HeldBackGroup[]) =>
    groups.flatMap((g) =>
      g.claims.map((c) => c.name + { nothing: '', part: '~', unclear: '?' }[c.received])
    );
  const noClear = () => ({});

  it('is the exact complement of what may be disclosed', () => {
    const capsule = {
      verdict: 'PROMPT' as const,
      authorized_requirements: [req(['a', 'b', 'x'], ['a']), req(['b', 'x', 'p'], ['b'], ['p'])],
    };
    const requested = ['a', 'b', 'x', 'p'];
    expect(names(heldBackClaims(capsule, noClear))).toEqual(['x']);
    expect(authorizedDisclosureClaims(capsule, requested)).toEqual(['a', 'b']);
  });

  // Same shape as issuer-mock, plus `region`: issuer data outside selective disclosure.
  const storeCredential = async (
    clear: Record<string, unknown> = {},
    claims: Record<string, unknown> = {}
  ) => {
    const issuer = await crypto.subtle.generateKey(ES256, true, ['sign', 'verify']);
    const holder = await crypto.subtle.generateKey(ES256, true, ['sign', 'verify']);
    const { _sd, disclosures } = await createSDJWTDisclosures({
      age: 24,
      email: 'a@example.test',
      ...claims,
    });
    const issuerJwt = await issueSDJWTVC(
      {
        iss: 'did:example:issuer',
        vct: 'https://example.test/age',
        iat: Math.floor(Date.now() / 1000),
        cnf: await buildCNFClaim(holder.publicKey),
        status: { status_list: { idx: 0, uri: 'https://example.test/status/1' } },
        _sd,
        ...clear,
      } as Parameters<typeof issueSDJWTVC>[0],
      issuer.privateKey
    );
    const wallet = new WalletService();
    await wallet.initialize('test-pin', 'api02-test');
    const id = `vc-${crypto.randomUUID()}`;
    await wallet.addSdJwtVc(
      id,
      `${issuerJwt}~${disclosures.join('~')}~`,
      await crypto.subtle.exportKey('jwk', holder.privateKey)
    );
    const heldBack = async (requested: string[], fields: string[][] = []) =>
      names(
        await wallet.getHeldBackClaims(
          {
            authorized_requirements: [{ ...req(requested, ['age']), selected_credential_id: id }],
          } as DecisionCapsule,
          fields
        )
      );
    return { wallet, heldBack, id };
  };

  it('reads the selected credential: present clear fields are shared, absent ones are not', async () => {
    const { heldBack } = await storeCredential();
    expect(await heldBack(['age', 'iss', 'vct', 'cnf', 'status', 'email', 'sub', 'jti'])).toEqual([
      'email',
      // Absent, but the holder key in `cnf` identifies the person too.
      'sub?',
      'jti?',
    ]);
  });

  it('never calls issuer data in the clear payload held back', async () => {
    const { heldBack } = await storeCredential({ sub: 'user-1', region: { country: 'DE' } });
    expect(await heldBack(['age', 'sub', 'region', 'region.country', 'region.city'])).toEqual([
      'region.city?',
    ]);
  });

  it('understands nested, bracket and wildcard paths, and own properties only', async () => {
    const { heldBack } = await storeCredential();
    expect(
      await heldBack([
        'age',
        'status.status_list.uri',
        'status.*',
        "$['iss']",
        'status.x',
        'age.*',
        '__proto__',
      ])
    ).toEqual(['status.x?', '__proto__']);
  });

  it('makes no statement when the selected credential cannot be read', async () => {
    const { wallet } = await storeCredential();
    await expect(
      wallet.getHeldBackClaims({
        authorized_requirements: [
          { ...req(['age', 'x'], ['age']), selected_credential_id: 'gone' },
        ],
      } as DecisionCapsule)
    ).rejects.toThrow('Selected credential unavailable');
  });

  it('knows that a bundle presentation names type and issuer', async () => {
    const wallet = new WalletService();
    await wallet.initialize('test-pin', 'api02-test');
    const requirement = {
      ...req(['age', 'issuer', 'type', 'email'], ['age']),
      selected_credential_id: 'vc-age-789',
      issuer_trust_refs: ['did:example:gov-issuer'],
    };
    expect(
      names(
        await wallet.getHeldBackClaims({
          authorized_requirements: [requirement],
        } as DecisionCapsule)
      )
    ).toEqual(['email']);
  });

  it('treats the W3C names of clear fields as the same values', async () => {
    const { heldBack } = await storeCredential();
    const w3c = ['issuer', 'type', 'id', 'credentialStatus', 'issuanceDate', 'validUntil'];
    expect(
      await heldBack([
        'age',
        ...w3c,
        'vc.issuer',
        'credentialSubject.age',
        'credentialSubject.email',
      ])
    ).toEqual(['id?', 'validUntil', 'credentialSubject.email']);
  });

  it('makes no claim about path syntax it cannot interpret', async () => {
    const { heldBack } = await storeCredential();
    const odd = [
      ...['.uri', "$['iss','vct']", '$[?(@.x)]', 'status[0:1]', 'a..b'],
      ...['$["\\u0069ss"]', 'iss ', '@.iss', '/iss', '$ .iss', 'a$'],
    ];
    expect(await heldBack(['age', ...odd])).toEqual(odd.map((path) => `${path}?`));
  });

  it('is unsure, not wrong, when a value may be sent under another name', async () => {
    const plain = await storeCredential({ jti: 'c-1' });
    const unsure = [
      ...['issuer.id', 'type[0]', 'vc.type[*]', 'credentialStatus.statusListIndex'],
      ...['id', 'ISS', "$['Age ']", 'person.age', 'nonce'],
      // Statements about the person, not the JWT fields of the same name.
      ...['credentialSubject.status', 'credentialSubject.type', 'credentialSubject.issuer'],
    ];
    expect(await plain.heldBack(['age', ...unsure])).toEqual(unsure.map((path) => `${path}?`));

    const wrapped = await storeCredential({
      vc: { credentialSubject: { region: 'AT', id: 'u' } },
      validUntil: '2030-01-01',
    });
    const other = ['region', 'credentialSubject.region', 'vc.issuer', 'sub', 'exp'];
    expect(await wrapped.heldBack(['age', ...other])).toEqual(other.map((path) => `${path}?`));

    // The disclosure is called `age`, its place in the credential is `person.age`.
    const nested = await storeCredential({ person: { _sd: ['digest'] } });
    expect(await nested.heldBack(['age', 'person.age', 'email'])).toEqual(['person.age?', 'email']);
  });

  it('looks inside the values that are shared', async () => {
    const { heldBack } = await storeCredential({}, { age: { years: 24, _sd: ['digest'] } });
    expect(await heldBack(['age', 'years', 'age_years', 'email'])).toEqual([
      'age~',
      'years?',
      'age_years?',
      'email',
    ]);

    const wallet = new WalletService();
    await wallet.initialize('test-pin', 'api02-test');
    const requirement = {
      ...req(['emergencyContacts', 'phone', 'bloodGroup'], ['emergencyContacts']),
      selected_credential_id: 'vc-ehds-summary-001',
    };
    const capsule = { authorized_requirements: [requirement] } as DecisionCapsule;
    expect(names(await wallet.getHeldBackClaims(capsule))).toEqual(['phone?', 'bloodGroup']);
  });

  it('knows other names of a shared claim', () => {
    const others = ['birthdate', 'birth_date', 'Geburtsdatum'];
    vi.spyOn(navigator, 'language', 'get').mockReturnValue('de-AT');
    const capsule = {
      authorized_requirements: [req(['dateOfBirth', ...others, 'x'], ['dateOfBirth'])],
    };
    expect(names(heldBackClaims(capsule, noClear))).toEqual([...others.map((n) => `${n}?`), 'x']);
    vi.restoreAllMocks();
  });

  it('counts several paths of one field as one request', async () => {
    const { heldBack } = await storeCredential();
    const fields = [
      ['age', 'person.age'],
      ['email', 'person.email'],
    ];
    expect(await heldBack(fields.flat(), fields)).toEqual(['email']);
    // Also asked for on its own: then the refusal is real.
    expect(await heldBack(fields.flat(), [...fields, ['person.age']])).toEqual([
      'person.age?',
      'email',
    ]);
  });

  it('does not count the issuer JWT when a bundle presentation leaves it out', async () => {
    const { wallet, id } = await storeCredential();
    const requirement = { ...req(['age', 'iss', 'cnf'], ['age']), selected_credential_id: id };
    expect(
      names(
        await wallet.getHeldBackClaims({
          authorized_requirements: [requirement],
        } as DecisionCapsule)
      )
    ).toEqual(['cnf']);
  });

  it('does not hide a request for everything', async () => {
    const { heldBack } = await storeCredential();
    expect(await heldBack(['age', '$', '*', '$.*'])).toEqual(['~']);
  });

  it('says when only a part is shared', async () => {
    const capsule = {
      authorized_requirements: [
        req(['address', 'address.city', 'name', 'name.first'], ['address', 'name.first']),
      ],
    };
    expect(names(heldBackClaims(capsule, noClear))).toEqual(['name~']);

    const { heldBack } = await storeCredential({ home: { country: 'DE', _sd: ['digest'] } });
    expect(await heldBack(['age', 'home', 'home.country', 'home.city'])).toEqual([
      'home~',
      'home.city?',
    ]);
  });

  it('keeps a quoted name with dots in one piece', () => {
    const capsule = {
      authorized_requirements: [
        req(["$['https://a.example/x']", "$['https://b.example/x']"], ['https://a.example/x']),
      ],
    };
    expect(names(heldBackClaims(capsule, noClear))).toEqual(["$['https://b.example/x']"]);
  });

  it('checks each credential on its own', () => {
    const on = (id: string, type: string, r: ReturnType<typeof req>) => ({
      ...r,
      selected_credential_id: id,
      credential_type: type,
    });
    const capsule = {
      authorized_requirements: [
        on('c1', 'Id', req(['email', 'sub'], ['email'])),
        on('c2', 'Job', req(['role', 'email', 'sub'], ['role'])),
      ],
    };
    const clear = (r: { selected_credential_id?: string }): Record<string, unknown> =>
      r.selected_credential_id === 'c1' ? { sub: 'user-1' } : {};
    expect(heldBackClaims(capsule, clear)).toEqual([
      {
        credentialId: 'c2',
        credentialType: 'Job',
        claims: [
          { name: 'email', received: 'nothing' as const },
          { name: 'sub', received: 'nothing' as const },
        ],
      },
    ]);
  });

  it('stays fast on a hostile claim name', () => {
    const hostile = ['[', "['", '["', '.', '$[*]'].map((part) => part.repeat(100_000));
    const start = performance.now();
    heldBackClaims({ authorized_requirements: [req(hostile, ['age'])] }, () => ({ a: {} }));
    const many = Array.from({ length: 20_000 }, (_, i) => `x${i}`);
    const fields = many.map((name) => [name]);
    const capsule = { authorized_requirements: [req(many, ['age'])] };
    expect(heldBackClaims(capsule, noClear, undefined, fields)[0].claims).toHaveLength(20_000);
    const accents = `['a${'\u0301\u0316'.repeat(40_000)}']`;
    const repeated = [req([accents, ...many], Array(20_000).fill('age'))];
    heldBackClaims({ authorized_requirements: repeated }, noClear);
    expect(performance.now() - start).toBeLessThan(2000);
  });
});
