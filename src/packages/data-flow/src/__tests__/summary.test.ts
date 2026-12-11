import { describe, it, expect } from 'vitest';
import { summarizeTransaction } from '../summary';
import type { DataFlowTransaction } from '../types';

function makeTxn(overrides: Partial<DataFlowTransaction> = {}): DataFlowTransaction {
  return {
    transactionId: 'test-001',
    startedAt: '2026-03-18T10:00:00Z',
    completedAt: '2026-03-18T10:00:05Z',
    verifierId: 'did:askmi:verifier-test',
    verifierLabel: 'Test',
    claimsShared: [],
    claimsRequested: null,
    claimsWithheld: null,
    provenClaims: [],
    credentialTypes: [],
    usedZKP: false,
    identityAccesses: [],
    identityAccessCount: 0,
    lifecycle: {
      keysCreated: 0,
      keysDestroyed: 0,
      fullyShredded: false,
      shreddingLatencyMs: null,
    },
    events: [],
    ...overrides,
  };
}

describe('summarizeTransaction', () => {
  it('returns empty points for minimal transaction', () => {
    const txn = makeTxn();
    const summary = summarizeTransaction(txn);
    expect(summary.points).toEqual([]);
  });

  // ZKP usage
  it('shows single proven claim name', () => {
    const txn = makeTxn({ usedZKP: true, provenClaims: ['age >= 18'] });
    const summary = summarizeTransaction(txn);
    expect(summary.points).toContain('age >= 18 bewiesen statt offengelegt');
  });

  it('shows count for multiple proven claims', () => {
    const txn = makeTxn({
      usedZKP: true,
      provenClaims: ['age >= 18', 'age >= 21'],
    });
    const summary = summarizeTransaction(txn);
    expect(summary.points[0]).toBe('2 Eigenschaften bewiesen statt offengelegt');
  });

  it('does not mention ZKP if usedZKP is false', () => {
    const txn = makeTxn({ usedZKP: false, provenClaims: ['age >= 18'] });
    const summary = summarizeTransaction(txn);
    expect(summary.points.find(p => p.includes('bewiesen'))).toBeUndefined();
  });

  // Claims withheld
  it('shows single withheld claim name', () => {
    const txn = makeTxn({ claimsWithheld: ['address'] });
    const summary = summarizeTransaction(txn);
    expect(summary.points).toContain('address zurückgehalten');
  });

  it('shows count for multiple withheld claims', () => {
    const txn = makeTxn({ claimsWithheld: ['name', 'address', 'phone'] });
    const summary = summarizeTransaction(txn);
    expect(summary.points).toContain('3 Claims zurückgehalten');
  });

  it('does not mention withheld when null (fail-closed)', () => {
    const txn = makeTxn({ claimsWithheld: null });
    const summary = summarizeTransaction(txn);
    expect(summary.points.find(p => p.includes('zurückgehalten'))).toBeUndefined();
  });

  it('does not mention withheld when empty array', () => {
    const txn = makeTxn({ claimsWithheld: [] });
    const summary = summarizeTransaction(txn);
    expect(summary.points.find(p => p.includes('zurückgehalten'))).toBeUndefined();
  });

  // Shredding
  it('shows shredding with latency', () => {
    const txn = makeTxn({
      lifecycle: { keysCreated: 2, keysDestroyed: 2, fullyShredded: true, shreddingLatencyMs: 3200 },
    });
    const summary = summarizeTransaction(txn);
    expect(summary.points).toContain('Daten vergessen nach 3.2s');
  });

  it('shows shredding without latency', () => {
    const txn = makeTxn({
      lifecycle: { keysCreated: 2, keysDestroyed: 2, fullyShredded: true, shreddingLatencyMs: null },
    });
    const summary = summarizeTransaction(txn);
    expect(summary.points).toContain('Daten vergessen');
  });

  it('shows open keys when not fully shredded', () => {
    const txn = makeTxn({
      lifecycle: { keysCreated: 2, keysDestroyed: 1, fullyShredded: false, shreddingLatencyMs: null },
    });
    const summary = summarizeTransaction(txn);
    expect(summary.points).toContain('1 Schlüssel noch aktiv');
  });

  // Minimal disclosure
  it('shows no raw data shared when only proofs used', () => {
    const txn = makeTxn({
      claimsShared: [],
      provenClaims: ['age >= 18'],
      usedZKP: true,
    });
    const summary = summarizeTransaction(txn);
    expect(summary.points).toContain('Keine Rohdaten geteilt');
  });

  it('does not show no-raw-data when claims were shared', () => {
    const txn = makeTxn({
      claimsShared: ['age'],
      provenClaims: ['age >= 18'],
      usedZKP: true,
    });
    const summary = summarizeTransaction(txn);
    expect(summary.points.find(p => p.includes('Keine Rohdaten'))).toBeUndefined();
  });

  it('shows count for identity firewall accesses', () => {
    const txn = makeTxn({ identityAccessCount: 2 });
    const summary = summarizeTransaction(txn);
    expect(summary.points).toContain('2 Identifier-Zugriffe sichtbar gemacht');
  });

  it('#245: reports heuristic identity accesses as guesses', () => {
    const heuristic = { actor_label: 'Windows Telemetry', heuristic: true, confidence: 85 };
    const txn = makeTxn({
      identityAccessCount: 1,
      identityAccesses: [heuristic] as unknown as DataFlowTransaction['identityAccesses'],
    });
    const summary = summarizeTransaction(txn);
    expect(summary.points).toContain('1 Identifier-Zugriff vermutet (Heuristik)');
    expect(summary.points.join(' ')).not.toContain('sichtbar gemacht');
  });

  it('#245: separates observed and heuristic identity accesses', () => {
    const accesses = [
      { actor_label: 'Windows Telemetry', heuristic: true, confidence: 85 },
      { actor_label: 'OS telemetry', heuristic: true, confidence: 95 },
      { actor_label: 'Google Chrome', heuristic: false },
    ];
    const txn = makeTxn({
      identityAccessCount: 3,
      identityAccesses: accesses as unknown as DataFlowTransaction['identityAccesses'],
    });
    const summary = summarizeTransaction(txn);
    expect(summary.points).toContain('1 Identifier-Zugriff sichtbar gemacht');
    expect(summary.points).toContain('2 Identifier-Zugriffe vermutet (Heuristik)');
  });

  it('#344: never counts an unmarked (pre-#245) access as made visible', () => {
    const accesses = [
      { actor_label: 'Legacy entry A' },
      { actor_label: 'Legacy entry B' },
      { actor_label: 'Windows Telemetry', heuristic: true, confidence: 85 },
    ];
    const txn = makeTxn({
      identityAccessCount: 3,
      identityAccesses: accesses as unknown as DataFlowTransaction['identityAccesses'],
    });
    const summary = summarizeTransaction(txn);
    expect(summary.points).toContain('2 Identifier-Zugriffe ohne Herkunftsangabe (nicht verifiziert)');
    expect(summary.points).toContain('1 Identifier-Zugriff vermutet (Heuristik)');
    expect(summary.points.some((p) => p.includes('sichtbar gemacht'))).toBe(false);
  });

  // Single-use credential (Proof-Randomization U-12)
  it('shows single-use credential point when set', () => {
    const txn = makeTxn({ singleUseCredential: true });
    const summary = summarizeTransaction(txn);
    expect(summary.points).toContain('Einmal-Credential verwendet (nicht wiederverwendbar)');
  });

  it('omits single-use credential point when not set / false', () => {
    expect(
      summarizeTransaction(makeTxn()).points.some(p => p.includes('Einmal-Credential'))
    ).toBe(false);
    expect(
      summarizeTransaction(makeTxn({ singleUseCredential: false })).points.some(p =>
        p.includes('Einmal-Credential')
      )
    ).toBe(false);
  });

  // Full scenario
  it('produces complete summary for typical transaction', () => {
    const txn = makeTxn({
      usedZKP: true,
      provenClaims: ['age >= 18'],
      claimsShared: [],
      claimsWithheld: ['name', 'address'],
      lifecycle: { keysCreated: 2, keysDestroyed: 2, fullyShredded: true, shreddingLatencyMs: 2500 },
    });
    const summary = summarizeTransaction(txn);
    expect(summary.points).toHaveLength(4);
    expect(summary.points[0]).toBe('age >= 18 bewiesen statt offengelegt');
    expect(summary.points[1]).toBe('2 Claims zurückgehalten');
    expect(summary.points[2]).toBe('Daten vergessen nach 2.5s');
    expect(summary.points[3]).toBe('Keine Rohdaten geteilt');
  });
});
