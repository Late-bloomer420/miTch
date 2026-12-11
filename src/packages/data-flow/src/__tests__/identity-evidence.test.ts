import { describe, it, expect } from 'vitest';
import { identityEvidence, countIdentityEvidence } from '../identity-evidence';

describe('#344: identityEvidence', () => {
  it('classifies by the explicit marker only', () => {
    expect(identityEvidence({ heuristic: true })).toBe('heuristic');
    expect(identityEvidence({ heuristic: false })).toBe('marked');
  });

  it('treats a missing or malformed marker as unverified, never as observed', () => {
    for (const metadata of [undefined, null, {}, { heuristic: 'false' }, { heuristic: 0 }]) {
      expect(identityEvidence(metadata as { heuristic?: unknown })).toBe('unverified');
    }
  });

  it('counts each class', () => {
    expect(
      countIdentityEvidence([{ heuristic: true }, { heuristic: false }, {}, {}])
    ).toEqual({ heuristic: 1, marked: 1, unverified: 2 });
    expect(countIdentityEvidence(undefined)).toEqual({ heuristic: 0, marked: 0, unverified: 0 });
  });
});
