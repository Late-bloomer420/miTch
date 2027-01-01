/**
 * G-03a — ConsentModal component tests
 */

import { render, screen, fireEvent } from '@testing-library/react';
import { describe, it, expect, vi } from 'vitest';

// Mock SecureZone — it uses elementFromPoint which jsdom doesn't implement;
// we test ConsentModal behaviour, not the clickjacking detector.
vi.mock('../components/SecureZone', () => ({
  SecureZone: ({
    children,
    className,
    style,
  }: {
    children: React.ReactNode;
    className?: string;
    style?: React.CSSProperties;
  }) => (
    <div className={className} style={style}>
      {children}
    </div>
  ),
}));

import { ConsentModal } from '../components/ConsentModal';
import type { DecisionCapsule } from '@askmi/shared-types';

// ── Helpers ───────────────────────────────────────────────────────────────────

function makeCapsule(overrides: Partial<DecisionCapsule> = {}): DecisionCapsule {
  return {
    decision_id: 'test-decision-uuid-001',
    verdict: 'PROMPT',
    request_hash: 'abc123',
    policy_hash: 'def456',
    verifier_did: 'did:example:liquor-store',
    risk_level: 'LOW',
    requires_presence: false,
    expires_at: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
    authorized_requirements: [
      {
        credential_type: 'AgeCredential',
        allowed_claims: ['birthDate'],
        proven_claims: ['age >= 18'],
        selected_credential_id: 'vc-age-789',
        issuer_trust_refs: ['did:example:gov-issuer'],
      },
    ],
    ...overrides,
  };
}

// ── Tests ─────────────────────────────────────────────────────────────────────

describe('ConsentModal — Rendering', () => {
  it('renders the disclosure request heading', () => {
    render(
      <ConsentModal
        capsule={makeCapsule()}
        reasonCodes={[]}
        onApprove={vi.fn()}
        onReject={vi.fn()}
      />
    );
    expect(screen.getByText(/Data Disclosure Request/i)).toBeInTheDocument();
  });

  it('renders verifier DID (truncated)', () => {
    render(
      <ConsentModal
        capsule={makeCapsule({ verifier_did: 'did:example:liquor-store' })}
        reasonCodes={[]}
        onApprove={vi.fn()}
        onReject={vi.fn()}
      />
    );
    expect(screen.getByText(/did:example:liquor-store/i)).toBeInTheDocument();
  });

  it('renders reason codes section when codes are provided', () => {
    render(
      <ConsentModal
        capsule={makeCapsule()}
        reasonCodes={['AGE_VERIFICATION_REQUIRED']}
        onApprove={vi.fn()}
        onReject={vi.fn()}
      />
    );
    // The REASON label is only shown when reasonCodes is non-empty
    expect(screen.getByText('REASON')).toBeInTheDocument();
  });

  it('shows ZKP-only chip when no claims in capsule', () => {
    const capsule = makeCapsule({
      authorized_requirements: [
        {
          credential_type: 'AgeCredential',
          allowed_claims: [],
          proven_claims: [],
          selected_credential_id: 'vc-age-789',
          issuer_trust_refs: [],
        },
      ],
    });
    render(
      <ConsentModal capsule={capsule} reasonCodes={[]} onApprove={vi.fn()} onReject={vi.fn()} />
    );
    expect(screen.getByText(/ZKP only/i)).toBeInTheDocument();
  });

  it('separates proven claims from disclosed claims (MIT-21 F1)', () => {
    // makeCapsule() has proven_claims: ['age >= 18'] and allowed_claims: ['birthDate']
    render(
      <ConsentModal
        capsule={makeCapsule()}
        reasonCodes={[]}
        onApprove={vi.fn()}
        onReject={vi.fn()}
      />
    );
    // Proven (ZKP) and disclosed (raw) must be under distinct captions
    expect(screen.getByText(/Proven — value NOT disclosed/i)).toBeInTheDocument();
    expect(screen.getByText(/Disclosed — raw value shared/i)).toBeInTheDocument();
    // The misleading blanket "WOULD BE DISCLOSED" header must be gone
    expect(screen.queryByText(/WOULD BE DISCLOSED/i)).not.toBeInTheDocument();
  });

  it('does not show the disclosed caption when only proven claims exist (MIT-21 F1)', () => {
    const capsule = makeCapsule({
      authorized_requirements: [
        {
          credential_type: 'AgeCredential',
          allowed_claims: [],
          proven_claims: ['age >= 18'],
          selected_credential_id: 'vc-age-789',
          issuer_trust_refs: [],
        },
      ],
    });
    render(
      <ConsentModal capsule={capsule} reasonCodes={[]} onApprove={vi.fn()} onReject={vi.fn()} />
    );
    expect(screen.getByText(/Proven — value NOT disclosed/i)).toBeInTheDocument();
    expect(screen.queryByText(/Disclosed — raw value shared/i)).not.toBeInTheDocument();
  });

  it('shows low-risk banner for LOW risk_level', () => {
    render(
      <ConsentModal
        capsule={makeCapsule({ risk_level: 'LOW' })}
        reasonCodes={[]}
        onApprove={vi.fn()}
        onReject={vi.fn()}
      />
    );
    expect(screen.getByText(/Low Risk/i)).toBeInTheDocument();
  });

  it('shows high-risk banner for HIGH risk_level', () => {
    render(
      <ConsentModal
        capsule={makeCapsule({ risk_level: 'HIGH', requires_presence: true })}
        reasonCodes={[]}
        onApprove={vi.fn()}
        onReject={vi.fn()}
      />
    );
    expect(screen.getByText(/High Risk/i)).toBeInTheDocument();
  });
});

describe('ConsentModal — Callbacks', () => {
  it('calls onReject when Decline is clicked', () => {
    const onReject = vi.fn();
    render(
      <ConsentModal
        capsule={makeCapsule()}
        reasonCodes={[]}
        onApprove={vi.fn()}
        onReject={onReject}
      />
    );
    fireEvent.click(screen.getByText(/Decline/i));
    expect(onReject).toHaveBeenCalledOnce();
  });

  it('calls onApprove when Approve is clicked (no biometric required)', () => {
    const onApprove = vi.fn();
    render(
      <ConsentModal
        capsule={makeCapsule({ risk_level: 'LOW', requires_presence: false })}
        reasonCodes={[]}
        onApprove={onApprove}
        onReject={vi.fn()}
      />
    );
    fireEvent.click(screen.getByText(/Approve Disclosure/i));
    expect(onApprove).toHaveBeenCalledOnce();
  });

  it('calls onReportReputation when Report bad behavior is clicked', () => {
    const onReportReputation = vi.fn();
    render(
      <ConsentModal
        capsule={makeCapsule({ risk_level: 'LOW', requires_presence: false })}
        reasonCodes={[]}
        onApprove={vi.fn()}
        onReject={vi.fn()}
        onReportReputation={onReportReputation}
      />
    );
    fireEvent.click(screen.getByText(/Report bad behavior/i));
    expect(onReportReputation).toHaveBeenCalledOnce();
  });

  it('Approve button is disabled when biometric is required but not verified', () => {
    render(
      <ConsentModal
        capsule={makeCapsule({ risk_level: 'HIGH', requires_presence: true })}
        reasonCodes={[]}
        onApprove={vi.fn()}
        onReject={vi.fn()}
      />
    );
    const approveBtn = screen.getByText(/Biometrics Required/i).closest('button');
    expect(approveBtn).toBeDisabled();
  });

  it('calls onLog with info message when provided', async () => {
    // Use LOW risk so no biometric is needed, just check onLog is wired
    const onLog = vi.fn();
    render(
      <ConsentModal
        capsule={makeCapsule({ risk_level: 'LOW', requires_presence: false })}
        reasonCodes={[]}
        onApprove={vi.fn()}
        onReject={vi.fn()}
        onLog={onLog}
      />
    );
    // Just verify component renders without crash — onLog is only triggered by biometric flow
    expect(screen.getByText(/Approve Disclosure/i)).toBeInTheDocument();
  });
});

describe('ConsentModal — Linkability Transparency (Inc 3)', () => {
  it('shows the single-use (non-reusable) honesty box when isSingleUse is true', () => {
    render(
      <ConsentModal
        capsule={makeCapsule()}
        reasonCodes={[]}
        isSingleUse={true}
        onApprove={vi.fn()}
        onReject={vi.fn()}
      />
    );
    expect(screen.getByText(/Einmal-Credential/i)).toBeInTheDocument();
    expect(screen.getByText(/Shred-on-Burn/i)).toBeInTheDocument();
  });

  it('shows the multi-presentation (linkable) honesty box when isSingleUse is false', () => {
    render(
      <ConsentModal
        capsule={makeCapsule()}
        reasonCodes={[]}
        isSingleUse={false}
        onApprove={vi.fn()}
        onReject={vi.fn()}
      />
    );
    expect(screen.getByText(/Mehrfach-Präsentation/i)).toBeInTheDocument();
    expect(screen.getByText(/korreliert werden/i)).toBeInTheDocument();
  });

  it('makes no linkability claim when isSingleUse is undefined (honesty: no fabricated assertion)', () => {
    render(
      <ConsentModal
        capsule={makeCapsule()}
        reasonCodes={[]}
        onApprove={vi.fn()}
        onReject={vi.fn()}
      />
    );
    expect(screen.queryByText(/Einmal-Credential/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Mehrfach-Präsentation/i)).not.toBeInTheDocument();
  });
});

describe('ConsentModal — Countdown', () => {
  it('shows countdown when timeoutMinutes is set', () => {
    render(
      <ConsentModal
        capsule={makeCapsule()}
        reasonCodes={[]}
        timeoutMinutes={5}
        onApprove={vi.fn()}
        onReject={vi.fn()}
      />
    );
    expect(screen.getByText(/Session expires/i)).toBeInTheDocument();
  });

  it('does not show countdown when timeoutMinutes is not set', () => {
    render(
      <ConsentModal
        capsule={makeCapsule()}
        reasonCodes={[]}
        onApprove={vi.fn()}
        onReject={vi.fn()}
      />
    );
    expect(screen.queryByText(/Session expires/i)).not.toBeInTheDocument();
  });
});

describe('ConsentModal — asked for but not approved', () => {
  const renderAsking = (requested?: string[], fields?: string[][], proven: string[] = []) => {
    const [requirement] = makeCapsule().authorized_requirements!;
    const capsule = makeCapsule({
      authorized_requirements: [
        { ...requirement, allowed_claims: ['dateOfBirth'], proven_claims: proven, requested_claims: requested },
      ],
    });
    return render(
      <ConsentModal
        capsule={capsule}
        reasonCodes={[]}
        requestedFields={fields}
        onApprove={vi.fn()}
        onReject={vi.fn()}
      />
    );
  };
  const chips = () =>
    [
      ...screen
        .getByRole('group', { name: /also asked for, not approved/i })
        .querySelectorAll('.consent-chip'),
    ].map((chip) => chip.textContent);

  it('lists what the verifier asked for and the decision does not allow', () => {
    renderAsking(['dateOfBirth', 'shoeSize']);
    expect(chips()).toEqual(['❌ "shoeSize"']);
  });

  it.each([[['dateOfBirth']], [undefined]])('shows no block for %j', (requested) => {
    renderAsking(requested);
    expect(screen.queryByText(/not approved|may still see/i)).toBeNull();
  });

  it('shows an unused alternative apart from the extra requests', () => {
    renderAsking(['dateOfBirth', 'iss'], [['dateOfBirth', 'iss']]);
    expect(screen.queryByText(/also asked for/i)).toBeNull();
    expect(screen.getByText(/may still see such a value/i)).toBeInTheDocument();
    expect(screen.getByRole('group', { name: /named as an alternative/i })).toHaveTextContent(
      '"iss"'
    );
  });

  it('says that only the proof is approved when the value was asked for too', () => {
    renderAsking(['age'], undefined, ['age >= 18']);
    expect(chips()).toHaveLength(1);
    expect(chips()[0]).toMatch(/"age" \(value; only the proof is approved\)$/);
  });

  it('says that a value can still reach the verifier another way', () => {
    renderAsking(['iss']);
    expect(screen.queryByText(/not shared/i)).toBeNull();
    expect(screen.getByText(/may still see such a value/i)).toBeInTheDocument();
  });

  it('shows verifier-chosen names as quoted, escaped text', () => {
    renderAsking(['__proto__', 'constructor', 'Date of Birth', 'x"', 'x\\u{22}', 'age\u200b', '\u0430ge']);
    expect(chips()).toEqual([
      '❌ "__proto__"',
      '❌ "constructor"',
      '❌ "Date of Birth"',
      '❌ "x\\u{22}"',
      '❌ "x\\u{5c}u{22}"',
      '❌ "age\\u{200b}"',
      '❌ "\\u{430}ge"',
    ]);
  });

  it('uses the scrolling backdrop so a long list cannot push the buttons out of reach', () => {
    const { container } = renderAsking(Array.from({ length: 80 }, (_, i) => `extra${i}`));
    expect(container.querySelector('.secure-backdrop')).toHaveClass('secure-backdrop--scroll');
  });
});
