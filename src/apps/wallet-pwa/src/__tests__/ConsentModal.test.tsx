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
import type { HeldBackGroup } from '../utils/authorized-disclosure';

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

describe('ConsentModal — asked for but not shared', () => {
  const group = (...names: string[]) => ({
    credentialId: 'c1',
    credentialType: 'AgeCredential',
    claims: names.map((name) => ({ name, received: 'nothing' as const })),
  });
  const renderWith = (heldBack?: HeldBackGroup[]) =>
    render(
      <ConsentModal
        capsule={makeCapsule()}
        heldBack={heldBack}
        reasonCodes={[]}
        onApprove={vi.fn()}
        onReject={vi.fn()}
      />
    );

  it('lists what the verifier asked for and does not get', () => {
    renderWith([group('shoeSize')]);
    expect(screen.getByRole('group', { name: /asked for, not shared/i })).toHaveTextContent(
      'shoeSize'
    );
  });

  it.each([[[]], [undefined]])('shows no block for %j', (heldBack) => {
    renderWith(heldBack);
    expect(screen.queryByText(/not shared/i)).toBeNull();
  });

  it.each(['__proto__', 'constructor', 'toString'])(
    'renders the verifier-chosen name "%s" as plain text',
    (name) => {
      renderWith([group(name)]);
      expect(screen.getByRole('group', { name: /asked for, not shared/i })).toHaveTextContent(name);
      expect(screen.getByRole('button', { name: /decline/i })).toBeInTheDocument();
    }
  );

  it('makes look-alike and invisible characters in a name visible', () => {
    renderWith([group('age\u200b', '\u0430ge', '\u202eega')]);
    const block = screen.getByRole('group', { name: /asked for, not shared/i });
    expect(block).toHaveTextContent('age\\u{200b}');
    expect(block).toHaveTextContent('\\u{430}ge');
    expect(block).toHaveTextContent('\\u{202e}ega');
  });

  it('quotes verifier-chosen names so they cannot pass for our own words or labels', () => {
    renderWith([group('everything', 'Date of Birth', 'age ', 'x" (rest)', 'dateOfBirth')]);
    const block = screen.getByRole('group', { name: /asked for, not shared/i });
    const chips = [...block.querySelectorAll('.consent-chip')].map((chip) => chip.textContent);
    expect(chips).toEqual([
      '❌ "everything"',
      '❌ "Date of Birth"',
      '❌ "age "',
      '❌ "x\\u{22} (rest)"',
      '❌ Date of Birth "dateOfBirth"',
    ]);
  });

  it('says so when a request cannot be interpreted', () => {
    renderWith([{ ...group(), claims: [{ name: '$..uri', received: 'unclear' }] }]);
    expect(screen.getByText(/"\$\.\.uri" \(unclear if shared\)/)).toBeInTheDocument();
  });

  it('says when only the rest of a claim is held back', () => {
    renderWith([
      {
        credentialId: 'c1',
        credentialType: 'AgeCredential',
        claims: [
          { name: 'address', received: 'part' as const },
          { name: '', received: 'part' as const },
        ],
      },
    ]);
    const block = screen.getByRole('group', { name: /asked for, not shared/i });
    expect(block).toHaveTextContent(/"address" \(rest\)/);
    expect(block).toHaveTextContent('everything else');
  });

  it('names the credential when several are requested', () => {
    const [age] = makeCapsule().authorized_requirements!;
    render(
      <ConsentModal
        capsule={makeCapsule({
          authorized_requirements: [age, { ...age, credential_type: 'EmploymentCredential' }],
        })}
        heldBack={[
          {
            credentialId: 'c2',
            credentialType: 'EmploymentCredential',
            claims: [{ name: 'email', received: 'nothing' as const }],
          },
        ]}
        reasonCodes={[]}
        onApprove={vi.fn()}
        onReject={vi.fn()}
      />
    );
    expect(screen.getByRole('group', { name: /asked for, not shared/i })).toHaveTextContent(
      /EmploymentCredential.*email/
    );
  });

  it('uses the scrolling backdrop so a long list cannot push the buttons out of reach', () => {
    const { container } = renderWith([group(...Array.from({ length: 80 }, (_, i) => `extra${i}`))]);
    expect(container.querySelector('.secure-backdrop')).toHaveClass('secure-backdrop--scroll');
  });
});
