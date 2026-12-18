/**
 * #245 — the audit feed must not present a heuristic guess as a plain detection.
 */

import { render, screen } from '@testing-library/react';
import { describe, it, expect, vi } from 'vitest';
import type { AuditLogEntry, AuditLogExport } from '@askmi/shared-types';

import { ComplianceDashboard } from '../components/AuditReportPanel';

function identityEntry(extra: Record<string, unknown>): AuditLogEntry {
  return {
    id: crypto.randomUUID(),
    timestamp: '2026-03-15T10:00:00Z',
    previousHash: '0'.repeat(64),
    currentHash: 'a'.repeat(64),
    action: 'IDENTITY_ACCESS_DETECTED',
    metadata: { decision_id: 'decision-001', source: 'privacy_audit_service', ...extra },
  };
}

function renderFeed(entries: AuditLogEntry[]) {
  return render(
    <ComplianceDashboard
      onExport={vi.fn().mockResolvedValue({} as AuditLogExport)}
      getRecentLogs={() => entries}
      getChainStatus={vi.fn().mockResolvedValue({ valid: true })}
    />
  );
}

describe('ComplianceDashboard — #245 heuristic marker', () => {
  it('flags heuristic identity entries in the live feed', async () => {
    renderFeed([identityEntry({ heuristic: true, confidence: 85 })]);
    expect(await screen.findByText('HEURISTIC · 85%')).toBeInTheDocument();
  });

  it('does not flag explicitly non-heuristic identity entries', async () => {
    renderFeed([identityEntry({ heuristic: false })]);
    expect(await screen.findByText('IDENTITY ACCESS DETECTED')).toBeInTheDocument();
    expect(screen.queryByText(/HEURISTIC/)).not.toBeInTheDocument();
    expect(screen.queryByText(/UNVERIFIED/)).not.toBeInTheDocument();
  });

  it('#344: flags an entry without marker (pre-#245) as unverified and leaves its signed metadata untouched', async () => {
    const legacy = identityEntry({});
    const before = JSON.stringify(legacy);
    renderFeed([legacy]);
    expect(await screen.findByText('UNVERIFIED · no evidence marker')).toBeInTheDocument();
    expect(screen.queryByText(/HEURISTIC/)).not.toBeInTheDocument();
    expect(JSON.stringify(legacy)).toBe(before);
  });
});
