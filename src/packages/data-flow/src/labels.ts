import type { AuditEventType } from '@askmi/shared-types';
import type { DataFlowEvent } from './types';
import { identityEvidence } from './identity-evidence';

const LABEL_MAP: Record<AuditEventType, { label: string; category: DataFlowEvent['category'] }> = {
  KEY_CREATED: { label: 'Sitzungsschlüssel erzeugt', category: 'key' },
  KEY_USED: { label: 'Credential entschlüsselt', category: 'credential' },
  KEY_DESTROYED: { label: 'Schlüssel vernichtet', category: 'key' },
  VP_GENERATED: { label: 'Präsentation erstellt', category: 'presentation' },
  VP_SENT: { label: 'Daten an Verifier gesendet', category: 'presentation' },
  POLICY_EVALUATED: { label: 'Policy ausgewertet', category: 'policy' },
  POLICY_BLOCKED: { label: 'Anfrage blockiert', category: 'policy' },
  USER_CONSENT_GRANTED: { label: 'Nutzer hat zugestimmt', category: 'consent' },
  USER_CONSENT_DENIED: { label: 'Nutzer hat abgelehnt', category: 'consent' },
  IDENTITY_ACCESS_DETECTED: { label: 'Identifier-Zugriff erkannt', category: 'identity' },
  ERASURE_REQUESTED: { label: 'Datenlöschung angefordert', category: 'consent' },
  REPORT_SENT: { label: 'Verifier gemeldet', category: 'consent' },
  VC_IMPORTED: { label: 'Credential empfangen', category: 'credential' },
  VC_DELETED: { label: 'Credential gelöscht', category: 'credential' },
};

export function eventLabel(
  action: AuditEventType,
  metadata?: Record<string, unknown>
): { label: string; category: DataFlowEvent['category'] } {
  // #245: a heuristic guess must not read as an observed detection; an entry without
  // any marker (recorded before #245) is shown as unverified, not as detected.
  if (action === 'IDENTITY_ACCESS_DETECTED') {
    const evidence = identityEvidence(metadata);
    if (evidence === 'heuristic') {
      return { label: 'Identifier-Zugriff vermutet (Heuristik)', category: 'identity' };
    }
    if (evidence === 'unverified') {
      return { label: 'Identifier-Zugriff, Herkunft nicht verifiziert', category: 'identity' };
    }
  }
  return LABEL_MAP[action] ?? { label: action, category: 'policy' };
}
