import { ASKMI_STORAGE_KEYS } from '@askmi/shared-types';
import { clearConsentReceiptHistory } from '../consent-manager/receipt-store';
import { walletDatabaseName } from '../runtime';
import { adoptIdentityEpoch, isSessionOfOldIdentity } from './identity-epoch';
import { removeRequestFromUrl } from './request-url';

const HAD_RESET_KEY = `${walletDatabaseName}:tab-had-reset`;

function navigationType(): string | undefined {
  const [entry] = performance.getEntriesByType?.('navigation') ?? [];
  return (entry as PerformanceNavigationTiming | undefined)?.type;
}

/** Clears what the old identity left in the sessionStorage of this tab. */
export function clearStoredSessionData(): void {
  clearConsentReceiptHistory();
  try {
    // A cached biometric proof would let the next person approve a disclosure without one.
    sessionStorage.removeItem(ASKMI_STORAGE_KEYS.webauthnSession);
    sessionStorage.setItem(HAD_RESET_KEY, '1');
  } catch {
    // Storage unavailable: then no proof was cached either.
  }
  adoptIdentityEpoch();
}

/** Call before the wallet reads session data: this tab may have missed a reset. */
export function discardSessionOfOldIdentity(): void {
  if (!isSessionOfOldIdentity()) return adoptIdentityEpoch();
  // A new tab has no epoch yet and nothing to clear; a link just followed is a new request.
  if (['reload', 'back_forward'].includes(navigationType() ?? '')) removeRequestFromUrl();
  clearStoredSessionData();
}

/** True when a reload would ask the opener again for a request made to the old identity. */
export function isReloadAfterReset(): boolean {
  try {
    return navigationType() === 'reload' && sessionStorage.getItem(HAD_RESET_KEY) !== null;
  } catch {
    return false;
  }
}
