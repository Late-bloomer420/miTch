import { ASKMI_STORAGE_KEYS } from '@askmi/shared-types';
import { clearConsentReceiptHistory } from '../consent-manager/receipt-store';
import { walletDatabaseName } from '../runtime';
import { adoptIdentityEpoch, isSessionOfOldIdentity } from './identity-epoch';
import { removeRequestFromUrl } from './request-url';

const HAD_RESET_KEY = `${walletDatabaseName}:tab-had-reset`;

/** The page shows the same request again, in contrast to a link or window just opened. */
function isRevisit(): boolean {
  const [entry] = performance.getEntriesByType?.('navigation') ?? [];
  const type = (entry as PerformanceNavigationTiming | undefined)?.type;
  return type === 'reload' || type === 'back_forward';
}

/**
 * Clears what the old identity left in the sessionStorage of this tab, and remembers that the
 * tab had a reset. From here on its session data belongs to the current identity.
 */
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
  // Also true for a tab without a marker. If it is new, there is nothing to clear. If it is
  // revisited, an older version without markers opened it, and it may hold old data.
  if (isSessionOfOldIdentity()) clearStoredSessionData();
  else adoptIdentityEpoch();
  // Going back or reloading after a reset leads to a request made to the old identity. A link
  // just followed is a request to the current one.
  if (isRevisitAfterReset()) removeRequestFromUrl();
  else if (!isRevisit()) allowOpenerAfterReset();
}

/** The tab now has a request to the current identity, so reloads may announce again. */
export function allowOpenerAfterReset(): void {
  try {
    sessionStorage.removeItem(HAD_RESET_KEY);
  } catch {
    // Storage blocked: then the marker was never set.
  }
}

/** True when this page, reloaded or gone back to, may show a request made to the old identity. */
export function isRevisitAfterReset(): boolean {
  try {
    return isRevisit() && sessionStorage.getItem(HAD_RESET_KEY) !== null;
  } catch {
    return false;
  }
}
