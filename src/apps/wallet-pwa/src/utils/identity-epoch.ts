import { walletDatabaseName } from '../runtime';

/**
 * A random marker shared by all tabs (localStorage) that changes with every wipe. Each tab keeps
 * the value it last saw in its own sessionStorage. When the two differ, the session data of that
 * tab may belong to an identity that was reset elsewhere, even if the tab missed the message.
 * The marker is never sent anywhere.
 */
const EPOCH_KEY = `${walletDatabaseName}:identity-epoch`;
/** Kept by tabs opened before the first reset, when there is no shared marker yet. */
const BEFORE_FIRST_RESET = 'initial';

/**
 * Call when a wipe starts, in case this tab is closed halfway, and again when it ends: a tab
 * that started in between has adopted the first marker.
 */
export function rotateIdentityEpoch(): void {
  try {
    localStorage.setItem(EPOCH_KEY, crypto.randomUUID());
  } catch {
    // Storage blocked: only the message between open tabs is left.
  }
}

export function isSessionOfOldIdentity(): boolean {
  try {
    const shared = localStorage.getItem(EPOCH_KEY);
    return shared !== null && sessionStorage.getItem(EPOCH_KEY) !== shared;
  } catch {
    return false;
  }
}

/** Marks the session data of this tab as belonging to the current identity. */
export function adoptIdentityEpoch(): void {
  try {
    sessionStorage.setItem(EPOCH_KEY, localStorage.getItem(EPOCH_KEY) ?? BEFORE_FIRST_RESET);
  } catch {
    // Storage blocked: see rotateIdentityEpoch().
  }
}
