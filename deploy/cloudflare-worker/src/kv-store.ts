import type {
  AskMIConnectSession,
  AskMIConnectSessionStore,
  AskMIConnectSessionUpdate,
  AskMIConnectSessionUpdateResult,
} from '@askmi/connect';

/**
 * Minimal Cloudflare KV interface so the store works identically against
 * Cloudflare Workers KVNamespace in production and an in-memory Map in tests.
 */
export interface KVLike {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
  delete(key: string): Promise<void>;
}

export type WorkerFailureClass = 'NOT_ELIGIBLE' | 'UNVERIFIABLE' | 'CANCELLED';
export type WorkerOutcome = 'CONFIRMED' | WorkerFailureClass;
export type StoredFailureErrorCode = 'invalid_status_reference' | 'USER_CANCELLED';

export interface StoredFailureRecord {
  failureClass: WorkerFailureClass;
  errorCode?: StoredFailureErrorCode;
  errorMessage?: string;
}

const SESSION_KEY_PREFIX = 'session:';
const CONSUMED_KEY_PREFIX = 'consumed:';
const OUTCOME_KEY_PREFIX = 'outcome:';
const KV_TTL_SECONDS = 600; // 10 minutes (> 5-minute session TTL)

/**
 * Cloudflare KV adapter for `@askmi/connect` sessions.
 *
 * Honesty note: Cloudflare KV is eventually consistent across edge PoPs.
 * For this public cryptographic live demo it persists sessions across requests
 * and enforces terminal-state absorption and consumed-attempt rejection within
 * the KV consistency model. A pilot/production deployment requiring strict
 * multi-PoP transactional one-shot serialization should back this interface
 * with a SQLite Durable Object per sessionId.
 */
export class KVAskMIConnectSessionStore implements AskMIConnectSessionStore {
  constructor(
    private readonly kv: KVLike,
    private readonly now: () => number = () => Date.now()
  ) {}

  private isTerminal(session: AskMIConnectSession): boolean {
    return (
      session.status === 'verified' || session.status === 'failed' || session.status === 'expired'
    );
  }

  private async readCurrent(sessionId: string): Promise<AskMIConnectSession | null> {
    const raw = await this.kv.get(SESSION_KEY_PREFIX + sessionId);
    if (!raw) return null;
    const session = JSON.parse(raw) as AskMIConnectSession;
    if (
      (session.status === 'pending' || session.status === 'wallet_opened') &&
      Date.parse(session.expiresAt) <= this.now()
    ) {
      const expired: AskMIConnectSession = { ...session, status: 'expired' };
      await this.kv.put(SESSION_KEY_PREFIX + sessionId, JSON.stringify(expired), {
        expirationTtl: KV_TTL_SECONDS,
      });
      return expired;
    }
    return session;
  }

  async create(session: AskMIConnectSession): Promise<void> {
    const existing = await this.kv.get(SESSION_KEY_PREFIX + session.sessionId);
    if (existing) {
      throw new Error(`session id collision: ${session.sessionId}`);
    }
    await this.kv.put(SESSION_KEY_PREFIX + session.sessionId, JSON.stringify(session), {
      expirationTtl: KV_TTL_SECONDS,
    });
  }

  async get(sessionId: string): Promise<AskMIConnectSession | null> {
    return this.readCurrent(sessionId);
  }

  async update(
    sessionId: string,
    update: AskMIConnectSessionUpdate
  ): Promise<AskMIConnectSessionUpdateResult> {
    const current = await this.readCurrent(sessionId);
    if (!current || this.isTerminal(current)) {
      return { applied: false, session: current };
    }
    const updated: AskMIConnectSession = { ...current, ...update };
    await this.kv.put(SESSION_KEY_PREFIX + sessionId, JSON.stringify(updated), {
      expirationTtl: KV_TTL_SECONDS,
    });
    return { applied: true, session: updated };
  }

  async consume(sessionId: string): Promise<AskMIConnectSession | null> {
    const session = await this.readCurrent(sessionId);
    if (!session || this.isTerminal(session)) return null;
    const alreadyConsumed = await this.kv.get(CONSUMED_KEY_PREFIX + sessionId);
    if (alreadyConsumed) return null;
    await this.kv.put(CONSUMED_KEY_PREFIX + sessionId, String(this.now()), {
      expirationTtl: KV_TTL_SECONDS,
    });
    return session;
  }

  async deleteExpired(_now: Date): Promise<number> {
    // KV handles expiration automatically via expirationTtl.
    return 0;
  }

  async recordFailure(
    sessionId: string,
    failureClass: WorkerFailureClass,
    errorCode?: StoredFailureErrorCode,
    errorMessage?: string
  ): Promise<void> {
    const record: StoredFailureRecord = {
      failureClass,
      ...(errorCode ? { errorCode } : {}),
      ...(errorMessage ? { errorMessage } : {}),
    };
    await this.kv.put(OUTCOME_KEY_PREFIX + sessionId, JSON.stringify(record), {
      expirationTtl: KV_TTL_SECONDS,
    });
  }

  async getFailure(sessionId: string): Promise<StoredFailureRecord | undefined> {
    const raw = await this.kv.get(OUTCOME_KEY_PREFIX + sessionId);
    if (!raw) return undefined;
    if (raw === 'NOT_ELIGIBLE' || raw === 'UNVERIFIABLE' || raw === 'CANCELLED') {
      return { failureClass: raw };
    }
    try {
      const parsed = JSON.parse(raw) as Partial<StoredFailureRecord>;
      if (
        parsed.failureClass === 'NOT_ELIGIBLE' ||
        parsed.failureClass === 'UNVERIFIABLE' ||
        parsed.failureClass === 'CANCELLED'
      ) {
        return {
          failureClass: parsed.failureClass,
          ...(parsed.errorCode === 'invalid_status_reference' ||
          parsed.errorCode === 'USER_CANCELLED'
            ? { errorCode: parsed.errorCode }
            : {}),
          ...(typeof parsed.errorMessage === 'string' ? { errorMessage: parsed.errorMessage } : {}),
        };
      }
    } catch {
      return undefined;
    }
    return undefined;
  }

  async cancelSession(
    sessionId: string,
    nonce: unknown
  ): Promise<
    | { ok: true; session: AskMIConnectSession }
    | {
        ok: false;
        code: 'UNKNOWN_SESSION' | 'SESSION_EXPIRED' | 'SESSION_TERMINAL' | 'WRONG_NONCE';
        message: string;
      }
  > {
    const current = await this.readCurrent(sessionId);
    if (!current) {
      return { ok: false, code: 'UNKNOWN_SESSION', message: 'Session not found.' };
    }
    if (current.status === 'expired') {
      return { ok: false, code: 'SESSION_EXPIRED', message: 'Session expired.' };
    }
    if (this.isTerminal(current)) {
      return { ok: false, code: 'SESSION_TERMINAL', message: 'Session is already terminal.' };
    }
    if (typeof nonce !== 'string' || nonce !== current.nonce) {
      return {
        ok: false,
        code: 'WRONG_NONCE',
        message: 'Cancellation nonce does not match session.',
      };
    }
    const consumed = await this.consume(sessionId);
    if (!consumed) {
      return { ok: false, code: 'SESSION_TERMINAL', message: 'Session is already terminal.' };
    }
    const updated = await this.update(sessionId, {
      status: 'failed',
      errorCode: 'POLICY_DENIED',
    });
    if (!updated.applied || !updated.session) {
      return { ok: false, code: 'SESSION_TERMINAL', message: 'Session is already terminal.' };
    }
    await this.recordFailure(sessionId, 'CANCELLED', 'USER_CANCELLED');
    return { ok: true, session: updated.session };
  }
}

/** Simple in-memory KVLike for local Vitest tests. */
export class MemoryKV implements KVLike {
  private readonly store = new Map<string, string>();
  async get(key: string): Promise<string | null> {
    return this.store.get(key) ?? null;
  }
  async put(key: string, value: string): Promise<void> {
    this.store.set(key, value);
  }
  async delete(key: string): Promise<void> {
    this.store.delete(key);
  }
}
