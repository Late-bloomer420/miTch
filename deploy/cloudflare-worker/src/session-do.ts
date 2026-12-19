import type { DecisionReceipt } from './decision-receipt';
import type {
  AskMIConnectSession,
  AskMIConnectSessionStore,
  AskMIConnectSessionUpdate,
  AskMIConnectSessionUpdateResult,
} from '@askmi/connect';

/**
 * Minimal structural interfaces matching Cloudflare Workers SQLite Durable Objects
 * (`new_sqlite_classes`) so the class runs natively in workerd and can be exercised
 * in-process with Node's built-in SQLite (`node:sqlite`) without bundling Workers runtime stubs.
 */
export interface SqlStorageCursorLike<T = Record<string, unknown>> {
  toArray(): T[];
}

export interface SqlStorageLike {
  exec<T = Record<string, unknown>>(query: string, ...bindings: unknown[]): SqlStorageCursorLike<T>;
}

export interface DurableObjectStorageLike {
  readonly sql: SqlStorageLike;
  setAlarm(scheduledTime: number | Date): Promise<void>;
  deleteAll(): Promise<void>;
}

export interface DurableObjectStateLike {
  readonly storage: DurableObjectStorageLike;
  blockConcurrencyWhile<T>(callback: () => Promise<T>): Promise<T>;
}

export interface DurableObjectStubLike {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): DurableObjectStubLike;
}

export type WorkerFailureClass = 'NOT_ELIGIBLE' | 'UNVERIFIABLE' | 'CANCELLED';
export type WorkerOutcome = 'CONFIRMED' | WorkerFailureClass;
export type StoredFailureErrorCode = 'invalid_status_reference' | 'USER_CANCELLED';

export interface StoredFailureRecord {
  failureClass: WorkerFailureClass;
  errorCode?: StoredFailureErrorCode;
  errorMessage?: string;
}

export type CancelSessionResult =
  | { ok: true; session: AskMIConnectSession }
  | {
      ok: false;
      code: 'UNKNOWN_SESSION' | 'SESSION_EXPIRED' | 'SESSION_TERMINAL' | 'WRONG_NONCE';
      message: string;
    };

type StoredSession = AskMIConnectSession & {
  merchantReceipt?: { owner: string; receipt?: DecisionReceipt };
};

function publicSession(session: StoredSession): AskMIConnectSession {
  const { merchantReceipt: _merchantReceipt, ...safe } = session;
  return safe;
}

interface SessionStateRow {
  session_json: string;
  consumed: number;
  failure_json: string | null;
}

/** Retention window after session expiry before the DO alarm purges SQLite state (10 minutes). */
const RETENTION_AFTER_EXPIRY_MS = 600_000;
const INTERNAL_DO_ORIGIN = 'https://session.internal';

function isTerminal(session: AskMIConnectSession): boolean {
  return (
    session.status === 'verified' || session.status === 'failed' || session.status === 'expired'
  );
}

function parseFailureRecord(raw: string | null): StoredFailureRecord | undefined {
  if (!raw) return undefined;
  try {
    const parsed = JSON.parse(raw) as Partial<StoredFailureRecord>;
    if (
      parsed.failureClass === 'NOT_ELIGIBLE' ||
      parsed.failureClass === 'UNVERIFIABLE' ||
      parsed.failureClass === 'CANCELLED'
    ) {
      return {
        failureClass: parsed.failureClass,
        ...(parsed.errorCode === 'invalid_status_reference' || parsed.errorCode === 'USER_CANCELLED'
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

function resolveNowMs(candidate: unknown): number {
  return typeof candidate === 'number' && Number.isFinite(candidate) ? candidate : Date.now();
}

function jsonReply(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
}

/**
 * Per-session SQLite Durable Object backing `@askmi/connect`.
 *
 * One Durable Object instance is addressed deterministically per `sessionId`
 * via `SESSION_STORE.idFromName(sessionId)`. All state transitions (`create`,
 * `get`, `update`, `consume`, `cancel`, `record-failure`, `get-failure`) read
 * and mutate SQLite synchronously without any `await` between check and write,
 * guaranteeing strict per-session one-shot atomicity.
 *
 * Data minimization: stores only `session_json`, `consumed` flag, and optional
 * `failure_json` — identical to the previous KV entries, with zero client IPs
 * or extra metadata. An alarm purges the SQLite storage after expiry + 10 min.
 */
export class SessionDurableObject {
  private readonly ctx: DurableObjectStateLike;
  private schemaReady = false;

  constructor(ctx: DurableObjectStateLike, _env?: unknown) {
    this.ctx = ctx;
  }

  private tableExistsSync(): boolean {
    if (this.schemaReady) return true;
    const rows = this.ctx.storage.sql
      .exec<{
        name: string;
      }>("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'session_state'")
      .toArray();
    if (rows.length > 0) {
      this.schemaReady = true;
      return true;
    }
    return false;
  }

  private ensureSchemaForCreate(): void {
    if (this.schemaReady) return;
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS session_state (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        session_json TEXT NOT NULL,
        consumed INTEGER NOT NULL DEFAULT 0,
        failure_json TEXT
      )
    `);
    this.schemaReady = true;
  }

  private readRowSync(): SessionStateRow | null {
    if (!this.tableExistsSync()) return null;
    const rows = this.ctx.storage.sql
      .exec<SessionStateRow>(
        'SELECT session_json, consumed, failure_json FROM session_state WHERE id = 1'
      )
      .toArray();
    return rows.length > 0 ? rows[0] : null;
  }

  private readCurrentSync(
    nowMs: number,
    opts?: { persistExpired?: boolean }
  ): { session: StoredSession; consumed: boolean; failureJson: string | null } | null {
    const row = this.readRowSync();
    if (!row) return null;
    const session = JSON.parse(row.session_json) as StoredSession;
    if (
      (session.status === 'pending' || session.status === 'wallet_opened') &&
      Date.parse(session.expiresAt) <= nowMs
    ) {
      const expired: StoredSession = { ...session, status: 'expired' };
      if (opts?.persistExpired) {
        this.ctx.storage.sql.exec(
          'UPDATE session_state SET session_json = ? WHERE id = 1',
          JSON.stringify(expired)
        );
      }
      return {
        session: expired,
        consumed: row.consumed !== 0,
        failureJson: row.failure_json,
      };
    }
    return {
      session,
      consumed: row.consumed !== 0,
      failureJson: row.failure_json,
    };
  }

  async alarm(): Promise<void> {
    await this.ctx.storage.deleteAll();
    this.schemaReady = false;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const body = (request.method === 'POST' ? await request.json() : {}) as Record<string, unknown>;
    const nowMs = resolveNowMs(body.nowMs);

    if (request.method === 'POST' && url.pathname === '/create') {
      const session = body.session as StoredSession | undefined;
      if (!session || typeof session.sessionId !== 'string') {
        return jsonReply({ ok: false, error: 'INVALID_SESSION' }, 400);
      }
      // Table creation happens exclusively on /create so reads never write to DO storage.
      const existing = this.readRowSync();
      if (existing) {
        return jsonReply({ ok: false, error: 'SESSION_COLLISION' }, 409);
      }
      this.ensureSchemaForCreate();
      this.ctx.storage.sql.exec(
        'INSERT INTO session_state (id, session_json, consumed, failure_json) VALUES (1, ?, 0, NULL)',
        JSON.stringify(session)
      );
      const expiresAtMs = Date.parse(session.expiresAt);
      const alarmAt =
        (Number.isFinite(expiresAtMs) ? expiresAtMs : nowMs) + RETENTION_AFTER_EXPIRY_MS;
      await this.ctx.storage.setAlarm(alarmAt);
      return jsonReply({ ok: true });
    }

    if (request.method === 'POST' && url.pathname === '/get') {
      // Strictly read-only: never creates the table and never writes on expired sessions.
      const current = this.readCurrentSync(nowMs, { persistExpired: false });
      return jsonReply({ session: current ? publicSession(current.session) : null });
    }

    if (request.method === 'POST' && url.pathname === '/update') {
      const update = body.update as AskMIConnectSessionUpdate | undefined;
      if (!update || typeof update !== 'object') {
        return jsonReply({ applied: false, session: null }, 400);
      }
      // Synchronous read + terminal check + update
      const current = this.readCurrentSync(nowMs, { persistExpired: true });
      if (!current || isTerminal(current.session)) {
        return jsonReply({ applied: false, session: current ? publicSession(current.session) : null });
      }
      const updated: StoredSession = { ...current.session, ...update };
      if (updated.merchantReceipt && updated.status === 'verified') {
        const receipt = body.receipt as DecisionReceipt | undefined;
        if (!receipt || !current.consumed) {
          return jsonReply({ applied: false, session: null }, 500);
        }
        updated.merchantReceipt = { owner: updated.merchantReceipt.owner, receipt };
      }
      this.ctx.storage.sql.exec(
        'UPDATE session_state SET session_json = ? WHERE id = 1',
        JSON.stringify(updated)
      );
      return jsonReply({ applied: true, session: publicSession(updated) });
    }

    if (request.method === 'POST' && url.pathname === '/merchant-bound') {
      const current = this.readCurrentSync(nowMs, { persistExpired: false });
      return jsonReply({ bound: Boolean(current?.session.merchantReceipt) });
    }

    if (request.method === 'POST' && url.pathname === '/merchant-receipt') {
      const current = this.readCurrentSync(nowMs, { persistExpired: false });
      const merchant = current?.session.merchantReceipt;
      if (!current || !merchant || merchant.owner !== body.owner) {
        return jsonReply({ error: { code: 'RECEIPT_NOT_FOUND' } }, 404);
      }
      const expiresAt = Date.parse(current.session.expiresAt);
      if (!Number.isFinite(expiresAt) || expiresAt <= nowMs) {
        return jsonReply({ error: { code: 'RECEIPT_EXPIRED' } }, 410);
      }
      if (current.session.status === 'verified' && merchant.receipt) {
        return jsonReply(merchant.receipt);
      }
      if (isTerminal(current.session)) {
        return jsonReply({ error: { code: 'RECEIPT_NOT_AVAILABLE' } }, 409);
      }
      return jsonReply({ status: 'pending' }, 202);
    }

    if (request.method === 'POST' && url.pathname === '/consume') {
      // Synchronous one-shot claim: zero awaits between read, guard, and consumed=1 flip.
      // Matches InMemoryAskMIConnectSessionStore: an unconsumed expired session is returned
      // once so @askmi/connect maps it to 410 SESSION_EXPIRED; already-consumed or
      // verified/failed sessions return null (-> 409 REPLAY_DETECTED / SESSION_TERMINAL).
      const current = this.readCurrentSync(nowMs, { persistExpired: true });
      if (
        !current ||
        current.consumed ||
        current.session.status === 'verified' ||
        current.session.status === 'failed'
      ) {
        return jsonReply({ session: null });
      }
      this.ctx.storage.sql.exec('UPDATE session_state SET consumed = 1 WHERE id = 1');
      return jsonReply({ session: publicSession(current.session) });
    }

    if (request.method === 'POST' && url.pathname === '/record-failure') {
      const failure = body.failure as StoredFailureRecord | undefined;
      if (!failure || typeof failure !== 'object') {
        return jsonReply({ ok: false }, 400);
      }
      const existing = this.readRowSync();
      if (existing) {
        this.ctx.storage.sql.exec(
          'UPDATE session_state SET failure_json = ? WHERE id = 1',
          JSON.stringify(failure)
        );
      }
      return jsonReply({ ok: true });
    }

    if (request.method === 'POST' && url.pathname === '/get-failure') {
      const row = this.readRowSync();
      return jsonReply({ failure: parseFailureRecord(row?.failure_json ?? null) ?? null });
    }

    if (request.method === 'POST' && url.pathname === '/cancel') {
      // Entire cancellation executes synchronously in one turn (atomic against parallel consume/presentation)
      const current = this.readCurrentSync(nowMs, { persistExpired: true });
      if (!current) {
        return jsonReply({
          ok: false,
          code: 'UNKNOWN_SESSION',
          message: 'Session not found.',
        } satisfies CancelSessionResult);
      }
      if (current.session.status === 'expired') {
        return jsonReply({
          ok: false,
          code: 'SESSION_EXPIRED',
          message: 'Session expired.',
        } satisfies CancelSessionResult);
      }
      if (isTerminal(current.session) || current.consumed) {
        return jsonReply({
          ok: false,
          code: 'SESSION_TERMINAL',
          message: 'Session is already terminal.',
        } satisfies CancelSessionResult);
      }
      if (typeof body.nonce !== 'string' || body.nonce !== current.session.nonce) {
        return jsonReply({
          ok: false,
          code: 'WRONG_NONCE',
          message: 'Cancellation nonce does not match session.',
        } satisfies CancelSessionResult);
      }
      const cancelled: AskMIConnectSession = {
        ...current.session,
        status: 'failed',
        errorCode: 'POLICY_DENIED',
      };
      const failure: StoredFailureRecord = {
        failureClass: 'CANCELLED',
        errorCode: 'USER_CANCELLED',
      };
      this.ctx.storage.sql.exec(
        'UPDATE session_state SET consumed = 1, session_json = ?, failure_json = ? WHERE id = 1',
        JSON.stringify(cancelled),
        JSON.stringify(failure)
      );
      return jsonReply({ ok: true, session: publicSession(cancelled) } satisfies CancelSessionResult);
    }

    return jsonReply({ error: 'NOT_FOUND' }, 404);
  }
}

export function hasSessionStoreBinding(
  namespace: DurableObjectNamespaceLike | undefined
): namespace is DurableObjectNamespaceLike {
  return (
    Boolean(namespace) &&
    typeof namespace?.idFromName === 'function' &&
    typeof namespace?.get === 'function'
  );
}

/**
 * Durable-Object-backed adapter implementing `@askmi/connect`'s `AskMIConnectSessionStore`
 * without modifying any public `@askmi/connect` API.
 */
export class DurableObjectAskMIConnectSessionStore implements AskMIConnectSessionStore {
  constructor(
    private readonly namespace: DurableObjectNamespaceLike,
    private readonly now?: () => number
  ) {}

  private stubFor(sessionId: string): DurableObjectStubLike {
    const id = this.namespace.idFromName(sessionId);
    return this.namespace.get(id);
  }

  private async call<T>(
    sessionId: string,
    pathname: string,
    payload: Record<string, unknown>
  ): Promise<{ status: number; data: T }> {
    const bodyPayload = this.now !== undefined ? { ...payload, nowMs: this.now() } : { ...payload };
    const res = await this.stubFor(sessionId).fetch(
      new Request(`${INTERNAL_DO_ORIGIN}${pathname}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(bodyPayload),
      })
    );
    const data = (await res.json()) as T;
    return { status: res.status, data };
  }

  merchantOwner?: string;
  merchantReceiptCandidate?: DecisionReceipt;

  async create(session: AskMIConnectSession): Promise<void> {
    const stored: StoredSession = this.merchantOwner
      ? { ...session, merchantReceipt: { owner: this.merchantOwner } }
      : session;
    const { status } = await this.call<{ ok: boolean }>(session.sessionId, '/create', { session: stored });
    if (status === 409) {
      throw new Error(`session id collision: ${session.sessionId}`);
    }
    if (status < 200 || status >= 300) {
      throw new Error('session creation failed');
    }
  }

  async get(sessionId: string): Promise<AskMIConnectSession | null> {
    const { data } = await this.call<{ session: StoredSession | null }>(
      sessionId,
      '/get',
      {}
    );
    return data.session;
  }

  async hasMerchant(sessionId: string): Promise<boolean | null> {
    try {
      const { status, data } = await this.call<{ bound?: unknown }>(sessionId, '/merchant-bound', {});
      return status === 200 && typeof data.bound === 'boolean' ? data.bound : null;
    } catch {
      return null;
    }
  }

  async retrieveMerchantReceipt(sessionId: string, owner: string) {
    return this.call<unknown>(sessionId, '/merchant-receipt', { owner });
  }

  async update(
    sessionId: string,
    update: AskMIConnectSessionUpdate
  ): Promise<AskMIConnectSessionUpdateResult> {
    const { data } = await this.call<AskMIConnectSessionUpdateResult>(sessionId, '/update', {
      update,
      ...(this.merchantReceiptCandidate && update.status === 'verified'
        ? { receipt: this.merchantReceiptCandidate }
        : {}),
    });
    return data;
  }

  async consume(sessionId: string): Promise<AskMIConnectSession | null> {
    const { data } = await this.call<{ session: AskMIConnectSession | null }>(
      sessionId,
      '/consume',
      {}
    );
    return data.session;
  }

  async deleteExpired(_now: Date): Promise<number> {
    // Per-session Durable Object alarms purge expired SQLite state automatically.
    return 0;
  }

  async recordFailure(
    sessionId: string,
    failureClass: WorkerFailureClass,
    errorCode?: StoredFailureErrorCode,
    errorMessage?: string
  ): Promise<void> {
    const failure: StoredFailureRecord = {
      failureClass,
      ...(errorCode ? { errorCode } : {}),
      ...(errorMessage ? { errorMessage } : {}),
    };
    await this.call<{ ok: boolean }>(sessionId, '/record-failure', { failure });
  }

  async getFailure(sessionId: string): Promise<StoredFailureRecord | undefined> {
    const { data } = await this.call<{ failure: StoredFailureRecord | null }>(
      sessionId,
      '/get-failure',
      {}
    );
    return data.failure ?? undefined;
  }

  async cancelSession(sessionId: string, nonce: unknown): Promise<CancelSessionResult> {
    const { data } = await this.call<CancelSessionResult>(sessionId, '/cancel', { nonce });
    return data;
  }
}
