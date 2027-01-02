/**
 * Test doubles for the injected collaborators: a clock you move by hand, a
 * mailer and an audit sink that record what they were given, and a fast
 * hasher. None of these belongs in production: each records that the
 * testing entry point is loaded when it is made (shared/test-helpers.ts).
 */
import { markTestHelpersLoaded } from '../shared/test-helpers';
import { sha256Hex } from '../crypto/hash';
import type { RecognisingHasher } from '../password/hasher';
import type { AuditPage, AuditQuery, AuditRecord, AuditSink, AuthEvent } from '../ports/audit';
import { systemClock, type Clock } from '../ports/clock';
import type { AuthMailEvent, Mailer } from '../ports/mail';
import { markNotForProduction } from '../ports/production';
import type { RequestMeta } from '../shared/meta';

export interface ManualClock extends Clock {
  advance(ms: number): void;
  set(ms: number): void;
}

/** `markNotForProduction`, after recording that the testing entry point is loaded. */
function testDouble<T extends object>(value: T, reason: string): T {
  markTestHelpersLoaded();

  return markNotForProduction<T>(value, reason);
}

export function manualClock(start = Date.UTC(2026, 0, 1)): ManualClock {
  markTestHelpersLoaded();

  let current = start;

  return {
    now: () => current,
    advance: (ms) => {
      current += ms;
    },
    set: (ms) => {
      current = ms;
    },
  };
}

export interface RecordingMailer extends Mailer {
  readonly sent: AuthMailEvent[];
  /** The most recent event of a type. */
  last<T extends AuthMailEvent['type']>(type: T): Extract<AuthMailEvent, { type: T }> | undefined;
}

export function recordingMailer(): RecordingMailer {
  const sent: AuthMailEvent[] = [];

  return testDouble<RecordingMailer>(
    {
      sent,
      async send(event) {
        sent.push(event);
      },
      last(type) {
        for (let i = sent.length - 1; i >= 0; i--) {
          const event = sent[i];

          if (event?.type === type) return event as never;
        }

        return undefined;
      },
    },
    'a recording mailer: it keeps mail in memory and delivers none',
  );
}

export interface RecordingAudit extends AuditSink {
  readonly events: Array<AuthEvent & { meta?: RequestMeta | undefined }>;
  types(): string[];
  /** Reads a user's rows back, newest first, a page at a time (see `AuditSink.forUser`). */
  forUser(query: AuditQuery): Promise<AuditPage>;
}

/**
 * An audit sink that keeps every event in memory, with the time from
 * `clock` (the system clock by default) and the request's address and user
 * agent, and reads a user's rows back with `forUser`. The cursor is the
 * position of the last row answered.
 */
export function recordingAudit(options: { readonly clock?: Clock } = {}): RecordingAudit {
  const events: Array<AuthEvent & { meta?: RequestMeta | undefined }> = [];
  const rows: AuditRecord[] = [];
  const clock = options.clock ?? systemClock;

  return testDouble<RecordingAudit>(
    {
      events,
      async emit(event, meta) {
        events.push({ ...event, meta });

        rows.push({
          ...event,
          at: clock.now(),
          ...(meta?.ip === undefined ? {} : { ip: meta.ip }),
          ...(meta?.userAgent === undefined ? {} : { userAgent: meta.userAgent }),
        });
      },
      types: () => events.map((e) => e.type),
      async forUser({ userId, limit, cursor }) {
        // Newest first: walk back from the row before the cursor.
        const start = cursor === undefined ? rows.length : Number(cursor);
        const records: AuditRecord[] = [];
        let at = start - 1;

        for (; at >= 0 && records.length < limit; at--) {
          const row = rows[at];

          if (row?.userId === userId) records.push({ ...row });
        }

        const more = rows.slice(0, at + 1).some((row) => row.userId === userId);

        return { records, next: more ? String(at + 1) : null };
      },
    },
    'a recording audit sink: it keeps events in memory only',
  );
}

/**
 * A fast, deterministic hasher for unit tests. NOT a password hash: it is a
 * plain SHA-256. `version` lets a test simulate a parameter change for rehash.
 */
export function plainHasher(version = 1): RecognisingHasher {
  const prefix = `plain$v${version}$`;

  return testDouble<RecognisingHasher>(
    {
      hash: async (password) => `${prefix}${sha256Hex(password)}`,
      verify: async (hash, password) => {
        const at = hash.lastIndexOf('$');

        return at > 0 && hash.slice(at + 1) === sha256Hex(password);
      },
      needsRehash: (hash) => !hash.startsWith(prefix),
      // Any version of this fake, so a parameter change is still its own format.
      recognises: (hash) => /^plain\$v\d+\$[0-9a-f]{64}$/u.test(hash),
    },
    'a plain SHA-256 test hasher, not a password hash',
  );
}
