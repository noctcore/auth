/**
 * Test doubles for the injected collaborators: a clock you move by hand, a
 * mailer and an audit sink that record what they were given, and a fast
 * hasher. None of these belongs in production.
 */
import { sha256Hex } from '../crypto/hash';
import type { RecognisingHasher } from '../password/hasher';
import type { AuditSink, AuthEvent } from '../ports/audit';
import type { Clock } from '../ports/clock';
import type { AuthMailEvent, Mailer } from '../ports/mail';
import { markNotForProduction } from '../ports/production';
import type { RequestMeta } from '../shared/meta';

export interface ManualClock extends Clock {
  advance(ms: number): void;
  set(ms: number): void;
}

export function manualClock(start = Date.UTC(2026, 0, 1)): ManualClock {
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

  return markNotForProduction<RecordingMailer>(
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
}

export function recordingAudit(): RecordingAudit {
  const events: Array<AuthEvent & { meta?: RequestMeta | undefined }> = [];

  return markNotForProduction<RecordingAudit>(
    {
      events,
      async emit(event, meta) {
        events.push({ ...event, meta });
      },
      types: () => events.map((e) => e.type),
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

  return markNotForProduction<RecognisingHasher>(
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
