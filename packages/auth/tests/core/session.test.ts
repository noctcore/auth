import { beforeEach, describe, expect, it } from 'vitest';

import { AuthConfigError } from '../../src/shared/errors';
import { silentLogger, type Logger } from '../../src/ports/logger';
import { cryptoRandom } from '../../src/crypto/random';
import { SessionManager } from '../../src/session/session-manager';
import type { SessionOptions } from '../../src/session/session-types';
import type { SessionStore } from '../../src/ports/stores';
import { manualClock, MemorySessionStore, type ManualClock } from '../../src/testing';

const meta = { ip: '203.0.113.5', userAgent: 'test' };
const MIN = 60_000;

interface Attrs {
  role: string;
}

const attributes = {
  parse(value: unknown): Attrs {
    if (typeof value !== 'object' || value === null || typeof (value as Attrs).role !== 'string')
      throw new Error('bad');

    return { role: (value as Attrs).role };
  },
};

let clock: ManualClock;
let store: MemorySessionStore;

function manager(options: SessionOptions<Attrs> = {}) {
  return new SessionManager<Attrs>(
    store,
    { attributes, ...options },
    clock,
    cryptoRandom,
    silentLogger,
  );
}

const mintFor = (
  m: SessionManager<Attrs>,
  userId = 'u1',
  extra: { rememberMe?: boolean; epoch?: number } = {},
) =>
  m.mint({
    userId,
    attributes: { role: 'member' },
    rememberMe: extra.rememberMe ?? false,
    persistentCookie: false,
    authenticatedAt: clock.now(),
    meta,
    ...(extra.epoch === undefined ? {} : { epoch: extra.epoch }),
  });

beforeEach(() => {
  clock = manualClock();
  store = new MemorySessionStore(clock);
});

describe('SessionManager.mint', () => {
  it('gives remember-me sessions the long TTL and the long idle limit', async () => {
    const minted = await mintFor(manager(), 'u1', { rememberMe: true });

    if (!minted.ok) throw new Error('mint failed');

    expect(minted.session.expiresAt - clock.now()).toBe(30 * 24 * 60 * MIN);
    expect(minted.session.idleTimeoutMs).toBe(7 * 24 * 60 * MIN);
  });

  it('stores no user agent for one that is no string instead of throwing', async () => {
    const m = manager();

    const minted = await m.mint({
      userId: 'u1',
      attributes: { role: 'member' },
      rememberMe: false,
      persistentCookie: false,
      authenticatedAt: clock.now(),
      meta: { ip: meta.ip, userAgent: 42 as never },
    });

    if (!minted.ok) throw new Error('mint failed');

    expect(minted.session.userAgent).toBe('');
  });

  it('evicts the oldest sessions beyond the cap and reports them', async () => {
    const m = manager({ maxPerUser: 2 });
    const first = await mintFor(m);

    clock.advance(1000);
    await mintFor(m);
    clock.advance(1000);
    const third = await mintFor(m);

    if (!first.ok || !third.ok) throw new Error('mint failed');

    expect(third.evicted).toEqual([first.session.id]);
    expect((await m.listActive('u1')).map((s) => s.id)).not.toContain(first.session.id);
  });

  it('hands the store the cap and reports the evictions a store made in its own write', async () => {
    const m = manager({ maxPerUser: 2 });
    const first = await mintFor(m);

    clock.advance(1000);
    await mintFor(m);
    clock.advance(1000);

    if (!first.ok) throw new Error('mint failed');

    // A store that caps inside its create, as the Postgres store does.
    const seen: unknown[] = [];
    const create = store.create.bind(store);
    const capping: SessionStore = store;

    capping.create = async (session, ttlMs, options) => {
      seen.push(options);
      await create(session, ttlMs);
      await store.delete(session.userId, [first.session.id]);

      return { evicted: [first.session.id] };
    };

    const third = await mintFor(m);

    if (!third.ok) throw new Error('mint failed');

    expect(seen).toEqual([{ maxPerUser: 2 }]);
    expect(third.evicted).toEqual([first.session.id]);
    expect((await m.listActive('u1')).map((s) => s.id)).not.toContain(first.session.id);
  });

  it('reports what a capping store evicted when the epoch fence then refuses the login', async () => {
    const m = manager({ maxPerUser: 1 });
    const first = await mintFor(m);

    clock.advance(1000);

    if (!first.ok) throw new Error('mint failed');

    // The store caps in its write, then a revoke-all lands before the re-read.
    const create = store.create.bind(store);
    const capping: SessionStore = store;

    capping.create = async (session, ttlMs) => {
      await create(session, ttlMs);
      await store.delete(session.userId, [first.session.id]);
      await store.bumpEpoch(session.userId);

      return { evicted: [first.session.id] };
    };

    const refused = await mintFor(m);

    expect(refused).toEqual({ ok: false, reason: 'epoch_fence', evicted: [first.session.id] });
    expect(await m.listActive('u1')).toEqual([]);
  });

  it('refuses the login without a re-read when the store says it fenced', async () => {
    const m = manager();
    const reads: string[] = [];
    const getEpoch = store.getEpoch.bind(store);
    const deletes: string[][] = [];
    const remove = store.delete.bind(store);
    const fencing: SessionStore = store;

    fencing.create = () => Promise.resolve({ evicted: [], fenced: true });

    fencing.getEpoch = (userId) => {
      reads.push(userId);

      return getEpoch(userId);
    };

    fencing.delete = (userId, ids) => {
      deletes.push([...ids]);

      return remove(userId, ids);
    };

    const refused = await mintFor(m);

    expect(refused).toEqual({ ok: false, reason: 'epoch_fence', evicted: [] });
    // One read: the epoch the mint stamps. No re-read, and nothing to delete.
    expect(reads).toEqual(['u1']);
    expect(deletes).toEqual([]);
  });

  it('validates its options', () => {
    expect(() => manager({ maxPerUser: 0 })).toThrow(AuthConfigError);
    expect(() => manager({ idleTimeout: '1m', touchInterval: '2m' })).toThrow(AuthConfigError);
  });
});

describe('SessionManager.validate', () => {
  it('refuses malformed and unknown tokens', async () => {
    const m = manager();

    expect(await m.validate('nope')).toEqual({ ok: false, reason: 'malformed' });
    expect(await m.validate('a'.repeat(64))).toEqual({ ok: false, reason: 'unknown' });
  });

  it('touches at most once per interval, never extending the absolute expiry', async () => {
    const m = manager();
    const minted = await mintFor(m);

    if (!minted.ok) throw new Error('mint failed');

    clock.advance(30_000);
    const early = await m.validate(minted.token);

    expect(early.ok && early.session.lastActiveAt).toBe(minted.session.lastActiveAt);
    clock.advance(31_000);
    const later = await m.validate(minted.token);

    expect(later.ok && later.session.lastActiveAt).toBe(clock.now());
    expect(later.ok && later.session.expiresAt).toBe(minted.session.expiresAt);
  });

  it('does not touch when asked not to (background traffic)', async () => {
    const m = manager();
    const minted = await mintFor(m);

    if (!minted.ok) throw new Error('mint failed');

    clock.advance(25 * MIN);
    await m.validate(minted.token, { touch: false });
    clock.advance(6 * MIN);
    expect(await m.validate(minted.token)).toEqual({ ok: false, reason: 'idle' });
  });

  it('ends an idle session and reaps it', async () => {
    const m = manager();
    const minted = await mintFor(m);

    if (!minted.ok) throw new Error('mint failed');

    clock.advance(30 * MIN);
    expect(await m.validate(minted.token)).toEqual({ ok: false, reason: 'idle' });
    expect(await store.listByUser('u1')).toEqual([]);
  });

  it('keeps an active session alive until its absolute expiry', async () => {
    const m = manager({ absoluteTtl: '2h' });
    const minted = await mintFor(m);

    if (!minted.ok) throw new Error('mint failed');

    for (let i = 0; i < 7; i++) {
      clock.advance(15 * MIN);
      expect((await m.validate(minted.token)).ok).toBe(true);
    }

    clock.advance(15 * MIN);
    expect((await m.validate(minted.token)).ok).toBe(false);
  });

  it('refuses a session whose stored attributes no longer validate', async () => {
    const m = manager();
    const minted = await mintFor(m);

    if (!minted.ok) throw new Error('mint failed');

    await store.touch({ ...minted.session, attributes: { role: 7 } });
    expect(await m.validate(minted.token)).toEqual({ ok: false, reason: 'corrupt' });
  });
});

describe('SessionManager revocation', () => {
  it('revokeAll keeps a session minted after the bump', async () => {
    const m = manager();
    const before = await mintFor(m);
    const ids = await m.revokeAll('u1');
    const after = await mintFor(m);

    if (!before.ok || !after.ok) throw new Error('mint failed');

    expect(ids).toEqual([before.session.id]);
    expect((await m.validate(after.token)).ok).toBe(true);
  });

  it('revoke only deletes sessions owned by that user', async () => {
    const m = manager();
    const mine = await mintFor(m, 'u1');
    const theirs = await mintFor(m, 'u2');

    if (!mine.ok || !theirs.ok) throw new Error('mint failed');

    expect(await m.revoke('u1', [theirs.session.id])).toEqual([]);
    expect((await m.validate(theirs.token)).ok).toBe(true);
    expect(await m.revoke('u1', [mine.session.id])).toEqual([mine.session.id]);
  });
});

describe('SessionManager options and edges', () => {
  it('picks the idle timeout per session when it is a function, and checks a fixed one at startup', async () => {
    const perSession = manager({
      idleTimeout: ({ rememberMe }) => (rememberMe ? '2h' : '10m'),
      touchInterval: '5m',
    });

    const short = await mintFor(perSession);
    const long = await mintFor(perSession, 'u1', { rememberMe: true });

    if (!short.ok || !long.ok) throw new Error('mint failed');

    expect(short.session.idleTimeoutMs).toBe(10 * MIN);
    expect(long.session.idleTimeoutMs).toBe(120 * MIN);

    const fixed = await mintFor(manager({ idleTimeout: '5m', touchInterval: '1m' }), 'u2', {
      rememberMe: true,
    });

    if (!fixed.ok) throw new Error('mint failed');

    expect(fixed.session.idleTimeoutMs).toBe(5 * MIN);
    expect(() => manager({ idleTimeout: '5m', touchInterval: '5m' })).toThrow(AuthConfigError);
  });

  it('refuses a mint whose per-session idle timeout is not longer than the touch interval', async () => {
    const m = manager({
      idleTimeout: ({ rememberMe }) => (rememberMe ? '2h' : '10m'),
      touchInterval: '15m',
    });

    // Steady use every 3 minutes never reaches the touch interval, so a
    // 10 minute idle timeout would refuse the session as idle at minute 11.
    await expect(mintFor(m)).rejects.toThrow(AuthConfigError);
    expect(await store.listByUser('u1')).toEqual([]);

    const equal = manager({ idleTimeout: () => '15m', touchInterval: '15m' });

    await expect(mintFor(equal)).rejects.toThrow(AuthConfigError);

    // The same function's longer value for another session still mints, and
    // stays valid under steady use well past the shorter timeout.
    const long = await mintFor(m, 'u1', { rememberMe: true });

    if (!long.ok) throw new Error('mint failed');

    for (let minute = 3; minute <= 30; minute += 3) {
      clock.advance(3 * MIN);

      expect((await m.validate(long.token)).ok).toBe(true);
    }
  });

  it('keeps every session when the per-user cap is off, and refuses a cap below one', async () => {
    const m = manager({ maxPerUser: null });

    for (let i = 0; i < 12; i++) {
      const minted = await mintFor(m);

      if (!minted.ok) throw new Error('mint failed');

      expect(minted.evicted).toEqual([]);
    }

    expect(await m.listActive('u1')).toHaveLength(12);
    expect(() => manager({ maxPerUser: 0 })).toThrow(AuthConfigError);
    expect(() => manager({ maxPerUser: 1.5 })).toThrow(AuthConfigError);
  });

  it('refuses and reaps a stored session past its absolute expiry even if the store still returns it', async () => {
    const m = manager();
    const minted = await mintFor(m);

    if (!minted.ok) throw new Error('mint failed');

    const deleted: string[] = [];

    const stale = Object.assign(Object.create(store) as MemorySessionStore, {
      get: async () => ({ ...minted.session, expiresAt: clock.now() }),
      delete: async (_userId: string, ids: readonly string[]) => {
        deleted.push(...ids);
      },
    });

    const reading = new SessionManager<Attrs>(
      stale,
      { attributes },
      clock,
      cryptoRandom,
      silentLogger,
    );

    expect(await reading.validate(minted.token)).toEqual({ ok: false, reason: 'expired' });
    expect(deleted).toEqual([minted.session.id]);
  });

  it('logs out by token only for a well-formed token it knows', async () => {
    const m = manager();
    const minted = await mintFor(m);

    if (!minted.ok) throw new Error('mint failed');

    expect(await m.revokeToken('not a token')).toBeNull();
    expect(await m.revokeToken('0'.repeat(64))).toBeNull();
    expect((await m.validate(minted.token)).ok).toBe(true);
    expect((await m.revokeToken(minted.token))?.id).toBe(minted.session.id);
    expect(await store.get(minted.session.id)).toBeNull();
  });
});

describe('SessionManager.endToken when the store cannot delete', () => {
  function recordingLogger() {
    const lines: {
      level: string;
      message: string;
      context?: Record<string, unknown> | undefined;
    }[] = [];

    const logger: Logger = {
      warn: (message, context) => void lines.push({ level: 'warn', message, ...{ context } }),
      error: (message, context) => void lines.push({ level: 'error', message, ...{ context } }),
    };

    return { logger, lines };
  }

  function failingDeletes(times = Infinity) {
    const original = store.delete.bind(store);
    let left = times;

    store.delete = async (userId, ids) => {
      if (left > 0) {
        left -= 1;
        // A foreign key refusal whose message quotes the bound store keys.
        throw Object.assign(new Error(`Key (id)=(${ids.join(',')}) is still referenced`), {
          code: '23503',
        });
      }

      return original(userId, ids);
    };

    return () => {
      store.delete = original;
    };
  }

  it('answers a plain delete when it works', async () => {
    const m = manager();
    const minted = await mintFor(m);

    if (!minted.ok) throw new Error('mint failed');

    expect(await m.endToken(minted.token)).toEqual({
      session: minted.session,
      fenced: false,
      ended: [minted.session.id],
    });

    expect(await store.getEpoch('u1')).toBe(0);
  });

  it('bumps the epoch instead, so the token and every other session of the user stop validating', async () => {
    const { logger, lines } = recordingLogger();
    const m = new SessionManager<Attrs>(store, { attributes }, clock, cryptoRandom, logger);
    const minted = await mintFor(m);
    const other = await mintFor(m);
    const stranger = await mintFor(m, 'u2');

    if (!minted.ok || !other.ok || !stranger.ok) throw new Error('mint failed');

    const restore = failingDeletes();
    const ending = await m.endToken(minted.token);

    expect(ending?.fenced).toBe(true);
    expect(ending?.session.id).toBe(minted.session.id);
    expect(ending?.ended[0]).toBe(minted.session.id);
    expect([...(ending?.ended ?? [])].sort()).toEqual([minted.session.id, other.session.id].sort());

    expect(await store.getEpoch('u1')).toBe(1);

    // Refused while the store still cannot delete: the refusal is not an error.
    expect(await m.validate(minted.token)).toEqual({ ok: false, reason: 'epoch' });
    expect(await m.validate(other.token)).toEqual({ ok: false, reason: 'epoch' });

    expect(
      lines.some((l) => l.message === 'Could not delete a refused session; it stays refused'),
    ).toBe(true);

    restore();

    expect((await m.validate(minted.token)).ok).toBe(false);
    expect(await store.get(minted.session.id)).toBeNull();
    // Another user's sessions are untouched.
    expect((await m.validate(stranger.token)).ok).toBe(true);

    const logged = lines.find((l) => l.level === 'error');

    expect(logged?.message).toBe(
      'Sign-out could not delete the session; bumped the epoch, so every session of the user stopped validating',
    );

    expect(logged?.context).toEqual({ userId: 'u1', error: 'Error 23503' });
    expect(JSON.stringify(lines)).not.toContain(minted.token);
    expect(JSON.stringify(lines)).not.toContain(minted.session.id);
  });

  it('reclaims the fenced rows when only the first delete failed', async () => {
    const m = manager();
    const minted = await mintFor(m);
    const other = await mintFor(m);

    if (!minted.ok || !other.ok) throw new Error('mint failed');

    failingDeletes(1);

    expect((await m.endToken(minted.token))?.fenced).toBe(true);
    expect(await store.listByUser('u1')).toEqual([]);
  });

  it('still answers the fenced session when the store cannot list the others', async () => {
    const m = manager();
    const minted = await mintFor(m);

    if (!minted.ok) throw new Error('mint failed');

    failingDeletes();

    store.listByUser = async () => {
      throw new Error('list failed');
    };

    expect(await m.endToken(minted.token)).toEqual({
      session: minted.session,
      fenced: true,
      ended: [minted.session.id],
    });
  });

  it('throws the delete error, logged with the fence error, when the epoch bump fails too', async () => {
    const { logger, lines } = recordingLogger();
    const m = new SessionManager<Attrs>(store, { attributes }, clock, cryptoRandom, logger);
    const minted = await mintFor(m);

    if (!minted.ok) throw new Error('mint failed');

    const restore = failingDeletes();

    store.bumpEpoch = async () => {
      throw new Error('epoch write failed');
    };

    await expect(m.revokeToken(minted.token)).rejects.toThrow('is still referenced');

    expect(lines).toEqual([
      {
        level: 'error',
        message: 'Sign-out could not delete the session or bump the epoch; the session stays valid',
        context: {
          userId: 'u1',
          error: 'Error 23503',
          fenceError: 'Error',
        },
      },
    ]);

    // Documented: with both writes failing, the session stays valid.
    restore();
    expect((await m.validate(minted.token)).ok).toBe(true);
  });

  it('answers null without fencing for a token another call ended first', async () => {
    const m = manager();
    const minted = await mintFor(m);

    if (!minted.ok) throw new Error('mint failed');

    await m.revokeToken(minted.token);

    expect(await m.endToken(minted.token)).toBeNull();
    expect(await store.getEpoch('u1')).toBe(0);
  });

  it('skips the fence only for a row whose epoch differs: behind is dead, ahead is refused and unkillable', async () => {
    const { logger, lines } = recordingLogger();
    const m = new SessionManager<Attrs>(store, { attributes }, clock, cryptoRandom, logger);
    const behind = await mintFor(m);
    const ahead = await mintFor(m);

    if (!behind.ok || !ahead.ok) throw new Error('mint failed');

    await store.bumpEpoch('u1');
    await store.bumpEpoch('u1');
    // Behind the epoch: dead for good. Ahead of it: every instance refuses it
    // now, and a bump could not end it (revokeAll keeps sessions at or above
    // the new epoch the same way).
    await store.touch({ ...behind.session, epoch: 1 });
    await store.touch({ ...ahead.session, epoch: 7 });

    failingDeletes();

    expect(await m.endToken(behind.token)).toBeNull();
    expect(await m.endToken(ahead.token)).toBeNull();
    expect(await store.getEpoch('u1')).toBe(2);

    expect(
      lines.filter((l) => l.message.startsWith('Sign-out could not delete a session')),
    ).toEqual([
      {
        level: 'warn',
        message: 'Sign-out could not delete a session that had already ended',
        context: { userId: 'u1', error: 'Error 23503' },
      },
      {
        level: 'warn',
        message:
          'Sign-out could not delete a session ahead of the current epoch; it is refused for now',
        context: { userId: 'u1', error: 'Error 23503' },
      },
    ]);
  });

  it('fences an expired row, since expiry is judged on each instance clock, and only once', async () => {
    const m = manager();
    const expired = await mintFor(m);

    if (!expired.ok) throw new Error('mint failed');

    await store.touch({ ...expired.session, expiresAt: clock.now() });
    failingDeletes();

    expect((await m.endToken(expired.token))?.fenced).toBe(true);
    expect(await store.getEpoch('u1')).toBe(1);
    // Now behind the epoch: replaying the sign-out bumps nothing.
    expect(await m.endToken(expired.token)).toBeNull();
    expect(await store.getEpoch('u1')).toBe(1);
  });

  it('fences a row with corrupt attributes, since validity is judged on each instance schema, and only once', async () => {
    const m = manager();
    const corrupt = await mintFor(m);

    if (!corrupt.ok) throw new Error('mint failed');

    await store.touch({ ...corrupt.session, attributes: { role: 1 } });
    failingDeletes();

    expect((await m.endToken(corrupt.token))?.fenced).toBe(true);
    expect(await m.endToken(corrupt.token)).toBeNull();
    expect(await store.getEpoch('u1')).toBe(1);
  });

  it('fences an idle row, since a touch can still move its last activity, and only once', async () => {
    const m = manager();
    const idle = await mintFor(m);

    if (!idle.ok) throw new Error('mint failed');

    await store.touch({ ...idle.session, lastActiveAt: clock.now() - idle.session.idleTimeoutMs });
    failingDeletes();

    expect((await m.endToken(idle.token))?.fenced).toBe(true);
    expect(await store.getEpoch('u1')).toBe(1);
    // Now behind the epoch: replaying the sign-out bumps nothing.
    expect(await m.endToken(idle.token)).toBeNull();
    expect(await store.getEpoch('u1')).toBe(1);
  });

  it('judges the row as read after the failed delete: a refresh that landed meanwhile is fenced', async () => {
    const m = manager();
    const minted = await mintFor(m);

    if (!minted.ok) throw new Error('mint failed');

    // The copy sign-out reads first says idle.
    await store.touch({
      ...minted.session,
      lastActiveAt: clock.now() - minted.session.idleTimeoutMs,
    });

    const original = store.delete.bind(store);

    // A request on another instance refreshes the row while the delete fails.
    store.delete = async () => {
      await store.touch({ ...minted.session, lastActiveAt: clock.now() });
      store.delete = original;
      throw new Error('down');
    };

    const ending = await m.endToken(minted.token);

    expect(ending?.fenced).toBe(true);
    expect(ending?.session.lastActiveAt).toBe(clock.now());
    expect(await store.getEpoch('u1')).toBe(1);
    expect((await m.validate(minted.token)).ok).toBe(false);
  });

  it('answers null when the row is gone after the failed delete, and fences when it cannot be read', async () => {
    const m = manager();
    const gone = await mintFor(m);
    const unreadable = await mintFor(m);

    if (!gone.ok || !unreadable.ok) throw new Error('mint failed');

    const original = store.delete.bind(store);

    // The delete removed the row but answered with an error.
    store.delete = async (userId, ids) => {
      await original(userId, ids);
      throw new Error('lost the answer');
    };

    expect(await m.endToken(gone.token)).toBeNull();
    expect(await store.getEpoch('u1')).toBe(0);

    store.delete = async () => {
      throw new Error('down');
    };

    const get = store.get.bind(store);
    let reads = 0;

    store.get = async (id) => {
      reads += 1;

      if (reads > 1) throw new Error('read failed');

      return get(id);
    };

    expect((await m.endToken(unreadable.token))?.fenced).toBe(true);
    expect(await store.getEpoch('u1')).toBe(1);
  });

  it('logs a thrown value that is not an Error by its type, and a numeric code beside the name', async () => {
    const { logger, lines } = recordingLogger();
    const m = new SessionManager<Attrs>(store, { attributes }, clock, cryptoRandom, logger);
    const minted = await mintFor(m);

    if (!minted.ok) throw new Error('mint failed');

    store.delete = async () => {
      // eslint-disable-next-line @typescript-eslint/only-throw-error -- a store that throws a bare value
      throw 'delete refused';
    };

    store.bumpEpoch = async () => {
      throw Object.assign(new TypeError('bump refused'), { code: 57 });
    };

    await expect(m.endToken(minted.token)).rejects.toBe('delete refused');

    expect(lines[0]?.context).toEqual({
      userId: 'u1',
      error: 'string',
      fenceError: 'TypeError 57',
    });
  });

  it('fences all the same when the liveness check cannot read the epoch', async () => {
    const m = manager();
    const minted = await mintFor(m);

    if (!minted.ok) throw new Error('mint failed');

    failingDeletes();

    const getEpoch = store.getEpoch.bind(store);

    store.getEpoch = async () => {
      throw new Error('epoch read failed');
    };

    expect((await m.endToken(minted.token))?.fenced).toBe(true);

    store.getEpoch = getEpoch;
    expect(await store.getEpoch('u1')).toBe(1);
    expect((await m.validate(minted.token)).ok).toBe(false);
  });

  it('reports only the sessions the reclaiming delete removed, and only those live before the fence', async () => {
    const m = manager();
    const minted = await mintFor(m);
    const racing = await mintFor(m);
    const idle = await mintFor(m);
    const live = await mintFor(m);

    if (!minted.ok || !racing.ok || !idle.ok || !live.ok) throw new Error('mint failed');

    await store.touch({ ...idle.session, lastActiveAt: clock.now() - idle.session.idleTimeoutMs });

    const original = store.delete.bind(store);
    let calls = 0;

    store.delete = async (userId, ids) => {
      calls += 1;

      if (calls === 1) throw new Error('down');

      // A racing revocation removed this one first and reported it there.
      await original(userId, [racing.session.id]);

      return original(userId, ids);
    };

    const ending = await m.endToken(minted.token);

    expect(ending?.fenced).toBe(true);
    expect(ending?.ended).toEqual([minted.session.id, live.session.id]);
  });
});

describe('SessionManager.listActive when the store cannot delete', () => {
  it('still answers the live sessions, and a later sign-in still works, while a stale row cannot be reaped', async () => {
    const lines: string[] = [];
    const logger: Logger = { warn: (message) => void lines.push(message), error: () => undefined };
    const m = new SessionManager<Attrs>(store, { attributes }, clock, cryptoRandom, logger);
    const stale = await mintFor(m);

    if (!stale.ok) throw new Error('mint failed');

    await store.bumpEpoch('u1');

    store.delete = async () => {
      throw new Error('row still referenced');
    };

    const fresh = await mintFor(m);

    if (!fresh.ok) throw new Error('mint failed');

    expect((await m.listActive('u1')).map((s) => s.id)).toEqual([fresh.session.id]);
    expect(lines).toContain('Could not delete stale sessions; they stay refused');
  });
});

/** The store, with every delete it is asked for recorded (including empty ones). */
function recordingDeletes() {
  const deletes: string[][] = [];
  const original = store.delete.bind(store);

  store.delete = async (userId, ids) => {
    deletes.push([...ids]);

    return original(userId, ids);
  };

  return deletes;
}

describe('SessionManager.listActive', () => {
  it('lists only unexpired, non-idle sessions on the current epoch, and reaps exactly the rest', async () => {
    const m = manager({ idleTimeout: '30m', touchInterval: '1m' });
    const live = await mintFor(m);
    const expired = await mintFor(m);
    const idle = await mintFor(m);
    const oldEpoch = await mintFor(m);

    if (!live.ok || !expired.ok || !idle.ok || !oldEpoch.ok) throw new Error('mint failed');

    // Exactly at the boundary: a session that expires now, or whose idle limit
    // ends now, is dead, the same verdict validate gives.
    await store.touch({ ...expired.session, expiresAt: clock.now() });
    await store.touch({ ...idle.session, lastActiveAt: clock.now() - 30 * MIN });
    await store.touch({ ...oldEpoch.session, epoch: -1 });

    const deletes = recordingDeletes();

    expect((await m.listActive('u1')).map((s) => s.id)).toEqual([live.session.id]);
    expect(deletes).toEqual([[expired.session.id, idle.session.id, oldEpoch.session.id]]);
    expect(await store.listByUser('u1')).toHaveLength(1);
  });

  it('makes no delete when every session is live', async () => {
    const m = manager();

    await mintFor(m);
    await mintFor(m);

    const deletes = recordingDeletes();

    expect(await m.listActive('u1')).toHaveLength(2);
    expect(deletes).toEqual([]);
  });
});

describe('SessionManager cap and revocation edges', () => {
  it('evicts the oldest by creation time whatever order the store lists them in', async () => {
    const m = manager({ maxPerUser: 2 });
    const first = await mintFor(m);

    clock.advance(1000);
    const second = await mintFor(m);

    if (!first.ok || !second.ok) throw new Error('mint failed');

    const listByUser = store.listByUser.bind(store);

    store.listByUser = async (userId) => (await listByUser(userId)).reverse();
    clock.advance(1000);

    const third = await mintFor(m);

    if (!third.ok) throw new Error('mint failed');

    expect(third.evicted).toEqual([first.session.id]);
  });

  it('keeps the session it just minted when its creation time ties an older one', async () => {
    const m = manager({ maxPerUser: 1 });
    const first = await mintFor(m);

    if (!first.ok) throw new Error('mint failed');

    // The store lists the newer session first; the clock has not moved.
    const listByUser = store.listByUser.bind(store);

    store.listByUser = async (userId) =>
      (await listByUser(userId)).sort(
        (a, b) => (a.id === first.session.id ? 1 : 0) - (b.id === first.session.id ? 1 : 0),
      );

    const second = await mintFor(m);

    if (!second.ok) throw new Error('mint failed');

    expect(second.session.createdAt).toBe(first.session.createdAt);
    expect(second.evicted).toEqual([first.session.id]);
    expect((await m.validate(second.token, { touch: false })).ok).toBe(true);
    expect((await m.validate(first.token, { touch: false })).ok).toBe(false);
  });

  it('keeps the session it just minted when another instance stamped an older one later', async () => {
    const m = manager({ maxPerUser: 1 });
    const ahead = await mintFor(m);

    if (!ahead.ok) throw new Error('mint failed');

    // An instance whose clock lags behind the one that minted `ahead`.
    clock.advance(-5000);
    const behind = await mintFor(m);

    if (!behind.ok) throw new Error('mint failed');

    expect(behind.session.createdAt).toBeLessThan(ahead.session.createdAt);
    expect(behind.evicted).toEqual([ahead.session.id]);
    expect((await m.validate(behind.token, { touch: false })).ok).toBe(true);
  });

  it('breaks ties among older sessions by id, so racing mints agree on the order', async () => {
    const roomy = manager({ maxPerUser: 4 });
    const ids: string[] = [];

    for (let i = 0; i < 3; i++) {
      const minted = await mintFor(roomy);

      if (!minted.ok) throw new Error('mint failed');

      ids.push(minted.session.id);
    }

    const listByUser = store.listByUser.bind(store);

    store.listByUser = async (userId) => (await listByUser(userId)).reverse();

    const latest = await mintFor(manager({ maxPerUser: 2 }));

    if (!latest.ok) throw new Error('mint failed');

    expect(latest.evicted).toEqual([...ids].sort().slice(0, 2));
    expect((await roomy.validate(latest.token, { touch: false })).ok).toBe(true);
  });

  // Holds every create until both racing mints have read the sessions before
  // them, so both are written before either evicts: the overlap a probe with
  // random delays found to leave no session when each mint skipped only itself.
  async function raceAtCapOfOne(stamp: (mint: number) => number) {
    const m = manager({ maxPerUser: 1 });
    const older = await mintFor(m);

    if (!older.ok) throw new Error('mint failed');

    const listByUser = store.listByUser.bind(store);
    const create = store.create.bind(store);
    let listed = 0;

    let release = () => {};

    const bothListed = new Promise<void>((resolve) => (release = resolve));

    store.listByUser = async (userId) => {
      const sessions = await listByUser(userId);

      if (++listed === 2) release();

      return sessions;
    };

    store.create = async (session, ttlMs) => {
      await bothListed;

      return create(session, ttlMs);
    };

    const now = clock.now();
    let calls = 0;

    // Each mint reads the clock once, right after its first listing.
    const stamped = new SessionManager<Attrs>(
      store,
      { attributes, maxPerUser: 1 },
      { now: () => (calls < 2 ? now + stamp(calls++) : now) },
      cryptoRandom,
      silentLogger,
    );

    const raced = await Promise.all([mintFor(stamped), mintFor(stamped)]);
    const live = (await listByUser('u1')).map((s) => s.id);

    return { older, raced, live };
  }

  it('leaves exactly one of two logins racing at a cap of one, the one that sorts last', async () => {
    for (const stamp of [() => 0, (mint: number) => mint, (mint: number) => -mint]) {
      store = new MemorySessionStore(clock);
      const { older, raced, live } = await raceAtCapOfOne(stamp);
      const [a, b] = raced;

      if (!a?.ok || !b?.ok) throw new Error('mint failed');

      const order = [a.session, b.session].sort(
        (x, y) => x.createdAt - y.createdAt || (x.id < y.id ? -1 : 1),
      );

      expect(live).toEqual([order[1]?.id]);

      expect([...a.evicted, ...b.evicted].sort()).toEqual(
        [older.session.id, order[0]?.id ?? ''].sort(),
      );
    }
  });

  it('evicts several at once, oldest first, when a tighter cap meets more sessions', async () => {
    const roomy = manager({ maxPerUser: 4 });
    const ids: string[] = [];

    for (let i = 0; i < 3; i++) {
      const minted = await mintFor(roomy);

      if (!minted.ok) throw new Error('mint failed');

      ids.push(minted.session.id);
      clock.advance(1000);
    }

    const latest = await mintFor(manager({ maxPerUser: 2 }));

    if (!latest.ok) throw new Error('mint failed');

    expect(latest.evicted).toEqual([ids[0], ids[1]]);
  });

  it('reports a session two racing mints both chose to evict from only one of them', async () => {
    const m = manager({ maxPerUser: 1 });
    const oldest = await mintFor(m);

    if (!oldest.ok) throw new Error('mint failed');

    clock.advance(1000);

    // Hold both mints after their write until both have listed, so both see
    // the oldest session and both delete it.
    const listByUser = store.listByUser.bind(store);
    let waiting: (() => void)[] = [];

    store.listByUser = async (userId) => {
      const listed = await listByUser(userId);

      await new Promise<void>((resolve) => {
        waiting.push(resolve);

        if (waiting.length < 2) return;

        for (const release of waiting) release();

        waiting = [];
      });

      return listed;
    };

    const [a, b] = await Promise.all([mintFor(m), mintFor(m)]);

    if (!a.ok || !b.ok) throw new Error('mint failed');

    const reported = [...a.evicted, ...b.evicted];

    expect(reported.filter((id) => id === oldest.session.id)).toHaveLength(1);
    expect(new Set(reported).size).toBe(reported.length);

    const live = new Set((await listByUser('u1')).map((s) => s.id));
    const gone = [oldest.session.id, a.session.id, b.session.id].filter((id) => !live.has(id));

    expect([...reported].sort()).toEqual(gone.sort());
  });

  it('reports every id it chose when the store does not say which it removed', async () => {
    const m = manager({ maxPerUser: 1 });
    const first = await mintFor(m);

    if (!first.ok) throw new Error('mint failed');

    const remove = store.delete.bind(store);

    // A store written against the older contract: delete resolves to nothing.
    store.delete = async (userId: string, ids: readonly string[]) => {
      await remove(userId, ids);

      return undefined as never;
    };

    clock.advance(1000);
    const second = await mintFor(m);

    if (!second.ok) throw new Error('mint failed');

    expect(second.evicted).toEqual([first.session.id]);
  });

  it.each([
    ['a count', 1],
    ['an object', { deleted: 1 }],
  ])('falls back to the chosen ids when delete answers with %s', async (_, answer) => {
    const m = manager({ maxPerUser: 1 });
    const first = await mintFor(m);

    if (!first.ok) throw new Error('mint failed');

    const remove = store.delete.bind(store);

    // A plain JS store outside the type contract: the sign-in must not fail.
    store.delete = async (userId: string, ids: readonly string[]) => {
      await remove(userId, ids);

      return answer as never;
    };

    clock.advance(1000);
    const second = await mintFor(m);

    if (!second.ok) throw new Error('mint failed');

    expect(second.evicted).toEqual([first.session.id]);
    expect(await m.revoke('u1', [second.session.id])).toEqual([second.session.id]);
  });

  it('reports a session an eviction and a logout race to delete under only one of them', async () => {
    const m = manager({ maxPerUser: 1 });
    const oldest = await mintFor(m);

    if (!oldest.ok) throw new Error('mint failed');

    clock.advance(1000);

    // Hold both deletes until both are pending, so both have read the session.
    const remove = store.delete.bind(store);
    let waiting: (() => void)[] = [];

    store.delete = async (userId: string, ids: readonly string[]) => {
      await new Promise<void>((resolve) => {
        waiting.push(resolve);

        if (waiting.length < 2) return;

        for (const release of waiting) release();

        waiting = [];
      });

      return remove(userId, ids);
    };

    const [minted, loggedOut] = await Promise.all([mintFor(m), m.revokeToken(oldest.token)]);

    if (!minted.ok) throw new Error('mint failed');

    const reports = [...minted.evicted, ...(loggedOut ? [loggedOut.id] : [])];

    expect(reports).toEqual([oldest.session.id]);
  });

  it('answers a logout whose session another call deleted first with nothing', async () => {
    const m = manager();
    const minted = await mintFor(m);

    if (!minted.ok) throw new Error('mint failed');

    const get = store.get.bind(store);

    // The logout reads the session, then an eviction deletes it first.
    store.get = async (id) => {
      const found = await get(id);

      await store.delete('u1', [id]);

      return found;
    };

    expect(await m.revokeToken(minted.token)).toBeNull();
  });

  it('reports from revoke-all only the sessions its own delete removed', async () => {
    const m = manager({ maxPerUser: null });
    const a = await mintFor(m);
    const b = await mintFor(m);

    if (!a.ok || !b.ok) throw new Error('mint failed');

    const listByUser = store.listByUser.bind(store);

    // The walk lists both, but one is gone before its delete runs.
    store.listByUser = async (userId) => {
      const listed = await listByUser(userId);

      await store.delete(userId, [a.session.id]);

      return listed;
    };

    expect(await m.revokeAll('u1')).toEqual([b.session.id]);
  });

  it('evicts nothing under the cap, and accepts a cap of one', async () => {
    const atCap = manager({ maxPerUser: 2 });

    await mintFor(atCap, 'u3');

    const deletes = recordingDeletes();

    await mintFor(atCap, 'u3');
    expect(deletes).toEqual([]);

    const m = manager({ maxPerUser: 3 });

    await mintFor(m);

    const second = await mintFor(m);

    if (!second.ok) throw new Error('mint failed');

    expect(second.evicted).toEqual([]);
    expect(await m.listActive('u1')).toHaveLength(2);

    const single = manager({ maxPerUser: 1 });
    const replaced = await mintFor(single, 'u2');
    const latest = await mintFor(single, 'u2');

    if (!replaced.ok || !latest.ok) throw new Error('mint failed');

    expect(latest.evicted).toEqual([replaced.session.id]);
  });

  it('names the option it refuses', () => {
    expect(() => manager({ maxPerUser: 0 })).toThrow(
      'session.maxPerUser must be a positive integer or null',
    );

    expect(() => manager({ idleTimeout: '1m', touchInterval: '2m' })).toThrow(
      'session.touchInterval must be shorter than the idle timeout',
    );
  });

  it('stores an empty user agent when the request has none', async () => {
    const minted = await manager().mint({
      userId: 'u1',
      attributes: { role: 'member' },
      rememberMe: false,
      persistentCookie: false,
      authenticatedAt: clock.now(),
      meta: { ip: meta.ip },
    });

    if (!minted.ok) throw new Error('mint failed');

    expect(minted.session.userAgent).toBe('');
  });

  it('touches once the full interval has passed, not a millisecond later', async () => {
    const m = manager({ idleTimeout: '30m', touchInterval: '1m' });
    const minted = await mintFor(m);

    if (!minted.ok) throw new Error('mint failed');

    clock.advance(MIN);

    const validated = await m.validate(minted.token);

    expect(validated.ok && validated.session.lastActiveAt).toBe(clock.now());
  });

  it('reaps a session whose attributes no longer validate', async () => {
    const m = manager();
    const minted = await mintFor(m);

    if (!minted.ok) throw new Error('mint failed');

    await store.touch({ ...minted.session, attributes: { role: 7 } });
    await m.validate(minted.token);
    expect(await store.listByUser('u1')).toEqual([]);
  });

  it('reclaims the rows of every revoked session, keeping one stamped with the new epoch', async () => {
    // No cap, so the racing mint does not reap the old session itself.
    const m = manager({ maxPerUser: null });
    const before = await mintFor(m);

    if (!before.ok) throw new Error('mint failed');

    // A login that read the new epoch lands between the bump and the walk.
    const listByUser = store.listByUser.bind(store);
    let racing: Awaited<ReturnType<typeof mintFor>> | undefined;

    store.listByUser = async (userId) => {
      store.listByUser = listByUser;
      racing = await mintFor(m, userId, { epoch: await store.getEpoch(userId) });

      return listByUser(userId);
    };

    expect(await m.revokeAll('u1')).toEqual([before.session.id]);
    expect(await store.get(before.session.id)).toBeNull();

    expect(racing?.ok && (await store.listByUser('u1')).map((s) => s.id)).toEqual(
      racing?.ok ? [racing.session.id] : null,
    );
  });

  it('asks the store for nothing it does not need: no empty deletes, no lookup for a malformed token', async () => {
    const m = manager();
    const deletes = recordingDeletes();
    let gets = 0;
    const get = store.get.bind(store);

    store.get = async (id) => (gets++, get(id));

    expect(await m.revokeAll('nobody')).toEqual([]);
    expect(await m.revoke('nobody', ['x'])).toEqual([]);
    expect(await m.revokeToken({ toString: () => 'a'.repeat(64) })).toBeNull();
    expect(deletes).toEqual([]);
    expect(gets).toBe(0);
  });
});

describe('SessionManager warnings', () => {
  it('tells the operator, by user id only, about a lost epoch fence and a session with bad attributes', async () => {
    const warnings: [string, Record<string, unknown> | undefined][] = [];

    const logger: Logger = {
      warn: (message, context) => void warnings.push([message, context]),
      error: () => undefined,
    };

    const m = new SessionManager<Attrs>(store, { attributes }, clock, cryptoRandom, logger);
    const epoch = await m.readEpoch('u1');

    await m.revokeAll('u1');
    await mintFor(m, 'u1', { epoch });

    const minted = await mintFor(m, 'u2');

    if (!minted.ok) throw new Error('mint failed');

    await store.touch({ ...minted.session, attributes: { role: 7 } });
    await m.validate(minted.token);

    expect(warnings).toEqual([
      ['Session mint lost the epoch fence; a revocation landed mid-login', { userId: 'u1' }],
      ['Session attributes failed validation; treating the session as invalid', { userId: 'u2' }],
    ]);
  });
});

describe('SessionManager.findActive', () => {
  it('finds a live session by id without touching or reaping anything', async () => {
    const m = manager({ idleTimeout: '30m' });
    const minted = await mintFor(m);

    if (!minted.ok) throw new Error('mint failed');

    expect(await m.findActive(minted.session.id)).toEqual(minted.session);
    expect(await m.findActive('f'.repeat(64))).toBeNull();
  });

  it('refuses an idle session, and one from before a revoke-all, that the store still holds', async () => {
    const m = manager({ idleTimeout: '30m' });
    const idle = await mintFor(m);

    if (!idle.ok) throw new Error('mint failed');

    clock.advance(30 * MIN);
    expect(await m.findActive(idle.session.id)).toBeNull();
    expect(await store.get(idle.session.id)).not.toBeNull();

    const stale = await mintFor(m, 'u2');

    if (!stale.ok) throw new Error('mint failed');

    await store.bumpEpoch('u2');
    expect(await m.findActive(stale.session.id)).toBeNull();
    expect(await store.get(stale.session.id)).not.toBeNull();
  });
});
