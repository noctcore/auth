import { describe, expect, it, vi } from 'vitest';

import { adoptLegacySessions, AuthConfigError, type LegacySession } from '../../src';
import type { SessionStore, StoredSession } from '../../src/ports/stores';
import { lookUpSession } from '../../src/session/legacy-sessions';
import { manualClock, MemorySessionStore } from '../../src/testing';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const TOUCH = 5 * 60_000;
const NOW = Date.UTC(2026, 0, 1);

function row(overrides: Partial<LegacySession> = {}): LegacySession {
  return {
    userId: 'user-1',
    createdAt: NOW - HOUR,
    authenticatedAt: NOW - HOUR,
    lastActiveAt: NOW - 60_000,
    expiresAt: NOW + DAY,
    idleTimeoutMs: 7 * DAY,
    rememberMe: true,
    ...overrides,
  };
}

function stored(): StoredSession {
  return {
    id: 'x',
    userId: 'u',
    createdAt: NOW,
    authenticatedAt: NOW,
    lastActiveAt: NOW,
    expiresAt: NOW + DAY,
    idleTimeoutMs: DAY,
    epoch: 0,
    rememberMe: false,
    persistentCookie: false,
    ip: '',
    userAgent: '',
    attributes: {},
  };
}

/** A store whose `create` and `get` are replaced, everything else from `inner`. */
function over(inner: MemorySessionStore, parts: Partial<SessionStore>): SessionStore {
  return {
    create: (s, t) => inner.create(s, t),
    get: (id) => inner.get(id),
    touch: (s) => inner.touch(s),
    delete: (u, ids) => inner.delete(u, ids),
    listByUser: (u) => inner.listByUser(u),
    getEpoch: (u) => inner.getEpoch(u),
    bumpEpoch: (u) => inner.bumpEpoch(u),
    ...parts,
  };
}

function build(legacy: LegacySession | null, wrap?: (inner: MemorySessionStore) => SessionStore) {
  const clock = manualClock(NOW);
  const inner = new MemorySessionStore(clock);
  const warn = vi.fn();
  const logger = { debug: vi.fn(), info: vi.fn(), warn, error: vi.fn() };

  const wrapped = adoptLegacySessions(wrap ? wrap(inner) : inner, {
    take: async () => legacy,
    maxTtl: '30d',
    clock,
    logger,
  });

  return { wrapped, warn };
}

function buildQuiet(legacy: LegacySession, wrap?: (inner: MemorySessionStore) => SessionStore) {
  const clock = manualClock(NOW);
  const inner = new MemorySessionStore(clock);

  return adoptLegacySessions(wrap ? wrap(inner) : inner, {
    take: async () => legacy,
    maxTtl: '30d',
    clock,
  });
}

const fencing = (inner: MemorySessionStore) =>
  over(inner, { create: async () => ({ evicted: [], fenced: true }) });

describe('adoptLegacySessions, pinned behaviour', () => {
  it('refuses a non-positive maxTtl with a message that names the option', () => {
    const clock = manualClock(0);

    expect(() =>
      adoptLegacySessions(new MemorySessionStore(clock), {
        take: async () => null,
        maxTtl: 0,
        clock,
      }),
    ).toThrow('adoptLegacySessions: maxTtl must be a positive duration');

    expect(() =>
      adoptLegacySessions(new MemorySessionStore(clock), {
        take: async () => null,
        maxTtl: 0,
        clock,
      }),
    ).toThrow(AuthConfigError);
  });

  it('adopts a record created at exactly the current instant', async () => {
    const { wrapped } = build(row({ createdAt: NOW }));

    expect((await wrapped.get('a'))?.createdAt).toBe(NOW);
  });

  it('accepts times of zero and refuses negative, infinite or non-number times', async () => {
    const zero = row({ authenticatedAt: 0, lastActiveAt: 0 });

    expect((await build(zero).wrapped.get('a'))?.authenticatedAt).toBe(0);

    const bad: Partial<LegacySession>[] = [
      { createdAt: -1 },
      { authenticatedAt: -1 },
      { lastActiveAt: Infinity },
      { expiresAt: '5' as unknown as number },
      { idleTimeoutMs: -5 },
      { idleTimeoutMs: Infinity },
      { idleTimeoutMs: '5' as unknown as number },
      { idleTimeoutMs: 0 },
    ];

    for (const overrides of bad) {
      expect(await build(row(overrides)).wrapped.get('a')).toBeNull();
    }
  });

  it('fills an absent ip, user agent and attributes with empty values', async () => {
    const bare = await build(row()).wrapped.get('a');

    expect(bare?.ip).toBe('');
    expect(bare?.userAgent).toBe('');
    expect(bare?.attributes).toEqual({});
  });

  it('logs the user id of a malformed record, or none when the id is not a string', async () => {
    const a = build(row({ createdAt: NOW + 1 }));

    expect(await a.wrapped.get('a')).toBeNull();

    expect(a.warn).toHaveBeenCalledWith('Dropped a legacy session that is not well formed', {
      userId: 'user-1',
    });

    const b = build(row({ userId: 5 as unknown as string }));

    await b.wrapped.get('a');

    expect(b.warn).toHaveBeenCalledWith('Dropped a legacy session that is not well formed', {
      userId: undefined,
    });
  });

  it('reports a malformed or expired record as not pending adoption', async () => {
    const bad = build(row({ rememberMe: 'yes' as unknown as boolean }));
    const expired = build(row({ expiresAt: NOW }));

    expect(await lookUpSession(bad.wrapped, 'a', TOUCH)).toEqual({
      session: null,
      adopting: false,
    });

    expect(await lookUpSession(expired.wrapped, 'a', TOUCH)).toEqual({
      session: null,
      adopting: false,
    });
  });

  it('drops a record whose idle timeout does not outlast the touch interval and says so', async () => {
    const { wrapped, warn } = build(row({ idleTimeoutMs: TOUCH }));

    expect(await lookUpSession(wrapped, 'a', TOUCH)).toEqual({ session: null, adopting: false });

    expect(warn).toHaveBeenCalledWith(
      'Dropped a legacy session whose idle timeout is not longer than session.touchInterval',
      { userId: 'user-1' },
    );
  });

  it('drops a record a fencing store refused, logging it, and does not report an adoption', async () => {
    const { wrapped, warn } = build(row(), fencing);

    expect(await lookUpSession(wrapped, 'a', TOUCH)).toEqual({ session: null, adopting: false });

    expect(warn).toHaveBeenCalledWith('Dropped a legacy session issued before a revocation', {
      userId: 'user-1',
    });
  });

  it('keeps a record when the store answers without a fence', async () => {
    const lax = (inner: MemorySessionStore) =>
      over(inner, { create: async () => ({ evicted: [], fenced: false }) });

    const { wrapped, warn } = build(row(), lax);
    const result = await lookUpSession(wrapped, 'a', TOUCH);

    expect(result.session?.userId).toBe('user-1');
    expect(result.adopting).toBe(false);
    expect(warn).not.toHaveBeenCalled();
  });

  it('works without a logger when it drops records', async () => {
    const malformed = row({ rememberMe: 1 as unknown as boolean });

    expect(await lookUpSession(buildQuiet(malformed), 'a', TOUCH)).toEqual({
      session: null,
      adopting: false,
    });

    expect(
      (await lookUpSession(buildQuiet(row({ idleTimeoutMs: TOUCH })), 'a', TOUCH)).session,
    ).toBeNull();

    expect((await lookUpSession(buildQuiet(row(), fencing), 'a', TOUCH)).session).toBeNull();
  });

  it('reports a stored session as not adopting and an unknown one as possibly adopting', async () => {
    const clock = manualClock(NOW);
    const inner = new MemorySessionStore(clock);
    const wrapped = adoptLegacySessions(inner, { take: async () => null, maxTtl: '30d', clock });

    await inner.create(stored(), DAY);

    expect(await lookUpSession(wrapped, 'x', TOUCH)).toMatchObject({ adopting: false });
    expect((await lookUpSession(wrapped, 'missing', TOUCH)).adopting).toBe(true);
  });

  it('returns a session a racing request wrote after the legacy take came back empty', async () => {
    const clock = manualClock(NOW);
    const inner = new MemorySessionStore(clock);
    let calls = 0;
    const racing = over(inner, { get: async () => (++calls >= 2 ? stored() : null) });

    const first = await lookUpSession(
      adoptLegacySessions(racing, { take: async () => null, maxTtl: '30d', clock }),
      'x',
      TOUCH,
    );

    expect(first).toEqual({ session: stored(), adopting: false });
    expect(calls).toBe(2);

    // Written between the first and the third look: found after the wait.
    calls = 0;

    const late = over(inner, { get: async () => (++calls >= 3 ? stored() : null) });

    const second = await lookUpSession(
      adoptLegacySessions(late, { take: async () => null, maxTtl: '30d', clock }),
      'x',
      TOUCH,
    );

    expect(second).toEqual({ session: stored(), adopting: false });
  });

  it('carries the store limits over, and only when the store has them', () => {
    const clock = manualClock(0);

    const plain = adoptLegacySessions(new MemorySessionStore(clock), {
      take: async () => null,
      maxTtl: '30d',
      clock,
    });

    expect('maxSessionTtlMs' in plain).toBe(false);
    expect('epochTtlMs' in plain).toBe(false);

    const limited = adoptLegacySessions(
      Object.assign(new MemorySessionStore(clock), { maxSessionTtlMs: 1000, epochTtlMs: 2000 }),
      { take: async () => null, maxTtl: '30d', clock },
    );

    expect(limited.maxSessionTtlMs).toBe(1000);
    expect(limited.epochTtlMs).toBe(2000);
  });
});
