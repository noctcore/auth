// Session minting corners: what a store may report as evicted, and which sessions the
// cap may evict when another login lands between this one's read and its write.
import { describe, expect, it } from 'vitest';

import { cryptoRandom } from '../../src/crypto/random';
import type { Logger } from '../../src/ports/logger';
import { silentLogger } from '../../src/ports/logger';
import type { SessionStore, StoredSession } from '../../src/ports/stores';
import { SessionManager } from '../../src/session/session-manager';
import { manualClock, MemorySessionStore } from '../../src/testing';

const meta = { ip: '203.0.113.5', userAgent: 'test' };

function mint(m: SessionManager<Record<string, never>>, userId = 'u1') {
  return m.mint({
    userId,
    attributes: {},
    rememberMe: false,
    persistentCookie: false,
    authenticatedAt: 0,
    meta,
  });
}

/** `store` with `create` answering `answer` after the real write, and `after` run after the first `listByUser`. */
function wrapped(
  store: MemorySessionStore,
  hooks: {
    answer?: (real: unknown) => unknown;
    afterList?: () => Promise<void>;
    failDelete?: Error;
  },
): SessionStore {
  let listed = false;

  return new Proxy(store, {
    get(target, name, receiver) {
      const value: unknown = Reflect.get(target, name, receiver);

      if (typeof value !== 'function') return value;

      const call = value as (...args: unknown[]) => unknown;

      if (name === 'create' && hooks.answer !== undefined) {
        return async (...args: unknown[]) => hooks.answer?.(await call.apply(target, args));
      }

      if (name === 'listByUser' && hooks.afterList !== undefined) {
        return async (...args: unknown[]) => {
          const result = await call.apply(target, args);

          if (!listed) {
            listed = true;
            await hooks.afterList?.();
          }

          return result;
        };
      }

      if (name === 'delete' && hooks.failDelete !== undefined) {
        const failure = hooks.failDelete;

        return () => Promise.reject(failure);
      }

      return call.bind(target);
    },
  }) as SessionStore;
}

describe('the evictions a store reports from its write', () => {
  it('keeps only the string ids, and none when it reports no list', async () => {
    const clock = manualClock();
    const store = new MemorySessionStore(clock);

    const odd = new SessionManager<Record<string, never>>(
      wrapped(store, { answer: () => ({ evicted: ['a', 5, null, 'b'] }) }),
      {},
      clock,
      cryptoRandom,
      silentLogger,
    );

    const minted = await mint(odd);

    expect(minted.ok && minted.evicted).toEqual(['a', 'b']);

    const notList = new SessionManager<Record<string, never>>(
      wrapped(store, { answer: () => ({ evicted: 'a' }) }),
      {},
      clock,
      cryptoRandom,
      silentLogger,
    );

    const none = await mint(notList);

    expect(none.ok && none.evicted).toEqual([]);
  });
});

describe('the cap, with a login landing mid-mint', () => {
  it('never evicts a session newer than the one being minted', async () => {
    const clock = manualClock();
    const store = new MemorySessionStore(clock);

    const newer: StoredSession<Record<string, never>> = {
      id: 'f'.repeat(64),
      userId: 'u1',
      createdAt: clock.now() + 5000,
      authenticatedAt: clock.now(),
      lastActiveAt: clock.now(),
      expiresAt: clock.now() + 3_600_000,
      idleTimeoutMs: 600_000,
      epoch: 0,
      rememberMe: false,
      persistentCookie: false,
      ip: meta.ip,
      userAgent: 'test',
      attributes: {},
    };

    const m = new SessionManager<Record<string, never>>(
      wrapped(store, { afterList: () => store.create(newer, 3_600_000) }),
      { maxPerUser: 1 },
      clock,
      cryptoRandom,
      silentLogger,
    );

    const minted = await mint(m);

    expect(minted.ok && minted.evicted).toEqual([]);
    expect(await store.listByUser('u1')).toHaveLength(2);
  });
});

describe('session reap and fence edge cases', () => {
  it('logs userId and error details when deleting a refused or stale session fails', async () => {
    const clock = manualClock();
    const store = new MemorySessionStore(clock);
    const warnings: { message: string; details: unknown }[] = [];

    const logger: Logger = {
      warn: (message, details) => void warnings.push({ message, details }),
      error: () => undefined,
    };

    const failDelete = Object.assign(new Error('db down'), { code: 'ECONN' });

    const m = new SessionManager<Record<string, never>>(
      wrapped(store, { failDelete }),
      { absoluteTtl: '10m' },
      clock,
      cryptoRandom,
      logger,
    );

    const minted = await mint(m);

    if (!minted.ok) throw new Error('mint failed');

    await store.bumpEpoch('u1');

    expect(await m.validate(minted.token)).toMatchObject({ ok: false, reason: 'epoch' });
    expect(await m.listActive('u1')).toEqual([]);

    expect(warnings).toContainEqual({
      message: 'Could not delete a refused session; it stays refused',
      details: { userId: 'u1', error: 'Error ECONN' },
    });

    expect(warnings).toContainEqual({
      message: 'Could not delete stale sessions; they stay refused',
      details: { userId: 'u1', error: 'Error ECONN' },
    });
  });

  it('excludes sessions from older epochs or expiring at now when fencing a failed sign-out', async () => {
    const clock = manualClock();
    const store = new MemorySessionStore(clock);
    const failDelete = new Error('delete failed');

    const m = new SessionManager<Record<string, never>>(
      wrapped(store, { failDelete }),
      { absoluteTtl: '10m', idleTimeout: '20m' },
      clock,
      cryptoRandom,
      silentLogger,
    );

    await store.bumpEpoch('u1');

    const current = await mint(m);

    if (!current.ok) throw new Error('current mint failed');

    // A row on an older epoch that is still unexpired and not idle at the fence instant.
    await store.create({ ...current.session, id: 'e'.repeat(64), epoch: 0 }, 20 * 60_000);

    // A row on the current epoch whose expiresAt equals now (store TTL kept longer, as in SQL stores).
    await store.create(
      { ...current.session, id: 'd'.repeat(64), expiresAt: clock.now() + 5 * 60_000 },
      20 * 60_000,
    );

    clock.advance(5 * 60_000);

    const ended = await m.endToken(current.token);

    expect(ended).toMatchObject({ fenced: true, ended: [current.session.id] });
  });
});
