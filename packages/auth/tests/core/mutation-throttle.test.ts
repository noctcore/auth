// Throttle corners the broader throttle tests leave open: what a refusal reveals when it
// sets the permanent lock, which store keys the tier reads while it is off, the permanent
// marker's expiry, the claim window of a refund, and the exact option messages.
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { LOCKOUT_EXPIRES_AT } from '../../src/shared/duration';
import { manualClock, MemoryCounterStore, type ManualClock } from '../../src/testing';
import { accountKey, counterKeys } from '../../src/throttle/counter-keys';
import { DoorRules } from '../../src/throttle/door-rules';
import { Throttle } from '../../src/throttle/throttle';

const MIN = 60_000;
let clock: ManualClock;
let counters: MemoryCounterStore;
const victim = accountKey('victim@example.com');

beforeEach(() => {
  clock = manualClock();
  counters = new MemoryCounterStore(clock);
});

const one = {
  perAccount: { limit: 1, window: '15m' },
  perAccountIp: { limit: 100, window: '15m' },
} as const;

/** The first key argument of every call of a spied store method. */
const keysOf = (spy: { mock: { calls: unknown[][] } }): string[] =>
  spy.mock.calls.map((call) => String(call[0]));

describe('a lock that reveals itself', () => {
  it('tells a temporary lock from a permanent one in the refusal that sets it', async () => {
    const t = new Throttle(counters, clock, {
      ...one,
      permanent: { afterLocks: 1 },
      revealLocked: true,
    });

    expect(await t.gateLogin(victim, 'a')).toEqual({ allowed: true });

    const first = await t.gateLogin(victim, 'b');

    expect(first).toMatchObject({ reason: 'locked', lock: { until: clock.now() + 5 * MIN } });
    expect(first).not.toHaveProperty('lock.permanent');

    clock.advance(5 * MIN);
    await t.gateLogin(victim, 'c');

    const second = await t.gateLogin(victim, 'd');

    expect(second).toMatchObject({ reason: 'permanently_locked', lock: { permanent: true } });
    expect((second as { lock?: object }).lock).toEqual({ permanent: true });
  });

  it('lets a first attempt through while the permanent tier is on and nothing is locked', async () => {
    const t = new Throttle(counters, clock, { permanent: { afterLocks: 2 } });

    expect(await t.gateLogin(victim, 'a')).toEqual({ allowed: true });
    expect(await t.gateLogin(victim, 'a2', 'device-1')).toEqual({ allowed: true });
  });
});

describe('a refusal that races the lock a parallel request set', () => {
  /** Answers "no lock" to every lock read, as a request that read just before the lock was set. */
  const staleLockReads = () => {
    const get = counters.get.bind(counters);

    counters.get = (key) => (key.startsWith('lock:') ? Promise.resolve(null) : get(key));
  };

  it('is a temporary lock while the permanent tier has no marker yet', async () => {
    const t = new Throttle(counters, clock, {
      ...one,
      permanent: { afterLocks: 3 },
      revealLocked: true,
    });

    await t.gateLogin(victim, 'a');
    await t.gateLogin(victim, 'b');
    staleLockReads();

    expect(await t.gateLogin(victim, 'c')).toEqual({
      allowed: false,
      reason: 'locked',
      lock: { until: clock.now() + 5 * MIN },
    });
  });

  it('reads no permanent marker while the tier is off', async () => {
    const t = new Throttle(counters, clock, { ...one, revealLocked: true });

    await t.gateLogin(victim, 'a');
    await t.gateLogin(victim, 'b');
    staleLockReads();

    const get = vi.spyOn(counters, 'get');

    await t.gateLogin(victim, 'c');

    expect(keysOf(get).some((key) => key.startsWith('perm:') || key.startsWith('permu:'))).toBe(
      false,
    );
  });
});

describe('the permanent tier is off', () => {
  it('reads no permanent marker at the login gate, in a refusal or in the lock state of a user', async () => {
    const t = new Throttle(counters, clock, { ...one, revealLocked: true });
    const get = vi.spyOn(counters, 'get');

    await t.gateLogin(victim, 'a');
    await t.gateLogin(victim, 'b');
    await t.gateLogin(victim, 'c');
    await t.isPermanentlyLocked('user-1');

    const read = keysOf(get);

    expect(read.some((key) => key.startsWith('perm:') || key.startsWith('permu:'))).toBe(false);
  });

  it('answers not locked even when a marker was written under the user', async () => {
    const t = new Throttle(counters, clock);

    await counters.set(counterKeys.permanentUser('user-1'), 1, LOCKOUT_EXPIRES_AT - clock.now());

    expect(await t.isPermanentlyLocked('user-1')).toBe(false);
  });

  it('reads and writes no escalation counter when a sign-in completes or an account clears', async () => {
    const t = new Throttle(counters, clock);
    const reset = vi.spyOn(counters, 'reset');

    await t.signInCompleted(victim);
    await t.clearAccount(victim);

    expect(keysOf(reset)).not.toContain(counterKeys.escalation(victim));
    expect(keysOf(reset)).not.toContain(counterKeys.owed(victim));
  });

  it('resets the escalation counter of a completed sign-in only with the tier on', async () => {
    const t = new Throttle(counters, clock, { permanent: { afterLocks: 3 } });
    const reset = vi.spyOn(counters, 'reset');

    await t.signInCompleted(victim);

    expect(keysOf(reset)).toContain(counterKeys.escalation(victim));
  });
});

describe('a second factor lock', () => {
  it('does not count toward the permanent tier by itself', async () => {
    const t = new Throttle(counters, clock, { permanent: { afterLocks: 1 } });
    const rule = { limit: 1, window: '15m' } as const;

    await t.gateFactor(victim, rule);

    const locked = await t.gateFactor(victim, rule);

    expect(locked).toMatchObject({ allowed: false, newLock: {} });
    expect(locked).not.toHaveProperty('newLock.permanent');

    expect(await counters.get(counterKeys.escalation(counterKeys.factor(victim)))).toBeNull();
  });
});

describe('the permanent marker', () => {
  it('never lapses: its expiry is the far-future stamp, whatever the clock says', async () => {
    clock.advance(3 * 24 * 60 * MIN);

    const t = new Throttle(counters, clock, { ...one, permanent: { afterLocks: 1 } });

    await t.gateLogin(victim, 'a');
    await t.gateLogin(victim, 'b');
    clock.advance(5 * MIN);
    await t.gateLogin(victim, 'c');
    await t.gateLogin(victim, 'd');

    expect((await counters.get(counterKeys.permanent(victim)))?.resetAt).toBe(LOCKOUT_EXPIRES_AT);
  });
});

describe('clearing everything for an account', () => {
  it('touches no user marker when no owner is given, and the owner marker when one is', async () => {
    const t = new Throttle(counters, clock, { permanent: { afterLocks: 1 } });
    const reset = vi.spyOn(counters, 'reset');

    await t.clearPermanent(victim);

    expect(keysOf(reset).some((key) => key.startsWith('permu:'))).toBe(false);

    await t.clearPermanent(victim, 'user-1');

    expect(keysOf(reset)).toContain(counterKeys.permanentUser('user-1'));
  });
});

describe('the slots a correct password reserved', () => {
  const refunding = {
    perAccount: { limit: 5, window: '15m' },
    perAccountIp: { limit: 100, window: '15m' },
    countSuccesses: false,
  } as const;

  it('are claimed for as long as they are owed, so a late second refund still finds the claim', async () => {
    const t = new Throttle(counters, clock, refunding);

    await t.gateLogin(victim, 'a');
    await t.gateLogin(victim, 'b');
    await t.loginSucceeded(victim, 'a');

    const owed = await counters.get(counterKeys.owed(victim));

    // The owed slot lives exactly as long as the window it was taken from.
    expect(owed?.resetAt).toBe((await counters.get(counterKeys.account(victim)))?.resetAt);

    await t.refundSuccess(victim);

    expect((await counters.get(counterKeys.refunded(victim)))?.resetAt).toBe(owed?.resetAt);

    clock.advance(10_000);
    await t.refundSuccess(victim);

    expect((await counters.get(counterKeys.account(victim)))?.count).toBe(1);
  });

  it('are forgotten by a password reset only when successes are not counted', async () => {
    const t = new Throttle(counters, clock, refunding);

    await t.gateLogin(victim, 'a');
    await t.loginSucceeded(victim, 'a');

    expect(await counters.get(counterKeys.owed(victim))).not.toBeNull();

    await t.clearAccount(victim);

    expect(await counters.get(counterKeys.owed(victim))).toBeNull();
  });

  it('are left alone by a reset when successes count', async () => {
    const t = new Throttle(counters, clock, one);
    const reset = vi.spyOn(counters, 'reset');

    await t.clearAccount(victim);

    expect(keysOf(reset)).not.toContain(counterKeys.owed(victim));
    expect(keysOf(reset)).not.toContain(counterKeys.refunded(victim));
  });
});

describe('lockout options', () => {
  it('takes a durations ladder next to a baseLock or maxLock left null', () => {
    expect(
      () => new Throttle(counters, clock, { durations: ['1m', '5m'], baseLock: null } as never),
    ).not.toThrow();

    expect(
      () => new Throttle(counters, clock, { durations: ['1m', '5m'], maxLock: null } as never),
    ).not.toThrow();

    expect(
      () => new Throttle(counters, clock, { durations: ['1m'], baseLock: '1m' } as never),
    ).toThrow(/set durations or those two, not both/u);

    expect(
      () => new Throttle(counters, clock, { durations: ['1m'], maxLock: '1m' } as never),
    ).toThrow(/set durations or those two, not both/u);
  });

  it('names the option and the range of a permanent afterLocks that is not a whole number from 1', () => {
    for (const afterLocks of [0, 1.5, Number.NaN])
      expect(() => new Throttle(counters, clock, { permanent: { afterLocks } })).toThrow(
        'throttle.lockout.permanent.afterLocks must be an integer of at least 1',
      );
  });
});

describe('the permanent tier outside a sign-in', () => {
  it('says whether it is on', () => {
    expect(new Throttle(counters, clock).permanentTier).toBe(false);

    expect(new Throttle(counters, clock, { permanent: { afterLocks: 1 } }).permanentTier).toBe(
      true,
    );
  });

  it('leaves the store alone on sign-up while the tier is off', async () => {
    const t = new Throttle(counters, clock);

    await counters.set(counterKeys.permanent(victim), 1, LOCKOUT_EXPIRES_AT - clock.now());

    await t.addressSignedUp(victim);

    expect(await counters.get(counterKeys.permanent(victim))).not.toBeNull();
  });

  it('drops the marker an address took before it had an account, on sign-up', async () => {
    const t = new Throttle(counters, clock, { permanent: { afterLocks: 1 } });

    await counters.set(counterKeys.permanent(victim), 1, LOCKOUT_EXPIRES_AT - clock.now());

    await t.addressSignedUp(victim);

    expect(await counters.get(counterKeys.permanent(victim))).toBeNull();
  });
});

describe('a door rule that names no mode', () => {
  it('resolves to enforce', () => {
    const rules = new DoorRules<'login'>({
      defaults: { login: { limit: 1, window: '1m' } },
      doors: {},
      perAddressDoors: [],
      ipKey: (ip) => ip,
    });

    expect(rules.for('login', 'key')).toEqual({ limit: 1, window: '1m', mode: 'enforce' });
  });
});
