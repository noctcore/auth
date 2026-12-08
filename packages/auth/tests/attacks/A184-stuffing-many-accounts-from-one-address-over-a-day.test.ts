// A184: stuffing credentials into many accounts from one client address over a day.
//
// Every budget of the login lockout is per account (`perAccountIp`,
// `perAccount`), and the login door counts per IP per minute (10 a minute,
// 14,400 a day). A caller who tries one leaked password per account, across
// thousands of accounts, at a steady 10 a minute stays under all of them and
// never locks anything.
//
// Stopped by: core/config.ts (the `login-daily` door: failed sign-ins per
//   client IP across every account, 100 per 24 h; `register-daily` for
//   sign-ups, 50 per 24 h; both enforced by default, `mode: 'log'` to measure),
//   flows/login.ts (a slot is reserved before the verify and handed back by a
//   correct password, so only failures spend it and a parallel burst cannot
//   overrun it; spent, it refuses before the account budgets, after the same
//   reads and verify, with the wrong password's answer), throttle/door-rules.ts
//   (the door's mode and `perAddress` limits), core/auth-core.ts (one audit
//   row per window, and a marker the store refuses never blocks a request;
//   log mode refuses nothing; a refund that reads a later window hands
//   nothing back, though one caught as its window ends can hand back one
//   slot of the new budget; a refund the store refuses is logged, never
//   thrown at a correct password),
//   throttle/ip-key.ts (keyed on the canonical address, an IPv6 address on its
//   /64). Fails closed like every door: a counter store that cannot answer
//   refuses the sign-in.
// Learn: Brute force and lockout (/auth/learn/brute-force-and-lockout/); core attacks A004, A011, A179
import { describe, expect, it, vi } from 'vitest';

import { DEFAULT_DOOR_LIMITS, toPublicError } from '../../src';
import { clientIp } from '../../src/http/ip';
import {
  countingHasher,
  EMAIL,
  meta,
  PASSWORD,
  recordStoreCalls,
  registered,
  settled,
  setup,
} from './support';

const LIMIT = DEFAULT_DOOR_LIMITS['login-daily'].limit;
const WRONG = 'wrong passphrase!';

/** Just over the login door's 10 a minute, so only the daily budget can refuse. */
const PACE_MS = 6_100;

type Env = ReturnType<typeof setup>;

/** One wrong password per account, `count` accounts, from the addresses `ipAt` gives, at a steady pace. */
async function stuff(env: Env, count: number, ipAt: (i: number) => string) {
  const reasons: (string | false)[] = [];

  for (let i = 0; i < count; i++) {
    const answer = await env.auth.login({
      email: `victim${i}@example.com`,
      password: WRONG,
      meta: meta(ipAt(i)),
    });

    reasons.push(!answer.ok && answer.reason);
    env.clock.advance(PACE_MS);
  }

  return reasons;
}

describe('A184: stuffing many accounts from one address over a day', () => {
  it('refuses 500 accounts from one IPv4 address once the budget is spent, by default, and only that address', async () => {
    const env = setup();
    const reasons = await stuff(env, 500, () => '203.0.113.9');

    expect(reasons.slice(0, LIMIT)).toEqual(Array(LIMIT).fill('unknown_user'));
    expect(reasons.slice(LIMIT)).toEqual(Array(500 - LIMIT).fill('ip_daily_budget'));

    // One row when the budget fills, not one per refused request.
    const exceeded = env.audit.events.filter((e) => e.type === 'rate_limit.exceeded');

    expect(exceeded.map((e) => e.reason)).toEqual(['login-daily']);

    // Each refusal writes the wrong password's audit type, with its own reason.
    const failures = env.audit.events.filter((e) => e.type === 'login.failure');

    expect(failures.filter((e) => e.reason === 'ip_daily_budget')).toHaveLength(500 - LIMIT);

    // Another address has its own budget.
    const other = await env.auth.login({
      email: 'x@example.com',
      password: WRONG,
      meta: meta('203.0.113.10'),
    });

    expect(!other.ok && other.reason).toBe('unknown_user');

    // The window ends and the address starts over.
    env.clock.advance(24 * 60 * 60_000);
    expect(await stuff(env, 1, () => '203.0.113.9')).toEqual(['unknown_user']);
  });

  it('refuses 500 accounts from rotating addresses inside one IPv6 /64', async () => {
    const env = setup();
    const reasons = await stuff(env, 500, (i) => `2001:db8:7:9:${i.toString(16)}::1`);

    expect(reasons.filter((r) => r === 'ip_daily_budget')).toHaveLength(500 - LIMIT);
    expect(reasons.slice(LIMIT)).toEqual(Array(500 - LIMIT).fill('ip_daily_budget'));

    // The next /64 is another caller.
    expect(await stuff(env, 1, () => '2001:db8:7:a::1')).toEqual(['unknown_user']);
  });

  it('answers a spent budget exactly like a wrong password, known address or not, and refuses a correct password too', async () => {
    const { hasher, verified } = countingHasher();
    const env = await registered({ password: { hasher, breachCheck: false } });
    const { calls } = recordStoreCalls(env.stores);

    const trace = async (email: string, password: string, ip: string) => {
      calls.length = 0;
      verified.length = 0;

      const answer = await env.auth.login({ email, password, meta: meta(ip) });

      return { answer, calls: [...calls], verifies: verified.length };
    };

    const open = await trace(EMAIL, WRONG, '198.51.100.1');

    // Past the crossing, whose one audit row costs the crossing request one more call.
    await stuff(env, LIMIT + 1, () => '203.0.113.9');

    const known = await trace(EMAIL, WRONG, '203.0.113.9');
    const unknown = await trace('ghost@example.com', WRONG, '203.0.113.9');
    const correct = await trace(EMAIL, PASSWORD, '203.0.113.9');

    // The caller sees the wrong password's answer, for the owner's correct password too.
    for (const refused of [known, unknown, correct]) {
      expect(!refused.answer.ok && toPublicError(refused.answer)).toEqual(
        !open.answer.ok && toPublicError(open.answer),
      );

      expect(refused.verifies).toBe(1);
    }

    // Known and unknown addresses do the same work.
    expect(unknown.calls).toEqual(known.calls);
    expect(correct.calls).toEqual(known.calls);

    // Every read and the verify of a wrong password; only the account's
    // counters are left alone, so a caller past the budget locks nobody.
    const outsideCounters = (t: { calls: string[] }) =>
      t.calls.filter((c) => !c.startsWith('counters.'));

    expect(outsideCounters(known)).toEqual(outsideCounters(open));

    expect(known.calls.filter((c) => c.startsWith('counters.'))).toEqual([
      'counters.increment',
      'counters.increment',
    ]);
  });

  it('does not lock the accounts a caller keeps trying once its budget is spent', async () => {
    const env = await registered();

    await stuff(env, LIMIT, () => '203.0.113.9');

    for (let i = 0; i < 30; i++) {
      await env.auth.login({ email: EMAIL, password: WRONG, meta: meta('203.0.113.9') });
      env.clock.advance(PACE_MS);
    }

    const owner = await env.auth.login({
      email: EMAIL,
      password: PASSWORD,
      meta: meta('198.51.100.20'),
    });

    expect(owner.ok).toBe(true);
    expect(env.mailer.sent.filter((m) => m.type === 'lockout')).toHaveLength(0);
  });

  it('keeps a client writing its own forwarded entries in one budget, and the entries cannot reset it', async () => {
    const env = setup();

    const behindProxy = (i: number) =>
      clientIp({
        remoteAddress: '10.0.0.2',
        forwardedFor: `198.51.100.${i % 250}, 10.${i % 200}.0.1, 203.0.113.50`,
        trustedHops: 1,
      }) ?? '';

    const reasons = await stuff(env, LIMIT + 20, behindProxy);

    expect(behindProxy(7)).toBe('203.0.113.50');

    expect(reasons.slice(LIMIT)).toEqual(Array(20).fill('ip_daily_budget'));
  });

  it('spends nothing on a correct password: only failures count', async () => {
    const env = await registered();

    const signIn = async (password: string) => {
      const answer = await env.auth.login({ email: EMAIL, password, meta: meta('203.0.113.9') });

      // Slow enough that the owner's own sign-ins stay inside `perAccount`.
      env.clock.advance(2 * 60_000);

      return answer.ok || answer.reason;
    };

    // Short of the budget by one, then many sign-ins by the owner.
    await stuff(env, LIMIT - 1, () => '203.0.113.9');

    for (let i = 0; i < 40; i++) expect(await signIn(PASSWORD)).toBe(true);

    // The last failure still fits; the one after it does not.
    expect(await stuff(env, 2, () => '203.0.113.9')).toEqual(['unknown_user', 'ip_daily_budget']);
  });

  it('gives a parallel burst no more than the budget', async () => {
    const { hasher, verified } = countingHasher();

    const env = setup({
      password: { hasher, breachCheck: false },
      throttle: {
        doors: {
          login: { limit: 10_000, window: '1m' },
          'login-daily': { limit: 20, window: '24h', mode: 'enforce' },
        },
      },
    });

    const answers = await Promise.all(
      Array.from({ length: 60 }, (_, i) =>
        env.auth.login({
          email: `burst${i}@example.com`,
          password: WRONG,
          meta: meta('203.0.113.9'),
        }),
      ),
    );

    const reasons = answers.map((a) => !a.ok && a.reason);

    expect(reasons.filter((r) => r === 'unknown_user')).toHaveLength(20);
    expect(reasons.filter((r) => r === 'ip_daily_budget')).toHaveLength(40);
    // Every request still paid one verify.
    expect(verified).toHaveLength(60);
  });

  it('refuses nothing in log mode, and writes one row and one metric when the budget fills', async () => {
    const counted: Record<string, string>[] = [];

    const env = await registered({
      metrics: { count: (_, labels = {}) => void counted.push({ ...labels }) },
      throttle: { doors: { 'login-daily': { limit: LIMIT, window: '24h', mode: 'log' } } },
    });

    const reasons = await stuff(env, 500, () => '203.0.113.9');

    expect(reasons).toEqual(Array(500).fill('unknown_user'));

    const owner = await env.auth.login({
      email: EMAIL,
      password: PASSWORD,
      meta: meta('203.0.113.9'),
    });

    expect(owner.ok).toBe(true);

    const logged = env.audit.events.filter((e) => e.type === 'rate_limit.logged');

    expect(logged.map((e) => [e.reason, e.meta?.ip])).toEqual([['login-daily', '203.0.113.9']]);
    expect(env.audit.types()).not.toContain('rate_limit.exceeded');

    expect(counted.filter((l) => l['type'] === 'rate_limit.logged')).toEqual([
      { type: 'rate_limit.logged', reason: 'login-daily' },
    ]);
  });

  it('writes one row per window even when correct passwords keep crossing the limit and handing it back', async () => {
    const env = await registered({
      throttle: { doors: { 'login-daily': { limit: 3, window: '24h', mode: 'log' } } },
    });

    await stuff(env, 3, () => '203.0.113.9');

    // Each correct password takes the count to limit + 1, then refunds it to the limit.
    for (let i = 0; i < 5; i++) {
      const answer = await env.auth.login({
        email: EMAIL,
        password: PASSWORD,
        meta: meta('203.0.113.9'),
      });

      expect(answer.ok).toBe(true);
      env.clock.advance(2 * 60_000);
    }

    expect(env.audit.types().filter((t) => t === 'rate_limit.logged')).toHaveLength(1);

    // The next window writes its own row.
    env.clock.advance(24 * 60 * 60_000);
    await stuff(env, 4, () => '203.0.113.9');
    expect(env.audit.types().filter((t) => t === 'rate_limit.logged')).toHaveLength(2);
  });

  it('signs in a correct password whose refund the counter store refuses, and logs it', async () => {
    const errors: [string, Record<string, unknown> | undefined][] = [];

    const env = await registered({
      logger: {
        warn: () => undefined,
        error: (message, context) => void errors.push([message, context]),
      },
    });

    vi.spyOn(env.stores.counters, 'decrement').mockRejectedValue(new Error('counter store down'));

    const answer = await env.auth.login({
      email: EMAIL,
      password: PASSWORD,
      meta: meta('203.0.113.9'),
    });

    expect(answer.ok).toBe(true);

    expect(errors).toEqual([
      [
        'Rate limit refund failed; the attempt stays counted',
        { door: 'login-daily', error: 'counter store down' },
      ],
    ]);

    // The slot stays spent: it only over-counts.
    const window = await env.stores.counters.get('rl:login-daily:203.0.113.9');

    expect(window?.count).toBe(1);
  });

  it('answers every request when the store refuses the notice marker: log mode passes, enforce still refuses', async () => {
    const errors: [string, Record<string, unknown> | undefined][] = [];

    const logger = {
      warn: () => undefined,
      error: (message: string, context?: Record<string, unknown>) =>
        void errors.push([message, context]),
    };

    const refuseMarker = (env: Env) => {
      const increment = env.stores.counters.increment.bind(env.stores.counters);

      vi.spyOn(env.stores.counters, 'increment').mockImplementation((key, windowMs) =>
        key.startsWith('rln:')
          ? Promise.reject(new Error('counter store down'))
          : increment(key, windowMs),
      );
    };

    const logged = setup({
      logger,
      throttle: { doors: { 'login-daily': { limit: 3, window: '24h', mode: 'log' } } },
    });

    refuseMarker(logged);
    expect(await stuff(logged, 4, () => '203.0.113.9')).toEqual(Array(4).fill('unknown_user'));
    expect(logged.audit.types().filter((t) => t === 'rate_limit.logged')).toHaveLength(1);

    const enforced = setup({
      logger,
      throttle: { doors: { 'login-daily': { limit: 3, window: '24h' } } },
    });

    refuseMarker(enforced);
    expect((await stuff(enforced, 4, () => '203.0.113.9')).at(-1)).toBe('ip_daily_budget');
    expect(enforced.audit.types().filter((t) => t === 'rate_limit.exceeded')).toHaveLength(1);

    expect(errors).toEqual(
      Array(2).fill([
        'Rate limit notice marker failed; the row is written anyway',
        { door: 'login-daily', error: 'counter store down' },
      ]),
    );
  });

  it('fails closed when the counter store cannot count the budget', async () => {
    const env = await registered();
    const increment = env.stores.counters.increment.bind(env.stores.counters);

    vi.spyOn(env.stores.counters, 'increment').mockImplementation((key, windowMs) =>
      key.startsWith('rl:login-daily:')
        ? Promise.reject(new Error('counter store down'))
        : increment(key, windowMs),
    );

    await expect(
      env.auth.login({ email: EMAIL, password: PASSWORD, meta: meta('203.0.113.9') }),
    ).rejects.toThrow('counter store down');
  });

  it('gives a named address the limit the app set for it, and nobody else', async () => {
    const env = setup({
      throttle: {
        doors: {
          'login-daily': {
            limit: 5,
            window: '24h',
            mode: 'enforce',
            perAddress: { '203.0.113.9': 50, '2001:db8:5:6::1': 30 },
          },
        },
      },
    });

    const office = await stuff(env, 51, () => '203.0.113.9');

    expect(office.filter((r) => r === 'ip_daily_budget')).toEqual(['ip_daily_budget']);

    // An IPv6 entry covers its whole network.
    const network = await stuff(env, 31, (i) => `2001:db8:5:6::${(i + 2).toString(16)}`);

    expect(network.filter((r) => r === 'ip_daily_budget')).toHaveLength(1);

    const stranger = await stuff(env, 6, () => '203.0.113.10');

    expect(stranger.slice(5)).toEqual(['ip_daily_budget']);
  });

  it('bounds sign-ups per address over the day, every attempt counted, taken address or new', async () => {
    const env = setup({
      throttle: { doors: { 'register-daily': { limit: 3, window: '24h', mode: 'enforce' } } },
    });

    const answers = [];

    for (const email of ['a@example.com', 'a@example.com', 'b@example.com', 'c@example.com']) {
      answers.push(
        await env.auth.register({ email, password: PASSWORD, meta: meta('203.0.113.9') }),
      );

      await settled();
      env.clock.advance(PACE_MS);
    }

    expect(answers.map((a) => a.ok || a.reason)).toEqual([
      true,
      true,
      true,
      'rate_limited:register-daily',
    ]);

    // The default enforces 50 a day.
    const enforced = setup();
    const answersAtDefault: (string | true)[] = [];

    for (let i = 0; i <= DEFAULT_DOOR_LIMITS['register-daily'].limit; i++) {
      const answer = await enforced.auth.register({
        email: `d${i}@example.com`,
        password: PASSWORD,
        meta: meta('203.0.113.9'),
      });

      answersAtDefault.push(answer.ok || answer.reason);
      enforced.clock.advance(PACE_MS);
    }

    expect(answersAtDefault.at(-2)).toBe(true);
    expect(answersAtDefault.at(-1)).toBe('rate_limited:register-daily');

    // Log mode refuses nothing and writes one row.
    const logged = setup({
      throttle: { doors: { 'register-daily': { limit: 50, window: '24h', mode: 'log' } } },
    });

    for (let i = 0; i <= DEFAULT_DOOR_LIMITS['register-daily'].limit; i++) {
      const answer = await logged.auth.register({
        email: `u${i}@example.com`,
        password: PASSWORD,
        meta: meta('203.0.113.9'),
      });

      expect(answer.ok).toBe(true);
      logged.clock.advance(PACE_MS);
    }

    await settled();

    expect(
      logged.audit.events.filter((e) => e.type === 'rate_limit.logged').map((e) => e.reason),
    ).toEqual(['register-daily']);
  });
});
