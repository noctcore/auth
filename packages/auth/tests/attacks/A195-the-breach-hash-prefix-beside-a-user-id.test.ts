// A195: tying an account to its password's hash prefix through what the breach check at login records, or the range cache.
//
// The write-time check runs for a password no account holds yet, but at login
// the check runs for a known user. The five-character SHA-1 prefix the range
// API is asked about narrows the password to a small set, so a log line, an
// audit row, a metric label, a mail, a hook argument or a counter key that
// held the prefix next to the user id would hand anyone who reads it a big
// head start on that account's password. A range cache keyed on the account
// would do the same in memory, and a cache read on a response path (a
// sign-up, a password change) would answer faster for a candidate sharing a
// signed-in account's prefix, without touching that account's lockout.
//
// Stopped by: password/breach.ts (the outcome holds only the verdict and its
//   cause, A088; the range cache is keyed on the prefix alone, holds no user
//   id, and only a check that asks for it reads or fills it),
//   core/auth-core.ts (only the login check, off the response path, asks for
//   the cache; its log line, audit row and `auth_login_breach_check` metric
//   carry the user id or the verdict, never the prefix, and the metric never
//   the user id),
//   flows/breach-at-login.ts (the row, the hooks and the mail carry the user
//   id, address and request only), throttle/counter-keys.ts (the mail's
//   marker is a SHA-256 of the user id and the stored hash, nothing of the
//   lookup).
// Learn: Passwords (/auth/learn/passwords/); core attacks A088, A194
import { describe, expect, it, vi } from 'vitest';

import { pwnedPasswords } from '../../src/password/breach';
import { plainHasher } from '../../src/testing';
import { EMAIL, meta, PASSWORD, setup } from './support';

// SHA-1 of PASSWORD ('correct horse battery').
const PREFIX = '98DEC';
const SUFFIX = 'C62ECE399A22ED30D490EF333BE7FDE7385';

const endings = {
  breached: async () => new Response(`${SUFFIX}:12`),
  clean: async () => new Response(`${'0'.repeat(35)}:0`),
  timeout: async () => {
    throw new DOMException(`slow ${PREFIX}`, 'TimeoutError');
  },
  network: async (url: string) => {
    throw new TypeError(`failed ${url} ${SUFFIX} ${PASSWORD}`);
  },
} satisfies Record<string, (url: string) => Promise<Response>>;

/** Everything the app wrote while one account signed in, for every sink an operator reads. */
async function signIn(ending: keyof typeof endings) {
  const records: unknown[] = [];
  const labels: Record<string, string>[] = [];
  const counterKeys: string[] = [];
  let answer: (url: string) => Promise<Response> = endings.clean;

  const env = setup({
    password: {
      hasher: plainHasher(),
      breachCheck: pwnedPasswords({ fetch: (url) => answer(url as string), cache: false }),
      breachCheckAtLogin: true,
    },
    logger: {
      warn: (...args: unknown[]) => void records.push(args),
      error: (...args: unknown[]) => void records.push(args),
    },
    metrics: {
      count: (name, tags) => {
        records.push([name, tags]);
        labels.push({ name, ...tags });
      },
    },
    hooks: { onBreachedPassword: (context) => void records.push(context) },
  });

  await env.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });
  await env.auth.flush();

  const increment = env.stores.counters.increment.bind(env.stores.counters);

  env.stores.counters.increment = async (key, windowMs) => (
    counterKeys.push(key),
    increment(key, windowMs)
  );

  answer = endings[ending];

  const login = await env.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

  await env.auth.flush();

  // The dedupe key is a random nonce: left out so it cannot match by chance.
  const mails = env.mailer.sent.map(({ dedupeKey: _nonce, ...mail }) => mail);
  const seen = JSON.stringify([records, env.audit.events, mails, counterKeys]).toUpperCase();

  return { env, login, labels, counterKeys, seen, mails };
}

describe('A195: the breach hash prefix beside a user id', () => {
  it.each(Object.keys(endings) as (keyof typeof endings)[])(
    'keeps the prefix, the suffix and the password out of every sink on a %s check',
    async (ending) => {
      const { login, seen } = await signIn(ending);

      expect(login.ok).toBe(true);
      expect(seen).toContain('USER_1');
      expect(seen).not.toContain(PREFIX);
      expect(seen).not.toContain(SUFFIX);
      expect(seen).not.toContain(PASSWORD.toUpperCase());
    },
  );

  it('labels the login metric with the verdict alone', async () => {
    const { labels } = await signIn('breached');

    expect(labels.filter((l) => l['name'] === 'auth_login_breach_check')).toEqual([
      { name: 'auth_login_breach_check', verdict: 'breached' },
    ]);
  });

  it('records the breached login with the user id and nothing of the lookup', async () => {
    const { env, mails } = await signIn('breached');

    expect(env.audit.events.filter((e) => e.type === 'password.breached_at_login')).toEqual([
      { type: 'password.breached_at_login', userId: 'user_1', meta: meta() },
    ]);

    expect(mails.filter((m) => m.type === 'password-breached')).toEqual([
      {
        type: 'password-breached',
        to: EMAIL,
        userId: 'user_1',
        meta: { ip: meta().ip, userAgent: 'vitest' },
      },
    ]);
  });

  it('keys the range cache on the prefix alone: two accounts logging in with one password make one request, and a write never reads it', async () => {
    const fetch = vi.fn(async () => new Response(''));

    const env = setup({
      password: {
        hasher: plainHasher(),
        breachCheck: pwnedPasswords({ fetch }),
        breachCheckAtLogin: true,
      },
    });

    for (const email of [EMAIL, 'bob@example.com'])
      await env.auth.register({ email, password: PASSWORD, meta: meta() });

    // Each sign-up asks the API: the write path never uses the cache.
    expect(fetch).toHaveBeenCalledTimes(2);

    for (const email of [EMAIL, 'bob@example.com']) {
      await env.auth.login({ email, password: PASSWORD, meta: meta() });
      await env.auth.flush();
    }

    // Two logins, one range request: the second account's check found the first's entry.
    expect(fetch).toHaveBeenCalledTimes(3);

    // A sign-up after them still asks: a write cannot learn the prefix was cached.
    await env.auth.register({ email: 'cy@example.com', password: PASSWORD, meta: meta() });
    expect(fetch).toHaveBeenCalledTimes(4);
  });
});
